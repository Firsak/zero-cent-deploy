//! In-memory [`ArApi`] (Artifact Registry Docker repositories and their IAM policies).

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    ArApi, CleanupPolicy, DockerImage, IamPolicy, PortError, ProjectId, Repository, RepositoryName,
};

use crate::iam::Policies;
use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeAr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArCall {
    GetRepository(RepositoryName),
    CreateRepository {
        name: RepositoryName,
        cleanup: CleanupPolicy,
    },
    SetCleanupPolicy {
        name: RepositoryName,
        cleanup: CleanupPolicy,
    },
    ListImages(RepositoryName),
    DeleteImage {
        name: RepositoryName,
        package: String,
        digest: String,
    },
    DeletePackage {
        name: RepositoryName,
        package: String,
    },
    TagDigest {
        name: RepositoryName,
        package: String,
        tag: String,
    },
    ListRepositories {
        project: ProjectId,
        location: String,
    },
    GetRepositoryPolicy(RepositoryName),
    SetRepositoryPolicy {
        name: RepositoryName,
        policy: IamPolicy,
    },
}

struct Repo {
    cleanup: Option<CleanupPolicy>,
    images: Vec<DockerImage>,
}

impl Repo {
    fn view(&self, name: &RepositoryName) -> Repository {
        Repository {
            name: name.clone(),
            size_bytes: self.images.iter().map(|image| image.size_bytes).sum(),
            cleanup: self.cleanup,
        }
    }
}

/// In-memory Artifact Registry. Repository size is the sum of its image sizes; repository IAM
/// policies follow Google's etag rule.
#[derive(Default)]
pub struct FakeAr {
    repos: Mutex<BTreeMap<RepositoryName, Repo>>,
    policies: Mutex<Policies>,
    recorder: Recorder<ArCall>,
}

recording_api!(FakeAr, ArCall);

fn repo_path(name: &RepositoryName) -> String {
    format!(
        "projects/{}/locations/{}/repositories/{}",
        name.project, name.location, name.repository
    )
}

fn repo_not_found(name: &RepositoryName) -> PortError {
    PortError::NotFound {
        resource: repo_path(name),
    }
}

impl FakeAr {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds an image (creating the repository without a cleanup policy if needed); no call is
    /// recorded. Stands in for `docker push`.
    pub fn push_image(&self, name: &RepositoryName, image: DockerImage) {
        lock(&self.repos)
            .entry(name.clone())
            .or_insert_with(|| Repo {
                cleanup: None,
                images: Vec::new(),
            })
            .images
            .push(image);
    }

    /// Removes a repository and its images without recording a call, as if it had never been
    /// created (e.g. a project an older `zcd init` made).
    pub fn forget_repository(&self, name: &RepositoryName) {
        lock(&self.repos).remove(name);
    }

    /// Pushes an image into an existing repository (no call recorded), moving its tags off
    /// older versions of the same package as a registry does. Used by `FakeImageBuilder`.
    pub fn push_tagged(&self, name: &RepositoryName, image: DockerImage) -> Result<(), PortError> {
        self.with_repo(name, |repo| {
            for older in repo
                .images
                .iter_mut()
                .filter(|older| older.package == image.package)
            {
                older.tags.retain(|tag| !image.tags.contains(tag));
            }
            repo.images.push(image);
            Ok(())
        })
    }

    /// Current IAM policy of a repository, if one was ever read or written.
    pub fn repository_policy(&self, name: &RepositoryName) -> Option<IamPolicy> {
        lock(&self.policies).peek(&repo_path(name))
    }

    /// Images currently stored in a repository.
    pub fn images(&self, name: &RepositoryName) -> Vec<DockerImage> {
        lock(&self.repos)
            .get(name)
            .map(|repo| repo.images.clone())
            .unwrap_or_default()
    }

    fn with_repo<T>(
        &self,
        name: &RepositoryName,
        change: impl FnOnce(&mut Repo) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        let mut repos = lock(&self.repos);
        let repo = repos.get_mut(name).ok_or_else(|| repo_not_found(name))?;
        change(repo)
    }
}

#[async_trait]
impl ArApi for FakeAr {
    async fn get_repository(&self, name: &RepositoryName) -> Result<Option<Repository>, PortError> {
        self.recorder.enter(ArCall::GetRepository(name.clone()))?;
        Ok(lock(&self.repos).get(name).map(|repo| repo.view(name)))
    }

    async fn create_repository(
        &self,
        name: &RepositoryName,
        cleanup: &CleanupPolicy,
    ) -> Result<Repository, PortError> {
        self.recorder.enter(ArCall::CreateRepository {
            name: name.clone(),
            cleanup: *cleanup,
        })?;
        let mut repos = lock(&self.repos);
        if repos.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: format!(
                    "projects/{}/locations/{}/repositories/{}",
                    name.project, name.location, name.repository
                ),
            });
        }
        let repo = Repo {
            cleanup: Some(*cleanup),
            images: Vec::new(),
        };
        let view = repo.view(name);
        repos.insert(name.clone(), repo);
        Ok(view)
    }

    async fn set_cleanup_policy(
        &self,
        name: &RepositoryName,
        cleanup: &CleanupPolicy,
    ) -> Result<Repository, PortError> {
        self.recorder.enter(ArCall::SetCleanupPolicy {
            name: name.clone(),
            cleanup: *cleanup,
        })?;
        self.with_repo(name, |repo| {
            repo.cleanup = Some(*cleanup);
            Ok(repo.view(name))
        })
    }

    async fn list_images(&self, name: &RepositoryName) -> Result<Vec<DockerImage>, PortError> {
        self.recorder.enter(ArCall::ListImages(name.clone()))?;
        self.with_repo(name, |repo| Ok(repo.images.clone()))
    }

    async fn tag_digest(
        &self,
        name: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<Option<String>, PortError> {
        self.recorder.enter(ArCall::TagDigest {
            name: name.clone(),
            package: package.to_owned(),
            tag: tag.to_owned(),
        })?;
        // The API answers 404 for a missing repository, package or tag alike: all are `None`.
        Ok(lock(&self.repos).get(name).and_then(|repo| {
            repo.images
                .iter()
                .find(|image| image.package == package && image.tags.iter().any(|t| t == tag))
                .map(|image| image.digest.clone())
        }))
    }

    async fn delete_image(
        &self,
        name: &RepositoryName,
        package: &str,
        digest: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(ArCall::DeleteImage {
            name: name.clone(),
            package: package.to_owned(),
            digest: digest.to_owned(),
        })?;
        self.with_repo(name, |repo| {
            let before = repo.images.len();
            repo.images
                .retain(|image| !(image.package == package && image.digest == digest));
            if repo.images.len() == before {
                return Err(PortError::NotFound {
                    resource: format!("{package}@{digest}"),
                });
            }
            Ok(())
        })
    }

    async fn delete_package(&self, name: &RepositoryName, package: &str) -> Result<(), PortError> {
        self.recorder.enter(ArCall::DeletePackage {
            name: name.clone(),
            package: package.to_owned(),
        })?;
        self.with_repo(name, |repo| {
            let before = repo.images.len();
            repo.images.retain(|image| image.package != package);
            if repo.images.len() == before {
                return Err(PortError::NotFound {
                    resource: format!("packages/{package}"),
                });
            }
            Ok(())
        })
    }

    async fn list_repositories(
        &self,
        project: &ProjectId,
        location: &str,
    ) -> Result<Vec<Repository>, PortError> {
        self.recorder.enter(ArCall::ListRepositories {
            project: project.clone(),
            location: location.to_owned(),
        })?;
        Ok(lock(&self.repos)
            .iter()
            .filter(|(name, _)| &name.project == project && name.location == location)
            .map(|(name, repo)| repo.view(name))
            .collect())
    }

    async fn get_repository_policy(&self, name: &RepositoryName) -> Result<IamPolicy, PortError> {
        self.recorder
            .enter(ArCall::GetRepositoryPolicy(name.clone()))?;
        if !lock(&self.repos).contains_key(name) {
            return Err(repo_not_found(name));
        }
        Ok(lock(&self.policies).get(&repo_path(name)))
    }

    async fn set_repository_policy(
        &self,
        name: &RepositoryName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.recorder.enter(ArCall::SetRepositoryPolicy {
            name: name.clone(),
            policy: policy.clone(),
        })?;
        if !lock(&self.repos).contains_key(name) {
            return Err(repo_not_found(name));
        }
        lock(&self.policies).set(&repo_path(name), policy)
    }
}
