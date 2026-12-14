//! Kill-switch image, built from sources embedded in the binary.
//!
//! Releases publish no kill-switch image, so `zcd init` builds it locally (`docker
//! buildx`) from sources embedded in the zcd binary at compile time (`build.rs`) and pushes it
//! into the project's Artifact Registry repository `zcd-system` in `us-central1` (CI has no
//! access to it).
//!
//! * The tag is content-derived: `src-` + the first 12 hex digits of a sha256 over the sorted
//!   files ([`source_tag`]). The same sources always give the same tag.
//! * Before building, [`ensure_image`] asks Artifact Registry whether the tag exists
//!   ([`ArApi::tag_digest`]); if it does, nothing is built, so a repeated `zcd init` makes no
//!   change and reuses the same digest.
//! * From the first public release, release CI builds the image, publishes it to Docker Hub and zcd
//!   pins its digest; not implemented here.

use std::fmt;

use crate::plan::sha256_hex;
use crate::ports::{
    ArApi, BuildContext, BuildFile, DockerImageRef, ImageBuilder, PortError, ProjectId,
    RepositoryName,
};

mod generated {
    include!(concat!(env!("OUT_DIR"), "/killswitch_sources.rs"));
}

/// Artifact Registry repository of zcd's own images (kill switch only).
pub const SYSTEM_REPOSITORY: &str = "zcd-system";
/// Region of the kill switch, its image repository and the state bucket.
pub const KILLSWITCH_REGION: &str = "us-central1";
/// Image name inside [`SYSTEM_REPOSITORY`].
pub const KILLSWITCH_PACKAGE: &str = "killswitch";
/// Prefix of content-derived tags.
pub const SOURCE_TAG_PREFIX: &str = "src-";
/// Hex digits of the source digest kept in the tag.
const TAG_HEX_DIGITS: usize = 12;

/// The kill-switch sources cannot be used to build an image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageError {
    /// zcd was built while required kill-switch files did not exist (see `build.rs`).
    #[error(
        "this zcd binary was built without killswitch/{} — rebuild zcd once the kill-switch \
         sources are complete",
        .missing.join(", killswitch/")
    )]
    Incomplete { missing: Vec<String> },
    /// The file list is not a valid build context or lacks `requirements.txt`.
    #[error("invalid kill-switch sources: {0}")]
    Invalid(String),
}

/// The kill-switch build context, files sorted by path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillswitchSources {
    context: BuildContext,
}

impl KillswitchSources {
    /// The sources embedded in this binary. Fails closed if the binary was built without a
    /// required file.
    pub fn embedded() -> Result<Self, ImageError> {
        if !generated::MISSING.is_empty() {
            return Err(ImageError::Incomplete {
                missing: generated::MISSING
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
            });
        }
        Self::from_files(
            generated::EMBEDDED
                .iter()
                .map(|(path, bytes)| BuildFile {
                    path: (*path).to_owned(),
                    bytes: bytes.to_vec(),
                })
                .collect(),
        )
    }

    /// Paths of the embedded files (for `zcd doctor` and tests), sorted.
    pub fn embedded_paths() -> Vec<&'static str> {
        generated::EMBEDDED.iter().map(|(path, _)| *path).collect()
    }

    /// Sources from an explicit file list (tests, and the pinned release image later). Checks the
    /// build-context rules (relative paths, unique, `Dockerfile` at the root) and that
    /// `requirements.txt` exists.
    pub fn from_files(mut files: Vec<BuildFile>) -> Result<Self, ImageError> {
        files.sort_by(|a, b| a.path.cmp(&b.path));
        if !files.iter().any(|file| file.path == "requirements.txt") {
            return Err(ImageError::Invalid(
                "requirements.txt is missing from the kill-switch sources".into(),
            ));
        }
        let context =
            BuildContext::new(files).map_err(|err| ImageError::Invalid(err.to_string()))?;
        Ok(Self { context })
    }

    /// The files, sorted by path.
    pub fn files(&self) -> &[BuildFile] {
        self.context.files()
    }

    /// `src-<12 hex>` of these sources ([`source_tag`]).
    pub fn tag(&self) -> String {
        source_tag(self.files())
    }

    /// The Docker build context (`linux/amd64`).
    pub fn context(&self) -> &BuildContext {
        &self.context
    }
}

/// Content-derived tag: `src-` + the first 12 hex digits of
/// `sha256(Σ over files sorted by path: path ‖ 0x00 ‖ len(bytes) as u64 big-endian ‖ bytes)`.
/// The NUL separator and the explicit length make the encoding unambiguous (a path cannot
/// contain NUL, [`BuildContext::new`]).
pub fn source_tag(files: &[BuildFile]) -> String {
    let mut sorted: Vec<&BuildFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut encoded = Vec::new();
    for file in sorted {
        encoded.extend_from_slice(file.path.as_bytes());
        encoded.push(0);
        encoded.extend_from_slice(&(file.bytes.len() as u64).to_be_bytes());
        encoded.extend_from_slice(&file.bytes);
    }
    let digest = sha256_hex(&encoded);
    format!("{SOURCE_TAG_PREFIX}{}", &digest[..TAG_HEX_DIGITS])
}

/// `us-central1` repository `zcd-system` of `project`.
pub fn system_repository(project: &ProjectId) -> RepositoryName {
    RepositoryName {
        project: project.clone(),
        location: KILLSWITCH_REGION.to_owned(),
        repository: SYSTEM_REPOSITORY.to_owned(),
    }
}

/// `us-central1-docker.pkg.dev/<project>/zcd-system/killswitch:<tag>`.
pub fn image_ref(project: &ProjectId, tag: &str) -> DockerImageRef {
    DockerImageRef {
        repository: system_repository(project),
        package: KILLSWITCH_PACKAGE.to_owned(),
        tag: tag.to_owned(),
    }
}

/// Outcome of [`ensure_image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsuredImage {
    pub image: DockerImageRef,
    /// `sha256:...` of the pushed or already present image.
    pub digest: String,
    /// `false` when the tag already existed and nothing was built.
    pub built: bool,
}

impl fmt::Display for EnsuredImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.image, self.digest)
    }
}

/// Digest of the image if its tag already exists in Artifact Registry.
pub async fn existing_digest(
    ar: &dyn ArApi,
    image: &DockerImageRef,
) -> Result<Option<String>, PortError> {
    ar.tag_digest(&image.repository, &image.package, &image.tag)
        .await
}

/// Builds and pushes the kill-switch image unless its content-derived tag already exists.
pub async fn ensure_image(
    ar: &dyn ArApi,
    builder: &dyn ImageBuilder,
    project: &ProjectId,
    sources: &KillswitchSources,
) -> Result<EnsuredImage, PortError> {
    let image = image_ref(project, &sources.tag());
    if let Some(digest) = existing_digest(ar, &image).await? {
        return Ok(EnsuredImage {
            image,
            digest,
            built: false,
        });
    }
    let digest = builder.build_and_push(sources.context(), &image).await?;
    Ok(EnsuredImage {
        image,
        digest,
        built: true,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::ports::{CleanupPolicy, DockerImage, IamPolicy, Repository};
    use crate::test_support::block_on;

    fn file(path: &str, bytes: &str) -> BuildFile {
        BuildFile {
            path: path.into(),
            bytes: bytes.as_bytes().to_vec(),
        }
    }

    fn sources() -> Vec<BuildFile> {
        vec![
            file("zcd_killswitch/main.py", "print('hi')\n"),
            file("Dockerfile", "FROM python:3.12-slim\n"),
            file("requirements.txt", "requests==2.32.5\n"),
        ]
    }

    #[test]
    fn tag_is_deterministic_and_order_independent() {
        let tag = source_tag(&sources());
        assert!(tag.starts_with("src-"));
        assert_eq!(tag.len(), 4 + 12);
        assert!(tag[4..].bytes().all(|b| b.is_ascii_hexdigit()));
        let mut reversed = sources();
        reversed.reverse();
        assert_eq!(source_tag(&reversed), tag);
        assert_eq!(
            KillswitchSources::from_files(reversed)
                .expect("valid")
                .tag(),
            tag
        );
    }

    #[test]
    fn tag_changes_when_any_file_changes() {
        let base = source_tag(&sources());
        let mut changed_content = sources();
        changed_content[0].bytes.push(b'#');
        assert_ne!(source_tag(&changed_content), base);
        let mut renamed = sources();
        renamed[0].path = "zcd_killswitch/app.py".into();
        assert_ne!(source_tag(&renamed), base);
        let mut added = sources();
        added.push(file("zcd_killswitch/extra.py", ""));
        assert_ne!(source_tag(&added), base);
        // Moving a byte from the path into the content must not collide.
        let a = [file("ab", "c")];
        let b = [file("a", "bc")];
        assert_ne!(source_tag(&a), source_tag(&b));
    }

    #[test]
    fn sources_need_a_dockerfile_and_requirements() {
        let without_requirements: Vec<BuildFile> = sources()
            .into_iter()
            .filter(|f| f.path != "requirements.txt")
            .collect();
        assert!(matches!(
            KillswitchSources::from_files(without_requirements),
            Err(ImageError::Invalid(_))
        ));
        let without_dockerfile: Vec<BuildFile> = sources()
            .into_iter()
            .filter(|f| f.path != "Dockerfile")
            .collect();
        assert!(KillswitchSources::from_files(without_dockerfile).is_err());
    }

    #[test]
    fn embedded_sources_never_include_tests_or_schema() {
        let paths = KillswitchSources::embedded_paths();
        assert!(paths.iter().any(|p| p.starts_with("zcd_killswitch/")));
        // The Firestore probe job runs the same image.
        assert!(paths.contains(&"zcd_killswitch/probe.py"));
        for path in &paths {
            assert!(
                *path == "Dockerfile"
                    || *path == "requirements.txt"
                    || (path.starts_with("zcd_killswitch/")
                        && path.ends_with(".py")
                        && !path[15..].contains('/')),
                "{path} must not be embedded"
            );
        }
        match KillswitchSources::embedded() {
            Ok(embedded) => assert_eq!(embedded.files().len(), paths.len()),
            Err(ImageError::Incomplete { missing }) => {
                assert!(!missing.is_empty());
                let message = ImageError::Incomplete { missing }.to_string();
                assert!(message.contains("killswitch/"), "{message}");
            }
            Err(other) => panic!("unexpected {other}"),
        }
    }

    #[test]
    fn image_refs_live_in_zcd_system() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        assert_eq!(
            image_ref(&project, "src-0123456789ab").to_string(),
            "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch:src-0123456789ab"
        );
    }

    /// Minimal registry + builder pair: the builder "pushes" into the registry.
    #[derive(Default)]
    struct Registry {
        tags: Mutex<Vec<(String, String)>>,
        builds: Mutex<u32>,
    }

    #[async_trait]
    impl ArApi for Registry {
        async fn get_repository(
            &self,
            _: &RepositoryName,
        ) -> Result<Option<Repository>, PortError> {
            Ok(None)
        }
        async fn create_repository(
            &self,
            _: &RepositoryName,
            _: &CleanupPolicy,
        ) -> Result<Repository, PortError> {
            unreachable!()
        }
        async fn set_cleanup_policy(
            &self,
            _: &RepositoryName,
            _: &CleanupPolicy,
        ) -> Result<Repository, PortError> {
            unreachable!()
        }
        async fn list_images(&self, _: &RepositoryName) -> Result<Vec<DockerImage>, PortError> {
            Ok(Vec::new())
        }
        async fn tag_digest(
            &self,
            _: &RepositoryName,
            _: &str,
            tag: &str,
        ) -> Result<Option<String>, PortError> {
            Ok(self
                .tags
                .lock()
                .expect("lock")
                .iter()
                .find(|(t, _)| t == tag)
                .map(|(_, d)| d.clone()))
        }
        async fn delete_image(
            &self,
            _: &RepositoryName,
            _: &str,
            _: &str,
        ) -> Result<(), PortError> {
            unreachable!()
        }
        async fn delete_package(&self, _: &RepositoryName, _: &str) -> Result<(), PortError> {
            unreachable!()
        }
        async fn list_repositories(
            &self,
            _: &ProjectId,
            _: &str,
        ) -> Result<Vec<Repository>, PortError> {
            unreachable!()
        }
        async fn get_repository_policy(&self, _: &RepositoryName) -> Result<IamPolicy, PortError> {
            unreachable!()
        }
        async fn set_repository_policy(
            &self,
            _: &RepositoryName,
            _: &IamPolicy,
        ) -> Result<IamPolicy, PortError> {
            unreachable!()
        }
    }

    #[async_trait]
    impl ImageBuilder for Registry {
        async fn build_and_push(
            &self,
            context: &BuildContext,
            image: &DockerImageRef,
        ) -> Result<String, PortError> {
            *self.builds.lock().expect("lock") += 1;
            let digest = format!("sha256:{}", sha256_hex(&context.files()[0].bytes));
            self.tags
                .lock()
                .expect("lock")
                .push((image.tag.clone(), digest.clone()));
            Ok(digest)
        }
    }

    #[test]
    fn second_ensure_reuses_the_tag_without_building() {
        let registry = Registry::default();
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let sources = KillswitchSources::from_files(sources()).expect("valid");
        let first =
            block_on(ensure_image(&registry, &registry, &project, &sources)).expect("first");
        let second =
            block_on(ensure_image(&registry, &registry, &project, &sources)).expect("second");
        assert!(first.built);
        assert!(!second.built);
        assert_eq!(first.image, second.image);
        assert_eq!(first.digest, second.digest);
        assert_eq!(*registry.builds.lock().expect("lock"), 1);
    }
}
