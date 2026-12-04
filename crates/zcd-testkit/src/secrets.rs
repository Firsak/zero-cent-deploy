//! In-memory [`SecretsApi`] (Secret Manager).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    Annotations, IamBinding, IamPolicy, Labels, PortError, Principal, ProjectId, Secret,
    SecretName, SecretValue, SecretVersion, SecretVersionName, SecretVersionState, SecretsApi,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeSecrets`]. Values are kept as [`SecretValue`], whose `Debug` is redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsCall {
    GetSecret(SecretName),
    CreateSecret {
        name: SecretName,
        labels: Labels,
    },
    AddVersion {
        name: SecretName,
        value: SecretValue,
    },
    ListVersions(SecretName),
    AccessVersion(SecretVersionName),
    DestroyVersion(SecretVersionName),
    DeleteSecret(SecretName),
    GrantAccessor {
        name: SecretName,
        member: Principal,
    },
    ListSecrets(ProjectId),
    GetSecretPolicy(SecretName),
    SetSecretPolicy {
        name: SecretName,
        policy: IamPolicy,
    },
    MergeAnnotations {
        name: SecretName,
        annotations: Annotations,
    },
    SetAnnotations {
        name: SecretName,
        annotations: Annotations,
    },
}

/// Role [`SecretsApi::grant_accessor`] grants.
const ACCESSOR_ROLE: &str = "roles/secretmanager.secretAccessor";

struct Entry {
    labels: Labels,
    annotations: Annotations,
    versions: Vec<(SecretVersion, SecretValue)>,
    accessors: BTreeSet<Principal>,
    /// Bindings granted outside zcd (seeded by tests) or written with `set_secret_policy`,
    /// reported next to the accessors.
    other_bindings: Vec<IamBinding>,
    /// Bumped by every policy write: the etag of the next read.
    policy_writes: u32,
}

impl Entry {
    fn secret(&self, name: &SecretName) -> Secret {
        Secret {
            name: name.clone(),
            labels: self.labels.clone(),
            annotations: self.annotations.clone(),
        }
    }

    fn policy(&self) -> IamPolicy {
        let mut bindings = self.other_bindings.clone();
        if !self.accessors.is_empty() {
            bindings.push(IamBinding {
                role: ACCESSOR_ROLE.to_owned(),
                members: self.accessors.iter().cloned().collect(),
                condition: None,
            });
        }
        IamPolicy {
            version: 1,
            etag: Some(format!("secret-etag-{}", self.policy_writes)),
            bindings,
        }
    }
}

/// A one-shot hook that runs before a call, with the fake (no lock held).
type Hook = Box<dyn FnOnce(&FakeSecrets) + Send>;

/// In-memory Secret Manager. Versions are numbered `1`, `2`, ...
#[derive(Default)]
pub struct FakeSecrets {
    secrets: Mutex<BTreeMap<SecretName, Entry>>,
    recorder: Recorder<SecretsCall>,
    before_destroy: Mutex<Option<Hook>>,
    before_add_version: Mutex<Option<Hook>>,
}

recording_api!(FakeSecrets, SecretsCall);

fn secret_not_found(name: &SecretName) -> PortError {
    PortError::NotFound {
        resource: format!("projects/{}/secrets/{}", name.project, name.secret),
    }
}

impl FakeSecrets {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `hook` once, right before the next `destroy_version` (a concurrent deploy, say).
    pub fn before_next_destroy(&self, hook: impl FnOnce(&FakeSecrets) + Send + 'static) {
        *lock(&self.before_destroy) = Some(Box::new(hook));
    }

    /// Runs `hook` once, right before the next `add_version` (a concurrent `set`, say).
    pub fn before_next_add_version(&self, hook: impl FnOnce(&FakeSecrets) + Send + 'static) {
        *lock(&self.before_add_version) = Some(Box::new(hook));
    }

    /// Adds an enabled version holding `value` to an existing secret (no call recorded).
    pub fn push_version(&self, name: &SecretName, value: SecretValue) {
        if let Some(entry) = lock(&self.secrets).get_mut(name) {
            let version = SecretVersionName {
                secret: name.clone(),
                version: (entry.versions.len() + 1).to_string(),
            };
            entry.versions.push((
                SecretVersion {
                    name: version,
                    state: SecretVersionState::Enabled,
                    create_time: Some(crate::clock::tick()),
                },
                value,
            ));
        }
    }

    /// Sets one annotation of an existing secret (no call recorded).
    pub fn annotate(&self, name: &SecretName, key: &str, value: &str) {
        if let Some(entry) = lock(&self.secrets).get_mut(name) {
            entry.annotations.insert(key.to_owned(), value.to_owned());
        }
    }

    /// Sets the state of a version, as the console's disable or enable does (no call recorded).
    pub fn set_state(&self, version: &SecretVersionName, state: SecretVersionState) {
        if let Some(entry) = lock(&self.secrets).get_mut(&version.secret)
            && let Some((meta, _)) = entry
                .versions
                .iter_mut()
                .find(|(meta, _)| meta.name == *version)
        {
            meta.state = state;
        }
    }

    /// Payload of a version: lets a test check what zcd wrote (no call recorded).
    pub fn payload(&self, version: &SecretVersionName) -> Option<SecretValue> {
        lock(&self.secrets).get(&version.secret).and_then(|entry| {
            entry
                .versions
                .iter()
                .find(|(meta, _)| {
                    meta.name == *version && meta.state != SecretVersionState::Destroyed
                })
                .map(|(_, value)| value.clone())
        })
    }

    /// Principals holding `secretAccessor` on the secret.
    pub fn accessors(&self, name: &SecretName) -> Vec<Principal> {
        lock(&self.secrets)
            .get(name)
            .map(|entry| entry.accessors.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Seeds a binding granted outside zcd on an existing secret, e.g. `allUsers` as
    /// `secretAccessor` (no call recorded).
    pub fn add_foreign_binding(&self, name: &SecretName, binding: IamBinding) {
        if let Some(entry) = lock(&self.secrets).get_mut(name) {
            entry.other_bindings.push(binding);
        }
    }

    /// The secret's current IAM policy (no call recorded).
    pub fn policy(&self, name: &SecretName) -> Option<IamPolicy> {
        lock(&self.secrets).get(name).map(Entry::policy)
    }

    /// The secret's current annotations (no call recorded).
    pub fn annotations(&self, name: &SecretName) -> Option<Annotations> {
        lock(&self.secrets)
            .get(name)
            .map(|entry| entry.annotations.clone())
    }

    /// Seeds a secret with labels, annotations and one enabled version holding `value` (no
    /// call recorded).
    pub fn insert_secret(
        &self,
        name: &SecretName,
        labels: Labels,
        annotations: Annotations,
        value: Option<SecretValue>,
    ) {
        let versions = value
            .into_iter()
            .map(|value| {
                (
                    SecretVersion {
                        name: SecretVersionName {
                            secret: name.clone(),
                            version: "1".to_owned(),
                        },
                        state: SecretVersionState::Enabled,
                        create_time: Some(crate::clock::tick()),
                    },
                    value,
                )
            })
            .collect();
        lock(&self.secrets).insert(
            name.clone(),
            Entry {
                labels,
                annotations,
                versions,
                accessors: BTreeSet::new(),
                other_bindings: Vec::new(),
                policy_writes: 0,
            },
        );
    }

    fn with_entry<T>(
        &self,
        name: &SecretName,
        change: impl FnOnce(&mut Entry) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        let mut secrets = lock(&self.secrets);
        let entry = secrets
            .get_mut(name)
            .ok_or_else(|| secret_not_found(name))?;
        change(entry)
    }
}

#[async_trait]
impl SecretsApi for FakeSecrets {
    async fn get_secret(&self, name: &SecretName) -> Result<Option<Secret>, PortError> {
        self.recorder.enter(SecretsCall::GetSecret(name.clone()))?;
        Ok(lock(&self.secrets)
            .get(name)
            .map(|entry| entry.secret(name)))
    }

    async fn create_secret(&self, name: &SecretName, labels: &Labels) -> Result<Secret, PortError> {
        self.recorder.enter(SecretsCall::CreateSecret {
            name: name.clone(),
            labels: labels.clone(),
        })?;
        let mut secrets = lock(&self.secrets);
        if secrets.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: format!("projects/{}/secrets/{}", name.project, name.secret),
            });
        }
        secrets.insert(
            name.clone(),
            Entry {
                labels: labels.clone(),
                annotations: Annotations::new(),
                versions: Vec::new(),
                accessors: BTreeSet::new(),
                other_bindings: Vec::new(),
                policy_writes: 0,
            },
        );
        Ok(Secret {
            name: name.clone(),
            labels: labels.clone(),
            annotations: Annotations::new(),
        })
    }

    async fn add_version(
        &self,
        name: &SecretName,
        value: &SecretValue,
    ) -> Result<SecretVersionName, PortError> {
        self.recorder.enter(SecretsCall::AddVersion {
            name: name.clone(),
            value: value.clone(),
        })?;
        let hook = lock(&self.before_add_version).take();
        if let Some(hook) = hook {
            hook(self);
        }
        self.with_entry(name, |entry| {
            let version = SecretVersionName {
                secret: name.clone(),
                version: (entry.versions.len() + 1).to_string(),
            };
            entry.versions.push((
                SecretVersion {
                    name: version.clone(),
                    state: SecretVersionState::Enabled,
                    create_time: Some(crate::clock::tick()),
                },
                value.clone(),
            ));
            Ok(version)
        })
    }

    async fn list_versions(&self, name: &SecretName) -> Result<Vec<SecretVersion>, PortError> {
        self.recorder
            .enter(SecretsCall::ListVersions(name.clone()))?;
        self.with_entry(name, |entry| {
            Ok(entry
                .versions
                .iter()
                .map(|(meta, _)| meta.clone())
                .collect())
        })
    }

    async fn access_version(&self, version: &SecretVersionName) -> Result<SecretValue, PortError> {
        self.recorder
            .enter(SecretsCall::AccessVersion(version.clone()))?;
        self.with_entry(&version.secret, |entry| {
            let (meta, value) = entry
                .versions
                .iter()
                .find(|(meta, _)| meta.name == *version)
                .ok_or_else(|| PortError::NotFound {
                    resource: format!(
                        "projects/{}/secrets/{}/versions/{}",
                        version.secret.project, version.secret.secret, version.version
                    ),
                })?;
            // Secret Manager answers FAILED_PRECONDITION for a disabled or destroyed version.
            if meta.state != SecretVersionState::Enabled {
                return Err(PortError::FailedPrecondition {
                    message: format!("version {} is {:?}", version.version, meta.state),
                });
            }
            Ok(value.clone())
        })
    }

    async fn destroy_version(&self, version: &SecretVersionName) -> Result<(), PortError> {
        self.recorder
            .enter(SecretsCall::DestroyVersion(version.clone()))?;
        let hook = lock(&self.before_destroy).take();
        if let Some(hook) = hook {
            hook(self);
        }
        self.with_entry(&version.secret, |entry| {
            let (meta, value) = entry
                .versions
                .iter_mut()
                .find(|(meta, _)| meta.name == *version)
                .ok_or_else(|| PortError::NotFound {
                    resource: format!(
                        "projects/{}/secrets/{}/versions/{}",
                        version.secret.project, version.secret.secret, version.version
                    ),
                })?;
            meta.state = SecretVersionState::Destroyed;
            *value = SecretValue::new(Vec::new());
            Ok(())
        })
    }

    async fn delete_secret(&self, name: &SecretName) -> Result<(), PortError> {
        self.recorder
            .enter(SecretsCall::DeleteSecret(name.clone()))?;
        lock(&self.secrets)
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| secret_not_found(name))
    }

    async fn grant_accessor(&self, name: &SecretName, member: &Principal) -> Result<(), PortError> {
        self.recorder.enter(SecretsCall::GrantAccessor {
            name: name.clone(),
            member: member.clone(),
        })?;
        self.with_entry(name, |entry| {
            entry.accessors.insert(member.clone());
            Ok(())
        })
    }

    async fn list_secrets(&self, project: &ProjectId) -> Result<Vec<Secret>, PortError> {
        self.recorder
            .enter(SecretsCall::ListSecrets(project.clone()))?;
        Ok(lock(&self.secrets)
            .iter()
            .filter(|(name, _)| &name.project == project)
            .map(|(name, entry)| entry.secret(name))
            .collect())
    }

    async fn get_secret_policy(&self, name: &SecretName) -> Result<IamPolicy, PortError> {
        self.recorder
            .enter(SecretsCall::GetSecretPolicy(name.clone()))?;
        self.with_entry(name, |entry| Ok(entry.policy()))
    }

    async fn set_secret_policy(
        &self,
        name: &SecretName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.recorder.enter(SecretsCall::SetSecretPolicy {
            name: name.clone(),
            policy: policy.clone(),
        })?;
        self.with_entry(name, |entry| {
            if policy.etag != entry.policy().etag {
                return Err(PortError::Conflict {
                    resource: format!("IAM policy of secret {}", name.secret),
                });
            }
            // The unconditional accessor binding is kept as the accessor set, the rest as is.
            entry.accessors = policy
                .bindings
                .iter()
                .filter(|binding| binding.role == ACCESSOR_ROLE && binding.is_unconditional())
                .flat_map(|binding| binding.members.iter().cloned())
                .collect();
            entry.other_bindings = policy
                .bindings
                .iter()
                .filter(|binding| !(binding.role == ACCESSOR_ROLE && binding.is_unconditional()))
                .cloned()
                .collect();
            entry.policy_writes += 1;
            Ok(entry.policy())
        })
    }

    async fn set_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError> {
        self.recorder.enter(SecretsCall::SetAnnotations {
            name: name.clone(),
            annotations: annotations.clone(),
        })?;
        self.with_entry(name, |entry| {
            entry.annotations = annotations.clone();
            Ok(entry.secret(name))
        })
    }

    async fn merge_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError> {
        self.recorder.enter(SecretsCall::MergeAnnotations {
            name: name.clone(),
            annotations: annotations.clone(),
        })?;
        self.with_entry(name, |entry| {
            entry.annotations.extend(annotations.clone());
            Ok(entry.secret(name))
        })
    }
}

/// [`zcd_core::preview::PasswordSource`] with known passwords: `fixed-password-1`,
/// `fixed-password-2`, ... (salt `saltsalt`), so tests can log in with the password a deploy
/// reports and check that it was drawn exactly once per rotation.
#[derive(Default)]
pub struct FakePasswords {
    drawn: Mutex<u32>,
}

impl FakePasswords {
    /// A source that has drawn nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many passwords were drawn.
    pub fn drawn(&self) -> u32 {
        *lock(&self.drawn)
    }

    /// The `n`-th password this source hands out (1-based).
    pub fn password(n: u32) -> String {
        format!("fixed-password-{n}")
    }
}

impl zcd_core::preview::PasswordSource for FakePasswords {
    fn fresh(&self) -> Result<(SecretValue, String), PortError> {
        let mut drawn = lock(&self.drawn);
        *drawn += 1;
        Ok((
            SecretValue::new(Self::password(*drawn)),
            "saltsalt".to_owned(),
        ))
    }
}
