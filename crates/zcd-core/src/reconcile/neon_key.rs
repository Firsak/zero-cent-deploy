//! The Neon API key in Secret Manager, the opt-in of `zcd neon login --store secret-manager`.
//!
//! By default `zcd neon login` keeps the key in a local file (the CLI). With `--store
//! secret-manager` it goes to the secret [`NEON_KEY_SECRET`] of a zcd project instead, so that
//! another machine of the same person finds it:
//! * [`store_neon_key`] writes it: a direct command the user runs in their own terminal, like
//!   `zcd ci --set-github-token`, never a plan; the key is never in a plan, a log or the output;
//! * only in a zcd project (label `zcd-host`), checked before anything else
//!   ([`check_key_project`]);
//! * one enabled version: the new one is added first, then every older one (a lower version
//!   number) is destroyed; a version added meanwhile by another login stays;
//! * the secret has **no IAM binding** of its own: only principals with Secret Manager access on
//!   the whole project can read it (its owners, and anyone granted a Secret Manager role on the
//!   project). A secret of that name with any binding is refused, and the audit rule
//!   `neon-key-secret` reports such a binding; it does not check the project's roles;
//! * it carries the label `zcd-purpose=neon-api-key` and no `zcd-project` label, so `zcd down` of
//!   an app never deletes it; a secret of that name without the label is not zcd's and is never
//!   written into.
//!
//! Every command that talks to Neon takes the key from `NEON_API_KEY`, then from the local file,
//! and only then from Secret Manager: of its own project first, then of every other zcd project
//! ([`neon_key_candidates`], [`find_neon_key`]); its own project even when the search for the
//! others fails.
//!
//! Each version counts against the 6 free active Secret Manager versions of the billing account,
//! which app secrets need too; `zcd neon login --store secret-manager` prints how many are used
//! before it writes ([`crate::audit::secret_versions_in_zcd_projects`]). While the kill switch has
//! unlinked billing, Secret Manager may not answer: the local file keeps working then.

use futures_util::future::join_all;

use crate::ports::{
    Labels, PortError, ProjectId, ProjectState, ProjectsApi, SecretName, SecretValue,
    SecretVersionName, SecretVersionState, SecretsApi,
};
use crate::reconcile::init::{LABEL_HOST, LABEL_PURPOSE};

/// The secret that holds the Neon API key.
pub const NEON_KEY_SECRET: &str = "zcd-neon-api-key";
/// `zcd-purpose` of that secret.
pub const PURPOSE_NEON_KEY: &str = "neon-api-key";

/// `projects/<project>/secrets/zcd-neon-api-key`.
pub fn neon_key_secret(project: &ProjectId) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: NEON_KEY_SECRET.to_owned(),
    }
}

/// The labels of the secret.
pub fn neon_key_labels() -> Labels {
    [(LABEL_PURPOSE.to_owned(), PURPOSE_NEON_KEY.to_owned())].into()
}

/// What [`store_neon_key`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeonKeyStored {
    pub secret: SecretName,
    /// The new version.
    pub version: SecretVersionName,
    /// The secret did not exist before.
    pub created: bool,
    /// Older versions destroyed now.
    pub destroyed: usize,
}

/// Why the key was not stored or read. Messages never contain the key.
#[derive(Debug, thiserror::Error)]
pub enum NeonKeyError {
    #[error("{0}")]
    Refused(String),
    #[error("Secret Manager: {0}")]
    Port(#[from] PortError),
    /// The key is stored, but older versions stay active.
    #[error(
        "stored the key as version {} of the secret {} in {}, but could not destroy the older \
         versions: {source}. zcd uses the newest version; the older ones still count against \
         the free active versions. Run the command again, or destroy them with `gcloud secrets \
         versions destroy <version> --secret {} --project {}`",
        version.version,
        version.secret.secret,
        version.secret.project,
        version.secret.secret,
        version.secret.project
    )]
    OlderVersionsKept {
        version: SecretVersionName,
        source: PortError,
    },
    /// No project was seen to hold the key, but not every place could be looked at: the project
    /// search (`project` is `None`), or the secret's metadata in `project`.
    #[error("{reason}")]
    NotSearched {
        project: Option<ProjectId>,
        reason: String,
    },
}

fn not_zcds(name: &SecretName) -> NeonKeyError {
    NeonKeyError::Refused(format!(
        "the secret {} in {} exists but is not zcd's Neon API key (it lacks the label \
         {LABEL_PURPOSE}={PURPOSE_NEON_KEY}): zcd neither writes into it nor reads it. Check what \
         it holds and delete it if nothing needs it",
        name.secret, name.project
    ))
}

fn is_zcds(labels: &Labels) -> bool {
    labels.get(LABEL_PURPOSE).map(String::as_str) == Some(PURPOSE_NEON_KEY)
}

/// Refuses a secret whose policy has any binding: the key would be readable beyond the
/// principals with Secret Manager access to the whole project.
async fn check_no_bindings(
    secrets: &dyn SecretsApi,
    name: &SecretName,
) -> Result<(), NeonKeyError> {
    let policy = secrets.get_secret_policy(name).await?;
    let granted: Vec<String> = policy
        .bindings
        .iter()
        .flat_map(|binding| {
            binding
                .members
                .iter()
                .map(move |member| format!("{} ({})", member.0, binding.role))
        })
        .collect();
    if granted.is_empty() {
        return Ok(());
    }
    Err(NeonKeyError::Refused(format!(
        "the secret {} in {} grants access to {}: zcd keeps the Neon API key only in a secret \
         without IAM bindings of its own. Remove them (`gcloud secrets \
         remove-iam-policy-binding {} --member=<member> --role=<role> --project {}`), then run \
         the command again",
        name.secret,
        name.project,
        granted.join(", "),
        name.secret,
        name.project
    )))
}

/// Refuses `project` for the key unless it is an active zcd project (label `zcd-host`): the key
/// belongs next to the apps' secrets, not in any project the account can write.
pub async fn check_key_project(
    projects: &dyn ProjectsApi,
    project: &ProjectId,
) -> Result<(), NeonKeyError> {
    match projects.get_project(project).await? {
        None => Err(NeonKeyError::Refused(format!(
            "project {project} does not exist or you cannot see it: pass the zcd project that \
             `zcd init` made"
        ))),
        Some(found) if !found.labels.contains_key(LABEL_HOST) => {
            Err(NeonKeyError::Refused(format!(
                "project {project} is not a zcd project (it has no label {LABEL_HOST}): zcd keeps \
                 the Neon API key only in a project that `zcd init` made. Pass that project with \
                 --project"
            )))
        }
        Some(found) if found.state != ProjectState::Active => Err(NeonKeyError::Refused(format!(
            "project {project} is not active (it is being deleted): pass an active zcd project"
        ))),
        Some(_) => Ok(()),
    }
}

/// The number of a secret version, `None` for an alias.
fn version_number(version: &SecretVersionName) -> Option<u64> {
    version.version.parse().ok()
}

/// `zcd neon login --store secret-manager`, after Neon accepted `key` and [`check_key_project`]
/// passed: stores it as a new version of [`NEON_KEY_SECRET`] in `project` (created with
/// [`neon_key_labels`] when missing), then destroys every older version (a lower number; a newer
/// one added meanwhile by another login stays). Refuses a secret of that name that is not zcd's
/// or has an IAM binding, before anything is written. A failure after the key was added is
/// [`NeonKeyError::OlderVersionsKept`]: the key is stored.
pub async fn store_neon_key(
    secrets: &dyn SecretsApi,
    project: &ProjectId,
    key: &SecretValue,
) -> Result<NeonKeyStored, NeonKeyError> {
    let name = neon_key_secret(project);
    let created = match secrets.get_secret(&name).await? {
        Some(found) if is_zcds(&found.labels) => false,
        Some(_) => return Err(not_zcds(&name)),
        None => match secrets.create_secret(&name, &neon_key_labels()).await {
            Ok(_) => true,
            // Created at the same moment by someone else: zcd's only if labelled so.
            Err(PortError::AlreadyExists { .. }) => match secrets.get_secret(&name).await? {
                Some(found) if is_zcds(&found.labels) => false,
                _ => return Err(not_zcds(&name)),
            },
            Err(err) => return Err(err.into()),
        },
    };
    check_no_bindings(secrets, &name).await?;
    let version = secrets.add_version(&name, key).await?;
    let destroyed = destroy_older(secrets, &name, &version)
        .await
        .map_err(|source| NeonKeyError::OlderVersionsKept {
            version: version.clone(),
            source,
        })?;
    Ok(NeonKeyStored {
        secret: name,
        version,
        created,
        destroyed,
    })
}

/// Destroys the active versions of `name` numbered lower than `newest`; how many.
async fn destroy_older(
    secrets: &dyn SecretsApi,
    name: &SecretName,
    newest: &SecretVersionName,
) -> Result<usize, PortError> {
    let Some(newest) = version_number(newest) else {
        return Ok(0);
    };
    let mut destroyed = 0;
    for old in secrets.list_versions(name).await? {
        let older = version_number(&old.name).is_some_and(|number| number < newest);
        if older && old.state != SecretVersionState::Destroyed {
            match secrets.destroy_version(&old.name).await {
                Ok(()) => destroyed += 1,
                Err(PortError::NotFound { .. }) => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(destroyed)
}

/// Active versions (enabled or disabled) of [`NEON_KEY_SECRET`] in `project`, which a new key
/// replaces; 0 when there is no such secret.
pub async fn neon_key_versions(
    secrets: &dyn SecretsApi,
    project: &ProjectId,
) -> Result<usize, PortError> {
    match secrets.list_versions(&neon_key_secret(project)).await {
        Ok(versions) => Ok(versions
            .iter()
            .filter(|version| version.state != SecretVersionState::Destroyed)
            .count()),
        Err(PortError::NotFound { .. } | PortError::ServiceDisabled { .. }) => Ok(0),
        Err(err) => Err(err),
    }
}

/// The key in Secret Manager of `project`: the newest enabled version of [`NEON_KEY_SECRET`].
/// `None` when there is no such secret (or Secret Manager is off in the project) or it has no
/// enabled version. A secret of that name without zcd's label is refused.
pub async fn read_neon_key(
    secrets: &dyn SecretsApi,
    project: &ProjectId,
) -> Result<Option<SecretValue>, NeonKeyError> {
    let name = neon_key_secret(project);
    match secrets.get_secret(&name).await {
        Ok(Some(found)) if is_zcds(&found.labels) => {}
        Ok(Some(_)) => return Err(not_zcds(&name)),
        Ok(None) | Err(PortError::ServiceDisabled { .. }) => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    // `latest` names the newest version even when it is destroyed: pick the newest enabled one.
    let newest = secrets
        .list_versions(&name)
        .await?
        .into_iter()
        .filter(|version| version.state == SecretVersionState::Enabled)
        .filter_map(|version| version_number(&version.name).map(|n| (n, version.name)))
        .max_by_key(|(n, _)| *n)
        .map(|(_, name)| name);
    match newest {
        Some(version) => Ok(Some(secrets.access_version(&version).await?)),
        None => Ok(None),
    }
}

/// The projects whose Secret Manager may hold the key ([`neon_key_candidates`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeonKeyCandidates {
    /// In the order to look.
    pub projects: Vec<ProjectId>,
    /// The project search failed: only the command's own project (if any) is in `projects`.
    pub search_failed: Option<PortError>,
}

/// The projects whose Secret Manager may hold the key, in the order to look: `preferred` (the
/// project of the command, if it has one), then every active zcd project (label `zcd-host`) by
/// ID. The key may be kept in any zcd project; a command finds it from any of them. When the
/// search fails, `preferred` is still looked at.
pub async fn neon_key_candidates(
    projects: &dyn ProjectsApi,
    preferred: Option<&ProjectId>,
) -> NeonKeyCandidates {
    let (mut found, search_failed) = match projects.search_by_label(LABEL_HOST, None).await {
        Ok(listed) => (
            listed
                .into_iter()
                .filter(|project| project.state == ProjectState::Active)
                .map(|project| project.id)
                .filter(|id| Some(id) != preferred)
                .collect::<Vec<_>>(),
            None,
        ),
        Err(err) => (Vec::new(), Some(err)),
    };
    found.sort();
    found.dedup();
    NeonKeyCandidates {
        projects: preferred.cloned().into_iter().chain(found).collect(),
        search_failed,
    }
}

/// The key from the first of `candidates` (each project with the Secret Manager adapter to read
/// it with) whose [`NEON_KEY_SECRET`] holds one ([`read_neon_key`]). The secrets' metadata is
/// read at once, a payload only from that one project. `None` when none holds a key;
/// [`NeonKeyError::NotSearched`] with the first failed read (in the order of `candidates`) when
/// none does and a read failed.
pub async fn find_neon_key(
    candidates: &[(ProjectId, &dyn SecretsApi)],
) -> Result<Option<FoundNeonKey>, NeonKeyError> {
    let holders = join_all(candidates.iter().map(|(project, secrets)| async move {
        secrets.get_secret(&neon_key_secret(project)).await
    }))
    .await;
    let mut failed: Option<(ProjectId, PortError)> = None;
    // In the order of `candidates`.
    let mut holding: Vec<&(ProjectId, &dyn SecretsApi)> = Vec::new();
    for (candidate, found) in candidates.iter().zip(holders) {
        match found {
            Ok(Some(secret)) if is_zcds(&secret.labels) => holding.push(candidate),
            Ok(Some(_) | None) | Err(PortError::ServiceDisabled { .. }) => {}
            Err(err) => {
                failed.get_or_insert((candidate.0.clone(), err));
            }
        }
    }
    for (index, (project, secrets)) in holding.iter().enumerate() {
        if let Some(key) = read_neon_key(*secrets, project).await? {
            return Ok(Some(FoundNeonKey {
                project: project.clone(),
                key,
                others: holding[index + 1..]
                    .iter()
                    .map(|(other, _)| other.clone())
                    .collect(),
            }));
        }
    }
    match failed {
        Some((project, err)) => Err(NeonKeyError::NotSearched {
            reason: format!("Secret Manager of {project}: {err}"),
            project: Some(project),
        }),
        None => Ok(None),
    }
}

/// A key [`find_neon_key`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundNeonKey {
    /// The project whose secret holds it.
    pub project: ProjectId,
    pub key: SecretValue,
    /// Later candidates whose secret holds a key too; not read.
    pub others: Vec<ProjectId>,
}
