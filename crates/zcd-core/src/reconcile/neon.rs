//! `zcd neon link`: the database secret of an `api-neon` app.
//!
//! The connection string of a Neon branch carries the password of its database role, so it lives
//! only in Secret Manager: the secret `zcd-<app>-database-url` ([`database_secret_id`]), labelled
//! `zcd-project=<app>` and `zcd-purpose=database-url` ([`database_labels`]), so `zcd down <app>`
//! deletes it with the app's other secrets. `zcd deploy` hands it to the service as the env var
//! `[db].env` (default `DATABASE_URL`), resolved from version `latest` when an instance starts
//! ([`database_env`]), like the preview password.
//!
//! **Its own runtime account** ([`super::app_account`]). The production service of an
//! `api-neon` app runs as `zcd-run-<hash>` ([`app_runtime_account`]), not as the shared
//! `zcd-run`, and only that account may read the secret. In a shared project every other app runs
//! as `zcd-run` and every app's CI may act as `zcd-run`, so a secret readable by `zcd-run` would be
//! readable by all of them.
//! `zcd ci` lets only this app's CI act as the app's account; the kill switch may act as it too,
//! since closing a service means patching it (`zcd init` keeps that binding). Previews exist only
//! for the static recipe, so the shared `zcd-run-preview` never gets the database secret.
//!
//! **Plan/apply without the connection string in the plan.** [`plan_neon_link`] reads the string
//! from Neon, but the plan and its state digest hold only its [`fingerprint`] (SHA-256 over the
//! secret's name and the string). The secret records the fingerprint of the version it holds in
//! the annotation [`ANNOTATION_FINGERPRINT`] (and that version's number in
//! [`ANNOTATION_VERSION`]), so a second run with the same string plans 0 changes. `zcd apply`
//! reads the string from Neon again: when Neon now hands out another one (a reset password), the
//! digest differs and the plan is stale.
//!
//! **Steps**, in order: create the app's runtime account and let the kill switch act as it;
//! create the secret; set the secret's IAM policy to exactly one binding,
//! `roles/secretmanager.secretAccessor` for the app's account (any other member is removed); add
//! the connection string as a new version and record its fingerprint, version, Neon project and
//! branch in the annotations; destroy every other version. Google gives 6 active secret versions
//! per billing account for free, and an old password must not stay readable, so a linked secret
//! keeps exactly one version.
//!
//! **`latest` is the newest version number.** Secret Manager resolves `latest` to the version
//! created last, destroyed or not. The version zcd keeps is therefore always the newest one: when
//! the version holding the connection string is not the newest, the plan stores a new version
//! instead of keeping it (a destroyed newest version would stop new instances from starting).
//!
//! zcd never creates, changes or deletes anything in Neon: it reads the project, its branches and
//! the connection string. The database is outside the budget kill switch's reach (Neon bills on
//! its own), and `zcd down` deletes the secret, never the Neon project or its data.

use std::fmt::Write as _;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::manifest::{DEFAULT_DB_ENV, LABEL_PROJECT, Manifest, Recipe};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, sha256_hex, store_plan, verify_for_apply,
};
use crate::ports::{
    Annotations, EnvValue, EnvVar, IamApi, IamBinding, IamPolicy, Labels, NeonApi, NeonBranch,
    PortError, Principal, ProjectId, ProjectsApi, Secret, SecretName, SecretValue,
    SecretVersionName, SecretVersionState, SecretsApi, ServiceAccountName,
};
use crate::preview::SECRET_VERSION_LATEST;
use crate::reconcile::deploy::isolation_mismatch;
use crate::reconcile::down::check_app;
use crate::reconcile::init::{
    DEFAULT_REGION, HOST_ISOLATED, HOST_SHARED, LABEL_APP, LABEL_HOST, LABEL_PURPOSE, LABEL_REGION,
    ROLE_SA_USER, names_new_account,
};
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;
use crate::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, Pause};

pub use super::app_account::{
    APP_RUNTIME_HASH_CHARS, APP_RUNTIME_PREFIX, app_of_account, app_runtime_account,
    app_runtime_account_id, app_runtime_member, is_app_runtime_account_id, is_apps_account,
    killswitch_member, production_account_id,
};

/// Suffix of the database secret: `zcd-<app>-database-url`.
pub const DATABASE_SECRET_SUFFIX: &str = "-database-url";
/// `zcd-purpose` of a database secret.
pub const PURPOSE_DATABASE: &str = "database-url";
/// Annotation with the [`fingerprint`] of the connection string the secret holds.
pub const ANNOTATION_FINGERPRINT: &str = "zcd-db-fingerprint";
/// Annotation with the number of the version that holds that connection string.
pub const ANNOTATION_VERSION: &str = "zcd-db-version";
/// Annotation with the Neon project ID (`zcd ls` shows which app uses which Neon project).
pub const ANNOTATION_NEON_PROJECT: &str = "zcd-neon-project";
/// Annotation with the Neon branch ID.
pub const ANNOTATION_NEON_BRANCH: &str = "zcd-neon-branch";
/// Longest Neon project or branch ID zcd accepts.
pub const MAX_NEON_ID_CHARS: usize = 64;
/// Domain separation of [`fingerprint`]: the hash of a connection string means nothing elsewhere.
const FINGERPRINT_DOMAIN: &str = "zcd database connection string v1";
/// How often a policy write is retried after a concurrent change (etag).
const IAM_ATTEMPTS: u32 = 3;

/// What only the app's own account may do: the purpose in its description.
fn account_purpose(app: &str) -> String {
    format!(
        "the only account that may read its database secret {}",
        database_secret_id(app)
    )
}

/// `zcd-<app>-database-url`.
pub fn database_secret_id(app: &str) -> String {
    format!("zcd-{app}{DATABASE_SECRET_SUFFIX}")
}

/// The database secret of `app`.
pub fn database_secret(project: &ProjectId, app: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: database_secret_id(app),
    }
}

/// Labels of the database secret of `app`.
pub fn database_labels(app: &str) -> Labels {
    [
        (LABEL_PROJECT.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_DATABASE.to_owned()),
    ]
    .into()
}

/// The app whose database secret `secret` is: named `zcd-<app>-database-url` **and** labelled
/// `zcd-project=<app>`, `zcd-purpose=database-url`. `None` for any other secret.
pub fn database_secret_app(secret: &Secret) -> Option<&str> {
    let app = secret.labels.get(LABEL_PROJECT)?;
    (secret.name.secret == database_secret_id(app)
        && secret.labels.get(LABEL_PURPOSE).map(String::as_str) == Some(PURPOSE_DATABASE))
    .then_some(app.as_str())
}

/// The env var that carries the connection string: `[db].env`, else `DATABASE_URL`.
pub fn database_env_name(manifest: &Manifest) -> &str {
    manifest
        .db
        .as_ref()
        .map_or(DEFAULT_DB_ENV, |db| db.env.as_str())
}

/// The env var of an `api-neon` or `api-postgres-micro` app's revision: [`database_env_name`]
/// from the database secret (`zcd neon link` or `zcd postgres init` stores it), version
/// `latest`, resolved when an instance starts. `None` for every other recipe.
pub fn database_env(manifest: &Manifest, project: &ProjectId) -> Option<EnvVar> {
    matches!(manifest.recipe, Recipe::ApiNeon | Recipe::ApiPostgresMicro).then(|| EnvVar {
        name: database_env_name(manifest).to_owned(),
        value: EnvValue::Secret {
            secret: database_secret(project, &manifest.name),
            version: SECRET_VERSION_LATEST.to_owned(),
        },
    })
}

/// SHA-256 over the secret's full name and the connection string, lowercase hex. The string
/// holds a password Neon generated, so the hash does not reveal it; it only tells whether the
/// secret already holds this exact string.
pub fn fingerprint(secret: &SecretName, uri: &SecretValue) -> String {
    let mut bytes = format!(
        "{FINGERPRINT_DOMAIN}\nprojects/{}/secrets/{}\n",
        secret.project, secret.secret
    )
    .into_bytes();
    bytes.extend_from_slice(uri.expose());
    let hash = sha256_hex(&bytes);
    bytes.fill(0);
    hash
}

/// A version number for ordering; a malformed one sorts first.
fn version_number(version: &str) -> u64 {
    version.parse().unwrap_or(0)
}

/// A Neon project or branch ID: 1–64 letters, digits, `-` or `_` (one URL path segment).
pub fn check_neon_id(what: &str, id: &str) -> Result<(), NeonLinkError> {
    let valid = (1..=MAX_NEON_ID_CHARS).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(NeonLinkError::Invalid(format!(
            "`{id}` is not a Neon {what} ID (1-{MAX_NEON_ID_CHARS} letters, digits, '-' or '_', \
             such as quiet-river-12345678)"
        )))
    }
}

// ---------------------------------------------------------------------------------------------
// Deploy check
// ---------------------------------------------------------------------------------------------

/// Why an `api-neon` deploy cannot use the database secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseSecretProblem {
    /// The secret does not exist.
    Missing,
    /// A secret of that name exists without zcd's labels for the app.
    Foreign,
    /// The secret has no enabled version.
    NoVersion,
    /// The newest version (what `latest` resolves to) is not enabled.
    LatestNotEnabled {
        version: String,
        state: &'static str,
    },
    /// More than one version is enabled.
    SeveralEnabled { count: usize },
    /// The app's runtime account may not read the secret (or no longer exists).
    NoAccess { account: String },
    /// The app's runtime account does not exist.
    NoAccount { account: String },
    /// An account with the app's account ID exists but is not the one zcd made for it.
    ForeignAccount { account: String },
    /// The kill switch may not act as the app's account: it could not close the service.
    KillSwitchCannotAct { account: String },
    /// Secret Manager could not be read.
    Read(PortError),
}

impl DatabaseSecretProblem {
    /// What is wrong with the secret, after its name.
    pub fn text(&self) -> String {
        match self {
            Self::Missing => "does not exist".to_owned(),
            Self::Foreign => format!(
                "exists but is not zcd's (it lacks the labels {LABEL_PROJECT}=<app> and \
                 {LABEL_PURPOSE}={PURPOSE_DATABASE})"
            ),
            Self::NoVersion => "has no enabled version".to_owned(),
            Self::LatestNotEnabled { version, state } => format!(
                "has its newest version {version} {state}: Cloud Run resolves `latest` to the \
                 newest version, so new instances could not start"
            ),
            Self::SeveralEnabled { count } => {
                format!("has {count} enabled versions, and zcd keeps exactly one")
            }
            Self::NoAccess { account } => format!(
                "cannot be read by the app's runtime account {account} (missing, or not on the \
                 secret's policy)"
            ),
            Self::NoAccount { account } => {
                format!("is meant for the app's runtime account {account}, which does not exist")
            }
            Self::ForeignAccount { account } => format!(
                "is meant for the app's runtime account {account}, but that account is not the \
                 one zcd made for the app (its display name differs)"
            ),
            Self::KillSwitchCannotAct { account } => format!(
                "is fine, but the kill switch may not act as the app's runtime account {account}: \
                 at 50 % of the budget it could not close the service (run `zcd neon link` or \
                 `zcd init` to restore that)"
            ),
            Self::Read(err) => format!("cannot be read: {err}"),
        }
    }
}

/// Checks before a person's deploy of `app`: the database secret exists and is zcd's, its
/// newest version (what `latest` resolves to) is its only enabled one, the app's runtime account
/// exists, is zcd's, may read it, and the kill switch may act as it. A revision that cannot read
/// its secret never starts, and a service the kill switch cannot change stays open after a
/// trip, so the deploy refuses before it builds anything.
pub async fn check_database_secret(
    secrets: &dyn SecretsApi,
    iam: &dyn IamApi,
    project: &ProjectId,
    app: &str,
) -> Result<(), DatabaseSecretProblem> {
    let name = database_secret(project, app);
    let found = secrets
        .get_secret(&name)
        .await
        .map_err(DatabaseSecretProblem::Read)?
        .ok_or(DatabaseSecretProblem::Missing)?;
    if database_secret_app(&found) != Some(app) {
        return Err(DatabaseSecretProblem::Foreign);
    }
    let versions = secrets
        .list_versions(&name)
        .await
        .map_err(DatabaseSecretProblem::Read)?;
    let enabled = versions
        .iter()
        .filter(|version| version.state == SecretVersionState::Enabled)
        .count();
    match versions
        .iter()
        .max_by_key(|version| version_number(&version.name.version))
    {
        None => return Err(DatabaseSecretProblem::NoVersion),
        Some(latest) if latest.state != SecretVersionState::Enabled => {
            return Err(if enabled == 0 {
                DatabaseSecretProblem::NoVersion
            } else {
                DatabaseSecretProblem::LatestNotEnabled {
                    version: latest.name.version.clone(),
                    state: state_text(latest.state),
                }
            });
        }
        Some(_) => {}
    }
    if enabled > 1 {
        return Err(DatabaseSecretProblem::SeveralEnabled { count: enabled });
    }
    let policy = secrets
        .get_secret_policy(&name)
        .await
        .map_err(DatabaseSecretProblem::Read)?;
    let account = app_runtime_account(project, app);
    let email = account.email();
    match iam
        .get_service_account(&account)
        .await
        .map_err(DatabaseSecretProblem::Read)?
    {
        None => return Err(DatabaseSecretProblem::NoAccount { account: email }),
        Some(found) if !is_apps_account(&found, app) => {
            return Err(DatabaseSecretProblem::ForeignAccount { account: email });
        }
        Some(_) => {}
    }
    if !policy.has_member(ROLE_SECRET_ACCESSOR, &account.member()) {
        return Err(DatabaseSecretProblem::NoAccess { account: email });
    }
    if !iam
        .get_service_account_policy(&account)
        .await
        .map_err(DatabaseSecretProblem::Read)?
        .has_member(ROLE_SA_USER, &killswitch_member(project))
    {
        return Err(DatabaseSecretProblem::KillSwitchCannotAct { account: email });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Inputs, plan and results
// ---------------------------------------------------------------------------------------------

/// The ports `zcd neon link` uses.
#[derive(Clone, Copy)]
pub struct NeonLinkPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub secrets: &'a dyn SecretsApi,
    /// The app's runtime account and who may act as it.
    pub iam: &'a dyn IamApi,
    /// Read only: projects, branches, the connection string.
    pub neon: &'a dyn NeonApi,
    /// Waits while a just-created account propagates.
    pub pause: &'a dyn Pause,
}

/// What `zcd neon link` was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeonLinkRequest {
    /// The zcd project (`--project`, else `project` in zcd.toml).
    pub project: ProjectId,
    pub manifest: Manifest,
    /// The Neon project ID.
    pub neon_project: String,
    /// `--branch`: a branch ID or name; `None` for the project's default branch.
    pub branch: Option<String>,
}

/// One change of a link plan, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "kebab-case")]
pub enum NeonChange {
    /// Creates the app's runtime account [`app_runtime_account`].
    CreateAccount,
    /// Lets the kill switch act as that account (`iam.serviceAccountUser`).
    AllowKillSwitch,
    /// Creates the secret with the app's labels.
    CreateSecret,
    /// Sets the secret's policy to one unconditional `secretAccessor` binding for the app's
    /// account; `remove` lists the members it drops (`member (role)`).
    RestrictAccess { remove: Vec<String> },
    /// Adds the connection string as a new version and records it in the annotations.
    StoreUri,
    /// The secret already holds this connection string; only the Neon project or branch
    /// annotations change.
    SetAnnotations,
    /// Destroys these versions (numbers), keeping the one with the connection string.
    DestroyVersions { versions: Vec<String> },
}

/// Body of a link plan (`PlanBody::NeonLink`). Holds the fingerprint of the connection string,
/// never the string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeonLinkSpec {
    pub project: ProjectId,
    pub app: String,
    /// `isolated` in zcd.toml: the project must be the shared host, or the app's own project.
    pub isolated: bool,
    /// `zcd-<app>-database-url`.
    pub secret: String,
    pub neon_project: String,
    pub neon_project_name: String,
    /// Neon region, e.g. `aws-us-east-2`.
    pub neon_region: String,
    pub branch_id: String,
    pub branch_name: String,
    /// [`fingerprint`] of the connection string the plan stores.
    pub fingerprint: String,
    pub changes: Vec<NeonChange>,
}

impl NeonLinkSpec {
    /// One line per change, for plans and errors.
    pub fn describe(&self, change: &NeonChange) -> String {
        let secret = &self.secret;
        let account = app_runtime_account(&self.project, &self.app).email();
        match change {
            NeonChange::CreateAccount => format!(
                "create the service account {account} (\"zcd runtime of {}\"): the app's own \
                 runtime account, so no other app and no other app's CI can read its database",
                self.app
            ),
            NeonChange::AllowKillSwitch => format!(
                "let the kill switch {} act as {account} ({ROLE_SA_USER}): it closes the service \
                 by changing its ingress",
                killswitch_member(&self.project)
                    .0
                    .trim_start_matches("serviceAccount:")
            ),
            NeonChange::RestrictAccess { remove } => {
                let mut text = format!(
                    "set the IAM policy of {secret} to one binding: {ROLE_SECRET_ACCESSOR} for \
                     {account} only"
                );
                if !remove.is_empty() {
                    let _ = write!(text, " (removes {})", remove.join(", "));
                }
                text
            }
            NeonChange::CreateSecret => format!(
                "create secret {secret} in {} (labels {LABEL_PROJECT}={}, \
                 {LABEL_PURPOSE}={PURPOSE_DATABASE})",
                self.project, self.app
            ),
            NeonChange::StoreUri => format!(
                "store the connection string of Neon project {} ({}), branch {} ({}) as a new \
                 version of {secret}; it is never printed, the plan holds only its fingerprint \
                 {}",
                self.neon_project_name,
                self.neon_project,
                self.branch_name,
                self.branch_id,
                short_fingerprint(&self.fingerprint)
            ),
            NeonChange::SetAnnotations => format!(
                "record Neon project {} and branch {} on {secret} (it already holds this \
                 connection string)",
                self.neon_project, self.branch_id
            ),
            NeonChange::DestroyVersions { versions } => format!(
                "destroy version(s) {} of {secret}, so it keeps one version: an old connection \
                 string must not stay readable, and 6 active secret versions per billing account \
                 are free",
                versions.join(", ")
            ),
        }
    }
}

/// The first 12 hex characters of a fingerprint, for texts.
pub fn short_fingerprint(fingerprint: &str) -> &str {
    fingerprint.get(..12).unwrap_or(fingerprint)
}

/// Result of [`plan_neon_link`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeonLinkPlan {
    /// The secret already holds this connection string as its newest and only version, readable
    /// by the app's runtime account only: no plan.
    UpToDate {
        spec: NeonLinkSpec,
        notes: Vec<String>,
    },
    /// A stored plan for `zcd apply`.
    Planned {
        spec: NeonLinkSpec,
        /// Printed with the plan, not part of its id.
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// What a successful [`apply_neon_link`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeonLinkApplied {
    pub project: ProjectId,
    pub app: String,
    pub secret: String,
    /// The version that now holds the connection string, when this apply added it.
    pub version: Option<String>,
    /// Executed steps, in order.
    pub done: Vec<String>,
    /// Why the used plan file could not be deleted, when it could not (the apply itself ran).
    pub plan_left: Option<String>,
}

/// Why `zcd neon link` refused or failed. No message contains the connection string or the key.
#[derive(Debug, thiserror::Error)]
pub enum NeonLinkError {
    #[error(
        "zcd neon link stores the connection string of a Neon database for the api-neon recipe, \
         but zcd.toml says recipe = \"{recipe}\". Set recipe = \"api-neon\" (with [db] kind = \
         \"neon\") if this app keeps its data in Neon"
    )]
    NotApiNeon { recipe: Recipe },
    #[error("{0}")]
    Invalid(String),
    #[error("project {project} does not exist or you cannot see it")]
    ProjectMissing { project: ProjectId },
    #[error(
        "service account {account} exists but is not the one zcd made for {app} (display name \
         \"{found}\", not \"zcd runtime of {app}\"): zcd does not use it. Check what runs as it \
         and delete it if nothing needs it, then run `zcd neon link` again"
    )]
    ForeignAccount {
        account: String,
        app: String,
        found: String,
    },
    #[error("{app} does not belong in project {project}: {detail}")]
    WrongProject {
        project: ProjectId,
        app: String,
        detail: String,
    },
    #[error(
        "project {project} is not a zcd project (no {LABEL_HOST}={HOST_SHARED}|{HOST_ISOLATED} \
         label): run `zcd init` first"
    )]
    NotZcdProject { project: ProjectId },
    #[error(
        "Neon rejected the API key (wrong, expired or revoked): run `zcd neon login` with a new \
         key, or fix NEON_API_KEY"
    )]
    KeyRejected,
    #[error(
        "the Neon API key sees no project {id}: `zcd ls` lists the Neon projects it sees (the \
         ID is in the Neon console under the project's settings)"
    )]
    NeonProjectMissing { id: String },
    #[error("Neon project {project} has no branch {branch} (its branches: {known})")]
    BranchMissing {
        project: String,
        branch: String,
        known: String,
    },
    #[error("Neon project {project} reports no default branch: pass --branch <branch-id>")]
    NoDefaultBranch { project: String },
    #[error(
        "the secret {secret} in {project} exists but is not zcd's database secret of {app} (it \
         lacks the labels {LABEL_PROJECT}={app} and {LABEL_PURPOSE}={PURPOSE_DATABASE}): zcd \
         does not write into it. Check what it holds and delete it if nothing needs it, then \
         run `zcd neon link` again"
    )]
    ForeignSecret {
        secret: String,
        project: ProjectId,
        app: String,
    },
    #[error("cannot read {what}: {source}")]
    Read { what: String, source: PortError },
    #[error(
        "plan {id} no longer matches what `zcd neon link` plans for the live state (edited plan \
         file, or a change the digest does not cover); run the command again"
    )]
    PlanMismatch { id: PlanId },
    #[error("step `{step}` failed: {source}{}", done_text(.done))]
    StepFailed {
        step: String,
        done: Vec<String>,
        source: PortError,
    },
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

fn done_text(done: &[String]) -> String {
    if done.is_empty() {
        "\nnothing was changed before it".to_owned()
    } else {
        let mut out = "\ndone before it:".to_owned();
        for line in done {
            let _ = write!(out, "\n  - {line}");
        }
        out
    }
}

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> NeonLinkError {
    let what = what.into();
    move |source| NeonLinkError::Read { what, source }
}

/// A Neon read: a rejected key gets the hint to log in again.
fn neon_read(what: impl Into<String>) -> impl FnOnce(PortError) -> NeonLinkError {
    let what = what.into();
    move |source| match source {
        PortError::Unauthenticated { .. } => NeonLinkError::KeyRejected,
        source => NeonLinkError::Read { what, source },
    }
}

// ---------------------------------------------------------------------------------------------
// Observation and decision
// ---------------------------------------------------------------------------------------------

/// The secret as `zcd neon link` sees it.
struct SecretObs {
    annotations: Annotations,
    /// Versions not destroyed: number and state, oldest first.
    versions: Vec<(String, SecretVersionState)>,
    /// The highest version number, destroyed versions included: what `latest` resolves to.
    latest: Option<String>,
    /// The app's account holds the unconditional `secretAccessor` binding.
    accessor: bool,
    /// Every other member of the policy, as `member (role)`, sorted.
    others: Vec<String>,
}

/// The app's runtime account.
#[derive(Serialize)]
struct AccountObs {
    exists: bool,
    /// The kill switch may act as it.
    killswitch: bool,
}

/// Everything a link plan depends on. The connection string itself never enters the digest.
struct Observed {
    /// `zcd-region` of the project.
    project_region: Option<String>,
    neon_name: String,
    neon_region: String,
    branch: NeonBranch,
    uri: SecretValue,
    fingerprint: String,
    account: AccountObs,
    secret: Option<SecretObs>,
}

#[derive(Serialize)]
struct Digest<'a> {
    neon_project: &'a str,
    neon_name: &'a str,
    neon_region: &'a str,
    branch: (&'a str, &'a str),
    fingerprint: &'a str,
    account: &'a AccountObs,
    secret: Option<DigestSecret<'a>>,
}

#[derive(Serialize)]
struct DigestSecret<'a> {
    annotations: &'a Annotations,
    versions: Vec<(&'a str, &'static str)>,
    latest: Option<&'a str>,
    accessor: bool,
    others: &'a [String],
}

fn state_text(state: SecretVersionState) -> &'static str {
    match state {
        SecretVersionState::Enabled => "enabled",
        SecretVersionState::Disabled => "disabled",
        SecretVersionState::Destroyed => "destroyed",
    }
}

impl Observed {
    fn snapshot(&self, neon_project: &str) -> Result<StateSnapshot, StateError> {
        StateSnapshot::of(&Digest {
            neon_project,
            neon_name: &self.neon_name,
            neon_region: &self.neon_region,
            branch: (&self.branch.id, &self.branch.name),
            fingerprint: &self.fingerprint,
            account: &self.account,
            secret: self.secret.as_ref().map(|secret| DigestSecret {
                annotations: &secret.annotations,
                versions: secret
                    .versions
                    .iter()
                    .map(|(number, state)| (number.as_str(), state_text(*state)))
                    .collect(),
                latest: secret.latest.as_deref(),
                accessor: secret.accessor,
                others: &secret.others,
            }),
        })
    }
}

/// Picks the branch: `wanted` by ID, else by name; without it the default branch.
fn pick_branch(
    neon_project: &str,
    branches: Vec<NeonBranch>,
    wanted: Option<&str>,
) -> Result<NeonBranch, NeonLinkError> {
    let Some(wanted) = wanted else {
        return branches
            .into_iter()
            .find(|branch| branch.is_default)
            .ok_or_else(|| NeonLinkError::NoDefaultBranch {
                project: neon_project.to_owned(),
            });
    };
    if let Some(index) = branches.iter().position(|branch| branch.id == wanted) {
        return Ok(branches[index].clone());
    }
    let by_name: Vec<&NeonBranch> = branches
        .iter()
        .filter(|branch| branch.name == wanted)
        .collect();
    if let [only] = by_name.as_slice() {
        return Ok((*only).clone());
    }
    let mut known: Vec<String> = branches
        .iter()
        .map(|branch| format!("{} ({})", branch.name, branch.id))
        .collect();
    known.sort();
    Err(NeonLinkError::BranchMissing {
        project: neon_project.to_owned(),
        branch: wanted.to_owned(),
        known: if known.is_empty() {
            "none".to_owned()
        } else {
            known.join(", ")
        },
    })
}

async fn observe(
    ports: NeonLinkPorts<'_>,
    project: &ProjectId,
    app: &str,
    isolated: bool,
    neon_project: &str,
    branch: Option<&str>,
) -> Result<Observed, NeonLinkError> {
    check_app(app).map_err(|err| NeonLinkError::Invalid(err.to_string()))?;
    check_neon_id("project", neon_project)?;
    if let Some(branch) = branch {
        // A branch name may hold more than an ID does, but never a path or control character.
        if branch.is_empty()
            || branch.len() > 256
            || branch.chars().any(|c| c.is_control() || c == '/')
        {
            return Err(NeonLinkError::Invalid(format!(
                "`{branch}` is not a Neon branch ID or name"
            )));
        }
    }
    let meta = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .ok_or_else(|| NeonLinkError::ProjectMissing {
            project: project.clone(),
        })?;
    if !matches!(
        meta.labels.get(LABEL_HOST).map(String::as_str),
        Some(HOST_SHARED | HOST_ISOLATED)
    ) {
        return Err(NeonLinkError::NotZcdProject {
            project: project.clone(),
        });
    }
    let label = |key: &str| meta.labels.get(key).map(String::as_str);
    if let Some(detail) = isolation_mismatch(isolated, app, label(LABEL_HOST), label(LABEL_APP)) {
        return Err(NeonLinkError::WrongProject {
            project: project.clone(),
            app: app.to_owned(),
            detail,
        });
    }
    let found = ports
        .neon
        .list_projects()
        .await
        .map_err(neon_read("the Neon projects"))?
        .into_iter()
        .find(|candidate| candidate.id == neon_project)
        .ok_or_else(|| NeonLinkError::NeonProjectMissing {
            id: neon_project.to_owned(),
        })?;
    let branches = ports
        .neon
        .list_branches(neon_project)
        .await
        .map_err(neon_read(format!(
            "the branches of Neon project {neon_project}"
        )))?;
    let branch = pick_branch(neon_project, branches, branch)?;
    let uri = ports
        .neon
        .connection_uri(neon_project, Some(&branch.id))
        .await
        .map_err(neon_read(format!(
            "the connection string of Neon project {neon_project}, branch {}",
            branch.id
        )))?;
    let name = database_secret(project, app);
    let fingerprint = fingerprint(&name, &uri);
    let account_name = app_runtime_account(project, app);
    let exists = match ports
        .iam
        .get_service_account(&account_name)
        .await
        .map_err(read(format!("service account {}", account_name.email())))?
    {
        None => false,
        Some(found) if is_apps_account(&found, app) => true,
        Some(found) => {
            return Err(NeonLinkError::ForeignAccount {
                account: account_name.email(),
                app: app.to_owned(),
                found: found.display_name,
            });
        }
    };
    let killswitch = exists
        && ports
            .iam
            .get_service_account_policy(&account_name)
            .await
            .map_err(read(format!(
                "the IAM policy of service account {}",
                account_name.email()
            )))?
            .has_member(ROLE_SA_USER, &killswitch_member(project));
    let account = AccountObs { exists, killswitch };
    let secret = match ports
        .secrets
        .get_secret(&name)
        .await
        .map_err(read(format!("secret {}", name.secret)))?
    {
        None => None,
        Some(found) => {
            if database_secret_app(&found) != Some(app) {
                return Err(NeonLinkError::ForeignSecret {
                    secret: name.secret.clone(),
                    project: project.clone(),
                    app: app.to_owned(),
                });
            }
            let all = ports
                .secrets
                .list_versions(&name)
                .await
                .map_err(read(format!("the versions of secret {}", name.secret)))?;
            let latest = all
                .iter()
                .max_by_key(|version| version_number(&version.name.version))
                .map(|version| version.name.version.clone());
            let mut versions: Vec<(String, SecretVersionState)> = all
                .into_iter()
                .filter(|version| version.state != SecretVersionState::Destroyed)
                .map(|version| (version.name.version, version.state))
                .collect();
            versions.sort_by_key(|(number, _)| version_number(number));
            let policy = ports
                .secrets
                .get_secret_policy(&name)
                .await
                .map_err(read(format!("the IAM policy of secret {}", name.secret)))?;
            let member = account_name.member();
            let mut others = Vec::new();
            for binding in &policy.bindings {
                let ours = binding.role == ROLE_SECRET_ACCESSOR && binding.is_unconditional();
                for candidate in binding.members.iter().filter(|m| !(ours && **m == member)) {
                    let kind = if binding.is_unconditional() {
                        ""
                    } else {
                        ", conditional"
                    };
                    others.push(format!("{} ({}{kind})", candidate.0, binding.role));
                }
            }
            others.sort();
            Some(SecretObs {
                annotations: found.annotations,
                versions,
                latest,
                accessor: policy.has_member(ROLE_SECRET_ACCESSOR, &member),
                others,
            })
        }
    };
    Ok(Observed {
        project_region: meta.labels.get(LABEL_REGION).cloned(),
        neon_name: found.name,
        neon_region: found.region_id,
        branch,
        uri,
        fingerprint,
        account,
        secret,
    })
}

/// The version that already holds the observed connection string and may stay: the annotated
/// version, when the fingerprint matches, that version is enabled **and** it is the newest
/// version number (destroyed ones included), since `latest` resolves to the newest.
fn current_version(obs: &Observed) -> Option<&str> {
    let secret = obs.secret.as_ref()?;
    if secret.annotations.get(ANNOTATION_FINGERPRINT) != Some(&obs.fingerprint) {
        return None;
    }
    let number = secret.annotations.get(ANNOTATION_VERSION)?;
    if secret.latest.as_ref() != Some(number) {
        return None;
    }
    secret
        .versions
        .iter()
        .any(|(candidate, state)| candidate == number && *state == SecretVersionState::Enabled)
        .then_some(number.as_str())
}

fn decide(
    project: &ProjectId,
    app: &str,
    isolated: bool,
    neon_project: &str,
    obs: &Observed,
) -> NeonLinkSpec {
    let mut changes = Vec::new();
    if !obs.account.exists {
        changes.push(NeonChange::CreateAccount);
    }
    if !obs.account.killswitch {
        changes.push(NeonChange::AllowKillSwitch);
    }
    match &obs.secret {
        None => {
            changes.push(NeonChange::CreateSecret);
            changes.push(NeonChange::RestrictAccess { remove: Vec::new() });
            changes.push(NeonChange::StoreUri);
        }
        Some(secret) => {
            if !secret.accessor || !secret.others.is_empty() {
                changes.push(NeonChange::RestrictAccess {
                    remove: secret.others.clone(),
                });
            }
            let keep = current_version(obs);
            match keep {
                None => changes.push(NeonChange::StoreUri),
                Some(_) => {
                    let annotated = |key: &str| secret.annotations.get(key).map(String::as_str);
                    if annotated(ANNOTATION_NEON_PROJECT) != Some(neon_project)
                        || annotated(ANNOTATION_NEON_BRANCH) != Some(obs.branch.id.as_str())
                    {
                        changes.push(NeonChange::SetAnnotations);
                    }
                }
            }
            let stale: Vec<String> = secret
                .versions
                .iter()
                .filter(|(number, _)| Some(number.as_str()) != keep)
                .map(|(number, _)| number.clone())
                .collect();
            if !stale.is_empty() {
                changes.push(NeonChange::DestroyVersions { versions: stale });
            }
        }
    }
    NeonLinkSpec {
        project: project.clone(),
        app: app.to_owned(),
        isolated,
        secret: database_secret_id(app),
        neon_project: neon_project.to_owned(),
        neon_project_name: obs.neon_name.clone(),
        neon_region: obs.neon_region.clone(),
        branch_id: obs.branch.id.clone(),
        branch_name: obs.branch.name.clone(),
        fingerprint: obs.fingerprint.clone(),
        changes,
    }
}

/// The broad area of a region name, when zcd can tell: `us`, `eu` or `asia` for Google regions
/// (`us-central1`, `europe-west1`, `asia-east1`) and Neon regions (`aws-us-east-2`,
/// `aws-eu-central-1`, `azure-eastus2`, `aws-ap-southeast-1`).
fn area(region: &str) -> Option<&'static str> {
    let rest = region
        .strip_prefix("aws-")
        .or_else(|| region.strip_prefix("azure-"))
        .unwrap_or(region);
    if rest.starts_with("us-") || rest.starts_with("eastus") || rest.starts_with("westus") {
        Some("us")
    } else if rest.starts_with("europe-")
        || rest.starts_with("eu-")
        || rest.starts_with("germany")
        || rest.starts_with("uk")
    {
        Some("eu")
    } else if rest.starts_with("asia-") || rest.starts_with("ap-") || rest.starts_with("australia")
    {
        Some("asia")
    } else {
        None
    }
}

fn notes(request: &NeonLinkRequest, obs: &Observed) -> Vec<String> {
    let region = request
        .manifest
        .region
        .clone()
        .or_else(|| obs.project_region.clone())
        .unwrap_or_else(|| DEFAULT_REGION.to_owned());
    let mut notes = Vec::new();
    if let (Some(run), Some(neon)) = (area(&region), area(&obs.neon_region))
        && run != neon
    {
        notes.push(format!(
            "The service runs in {region}, the Neon project in {}: every query crosses \
             continents, which is slow and sends billed egress over the internet. Keep them \
             close (Neon aws-us-east-* with us-central1, aws-eu-central-1 with europe-west1)",
            obs.neon_region
        ));
    }
    notes.push(format!(
        "Neon bills on its own and is outside the budget kill switch's reach; zcd down never \
         deletes the Neon project or its data. The service gets the connection string as {}.",
        database_env_name(&request.manifest)
    ));
    notes
}

// ---------------------------------------------------------------------------------------------
// Plan and apply
// ---------------------------------------------------------------------------------------------

/// `zcd neon link <neon-project>`: reads Neon and Secret Manager, decides and stores the plan.
/// Writes nothing.
pub async fn plan_neon_link(
    ports: NeonLinkPorts<'_>,
    request: &NeonLinkRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<NeonLinkPlan, NeonLinkError> {
    let manifest = &request.manifest;
    if manifest.recipe != Recipe::ApiNeon {
        return Err(NeonLinkError::NotApiNeon {
            recipe: manifest.recipe,
        });
    }
    let obs = observe(
        ports,
        &request.project,
        &manifest.name,
        manifest.isolated,
        &request.neon_project,
        request.branch.as_deref(),
    )
    .await?;
    let spec = decide(
        &request.project,
        &manifest.name,
        manifest.isolated,
        &request.neon_project,
        &obs,
    );
    let notes = notes(request, &obs);
    if spec.changes.is_empty() {
        return Ok(NeonLinkPlan::UpToDate { spec, notes });
    }
    let snapshot = obs
        .snapshot(&request.neon_project)
        .map_err(PlanError::State)?;
    let stored = store_plan(
        &request.project,
        PlanBody::NeonLink(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(NeonLinkPlan::Planned {
        spec,
        notes,
        stored,
    })
}

/// Plan-digest observer for `zcd apply`.
pub struct NeonLinkState<'a> {
    ports: NeonLinkPorts<'a>,
}

impl<'a> NeonLinkState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: NeonLinkPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for NeonLinkState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::NeonLink(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "neon-link",
                found: body.kind(),
            });
        };
        let obs = observe(
            self.ports,
            &spec.project,
            &spec.app,
            spec.isolated,
            &spec.neon_project,
            Some(&spec.branch_id),
        )
        .await
        .map_err(|err| match err {
            NeonLinkError::Read { source, .. } => StateError::Port(source),
            other => StateError::Encode(other.to_string()),
        })?;
        obs.snapshot(&spec.neon_project)
    }
}

/// `zcd apply <plan-id>` for a link plan: re-checks project, lifetime and drift, re-reads the
/// connection string from Neon, refuses a plan that is not what the live state plans, then runs
/// the changes in order. The plan file is deleted once execution started, also after a failure;
/// when that deletion fails, the apply's own result still comes back
/// ([`NeonLinkApplied::plan_left`]).
pub async fn apply_neon_link(
    ports: NeonLinkPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<NeonLinkApplied, NeonLinkError> {
    let plan = load_plan(store, id)?;
    let PlanBody::NeonLink(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "neon-link",
            found: plan.body.kind(),
        }
        .into());
    };
    if spec.project != plan.project {
        return Err(NeonLinkError::PlanMismatch { id: id.clone() });
    }
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &NeonLinkState::new(ports),
        now,
    )
    .await?;
    let obs = observe(
        ports,
        &spec.project,
        &spec.app,
        spec.isolated,
        &spec.neon_project,
        Some(&spec.branch_id),
    )
    .await?;
    if decide(
        &spec.project,
        &spec.app,
        spec.isolated,
        &spec.neon_project,
        &obs,
    ) != **spec
    {
        return Err(NeonLinkError::PlanMismatch { id: id.clone() });
    }
    let result = execute(ports, spec, &obs).await;
    match (store.remove(id), result) {
        (Ok(()), result) => result,
        (Err(err), Ok(mut applied)) => {
            applied.plan_left = Some(err.to_string());
            Ok(applied)
        }
        // The failed step matters more; the plan cannot run twice anyway (the state it was made
        // for has changed, so its digest no longer matches).
        (Err(_), Err(err)) => Err(err),
    }
}

/// zcd's four annotations once the secret holds `version`; merged into the secret's other keys.
fn zcd_annotations(spec: &NeonLinkSpec, version: &str) -> Annotations {
    [
        (ANNOTATION_FINGERPRINT, spec.fingerprint.as_str()),
        (ANNOTATION_VERSION, version),
        (ANNOTATION_NEON_PROJECT, spec.neon_project.as_str()),
        (ANNOTATION_NEON_BRANCH, spec.branch_id.as_str()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect()
}

async fn execute(
    ports: NeonLinkPorts<'_>,
    spec: &NeonLinkSpec,
    obs: &Observed,
) -> Result<NeonLinkApplied, NeonLinkError> {
    let account = app_runtime_account(&spec.project, &spec.app);
    let created: Vec<String> = if spec.changes.contains(&NeonChange::CreateAccount) {
        vec![account.email()]
    } else {
        Vec::new()
    };
    let mut out = NeonLinkApplied {
        project: spec.project.clone(),
        app: spec.app.clone(),
        secret: spec.secret.clone(),
        version: None,
        done: Vec::new(),
        plan_left: None,
    };
    for (index, change) in spec.changes.iter().enumerate() {
        let step = spec.describe(change);
        let mut attempt = 1;
        let result = loop {
            match run_step(ports, spec, obs, &account, change).await {
                // Right after its creation, a policy naming the new account is refused (400
                // "does not exist"), and the account's own policy may answer 404. Adding a version
                // is never repeated: a second one would hold the same string.
                Err(err)
                    if *change != NeonChange::StoreUri
                        && names_new_account(&err, &created)
                        && attempt < BILLING_PROPAGATION_ATTEMPTS =>
                {
                    let reason = format!(
                        "the service account {} was just created and is not visible to step \
                         {}/{} yet: waiting {} s ({attempt}/{})",
                        account.email(),
                        index + 1,
                        spec.changes.len(),
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    attempt += 1;
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                }
                other => break other,
            }
        };
        match result {
            Ok(version) => {
                if version.is_some() {
                    out.version = version;
                }
                out.done.push(step);
            }
            Err(source) => {
                return Err(NeonLinkError::StepFailed {
                    step,
                    done: out.done,
                    source,
                });
            }
        }
    }
    Ok(out)
}

/// One change; `Some(version)` when it added a version.
async fn run_step(
    ports: NeonLinkPorts<'_>,
    spec: &NeonLinkSpec,
    obs: &Observed,
    account: &ServiceAccountName,
    change: &NeonChange,
) -> Result<Option<String>, PortError> {
    let name = database_secret(&spec.project, &spec.app);
    match change {
        NeonChange::CreateAccount => {
            super::app_account::create_app_account(
                ports.iam,
                account,
                &spec.app,
                &account_purpose(&spec.app),
            )
            .await?;
            Ok(None)
        }
        NeonChange::AllowKillSwitch => {
            super::app_account::allow_kill_switch(
                ports.iam,
                account,
                &killswitch_member(&spec.project),
            )
            .await?;
            Ok(None)
        }
        NeonChange::CreateSecret => {
            create_secret(ports, &name, &spec.app).await?;
            Ok(None)
        }
        NeonChange::RestrictAccess { .. } => {
            restrict_access(ports, &name, &account.member()).await?;
            Ok(None)
        }
        NeonChange::StoreUri => {
            let SecretVersionName { version, .. } =
                ports.secrets.add_version(&name, &obs.uri).await?;
            ports
                .secrets
                .merge_annotations(&name, &zcd_annotations(spec, &version))
                .await?;
            Ok(Some(version))
        }
        NeonChange::SetAnnotations => match current_version(obs) {
            Some(version) => {
                ports
                    .secrets
                    .merge_annotations(&name, &zcd_annotations(spec, version))
                    .await?;
                Ok(None)
            }
            None => Err(PortError::FailedPrecondition {
                message: "the secret no longer holds this connection string".to_owned(),
            }),
        },
        NeonChange::DestroyVersions { versions } => {
            destroy_versions(ports, &name, versions).await?;
            Ok(None)
        }
    }
}

/// Sets the secret's policy to one unconditional `secretAccessor` binding for `member`, with the
/// etag of the read (re-read after a concurrent change).
async fn restrict_access(
    ports: NeonLinkPorts<'_>,
    name: &SecretName,
    member: &Principal,
) -> Result<(), PortError> {
    let wanted = vec![IamBinding {
        role: ROLE_SECRET_ACCESSOR.to_owned(),
        members: vec![member.clone()],
        condition: None,
    }];
    let mut attempt = 1;
    loop {
        let read = ports.secrets.get_secret_policy(name).await?;
        if read.bindings == wanted {
            return Ok(());
        }
        let policy = IamPolicy {
            version: read.version,
            etag: read.etag,
            bindings: wanted.clone(),
        };
        match ports.secrets.set_secret_policy(name, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

/// Creates the secret; one created at the same moment by someone else is used only when it
/// carries zcd's labels for the app.
async fn create_secret(
    ports: NeonLinkPorts<'_>,
    name: &SecretName,
    app: &str,
) -> Result<(), PortError> {
    match ports
        .secrets
        .create_secret(name, &database_labels(app))
        .await
    {
        Ok(_) => Ok(()),
        Err(PortError::AlreadyExists { .. }) => match ports.secrets.get_secret(name).await? {
            Some(found) if database_secret_app(&found) == Some(app) => Ok(()),
            _ => Err(PortError::FailedPrecondition {
                message: format!(
                    "secret {} was created meanwhile without zcd's labels for {app}",
                    name.secret
                ),
            }),
        },
        Err(err) => Err(err),
    }
}

async fn destroy_versions(
    ports: NeonLinkPorts<'_>,
    name: &SecretName,
    versions: &[String],
) -> Result<(), PortError> {
    for version in versions {
        let version = SecretVersionName {
            secret: name.clone(),
            version: version.clone(),
        };
        match ports.secrets.destroy_version(&version).await {
            Ok(()) | Err(PortError::NotFound { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    fn manifest(recipe: &str, db: &str) -> Manifest {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\n{db}"
        ))
        .expect("manifest")
    }

    #[test]
    fn names_labels_and_env_follow_the_app() {
        assert_eq!(database_secret_id("todo"), "zcd-todo-database-url");
        let labels = database_labels("todo");
        assert_eq!(labels[LABEL_PROJECT], "todo");
        assert_eq!(labels[LABEL_PURPOSE], PURPOSE_DATABASE);
        let env = database_env(&manifest("api-neon", ""), &project()).expect("env");
        assert_eq!(env.name, "DATABASE_URL");
        assert_eq!(
            env.value,
            EnvValue::Secret {
                secret: database_secret(&project(), "todo"),
                version: "latest".into(),
            }
        );
        let custom = manifest("api-neon", "[db]\nkind = \"neon\"\nenv = \"PG_URL\"\n");
        assert_eq!(
            database_env(&custom, &project()).expect("env").name,
            "PG_URL"
        );
        assert_eq!(
            database_env(&manifest("api-firestore", ""), &project()),
            None
        );
        assert_eq!(database_env(&manifest("static", ""), &project()), None);
    }

    #[test]
    fn only_a_labelled_secret_of_the_right_name_is_the_database_secret() {
        let secret = |name: &str, labels: Labels| Secret {
            name: SecretName {
                project: project(),
                secret: name.into(),
            },
            labels,
            annotations: Annotations::new(),
        };
        assert_eq!(
            database_secret_app(&secret("zcd-todo-database-url", database_labels("todo"))),
            Some("todo")
        );
        assert_eq!(
            database_secret_app(&secret("zcd-todo-database-url", database_labels("blog"))),
            None
        );
        let mut unlabelled = database_labels("todo");
        unlabelled.remove(LABEL_PURPOSE);
        assert_eq!(
            database_secret_app(&secret("zcd-todo-database-url", unlabelled)),
            None
        );
    }

    #[test]
    fn fingerprints_hide_the_string_and_depend_on_the_secret() {
        let name = database_secret(&project(), "todo");
        let uri = SecretValue::new("postgresql://owner:npg_secret@ep-x.neon.tech/neondb");
        let hash = fingerprint(&name, &uri);
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains("npg_secret"));
        assert_eq!(hash, fingerprint(&name, &uri), "stable");
        assert_ne!(
            hash,
            fingerprint(&database_secret(&project(), "blog"), &uri)
        );
        assert_ne!(
            hash,
            fingerprint(&name, &SecretValue::new("postgresql://other"))
        );
        assert_eq!(short_fingerprint(&hash).len(), 12);
    }

    #[test]
    fn neon_ids_are_one_path_segment() {
        assert!(check_neon_id("project", "quiet-river-12345678").is_ok());
        assert!(check_neon_id("branch", "br_main-1").is_ok());
        for bad in ["", "../x", "a/b", "a b", "a?b", &"a".repeat(65)] {
            assert!(check_neon_id("project", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn branches_are_picked_by_id_then_name_else_the_default() {
        let branch = |id: &str, name: &str, default: bool| NeonBranch {
            id: id.into(),
            name: name.into(),
            is_default: default,
        };
        let branches = vec![
            branch("br-main-1", "main", true),
            branch("br-dev-2", "dev", false),
        ];
        assert_eq!(
            pick_branch("p", branches.clone(), None)
                .expect("default")
                .id,
            "br-main-1"
        );
        assert_eq!(
            pick_branch("p", branches.clone(), Some("br-dev-2"))
                .expect("id")
                .id,
            "br-dev-2"
        );
        assert_eq!(
            pick_branch("p", branches.clone(), Some("dev"))
                .expect("name")
                .id,
            "br-dev-2"
        );
        let err = pick_branch("p", branches, Some("nope")).expect_err("unknown");
        assert!(err.to_string().contains("dev (br-dev-2), main (br-main-1)"));
        let err = pick_branch("p", vec![branch("b", "x", false)], None).expect_err("no default");
        assert!(matches!(err, NeonLinkError::NoDefaultBranch { .. }));
    }

    #[test]
    fn regions_compare_by_area() {
        assert_eq!(area("us-central1"), Some("us"));
        assert_eq!(area("aws-us-east-2"), Some("us"));
        assert_eq!(area("azure-eastus2"), Some("us"));
        assert_eq!(area("europe-west1"), Some("eu"));
        assert_eq!(area("aws-eu-central-1"), Some("eu"));
        assert_eq!(area("asia-east1"), Some("asia"));
        assert_eq!(area("aws-ap-southeast-1"), Some("asia"));
        assert_eq!(area("me-central1"), None);
    }
}
