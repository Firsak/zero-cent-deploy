//! `zcd secret set|ls|rm` and the app secrets of a deploy.
//!
//! **What an app secret is.** A value the app reads from an environment variable `NAME` (an API
//! key, a token). It lives only in Secret Manager, as the secret `zcd-<app>-<NAME>`
//! ([`app_secret_id`]; the name is kept as written, upper case and `_`, so no two apps and no
//! secret zcd keeps for itself can share an ID), labelled `zcd-project=<app>` and
//! `zcd-purpose=app-secret` ([`app_secret_labels`]). zcd.toml lists only the names
//! (`[secrets].names`); the value never passes through an argument, an environment variable,
//! zcd.toml, a plan file or an error message.
//!
//! **Who reads it.** Only the app's own runtime account `zcd-run-<hash>`
//! ([`super::app_account`]): an app with secrets runs as it, like an `api-neon` app, because in a
//! shared project every other app runs as `zcd-run` and every app's CI may act as `zcd-run`. The
//! secret's IAM policy is exactly one binding, `roles/secretmanager.secretAccessor` for that
//! account. The kill switch may act as the account (closing a service patches it).
//!
//! **One value, pinned by number.** `zcd deploy` attaches each listed secret as an env var
//! resolved when an instance starts, pinned to the number of the secret's newest version, never
//! `latest` (which would follow a destroyed newest version and stop new instances). Once the new
//! revision serves, every other version is destroyed: an old value must not stay readable, and
//! Google gives 6 active versions per billing account for free. `zcd secret set` adds the new
//! value as a version and destroys the older ones at once, except the version the live service
//! still uses: its new instances must keep starting until `zcd deploy` moves it to the new value.
//!
//! **CI never reads Secret Manager.** A CI deploy keeps the versions the live service already
//! uses (it reads the service's template, which its `run.developer` role allows); a listed name
//! the live service does not have yet makes it refuse with the hint to deploy once from a
//! terminal.
//!
//! **Bundle mode** (`[secrets] mode = "bundle"`). All values of an app live in one secret,
//! `zcd-<app>-bundle` ([`bundle_secret_id`], labelled `zcd-purpose=app-secret-bundle`), as a JSON
//! object `{"NAME": "value", ...}`, passed to the service as the one env var `ZCD_SECRETS`, which
//! the app loads at startup (loader templates in `templates/secrets/`). An app with many secrets
//! then uses one active version. `zcd secret set` reads the current bundle into memory with the
//! person's own credentials, changes one key, adds the result as a new version and destroys the
//! older ones as in separate mode: the count of active versions does not change. The key names
//! (never values) of each version are recorded in the annotations [`ANNOTATION_KEYS`] and
//! [`ANNOTATION_KEYS_VERSION`], so `ls`, the deploy check and the audit see them without reading
//! the payload. The whole JSON must fit one env var (32 KiB). zcd never touches the app's
//! Dockerfile or entrypoint.
//!
//! **Free tier.** `zcd secret set` counts the active versions of every zcd project on the billing
//! account ([`crate::audit::secret_versions_in_zcd_projects`]). A new secret (one more active
//! version) over the free 6, or when the count cannot be read, needs `--accept-cost`; replacing a
//! value needs nothing (the older version is destroyed).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::audit::{FREE_SECRET_VERSIONS, Observed, secret_versions_in_zcd_projects};
use crate::manifest::{LABEL_PROJECT, Manifest, SecretsMode, secret_name_problem};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, store_plan, verify_for_apply,
};
use crate::ports::{
    EnvValue, EnvVar, IamApi, IamBinding, IamPolicy, Labels, PortError, Principal, ProjectId,
    ProjectsApi, RevisionName, RunApi, Secret, SecretName, SecretValue, SecretVersion,
    SecretVersionName, SecretVersionState, SecretsApi, ServiceAccountName, TemplateSummary,
    TrafficRevision,
};
use crate::reconcile::app_account::{
    allow_kill_switch, app_runtime_account, create_app_account, is_apps_account, killswitch_member,
};
use crate::reconcile::deploy::isolation_mismatch;
use crate::reconcile::down::check_app;
use crate::reconcile::init::{
    HOST_ISOLATED, HOST_SHARED, LABEL_APP, LABEL_HOST, LABEL_PURPOSE, ROLE_SA_USER,
    names_new_account,
};
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;
use crate::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, Pause};

/// `zcd-purpose` of an app secret.
pub const PURPOSE_APP_SECRET: &str = "app-secret";
/// `zcd-purpose` of the bundle secret of an app (bundle mode).
pub const PURPOSE_BUNDLE: &str = "app-secret-bundle";
/// The env var that carries the bundle (bundle mode).
pub const BUNDLE_ENV: &str = "ZCD_SECRETS";
/// The env var a person's deploy sets next to [`BUNDLE_ENV`]: the key names of the pinned
/// version, comma-separated (never values). CI reads it from the live template, since it cannot
/// read Secret Manager.
pub const BUNDLE_KEYS_ENV: &str = "ZCD_SECRETS_KEYS";
/// Annotation of the bundle secret: its key names, comma-separated (never values).
pub const ANNOTATION_KEYS: &str = "zcd-bundle-keys";
/// Annotation of the bundle secret: the version whose keys [`ANNOTATION_KEYS`] lists.
pub const ANNOTATION_KEYS_VERSION: &str = "zcd-bundle-version";
/// Largest value Cloud Run passes as one environment variable (32 KiB).
pub const MAX_SECRET_BYTES: usize = 32_768;
/// Monthly price of one active secret version beyond the free ones (official pricing page).
pub const PRICE_PER_VERSION: &str = "about 0.06 USD a month";
/// How often a policy write is retried after a concurrent change (etag).
const IAM_ATTEMPTS: u32 = 3;

/// `zcd-<app>-<NAME>`, with `NAME` as written.
pub fn app_secret_id(app: &str, name: &str) -> String {
    format!("zcd-{app}-{name}")
}

/// The secret of `app`'s `NAME`.
pub fn app_secret(project: &ProjectId, app: &str, name: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: app_secret_id(app, name),
    }
}

/// Labels of an app secret of `app`.
pub fn app_secret_labels(app: &str) -> Labels {
    [
        (LABEL_PROJECT.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_APP_SECRET.to_owned()),
    ]
    .into()
}

/// The app and env var name of an app secret: labelled `zcd-project=<app>` and
/// `zcd-purpose=app-secret` **and** named `zcd-<app>-<NAME>` with a valid `NAME`. `None` for any
/// other secret.
pub fn app_secret_of(secret: &Secret) -> Option<(&str, &str)> {
    let app = secret.labels.get(LABEL_PROJECT)?;
    if secret.labels.get(LABEL_PURPOSE).map(String::as_str) != Some(PURPOSE_APP_SECRET) {
        return None;
    }
    let name = secret
        .name
        .secret
        .strip_prefix("zcd-")?
        .strip_prefix(app.as_str())?
        .strip_prefix('-')?;
    secret_name_problem(name)
        .is_none()
        .then_some((app.as_str(), name))
}

/// `zcd-<app>-bundle`: the one secret of an app in bundle mode. Lower case, so no `NAME` of
/// separate mode can take it.
pub fn bundle_secret_id(app: &str) -> String {
    format!("zcd-{app}-bundle")
}

/// The bundle secret of `app`.
pub fn bundle_secret(project: &ProjectId, app: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: bundle_secret_id(app),
    }
}

/// Labels of the bundle secret of `app`.
pub fn bundle_labels(app: &str) -> Labels {
    [
        (LABEL_PROJECT.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_BUNDLE.to_owned()),
    ]
    .into()
}

/// The app whose bundle secret `secret` is: labelled `zcd-project=<app>`,
/// `zcd-purpose=app-secret-bundle` **and** named `zcd-<app>-bundle`.
pub fn bundle_app_of(secret: &Secret) -> Option<&str> {
    let app = secret.labels.get(LABEL_PROJECT)?;
    (secret.labels.get(LABEL_PURPOSE).map(String::as_str) == Some(PURPOSE_BUNDLE)
        && secret.name.secret == bundle_secret_id(app))
    .then_some(app.as_str())
}

/// The secret that holds `name` of `manifest`'s app: its own secret, or the bundle.
pub fn secret_id_for(manifest: &Manifest, name: &str) -> String {
    match manifest.secrets.mode {
        SecretsMode::Separate => app_secret_id(&manifest.name, name),
        SecretsMode::Bundle => bundle_secret_id(&manifest.name),
    }
}

/// The key names the bundle secret records for `version` ([`ANNOTATION_KEYS`]); `None` when the
/// annotations describe another version (the secret changed outside zcd) or are missing.
pub fn bundle_keys(secret: &Secret, version: &str) -> Option<Vec<String>> {
    if secret
        .annotations
        .get(ANNOTATION_KEYS_VERSION)
        .map(String::as_str)
        != Some(version)
    {
        return None;
    }
    let keys = secret.annotations.get(ANNOTATION_KEYS)?;
    Some(
        keys.split(',')
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// The annotations that record `bundle`'s key names for `version`.
fn keys_annotations(bundle: &Bundle, version: &str) -> crate::ports::Annotations {
    [
        (ANNOTATION_KEYS.to_owned(), bundle.keys().join(",")),
        (ANNOTATION_KEYS_VERSION.to_owned(), version.to_owned()),
    ]
    .into()
}

/// The values of a bundle secret, by name. They are zeroed when the bundle is dropped; `Debug`
/// shows the names only.
#[derive(Default)]
pub struct Bundle(BTreeMap<String, String>);

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bundle({:?}, values redacted)", self.keys())
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        for value in std::mem::take(&mut self.0).into_values() {
            value.into_bytes().fill(0);
        }
    }
}

impl Bundle {
    /// Parses a payload: a JSON object of strings whose keys are valid names. The error never
    /// holds a value.
    pub fn parse(payload: &SecretValue) -> Result<Self, String> {
        let values: BTreeMap<String, String> =
            serde_json::from_slice(payload.expose()).map_err(|_| {
                "the bundle secret does not hold a JSON object of strings (changed outside zcd?)"
                    .to_owned()
            })?;
        let bundle = Self(values);
        if let Some(bad) = bundle
            .0
            .keys()
            .find(|key| secret_name_problem(key).is_some())
        {
            return Err(format!(
                "the bundle secret has the key `{bad}`, which is not a valid name"
            ));
        }
        Ok(bundle)
    }

    /// The key names, sorted.
    pub fn keys(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }

    /// `true` when `name` is a key.
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Sets `name` to `value` (UTF-8, as JSON needs).
    pub fn insert(&mut self, name: &str, value: &SecretValue) -> Result<(), String> {
        let text = std::str::from_utf8(value.expose()).map_err(|_| {
            "in bundle mode a value must be UTF-8 text (JSON holds only text): nothing was stored"
                .to_owned()
        })?;
        if let Some(old) = self.0.insert(name.to_owned(), text.to_owned()) {
            old.into_bytes().fill(0);
        }
        Ok(())
    }

    /// Removes `name`; `false` when it was not a key.
    pub fn remove(&mut self, name: &str) -> bool {
        match self.0.remove(name) {
            Some(old) => {
                old.into_bytes().fill(0);
                true
            }
            None => false,
        }
    }

    /// The JSON payload, refused when it would not fit one env var ([`MAX_SECRET_BYTES`]).
    pub fn to_value(&self) -> Result<SecretValue, String> {
        let mut bytes = serde_json::to_vec(&self.0)
            .map_err(|_| "cannot encode the bundle as JSON".to_owned())?;
        if bytes.len() > MAX_SECRET_BYTES {
            let len = bytes.len();
            bytes.fill(0);
            return Err(format!(
                "the bundle would hold {len} bytes of JSON; Cloud Run passes at most \
                 {MAX_SECRET_BYTES} bytes in one environment variable: nothing was stored. Keep \
                 large values in separate mode, or remove keys with `zcd secret rm`"
            ));
        }
        let value = SecretValue::new(bytes.clone());
        bytes.fill(0);
        Ok(value)
    }
}

/// What only the app's own account may do: the purpose in its description.
fn account_purpose(app: &str) -> String {
    format!("the only account that may read the app secrets zcd-{app}-*")
}

/// The env var `name` of a revision: the app secret, pinned to `version`.
pub fn pinned_env(project: &ProjectId, app: &str, name: &str, version: &str) -> EnvVar {
    EnvVar {
        name: name.to_owned(),
        value: EnvValue::Secret {
            secret: app_secret(project, app, name),
            version: version.to_owned(),
        },
    }
}

/// The app secrets `env` (a live template's) attaches, by name: an env var `NAME` whose value
/// comes from the secret `zcd-<app>-<NAME>` of `project`, with the version it pins.
pub fn attached_versions(
    env: &[EnvVar],
    project: &ProjectId,
    app: &str,
) -> BTreeMap<String, String> {
    env.iter()
        .filter_map(|var| match &var.value {
            EnvValue::Secret { secret, version }
                if secret.project == *project && secret.secret == app_secret_id(app, &var.name) =>
            {
                Some((var.name.clone(), version.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The version of the bundle secret of `app` that `env` (a live template's) passes as
/// `ZCD_SECRETS`, if any.
pub fn bundle_attached(env: &[EnvVar], project: &ProjectId, app: &str) -> Option<String> {
    env.iter().find_map(|var| match &var.value {
        EnvValue::Secret { secret, version }
            if var.name == BUNDLE_ENV
                && secret.project == *project
                && secret.secret == bundle_secret_id(app) =>
        {
            Some(version.clone())
        }
        _ => None,
    })
}

/// A version number for ordering; a malformed one sorts first.
fn version_number(version: &str) -> u64 {
    version.parse().unwrap_or(0)
}

fn state_text(state: SecretVersionState) -> &'static str {
    match state {
        SecretVersionState::Enabled => "enabled",
        SecretVersionState::Disabled => "disabled",
        SecretVersionState::Destroyed => "destroyed",
    }
}

/// The newest version (highest number).
fn newest(versions: &[SecretVersion]) -> Option<&SecretVersion> {
    versions
        .iter()
        .max_by_key(|version| version_number(&version.name.version))
}

/// Versions that are not destroyed (enabled or disabled: both are billed), oldest first.
fn active(versions: &[SecretVersion]) -> Vec<String> {
    let mut found: Vec<String> = versions
        .iter()
        .filter(|version| version.state != SecretVersionState::Destroyed)
        .map(|version| version.name.version.clone())
        .collect();
    found.sort_by_key(|version| version_number(version));
    found
}

/// Checks a value before it is stored: not empty, at most [`MAX_SECRET_BYTES`] (the largest env
/// var Cloud Run passes), no NUL byte (an environment variable cannot hold one). The message
/// never contains the value.
pub fn check_value(value: &SecretValue) -> Result<(), String> {
    let bytes = value.expose();
    if bytes.is_empty() {
        return Err("the value is empty: nothing was stored".to_owned());
    }
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "the value has {} bytes; Cloud Run passes at most {MAX_SECRET_BYTES} bytes in one \
             environment variable: nothing was stored",
            bytes.len()
        ));
    }
    if bytes.contains(&0) {
        return Err(
            "the value holds a NUL byte, which no environment variable can carry: nothing was \
             stored"
                .to_owned(),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Deploy
// ---------------------------------------------------------------------------------------------

/// Why a person's deploy cannot attach an app secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppSecretProblem {
    /// The secret does not exist.
    Missing,
    /// A secret of that name exists without zcd's labels for the app.
    Foreign,
    /// The secret has no enabled version.
    NoVersion,
    /// The newest version is not enabled.
    NewestNotEnabled {
        version: String,
        state: &'static str,
    },
    /// The app's runtime account does not exist.
    NoAccount { account: String },
    /// An account with the app's account ID exists but is not the one zcd made for it.
    ForeignAccount { account: String },
    /// The app's runtime account may not read the secret.
    NoAccess { account: String },
    /// The kill switch may not act as the app's account: it could not close the service.
    KillSwitchCannotAct { account: String },
    /// The bundle's key names are not recorded for its newest version (it changed outside zcd).
    KeysUnknown { version: String },
    /// The bundle lacks these names of `[secrets]`.
    MissingKeys { names: Vec<String> },
    /// Secret Manager or IAM could not be read.
    Read(PortError),
}

impl AppSecretProblem {
    /// What is wrong, after the secret's name.
    pub fn text(&self) -> String {
        match self {
            Self::Missing => "does not exist".to_owned(),
            Self::Foreign => format!(
                "exists but is not zcd's (it lacks the labels {LABEL_PROJECT}=<app> and \
                 {LABEL_PURPOSE}={PURPOSE_APP_SECRET})"
            ),
            Self::NoVersion => "has no enabled version".to_owned(),
            Self::NewestNotEnabled { version, state } => {
                format!("has its newest version {version} {state}")
            }
            Self::NoAccount { account } => {
                format!("is meant for the app's runtime account {account}, which does not exist")
            }
            Self::ForeignAccount { account } => format!(
                "is meant for the app's runtime account {account}, but that account is not the \
                 one zcd made for the app (its display name differs)"
            ),
            Self::NoAccess { account } => format!(
                "cannot be read by the app's runtime account {account} (not on the secret's \
                 policy)"
            ),
            Self::KillSwitchCannotAct { account } => format!(
                "is fine, but the kill switch may not act as the app's runtime account {account}: \
                 at 50 % of the budget it could not close the service"
            ),
            Self::KeysUnknown { version } => format!(
                "does not record which keys its newest version {version} holds (it was changed \
                 outside zcd)"
            ),
            Self::MissingKeys { names } => format!("has no key {}", names.join(", ")),
            Self::Read(err) => format!("cannot be read: {err}"),
        }
    }
}

/// The app secrets of a person's deploy of `manifest`'s production service, each pinned to its
/// newest version, in `[secrets]` order. Before anything is built: every listed secret exists, is
/// zcd's, its newest version is enabled, the app's own account exists, is zcd's, may read it,
/// and the kill switch may act as the account. The first problem comes back with the name it is
/// about. No secrets listed: nothing is read.
pub async fn check_app_secrets(
    secrets: &dyn SecretsApi,
    iam: &dyn IamApi,
    project: &ProjectId,
    manifest: &Manifest,
) -> Result<Vec<EnvVar>, (String, AppSecretProblem)> {
    let app = &manifest.name;
    let names = &manifest.secrets.names;
    let Some(first) = names.first() else {
        return Ok(Vec::new());
    };
    let account = app_runtime_account(project, app);
    let email = account.email();
    let problem = |name: &str, problem| (name.to_owned(), problem);
    match iam.get_service_account(&account).await {
        Err(err) => return Err(problem(first, AppSecretProblem::Read(err))),
        Ok(None) => {
            return Err(problem(
                first,
                AppSecretProblem::NoAccount {
                    account: email.clone(),
                },
            ));
        }
        Ok(Some(found)) if !is_apps_account(&found, app) => {
            return Err(problem(
                first,
                AppSecretProblem::ForeignAccount {
                    account: email.clone(),
                },
            ));
        }
        Ok(Some(_)) => {}
    }
    match iam.get_service_account_policy(&account).await {
        Err(err) => return Err(problem(first, AppSecretProblem::Read(err))),
        Ok(policy) if !policy.has_member(ROLE_SA_USER, &killswitch_member(project)) => {
            return Err(problem(
                first,
                AppSecretProblem::KillSwitchCannotAct {
                    account: email.clone(),
                },
            ));
        }
        Ok(_) => {}
    }
    if manifest.secrets.mode == SecretsMode::Bundle {
        let secret = bundle_secret(project, app);
        let (found, version) = usable_version(secrets, &secret, &account, |found| {
            bundle_app_of(found) == Some(app.as_str())
        })
        .await
        .map_err(|found| problem(first, found))?;
        let keys = bundle_keys(&found, &version).ok_or_else(|| {
            problem(
                first,
                AppSecretProblem::KeysUnknown {
                    version: version.clone(),
                },
            )
        })?;
        let missing: Vec<String> = names
            .iter()
            .filter(|name| !keys.contains(name))
            .cloned()
            .collect();
        if let Some(name) = missing.first() {
            return Err(problem(
                name,
                AppSecretProblem::MissingKeys {
                    names: missing.clone(),
                },
            ));
        }
        return Ok(vec![
            EnvVar {
                name: BUNDLE_ENV.to_owned(),
                value: EnvValue::Secret { secret, version },
            },
            EnvVar {
                name: BUNDLE_KEYS_ENV.to_owned(),
                value: EnvValue::Literal(keys.join(",")),
            },
        ]);
    }
    let mut env = Vec::with_capacity(names.len());
    for name in names {
        let secret = app_secret(project, app, name);
        let (_, version) = usable_version(secrets, &secret, &account, |found| {
            app_secret_of(found) == Some((app.as_str(), name.as_str()))
        })
        .await
        .map_err(|found| problem(name, found))?;
        env.push(pinned_env(project, app, name, &version));
    }
    Ok(env)
}

/// The secret, if it is zcd's (`owned`), its newest version is enabled and `account` may read
/// it: the secret and that version.
async fn usable_version(
    secrets: &dyn SecretsApi,
    secret: &SecretName,
    account: &ServiceAccountName,
    owned: impl Fn(&Secret) -> bool,
) -> Result<(Secret, String), AppSecretProblem> {
    let found = secrets
        .get_secret(secret)
        .await
        .map_err(AppSecretProblem::Read)?
        .ok_or(AppSecretProblem::Missing)?;
    if !owned(&found) {
        return Err(AppSecretProblem::Foreign);
    }
    let versions = secrets
        .list_versions(secret)
        .await
        .map_err(AppSecretProblem::Read)?;
    let version = match newest(&versions) {
        None => return Err(AppSecretProblem::NoVersion),
        Some(newest) if newest.state != SecretVersionState::Enabled => {
            let any = versions
                .iter()
                .any(|version| version.state == SecretVersionState::Enabled);
            return Err(if any {
                AppSecretProblem::NewestNotEnabled {
                    version: newest.name.version.clone(),
                    state: state_text(newest.state),
                }
            } else {
                AppSecretProblem::NoVersion
            });
        }
        Some(newest) => newest.name.version.clone(),
    };
    let policy = secrets
        .get_secret_policy(secret)
        .await
        .map_err(AppSecretProblem::Read)?;
    if !policy.has_member(ROLE_SECRET_ACCESSOR, &account.member()) {
        return Err(AppSecretProblem::NoAccess {
            account: account.email(),
        });
    }
    Ok((found, version))
}

/// The app secrets of a CI deploy: the versions the live service's template pins (`live`), in
/// `[secrets]` order. Names the live service does not have come back as the error.
pub fn ci_app_secrets(
    live: Option<&TemplateSummary>,
    project: &ProjectId,
    manifest: &Manifest,
) -> Result<Vec<EnvVar>, Vec<String>> {
    if manifest.secrets.mode == SecretsMode::Bundle {
        if manifest.secrets.is_empty() {
            return Ok(Vec::new());
        }
        let env = live.map(|template| template.env.as_slice()).unwrap_or(&[]);
        let version = bundle_attached(env, project, &manifest.name);
        let keys: Vec<&str> = env
            .iter()
            .find_map(|var| match &var.value {
                EnvValue::Literal(keys) if var.name == BUNDLE_KEYS_ENV => Some(keys.as_str()),
                _ => None,
            })
            .map(|keys| keys.split(',').filter(|key| !key.is_empty()).collect())
            .unwrap_or_default();
        let missing: Vec<String> = manifest
            .secrets
            .names
            .iter()
            .filter(|name| version.is_none() || !keys.contains(&name.as_str()))
            .cloned()
            .collect();
        let Some(version) = version.filter(|_| missing.is_empty()) else {
            return Err(missing);
        };
        return Ok(vec![
            EnvVar {
                name: BUNDLE_ENV.to_owned(),
                value: EnvValue::Secret {
                    secret: bundle_secret(project, &manifest.name),
                    version,
                },
            },
            EnvVar {
                name: BUNDLE_KEYS_ENV.to_owned(),
                value: EnvValue::Literal(keys.join(",")),
            },
        ]);
    }
    let attached = live
        .map(|template| attached_versions(&template.env, project, &manifest.name))
        .unwrap_or_default();
    let missing: Vec<String> = manifest
        .secrets
        .names
        .iter()
        .filter(|name| !attached.contains_key(*name))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(missing);
    }
    Ok(manifest
        .secrets
        .names
        .iter()
        .map(|name| pinned_env(project, &manifest.name, name, &attached[name]))
        .collect())
}

/// After a person's deploy whose new revision serves: destroys every version of each attached
/// app secret older than the one `env` pins, except those a live service still reads. Best effort: returns one note per secret that changed or
/// could not be cleaned.
pub async fn destroy_superseded(
    secrets: &dyn SecretsApi,
    run: &dyn RunApi,
    project: &ProjectId,
    app: &str,
    env: &[EnvVar],
) -> Vec<String> {
    let mut notes = Vec::new();
    for var in env {
        let EnvValue::Secret { secret, version } = &var.value else {
            continue;
        };
        if let Ok(live) = read_live(run, project, app).await
            && live.used(secret).by_project_number
        {
            notes.push(by_number_note(&secret.secret));
            continue;
        }
        match destroy_older(secrets, run, project, app, secret, version).await {
            Ok(destroyed) if destroyed.is_empty() => {}
            Ok(destroyed) => notes.push(format!(
                "secret {}: destroyed older version(s) {} after the new revision took over \
                 (version {version} stays)",
                secret.secret,
                destroyed.join(", ")
            )),
            Err(err) => notes.push(format!(
                "could not destroy the older versions of secret {} ({err}): they stay readable \
                 and count against the free versions until `zcd deploy` or `zcd secret set` runs \
                 again",
                secret.secret
            )),
        }
    }
    notes
}

/// Why nothing of `secret` is destroyed while a revision refers to it by project number.
fn by_number_note(secret: &str) -> String {
    format!(
        "secret {secret}: a revision refers to a secret of this name by project number, which \
         zcd cannot match to this project, so no version of it is destroyed; redeploy with \
         `zcd deploy` (it refers by project ID) and the next cleanup goes on"
    )
}

/// Destroys every version of `secret` older than `newest` that is not destroyed yet and that no
/// live service of `app` reads ([`Live::used`], read again right before each destroy: a deploy
/// may start using a version meanwhile); returns their numbers, oldest first. A newer version (a
/// `zcd secret set` running at the same time) is never touched. A version gone meanwhile counts
/// as done.
async fn destroy_older(
    secrets: &dyn SecretsApi,
    run: &dyn RunApi,
    project: &ProjectId,
    app: &str,
    secret: &SecretName,
    newest: &str,
) -> Result<Vec<String>, PortError> {
    let bound = version_number(newest);
    let mut destroyed = Vec::new();
    let versions = secrets.list_versions(secret).await?;
    for version in active(&versions) {
        if version_number(&version) >= bound {
            continue;
        }
        if read_live(run, project, app)
            .await?
            .used(secret)
            .keep(&versions)
            .contains(&version)
        {
            continue;
        }
        let name = SecretVersionName {
            secret: secret.clone(),
            version: version.clone(),
        };
        match secrets.destroy_version(&name).await {
            Ok(()) | Err(PortError::NotFound { .. }) => destroyed.push(version),
            Err(err) => return Err(err),
        }
    }
    Ok(destroyed)
}

// ---------------------------------------------------------------------------------------------
// Commands: ports, errors, shared checks
// ---------------------------------------------------------------------------------------------

/// The ports `zcd secret` uses.
#[derive(Clone, Copy)]
pub struct AppSecretPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub secrets: &'a dyn SecretsApi,
    /// The app's runtime account and who may act as it.
    pub iam: &'a dyn IamApi,
    /// Read only: the live production service and the versions it pins.
    pub run: &'a dyn RunApi,
    /// Waits while a just-created account propagates.
    pub pause: &'a dyn Pause,
}

/// Which secret of which app, in which project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretTarget {
    pub project: ProjectId,
    pub app: String,
    /// The env var name; empty for `zcd secret ls`.
    pub name: String,
    /// zcd.toml of the working directory when it describes `app`: its `isolated`, `[db]` and
    /// `[secrets]` are checked too.
    pub manifest: Option<Manifest>,
    /// Where the value goes: its own secret, or the app's bundle.
    pub mode: SecretsMode,
}

impl SecretTarget {
    /// The secret that holds the value of `name`: its own one, or the bundle.
    pub fn secret(&self) -> SecretName {
        match self.mode {
            SecretsMode::Separate => app_secret(&self.project, &self.app, &self.name),
            SecretsMode::Bundle => bundle_secret(&self.project, &self.app),
        }
    }

    /// `true` when `found` is zcd's secret for this target.
    fn owns(&self, found: &Secret) -> bool {
        match self.mode {
            SecretsMode::Separate => {
                app_secret_of(found) == Some((self.app.as_str(), self.name.as_str()))
            }
            SecretsMode::Bundle => bundle_app_of(found) == Some(self.app.as_str()),
        }
    }

    /// The `zcd-purpose` label of [`SecretTarget::secret`].
    fn purpose(&self) -> &'static str {
        match self.mode {
            SecretsMode::Separate => PURPOSE_APP_SECRET,
            SecretsMode::Bundle => PURPOSE_BUNDLE,
        }
    }

    /// The labels of [`SecretTarget::secret`].
    fn labels(&self) -> Labels {
        match self.mode {
            SecretsMode::Separate => app_secret_labels(&self.app),
            SecretsMode::Bundle => bundle_labels(&self.app),
        }
    }

    /// `true` when zcd.toml of `app` lists `name` in `[secrets]`; `None` without that zcd.toml.
    pub fn listed(&self, name: &str) -> Option<bool> {
        self.manifest
            .as_ref()
            .map(|manifest| manifest.secrets.names.iter().any(|listed| listed == name))
    }
}

/// Why `zcd secret` refused or failed. No message contains a secret value.
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("{0}")]
    Invalid(String),
    #[error("project {project} does not exist or you cannot see it")]
    ProjectMissing { project: ProjectId },
    #[error(
        "project {project} is not a zcd project (no {LABEL_HOST}={HOST_SHARED}|{HOST_ISOLATED} \
         label): run `zcd init` first"
    )]
    NotZcdProject { project: ProjectId },
    #[error("{app} does not belong in project {project}: {detail}")]
    WrongProject {
        project: ProjectId,
        app: String,
        detail: String,
    },
    #[error(
        "service account {account} exists but is not the one zcd made for {app} (display name \
         \"{found}\", not \"zcd runtime of {app}\"): zcd does not use it. Check what runs as it \
         and delete it if nothing needs it, then run the command again"
    )]
    ForeignAccount {
        account: String,
        app: String,
        found: String,
    },
    #[error(
        "the secret {secret} in {project} exists but is not zcd's app secret of {app} (it lacks \
         the labels {LABEL_PROJECT}={app} and {LABEL_PURPOSE}={purpose}): zcd does not touch it. \
         Check what it holds and delete it if nothing needs it"
    )]
    ForeignSecret {
        secret: String,
        project: ProjectId,
        app: String,
        purpose: &'static str,
    },
    /// A new secret over the free versions, or with a count zcd could not read.
    #[error(
        "{note}\nRefusing to add an active secret version without --accept-cost: nothing was \
         stored. Pass --accept-cost to store it anyway (a version the live service keeps until \
         `zcd deploy` is destroyed by that deploy), or free a version first (`zcd secret rm`, \
         `zcd down` of an app you no longer need){}",
        if *.separate {
            "; or keep all secrets of the app in one version for free: mode = \"bundle\" in \
             [secrets] of zcd.toml, which passes them as one JSON variable ZCD_SECRETS that the \
             app loads at startup (`zcd secret snippet <language>` prints a loader)"
        } else {
            ""
        }
    )]
    CostNotAccepted { note: String, separate: bool },
    /// The value cannot go into the bundle (not UTF-8, too large) or the bundle is unreadable.
    #[error("{0}")]
    Bundle(String),
    #[error(
        "another change to the bundle secret {secret} landed at the same time, so the version \
         {version} this command stored lacks it. {} Run the command again",
        if *.destroyed {
            "That version is destroyed again, and nothing else was."
        } else {
            "It could not be destroyed again: destroy it in the Google Cloud console (Secret \
             Manager); zcd refuses to build on it."
        }
    )]
    Concurrent {
        secret: String,
        version: String,
        destroyed: bool,
    },
    /// Separate mode: another `zcd secret set` of the same name stored a newer version meanwhile.
    #[error(
        "another `zcd secret set` stored version {newer} of {secret} right after version \
         {version} from this command, so the other value is the current one{}. Run the command \
         again if this value should win",
        if *.destroyed {
            format!(" and version {version} is destroyed")
        } else {
            format!(
                " (version {version} stays until the other command or the next `zcd deploy` \
                 destroys it)"
            )
        }
    )]
    Superseded {
        secret: String,
        version: String,
        newer: String,
        destroyed: bool,
    },
    #[error("app {app} has no secret {name} in {project} (`zcd secret ls {app}` lists them)")]
    NotFound {
        project: ProjectId,
        app: String,
        name: String,
    },
    #[error(
        "service {service} still uses secret {secret} (version {version}); deleting it would \
         stop new instances from starting. Remove {name} from [secrets] in zcd.toml, run `zcd \
         deploy`, then `zcd secret rm` again"
    )]
    StillAttached {
        service: String,
        secret: String,
        name: String,
        version: String,
    },
    #[error("cannot read {what}: {source}")]
    Read { what: String, source: PortError },
    #[error("step `{step}` failed: {source}{}", done_text(.done))]
    StepFailed {
        step: String,
        done: Vec<String>,
        source: PortError,
    },
    #[error(
        "plan {id} no longer matches what `zcd secret rm` plans for the live state; run the \
         command again"
    )]
    PlanMismatch { id: PlanId },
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

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> SecretError {
    let what = what.into();
    move |source| SecretError::Read { what, source }
}

/// Which check [`check_target`] makes of the env var name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    /// `ls`: none.
    None,
    /// `set`: every rule, including the names zcd sets itself for the app's recipe.
    Store,
    /// `rm`: only the rules of any app, so a secret whose name zcd took over later (the recipe
    /// changed) can still go.
    Remove,
}

/// The app name, the env var name, and zcd.toml when it is the app's.
fn check_target(target: &SecretTarget, names: Names) -> Result<(), SecretError> {
    check_app(&target.app).map_err(|err| SecretError::Invalid(err.to_string()))?;
    if let Some(manifest) = &target.manifest
        && manifest.name != target.app
    {
        return Err(SecretError::Invalid(format!(
            "zcd.toml here is for {}, not {}",
            manifest.name, target.app
        )));
    }
    if names != Names::None {
        let problem = match (&target.manifest, names) {
            (Some(manifest), Names::Store) => manifest.secret_name_problem(&target.name),
            _ => secret_name_problem(&target.name),
        };
        if let Some(problem) = problem {
            return Err(SecretError::Invalid(format!(
                "`{}` cannot be an app secret: it {problem}",
                target.name
            )));
        }
    }
    Ok(())
}

/// The project exists, is a zcd project, and the app may live in it.
async fn check_project(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
) -> Result<(), SecretError> {
    let project = &target.project;
    let meta = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .ok_or_else(|| SecretError::ProjectMissing {
            project: project.clone(),
        })?;
    let label = |key: &str| meta.labels.get(key).map(String::as_str);
    if !matches!(label(LABEL_HOST), Some(HOST_SHARED | HOST_ISOLATED)) {
        return Err(SecretError::NotZcdProject {
            project: project.clone(),
        });
    }
    let isolated = target
        .manifest
        .as_ref()
        .map_or(label(LABEL_HOST) == Some(HOST_ISOLATED), |manifest| {
            manifest.isolated
        });
    if let Some(detail) =
        isolation_mismatch(isolated, &target.app, label(LABEL_HOST), label(LABEL_APP))
    {
        return Err(SecretError::WrongProject {
            project: project.clone(),
            app: target.app.clone(),
            detail,
        });
    }
    Ok(())
}

/// What the app's live production services use: every service named like the app and
/// labelled for it (in any region), its template, and every revision that serves traffic. A
/// failed deploy leaves the template on its candidate while an older revision keeps serving, so
/// the template alone is not enough.
#[derive(Debug, Default)]
pub struct Live {
    /// The regions of the app's services, as found.
    pub services: Vec<String>,
    /// The app (the services' name).
    pub app: String,
    /// The environment of the first service's template (what `ls` shows).
    pub template: Vec<EnvVar>,
    /// The environment of every template and every serving revision.
    pub envs: Vec<Vec<EnvVar>>,
}

/// How the live services read one secret ([`Live::used`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Used {
    /// Version numbers they pin.
    pub versions: BTreeSet<String>,
    /// One reads it through an alias such as `latest` (resolved at instance start).
    pub alias: bool,
    /// One refers to a secret of that name by project number, which zcd cannot match to the
    /// project: every version may be read.
    pub by_project_number: bool,
}

impl Used {
    /// The versions among `versions` (all of the secret's) that must stay: those pinned, the
    /// newest enabled one when an alias is read, every active one when a reference by project
    /// number may point at this secret.
    pub fn keep(&self, versions: &[SecretVersion]) -> BTreeSet<String> {
        if self.by_project_number {
            return active(versions).into_iter().collect();
        }
        let mut keep = self.versions.clone();
        if self.alias
            && let Some(newest) = versions
                .iter()
                .filter(|version| version.state == SecretVersionState::Enabled)
                .max_by_key(|version| version_number(&version.name.version))
        {
            keep.insert(newest.name.version.clone());
        }
        keep
    }
}

impl Live {
    /// How any of them reads `secret`.
    pub fn used(&self, secret: &SecretName) -> Used {
        let mut used = Used::default();
        for var in self.envs.iter().flatten() {
            match &var.value {
                EnvValue::Secret {
                    secret: found,
                    version,
                } if found == secret => {
                    if version.parse::<u64>().is_ok() {
                        used.versions.insert(version.clone());
                    } else {
                        used.alias = true;
                    }
                }
                EnvValue::SecretByProjectNumber { secret: found, .. }
                    if *found == secret.secret =>
                {
                    used.by_project_number = true
                }
                _ => {}
            }
        }
        used
    }

    /// The service, with its regions when there are several (a region move); `None` when the
    /// app has none.
    pub fn service(&self) -> Option<String> {
        match self.services.as_slice() {
            [] => None,
            [_] => Some(self.app.clone()),
            regions => Some(format!("{} (in {})", self.app, regions.join(", "))),
        }
    }
}

/// Reads [`Live`] for `app`.
pub async fn read_live(
    run: &dyn RunApi,
    project: &ProjectId,
    app: &str,
) -> Result<Live, PortError> {
    let mut live = Live {
        app: app.to_owned(),
        ..Live::default()
    };
    for service in run.list_services(project).await? {
        if service.name.service != app
            || service.labels.get(LABEL_PROJECT).map(String::as_str) != Some(app)
        {
            continue;
        }
        let template = run
            .template_summary(&service.name)
            .await?
            .map(|template| template.env)
            .unwrap_or_default();
        if live.services.is_empty() {
            live.template = template.clone();
        }
        live.envs.push(template);
        let mut serving = BTreeSet::new();
        for traffic in &service.traffic {
            if traffic.target.percent == 0 {
                continue;
            }
            let revision = match &traffic.target.revision {
                TrafficRevision::Named(revision) => Some(revision.clone()),
                TrafficRevision::Latest => service.latest_ready_revision.clone(),
            };
            serving.extend(revision);
        }
        for revision in serving {
            let name = RevisionName {
                service: service.name.clone(),
                revision,
            };
            // A revision that is gone cannot start an instance.
            if let Some(found) = run.get_revision(&name).await? {
                live.envs.push(found.env);
            }
        }
        live.services.push(service.name.region.clone());
    }
    Ok(live)
}

async fn live(
    ports: AppSecretPorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Live, SecretError> {
    read_live(ports.run, project, app)
        .await
        .map_err(read(format!(
            "the Cloud Run services of {app} in {project}"
        )))
}

/// The secret of `target` with its versions: `None` when missing, an error when a secret of that
/// ID is not zcd's for the app.
async fn own_secret(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
    secret: &SecretName,
) -> Result<Option<(Secret, Vec<SecretVersion>)>, SecretError> {
    let Some(found) = ports
        .secrets
        .get_secret(secret)
        .await
        .map_err(read(format!("secret {}", secret.secret)))?
    else {
        return Ok(None);
    };
    if !target.owns(&found) {
        return Err(SecretError::ForeignSecret {
            secret: secret.secret.clone(),
            project: target.project.clone(),
            app: target.app.clone(),
            purpose: target.purpose(),
        });
    }
    let versions = ports
        .secrets
        .list_versions(secret)
        .await
        .map_err(read(format!("the versions of secret {}", secret.secret)))?;
    Ok(Some((found, versions)))
}

/// The current bundle of an app: the payload of the bundle secret's newest version, read into
/// memory with the person's credentials, and the highest version number seen (destroyed ones
/// too: the bound of [`check_no_concurrent_change`]); empty without a version. Refused when the
/// newest version that is not destroyed is disabled (rebuilding from an older one would drop
/// its keys), when zcd recorded the keys of an older version and the newest lacks one of them (a
/// change that missed another, or one made outside zcd; only additions are accepted, as after a
/// command that stopped before recording its version), or when its keys differ from the names
/// zcd recorded for it.
async fn read_bundle(
    ports: AppSecretPorts<'_>,
    found: &Secret,
    versions: &[SecretVersion],
) -> Result<(Bundle, u64), SecretError> {
    let secret = &found.name;
    let seen = versions
        .iter()
        .map(|version| version_number(&version.name.version))
        .max()
        .unwrap_or(0);
    let Some(newest) = versions
        .iter()
        .filter(|version| version.state != SecretVersionState::Destroyed)
        .max_by_key(|version| version_number(&version.name.version))
    else {
        return Ok((Bundle::default(), seen));
    };
    let version = &newest.name.version;
    if newest.state != SecretVersionState::Enabled {
        return Err(SecretError::Bundle(format!(
            "the newest version {version} of the bundle secret {} is {}: zcd would build the new \
             bundle from an older version and lose what changed since. Enable it again in the \
             Google Cloud console (Secret Manager), or destroy it if its values are wrong, then \
             run the command again",
            secret.secret,
            state_text(newest.state)
        )));
    }
    let payload = ports
        .secrets
        .access_version(&newest.name)
        .await
        .map_err(read(format!(
            "version {version} of the bundle secret {}",
            secret.secret
        )))?;
    let bundle = Bundle::parse(&payload).map_err(SecretError::Bundle)?;
    // zcd recorded the keys of an older version: the newest one was stored by a command that
    // stopped before recording it (then it holds every recorded key, and maybe more), or by a
    // writer that missed another's change (then a recorded key is missing).
    if let Some(recorded) = found.annotations.get(ANNOTATION_KEYS_VERSION)
        && recorded != version
    {
        let missing: Vec<String> = bundle_keys(found, recorded)
            .unwrap_or_default()
            .into_iter()
            .filter(|key| !bundle.contains(key))
            .collect();
        if !missing.is_empty() {
            return Err(SecretError::Bundle(format!(
                "the newest version {version} of the bundle secret {} lacks {}, which zcd \
                 recorded for version {recorded}: it was stored by a change that missed another \
                 one, or outside zcd. Check it in the Google Cloud console (Secret Manager); if \
                 version {recorded} is the bundle you want, destroy version {version} there, \
                 then run the command again",
                secret.secret,
                missing.join(", ")
            )));
        }
        return Ok((bundle, seen));
    }
    if let Some(recorded) = bundle_keys(found, version)
        && recorded != bundle.keys()
    {
        return Err(SecretError::Bundle(format!(
            "version {version} of the bundle secret {} holds other keys than zcd recorded for \
             it (it was changed outside zcd): check it in the Google Cloud console before \
             changing it with zcd",
            secret.secret
        )));
    }
    Ok((bundle, seen))
}

/// After `add_version` stored `version` of a bundle whose highest version number was `seen` when
/// it was read: another version between the two means a concurrent change, which this new
/// version does not contain. The new version is then destroyed at once (nothing pins it: its
/// keys were never recorded), so a rerun builds on the other change.
async fn check_no_concurrent_change(
    ports: AppSecretPorts<'_>,
    secret: &SecretName,
    seen: u64,
    version: &str,
) -> Result<(), SecretError> {
    let low = seen;
    let high = version_number(version);
    let versions = ports
        .secrets
        .list_versions(secret)
        .await
        .map_err(read(format!("the versions of secret {}", secret.secret)))?;
    if versions.iter().any(|found| {
        let number = version_number(&found.name.version);
        number > low && number < high
    }) {
        let destroyed = ports
            .secrets
            .destroy_version(&SecretVersionName {
                secret: secret.clone(),
                version: version.to_owned(),
            })
            .await;
        return Err(SecretError::Concurrent {
            secret: secret.secret.clone(),
            version: version.to_owned(),
            destroyed: destroyed.is_ok(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// zcd secret set
// ---------------------------------------------------------------------------------------------

/// What `zcd secret set` found before it asks for the value (read-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCheck {
    pub secret: SecretName,
    /// The secret exists (and is zcd's for the app).
    pub exists: bool,
    /// Its versions that are not destroyed, oldest first.
    pub active: Vec<String>,
    /// The live production service(s), if any.
    pub live: Option<String>,
    /// The versions of the secret a live template or serving revision reads (see
    /// [`Used::keep`]).
    pub used: BTreeSet<String>,
    /// A revision refers to a secret of this name by project number: nothing of it is destroyed.
    pub by_project_number: bool,
    /// The app's own runtime account exists (and is zcd's).
    pub account_exists: bool,
    /// Active versions of the zcd projects on the billing account.
    pub counted: Observed<Vec<(ProjectId, usize)>>,
    /// `[secrets]` of zcd.toml lists the name; `None` without the app's zcd.toml.
    pub listed: Option<bool>,
    /// Where the value goes.
    pub mode: SecretsMode,
    /// The env var name.
    pub name: String,
    /// Bundle mode: the key names the bundle's newest version records (`None` when not
    /// recorded, or no bundle yet).
    pub keys: Option<Vec<String>>,
    /// The value is also kept in the other mode's secret (`zcd-<app>-<NAME>` in bundle mode, a
    /// key of the bundle in separate mode): left there, to delete by hand after the switch.
    pub other_mode: Option<String>,
}

impl SetCheck {
    /// Active versions this `set` adds: after it, the versions a live service reads stay with
    /// the new one, every other older one is destroyed. 1 for a new secret, and also when the
    /// service keeps its version until `zcd deploy`.
    pub fn adds(&self) -> usize {
        (self.kept_for_live().len() + 1).saturating_sub(self.active.len())
    }

    /// The active versions a live service reads: they stay until `zcd deploy` moves it.
    pub fn kept_for_live(&self) -> Vec<&str> {
        self.active
            .iter()
            .filter(|version| self.used.contains(*version))
            .map(String::as_str)
            .collect()
    }

    /// `true` when storing needs `--accept-cost`: a new active version over the free ones, or
    /// a new one while the count cannot be read.
    pub fn needs_accept_cost(&self) -> bool {
        if self.adds() == 0 {
            return false;
        }
        match &self.counted {
            Observed::Ok(counts) => {
                counts.iter().map(|(_, count)| count).sum::<usize>() + self.adds()
                    > FREE_SECRET_VERSIONS
            }
            _ => true,
        }
    }

    /// The free-tier line: how many of the free versions the zcd projects use and what this
    /// `set` changes.
    pub fn cost_note(&self) -> String {
        let others = "secrets of other projects on the same billing account use the same free \
                      versions, and zcd counts only the zcd projects it can read";
        let Observed::Ok(counts) = &self.counted else {
            let why = match &self.counted {
                Observed::Denied(why) | Observed::Failed(why) | Observed::NotApplicable(why) => {
                    why.as_str()
                }
                Observed::Ok(_) => "",
            };
            return format!(
                "Secret Manager: cannot count the active secret versions ({why}). Google gives \
                 each billing account {FREE_SECRET_VERSIONS} free active versions; each further \
                 one costs {PRICE_PER_VERSION}; {others}."
            );
        };
        let used: usize = counts.iter().map(|(_, count)| count).sum();
        let parts: Vec<String> = counts
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(project, count)| format!("{project}: {count}"))
            .collect();
        let in_projects = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        let after = used + self.adds();
        let what = match self.mode {
            SecretsMode::Separate => "this secret",
            SecretsMode::Bundle => "the bundle",
        };
        let kept = self.kept_for_live();
        let change = if !self.exists {
            match self.mode {
                SecretsMode::Separate => {
                    format!("This new secret adds one active version, so {after} will be in use")
                }
                SecretsMode::Bundle => format!(
                    "The new bundle adds one active version for all secrets of the app, so \
                     {after} will be in use"
                ),
            }
        } else if kept.is_empty() && self.adds() == 0 {
            format!("Replacing the value keeps one active version of {what}")
        } else if kept.is_empty() {
            format!(
                "{} has no active version left, so the new value adds one: {after} will be in use",
                if self.mode == SecretsMode::Separate {
                    "This secret"
                } else {
                    "The bundle"
                }
            )
        } else if self.adds() > 0 {
            format!(
                "The live service keeps reading version(s) {} until `zcd deploy` moves it to \
                 the new value, so {what} has one more active version until then: {after} will \
                 be in use",
                kept.join(", ")
            )
        } else {
            format!(
                "The live service keeps reading version(s) {} until `zcd deploy`, so {what} \
                 keeps {} active version(s) until then",
                kept.join(", "),
                kept.len() + 1
            )
        };
        let over = if after > FREE_SECRET_VERSIONS && self.adds() > 0 {
            format!(" That is more than the free ones: each further one costs {PRICE_PER_VERSION}.")
        } else {
            String::new()
        };
        format!(
            "Secret Manager: {used} of the {FREE_SECRET_VERSIONS} free active secret versions \
             of the billing account are in use in the zcd projects{in_projects}; {others}. \
             {change}.{over}"
        )
    }

    /// What storing will do, in order.
    pub fn steps(&self, project: &ProjectId, app: &str) -> Vec<String> {
        let account = app_runtime_account(project, app).email();
        let mut steps = Vec::new();
        if !self.account_exists {
            steps.push(format!(
                "create the service account {account} (\"zcd runtime of {app}\"): the app's own \
                 runtime account, the only one that may read its secrets, and let the kill \
                 switch act as it"
            ));
        }
        let purpose = match self.mode {
            SecretsMode::Separate => PURPOSE_APP_SECRET,
            SecretsMode::Bundle => PURPOSE_BUNDLE,
        };
        if !self.exists {
            steps.push(format!(
                "create secret {} (labels {LABEL_PROJECT}={app}, {LABEL_PURPOSE}={purpose})",
                self.secret.secret
            ));
        }
        steps.push(format!(
            "let only {account} read it ({ROLE_SECRET_ACCESSOR}; any other binding on the secret \
             is removed)"
        ));
        match self.mode {
            SecretsMode::Separate => steps.push(format!(
                "store the value as a new version of {} (it is never printed)",
                self.secret.secret
            )),
            SecretsMode::Bundle => {
                let how = match &self.keys {
                    Some(keys) if keys.contains(&self.name) => "replaced",
                    Some(_) => "added",
                    None if self.active.is_empty() => "as its first key",
                    None => "added or replaced",
                };
                steps.push(format!(
                    "read the current bundle into memory and store it with {} {how} as a new \
                     version of {} (values are never printed; the version records only the key \
                     names)",
                    self.name, self.secret.secret
                ));
            }
        }
        let kept = self.kept_for_live();
        let old: Vec<&String> = self
            .active
            .iter()
            .filter(|version| !kept.contains(&version.as_str()))
            .collect();
        if !old.is_empty() {
            steps.push(format!(
                "destroy version(s) {}",
                old.iter()
                    .map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.by_project_number {
            steps.push(by_number_note(&self.secret.secret));
        }
        if let (false, Some(service)) = (kept.is_empty(), &self.live) {
            steps.push(format!(
                "keep version(s) {}: service {service} reads them until `zcd deploy` moves it to \
                 the new value (that deploy destroys them)",
                kept.join(", ")
            ));
        }
        steps
    }
}

/// What a successful [`store_secret_value`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDone {
    pub secret: SecretName,
    /// The new version.
    pub version: String,
    /// Versions destroyed now.
    pub destroyed: Vec<String>,
    /// The versions kept for the live service until the next deploy.
    pub kept_for_live: Vec<String>,
    /// The live production service, if any.
    pub service: Option<String>,
    /// Executed steps, in order.
    pub done: Vec<String>,
    /// Bundle mode: this `set` stored the app's first bundle (the app needs a loader).
    pub new_bundle: bool,
    /// Bundle mode: the key names the bundle holds now.
    pub keys: Vec<String>,
}

/// `zcd secret set` before the value is read: checks the names, the project, the app's account
/// and the secret, reads what the live service pins, counts the free versions. Refuses a new
/// secret over the free versions (or with a count it cannot read) unless `accept_cost`.
pub async fn check_set(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
    accept_cost: bool,
) -> Result<SetCheck, SecretError> {
    check_target(target, Names::Store)?;
    check_project(ports, target).await?;
    let secret = target.secret();
    let account = app_runtime_account(&target.project, &target.app);
    let account_exists = match ports
        .iam
        .get_service_account(&account)
        .await
        .map_err(read(format!("service account {}", account.email())))?
    {
        None => false,
        Some(found) if is_apps_account(&found, &target.app) => true,
        Some(found) => {
            return Err(SecretError::ForeignAccount {
                account: account.email(),
                app: target.app.clone(),
                found: found.display_name,
            });
        }
    };
    let found = own_secret(ports, target, &secret).await?;
    let live = live(ports, &target.project, &target.app).await?;
    let used = live.used(&secret);
    let counted =
        secret_versions_in_zcd_projects(ports.projects, ports.secrets, &target.project).await;
    let keys = match (&found, target.mode) {
        (Some((found, versions)), SecretsMode::Bundle) => {
            newest(versions).and_then(|newest| bundle_keys(found, &newest.name.version))
        }
        _ => None,
    };
    let check = SetCheck {
        exists: found.is_some(),
        active: found
            .as_ref()
            .map(|(_, versions)| active(versions))
            .unwrap_or_default(),
        by_project_number: used.by_project_number,
        // A reference through an alias such as `latest` moves to the version this write adds:
        // the one it reads now is not kept for it (the cleanup destroys it).
        used: Used {
            alias: false,
            ..used
        }
        .keep(
            found
                .as_ref()
                .map(|(_, versions)| versions.as_slice())
                .unwrap_or(&[]),
        ),
        secret,
        live: live.service(),
        account_exists,
        counted,
        listed: target.listed(&target.name),
        mode: target.mode,
        name: target.name.clone(),
        keys,
        other_mode: other_mode(ports, target).await?,
    };
    if check.needs_accept_cost() && !accept_cost {
        return Err(SecretError::CostNotAccepted {
            note: check.cost_note(),
            separate: target.mode == SecretsMode::Separate,
        });
    }
    Ok(check)
}

/// Where the other mode keeps `target.name`, if it does: the separate secret in bundle mode, the
/// bundle (as far as its annotations tell) in separate mode.
async fn other_mode(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
) -> Result<Option<String>, SecretError> {
    let other = SecretTarget {
        mode: match target.mode {
            SecretsMode::Separate => SecretsMode::Bundle,
            SecretsMode::Bundle => SecretsMode::Separate,
        },
        ..target.clone()
    };
    let secret = other.secret();
    let Some(found) = ports
        .secrets
        .get_secret(&secret)
        .await
        .map_err(read(format!("secret {}", secret.secret)))?
    else {
        return Ok(None);
    };
    if !other.owns(&found) {
        return Ok(None);
    }
    let holds = match other.mode {
        SecretsMode::Separate => true,
        SecretsMode::Bundle => found
            .annotations
            .get(ANNOTATION_KEYS)
            .is_some_and(|keys| keys.split(',').any(|key| key == target.name)),
    };
    Ok(holds.then_some(secret.secret))
}

/// `zcd secret set` once the value is read ([`check_value`]): creates the app's account and lets
/// the kill switch act as it, creates the secret, sets its policy to the account alone, adds the
/// value as a new version, then destroys every older version except the one the live service
/// pins. Each step is re-checked against the live state first ([`check_set`] runs again).
pub async fn store_secret_value(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
    accept_cost: bool,
    value: &SecretValue,
) -> Result<SetDone, SecretError> {
    check_value(value).map_err(SecretError::Invalid)?;
    let check = check_set(ports, target, accept_cost).await?;
    // Bundle mode: the new payload is built (and refused when too large) before anything is
    // written.
    let bundle = match target.mode {
        SecretsMode::Separate => None,
        SecretsMode::Bundle => {
            let (mut bundle, read) = match own_secret(ports, target, &check.secret).await? {
                Some((found, versions)) => read_bundle(ports, &found, &versions).await?,
                None => (Bundle::default(), 0),
            };
            bundle
                .insert(&target.name, value)
                .map_err(SecretError::Bundle)?;
            let payload = bundle.to_value().map_err(SecretError::Bundle)?;
            Some((bundle, payload, read))
        }
    };
    let payload = bundle.as_ref().map_or(value, |(_, payload, _)| payload);
    let account = app_runtime_account(&target.project, &target.app);
    let created: Vec<String> = if check.account_exists {
        Vec::new()
    } else {
        vec![account.email()]
    };
    let mut done = Vec::new();
    let step = |text: &str, done: &[String], source: PortError| SecretError::StepFailed {
        step: text.to_owned(),
        done: done.to_vec(),
        source,
    };
    if !check.account_exists {
        let text = format!("create the service account {}", account.email());
        create_app_account(
            ports.iam,
            &account,
            &target.app,
            &account_purpose(&target.app),
        )
        .await
        .map_err(|err| step(&text, &done, err))?;
        done.push(text);
    }
    let text = format!(
        "let the kill switch act as {} ({ROLE_SA_USER})",
        account.email()
    );
    let killswitch = killswitch_member(&target.project);
    retry_new_account(ports, &created, &account, || {
        allow_kill_switch(ports.iam, &account, &killswitch)
    })
    .await
    .map_err(|err| step(&text, &done, err))?;
    done.push(text);
    if !check.exists {
        let text = format!("create secret {}", check.secret.secret);
        create_secret(ports.secrets, target)
            .await
            .map_err(|err| step(&text, &done, err))?;
        done.push(text);
    }
    let text = format!(
        "let only {} read secret {}",
        account.email(),
        check.secret.secret
    );
    let member = account.member();
    retry_new_account(ports, &created, &account, || {
        restrict_access(ports.secrets, &check.secret, &member)
    })
    .await
    .map_err(|err| step(&text, &done, err))?;
    done.push(text);
    let text = match target.mode {
        SecretsMode::Separate => format!(
            "store the value as a new version of {}",
            check.secret.secret
        ),
        SecretsMode::Bundle => format!(
            "store the bundle with {} as a new version of {}",
            target.name, check.secret.secret
        ),
    };
    let SecretVersionName { version, .. } = ports
        .secrets
        .add_version(&check.secret, payload)
        .await
        .map_err(|err| step(&text, &done, err))?;
    done.push(format!("{text}: version {version}"));
    if let Some((bundle, _, read)) = &bundle {
        check_no_concurrent_change(ports, &check.secret, *read, &version).await?;
        let text = format!(
            "record the key names of version {version} on {}",
            check.secret.secret
        );
        ports
            .secrets
            .merge_annotations(&check.secret, &keys_annotations(bundle, &version))
            .await
            .map_err(|err| step(&text, &done, err))?;
        done.push(text);
    }
    let text = format!("destroy the older versions of {}", check.secret.secret);
    let destroyed = destroy_older(
        ports.secrets,
        ports.run,
        &target.project,
        &target.app,
        &check.secret,
        &version,
    )
    .await
    .map_err(|err| step(&text, &done, err))?;
    if !destroyed.is_empty() {
        done.push(format!("destroyed version(s) {}", destroyed.join(", ")));
    }
    // What a live service still reads, now: it stays until `zcd deploy`.
    let live = live(ports, &target.project, &target.app)
        .await
        .map_err(|err| match err {
            SecretError::Read { source, .. } => step("read the live service", &done, source),
            other => other,
        })?;
    let versions = ports
        .secrets
        .list_versions(&check.secret)
        .await
        .map_err(|err| step("read the versions again", &done, err))?;
    // Separate mode: a version newer than this one means another `zcd secret set` of the same
    // name ran at the same time; its value is the current one and its cleanup destroys this
    // version (bundle mode catches the overlap in `check_no_concurrent_change`).
    if target.mode == SecretsMode::Separate
        && let Some(newer) = versions
            .iter()
            .map(|found| &found.name.version)
            .filter(|found| version_number(found) > version_number(&version))
            .max_by_key(|found| version_number(found))
    {
        let state = versions
            .iter()
            .find(|found| found.name.version == version)
            .map_or(SecretVersionState::Destroyed, |found| found.state);
        return Err(SecretError::Superseded {
            secret: check.secret.secret,
            version,
            newer: newer.clone(),
            destroyed: state != SecretVersionState::Enabled,
        });
    }
    let kept_for_live = live
        .used(&check.secret)
        .keep(&versions)
        .into_iter()
        .filter(|kept| *kept != version && !destroyed.contains(kept))
        .collect();
    Ok(SetDone {
        secret: check.secret,
        version,
        destroyed,
        kept_for_live,
        service: live.service(),
        done,
        new_bundle: bundle.is_some() && check.active.is_empty(),
        keys: bundle
            .map(|(bundle, _, _)| bundle.keys())
            .unwrap_or_default(),
    })
}

/// Runs `call` and repeats it while Google does not see an account this run just created yet
/// (a policy naming it is refused with 400 "does not exist", its own policy may answer 404).
async fn retry_new_account<F, Fut>(
    ports: AppSecretPorts<'_>,
    created: &[String],
    account: &ServiceAccountName,
    call: F,
) -> Result<(), PortError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), PortError>>,
{
    let mut attempt = 1;
    loop {
        match call().await {
            Err(err)
                if names_new_account(&err, created) && attempt < BILLING_PROPAGATION_ATTEMPTS =>
            {
                let reason = format!(
                    "the service account {} was just created and is not visible yet: waiting {} \
                     s ({attempt}/{})",
                    account.email(),
                    BILLING_PROPAGATION_PAUSE.as_secs(),
                    BILLING_PROPAGATION_ATTEMPTS - 1
                );
                attempt += 1;
                ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
            }
            other => return other,
        }
    }
}

/// Creates the secret of `target`; one created at the same moment by someone else is used only
/// when it is zcd's for the target.
async fn create_secret(secrets: &dyn SecretsApi, target: &SecretTarget) -> Result<(), PortError> {
    let secret = target.secret();
    let app = &target.app;
    match secrets.create_secret(&secret, &target.labels()).await {
        Ok(_) => Ok(()),
        Err(PortError::AlreadyExists { .. }) => match secrets.get_secret(&secret).await? {
            Some(found) if target.owns(&found) => Ok(()),
            _ => Err(PortError::FailedPrecondition {
                message: format!(
                    "secret {} was created meanwhile without zcd's labels for {app}",
                    secret.secret
                ),
            }),
        },
        Err(err) => Err(err),
    }
}

/// Sets the secret's policy to one unconditional `secretAccessor` binding for `member`, with the
/// etag of the read (re-read after a concurrent change).
async fn restrict_access(
    secrets: &dyn SecretsApi,
    secret: &SecretName,
    member: &Principal,
) -> Result<(), PortError> {
    let wanted = vec![IamBinding {
        role: ROLE_SECRET_ACCESSOR.to_owned(),
        members: vec![member.clone()],
        condition: None,
    }];
    let mut attempt = 1;
    loop {
        let read = secrets.get_secret_policy(secret).await?;
        if read.bindings == wanted {
            return Ok(());
        }
        let policy = IamPolicy {
            version: read.version,
            etag: read.etag,
            bindings: wanted.clone(),
        };
        match secrets.set_secret_policy(secret, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// zcd secret ls
// ---------------------------------------------------------------------------------------------

/// One app secret as `zcd secret ls` shows it. Never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretListing {
    /// The env var name.
    pub name: String,
    pub secret: String,
    /// The newest version: number, state, creation time.
    pub newest: Option<(String, SecretVersionState, Option<SystemTime>)>,
    /// Versions that are not destroyed.
    pub active: usize,
    /// The version the live production service pins; `None` when it does not use the secret.
    pub attached: Option<String>,
    /// `[secrets]` of zcd.toml lists it; `None` without the app's zcd.toml.
    pub listed: Option<bool>,
}

impl SecretListing {
    /// `enabled`, `disabled` or `destroyed`.
    pub fn state_text(state: SecretVersionState) -> &'static str {
        state_text(state)
    }
}

/// The bundle secret of an app as `zcd secret ls` shows it: key names, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleListing {
    pub secret: String,
    /// The key names its newest version records; `None` when not recorded (changed outside zcd).
    pub keys: Option<Vec<String>>,
    /// The newest version: number, state, creation time.
    pub newest: Option<(String, SecretVersionState, Option<SystemTime>)>,
    /// Versions that are not destroyed.
    pub active: usize,
    /// The version the live production service passes as `ZCD_SECRETS`.
    pub attached: Option<String>,
}

/// What `zcd secret ls` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretList {
    /// The app's separate secrets, by name.
    pub secrets: Vec<SecretListing>,
    /// The app's bundle secret, if any.
    pub bundle: Option<BundleListing>,
    /// The live production service, if any.
    pub service: Option<String>,
    /// Names zcd.toml lists that its mode does not hold.
    pub missing: Vec<String>,
}

/// `zcd secret ls <app>`: the app's secrets (separate and bundle) with their versions and what
/// the live service uses.
pub async fn list_app_secrets(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
) -> Result<SecretList, SecretError> {
    check_target(target, Names::None)?;
    check_project(ports, target).await?;
    let project = &target.project;
    let all = ports
        .secrets
        .list_secrets(project)
        .await
        .map_err(read(format!("the secrets of {project}")))?;
    let live = live(ports, project, &target.app).await?;
    let env = live.template.as_slice();
    let attached = attached_versions(env, project, &target.app);
    let versions_of = |secret: &SecretName| {
        let secret = secret.clone();
        async move {
            match ports.secrets.list_versions(&secret).await {
                Ok(versions) => Ok(Some(versions)),
                Err(PortError::NotFound { .. }) => Ok(None),
                Err(err) => Err(read(format!("the versions of secret {}", secret.secret))(
                    err,
                )),
            }
        }
    };
    let newest_of = |versions: &[SecretVersion]| {
        newest(versions).map(|version| {
            (
                version.name.version.clone(),
                version.state,
                version.create_time,
            )
        })
    };
    let mut secrets = Vec::new();
    let mut bundle = None;
    for secret in &all {
        if bundle_app_of(secret) == Some(target.app.as_str()) {
            let Some(versions) = versions_of(&secret.name).await? else {
                continue;
            };
            bundle = Some(BundleListing {
                secret: secret.name.secret.clone(),
                keys: newest(&versions)
                    .and_then(|newest| bundle_keys(secret, &newest.name.version)),
                newest: newest_of(&versions),
                active: active(&versions).len(),
                attached: bundle_attached(env, project, &target.app),
            });
            continue;
        }
        let Some((app, name)) = app_secret_of(secret) else {
            continue;
        };
        if app != target.app {
            continue;
        }
        let Some(versions) = versions_of(&secret.name).await? else {
            continue;
        };
        secrets.push(SecretListing {
            name: name.to_owned(),
            secret: secret.name.secret.clone(),
            newest: newest_of(&versions),
            active: active(&versions).len(),
            attached: attached.get(name).cloned(),
            listed: target.listed(name),
        });
    }
    secrets.sort_by(|a, b| a.name.cmp(&b.name));
    let known: BTreeSet<String> = match target.mode {
        SecretsMode::Separate => secrets.iter().map(|listing| listing.name.clone()).collect(),
        SecretsMode::Bundle => bundle
            .as_ref()
            .and_then(|bundle| bundle.keys.clone())
            .unwrap_or_default()
            .into_iter()
            .collect(),
    };
    let missing = target
        .manifest
        .as_ref()
        .map(|manifest| {
            manifest
                .secrets
                .names
                .iter()
                .filter(|name| !known.contains(name.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Ok(SecretList {
        secrets,
        bundle,
        service: live.service(),
        missing,
    })
}

// ---------------------------------------------------------------------------------------------
// zcd secret rm (plan/apply)
// ---------------------------------------------------------------------------------------------

/// Body of a `zcd secret rm` plan (`PlanBody::SecretRm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRmSpec {
    pub project: ProjectId,
    pub app: String,
    /// The env var name.
    pub name: String,
    /// `zcd-<app>-<NAME>`, or `zcd-<app>-bundle` in bundle mode.
    pub secret: String,
    /// Versions the secret has (all states).
    pub versions: usize,
    /// Bundle mode: remove the key `name` from the bundle instead of deleting a secret.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bundle: bool,
    /// Bundle mode: `name` is its last key and no live service reads it, so the whole bundle
    /// secret is deleted (it would hold a free version for nothing).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deletes_bundle: bool,
}

impl SecretRmSpec {
    /// The one step.
    pub fn step(&self) -> String {
        if self.deletes_bundle {
            format!(
                "delete the bundle secret {} of app {} in {} with all {} version(s): it holds no \
                 key but {} and no service reads it; its values cannot be restored",
                self.secret, self.app, self.project, self.versions, self.name
            )
        } else if self.bundle {
            format!(
                "remove {} from the bundle secret {} of app {} in {}: store the bundle without it \
                 as a new version and destroy the older versions except the one the live service \
                 uses; its value cannot be restored",
                self.name, self.secret, self.app, self.project
            )
        } else {
            format!(
                "delete secret {} of app {} in {} with all {} version(s); its value cannot be \
                 restored",
                self.secret, self.app, self.project, self.versions
            )
        }
    }
}

/// Result of [`plan_secret_rm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRmPlan {
    pub spec: SecretRmSpec,
    /// Printed with the plan, not part of its id.
    pub notes: Vec<String>,
    pub stored: StoredPlan,
}

/// What the plan depends on: the secret, its versions, its recorded keys (bundle mode), and
/// whether the live service uses it.
#[derive(Debug, Serialize)]
struct RmObserved {
    secret: String,
    versions: Vec<(String, &'static str)>,
    keys: Option<Vec<String>>,
    service: Option<String>,
    /// The versions a live template or serving revision reads.
    used: Vec<String>,
}

async fn observe_rm(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
) -> Result<RmObserved, SecretError> {
    check_target(target, Names::Remove)?;
    check_project(ports, target).await?;
    let secret = target.secret();
    let not_found = || SecretError::NotFound {
        project: target.project.clone(),
        app: target.app.clone(),
        name: target.name.clone(),
    };
    let (found, versions) = own_secret(ports, target, &secret)
        .await?
        .ok_or_else(not_found)?;
    let keys = match target.mode {
        SecretsMode::Separate => None,
        SecretsMode::Bundle => {
            let keys = newest(&versions)
                .and_then(|newest| bundle_keys(&found, &newest.name.version))
                .ok_or_else(|| {
                    SecretError::Bundle(format!(
                        "the bundle secret {} does not record which keys its newest version \
                         holds (changed outside zcd): store a value with `zcd secret set` first",
                        secret.secret
                    ))
                })?;
            // An empty bundle (its last key went while a service still read it) can go by any
            // name once nothing reads it.
            if !keys.is_empty() && !keys.contains(&target.name) {
                return Err(not_found());
            }
            Some(keys)
        }
    };
    let mut listed: Vec<(String, &'static str)> = versions
        .iter()
        .map(|version| (version.name.version.clone(), state_text(version.state)))
        .collect();
    listed.sort_by_key(|(version, _)| version_number(version));
    let live = live(ports, &target.project, &target.app).await?;
    Ok(RmObserved {
        used: live.used(&secret).keep(&versions).into_iter().collect(),
        secret: secret.secret,
        versions: listed,
        keys,
        service: live.service(),
    })
}

/// Separate mode: deleting a secret a live template or serving revision reads would stop new
/// instances. Removing a key from the bundle keeps the versions they read.
fn refuse_attached(target: &SecretTarget, obs: &RmObserved) -> Result<(), SecretError> {
    let empty_bundle = obs.keys.as_ref().is_some_and(Vec::is_empty);
    if (target.mode == SecretsMode::Bundle && !empty_bundle) || obs.used.is_empty() {
        return Ok(());
    }
    Err(SecretError::StillAttached {
        service: obs.service.clone().unwrap_or_else(|| target.app.clone()),
        secret: obs.secret.clone(),
        name: target.name.clone(),
        version: obs.used.join(", "),
    })
}

/// Bundle mode: `name` is the bundle's last key, or it has none left, and nothing reads it.
fn deletes_bundle(target: &SecretTarget, obs: &RmObserved) -> bool {
    target.mode == SecretsMode::Bundle
        && obs.used.is_empty()
        && obs
            .keys
            .as_ref()
            .is_some_and(|keys| keys.is_empty() || (keys.len() == 1 && keys[0] == target.name))
}

/// `zcd secret rm <app> <NAME>`: only reads, then stores a plan that deletes the secret with all
/// its versions (separate mode, refused while the live service uses it) or removes the key from
/// the bundle (bundle mode).
pub async fn plan_secret_rm(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<SecretRmPlan, SecretError> {
    let obs = observe_rm(ports, target).await?;
    refuse_attached(target, &obs)?;
    let spec = SecretRmSpec {
        project: target.project.clone(),
        app: target.app.clone(),
        name: target.name.clone(),
        secret: obs.secret.clone(),
        versions: obs.versions.len(),
        bundle: target.mode == SecretsMode::Bundle,
        deletes_bundle: deletes_bundle(target, &obs),
    };
    let mut notes = Vec::new();
    if target.listed(&target.name) == Some(true) {
        notes.push(format!(
            "zcd.toml still lists {} in [secrets]: the next `zcd deploy` refuses until you remove \
             it there",
            target.name
        ));
    }
    let snapshot = StateSnapshot::of(&obs).map_err(PlanError::from)?;
    let stored = store_plan(
        &target.project,
        PlanBody::SecretRm(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(SecretRmPlan {
        spec,
        notes,
        stored,
    })
}

fn target_of(spec: &SecretRmSpec) -> SecretTarget {
    SecretTarget {
        project: spec.project.clone(),
        app: spec.app.clone(),
        name: spec.name.clone(),
        manifest: None,
        mode: if spec.bundle {
            SecretsMode::Bundle
        } else {
            SecretsMode::Separate
        },
    }
}

/// Plan-digest observer for `zcd apply` of a `secret-rm` plan.
pub struct SecretRmState<'a> {
    ports: AppSecretPorts<'a>,
}

impl<'a> SecretRmState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: AppSecretPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for SecretRmState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::SecretRm(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "secret-rm",
                found: body.kind(),
            });
        };
        let obs = observe_rm(self.ports, &target_of(spec))
            .await
            .map_err(|err| match err {
                SecretError::Read { source, .. } => StateError::Port(source),
                other => StateError::Encode(other.to_string()),
            })?;
        StateSnapshot::of(&obs)
    }
}

/// What a successful [`apply_secret_rm`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRmApplied {
    pub spec: SecretRmSpec,
    /// Bundle mode: the new version of the bundle without the key.
    pub version: Option<String>,
    /// Why the used plan file could not be deleted, when it could not.
    pub plan_left: Option<String>,
}

/// `zcd apply <plan-id>` for a `secret-rm` plan: re-checks project, lifetime and drift, refuses
/// while the live service uses a separate secret, then deletes it, or stores the bundle without
/// the key.
pub async fn apply_secret_rm(
    ports: AppSecretPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<SecretRmApplied, SecretError> {
    let plan = load_plan(store, id)?;
    let PlanBody::SecretRm(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "secret-rm",
            found: plan.body.kind(),
        }
        .into());
    };
    if spec.project != plan.project {
        return Err(SecretError::PlanMismatch { id: id.clone() });
    }
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &SecretRmState::new(ports),
        now,
    )
    .await?;
    let secret_target = target_of(spec);
    let obs = observe_rm(ports, &secret_target).await?;
    refuse_attached(&secret_target, &obs)?;
    if obs.secret != spec.secret || deletes_bundle(&secret_target, &obs) != spec.deletes_bundle {
        return Err(SecretError::PlanMismatch { id: id.clone() });
    }
    let failed = |source| SecretError::StepFailed {
        step: spec.step(),
        done: Vec::new(),
        source,
    };
    let result = if spec.bundle && !spec.deletes_bundle {
        remove_from_bundle(ports, &secret_target).await.map(Some)
    } else {
        ports
            .secrets
            .delete_secret(&secret_target.secret())
            .await
            .or_else(|err| match err {
                PortError::NotFound { .. } => Ok(()),
                err => Err(err),
            })
            .map(|()| None)
            .map_err(failed)
    };
    let plan_left = store.remove(id).err().map(|err| err.to_string());
    result.map(|version| SecretRmApplied {
        spec: (**spec).clone(),
        version,
        plan_left,
    })
}

/// Stores the bundle without `target.name` as a new version, records its keys, and destroys the
/// older versions no live service reads; returns the new version.
async fn remove_from_bundle(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
) -> Result<String, SecretError> {
    let secret = target.secret();
    let not_found = || SecretError::NotFound {
        project: target.project.clone(),
        app: target.app.clone(),
        name: target.name.clone(),
    };
    let (found, versions) = own_secret(ports, target, &secret)
        .await?
        .ok_or_else(not_found)?;
    let (mut bundle, read) = read_bundle(ports, &found, &versions).await?;
    if !bundle.remove(&target.name) {
        return Err(not_found());
    }
    let payload = bundle.to_value().map_err(SecretError::Bundle)?;
    let mut done = Vec::new();
    let step = |text: String, done: &[String], source: PortError| SecretError::StepFailed {
        step: text,
        done: done.to_vec(),
        source,
    };
    let text = format!(
        "store the bundle without {} as a new version of {}",
        target.name, secret.secret
    );
    let SecretVersionName { version, .. } = ports
        .secrets
        .add_version(&secret, &payload)
        .await
        .map_err(|err| step(text.clone(), &done, err))?;
    done.push(format!("{text}: version {version}"));
    check_no_concurrent_change(ports, &secret, read, &version).await?;
    ports
        .secrets
        .merge_annotations(&secret, &keys_annotations(&bundle, &version))
        .await
        .map_err(|err| {
            step(
                format!("record the key names of version {version}"),
                &done,
                err,
            )
        })?;
    done.push(format!("recorded the key names of version {version}"));
    destroy_older(
        ports.secrets,
        ports.run,
        &target.project,
        &target.app,
        &secret,
        &version,
    )
    .await
    .map_err(|err| {
        step(
            format!("destroy the older versions of {}", secret.secret),
            &done,
            err,
        )
    })?;
    Ok(version)
}
