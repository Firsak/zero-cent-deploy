//! `zcd firestore init`: the Firestore `(default)` database of an `api-firestore` app, the app's
//! access to it and the database's security rules.
//!
//! **Why a command of its own.** The location of a Firestore database can never change once it
//! exists, so creating it is the one irreversible step of the recipe. It is a person's plan with
//! an explicit consent (`--accept-location <region>`, like `--accept-hard-stop` of `zcd init`),
//! never part of a deploy: CI never creates it, and a deploy of an existing service runs without
//! a plan. The same command repairs a setup later (a removed role, a deleted database).
//!
//! **Steps**, in order:
//! 1. enable the Firestore and Firebase Rules APIs when they are off (only projects with an
//!    `api-firestore` app need them, so `zcd init` does not enable them);
//! 2. create the app's own runtime account ([`super::app_account`]) and let the kill switch act
//!    as it (closing the service patches it);
//! 3. grant that account `roles/datastore.user` on the project (read-modify-write with the
//!    etag). Firestore has no per-database IAM zcd can rely on for `(default)`, so the role is
//!    project-wide; only the app's own account holds it, never the shared `zcd-run`;
//! 4. create the `(default)` database in native mode, in the service's region, with delete
//!    protection on, when there is none. Only `(default)` gets Firestore's free quota, so zcd
//!    never creates a named database; an existing `(default)` without delete protection gets it;
//! 5. release deny-all security rules for `(default)` (`cloud.firestore`) unless `--keep-rules`:
//!    the project has Firebase (Hosting), so anyone with its public web config could reach
//!    Firestore from a browser unless the rules deny it. The service's access goes through IAM,
//!    which the rules do not apply to.
//!
//! **Consent.** A plan that creates the database is refused unless `--accept-location` repeats
//! the region it would be created in. An existing `(default)` in another location than the
//! service region (every request crosses regions: slower, and what Google bills for that traffic
//! is not verified) needs `--accept-location <its location>` before anything is planned for it.
//! In a shared project every `api-firestore` app uses the same `(default)` database and sees the
//! others' data: the plan says so; only `--isolated` gives an app a database of its own.
//!
//! **0 changes** when the APIs are on, the account exists and is zcd's, the kill switch may act
//! as it, it holds `roles/datastore.user`, `(default)` exists in native mode with delete
//! protection, and the release `cloud.firestore` points at zcd's deny-all ruleset (or
//! `--keep-rules`). The plan's digest covers all of that, so `zcd apply` refuses a plan made
//! against another state.
//!
//! `zcd down` never deletes the database unless asked (`--delete-data`), and the budget kill
//! switch closes the service but not the database (its data stays).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::app_account::{
    app_of_account, app_runtime_account, create_app_account, is_apps_account, killswitch_member,
};
use crate::manifest::{Manifest, Recipe};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, store_plan, verify_for_apply,
};
use crate::ports::{
    EnvValue, EnvVar, FirestoreApi, IamApi, IamPolicy, NewDatabase, PortError, Principal,
    ProjectId, ProjectsApi, RulesFile, ServiceAccountName, ServiceUsageApi,
};
use crate::reconcile::deploy::isolation_mismatch;
use crate::reconcile::down::check_app;
use crate::reconcile::init::{
    DEFAULT_REGION, HOST_ISOLATED, HOST_SHARED, LABEL_APP, LABEL_HOST, LABEL_REGION, ROLE_SA_USER,
    names_new_account,
};
use crate::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, Pause};

/// ID of a project's default database: the only one with Firestore's free quota.
pub const DEFAULT_DATABASE: &str = "(default)";
/// `type` of a Firestore database in native mode.
pub const NATIVE_MODE: &str = "FIRESTORE_NATIVE";
/// The role the app's own account holds on the project: read and write Firestore data.
pub const ROLE_DATASTORE_USER: &str = "roles/datastore.user";
/// Project roles that read or write Firestore data (`roles/owner` and `roles/editor` include
/// that too, but every project has an owner, so the audit looks at these only).
pub const DATA_ROLES: [&str; 3] = [
    ROLE_DATASTORE_USER,
    "roles/datastore.owner",
    "roles/datastore.viewer",
];
/// The project owner role: its members can do everything anyway, so zcd does not count them as
/// users of the database.
pub const ROLE_OWNER: &str = "roles/owner";
/// Broad project roles that include reading and writing Firestore data: on a service account
/// they give whatever runs as it the data too.
pub const BROAD_DATA_ROLES: [&str; 3] = [
    "roles/editor",
    "roles/firebase.admin",
    "roles/datastore.importExportAdmin",
];
/// Firestore API.
pub const FIRESTORE_API: &str = "firestore.googleapis.com";
/// Firebase Rules API (security rules of Firestore).
pub const RULES_API: &str = "firebaserules.googleapis.com";
/// The release that holds the security rules of the `(default)` database.
pub const RULES_RELEASE: &str = "cloud.firestore";
/// File name of zcd's ruleset.
pub const RULES_FILE: &str = "firestore.rules";
/// zcd's security rules: no client may read or write anything. The service reaches Firestore
/// through IAM, which the rules do not apply to.
pub const DENY_ALL_RULES: &str = "rules_version = '2';\n\
service cloud.firestore {\n  \
match /databases/{database}/documents {\n    \
match /{document=**} {\n      \
allow read, write: if false;\n    \
}\n  \
}\n\
}\n";
/// Env var with the project ID the client libraries use.
pub const ENV_PROJECT: &str = "GOOGLE_CLOUD_PROJECT";
/// Env var naming the database the app uses.
pub const ENV_DATABASE: &str = "FIRESTORE_DATABASE";
/// Regions where Firestore can create a database, from Google's Firestore locations page
/// (cloud.google.com/firestore/docs/locations, read 2026-11-13). A region Google added later
/// is refused until zcd knows it (safe: nothing is created in it). Multi-regions (`eur3`, `nam5`, ...) are not listed: zcd
/// creates the database in the service's region only.
pub const FIRESTORE_REGIONS: [&str; 43] = [
    "africa-south1",
    "asia-east1",
    "asia-east2",
    "asia-northeast1",
    "asia-northeast2",
    "asia-northeast3",
    "asia-south1",
    "asia-south2",
    "asia-southeast1",
    "asia-southeast2",
    "asia-southeast3",
    "australia-southeast1",
    "australia-southeast2",
    "europe-central2",
    "europe-north1",
    "europe-north2",
    "europe-southwest1",
    "europe-west1",
    "europe-west10",
    "europe-west12",
    "europe-west2",
    "europe-west3",
    "europe-west4",
    "europe-west6",
    "europe-west8",
    "europe-west9",
    "me-central1",
    "me-central2",
    "me-west1",
    "northamerica-northeast1",
    "northamerica-northeast2",
    "northamerica-south1",
    "southamerica-east1",
    "southamerica-west1",
    "us-central1",
    "us-east1",
    "us-east4",
    "us-east5",
    "us-south1",
    "us-west1",
    "us-west2",
    "us-west3",
    "us-west4",
];
/// What only the app's own account may do (its description).
const ACCOUNT_PURPOSE: &str =
    "the only zcd account with roles/datastore.user on the project (Firestore data)";
/// How often a policy write is retried after a concurrent change (etag).
const IAM_ATTEMPTS: u32 = 3;
/// Attempts while a just-enabled API still answers `SERVICE_DISABLED`.
const API_ATTEMPTS: u32 = 10;
/// Pause between those attempts: at most 9 pauses, 180 s.
const API_PAUSE: Duration = Duration::from_secs(20);

/// zcd's ruleset as files.
pub fn deny_all_files() -> Vec<RulesFile> {
    vec![RulesFile {
        name: RULES_FILE.to_owned(),
        content: DENY_ALL_RULES.to_owned(),
    }]
}

/// `true` if `files` are zcd's deny-all rules: one file whose content equals [`DENY_ALL_RULES`]
/// apart from whitespace. Any other ruleset may allow something, which zcd cannot tell.
pub fn is_deny_all(files: &[RulesFile]) -> bool {
    let squeeze = |text: &str| text.split_whitespace().collect::<String>();
    matches!(files, [only] if squeeze(&only.content) == squeeze(DENY_ALL_RULES))
}

/// The env vars of an `api-firestore` app's revision: the project and the database. The client
/// libraries use the runtime account's credentials on their own. Empty for every other recipe.
pub fn firestore_env(manifest: &Manifest, project: &ProjectId) -> Vec<EnvVar> {
    if manifest.recipe != Recipe::ApiFirestore {
        return Vec::new();
    }
    vec![
        EnvVar {
            name: ENV_PROJECT.to_owned(),
            value: EnvValue::Literal(project.to_string()),
        },
        EnvVar {
            name: ENV_DATABASE.to_owned(),
            value: EnvValue::Literal(DEFAULT_DATABASE.to_owned()),
        },
    ]
}

/// `(member, role)` of every binding of [`DATA_ROLES`] on a project policy, conditional ones
/// included (a condition still grants access when it holds), sorted.
pub fn data_role_members(policy: &IamPolicy) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = policy
        .bindings
        .iter()
        .filter(|binding| DATA_ROLES.contains(&binding.role.as_str()))
        .flat_map(|binding| {
            binding
                .members
                .iter()
                .map(move |member| (member.0.clone(), binding.role.clone()))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The account ID of `member` when it is a service account of `project` shaped like an app's own
/// account (`serviceAccount:zcd-run-<hash>@<project>.iam.gserviceaccount.com`).
pub fn app_account_of_member(project: &ProjectId, member: &str) -> Option<String> {
    let email = member.strip_prefix("serviceAccount:")?;
    let (id, domain) = email.split_once('@')?;
    (domain == format!("{project}.iam.gserviceaccount.com")
        && super::app_account::is_app_runtime_account_id(id))
    .then(|| id.to_owned())
}

/// Like [`app_account_of_member`], also for the `deleted:` form of a member
/// (`deleted:serviceAccount:<email>?uid=<number>`): the role of a deleted account still marks
/// data it may have written.
pub fn app_account_by_shape(project: &ProjectId, member: &str) -> Option<String> {
    let live = match member.strip_prefix("deleted:") {
        Some(rest) => rest.split_once("?uid=").map_or(rest, |(email, _)| email),
        None => member,
    };
    app_account_of_member(project, live)
}

/// Domains (before `.iam.gserviceaccount.com`) of Google service agents named
/// `service-<project number>@…` that are not `gcp-sa-*`. An agent missing here is only
/// reported as a finding, never excused: safe.
const ROBOT_DOMAINS: [&str; 3] = [
    "compute-system",
    "container-engine-robot",
    "serverless-robot-prod",
];

/// `true` for a Google-managed service agent: `<number>@cloudservices.gserviceaccount.com`
/// (the API agent, editor in every project), `<number>@cloudbuild.gserviceaccount.com`, or
/// `service-<number>@gcp-sa-*.iam.gserviceaccount.com` and the few robot domains above. Google
/// gives them their roles and nothing of the project's own runs as them. The local part must be
/// digits (or `service-` + digits), so an account a user created with a look-alike name is
/// not excused.
pub fn is_google_agent(project: &ProjectId, member: &str) -> bool {
    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
    }
    let Some((local, domain)) = member
        .strip_prefix("serviceAccount:")
        .and_then(|email| email.split_once('@'))
    else {
        return false;
    };
    if digits(local) {
        return domain == "cloudservices.gserviceaccount.com"
            || domain == "cloudbuild.gserviceaccount.com";
    }
    let numbered = local.strip_prefix("service-").is_some_and(digits);
    let robot = domain
        .strip_suffix(".iam.gserviceaccount.com")
        .is_some_and(|name| {
            name != project.as_str()
                && (name.starts_with("gcp-sa-") || ROBOT_DOMAINS.contains(&name))
        });
    numbered && robot
}

/// `text` inside a single-quoted shell word: every `'` becomes `'\''`.
fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The gcloud command that turns delete protection of `(default)` on, in backticks.
pub fn protect_command(project: &ProjectId) -> String {
    format!(
        "`gcloud firestore databases update --database='{DEFAULT_DATABASE}' \
         --delete-protection --project {project}`"
    )
}

/// The gcloud command (in backticks) that removes `member` from one binding of `role` on
/// `project`. A conditional binding is named by its condition: inline when it is plain, else
/// from a file, because gcloud splits `--condition` at commas and a `'` would end the shell
/// quoting; the file's lines are shown. A person's member is printed masked, so the command
/// names it `EMAIL` and says where to read it in full.
pub fn remove_binding_command(
    project: &ProjectId,
    member: &str,
    role: &str,
    condition: Option<&crate::ports::IamCondition>,
) -> String {
    let command = remove_binding_command_for(project, member, role, condition);
    let note =
        crate::redact::member_note(member, &format!("gcloud projects get-iam-policy {project}"));
    format!("{command}{note}")
}

fn remove_binding_command_for(
    project: &ProjectId,
    member: &str,
    role: &str,
    condition: Option<&crate::ports::IamCondition>,
) -> String {
    let base = format!(
        "gcloud projects remove-iam-policy-binding {project} --member={} --role={role}",
        single_quoted(&crate::redact::member_for_command(member))
    );
    let Some(condition) = condition else {
        return format!("`{base}`");
    };
    let fields: Vec<(&str, &str)> = [
        ("expression", Some(condition.expression.as_str())),
        ("title", Some(condition.title.as_str())),
        ("description", condition.description.as_deref()),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|value| (key, value)))
    .collect();
    if fields
        .iter()
        .all(|(_, value)| !value.contains(',') && !value.contains('\''))
    {
        let inline: Vec<String> = fields
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        return format!("`{base} --condition={}`", single_quoted(&inline.join(",")));
    }
    let lines: Vec<String> = fields
        .iter()
        .map(|(key, value)| {
            format!(
                "`{key}: \"{}\"`",
                value.replace('\\', "\\\\").replace('"', "\\\"")
            )
        })
        .collect();
    format!(
        "`{base} --condition-from-file=condition.yaml`, with these lines in condition.yaml: {}",
        lines.join(", ")
    )
}

/// The apps of `project` whose own account (zcd's, by name and hash) holds a role of
/// [`DATA_ROLES`] on `policy`, sorted. Reads the service accounts once.
pub async fn apps_with_data_access(
    iam: &dyn IamApi,
    project: &ProjectId,
    policy: &IamPolicy,
) -> Result<Vec<String>, PortError> {
    let members: BTreeSet<String> = data_role_members(policy)
        .into_iter()
        .filter_map(|(member, _)| app_account_of_member(project, &member))
        .collect();
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let mut apps: Vec<String> = iam
        .list_service_accounts(project)
        .await?
        .iter()
        .filter(|account| members.contains(&account.name.account_id))
        .filter_map(|account| app_of_account(account).map(str::to_owned))
        .collect();
    apps.sort();
    apps.dedup();
    Ok(apps)
}

// ---------------------------------------------------------------------------------------------
// Deploy check
// ---------------------------------------------------------------------------------------------

/// Why an `api-firestore` deploy cannot reach its database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirestoreProblem {
    /// The app's own account does not exist.
    NoAccount { account: String },
    /// An account with that ID exists but is not the one zcd made for the app.
    ForeignAccount { account: String },
    /// The account does not hold `roles/datastore.user` on the project.
    NoRole { account: String },
    /// The kill switch may not act as the account: it could not close the service.
    KillSwitchCannotAct { account: String },
    /// There is no `(default)` database (or the Firestore API is off).
    NoDatabase,
    /// `(default)` is in Datastore mode: the Firestore client libraries cannot use it.
    NotNative { database_type: String },
    /// A read failed.
    Read(PortError),
}

impl FirestoreProblem {
    /// What is missing, as a sentence fragment.
    pub fn text(&self) -> String {
        match self {
            Self::NoAccount { account } => {
                format!("its own runtime account {account} does not exist")
            }
            Self::ForeignAccount { account } => format!(
                "the service account {account} exists but is not the one zcd made for the app \
                 (its display name differs)"
            ),
            Self::NoRole { account } => format!(
                "its own runtime account {account} does not hold {ROLE_DATASTORE_USER} on the \
                 project, so the service could not read or write data"
            ),
            Self::KillSwitchCannotAct { account } => format!(
                "the kill switch may not act as its runtime account {account}: at 50 % of the \
                 budget it could not close the service"
            ),
            Self::NoDatabase => format!("the project has no Firestore {DEFAULT_DATABASE} database"),
            Self::NotNative { database_type } => format!(
                "the {DEFAULT_DATABASE} database is in mode {database_type}, not \
                 {NATIVE_MODE}: the Firestore client libraries cannot use it"
            ),
            Self::Read(err) => format!("a read failed: {err}"),
        }
    }
}

/// Checks before a person's deploy of `app`: the app's own account exists, is zcd's, holds
/// `roles/datastore.user` on the project and the kill switch may act as it, and `(default)`
/// exists in native mode. A service without them could not reach its data or could not be
/// closed, so the deploy refuses before it builds anything.
pub async fn check_firestore_setup(
    projects: &dyn ProjectsApi,
    iam: &dyn IamApi,
    firestore: &dyn FirestoreApi,
    project: &ProjectId,
    app: &str,
) -> Result<(), FirestoreProblem> {
    let account = app_runtime_account(project, app);
    let email = account.email();
    match iam
        .get_service_account(&account)
        .await
        .map_err(FirestoreProblem::Read)?
    {
        None => return Err(FirestoreProblem::NoAccount { account: email }),
        Some(found) if !is_apps_account(&found, app) => {
            return Err(FirestoreProblem::ForeignAccount { account: email });
        }
        Some(_) => {}
    }
    let policy = projects
        .get_iam_policy(project)
        .await
        .map_err(FirestoreProblem::Read)?;
    if !policy.has_member(ROLE_DATASTORE_USER, &account.member()) {
        return Err(FirestoreProblem::NoRole { account: email });
    }
    if !iam
        .get_service_account_policy(&account)
        .await
        .map_err(FirestoreProblem::Read)?
        .has_member(ROLE_SA_USER, &killswitch_member(project))
    {
        return Err(FirestoreProblem::KillSwitchCannotAct { account: email });
    }
    match firestore.get_database(project, DEFAULT_DATABASE).await {
        Ok(Some(database)) if database.database_type != NATIVE_MODE => {
            Err(FirestoreProblem::NotNative {
                database_type: database.database_type,
            })
        }
        Ok(Some(_)) => Ok(()),
        // The Firestore API is off: no database exists.
        Ok(None) | Err(PortError::ServiceDisabled { .. }) => Err(FirestoreProblem::NoDatabase),
        Err(err) => Err(FirestoreProblem::Read(err)),
    }
}

// ---------------------------------------------------------------------------------------------
// Inputs, plan and results
// ---------------------------------------------------------------------------------------------

/// The ports `zcd firestore init` uses.
#[derive(Clone, Copy)]
pub struct FirestorePorts<'a> {
    /// The project's labels and its IAM policy.
    pub projects: &'a dyn ProjectsApi,
    /// The Firestore and Firebase Rules APIs.
    pub service_usage: &'a dyn ServiceUsageApi,
    /// The app's own account and who may act as it.
    pub iam: &'a dyn IamApi,
    pub firestore: &'a dyn FirestoreApi,
    /// Waits while a just-created account or a just-enabled API propagates.
    pub pause: &'a dyn Pause,
}

/// What `zcd firestore init` was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirestoreRequest {
    /// The zcd project (`--project`, else `project` in zcd.toml).
    pub project: ProjectId,
    pub manifest: Manifest,
    /// `--accept-location <location>`: consent to a location that can never change.
    pub accept_location: Option<String>,
    /// `--keep-rules`: leave the security rules as they are.
    pub keep_rules: bool,
    /// `--replace-rules`: replace security rules that are not zcd's deny-all with deny-all.
    pub replace_rules: bool,
}

/// One change of a Firestore plan, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FirestoreChange {
    /// Enables these APIs.
    EnableApis { services: Vec<String> },
    /// Creates the app's own runtime account.
    CreateAccount,
    /// Lets the kill switch act as that account.
    AllowKillSwitch,
    /// Grants the account `roles/datastore.user` on the project.
    GrantDataAccess,
    /// Creates `(default)` in native mode with delete protection, in `location`.
    CreateDatabase { location: String },
    /// Turns delete protection of `(default)` on.
    ProtectDatabase,
    /// Releases zcd's deny-all rules as `cloud.firestore`; `replaces` is the ruleset released
    /// before, if any.
    ReleaseRules { replaces: Option<String> },
}

/// Body of a Firestore plan (`PlanBody::FirestoreInit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirestoreSpec {
    pub project: ProjectId,
    pub app: String,
    /// `isolated` in zcd.toml: the project must be the shared host, or the app's own project.
    pub isolated: bool,
    /// The region the service runs in (the project region).
    pub region: String,
    /// The location `(default)` has, or will have.
    pub location: String,
    /// `--accept-location`, when the plan needed it.
    pub accepted_location: Option<String>,
    /// `--keep-rules`.
    pub keep_rules: bool,
    /// `--replace-rules`: replace security rules that are not zcd's deny-all.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace_rules: bool,
    /// Other apps use, or may later use, the same database (a shared project): they read and
    /// change each other's data.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    pub changes: Vec<FirestoreChange>,
}

impl FirestoreSpec {
    /// One line per change, for plans and errors.
    pub fn describe(&self, change: &FirestoreChange) -> String {
        let account = app_runtime_account(&self.project, &self.app).email();
        match change {
            FirestoreChange::EnableApis { services } => {
                format!("enable {} in {}", services.join(", "), self.project)
            }
            FirestoreChange::CreateAccount => format!(
                "create the service account {account} (\"zcd runtime of {}\"): the app's own \
                 runtime account, so no other app and no other app's CI gets its data access",
                self.app
            ),
            FirestoreChange::AllowKillSwitch => format!(
                "let the kill switch {} act as {account} ({ROLE_SA_USER}): it closes the service \
                 by changing its ingress",
                killswitch_member(&self.project)
                    .0
                    .trim_start_matches("serviceAccount:")
            ),
            FirestoreChange::GrantDataAccess => format!(
                "grant {ROLE_DATASTORE_USER} on project {} to {account}: the service reads and \
                 writes Firestore through IAM",
                self.project
            ),
            FirestoreChange::CreateDatabase { location } => format!(
                "create the Firestore database {DEFAULT_DATABASE} ({NATIVE_MODE}) in {location} \
                 with delete protection on; its location can never change"
            ),
            FirestoreChange::ProtectDatabase => format!(
                "turn on delete protection of the Firestore database {DEFAULT_DATABASE}: nothing \
                 can delete it until it is turned off again"
            ),
            FirestoreChange::ReleaseRules { replaces } => {
                let mut text = format!(
                    "release deny-all security rules for {DEFAULT_DATABASE} ({RULES_RELEASE}): \
                     browsers with the project's public Firebase web config can neither read \
                     nor write; the service's IAM access does not use rules"
                );
                if let Some(ruleset) = replaces {
                    let _ = write!(
                        text,
                        " (replaces {ruleset}: clients that relied on it lose access)"
                    );
                }
                text
            }
        }
    }

    /// The warnings of the plan's outline (`zcd plan show`, the approval dialog): the location,
    /// shared data and replaced security rules.
    pub fn outline_warning(&self) -> Option<String> {
        let mut parts: Vec<String> = self.location_warning().into_iter().collect();
        if self.shared {
            parts.push(format!(
                "the apps in {} share {DEFAULT_DATABASE}: they read and change each other's data",
                self.project
            ));
        }
        if self
            .changes
            .iter()
            .any(|change| matches!(change, FirestoreChange::ReleaseRules { replaces: Some(_) }))
            && self.replace_rules
        {
            parts.push(
                "it replaces the released security rules with deny-all: clients that relied on \
                 them lose access"
                    .to_owned(),
            );
        }
        (!parts.is_empty()).then(|| format!("{}.", parts.join("; ")))
    }

    /// The warning of a plan that creates the database or uses one in another region.
    pub fn location_warning(&self) -> Option<String> {
        if self
            .changes
            .iter()
            .any(|change| matches!(change, FirestoreChange::CreateDatabase { .. }))
        {
            return Some(format!(
                "creates the Firestore database {DEFAULT_DATABASE} in {}; its location can \
                 never change",
                self.location
            ));
        }
        (self.location != self.region).then(|| {
            format!(
                "the Firestore database {DEFAULT_DATABASE} is in {}, the service runs in {}: \
                 every request crosses regions",
                self.location, self.region
            )
        })
    }
}

/// Result of [`plan_firestore_init`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirestorePlan {
    /// Everything is in place: no plan.
    UpToDate {
        spec: FirestoreSpec,
        notes: Vec<String>,
    },
    /// A stored plan for `zcd apply`.
    Planned {
        spec: FirestoreSpec,
        /// Printed with the plan, not part of its id.
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// What a successful [`apply_firestore_init`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirestoreApplied {
    pub project: ProjectId,
    pub app: String,
    pub location: String,
    /// Executed steps, in order.
    pub done: Vec<String>,
    /// Why the used plan file could not be deleted, when it could not (the apply itself ran).
    pub plan_left: Option<String>,
}

/// Why `zcd firestore init` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum FirestoreError {
    #[error(
        "zcd firestore init sets up the Firestore database of the api-firestore recipe, but \
         zcd.toml says recipe = \"{recipe}\". Set recipe = \"api-firestore\" if this app keeps \
         its data in Firestore"
    )]
    NotApiFirestore { recipe: Recipe },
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
         and delete it if nothing needs it, then run `zcd firestore init` again"
    )]
    ForeignAccount {
        account: String,
        app: String,
        found: String,
    },
    /// The plan would create the database, and `--accept-location` does not repeat its region.
    #[error(
        "warning: this creates the Firestore database {DEFAULT_DATABASE} of {project} in \
         {location}, and its location can never change afterwards (moving the data later means \
         a new project and copying everything). Only {DEFAULT_DATABASE} gets Firestore's free \
         quota.{shared}\nIf {location} is right, run the command again with: \
         --accept-location {location}\nNothing was changed"
    )]
    CreateNeedsConsent {
        project: ProjectId,
        location: String,
        shared: String,
    },
    /// `(default)` exists elsewhere than the service region.
    #[error(
        "warning: the Firestore database {DEFAULT_DATABASE} of {project} is in {location}, but \
         the service runs in {region}: every request would cross regions, which is slower, and \
         zcd has not verified what Google bills for that traffic. The location cannot change. \
         To use it anyway, run the command again with: --accept-location {location}\nTo keep \
         the data next to the service, give the app a project of its own (`zcd init --isolated \
         {app}`). Nothing was changed"
    )]
    FarNeedsConsent {
        project: ProjectId,
        app: String,
        location: String,
        region: String,
    },
    /// The service region is not a region Firestore can create a database in.
    #[error(
        "Firestore cannot create a database in {region}, the region the services of {project} \
         run in (zcd checks against its copy of Google's Firestore location list, which is the \
         source; a region Google added later may be missing). zcd creates {DEFAULT_DATABASE} \
         only where the service runs: give the app a project of its own in a Firestore region \
         (`zcd init --isolated {app} --region europe-west1`, `isolated = true` in zcd.toml). \
         Nothing was changed"
    )]
    NoFirestoreRegion {
        project: ProjectId,
        app: String,
        region: String,
    },
    /// The released rules are not zcd's deny-all, and neither `--keep-rules` nor
    /// `--replace-rules` says what to do with them.
    #[error(
        "the security rules released for the Firestore database {DEFAULT_DATABASE} of \
         {project} ({ruleset}) are not zcd's deny-all rules, and zcd cannot tell what they \
         allow. Replacing them cuts off every browser or mobile client that relies on them. Run \
         the command again with --keep-rules to leave them (`zcd audit` keeps warning), or with \
         --replace-rules to replace them with deny-all rules. Nothing was changed"
    )]
    CustomRules { project: ProjectId, ruleset: String },
    #[error(
        "--accept-location {given} does not match: the Firestore database {DEFAULT_DATABASE} \
         {what} {wanted}. Nothing was changed"
    )]
    ConsentMismatch {
        given: String,
        wanted: String,
        what: &'static str,
    },
    #[error(
        "the Firestore database {DEFAULT_DATABASE} of {project} is in mode {database_type}, not \
         {NATIVE_MODE}: the api-firestore recipe uses the Firestore client libraries, which \
         cannot read it. zcd does not change it; give the app a project of its own (`zcd init \
         --isolated {app}`)"
    )]
    NotNative {
        project: ProjectId,
        app: String,
        database_type: String,
    },
    #[error("cannot read {what}: {source}")]
    Read { what: String, source: PortError },
    #[error(
        "plan {id} no longer matches what `zcd firestore init` plans for the live state (edited \
         plan file, or a change the digest does not cover); run the command again"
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

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> FirestoreError {
    let what = what.into();
    move |source| FirestoreError::Read { what, source }
}

// ---------------------------------------------------------------------------------------------
// Observation and decision
// ---------------------------------------------------------------------------------------------

/// The `(default)` database as the plan sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DatabaseObs {
    location: String,
    database_type: String,
    delete_protection: bool,
}

/// Everything a Firestore plan depends on; serialised, it is the plan's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Observed {
    /// The project region (`zcd-region`): where the service runs.
    region: String,
    /// `zcd-host` of the project.
    host: String,
    firestore_api: bool,
    rules_api: bool,
    account_exists: bool,
    /// The kill switch may act as the account.
    killswitch: bool,
    /// The account holds the unconditional `roles/datastore.user` binding.
    data_access: bool,
    /// Other apps whose own account holds a data role: they share the database.
    other_apps: Vec<String>,
    database: Option<DatabaseObs>,
    /// The ruleset `cloud.firestore` points at, if any.
    released: Option<String>,
    /// That ruleset is zcd's deny-all.
    deny_all: bool,
}

/// A read of a just-enabled or disabled API: `SERVICE_DISABLED` means "off", nothing exists.
fn unless_disabled<T>(result: Result<Option<T>, PortError>) -> Result<Option<T>, PortError> {
    match result {
        Err(PortError::ServiceDisabled { .. }) => Ok(None),
        other => other,
    }
}

async fn observe(
    ports: FirestorePorts<'_>,
    project: &ProjectId,
    app: &str,
    isolated: bool,
    manifest_region: Option<&str>,
) -> Result<Observed, FirestoreError> {
    check_app(app).map_err(|err| FirestoreError::Invalid(err.to_string()))?;
    let meta = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .ok_or_else(|| FirestoreError::ProjectMissing {
            project: project.clone(),
        })?;
    let label = |key: &str| meta.labels.get(key).map(String::as_str);
    let host = match label(LABEL_HOST) {
        Some(host @ (HOST_SHARED | HOST_ISOLATED)) => host.to_owned(),
        _ => {
            return Err(FirestoreError::NotZcdProject {
                project: project.clone(),
            });
        }
    };
    if let Some(detail) = isolation_mismatch(isolated, app, label(LABEL_HOST), label(LABEL_APP)) {
        return Err(FirestoreError::WrongProject {
            project: project.clone(),
            app: app.to_owned(),
            detail,
        });
    }
    let region = label(LABEL_REGION).unwrap_or(DEFAULT_REGION).to_owned();
    if let Some(wanted) = manifest_region
        && wanted != region
    {
        return Err(FirestoreError::Invalid(format!(
            "zcd.toml sets region = \"{wanted}\", but project {project} runs its services in \
             {region} ({LABEL_REGION}), and zcd deploy refuses another region. Remove `region` \
             from zcd.toml (or set it to {region}); the database goes where the service runs"
        )));
    }
    let apis = ports
        .service_usage
        .list_enabled(project)
        .await
        .map_err(read("the enabled APIs"))?;
    let firestore_api = apis.contains(FIRESTORE_API);
    let rules_api = apis.contains(RULES_API);

    let account = app_runtime_account(project, app);
    let account_exists = match ports
        .iam
        .get_service_account(&account)
        .await
        .map_err(read(format!("service account {}", account.email())))?
    {
        None => false,
        Some(found) if is_apps_account(&found, app) => true,
        Some(found) => {
            return Err(FirestoreError::ForeignAccount {
                account: account.email(),
                app: app.to_owned(),
                found: found.display_name,
            });
        }
    };
    let killswitch = account_exists
        && ports
            .iam
            .get_service_account_policy(&account)
            .await
            .map_err(read(format!(
                "the IAM policy of service account {}",
                account.email()
            )))?
            .has_member(ROLE_SA_USER, &killswitch_member(project));
    let policy = ports
        .projects
        .get_iam_policy(project)
        .await
        .map_err(read(format!("the IAM policy of project {project}")))?;
    let data_access = policy.has_member(ROLE_DATASTORE_USER, &account.member());
    let other_apps: Vec<String> = apps_with_data_access(ports.iam, project, &policy)
        .await
        .map_err(read(format!("the service accounts of {project}")))?
        .into_iter()
        .filter(|other| other != app)
        .collect();

    let database = if firestore_api {
        unless_disabled(
            ports
                .firestore
                .get_database(project, DEFAULT_DATABASE)
                .await,
        )
        .map_err(read(format!("the Firestore database {DEFAULT_DATABASE}")))?
        .map(|found| DatabaseObs {
            location: found.location,
            database_type: found.database_type,
            delete_protection: found.delete_protection,
        })
    } else {
        None
    };
    let (released, deny_all) = if rules_api {
        match unless_disabled(ports.firestore.get_release(project, RULES_RELEASE).await)
            .map_err(read(format!("the security rules release {RULES_RELEASE}")))?
        {
            None => (None, false),
            Some(release) => {
                let ruleset =
                    unless_disabled(ports.firestore.get_ruleset(project, &release.ruleset).await)
                        .map_err(read(format!("the ruleset {}", release.ruleset)))?;
                let deny_all = ruleset.is_some_and(|ruleset| is_deny_all(&ruleset.files));
                (Some(release.ruleset), deny_all)
            }
        }
    } else {
        (None, false)
    };
    Ok(Observed {
        region,
        host,
        firestore_api,
        rules_api,
        account_exists,
        killswitch,
        data_access,
        other_apps,
        database,
        released,
        deny_all,
    })
}

/// The changes `obs` needs, without the consent check.
fn changes(obs: &Observed, keep_rules: bool) -> Vec<FirestoreChange> {
    let mut changes = Vec::new();
    let services: Vec<String> = [
        (FIRESTORE_API, obs.firestore_api),
        (RULES_API, obs.rules_api),
    ]
    .into_iter()
    .filter(|(_, on)| !on)
    .map(|(api, _)| api.to_owned())
    .collect();
    if !services.is_empty() {
        changes.push(FirestoreChange::EnableApis { services });
    }
    if !obs.account_exists {
        changes.push(FirestoreChange::CreateAccount);
    }
    if !obs.killswitch {
        changes.push(FirestoreChange::AllowKillSwitch);
    }
    if !obs.data_access {
        changes.push(FirestoreChange::GrantDataAccess);
    }
    match &obs.database {
        None => changes.push(FirestoreChange::CreateDatabase {
            location: obs.region.clone(),
        }),
        Some(database) if !database.delete_protection => {
            changes.push(FirestoreChange::ProtectDatabase);
        }
        Some(_) => {}
    }
    if !keep_rules && !obs.deny_all {
        changes.push(FirestoreChange::ReleaseRules {
            replaces: obs.released.clone(),
        });
    }
    changes
}

/// The note about apps sharing the database of a shared project.
fn sharing_note(project: &ProjectId, app: &str, obs: &Observed) -> Option<String> {
    if !obs.other_apps.is_empty() {
        return Some(format!(
            "{} already use(s) the Firestore database {DEFAULT_DATABASE} of {project}: every \
             api-firestore app in one project reads and writes the same database, so {app} and \
             they can see and change each other's data. Only a project of its own (`zcd init \
             --isolated {app}`) gives an app a database of its own",
            obs.other_apps.join(", ")
        ));
    }
    (obs.host == HOST_SHARED).then(|| {
        format!(
            "{project} is a shared project: every api-firestore app deployed here later uses \
             this same database {DEFAULT_DATABASE} and can see {app}'s data. Only a project of \
             its own (`zcd init --isolated <app>`) gives an app a database of its own"
        )
    })
}

/// Decides the plan: the changes and the consent they need. A refusal changes nothing.
fn decide(
    project: &ProjectId,
    app: &str,
    isolated: bool,
    accept: Option<&str>,
    keep_rules: bool,
    replace_rules: bool,
    obs: &Observed,
) -> Result<FirestoreSpec, FirestoreError> {
    if let Some(database) = &obs.database
        && database.database_type != NATIVE_MODE
    {
        return Err(FirestoreError::NotNative {
            project: project.clone(),
            app: app.to_owned(),
            database_type: database.database_type.clone(),
        });
    }
    if obs.database.is_none() && !FIRESTORE_REGIONS.contains(&obs.region.as_str()) {
        return Err(FirestoreError::NoFirestoreRegion {
            project: project.clone(),
            app: app.to_owned(),
            region: obs.region.clone(),
        });
    }
    if let Some(ruleset) = &obs.released
        && !obs.deny_all
        && !keep_rules
        && !replace_rules
    {
        return Err(FirestoreError::CustomRules {
            project: project.clone(),
            ruleset: ruleset.clone(),
        });
    }
    let changes = changes(obs, keep_rules);
    let location = obs
        .database
        .as_ref()
        .map_or_else(|| obs.region.clone(), |database| database.location.clone());
    let creates = obs.database.is_none();
    let far = location != obs.region;
    // Consent is needed for a database that does not exist yet, and before anything is set up
    // against one elsewhere; 0 changes need none.
    let needed = creates || (far && !changes.is_empty());
    match accept {
        Some(given) if given != location => {
            return Err(FirestoreError::ConsentMismatch {
                given: given.to_owned(),
                wanted: location,
                what: if creates {
                    "would be created in the service region"
                } else {
                    "is in"
                },
            });
        }
        None if needed && creates => {
            return Err(FirestoreError::CreateNeedsConsent {
                project: project.clone(),
                location,
                shared: sharing_note(project, app, obs)
                    .map(|note| format!(" {note}."))
                    .unwrap_or_default(),
            });
        }
        None if needed => {
            return Err(FirestoreError::FarNeedsConsent {
                project: project.clone(),
                app: app.to_owned(),
                location,
                region: obs.region.clone(),
            });
        }
        _ => {}
    }
    Ok(FirestoreSpec {
        project: project.clone(),
        app: app.to_owned(),
        isolated,
        region: obs.region.clone(),
        location,
        accepted_location: accept.filter(|_| needed).map(str::to_owned),
        keep_rules,
        replace_rules,
        shared: sharing_note(project, app, obs).is_some(),
        changes,
    })
}

fn notes(spec: &FirestoreSpec, obs: &Observed) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(note) = sharing_note(&spec.project, &spec.app, obs) {
        notes.push(note);
    }
    if spec.location != spec.region {
        notes.push(format!(
            "warning: the database is in {}, the service in {}: every request crosses regions \
             (slower; what Google bills for that traffic is not verified)",
            spec.location, spec.region
        ));
    }
    if spec.keep_rules && !obs.deny_all {
        notes.push(format!(
            "--keep-rules: the security rules of {DEFAULT_DATABASE} stay as they are ({}); zcd \
             cannot tell what they allow, and `zcd audit` warns until they deny everything. Open \
             rules let anyone with the project's public Firebase web config read and write the \
             data and use up the free quota",
            match &obs.released {
                Some(ruleset) => format!("ruleset {ruleset}"),
                None => "none released".to_owned(),
            }
        ));
    }
    notes.push(format!(
        "Only {DEFAULT_DATABASE} gets Firestore's free quota, which is per project and per day \
         (see Google's Firestore pricing page); zcd never creates another database. The budget \
         kill switch closes the service at 50 % but cannot close the database: the data stays, \
         and `zcd down` keeps it unless you add --delete-data"
    ));
    notes
}

// ---------------------------------------------------------------------------------------------
// Plan and apply
// ---------------------------------------------------------------------------------------------

/// `zcd firestore init`: reads, decides and stores the plan. Writes nothing.
pub async fn plan_firestore_init(
    ports: FirestorePorts<'_>,
    request: &FirestoreRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<FirestorePlan, FirestoreError> {
    let manifest = &request.manifest;
    if manifest.recipe != Recipe::ApiFirestore {
        return Err(FirestoreError::NotApiFirestore {
            recipe: manifest.recipe,
        });
    }
    if request.keep_rules && request.replace_rules {
        return Err(FirestoreError::Invalid(
            "--keep-rules and --replace-rules contradict each other: pass one of them".to_owned(),
        ));
    }
    if let Some(given) = &request.accept_location
        && (given.is_empty()
            || !given
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err(FirestoreError::Invalid(format!(
            "`{given}` is not a Firestore location (such as europe-west1, us-central1 or eur3)"
        )));
    }
    let obs = observe(
        ports,
        &request.project,
        &manifest.name,
        manifest.isolated,
        manifest.region.as_deref(),
    )
    .await?;
    let spec = decide(
        &request.project,
        &manifest.name,
        manifest.isolated,
        request.accept_location.as_deref(),
        request.keep_rules,
        request.replace_rules,
        &obs,
    )?;
    let notes = notes(&spec, &obs);
    if spec.changes.is_empty() {
        return Ok(FirestorePlan::UpToDate { spec, notes });
    }
    let snapshot = StateSnapshot::of(&obs).map_err(PlanError::State)?;
    let stored = store_plan(
        &request.project,
        PlanBody::FirestoreInit(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(FirestorePlan::Planned {
        spec,
        notes,
        stored,
    })
}

/// Plan-digest observer for `zcd apply`.
pub struct FirestoreState<'a> {
    ports: FirestorePorts<'a>,
}

impl<'a> FirestoreState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: FirestorePorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for FirestoreState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::FirestoreInit(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "firestore-init",
                found: body.kind(),
            });
        };
        let obs = observe(self.ports, &spec.project, &spec.app, spec.isolated, None)
            .await
            .map_err(|err| match err {
                FirestoreError::Read { source, .. } => StateError::Port(source),
                other => StateError::Encode(other.to_string()),
            })?;
        StateSnapshot::of(&obs)
    }
}

/// `zcd apply <plan-id>` for a Firestore plan: re-checks project, lifetime and drift, refuses a
/// plan that is not what the live state plans, then runs the changes in order. The plan file is
/// deleted once execution started, also after a failure.
pub async fn apply_firestore_init(
    ports: FirestorePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<FirestoreApplied, FirestoreError> {
    let plan = load_plan(store, id)?;
    let PlanBody::FirestoreInit(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "firestore-init",
            found: plan.body.kind(),
        }
        .into());
    };
    if spec.project != plan.project {
        return Err(FirestoreError::PlanMismatch { id: id.clone() });
    }
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &FirestoreState::new(ports),
        now,
    )
    .await?;
    let obs = observe(ports, &spec.project, &spec.app, spec.isolated, None).await?;
    let fresh = decide(
        &spec.project,
        &spec.app,
        spec.isolated,
        spec.accepted_location.as_deref(),
        spec.keep_rules,
        spec.replace_rules,
        &obs,
    )
    .map_err(|_| FirestoreError::PlanMismatch { id: id.clone() })?;
    if fresh != **spec {
        return Err(FirestoreError::PlanMismatch { id: id.clone() });
    }
    let result = execute(ports, spec).await;
    match (store.remove(id), result) {
        (Ok(()), result) => result,
        (Err(err), Ok(mut applied)) => {
            applied.plan_left = Some(err.to_string());
            Ok(applied)
        }
        // The failed step matters more; the plan cannot run twice anyway (its digest no longer
        // matches the changed state).
        (Err(_), Err(err)) => Err(err),
    }
}

async fn execute(
    ports: FirestorePorts<'_>,
    spec: &FirestoreSpec,
) -> Result<FirestoreApplied, FirestoreError> {
    let account = app_runtime_account(&spec.project, &spec.app);
    let created: Vec<String> = if spec.changes.contains(&FirestoreChange::CreateAccount) {
        vec![account.email()]
    } else {
        Vec::new()
    };
    let enabled = spec
        .changes
        .iter()
        .any(|change| matches!(change, FirestoreChange::EnableApis { .. }));
    let mut out = FirestoreApplied {
        project: spec.project.clone(),
        app: spec.app.clone(),
        location: spec.location.clone(),
        done: Vec::new(),
        plan_left: None,
    };
    for (index, change) in spec.changes.iter().enumerate() {
        let step = spec.describe(change);
        let (mut account_waits, mut api_waits) = (1, 1);
        let result = loop {
            match run_step(ports, spec, &account, change).await {
                // Right after its creation, a policy naming the new account is refused (400
                // "does not exist"), and the account's own policy may answer 404.
                Err(err)
                    if names_new_account(&err, &created)
                        && account_waits < BILLING_PROPAGATION_ATTEMPTS =>
                {
                    let reason = format!(
                        "the service account {} was just created and is not visible to step \
                         {}/{} yet: waiting {} s ({account_waits}/{})",
                        account.email(),
                        index + 1,
                        spec.changes.len(),
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    account_waits += 1;
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                }
                // A just-enabled API answers SERVICE_DISABLED for up to a few minutes.
                Err(PortError::ServiceDisabled { service, .. })
                    if enabled && api_waits < API_ATTEMPTS =>
                {
                    let reason = format!(
                        "{service} was just enabled and still answers SERVICE_DISABLED to step \
                         {}/{}: waiting {} s ({api_waits}/{})",
                        index + 1,
                        spec.changes.len(),
                        API_PAUSE.as_secs(),
                        API_ATTEMPTS - 1
                    );
                    api_waits += 1;
                    ports.pause.pause(API_PAUSE, &reason).await;
                }
                other => break other,
            }
        };
        match result {
            Ok(()) => out.done.push(step),
            Err(source) => {
                return Err(FirestoreError::StepFailed {
                    step,
                    done: out.done,
                    source,
                });
            }
        }
    }
    Ok(out)
}

async fn run_step(
    ports: FirestorePorts<'_>,
    spec: &FirestoreSpec,
    account: &ServiceAccountName,
    change: &FirestoreChange,
) -> Result<(), PortError> {
    let project = &spec.project;
    match change {
        FirestoreChange::EnableApis { services } => {
            ports.service_usage.batch_enable(project, services).await
        }
        FirestoreChange::CreateAccount => {
            create_app_account(ports.iam, account, &spec.app, ACCOUNT_PURPOSE).await
        }
        FirestoreChange::AllowKillSwitch => {
            super::app_account::allow_kill_switch(ports.iam, account, &killswitch_member(project))
                .await
        }
        FirestoreChange::GrantDataAccess => {
            grant_project_role(ports, project, ROLE_DATASTORE_USER, &account.member()).await
        }
        FirestoreChange::CreateDatabase { location } => {
            let spec = NewDatabase {
                location: location.clone(),
                database_type: NATIVE_MODE.to_owned(),
                delete_protection: true,
            };
            match ports
                .firestore
                .create_database(project, DEFAULT_DATABASE, &spec)
                .await
            {
                Ok(_) => Ok(()),
                // It already existed (made by someone else since the plan, or an earlier create
                // that timed out): used only when it is what the plan would have created, and
                // then with delete protection on.
                Err(PortError::AlreadyExists { .. }) => {
                    let refused = |what: String| PortError::FailedPrecondition {
                        message: format!(
                            "the database {DEFAULT_DATABASE} already existed, {what}; zcd changed \
                             nothing about it. Run `zcd firestore init` again: it plans for the \
                             database as it is"
                        ),
                    };
                    match ports
                        .firestore
                        .get_database(project, DEFAULT_DATABASE)
                        .await?
                    {
                        None => Err(refused("but zcd cannot read it".to_owned())),
                        Some(found) if found.location != *location => Err(refused(format!(
                            "in {}, not in {location} as you accepted",
                            found.location
                        ))),
                        Some(found) if found.database_type != NATIVE_MODE => Err(refused(format!(
                            "in mode {}, not {NATIVE_MODE}",
                            found.database_type
                        ))),
                        Some(found) if !found.delete_protection => ports
                            .firestore
                            .set_delete_protection(project, DEFAULT_DATABASE, true)
                            .await
                            .map(drop),
                        Some(_) => Ok(()),
                    }
                }
                Err(err) => Err(err),
            }
        }
        FirestoreChange::ProtectDatabase => ports
            .firestore
            .set_delete_protection(project, DEFAULT_DATABASE, true)
            .await
            .map(drop),
        FirestoreChange::ReleaseRules { .. } => {
            let ruleset = ports
                .firestore
                .create_ruleset(project, &deny_all_files())
                .await?;
            match ports.firestore.get_release(project, RULES_RELEASE).await? {
                Some(_) => ports
                    .firestore
                    .update_release(project, RULES_RELEASE, &ruleset.name)
                    .await
                    .map(drop),
                None => ports
                    .firestore
                    .create_release(project, RULES_RELEASE, &ruleset.name)
                    .await
                    .map(drop),
            }
        }
    }
}

/// Adds `member` to the unconditional binding of `role` on the project policy (read-modify-write
/// with the etag, re-read after a concurrent change).
async fn grant_project_role(
    ports: FirestorePorts<'_>,
    project: &ProjectId,
    role: &str,
    member: &Principal,
) -> Result<(), PortError> {
    let mut attempt = 1;
    loop {
        let mut policy = ports.projects.get_iam_policy(project).await?;
        if !policy.add_member(role, member) {
            return Ok(());
        }
        match ports.projects.set_iam_policy(project, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::IamBinding;

    fn project() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    #[test]
    fn a_removal_command_names_a_person_email_and_says_where_to_read_it() {
        let person = remove_binding_command(
            &project(),
            "user:dev@example.com",
            "roles/datastore.user",
            None,
        );
        assert_eq!(
            person,
            "`gcloud projects remove-iam-policy-binding zcd-home-4f2a1c --member='user:EMAIL' \
             --role=roles/datastore.user` (EMAIL: the address of user:de…@example.com, in full \
             in `gcloud projects get-iam-policy zcd-home-4f2a1c`)"
        );
        let account = "serviceAccount:zcd-run-1@zcd-home-4f2a1c.iam.gserviceaccount.com";
        assert_eq!(
            remove_binding_command(&project(), account, "roles/datastore.user", None),
            format!(
                "`gcloud projects remove-iam-policy-binding zcd-home-4f2a1c \
                 --member='{account}' --role=roles/datastore.user`"
            )
        );
    }

    #[test]
    fn only_googles_own_agents_are_excused() {
        let project = project();
        for agent in [
            "serviceAccount:123456789@cloudservices.gserviceaccount.com",
            "serviceAccount:123456789@cloudbuild.gserviceaccount.com",
            "serviceAccount:service-123456789@gcp-sa-firestore.iam.gserviceaccount.com",
            "serviceAccount:service-123456789@serverless-robot-prod.iam.gserviceaccount.com",
        ] {
            assert!(is_google_agent(&project, agent), "{agent}");
        }
        for not_agent in [
            // Accounts a user can create: own project, other projects, look-alike names.
            "serviceAccount:service-123456789@zcd-home-4f2a1c.iam.gserviceaccount.com",
            "serviceAccount:service-foo@zcd-home-4f2a1c.iam.gserviceaccount.com",
            "serviceAccount:service-foo@other-proj.iam.gserviceaccount.com",
            "serviceAccount:service-123456789@other-proj.iam.gserviceaccount.com",
            "serviceAccount:service-foo@gcp-sa-firestore.iam.gserviceaccount.com",
            "serviceAccount:builder@cloudbuild.gserviceaccount.com",
            // The default compute account runs the project's own workloads.
            "serviceAccount:123456789-compute@developer.gserviceaccount.com",
            "user:service-1@example.com",
        ] {
            assert!(!is_google_agent(&project, not_agent), "{not_agent}");
        }
    }

    #[test]
    fn only_zcds_rules_count_as_deny_all() {
        assert!(is_deny_all(&deny_all_files()));
        let reflowed = RulesFile {
            name: "other.rules".into(),
            content: DENY_ALL_RULES.replace('\n', "\n\n  "),
        };
        assert!(is_deny_all(&[reflowed]), "whitespace does not matter");
        let open = RulesFile {
            name: RULES_FILE.into(),
            content: DENY_ALL_RULES.replace("if false", "if true"),
        };
        assert!(!is_deny_all(&[open]));
        assert!(!is_deny_all(&[]));
        let mut two = deny_all_files();
        two.extend(deny_all_files());
        assert!(!is_deny_all(&two), "a second file may allow something");
    }

    #[test]
    fn the_env_names_the_project_and_the_default_database() {
        let manifest = |recipe: &str| {
            Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\n"
            ))
            .expect("manifest")
        };
        let env = firestore_env(&manifest("api-firestore"), &project());
        assert_eq!(env.len(), 2);
        assert_eq!(env[0].name, ENV_PROJECT);
        assert_eq!(env[0].value, EnvValue::Literal("zcd-home-4f2a1c".into()));
        assert_eq!(env[1].name, ENV_DATABASE);
        assert_eq!(env[1].value, EnvValue::Literal("(default)".into()));
        assert!(firestore_env(&manifest("api-neon"), &project()).is_empty());
        assert!(firestore_env(&manifest("static"), &project()).is_empty());
    }

    #[test]
    fn data_roles_are_read_from_every_binding_and_app_accounts_by_shape() {
        let own = super::super::app_account::app_runtime_member(&project(), "todo");
        let policy = IamPolicy {
            version: 3,
            etag: None,
            bindings: vec![
                IamBinding {
                    role: ROLE_DATASTORE_USER.into(),
                    members: vec![own.clone(), Principal("user:me@example.com".into())],
                    condition: None,
                },
                IamBinding {
                    role: "roles/datastore.viewer".into(),
                    members: vec![Principal(
                        "serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
                    )],
                    condition: Some(crate::ports::IamCondition {
                        title: "t".into(),
                        description: None,
                        expression: "true".into(),
                        location: None,
                    }),
                },
                IamBinding {
                    role: "roles/run.invoker".into(),
                    members: vec![Principal("allUsers".into())],
                    condition: None,
                },
            ],
        };
        let members = data_role_members(&policy);
        assert_eq!(members.len(), 3, "{members:?}");
        assert!(
            members
                .iter()
                .all(|(_, role)| role.starts_with("roles/datastore."))
        );
        assert_eq!(
            app_account_of_member(&project(), &own.0),
            Some(super::super::app_account::app_runtime_account_id("todo"))
        );
        assert_eq!(
            app_account_of_member(
                &project(),
                "serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"
            ),
            None
        );
        let elsewhere = own.0.replace("zcd-home-4f2a1c", "other-project-1");
        assert_eq!(app_account_of_member(&project(), &elsewhere), None);
    }
}
