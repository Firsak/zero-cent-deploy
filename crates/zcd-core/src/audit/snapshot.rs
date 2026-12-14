//! What [`super::observe`] read: one field per data source, each an [`Observed`] value, plus
//! the local facts. Rules only look at a snapshot, so tests build snapshots by hand.

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use crate::ks_state::KsState;
use crate::ports::{
    Annotations, BillingInfo, Budget, Disk, DispatchLog, DispatchedAfter, DockerImage,
    FirestoreDatabase, IamPolicy, Instance, LogBucket, PortError, Project, ProjectId, Repository,
    SchedulerJob, SecretName, Service, ServiceAccountKey, SiteId, TemplateSummary,
    WorkloadIdentityProvider,
};

use super::{LocalFacts, Outcome, Profile, SkipReason};

/// One data source as the audit saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed<T> {
    /// Read successfully.
    Ok(T),
    /// The caller lacks a permission (403), or the CI profile knows CI lacks it.
    Denied(String),
    /// The read failed for another reason.
    Failed(String),
    /// Not applicable here (no kill switch, billing not linked, no zcd.toml, ...).
    NotApplicable(String),
}

impl<T> Observed<T> {
    /// Maps a port result: 403 is `Denied`, any other error `Failed`. `what` names the read.
    pub fn from_result(result: Result<T, PortError>, what: &str) -> Self {
        match result {
            Ok(value) => Self::Ok(value),
            Err(err) => Self::from_error(err, what),
        }
    }

    /// Maps a port error: 403 is `Denied`, any other error `Failed`.
    pub fn from_error(err: PortError, what: &str) -> Self {
        match err {
            PortError::PermissionDenied { message } => Self::Denied(format!("{what}: {message}")),
            other => Self::Failed(format!("{what}: {other}")),
        }
    }

    /// The value, or the outcome of a rule that cannot run without it.
    pub fn get(&self) -> Result<&T, Outcome> {
        match self {
            Self::Ok(value) => Ok(value),
            Self::Denied(message) => Err(Outcome::Skipped {
                reason: SkipReason::Perm,
                message: message.clone(),
            }),
            Self::Failed(message) => Err(Outcome::Unknown {
                message: message.clone(),
            }),
            Self::NotApplicable(message) => Err(Outcome::Skipped {
                reason: SkipReason::NotApplicable,
                message: message.clone(),
            }),
        }
    }

    /// The value, if read.
    pub fn ok(&self) -> Option<&T> {
        match self {
            Self::Ok(value) => Some(value),
            _ => None,
        }
    }

    /// The same failure for a value of another type that depends on this one. Called on an
    /// `Ok` value it gives `Failed`, which never happens in `observe`.
    pub fn blocked<U>(&self) -> Observed<U> {
        match self {
            Self::Denied(message) => Observed::Denied(message.clone()),
            Self::NotApplicable(message) => Observed::NotApplicable(message.clone()),
            Self::Failed(message) => Observed::Failed(message.clone()),
            Self::Ok(_) => Observed::Failed("internal: dependency was read".to_owned()),
        }
    }
}

/// A Cloud Run service with its live template (`None` if it vanished between list and get).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceView {
    pub service: Service,
    pub template: Option<TemplateSummary>,
}

/// An Artifact Registry repository with its images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryView {
    pub repository: Repository,
    pub images: Vec<DockerImage>,
}

/// The kill-switch state object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateObject {
    Missing,
    /// Does not parse as schema 1; the reason.
    Corrupt(String),
    Present(Box<KsState>),
}

impl StateObject {
    /// The parsed state, if present.
    pub fn state(&self) -> Option<&KsState> {
        match self {
            Self::Present(state) => Some(state),
            _ => None,
        }
    }
}

/// A Cloud Run service a Hosting rewrite of a site's live (or last enabled) release targets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RoutedService {
    pub site: SiteId,
    pub service_id: String,
    pub region: String,
}

/// What the audit read from the log of `zcd-dispatch`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DispatchView {
    /// The refusals over [`super::DISPATCH_LOG_WINDOW`], newest first.
    pub log: DispatchLog,
    /// What followed the latest refusal of each refused app that was checked: at most
    /// [`super::DISPATCH_APPS_MAX`] apps, those with the newest refusals, only apps with a Cloud
    /// Scheduler job while the jobs are known. The others are not in it.
    pub apps: BTreeMap<String, RefusedApp>,
}

/// What followed the latest refusal of one app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedApp {
    /// The newest accepted rebuild of the app after that refusal.
    pub accepted: DispatchedAfter,
    /// When the newest enabled version of the app's token secret was added; `None` without one,
    /// or when Secret Manager did not say or could not be read (the refusal then stays reported).
    pub token_added: Option<SystemTime>,
}

/// The database secret of an app (`zcd neon link`) as the audit saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseSecret {
    /// The app it belongs to (its `zcd-project` label).
    pub app: String,
    pub name: SecretName,
    /// The Neon project of its annotation, if any.
    pub neon_project: Option<String>,
    /// Versions in state enabled.
    pub enabled: usize,
    /// Versions in state disabled (they count against the free versions too).
    pub disabled: usize,
    /// The highest version number with its state, destroyed versions included: what `latest`
    /// resolves to.
    pub latest: Option<(String, crate::ports::SecretVersionState)>,
    pub policy: IamPolicy,
    /// The app's own runtime account; `None` when it does not exist.
    pub account: Option<AppAccount>,
}

/// An app secret (`zcd secret set`) as the audit saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSecretView {
    /// The app it belongs to (its `zcd-project` label).
    pub app: String,
    /// The env var name.
    pub env: String,
    pub name: SecretName,
    /// Versions that are not destroyed (enabled or disabled: both are billed).
    pub active: usize,
    pub policy: IamPolicy,
    /// The bundle secret of the app (bundle mode); `env` is then `ZCD_SECRETS`.
    pub bundle: bool,
    /// Bundle mode: the key names its newest version records (never values); `None` when not
    /// recorded.
    pub keys: Option<Vec<String>>,
}

/// The own runtime account of an `api-neon` or `api-firestore` app, as the audit reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAccount {
    pub email: String,
    pub display_name: String,
    /// zcd made it for this app: display name and ID agree.
    pub zcd: bool,
    /// Who may act as it.
    pub policy: IamPolicy,
    /// `run.developer` members of the app's production service: its CI identities.
    pub ci: Vec<crate::ports::Principal>,
}

/// User-managed keys of one service account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeys {
    pub email: String,
    pub keys: Vec<ServiceAccountKey>,
}

/// The state bucket and the metadata of `killswitch/state.json` (`state-bucket`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateBucketView {
    pub name: String,
    /// `None`: the bucket does not exist.
    pub bucket: Option<crate::ports::Bucket>,
    /// `None`: no state object (or no bucket).
    pub object: Option<crate::ports::ObjectInfo>,
}

/// IAM policy of a zcd bucket; `None` when the bucket does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketPolicy {
    pub bucket: String,
    pub policy: Option<IamPolicy>,
}

/// The answer to the `cache-headers` GET of a static app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheProbe {
    pub url: String,
    pub status: u16,
    pub cache_control: Option<String>,
}

/// sha256 values of the dist bucket, per zcd version (`None`: no `.sha256` object).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistObjects {
    pub bucket: String,
    pub sha256: BTreeMap<String, Option<String>>,
}

/// Everything the rules look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub project: ProjectId,
    pub profile: Profile,
    pub now: SystemTime,
    pub local: LocalFacts,
    /// The project: labels (`zcd-region`, `zcd-hard-stop`) and number (bucket names).
    pub project_meta: Observed<Project>,
    /// Every Cloud Run service of the project, with templates.
    pub services: Observed<Vec<ServiceView>>,
    /// AR repositories with images (the CI profile reads only the app's repository).
    pub repositories: Observed<Vec<RepositoryView>>,
    /// Total AR bytes per zcd project (`zcd-host` label).
    pub ar_bytes: Observed<Vec<(ProjectId, u64)>>,
    pub log_bucket: Observed<LogBucket>,
    pub billing: Observed<BillingInfo>,
    /// The zcd budget of the project (`None`: no budget with the zcd display name).
    pub budget: Observed<Option<Budget>>,
    pub state: Observed<StateObject>,
    /// Spend history of the current billing month (`None`: no object yet).
    pub history: Observed<Option<Vec<u8>>>,
    /// Kill-switch requests over 26 h.
    pub heartbeat: Observed<u64>,
    /// Hosting bytes sent over 24 h.
    pub hosting_bytes: Observed<u64>,
    pub routes: Observed<Vec<RoutedService>>,
    pub enabled_apis: Observed<BTreeSet<String>>,
    pub instances: Observed<Vec<Instance>>,
    pub disks: Observed<Vec<Disk>>,
    pub sa_keys: Observed<Vec<AccountKeys>>,
    /// State and dist bucket policies.
    pub buckets: Observed<Vec<BucketPolicy>>,
    /// The state bucket's retention policy and holds.
    pub state_bucket: Observed<StateBucketView>,
    /// WIF providers that exist (missing ones are left out).
    pub wif: Observed<Vec<WorkloadIdentityProvider>>,
    /// Every provider of zcd's pool `zcd-github` that is not deleted, whichever app it is for.
    pub wif_pool: Observed<Vec<WorkloadIdentityProvider>>,
    pub secrets: Observed<Vec<(SecretName, IamPolicy)>>,
    pub cache_probe: Observed<CacheProbe>,
    pub dist: Observed<DistObjects>,
    /// `roles/run.invoker` members of `zcd-dispatch`, sorted; `None` without that service.
    pub dispatch_invokers: Observed<Option<Vec<String>>>,
    /// The project's Cloud Scheduler jobs in every location (none while Cloud Scheduler is off).
    pub scheduler_jobs: Observed<Vec<SchedulerJob>>,
    /// Cloud Scheduler jobs of every zcd project (the audited one included), by project.
    pub scheduler_counts: Observed<Vec<(ProjectId, usize)>>,
    /// Active (enabled or disabled) Secret Manager versions of every zcd project, by project.
    pub secret_versions: Observed<Vec<(ProjectId, usize)>>,
    /// Annotations of each app's GitHub token secret, by app (apps without one are left out).
    pub dispatch_tokens: Observed<BTreeMap<String, Annotations>>,
    /// The refusals `zcd-dispatch` logged over [`super::DISPATCH_LOG_WINDOW`] and what followed
    /// them; `None` without that service (nothing is read then).
    pub dispatch_log: Observed<Option<DispatchView>>,
    /// The apps' database secrets (`zcd-<app>-database-url` labelled for `<app>`).
    pub database_secrets: Observed<Vec<DatabaseSecret>>,
    /// The apps' app secrets (`zcd-<app>-<NAME>` labelled `zcd-purpose=app-secret`).
    pub app_secrets: Observed<Vec<AppSecretView>>,
    /// The own accounts that production services run as (each app whose service runs as its own
    /// `zcd-run-<hash>`), with or without a database secret.
    pub own_accounts: Observed<Vec<OwnAccount>>,
    /// Firestore databases of the project and the rules of `(default)`.
    pub firestore: Observed<FirestoreView>,
    /// Who holds a Firestore data role on the project.
    pub data_access: Observed<DataAccess>,
    /// The zcd network of the `api-postgres-micro` recipe and the project's Cloud Routers.
    pub postgres: Observed<PostgresView>,
    /// e2-micro VMs and pd-standard disks of the other zcd projects on this project's billing
    /// account (the free e2-micro and the free 30 GB are per billing account).
    pub account_compute: Observed<crate::reconcile::postgres::AccountCompute>,
    /// The moves of apps to paid projects this project takes part in, and what a paid project's
    /// rules read (not read in the CI profile).
    pub graduate: Observed<GraduateView>,
    /// Cloud Run free-tier use of the project over the last 30 days (`ready-to-graduate`).
    pub free_tier_use: Observed<FreeTierUse>,
}

/// What the audit read about moves to paid projects.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraduateView {
    /// The progress object of each move the project takes part in, by app: in a paid project
    /// its own; in a zero-cost project those of the apps with a guard, a move label or
    /// maintenance mode here. `Ok(None)`: no move recorded; `Err`: unreadable (why).
    pub moves:
        BTreeMap<String, Result<Option<crate::reconcile::graduate::progress::Progress>, String>>,
    /// In a zero-cost project: the guards (`zcd-ks-<app>`) among its services, with the
    /// successful requests each answered over 26 h.
    pub guards: Vec<GuardView>,
    /// In a paid project (label `zcd-graduate`): what its own rules read.
    pub paid: Option<PaidView>,
}

/// A guard service and its heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardView {
    /// The app whose paid project it guards.
    pub app: String,
    pub service: crate::ports::ServiceName,
    /// Successful requests over 26 h.
    pub heartbeat: Observed<u64>,
}

/// What the rules of a paid project read besides the shared snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaidView {
    /// The app (label `zcd-graduate`).
    pub app: String,
    /// The prices object (`None`: missing; `Some(Err)`: does not parse, why).
    pub prices:
        Observed<Option<Result<crate::reconcile::graduate::prices::GraduatePrices, String>>>,
    /// The spend-cap budget and its cap (`None`: no spend-cap budget).
    pub spend_cap: Observed<Option<(Budget, Option<crate::ports::SpendCap>)>>,
    /// The guard in the zero-cost project of the move: its service (`None`: missing) with its
    /// heartbeat, and the labels of that project; `NotApplicable` without a recorded move.
    pub guard: Observed<ExternalGuard>,
    /// The app's Cloud SQL instance (`None`: none).
    pub cloud_sql: Observed<Option<crate::ports::SqlInstance>>,
}

/// The guard of a paid project in the zero-cost project the app came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalGuard {
    pub project: ProjectId,
    /// Labels of that project (`zcd-hard-stop`).
    pub project_labels: Observed<crate::ports::Labels>,
    /// `None`: the guard service does not exist.
    pub service: Option<Service>,
    pub heartbeat: Observed<u64>,
}

/// Cloud Run free-tier meters of the project over 30 days, rounded up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FreeTierUse {
    pub requests: u64,
    pub vcpu_seconds: u64,
    pub gib_seconds: u64,
    /// Bytes Hosting sent over the last 7 days.
    pub hosting_bytes_week: u64,
}

/// The zcd network (`zcd-net`) and the project's Cloud Routers, as the audit saw them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PostgresView {
    /// The zcd subnet; `None` when the project has none.
    pub subnet: Option<crate::ports::Subnetwork>,
    /// Firewall rules of the zcd network.
    pub firewalls: Vec<crate::ports::Firewall>,
    /// Cloud Routers in every network of the project.
    pub routers: Vec<crate::ports::Router>,
}

/// Firestore as the audit saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirestoreView {
    /// Every database (none while the Firestore API is off).
    pub databases: Vec<FirestoreDatabase>,
    /// The ruleset released for `(default)` (`cloud.firestore`); `None` when nothing is released
    /// or there is no `(default)` (the rules are then not read).
    pub rules: Option<RulesView>,
}

/// The ruleset a release points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesView {
    pub ruleset: String,
    /// It is zcd's deny-all ruleset (a missing ruleset is not).
    pub deny_all: bool,
}

/// The project's Firestore data roles.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataAccess {
    /// Every binding that reaches Firestore data: a Firestore data role of any member, and a
    /// broad role (editor, Firebase admin, import/export) of a service account that is not one
    /// of Google's own agents; sorted.
    pub grants: Vec<DataGrant>,
    /// Members (`serviceAccount:...`) that are zcd's own accounts of apps (name and hash agree).
    pub app_accounts: BTreeSet<String>,
}

/// One member's role binding that reaches Firestore data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataGrant {
    pub member: String,
    pub role: String,
    /// The binding's condition, when it has one.
    pub condition: Option<crate::ports::IamCondition>,
}

/// An app whose production service runs as its own account; `account` is `None` when that
/// account does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnAccount {
    pub app: String,
    pub account: Option<AppAccount>,
}
