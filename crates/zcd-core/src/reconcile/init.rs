//! `zcd init` for the shared host project and for the own
//! project of an isolated app (`zcd init --isolated <app>`).
//!
//! Shape:
//! 1. [`plan_init`] reads the actual state through the ports ([`InitPorts`]), computes an
//!    ordered list of [`InitChange`]s and stores them as a plan (`PlanBody::Init`, canonical JSON,
//!    sha256 plan id, target project, 15-minute TTL, digest of what was observed). Nothing is
//!    written to Google Cloud. With nothing to change it stores no plan: "0 changes".
//! 2. [`apply_init`] (`zcd apply <plan-id>`) re-observes the same resources; any difference is
//!    drift and the plan is refused. Then it executes the changes in order and deletes the plan.
//!
//! What a converged host project looks like:
//! * found by the label `zcd-host=shared` or created as `zcd-home-<6 hex>`; labels `zcd-host`,
//!   `zcd-region` and the `zcd-hard-stop` mirror;
//! * billing linked to `--billing-account` or the single open account the user sees;
//! * the APIs of [`REQUIRED_APIS`]; never Container Scanning / On-Demand Scanning;
//! * Firebase added; `_Default` log retention 30 days;
//! * service accounts `zcd-killswitch`, `zcd-ks-push`, `zcd-run` (apps) and `zcd-run-preview`
//!   (previews: preview code never runs with production's identity), the kill switch's custom
//!   role and the bindings, including `roles/iam.serviceAccountUser` for the kill switch on
//!   `zcd-run`, on `zcd-run-preview` **and on itself**: every `services.patch`, also the one
//!   writing its own `zcd-ks-level` label, needs actAs on the service's runtime SA;
//! * the custom role [`CI_ROLE_ID`] with only `resourcemanager.projects.get`, which `zcd ci`
//!   grants every app's CI on the project (nothing is granted here). Both custom roles are kept
//!   at launch stage GA: any other stage is drift that init patches back (a `DISABLED` role
//!   grants nothing);
//! * buckets `zcd-state-<projnum>` and `zcd-dist-<projnum>` (Standard, `us-central1`); the dist
//!   bucket holds the running zcd binary and its sha256;
//! * AR repositories `zcd-system` (`us-central1`, kill-switch image), `zcd-apps` (services
//!   region, app images) and `zcd-apps-preview` (services region, preview images: the CI of a
//!   preview branch can push and delete there, never in `zcd-apps`), all with cleanup keep 2;
//! * the kill-switch image `src-<hash>` and the Cloud Run service `zcd-killswitch`
//!   (internal, min 0 / max 1 instance, concurrency 1, timeout 600 s, 512Mi, 1 CPU, no
//!   `allUsers`), invoked only by `zcd-ks-push` through the push subscription
//!   `zcd-ks-budget-push` on topic `zcd-ks-budget` (redelivery backoff 10–600 s);
//! * the budget (1 unit of the account currency, 50 % / 100 %, free tier and
//!   discounts counted, promotions not, project filter, topic);
//! * `killswitch/state.json` (created once, `ifGenerationMatch=0`) and `zcd-ks-level` on the
//!   kill-switch service;
//! * hard stop: on only with `--accept-hard-stop=<project-id>` naming this very
//!   project; otherwise off, explained in the plan notes. The consent in the state is bound to
//!   the target project; a state that names another project is refused. The project label
//!   `zcd-hard-stop` mirrors it and is written last, after the state: a rebuild trusts
//!   the label, so it must never say `on` before the state records the consent.
//!
//! **What `zcd init` refuses to touch:**
//! * a project whose billing is off while its state shows a trip (`trip_level > 0`, intent
//!   `unlinking`/`done`) or cannot be read: linking billing again is `zcd revive`'s first step,
//!   and init would leave the project paying with every service closed;
//! * a missing state object while the mirrors show a trip (`zcd-ks-level` other than `0`, or
//!   services with `zcd-prev-ingress` or `zcd-prev-scaling`): a fresh state would hide the trip
//!   from revive and CI;
//!   the kill switch rebuilds it, then `zcd doctor --repair-state`;
//! * a plan whose changes are not what init plans for its own spec (an edited plan): roles
//!   only the wanted ones, the image only `zcd-system` with the computed tag, the budget only 1.
//!
//! A repeated `zcd init` after `zcd revive --raise-budget` brings the budget back to 1 and resets
//! `ack` to `rearm` with a CAS write.
//!
//! **Isolated apps** (`--isolated <app>`): the same reconciler with another target. The
//! project is labelled `zcd-host=isolated` and `zcd-app=<app>` (found by those labels or created
//! as `zcd-<app>-<6 hex>`) and gets its own budget, topic, state, kill switch and service
//! accounts. Every role of its kill-switch SA is granted on that project or its resources only
//! (no rights on other projects). Such an app cannot be routed under the shared
//! domain: `zcd route` routes it only on the Hosting sites of its own project.
//!
//! **Quota project during bootstrap**: Google bills API quota to the project named
//! in `x-goog-user-project`, which cannot be a project that does not exist yet, and an
//! API is usable through a quota project only when it is on there. Without a quota project
//! Google may charge another project. [`InitPorts::quota`] starts in bootstrap mode (no
//! quota project) for searching, creating and reading the project; as soon as the project exists
//! with the bootstrap APIs on (Service Usage, Resource Manager, Billing), it is the quota
//! project: while observing, or right after the first `EnableApis` step. Every later call goes to
//! an API that is on in it. The enabled-API list is read with the project as quota project
//! first; `SERVICE_DISABLED` is retried once without one and is otherwise a read error, never
//! "nothing is enabled". The Budgets API always runs with the project as quota project, and
//! `CreateBudget` looks for a budget of the same name first, so a repeated create adds none.
//!
//! **Dist binary**: CI downloads only `zcd/<version>/zcd-x86_64-unknown-linux-musl`, so the
//! object always has that name. The CLI hands in the running zcd, or on another build (macOS)
//! the musl build `ZCD_DIST_BINARY` names; a binary of another target skips the upload with a
//! warning.
//! A version is published once: when its `.sha256` names another build, workflows pin that
//! hash, so the upload is skipped with a note instead of replacing it.
//!
//! **Kill-switch template**: besides the image, `zcd init` checks env `ZCD_STATE_BUCKET`, min
//! instances 0 (a warm instance costs money), max instances 1, concurrency 1, timeout 600 s,
//! memory, CPU and the service account, and plans one template update for any drift
//! (`updateMask=template`, never ingress).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::revive::{LABEL_PREV_INGRESS, LABEL_PREV_SCALING, parse_service_name, service_key};
use super::schedule;
use super::{Pause, billing_gated};
use crate::killswitch_image::{self, KILLSWITCH_REGION, KillswitchSources, SYSTEM_REPOSITORY};
use crate::ks_guard::{KILLSWITCH_SERVICE, killswitch_service};
use crate::ks_state::{
    AckMode, Amount, HardStop, HardStopMode, IntentStatus, KsState, KsStateError, LABEL_HARD_STOP,
    LABEL_KS_LEVEL, Timestamp, TripLevel, state_bucket, state_object,
};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanStore, StateError, StateSnapshot,
    StoredPlan, sha256_hex, store_plan,
};
use crate::ports::{
    AlertPolicy, AlertingApi, ArApi, BillingAccountId, BillingApi, BucketsApi, Budget, BudgetSpec,
    BudgetsApi, CreditTypesTreatment, CustomRoleName, EnvValue, EnvVar, FirebaseApi, IamApi,
    IamPolicy, ImageBuilder, Ingress, Labels, LoggingApi, Money, NotificationChannel, ObjectName,
    PortError, Principal, Project, ProjectId, ProjectNumber, ProjectState, ProjectsApi, PubSubApi,
    PushConfig, ROLE_STAGE_GA, RepositoryName, RetryPolicy, RunApi, ServiceAccountName,
    ServiceScaling, ServiceUsageApi, StateStore, Subscription, SubscriptionName, SubscriptionPatch,
    TemplateSummary, TopicName, ZCD_BUDGET_CREDIT_TYPES,
};
use crate::redact;
use crate::workflow::is_sha256;

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------

/// Project label naming a zcd host project (`shared` or `isolated`).
pub const LABEL_HOST: &str = "zcd-host";
/// Value of [`LABEL_HOST`] for the shared host project.
pub const HOST_SHARED: &str = "shared";
/// Value of [`LABEL_HOST`] for the own project of an isolated app.
pub const HOST_ISOLATED: &str = "isolated";
/// Project label naming the app of an isolated host project.
pub const LABEL_APP: &str = "zcd-app";
/// Project label with the services region (one value per project).
pub const LABEL_REGION: &str = "zcd-region";
/// Project label marking test projects (`zcd-purpose=test`).
pub const LABEL_PURPOSE: &str = "zcd-purpose";
/// Services region when neither `--region` nor the project label says otherwise.
pub const DEFAULT_REGION: &str = "europe-west1";
/// Prefix of a new host project's ID; 6 random hex digits follow.
pub const NEW_PROJECT_PREFIX: &str = "zcd-home-";
/// Longest app prefix in a new isolated project's ID: `zcd-` + app + `-` + 6 hex ≤ 30.
const ISOLATED_ID_APP_CHARS: usize = 19;
/// Target triple of the zcd binary CI downloads from the dist bucket.
pub const DIST_TARGET: &str = "x86_64-unknown-linux-musl";
/// Google's form for more projects.
pub const PROJECT_QUOTA_URL: &str = "https://support.google.com/cloud/answer/6330231";

/// APIs a host project needs. Container Scanning and On-Demand Scanning are never enabled
/// ([`crate::ports::NEVER_ENABLE`]).
pub const REQUIRED_APIS: [&str; 15] = [
    "artifactregistry.googleapis.com",
    "billingbudgets.googleapis.com",
    "cloudasset.googleapis.com",
    "cloudbilling.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "firebase.googleapis.com",
    "firebasehosting.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "pubsub.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "serviceusage.googleapis.com",
    "storage.googleapis.com",
];
/// Enabled before billing is linked: most other APIs refuse to be enabled without billing.
const BOOTSTRAP_APIS: [&str; 3] = [
    "cloudbilling.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "serviceusage.googleapis.com",
];

const API_BILLING: &str = "cloudbilling.googleapis.com";
const API_BUDGETS: &str = "billingbudgets.googleapis.com";
const API_FIREBASE: &str = "firebase.googleapis.com";
const API_LOGGING: &str = "logging.googleapis.com";
const API_IAM: &str = "iam.googleapis.com";
const API_RESOURCE_MANAGER: &str = "cloudresourcemanager.googleapis.com";
const API_STORAGE: &str = "storage.googleapis.com";
const API_AR: &str = "artifactregistry.googleapis.com";
const API_RUN: &str = "run.googleapis.com";
const API_PUBSUB: &str = "pubsub.googleapis.com";
const API_MONITORING: &str = "monitoring.googleapis.com";

/// AR repository for app images in the services region (an app's repository lives in the
/// region of its service).
pub const APP_REPOSITORY: &str = "zcd-apps";
/// AR repository for preview images (`<app>-preview`), next to [`APP_REPOSITORY`]: the CI of a
/// preview branch may push and delete there, never in the repository of production images.
pub const PREVIEW_REPOSITORY: &str = "zcd-apps-preview";
/// Versions per package the AR cleanup keeps.
pub const CLEANUP_KEEP: u32 = 2;
/// `_Default` log retention: ≤ 30 days costs nothing.
pub const LOG_RETENTION_DAYS: u32 = 30;
/// Location of both zcd buckets (free tier).
pub const BUCKET_LOCATION: &str = "us-central1";

/// Budget topic the kill switch listens on.
pub const BUDGET_TOPIC: &str = "zcd-ks-budget";
/// Push subscription delivering budget messages to the kill switch.
pub const PUSH_SUBSCRIPTION: &str = "zcd-ks-budget-push";
/// Push ack deadline = the kill switch's request timeout.
pub const ACK_DEADLINE_SECONDS: u32 = 600;
/// How long undelivered budget messages are kept (Pub/Sub maximum).
pub const MESSAGE_RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);
/// Budget thresholds in percent.
pub const BUDGET_THRESHOLDS: [u16; 2] = [50, 100];
/// Redelivery backoff of the push subscription: a failing kill switch is retried after
/// 10 s, backing off to 10 min, instead of at once in a loop.
pub const PUSH_RETRY: RetryPolicy = RetryPolicy {
    minimum_backoff: Duration::from_secs(10),
    maximum_backoff: Duration::from_secs(600),
};

/// Service account of the kill switch.
pub const SA_KILLSWITCH: &str = "zcd-killswitch";
/// Service account that signs the push subscription's OIDC tokens.
pub const SA_PUSH: &str = "zcd-ks-push";
/// Runtime service account of app services.
pub const SA_RUN: &str = "zcd-run";
/// Runtime service account of preview services (`<app>-preview`): preview code never runs with
/// the identity of production.
pub const SA_RUN_PREVIEW: &str = "zcd-run-preview";
/// Every service account `zcd init` creates, in plan order.
pub const ZCD_SERVICE_ACCOUNTS: [&str; 4] = [SA_KILLSWITCH, SA_PUSH, SA_RUN, SA_RUN_PREVIEW];
/// ID of the kill switch's custom role.
pub const KILLSWITCH_ROLE_ID: &str = "zcdKillswitch";
/// Exact permissions of the kill switch's custom role. No `run.operations.get`: the kill
/// switch waits for a patch by polling `services.get`.
pub const KILLSWITCH_PERMISSIONS: [&str; 13] = [
    // Reads the label fingerprint of one VM (`instances.get`; the listing shows no more).
    "compute.instances.get",
    "compute.instances.list",
    // Labels a VM it stops while its state refuses writes (`instances.setLabels`), so that
    // `zcd revive` can start it again.
    "compute.instances.setLabels",
    "compute.instances.stop",
    // Waits for that label operation before the stop (`zoneOperations.get`); read only.
    "compute.zoneOperations.get",
    // Firebase Hosting has no release-level permissions: `sites.get` lists releases and
    // `sites.update` creates the SITE_DISABLE release (checked against the live API).
    "firebasehosting.sites.get",
    "firebasehosting.sites.list",
    "firebasehosting.sites.update",
    // The traffic tripwire reads the project's metrics (`projects.timeSeries.list`); read only.
    "monitoring.timeSeries.list",
    "resourcemanager.projects.get",
    "run.services.get",
    "run.services.list",
    "run.services.update",
];
/// ID of the custom role `zcd ci` grants every app's CI identity on the project.
pub const CI_ROLE_ID: &str = "zcdCiDeploy";
/// Exact permissions of the CI role: `zcd deploy` in CI reads the project and its labels. The
/// predefined role with this permission (`roles/browser`) also reads the project's IAM policy
/// and browses folders.
pub const CI_ROLE_PERMISSIONS: [&str; 1] = ["resourcemanager.projects.get"];
/// Lets the kill switch unlink billing from this project only.
pub const ROLE_BILLING_PROJECT_MANAGER: &str = "roles/billing.projectManager";
/// Lets the kill switch patch services that run as `zcd-run` or `zcd-run-preview`, and its own
/// service (`zcd neon link` and `zcd firestore init` grant it on an app's own account too).
pub const ROLE_SA_USER: &str = "roles/iam.serviceAccountUser";
/// Kill switch on the state bucket only.
pub const ROLE_OBJECT_ADMIN: &str = "roles/storage.objectAdmin";
/// Push SA on the kill-switch service only.
pub const ROLE_RUN_INVOKER: &str = "roles/run.invoker";
/// Members that would make the kill switch public; never allowed on it.
pub(crate) const PUBLIC_MEMBERS: [&str; 2] = ["allUsers", "allAuthenticatedUsers"];

/// Environment variable naming the state bucket for the kill switch.
pub const KILLSWITCH_BUCKET_ENV: &str = "ZCD_STATE_BUCKET";
/// Container port of the kill-switch image (functions-framework listens on `$PORT`, 8080).
pub const KILLSWITCH_PORT: u16 = 8080;
/// Memory of the kill-switch container.
pub const KILLSWITCH_MEMORY: &str = "512Mi";
/// CPUs of the kill-switch container.
pub const KILLSWITCH_CPU: u8 = 1;
/// The kill switch keeps no warm instance (zero cost while idle).
pub const KILLSWITCH_MIN_INSTANCES: u32 = 0;
/// Request timeout of the kill switch.
pub const KILLSWITCH_TIMEOUT: Duration = Duration::from_secs(600);
/// The kill switch runs at most one instance.
pub const KILLSWITCH_MAX_INSTANCES: u32 = 1;
/// One request at a time per instance.
pub const KILLSWITCH_CONCURRENCY: u32 = 1;

/// IAM read-modify-write attempts after a concurrent policy change.
const IAM_ATTEMPTS: u32 = 3;
/// CAS attempts on the state object.
const STATE_ATTEMPTS: u32 = 5;
/// Retries of a step that hits 403 `SERVICE_DISABLED` right after its API was enabled.
const ENABLEMENT_ATTEMPTS: u32 = 10;
/// Pause between those retries (the API needs up to a minute to settle).
const ENABLEMENT_PAUSE: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------------------------

/// Which project Google bills for API quota while `zcd init` runs (`x-goog-user-project`).
/// The CLI switches its HTTP client; tests record the switches.
pub trait QuotaScope: Send + Sync {
    /// Send no quota project: the target project does not exist yet or has no billing.
    fn bootstrap(&self);
    /// Bill quota to `project`: it exists and billing is linked (or its Budgets API is on).
    fn use_project(&self, project: &ProjectId);
}

/// A [`QuotaScope`] that ignores the switches (fakes have no quota project).
#[derive(Debug, Default, Clone, Copy)]
pub struct FixedQuota;

impl QuotaScope for FixedQuota {
    fn bootstrap(&self) {}
    fn use_project(&self, _project: &ProjectId) {}
}

/// The ports `zcd init` uses.
#[derive(Clone, Copy)]
pub struct InitPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub billing: &'a dyn BillingApi,
    pub budgets: &'a dyn BudgetsApi,
    pub service_usage: &'a dyn ServiceUsageApi,
    pub firebase: &'a dyn FirebaseApi,
    pub logging: &'a dyn LoggingApi,
    pub iam: &'a dyn IamApi,
    pub buckets: &'a dyn BucketsApi,
    /// Small GCS objects with CAS: the state object and the dist `.sha256`.
    pub objects: &'a dyn StateStore,
    pub ar: &'a dyn ArApi,
    pub builder: &'a dyn ImageBuilder,
    pub run: &'a dyn RunApi,
    pub pubsub: &'a dyn PubSubApi,
    /// Alert policies and notification channels (`--fast-alerts`).
    pub alerting: &'a dyn AlertingApi,
    pub pause: &'a dyn Pause,
    /// Quota-project switch.
    pub quota: &'a dyn QuotaScope,
}

/// What the user asked for (`zcd init` flags).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitRequest {
    /// `--project`: use (or create) exactly this project.
    pub project: Option<ProjectId>,
    /// `--billing-account`.
    pub billing_account: Option<BillingAccountId>,
    /// `--region` for app services; default: the project's `zcd-region` label, then
    /// [`DEFAULT_REGION`].
    pub region: Option<String>,
    /// `--accept-hard-stop=<project-id>`.
    pub accept_hard_stop: Option<ProjectId>,
    /// Account running zcd (recorded as `hard_stop.consented_by`).
    pub operator: Option<String>,
    /// 6 lowercase hex digits for a new project's ID (the CLI draws them at random).
    pub new_project_suffix: String,
    /// `--isolated <app>`: the own project of this app instead of the shared host.
    pub isolated: Option<String>,
    /// `--tripwire <percent|off>`: the traffic tripwire threshold as a percent of the budget per
    /// hour, 0 = off; `None` keeps the setting (the default for a new state).
    pub tripwire: Option<u8>,
    /// `--fast-alerts`: create the alert policy and its channel; without it `zcd init` removes
    /// the ones an earlier run created.
    pub fast_alerts: bool,
}

/// The zcd binary uploaded to `zcd-dist-<projnum>`: the running zcd, or the musl build of the
/// same version that `ZCD_DIST_BINARY` names. The CLI reads the bytes; the core only hashes and
/// uploads them. `Debug` shows the size, not the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DistBinary {
    /// zcd version, e.g. `0.0.1-alpha.1`.
    pub version: String,
    /// Target triple of the binary, e.g. `x86_64-unknown-linux-musl`.
    pub target: String,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for DistBinary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DistBinary(zcd {} {}, {} bytes)",
            self.version,
            self.target,
            self.bytes.len()
        )
    }
}

impl DistBinary {
    /// Name, version and hash as recorded in the plan.
    pub fn info(&self) -> DistInfo {
        DistInfo {
            version: self.version.clone(),
            target: self.target.clone(),
            sha256: sha256_hex(&self.bytes),
            size_bytes: self.bytes.len() as u64,
        }
    }
}

/// The dist binary as recorded in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistInfo {
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size_bytes: u64,
}

impl DistInfo {
    /// `zcd/<version>/zcd-x86_64-unknown-linux-musl`: always the musl name, because
    /// CI downloads only that build. A binary of another target is never uploaded.
    pub fn object(&self) -> String {
        format!("zcd/{}/zcd-{DIST_TARGET}", self.version)
    }

    /// `zcd/<version>/zcd-x86_64-unknown-linux-musl.sha256`.
    pub fn sha_object(&self) -> String {
        format!("{}.sha256", self.object())
    }

    /// Content of the `.sha256` object, in `sha256sum` format.
    pub fn sha_text(&self) -> String {
        format!("{}  zcd-{DIST_TARGET}\n", self.sha256)
    }

    /// The running zcd is the musl build CI downloads; only then is it uploaded.
    pub fn is_dist_target(&self) -> bool {
        self.target == DIST_TARGET
    }

    fn check(&self) -> Result<(), InitError> {
        let safe = |part: &str| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        };
        if safe(&self.version) && safe(&self.target) {
            Ok(())
        } else {
            Err(InitError::Invalid(format!(
                "zcd version `{}` / target `{}` cannot be used in an object name",
                self.version, self.target
            )))
        }
    }
}

/// Bucket roles of a host project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BucketPurpose {
    /// `zcd-state-<projnum>`: kill-switch state.
    State,
    /// `zcd-dist-<projnum>`: the pinned zcd binary for CI.
    Dist,
}

impl BucketPurpose {
    /// Bucket name for a project number.
    pub fn bucket(self, number: ProjectNumber) -> String {
        match self {
            Self::State => state_bucket(number),
            Self::Dist => dist_bucket(number),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Dist => "dist",
        }
    }
}

/// `zcd-dist-<projnum>`.
pub fn dist_bucket(number: ProjectNumber) -> String {
    format!("zcd-dist-{}", number.0)
}

/// Thresholds of the zcd budget of an app's paid project (e-mails; its kill switch computes its
/// own levels from the ceiling).
pub const PAID_BUDGET_THRESHOLDS: [u16; 3] = [50, 90, 100];

/// The zcd budget of an app's paid project (label `zcd-graduate`) on a repeated `zcd init`: the
/// ceiling `zcd graduate` set, never 1 unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PaidBudget {
    /// The ceiling of `graduate` in the state (`state`), or of the `zcd-grad-*` mirror labels
    /// when the state has none (`mirrors`). `topic` is the one the budget notifies now (the
    /// guard's), kept as it is.
    State {
        amount: Amount,
        currency: String,
        topic: Option<String>,
    },
    Mirrors {
        amount: Amount,
        currency: String,
        topic: Option<String>,
    },
    /// Neither can be read: the budget step is skipped.
    Unknown { reason: String },
}

impl PaidBudget {
    /// The amount, currency and topic of a known ceiling.
    fn ceiling(&self) -> Option<(Amount, &str, Option<&str>)> {
        match self {
            Self::State {
                amount,
                currency,
                topic,
            }
            | Self::Mirrors {
                amount,
                currency,
                topic,
            } => Some((*amount, currency, topic.as_deref())),
            Self::Unknown { .. } => None,
        }
    }
}

/// Display name of the zcd budget of a project; other budgets of the account are never touched.
pub fn budget_display_name(project: &ProjectId) -> String {
    format!("zcd budget {project}")
}

// ---------------------------------------------------------------------------------------------
// Plan body
// ---------------------------------------------------------------------------------------------

/// One change of an init plan, in execution order. Resource names that depend on the project
/// number are derived when the step runs, so a plan for a project that does not exist yet is
/// complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum InitChange {
    CreateProject {
        labels: Labels,
    },
    MergeProjectLabels {
        set: Labels,
    },
    LinkBilling {
        account: String,
        /// The billing info could not be read while planning: apply re-reads it and links only
        /// when the project is not linked to `account` yet.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unknown: bool,
    },
    EnableApis {
        services: Vec<String>,
    },
    AddFirebase,
    SetLogRetention {
        from: u32,
        to: u32,
    },
    CreateServiceAccount {
        account_id: String,
    },
    CreateCustomRole,
    /// Brings the kill-switch role back to its permissions and launch stage GA.
    UpdateCustomRole {
        add: BTreeSet<String>,
        remove: BTreeSet<String>,
        /// The launch stage read, when it is not GA.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage: Option<String>,
    },
    /// The CI role [`CI_ROLE_ID`].
    CreateCiRole,
    UpdateCiRole {
        add: BTreeSet<String>,
        remove: BTreeSet<String>,
        /// The launch stage read, when it is not GA.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage: Option<String>,
    },
    GrantProjectRole {
        role: String,
        member: String,
    },
    GrantServiceAccountRole {
        account_id: String,
        role: String,
        member: String,
    },
    CreateBucket {
        purpose: BucketPurpose,
    },
    GrantBucketRole {
        purpose: BucketPurpose,
        role: String,
        member: String,
    },
    UploadDist,
    CreateState,
    CreateRepository {
        repository: String,
        location: String,
    },
    EnforceCleanup {
        repository: String,
        location: String,
    },
    BuildImage {
        image: String,
    },
    CreateKillswitchService {
        image: String,
        /// Initial `zcd-ks-level` mirror: the state's trip level, 0 for a new state.
        level: String,
    },
    UpdateKillswitchImage {
        from: Option<String>,
        to: String,
    },
    /// Template drift beyond the image (env, scaling, concurrency, timeout, service account):
    /// the whole kill-switch template is written again (`updateMask=template`, never ingress).
    UpdateKillswitchTemplate {
        differences: Vec<String>,
    },
    CloseKillswitchIngress,
    /// The dispatch service of scheduled rebuilds runs the kill switch's image by digest:
    /// moves it to the digest of this zcd's kill-switch image (known once that image exists,
    /// so read when the step runs). `from` is the image it runs now.
    UpdateDispatchImage {
        from: Option<String>,
    },
    /// Deletes older versions of the kill-switch image so that 2 remain (the new one and the
    /// one before it; digests the kill switch or the dispatch service run are never deleted):
    /// the repository cleanup policy runs only about once a day, and the audit counts versions.
    PruneKillswitchImages,
    RemoveKillswitchInvoker {
        member: String,
    },
    GrantKillswitchInvoker {
        member: String,
    },
    SetKillswitchLevelLabel {
        level: String,
    },
    CreateTopic,
    CreatePushSubscription,
    /// Settings of the existing push subscription changed in place
    /// (`subscriptions.patch`); its queued messages stay. Apply re-derives the patch.
    UpdatePushSubscription {
        differences: Vec<String>,
    },
    CreateBudget,
    UpdateBudget {
        budget: String,
        differences: Vec<String>,
    },
    EnableHardStop,
    ResetRaisedBudget {
        raised_amount: String,
    },
    /// The `pubsub` notification channel on the budget topic (`--fast-alerts`).
    CreateAlertChannel,
    /// Removes a notification channel zcd made (`zcd-purpose=tripwire`).
    DeleteAlertChannel {
        channel: String,
    },
    /// `roles/pubsub.publisher` on the budget topic for the Monitoring notification service
    /// agent (derived from the project number when the step runs).
    GrantAlertPublisher,
    /// Removes that binding.
    RevokeAlertPublisher,
    /// zcd's alert policy with its conditions, notifying zcd's channel.
    CreateAlertPolicy {
        conditions: usize,
    },
    /// Removes an alert policy zcd made (`zcd-purpose=tripwire`).
    DeleteAlertPolicy {
        policy: String,
    },
    /// The tripwire settings in `killswitch/state.json` (CAS write).
    SetTripwire {
        /// `None` = the default percent.
        percent: Option<u8>,
        fast_alerts: bool,
    },
}

/// The `zcd init` plan body (`PlanBody::Init`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitSpec {
    pub project: ProjectId,
    /// `--isolated <app>`: the app's own project; absent for the shared host, so shared
    /// plans serialise exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated_app: Option<String>,
    /// Known when the project already exists.
    pub project_number: Option<u64>,
    /// Services region.
    pub region: String,
    /// Billing account the project is (or will be) linked to.
    pub billing_account: String,
    /// Currency of that account: the budget is 1 unit of it.
    pub currency: String,
    /// Hard stop after apply.
    pub hard_stop: HardStop,
    /// `tripwire.percent_per_hour` after apply (`None` = the default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripwire_percent: Option<u8>,
    /// Fast alerts after apply (`--fast-alerts`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fast_alerts: bool,
    /// An app's paid project: its budget is the ceiling (absent for any other project).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_budget: Option<PaidBudget>,
    /// `src-<hash>` of the embedded kill-switch sources.
    pub image_tag: String,
    pub dist: DistInfo,
    pub changes: Vec<InitChange>,
}

impl InitSpec {
    /// `account` as zcd shows it: masked, with the currency (`…-3C4D (EUR)`). The account's
    /// display name is never shown: it is the user's own text and may name a person.
    pub fn billing_text(&self, account: &str) -> String {
        format!("{} ({})", redact::billing_account(account), self.currency)
    }

    /// `zcd-host` value of the target project.
    fn host(&self) -> &'static str {
        if self.isolated_app.is_some() {
            HOST_ISOLATED
        } else {
            HOST_SHARED
        }
    }

    fn number_text(&self) -> String {
        self.project_number
            .map_or_else(|| "<projnum>".to_owned(), |n| n.to_string())
    }

    fn bucket_text(&self, purpose: BucketPurpose) -> String {
        format!("zcd-{}-{}", purpose.label(), self.number_text())
    }

    /// One line describing `change`.
    pub fn describe(&self, change: &InitChange) -> String {
        let project = &self.project;
        match change {
            InitChange::CreateProject { labels } => {
                format!("create project {project} (labels {})", labels_text(labels))
            }
            InitChange::MergeProjectLabels { set } => {
                format!("set project labels {}", labels_text(set))
            }
            InitChange::LinkBilling {
                account,
                unknown: false,
            } => {
                format!("link billing account {}", self.billing_text(account))
            }
            InitChange::LinkBilling {
                account,
                unknown: true,
            } => format!(
                "billing state unknown → link billing account {} (idempotent: apply re-reads \
                 the billing info first)",
                self.billing_text(account)
            ),
            InitChange::EnableApis { services } => {
                format!("enable {} API(s): {}", services.len(), services.join(", "))
            }
            InitChange::AddFirebase => "add Firebase to the project".to_owned(),
            InitChange::SetLogRetention { from, to } => {
                format!("set _Default log retention {from} → {to} days")
            }
            InitChange::CreateServiceAccount { account_id } => {
                format!("create service account {account_id}@{project}.iam.gserviceaccount.com")
            }
            InitChange::CreateCustomRole => format!(
                "create custom role {KILLSWITCH_ROLE_ID} ({} permissions)",
                KILLSWITCH_PERMISSIONS.len()
            ),
            InitChange::UpdateCustomRole { add, remove, stage } => format!(
                "update custom role {KILLSWITCH_ROLE_ID}: add [{}], remove [{}]{}",
                join(add),
                join(remove),
                stage_text(stage)
            ),
            InitChange::CreateCiRole => format!(
                "create custom role {CI_ROLE_ID} ({}) for the CI of zcd apps",
                CI_ROLE_PERMISSIONS.join(", ")
            ),
            InitChange::UpdateCiRole { add, remove, stage } => format!(
                "update custom role {CI_ROLE_ID}: add [{}], remove [{}]{}",
                join(add),
                join(remove),
                stage_text(stage)
            ),
            InitChange::GrantProjectRole { role, member } => {
                format!("grant {role} on project {project} to {member}")
            }
            InitChange::GrantServiceAccountRole {
                account_id,
                role,
                member,
            } => format!("grant {role} on service account {account_id} to {member}"),
            InitChange::CreateBucket { purpose } => format!(
                "create bucket {} (Standard, {BUCKET_LOCATION})",
                self.bucket_text(*purpose)
            ),
            InitChange::GrantBucketRole {
                purpose,
                role,
                member,
            } => format!(
                "grant {role} on bucket {} to {member}",
                self.bucket_text(*purpose)
            ),
            InitChange::UploadDist => format!(
                "upload zcd {} ({}, sha256 {}) to gs://{}/{} and its .sha256",
                self.dist.version,
                self.dist.target,
                short(&self.dist.sha256),
                self.bucket_text(BucketPurpose::Dist),
                self.dist.object()
            ),
            InitChange::CreateState => format!(
                "create gs://{}/killswitch/state.json (trip level 0, hard stop {}; create-only)",
                self.bucket_text(BucketPurpose::State),
                self.hard_stop.mode.label()
            ),
            InitChange::CreateRepository {
                repository,
                location,
            } => format!(
                "create Artifact Registry repository {repository} in {location} (cleanup keep \
                 {CLEANUP_KEEP}, dry-run)"
            ),
            InitChange::EnforceCleanup {
                repository,
                location,
            } => format!(
                "enforce cleanup keep {CLEANUP_KEEP} on {repository} in {location} (older versions \
                 are deleted)"
            ),
            InitChange::BuildImage { image } => {
                format!("build and push the kill-switch image {image} (docker buildx, linux/amd64)")
            }
            InitChange::CreateKillswitchService { image, level } => format!(
                "create Cloud Run service {} in {KILLSWITCH_REGION} (internal, min 0 / max 1 \
                 instance, concurrency 1, timeout 600 s, label {LABEL_KS_LEVEL}={level}) from \
                 {image}",
                KILLSWITCH_SERVICE
            ),
            InitChange::UpdateKillswitchImage { from, to } => format!(
                "update the kill-switch image {} → {to}",
                from.as_deref().unwrap_or("<unknown>")
            ),
            InitChange::UpdateKillswitchTemplate { differences } => format!(
                "rewrite the kill-switch template (updateMask=template, ingress untouched): {}",
                differences.join("; ")
            ),
            InitChange::CloseKillswitchIngress => {
                "set the kill-switch service ingress to internal".to_owned()
            }
            InitChange::UpdateDispatchImage { from } => format!(
                "move the Cloud Run service {} ({}) of scheduled rebuilds to the kill-switch \
                 image {} by digest (it runs {}; Artifact Registry keeps only 2 versions)",
                schedule::DISPATCH_SERVICE,
                schedule::DISPATCH_REGION,
                killswitch_image::image_ref(&self.project, &self.image_tag),
                from.as_deref().unwrap_or("<unknown>")
            ),
            InitChange::PruneKillswitchImages => format!(
                "delete older kill-switch images in {SYSTEM_REPOSITORY} (keep {CLEANUP_KEEP})"
            ),
            InitChange::RemoveKillswitchInvoker { member } => {
                format!("remove {ROLE_RUN_INVOKER} of {member} from the kill-switch service")
            }
            InitChange::GrantKillswitchInvoker { member } => {
                format!("grant {ROLE_RUN_INVOKER} on the kill-switch service to {member}")
            }
            InitChange::SetKillswitchLevelLabel { level } => {
                format!("set label {LABEL_KS_LEVEL}={level} on the kill-switch service")
            }
            InitChange::CreateTopic => format!("create Pub/Sub topic {BUDGET_TOPIC}"),
            InitChange::CreatePushSubscription => format!(
                "create push subscription {PUSH_SUBSCRIPTION} → kill switch (OIDC {SA_PUSH}, ack \
                 deadline {ACK_DEADLINE_SECONDS} s, retry backoff {}–{} s, never expires)",
                PUSH_RETRY.minimum_backoff.as_secs(),
                PUSH_RETRY.maximum_backoff.as_secs()
            ),
            InitChange::UpdatePushSubscription { differences } => format!(
                "update push subscription {PUSH_SUBSCRIPTION} in place (subscriptions.patch, \
                 queued messages stay): {}",
                differences.join("; ")
            ),
            InitChange::CreateBudget => format!(
                "create budget {}: 1 {} for project {project}, thresholds 50 % / 100 %, free tier \
                 and discounts counted, promotions not, notifications to {BUDGET_TOPIC}",
                budget_display_name(project),
                self.currency
            ),
            InitChange::UpdateBudget {
                budget,
                differences,
            } => format!(
                "update budget {} ({budget}): {}",
                budget_display_name(project),
                differences.join("; ")
            ),
            InitChange::EnableHardStop => format!(
                "turn the hard stop on in killswitch/state.json (consent by {}; CAS write)",
                self.hard_stop
                    .consented_by
                    .as_deref()
                    .map_or_else(|| "<unknown>".to_owned(), redact::email)
            ),
            InitChange::ResetRaisedBudget { raised_amount } => format!(
                "reset ack in killswitch/state.json: raise_budget ({raised_amount}) → rearm, clear \
                 budget_amount and raised_at (compare-and-set write)"
            ),
            InitChange::CreateAlertChannel => format!(
                "create the Cloud Monitoring notification channel \"{}\" (pubsub → topic \
                 {BUDGET_TOPIC})",
                tripwire::ALERT_CHANNEL_NAME
            ),
            InitChange::DeleteAlertChannel { channel } => {
                format!("delete the notification channel {channel} (zcd-purpose=tripwire)")
            }
            InitChange::GrantAlertPublisher => format!(
                "grant {} on topic {BUDGET_TOPIC} to the Monitoring notification service agent \
                 service-{}@gcp-sa-monitoring-notification",
                tripwire::ROLE_PUBLISHER,
                self.number_text()
            ),
            InitChange::RevokeAlertPublisher => format!(
                "remove {} on topic {BUDGET_TOPIC} from the Monitoring notification service agent",
                tripwire::ROLE_PUBLISHER
            ),
            InitChange::CreateAlertPolicy { conditions } => format!(
                "create the alert policy \"{}\" ({conditions} conditions: Hosting and Cloud Run \
                 egress at a cost of {} or more per hour; paid from {} at the earliest, see the \
                 note)",
                tripwire::ALERT_POLICY_NAME,
                tripwire::threshold_per_hour(tripwire::effective_percent(self.tripwire_percent))
                    .map_or_else(|| "?".to_owned(), |a| a.to_string()),
                tripwire::ALERTING_CHARGED_FROM
            ),
            InitChange::DeleteAlertPolicy { policy } => {
                format!("delete the alert policy {policy} (zcd-purpose=tripwire)")
            }
            InitChange::SetTripwire {
                percent,
                fast_alerts,
            } => format!(
                "set the traffic tripwire in killswitch/state.json: {}, fast alerts {} (CAS \
                 write)",
                match tripwire::effective_percent(*percent) {
                    0 => "off".to_owned(),
                    p => format!("{p} % of the budget per hour"),
                },
                if *fast_alerts { "on" } else { "off" }
            ),
        }
    }
}

fn labels_text(labels: &Labels) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn join(items: &BTreeSet<String>) -> String {
    items
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// Why `zcd init` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum InitError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error(
        "--accept-hard-stop={given} does not name the target project {target}; the consent is \
         bound to one project, refusing"
    )]
    HardStopMismatch { given: ProjectId, target: ProjectId },
    #[error(
        "several shared zcd host projects carry zcd-host=shared: {}; pass --project",
        .projects.join(", ")
    )]
    SeveralHosts { projects: Vec<String> },
    #[error(
        "several projects carry zcd-host=isolated and zcd-app={app}: {}; pass --project",
        .projects.join(", ")
    )]
    SeveralIsolated { app: String, projects: Vec<String> },
    #[error(
        "cannot create project {project}: the project quota of your account is used up \
         ({message}). An isolated app needs a project of its own. Free a slot (`gcloud projects \
         list`, then `gcloud projects delete <unused-id>`; a deleted project keeps counting for \
         30 days) or ask Google for more projects: {PROJECT_QUOTA_URL}"
    )]
    ProjectQuota { project: ProjectId, message: String },
    #[error("project {project} {reason}; zcd never takes over a project it did not create")]
    ForeignProject { project: ProjectId, reason: String },
    #[error("project {0} is pending deletion; pick another project")]
    ProjectPendingDeletion(ProjectId),
    #[error("no open billing account is visible to you; pass --billing-account")]
    NoBillingAccount,
    #[error(
        "cannot list your billing accounts (permission denied), so zcd init cannot learn the \
         currency of the budget it sets, not even for a --billing-account you name. Ask an \
         administrator of the billing account to grant you roles/billing.viewer on it (`gcloud \
         billing accounts add-iam-policy-binding`), then run zcd init again"
    )]
    BillingAccountsUnreadable,
    #[error(
        "several open billing accounts: {}; pass --billing-account <the last 4 characters>",
        redact::billing_accounts(.accounts)
    )]
    SeveralBillingAccounts { accounts: Vec<String> },
    #[error(
        "billing account {} is not an open account visible to you",
        redact::billing_account(.0)
    )]
    UnknownBillingAccount(String),
    #[error("{0}")]
    BillingAccountPick(#[from] redact::AccountPickError),
    #[error(
        "project {project} is linked to billing account {}, not {}; zcd does not move projects \
         between billing accounts",
        redact::billing_account(.linked),
        redact::billing_account(.requested)
    )]
    BillingAccountMismatch {
        project: ProjectId,
        linked: String,
        requested: String,
    },
    #[error(
        "billing account {account} has no free project link left ({message}). Ask Google to raise \
         the limit: {QUOTA_INCREASE_URL}"
    )]
    BillingQuota { account: String, message: String },
    #[error("{0}; run `zcd doctor` for details")]
    StateCorrupt(KsStateError),
    #[error(
        "refusing to link billing to {project}: {reason}. Linking billing again is the first \
         step of `zcd revive`, which then re-arms the kill switch and reopens what it closed; \
         zcd init would leave the project paying with every service closed. Run `zcd revive \
         --project {project}`"
    )]
    RelinkRefused { project: ProjectId, reason: String },
    #[error(
        "killswitch/state.json of {project} is missing, but {evidence}: the kill switch tripped \
         and its state is gone. zcd init does not write a fresh state over a trip (revive and CI \
         would no longer see it). {next}"
    )]
    StateLost {
        project: ProjectId,
        evidence: String,
        /// The way out: wait for the kill switch to rebuild the state, or, without a
        /// kill switch, the commands that put the services back by hand.
        next: String,
    },
    #[error(
        "killswitch/state.json of {project} records the hard-stop consent for project \
         {recorded}; the consent is bound to one project, refusing. Run `zcd doctor` \
         for details"
    )]
    HardStopProject {
        project: ProjectId,
        recorded: String,
    },
    #[error(
        "{project} is the paid project of the graduated app {app}: its hard stop follows \
         `on_ceiling` in [graduate], so zcd init does not turn it on. Set `on_ceiling = \
         \"unlink\"` in zcd.toml and run `zcd graduate --accept-hard-stop={app}`"
    )]
    HardStopGraduated { project: ProjectId, app: String },
    #[error(
        "refusing --accept-hard-stop: {project} runs the kill switch that guards the paid \
         project of {} ({}). A hard stop here unlinks billing of {project} at 100 % of its \
         budget, which stops that guard too and leaves the paid project unguarded. Keep the hard \
         stop of {project} off; to unlink billing of a paid project at its ceiling, set \
         `on_ceiling = \"unlink\"` in its [graduate]",
        .apps.join(", "),
        .services.join(", ")
    )]
    HardStopGuard {
        project: ProjectId,
        apps: Vec<String>,
        services: Vec<String>,
    },
    #[error(
        "the plan does not match what zcd init plans ({0}); it was edited or is corrupt. Run \
         `zcd init` again"
    )]
    PlanRejected(String),
    #[error(
        "custom role {KILLSWITCH_ROLE_ID} was deleted (IDs stay reserved for 7 days); undelete \
         it: gcloud iam roles undelete {KILLSWITCH_ROLE_ID} --project {0}"
    )]
    RoleDeleted(ProjectId),
    #[error(
        "custom role {CI_ROLE_ID} was deleted (IDs stay reserved for 7 days); undelete it: \
         gcloud iam roles undelete {CI_ROLE_ID} --project {0}"
    )]
    CiRoleDeleted(ProjectId),
    #[error(
        "push subscription {PUSH_SUBSCRIPTION} exists but {detail}; that cannot be changed in \
         place. Delete it (the budget messages queued in it are lost), then run zcd init again: \
         gcloud pubsub subscriptions delete {PUSH_SUBSCRIPTION} --project {project}"
    )]
    SubscriptionDrift { project: ProjectId, detail: String },
    #[error("several budgets are named {name}: {}; delete the extra ones", .budgets.join(", "))]
    SeveralBudgets { name: String, budgets: Vec<String> },
    #[error("bucket {bucket} exists but {detail}")]
    BucketMismatch { bucket: String, detail: String },
    #[error(transparent)]
    Image(#[from] killswitch_image::ImageError),
    #[error("{what} changed since the plan was made ({planned} → {current}); run zcd init again")]
    InputsChanged {
        what: &'static str,
        planned: String,
        current: String,
    },
    #[error(
        "the zcd binary for CI changed since the plan was made ({planned} → {current}); run \
         `zcd init` again to plan with this one (on macOS the plugin's zcd launcher supplies \
         the musl build through ZCD_DIST_BINARY)"
    )]
    DistChanged { planned: String, current: String },
    #[error("cannot read {what}: {source}")]
    Read {
        what: String,
        #[source]
        source: PortError,
    },
    #[error("step {index}/{total} failed ({step}): {source}")]
    Step {
        index: usize,
        total: usize,
        step: String,
        #[source]
        source: Box<InitError>,
    },
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

/// Google's form for raising the billing-account project-link quota.
pub const QUOTA_INCREASE_URL: &str =
    "https://support.google.com/code/contact/billing_quota_increase";

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> InitError {
    let what = what.into();
    move |source| InitError::Read { what, source }
}

// ---------------------------------------------------------------------------------------------
// Observation (what the plan digest covers)
// ---------------------------------------------------------------------------------------------

/// Where a plan points: fixed before observing.
#[derive(Debug, Clone)]
struct Target {
    project: ProjectId,
    region: String,
    image_tag: String,
    dist: DistInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProjectObs {
    number: u64,
    labels: Labels,
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AccountObs {
    id: String,
    open: bool,
    currency: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct LogObs {
    retention_days: u32,
    locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RoleObs {
    permissions: BTreeSet<String>,
    deleted: bool,
    /// Launch stage; anything but GA is drift.
    stage: String,
}

impl RoleObs {
    fn of(role: crate::ports::CustomRole) -> Self {
        Self {
            permissions: role.spec.permissions,
            deleted: role.deleted,
            stage: role.stage,
        }
    }

    /// The stage to name in the plan when it is not GA.
    fn wrong_stage(&self) -> Option<String> {
        (self.stage != ROLE_STAGE_GA).then(|| self.stage.clone())
    }
}

/// `; launch stage <stage> → GA` for a role update that also fixes the stage.
fn stage_text(stage: &Option<String>) -> String {
    stage
        .as_ref()
        .map(|stage| format!("; launch stage {stage} → {ROLE_STAGE_GA}"))
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BucketObs {
    location: String,
    storage_class: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct DistObs {
    binary_size: Option<u64>,
    sha_text: Option<String>,
}

impl DistObs {
    /// The hash the `.sha256` object publishes; `None` when it is absent or names no hash.
    fn published_sha(&self) -> Option<String> {
        let hash = self.sha_text.as_deref()?.split_whitespace().next()?;
        let hash = hash.to_ascii_lowercase();
        is_sha256(&hash).then_some(hash)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct CleanupObs {
    keep_count: u32,
    dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct KsObs {
    ingress: String,
    image: Option<String>,
    uri: Option<String>,
    level_label: Option<String>,
    /// `Debug` form of the template summary: any field change is drift.
    template: Option<String>,
    #[serde(skip)]
    template_value: Option<TemplateSummary>,
    /// `Debug` form of the service-level scaling.
    scaling: String,
    #[serde(skip)]
    scaling_value: ServiceScaling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct StateObs {
    generation: i64,
    sha256: String,
}

/// Everything `zcd init` reads. Its canonical JSON digest is the plan's `state_sha256`; complex
/// API values (budgets, the subscription) enter the digest through their `Debug` form, so any
/// field change is drift.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct Observed {
    project: Option<ProjectObs>,
    accounts: Vec<AccountObs>,
    /// The account list was read (without the right to list it, `accounts` is empty). Only
    /// how a short `--billing-account` is matched; not part of the digest.
    #[serde(skip)]
    accounts_listed: bool,
    /// Account the project is linked to with billing enabled.
    billing: Option<String>,
    /// The billing info of an existing project could not be read: `billing` is unknown, not
    /// "unlinked".
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    billing_unknown: bool,
    apis: BTreeSet<String>,
    firebase: bool,
    log: Option<LogObs>,
    service_accounts: BTreeSet<String>,
    role: Option<RoleObs>,
    ci_role: Option<RoleObs>,
    /// Wanted (role, member) pairs present on the project policy.
    project_bindings: BTreeSet<(String, String)>,
    /// Wanted (account, role, member) bindings present on service-account policies.
    sa_bindings: BTreeSet<(String, String, String)>,
    /// Own runtime accounts of `api-neon` and `api-firestore` apps (`zcd-run-<hash>`, made by
    /// `zcd neon link` or `zcd firestore init`): the kill switch must keep acting as each.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    app_accounts: BTreeSet<String>,
    buckets: BTreeMap<String, BucketObs>,
    state_bucket_bindings: BTreeSet<(String, String)>,
    dist: DistObs,
    state: Option<StateObs>,
    /// Billing is off and the state bucket refused to be read (403 / failed precondition): the
    /// state is unknown, so billing is not linked again.
    storage_gated: bool,
    /// Services carrying `zcd-prev-ingress`; read only while the state object is missing.
    prev_ingress: BTreeSet<String>,
    /// Their `zcd-prev-ingress` values (for the way out of [`InitError::StateLost`]).
    #[serde(skip)]
    prev_ingress_labels: BTreeMap<String, String>,
    /// Services carrying `zcd-prev-scaling`, the same way (left out of the digest when empty,
    /// so plans made before it existed keep their id).
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    prev_scaling: BTreeSet<String>,
    /// Their `zcd-prev-scaling` values.
    #[serde(skip)]
    prev_scaling_labels: BTreeMap<String, String>,
    repositories: BTreeMap<String, Option<CleanupObs>>,
    image_digest: Option<String>,
    /// Distinct stored versions of the kill-switch package (0 without the repository).
    killswitch_versions: usize,
    ks: Option<KsObs>,
    /// The image the dispatch service of scheduled rebuilds runs, when that service exists
    /// (labelled `zcd-purpose=dispatch`).
    #[serde(skip_serializing_if = "Option::is_none")]
    dispatch_image: Option<Option<String>>,
    ks_invokers: BTreeSet<String>,
    topic: bool,
    subscription: Option<String>,
    budgets: Vec<String>,
    #[serde(skip)]
    subscription_value: Option<Subscription>,
    #[serde(skip)]
    budget_values: Vec<Budget>,
    /// zcd's alert policies and notification channels (`zcd-purpose=tripwire`), `Debug` form;
    /// left out of the digest when empty, so plans made before they existed keep their id.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    alert_policies: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    alert_channels: Vec<String>,
    /// The Monitoring notification service agent may publish to the budget topic.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    alert_publisher: bool,
    #[serde(skip)]
    alert_policy_values: Vec<AlertPolicy>,
    #[serde(skip)]
    alert_channel_values: Vec<NotificationChannel>,
    #[serde(skip)]
    parsed_state: Option<Result<KsState, KsStateError>>,
    /// Why the billing info could not be read (for the plan note).
    #[serde(skip)]
    billing_error: Option<String>,
}

impl Observed {
    fn number(&self) -> Option<ProjectNumber> {
        self.project.as_ref().map(|p| ProjectNumber(p.number))
    }

    fn api(&self, service: &str) -> bool {
        self.apis.contains(service)
    }

    fn snapshot(&self) -> Result<StateSnapshot, StateError> {
        StateSnapshot::of(self)
    }
}

fn sa(project: &ProjectId, account_id: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: account_id.to_owned(),
    }
}

fn role_name(project: &ProjectId) -> CustomRoleName {
    CustomRoleName {
        project: project.clone(),
        role_id: KILLSWITCH_ROLE_ID.to_owned(),
    }
}

/// `projects/<project>/roles/zcdCiDeploy`, the CI role.
pub fn ci_role_name(project: &ProjectId) -> CustomRoleName {
    CustomRoleName {
        project: project.clone(),
        role_id: CI_ROLE_ID.to_owned(),
    }
}

/// (role, member) pairs on the project policy for the kill switch.
fn wanted_project_bindings(project: &ProjectId) -> Vec<(String, String)> {
    let ks = sa(project, SA_KILLSWITCH).member().0;
    vec![
        (role_name(project).role(), ks.clone()),
        (ROLE_BILLING_PROJECT_MANAGER.to_owned(), ks),
    ]
}

/// (service account, role, member) bindings on service accounts: the kill switch acts as
/// `zcd-run` to patch app services, as `zcd-run-preview` to patch previews and as itself to
/// patch its own `zcd-ks-level` label (every `services.patch` needs actAs on the service's
/// runtime SA).
fn wanted_sa_bindings(project: &ProjectId) -> Vec<(String, String, String)> {
    let ks = sa(project, SA_KILLSWITCH).member().0;
    vec![
        (SA_RUN.to_owned(), ROLE_SA_USER.to_owned(), ks.clone()),
        (
            SA_RUN_PREVIEW.to_owned(),
            ROLE_SA_USER.to_owned(),
            ks.clone(),
        ),
        (SA_KILLSWITCH.to_owned(), ROLE_SA_USER.to_owned(), ks),
    ]
}

/// The kill switch acts as every own runtime account of an app in `accounts` (`api-neon`,
/// `api-firestore`): it closes their services too. `zcd neon link` and `zcd firestore init` grant
/// this; `zcd init` keeps it.
fn app_account_bindings(
    project: &ProjectId,
    accounts: &BTreeSet<String>,
) -> Vec<(String, String, String)> {
    let ks = sa(project, SA_KILLSWITCH).member().0;
    accounts
        .iter()
        .map(|account_id| (account_id.clone(), ROLE_SA_USER.to_owned(), ks.clone()))
        .collect()
}

/// `true` if the binding is one `zcd init` makes: [`wanted_sa_bindings`], or the kill switch on
/// an account shaped like an app's own runtime account. A plan file names only the ID, so the
/// account's identity ([`super::neon::app_of_account`]) is checked again right before the write.
pub(crate) fn is_wanted_sa_binding(
    project: &ProjectId,
    account_id: &str,
    role: &str,
    member: &str,
) -> bool {
    let ks = sa(project, SA_KILLSWITCH).member().0;
    wanted_sa_bindings(project).contains(&(
        account_id.to_owned(),
        role.to_owned(),
        member.to_owned(),
    )) || (super::neon::is_app_runtime_account_id(account_id)
        && role == ROLE_SA_USER
        && member == ks)
}

fn repository(project: &ProjectId, name: &str, location: &str) -> RepositoryName {
    RepositoryName {
        project: project.clone(),
        location: location.to_owned(),
        repository: name.to_owned(),
    }
}

/// `(repository, location)` of every zcd repository.
fn wanted_repositories(region: &str) -> [(&'static str, String); 3] {
    [
        (SYSTEM_REPOSITORY, KILLSWITCH_REGION.to_owned()),
        (APP_REPOSITORY, region.to_owned()),
        (PREVIEW_REPOSITORY, region.to_owned()),
    ]
}

fn topic(project: &ProjectId) -> TopicName {
    TopicName {
        project: project.clone(),
        topic: BUDGET_TOPIC.to_owned(),
    }
}

fn subscription(project: &ProjectId) -> SubscriptionName {
    SubscriptionName {
        project: project.clone(),
        subscription: PUSH_SUBSCRIPTION.to_owned(),
    }
}

fn ingress_text(ingress: Ingress) -> &'static str {
    match ingress {
        Ingress::All => "all",
        Ingress::Internal => "internal",
        Ingress::InternalAndCloudLoadBalancing => "internal-and-cloud-load-balancing",
    }
}

/// Enabled APIs of an existing project. The project is asked as its own quota project
/// first; `SERVICE_DISABLED` there means Service Usage is off in it (a project made outside zcd,
/// or a bootstrap cut short), so the call is repeated once without a quota project. A
/// `SERVICE_DISABLED` answer to that is a read error, never "nothing is enabled": Google may
/// have charged the call to another project, and planning from an empty list would
/// enable everything again and create a second budget.
async fn list_enabled_apis(
    ports: InitPorts<'_>,
    project: &ProjectId,
) -> Result<BTreeSet<String>, InitError> {
    ports.quota.use_project(project);
    match ports.service_usage.list_enabled(project).await {
        Ok(apis) => return Ok(apis),
        Err(PortError::ServiceDisabled { .. }) => {}
        Err(err) => return Err(read("enabled APIs")(err)),
    }
    ports.quota.bootstrap();
    ports
        .service_usage
        .list_enabled(project)
        .await
        .map_err(read("enabled APIs"))
}

/// Why billing must not be linked again by `zcd init`: the state shows a trip or an
/// unlink, or cannot be read while billing is off. `None` when linking is fine.
fn relink_blocker(obs: &Observed) -> Option<String> {
    if obs.storage_gated {
        return Some(
            "its billing is off and its kill-switch state cannot be read (the kill switch may \
             have unlinked it)"
                .to_owned(),
        );
    }
    let Some(Ok(state)) = &obs.parsed_state else {
        return None;
    };
    let status = state.intent.as_ref().map(|intent| intent.status);
    if matches!(status, Some(IntentStatus::Unlinking | IntentStatus::Done)) {
        return Some(format!(
            "the kill switch unlinked its billing (killswitch/state.json: trip level {} %, \
             intent {})",
            state.trip_level.as_u8(),
            if status == Some(IntentStatus::Done) {
                "done"
            } else {
                "unlinking"
            }
        ));
    }
    (state.trip_level > TripLevel::L0).then(|| {
        format!(
            "the kill switch tripped (killswitch/state.json: trip level {} %)",
            state.trip_level.as_u8()
        )
    })
}

/// Mirrors that show a trip while the state object is missing.
fn lost_state_evidence(obs: &Observed) -> Option<String> {
    let mut evidence = Vec::new();
    if let Some(level) = obs.ks.as_ref().and_then(|ks| ks.level_label.as_deref())
        && level != TripLevel::L0.label()
    {
        evidence.push(format!(
            "the kill-switch service carries {LABEL_KS_LEVEL}={level}"
        ));
    }
    for (label, services) in [
        (LABEL_PREV_INGRESS, &obs.prev_ingress),
        (LABEL_PREV_SCALING, &obs.prev_scaling),
    ] {
        if !services.is_empty() {
            evidence.push(format!(
                "{} service(s) carry the {label} mirror ({})",
                services.len(),
                join(services)
            ));
        }
    }
    (!evidence.is_empty()).then(|| evidence.join(" and "))
}

/// The service-level scaling a `zcd-prev-scaling` mirror recorded
/// (`<auto|manual>-min<n>[-max<n>][-manual<n>]`, the kill switch's codec); `None` for a value
/// that is not one.
pub(crate) fn decode_scaling_label(label: &str) -> Option<ServiceScaling> {
    fn count(digits: &str) -> Option<u32> {
        (!digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse::<u32>().ok())
            .flatten()
            .filter(|n| i32::try_from(*n).is_ok())
    }
    let (mode, rest) = label.split_once("-min")?;
    let mut fields = rest.split('-');
    let min = count(fields.next()?)?;
    let (mut max, mut manual) = (None, None);
    for field in fields {
        if let Some(n) = field.strip_prefix("max")
            && max.is_none()
            && manual.is_none()
        {
            max = Some(count(n)?);
        } else if let Some(n) = field.strip_prefix("manual")
            && manual.is_none()
        {
            manual = Some(count(n)?);
        } else {
            return None;
        }
    }
    let manual_mode = match mode {
        "auto" => false,
        "manual" => true,
        _ => return None,
    };
    Some(ServiceScaling {
        manual: manual_mode,
        min_instances: min,
        max_instances: max,
        manual_instances: manual,
    })
}

/// `gcloud run services update` flags that set this service-level scaling: `--scaling N` for
/// manual mode with instances, else `--scaling auto --min N [--max M]`.
pub(crate) fn scaling_flags(scaling: &ServiceScaling) -> String {
    if scaling.manual && scaling.always_on() > 0 {
        return format!("--scaling {}", scaling.always_on());
    }
    match scaling.max_instances {
        Some(max) => format!("--scaling auto --min {} --max {max}", scaling.min_instances),
        None => format!("--scaling auto --min {}", scaling.min_instances),
    }
}

/// The way out of [`InitError::StateLost`]. With a kill-switch service, it rebuilds the
/// state from the mirror labels on its next budget message; `zcd doctor --repair-state` then
/// accepts it. Without one nothing rebuilds it: the closed services are put back by hand (which
/// drops their mirrors), and `zcd init` then writes a fresh state and recreates the kill switch.
fn lost_state_next(project: &ProjectId, obs: &Observed) -> String {
    if obs.ks.is_some() {
        return format!(
            "The kill switch rebuilds it from the mirror labels on its next budget message \
             (Google sends one about every 20 minutes; in a test project, labelled \
             zcd-purpose=test, `zcd killswitch test --level 50 --project {project}` (with the plugin, Claude Code asks first) sends \
             one now, and the services are closed already). Then run `zcd doctor --repair-state \
             --project {project}` (with the plugin, Claude Code asks first) to accept the rebuilt state; `zcd revive` and `zcd init` \
             work again after that"
        );
    }
    let mut commands = String::new();
    let keys: BTreeSet<&String> = obs
        .prev_ingress_labels
        .keys()
        .chain(obs.prev_scaling_labels.keys())
        .collect();
    for key in keys {
        let Some(name) = parse_service_name(key) else {
            continue;
        };
        let mut flags = Vec::new();
        let mut labels = Vec::new();
        if let Some(prior) = obs.prev_ingress_labels.get(key) {
            flags.push(format!("--ingress {prior}"));
            labels.push(LABEL_PREV_INGRESS);
        }
        if let Some(prior) = obs.prev_scaling_labels.get(key) {
            flags.extend(
                decode_scaling_label(prior)
                    .filter(|scaling| scaling.always_on() > 0)
                    .map(|scaling| scaling_flags(&scaling)),
            );
            labels.push(LABEL_PREV_SCALING);
        }
        commands.push_str(&format!(
            "\n  gcloud run services update {} --region {} --project {project} {} \
             --remove-labels {}",
            name.service,
            name.region,
            flags.join(" "),
            labels.join(",")
        ));
    }
    format!(
        "The kill-switch service {} does not exist, so nothing will rebuild the state. Once the \
         cause of the spend is dealt with, put each closed service back to the ingress and the \
         service-level scaling its mirrors recorded and drop the mirrors, then run `zcd init` \
         again: it writes a fresh state and recreates the kill switch.{commands}",
        KILLSWITCH_SERVICE
    )
}

/// Reads everything except budgets (they need the resolved billing account).
async fn observe(ports: InitPorts<'_>, target: &Target) -> Result<Observed, InitError> {
    let project = &target.project;
    // Bootstrap mode until the project is known to exist.
    ports.quota.bootstrap();
    let mut obs = Observed::default();
    match ports.billing.list_billing_accounts().await {
        Ok(accounts) => {
            obs.accounts_listed = true;
            obs.accounts = accounts
                .into_iter()
                .map(|a| AccountObs {
                    id: a.id.0,
                    open: a.open,
                    currency: a.currency_code,
                })
                .collect();
        }
        // Without the right to list accounts init cannot learn the account's currency, which
        // the budget needs: `resolve_billing` says so (`BillingAccountsUnreadable`).
        Err(PortError::PermissionDenied { .. }) => {}
        Err(err) => return Err(read("billing accounts")(err)),
    }
    let Some(found) = visible_project(ports.projects, project)
        .await
        .map_err(read(format!("project {project}")))?
    else {
        return Ok(obs);
    };
    let number = found.number;
    obs.project = Some(ProjectObs {
        number: number.0,
        labels: found.labels,
        active: found.state == ProjectState::Active,
    });
    obs.apis = list_enabled_apis(ports, project).await?;
    // The project exists: it is the quota project for every API that is on in it, once the
    // bootstrap APIs are. Each read below goes only to an API that is on.
    if BOOTSTRAP_APIS.iter().all(|api| obs.api(api)) {
        ports.quota.use_project(project);
    } else {
        ports.quota.bootstrap();
    }

    // Billing is read even while its API is off in the project: `getBillingInfo` needs no
    // quota project, so it is then asked in bootstrap mode. A read error is "unknown",
    // never "not linked": the plan links again, which apply makes idempotent (it re-reads first).
    if !obs.api(API_BILLING) {
        ports.quota.bootstrap();
    }
    match ports.billing.billing_info(project).await {
        Ok(info) => {
            obs.billing = info
                .account
                .filter(|_| info.enabled)
                .map(|account| account.0);
        }
        Err(err) => {
            obs.billing_unknown = true;
            obs.billing_error = Some(err.to_string());
        }
    }
    if obs.billing.is_some() && obs.api(API_BILLING) {
        // The project exists and pays: from here on it is the quota project.
        ports.quota.use_project(project);
    }
    // The state first: with billing off, a tripped or unreadable state stops init before it
    // reads anything that needs billing.
    if obs.api(API_STORAGE) {
        observe_storage(ports, target, number, &mut obs).await?;
        if obs.billing.is_none() && relink_blocker(&obs).is_some() {
            return Ok(obs);
        }
    }
    if obs.api(API_FIREBASE) {
        obs.firebase = ports
            .firebase
            .get_firebase_project(project)
            .await
            .map_err(read("Firebase project"))?
            .is_some();
    }
    if obs.api(API_LOGGING) {
        let bucket = ports
            .logging
            .default_bucket(project)
            .await
            .map_err(read("_Default log bucket"))?;
        obs.log = Some(LogObs {
            retention_days: bucket.retention_days,
            locked: bucket.locked,
        });
    }
    if obs.api(API_IAM) {
        for account_id in ZCD_SERVICE_ACCOUNTS {
            let name = sa(project, account_id);
            if ports
                .iam
                .get_service_account(&name)
                .await
                .map_err(read(format!("service account {account_id}")))?
                .is_some()
            {
                obs.service_accounts.insert(account_id.to_owned());
            }
        }
        obs.role = ports
            .iam
            .get_custom_role(&role_name(project))
            .await
            .map_err(read("custom role"))?
            .map(RoleObs::of);
        obs.ci_role = ports
            .iam
            .get_custom_role(&ci_role_name(project))
            .await
            .map_err(read("CI custom role"))?
            .map(RoleObs::of);
        for account in ports
            .iam
            .list_service_accounts(project)
            .await
            .map_err(read("service accounts"))?
        {
            // zcd's own account of an app (name and hash agree), never a look-alike.
            let id = &account.name.account_id;
            if super::neon::app_of_account(&account).is_some()
                && account.email == sa(project, id).email()
            {
                obs.app_accounts.insert(id.clone());
            }
        }
        let mut policies: BTreeMap<String, IamPolicy> = BTreeMap::new();
        let wanted: Vec<_> = wanted_sa_bindings(project)
            .into_iter()
            .chain(app_account_bindings(project, &obs.app_accounts))
            .collect();
        for (account_id, role, member) in wanted {
            if !obs.service_accounts.contains(&account_id)
                && !obs.app_accounts.contains(&account_id)
            {
                continue;
            }
            if !policies.contains_key(&account_id) {
                let policy = ports
                    .iam
                    .get_service_account_policy(&sa(project, &account_id))
                    .await
                    .map_err(read(format!("{account_id} IAM policy")))?;
                policies.insert(account_id.clone(), policy);
            }
            if policies[&account_id].has_member(&role, &Principal(member.clone())) {
                obs.sa_bindings.insert((account_id, role, member));
            }
        }
    }
    if obs.api(API_RESOURCE_MANAGER) {
        let policy = ports
            .projects
            .get_iam_policy(project)
            .await
            .map_err(read("project IAM policy"))?;
        for (role, member) in wanted_project_bindings(project) {
            if policy.has_member(&role, &Principal(member.clone())) {
                obs.project_bindings.insert((role, member));
            }
        }
    }
    if obs.api(API_AR) {
        for (name, location) in wanted_repositories(&target.region) {
            let repo = ports
                .ar
                .get_repository(&repository(project, name, &location))
                .await
                .map_err(read(format!("repository {name}")))?;
            if let Some(repo) = repo {
                obs.repositories.insert(
                    name.to_owned(),
                    repo.cleanup.map(|c| CleanupObs {
                        keep_count: c.keep_count,
                        dry_run: c.dry_run,
                    }),
                );
            }
        }
        if obs.repositories.contains_key(SYSTEM_REPOSITORY) {
            let image = killswitch_image::image_ref(project, &target.image_tag);
            obs.image_digest = killswitch_image::existing_digest(ports.ar, &image)
                .await
                .map_err(read("kill-switch image tag"))?;
            let stored = ports
                .ar
                .list_images(&killswitch_image::system_repository(project))
                .await
                .map_err(read("kill-switch image versions"))?;
            obs.killswitch_versions = stored
                .iter()
                .filter(|stored| stored.package == killswitch_image::KILLSWITCH_PACKAGE)
                .map(|stored| stored.digest.as_str())
                .collect::<BTreeSet<_>>()
                .len();
        }
    }
    if obs.api(API_RUN) {
        obs.dispatch_image = ports
            .run
            .get_service(&schedule::dispatch_service(project))
            .await
            .map_err(read("the dispatch service"))?
            .filter(|service| {
                service.labels.get(LABEL_PURPOSE).map(String::as_str)
                    == Some(schedule::PURPOSE_DISPATCH)
            })
            .map(|service| service.image);
        let name = killswitch_service(project);
        if let Some(service) = ports
            .run
            .get_service(&name)
            .await
            .map_err(read("kill-switch service"))?
        {
            let template_value = ports
                .run
                .template_summary(&name)
                .await
                .map_err(read("kill-switch template"))?;
            obs.ks = Some(KsObs {
                ingress: ingress_text(service.ingress).to_owned(),
                image: service.image,
                uri: service.uri,
                level_label: service.labels.get(LABEL_KS_LEVEL).cloned(),
                template: template_value.as_ref().map(|value| format!("{value:?}")),
                template_value,
                scaling: format!("{:?}", service.scaling),
                scaling_value: service.scaling,
            });
            obs.ks_invokers = ports
                .run
                .iam_members(&name, ROLE_RUN_INVOKER)
                .await
                .map_err(read("kill-switch service IAM policy"))?
                .into_iter()
                .map(|member| member.0)
                .collect();
        }
        if obs.state.is_none() {
            // Closed services keep their prior ingress and service-level scaling in mirror
            // labels.
            let services = ports
                .run
                .list_services(project)
                .await
                .map_err(read("Cloud Run services"))?;
            for service in &services {
                for (label, mirrors) in [
                    (LABEL_PREV_INGRESS, &mut obs.prev_ingress_labels),
                    (LABEL_PREV_SCALING, &mut obs.prev_scaling_labels),
                ] {
                    if let Some(prior) = service.labels.get(label) {
                        mirrors.insert(service_key(&service.name), prior.clone());
                    }
                }
            }
            obs.prev_ingress = obs.prev_ingress_labels.keys().cloned().collect();
            obs.prev_scaling = obs.prev_scaling_labels.keys().cloned().collect();
        }
    }
    if obs.api(API_PUBSUB) {
        obs.topic = ports
            .pubsub
            .get_topic(&topic(project))
            .await
            .map_err(read("budget topic"))?
            .is_some();
        obs.subscription_value = ports
            .pubsub
            .get_subscription(&subscription(project))
            .await
            .map_err(read("push subscription"))?;
        obs.subscription = obs
            .subscription_value
            .as_ref()
            .map(|value| format!("{value:?}"));
        if obs.topic {
            let policy = ports
                .pubsub
                .get_topic_policy(&topic(project))
                .await
                .map_err(read("budget topic IAM policy"))?;
            obs.alert_publisher = policy.has_member(
                tripwire::ROLE_PUBLISHER,
                &Principal(tripwire::notification_agent(number)),
            );
        }
    }
    if obs.api(API_MONITORING) {
        obs.alert_policy_values = tripwire::zcd_policies(
            ports
                .alerting
                .list_alert_policies(project)
                .await
                .map_err(read("alert policies"))?,
        );
        obs.alert_channel_values = tripwire::zcd_channels(
            ports
                .alerting
                .list_notification_channels(project)
                .await
                .map_err(read("notification channels"))?,
        );
        obs.alert_policies = obs
            .alert_policy_values
            .iter()
            .map(|value| format!("{value:?}"))
            .collect();
        obs.alert_channels = obs
            .alert_channel_values
            .iter()
            .map(|value| format!("{value:?}"))
            .collect();
    }
    Ok(obs)
}

async fn observe_storage(
    ports: InitPorts<'_>,
    target: &Target,
    number: ProjectNumber,
    obs: &mut Observed,
) -> Result<(), InitError> {
    let billing_off = obs.billing.is_none();
    for purpose in [BucketPurpose::State, BucketPurpose::Dist] {
        let name = purpose.bucket(number);
        let bucket = match ports.buckets.get_bucket(&name).await {
            Ok(bucket) => bucket,
            // With billing off GCS refuses even the owner: the state cannot be known.
            Err(err) if billing_off && purpose == BucketPurpose::State && billing_gated(&err) => {
                obs.storage_gated = true;
                return Ok(());
            }
            // A bucket name is global: 403 means someone else owns it.
            Err(PortError::PermissionDenied { message }) => {
                return Err(InitError::BucketMismatch {
                    bucket: name.clone(),
                    detail: format!("belongs to someone else ({message})"),
                });
            }
            Err(other) => return Err(read(format!("bucket {name}"))(other)),
        };
        if let Some(bucket) = bucket {
            obs.buckets.insert(
                name,
                BucketObs {
                    location: bucket.location,
                    storage_class: bucket.storage_class,
                },
            );
        }
    }
    let state_name = state_bucket(number);
    if obs.buckets.contains_key(&state_name) {
        let policy = match ports.buckets.get_bucket_policy(&state_name).await {
            Ok(policy) => policy,
            Err(err) if billing_off && billing_gated(&err) => {
                obs.storage_gated = true;
                return Ok(());
            }
            Err(err) => return Err(read("state bucket IAM policy")(err)),
        };
        let ks = sa(&target.project, SA_KILLSWITCH).member();
        if policy.has_member(ROLE_OBJECT_ADMIN, &ks) {
            obs.state_bucket_bindings
                .insert((ROLE_OBJECT_ADMIN.to_owned(), ks.0));
        }
        let stored = match ports.objects.read(&state_object(number)).await {
            Ok(stored) => stored,
            Err(err) if billing_off && billing_gated(&err) => {
                obs.storage_gated = true;
                return Ok(());
            }
            Err(err) => return Err(read("killswitch/state.json")(err)),
        };
        if let Some(stored) = stored {
            obs.state = Some(StateObs {
                generation: stored.generation.0,
                sha256: sha256_hex(&stored.bytes),
            });
            obs.parsed_state = Some(KsState::parse(&stored.bytes));
        }
    }
    let dist_name = dist_bucket(number);
    if obs.buckets.contains_key(&dist_name) {
        let binary = ObjectName {
            bucket: dist_name.clone(),
            object: target.dist.object(),
        };
        obs.dist.binary_size = ports
            .buckets
            .object_info(&binary)
            .await
            .map_err(read("dist binary"))?
            .map(|info| info.size_bytes);
        let sha = ObjectName {
            bucket: dist_name,
            object: target.dist.sha_object(),
        };
        obs.dist.sha_text = ports
            .objects
            .read(&sha)
            .await
            .map_err(read("dist sha256"))?
            .map(|object| String::from_utf8_lossy(&object.bytes).into_owned());
    }
    Ok(())
}

/// The zcd budgets of the account (by display name).
async fn observe_budgets(
    ports: InitPorts<'_>,
    obs: &mut Observed,
    project: &ProjectId,
    account: &str,
) -> Result<(), InitError> {
    if obs.project.is_none() || !obs.api(API_BUDGETS) {
        return Ok(());
    }
    // The Budgets API refuses calls without a quota project; it is on in this project, so the
    // project can be the quota project even before billing is (re)linked.
    ports.quota.use_project(project);
    let name = budget_display_name(project);
    obs.budget_values = ports
        .budgets
        .list_budgets(&BillingAccountId(account.to_owned()))
        .await
        .map_err(read("budgets"))?
        .into_iter()
        .filter(|budget| budget.display_name == name)
        .collect();
    obs.budgets = obs
        .budget_values
        .iter()
        .map(|budget| format!("{budget:?}"))
        .collect();
    Ok(())
}

/// Plan-digest observer for `zcd apply`.
pub struct InitState<'a> {
    ports: InitPorts<'a>,
}

impl<'a> InitState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: InitPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for InitState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Init(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "init",
                found: body.kind(),
            });
        };
        let target = Target {
            project: spec.project.clone(),
            region: spec.region.clone(),
            image_tag: spec.image_tag.clone(),
            dist: spec.dist.clone(),
        };
        let to_state = |err: InitError| match err {
            InitError::Read { source, .. } | InitError::Port(source) => StateError::Port(source),
            other => StateError::Encode(other.to_string()),
        };
        let mut obs = observe(self.ports, &target).await.map_err(to_state)?;
        observe_budgets(self.ports, &mut obs, &spec.project, &spec.billing_account)
            .await
            .map_err(to_state)?;
        obs.snapshot()
    }
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

/// Result of [`plan_init`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitPlan {
    pub spec: InitSpec,
    /// Explanations printed with the plan (hard stop, warnings). Not part of the plan id.
    pub notes: Vec<String>,
    /// The stored plan; `None` when there is nothing to change ("0 changes").
    pub stored: Option<StoredPlan>,
}

fn check_request(request: &InitRequest) -> Result<(), InitError> {
    let suffix = &request.new_project_suffix;
    if suffix.len() != 6
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(InitError::Invalid(format!(
            "new project suffix `{suffix}` is not 6 lowercase hex digits"
        )));
    }
    if let Some(region) = &request.region {
        check_region(region)?;
    }
    if let Some(app) = &request.isolated {
        check_app_name(app)?;
    }
    Ok(())
}

/// App names as in `zcd.toml` (`^[a-z][a-z0-9-]{0,38}$`): they become label values and the
/// Cloud Run service name.
fn check_app_name(app: &str) -> Result<(), InitError> {
    let valid = (1..=39).contains(&app.len())
        && app.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && app
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(InitError::Invalid(format!(
            "app name `{app}` does not match ^[a-z][a-z0-9-]{{0,38}}$"
        )))
    }
}

/// ID of a new isolated project: `zcd-<app, at most 19 chars>-<suffix>` (≤ 30 chars).
pub(crate) fn isolated_project_id(app: &str, suffix: &str) -> Result<ProjectId, InitError> {
    let prefix: String = app.chars().take(ISOLATED_ID_APP_CHARS).collect();
    let id = format!("zcd-{}-{suffix}", prefix.trim_end_matches('-'));
    ProjectId::parse(&id).map_err(|err| InitError::Invalid(err.to_string()))
}

/// Cloud Run region names: `europe-west1`, `us-central1`, ...
fn check_region(region: &str) -> Result<(), InitError> {
    let valid = (3..=30).contains(&region.len())
        && region.contains('-')
        && region
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase())
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(InitError::Invalid(format!(
            "`{region}` is not a Google Cloud region"
        )))
    }
}

/// Picks the host project: `--project`, else the single `zcd-host=shared` project, else a new
/// `zcd-home-<suffix>`. Returns its ID and its labels if it exists.
async fn resolve_project(
    projects: &dyn ProjectsApi,
    request: &InitRequest,
) -> Result<(ProjectId, Option<Labels>), InitError> {
    if let Some(app) = &request.isolated {
        return resolve_isolated(projects, request, app).await;
    }
    if let Some(id) = &request.project {
        let Some(project) = get_named_project(projects, id).await? else {
            return Ok((id.clone(), None));
        };
        let host = project.labels.get(LABEL_HOST).map(String::as_str);
        let test = project.labels.get(LABEL_PURPOSE).map(String::as_str) == Some("test");
        return match host {
            Some(HOST_SHARED) => Ok((id.clone(), Some(project.labels))),
            None if test => Ok((id.clone(), Some(project.labels))),
            Some(other) => Err(InitError::ForeignProject {
                project: id.clone(),
                reason: format!(
                    "is a zcd-host={other} project (`zcd init --isolated <app>` manages those)"
                ),
            }),
            None => Err(InitError::ForeignProject {
                project: id.clone(),
                reason: "has neither zcd-host=shared nor zcd-purpose=test".to_owned(),
            }),
        };
    }
    let mut hosts: Vec<_> = projects
        .search_by_label(LABEL_HOST, Some(HOST_SHARED))
        .await
        .map_err(read("projects labelled zcd-host=shared"))?
        .into_iter()
        .filter(|project| project.state == ProjectState::Active)
        .collect();
    match hosts.len() {
        0 => {
            let id = format!("{NEW_PROJECT_PREFIX}{}", request.new_project_suffix);
            let id = ProjectId::parse(&id).map_err(|err| InitError::Invalid(err.to_string()))?;
            Ok((id, None))
        }
        1 => {
            let host = hosts.remove(0);
            Ok((host.id, Some(host.labels)))
        }
        _ => Err(InitError::SeveralHosts {
            projects: hosts.into_iter().map(|p| p.id.to_string()).collect(),
        }),
    }
}

/// Project `id` if the caller can see it.
///
/// Resource Manager answers 403 both for a project that does not exist and for one the caller
/// cannot see (live, 2026-11-11). Both read as "no project" and are planned as a new one: if the
/// ID is taken, `CreateProject` fails with ALREADY_EXISTS and apply stops before any other step,
/// so zcd never takes over a project it did not create.
async fn visible_project(
    projects: &dyn ProjectsApi,
    id: &ProjectId,
) -> Result<Option<Project>, PortError> {
    match projects.get_project(id).await {
        Err(PortError::PermissionDenied { .. }) => Ok(None),
        other => other,
    }
}

/// Visible project `id` (`--project`), `None` if it does not exist yet (see [`visible_project`]).
async fn get_named_project(
    projects: &dyn ProjectsApi,
    id: &ProjectId,
) -> Result<Option<Project>, InitError> {
    let found = visible_project(projects, id)
        .await
        .map_err(read(format!("project {id}")))?;
    if let Some(project) = &found
        && project.state != ProjectState::Active
    {
        return Err(InitError::ProjectPendingDeletion(id.clone()));
    }
    Ok(found)
}

/// The own project of an isolated app: `--project` (new, a test project, or already this app's
/// isolated project), else the single project labelled `zcd-host=isolated` + `zcd-app=<app>`,
/// else a new `zcd-<app>-<suffix>`.
async fn resolve_isolated(
    projects: &dyn ProjectsApi,
    request: &InitRequest,
    app: &str,
) -> Result<(ProjectId, Option<Labels>), InitError> {
    if let Some(id) = &request.project {
        let Some(project) = get_named_project(projects, id).await? else {
            return Ok((id.clone(), None));
        };
        let host = project.labels.get(LABEL_HOST).map(String::as_str);
        let owner = project.labels.get(LABEL_APP).map(String::as_str);
        let test = project.labels.get(LABEL_PURPOSE).map(String::as_str) == Some("test");
        return match (host, owner) {
            (Some(HOST_ISOLATED), Some(owner)) if owner == app => {
                Ok((id.clone(), Some(project.labels)))
            }
            (Some(HOST_ISOLATED), owner) => Err(InitError::ForeignProject {
                project: id.clone(),
                reason: format!(
                    "is the isolated project of app `{}`, not `{app}`",
                    owner.unwrap_or("<none>")
                ),
            }),
            (Some(HOST_SHARED), _) => Err(InitError::ForeignProject {
                project: id.clone(),
                reason: "is the shared host project; an isolated app needs a project of its own"
                    .to_owned(),
            }),
            (None, _) if test => Ok((id.clone(), Some(project.labels))),
            (Some(other), _) => Err(InitError::ForeignProject {
                project: id.clone(),
                reason: format!("carries zcd-host={other}"),
            }),
            (None, _) => Err(InitError::ForeignProject {
                project: id.clone(),
                reason: "has neither zcd-host=isolated nor zcd-purpose=test".to_owned(),
            }),
        };
    }
    let mut found: Vec<_> = projects
        .search_by_label(LABEL_APP, Some(app))
        .await
        .map_err(read(format!("projects labelled {LABEL_APP}={app}")))?
        .into_iter()
        .filter(|project| {
            project.state == ProjectState::Active
                && project.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED)
        })
        .collect();
    match found.len() {
        0 => Ok((isolated_project_id(app, &request.new_project_suffix)?, None)),
        1 => {
            let project = found.remove(0);
            Ok((project.id, Some(project.labels)))
        }
        _ => Err(InitError::SeveralIsolated {
            app: app.to_owned(),
            projects: found.into_iter().map(|p| p.id.to_string()).collect(),
        }),
    }
}

/// Account and currency for the project (`--billing-account` or the single open one).
fn resolve_billing(
    request: &InitRequest,
    project: &ProjectId,
    obs: &Observed,
) -> Result<(String, String), InitError> {
    // The budget is 1 unit of the account's currency, which only the account list tells.
    if !obs.accounts_listed {
        return Err(InitError::BillingAccountsUnreadable);
    }
    // The full ID, or the end of it as zcd prints it (`…-3C4D`): matched against the accounts
    // zcd can see and the one the project is linked to.
    let known: BTreeSet<&str> = obs
        .accounts
        .iter()
        .filter(|a| a.open)
        .map(|a| a.id.as_str())
        .chain(obs.billing.as_deref())
        .collect();
    let requested = request
        .billing_account
        .as_ref()
        .map(|requested| {
            redact::pick_billing_account(&requested.0, known.iter().copied(), obs.accounts_listed)
        })
        .transpose()?;
    let account = match (requested, &obs.billing) {
        (Some(requested), Some(linked)) if &requested != linked => {
            return Err(InitError::BillingAccountMismatch {
                project: project.clone(),
                linked: linked.clone(),
                requested,
            });
        }
        (_, Some(linked)) => linked.clone(),
        (Some(requested), None) => requested,
        (None, None) => {
            let open: Vec<&AccountObs> = obs.accounts.iter().filter(|a| a.open).collect();
            match open.as_slice() {
                [] => return Err(InitError::NoBillingAccount),
                [only] => only.id.clone(),
                many => {
                    return Err(InitError::SeveralBillingAccounts {
                        accounts: many.iter().map(|a| a.id.clone()).collect(),
                    });
                }
            }
        }
    };
    let found = obs
        .accounts
        .iter()
        .find(|a| a.id == account && (a.open || obs.billing.as_deref() == Some(&account)))
        .ok_or_else(|| InitError::UnknownBillingAccount(account.clone()))?;
    Ok((account, found.currency.clone()))
}

/// Hard stop after apply: the state object is the authority. A new state is off
/// unless `--accept-hard-stop` names this project; an existing one changes only to "on" with
/// that flag. Turning it off again is not part of `zcd init`. The consent is bound to the
/// target project: an existing state that names another project is refused.
fn decide_hard_stop(
    request: &InitRequest,
    project: &ProjectId,
    state: Option<&KsState>,
    now: SystemTime,
) -> Result<(HardStop, bool), InitError> {
    if let Some(existing) = state
        && existing.hard_stop.project_id != project.as_str()
    {
        return Err(InitError::HardStopProject {
            project: project.clone(),
            recorded: existing.hard_stop.project_id.clone(),
        });
    }
    let accepted = request.accept_hard_stop.as_ref() == Some(project);
    let consent = || HardStop {
        mode: HardStopMode::On,
        consented_by: request.operator.clone(),
        consented_at: Some(Timestamp::from_system_time(now)),
        project_id: project.to_string(),
    };
    Ok(match state {
        Some(existing) if existing.hard_stop.mode == HardStopMode::On || !accepted => {
            (existing.hard_stop.clone(), false)
        }
        Some(KsState {
            graduate: Some(graduate),
            ..
        }) => {
            return Err(InitError::HardStopGraduated {
                project: project.clone(),
                app: graduate.app.clone(),
            });
        }
        Some(_) => (consent(), true),
        None if accepted => (consent(), false),
        None => (
            HardStop {
                mode: HardStopMode::Off,
                consented_by: None,
                consented_at: None,
                project_id: project.to_string(),
            },
            false,
        ),
    })
}

/// `--accept-hard-stop` in a project that runs the guard of a paid project: refused, the unlink
/// would stop the guard with everything else.
async fn refuse_hard_stop_over_guards(
    ports: InitPorts<'_>,
    project: &ProjectId,
) -> Result<(), InitError> {
    let services = match ports.run.list_services(project).await {
        Ok(services) => services,
        // No Cloud Run: no guard.
        Err(PortError::ServiceDisabled { .. }) => return Ok(()),
        Err(err) => return Err(read("Cloud Run services")(err)),
    };
    let guards: Vec<(String, String)> = services
        .iter()
        .filter_map(|service| {
            crate::ks_guard::guarded_app(&service.name)
                .map(|app| (app.to_owned(), service.name.service.clone()))
        })
        .collect();
    if guards.is_empty() {
        return Ok(());
    }
    Err(InitError::HardStopGuard {
        project: project.clone(),
        apps: guards.iter().map(|(app, _)| app.clone()).collect(),
        services: guards.into_iter().map(|(_, service)| service).collect(),
    })
}

/// The budget of an app's paid project (label `zcd-graduate`, or `graduate` in the state):
/// from the state, else from the mirror labels; `None` for any other project.
fn paid_budget(obs: &Observed, state: Option<&KsState>) -> Option<PaidBudget> {
    use crate::reconcile::graduate::mirrors::Mirrors;
    let labels = obs.project.as_ref().map(|p| &p.labels);
    let graduate = state.and_then(|s| s.graduate.as_ref());
    if graduate.is_none() && !labels.is_some_and(crate::ks_guard::is_paid_project) {
        return None;
    }
    let topic = match obs.budget_values.as_slice() {
        [only] => only.pubsub_topic.clone(),
        _ => None,
    };
    // A ceiling the Budgets API cannot take (more than 9 decimals) counts as unknown.
    let fits = |amount: Amount| amount.to_units_nanos().is_some();
    if let Some(graduate) = graduate.filter(|g| fits(g.ceiling)) {
        return Some(PaidBudget::State {
            amount: graduate.ceiling,
            currency: graduate.currency.clone(),
            topic,
        });
    }
    match labels
        .and_then(Mirrors::parse)
        .filter(|m| fits(m.ceiling()))
    {
        Some(mirrors) => Some(PaidBudget::Mirrors {
            amount: mirrors.ceiling(),
            currency: mirrors.currency().to_owned(),
            topic,
        }),
        None => Some(PaidBudget::Unknown {
            reason: if obs.parsed_state.is_none() {
                "the kill-switch state cannot be read and the zcd-grad-* mirror labels are \
                 missing or do not parse"
                    .to_owned()
            } else {
                "the kill-switch state has no ceiling settings and the zcd-grad-* mirror labels \
                 are missing or do not parse"
                    .to_owned()
            },
        }),
    }
}

fn hard_stop_note(spec: &InitSpec) -> String {
    let project = &spec.project;
    match spec.hard_stop.mode {
        HardStopMode::On => format!(
            "hard stop: ON for {project} (consent by {} at {}). At 100 % of the budget, after the \
             reversible stops, the kill switch unlinks billing: every service of the project \
             stops and data (Firestore, VM disks) may be deleted for good.",
            spec.hard_stop
                .consented_by
                .as_deref()
                .map_or_else(|| "<unknown>".to_owned(), redact::email),
            spec.hard_stop
                .consented_at
                .as_ref()
                .map_or("<unknown>", Timestamp::as_str)
        ),
        HardStopMode::Off => format!(
            "hard stop: OFF. At 50 % and 100 % of the budget the kill switch only closes services \
             (ingress internal), disables zcd sites and stops VMs; it never unlinks billing, so \
             spend outside zcd keeps running until you act on the budget e-mail. To let it \
             unlink billing at 100 % (all services of {project} stop, data may be lost), run \
             `zcd init --accept-hard-stop={project}`."
        ),
    }
}

/// Reads the actual state, computes the changes and stores them as a plan.
pub async fn plan_init(
    ports: InitPorts<'_>,
    request: &InitRequest,
    sources: &KillswitchSources,
    dist: &DistBinary,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<InitPlan, InitError> {
    let PreparedInit {
        spec,
        notes,
        snapshot,
    } = prepare_init(ports, request, sources, dist, now).await?;
    let stored = if spec.changes.is_empty() {
        None
    } else {
        Some(store_plan(
            &spec.project,
            PlanBody::Init(Box::new(spec.clone())),
            snapshot,
            store,
            now,
        )?)
    };
    Ok(InitPlan {
        spec,
        notes,
        stored,
    })
}

/// What [`prepare_init`] decided, before anything is stored.
#[derive(Debug, Clone)]
pub(crate) struct PreparedInit {
    pub(crate) spec: InitSpec,
    pub(crate) notes: Vec<String>,
    /// Digest of what was observed (the plan's drift check).
    pub(crate) snapshot: StateSnapshot,
}

/// Changes of an init plan that set up a kill switch inside the project itself: its service,
/// who may invoke it, its level label, the budget topic and its push subscription. A paid
/// project whose guard runs in the app's old project has none of them (its guard mirrors the
/// level on the project's labels); only a guard that falls back to running inside the paid
/// project needs them.
pub(crate) fn is_in_project_guard_change(change: &InitChange) -> bool {
    matches!(
        change,
        InitChange::CreateKillswitchService { .. }
            | InitChange::UpdateKillswitchImage { .. }
            | InitChange::UpdateKillswitchTemplate { .. }
            | InitChange::CloseKillswitchIngress
            | InitChange::RemoveKillswitchInvoker { .. }
            | InitChange::GrantKillswitchInvoker { .. }
            | InitChange::SetKillswitchLevelLabel { .. }
            | InitChange::CreateTopic
            | InitChange::CreatePushSubscription
            | InitChange::UpdatePushSubscription { .. }
    )
}

/// [`plan_init`] without storing: reads the actual state and computes the changes. `zcd
/// graduate` reuses it for the paid project and the old project's dist bucket.
pub(crate) async fn prepare_init(
    ports: InitPorts<'_>,
    request: &InitRequest,
    sources: &KillswitchSources,
    dist: &DistBinary,
    now: SystemTime,
) -> Result<PreparedInit, InitError> {
    check_request(request)?;
    let dist_info = dist.info();
    dist_info.check()?;
    // Searching and creating projects needs no quota project.
    ports.quota.bootstrap();
    let (project, labels) = resolve_project(ports.projects, request).await?;
    if let Some(given) = &request.accept_hard_stop
        && given != &project
    {
        return Err(InitError::HardStopMismatch {
            given: given.clone(),
            target: project,
        });
    }
    let region = match (
        &request.region,
        labels.as_ref().and_then(|l| l.get(LABEL_REGION)),
    ) {
        (Some(region), _) => region.clone(),
        (None, Some(region)) => region.clone(),
        (None, None) => DEFAULT_REGION.to_owned(),
    };
    check_region(&region)?;
    let target = Target {
        project: project.clone(),
        region,
        image_tag: sources.tag(),
        dist: dist_info,
    };
    let mut obs = observe(ports, &target).await?;
    if obs.project.as_ref().is_some_and(|p| !p.active) {
        return Err(InitError::ProjectPendingDeletion(project));
    }
    // Never link billing again under a trip; that is revive's job.
    if obs.project.is_some()
        && obs.billing.is_none()
        && let Some(reason) = relink_blocker(&obs)
    {
        return Err(InitError::RelinkRefused { project, reason });
    }
    let (account, currency) = resolve_billing(request, &project, &obs)?;
    observe_budgets(ports, &mut obs, &project, &account).await?;
    let state = match &obs.parsed_state {
        Some(Ok(state)) => Some(state),
        Some(Err(err)) => return Err(InitError::StateCorrupt(err.clone())),
        None => None,
    };
    // A missing state under tripped mirrors is the kill switch's to rebuild. Without the bucket
    // it cannot: then the plan makes the bucket again but writes no state (`compute_changes`).
    let state_bucket_missing = obs
        .number()
        .is_some_and(|number| !obs.buckets.contains_key(&state_bucket(number)));
    if state.is_none()
        && !state_bucket_missing
        && let Some(evidence) = lost_state_evidence(&obs)
    {
        let next = lost_state_next(&project, &obs);
        return Err(InitError::StateLost {
            project,
            evidence,
            next,
        });
    }
    let (hard_stop, enable_hard_stop) = decide_hard_stop(request, &project, state, now)?;
    if request.accept_hard_stop.is_some() && obs.project.is_some() {
        refuse_hard_stop_over_guards(ports, &project).await?;
    }
    let tripwire_percent = tripwire::wanted_percent(request.tripwire, state);
    let percent = tripwire::effective_percent(tripwire_percent);
    if request.fast_alerts && percent == 0 {
        return Err(InitError::Invalid(
            "--fast-alerts needs the traffic tripwire on: its threshold is the tripwire's; pass \
             --tripwire <1-100> as well"
                .to_owned(),
        ));
    }

    let mut spec = InitSpec {
        project: project.clone(),
        isolated_app: request.isolated.clone(),
        project_number: obs.number().map(|n| n.0),
        region: target.region.clone(),
        billing_account: account,
        currency,
        hard_stop,
        tripwire_percent,
        fast_alerts: request.fast_alerts,
        paid_budget: paid_budget(&obs, state),
        image_tag: target.image_tag.clone(),
        dist: target.dist.clone(),
        changes: Vec::new(),
    };
    let mut notes = vec![hard_stop_note(&spec), tripwire::tripwire_note(percent)];
    if spec.fast_alerts {
        notes.push(tripwire::price_note(percent));
    }
    if let Some(app) = &spec.isolated_app {
        notes.push(format!(
            "isolated app {app}: project {project} gets its own budget, kill switch and service \
             accounts; its kill switch has rights on this project only. It cannot be \
             routed under the shared domain: it is served from its own run.app URL, \
             https://{project}.web.app or its own custom domain. The free tier is shared per \
             billing account, so its spend also counts for the shared project's budget \
             alerts."
        ));
    }
    if state.is_some_and(|s| s.rebuilt) {
        notes.push(
            "the kill-switch state was rebuilt from mirror labels: deploys refuse with exit 21 \
             until `zcd doctor --repair-state`"
                .to_owned(),
        );
    }
    spec.changes = compute_changes(&spec, &obs, state, enable_hard_stop, &mut notes)?;
    // An app's paid project whose guard runs in the old project: no kill switch of its own.
    // A kill-switch service in the project, or the label of a guard that fell back to running
    // inside it, means its guard runs there instead.
    let guard_inside = obs
        .project
        .as_ref()
        .is_some_and(|p| crate::reconcile::graduate::create::guard_in_project(&p.labels));
    if spec.paid_budget.is_some() && obs.ks.is_none() && !guard_inside {
        spec.changes
            .retain(|change| !is_in_project_guard_change(change));
        notes.push(format!(
            "{project} is an app's paid project: its guard runs in the app's old project, so \
             zcd init sets up no kill-switch service, budget topic or push subscription here"
        ));
    }
    let snapshot = obs.snapshot().map_err(PlanError::State)?;
    Ok(PreparedInit {
        spec,
        notes,
        snapshot,
    })
}

/// The pure part: observed state + decisions → ordered changes.
fn compute_changes(
    spec: &InitSpec,
    obs: &Observed,
    state: Option<&KsState>,
    enable_hard_stop: bool,
    notes: &mut Vec<String>,
) -> Result<Vec<InitChange>, InitError> {
    let project = &spec.project;
    let mut changes = Vec::new();

    // Project and its labels; the hard-stop mirror comes last.
    let mut wanted_labels: Labels = [
        (LABEL_HOST, spec.host()),
        (LABEL_REGION, spec.region.as_str()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    if let Some(app) = &spec.isolated_app {
        wanted_labels.insert(LABEL_APP.to_owned(), app.clone());
    }
    match &obs.project {
        None => changes.push(InitChange::CreateProject {
            labels: wanted_labels,
        }),
        Some(found) => {
            let set: Labels = wanted_labels
                .into_iter()
                .filter(|(k, v)| found.labels.get(k) != Some(v))
                .collect();
            if !set.is_empty() {
                changes.push(InitChange::MergeProjectLabels { set });
            }
        }
    }

    // APIs and billing: bootstrap APIs, link, then the rest (most APIs need billing).
    let missing = |list: &[&str]| -> Vec<String> {
        list.iter()
            .filter(|api| !obs.api(api))
            .map(|api| (*api).to_owned())
            .collect()
    };
    let bootstrap = missing(&BOOTSTRAP_APIS);
    if !bootstrap.is_empty() {
        changes.push(InitChange::EnableApis {
            services: bootstrap,
        });
    }
    if obs.billing.as_deref() != Some(&spec.billing_account) {
        // plan_init refused already when the state forbids it; belt and braces.
        if obs.project.is_some()
            && let Some(reason) = relink_blocker(obs)
        {
            return Err(InitError::RelinkRefused {
                project: project.clone(),
                reason,
            });
        }
        if obs.billing_unknown {
            notes.push(format!(
                "billing info of {project} could not be read ({}); the plan links {} anyway. \
                 Apply reads it again: if it is readable by then, the plan is refused as drift \
                 and the next `zcd init` plans from the real link; otherwise a project already \
                 linked to that account is left alone and one linked to another account is \
                 refused",
                obs.billing_error.as_deref().unwrap_or("unknown error"),
                spec.billing_account
            ));
        }
        changes.push(InitChange::LinkBilling {
            account: spec.billing_account.clone(),
            unknown: obs.billing_unknown,
        });
    }
    let rest: Vec<String> = missing(&REQUIRED_APIS)
        .into_iter()
        .filter(|api| !BOOTSTRAP_APIS.contains(&api.as_str()))
        .collect();
    if !rest.is_empty() {
        changes.push(InitChange::EnableApis { services: rest });
    }

    if !obs.firebase {
        changes.push(InitChange::AddFirebase);
    }
    // A project nobody changed has the default 30 days; unobserved (API off) counts as that.
    if let Some(log) = obs.log
        && log.retention_days != LOG_RETENTION_DAYS
    {
        if log.locked {
            notes.push(format!(
                "warning: the _Default log bucket is locked at {} days; zcd cannot set {} (logs \
                 beyond 30 days are billed)",
                log.retention_days, LOG_RETENTION_DAYS
            ));
        } else {
            changes.push(InitChange::SetLogRetention {
                from: log.retention_days,
                to: LOG_RETENTION_DAYS,
            });
        }
    }

    // Identities and roles.
    for account_id in ZCD_SERVICE_ACCOUNTS {
        if !obs.service_accounts.contains(account_id) {
            changes.push(InitChange::CreateServiceAccount {
                account_id: account_id.to_owned(),
            });
        }
    }
    let wanted_permissions: BTreeSet<String> = KILLSWITCH_PERMISSIONS
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    match &obs.role {
        None => changes.push(InitChange::CreateCustomRole),
        Some(role) if role.deleted => return Err(InitError::RoleDeleted(project.clone())),
        Some(role) if role.permissions != wanted_permissions || role.wrong_stage().is_some() => {
            changes.push(InitChange::UpdateCustomRole {
                add: wanted_permissions
                    .difference(&role.permissions)
                    .cloned()
                    .collect(),
                remove: role
                    .permissions
                    .difference(&wanted_permissions)
                    .cloned()
                    .collect(),
                stage: role.wrong_stage(),
            });
        }
        Some(_) => {}
    }
    let wanted_ci: BTreeSet<String> = CI_ROLE_PERMISSIONS
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    match &obs.ci_role {
        None => changes.push(InitChange::CreateCiRole),
        Some(role) if role.deleted => return Err(InitError::CiRoleDeleted(project.clone())),
        Some(role) if role.permissions != wanted_ci || role.wrong_stage().is_some() => {
            changes.push(InitChange::UpdateCiRole {
                add: wanted_ci.difference(&role.permissions).cloned().collect(),
                remove: role.permissions.difference(&wanted_ci).cloned().collect(),
                stage: role.wrong_stage(),
            });
        }
        Some(_) => {}
    }
    for binding in wanted_project_bindings(project) {
        if !obs.project_bindings.contains(&binding) {
            let (role, member) = binding;
            changes.push(InitChange::GrantProjectRole { role, member });
        }
    }
    for binding in wanted_sa_bindings(project)
        .into_iter()
        .chain(app_account_bindings(project, &obs.app_accounts))
    {
        if !obs.sa_bindings.contains(&binding) {
            let (account_id, role, member) = binding;
            changes.push(InitChange::GrantServiceAccountRole {
                account_id,
                role,
                member,
            });
        }
    }
    let ks_member = sa(project, SA_KILLSWITCH).member().0;

    // Buckets, the dist binary and the state object.
    for purpose in [BucketPurpose::State, BucketPurpose::Dist] {
        let existing = obs
            .number()
            .and_then(|n| obs.buckets.get(&purpose.bucket(n)));
        match existing {
            None => changes.push(InitChange::CreateBucket { purpose }),
            Some(bucket)
                if bucket.location != BUCKET_LOCATION || bucket.storage_class != "STANDARD" =>
            {
                notes.push(format!(
                    "warning: bucket {} is {} in {} (zcd wants STANDARD in {BUCKET_LOCATION}, \
                     free tier); it is used as is",
                    spec.bucket_text(purpose),
                    bucket.storage_class,
                    bucket.location
                ));
            }
            Some(_) => {}
        }
    }
    if !obs
        .state_bucket_bindings
        .contains(&(ROLE_OBJECT_ADMIN.to_owned(), ks_member.clone()))
    {
        changes.push(InitChange::GrantBucketRole {
            purpose: BucketPurpose::State,
            role: ROLE_OBJECT_ADMIN.to_owned(),
            member: ks_member.clone(),
        });
    }
    if !spec.dist.is_dist_target() {
        let there = obs.dist.binary_size.is_some() && obs.dist.sha_text.is_some();
        notes.push(format!(
            "warning: this zcd is a {} build; CI downloads only the {DIST_TARGET} build \
             (gs://{}/{}), so the upload is skipped. {}",
            spec.dist.target,
            spec.bucket_text(BucketPurpose::Dist),
            spec.dist.object(),
            if there {
                "A musl binary of this version is already there."
            } else {
                "That object is missing: CI cannot download zcd until `zcd init` uploads the \
                 musl build of the same version. On macOS the plugin's zcd launcher supplies \
                 it through ZCD_DIST_BINARY; otherwise set ZCD_DIST_BINARY to a static x86_64 \
                 musl build of this zcd version (the binary in its release archive), or run \
                 `zcd init` from that build."
            }
        ));
    } else if let Some(published) = obs
        .dist
        .published_sha()
        .filter(|published| *published != spec.dist.sha256)
    {
        // Workflows pin the hash the `.sha256` object names: replacing the build would break
        // every one of them at `sha256sum --check`.
        notes.push(format!(
            "the dist bucket keeps the published build of zcd {version} (sha {}) that workflows \
             pin; this zcd is a different build of the same version (sha {}), so it is not \
             uploaded: publish it under a new version",
            short(&published),
            short(&spec.dist.sha256),
            version = spec.dist.version,
        ));
    } else if obs.dist.binary_size != Some(spec.dist.size_bytes)
        || obs.dist.sha_text.as_deref() != Some(spec.dist.sha_text().as_str())
    {
        // Absent, or this build only partly there (an interrupted upload).
        changes.push(InitChange::UploadDist);
    }
    if state.is_none() {
        match lost_state_evidence(obs) {
            None => changes.push(InitChange::CreateState),
            // Only reached when the state bucket is gone (`plan_init`).
            Some(evidence) => notes.push(format!(
                "the state bucket was gone while {evidence}: the kill switch closed the project \
                 without being able to record it. `zcd init` creates the bucket and gives the \
                 kill switch its role back, but writes no state: the kill switch rebuilds it \
                 from the labels on its next budget message. Then run `zcd doctor \
                 --repair-state --project {}` and `zcd revive --project {}`",
                spec.project, spec.project
            )),
        }
    }

    // Artifact Registry and the kill-switch image.
    for (name, location) in wanted_repositories(&spec.region) {
        let enforced = Some(CleanupObs {
            keep_count: CLEANUP_KEEP,
            dry_run: false,
        });
        match obs.repositories.get(name) {
            None => {
                changes.push(InitChange::CreateRepository {
                    repository: name.to_owned(),
                    location: location.clone(),
                });
                changes.push(InitChange::EnforceCleanup {
                    repository: name.to_owned(),
                    location,
                });
            }
            Some(cleanup) if *cleanup != enforced => changes.push(InitChange::EnforceCleanup {
                repository: name.to_owned(),
                location,
            }),
            Some(_) => {}
        }
    }
    let image = killswitch_image::image_ref(project, &spec.image_tag).to_string();
    if obs.image_digest.is_none() {
        changes.push(InitChange::BuildImage {
            image: image.clone(),
        });
    }

    // The kill-switch service and who may invoke it.
    let level = state
        .map_or(TripLevel::L0, |s| s.trip_level)
        .label()
        .to_owned();
    match &obs.ks {
        None => changes.push(InitChange::CreateKillswitchService {
            image: image.clone(),
            level,
        }),
        Some(ks) => {
            let wanted = obs
                .number()
                .map(|number| killswitch_summary(project, number, &image));
            let mut drift = match (&ks.template_value, &wanted) {
                (Some(live), Some(wanted)) => template_differences(live, wanted),
                _ => Vec::new(),
            };
            if wanted.is_some() {
                drift.extend(service_scaling_difference(&ks.scaling_value));
            }
            let only_image = drift.len() == 1 && drift[0].starts_with("image ");
            if !drift.is_empty() && !only_image {
                changes.push(InitChange::UpdateKillswitchTemplate { differences: drift });
            } else if ks.image.as_deref() != Some(image.as_str()) {
                changes.push(InitChange::UpdateKillswitchImage {
                    from: ks.image.clone(),
                    to: image.clone(),
                });
            }
            if ks.ingress != ingress_text(Ingress::Internal) {
                changes.push(InitChange::CloseKillswitchIngress);
            }
            if ks.level_label.is_none() {
                changes.push(InitChange::SetKillswitchLevelLabel { level });
            }
        }
    }
    for public in PUBLIC_MEMBERS {
        if obs.ks_invokers.contains(public) {
            changes.push(InitChange::RemoveKillswitchInvoker {
                member: public.to_owned(),
            });
        }
    }
    let push_member = sa(project, SA_PUSH).member().0;
    if !obs.ks_invokers.contains(&push_member) {
        changes.push(InitChange::GrantKillswitchInvoker {
            member: push_member,
        });
    }
    // The dispatch service follows the kill switch to its new image: the old one may soon be
    // cleaned up, and the service could not start any more.
    if let Some(live) = &obs.dispatch_image {
        let wanted = obs
            .image_digest
            .as_deref()
            .map(|digest| schedule::dispatch_image(project, digest));
        if wanted.is_none() || live.as_deref() != wanted.as_deref() {
            changes.push(InitChange::UpdateDispatchImage { from: live.clone() });
        }
    }
    // The cleanup policy lags by up to a day: more than 2 versions after this run's build
    // would make the audit of every deploy complain.
    let built = usize::from(obs.image_digest.is_none());
    if obs.killswitch_versions + built > CLEANUP_KEEP as usize {
        changes.push(InitChange::PruneKillswitchImages);
    }

    // Budget notifications.
    if !obs.topic {
        changes.push(InitChange::CreateTopic);
    }
    match &obs.subscription_value {
        None => changes.push(InitChange::CreatePushSubscription),
        // Without the service its URL is unknown until it is recreated; the executor checks
        // the subscription right after creating the service (`CreateKillswitchService`).
        Some(_) if obs.ks.is_none() => {}
        Some(existing) => {
            let uri = obs.ks.as_ref().and_then(|ks| ks.uri.as_deref());
            if let Some(detail) = subscription_drift(project, existing, uri) {
                return Err(InitError::SubscriptionDrift {
                    project: project.clone(),
                    detail,
                });
            }
            if let Some(uri) = uri {
                let (patch, differences) = subscription_patch(project, existing, uri);
                if !patch.is_empty() {
                    changes.push(InitChange::UpdatePushSubscription { differences });
                }
            }
        }
    }
    match (&spec.paid_budget, obs.budget_values.as_slice()) {
        (Some(PaidBudget::Unknown { reason }), _) => notes.push(format!(
            "error: {project} is an app's paid project, but its ceiling is unknown ({reason}); \
             the budget step is skipped and budget `{}` is left as it is. Run `zcd graduate \
             --stage create` to set it again",
            budget_display_name(project)
        )),
        (Some(_), []) => notes.push(format!(
            "error: {project} is an app's paid project and has no budget `{}`; the budget step \
             is skipped (its budget notifies the guard of the paid project, which zcd init does \
             not set up). Run `zcd graduate --stage create` to make it again",
            budget_display_name(project)
        )),
        (None, []) => changes.push(InitChange::CreateBudget),
        (_, [budget]) => {
            let differences = budget_differences(budget, &budget_spec(spec, obs.number()));
            if !differences.is_empty() {
                changes.push(InitChange::UpdateBudget {
                    budget: budget.name.0.clone(),
                    differences,
                });
            }
        }
        (_, many) => {
            return Err(InitError::SeveralBudgets {
                name: budget_display_name(project),
                budgets: many.iter().map(|b| b.name.0.clone()).collect(),
            });
        }
    }

    fast_alert_changes(spec, obs, &mut changes);

    // CAS updates of an existing state object, after the budget is back to 1 and the alert
    // policy exists (or is gone).
    if let Some(state) = state {
        if enable_hard_stop {
            changes.push(InitChange::EnableHardStop);
        }
        let recorded = state.tripwire.as_ref();
        if recorded.and_then(|tw| tw.percent_per_hour) != spec.tripwire_percent
            || state.fast_alerts() != spec.fast_alerts
        {
            changes.push(InitChange::SetTripwire {
                percent: spec.tripwire_percent,
                fast_alerts: spec.fast_alerts,
            });
        }
        if let Some(ack) = &state.ack
            && ack.mode == AckMode::RaiseBudget
        {
            changes.push(InitChange::ResetRaisedBudget {
                raised_amount: ack
                    .budget_amount
                    .map_or_else(|| "?".to_owned(), |a| a.to_string()),
            });
        }
    }
    // The mirrors of the hard stop and the tripwire last, after the state that records them:
    // a rebuild trusts the labels.
    let mut mirrors: Vec<(&str, String)> =
        vec![(LABEL_HARD_STOP, spec.hard_stop.mode.label().to_owned())];
    mirrors.extend(tripwire::mirror_labels(
        tripwire::effective_percent(spec.tripwire_percent),
        spec.fast_alerts,
    ));
    let set: Labels = mirrors
        .into_iter()
        .filter(|(key, value)| obs.project.as_ref().and_then(|p| p.labels.get(*key)) != Some(value))
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    if !set.is_empty() {
        changes.push(InitChange::MergeProjectLabels { set });
    }
    Ok(changes)
}

/// The alert policy, its channel and the publisher grant when `--fast-alerts` is given, else
/// their removal. zcd's own policies and channels are told by their `zcd-purpose=tripwire` label;
/// a policy that checks another threshold or notifies another channel is replaced.
fn fast_alert_changes(spec: &InitSpec, obs: &Observed, changes: &mut Vec<InitChange>) {
    let percent = tripwire::effective_percent(spec.tripwire_percent);
    let topic_name = topic(&spec.project).resource();
    let keep_channel = obs
        .alert_channel_values
        .iter()
        .find(|c| c.channel_type == "pubsub" && c.topic.as_deref() == Some(topic_name.as_str()))
        .filter(|_| spec.fast_alerts)
        .map(|c| c.name.as_str());
    let keep_policy = obs
        .alert_policy_values
        .iter()
        .find(|p| tripwire::policy_up_to_date(p, percent, keep_channel))
        .filter(|_| spec.fast_alerts)
        .map(|p| p.name.as_str());
    for policy in tripwire::extra(
        obs.alert_policy_values.iter().map(|p| p.name.as_str()),
        keep_policy,
    ) {
        changes.push(InitChange::DeleteAlertPolicy { policy });
    }
    for channel in tripwire::extra(
        obs.alert_channel_values.iter().map(|c| c.name.as_str()),
        keep_channel,
    ) {
        changes.push(InitChange::DeleteAlertChannel { channel });
    }
    if spec.fast_alerts {
        if keep_channel.is_none() {
            changes.push(InitChange::CreateAlertChannel);
        }
        if !obs.alert_publisher {
            changes.push(InitChange::GrantAlertPublisher);
        }
        if keep_policy.is_none() {
            changes.push(InitChange::CreateAlertPolicy {
                conditions: tripwire::ALERT_CONDITIONS,
            });
        }
    } else if obs.alert_publisher {
        changes.push(InitChange::RevokeAlertPublisher);
    }
}

/// The kill-switch template fields `zcd init` owns (min 0 / max 1 instance, concurrency 1,
/// timeout 600 s, 512Mi and 1 CPU; runs as `zcd-killswitch`; only the state bucket is
/// configuration).
pub fn killswitch_summary(
    project: &ProjectId,
    number: ProjectNumber,
    image: &str,
) -> TemplateSummary {
    TemplateSummary {
        image: Some(image.to_owned()),
        min_instances: Some(KILLSWITCH_MIN_INSTANCES),
        max_instances: Some(KILLSWITCH_MAX_INSTANCES),
        concurrency: Some(KILLSWITCH_CONCURRENCY),
        request_timeout: Some(KILLSWITCH_TIMEOUT),
        memory: Some(KILLSWITCH_MEMORY.to_owned()),
        cpu: Some(KILLSWITCH_CPU.to_string()),
        cpu_idle: Some(true),
        service_account: Some(sa(project, SA_KILLSWITCH).email()),
        env: killswitch_env(number),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

/// The kill switch's only configuration: the state bucket.
fn killswitch_env(number: ProjectNumber) -> Vec<EnvVar> {
    vec![EnvVar {
        name: KILLSWITCH_BUCKET_ENV.to_owned(),
        value: EnvValue::Literal(state_bucket(number)),
    }]
}

/// `manual, 2 instance(s)`, `automatic, min 1`: a service-level scaling as plans show it.
pub fn scaling_text(scaling: &ServiceScaling) -> String {
    let mut text = if scaling.manual {
        format!("manual, {} instance(s)", scaling.always_on())
    } else {
        format!("automatic, min {}", scaling.min_instances)
    };
    if let Some(max) = scaling.max_instances {
        text.push_str(&format!(", max {max}"));
    }
    text
}

/// The difference to plan when a zcd service keeps instances at the service level: every
/// template update sets the service-level scaling back to automatic with none kept.
pub(crate) fn service_scaling_difference(scaling: &ServiceScaling) -> Option<String> {
    (scaling.always_on() > 0).then(|| {
        format!(
            "service-level scaling {} → automatic, min 0",
            scaling_text(scaling)
        )
    })
}

/// Human-readable differences between the live kill-switch template and the wanted one.
pub(crate) fn template_differences(
    live: &TemplateSummary,
    wanted: &TemplateSummary,
) -> Vec<String> {
    fn text<T: fmt::Display>(value: Option<T>) -> String {
        value.map_or_else(|| "<unset>".to_owned(), |v| v.to_string())
    }
    let mut out = Vec::new();
    if live.image != wanted.image {
        out.push(format!(
            "image {} → {}",
            text(live.image.as_deref()),
            text(wanted.image.as_deref())
        ));
    }
    if live.min_instances != wanted.min_instances {
        out.push(format!(
            "min instances {} → {}",
            text(live.min_instances),
            text(wanted.min_instances)
        ));
    }
    if live.max_instances != wanted.max_instances {
        out.push(format!(
            "max instances {} → {}",
            text(live.max_instances),
            text(wanted.max_instances)
        ));
    }
    if live.memory != wanted.memory {
        out.push(format!(
            "memory {} → {}",
            text(live.memory.as_deref()),
            text(wanted.memory.as_deref())
        ));
    }
    if live.cpu != wanted.cpu {
        out.push(format!(
            "cpu {} → {}",
            text(live.cpu.as_deref()),
            text(wanted.cpu.as_deref())
        ));
    }
    if live.concurrency != wanted.concurrency {
        out.push(format!(
            "concurrency {} → {}",
            text(live.concurrency),
            text(wanted.concurrency)
        ));
    }
    if live.request_timeout != wanted.request_timeout {
        let secs = |d: Option<Duration>| d.map(|d| format!("{} s", d.as_secs()));
        out.push(format!(
            "timeout {} → {}",
            text(secs(live.request_timeout)),
            text(secs(wanted.request_timeout))
        ));
    }
    if live.service_account != wanted.service_account {
        out.push(format!(
            "service account {} → {}",
            text(live.service_account.as_deref()),
            text(wanted.service_account.as_deref())
        ));
    }
    if live.env != wanted.env {
        let env = |vars: &[EnvVar]| -> String {
            if vars.is_empty() {
                return "<none>".to_owned();
            }
            vars.iter()
                .map(|var| match &var.value {
                    EnvValue::Literal(value) => format!("{}={value}", var.name),
                    EnvValue::Secret { secret, version } => {
                        format!("{}=<secret {}:{version}>", var.name, secret.secret)
                    }
                    EnvValue::SecretByProjectNumber {
                        secret, version, ..
                    } => format!("{}=<secret {secret}:{version}>", var.name),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push(format!("env {} → {}", env(&live.env), env(&wanted.env)));
    }
    let containers = |summary: &TemplateSummary| -> Vec<String> {
        summary
            .sidecars
            .iter()
            .chain(&summary.unexpected_containers)
            .cloned()
            .collect()
    };
    if containers(live) != containers(wanted) {
        let text = |names: Vec<String>| {
            if names.is_empty() {
                "<none>".to_owned()
            } else {
                names.join(", ")
            }
        };
        out.push(format!(
            "other containers {} → {}",
            text(containers(live)),
            text(containers(wanted))
        ));
    }
    out
}

/// What `zcd init` cannot change in place on the existing push subscription: another topic, a
/// pull subscription, or another endpoint. Fixing those means deleting it, which loses
/// its queued messages, so that is left to a person; everything else is
/// [`subscription_patch`]ed.
fn subscription_drift(
    project: &ProjectId,
    existing: &Subscription,
    ks_uri: Option<&str>,
) -> Option<String> {
    if existing.topic.as_ref() != Some(&topic(project)) {
        return Some(format!(
            "is attached to {:?}, not {}",
            existing.topic.as_ref().map(TopicName::resource),
            topic(project).resource()
        ));
    }
    let Some(push) = &existing.push else {
        return Some("is a pull subscription".to_owned());
    };
    let Some(uri) = ks_uri else {
        return Some("the kill-switch service it should push to does not exist".to_owned());
    };
    if push.endpoint != uri {
        return Some(format!("pushes to {}, not to {uri}", push.endpoint));
    }
    None
}

/// The in-place changes (`subscriptions.patch`) the push subscription needs once
/// [`subscription_drift`] found nothing: OIDC token, ack deadline, retry backoff, expiry.
/// Returns the patch and one line per difference; the patch is empty when nothing differs.
fn subscription_patch(
    project: &ProjectId,
    existing: &Subscription,
    ks_uri: &str,
) -> (SubscriptionPatch, Vec<String>) {
    let mut patch = SubscriptionPatch::default();
    let mut differences = Vec::new();
    let oidc = sa(project, SA_PUSH).email();
    if let Some(push) = &existing.push
        && (push.oidc_service_account.as_deref() != Some(oidc.as_str())
            || push
                .oidc_audience
                .as_deref()
                .is_some_and(|aud| aud != ks_uri))
    {
        differences.push(format!(
            "OIDC token {:?} (audience {:?}) → {oidc} (audience {ks_uri})",
            push.oidc_service_account, push.oidc_audience
        ));
        patch.push = Some(PushConfig {
            endpoint: ks_uri.to_owned(),
            oidc_service_account: Some(oidc),
            oidc_audience: Some(ks_uri.to_owned()),
        });
    }
    if existing.ack_deadline_seconds != ACK_DEADLINE_SECONDS {
        differences.push(format!(
            "ack deadline {} s → {ACK_DEADLINE_SECONDS} s",
            existing.ack_deadline_seconds
        ));
        patch.ack_deadline_seconds = Some(ACK_DEADLINE_SECONDS);
    }
    if existing.retry_policy != Some(PUSH_RETRY) {
        differences.push(format!(
            "{} → retry backoff {}–{} s",
            existing.retry_policy.map_or_else(
                || "no retry policy (immediate redelivery)".to_owned(),
                |retry| format!(
                    "retry backoff {}–{} s",
                    retry.minimum_backoff.as_secs(),
                    retry.maximum_backoff.as_secs()
                )
            ),
            PUSH_RETRY.minimum_backoff.as_secs(),
            PUSH_RETRY.maximum_backoff.as_secs()
        ));
        patch.retry_policy = Some(PUSH_RETRY);
    }
    if let Some(ttl) = existing.expiration_ttl {
        differences.push(format!(
            "expires after {} days of inactivity → never expires",
            ttl.as_secs() / 86_400
        ));
        patch.never_expire = true;
    }
    (patch, differences)
}

/// The budget as zcd wants it. Without a known project number (new project) the filter
/// is empty here; the executor builds it again once the number exists.
pub(crate) fn budget_spec(spec: &InitSpec, number: Option<ProjectNumber>) -> BudgetSpec {
    // A paid project: the ceiling, its e-mail thresholds and the guard's topic as they are.
    if let Some((amount, currency, topic)) = spec.paid_budget.as_ref().and_then(PaidBudget::ceiling)
    {
        // `paid_budget` keeps only ceilings that fit.
        let (units, nanos) = amount.to_units_nanos().unwrap_or_default();
        return BudgetSpec {
            display_name: budget_display_name(&spec.project),
            amount: Money {
                currency_code: currency.to_owned(),
                units,
                nanos,
            },
            projects: number.into_iter().collect(),
            threshold_percents: PAID_BUDGET_THRESHOLDS.to_vec(),
            credit_types: CreditTypesTreatment::IncludeSpecified(
                ZCD_BUDGET_CREDIT_TYPES
                    .iter()
                    .map(|t| (*t).to_owned())
                    .collect(),
            ),
            pubsub_topic: topic.map(str::to_owned),
        };
    }
    BudgetSpec {
        display_name: budget_display_name(&spec.project),
        amount: Money {
            currency_code: spec.currency.clone(),
            units: 1,
            nanos: 0,
        },
        projects: number.into_iter().collect(),
        threshold_percents: BUDGET_THRESHOLDS.to_vec(),
        credit_types: CreditTypesTreatment::IncludeSpecified(
            ZCD_BUDGET_CREDIT_TYPES
                .iter()
                .map(|t| (*t).to_owned())
                .collect(),
        ),
        pubsub_topic: Some(topic(&spec.project).resource()),
    }
}

fn money_text(money: &Money) -> String {
    format!("{} {}", Amount::from_money(money), money.currency_code)
}

/// Human-readable differences between a zcd budget and the wanted spec (empty = up to date).
pub(crate) fn budget_differences(existing: &Budget, wanted: &BudgetSpec) -> Vec<String> {
    let mut out = Vec::new();
    match &existing.amount {
        Some(amount) if amount == &wanted.amount => {}
        Some(amount) => out.push(format!(
            "amount {} → {}",
            money_text(amount),
            money_text(&wanted.amount)
        )),
        None => out.push(format!(
            "amount last period's spend → {}",
            money_text(&wanted.amount)
        )),
    }
    let sorted = |items: &[ProjectNumber]| -> Vec<u64> {
        let mut numbers: Vec<u64> = items.iter().map(|n| n.0).collect();
        numbers.sort_unstable();
        numbers
    };
    if sorted(&existing.projects) != sorted(&wanted.projects) {
        out.push(format!(
            "project filter {:?} → {:?}",
            sorted(&existing.projects),
            sorted(&wanted.projects)
        ));
    }
    let thresholds = |items: &[u16]| -> Vec<u16> {
        let mut list = items.to_vec();
        list.sort_unstable();
        list
    };
    if thresholds(&existing.threshold_percents) != thresholds(&wanted.threshold_percents) {
        out.push(format!(
            "thresholds {:?} % → {:?} %",
            thresholds(&existing.threshold_percents),
            thresholds(&wanted.threshold_percents)
        ));
    }
    let credit_set = |treatment: &CreditTypesTreatment| match treatment {
        CreditTypesTreatment::IncludeSpecified(types) => {
            format!("{:?}", types.iter().collect::<BTreeSet<_>>())
        }
        other => format!("{other:?}"),
    };
    if credit_set(&existing.credit_types) != credit_set(&wanted.credit_types) {
        out.push("credit types → free tier and discounts only".to_owned());
    }
    if existing.pubsub_topic != wanted.pubsub_topic {
        out.push(format!(
            "notifications {} → {}",
            existing.pubsub_topic.as_deref().unwrap_or("none"),
            wanted.pubsub_topic.as_deref().unwrap_or("none")
        ));
    }
    out
}

mod apply;
pub mod tripwire;

pub use apply::{InitApplied, apply_init};
pub(crate) use apply::{check_plan, execute_changes, names_new_account};
