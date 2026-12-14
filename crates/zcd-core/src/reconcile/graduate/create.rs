//! Stage `create` of `zcd graduate`: the app's own project, its billing link, budget, kill-switch
//! guard and spend cap, its database, copies of its images and secrets, and a service that stays
//! closed until the `switch` stage.
//!
//! This version does the first two parts: checks, the project, its billing link, the `zcd init`
//! steps a paid project needs, this zcd in the old project's dist bucket, the prices object, the
//! guard in the old project ([`guard`]: its topic, the budget at the ceiling notifying it, its
//! account, roles, service and push subscription), the ceiling settings in the kill-switch state
//! and their mirror labels, the kill-switch gate (a test message through the guard, then `zcd
//! revive`) and the Cloud Run spend cap. The database, the copies and the services come in a
//! later part.
//!
//! **Fallback**: when Google refuses the budget because its topic is in another project, the
//! guard runs inside the paid project instead (label `zcd-ks-guard=in-project`, `zcd init`'s own
//! kill switch there). The spend cap then pauses the guard with the app, and Hosting egress keeps
//! running until the 1st: the reserve of the ceiling grows by that window.
//!
//! **Checks before the plan** (a refusal changes nothing): `[graduate]` in zcd.toml, a billing
//! flag, the old project's kill switch clear (exit 20/21) and its hard stop off (an unlink would
//! also stop the guard), the billing account open and visible, another account than the old
//! project's unless `--share-billing-account`, the ceiling expressible in the account's currency,
//! the three billing permissions the stage needs on the account, and a ceiling that covers the
//! app ([`super::ceiling`]). An account with 5 or more linked projects only warns: Google does
//! not report the link quota.
//!
//! **Planned from the live resources**: a step is planned only when what it makes is missing or
//! differs, so a repeated plan has nothing to do, and a plan after an interruption (or after
//! `[graduate].ceiling` changed) lists exactly what is left. Steps after the state bucket exists
//! are also recorded in the progress object ([`super::engine`]).
//!
//! The billing account ID is shown masked (`…-3C4D`) and never written to zcd.toml.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ceiling::{
    self, CeilingError, CeilingInputs, CeilingPlan, FixedCost, RunPrices, Usage, format_money,
    monthly_at_list,
};
use super::engine::{EngineError, EngineStep, OldProjectKillSwitch, StepDone, StepExecutor};
use super::labels::{LABEL_GRADUATE, LABEL_GRADUATE_PRIVATE};
use super::mirrors::Mirrors;
use super::prices::{GraduatePrices, PriceItem, PriceKind, prices_object};
use super::progress::{Progress, StepId, progress_location};
use super::{
    BillingChoice, BillingMode, Direction, GraduateError, GraduatePorts, GraduateRequest,
    GraduateSpec, Stage, StageOutcome, StagePlan, StageSteps,
};
use crate::ks_guard::{
    InvalidReason, MirrorSource, Verdict, check_human, check_level_label, read_mirror,
};
use crate::ks_state::{
    Amount, GraduateState, HardStop, HardStopMode, KsState, LABEL_KS_LEVEL, OnCeiling, Timestamp,
    TripLevel, state_object,
};
use crate::manifest::{Graduate, GraduateCloudSql, GraduateDatabase, Manifest};
use crate::plan::{
    ApplyError, CurrentState, Plan, PlanBody, PlanId, PlanStore, StateError, StateSnapshot,
    verify_for_apply,
};
use crate::ports::{
    BillingAccountId, Budget, BudgetName, CLOUD_RUN_SERVICE_ID, FirestoreMeter, Labels, Money,
    NewProject, PortError, Project, ProjectId, ProjectNumber, ProjectState, PubSubMessage,
    QuotaRoutes, QuotaRouting, RunMeter, Sku, SpendCapBudgetSpec, SpendCapOutput, SqlInstanceName,
    StoredObject, TopicName, WritePrecondition,
};
use crate::reconcile::deploy::{G2_PASSED, LABEL_G2, PURPOSE_TEST};
use crate::reconcile::init::{APP_REPOSITORY, PREVIEW_REPOSITORY, SA_RUN_PREVIEW};
use crate::reconcile::init::{
    BUDGET_TOPIC, DEFAULT_REGION, HOST_ISOLATED, InitChange, InitError, InitPorts, InitRequest,
    InitSpec, LABEL_APP, LABEL_HOST, LABEL_PURPOSE, LABEL_REGION, PROJECT_QUOTA_URL, PaidBudget,
    QUOTA_INCREASE_URL, QuotaScope, budget_differences, budget_display_name, budget_spec,
    check_plan, execute_changes, is_in_project_guard_change, isolated_project_id, prepare_init,
};
use crate::reconcile::revive::history::interval_start;
use crate::reconcile::revive::{RevivePlan, RevivePorts, ReviveRequest, apply_revive, plan_revive};
use crate::redact;

/// Display name of the budget with the Cloud Run spend cap of a paid project; other budgets of
/// the account are never touched.
pub fn spend_cap_display_name(project: &ProjectId) -> String {
    format!("zcd spend cap {project}")
}

/// The Cloud SQL instance of `app` in its paid project `project` (`zcd-<app>`).
pub fn sql_instance_name(project: &ProjectId, app: &str) -> SqlInstanceName {
    SqlInstanceName {
        project: project.clone(),
        instance: format!("zcd-{app}"),
    }
}

mod app;
mod database;
mod guard;

pub use app::{
    ANNOTATION_COPIED_FROM, COPY_TAG, CopiedImage, PRIVATE_VALUE, SecretCopy, check_path,
    paid_service, parse_pinned, route_path,
};
pub(crate) use app::{
    AppTarget, RouteTarget, domain_pending_on, left_out, newest_enabled, production_template,
    repository, route_pending_on, run_check, run_copy_image, run_copy_secrets, run_domain_on,
    run_filter_image, run_firestore, run_preview, run_route, run_route_on, run_runtime_account,
    run_zero_cost_service,
};
pub use database::{
    ANNOTATION_ROLES, CLOUD_SQL_SERVICE_ID, FIRESTORE_SERVICE_ID, JOB_ACCOUNT_PREFIX,
    ROLE_DATASTORE_VIEWER, ROLE_SQL_CLIENT, SQL_ADMIN, SQL_APP_ROLE, SQL_DATABASE, SqlPlan,
    admin_secret, app_password_secret, base64, job_account, roles_script,
};
pub use guard::{
    GUARD_ACCOUNT_PREFIX, GUARD_IN_PROJECT, GUARD_ROLE_ID, GUARD_TOPIC_PREFIX, GuardChange,
    LABEL_GUARD, TARGET_PROJECT_ENV, guard_account, guard_account_id, guard_in_project,
    guard_permissions, guard_role, guard_subscription, guard_topic,
};

/// The billing permissions the stage needs on the account: link the project, create its budget,
/// and give that budget a spend cap.
pub const ACCOUNT_PERMISSIONS: [&str; 3] = [
    "billing.resourceAssociations.create",
    "billing.budgets.create",
    "billing.budgets.configureSpendCap",
];

/// From this many linked projects on the account the plan warns: Google does not report the
/// link quota, and a full one leaves the new project without billing.
pub const LINKED_PROJECTS_WARNING: usize = 5;

/// Billing service of Firebase Hosting in the Catalog API (Google's SKU group pages).
pub const HOSTING_SERVICE_ID: &str = "2662-232A-AC11";
/// SKU of Firebase Hosting's outgoing bandwidth, per GiB (seen in a live billing report).
pub const HOSTING_EGRESS_SKU: &str = "5DF2-5F92-77F0";

/// How far back the traffic of the old project is measured.
pub const USAGE_WINDOW: Duration = Duration::from_secs(30 * 24 * 3600);
/// Free Hosting egress per project and day: 360 MiB (verified live).
const HOSTING_FREE_BYTES_PER_DAY: u64 = 360 * 1024 * 1024;
/// The monthly Cloud Run free tier of a billing account (request-based billing).
const FREE_VCPU_SECONDS: u64 = 180_000;
const FREE_GIB_SECONDS: u64 = 360_000;

/// How often and how long the kill-switch gate waits for the guard's level mirror.
const GATE_ATTEMPTS: u32 = 60;
const GATE_PAUSE: Duration = Duration::from_secs(10);
/// Read-modify-write attempts on the paid project's labels and its state.
const WRITE_ATTEMPTS: u32 = 5;

const GIB: u64 = 1 << 30;

/// Where the guard of the paid project runs. Its budget notifies the guard's topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardPlacement {
    /// In the app's old project (`zcd-ks-<app>`, topic `zcd-ks-budget-<app>`): the paid project
    /// gets no kill switch of its own, and the guard mirrors its level on the paid project's
    /// labels.
    OldProject,
    /// Inside the paid project, as the kill switch of any project (topic `zcd-ks-budget`): only
    /// when Google refuses a budget that notifies another project's topic.
    PaidProject,
}

impl GuardPlacement {
    /// The topic the guard budget notifies.
    pub fn topic(self, from_project: &ProjectId, to_project: &ProjectId, app: &str) -> TopicName {
        match self {
            Self::OldProject => guard_topic(from_project, app),
            Self::PaidProject => TopicName {
                project: to_project.clone(),
                topic: BUDGET_TOPIC.to_owned(),
            },
        }
    }

    /// Whether `change` of the paid project's `zcd init` steps belongs to this placement: with
    /// the guard in the old project, the paid project sets up no kill switch of its own.
    pub(crate) fn keeps(self, change: &InitChange) -> bool {
        self == Self::PaidProject || !is_in_project_guard_change(change)
    }
}

/// The ceiling settings the state step writes (the budget ID is read when it runs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeilingSettings {
    pub ceiling: Amount,
    pub currency: String,
    pub fixed_monthly: Amount,
    pub on_ceiling: OnCeiling,
    pub prices_sha256: String,
}

/// One step of the stage, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// The new project and its zcd labels, or the labels an existing one lacks.
    Project {
        account: String,
        create: bool,
        labels: Labels,
    },
    /// The bootstrap APIs and the billing link (`zcd init`'s first steps). A full link quota
    /// stops here and leaves an empty project without billing.
    LinkBilling { init: Box<InitSpec> },
    /// The other `zcd init` steps of an isolated project (APIs, service accounts, roles, buckets,
    /// dist, state, image), without a kill switch of its own while the guard runs elsewhere.
    Init {
        init: Box<InitSpec>,
        placement: GuardPlacement,
    },
    /// This zcd in the old project's dist bucket: its CI must know the new exit codes.
    OldDist { init: Box<InitSpec> },
    /// The prices object, in the account's currency.
    Prices { prices: GraduatePrices },
    /// The guard's budget topic in the old project (before the budget that notifies it).
    GuardTopic { from: ProjectId, app: String },
    /// The guard budget at the ceiling (`init.paid_budget`); `update` names an existing one.
    Budget {
        init: Box<InitSpec>,
        update: Option<String>,
        differences: Vec<String>,
    },
    /// The guard in the old project: its account, its roles on the paid project, its service
    /// (kill-switch image `image_tag`) and its push subscription.
    Guard {
        from: ProjectId,
        to: ProjectId,
        app: String,
        changes: Vec<GuardChange>,
        image_tag: String,
    },
    /// The ceiling settings in the kill-switch state (schema 2) and the hard stop that goes with
    /// `on_ceiling`.
    State {
        account: String,
        settings: CeilingSettings,
    },
    /// The `zcd-grad-*` mirror labels and the level mirror on the paid project.
    Mirrors,
    /// The kill-switch gate: a test message at 50 % through the guard, its level mirror, then
    /// `zcd revive`, then label `zcd-g2=passed`.
    Gate {
        account: String,
        placement: GuardPlacement,
    },
    /// The Cloud Run spend cap at `amount`; `replace` names an existing cap budget of another
    /// amount, deleted once the new one exists.
    SpendCap {
        account: String,
        amount: Amount,
        currency: String,
        replace: Option<String>,
    },
    /// No spend cap with `on_ceiling = "alert"`: the existing cap budget goes.
    RemoveSpendCap { account: String, budget: String },
    /// The app's own runtime account in the paid project (`create`), and who may act as it.
    /// `price` of this and every following step: what it adds per month, for the plan text.
    RuntimeAccount {
        app: String,
        create: bool,
        actors: Vec<String>,
        price: String,
    },
    /// The Cloud SQL instance.
    SqlInstance { plan: SqlPlan, price: String },
    /// Passwords of `postgres` and the app's role, the roles job (`image`, pinned), the app's
    /// connection string and `cloudsql.client` for the app's account.
    SqlRoles {
        region: String,
        image: String,
        /// The app's runtime account ID.
        account: String,
        price: String,
    },
    /// Firestore `(default)` in `location`, deny-all rules, `datastore.viewer` for the app's
    /// runtime account `account`.
    Firestore {
        location: String,
        account: String,
        price: String,
    },
    /// A byte-for-byte copy of `source` (by digest) into `target` (`host/path`).
    CopyImage {
        which: CopiedImage,
        source: String,
        target: String,
        price: String,
    },
    /// The maintenance filter image (`tag`) in the paid project's `zcd-system`, and its copy
    /// in the old project's.
    FilterImage { tag: String, price: String },
    /// Copies of the app's secrets.
    CopySecrets {
        copies: Vec<SecretCopy>,
        price: String,
    },
    /// The app's service, closed (`zcd-graduate-private`, no `allUsers`), built from
    /// `manifest`.
    Service {
        region: String,
        manifest: Box<Manifest>,
        price: String,
    },
    /// The preview service.
    Preview {
        region: String,
        manifest: Box<Manifest>,
        price: String,
    },
    /// The route of the app (or its preview) at `path` on the paid project's site.
    Route {
        preview: bool,
        region: String,
        path: String,
        price: String,
    },
    /// The custom domain of `[graduate].domain` on the paid project's site.
    Domain { domain: String, price: String },
    /// The pointer in the old project's state bucket.
    Pointer { price: String },
    /// A GET of `path` on the closed service with an ID token must answer 200.
    Check {
        path: String,
        region: String,
        price: String,
    },
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        StepId::known(match self {
            Self::Project { .. } => "create-project",
            Self::LinkBilling { .. } => "create-link-billing",
            Self::Init { .. } => "create-init",
            Self::OldDist { .. } => "create-old-dist",
            Self::Prices { .. } => "create-prices",
            Self::GuardTopic { .. } => "create-guard-topic",
            Self::Guard { .. } => "create-guard",
            Self::Budget { .. } => "create-budget",
            Self::State { .. } => "create-state",
            Self::Mirrors => "create-mirrors",
            Self::Gate { .. } => "create-gate",
            Self::SpendCap { .. } | Self::RemoveSpendCap { .. } => "create-spend-cap",
            Self::RuntimeAccount { .. } => "create-runtime-account",
            Self::SqlInstance { .. } | Self::Firestore { .. } => "create-database",
            Self::SqlRoles { .. } => "create-database-roles",
            Self::CopyImage {
                which: CopiedImage::App,
                ..
            } => "create-copy-app-image",
            Self::CopyImage {
                which: CopiedImage::Preview,
                ..
            } => "create-copy-preview-image",
            Self::FilterImage { .. } => "create-filter-image",
            Self::CopySecrets { .. } => "create-secrets",
            Self::Service { .. } => "create-service",
            Self::Preview { .. } => "create-preview",
            Self::Route { preview: false, .. } => "create-route",
            Self::Route { preview: true, .. } => "create-preview-route",
            Self::Domain { .. } => "create-domain",
            Self::Pointer { .. } => "create-pointer",
            Self::Check { .. } => app::STEP_CHECK,
        })
    }

    /// The billing account of the paid project, when the step names it.
    fn account(&self) -> Option<&str> {
        match self {
            Self::Project { account, .. }
            | Self::State { account, .. }
            | Self::Gate { account, .. }
            | Self::SpendCap { account, .. }
            | Self::RemoveSpendCap { account, .. } => Some(account),
            Self::LinkBilling { init } | Self::Init { init, .. } | Self::Budget { init, .. } => {
                Some(&init.billing_account)
            }
            _ => None,
        }
    }

    /// The line the plan prints (the account masked).
    pub fn describe(&self) -> String {
        match self {
            Self::Project {
                create: true,
                labels,
                ..
            } => format!(
                "create the app's own project with labels {}",
                labels_text(labels)
            ),
            Self::Project { labels, .. } => {
                format!("set project labels {}", labels_text(labels))
            }
            Self::LinkBilling { init } => {
                let lines: Vec<String> = init.changes.iter().map(|c| init.describe(c)).collect();
                format!("billing of {}: {}", init.project, lines.join("; "))
            }
            Self::Init { init, .. } | Self::OldDist { init } => {
                let lines: Vec<String> = init.changes.iter().map(|c| init.describe(c)).collect();
                format!(
                    "zcd init steps in {} ({}): {}",
                    init.project,
                    lines.len(),
                    lines.join("; ")
                )
            }
            Self::Prices { prices } => format!(
                "write the prices object ({} list prices in {}, smallest reserve {})",
                prices.items.len(),
                prices.currency,
                format_money(prices.reserve_min, &prices.currency)
            ),
            Self::GuardTopic { from, app } => format!(
                "create the guard's budget topic {} in {from}",
                guard_topic(from, app).topic
            ),
            Self::Guard {
                from,
                to,
                app,
                changes,
                ..
            } => {
                let lines: Vec<String> = changes
                    .iter()
                    .map(|change| change.describe(from, to, app))
                    .collect();
                format!(
                    "the guard of {to} in {from} ({}): {}",
                    lines.len(),
                    lines.join("; ")
                )
            }
            Self::Budget {
                init, update: None, ..
            } => format!(
                "create budget `{}` at the ceiling on billing account {}, notifying the guard",
                budget_display_name(&init.project),
                init.billing_text(&init.billing_account)
            ),
            Self::Budget {
                init, differences, ..
            } => format!(
                "update budget `{}`: {}",
                budget_display_name(&init.project),
                differences.join(", ")
            ),
            Self::State { settings, .. } => format!(
                "record the ceiling {} (on_ceiling {}, fixed {} per month) in the kill-switch \
                 state",
                format_money(settings.ceiling, &settings.currency),
                settings.on_ceiling.label(),
                format_money(settings.fixed_monthly, &settings.currency)
            ),
            Self::Mirrors => {
                "mirror the ceiling settings and the kill-switch level on the project's labels"
                    .to_owned()
            }
            Self::Gate { .. } => format!(
                "test the kill switch: label {LABEL_PURPOSE}={PURPOSE_TEST}, a test budget message \
                 at 50 % through the guard, wait for its level mirror, `zcd revive`, then label \
                 {LABEL_G2}={G2_PASSED}"
            ),
            Self::SpendCap {
                amount,
                currency,
                replace,
                ..
            } => format!(
                "{} Google's Cloud Run spend cap at {} (Cloud Run only, no credits)",
                if replace.is_some() { "move" } else { "set" },
                format_money(*amount, currency)
            ),
            Self::RemoveSpendCap { .. } => {
                "remove Google's Cloud Run spend cap (on_ceiling = \"alert\" stops nothing)"
                    .to_owned()
            }
            Self::RuntimeAccount {
                app,
                create,
                actors,
                price,
            } => format!(
                "{}the app's own runtime account {} ({} may act as it): {price}",
                if *create { "create " } else { "" },
                crate::reconcile::app_account::app_runtime_account_id(app),
                if actors.is_empty() {
                    "nobody new".to_owned()
                } else {
                    actors.join(", ")
                }
            ),
            Self::SqlInstance { plan, price } => format!(
                "create Cloud SQL instance ({}, {} in {}, one zone, {} GB {} disk that never grows, \
                 backups {}, deletion protection {}, no point-in-time recovery; about 10 \
                 minutes): about {price} per month",
                plan.version,
                plan.tier,
                plan.region,
                plan.disk_gb,
                match plan.disk {
                    crate::manifest::CloudSqlDisk::Hdd => "HDD",
                    crate::manifest::CloudSqlDisk::Ssd => "SSD",
                },
                if plan.backups { "on" } else { "off" },
                if plan.deletion_protection {
                    "on"
                } else {
                    "off"
                }
            ),
            Self::SqlRoles { image, price, .. } => format!(
                "database roles: passwords of postgres and the app's role in Secret Manager \
                 (never shown), a Cloud Run job ({image}) creates role {SQL_APP_ROLE} and \
                 database {SQL_DATABASE} it owns, the app's connection string, \
                 {ROLE_SQL_CLIENT} for the app's account: {price}"
            ),
            Self::Firestore {
                location, price, ..
            } => format!(
                "create Firestore (default) in {location} with deny-all rules; the app's account \
                 may only read it ({ROLE_DATASTORE_VIEWER}) until the switch stage: about \
                 {price} per month"
            ),
            Self::CopyImage {
                which,
                source,
                target,
                price,
            } => format!(
                "copy the {} image {source} byte for byte to {target}: {price}",
                match which {
                    CopiedImage::App => "app",
                    CopiedImage::Preview => "preview",
                }
            ),
            Self::FilterImage { tag, price } => format!(
                "build the maintenance filter image ({tag}) into the paid project and copy it to \
                 the old project: {price}"
            ),
            Self::CopySecrets { copies, price } => format!(
                "copy {} secret(s), the newest enabled version only, values never shown: {}: \
                 {price}",
                copies.len(),
                copies
                    .iter()
                    .map(|copy| format!("{} version {}", copy.secret, copy.version))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Service { region, price, .. } => format!(
                "create the app's service in {region}, closed until the switch stage (label \
                 {LABEL_GRADUATE_PRIVATE}, no allUsers), its minimum instances at the service \
                 level: about {price} per month idle"
            ),
            Self::Preview { region, price, .. } => format!(
                "create the preview service in {region} (minimum 0, password as before): {price}"
            ),
            Self::Route { preview, price, .. } => format!(
                "route the {} on the paid project's {}site: {price}",
                if *preview { "preview" } else { "app" },
                if *preview { "preview " } else { "" }
            ),
            Self::Domain { domain, price } => format!(
                "create custom domain {domain} on the paid project's site, so Google issues its \
                 certificate before the switch (DNS records follow in the switch stage): {price}"
            ),
            Self::Pointer { price } => {
                format!("record the move in the old project's state bucket: {price}")
            }
            Self::Check { path, price, .. } => format!(
                "check: GET {path} on the closed service's run.app URL with your ID token answers \
                 200: {price}"
            ),
        }
    }
}

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn creates_state_bucket(&self) -> bool {
        matches!(self, Self::Init { .. })
    }
}

/// Why a step of the stage failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Port(#[from] PortError),
    /// A `zcd init` step of the paid project or the old project's dist failed.
    #[error(transparent)]
    Init(#[from] InitError),
    /// The `zcd revive` of the kill-switch gate failed.
    #[error("the kill-switch gate's revive failed: {0}")]
    Revive(String),
    /// What a step found contradicts the plan (run the command again).
    #[error("{0}")]
    Conflict(String),
    /// The guard did not answer the test message.
    #[error(
        "the guard did not mirror level 50 on project {project} within {minutes} minutes of the \
         test budget message: check the logs of its kill switch, then run `zcd graduate \
         --resume`"
    )]
    GateTimeout { project: ProjectId, minutes: u64 },
    /// Google refused a budget of the paid project that notifies the guard's topic in the old
    /// project: the next plan sets the guard up inside the paid project.
    #[error(
        "Google refused budget `{budget}` because it notifies topic {topic} of another project \
         ({message}); zcd now runs the guard inside {to} instead (label zcd-ks-guard=in-project). \
         Topic {topic} is no longer used: delete it with `gcloud pubsub topics delete {topic} \
         --project={from}` if you like"
    )]
    GuardFallback {
        budget: String,
        topic: String,
        from: ProjectId,
        to: ProjectId,
        message: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Quota projects
// ---------------------------------------------------------------------------------------------

/// The quota project of each call of the move, as `zcd init` switches it for one project: calls
/// into the paid project send none until it can pay (billing linked), then the paid project;
/// every other call sends the old project, which has billing.
pub(crate) struct MoveQuota<'a> {
    routing: &'a dyn QuotaRouting,
    from_project: ProjectId,
    to_project: ProjectId,
    paid_ready: AtomicBool,
}

impl<'a> MoveQuota<'a> {
    /// Routes calls at once; `paid_ready`: the paid project is linked to billing.
    pub(crate) fn new(
        routing: &'a dyn QuotaRouting,
        from_project: &ProjectId,
        to_project: &ProjectId,
        paid_ready: bool,
    ) -> Self {
        let quota = Self {
            routing,
            from_project: from_project.clone(),
            to_project: to_project.clone(),
            paid_ready: AtomicBool::new(paid_ready),
        };
        quota.apply();
        quota
    }

    /// The routes for the current state.
    pub(crate) fn routes(&self) -> QuotaRoutes {
        let paid = self
            .paid_ready
            .load(Ordering::SeqCst)
            .then(|| self.to_project.clone());
        QuotaRoutes {
            per_project: BTreeMap::from([
                (self.from_project.clone(), Some(self.from_project.clone())),
                (self.to_project.clone(), paid),
            ]),
            default: Some(self.from_project.clone()),
        }
    }

    fn apply(&self) {
        self.routing.route(&self.routes());
    }
}

impl QuotaScope for MoveQuota<'_> {
    fn bootstrap(&self) {
        self.paid_ready.store(false, Ordering::SeqCst);
        self.apply();
    }

    fn use_project(&self, project: &ProjectId) {
        if project == &self.to_project {
            self.paid_ready.store(true, Ordering::SeqCst);
        }
        self.apply();
    }
}

pub(super) fn init_ports<'a>(ports: GraduatePorts<'a>, quota: &'a dyn QuotaScope) -> InitPorts<'a> {
    InitPorts {
        projects: ports.projects,
        billing: ports.billing,
        budgets: ports.budgets,
        service_usage: ports.service_usage,
        firebase: ports.firebase,
        logging: ports.logging,
        iam: ports.iam,
        buckets: ports.buckets,
        objects: ports.objects,
        ar: ports.ar,
        builder: ports.builder,
        run: ports.run,
        pubsub: ports.pubsub,
        alerting: ports.alerting,
        pause: ports.pause,
        quota,
    }
}

fn revive_ports<'a>(ports: GraduatePorts<'a>, quota: &'a dyn QuotaScope) -> RevivePorts<'a> {
    RevivePorts {
        projects: ports.projects,
        billing: ports.billing,
        budgets: ports.budgets,
        objects: ports.objects,
        run: ports.run,
        hosting: ports.hosting,
        compute: ports.compute,
        quota,
        pause: ports.pause,
    }
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

fn labels_text(labels: &Labels) -> String {
    labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The old project of zcd.toml.
fn from_project(manifest: &Manifest) -> Result<ProjectId, GraduateError> {
    let Some(project) = manifest.project.as_deref() else {
        return Err(refused(format!(
            "zcd.toml of {} names no project: run `zcd init` first",
            manifest.name
        )));
    };
    ProjectId::parse(project)
        .map_err(|err| refused(format!("zcd.toml: project `{project}`: {err}")))
}

/// The app's paid project: the single active project labelled `zcd-graduate=<app>` other than
/// the old one, else a new `zcd-<app>-<suffix>`.
async fn resolve_paid_project(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
    suffix: &str,
) -> Result<(ProjectId, Option<Project>), GraduateError> {
    let mut found: Vec<Project> = ports
        .projects
        .search_by_label(LABEL_GRADUATE, Some(app))
        .await?
        .into_iter()
        .filter(|project| &project.id != from && project.state == ProjectState::Active)
        .collect();
    match found.len() {
        0 => {
            let id = isolated_project_id(app, suffix).map_err(|err| refused(err.to_string()))?;
            Ok((id, None))
        }
        1 => {
            let project = found.remove(0);
            Ok((project.id.clone(), Some(project)))
        }
        _ => Err(refused(format!(
            "several projects are labelled {LABEL_GRADUATE}={app}: {}; delete the extra ones",
            found
                .iter()
                .map(|p| p.id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// The paid project `request`'s move works in: the one an earlier run made (label
/// `zcd-graduate=<app>`), else the new ID the create stage would give it. Read only; the CLI
/// binds its Hosting adapter to it before planning.
pub async fn paid_project_of(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<ProjectId, GraduateError> {
    let request = &super::ci::as_old_project(ports, request).await?;
    let manifest = &request.manifest;
    let from = from_project(manifest)?;
    ports.quota.route(&QuotaRoutes {
        per_project: BTreeMap::from([(from.clone(), Some(from.clone()))]),
        default: Some(from.clone()),
    });
    let (to, _) =
        resolve_paid_project(ports, &from, &manifest.name, &request.new_project_suffix).await?;
    Ok(to)
}

/// The kill switch of the paid project, once it has one: a tripped or unreadable state, or a
/// tripped level mirror, refuses (exit 20/21). Before the state exists there is nothing to trip.
pub(super) async fn paid_guard(
    ports: GraduatePorts<'_>,
    project: &Project,
) -> Result<Option<KsState>, GraduateError> {
    let (state, tripped) = paid_guard_inner(ports, project, false).await?;
    debug_assert!(tripped.is_none());
    Ok(state)
}

/// [`paid_guard`] for a repeated create plan of a move whose create stage already ran: a trip
/// does not refuse but is returned (the plan then only writes the ceiling, so that `zcd revive`
/// can open the project again); a state or mirror that cannot be read still refuses.
async fn paid_guard_inner(
    ports: GraduatePorts<'_>,
    project: &Project,
    tolerate_trip: bool,
) -> Result<(Option<KsState>, Option<TripLevel>), GraduateError> {
    let state = match ports.objects.read(&state_object(project.number)).await? {
        None => None,
        Some(stored) => Some(KsState::parse(&stored.bytes).map_err(|err| {
            GraduateError::Guard(Verdict::Invalid(InvalidReason::Corrupt(err.to_string())))
        })?),
    };
    let mut tripped = None;
    if let Some(state) = &state
        && state.trip_level != TripLevel::L0
    {
        if !tolerate_trip {
            return Err(GraduateError::Guard(Verdict::Tripped(state.trip_level)));
        }
        tripped = Some(state.trip_level);
    }
    if project.labels.contains_key(LABEL_KS_LEVEL) {
        let mirror = MirrorSource::of(&project.labels, ports.run, ports.projects);
        match check_level_label(mirror, &project.id).await {
            Verdict::Clear => {}
            Verdict::Tripped(level) if tolerate_trip => {
                tripped = tripped.max(Some(level));
            }
            verdict => return Err(GraduateError::Guard(verdict)),
        }
    }
    Ok((state, tripped))
}

/// Whether a create plan in a closed paid project may run `step`: only what the ceiling sets
/// (prices, the guard budget, the state's ceiling settings and their mirrors, a spend cap that
/// Google does not enforce now). Nothing that deploys, opens or tests.
fn ceiling_only(step: &Step, cap_enforced: bool) -> bool {
    match step {
        Step::Prices { .. } | Step::Budget { .. } | Step::State { .. } | Step::Mirrors => true,
        Step::SpendCap { .. } | Step::RemoveSpendCap { .. } => !cap_enforced,
        _ => false,
    }
}

/// The Cloud Run SKU of `kind`, matched by its description in `region` (requests are global).
/// Exactly one must match: a ceiling is never planned on a guess.
fn run_sku<'s>(skus: &'s [Sku], kind: PriceKind, region: &str) -> Result<&'s Sku, GraduateError> {
    let matches = |sku: &Sku| {
        let text = sku.description.to_ascii_lowercase();
        let idle = text.contains("min") && text.contains("instance");
        let request_based = text.contains("request") && text.contains("based");
        let in_region = sku.regions.iter().any(|r| r == region);
        match kind {
            PriceKind::RunCpuActive => in_region && text.contains("cpu") && request_based && !idle,
            PriceKind::RunMemoryActive => {
                in_region && text.contains("memory") && request_based && !idle
            }
            PriceKind::RunCpuIdle => in_region && text.contains("cpu") && idle,
            PriceKind::RunMemoryIdle => in_region && text.contains("memory") && idle,
            PriceKind::RunRequests => {
                text.contains("request")
                    && !text.contains("cpu")
                    && !text.contains("memory")
                    && sku.usage_unit == "count"
            }
            _ => false,
        }
    };
    let found: Vec<&Sku> = skus.iter().filter(|sku| matches(sku)).collect();
    match found.as_slice() {
        [only] => Ok(only),
        [] => Err(refused(format!(
            "the Catalog API lists no Cloud Run price for {kind:?} in {region}: zcd cannot plan a \
             ceiling without it"
        ))),
        many => Err(refused(format!(
            "the Catalog API lists several Cloud Run prices for {kind:?} in {region} ({}): zcd \
             cannot tell which one applies",
            many.iter()
                .map(|sku| sku.sku_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn item(kind: PriceKind, sku: &Sku) -> PriceItem {
    PriceItem {
        kind,
        unit: sku.usage_unit.clone(),
        price: Amount::from_money(&sku.unit_price),
    }
}

/// The database of the paid project, as the prices and F see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Database {
    /// None in the project (`static`, or Neon, which bills outside Google).
    None,
    CloudSql(GraduateCloudSql),
    /// Firestore `(default)` in the old project's `location`.
    Firestore {
        location: String,
    },
}

impl Database {
    /// The database of `manifest`'s `[graduate]`; Firestore in the location of the old project's
    /// `(default)` database, which must exist.
    async fn of(
        ports: GraduatePorts<'_>,
        manifest: &Manifest,
        from: &ProjectId,
    ) -> Result<Self, GraduateError> {
        match manifest.graduate_database() {
            None | Some(GraduateDatabase::NoDatabase | GraduateDatabase::Neon) => Ok(Self::None),
            Some(GraduateDatabase::CloudSql) => Ok(Self::CloudSql(
                manifest
                    .graduate
                    .as_ref()
                    .and_then(|g| g.cloud_sql.clone())
                    .unwrap_or_default(),
            )),
            Some(GraduateDatabase::Firestore) => {
                let found = ports
                    .firestore
                    .get_database(from, crate::reconcile::firestore::DEFAULT_DATABASE)
                    .await?;
                let Some(found) = found else {
                    return Err(refused(format!(
                        "{} has no Firestore (default) database to move: run `zcd firestore \
                         init` there first, or set database in [graduate]",
                        from
                    )));
                };
                Ok(Self::Firestore {
                    location: found.location,
                })
            }
        }
    }
}

/// List prices in the account's currency from the Catalog API: Cloud Run time and requests in
/// `region`, and Hosting egress. `reserve_min` is 1 EUR in that currency, from the active CPU SKU
/// priced in both.
async fn fetch_prices(
    ports: GraduatePorts<'_>,
    currency: &str,
    region: &str,
    database: &Database,
    now: SystemTime,
) -> Result<GraduatePrices, GraduateError> {
    let run = ports.catalog.skus(CLOUD_RUN_SERVICE_ID, currency).await?;
    let mut items = BTreeMap::new();
    for kind in [
        PriceKind::RunCpuActive,
        PriceKind::RunMemoryActive,
        PriceKind::RunCpuIdle,
        PriceKind::RunMemoryIdle,
        PriceKind::RunRequests,
    ] {
        let sku = run_sku(&run, kind, region)?;
        items.insert(sku.sku_id.clone(), item(kind, sku));
    }
    let hosting = ports.catalog.skus(HOSTING_SERVICE_ID, currency).await?;
    let egress = hosting
        .iter()
        .find(|sku| sku.sku_id == HOSTING_EGRESS_SKU)
        .ok_or_else(|| {
            refused(format!(
                "the Catalog API lists no price of Hosting egress (SKU {HOSTING_EGRESS_SKU}): zcd \
                 cannot plan a ceiling without it"
            ))
        })?;
    items.insert(
        egress.sku_id.clone(),
        item(PriceKind::HostingEgress, egress),
    );
    match database {
        Database::None => {}
        Database::CloudSql(sql) => {
            items.extend(database::sql_prices(ports.catalog, currency, region, sql).await?);
        }
        Database::Firestore { location } => {
            items.extend(database::firestore_prices(ports.catalog, currency, location).await?);
        }
    }
    let cpu = run_sku(&run, PriceKind::RunCpuActive, region)?;
    let account_price = Amount::from_money(&cpu.unit_price);
    let eur_price = if currency == "EUR" {
        account_price
    } else {
        let eur = ports.catalog.skus(CLOUD_RUN_SERVICE_ID, "EUR").await?;
        eur.iter()
            .find(|sku| sku.sku_id == cpu.sku_id)
            .map(|sku| Amount::from_money(&sku.unit_price))
            .ok_or_else(|| {
                refused(format!(
                    "the Catalog API lists SKU {} in {currency} but not in EUR: zcd cannot \
                     convert the smallest reserve (1 EUR)",
                    cpu.sku_id
                ))
            })?
    };
    let reserve_min =
        ceiling::reserve_min(eur_price, account_price, currency).ok_or_else(|| {
            refused(format!(
                "cannot convert 1 EUR into {currency} from the Catalog prices of SKU {}",
                cpu.sku_id
            ))
        })?;
    let prices = GraduatePrices::new(
        currency,
        Timestamp::from_system_time(now),
        reserve_min,
        items,
    );
    prices
        .validate()
        .map_err(|err| refused(format!("the Catalog prices cannot be used: {err}")))?;
    Ok(prices)
}

/// The same prices, whenever they were read.
fn same_prices(a: &GraduatePrices, b: &GraduatePrices) -> bool {
    a.currency == b.currency && a.reserve_min == b.reserve_min && a.items == b.items
}

/// The longest month: the window a paused guard leaves open is at most this many days.
const WINDOW_DAYS: u64 = 31;
/// [`WINDOW_DAYS`] as a share of the 730-hour month of the formulas, in %, rounded up.
const WINDOW_PERCENT: u8 = 102;

/// What the plan measured of the old project's traffic of the last 30 days.
struct Variable {
    /// V_run, monthly.
    run: Amount,
    /// V_other, monthly.
    other: Amount,
    /// Hosting egress over the daily free amount for [`WINDOW_DAYS`] days at the same rate: what
    /// keeps being billed while the spend cap pauses a guard that runs inside the paid project.
    window: Amount,
}

/// V_run and V_other from the old project's traffic of the last 30 days: every service and site
/// of it, more than the app's alone, which only makes the plan stricter.
async fn variable_spend(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    prices: &GraduatePrices,
    database: &Database,
) -> Result<Variable, GraduateError> {
    let price = |kind| {
        prices
            .price_of(kind)
            .map(|item| item.price)
            .ok_or_else(|| refused(format!("the prices object has no price for {kind:?}")))
    };
    let meter = |meter| ports.monitoring.run_usage(from, meter, USAGE_WINDOW);
    let vcpu = meter(RunMeter::VcpuSeconds).await?;
    let gib = meter(RunMeter::GibSeconds).await?;
    let requests = meter(RunMeter::Requests).await?;
    let hosting = ports
        .monitoring
        .hosting_sent_bytes(from, USAGE_WINDOW)
        .await?;
    let window = USAGE_WINDOW.as_secs();
    let free = HOSTING_FREE_BYTES_PER_DAY * (window / 86_400);
    let window = i64::try_from(window).unwrap_or(i64::MAX);
    let overflow = || refused("the traffic of the last 30 days is too large to price");
    let usage = |quantity, per, kind| -> Result<Usage, GraduateError> {
        Ok(Usage {
            quantity,
            per,
            price: price(kind)?,
        })
    };
    let run = monthly_at_list(
        &[
            usage(vcpu, 1, PriceKind::RunCpuActive)?,
            usage(gib, 1, PriceKind::RunMemoryActive)?,
            usage(requests, 1, PriceKind::RunRequests)?,
        ],
        window,
    )
    .ok_or_else(overflow)?;
    let mut outside = vec![usage(
        hosting.saturating_sub(free),
        GIB,
        PriceKind::HostingEgress,
    )?];
    // Firestore operations of the old project (all its databases: stricter than the app's).
    if matches!(database, Database::Firestore { .. }) {
        for (meter, kind) in [
            (FirestoreMeter::Reads, PriceKind::FirestoreReads),
            (FirestoreMeter::Writes, PriceKind::FirestoreWrites),
            (FirestoreMeter::Deletes, PriceKind::FirestoreDeletes),
        ] {
            let count = ports
                .monitoring
                .firestore_ops(from, meter, USAGE_WINDOW)
                .await?;
            outside.push(usage(count, 1, kind)?);
        }
    }
    let other = monthly_at_list(&outside, window).ok_or_else(overflow)?;
    // 31 days are 102 % of the 730-hour month, rounded up (2 678 400 s / 2 628 000 s). Firestore
    // operations are part of it: a paused guard does not stop them either.
    let paused = other.percent(WINDOW_PERCENT).ok_or_else(overflow)?;
    Ok(Variable {
        run,
        other,
        window: paused,
    })
}

/// The plan of the ceiling, or the refusal with the smallest ceiling that passes. With
/// `window`, the reserve R grows by it: a guard inside the paid project pauses with the spend
/// cap, and what it no longer stops until the 1st has to fit under the ceiling.
fn plan_ceiling(
    graduate: &Graduate,
    database: &Database,
    prices: &GraduatePrices,
    variable: &Variable,
    window: Option<Amount>,
) -> Result<CeilingPlan, GraduateError> {
    let fixed: Vec<FixedCost> = match database {
        Database::None => Vec::new(),
        Database::CloudSql(sql) => database::sql_fixed(sql, prices)?,
        Database::Firestore { .. } => database::firestore_fixed(prices)?,
    };
    let run_prices = RunPrices::from_prices(prices).ok_or_else(|| {
        refused("the Cloud Run prices of the Catalog API are not per vCPU-second and GiB-second")
    })?;
    let memory_mib = graduate
        .memory_mib()
        .ok_or_else(|| refused(format!("graduate.memory `{}` is invalid", graduate.memory)))?;
    let mut inputs = CeilingInputs {
        currency: prices.currency.clone(),
        ceiling: graduate.ceiling,
        on_ceiling: graduate.on_ceiling,
        cloud_run_cap: graduate.cloud_run_cap,
        fixed,
        min_instances: graduate.min_instances,
        max_instances: graduate.max_instances,
        cpu: u32::from(graduate.cpu),
        memory_mib,
        run_prices,
        variable_run: variable.run,
        variable_other: variable.other,
        reserve_min: Some(prices.reserve_min),
    };
    if let Some(window) = window {
        // R = max(R_min, 1.5 · V_other): a smallest reserve of the base R plus the window gives
        // exactly that sum.
        let base = match ceiling::plan_ceiling(&inputs) {
            Ok(plan) => plan.r,
            Err(CeilingError::Refused(refusal)) => refusal.plan.r,
            Err(CeilingError::Invalid(message)) => return Err(refused(message)),
        };
        inputs.reserve_min = Some(
            base.checked_add(window)
                .ok_or_else(|| refused("the reserve is too large to plan"))?,
        );
    }
    ceiling::plan_ceiling(&inputs).map_err(|err| match err {
        CeilingError::Invalid(message) => refused(message),
        CeilingError::Refused(refusal) => refused(refusal.to_string()),
    })
}

/// How much of the account's monthly Cloud Run free tier the idle minimum instances use, in %.
fn free_tier_share(graduate: &Graduate) -> u64 {
    let seconds = u64::try_from(ceiling::MONTH_SECONDS).unwrap_or(0);
    let instances = u64::from(graduate.min_instances);
    let cpu = instances * u64::from(graduate.cpu) * seconds * 100 / FREE_VCPU_SECONDS;
    let memory = instances * u64::from(graduate.memory_mib().unwrap_or(0)) * seconds * 100
        / 1024
        / FREE_GIB_SECONDS;
    cpu.max(memory)
}

/// The single budget of the account with display name `name`.
fn named_budget<'b>(budgets: &'b [Budget], name: &str) -> Result<Option<&'b Budget>, String> {
    let found: Vec<&Budget> = budgets.iter().filter(|b| b.display_name == name).collect();
    match found.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only)),
        many => Err(format!(
            "several budgets are named `{name}`: {}; delete the extra ones",
            many.iter()
                .map(|b| b.name.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// The ID Google gives budget messages (`budgetId`): the last segment of the budget's name.
fn budget_id(budget: &Budget) -> String {
    budget
        .name
        .0
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn money(amount: Amount, currency: &str) -> Result<Money, String> {
    let (units, nanos) = amount
        .to_units_nanos()
        .ok_or_else(|| format!("{amount} {currency} has more than 9 decimal digits"))?;
    Ok(Money {
        currency_code: currency.to_owned(),
        units,
        nanos,
    })
}

/// The state's ceiling settings as the plan wants them.
fn wanted_graduate(app: &str, settings: &CeilingSettings, budget_id: &str) -> GraduateState {
    GraduateState {
        app: app.to_owned(),
        ceiling: settings.ceiling,
        currency: settings.currency.clone(),
        fixed_monthly: settings.fixed_monthly,
        on_ceiling: settings.on_ceiling,
        budget_id: budget_id.to_owned(),
        prices_sha256: settings.prices_sha256.clone(),
        ceiling_alert: None,
    }
}

/// The state already holds these settings (an alert record is kept).
fn state_matches(state: &KsState, app: &str, settings: &CeilingSettings, budget: &str) -> bool {
    let Some(graduate) = &state.graduate else {
        return false;
    };
    let mut wanted = wanted_graduate(app, settings, budget);
    wanted.ceiling_alert = graduate.ceiling_alert.clone();
    graduate == &wanted && state.hard_stop.mode == settings.on_ceiling.hard_stop()
}

/// The labels the mirrors step leaves on the paid project for this state.
fn mirror_labels(state: &KsState) -> Option<Labels> {
    let mirrors = Mirrors::from_state(state.graduate.as_ref()?)?;
    let mut labels = mirrors.to_labels();
    labels.insert(
        LABEL_KS_LEVEL.to_owned(),
        state.trip_level.label().to_owned(),
    );
    Some(labels)
}

/// The paid project carries the mirrors of `state` (the level mirror only has to exist: the
/// guard owns it).
fn mirrored(state: &KsState, labels: &Labels) -> bool {
    mirror_labels(state).is_some_and(|wanted| {
        wanted.iter().all(|(key, value)| {
            labels.get(key) == Some(value) || (key == LABEL_KS_LEVEL && labels.contains_key(key))
        })
    })
}

/// What the drift check of the plan compares: the paid project's zcd labels, its billing link,
/// its guard and spend-cap budgets, the generations of its state and prices objects, and the
/// guard's topic, service image and subscription in the old project.
#[derive(Debug, Serialize)]
struct CreateObserved {
    labels: Option<BTreeMap<String, String>>,
    billing: Option<String>,
    budgets: Vec<(String, String, Option<String>, Option<String>)>,
    state: Option<i64>,
    prices: Option<i64>,
    guard: (bool, Option<Option<String>>, bool),
}

/// The guard's topic, service (its image) and subscription in the old project.
async fn observe_guard(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<(bool, Option<Option<String>>, bool), PortError> {
    let topic = ports.pubsub.get_topic(&guard_topic(from, app)).await?;
    let service = ports
        .run
        .get_service(&crate::ks_guard::guard_service(from, app))
        .await?;
    let subscription = ports
        .pubsub
        .get_subscription(&guard_subscription(from, app))
        .await?;
    Ok((
        topic.is_some(),
        service.map(|service| service.image),
        subscription.is_some(),
    ))
}

async fn observe(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
    account: Option<&str>,
) -> Result<CreateObserved, PortError> {
    let guard = observe_guard(ports, from, app).await?;
    let project = match ports.projects.get_project(to).await {
        // Google answers 403 for a project that does not exist (yet).
        Err(PortError::PermissionDenied { .. }) => None,
        other => other?,
    };
    let Some(project) = project else {
        return Ok(CreateObserved {
            labels: None,
            billing: None,
            budgets: Vec::new(),
            state: None,
            prices: None,
            guard,
        });
    };
    let info = ports.billing.billing_info(to).await?;
    let billing = info.account.filter(|_| info.enabled).map(|a| a.0);
    let names = [budget_display_name(to), spend_cap_display_name(to)];
    let mut budgets = Vec::new();
    if let Some(account) = billing.as_deref().or(account) {
        for budget in ports
            .budgets
            .list_budgets(&BillingAccountId(account.to_owned()))
            .await?
        {
            if names.contains(&budget.display_name) {
                budgets.push((
                    budget.name.0.clone(),
                    budget.display_name.clone(),
                    budget
                        .amount
                        .as_ref()
                        .map(|m| Amount::from_money(m).to_string()),
                    budget.pubsub_topic.clone(),
                ));
            }
        }
    }
    budgets.sort();
    let generation = |found: Option<StoredObject>| found.map(|o| o.generation.0);
    Ok(CreateObserved {
        labels: Some(
            project
                .labels
                .into_iter()
                .filter(|(key, _)| key.starts_with("zcd-"))
                .collect(),
        ),
        billing,
        budgets,
        state: generation(ports.objects.read(&state_object(project.number)).await?),
        prices: generation(ports.objects.read(&prices_object(project.number)).await?),
        guard,
    })
}

async fn snapshot(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
    account: Option<&str>,
) -> Result<StateSnapshot, StateError> {
    let observed = observe(ports, from, to, app, account)
        .await
        .map_err(StateError::Port)?;
    StateSnapshot::of(&observed)
}

/// The checks of the old project and the billing account, before anything else is read.
struct Checked {
    from: ProjectId,
    old: Project,
    account: BillingAccountId,
    currency: String,
    warnings: Vec<String>,
}

/// The guard runs in the old project: a hard stop there would unlink its billing at its budget
/// and stop the guard of the paid project with everything else. Checked when the stage is
/// planned and again when it is applied.
async fn refuse_old_hard_stop(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    number: ProjectNumber,
) -> Result<(), GraduateError> {
    if let Some(stored) = ports.objects.read(&state_object(number)).await?
        && let Ok(state) = KsState::parse(&stored.bytes)
        && state.hard_stop.mode == HardStopMode::On
    {
        return Err(refused(format!(
            "the hard stop of {from} is on: at its budget its kill switch would unlink billing \
             and stop the guard of the paid project with everything else; the guard needs a \
             project whose hard stop is off"
        )));
    }
    Ok(())
}

async fn check(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
    graduate: &Graduate,
) -> Result<Checked, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.as_str();
    if graduate.on_ceiling == OnCeiling::Unlink && request.accept_hard_stop.as_deref() != Some(app)
    {
        return Err(refused(format!(
            "on_ceiling = \"unlink\" unlinks billing of the paid project at the ceiling, which \
             stops everything in it: pass --accept-hard-stop={app} to accept that"
        )));
    }
    let from = from_project(manifest)?;
    let mut warnings: Vec<String> = manifest
        .warnings()
        .iter()
        .map(|warning| format!("zcd.toml: {warning}"))
        .collect();
    ports.quota.route(&QuotaRoutes {
        per_project: BTreeMap::from([(from.clone(), Some(from.clone()))]),
        default: Some(from.clone()),
    });
    let Some(old) = ports.projects.get_project(&from).await? else {
        return Err(refused(format!(
            "project {from} of zcd.toml does not exist or is not visible to you"
        )));
    };
    if old.state != ProjectState::Active {
        return Err(refused(format!("project {from} is pending deletion")));
    }
    let mirror = MirrorSource::of(&old.labels, ports.run, ports.projects);
    let verdict = check_human(ports.objects, mirror, &from, old.number).await;
    if verdict != Verdict::Clear {
        return Err(GraduateError::Guard(verdict));
    }
    refuse_old_hard_stop(ports, &from, old.number).await?;
    let old_info = ports.billing.billing_info(&from).await?;
    let Some(old_account) = old_info.account.filter(|_| old_info.enabled) else {
        return Err(refused(format!(
            "project {from} has no billing linked: its kill switch cannot guard the paid project"
        )));
    };
    // Once the paid project exists and pays, a repeated plan keeps its account: the billing
    // flag is needed only for the first create.
    let linked_choice;
    let choice = match request.billing.as_ref() {
        Some(choice) => choice,
        None => {
            let (to, paid) =
                resolve_paid_project(ports, &from, app, &request.new_project_suffix).await?;
            let info = match paid {
                Some(_) => Some(ports.billing.billing_info(&to).await?),
                None => None,
            };
            let Some(paid_account) = info.and_then(|info| info.account.filter(|_| info.enabled))
            else {
                return Err(refused(
                    "the create stage needs a billing account: pass --billing-account <ID> \
                     (another account than your zero-cost projects', recommended) or \
                     --share-billing-account",
                ));
            };
            linked_choice = if paid_account == old_account {
                BillingChoice::Shared
            } else {
                BillingChoice::Own(paid_account)
            };
            &linked_choice
        }
    };
    let account_id = match choice {
        BillingChoice::Own(id) if id == &old_account => {
            return Err(refused(format!(
                "billing account {} is the account of {from}: pass --share-billing-account to \
                 share it and its free tier knowingly, or name another account",
                redact::billing_account(&id.0)
            )));
        }
        BillingChoice::Own(id) => id.clone(),
        BillingChoice::Shared => old_account,
    };
    let masked = redact::billing_account(&account_id.0);
    let accounts = ports.billing.list_billing_accounts().await?;
    let Some(account) = accounts.iter().find(|a| a.id == account_id) else {
        return Err(refused(format!(
            "billing account {masked} is not visible to you"
        )));
    };
    if !account.open {
        return Err(refused(format!("billing account {masked} is closed")));
    }
    let currency = account.currency_code.clone();
    let issues = graduate.currency_issues(&currency);
    if !issues.is_empty() {
        return Err(refused(format!(
            "zcd.toml does not fit billing account {masked} in {currency}: {}",
            issues
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    let granted = ports
        .billing
        .test_account_permissions(&account_id, &ACCOUNT_PERMISSIONS)
        .await?;
    let missing: Vec<&str> = ACCOUNT_PERMISSIONS
        .iter()
        .copied()
        .filter(|permission| !granted.contains(*permission))
        .collect();
    if !missing.is_empty() {
        return Err(refused(format!(
            "you lack {} on billing account {masked}: ask its administrator for the Billing \
             Account Administrator role",
            missing.join(", ")
        )));
    }
    if choice == &BillingChoice::Shared {
        warnings.push(format!(
            "This app will share billing account {masked} and its free tier with your 0 € \
             projects. Its minimum instances alone use about {}% of the monthly Cloud Run free \
             tier, so your other projects may start paying and their kill switch may close them. \
             Use a separate billing account (--billing-account) unless you accept this.",
            free_tier_share(graduate)
        ));
    }
    let linked = ports.billing.count_linked_projects(&account_id).await?;
    if linked >= LINKED_PROJECTS_WARNING {
        warnings.push(format!(
            "billing account {masked} has {linked} linked projects. Google does not tell its link \
             quota; a full one makes the link step fail and leaves the new project without \
             billing. An increase is a form: {QUOTA_INCREASE_URL}"
        ));
    }
    Ok(Checked {
        from,
        old,
        account: account_id,
        currency,
        warnings,
    })
}

/// The paid project's `zcd init` changes, split into the project step (its labels), the billing
/// link (with the bootstrap APIs) and the rest. The guard budget is this stage's own step.
fn split_init(
    changes: Vec<InitChange>,
    placement: GuardPlacement,
) -> (bool, Labels, Vec<InitChange>, Vec<InitChange>) {
    let mut create = false;
    let mut labels = Labels::new();
    let mut link: Vec<InitChange> = Vec::new();
    let mut rest = Vec::new();
    let host_keys = [LABEL_HOST, LABEL_REGION, LABEL_APP];
    for change in changes {
        let linked = link
            .iter()
            .any(|c| matches!(c, InitChange::LinkBilling { .. }));
        match change {
            InitChange::CreateProject { labels: set } => {
                create = true;
                labels.extend(set);
            }
            InitChange::MergeProjectLabels { set }
                if set.keys().any(|key| host_keys.contains(&key.as_str())) =>
            {
                labels.extend(set);
            }
            change @ (InitChange::EnableApis { .. } | InitChange::LinkBilling { .. })
                if rest.is_empty() && !linked =>
            {
                link.push(change);
            }
            InitChange::CreateBudget | InitChange::UpdateBudget { .. } => {}
            change if !placement.keeps(&change) => {}
            change => rest.push(change),
        }
    }
    if !link
        .iter()
        .any(|c| matches!(c, InitChange::LinkBilling { .. }))
    {
        rest.splice(0..0, std::mem::take(&mut link));
    }
    (create, labels, link, rest)
}

/// Plans the stage, or says it has nothing left to do.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.as_str();
    let Some(graduate) = manifest.graduate.as_ref() else {
        return Err(refused(format!(
            "zcd.toml of {app} has no [graduate] table: add one with at least `ceiling` (the most \
             the paid project may cost per month)"
        )));
    };
    let Checked {
        from,
        old,
        account,
        currency,
        warnings,
    } = check(ports, request, graduate).await?;
    let now = ports.clock.now();

    // The paid project, if an earlier run made it.
    let (to, paid) = resolve_paid_project(ports, &from, app, &request.new_project_suffix).await?;
    let mut paid_linked = false;
    let mut paid_state = None;
    let mut closed = None;
    // The pointer in the old project: the create stage recorded this move.
    let pointer_at = super::progress::pointer_location(old.number, app);
    let pointer = match ports.objects.read(&pointer_at).await? {
        Some(stored) => Some(
            serde_json::from_slice::<super::progress::Pointer>(&stored.bytes)
                .map_err(|err| super::progress::corrupt(&pointer_at, &err.to_string()))?,
        )
        .filter(|pointer| {
            pointer.to_project == to && pointer.stage != super::progress::PointerStage::Back
        }),
        None => None,
    };
    if let Some(found) = &paid {
        // Once the move is recorded, a trip of the paid project does not stop a new ceiling:
        // revive refuses until it is raised.
        (paid_state, closed) = paid_guard_inner(ports, found, pointer.is_some()).await?;
        let info = ports.billing.billing_info(&to).await?;
        paid_linked = info.enabled && info.account.as_ref() == Some(&account);
    }
    let quota = MoveQuota::new(ports.quota, &from, &to, paid_linked);
    // The guard runs in the old project unless Google refused that before.
    let placement = if paid.as_ref().is_some_and(|p| guard_in_project(&p.labels)) {
        GuardPlacement::PaidProject
    } else {
        GuardPlacement::OldProject
    };

    // Prices, traffic and the ceiling.
    let region = manifest
        .region
        .clone()
        .or_else(|| old.labels.get(LABEL_REGION).cloned())
        .unwrap_or_else(|| DEFAULT_REGION.to_owned());
    let database = Database::of(ports, manifest, &from).await?;
    let fetched = fetch_prices(ports, &currency, &region, &database, now).await?;
    let variable = variable_spend(ports, &from, &fetched, &database).await?;
    let window = (placement == GuardPlacement::PaidProject).then_some(variable.window);
    let ceiling = plan_ceiling(graduate, &database, &fetched, &variable, window)?;
    let mut cost_lines = vec![ceiling.summary()];
    let mut warnings = warnings;
    if let Some(window) = window {
        cost_lines.push(format!(
            "the reserve includes {} for the days Google's spend cap would pause the guard with \
             the app: Hosting egress over the free amount at the rate of the last 30 days, for {} \
             days",
            format_money(window, &currency),
            WINDOW_DAYS
        ));
        warnings.push(format!(
            "Google refused a budget of {to} that notifies a topic in {from}, so the guard runs \
             inside {to}. When Google's spend cap pauses Cloud Run there, it pauses the guard as \
             well: until the 1st nothing stops Hosting egress, which the reserve covers at the \
             current traffic"
        ));
    }
    if graduate.min_instances > 0 {
        cost_lines.push(format!(
            "minimum instances ({} × {} vCPU, {}): about {} per month while idle, inside the cap",
            graduate.min_instances,
            graduate.cpu,
            graduate.memory,
            format_money(ceiling.m, &currency)
        ));
    }

    // The zcd init steps of the paid project and the old project's dist.
    let init_request = InitRequest {
        project: Some(to.clone()),
        billing_account: Some(account.clone()),
        region: Some(region.clone()),
        isolated: Some(app.to_owned()),
        new_project_suffix: request.new_project_suffix.clone(),
        ..InitRequest::default()
    };
    let prepared = prepare_init(
        init_ports(ports, &quota),
        &init_request,
        ports.killswitch_sources,
        ports.dist,
        now,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    let old_host = old.labels.get(LABEL_HOST).map(String::as_str);
    let old_request = InitRequest {
        project: Some(from.clone()),
        isolated: (old_host == Some(HOST_ISOLATED))
            .then(|| old.labels.get(LABEL_APP).cloned())
            .flatten(),
        new_project_suffix: request.new_project_suffix.clone(),
        ..InitRequest::default()
    };
    let old_prepared = prepare_init(
        init_ports(ports, &quota),
        &old_request,
        ports.killswitch_sources,
        ports.dist,
        now,
    )
    .await
    .map_err(|err| refused(format!("the old project {from}: {err}")))?;
    quota.apply();

    let mut steps = Vec::new();
    let mut spec = prepared.spec;
    let (create, mut project_labels, link, rest) =
        split_init(std::mem::take(&mut spec.changes), placement);
    if paid
        .as_ref()
        .is_none_or(|p| p.labels.get(LABEL_GRADUATE).map(String::as_str) != Some(app))
    {
        project_labels.insert(LABEL_GRADUATE.to_owned(), app.to_owned());
    }
    if create || !project_labels.is_empty() {
        steps.push(Step::Project {
            account: account.0.clone(),
            create,
            labels: project_labels,
        });
    }
    if !link.is_empty() {
        steps.push(Step::LinkBilling {
            init: Box::new(InitSpec {
                changes: link,
                ..spec.clone()
            }),
        });
    }
    if !rest.is_empty() {
        steps.push(Step::Init {
            init: Box::new(InitSpec {
                changes: rest,
                ..spec.clone()
            }),
            placement,
        });
    }
    let mut old_spec = old_prepared.spec;
    old_spec
        .changes
        .retain(|change| matches!(change, InitChange::UploadDist));
    if !old_spec.changes.is_empty() {
        steps.push(Step::OldDist {
            init: Box::new(old_spec),
        });
    }

    // Prices, the guard budget, the state and its mirrors.
    let number = paid.as_ref().map(|p| p.number);
    let stored_prices = match number {
        Some(number) => ports
            .objects
            .read(&prices_object(number))
            .await?
            .and_then(|stored| GraduatePrices::parse(&stored.bytes).ok()),
        None => None,
    };
    let prices = match stored_prices {
        Some(stored) if same_prices(&stored, &fetched) => stored,
        _ => {
            steps.push(Step::Prices {
                prices: fetched.clone(),
            });
            fetched
        }
    };
    let prices_sha256 = prices
        .prices_sha256()
        .map_err(|err| refused(err.to_string()))?;
    let image_tag = ports.killswitch_sources.tag();
    let guard_plan = match placement {
        GuardPlacement::OldProject => {
            Some(guard::plan_guard(ports, &from, &to, paid.as_ref(), app, &image_tag).await?)
        }
        GuardPlacement::PaidProject => None,
    };
    if guard_plan.as_ref().is_some_and(|plan| plan.topic_missing) {
        steps.push(Step::GuardTopic {
            from: from.clone(),
            app: app.to_owned(),
        });
    }
    let budgets = if paid.is_some() {
        ports.budgets.list_budgets(&account).await?
    } else {
        Vec::new()
    };
    let topic = placement.topic(&from, &to, app);
    let budget_init = InitSpec {
        paid_budget: Some(PaidBudget::State {
            amount: graduate.ceiling,
            currency: currency.clone(),
            topic: Some(topic.resource()),
        }),
        changes: Vec::new(),
        ..spec
    };
    let guard_budget = named_budget(&budgets, &budget_display_name(&to)).map_err(refused)?;
    let budget_planned = match guard_budget {
        None => {
            steps.push(Step::Budget {
                init: Box::new(budget_init),
                update: None,
                differences: Vec::new(),
            });
            true
        }
        Some(existing) => {
            let differences = budget_differences(existing, &budget_spec(&budget_init, number));
            let planned = !differences.is_empty();
            if planned {
                steps.push(Step::Budget {
                    init: Box::new(budget_init),
                    update: Some(existing.name.0.clone()),
                    differences,
                });
            }
            planned
        }
    };
    if let Some(plan) = guard_plan
        && !plan.changes.is_empty()
    {
        steps.push(Step::Guard {
            from: from.clone(),
            to: to.clone(),
            app: app.to_owned(),
            changes: plan.changes,
            image_tag,
        });
    }
    let settings = CeilingSettings {
        ceiling: graduate.ceiling,
        currency: currency.clone(),
        fixed_monthly: ceiling.f,
        on_ceiling: graduate.on_ceiling,
        prices_sha256,
    };
    let recorded = match (&paid_state, guard_budget) {
        (Some(state), Some(budget))
            if !budget_planned && state_matches(state, app, &settings, &budget_id(budget)) =>
        {
            Some(state)
        }
        _ => None,
    };
    match recorded {
        None => {
            steps.push(Step::State {
                account: account.0.clone(),
                settings,
            });
            steps.push(Step::Mirrors);
        }
        Some(state) => {
            let labels = paid.as_ref().map(|p| p.labels.clone()).unwrap_or_default();
            if !mirrored(state, &labels) {
                steps.push(Step::Mirrors);
            }
        }
    }
    if paid
        .as_ref()
        .is_none_or(|p| p.labels.get(LABEL_G2).map(String::as_str) != Some(G2_PASSED))
    {
        steps.push(Step::Gate {
            account: account.0.clone(),
            placement,
        });
    }

    // The spend cap.
    let cap_budget = named_budget(&budgets, &spend_cap_display_name(&to)).map_err(refused)?;
    match (ceiling.c, cap_budget) {
        (None, Some(existing)) => steps.push(Step::RemoveSpendCap {
            account: account.0.clone(),
            budget: existing.name.0.clone(),
        }),
        (None, None) => {}
        (Some(cap), existing) => {
            let wanted = money(cap, &currency).map_err(refused)?;
            if existing.is_none_or(|b| b.amount.as_ref() != Some(&wanted)) {
                steps.push(Step::SpendCap {
                    account: account.0.clone(),
                    amount: cap,
                    currency: currency.clone(),
                    replace: existing.map(|b| b.name.0.clone()),
                });
            }
        }
    }

    // The app's resources: account, database, images, secrets, services, routes, domain. Not
    // in a closed project (nothing may open there), nor once the move is done: the app lives in
    // the paid project then and `zcd deploy` keeps its resources.
    let finished =
        pointer.is_some_and(|pointer| pointer.stage == super::progress::PointerStage::Done);
    let app_plan = if closed.is_some() || finished {
        app::AppPlan {
            steps: Vec::new(),
            warnings: Vec::new(),
        }
    } else {
        app::plan_app(
            ports,
            &app::AppContext {
                from: &from,
                to: &to,
                paid: paid.as_ref(),
                manifest,
                graduate,
                region: &region,
                placement,
                database: &database,
                idle_monthly: ceiling.m,
                database_monthly: ceiling.f,
                currency: &currency,
            },
        )
        .await?
    };
    steps.extend(app_plan.steps);
    warnings.extend(app_plan.warnings);

    if let Some(level) = closed {
        let cap_enforced = match cap_budget {
            Some(budget) => ports
                .budgets
                .spend_cap(&budget.name)
                .await?
                .is_some_and(|cap| cap.output == SpendCapOutput::Enforced),
            None => false,
        };
        let before = steps.len();
        steps.retain(|step| ceiling_only(step, cap_enforced));
        let left = before - steps.len();
        if left > 0 {
            warnings.push(format!(
                "the kill switch of {to} closed it at level {}: this plan only writes the \
                 ceiling ({left} other step(s) wait). Run `zcd revive --project {to}` after it, \
                 then `zcd graduate --stage create` again for the rest{}",
                level.label(),
                if cap_enforced {
                    "; Google enforces the spend cap, which `zcd revive --lift-spend-cap` lifts"
                } else {
                    ""
                }
            ));
        }
        if steps.is_empty() {
            return Ok(StageOutcome::Nothing {
                stage: Stage::Create,
                reason: format!(
                    "project {to} has the ceiling of zcd.toml ({}) and its kill switch closed it \
                     at level {}: run `zcd revive --project {to}` to open it",
                    ceiling.summary(),
                    level.label()
                ),
            });
        }
    }

    if steps.is_empty() {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Create,
            reason: format!(
                "project {to} has its ceiling ({}), budget, tested kill switch, spend cap and \
                 the app's resources, and the closed service answers",
                ceiling.summary()
            ),
        });
    }
    let snapshot = snapshot(ports, &from, &to, app, Some(&account.0))
        .await
        .map_err(|err| refused(err.to_string()))?;
    Ok(StageOutcome::Planned(StagePlan {
        spec: GraduateSpec {
            app: app.to_owned(),
            direction: Direction::Up,
            stage: Stage::Create,
            from_project: from,
            to_project: to,
            steps: StageSteps::Create(steps),
            cost_lines,
            warnings,
        },
        snapshot,
    }))
}

// ---------------------------------------------------------------------------------------------
// Applying
// ---------------------------------------------------------------------------------------------

/// The drift check of a create plan.
struct CreateState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for CreateState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Graduate(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "graduate",
                found: body.kind(),
            });
        };
        let StageSteps::Create(steps) = &spec.steps else {
            return Err(StateError::Encode("not a create stage plan".to_owned()));
        };
        let account = steps.iter().find_map(Step::account);
        snapshot(
            self.ports,
            &spec.from_project,
            &spec.to_project,
            &spec.app,
            account,
        )
        .await
    }
}

/// An edited plan cannot do more than a plan of the stage: init steps only as `zcd init` plans
/// them for the paid project (and only the dist upload in the old one), labels only zcd's.
fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    let app_accounts = [
        crate::reconcile::app_account::app_runtime_account_id(&spec.app),
        crate::reconcile::init::SA_RUN.to_owned(),
    ];
    for step in steps {
        match step {
            Step::Project { labels, .. } => {
                let ok = labels.iter().all(|(key, value)| match key.as_str() {
                    LABEL_GRADUATE | LABEL_APP => value == &spec.app,
                    LABEL_HOST => value == HOST_ISOLATED,
                    LABEL_REGION => !value.is_empty(),
                    _ => false,
                });
                if !ok {
                    return Err(reject(format!(
                        "its project step sets labels {}",
                        labels_text(labels)
                    )));
                }
            }
            Step::LinkBilling { init } | Step::Init { init, .. } | Step::Budget { init, .. } => {
                if init.isolated_app.as_deref() != Some(spec.app.as_str()) {
                    return Err(reject("its init steps are not the app's".to_owned()));
                }
                let placement = match step {
                    Step::Init { placement, .. } => *placement,
                    _ => GuardPlacement::OldProject,
                };
                if init.changes.iter().any(|change| !placement.keeps(change)) {
                    return Err(reject(
                        "its init steps set up a kill switch inside the paid project".to_owned(),
                    ));
                }
                if let Step::Budget { init, .. } = step {
                    let topic = match &init.paid_budget {
                        Some(PaidBudget::State { topic, .. }) => topic.clone(),
                        _ => None,
                    };
                    let allowed = [GuardPlacement::OldProject, GuardPlacement::PaidProject]
                        .map(|p| p.topic(&spec.from_project, &spec.to_project, &spec.app));
                    if !allowed.iter().any(|t| Some(t.resource()) == topic) {
                        return Err(reject(format!(
                            "its budget notifies {topic:?}, not the guard"
                        )));
                    }
                }
                check_plan(init, &spec.to_project).map_err(|err| reject(err.to_string()))?;
            }
            Step::GuardTopic { from, app } => {
                if from != &spec.from_project || app != &spec.app {
                    return Err(reject("its guard topic is not the app's".to_owned()));
                }
            }
            Step::Guard {
                from,
                to,
                app,
                changes,
                image_tag,
            } => {
                if from != &spec.from_project || to != &spec.to_project || app != &spec.app {
                    return Err(reject("its guard is not the app's".to_owned()));
                }
                guard::check_guard(changes, image_tag).map_err(reject)?;
            }
            Step::OldDist { init } => {
                if init
                    .changes
                    .iter()
                    .any(|change| !matches!(change, InitChange::UploadDist))
                {
                    return Err(reject(
                        "its old-project step does more than upload zcd".to_owned(),
                    ));
                }
                check_plan(init, &spec.from_project).map_err(|err| reject(err.to_string()))?;
            }
            Step::RuntimeAccount { app, actors, .. } => {
                let allowed = [
                    guard_account(&spec.from_project, &spec.app).member().0,
                    crate::reconcile::app_account::killswitch_member(&spec.to_project).0,
                ];
                if app != &spec.app || actors.iter().any(|actor| !allowed.contains(actor)) {
                    return Err(reject(
                        "its runtime-account step lets others act as the app".to_owned(),
                    ));
                }
            }
            Step::SqlRoles { account, .. } | Step::Firestore { account, .. }
                if !app_accounts.contains(account) =>
            {
                return Err(reject(format!(
                    "its database step gives account {account} access"
                )));
            }
            Step::CopyImage { source, target, .. } => {
                let into = target.split_once('/').map(|(_, path)| path);
                let ok = into.is_some_and(|path| {
                    path == format!("{}/{APP_REPOSITORY}/{}", spec.to_project, spec.app)
                        || path
                            == format!(
                                "{}/{PREVIEW_REPOSITORY}/{}",
                                spec.to_project,
                                crate::preview::preview_service_name(&spec.app)
                            )
                }) && source
                    .split_once('/')
                    .is_some_and(|(_, path)| path.starts_with(&format!("{}/", spec.from_project)));
                if !ok {
                    return Err(reject(format!(
                        "its image copy goes from {source} to {target}"
                    )));
                }
            }
            Step::CopySecrets { copies, .. } => {
                if let Some(copy) = copies.iter().find(|copy| {
                    !app_accounts.contains(&copy.reader) && copy.reader != SA_RUN_PREVIEW
                }) {
                    return Err(reject(format!(
                        "its secret copy lets {} read {}",
                        copy.reader, copy.secret
                    )));
                }
            }
            Step::Service { manifest, .. } | Step::Preview { manifest, .. }
                if manifest.name != spec.app || manifest.graduate.is_none() =>
            {
                return Err(reject("its service is not the app's".to_owned()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Applies a plan of the stage and returns one line per step done.
pub(super) async fn apply(
    ports: GraduatePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    plan: &Plan,
    target: Option<&ProjectId>,
    now: SystemTime,
    steps: &[Step],
) -> Result<Vec<String>, GraduateError> {
    let PlanBody::Graduate(spec) = &plan.body else {
        return Err(refused(format!("plan {id} is not a graduate plan")));
    };
    check_steps(spec, steps)?;
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &CreateState { ports },
        now,
    )
    .await?;
    let from = &spec.from_project;
    let to = &spec.to_project;
    let old = ports
        .projects
        .get_project(from)
        .await?
        .ok_or_else(|| refused(format!("project {from} is gone")))?;
    // The hard stop of the old project may have been turned on since the plan.
    refuse_old_hard_stop(ports, from, old.number).await?;
    // The live state moves from here on: the next step is a fresh plan.
    store.remove(id).map_err(ApplyError::Store)?;
    let linked = match ports.projects.get_project(to).await {
        Ok(Some(_)) => {
            let info = ports.billing.billing_info(to).await?;
            info.enabled && info.account.is_some()
        }
        _ => false,
    };
    let quota = MoveQuota::new(ports.quota, from, to, linked);
    let account = steps.iter().find_map(Step::account);
    let old_info = ports.billing.billing_info(from).await?;
    let billing = if old_info.account.as_ref().map(|a| a.0.as_str()) == account {
        BillingMode::Shared
    } else {
        BillingMode::Own
    };
    let mut observed = Progress::start(
        &spec.app,
        Direction::Up,
        from.clone(),
        to.clone(),
        billing,
        Timestamp::from_system_time(now),
    );
    let mut lines = Vec::new();
    // The project comes first: the progress object lives in its state bucket.
    let mut created_now = false;
    if let Some(step @ Step::Project { create, labels, .. }) = steps
        .iter()
        .find(|step| matches!(step, Step::Project { .. }))
    {
        project_step(ports, to, *create, labels).await?;
        created_now = *create;
        if *create {
            // A new project has no billing yet.
            quota.bootstrap();
        }
        lines.push(format!("done: {}", step.describe()));
        observed.mark_done(step.id());
    }
    let rest: Vec<Step> = steps
        .iter()
        .filter(|step| !matches!(step, Step::Project { .. }))
        .cloned()
        .collect();
    let number = ports
        .projects
        .get_project(to)
        .await?
        .ok_or_else(|| refused(format!("project {to} is missing")))?
        .number;
    let trip = OldProjectKillSwitch {
        objects: ports.objects,
        run: ports.run,
        project: from,
        number: old.number,
    };
    let mut runner = super::engine::StepRunner::open(
        ports.objects,
        progress_location(number),
        &trip,
        ports.clock,
        observed,
    )
    .await?;
    let planned: Vec<StepId> = rest.iter().map(Step::id).collect();
    runner.forget(&planned);
    if !rest.iter().any(EngineStep::creates_state_bucket) {
        runner.recordable();
    }
    let mut executor = Executor {
        ports,
        store,
        spec,
        quota: &quota,
        number,
        created_now,
    };
    let result = runner.run_stage(Stage::Create, &rest, &mut executor).await;
    lines.extend(runner.lines().iter().map(|line| format!("done: {line}")));
    result.map_err(engine_error)?;
    Ok(lines)
}

fn engine_error(err: EngineError<Error>) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Step { step, error } => refused(format!(
            "step {step} failed: {error}; the steps before it are done, run `zcd graduate \
             --resume` to plan the rest"
        )),
        other => refused(other.to_string()),
    }
}

/// Creates the paid project with its labels, or merges the labels it lacks.
async fn project_step(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    create: bool,
    labels: &Labels,
) -> Result<(), GraduateError> {
    if !create {
        return merge_labels(ports, to, labels, &[])
            .await
            .map_err(|err| refused(err.to_string()));
    }
    let made = ports
        .projects
        .create_project(&NewProject {
            id: to.clone(),
            display_name: to.to_string(),
            labels: labels.clone(),
            parent: None,
        })
        .await;
    match made {
        Ok(_) => Ok(()),
        Err(PortError::QuotaExceeded { message }) => Err(refused(format!(
            "Google refused to create project {to}: the project quota is used up ({message}); \
             ask for more at {PROJECT_QUOTA_URL}"
        ))),
        Err(err) => Err(err.into()),
    }
}

/// Read-modify-write of a project's labels with its etag: sets `set`, removes `remove`.
pub(super) async fn merge_labels(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    set: &Labels,
    remove: &[&str],
) -> Result<(), Error> {
    for _ in 0..WRITE_ATTEMPTS {
        let found =
            ports
                .projects
                .get_project(project)
                .await?
                .ok_or_else(|| PortError::NotFound {
                    resource: format!("projects/{project}"),
                })?;
        let mut labels = found.labels.clone();
        labels.extend(set.clone());
        for key in remove {
            labels.remove(*key);
        }
        if labels == found.labels {
            return Ok(());
        }
        match ports
            .projects
            .set_labels(project, &labels, found.etag.as_deref())
            .await
        {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(Error::Conflict(format!(
        "the labels of project {project} kept changing; run the command again"
    )))
}

pub(super) fn gone_is_fine(result: Result<(), PortError>) -> Result<(), PortError> {
    match result {
        Ok(()) | Err(PortError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

struct Executor<'a, 'p> {
    ports: GraduatePorts<'a>,
    store: &'a dyn PlanStore,
    spec: &'p GraduateSpec,
    quota: &'p MoveQuota<'a>,
    number: ProjectNumber,
    created_now: bool,
}

#[async_trait]
impl StepExecutor<Step> for Executor<'_, '_> {
    type Error = Error;

    async fn run(&mut self, step: &Step, _progress: &Progress) -> Result<StepDone, Error> {
        match step {
            Step::Project { .. } => {}
            Step::LinkBilling { init } | Step::Init { init, .. } => {
                // The project exists by now (the project step made it before the runner).
                let init = InitSpec {
                    project_number: Some(self.number.0),
                    ..(**init).clone()
                };
                execute_changes(
                    init_ports(self.ports, self.quota),
                    &init,
                    self.ports.killswitch_sources,
                    self.ports.dist,
                    self.created_now,
                )
                .await?;
                // As in `zcd init`: the billing link sends no quota project until an API of the
                // project is enabled; after the other init steps the paid project pays.
                if matches!(step, Step::Init { .. }) {
                    self.quota.use_project(&self.spec.to_project);
                }
            }
            Step::OldDist { init } => {
                execute_changes(
                    init_ports(self.ports, self.quota),
                    init,
                    self.ports.killswitch_sources,
                    self.ports.dist,
                    false,
                )
                .await?;
                self.quota.apply();
            }
            Step::Prices { prices } => self.write_prices(prices).await?,
            Step::GuardTopic { from, app } => guard::create_topic(self.ports, from, app).await?,
            Step::Guard {
                from,
                to,
                app,
                changes,
                image_tag,
            } => {
                let target = guard::GuardTarget {
                    from,
                    to,
                    number: self.number,
                    app,
                    tag: image_tag,
                    sources: self.ports.killswitch_sources,
                };
                guard::execute_guard(self.ports, &target, changes).await?;
            }
            Step::Budget { init, update, .. } => {
                let wanted = budget_spec(init, Some(self.number));
                match update {
                    None => {
                        let account = BillingAccountId(init.billing_account.clone());
                        let made = self.ports.budgets.create_budget(&account, &wanted).await;
                        if let Err(err) = made {
                            return Err(self.budget_refused(&wanted, err).await);
                        }
                    }
                    Some(name) => {
                        self.ports
                            .budgets
                            .update_budget(&BudgetName(name.clone()), &wanted)
                            .await?;
                    }
                }
            }
            Step::State { account, settings } => self.write_state(account, settings).await?,
            Step::Mirrors => self.mirrors().await?,
            Step::Gate { account, placement } => self.gate(account, *placement).await?,
            Step::SpendCap {
                account,
                amount,
                currency,
                replace,
            } => {
                let spec = SpendCapBudgetSpec {
                    display_name: spend_cap_display_name(&self.spec.to_project),
                    amount: money(*amount, currency).map_err(Error::Conflict)?,
                    project: self.number,
                    service: CLOUD_RUN_SERVICE_ID.to_owned(),
                };
                // The new cap first, then the old one goes: the project is never without one.
                self.ports
                    .budgets
                    .create_spend_cap_budget(&BillingAccountId(account.clone()), &spec)
                    .await?;
                if let Some(old) = replace {
                    gone_is_fine(
                        self.ports
                            .budgets
                            .delete_budget(&BudgetName(old.clone()))
                            .await,
                    )?;
                }
            }
            Step::RemoveSpendCap { budget, .. } => {
                gone_is_fine(
                    self.ports
                        .budgets
                        .delete_budget(&BudgetName(budget.clone()))
                        .await,
                )?;
            }
            step => return self.app_step(step).await,
        }
        Ok(StepDone::line(step.describe()))
    }
}

impl Executor<'_, '_> {
    /// The steps of the app's resources ([`app`]).
    async fn app_step(&self, step: &Step) -> Result<StepDone, Error> {
        let spec = self.spec;
        let target = app::AppTarget {
            from: &spec.from_project,
            to: &spec.to_project,
            app: &spec.app,
            store: self.store,
        };
        let ports = self.ports;
        let refused = |err: GraduateError| Error::Conflict(err.to_string());
        let mut notes: Vec<String> = Vec::new();
        match step {
            Step::RuntimeAccount { create, actors, .. } => {
                app::run_runtime_account(ports, &target, *create, actors).await?;
            }
            Step::SqlInstance { plan, .. } => app::run_sql_instance(ports, &target, plan).await?,
            Step::SqlRoles {
                region,
                image,
                account,
                ..
            } => app::run_sql_roles(ports, &target, region, image, account).await?,
            Step::Firestore {
                location, account, ..
            } => app::run_firestore(ports, &target, location, account).await?,
            Step::CopyImage {
                source,
                target: into,
                ..
            } => {
                notes = app::run_copy_image(ports, source, into)
                    .await
                    .map_err(refused)?;
            }
            Step::FilterImage { tag, .. } => {
                notes = app::run_filter_image(ports, &target, tag)
                    .await
                    .map_err(refused)?;
            }
            Step::CopySecrets { copies, .. } => {
                app::run_copy_secrets(ports, &target, copies).await?;
            }
            Step::Service {
                region, manifest, ..
            } => app::run_service(ports, &target, manifest, region)
                .await
                .map_err(refused)?,
            Step::Preview {
                region, manifest, ..
            } => app::run_preview(ports, &target, manifest, region)
                .await
                .map_err(refused)?,
            Step::Route {
                preview,
                region,
                path,
                ..
            } => {
                notes = app::run_route(ports, &target, path, region, *preview)
                    .await
                    .map_err(refused)?;
            }
            Step::Domain { domain, .. } => {
                notes = app::run_domain(ports, &target, domain)
                    .await
                    .map_err(refused)?;
            }
            Step::Pointer { .. } => app::run_pointer(ports, &target).await?,
            Step::Check { path, region, .. } => {
                let line = app::run_check(ports, &target, region, path, "graduate")
                    .await
                    .map_err(refused)?;
                notes.push(line);
            }
            other => {
                return Err(Error::Conflict(format!(
                    "step {} is not one of the app's",
                    other.id()
                )));
            }
        }
        let mut line = step.describe();
        for note in notes {
            line.push_str("; ");
            line.push_str(&note);
        }
        Ok(StepDone::line(line))
    }

    /// A refused guard budget: when Google refuses its topic in the old project, the paid
    /// project is labelled for a guard of its own and the step fails with that; any other error
    /// is returned as it is.
    async fn budget_refused(&self, wanted: &crate::ports::BudgetSpec, err: PortError) -> Error {
        let spec = self.spec;
        let old_topic = GuardPlacement::OldProject
            .topic(&spec.from_project, &spec.to_project, &spec.app)
            .resource();
        let message = match &err {
            PortError::InvalidArgument { message }
            | PortError::PermissionDenied { message }
            | PortError::FailedPrecondition { message }
                if message.to_ascii_lowercase().contains("topic") =>
            {
                message.clone()
            }
            _ => return err.into(),
        };
        if wanted.pubsub_topic.as_deref() != Some(old_topic.as_str()) {
            return err.into();
        }
        let label: Labels = [(LABEL_GUARD.to_owned(), GUARD_IN_PROJECT.to_owned())].into();
        if let Err(label_err) = merge_labels(self.ports, &spec.to_project, &label, &[]).await {
            return label_err;
        }
        Error::GuardFallback {
            budget: wanted.display_name.clone(),
            topic: guard_topic(&spec.from_project, &spec.app).topic,
            from: spec.from_project.clone(),
            to: spec.to_project.clone(),
            message,
        }
    }

    async fn write_prices(&self, prices: &GraduatePrices) -> Result<(), Error> {
        let at = prices_object(self.number);
        let bytes = prices
            .to_canonical_bytes()
            .map_err(|err| Error::Conflict(err.to_string()))?;
        let precondition = match self.ports.objects.read(&at).await? {
            Some(stored) => WritePrecondition::GenerationMatch(stored.generation),
            None => WritePrecondition::DoesNotExist,
        };
        self.ports.objects.write(&at, &bytes, precondition).await?;
        Ok(())
    }

    /// The guard budget's ID, as its messages carry it.
    async fn budget_id(&self, account: &str) -> Result<String, Error> {
        let budgets = self
            .ports
            .budgets
            .list_budgets(&BillingAccountId(account.to_owned()))
            .await?;
        let name = budget_display_name(&self.spec.to_project);
        match named_budget(&budgets, &name).map_err(Error::Conflict)? {
            Some(budget) => Ok(budget_id(budget)),
            None => Err(Error::Conflict(format!(
                "budget `{name}` is missing; run `zcd graduate --stage create` again"
            ))),
        }
    }

    async fn state(&self) -> Result<(KsState, StoredObject), Error> {
        let at = state_object(self.number);
        let Some(stored) = self.ports.objects.read(&at).await? else {
            return Err(Error::Conflict(format!(
                "gs://{}/{} is missing: the init steps write it; run `zcd graduate --stage \
                 create` again",
                at.bucket, at.object
            )));
        };
        let state = KsState::parse(&stored.bytes)
            .map_err(|err| Error::Conflict(format!("the kill-switch state: {err}")))?;
        Ok((state, stored))
    }

    async fn write_state(&self, account: &str, settings: &CeilingSettings) -> Result<(), Error> {
        let budget = self.budget_id(account).await?;
        let at = state_object(self.number);
        for _ in 0..WRITE_ATTEMPTS {
            let (mut state, stored) = self.state().await?;
            let mut graduate = wanted_graduate(&self.spec.app, settings, &budget);
            graduate.ceiling_alert = state
                .graduate
                .as_ref()
                .and_then(|g| g.ceiling_alert.clone());
            let mode = settings.on_ceiling.hard_stop();
            if state.hard_stop.mode != mode {
                state.hard_stop = HardStop {
                    mode,
                    consented_by: None,
                    consented_at: (mode == HardStopMode::On)
                        .then(|| Timestamp::from_system_time(self.ports.clock.now())),
                    project_id: self.spec.to_project.to_string(),
                };
            }
            state.set_graduate(Some(graduate));
            let bytes = state
                .to_canonical_bytes()
                .map_err(|err| Error::Conflict(err.to_string()))?;
            match self
                .ports
                .objects
                .write(
                    &at,
                    &bytes,
                    WritePrecondition::GenerationMatch(stored.generation),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(Error::Conflict(
            "the kill-switch state kept changing; run the command again".to_owned(),
        ))
    }

    async fn mirrors(&self) -> Result<(), Error> {
        let (state, _) = self.state().await?;
        let mut labels = mirror_labels(&state).ok_or_else(|| {
            Error::Conflict(
                "the ceiling settings of the kill-switch state cannot be mirrored".to_owned(),
            )
        })?;
        // Once the level mirror exists the guard owns it.
        let found = self
            .ports
            .projects
            .get_project(&self.spec.to_project)
            .await?;
        if found.is_some_and(|p| p.labels.contains_key(LABEL_KS_LEVEL)) {
            labels.remove(LABEL_KS_LEVEL);
        }
        merge_labels(self.ports, &self.spec.to_project, &labels, &[]).await
    }

    async fn gate(&self, account: &str, placement: GuardPlacement) -> Result<(), Error> {
        let to = &self.spec.to_project;
        let test: Labels = [(LABEL_PURPOSE.to_owned(), PURPOSE_TEST.to_owned())].into();
        merge_labels(self.ports, to, &test, &[]).await?;
        let budget_id = self.budget_id(account).await?;
        let (state, _) = self.state().await?;
        let graduate = state
            .graduate
            .as_ref()
            .ok_or_else(|| Error::Conflict("the kill-switch state has no ceiling".to_owned()))?;
        let message = test_message(
            &budget_display_name(to),
            graduate.ceiling,
            &graduate.currency,
            &interval_start(self.ports.clock.now()),
            account,
            &budget_id,
        )?;
        let topic = placement.topic(&self.spec.from_project, to, &self.spec.app);
        self.ports.pubsub.publish(&topic, &message).await?;
        let mut tripped = false;
        for attempt in 1..=GATE_ATTEMPTS {
            // The project's labels (a guard in the old project) and its kill-switch service (a
            // guard inside it).
            let mirror = read_mirror(self.ports.run, self.ports.projects, to).await?;
            if mirror
                .as_ref()
                .and_then(|labels| labels.get(LABEL_KS_LEVEL))
                .is_some_and(|level| level == TripLevel::L50.label())
            {
                tripped = true;
                break;
            }
            self.ports
                .pause
                .pause(
                    GATE_PAUSE,
                    &format!(
                        "waiting for the guard to mirror level 50 on {to} ({attempt}/{GATE_ATTEMPTS})"
                    ),
                )
                .await;
        }
        if !tripped {
            return Err(Error::GateTimeout {
                project: to.clone(),
                minutes: GATE_PAUSE.as_secs() * u64::from(GATE_ATTEMPTS) / 60,
            });
        }
        let request = ReviveRequest {
            project: to.clone(),
            billing_account: None,
            raise_budget: None,
            resume: false,
            restore_earlier: false,
            lift_spend_cap: false,
        };
        let revive = revive_ports(self.ports, self.quota);
        let now = self.ports.clock.now();
        let planned = plan_revive(revive, &request, self.store, now)
            .await
            .map_err(|err| Error::Revive(err.to_string()))?;
        let RevivePlan::Planned { stored, .. } = planned else {
            return Err(Error::Revive(format!(
                "the level mirror of {to} says 50, but its kill-switch state has nothing to revive"
            )));
        };
        apply_revive(revive, self.store, &stored.id, Some(to), now)
            .await
            .map_err(|err| Error::Revive(err.to_string()))?;
        let passed: Labels = [(LABEL_G2.to_owned(), G2_PASSED.to_owned())].into();
        merge_labels(self.ports, to, &passed, &[LABEL_PURPOSE]).await
    }
}

/// A test budget message at 50 % of `ceiling` as the guard budget would send it, marked as a
/// test (`zcd_test=1`) and with the budget's real ID: the guard of a paid project takes only the
/// messages of its own budget.
fn test_message(
    display_name: &str,
    ceiling: Amount,
    currency: &str,
    interval: &Timestamp,
    account: &str,
    budget_id: &str,
) -> Result<PubSubMessage, Error> {
    let cost = ceiling
        .percent(50)
        .ok_or_else(|| Error::Conflict("the ceiling is too large".to_owned()))?;
    let quote = |text: &str| serde_json::Value::String(text.to_owned()).to_string();
    let data = format!(
        "{{\"budgetDisplayName\":{},\"alertThresholdExceeded\":0.5,\"costAmount\":{cost},\
         \"costIntervalStart\":{},\"budgetAmount\":{ceiling},\"budgetAmountType\":\
         \"SPECIFIED_AMOUNT\",\"currencyCode\":{}}}",
        quote(display_name),
        quote(interval.as_str()),
        quote(currency)
    );
    Ok(PubSubMessage {
        data: data.into_bytes(),
        attributes: [
            ("billingAccountId".to_owned(), account.to_owned()),
            ("budgetId".to_owned(), budget_id.to_owned()),
            ("schemaVersion".to_owned(), "1.0".to_owned()),
            ("zcd_test".to_owned(), "1".to_owned()),
        ]
        .into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(id: &str) -> ProjectId {
        ProjectId::parse(id).expect("project")
    }

    #[test]
    fn the_guard_topic_follows_its_placement() {
        let (from, to) = (project("zcd-home-4f2a1c"), project("zcd-shop-9b8c7d"));
        assert_eq!(
            GuardPlacement::OldProject
                .topic(&from, &to, "shop")
                .resource(),
            "projects/zcd-home-4f2a1c/topics/zcd-ks-budget-shop"
        );
        assert_eq!(
            GuardPlacement::PaidProject
                .topic(&from, &to, "shop")
                .resource(),
            "projects/zcd-shop-9b8c7d/topics/zcd-ks-budget"
        );
        assert!(!GuardPlacement::OldProject.keeps(&InitChange::CreateTopic));
        assert!(GuardPlacement::PaidProject.keeps(&InitChange::CreateTopic));
        assert!(GuardPlacement::OldProject.keeps(&InitChange::CreateState));
    }

    #[test]
    fn the_test_message_is_half_the_ceiling_with_the_real_budget_id() {
        let interval = Timestamp::parse("2026-12-01T08:00:00Z").expect("ts");
        let message = test_message(
            "zcd budget zcd-shop-9b8c7d",
            "25".parse().expect("amount"),
            "EUR",
            &interval,
            "000000-000000-000000",
            "b-1",
        )
        .expect("message");
        let data: serde_json::Value = serde_json::from_slice(&message.data).expect("json");
        assert_eq!(data["costAmount"], serde_json::json!(12.5));
        assert_eq!(data["budgetAmount"], serde_json::json!(25));
        assert_eq!(data["currencyCode"], "EUR");
        assert_eq!(data["costIntervalStart"], "2026-12-01T08:00:00Z");
        assert_eq!(message.attributes["budgetId"], "b-1");
        assert_eq!(message.attributes["zcd_test"], "1");
    }

    #[test]
    fn move_quota_sends_none_to_the_paid_project_until_it_can_pay() {
        struct Recorder(std::sync::Mutex<Vec<QuotaRoutes>>);
        impl QuotaRouting for Recorder {
            fn route(&self, routes: &QuotaRoutes) {
                self.0.lock().expect("lock").push(routes.clone());
            }
        }
        let recorder = Recorder(std::sync::Mutex::new(Vec::new()));
        let (from, to) = (project("zcd-home-4f2a1c"), project("zcd-shop-9b8c7d"));
        let quota = MoveQuota::new(&recorder, &from, &to, false);
        let last = || {
            recorder
                .0
                .lock()
                .expect("lock")
                .last()
                .cloned()
                .expect("routed")
        };
        assert_eq!(last().for_target(Some(&to)), None);
        assert_eq!(last().for_target(Some(&from)), Some(&from));
        assert_eq!(last().for_target(None), Some(&from));
        quota.use_project(&from);
        assert_eq!(last().for_target(Some(&to)), None, "another project");
        quota.use_project(&to);
        assert_eq!(last().for_target(Some(&to)), Some(&to));
        quota.bootstrap();
        assert_eq!(last().for_target(Some(&to)), None);
    }

    #[test]
    fn init_changes_split_into_project_link_and_rest_without_an_own_kill_switch() {
        let labels: Labels = [("zcd-host".to_owned(), "isolated".to_owned())].into();
        let changes = vec![
            InitChange::CreateProject {
                labels: labels.clone(),
            },
            InitChange::EnableApis {
                services: vec!["cloudbilling.googleapis.com".into()],
            },
            InitChange::LinkBilling {
                account: "000000-000000-000000".into(),
                unknown: false,
            },
            InitChange::EnableApis {
                services: vec!["run.googleapis.com".into()],
            },
            InitChange::CreateState,
            InitChange::CreateTopic,
            InitChange::CreatePushSubscription,
            InitChange::CreateBudget,
        ];
        let (create, set, link, rest) = split_init(changes, GuardPlacement::OldProject);
        assert!(create);
        assert_eq!(set, labels);
        assert_eq!(link.len(), 2);
        assert!(matches!(link[1], InitChange::LinkBilling { .. }));
        assert_eq!(
            rest,
            vec![
                InitChange::EnableApis {
                    services: vec!["run.googleapis.com".into()],
                },
                InitChange::CreateState,
            ]
        );
        // Billing linked already: the bootstrap APIs go with the rest.
        let (create, _, link, rest) = split_init(
            vec![
                InitChange::EnableApis {
                    services: vec!["cloudbilling.googleapis.com".into()],
                },
                InitChange::CreateState,
            ],
            GuardPlacement::OldProject,
        );
        assert!(!create);
        assert!(link.is_empty());
        assert_eq!(rest.len(), 2);
    }

    #[test]
    fn steps_round_trip_and_never_show_the_account() {
        let step = Step::Gate {
            account: "01AB23-45CD67-89EF01".into(),
            placement: GuardPlacement::OldProject,
        };
        let json = serde_json::to_string(&step).expect("encodes");
        let back: Step = serde_json::from_str(&json).expect("decodes");
        assert_eq!(back, step);
        assert_eq!(step.id().as_str(), "create-gate");
        let cap = Step::SpendCap {
            account: "01AB23-45CD67-89EF01".into(),
            amount: "12.5".parse().expect("amount"),
            currency: "EUR".into(),
            replace: None,
        };
        for step in [step, cap] {
            assert!(!step.describe().contains("01AB23"), "{}", step.describe());
        }
    }
}
