//! `zcd graduate` and `zcd downgrade`: move one app from its zero-cost project to a paid project of
//! its own (`zcd-<app>-<hex>`, with its own budget and Cloud Run spend cap under a monthly
//! ceiling), and back.
//!
//! Both run in five [`Stage`]s, each with its own plan and apply: `create` (project, billing,
//! budget, database, copies of images and secrets, a closed service), `ci` (the app's CI moves),
//! `data` (maintenance mode on, data copied and checked), `switch` (traffic and the domain move,
//! maintenance mode off) and `cleanup` (the old resources go). Finished steps are recorded in
//! `graduate/progress.json` in the state bucket of the paid project ([`progress`]); `--resume`
//! plans again from the first unfinished step, and `--abort` takes the move back as long as no
//! user can have written to the new database yet.
//!
//! This module holds what the stages share: the request, the ports, the plan body
//! ([`GraduateSpec`]), the errors and the dispatch to the stage modules ([`create`], [`ci`],
//! [`data`], [`switch`], [`cleanup`], [`abort`], [`downgrade`]). Labels zcd puts on projects and
//! services for this live in [`labels`].

use std::fmt;
use std::str::FromStr;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::changes::RepoFiles;
use crate::domain::DnsBackups;
use crate::killswitch_image::KillswitchSources;
use crate::ks_guard::{EXIT_GRADUATED, EXIT_MAINTENANCE, Verdict};
use crate::manifest::Manifest;
use crate::plan::{
    ApplyError, Plan, PlanBody, PlanError, PlanId, PlanStore, StateSnapshot, StoredPlan, load_plan,
    store_plan,
};
use crate::ports::{
    AlertingApi, AppImageBuilder, ArApi, AssetApi, BillingAccountId, BillingApi, BucketsApi,
    BudgetsApi, CatalogApi, CloudSqlApi, ComputeApi, DnsApi, FirebaseApi, FirestoreApi,
    FirestoreDataApi, GitHubApi, HostingApi, HttpProbe, IamApi, IdTokenSource, ImageBuilder,
    ImageCopyFallback, ImageRegistry, LocalSmoke, LoggingApi, MonitoringApi, NeonApi,
    OciRegistryApi, PortError, ProjectId, ProjectsApi, PubSubApi, QuotaRouting, RemoteBranchFile,
    RunApi, RunJobsApi, SchedulerApi, SecretsApi, ServiceUsageApi, StateStore, WorkloadIdentityApi,
};
use crate::preview::PasswordSource;
use crate::reconcile::deploy::EmbeddedAudit;
use crate::reconcile::init::DistBinary;
use crate::reconcile::{Clock, Pause};

pub mod abort;
pub mod ceiling;
pub mod ci;
pub mod cleanup;
pub mod create;
pub mod data;
pub mod downgrade;
pub mod engine;
pub mod filter;
pub mod firestore_groups;
pub mod firestore_probe;
pub mod image_copy;
pub mod labels;
pub mod maintenance_model;
pub mod mirrors;
pub mod pg_sql;
pub mod prices;
pub mod progress;
pub mod sql_teardown;
pub mod switch;

/// Which way the app moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// `zcd graduate`: into the paid project.
    Up,
    /// `zcd downgrade`: back into the zero-cost project.
    Down,
}

impl Direction {
    /// The command: `graduate` or `downgrade` (also the plan kind).
    pub fn command(self) -> &'static str {
        match self {
            Self::Up => "graduate",
            Self::Down => "downgrade",
        }
    }
}

/// A stage of the move, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Create,
    Ci,
    Data,
    Switch,
    Cleanup,
}

impl Stage {
    /// Every stage, in order.
    pub const ALL: [Self; 5] = [
        Self::Create,
        Self::Ci,
        Self::Data,
        Self::Switch,
        Self::Cleanup,
    ];

    /// The name of `--stage`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Ci => "ci",
            Self::Data => "data",
            Self::Switch => "switch",
            Self::Cleanup => "cleanup",
        }
    }

    /// The stage after this one, `None` after `cleanup`.
    pub fn next(self) -> Option<Self> {
        match self {
            Self::Create => Some(Self::Ci),
            Self::Ci => Some(Self::Data),
            Self::Data => Some(Self::Switch),
            Self::Switch => Some(Self::Cleanup),
            Self::Cleanup => None,
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The text is not a stage name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a stage: expected create, ci, data, switch or cleanup")]
pub struct UnknownStage(pub String);

impl FromStr for Stage {
    type Err = UnknownStage;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|stage| stage.as_str() == text)
            .ok_or_else(|| UnknownStage(text.to_owned()))
    }
}

/// Whose billing account pays for the paid project, as recorded in the progress object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BillingMode {
    /// A billing account other than the zero-cost project's (`--billing-account`).
    Own,
    /// The zero-cost project's own account and its free tier (`--share-billing-account`).
    Shared,
}

/// The billing flag of `zcd graduate`. `Debug` masks the account ID.
#[derive(Clone, PartialEq, Eq)]
pub enum BillingChoice {
    /// `--billing-account <ID>`.
    Own(BillingAccountId),
    /// `--share-billing-account`.
    Shared,
}

impl fmt::Debug for BillingChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Own(id) => write!(f, "Own({})", crate::redact::billing_account(&id.0)),
            Self::Shared => f.write_str("Shared"),
        }
    }
}

impl BillingChoice {
    /// What the progress object records (never the account ID).
    pub fn mode(&self) -> BillingMode {
        match self {
            Self::Own(_) => BillingMode::Own,
            Self::Shared => BillingMode::Shared,
        }
    }
}

/// The database of `zcd downgrade --database`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DowngradeDatabase {
    Neon,
    Firestore,
}

impl DowngradeDatabase {
    /// Every value, in the order of the help text.
    pub const ALL: [Self; 2] = [Self::Neon, Self::Firestore];

    /// The flag value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Neon => "neon",
            Self::Firestore => "firestore",
        }
    }
}

/// The text is not a database of `zcd downgrade`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a database to downgrade to: expected neon or firestore")]
pub struct UnknownDatabase(pub String);

impl FromStr for DowngradeDatabase {
    type Err = UnknownDatabase;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|database| database.as_str() == text)
            .ok_or_else(|| UnknownDatabase(text.to_owned()))
    }
}

/// What the user asked for (the flags of `zcd graduate` and `zcd downgrade`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraduateRequest {
    /// The app's zcd.toml (its `name` is the app). The `[graduate]` table holds the ceiling and
    /// the paid settings.
    pub manifest: Manifest,
    /// `--billing-account` or `--share-billing-account` (graduate only; the `create` stage needs
    /// one of them).
    pub billing: Option<BillingChoice>,
    /// `--stage`; `None`: the next unfinished stage.
    pub stage: Option<Stage>,
    /// `--resume`: the same as a plain plan (every plan of a stage starts from its first
    /// unfinished step); kept as the flag zcd's messages name after an interruption.
    pub resume: bool,
    /// `--abort`: take the move back.
    pub abort: bool,
    /// `--delete-data=<app>`: also delete data the move leaves behind (repeats the app name).
    pub delete_data: Option<String>,
    /// `--confirm=<app>`: the consent of the `cleanup` stage (repeats the app name).
    pub confirm: Option<String>,
    /// `--accept-downtime=<app>`: allow the fallback domain move with downtime.
    pub accept_downtime: Option<String>,
    /// `--no-maintenance=<app>`: skip maintenance mode (writes during the copy may be lost).
    pub no_maintenance: Option<String>,
    /// `--no-maintenance-filter`: keep the database read-only but serve no maintenance page.
    pub no_maintenance_filter: bool,
    /// `--accept-hard-stop=<app>`: consent to unlink billing of the paid project at the ceiling
    /// (repeats the app name: the project ID is drawn only when the plan is made).
    pub accept_hard_stop: Option<String>,
    /// `zcd downgrade --database`.
    pub database: Option<DowngradeDatabase>,
    /// 6 lowercase hex digits for the new project's ID (the CLI draws them at random).
    pub new_project_suffix: String,
}

/// Everything the stages talk to. The paid project and the zero-cost project are reached through
/// the same adapters: every call names its project.
#[derive(Clone, Copy)]
pub struct GraduatePorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub billing: &'a dyn BillingApi,
    pub budgets: &'a dyn BudgetsApi,
    pub service_usage: &'a dyn ServiceUsageApi,
    pub firebase: &'a dyn FirebaseApi,
    pub logging: &'a dyn LoggingApi,
    pub iam: &'a dyn IamApi,
    pub buckets: &'a dyn BucketsApi,
    /// The state object, the progress object, the pointer and the prices object (CAS).
    pub objects: &'a dyn StateStore,
    pub ar: &'a dyn ArApi,
    /// The kill-switch image.
    pub builder: &'a dyn ImageBuilder,
    /// The preview overlay image.
    pub app_builder: &'a dyn AppImageBuilder,
    pub run: &'a dyn RunApi,
    pub pubsub: &'a dyn PubSubApi,
    pub alerting: &'a dyn AlertingApi,
    pub hosting: &'a dyn HostingApi,
    /// VMs: the revive after the kill-switch test of the new project, an `api-postgres-micro`
    /// database, and the cleanup that reuses `zcd down`.
    pub compute: &'a dyn ComputeApi,
    pub secrets: &'a dyn SecretsApi,
    /// Passwords of new database users (Cloud SQL `postgres` and the app's role).
    pub passwords: &'a dyn PasswordSource,
    /// Digests of public images the data jobs run (`postgres`), pinned in the plan.
    pub registry: &'a dyn ImageRegistry,
    pub wif: &'a dyn WorkloadIdentityApi,
    pub scheduler: &'a dyn SchedulerApi,
    pub github: &'a dyn GitHubApi,
    pub firestore: &'a dyn FirestoreApi,
    pub monitoring: &'a dyn MonitoringApi,
    pub asset: &'a dyn AssetApi,
    /// The new address answers before traffic moves.
    pub probe: &'a dyn HttpProbe,
    /// ID tokens for the closed new service (its run.app URL before the switch stage).
    pub id_tokens: &'a dyn IdTokenSource,
    /// The local smoke test and the embedded audit of the first deploy of a Cloud SQL app's
    /// service, which reuses the deploy path.
    pub smoke: &'a dyn LocalSmoke,
    pub audit: &'a dyn EmbeddedAudit,
    /// Cloudflare, when a domain moves and a token is set.
    pub dns: Option<&'a dyn DnsApi>,
    /// DNS backups on this machine, taken before every record change.
    pub dns_backups: &'a dyn DnsBackups,
    /// Neon, when the app's database is there.
    pub neon: Option<&'a dyn NeonApi>,
    pub cloudsql: &'a dyn CloudSqlApi,
    pub run_jobs: &'a dyn RunJobsApi,
    pub oci: &'a dyn OciRegistryApi,
    pub image_copy: &'a dyn ImageCopyFallback,
    pub firestore_data: &'a dyn FirestoreDataApi,
    pub catalog: &'a dyn CatalogApi,
    /// The pushed workflow and zcd.toml on the deploy branch.
    pub remote: &'a dyn RemoteBranchFile,
    /// The app's repository (workflow and zcd.toml changes).
    pub repo: Option<&'a dyn RepoFiles>,
    /// The kill-switch sources and the local zcd binary that the paid project's `zcd init`
    /// steps upload.
    pub killswitch_sources: &'a KillswitchSources,
    pub dist: &'a DistBinary,
    pub pause: &'a dyn Pause,
    pub clock: &'a dyn Clock,
    /// The quota project of each call: the move works in two projects, and the paid one has no
    /// billing at first.
    pub quota: &'a dyn QuotaRouting,
}

/// The steps of one stage plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", content = "steps", rename_all = "kebab-case")]
pub enum StageSteps {
    Create(Vec<create::Step>),
    Ci(Vec<ci::Step>),
    Data(Vec<data::Step>),
    Switch(Vec<switch::Step>),
    Cleanup(Vec<cleanup::Step>),
    Abort(Vec<abort::Step>),
    /// Steps of `zcd downgrade` that `zcd graduate` has no counterpart for.
    Downgrade(Vec<downgrade::Step>),
}

impl StageSteps {
    /// One line per step, as the plan prints them.
    pub fn describe(&self) -> Vec<String> {
        match self {
            Self::Create(steps) => steps.iter().map(create::Step::describe).collect(),
            Self::Ci(steps) => steps.iter().map(ci::Step::describe).collect(),
            Self::Data(steps) => steps.iter().map(data::Step::describe).collect(),
            Self::Switch(steps) => steps.iter().map(switch::Step::describe).collect(),
            Self::Cleanup(steps) => steps.iter().map(cleanup::Step::describe).collect(),
            Self::Abort(steps) => steps.iter().map(abort::Step::describe).collect(),
            Self::Downgrade(steps) => steps.iter().map(downgrade::Step::describe).collect(),
        }
    }
}

/// Body of a `zcd graduate` or `zcd downgrade` plan (`PlanBody::Graduate`,
/// `PlanBody::Downgrade`). The plan's project is the paid project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraduateSpec {
    pub app: String,
    pub direction: Direction,
    /// The stage this plan runs (for `--abort`: the stage the move had reached).
    pub stage: Stage,
    /// The zero-cost project the app comes from (graduate) or goes back to (downgrade).
    pub from_project: ProjectId,
    /// The paid project.
    pub to_project: ProjectId,
    pub steps: StageSteps,
    /// What the planned resources cost per month, one line each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cost_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl GraduateSpec {
    /// The project the app moves out of: the zero-cost project for `zcd graduate`, the paid
    /// project for `zcd downgrade`.
    pub fn old_project(&self) -> &ProjectId {
        sides(self.direction, &self.from_project, &self.to_project).0
    }

    /// The project the app moves into.
    pub fn new_project(&self) -> &ProjectId {
        sides(self.direction, &self.from_project, &self.to_project).1
    }
}

/// `(old, new)`: where the app comes from and where it goes, for a move between the zero-cost
/// project `from` and the paid project `to` in `direction`.
pub fn sides<'p>(
    direction: Direction,
    from: &'p ProjectId,
    to: &'p ProjectId,
) -> (&'p ProjectId, &'p ProjectId) {
    match direction {
        Direction::Up => (from, to),
        Direction::Down => (to, from),
    }
}

/// Why `zcd graduate` or `zcd downgrade` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum GraduateError {
    /// The kill switch of either project is tripped (exit 20) or its state is not trustworthy
    /// (exit 21).
    #[error("{0}")]
    Guard(Verdict),
    /// The service carries `zcd-graduated-to`: the app lives in another project now (exit 22).
    #[error(
        "app {app} moved to project {to_project}: deploy it there (the service in {project} is \
         kept only until the move is cleaned up)"
    )]
    Graduated {
        app: String,
        project: ProjectId,
        to_project: String,
    },
    /// The service carries `zcd-maintenance=on` while its data moves (exit 23).
    #[error(
        "app {app} in project {project} is in maintenance mode while its data moves: a deploy \
         now would drop the maintenance filter; run it again after the move's switch stage"
    )]
    Maintenance { app: String, project: ProjectId },
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Create(#[from] create::Error),
    #[error(transparent)]
    Ci(#[from] ci::Error),
    #[error(transparent)]
    Data(#[from] data::Error),
    #[error(transparent)]
    Switch(#[from] switch::Error),
    #[error(transparent)]
    Cleanup(#[from] cleanup::Error),
    #[error(transparent)]
    Abort(#[from] abort::Error),
    #[error(transparent)]
    Downgrade(#[from] downgrade::Error),
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

impl GraduateError {
    /// Process exit code: 20/21 from the kill-switch guard, 22 for a moved app, 23 in
    /// maintenance mode, else 1.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Guard(verdict) => verdict.exit_code().unwrap_or(1),
            Self::Graduated { .. } => EXIT_GRADUATED,
            Self::Maintenance { .. } => EXIT_MAINTENANCE,
            _ => 1,
        }
    }
}

/// What a stage module planned: the plan body and the digest of what it observed.
#[derive(Debug, Clone)]
pub struct StagePlan {
    pub spec: GraduateSpec,
    pub snapshot: StateSnapshot,
}

/// What a stage module decided.
#[derive(Debug, Clone)]
pub enum StageOutcome {
    /// Every step of the stage is done: a repeated plan gives 0 changes.
    Nothing {
        stage: Stage,
        reason: String,
    },
    Planned(StagePlan),
}

/// Outcome of planning a stage.
#[derive(Debug, Clone)]
pub enum GraduatePlan {
    /// The stage has nothing left to do.
    Nothing { stage: Stage, reason: String },
    /// A stored plan for `zcd apply`.
    Planned {
        spec: Box<GraduateSpec>,
        stored: StoredPlan,
    },
}

/// Outcome of applying a stage plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraduateApplied {
    pub spec: GraduateSpec,
    /// One line per step done.
    pub lines: Vec<String>,
}

/// `zcd graduate`: reads, decides and stores the plan of one stage. Writes nothing to Google
/// Cloud.
pub async fn plan_graduate(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<GraduatePlan, GraduateError> {
    // After the ci stage zcd.toml names the paid project: every stage starts from the old one.
    let request = &ci::as_old_project(ports, request).await?;
    let planned = if request.abort {
        abort::plan(ports, Direction::Up, request).await?
    } else {
        match resolve_stage(ports, request, Direction::Up).await? {
            Stage::Create => create::plan(ports, request).await?,
            Stage::Ci => ci::plan(ports, Direction::Up, request).await?,
            Stage::Data => data::plan(ports, Direction::Up, request).await?,
            Stage::Switch => switch::plan(ports, Direction::Up, request).await?,
            Stage::Cleanup => cleanup::plan(ports, request).await?,
        }
    };
    store_stage(planned, store, now)
}

/// `zcd downgrade`: reads, decides and stores the plan of one stage. Writes nothing to Google
/// Cloud.
pub async fn plan_downgrade(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<GraduatePlan, GraduateError> {
    // Until its ci stage zcd.toml names the paid project: every stage starts from the zero-cost
    // project the app goes back to.
    let request = &downgrade::zero_cost_request(ports, request).await?;
    let planned = if request.abort {
        abort::plan(ports, Direction::Down, request).await?
    } else {
        let stage = resolve_stage(ports, request, Direction::Down).await?;
        downgrade::plan(ports, stage, request).await?
    };
    store_stage(planned, store, now)
}

/// `zcd apply <plan-id>` for a `zcd graduate` plan.
pub async fn apply_graduate(
    ports: GraduatePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<GraduateApplied, GraduateError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Graduate(spec) = &plan.body else {
        return Err(wrong_kind(id, "graduate", &plan));
    };
    let lines = match &spec.steps {
        StageSteps::Create(steps) => {
            create::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Ci(steps) => ci::apply(ports, store, id, &plan, target, now, steps).await?,
        StageSteps::Data(steps) => data::apply(ports, store, id, &plan, target, now, steps).await?,
        StageSteps::Switch(steps) => {
            switch::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Cleanup(steps) => {
            cleanup::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Abort(steps) => {
            abort::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Downgrade(_) => {
            return Err(GraduateError::Refused(format!(
                "plan {id} is a graduate plan with downgrade steps: it is corrupt; run the \
                 command again"
            )));
        }
    };
    if !matches!(spec.steps, StageSteps::Abort(_)) {
        record_finished_stage(ports, spec).await?;
    }
    Ok(GraduateApplied {
        spec: (**spec).clone(),
        lines,
    })
}

/// `zcd apply <plan-id>` for a `zcd downgrade` plan.
pub async fn apply_downgrade(
    ports: GraduatePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<GraduateApplied, GraduateError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Downgrade(spec) = &plan.body else {
        return Err(wrong_kind(id, "downgrade", &plan));
    };
    // The stages ci, data and switch are those of `zcd graduate` with the direction `down`.
    let lines = match &spec.steps {
        StageSteps::Abort(steps) => {
            abort::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Ci(steps) => ci::apply(ports, store, id, &plan, target, now, steps).await?,
        StageSteps::Data(steps) => data::apply(ports, store, id, &plan, target, now, steps).await?,
        StageSteps::Switch(steps) => {
            switch::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Downgrade(steps) => {
            downgrade::apply(ports, store, id, &plan, target, now, steps).await?
        }
        StageSteps::Create(_) | StageSteps::Cleanup(_) => {
            return Err(GraduateError::Refused(format!(
                "plan {id} is a downgrade plan with graduate steps: it is corrupt; run the \
                 command again"
            )));
        }
    };
    Ok(GraduateApplied {
        spec: (**spec).clone(),
        lines,
    })
}

/// Moves the pointer in the zero-cost project forward once the stage of `spec` is finished
/// ([`progress::write_pointer`]: it never goes back; `done` after cleanup).
async fn record_finished_stage(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
) -> Result<(), GraduateError> {
    let number = |project: &ProjectId| {
        let project = project.clone();
        async move {
            ports
                .projects
                .get_project(&project)
                .await?
                .map(|found| found.number)
                .ok_or_else(|| GraduateError::Refused(format!("project {project} is gone")))
        }
    };
    let at = progress::progress_location(number(&spec.to_project).await?);
    let Some(stored) = ports.objects.read(&at).await? else {
        return Ok(());
    };
    let recorded = progress::parse_progress(&at, &stored.bytes)?;
    if recorded.direction != spec.direction || !recorded.stage_finished(spec.stage) {
        return Ok(());
    }
    let pointer = progress::pointer_location(number(&spec.from_project).await?, &spec.app);
    progress::write_pointer(
        ports.objects,
        &pointer,
        &spec.to_project,
        progress::finished_pointer_stage(spec.stage),
        true,
    )
    .await?;
    Ok(())
}

/// The stage of `--stage` once the stages before it are finished; without it the next
/// unfinished one of the recorded move ([`progress::next_stage`]).
async fn resolve_stage(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
    direction: Direction,
) -> Result<Stage, GraduateError> {
    let Some(project) = request.manifest.project.as_deref() else {
        return Err(GraduateError::Refused(format!(
            "zcd.toml of {} names no project: run `zcd init` first",
            request.manifest.name
        )));
    };
    let from_project = ProjectId::parse(project)
        .map_err(|err| GraduateError::Refused(format!("zcd.toml: project `{project}`: {err}")))?;
    let progress = progress::load(
        ports.projects,
        ports.objects,
        &from_project,
        &request.manifest.name,
    )
    .await?;
    match request.stage {
        Some(stage) => {
            progress::check_stage(progress.as_ref(), direction, stage)?;
            Ok(stage)
        }
        None => Ok(progress::next_stage(progress.as_ref(), direction)?),
    }
}

fn store_stage(
    planned: StageOutcome,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<GraduatePlan, GraduateError> {
    let StagePlan { spec, snapshot } = match planned {
        StageOutcome::Nothing { stage, reason } => {
            return Ok(GraduatePlan::Nothing { stage, reason });
        }
        StageOutcome::Planned(plan) => plan,
    };
    let body = match spec.direction {
        Direction::Up => PlanBody::Graduate(Box::new(spec.clone())),
        Direction::Down => PlanBody::Downgrade(Box::new(spec.clone())),
    };
    let stored = store_plan(&spec.to_project, body, snapshot, store, now)?;
    Ok(GraduatePlan::Planned {
        spec: Box::new(spec),
        stored,
    })
}

fn wrong_kind(id: &PlanId, expected: &'static str, plan: &Plan) -> GraduateError {
    ApplyError::WrongKind {
        id: id.clone(),
        expected,
        found: plan.body.kind(),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ks_state::TripLevel;

    fn project(id: &str) -> ProjectId {
        ProjectId::parse(id).expect("valid project id")
    }

    fn spec(direction: Direction, steps: StageSteps) -> GraduateSpec {
        GraduateSpec {
            app: "shop".into(),
            direction,
            stage: Stage::Create,
            from_project: project("zcd-home-4f2a1c"),
            to_project: project("zcd-shop-9b8c7d"),
            steps,
            cost_lines: vec!["Cloud Run minimum instance: 8.97 EUR per month".into()],
            warnings: Vec::new(),
        }
    }

    fn every_steps() -> Vec<StageSteps> {
        vec![
            StageSteps::Create(vec![create::Step::Mirrors]),
            StageSteps::Ci(vec![ci::Step::MarkOldService]),
            StageSteps::Data(vec![data::Step::RevokeOldCi]),
            StageSteps::Switch(vec![switch::Step::OpenNewService]),
            StageSteps::Cleanup(vec![cleanup::Step::PermanentRedirect {
                redirects: Vec::new(),
            }]),
            StageSteps::Abort(vec![abort::Step::Maintenance {
                maintenance: maintenance_model::MaintenanceStep::LiftOldReadOnly,
            }]),
            StageSteps::Downgrade(vec![downgrade::Step::DeleteGuard]),
        ]
    }

    #[test]
    fn stages_run_in_order_and_parse_from_their_names() {
        let mut stage = Some(Stage::Create);
        let mut seen = Vec::new();
        while let Some(current) = stage {
            seen.push(current);
            stage = current.next();
        }
        assert_eq!(seen, Stage::ALL);
        assert!(Stage::ALL.windows(2).all(|pair| pair[0] < pair[1]));
        for stage in Stage::ALL {
            assert_eq!(stage.as_str().parse::<Stage>(), Ok(stage));
            assert_eq!(
                serde_json::to_string(&stage).expect("encodes"),
                format!("\"{stage}\"")
            );
        }
        assert_eq!(
            "deploy".parse::<Stage>(),
            Err(UnknownStage("deploy".into()))
        );
    }

    #[test]
    fn downgrade_databases_parse_from_their_names() {
        for database in DowngradeDatabase::ALL {
            assert_eq!(database.as_str().parse(), Ok(database));
        }
        assert!("cloud-sql".parse::<DowngradeDatabase>().is_err());
    }

    #[test]
    fn the_progress_object_never_records_the_account_id() {
        let own = BillingChoice::Own(BillingAccountId("000000-000000-000000".into()));
        assert_eq!(own.mode(), BillingMode::Own);
        assert_eq!(BillingChoice::Shared.mode(), BillingMode::Shared);
        assert_eq!(
            serde_json::to_string(&own.mode()).expect("encodes"),
            "\"own\""
        );
    }

    #[test]
    fn specs_of_every_stage_round_trip() {
        for steps in every_steps() {
            for direction in [Direction::Up, Direction::Down] {
                let spec = spec(direction, steps.clone());
                let json = serde_json::to_string(&spec).expect("encodes");
                let back: GraduateSpec = serde_json::from_str(&json).expect("decodes");
                assert_eq!(back, spec, "{json}");
                assert_eq!(spec.steps.describe().len(), 1);
            }
        }
        let json = serde_json::to_value(spec(
            Direction::Up,
            StageSteps::Create(vec![create::Step::Mirrors]),
        ))
        .expect("encodes");
        assert_eq!(json["direction"], "up");
        assert_eq!(json["steps"]["stage"], "create");
        assert_eq!(json["steps"]["steps"][0]["step"], "mirrors");
        assert!(json.get("warnings").is_none(), "empty lists are left out");
    }

    #[test]
    fn a_spec_with_an_unknown_field_is_refused() {
        let mut json = serde_json::to_value(spec(
            Direction::Up,
            StageSteps::Ci(vec![ci::Step::MarkOldService]),
        ))
        .expect("encodes");
        json["billing_account"] = "000000-000000-000000".into();
        assert!(serde_json::from_value::<GraduateSpec>(json).is_err());
    }

    #[test]
    fn plan_bodies_carry_their_kind() {
        let up = PlanBody::Graduate(Box::new(spec(
            Direction::Up,
            StageSteps::Create(vec![create::Step::Mirrors]),
        )));
        let down = PlanBody::Downgrade(Box::new(spec(
            Direction::Down,
            StageSteps::Downgrade(vec![downgrade::Step::DeleteGuard]),
        )));
        for (body, kind) in [(up, "graduate"), (down, "downgrade")] {
            assert_eq!(body.kind(), kind);
            let json = serde_json::to_value(&body).expect("encodes");
            assert_eq!(json["kind"], kind);
            let back: PlanBody = serde_json::from_value(json).expect("decodes");
            assert_eq!(back, body);
        }
        assert_eq!(Direction::Up.command(), "graduate");
        assert_eq!(Direction::Down.command(), "downgrade");
    }

    #[test]
    fn errors_map_to_their_exit_codes() {
        let home = project("zcd-home-4f2a1c");
        let cases = [
            (GraduateError::Guard(Verdict::Tripped(TripLevel::L50)), 20),
            (
                GraduateError::Graduated {
                    app: "shop".into(),
                    project: home.clone(),
                    to_project: "zcd-shop-9b8c7d".into(),
                },
                22,
            ),
            (
                GraduateError::Maintenance {
                    app: "shop".into(),
                    project: home,
                },
                23,
            ),
            (GraduateError::Refused("no".into()), 1),
            (
                GraduateError::Port(PortError::Unsupported {
                    message: "this".into(),
                }),
                1,
            ),
        ];
        for (err, code) in cases {
            assert_eq!(err.exit_code(), code, "{err}");
        }
    }

    #[test]
    fn steps_that_gate_abort_use_the_shared_ids() {
        assert_eq!(
            switch::Step::LiftNewReadOnly.id().as_str(),
            progress::STEP_NEW_DB_READ_ONLY_LIFTED
        );
        assert_eq!(
            cleanup::Step::PermanentRedirect {
                redirects: Vec::new()
            }
            .id()
            .as_str(),
            progress::STEP_REDIRECT_301
        );
        assert_eq!(
            data::Step::Restore.id().as_str(),
            progress::STEP_RESTORE_DONE
        );
    }

    #[test]
    fn debug_output_masks_the_billing_account() {
        let choice = BillingChoice::Own(BillingAccountId("01AB23-45CD67-89EF01".into()));
        let shown = format!("{choice:?}");
        assert!(!shown.contains("01AB23-45CD67-89EF01"), "{shown}");
        assert!(shown.contains("…-EF01"), "{shown}");
    }

    #[test]
    fn every_stub_step_has_a_valid_stable_id() {
        let ids = [
            create::Step::Mirrors.id(),
            ci::Step::MarkOldService.id(),
            data::Step::RevokeOldCi.id(),
            data::Step::Restore.id(),
            switch::Step::OpenNewService.id(),
            switch::Step::LiftNewReadOnly.id(),
            cleanup::Step::PermanentRedirect {
                redirects: Vec::new(),
            }
            .id(),
            abort::Step::Maintenance {
                maintenance: maintenance_model::MaintenanceStep::LiftOldReadOnly,
            }
            .id(),
            downgrade::Step::DeleteGuard.id(),
        ];
        let unique: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
        for id in ids {
            assert_eq!(progress::StepId::parse(id.as_str()), Ok(id.clone()));
        }
    }
}
