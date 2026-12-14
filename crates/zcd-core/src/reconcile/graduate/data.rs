//! Stage `data` of `zcd graduate`: the old CI loses its deploy roles, maintenance mode starts
//! (maintenance filter, read-only database, a write probe), the data is copied to the new
//! database and checked, and the old service reads the new database.
//!
//! **What moves** ([`Transfer`], from the recipe and `[graduate].database`):
//!
//! | from → to | copy | the old service afterwards |
//! |---|---|---|
//! | Neon → `neon`, static → `none` | none and no maintenance mode: one database or none, no write can be lost | unchanged |
//! | Neon → `cloud-sql` | `pg_dump -Fc`, then `pg_restore -L` without zcd's objects and the extensions' entries, as the app's role | on Cloud SQL through the connector |
//! | `api-postgres-micro` → `cloud-sql` | the same; the job reaches the VM through the app's VPC egress | the same |
//! | Firestore → `firestore` | managed export by collection group (the whole `(default)` of an isolated project) into a bucket of the paid project, import into its `(default)` | `GOOGLE_CLOUD_PROJECT` = the paid project |
//!
//! `api-postgres-micro` to anything but Cloud SQL is refused: the VM sits in the old project's
//! network.
//!
//! **Order** (the rules of [`super::maintenance_model`]): the old CI's deploy roles go (an older
//! zcd there does not know exit 22); the old service's account gets what it needs on the paid
//! project; maintenance mode goes on ([`on_sequence`]: the maintenance revision of every service
//! with all of its traffic, then the old database read-only and probed with a write); the copy,
//! compared with the old database (rows, primary keys, owners and privileges; for Firestore the
//! documents of every collection group and a sample by content); the new database read-only;
//! with Cloud SQL the new service, made from the copied digest with the filter and closed, the
//! paid project's CI may deploy it, and its routes; the old service on the new database, still
//! in maintenance mode; with Cloud SQL the paid project's paused schedule resumes (the ci stage
//! leaves it paused: there was no service to rebuild). A copy that does not match stops the stage with
//! maintenance mode on: `--resume` copies again, `--abort` takes the move back.
//!
//! **Read-only**: Postgres by statement-level triggers ([`super::pg_sql`]) that refuse every
//! write with SQLSTATE 25006, set in one transaction that locks every table at once (a busy
//! database is tried again 10 s later, six times, then the stage stops naming a long write
//! transaction); Firestore by swapping the app account's `datastore.user` for
//! `datastore.viewer`, which Google applies gradually: a probe job writes every 15 s until eight
//! results in a row agree at least 7 minutes after the change ([`super::firestore_probe`]);
//! after 15 minutes without that the role goes back and the stage stops.
//!
//! **Jobs**: every database job is a Cloud Run job without retries whose log zcd reads back.
//! Jobs on the old database run in the old project as the old service's account (only it reads
//! the old connection string, and only from there can a job reach a VM); jobs on the new Cloud
//! SQL database run in the paid project as the app's account there. Scripts travel base64 in
//! environment variables; connection strings and passwords only as Secret Manager references.
//! The plan runs one read-only job itself: the survey of the old Postgres tables (a table the
//! app's role may not put a trigger on refuses the plan).
//!
//! `--no-maintenance-filter` keeps the database read-only without the filter;
//! `--no-maintenance=<app>` skips maintenance mode altogether (writes during the copy may be
//! lost) and the copy is not compared, since the old database may change under it.

pub(super) mod back;

use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ceiling::{format_money, minor_units};
use super::ci::{paid_ci, resume_new_jobs};
use super::create::{
    AppTarget, MoveQuota, SQL_ADMIN, SQL_APP_ROLE, SQL_DATABASE, admin_secret, base64, check_path,
    paid_guard, paid_service, production_template, route_path, run_check, run_route,
    sql_instance_name,
};
use super::downgrade::objects;
use super::engine::{
    EngineError, EngineStep, OldProjectKillSwitch, StepDone, StepExecutor, StepRunner,
};
use super::filter::{
    ENV_MAINTENANCE, ENV_NEW_DATABASE, FILTER_PACKAGE, Fallback, FilterSources, PageSecretState,
    after_failed_revision, choose, ensure_page_secret, filter_sidecar, page_secret_state,
    page_value, page_volume, with_filter, without_filter,
};
use super::firestore_groups::{
    self, Database as FsDatabase, DatabaseScope, GroupsError, Source, check_empty,
    check_no_foreign, find_groups,
};
use super::firestore_probe::{
    Convergence, FirestoreConvergence, PROBE_INTERVAL, TIMEOUT as PROBE_TIMEOUT, Target, WriteProbe,
};
use super::image_copy::{copy_needed, oci_repo, pinned};
use super::labels::{LABEL_GRADUATE_PRIVATE, LABEL_MAINTENANCE, MAINTENANCE_ON};
use super::maintenance_model::{DataMove, MaintenanceStep, Svc, on_sequence};
use super::pg_sql::{
    self, Mode, ON_RETRY, RESTORE_LIST_EXCLUDE, ScriptError, ScriptRun, Survey, VerifyReport,
    compare_verify, probe_record, run_with_retries,
};
use super::prices::{GraduatePrices, PriceKind, prices_object};
use super::progress::{
    DbReadOnly, DbWhich, PointerStage, ProbeRecord, Progress, ReadOnlyState, STEP_RESTORE_DONE,
    StepId, pointer_location, progress_location, write_pointer,
};
use super::sql_teardown;
use super::{
    BillingMode, Direction, DowngradeDatabase, GraduateError, GraduatePorts, GraduateRequest,
    GraduateSpec, Stage, StageOutcome, StagePlan, StageSteps,
};
use crate::changes::RepoPath;
use crate::killswitch_image::{KILLSWITCH_REGION, SYSTEM_REPOSITORY};
use crate::ks_guard::{MirrorSource, Verdict, check_human, killswitch_service};
use crate::ks_state::{Amount, Timestamp};
use crate::manifest::{GraduateDatabase, LABEL_PROJECT, Manifest, Recipe};
use crate::plan::{
    ApplyError, CurrentState, Plan, PlanBody, PlanId, PlanStore, StateError, StateSnapshot,
    verify_for_apply,
};
use crate::ports::{
    BucketSpec, EnvValue, EnvVar, ExecutionName, ExecutionOutcome, IamPolicy, Ingress,
    JobResources, JobScript, JobSpec, Labels, NeonPlan, NewService, PortError, Principal,
    ProjectId, ProjectNumber, PublicImage, RepositoryName, RevisionName, RevisionReadiness,
    RevisionTemplate, RunJobName, SecretName, SecretValue, Service, ServiceAccountName,
    ServiceName, ServiceScaling, ServiceScalingWrite, TrafficRevision, TrafficTarget, VpcEgress,
};
use crate::preview::preview_service_name;
use crate::reconcile::app_account::production_account_id;
use crate::reconcile::ci::{GrantResource, ROLE_RUN_DEVELOPER, ci_grants};
use crate::reconcile::firestore::{
    BROAD_DATA_ROLES, DEFAULT_DATABASE, ENV_PROJECT, ROLE_DATASTORE_USER, ROLE_OWNER,
};
use crate::reconcile::init::{HOST_ISOLATED, LABEL_HOST};
use crate::reconcile::neon::{ANNOTATION_NEON_PROJECT, database_env_name, database_secret};
use crate::reconcile::postgres::{POSTGRES_REGISTRY, POSTGRES_REPOSITORY, postgres_vpc_egress};

/// `roles/cloudsql.client`: the old service connects to the new instance.
const ROLE_SQL_CLIENT: &str = "roles/cloudsql.client";
/// `roles/datastore.viewer`: Firestore, read only.
const ROLE_DATASTORE_VIEWER: &str = "roles/datastore.viewer";
/// `roles/datastore.owner`: writes Firestore.
const ROLE_DATASTORE_OWNER: &str = "roles/datastore.owner";
/// Roles of the Firestore service agents on the export bucket (without the second the export
/// is refused, verified live).
const BUCKET_ROLES: [&str; 2] = [
    "roles/storage.objectAdmin",
    "roles/storage.legacyBucketReader",
];
/// Variables of the database jobs.
const ENV_SCRIPT: &str = "ZCD_SCRIPT";
const ENV_SQL: &str = "ZCD_SQL";
const ENV_URL: &str = "ZCD_DATABASE_URL";
const ENV_SOURCE: &str = "ZCD_SOURCE_URL";
const ENV_ADMIN_PASSWORD: &str = "ZCD_ADMIN_PASSWORD";
const ENV_CONNECTION: &str = "ZCD_CONNECTION";
/// The probe job's settings (`python -m zcd_killswitch.probe`).
const ENV_PROBE_COUNT: &str = "ZCD_PROBE_COUNT";
const ENV_PROBE_INTERVAL: &str = "ZCD_PROBE_INTERVAL_S";
const ENV_PROBE_DATABASE: &str = "ZCD_PROBE_DATABASE";
/// Probes of one convergence run: 15 minutes at 15 s.
const PROBE_COUNT: u32 = 60;
/// Probes of the short confirmation once the change arrived, 5 s apart.
const CONFIRM_PROBES: u32 = 3;
const CONFIRM_INTERVAL: Duration = Duration::from_secs(5);
/// Line the copy script prints last.
pub const COPY_DONE: &str = "zcd-pg copy-done";
/// Polls of a job execution, 5 s apart (an hour: a large restore).
const JOB_POLLS: u32 = 720;
const JOB_PAUSE: Duration = Duration::from_secs(5);
/// Polls until a cancelled execution has stopped: 5 minutes.
const CANCEL_POLLS: u32 = 60;
/// Task timeout of the database scripts and of the copy.
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(600);
const COPY_TIMEOUT: Duration = Duration::from_secs(3600);
/// Polls of a new revision until it is ready, 5 s apart.
const REVISION_POLLS: u32 = 60;
const REVISION_PAUSE: Duration = Duration::from_secs(5);
/// Read-modify-write attempts of an IAM policy.
const IAM_ATTEMPTS: usize = 3;
/// The window of maintenance mode (this stage and the switch stage) the plan states. Postgres:
/// seconds of locking, the copy, about 4–6 minutes until DNS moves and a minute of checks.
/// Firestore: 7–10 minutes for each of the two IAM changes, the export and import, DNS.
const POSTGRES_WINDOW: Duration = Duration::from_secs(10 * 60);
const FIRESTORE_WINDOW: Duration = Duration::from_secs(30 * 60);

/// What the stage moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transfer {
    /// `static`: no database.
    NoDatabase,
    /// Neon stays Neon: both services use it.
    NeonStays,
    /// Neon into Cloud SQL.
    NeonToCloudSql,
    /// The `api-postgres-micro` VM into Cloud SQL.
    MicroToCloudSql,
    /// Firestore into the paid project's `(default)` (graduate), or back into the zero-cost
    /// project's (downgrade, only into collection groups that are empty there).
    Firestore,
    /// `zcd downgrade`: the paid project's Cloud SQL database into an empty Neon database linked
    /// in the zero-cost project.
    CloudSqlToNeon,
}

impl Transfer {
    /// The transfer of `manifest`'s app; `Err` with the reason when there is none.
    pub fn of(manifest: &Manifest) -> Result<Self, String> {
        let database = manifest
            .graduate_database()
            .unwrap_or(GraduateDatabase::NoDatabase);
        match (manifest.recipe, database) {
            (Recipe::Static, GraduateDatabase::NoDatabase) => Ok(Self::NoDatabase),
            (Recipe::ApiNeon, GraduateDatabase::Neon) => Ok(Self::NeonStays),
            (Recipe::ApiNeon, GraduateDatabase::CloudSql) => Ok(Self::NeonToCloudSql),
            (Recipe::ApiPostgresMicro, GraduateDatabase::CloudSql) => Ok(Self::MicroToCloudSql),
            (Recipe::ApiPostgresMicro, other) => Err(format!(
                "an api-postgres-micro app moves only to cloud-sql, not to `{}`: its VM sits in \
                 the old project's network, which the paid project cannot reach",
                other.as_str()
            )),
            (Recipe::ApiFirestore, GraduateDatabase::Firestore) => Ok(Self::Firestore),
            (recipe, other) => Err(format!(
                "recipe {} cannot move its data to `{}`",
                recipe.as_str(),
                other.as_str()
            )),
        }
    }

    /// The transfer of a downgrade of `manifest`'s app: `cloud_sql` says the paid project has
    /// the app's Cloud SQL instance, `requested` is `--database`. `Err` with the reason when the
    /// data cannot go back that way.
    pub fn of_downgrade(
        manifest: &Manifest,
        cloud_sql: bool,
        requested: Option<DowngradeDatabase>,
    ) -> Result<Self, String> {
        let app = &manifest.name;
        if cloud_sql {
            return match (requested, manifest.recipe) {
                (Some(DowngradeDatabase::Firestore), _) => Err(format!(
                    "the Cloud SQL database of {app} goes back only to Neon (`--database neon`): \
                     zcd does not turn tables into Firestore documents"
                )),
                (_, Recipe::ApiNeon) => Ok(Self::CloudSqlToNeon),
                (_, Recipe::ApiPostgresMicro) => Err(format!(
                    "{app} came from a Postgres VM: its Cloud SQL database goes back only to \
                     Neon, and the VM does not come back. Set `recipe = \"api-neon\"` in \
                     zcd.toml, link an empty Neon database with `zcd neon link`, then plan again"
                )),
                (_, recipe) => Err(format!(
                    "recipe {} has no Cloud SQL database to move back",
                    recipe.as_str()
                )),
            };
        }
        match (manifest.recipe, requested) {
            (Recipe::Static, None) => Ok(Self::NoDatabase),
            (Recipe::ApiNeon, None | Some(DowngradeDatabase::Neon)) => Ok(Self::NeonStays),
            (Recipe::ApiFirestore, None | Some(DowngradeDatabase::Firestore)) => {
                Ok(Self::Firestore)
            }
            (Recipe::ApiPostgresMicro, _) => Err(format!(
                "the paid project has no Cloud SQL instance of {app}: there is nothing to move \
                 back"
            )),
            (recipe, Some(database)) => Err(format!(
                "recipe {} keeps its own database: `--database {}` does not apply",
                recipe.as_str(),
                database.as_str()
            )),
        }
    }

    /// Whether `self` is the transfer of a downgrade of `manifest` (an edited plan cannot pick
    /// another one).
    fn fits_downgrade(self, manifest: &Manifest) -> bool {
        match self {
            Self::CloudSqlToNeon => manifest.recipe == Recipe::ApiNeon,
            other => Self::of_downgrade(manifest, false, None) == Ok(other),
        }
    }

    /// The model of maintenance mode for this transfer.
    pub fn data_move(self) -> DataMove {
        match self {
            Self::NoDatabase | Self::NeonStays => DataMove::Shared,
            Self::NeonToCloudSql | Self::MicroToCloudSql => DataMove::CloudSql,
            // Back into Neon the new service exists from the create stage and nothing points at
            // the new database before the copy: the order of a Firestore move.
            Self::Firestore | Self::CloudSqlToNeon => DataMove::Firestore,
        }
    }

    fn postgres(self) -> bool {
        matches!(
            self,
            Self::NeonToCloudSql | Self::MicroToCloudSql | Self::CloudSqlToNeon
        )
    }

    fn text(self) -> &'static str {
        match self {
            Self::NoDatabase => "there is no database",
            Self::NeonStays => "Neon stays where it is",
            Self::NeonToCloudSql => "Neon into Cloud SQL",
            Self::MicroToCloudSql => "the Postgres VM into Cloud SQL",
            Self::Firestore => "Firestore into the other project",
            Self::CloudSqlToNeon => "Cloud SQL into Neon",
        }
    }
}

/// The filter images of both projects, by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterImages {
    pub old: String,
    pub new: String,
}

/// The Postgres part of the move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgSetup {
    /// `postgres:<major>-alpine@sha256:…` of the new instance's major (not older than the old
    /// server).
    pub image: String,
    /// `<project>:<region>:<instance>` of the new instance.
    pub connection: String,
    /// The tables maintenance mode covers.
    pub tables: Vec<String>,
    /// `pg_database_size` of the old database, which the copy job is sized from; 0: unknown
    /// (Cloud Run's default size).
    #[serde(default)]
    pub database_bytes: u64,
}

/// The Firestore part of the move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsSetup {
    /// The old `(default)` is shared with other apps: export by collection group.
    pub shared: bool,
    /// The collection-group IDs that move.
    pub groups: Vec<String>,
    /// `graduate.firestore_collections`.
    pub collections: Vec<String>,
    /// Location of the old `(default)`.
    pub location: String,
    /// The old project's kill-switch image, which holds the write probe.
    pub probe_image: String,
    /// The export bucket in the paid project.
    pub bucket: String,
}

/// What the stage moves and how, as the plan found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub transfer: Transfer,
    pub manifest: Box<Manifest>,
    /// Regions of the old and the new service.
    pub old_region: String,
    pub new_region: String,
    /// E-mails of the accounts the old and the new service run as.
    pub old_account: String,
    pub new_account: String,
    /// Maintenance mode is on (a database moves, not `--no-maintenance=<app>`).
    pub maintenance: bool,
    /// The filter images; `None`: no filter (`--no-maintenance-filter`, 8 vCPUs, or a filter
    /// that did not start earlier in this move).
    pub filter: Option<FilterImages>,
    /// The own maintenance page (UTF-8 HTML), kept in Secret Manager of both projects.
    pub page: Option<String>,
    pub postgres: Option<PgSetup>,
    pub firestore: Option<FsSetup>,
    /// The window the plan states, in seconds.
    pub planned_secs: u64,
    /// `zcd downgrade`: the paid project is the old side, the zero-cost project the new one.
    #[serde(default = "direction_up", skip_serializing_if = "is_up")]
    pub direction: Direction,
}

fn direction_up() -> Direction {
    Direction::Up
}

fn is_up(direction: &Direction) -> bool {
    *direction == Direction::Up
}

/// One step of the stage, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// The paid project's kill switch again, and the old project's pointer at this stage.
    /// Always first: the other steps read what moves from it.
    Setup { setup: Box<Setup> },
    /// The deploy roles of the old CI go, so a deploy with an old zcd cannot reach the old project.
    RevokeOldCi,
    /// The old service's account may use the new database (Cloud SQL: the connector, the
    /// connection string and the admin password the copy needs; Firestore: read).
    OldAccountAccess,
    /// The export bucket in the paid project, for the Firestore service agents of both projects.
    ExportBucket,
    /// The own maintenance page in Secret Manager of both projects.
    PageSecrets,
    /// A step of maintenance mode ([`on_sequence`]).
    Maintenance { maintenance: MaintenanceStep },
    /// The copy is restored into the new database; before this step a new Cloud SQL instance is
    /// empty.
    Restore,
    /// The copy is compared with the old database.
    Verify,
    /// The paid project's schedule, paused until the Cloud SQL service exists, resumes.
    UnpauseSchedule,
    /// Without maintenance mode: a revision of the old service on the new database, which takes
    /// writes from then on (it was never read-only). Irreversible: `--abort` is refused once it
    /// started. Its ID is the one of [`MaintenanceStep::OldServiceToNewDb`].
    OldServiceToWritableNewDb,
    /// `zcd downgrade` into Neon: the objects of the read-only old database, recorded before the
    /// restore creates them in Neon. A repeated restore drops only these.
    RestoreTargets,
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        match self {
            Self::Setup { .. } => StepId::known("data-setup"),
            Self::RevokeOldCi => StepId::known("data-revoke-old-ci"),
            Self::OldAccountAccess => StepId::known("data-old-account-access"),
            Self::ExportBucket => StepId::known("data-export-bucket"),
            Self::PageSecrets => StepId::known("data-page-secrets"),
            Self::Maintenance { maintenance } => maintenance.id(),
            Self::Restore => StepId::known(STEP_RESTORE_DONE),
            Self::Verify => StepId::known(STEP_VERIFY),
            Self::UnpauseSchedule => StepId::known("data-unpause-schedule"),
            Self::OldServiceToWritableNewDb => MaintenanceStep::OldServiceToNewDb.id(),
            Self::RestoreTargets => StepId::known("data-restore-targets"),
        }
    }

    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::Setup { setup } => format!(
                "check the paid project's kill switch and record that the data of {} moves \
                 ({})",
                setup.manifest.name,
                setup.transfer.text()
            ),
            Self::RevokeOldCi => {
                "remove the deploy roles of the old CI from the old project".to_owned()
            }
            Self::OldAccountAccess => {
                "let the old service's account use the new database".to_owned()
            }
            Self::ExportBucket => {
                "create the bucket of the Firestore export in the paid project".to_owned()
            }
            Self::PageSecrets => {
                "store the own maintenance page in Secret Manager of both projects".to_owned()
            }
            Self::Maintenance { maintenance } => maintenance.describe(),
            Self::Restore => "copy the read-only old database into the new one".to_owned(),
            Self::Verify => "compare the copy with the old database".to_owned(),
            Self::UnpauseSchedule => "resume the app's schedule in the paid project".to_owned(),
            Self::OldServiceToWritableNewDb => "deploy a revision of the old service on the new \
                                                database, which takes writes from then on; after \
                                                this the move cannot be aborted"
                .to_owned(),
            Self::RestoreTargets => "record the objects of the old database the restore creates \
                                     in Neon: a repeated restore drops only these, never \
                                     anything else there"
                .to_owned(),
        }
    }
}

/// ID of the comparison of the copy.
const STEP_VERIFY: &str = "data-verify";

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn touches_old_service(&self) -> bool {
        match self {
            Self::RevokeOldCi | Self::OldServiceToWritableNewDb => true,
            Self::Maintenance { maintenance } => maintenance.touches_old_service(),
            _ => false,
        }
    }

    fn irreversible(&self) -> bool {
        matches!(self, Self::OldServiceToWritableNewDb)
    }
}

/// Every step of the stage for `setup`, in order.
pub fn sequence(setup: &Setup) -> Vec<Step> {
    let mut steps = vec![
        Step::Setup {
            setup: Box::new(setup.clone()),
        },
        Step::RevokeOldCi,
    ];
    let data = setup.transfer.data_move();
    if data == DataMove::Shared {
        return steps;
    }
    steps.push(Step::OldAccountAccess);
    if setup.transfer == Transfer::Firestore {
        steps.push(Step::ExportBucket);
    }
    if setup.maintenance && setup.filter.is_some() && setup.page.is_some() {
        steps.push(Step::PageSecrets);
    }
    let maintenance = |maintenance| Step::Maintenance { maintenance };
    let down = setup.direction == Direction::Down;
    if setup.maintenance {
        for step in on_sequence(data) {
            match step {
                MaintenanceStep::Copy => {
                    if down && setup.transfer.postgres() {
                        steps.push(Step::RestoreTargets);
                    }
                    steps.push(Step::Restore);
                    steps.push(Step::Verify);
                }
                // A downgrade leaves the paid service on its read-only database until the
                // cleanup stage deletes it: it gets no access to the zero-cost project's data.
                MaintenanceStep::OldServiceToNewDb if down => {}
                step => steps.push(maintenance(step)),
            }
        }
    } else {
        // No maintenance mode: the copy of a database that may still change, not compared.
        if down && setup.transfer.postgres() {
            steps.push(Step::RestoreTargets);
        }
        steps.push(Step::Restore);
        if data == DataMove::CloudSql {
            steps.push(maintenance(MaintenanceStep::CreateNewService));
        }
        // A downgrade's new service takes writes on the new database from the create stage on.
        if !down {
            steps.push(Step::OldServiceToWritableNewDb);
        }
    }
    if data == DataMove::CloudSql {
        steps.push(Step::UnpauseSchedule);
    }
    steps
}

/// The copy is taken again: it is not compared yet (an interrupted copy or one that did not
/// match), under maintenance mode.
fn recopy(setup: &Setup, progress: &Progress) -> bool {
    setup.maintenance && !progress.is_done(STEP_VERIFY)
}

/// The steps a plan lists: those of [`sequence`] not done in `progress`, the setup always, and
/// the copy again while it is not compared yet.
pub fn remaining(setup: &Setup, progress: &Progress) -> Vec<Step> {
    let recopy = recopy(setup, progress);
    sequence(setup)
        .into_iter()
        .filter(|step| match step {
            Step::Setup { .. } => true,
            Step::Restore if recopy => true,
            step => !progress.is_done(step.id().as_str()),
        })
        .collect()
}

/// Why the stage failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Port(#[from] PortError),
    /// A step found something it cannot go on from.
    #[error("{0}")]
    Stopped(String),
}

fn stopped(message: impl Into<String>) -> Error {
    Error::Stopped(message.into())
}

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

/// `<project>:<region>:zcd-<app>`: the connection name of a paid app's Cloud SQL instance.
pub fn sql_connection(project: &ProjectId, region: &str, app: &str) -> String {
    format!(
        "{project}:{region}:{}",
        sql_instance_name(project, app).instance
    )
}

/// The export bucket of the paid project.
pub fn export_bucket(paid: ProjectNumber) -> String {
    format!("zcd-move-{}", paid.0)
}

/// The bucket location for a Firestore location (the multi-regions map to their continent).
fn bucket_location(firestore: &str) -> String {
    match firestore {
        "nam5" => "us".to_owned(),
        "eur3" => "eu".to_owned(),
        other => other.to_owned(),
    }
}

/// The Firestore service agent of a project.
fn firestore_agent(number: ProjectNumber) -> Principal {
    Principal(format!(
        "serviceAccount:service-{}@gcp-sa-firestore.iam.gserviceaccount.com",
        number.0
    ))
}

fn account_member(email: &str) -> Principal {
    Principal(format!("serviceAccount:{email}"))
}

/// Roles that let an account write Firestore data.
fn writing_roles() -> Vec<&'static str> {
    let mut roles = vec![ROLE_DATASTORE_USER, ROLE_DATASTORE_OWNER, ROLE_OWNER];
    roles.extend(BROAD_DATA_ROLES);
    roles
}

/// `POSTGRES_17` → 17.
pub(super) fn major_of(version: &str) -> Option<u32> {
    version
        .strip_prefix("POSTGRES_")?
        .split('_')
        .next()?
        .parse()
        .ok()
}

/// The region in a connection name `<project>:<region>:<instance>`.
fn region_of(connection: &str) -> Option<&str> {
    let mut parts = connection.split(':');
    parts.next()?;
    parts.next().filter(|region| !region.is_empty())
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

/// The move as recorded, both projects and the old service.
/// The move as the data stage sees it: `from` is where the data comes from (the old side: the
/// zero-cost project of a graduate, the paid project of a downgrade), `to` where it goes.
struct Found {
    from: ProjectId,
    to: ProjectId,
    from_number: ProjectNumber,
    from_labels: Labels,
    progress: Progress,
    old: Service,
    direction: Direction,
    /// The zero-cost and the paid project, as the plan names them.
    zero: ProjectId,
    paid: ProjectId,
    paid_number: ProjectNumber,
}

async fn find_service(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    service: &str,
) -> Result<Option<Service>, PortError> {
    Ok(ports
        .run
        .list_services(project)
        .await?
        .into_iter()
        .find(|found| found.name.service == service))
}

async fn find(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    direction: Direction,
) -> Result<Found, GraduateError> {
    let app = manifest.name.as_str();
    let Some(project) = manifest.project.as_deref() else {
        return Err(refused(format!(
            "zcd.toml of {app} names no project: run `zcd init` first"
        )));
    };
    let from = ProjectId::parse(project)
        .map_err(|err| refused(format!("zcd.toml: project `{project}`: {err}")))?;
    let progress = super::progress::load(ports.projects, ports.objects, &from, app)
        .await?
        .filter(|progress| progress.direction == direction)
        .ok_or_else(|| {
            refused(format!(
                "no move of {app} is recorded: run `zcd {}` for the create stage first",
                direction.command()
            ))
        })?;
    let to = progress.to_project.clone();
    let zero = ports
        .projects
        .get_project(&from)
        .await?
        .ok_or_else(|| refused(format!("project {from} is gone")))?;
    let paid = ports
        .projects
        .get_project(&to)
        .await?
        .ok_or_else(|| refused(format!("project {to} is gone")))?;
    let (old_project, new_project) = match direction {
        Direction::Up => (&zero, &paid),
        Direction::Down => (&paid, &zero),
    };
    let old = find_service(ports, &old_project.id, app)
        .await?
        .ok_or_else(|| {
            refused(format!(
                "{app} has no Cloud Run service in {}",
                old_project.id
            ))
        })?;
    Ok(Found {
        from: old_project.id.clone(),
        to: new_project.id.clone(),
        from_number: old_project.number,
        from_labels: old_project.labels.clone(),
        progress,
        old,
        direction,
        zero: zero.id.clone(),
        paid: paid.id.clone(),
        paid_number: paid.number,
    })
}

/// Both kill switches: a tripped or untrustworthy one refuses (exit 20/21).
async fn guards(ports: GraduatePorts<'_>, found: &Found) -> Result<(), GraduateError> {
    if found.direction == Direction::Down {
        let project = |id: &ProjectId| {
            let id = id.clone();
            async move {
                ports
                    .projects
                    .get_project(&id)
                    .await?
                    .ok_or_else(|| refused(format!("project {id} is gone")))
            }
        };
        let (zero, paid) = (project(&found.zero).await?, project(&found.paid).await?);
        return super::downgrade::check_guards(ports, [&zero, &paid]).await;
    }
    let verdict = check_human(
        ports.objects,
        MirrorSource::Service(ports.run),
        &found.from,
        found.from_number,
    )
    .await;
    if verdict != Verdict::Clear {
        return Err(GraduateError::Guard(verdict));
    }
    let paid = ports
        .projects
        .get_project(&found.to)
        .await?
        .ok_or_else(|| refused(format!("project {} is gone", found.to)))?;
    paid_guard(ports, &paid).await?;
    Ok(())
}

/// The filter image by digest in both projects (the create stage built and copied it).
async fn filter_images(
    ports: GraduatePorts<'_>,
    direction: Direction,
    from: &ProjectId,
    to: &ProjectId,
) -> Result<FilterImages, GraduateError> {
    let command = direction.command();
    let sources = FilterSources::embedded()?;
    let repository = |project: &ProjectId| RepositoryName {
        project: project.clone(),
        location: KILLSWITCH_REGION.to_owned(),
        repository: SYSTEM_REPOSITORY.to_owned(),
    };
    let paid = repository(to);
    let digest = ports
        .ar
        .tag_digest(&paid, FILTER_PACKAGE, &sources.tag())
        .await?
        .ok_or_else(|| {
            refused(format!(
                "the maintenance filter image {} is missing in {to}: run `zcd {command} --stage \
                 create` again",
                sources.tag()
            ))
        })?;
    let old_repo = oci_repo(&repository(from), FILTER_PACKAGE);
    if copy_needed(ports.oci, &old_repo, &digest).await? {
        return Err(refused(format!(
            "the maintenance filter image is not copied to {from} yet: run `zcd {command} \
             --stage create` again"
        )));
    }
    Ok(FilterImages {
        old: pinned(&old_repo, &digest),
        new: pinned(&oci_repo(&paid, FILTER_PACKAGE), &digest),
    })
}

/// The own maintenance page from the repository, checked.
fn own_page(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
) -> Result<Option<String>, GraduateError> {
    let Some(path) = manifest
        .graduate
        .as_ref()
        .and_then(|graduate| graduate.maintenance_page.as_deref())
    else {
        return Ok(None);
    };
    let Some(repo) = ports.repo else {
        return Err(refused(format!(
            "graduate.maintenance_page `{path}` needs the app's repository: run zcd in it"
        )));
    };
    let at = RepoPath::parse(path)
        .map_err(|err| refused(format!("graduate.maintenance_page: {err}")))?;
    let bytes = repo
        .read(&at)
        .map_err(|err| refused(format!("graduate.maintenance_page: {err}")))?
        .ok_or_else(|| refused(format!("graduate.maintenance_page `{path}` does not exist")))?;
    page_value(path, &bytes).map_err(|err| refused(err.to_string()))?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| refused(format!("graduate.maintenance_page `{path}` is not UTF-8")))
}

/// The old Postgres server's tables, read by a job.
async fn survey(
    ports: GraduatePorts<'_>,
    found: &Found,
    manifest: &Manifest,
    old_account: &str,
    image: &str,
    connection: Option<&str>,
) -> Result<Survey, GraduateError> {
    let job = RunJobName {
        project: found.from.clone(),
        region: found.old.name.region.clone(),
        job: format!("zcd-{}-pg-survey", manifest.name),
    };
    // A downgrade reads the paid project's Cloud SQL database through the connector.
    let (connector, vpc_egress) = match (found.direction, connection) {
        (Direction::Down, Some(connection)) => (vec![connection.to_owned()], None),
        _ => (Vec::new(), postgres_vpc_egress(manifest)),
    };
    let spec = sql_job(
        image,
        old_account,
        database_secret(&found.from, &manifest.name),
        UrlUse::Direct,
        &pg_sql::survey_script(),
        connector,
        vpc_egress,
    );
    let run = run_job(
        ports,
        &job,
        &spec,
        "the survey of the old database's tables",
    )
    .await;
    let _ = ports.run_jobs.delete_job(&job).await;
    let run = run?;
    if !run.succeeded {
        return Err(refused(format!(
            "the survey job of the old database failed{}",
            last_error_text(&run.log)
        )));
    }
    Survey::parse(&run.log).map_err(|err| {
        refused(format!(
            "the survey of the old database did not finish: {err}"
        ))
    })
}

pub(super) fn last_error_text(log: &[String]) -> String {
    log.iter()
        .rev()
        .find(|line| line.contains("ERROR:") || line.contains("FATAL:"))
        .map(|line| format!(" ({})", line.trim()))
        .unwrap_or_default()
}

/// `postgres:<major>-alpine`, pinned by digest.
pub(super) async fn postgres_image(
    ports: GraduatePorts<'_>,
    major: u32,
) -> Result<String, GraduateError> {
    let image = PublicImage {
        registry: POSTGRES_REGISTRY.to_owned(),
        repository: POSTGRES_REPOSITORY.to_owned(),
        tag: format!("{major}-alpine"),
    };
    let digest = ports.registry.tag_digest(&image).await?;
    Ok(format!("{image}@{digest}"))
}

/// The objects and the Postgres version of the Neon database the app's connection string in
/// `project` names, read by a read-only job there as `account` (a downgrade restores into it
/// only while it holds nothing but what this move restored, and runs a Postgres not older than
/// the Cloud SQL instance's).
pub(super) async fn neon_objects(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    region: &str,
    account: &str,
    app: &str,
    image: &str,
) -> Result<objects::Survey, GraduateError> {
    let job = RunJobName {
        project: project.clone(),
        region: region.to_owned(),
        job: format!("zcd-{app}-pg-survey"),
    };
    let spec = sql_job(
        image,
        account,
        database_secret(project, app),
        UrlUse::Direct,
        &objects::survey_script(),
        Vec::new(),
        None,
    );
    let run = run_job(ports, &job, &spec, "the survey of the Neon database").await;
    let _ = ports.run_jobs.delete_job(&job).await;
    let run = run?;
    if !run.succeeded {
        return Err(refused(format!(
            "the survey job of the Neon database failed{}",
            last_error_text(&run.log)
        )));
    }
    objects::parse_survey(&run.log)
        .map_err(|err| refused(format!("the survey of the Neon database: {err}")))
}

/// Plans the stage, or says it has nothing left to do.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    direction: Direction,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.as_str();
    let down = direction == Direction::Down;
    let graduate = manifest.graduate.as_ref();
    if graduate.is_none() && !down {
        return Err(refused(format!(
            "zcd.toml of {app} has no [graduate] table"
        )));
    }
    let found = find(ports, manifest, direction).await?;
    let _quota = MoveQuota::new(ports.quota, &found.zero, &found.paid, true);
    guards(ports, &found).await?;
    let transfer = if down {
        let cloud_sql = match ports
            .cloudsql
            .get_instance(&sql_instance_name(&found.paid, app))
            .await
        {
            Ok(found) => found.is_some(),
            Err(PortError::ServiceDisabled { .. }) => false,
            Err(err) => return Err(err.into()),
        };
        Transfer::of_downgrade(manifest, cloud_sql, request.database).map_err(refused)?
    } else {
        Transfer::of(manifest).map_err(refused)?
    };
    let skip = match &request.no_maintenance {
        None => false,
        Some(name) if name == app => true,
        Some(name) => {
            return Err(refused(format!(
                "--no-maintenance={name} does not name this app: repeat its name, \
                 --no-maintenance={app}"
            )));
        }
    };
    let progress = &found.progress;
    if progress.stage_finished(Stage::Data) {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Data,
            reason: format!(
                "the data of {app} is in {} and the old service reads it there",
                found.to
            ),
        });
    }
    let data = transfer.data_move();
    let maintenance = data != DataMove::Shared && !skip;
    let mut warnings = Vec::new();
    let mut cost_lines = Vec::new();

    let summary = ports
        .run
        .template_summary(&found.old.name)
        .await?
        .ok_or_else(|| refused(format!("service {app} of {} is gone", found.from)))?;
    if !summary.unexpected_containers.is_empty() {
        return Err(refused(format!(
            "service {app} of {} runs containers zcd did not write ({}): remove them first",
            found.from,
            summary.unexpected_containers.join(", ")
        )));
    }
    let old_account = summary.service_account.clone().ok_or_else(|| {
        refused(format!(
            "service {app} of {} names no service account",
            found.from
        ))
    })?;
    // A data move gives the old service's account database access and secrets in the new
    // project, and its jobs run as it: only the app's own zcd account may, not one set by hand.
    let expected = ServiceAccountName {
        project: found.from.clone(),
        account_id: production_account_id(manifest),
    }
    .email();
    if !matches!(transfer, Transfer::NoDatabase | Transfer::NeonStays) && old_account != expected {
        return Err(refused(format!(
            "service {app} of {} runs as {old_account}, not as {expected}, the account zcd \
             deploys it with: the move would give that account access to the database and its \
             secrets. Deploy the app with zcd first (`zcd deploy` in {}), then plan this stage \
             again",
            found.from, found.from
        )));
    }
    let new_account = ServiceAccountName {
        project: found.to.clone(),
        account_id: production_account_id(manifest),
    }
    .email();

    // Where the new service runs: with Cloud SQL where the instance is (the service is made
    // here), else where the create stage made it. A downgrade reads the Cloud SQL instance of
    // the paid project, the old side.
    let instance = if transfer.postgres() {
        Some(
            ports
                .cloudsql
                .get_instance(&sql_instance_name(&found.paid, app))
                .await?
                .ok_or_else(|| {
                    refused(format!(
                        "the Cloud SQL instance of {app} is missing in {}: run `zcd {} \
                         --stage create` again",
                        found.paid,
                        direction.command()
                    ))
                })?,
        )
    } else {
        None
    };
    let new_region = match instance.as_ref().filter(|_| !down) {
        Some(instance) => region_of(&instance.connection_name)
            .ok_or_else(|| {
                refused(format!(
                    "Cloud SQL answered connection name `{}`",
                    instance.connection_name
                ))
            })?
            .to_owned(),
        None => find_service(ports, &found.to, app)
            .await?
            .map(|service| service.name.region)
            .ok_or_else(|| {
                refused(format!(
                    "{app} has no service in {} yet: run `zcd {} --stage create` again",
                    found.to,
                    direction.command()
                ))
            })?,
    };

    // The filter.
    let fell_back = progress.maintenance.on && !progress.maintenance.filter;
    let filter = if !maintenance {
        None
    } else if let Err(off) = choose(
        request.no_maintenance_filter,
        &[
            manifest.run.cpu,
            graduate.map_or(manifest.run.cpu, |graduate| graduate.cpu),
        ],
    ) {
        warnings.push(off.warning().to_owned());
        None
    } else if fell_back {
        warnings.push(Fallback::ReadOnlyOnly.warning().to_owned());
        None
    } else {
        Some(filter_images(ports, found.direction, &found.from, &found.to).await?)
    };
    let page = if filter.is_some() {
        own_page(ports, manifest)?
    } else {
        None
    };

    // The database.
    let mut pg_setup = None;
    let mut firestore = None;
    if let Some(instance) = &instance {
        let target = major_of(&instance.database_version).ok_or_else(|| {
            refused(format!(
                "Cloud SQL version {} is not POSTGRES_<major>",
                instance.database_version
            ))
        })?;
        let image = postgres_image(ports, target).await?;
        let survey = survey(
            ports,
            &found,
            manifest,
            &old_account,
            &image,
            Some(instance.connection_name.as_str()),
        )
        .await?;
        let findings = survey.check().map_err(|err| refused(err.to_string()))?;
        // Into Neon (a downgrade) the create stage and the restore check Neon's version.
        if !down && survey.major_version() > target {
            return Err(refused(format!(
                "the old database runs Postgres {}, newer than the new Cloud SQL instance's {}: \
                 zcd cannot copy it there",
                survey.major_version(),
                target
            )));
        }
        warnings.push(format!(
            "to make this plan zcd ran a read-only job (zcd-{app}-pg-survey) in {} that lists the \
             tables of the old database and its size; it changed nothing",
            found.from
        ));
        if let Err(needed) = copy_resources(survey.database_bytes) {
            return Err(refused(format!(
                "the old database of {app} holds {}: the copy job keeps its dump in memory and \
                 would need about {}, more than the {} zcd gives it. Nothing was changed \
                 (maintenance mode is not on); move this database by hand (pg_dump and \
                 pg_restore into the Cloud SQL instance), or make it smaller first",
                size_text(survey.database_bytes),
                size_text(needed),
                size_text(COPY_MEMORY_MAX)
            )));
        }
        warnings.extend(findings.warnings);
        cost_lines.push(format!(
            "maintenance mode covers {} tables of the old database ({})",
            findings.tables.len(),
            size_text(survey.database_bytes)
        ));
        pg_setup = Some(PgSetup {
            image,
            connection: instance.connection_name.clone(),
            tables: findings.tables,
            database_bytes: survey.database_bytes,
        });
        if !down {
            warnings.push(format!(
                "the new service of {app} is created in this stage: a CI deploy to {} fails \
                 until then, and the paid project's schedule resumes at the end of the stage",
                found.to
            ));
        }
    } else if transfer == Transfer::Firestore {
        firestore = Some(plan_firestore(ports, &found, manifest, &old_account).await?);
    } else if transfer == Transfer::NeonStays && !down {
        warnings.extend(neon_warning(ports, &found.from, app).await?);
    }

    let window = match transfer {
        Transfer::Firestore => FIRESTORE_WINDOW,
        _ => POSTGRES_WINDOW,
    };
    if maintenance {
        explain_window(
            ports,
            found.paid_number,
            app,
            window,
            filter.is_some(),
            &mut cost_lines,
            &mut warnings,
        )
        .await?;
        warnings.push(match direction {
            Direction::Up => {
                "if the apply is interrupted, run `zcd graduate --resume`: it goes on in \
                              the same direction; `zcd graduate --abort` takes the move back until \
                              the switch stage makes the new database writable"
                    .to_owned()
            }
            Direction::Down => {
                "if the apply is interrupted, run `zcd downgrade --resume`: it goes on \
                                in the same direction (`zcd downgrade --abort` is only for a \
                                downgrade before its data stage)"
                    .to_owned()
            }
        });
    } else if data == DataMove::Shared {
        warnings.push(format!(
            "no maintenance mode: both services of {app} use {}, so no write can be lost",
            if transfer == Transfer::NeonStays {
                "the same Neon database"
            } else {
                "no database"
            }
        ));
    } else {
        warnings.push(format!(
            "maintenance mode is skipped (--no-maintenance={app}): writes to the old database \
             during the copy may be lost, and the copy is not compared with it"
        ));
    }

    let setup = Setup {
        transfer,
        manifest: Box::new(manifest.clone()),
        old_region: found.old.name.region.clone(),
        new_region,
        old_account,
        new_account,
        maintenance,
        filter,
        page,
        postgres: pg_setup,
        firestore,
        planned_secs: window.as_secs(),
        direction,
    };
    let steps = remaining(&setup, progress);
    let snapshot = snapshot(ports, &found.zero, &found.paid, app)
        .await
        .map_err(|err| refused(err.to_string()))?;
    Ok(StageOutcome::Planned(StagePlan {
        spec: GraduateSpec {
            app: app.to_owned(),
            direction,
            stage: Stage::Data,
            from_project: found.zero,
            to_project: found.paid,
            steps: StageSteps::Data(steps),
            cost_lines,
            warnings,
        },
        snapshot,
    }))
}

async fn plan_firestore(
    ports: GraduatePorts<'_>,
    found: &Found,
    manifest: &Manifest,
    old_account: &str,
) -> Result<FsSetup, GraduateError> {
    let app = &manifest.name;
    let shared = found.from_labels.get(LABEL_HOST).map(String::as_str) != Some(HOST_ISOLATED);
    let collections = manifest
        .graduate
        .as_ref()
        .map(|graduate| graduate.firestore_collections.clone())
        .unwrap_or_default();
    if shared && collections.is_empty() {
        return Err(refused(format!(
            "{} is shared by several apps: name the Firestore collections of {app} in \
             graduate.firestore_collections",
            found.from
        )));
    }
    let db = FsDatabase {
        project: &found.from,
        name: DEFAULT_DATABASE,
    };
    let top = if collections.is_empty() {
        ports
            .firestore_data
            .list_collection_ids(&found.from, DEFAULT_DATABASE, None)
            .await?
    } else {
        collections.clone()
    };
    let groups = find_groups(ports.firestore_data, db, &top).await?;
    if shared {
        check_no_foreign(ports.firestore_data, db, &groups, &collections)
            .await
            .map_err(|err| refused(err.to_string()))?;
    }
    // Before the stage starts, the copy goes only into empty groups of the paid project: an
    // import keeps the documents it does not overwrite, and the comparison would then fail with
    // maintenance mode on. Later (a resumed copy) what is there came from this move.
    if !found.progress.is_done("data-setup") {
        let target = FsDatabase {
            project: &found.to,
            name: DEFAULT_DATABASE,
        };
        check_empty(ports.firestore_data, target, &groups)
            .await
            .map_err(|err| {
                refused(format!(
                    "{err}. Nothing was changed (maintenance mode is not on); a copy an earlier, \
                     aborted move left goes with `zcd down {app} --project {} \
                     --delete-data={app}`, or delete it by hand",
                    found.to
                ))
            })?;
    }
    // Read-only by IAM holds only when nothing else lets the account write.
    let policy = ports.projects.get_iam_policy(&found.from).await?;
    let member = account_member(old_account);
    if let Some(role) = writing_roles()
        .into_iter()
        .filter(|role| *role != ROLE_DATASTORE_USER)
        .find(|role| policy.has_member(role, &member))
    {
        return Err(refused(format!(
            "{old_account} holds {role} on {}: maintenance mode could not make Firestore \
             read-only for it; remove that role first",
            found.from
        )));
    }
    let location = ports
        .firestore
        .get_database(&found.from, DEFAULT_DATABASE)
        .await?
        .map(|db| db.location)
        .ok_or_else(|| refused(format!("{} has no Firestore (default)", found.from)))?;
    // The paid project's guard runs elsewhere: its kill-switch image is in its registry.
    let probe_image = if found.direction == Direction::Down {
        crate::killswitch_image::image_ref(&found.from, &ports.killswitch_sources.tag()).to_string()
    } else {
        ports
            .run
            .get_service(&killswitch_service(&found.from))
            .await?
            .and_then(|service| service.image)
            .ok_or_else(|| {
                refused(format!(
                    "the kill switch of {} runs no image: run `zcd init` there first",
                    found.from
                ))
            })?
    };
    Ok(FsSetup {
        shared,
        groups,
        collections,
        location,
        probe_image,
        bucket: export_bucket(found.paid_number),
    })
}

/// Neon stays: a free plan only warns (a paid one is chosen in the Neon console).
async fn neon_warning(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<Vec<String>, GraduateError> {
    let unknown = || {
        vec![format!(
            "zcd could not read the Neon plan of {app}: check in the Neon console that it is a \
             paid plan, or the free plan's limits stay"
        )]
    };
    let Some(neon) = ports.neon else {
        return Ok(unknown());
    };
    let secret = ports
        .secrets
        .get_secret(&database_secret(from, app))
        .await?;
    let Some(project) = secret.and_then(|s| s.annotations.get(ANNOTATION_NEON_PROJECT).cloned())
    else {
        return Ok(unknown());
    };
    Ok(match neon.spending_limit(&project).await {
        Ok(NeonPlan::Paid) => Vec::new(),
        Ok(NeonPlan::Free) => vec![format!(
            "the Neon project of {app} is on the free plan: its limits stay after the move; \
             choose a paid plan in the Neon console (zcd cannot do that)"
        )],
        Err(_) => unknown(),
    })
}

/// The plan's lines about the window: how long, what the filter costs, what users see, exit 23.
async fn explain_window(
    ports: GraduatePorts<'_>,
    paid: ProjectNumber,
    app: &str,
    window: Duration,
    filter: bool,
    cost_lines: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), GraduateError> {
    cost_lines.push(format!(
        "maintenance mode lasts from this stage to the end of the switch stage: about {} \
         minutes (longer for a large database; about 35 minutes more if the domain has to move \
         the slow way)",
        window.as_secs() / 60
    ));
    if filter {
        cost_lines.push(filter_cost(ports, paid, window).await?);
    }
    warnings.push(format!(
        "while maintenance mode is on, users of {app} can read but not save: {}; a write that \
         still reaches the database fails there (`read-only transaction` or PERMISSION_DENIED)",
        if filter {
            "saving shows a maintenance page (HTTP 503)"
        } else {
            "without the filter they see the app's own errors when they save"
        }
    ));
    warnings.push(format!(
        "deploys of {app} are refused with exit 23 while maintenance mode is on; a scheduled \
         rebuild in the window fails with exit 23 and the next slot picks it up"
    ));
    Ok(())
}

/// `(0.1 · CPU + 0.125 · memory) × seconds × 2 services` at the list prices of the paid project.
async fn filter_cost(
    ports: GraduatePorts<'_>,
    paid: ProjectNumber,
    window: Duration,
) -> Result<String, GraduateError> {
    let line = |cost: String| {
        format!(
            "the maintenance filter (0.1 vCPU and 128 MiB next to each of the two services while \
             they serve): {cost} for the window"
        )
    };
    let unknown = || line("a few cents".to_owned());
    let Some(stored) = ports.objects.read(&prices_object(paid)).await? else {
        return Ok(unknown());
    };
    let Ok(prices) = GraduatePrices::parse(&stored.bytes) else {
        return Ok(unknown());
    };
    let (Some(cpu), Some(memory)) = (
        prices.price_of(PriceKind::RunCpuActive),
        prices.price_of(PriceKind::RunMemoryActive),
    ) else {
        return Ok(unknown());
    };
    if cpu.unit != "s" || memory.unit != "GiBy.s" {
        return Ok(unknown());
    }
    let seconds = i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
    let cost = cpu
        .price
        .percent(10)
        .and_then(|cpu| cpu.checked_add(memory.price.half().half().half()))
        .and_then(|per_second| per_second.checked_mul(seconds))
        .and_then(|one| one.checked_mul(2));
    let Some(cost) = cost else {
        return Ok(unknown());
    };
    let currency = &prices.currency;
    let smallest = match minor_units(currency) {
        Some(0) | None => Amount::ONE,
        Some(digits) => format!("0.{}1", "0".repeat(digits as usize - 1))
            .parse()
            .unwrap_or(Amount::ONE),
    };
    Ok(line(if cost < smallest {
        format!("less than {}", format_money(smallest, currency))
    } else {
        format!("about {}", format_money(cost, currency))
    }))
}

// ---------------------------------------------------------------------------------------------
// The drift check
// ---------------------------------------------------------------------------------------------

/// What the drift check compares: the app's services in both projects (ready revision, image,
/// zcd labels) and the progress object.
#[derive(Debug, Serialize)]
struct DataObserved {
    services: Vec<ServiceObserved>,
    progress: Option<i64>,
}

/// One service: `<project>/<name>`, its ready revision, its image and its zcd labels.
type ServiceObserved = (
    String,
    Option<String>,
    Option<String>,
    Vec<(String, String)>,
);

async fn observe(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
) -> Result<DataObserved, PortError> {
    let preview = preview_service_name(app);
    let mut services = Vec::new();
    for project in [from, to] {
        for service in ports.run.list_services(project).await? {
            if service.name.service != app && service.name.service != preview {
                continue;
            }
            services.push((
                format!("{}/{}", service.name.project, service.name.service),
                service.latest_ready_revision.clone(),
                service.image.clone(),
                service
                    .labels
                    .iter()
                    .filter(|(key, _)| key.starts_with("zcd-"))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            ));
        }
    }
    services.sort();
    let progress = match ports.projects.get_project(to).await? {
        Some(paid) => ports
            .objects
            .read(&progress_location(paid.number))
            .await?
            .map(|stored| stored.generation.0),
        None => None,
    };
    Ok(DataObserved { services, progress })
}

async fn snapshot(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
) -> Result<StateSnapshot, StateError> {
    let observed = observe(ports, from, to, app)
        .await
        .map_err(StateError::Port)?;
    StateSnapshot::of(&observed)
}

struct DataState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for DataState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let (PlanBody::Graduate(spec) | PlanBody::Downgrade(spec)) = body else {
            return Err(StateError::WrongKind {
                expected: "graduate",
                found: body.kind(),
            });
        };
        snapshot(self.ports, &spec.from_project, &spec.to_project, &spec.app).await
    }
}

// ---------------------------------------------------------------------------------------------
// Applying
// ---------------------------------------------------------------------------------------------

/// An edited plan cannot do more than a plan of the stage: the setup first, for this app and
/// its recipe, then only steps of its sequence, in its order.
fn check_steps<'s>(spec: &GraduateSpec, steps: &'s [Step]) -> Result<&'s Setup, GraduateError> {
    let reject = |why: &str| refused(format!("the plan is not one zcd made: {why}"));
    let Some(Step::Setup { setup }) = steps.first() else {
        return Err(reject("it does not start with the setup step"));
    };
    let transfer_fits = match spec.direction {
        Direction::Up => Transfer::of(&setup.manifest) == Ok(setup.transfer),
        Direction::Down => setup.transfer.fits_downgrade(&setup.manifest),
    };
    if setup.manifest.name != spec.app || !transfer_fits || setup.direction != spec.direction {
        return Err(reject("its setup is for another app or another transfer"));
    }
    let all = sequence(setup);
    let mut at = 1;
    for step in &steps[1..] {
        match all[at..].iter().position(|known| known == step) {
            Some(offset) => at += offset + 1,
            None => return Err(reject(&format!("step {} is out of place", step.id()))),
        }
    }
    Ok(setup)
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
    let (PlanBody::Graduate(spec) | PlanBody::Downgrade(spec)) = &plan.body else {
        return Err(refused(format!("plan {id} is not a graduate plan")));
    };
    let setup = check_steps(spec, steps)?;
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &DataState { ports },
        now,
    )
    .await?;
    // The live state moves from here on: the next step is a fresh plan.
    store.remove(id).map_err(ApplyError::Store)?;
    let _quota = MoveQuota::new(ports.quota, &spec.from_project, &spec.to_project, true);
    let paid_number = project_number(ports, &spec.to_project).await?;
    // The data goes from the old side to the new one.
    let from = spec.old_project();
    let to = spec.new_project();
    let from_number = project_number(ports, from).await?;
    let to_number = project_number(ports, to).await?;
    let up_trip = OldProjectKillSwitch {
        objects: ports.objects,
        run: ports.run,
        project: from,
        number: from_number,
    };
    let paid_labels = ports
        .projects
        .get_project(&spec.to_project)
        .await?
        .map(|paid| paid.labels)
        .unwrap_or_default();
    let down_trip = super::engine::ProjectKillSwitch {
        objects: ports.objects,
        mirror: MirrorSource::of(&paid_labels, ports.run, ports.projects),
        project: &spec.to_project,
        number: paid_number,
    };
    let trip: &dyn super::engine::TripCheck = match spec.direction {
        Direction::Up => &up_trip,
        Direction::Down => &down_trip,
    };
    let observed = Progress::start(
        &spec.app,
        spec.direction,
        spec.from_project.clone(),
        spec.to_project.clone(),
        BillingMode::Own,
        Timestamp::from_system_time(now),
    );
    let mut runner = StepRunner::open(
        ports.objects,
        progress_location(paid_number),
        trip,
        ports.clock,
        observed,
    )
    .await?;
    runner.recordable();
    if steps.contains(&Step::Restore) && recopy(setup, runner.progress()) {
        runner.forget([&Step::Restore.id()]);
    }
    let mut executor = Executor {
        ports,
        store,
        setup,
        from,
        to,
        from_number,
        to_number,
    };
    let result = runner.run_stage(Stage::Data, steps, &mut executor).await;
    let lines = runner
        .lines()
        .iter()
        .map(|line| format!("done: {line}"))
        .collect();
    result.map_err(|err| engine_error(err, spec.direction))?;
    Ok(lines)
}

async fn project_number(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
) -> Result<ProjectNumber, GraduateError> {
    ports
        .projects
        .get_project(project)
        .await?
        .map(|found| found.number)
        .ok_or_else(|| refused(format!("project {project} is gone")))
}

fn engine_error(err: EngineError<Error>, direction: Direction) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Step { step, error } => refused(format!(
            "step {step} failed: {error}. The steps before it are done and maintenance mode stays \
             as it is: run `zcd {} --resume` to go on{}",
            direction.command(),
            abort_hint(direction, " to take the move back")
        )),
        other => refused(other.to_string()),
    }
}

struct Executor<'a, 'p> {
    ports: GraduatePorts<'a>,
    store: &'a dyn PlanStore,
    setup: &'p Setup,
    from: &'p ProjectId,
    to: &'p ProjectId,
    from_number: ProjectNumber,
    to_number: ProjectNumber,
}

#[async_trait]
impl StepExecutor<Step> for Executor<'_, '_> {
    type Error = Error;

    async fn run(&mut self, step: &Step, progress: &Progress) -> Result<StepDone, Error> {
        let line = step.describe();
        match step {
            Step::Setup { .. } => self.run_setup(line).await,
            Step::RevokeOldCi => self.revoke_old_ci().await.map(|()| StepDone::line(line)),
            Step::OldAccountAccess => self
                .old_account_access()
                .await
                .map(|()| StepDone::line(line)),
            Step::ExportBucket => self.export_bucket().await.map(|()| StepDone::line(line)),
            Step::PageSecrets => self.page_secrets().await.map(|()| StepDone::line(line)),
            Step::Restore => self.restore(line).await,
            Step::Verify => self.verify(line).await.map(StepDone::line),
            Step::UnpauseSchedule => self.unpause_schedule(line).await.map(StepDone::line),
            Step::Maintenance { maintenance } => self.maintenance(*maintenance, progress).await,
            Step::OldServiceToWritableNewDb => {
                self.maintenance(MaintenanceStep::OldServiceToNewDb, progress)
                    .await
            }
            Step::RestoreTargets => self.restore_targets(line).await,
        }
    }
}

impl Executor<'_, '_> {
    fn app(&self) -> &str {
        &self.setup.manifest.name
    }

    /// A downgrade: the old side is the paid project.
    fn down(&self) -> bool {
        self.setup.direction == Direction::Down
    }

    fn direction(&self) -> Direction {
        self.setup.direction
    }

    /// `graduate` or `downgrade`.
    fn command(&self) -> &'static str {
        self.setup.direction.command()
    }

    /// The paid project and its number, whichever side it is on.
    fn paid(&self) -> (&ProjectId, ProjectNumber) {
        if self.down() {
            (self.from, self.from_number)
        } else {
            (self.to, self.to_number)
        }
    }

    /// The service of the paid project: sized by `[graduate]`, its minimum kept.
    fn paid_side(&self) -> Svc {
        if self.down() { Svc::Old } else { Svc::New }
    }

    /// The database on Cloud SQL, reached through the connector: the new one of a graduate,
    /// the old one of a downgrade.
    fn cloud_sql_db(&self) -> DbWhich {
        if self.down() {
            DbWhich::Old
        } else {
            DbWhich::New
        }
    }

    fn old_service(&self) -> ServiceName {
        ServiceName {
            project: self.from.clone(),
            region: self.setup.old_region.clone(),
            service: self.app().to_owned(),
        }
    }

    fn new_service(&self) -> ServiceName {
        paid_service(self.to, &self.setup.new_region, self.app())
    }

    fn now(&self) -> Timestamp {
        Timestamp::from_system_time(self.ports.clock.now())
    }

    fn pg(&self) -> Result<&PgSetup, Error> {
        self.setup
            .postgres
            .as_ref()
            .ok_or_else(|| stopped("the plan has no Postgres part"))
    }

    fn fs(&self) -> Result<&FsSetup, Error> {
        self.setup
            .firestore
            .as_ref()
            .ok_or_else(|| stopped("the plan has no Firestore part"))
    }

    /// The filter goes in front of the app: the plan's choice, unless a filter did not start
    /// earlier in this move.
    fn filter_used(&self, progress: &Progress) -> bool {
        self.setup.maintenance
            && self.setup.filter.is_some()
            && !(progress.maintenance.on && !progress.maintenance.filter)
    }

    async fn run_setup(&self, line: String) -> Result<StepDone, Error> {
        let (paid_id, _) = self.paid();
        let paid = self
            .ports
            .projects
            .get_project(paid_id)
            .await?
            .ok_or_else(|| stopped(format!("project {paid_id} is gone")))?;
        paid_guard(self.ports, &paid)
            .await
            .map_err(|err| stopped(err.to_string()))?;
        // The pointer follows the move into the paid project; a downgrade leaves it.
        if !self.down() {
            let at = pointer_location(self.from_number, self.app());
            write_pointer(self.ports.objects, &at, self.to, PointerStage::Data, true).await?;
        }
        let skipped =
            !self.setup.maintenance && self.setup.transfer.data_move() != DataMove::Shared;
        Ok(StepDone::line(line).with_update(move |progress| {
            progress.maintenance.skipped = skipped;
        }))
    }

    /// Removes `run.developer` of every Workload Identity principal from the old service and its
    /// preview.
    async fn revoke_old_ci(&self) -> Result<(), Error> {
        let mut services = vec![self.old_service()];
        if let Some(preview) =
            find_service(self.ports, self.from, &preview_service_name(self.app())).await?
        {
            services.push(preview.name);
        }
        for service in services {
            for member in self
                .ports
                .run
                .iam_members(&service, ROLE_RUN_DEVELOPER)
                .await?
            {
                if member.0.starts_with("principalSet://") || member.0.starts_with("principal://") {
                    self.ports
                        .run
                        .remove_iam_binding(&service, ROLE_RUN_DEVELOPER, &member)
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn old_account_access(&self) -> Result<(), Error> {
        let member = account_member(&self.setup.old_account);
        match self.setup.transfer {
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql => {
                grant_project(self.ports, self.to, ROLE_SQL_CLIENT, &member).await?;
                for secret in [
                    database_secret(self.to, self.app()),
                    admin_secret(self.to, self.app()),
                ] {
                    self.ports.secrets.grant_accessor(&secret, &member).await?;
                }
            }
            // A downgrade keeps the paid service on its own database: nothing to read there.
            Transfer::Firestore if self.down() => {}
            Transfer::Firestore => {
                grant_project(self.ports, self.to, ROLE_DATASTORE_VIEWER, &member).await?;
            }
            // The copy job runs in the paid project as its service's account and restores into
            // the Neon database of the zero-cost project: it reads that connection string.
            Transfer::CloudSqlToNeon => {
                self.ports
                    .secrets
                    .grant_accessor(&database_secret(self.to, self.app()), &member)
                    .await?;
            }
            Transfer::NoDatabase | Transfer::NeonStays => {}
        }
        Ok(())
    }

    async fn export_bucket(&self) -> Result<(), Error> {
        let fs = self.fs()?;
        let spec = BucketSpec {
            name: fs.bucket.clone(),
            location: bucket_location(&fs.location),
            labels: [(LABEL_PROJECT.to_owned(), self.app().to_owned())].into(),
        };
        let (paid, paid_number) = self.paid();
        match self.ports.buckets.create_bucket(paid, &spec).await {
            Ok(_) => {}
            Err(PortError::AlreadyExists { .. }) => {
                match self.ports.buckets.get_bucket(&fs.bucket).await? {
                    Some(found) => {
                        sql_teardown::check_owned(&found, paid_number, self.app())
                            .map_err(|err| stopped(err.to_string()))?;
                    }
                    None => {
                        return Err(stopped(format!(
                            "bucket gs://{} is taken by someone else",
                            fs.bucket
                        )));
                    }
                }
            }
            Err(err) => return Err(err.into()),
        }
        let agents = [
            firestore_agent(self.from_number),
            firestore_agent(self.to_number),
        ];
        edit_bucket_policy(self.ports, &fs.bucket, |policy| {
            let mut changed = false;
            for agent in &agents {
                for role in BUCKET_ROLES {
                    changed |= policy.add_member(role, agent);
                }
            }
            changed
        })
        .await?;
        Ok(())
    }

    async fn page_secrets(&self) -> Result<(), Error> {
        let Some(page) = &self.setup.page else {
            return Ok(());
        };
        let value = SecretValue::new(page.as_bytes().to_vec());
        for (project, account) in [
            (self.from, &self.setup.old_account),
            (self.to, &self.setup.new_account),
        ] {
            ensure_page_secret(
                self.ports.secrets,
                project,
                self.app(),
                &value,
                &account_member(account),
            )
            .await?;
        }
        Ok(())
    }

    async fn maintenance(
        &self,
        step: MaintenanceStep,
        progress: &Progress,
    ) -> Result<StepDone, Error> {
        match step {
            MaintenanceStep::FilterOn { service } => self.filter_on(service, progress).await,
            MaintenanceStep::OldReadOnly => self.old_read_only().await,
            MaintenanceStep::ProbeOldReadOnly => self.probe_old_read_only().await,
            MaintenanceStep::NewReadOnly => self.new_read_only().await,
            MaintenanceStep::CreateNewService => self.create_new_service(progress).await,
            MaintenanceStep::OldServiceToNewDb => {
                let name = self.old_service();
                let base = self.base_template(&name, Svc::Old, true).await?;
                let (running, warnings) = self
                    .deploy_maintenance(&name, base, Svc::Old, progress)
                    .await?;
                Ok(
                    StepDone::line(join_line(step.describe(), &warnings)).with_update(
                        move |progress| {
                            if !running {
                                progress.maintenance.filter = false;
                            }
                        },
                    ),
                )
            }
            other => Err(stopped(format!(
                "{} is not a step of the data stage",
                other.id()
            ))),
        }
    }

    async fn filter_on(&self, service: Svc, progress: &Progress) -> Result<StepDone, Error> {
        let name = match service {
            Svc::Old => self.old_service(),
            Svc::New => self.new_service(),
        };
        let base = self.base_template(&name, service, false).await?;
        let (running, warnings) = self
            .deploy_maintenance(&name, base, service, progress)
            .await?;
        let since = self.now();
        let planned = self.setup.planned_secs;
        let line = join_line(MaintenanceStep::FilterOn { service }.describe(), &warnings);
        Ok(StepDone::line(line).with_update(move |progress| {
            let first = !progress.maintenance.on;
            progress.maintenance.on = true;
            if progress.maintenance.since.is_none() {
                progress.maintenance.since = Some(since.clone());
            }
            if progress.maintenance.planned_secs.is_none() {
                progress.maintenance.planned_secs = Some(planned);
            }
            if first {
                progress.maintenance.filter = running;
            } else if !running {
                progress.maintenance.filter = false;
            }
        }))
    }

    /// The service's template rebuilt from the live one (the app's image, account, variables
    /// and settings), sized as zcd.toml says, without the filter. `on_new_db`: pointed at the
    /// new database.
    async fn base_template(
        &self,
        name: &ServiceName,
        which: Svc,
        on_new_db: bool,
    ) -> Result<RevisionTemplate, Error> {
        let manifest = &*self.setup.manifest;
        let summary = self
            .ports
            .run
            .template_summary(name)
            .await?
            .ok_or_else(|| {
                stopped(format!(
                    "service {} of {} is gone",
                    name.service, name.project
                ))
            })?;
        if !summary.unexpected_containers.is_empty() {
            return Err(stopped(format!(
                "service {} of {} runs containers zcd did not write ({})",
                name.service,
                name.project,
                summary.unexpected_containers.join(", ")
            )));
        }
        let image = summary
            .image
            .clone()
            .ok_or_else(|| stopped(format!("service {} runs no image", name.service)))?;
        let graduate = manifest.graduate.as_ref();
        let paid = which == self.paid_side();
        let (cpu, memory, max) = match (paid, graduate) {
            (true, Some(graduate)) => (
                graduate.cpu,
                graduate.memory.clone(),
                graduate.max_instances,
            ),
            _ => (
                manifest.run.cpu,
                manifest.run.memory.clone(),
                manifest.run.max_instances,
            ),
        };
        let mut env: Vec<EnvVar> = summary
            .env
            .into_iter()
            // `PORT` is zcd's own next to the filter, and Cloud Run's without it.
            .filter(|var| {
                var.name != ENV_MAINTENANCE && var.name != ENV_NEW_DATABASE && var.name != "PORT"
            })
            .collect();
        if on_new_db {
            self.rewire(&mut env);
            if which == Svc::Old {
                env.push(EnvVar {
                    name: ENV_NEW_DATABASE.to_owned(),
                    value: EnvValue::Literal("1".to_owned()),
                });
            }
        }
        let new_db = on_new_db || which == Svc::New;
        let db = if new_db { DbWhich::New } else { DbWhich::Old };
        let on_cloud_sql = db == self.cloud_sql_db();
        let cloudsql = match (on_cloud_sql, &self.setup.postgres) {
            (true, Some(pg)) if !pg.connection.is_empty() => vec![pg.connection.clone()],
            _ => Vec::new(),
        };
        // Only the Postgres VM of a graduate's old side sits behind the app's network.
        let vpc_egress = if new_db || self.down() {
            None
        } else {
            postgres_vpc_egress(manifest)
        };
        Ok(RevisionTemplate {
            revision: None,
            image,
            port: manifest.port(),
            memory: summary.memory.unwrap_or(memory),
            cpu: summary
                .cpu
                .as_deref()
                .and_then(|cpu| cpu.parse().ok())
                .unwrap_or(cpu),
            min_instances: summary.min_instances.unwrap_or(0),
            max_instances: summary.max_instances.unwrap_or(max),
            concurrency: summary.concurrency,
            request_timeout: summary.request_timeout,
            service_account: summary.service_account.unwrap_or_else(|| match which {
                Svc::Old => self.setup.old_account.clone(),
                Svc::New => self.setup.new_account.clone(),
            }),
            env,
            labels: Labels::new(),
            vpc_egress,
            cloudsql_instances: cloudsql,
            sidecars: Vec::new(),
        })
    }

    /// Points the app's variables at the new database.
    fn rewire(&self, env: &mut Vec<EnvVar>) {
        match self.setup.transfer {
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql | Transfer::CloudSqlToNeon => {
                let name = database_env_name(&self.setup.manifest).to_owned();
                env.retain(|var| var.name != name);
                env.insert(
                    0,
                    EnvVar {
                        name,
                        value: EnvValue::Secret {
                            secret: database_secret(self.to, self.app()),
                            version: "latest".to_owned(),
                        },
                    },
                );
            }
            Transfer::Firestore => {
                env.retain(|var| var.name != ENV_PROJECT);
                env.insert(
                    0,
                    EnvVar {
                        name: ENV_PROJECT.to_owned(),
                        value: EnvValue::Literal(self.to.to_string()),
                    },
                );
            }
            Transfer::NoDatabase | Transfer::NeonStays => {}
        }
    }

    /// The maintenance revision of `base`: label `zcd-maintenance=on` first (deploys refuse from
    /// then on), then the revision with the filter (without it, only `ZCD_MAINTENANCE=1`), with
    /// all of the traffic. A filter revision that does not start falls back: first without the
    /// own page, then without the filter. Returns whether the filter runs, and the warnings of
    /// the fallbacks. Without maintenance mode the revision is plain.
    async fn deploy_maintenance(
        &self,
        name: &ServiceName,
        base: RevisionTemplate,
        which: Svc,
        progress: &Progress,
    ) -> Result<(bool, Vec<String>), Error> {
        let scaling = self.scaling(which);
        if !self.setup.maintenance {
            deploy_revision(self.ports, name, base, scaling)
                .await?
                .map_err(|message| stopped(revision_failed(name, &message)))?;
            return Ok((false, Vec::new()));
        }
        set_maintenance_label(self.ports, name).await?;
        let mut warnings = Vec::new();
        if self.filter_used(progress) {
            let template = self.with_filter(&base, which).await?;
            match deploy_revision(self.ports, name, template.clone(), scaling).await? {
                Ok(()) => return Ok((true, warnings)),
                Err(message) => {
                    let fallback = after_failed_revision(&template);
                    warnings.push(format!("{} ({message})", fallback.warning()));
                    if let Fallback::WithoutPage(retry) = fallback {
                        if deploy_revision(self.ports, name, *retry, scaling)
                            .await?
                            .is_ok()
                        {
                            return Ok((true, warnings));
                        }
                        warnings.push(Fallback::ReadOnlyOnly.warning().to_owned());
                    }
                }
            }
        }
        deploy_revision(self.ports, name, flagged(&base), scaling)
            .await?
            .map_err(|message| stopped(revision_failed(name, &message)))?;
        Ok((false, warnings))
    }

    fn scaling(&self, which: Svc) -> ServiceScalingWrite {
        match (
            which == self.paid_side(),
            self.setup.manifest.graduate.as_ref(),
        ) {
            (true, Some(graduate)) => ServiceScalingWrite::Keep {
                min: graduate.min_instances,
            },
            _ => ServiceScalingWrite::Reset,
        }
    }

    /// `base` with the filter of this service's project in front.
    async fn with_filter(
        &self,
        base: &RevisionTemplate,
        which: Svc,
    ) -> Result<RevisionTemplate, Error> {
        let images = self
            .setup
            .filter
            .as_ref()
            .ok_or_else(|| stopped("the plan has no filter image"))?;
        let (image, project) = match which {
            Svc::Old => (&images.old, self.from),
            Svc::New => (&images.new, self.to),
        };
        let volume = match &self.setup.page {
            Some(page) => {
                let value = SecretValue::new(page.as_bytes().to_vec());
                match page_secret_state(self.ports.secrets, project, &value).await? {
                    PageSecretState::Current { version } => Some(page_volume(project, &version)),
                    _ => None,
                }
            }
            None => None,
        };
        let allow = self
            .setup
            .manifest
            .graduate
            .as_ref()
            .map(|graduate| graduate.maintenance_allow.clone())
            .unwrap_or_default();
        let sidecar = filter_sidecar(image, base.port, &allow, volume)
            .map_err(|err| stopped(err.to_string()))?;
        with_filter(base, sidecar).map_err(|err| stopped(err.to_string()))
    }

    // --- read-only ---------------------------------------------------------------------------

    async fn old_read_only(&self) -> Result<StepDone, Error> {
        if self.setup.transfer == Transfer::Firestore {
            return self.firestore_old_read_only().await;
        }
        let pg = self.pg()?;
        let job = self.old_job("pg-on-old");
        let spec = self.old_sql_job(&pg.image, UrlUse::Direct, &pg_sql::on_script());
        let done = self
            .retried(&job, &spec, "turning maintenance mode on")
            .await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        done?;
        Ok(StepDone::line(MaintenanceStep::OldReadOnly.describe())
            .with_update(|progress| set_db(progress, DbWhich::Old, ReadOnlyState::On, None)))
    }

    async fn probe_old_read_only(&self) -> Result<StepDone, Error> {
        let at = self.now();
        let record = if self.setup.transfer == Transfer::Firestore {
            self.firestore_confirm(Target::ReadOnly, at).await?
        } else {
            let pg = self.pg()?;
            let job = self.old_job("pg-probe-old");
            let spec = self.old_sql_job(&pg.image, UrlUse::App, &pg_sql::probe_script(Mode::On));
            let run = run_job(
                self.ports,
                &job,
                &spec,
                "the write probe of the old database",
            )
            .await;
            let _ = self.ports.run_jobs.delete_job(&job).await;
            probe_record(at, Mode::On, &run?)
        };
        if !record.ok {
            return Err(stopped(format!(
                "the old database still takes writes: {}",
                record.detail
            )));
        }
        let line = format!(
            "{}: {}",
            MaintenanceStep::ProbeOldReadOnly.describe(),
            record.detail
        );
        Ok(StepDone::line(line).with_update(move |progress| {
            set_db(
                progress,
                DbWhich::Old,
                ReadOnlyState::On,
                Some(record.clone()),
            );
        }))
    }

    async fn new_read_only(&self) -> Result<StepDone, Error> {
        if self.setup.transfer == Transfer::Firestore {
            // The app's account there may only read since the create stage, and the old
            // service's account got only `datastore.viewer`: nothing writes there.
            let policy = self.ports.projects.get_iam_policy(self.to).await?;
            for account in [&self.setup.old_account, &self.setup.new_account] {
                let member = account_member(account);
                if let Some(role) = writing_roles()
                    .into_iter()
                    .find(|role| policy.has_member(role, &member))
                {
                    return Err(stopped(format!(
                        "{account} holds {role} on {}: the new Firestore database would take \
                         writes; remove that role, then run `zcd {} --resume`",
                        self.to,
                        self.command()
                    )));
                }
            }
            return Ok(StepDone::line(MaintenanceStep::NewReadOnly.describe())
                .with_update(|progress| set_db(progress, DbWhich::New, ReadOnlyState::On, None)));
        }
        let pg = self.pg()?;
        let job = self.new_job("pg-on-new");
        let spec = self.new_sql_job(&pg.image, UrlUse::Direct, &pg_sql::on_script());
        let done = self
            .retried(&job, &spec, "making the new database read-only")
            .await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        done?;
        let at = self.now();
        let job = self.new_job("pg-probe-new");
        let spec = self.new_sql_job(&pg.image, UrlUse::App, &pg_sql::probe_script(Mode::On));
        let run = run_job(
            self.ports,
            &job,
            &spec,
            "the write probe of the new database",
        )
        .await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        let record = probe_record(at, Mode::On, &run?);
        if !record.ok {
            return Err(stopped(format!(
                "the new database still takes writes: {}",
                record.detail
            )));
        }
        Ok(
            StepDone::line(MaintenanceStep::NewReadOnly.describe()).with_update(move |progress| {
                set_db(
                    progress,
                    DbWhich::New,
                    ReadOnlyState::On,
                    Some(record.clone()),
                );
            }),
        )
    }

    /// Runs a changing script, again while the database is busy ([`ON_RETRY`]).
    async fn retried(&self, job: &RunJobName, spec: &JobSpec, reason: &str) -> Result<(), Error> {
        run_with_retries(ON_RETRY, self.ports.pause, reason, || {
            run_job(self.ports, job, spec, reason)
        })
        .await
        .map(|_| ())
        .map_err(|err| match err {
            ScriptError::Port(err) => Error::Port(err),
            other => stopped(format!("{reason}: {other}")),
        })
    }

    /// Swaps the old account's `datastore.user` for `datastore.viewer` and waits until the
    /// probe sees writes refused; after the time limit the role goes back.
    async fn firestore_old_read_only(&self) -> Result<StepDone, Error> {
        let member = account_member(&self.setup.old_account);
        swap_role(
            self.ports,
            self.from,
            &member,
            ROLE_DATASTORE_USER,
            ROLE_DATASTORE_VIEWER,
        )
        .await?;
        let changed = self.ports.clock.now();
        if let Convergence::TimedOut { streak } | Convergence::Waiting { streak } =
            self.converge(Target::ReadOnly, changed).await?
        {
            swap_role(
                self.ports,
                self.from,
                &member,
                ROLE_DATASTORE_VIEWER,
                ROLE_DATASTORE_USER,
            )
            .await?;
            return Err(stopped(format!(
                "Firestore of {} did not refuse writes steadily within {} minutes of the role \
                 change (the last {streak} probes agreed): the app's account may write again, \
                 the maintenance filter stays; run `zcd {} --resume` to try again{}",
                self.from,
                PROBE_TIMEOUT.as_secs() / 60,
                self.command(),
                abort_hint(self.direction(), "")
            )));
        }
        Ok(StepDone::line(MaintenanceStep::OldReadOnly.describe())
            .with_update(|progress| set_db(progress, DbWhich::Old, ReadOnlyState::On, None)))
    }

    fn probe_job(&self, count: u32, interval: Duration) -> Result<(RunJobName, JobSpec), Error> {
        let fs = self.fs()?;
        let literal = |name: &str, value: String| EnvVar {
            name: name.to_owned(),
            value: EnvValue::Literal(value),
        };
        let spec = JobSpec {
            image: fs.probe_image.clone(),
            args: vec![
                "python".to_owned(),
                "-m".to_owned(),
                "zcd_killswitch.probe".to_owned(),
            ],
            env: vec![
                literal(ENV_PROBE_DATABASE, DEFAULT_DATABASE.to_owned()),
                literal(ENV_PROBE_COUNT, count.to_string()),
                literal(ENV_PROBE_INTERVAL, interval.as_secs().to_string()),
            ],
            script: None,
            service_account: self.setup.old_account.clone(),
            cloudsql_instances: Vec::new(),
            vpc_egress: None,
            timeout: PROBE_TIMEOUT + Duration::from_secs(5 * 60),
            labels: [(LABEL_PROJECT.to_owned(), self.app().to_owned())].into(),
            resources: None,
        };
        Ok((self.old_job("fs-probe"), spec))
    }

    /// Runs the probe job and judges its results as they come, until the change arrived or the
    /// time limit passed.
    async fn converge(&self, target: Target, changed: SystemTime) -> Result<Convergence, Error> {
        let (job, spec) = self.probe_job(PROBE_COUNT, PROBE_INTERVAL)?;
        self.ports.run_jobs.upsert_job(&job, &spec).await?;
        let started = self.ports.clock.now();
        let execution = self.ports.run_jobs.run_job(&job, &[]).await?;
        let judge = FirestoreConvergence::new(target, changed);
        let polls = PROBE_TIMEOUT.as_secs() / PROBE_INTERVAL.as_secs() + 8;
        let mut verdict = Convergence::Waiting { streak: 0 };
        for poll in 1..=polls {
            self.ports
                .pause
                .pause(
                    PROBE_INTERVAL,
                    &format!("waiting for the Firestore role change to arrive ({poll}/{polls})"),
                )
                .await;
            let now = self.ports.clock.now();
            let finished =
                self.ports.run_jobs.get_execution(&execution).await? != ExecutionOutcome::Running;
            let log = execution_log(self.ports, &execution).await?;
            let series = probe_series(&probe_results(&log), started, PROBE_INTERVAL, now);
            verdict = judge.judge(&series, now);
            match verdict {
                Convergence::Waiting { streak } if finished => {
                    // Every probe of this run is in: it ended without the change arriving.
                    verdict = Convergence::TimedOut { streak };
                    break;
                }
                Convergence::Waiting { .. } => {}
                _ => break,
            }
        }
        let _ = self.ports.run_jobs.delete_job(&job).await;
        Ok(verdict)
    }

    /// A few probes once the change arrived: every one must agree.
    async fn firestore_confirm(&self, target: Target, at: Timestamp) -> Result<ProbeRecord, Error> {
        let (job, spec) = self.probe_job(CONFIRM_PROBES, CONFIRM_INTERVAL)?;
        let run = run_job(self.ports, &job, &spec, "the Firestore write probe").await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        let results = probe_results(&run?.log);
        let expected = target.expected();
        let agree = results.iter().filter(|result| **result == expected).count();
        Ok(ProbeRecord {
            at,
            ok: results.len() == CONFIRM_PROBES as usize && agree == results.len(),
            detail: format!(
                "{agree} of {} probes {}",
                results.len(),
                match target {
                    Target::ReadOnly => "were refused",
                    Target::Writable => "wrote",
                }
            ),
        })
    }

    // --- the copy ----------------------------------------------------------------------------

    async fn restore(&self, line: String) -> Result<StepDone, Error> {
        match self.setup.transfer {
            Transfer::CloudSqlToNeon => self.restore_into_neon(line).await,
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql => {
                let pg = self.pg()?;
                let job = self.old_job("pg-copy");
                let spec = self.copy_job(pg);
                let run = run_job(self.ports, &job, &spec, "the copy of the database").await;
                let _ = self.ports.run_jobs.delete_job(&job).await;
                let run = run?;
                if !run.succeeded || !run.log.iter().any(|l| l.contains(COPY_DONE)) {
                    return Err(stopped(format!(
                        "the copy job did not finish{}; `zcd graduate --resume` drops the new \
                         database and restores it again",
                        last_error_text(&run.log)
                    )));
                }
                Ok(StepDone::line(line))
            }
            Transfer::Firestore => {
                let fs = self.fs()?;
                let secs = self
                    .ports
                    .clock
                    .now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs());
                let prefix = format!("gs://{}/{}/{secs}", fs.bucket, self.app());
                let ids = fs.shared.then_some(fs.groups.as_slice());
                self.ports
                    .firestore_data
                    .export(self.from, DEFAULT_DATABASE, ids, &prefix)
                    .await?;
                self.ports
                    .firestore_data
                    .import(self.to, DEFAULT_DATABASE, ids, &prefix)
                    .await?;
                let groups = fs.groups.clone();
                Ok(StepDone::line(line)
                    .with_update(move |progress| progress.collections = groups.clone()))
            }
            Transfer::NoDatabase | Transfer::NeonStays => Ok(StepDone::line(line)),
        }
    }

    async fn verify(&self, line: String) -> Result<String, Error> {
        match self.setup.transfer {
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql | Transfer::CloudSqlToNeon => {
                let pg = self.pg()?;
                let script = pg_sql::verify_script();
                let old_job = self.old_job("pg-verify-old");
                let old_spec = self.old_sql_job(&pg.image, UrlUse::Direct, &script);
                let old =
                    run_job(self.ports, &old_job, &old_spec, "reading the old database").await;
                let _ = self.ports.run_jobs.delete_job(&old_job).await;
                let new_job = self.new_job("pg-verify-new");
                let new_spec = self.new_sql_job(&pg.image, UrlUse::Direct, &script);
                let new = run_job(self.ports, &new_job, &new_spec, "reading the copy").await;
                let _ = self.ports.run_jobs.delete_job(&new_job).await;
                let read = |run: ScriptRun, what: &str| {
                    if !run.succeeded {
                        return Err(stopped(format!(
                            "reading {what} failed{}",
                            last_error_text(&run.log)
                        )));
                    }
                    VerifyReport::parse(&run.log)
                        .map_err(|err| stopped(format!("reading {what}: {err}")))
                };
                let old = read(old?, "the old database")?;
                let new = read(new?, "the copy")?;
                let mismatches: Vec<String> = compare_verify(&old, &new)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                if !mismatches.is_empty() {
                    return Err(stopped(mismatch_text(self.direction(), &mismatches)));
                }
                Ok(format!("{line}: {} tables match", old.tables.len()))
            }
            Transfer::Firestore => {
                let fs = self.fs()?;
                let source = Source {
                    db: FsDatabase {
                        project: self.from,
                        name: DEFAULT_DATABASE,
                    },
                    scope: if fs.shared {
                        DatabaseScope::Shared
                    } else {
                        DatabaseScope::OwnedByApp
                    },
                };
                let target = FsDatabase {
                    project: self.to,
                    name: DEFAULT_DATABASE,
                };
                let seed = format!("{}/{}/{}", self.from, self.to, self.app());
                match firestore_groups::verify_copy(
                    self.ports.firestore_data,
                    source,
                    target,
                    &fs.groups,
                    &fs.collections,
                    &seed,
                )
                .await
                {
                    Ok(copied) => Ok(format!(
                        "{line}: {} documents in {} collection groups, {} compared by content",
                        copied.documents.values().sum::<usize>(),
                        copied.documents.len(),
                        copied.sampled
                    )),
                    Err(GroupsError::Port(err)) => Err(err.into()),
                    Err(err) => Err(stopped(mismatch_text(self.direction(), &[err.to_string()]))),
                }
            }
            Transfer::NoDatabase | Transfer::NeonStays => Ok(line),
        }
    }

    async fn create_new_service(&self, progress: &Progress) -> Result<StepDone, Error> {
        let manifest = &*self.setup.manifest;
        let graduate = manifest
            .graduate
            .as_ref()
            .ok_or_else(|| stopped("zcd.toml has no [graduate] table"))?;
        let name = self.new_service();
        let target = AppTarget {
            from: self.from,
            to: self.to,
            app: self.app(),
            store: self.store,
        };
        let mut warnings = Vec::new();
        let mut running = self.filter_used(progress);
        if self.ports.run.get_service(&name).await?.is_none() {
            let mut base = production_template(
                self.ports,
                &target,
                manifest,
                graduate,
                &self.setup.new_region,
            )
            .await
            .map_err(|err| stopped(err.to_string()))?;
            base.cloudsql_instances = vec![self.pg()?.connection.clone()];
            let template = if running {
                self.with_filter(&base, Svc::New).await?
            } else if self.setup.maintenance {
                flagged(&base)
            } else {
                base.clone()
            };
            let mut labels: Labels = [
                (LABEL_PROJECT.to_owned(), self.app().to_owned()),
                (LABEL_GRADUATE_PRIVATE.to_owned(), "true".to_owned()),
            ]
            .into();
            if self.setup.maintenance {
                labels.insert(LABEL_MAINTENANCE.to_owned(), MAINTENANCE_ON.to_owned());
            }
            let created = self
                .ports
                .run
                .create_service(
                    &name,
                    &NewService {
                        template,
                        ingress: Ingress::All,
                        labels,
                    },
                )
                .await?;
            if let Some(revision) = created.latest_ready_revision.clone()
                && let Err(message) = wait_ready(self.ports, &name, &revision).await?
            {
                if !running {
                    return Err(stopped(revision_failed(&name, &message)));
                }
                // The filter did not start: the same service without it.
                warnings.push(format!("{} ({message})", Fallback::ReadOnlyOnly.warning()));
                running = false;
                deploy_revision(self.ports, &name, flagged(&base), self.scaling(Svc::New))
                    .await?
                    .map_err(|message| stopped(revision_failed(&name, &message)))?;
            }
        }
        self.ports
            .run
            .set_scaling(
                &name,
                &ServiceScaling {
                    manual: false,
                    min_instances: graduate.min_instances,
                    max_instances: Some(graduate.max_instances),
                    manual_instances: None,
                },
            )
            .await?;
        // The deploy role of the paid project's CI on it: the ci stage had no service to grant.
        let granted = self.grant_ci(&name).await?;
        // Its routes on the paid project's sites: the create stage had no service to route.
        let path = route_path(manifest);
        let mut lines = run_route(self.ports, &target, &path, &self.setup.new_region, false)
            .await
            .map_err(|err| stopped(err.to_string()))?;
        let preview = preview_service_name(self.app());
        if let Some(found) = find_service(self.ports, self.to, &preview).await? {
            lines.extend(
                run_route(self.ports, &target, &path, &found.name.region, true)
                    .await
                    .map_err(|err| stopped(err.to_string()))?,
            );
        }
        lines.push(
            run_check(
                self.ports,
                &target,
                &self.setup.new_region,
                &check_path(manifest),
                self.command(),
            )
            .await
            .map_err(|err| stopped(err.to_string()))?,
        );
        if granted > 0 {
            lines.push(format!("the CI may deploy it ({granted} principals)"));
        }
        lines.extend(warnings);
        let line = join_line(MaintenanceStep::CreateNewService.describe(), &lines);
        Ok(StepDone::line(line).with_update(move |progress| {
            if !running {
                progress.maintenance.filter = false;
            }
        }))
    }

    async fn unpause_schedule(&self, line: String) -> Result<String, Error> {
        let resumed = resume_new_jobs(self.ports, self.to, self.app()).await?;
        Ok(if resumed.is_empty() {
            format!("{line}: no paused job")
        } else {
            let names: Vec<&str> = resumed.iter().map(|job| job.job.as_str()).collect();
            format!("{line}: {}", names.join(", "))
        })
    }

    /// `run.developer` of the paid project's CI principals on the new service (and on the
    /// preview there, again: the same binding). Returns how many principals hold it.
    async fn grant_ci(&self, service: &ServiceName) -> Result<usize, Error> {
        let project = |id: &ProjectId| {
            let id = id.clone();
            async move {
                self.ports
                    .projects
                    .get_project(&id)
                    .await?
                    .ok_or_else(|| stopped(format!("project {id} is gone")))
            }
        };
        let old = project(self.from).await?;
        let paid = project(self.to).await?;
        let Some(target) = paid_ci(self.ports, &self.setup.manifest, &old, &paid)
            .await
            .map_err(|err| stopped(err.to_string()))?
        else {
            return Ok(0);
        };
        let preview = preview_service_name(self.app());
        let mut granted = 0;
        for grant in ci_grants(&target) {
            let GrantResource::Service { service: name, .. } = &grant.resource else {
                continue;
            };
            if grant.role != ROLE_RUN_DEVELOPER {
                continue;
            }
            let at = if name == self.app() {
                service.clone()
            } else if *name == preview {
                match find_service(self.ports, self.to, &preview).await? {
                    Some(found) => found.name,
                    None => continue,
                }
            } else {
                continue;
            };
            self.ports
                .run
                .add_iam_binding(&at, ROLE_RUN_DEVELOPER, &Principal(grant.member.clone()))
                .await?;
            granted += usize::from(at == *service);
        }
        Ok(granted)
    }

    // --- jobs --------------------------------------------------------------------------------

    fn old_job(&self, purpose: &str) -> RunJobName {
        RunJobName {
            project: self.from.clone(),
            region: self.setup.old_region.clone(),
            job: format!("zcd-{}-{purpose}", self.app()),
        }
    }

    fn new_job(&self, purpose: &str) -> RunJobName {
        RunJobName {
            project: self.to.clone(),
            region: self.setup.new_region.clone(),
            job: format!("zcd-{}-{purpose}", self.app()),
        }
    }

    /// The Cloud SQL connector of a job on the database `db`: only for the one on Cloud SQL.
    fn connector(&self, db: DbWhich) -> Vec<String> {
        if db != self.cloud_sql_db() {
            return Vec::new();
        }
        self.setup
            .postgres
            .iter()
            .filter(|pg| !pg.connection.is_empty())
            .map(|pg| pg.connection.clone())
            .collect()
    }

    /// A script on the old database, as the old service's account in the old project.
    fn old_sql_job(&self, image: &str, url: UrlUse, sql: &str) -> JobSpec {
        sql_job(
            image,
            &self.setup.old_account,
            database_secret(self.from, self.app()),
            url,
            sql,
            self.connector(DbWhich::Old),
            if self.down() {
                None
            } else {
                postgres_vpc_egress(&self.setup.manifest)
            },
        )
    }

    /// A script on the new database, as the app's account in the new project: through the
    /// connector on Cloud SQL (a graduate), directly to Neon (a downgrade; a lock or a schema
    /// change needs a session of its own, `url` says which).
    fn new_sql_job(&self, image: &str, url: UrlUse, sql: &str) -> JobSpec {
        sql_job(
            image,
            &self.setup.new_account,
            database_secret(self.to, self.app()),
            if self.down() { url } else { UrlUse::App },
            sql,
            self.connector(DbWhich::New),
            None,
        )
    }

    /// The copy job of a downgrade, in the paid project as its service's account: it reads the
    /// Cloud SQL database through the connector and restores into the Neon database of the
    /// zero-cost project directly ([`neon_copy_script`]).
    fn neon_copy_job(&self, pg: &PgSetup) -> JobSpec {
        let secret = |name: &str, secret: SecretName| EnvVar {
            name: name.to_owned(),
            value: EnvValue::Secret {
                secret,
                version: "latest".to_owned(),
            },
        };
        JobSpec {
            image: pg.image.clone(),
            args: shell_args(),
            env: vec![
                secret(ENV_SOURCE, database_secret(self.from, self.app())),
                secret(ENV_URL, database_secret(self.to, self.app())),
            ],
            script: Some(JobScript {
                env: ENV_SCRIPT.to_owned(),
                base64: base64(neon_copy_script().as_bytes()),
            }),
            service_account: self.setup.old_account.clone(),
            cloudsql_instances: self.connector(DbWhich::Old),
            vpc_egress: None,
            timeout: COPY_TIMEOUT,
            labels: [(LABEL_PROJECT.to_owned(), self.app().to_owned())].into(),
            resources: (pg.database_bytes > 0)
                .then(|| copy_resources(pg.database_bytes).ok())
                .flatten(),
        }
    }

    /// The objects of the read-only old database, recorded before the restore into Neon.
    async fn restore_targets(&self, line: String) -> Result<StepDone, Error> {
        let pg = self.pg()?;
        let job = self.old_job("pg-survey");
        let spec = self.old_sql_job(&pg.image, UrlUse::Direct, &objects::survey_script());
        let run = run_job(
            self.ports,
            &job,
            &spec,
            "listing the old database's objects",
        )
        .await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        let run = run?;
        if !run.succeeded {
            return Err(stopped(format!(
                "listing the objects of the old database failed{}",
                last_error_text(&run.log)
            )));
        }
        let found = objects::parse_survey(&run.log)
            .map_err(|err| stopped(format!("listing the old database's objects: {err}")))?
            .objects;
        let entries: Vec<String> = found.iter().map(ToString::to_string).collect();
        Ok(
            StepDone::line(format!("{line}: {} objects", entries.len())).with_update(
                move |progress| {
                    progress.restored_by_zcd = entries.clone();
                },
            ),
        )
    }

    /// The restore into Neon: the Neon database may hold only what an earlier restore of this
    /// move recorded; those objects go first, then the copy runs. Anything else there stops the
    /// step, and zcd drops nothing.
    async fn restore_into_neon(&self, line: String) -> Result<StepDone, Error> {
        let pg = self.pg()?;
        let progress = self.recorded_progress().await?;
        let recorded = objects::recorded(&progress.restored_by_zcd)
            .map_err(|err| stopped(format!("the progress object: {err}")))?;
        if recorded.is_empty() {
            return Err(stopped(
                "the objects the restore creates are not recorded: run `zcd downgrade --resume`",
            ));
        }
        let job = self.new_job("pg-survey");
        let spec = self.new_sql_job(&pg.image, UrlUse::Direct, &objects::survey_script());
        let run = run_job(
            self.ports,
            &job,
            &spec,
            "listing the Neon database's objects",
        )
        .await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        let run = run?;
        if !run.succeeded {
            return Err(stopped(format!(
                "listing the objects of the Neon database failed{}",
                last_error_text(&run.log)
            )));
        }
        let survey = objects::parse_survey(&run.log)
            .map_err(|err| stopped(format!("listing the Neon database's objects: {err}")))?;
        let (paid, _) = self.paid();
        let instance = self
            .ports
            .cloudsql
            .get_instance(&sql_instance_name(paid, self.app()))
            .await?
            .ok_or_else(|| stopped(format!("the Cloud SQL instance of {} is gone", self.app())))?;
        let major = major_of(&instance.database_version).ok_or_else(|| {
            stopped(format!(
                "Cloud SQL version {} is not POSTGRES_<major>",
                instance.database_version
            ))
        })?;
        if let Some(why) = objects::older_target(survey.major_version(), major) {
            return Err(stopped(format!("{why}, then run `zcd downgrade --resume`")));
        }
        let found = survey.objects;
        let foreign = objects::foreign(&found, &recorded);
        if !foreign.is_empty() {
            return Err(stopped(format!(
                "the Neon database of {} holds objects this move did not restore ({}): zcd never \
                 drops them. Empty that database yourself (or link another one with `zcd neon \
                 link`), then run `zcd downgrade --resume`",
                self.app(),
                foreign
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        let mut extra = Vec::new();
        if let Some(sql) = objects::drop_script(&found, &recorded) {
            let job = self.new_job("pg-drop-new");
            let spec = self.new_sql_job(&pg.image, UrlUse::Direct, &sql);
            let run = run_job(self.ports, &job, &spec, "dropping the earlier restore").await;
            let _ = self.ports.run_jobs.delete_job(&job).await;
            let run = run?;
            if !run.succeeded {
                return Err(stopped(format!(
                    "dropping what the earlier restore created failed{}",
                    last_error_text(&run.log)
                )));
            }
            extra.push(format!(
                "dropped the {} objects an earlier restore created",
                found.len()
            ));
        }
        let job = self.old_job("pg-copy");
        let spec = self.neon_copy_job(pg);
        let run = run_job(self.ports, &job, &spec, "the copy of the database").await;
        let _ = self.ports.run_jobs.delete_job(&job).await;
        let run = run?;
        if !run.succeeded || !run.log.iter().any(|l| l.contains(COPY_DONE)) {
            return Err(stopped(format!(
                "the copy job did not finish{}; `zcd downgrade --resume` drops only what this \
                 restore created and restores again",
                last_error_text(&run.log)
            )));
        }
        Ok(StepDone::line(join_line(line, &extra)))
    }

    /// The progress object as stored now (the restore reads what the step before recorded).
    async fn recorded_progress(&self) -> Result<Progress, Error> {
        let (_, paid_number) = self.paid();
        let at = progress_location(paid_number);
        let stored = self
            .ports
            .objects
            .read(&at)
            .await?
            .ok_or_else(|| stopped("the progress object of the move is gone"))?;
        Ok(super::progress::parse_progress(&at, &stored.bytes)?)
    }

    /// The copy job, in the old project as the old service's account: it reads the old database
    /// directly and reaches the new instance through the connector.
    fn copy_job(&self, pg: &PgSetup) -> JobSpec {
        let secret = |name: &str, secret: SecretName| EnvVar {
            name: name.to_owned(),
            value: EnvValue::Secret {
                secret,
                version: "latest".to_owned(),
            },
        };
        JobSpec {
            image: pg.image.clone(),
            args: shell_args(),
            env: vec![
                secret(ENV_SOURCE, database_secret(self.from, self.app())),
                secret(ENV_ADMIN_PASSWORD, admin_secret(self.to, self.app())),
                EnvVar {
                    name: ENV_CONNECTION.to_owned(),
                    value: EnvValue::Literal(pg.connection.clone()),
                },
            ],
            script: Some(JobScript {
                env: ENV_SCRIPT.to_owned(),
                base64: base64(copy_script().as_bytes()),
            }),
            service_account: self.setup.old_account.clone(),
            cloudsql_instances: vec![pg.connection.clone()],
            vpc_egress: postgres_vpc_egress(&self.setup.manifest),
            timeout: COPY_TIMEOUT,
            labels: [(LABEL_PROJECT.to_owned(), self.app().to_owned())].into(),
            resources: (pg.database_bytes > 0)
                .then(|| copy_resources(pg.database_bytes).ok())
                .flatten(),
        }
    }
}

/// `base` without the filter, but marked as the maintenance revision (`ZCD_MAINTENANCE=1`).
fn flagged(base: &RevisionTemplate) -> RevisionTemplate {
    let mut plain = without_filter(base);
    plain.env.push(EnvVar {
        name: ENV_MAINTENANCE.to_owned(),
        value: EnvValue::Literal("1".to_owned()),
    });
    plain
}

fn join_line(line: String, extra: &[String]) -> String {
    if extra.is_empty() {
        line
    } else {
        format!("{line}; {}", extra.join("; "))
    }
}

fn mismatch_text(direction: Direction, found: &[String]) -> String {
    format!(
        "the copy does not match the old database: {}. Maintenance mode stays on and the app \
         keeps using the old database: run `zcd {} --resume` to copy again{}",
        found.join("; "),
        direction.command(),
        abort_hint(direction, "")
    )
}

/// `, or zcd graduate --abort<what>` for a graduate; nothing for a downgrade, which has no
/// `--abort` once its data stage started.
fn abort_hint(direction: Direction, what: &str) -> String {
    match direction {
        Direction::Up => format!(", or `zcd graduate --abort`{what}"),
        Direction::Down => String::new(),
    }
}

fn revision_failed(name: &ServiceName, message: &str) -> String {
    format!(
        "a new revision of {} in {} did not become ready ({message}); its traffic stays where it \
         was",
        name.service, name.project
    )
}

/// Records the read-only state of one database.
fn set_db(
    progress: &mut Progress,
    which: DbWhich,
    state: ReadOnlyState,
    probe: Option<ProbeRecord>,
) {
    match progress
        .maintenance
        .db
        .iter_mut()
        .find(|db| db.which == which)
    {
        Some(db) => {
            db.state = state;
            if probe.is_some() {
                db.last_probe = probe;
            }
        }
        None => progress.maintenance.db.push(DbReadOnly {
            which,
            state,
            last_probe: probe,
        }),
    }
}

/// How a database script connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlUse {
    /// Directly to the server: Neon's host without `-pooler` (a lock or a schema change needs a
    /// session of its own, not a pooled one).
    Direct,
    /// The way the app connects (a probe: a pooled session must refuse writes too).
    App,
}

fn shell_args() -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        format!("printf %s \"${ENV_SCRIPT}\" | base64 -d > /tmp/zcd.sh && sh /tmp/zcd.sh"),
    ]
}

/// The shell part of a SQL job: the script from `ZCD_SQL`, run with `psql -v ON_ERROR_STOP=1
/// -f` on the connection string in `ZCD_DATABASE_URL`.
pub fn sql_shell(url: UrlUse) -> String {
    let url = match url {
        UrlUse::Direct => format!("$(printf %s \"${ENV_URL}\" | sed 's/-pooler\\././')"),
        UrlUse::App => format!("${ENV_URL}"),
    };
    format!(
        "set -eu\n\
         printf %s \"${ENV_SQL}\" | base64 -d > /tmp/zcd.sql\n\
         url=\"{url}\"\n\
         psql -X -q -v ON_ERROR_STOP=1 -d \"$url\" -f /tmp/zcd.sql\n"
    )
}

pub(super) fn sql_job(
    image: &str,
    account: &str,
    url: SecretName,
    use_url: UrlUse,
    sql: &str,
    cloudsql: Vec<String>,
    vpc: Option<VpcEgress>,
) -> JobSpec {
    JobSpec {
        image: image.to_owned(),
        args: shell_args(),
        env: vec![
            EnvVar {
                name: ENV_URL.to_owned(),
                value: EnvValue::Secret {
                    secret: url,
                    version: "latest".to_owned(),
                },
            },
            EnvVar {
                name: ENV_SQL.to_owned(),
                value: EnvValue::Literal(base64(sql.as_bytes())),
            },
        ],
        script: Some(JobScript {
            env: ENV_SCRIPT.to_owned(),
            base64: base64(sql_shell(use_url).as_bytes()),
        }),
        service_account: account.to_owned(),
        cloudsql_instances: cloudsql,
        vpc_egress: vpc,
        timeout: SCRIPT_TIMEOUT,
        labels: Labels::new(),
        resources: None,
    }
}

/// `pg_restore -l` entries of extensions and of comments on them: the admin creates the
/// extensions before the restore (the app's role may not), and a comment on an extension the
/// app's role does not own would fail the restore.
pub const EXTENSION_LIST_EXCLUDE: &str =
    "^[0-9]+; [0-9]+ [0-9]+ (EXTENSION - |COMMENT - EXTENSION )";

/// The shell script of the copy job: `pg_dump -Fc` of the old database (directly, not through
/// Neon's pooler); a fresh `app` database on the instance (an interrupted copy may have left an
/// incomplete one), each `DROP` and `CREATE DATABASE` a psql call of its own; the dump's
/// extensions created by the instance admin; then `pg_restore -L` of the list without zcd's
/// objects and the extension entries, as the app's role. The first error of the restore stops
/// the job (without `copy-done`): a copy with an object missing is never taken for complete.
pub fn copy_script() -> String {
    let admin = format!("host=/cloudsql/${ENV_CONNECTION} user={SQL_ADMIN}");
    format!(
        "set -euf\n\
         src=$(printf %s \"${ENV_SOURCE}\" | sed 's/-pooler\\././')\n\
         pg_dump -Fc -d \"$src\" -f /tmp/zcd.dump\n\
         pg_restore -l /tmp/zcd.dump > /tmp/zcd.toc\n\
         exts=$(sed -n -E 's/^[0-9]+; [0-9]+ [0-9]+ EXTENSION - ([^ ]+)( .*)?$/\\1/p' /tmp/zcd.toc)\n\
         grep -Ev '{RESTORE_LIST_EXCLUDE}' /tmp/zcd.toc | grep -Ev '{EXTENSION_LIST_EXCLUDE}' > /tmp/zcd.list\n\
         export PGPASSWORD=\"${ENV_ADMIN_PASSWORD}\"\n\
         psql -X -q -v ON_ERROR_STOP=1 -d \"{admin} dbname={SQL_ADMIN}\" -c 'DROP DATABASE IF EXISTS {SQL_DATABASE} WITH (FORCE)'\n\
         psql -X -q -v ON_ERROR_STOP=1 -d \"{admin} dbname={SQL_ADMIN}\" -c 'CREATE DATABASE {SQL_DATABASE} OWNER {SQL_APP_ROLE}'\n\
         for ext in $exts; do\n\
         \x20 printf '%s\\n' 'CREATE EXTENSION IF NOT EXISTS :\"ext\";' | psql -X -q -v ON_ERROR_STOP=1 -v ext=\"$ext\" -d \"{admin} dbname={SQL_DATABASE}\"\n\
         done\n\
         pg_restore -L /tmp/zcd.list --no-owner --no-acl --role={SQL_APP_ROLE} --exit-on-error -d \"{admin} dbname={SQL_DATABASE}\" /tmp/zcd.dump\n\
         echo '{COPY_DONE}'\n"
    )
}

/// The shell script of the copy job of a downgrade: `pg_dump -Fc` of the Cloud SQL database as
/// the app's role through the connector; the dump's extensions created in Neon if missing (as the
/// Neon role; zcd never drops an extension); then `pg_restore -L` of the list without zcd's
/// objects and the extension entries, `--no-owner --no-acl`, as the Neon role, straight to Neon
/// (not through its pooler). No database, schema or table is dropped here: what an earlier
/// restore left was dropped by name before this job ran.
pub fn neon_copy_script() -> String {
    format!(
        "set -euf\n\
         dst=$(printf %s \"${ENV_URL}\" | sed 's/-pooler\\././')\n\
         pg_dump -Fc -d \"${ENV_SOURCE}\" -f /tmp/zcd.dump\n\
         pg_restore -l /tmp/zcd.dump > /tmp/zcd.toc\n\
         exts=$(sed -n -E 's/^[0-9]+; [0-9]+ [0-9]+ EXTENSION - ([^ ]+)( .*)?$/\\1/p' /tmp/zcd.toc)\n\
         grep -Ev '{RESTORE_LIST_EXCLUDE}' /tmp/zcd.toc | grep -Ev '{EXTENSION_LIST_EXCLUDE}' > /tmp/zcd.list\n\
         for ext in $exts; do\n\
         \x20 printf '%s\\n' 'CREATE EXTENSION IF NOT EXISTS :\"ext\";' | psql -X -q -v ON_ERROR_STOP=1 -v ext=\"$ext\" -d \"$dst\"\n\
         done\n\
         pg_restore -L /tmp/zcd.list --no-owner --no-acl --exit-on-error -d \"$dst\" /tmp/zcd.dump\n\
         echo '{COPY_DONE}'\n"
    )
}

const MIB: u64 = 1024 * 1024;
/// The copy job's memory: the dump and its list sit in its in-memory `/tmp`, so it gets
/// [`COPY_MEMORY_FACTOR`] times the database's size, at least [`COPY_MEMORY_MIN`], in steps of
/// 512 MiB, and a database that would need more than [`COPY_MEMORY_MAX`] is refused.
const COPY_MEMORY_FACTOR: u64 = 3;
const COPY_MEMORY_MIN: u64 = 1024 * MIB;
/// The most memory zcd gives the copy job (Cloud Run needs 2 vCPUs above 4 GiB).
pub const COPY_MEMORY_MAX: u64 = 8 * 1024 * MIB;

/// CPU and memory of the copy job for a database of `database_bytes`; `Err` with the memory it
/// would need when that is above [`COPY_MEMORY_MAX`].
pub fn copy_resources(database_bytes: u64) -> Result<JobResources, u64> {
    let step = 512 * MIB;
    let needed = database_bytes
        .saturating_mul(COPY_MEMORY_FACTOR)
        .max(COPY_MEMORY_MIN);
    let memory = needed.div_ceil(step).saturating_mul(step);
    if memory > COPY_MEMORY_MAX {
        return Err(memory);
    }
    Ok(JobResources {
        cpu: if memory > 4 * 1024 * MIB { "2" } else { "1" }.to_owned(),
        memory: format!("{}Mi", memory / MIB),
    })
}

/// `bytes` for people: MiB below a GiB, else GiB with one decimal.
fn size_text(bytes: u64) -> String {
    if bytes < 1024 * MIB {
        format!("{} MiB", bytes.div_ceil(MIB))
    } else {
        format!("{:.1} GiB", bytes as f64 / (1024 * MIB) as f64)
    }
}

/// Upserts and runs a job, waits for it and reads its log.
pub(super) async fn run_job(
    ports: GraduatePorts<'_>,
    job: &RunJobName,
    spec: &JobSpec,
    what: &str,
) -> Result<ScriptRun, PortError> {
    ports.run_jobs.upsert_job(job, spec).await?;
    let execution = ports.run_jobs.run_job(job, &[]).await?;
    for attempt in 1..=JOB_POLLS {
        let outcome = ports.run_jobs.get_execution(&execution).await?;
        if outcome != ExecutionOutcome::Running {
            let log = execution_log(ports, &execution).await?;
            return Ok(ScriptRun {
                succeeded: outcome == ExecutionOutcome::Succeeded,
                log,
            });
        }
        ports
            .pause
            .pause(
                JOB_PAUSE,
                &format!("waiting for {what} ({attempt}/{JOB_POLLS})"),
            )
            .await;
    }
    // Out of time: the execution is stopped before the caller deletes the job or runs the next
    // one (two copies must never write the new database at once).
    ports.run_jobs.cancel_execution(&execution).await?;
    for attempt in 1..=CANCEL_POLLS {
        if ports.run_jobs.get_execution(&execution).await? != ExecutionOutcome::Running {
            return Err(PortError::Unavailable {
                message: format!(
                    "job {} ({what}) did not finish in time; zcd stopped it",
                    job.job
                ),
            });
        }
        ports
            .pause
            .pause(
                JOB_PAUSE,
                &format!("waiting for {what} to stop ({attempt}/{CANCEL_POLLS})"),
            )
            .await;
    }
    Err(PortError::Unavailable {
        message: format!(
            "job {} ({what}) did not finish in time and still runs after zcd asked it to stop: \
             wait until its execution ends in the Cloud Run console, then run the command again",
            job.job
        ),
    })
}

async fn execution_log(
    ports: GraduatePorts<'_>,
    execution: &ExecutionName,
) -> Result<Vec<String>, PortError> {
    ports
        .run_jobs
        .execution_log(execution)
        .await
        .map_err(|err| match err {
            PortError::Unsupported { message } => PortError::FailedPrecondition {
                message: format!(
                    "zcd judges a database job by its log and cannot read it: {message}"
                ),
            },
            other => other,
        })
}

/// The results of the Firestore probe job in its log, in order: its JSON lines (`action`
/// `probe`) or the messages Cloud Logging shows for them (`probe: written`).
pub fn probe_results(log: &[String]) -> Vec<WriteProbe> {
    let word = |result: &str| match result {
        "written" => WriteProbe::Written,
        "denied" => WriteProbe::Denied,
        _ => WriteProbe::Failed,
    };
    log.iter()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('{') {
                let value: serde_json::Value = serde_json::from_str(line).ok()?;
                (value.get("action")?.as_str()? == "probe").then(|| {
                    word(
                        value
                            .get("result")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default(),
                    )
                })
            } else {
                line.strip_prefix("probe: ").map(|rest| word(rest.trim()))
            }
        })
        .collect()
}

/// The probe results with the times they came at the latest: one every `interval` from the
/// start of the job (each probe starts a little after that, so the time since the change is
/// never overstated), only those up to `now`.
pub fn probe_series(
    results: &[WriteProbe],
    started: SystemTime,
    interval: Duration,
    now: SystemTime,
) -> Vec<(SystemTime, WriteProbe)> {
    results
        .iter()
        .zip(0u32..)
        .map(|(result, n)| (started + interval * n, *result))
        .take_while(|(at, _)| *at <= now)
        .collect()
}

/// Deploys `template` as a new revision without traffic, waits until it is ready, then moves
/// all of the traffic to it. `Ok(Err(message))`: it did not become ready, and the traffic stays
/// on the previous revision.
async fn deploy_revision(
    ports: GraduatePorts<'_>,
    name: &ServiceName,
    mut template: RevisionTemplate,
    scaling: ServiceScalingWrite,
) -> Result<Result<(), String>, PortError> {
    let service = ports
        .run
        .get_service(name)
        .await?
        .ok_or_else(|| PortError::NotFound {
            resource: format!("service {} of {}", name.service, name.project),
        })?;
    let revision = free_revision_name(ports, name).await?;
    template.revision = Some(revision.clone());
    let keep: Vec<TrafficTarget> = service
        .latest_ready_revision
        .iter()
        .map(|current| TrafficTarget {
            revision: TrafficRevision::Named(current.clone()),
            percent: 100,
            tag: None,
        })
        .collect();
    ports
        .run
        .update_template(name, &template, &keep, scaling)
        .await?;
    if let Err(message) = wait_ready(ports, name, &revision).await? {
        return Ok(Err(message));
    }
    let all = [TrafficTarget {
        revision: TrafficRevision::Named(revision.clone()),
        percent: 100,
        tag: None,
    }];
    let moved = ports.run.set_traffic(name, &all).await?;
    if !moved.traffic.iter().any(|status| status.target == all[0]) {
        return Err(PortError::FailedPrecondition {
            message: format!(
                "the traffic of {} did not move to revision {revision}",
                name.service
            ),
        });
    }
    Ok(Ok(()))
}

/// `<service>-zcdm-<n>`: the first `n` no revision of the service has.
async fn free_revision_name(
    ports: GraduatePorts<'_>,
    name: &ServiceName,
) -> Result<String, PortError> {
    let taken: Vec<String> = ports
        .run
        .list_revisions(name)
        .await?
        .into_iter()
        .map(|revision| revision.name.revision)
        .collect();
    Ok((1..)
        .map(|n| format!("{}-zcdm-{n}", name.service))
        .find(|candidate| !taken.contains(candidate))
        .unwrap_or_default())
}

async fn wait_ready(
    ports: GraduatePorts<'_>,
    name: &ServiceName,
    revision: &str,
) -> Result<Result<(), String>, PortError> {
    let at = RevisionName {
        service: name.clone(),
        revision: revision.to_owned(),
    };
    for attempt in 1..=REVISION_POLLS {
        if let Some(found) = ports.run.get_revision(&at).await? {
            match found.readiness {
                RevisionReadiness::Ready => return Ok(Ok(())),
                RevisionReadiness::Failed { message } => return Ok(Err(message)),
                RevisionReadiness::Pending => {}
            }
        }
        ports
            .pause
            .pause(
                REVISION_PAUSE,
                &format!(
                    "waiting for revision {revision} to become ready ({attempt}/{REVISION_POLLS})"
                ),
            )
            .await;
    }
    Ok(Err("it did not become ready in 5 minutes".to_owned()))
}

/// Merges `zcd-maintenance=on` into the service's labels.
async fn set_maintenance_label(ports: GraduatePorts<'_>, name: &ServiceName) -> Result<(), Error> {
    let service = ports
        .run
        .get_service(name)
        .await?
        .ok_or_else(|| stopped(format!("service {} is gone", name.service)))?;
    if service.labels.get(LABEL_MAINTENANCE).map(String::as_str) == Some(MAINTENANCE_ON) {
        return Ok(());
    }
    let mut labels = service.labels.clone();
    labels.insert(LABEL_MAINTENANCE.to_owned(), MAINTENANCE_ON.to_owned());
    ports.run.set_labels(name, &labels).await?;
    Ok(())
}

async fn edit_project_policy(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    edit: impl Fn(&mut IamPolicy) -> bool + Send + Sync,
) -> Result<(), PortError> {
    for _ in 0..IAM_ATTEMPTS {
        let mut policy = ports.projects.get_iam_policy(project).await?;
        if !edit(&mut policy) {
            return Ok(());
        }
        match ports.projects.set_iam_policy(project, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(PortError::Conflict {
        resource: format!("IAM policy of projects/{project}"),
    })
}

async fn edit_bucket_policy(
    ports: GraduatePorts<'_>,
    bucket: &str,
    edit: impl Fn(&mut IamPolicy) -> bool + Send + Sync,
) -> Result<(), PortError> {
    for _ in 0..IAM_ATTEMPTS {
        let mut policy = ports.buckets.get_bucket_policy(bucket).await?;
        if !edit(&mut policy) {
            return Ok(());
        }
        match ports.buckets.set_bucket_policy(bucket, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(PortError::Conflict {
        resource: format!("IAM policy of gs://{bucket}"),
    })
}

async fn grant_project(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    role: &str,
    member: &Principal,
) -> Result<(), PortError> {
    edit_project_policy(ports, project, |policy| policy.add_member(role, member)).await
}

/// Replaces `from_role` of `member` by `to_role` in one policy write: one moment of change.
async fn swap_role(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    member: &Principal,
    from_role: &str,
    to_role: &str,
) -> Result<(), PortError> {
    edit_project_policy(ports, project, |policy| {
        let removed = policy.remove_member(from_role, member);
        let added = policy.add_member(to_role, member);
        removed || added
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(recipe: &str, database: &str) -> Manifest {
        let region = if recipe == "api-postgres-micro" {
            "region = \"us-central1\"\n"
        } else {
            ""
        };
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"shop\"\nrecipe = \"{recipe}\"\nproject = \"zcd-home-4f2a1c\"\n\
             {region}\n[graduate]\nceiling = 25\ndatabase = \"{database}\"\n"
        ))
        .expect("manifest")
    }

    fn setup(transfer: Transfer, maintenance: bool) -> Setup {
        let (recipe, database) = match transfer {
            Transfer::NoDatabase => ("static", "none"),
            Transfer::NeonStays => ("api-neon", "neon"),
            Transfer::NeonToCloudSql => ("api-neon", "cloud-sql"),
            Transfer::MicroToCloudSql => ("api-postgres-micro", "cloud-sql"),
            Transfer::Firestore => ("api-firestore", "firestore"),
            Transfer::CloudSqlToNeon => ("api-neon", "neon"),
        };
        Setup {
            transfer,
            manifest: Box::new(manifest(recipe, database)),
            old_region: "europe-west1".into(),
            new_region: "europe-west1".into(),
            old_account: "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
            new_account: "zcd-run@zcd-shop-9b8c7d.iam.gserviceaccount.com".into(),
            maintenance,
            filter: Some(FilterImages {
                old: "old@sha256:1".into(),
                new: "new@sha256:1".into(),
            }),
            page: Some("<p>back soon</p>".into()),
            postgres: None,
            firestore: None,
            planned_secs: 600,
            direction: Direction::Up,
        }
    }

    fn ids(steps: &[Step]) -> Vec<String> {
        steps.iter().map(|step| step.id().to_string()).collect()
    }

    const ALL: [Transfer; 5] = [
        Transfer::NoDatabase,
        Transfer::NeonStays,
        Transfer::NeonToCloudSql,
        Transfer::MicroToCloudSql,
        Transfer::Firestore,
    ];

    #[test]
    fn every_transfer_follows_the_recipe_and_micro_moves_only_to_cloud_sql() {
        for (recipe, database, transfer) in [
            ("static", "none", Transfer::NoDatabase),
            ("api-neon", "neon", Transfer::NeonStays),
            ("api-neon", "cloud-sql", Transfer::NeonToCloudSql),
            ("api-postgres-micro", "cloud-sql", Transfer::MicroToCloudSql),
            ("api-firestore", "firestore", Transfer::Firestore),
        ] {
            assert_eq!(Transfer::of(&manifest(recipe, database)), Ok(transfer));
        }
        // zcd.toml refuses these; the stage refuses them again.
        for other in [
            GraduateDatabase::Neon,
            GraduateDatabase::Firestore,
            GraduateDatabase::NoDatabase,
        ] {
            let mut micro = manifest("api-postgres-micro", "cloud-sql");
            if let Some(graduate) = micro.graduate.as_mut() {
                graduate.database = Some(other);
            }
            let refusal = Transfer::of(&micro).expect_err("refused");
            assert!(refusal.contains("only to cloud-sql"), "{refusal}");
        }
    }

    #[test]
    fn the_sequences_keep_the_order_of_maintenance_mode() {
        assert_eq!(
            ids(&sequence(&setup(Transfer::NoDatabase, false))),
            ["data-setup", "data-revoke-old-ci"]
        );
        assert_eq!(
            ids(&sequence(&setup(Transfer::NeonToCloudSql, true))),
            [
                "data-setup",
                "data-revoke-old-ci",
                "data-old-account-access",
                "data-page-secrets",
                "data-filter-on-old",
                "data-old-read-only",
                "data-probe-old-read-only",
                "restore-done",
                "data-verify",
                "data-new-read-only",
                "data-create-new-service",
                "data-old-service-to-new-db",
                "data-unpause-schedule",
            ]
        );
        assert_eq!(
            ids(&sequence(&setup(Transfer::Firestore, true))),
            [
                "data-setup",
                "data-revoke-old-ci",
                "data-old-account-access",
                "data-export-bucket",
                "data-page-secrets",
                "data-filter-on-old",
                "data-filter-on-new",
                "data-old-read-only",
                "data-probe-old-read-only",
                "restore-done",
                "data-verify",
                "data-new-read-only",
                "data-old-service-to-new-db",
            ]
        );
        assert_eq!(
            ids(&sequence(&setup(Transfer::Firestore, false))),
            [
                "data-setup",
                "data-revoke-old-ci",
                "data-old-account-access",
                "data-export-bucket",
                "restore-done",
                "data-old-service-to-new-db",
            ]
        );
    }

    #[test]
    fn step_ids_are_valid_and_unique_and_steps_round_trip() {
        for transfer in ALL {
            for maintenance in [true, false] {
                let steps = sequence(&setup(transfer, maintenance));
                let unique: std::collections::BTreeSet<_> = ids(&steps).into_iter().collect();
                assert_eq!(unique.len(), steps.len());
                for step in &steps {
                    assert_eq!(StepId::parse(step.id().as_str()), Ok(step.id()));
                    let json = serde_json::to_string(step).expect("encodes");
                    let back: Step = serde_json::from_str(&json).expect("decodes");
                    assert_eq!(&back, step);
                }
            }
        }
    }

    #[test]
    fn a_resumed_plan_lists_what_is_left_and_copies_again_until_compared() {
        let setup = setup(Transfer::NeonToCloudSql, true);
        let mut progress = Progress::start(
            "shop",
            Direction::Up,
            ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            BillingMode::Own,
            Timestamp::parse("2026-12-14T10:00:00Z").expect("time"),
        );
        let all = sequence(&setup);
        for (index, step) in all.iter().enumerate() {
            let left = remaining(&setup, &progress);
            assert_eq!(left[0].id().as_str(), "data-setup");
            // The first step left is always the one after the last done (or the copy again).
            let next = &all[index];
            let redo_copy = progress.is_done(STEP_RESTORE_DONE) && !progress.is_done(STEP_VERIFY);
            let expected = if index == 0 {
                &all[1]
            } else if redo_copy {
                &Step::Restore
            } else {
                next
            };
            if index > 0 {
                assert_eq!(&left[1], expected, "after {index} steps");
            }
            progress.mark_done(step.id());
        }
        assert_eq!(ids(&remaining(&setup, &progress)), ["data-setup"]);
    }

    #[test]
    fn an_edited_plan_is_refused() {
        let setup = setup(Transfer::NeonToCloudSql, true);
        let spec = |steps: Vec<Step>| GraduateSpec {
            app: "shop".into(),
            direction: Direction::Up,
            stage: Stage::Data,
            from_project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            steps: StageSteps::Data(steps),
            cost_lines: Vec::new(),
            warnings: Vec::new(),
        };
        let all = sequence(&setup);
        assert!(check_steps(&spec(all.clone()), &all).is_ok());
        let mut swapped = all.clone();
        swapped.swap(4, 5);
        assert!(check_steps(&spec(swapped.clone()), &swapped).is_err());
        let headless = all[1..].to_vec();
        assert!(check_steps(&spec(headless.clone()), &headless).is_err());
        let mut other = all.clone();
        other.push(Step::ExportBucket);
        assert!(check_steps(&spec(other.clone()), &other).is_err());
    }

    #[test]
    fn probe_lines_are_read_from_json_and_from_log_messages() {
        let log = [
            r#"{"action":"probe","result":"written","probe":1}"#.to_owned(),
            "probe: denied".to_owned(),
            "probe-done: not-written".to_owned(),
            r#"{"action":"probe-setup","result":"error"}"#.to_owned(),
            "probe: failed".to_owned(),
            "unrelated".to_owned(),
        ];
        assert_eq!(
            probe_results(&log),
            [WriteProbe::Written, WriteProbe::Denied, WriteProbe::Failed]
        );
        let start = SystemTime::UNIX_EPOCH;
        let series = probe_series(
            &probe_results(&log),
            start,
            PROBE_INTERVAL,
            start + Duration::from_secs(20),
        );
        assert_eq!(series.len(), 2, "the third probe is not due yet");
        assert_eq!(series[1].0, start + PROBE_INTERVAL);
    }

    #[test]
    fn the_copy_creates_extensions_as_the_admin_and_restores_as_the_app() {
        let script = copy_script();
        assert!(script.contains("pg_dump -Fc"));
        assert!(script.contains("DROP DATABASE IF EXISTS app WITH (FORCE)"));
        assert!(script.contains("CREATE DATABASE app OWNER app"));
        assert!(script.contains(r#"CREATE EXTENSION IF NOT EXISTS :"ext";"#));
        assert!(script.contains("--no-owner --no-acl --role=app"));
        assert!(script.contains(EXTENSION_LIST_EXCLUDE));
        assert!(script.contains(RESTORE_LIST_EXCLUDE));
        assert!(script.ends_with("echo 'zcd-pg copy-done'\n"));
        // An error of the restore ends the job before `copy-done` (`set -e`): nothing swallows it.
        // `-f`: the extension names of the dump are split by words, never expanded as globs.
        assert!(script.starts_with("set -euf\n"));
        assert!(neon_copy_script().starts_with("set -euf\n"));
        assert!(script.contains("--exit-on-error"), "{script}");
        assert!(!script.contains("||"), "{script}");
        let extensions = script.find("CREATE EXTENSION").expect("extensions");
        let restore = script.find("pg_restore -L").expect("restore");
        assert!(extensions < restore, "extensions before the restore");
        // Each DROP or CREATE DATABASE is a psql call of its own.
        for line in script.lines().filter(|line| line.contains(" DATABASE ")) {
            assert_eq!(line.matches("psql ").count(), 1, "{line}");
        }
        // No password in the script: the admin's comes from Secret Manager in the environment.
        assert_eq!(script.matches("PGPASSWORD=").count(), 1, "{script}");
        assert!(script.contains("export PGPASSWORD=\"$ZCD_ADMIN_PASSWORD\"\n"));
    }

    #[test]
    fn a_direct_connection_drops_the_neon_pooler() {
        let direct = sql_shell(UrlUse::Direct);
        assert!(direct.contains("sed 's/-pooler\\././'"), "{direct}");
        assert!(direct.contains("psql -X -q -v ON_ERROR_STOP=1"));
        assert!(!sql_shell(UrlUse::App).contains("pooler"));
    }

    #[test]
    fn connection_names_and_buckets() {
        let paid = ProjectId::parse("zcd-shop-9b8c7d").expect("project");
        assert_eq!(
            sql_connection(&paid, "europe-west1", "shop"),
            "zcd-shop-9b8c7d:europe-west1:zcd-shop"
        );
        assert_eq!(region_of("p:us-central1:i"), Some("us-central1"));
        assert_eq!(region_of("p"), None);
        assert_eq!(export_bucket(ProjectNumber(42)), "zcd-move-42");
        assert_eq!(bucket_location("eur3"), "eu");
        assert_eq!(bucket_location("nam5"), "us");
        assert_eq!(bucket_location("europe-west1"), "europe-west1");
        assert_eq!(major_of("POSTGRES_17"), Some(17));
        assert_eq!(major_of("MYSQL_8_0"), None);
    }
}
