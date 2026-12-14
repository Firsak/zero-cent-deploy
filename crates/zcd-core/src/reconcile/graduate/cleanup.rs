//! Stage `cleanup` of `zcd graduate` (needs `--confirm=<app>`): the redirect to the app's own
//! domain becomes permanent (301), and what the move left in both projects goes. Old data stays
//! unless `--delete-data=<app>`.
//!
//! The steps, in order (each recorded as it finishes, so `--resume` continues):
//!
//! 1. the 302 of the old site becomes a 301, but only when it points at the app's own domain
//!    and that domain's certificate is active; from then on `--abort` is refused (browsers keep a
//!    301 for good). A redirect to `*.web.app` and that of the preview stay 302;
//! 2. the maintenance schema of the new Cloud SQL database, when the switch stage left it to a
//!    busy database, and that of the old Postgres database (before its connection string goes);
//! 3. the old service's account loses its roles on the paid project; the database jobs of the
//!    move go in both projects;
//! 4. the old side as `zcd down` removes an app: its scheduled rebuilds, services (app and
//!    preview), secrets, images, own runtime account, and its CI identity in the old project
//!    (the provider too, when no other app shares it). Never the Hosting rules (the redirects
//!    stay at least a year), never the repository (it deploys to the paid project now), never
//!    data without `--delete-data`: the database VM of an `api-postgres-micro` app and its disk
//!    stay;
//! 5. the maintenance page secret and the filter image in both projects, the bucket of the
//!    Firestore export, the old project's guard topic when the guard runs in the paid project;
//! 6. with `--delete-data=<app>` the old data: in a shared Firestore `(default)` only the app's
//!    documents, found by collection group (other apps' documents of the same groups stay); in
//!    an isolated project every group of the app; the database VM of `api-postgres-micro` with
//!    its data disk. A Neon database is never touched.
//!
//! The pointer in the old project says `done` once the stage is finished.

use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::abort::{
    Recorded, delete_filter_parts, delete_move_jobs, down_ports, holds_old_roles, live_config,
    recorded, revoke_old_account, run_planned,
};
use super::create::{GUARD_IN_PROJECT, LABEL_GUARD, guard_topic, sql_instance_name};
use super::data::Transfer;
use super::data::back::{Back, back_setup};
use super::engine::{
    EngineError, EngineStep, OldProjectKillSwitch, StepDone, StepExecutor, StepRunner, TripCheck,
};
use super::firestore_groups::{self, Database as FsDatabase, DatabaseScope};
use super::progress::{
    DbWhich, Progress, ReadOnlyState, RedirectStatus, STEP_REDIRECT_301, StepId, parse_progress,
    progress_location,
};
use super::switch::{NewDatabase, account_of, drop_new_schema, find_service, taken_over};
use super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StagePlan, StageSteps,
};
use crate::ks_guard::{MirrorSource, Verdict, check_human};
use crate::manifest::Manifest;
use crate::plan::{
    ApplyError, CurrentState, Plan, PlanBody, PlanId, PlanStore, StateError, StateSnapshot,
    verify_for_apply,
};
use crate::ports::{PortError, Project, ProjectId, PublicImage, SiteId, UrlPattern};
use crate::reconcile::down::DownChange;
use crate::reconcile::firestore::DEFAULT_DATABASE;
use crate::reconcile::init::{HOST_ISOLATED, LABEL_HOST};
use crate::reconcile::postgres::{POSTGRES_REGISTRY, POSTGRES_REPOSITORY};

/// The certificate state of a custom domain Firebase serves with its own certificate.
const CERT_ACTIVE: &str = "CERT_ACTIVE";

/// A redirect of an old site that becomes permanent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permanent {
    pub site: String,
    /// The Hosting `regex` source of the redirect.
    pub source: String,
    /// Its destination on the app's own domain.
    pub location: String,
}

/// One step of the stage, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// Always first: the app's zcd.toml as the plan read it (the later steps need it).
    Setup { manifest: Box<Manifest> },
    /// The redirects of the old sites to the app's own domain become 301: after this the move
    /// cannot be aborted.
    PermanentRedirect { redirects: Vec<Permanent> },
    /// The maintenance schema of the new Cloud SQL database goes (the switch stage left it to a
    /// busy database).
    DropNewSchema { database: NewDatabase },
    /// The maintenance schema of the old Postgres database goes.
    DropOldSchema,
    /// The old service's account loses its roles on the paid project.
    RevokeOldAccount { account: String },
    /// The database jobs of the move go in both projects.
    DeleteMoveJobs,
    /// The app's old side as `zcd down` removes it, without its Hosting rules, repository and
    /// data (the database VM and its disk only with `--delete-data`).
    RemoveOldSide {
        changes: Vec<DownChange>,
        /// `--delete-data`: the database VM of `api-postgres-micro` goes with its data disk.
        #[serde(default)]
        delete_data: bool,
    },
    /// The maintenance page secret and the filter image go in both projects.
    DeleteFilterParts,
    /// The bucket of the Firestore export goes.
    DeleteExportBucket { bucket: String },
    /// The old project's guard topic goes: the guard runs in the paid project.
    DeleteGuardTopic { topic: String },
    /// `--delete-data`: the app's documents in the old Firestore `(default)`.
    DeleteFirestoreData {
        groups: Vec<String>,
        collections: Vec<String>,
        /// The old project is isolated: every group of the app goes at once.
        owned: bool,
    },
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        match self {
            Self::Setup { .. } => StepId::known("cleanup-setup"),
            Self::PermanentRedirect { .. } => StepId::known(STEP_REDIRECT_301),
            Self::DropNewSchema { .. } => StepId::known("cleanup-drop-new-schema"),
            Self::DropOldSchema => StepId::known("cleanup-drop-old-schema"),
            Self::RevokeOldAccount { .. } => StepId::known("cleanup-revoke-old-account"),
            Self::DeleteMoveJobs => StepId::known("cleanup-delete-move-jobs"),
            Self::RemoveOldSide { .. } => StepId::known("cleanup-remove-old-side"),
            Self::DeleteFilterParts => StepId::known("cleanup-delete-filter-parts"),
            Self::DeleteExportBucket { .. } => StepId::known("cleanup-delete-export-bucket"),
            Self::DeleteGuardTopic { .. } => StepId::known("cleanup-delete-guard-topic"),
            Self::DeleteFirestoreData { .. } => StepId::known("cleanup-delete-firestore-data"),
        }
    }

    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::Setup { manifest } => format!(
                "check both projects and record that the move of {} is cleaned up",
                manifest.name
            ),
            Self::PermanentRedirect { redirects } => format!(
                "make the redirect from the old address permanent (301) on site(s) {}; after \
                 this the move cannot be aborted, and browsers keep the redirect for good",
                redirects
                    .iter()
                    .map(|r| format!("{} → {}", r.site, r.location))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::DropNewSchema { .. } => {
                "drop the maintenance schema of the new database (the switch stage left it to a \
                 busy database)"
                    .to_owned()
            }
            Self::DropOldSchema => "drop the maintenance schema of the old database (its data \
                                    stays)"
                .to_owned(),
            Self::RevokeOldAccount { account } => {
                format!("remove the roles of {account} on the paid project")
            }
            Self::DeleteMoveJobs => {
                "delete the database jobs of the move in both projects".to_owned()
            }
            Self::RemoveOldSide { changes, .. } => format!(
                "delete the app's old side in the old project as `zcd down` would ({} \
                 change(s)); Hosting rules, the repository and the data stay",
                changes.len()
            ),
            Self::DeleteFilterParts => "delete the maintenance page secret and the maintenance \
                                        filter image in both projects"
                .to_owned(),
            Self::DeleteExportBucket { bucket } => {
                format!("delete the bucket gs://{bucket} of the Firestore export")
            }
            Self::DeleteGuardTopic { topic } => format!(
                "delete the unused Pub/Sub topic {topic} of the old project (the guard runs in \
                 the paid project)"
            ),
            Self::DeleteFirestoreData {
                owned: true,
                groups,
                ..
            } => format!(
                "delete ALL documents of the app's collection groups ({}) in the old Firestore \
                 database: this cannot be undone",
                groups.join(", ")
            ),
            Self::DeleteFirestoreData { collections, .. } => format!(
                "delete the app's documents (under {}) in the old shared Firestore database, \
                 found by collection group; other apps' documents stay: this cannot be undone",
                collections.join(", ")
            ),
        }
    }
}

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn touches_old_service(&self) -> bool {
        matches!(
            self,
            Self::PermanentRedirect { .. } | Self::RemoveOldSide { .. }
        )
    }

    fn irreversible(&self) -> bool {
        matches!(self, Self::PermanentRedirect { .. })
    }
}

/// Why the stage failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Port(#[from] PortError),
    #[error("{0}")]
    Refused(String),
}

impl From<super::abort::Error> for Error {
    fn from(err: super::abort::Error) -> Self {
        match err {
            super::abort::Error::Port(err) => Self::Port(err),
            super::abort::Error::Refused(text) => Self::Refused(text),
        }
    }
}

impl From<super::data::Error> for Error {
    fn from(err: super::data::Error) -> Self {
        match err {
            super::data::Error::Port(err) => Self::Port(err),
            other => Self::Refused(other.to_string()),
        }
    }
}

impl From<super::switch::Error> for Error {
    fn from(err: super::switch::Error) -> Self {
        match err {
            super::switch::Error::Port(err) => Self::Port(err),
            super::switch::Error::Refused(text) => Self::Refused(text),
        }
    }
}

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

/// `true` for the changes of `zcd down` the cleanup stage leaves out: the Hosting rules (the
/// redirects stay), the repository (it deploys to the paid project now), the Firestore database
/// as a whole (the cleanup deletes only the app's documents), and the database VM of
/// `api-postgres-micro` with its network unless its data goes too.
fn left_out(change: &DownChange, delete_vm: bool) -> bool {
    match change {
        DownChange::RemoveRoutes { .. }
        | DownChange::RemoveSchedule { .. }
        | DownChange::UnprotectDatabase { .. }
        | DownChange::DeleteDatabase { .. }
        | DownChange::ExportCloudSql { .. }
        | DownChange::UnprotectCloudSql { .. }
        | DownChange::DeleteCloudSql { .. } => true,
        DownChange::KeepDataDisk { .. }
        | DownChange::DeleteVm { .. }
        | DownChange::DeleteDataDisk { .. }
        | DownChange::DeleteAddress { .. }
        | DownChange::DeleteFirewall { .. }
        | DownChange::RemoveVmGrant { .. }
        | DownChange::DeleteSubnet { .. }
        | DownChange::DeleteNetwork { .. } => !delete_vm,
        DownChange::DeleteServiceAccount { account_id } => {
            !delete_vm && account_id.starts_with("zcd-pg-")
        }
        _ => false,
    }
}

/// Refuses while the kill switch of either project is tripped or untrustworthy (exit 20/21).
async fn check_guards(
    ports: GraduatePorts<'_>,
    projects: [&Project; 2],
) -> Result<(), GraduateError> {
    for project in projects {
        let verdict = check_human(
            ports.objects,
            MirrorSource::of(&project.labels, ports.run, ports.projects),
            &project.id,
            project.number,
        )
        .await;
        if verdict != Verdict::Clear {
            return Err(GraduateError::Guard(verdict));
        }
    }
    Ok(())
}

/// Plans the stage, or says it has nothing left to do.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.clone();
    let Recorded { from, to, progress } = recorded(ports, manifest).await?;
    if progress.direction != Direction::Up {
        return Err(refused(format!(
            "the move of {app} recorded in {} is a downgrade: run `zcd downgrade`",
            from.id
        )));
    }
    if progress.stage_finished(Stage::Cleanup) {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Cleanup,
            reason: format!("the move of {app} to {} is cleaned up", to.id),
        });
    }
    if !progress.stage_finished(Stage::Switch) {
        return Err(refused(format!(
            "the switch stage of {app} is not finished: run `zcd graduate {app} --stage switch` \
             first"
        )));
    }
    match &request.confirm {
        Some(name) if name == &app => {}
        Some(name) => {
            return Err(refused(format!(
                "--confirm={name} does not name this app: repeat its name, --confirm={app}"
            )));
        }
        None => {
            return Err(refused(format!(
                "the cleanup stage deletes the old services, secrets, images and accounts of \
                 {app} in {}, and may make the redirect permanent: run `zcd graduate {app} \
                 --stage cleanup --confirm={app}`",
                from.id
            )));
        }
    }
    let delete_data = match &request.delete_data {
        None => false,
        Some(name) if name == &app => true,
        Some(name) => {
            return Err(refused(format!(
                "--delete-data={name} does not name this app: repeat its name, \
                 --delete-data={app}"
            )));
        }
    };
    check_guards(ports, [&from, &to]).await?;
    let transfer = Transfer::of(manifest).ok();
    let mut steps = vec![Step::Setup {
        manifest: Box::new(manifest.clone()),
    }];
    let mut warnings = Vec::new();

    // 1. 302 → 301 to the app's own domain with an active certificate.
    if let Some(domain) = manifest.graduate.as_ref().and_then(|g| g.domain.clone()) {
        let certified = ports
            .hosting
            .get_custom_domain(&SiteId(to.id.to_string()), &domain)
            .await?
            .is_some_and(|found| {
                !found.is_deleted()
                    && found.cert_state == CERT_ACTIVE
                    && found.ownership_state != "OWNERSHIP_MISMATCH"
            });
        let mut redirects = Vec::new();
        for recorded in &progress.redirects {
            if recorded.status != RedirectStatus::Found {
                continue;
            }
            let Some((source, location)) = recorded.rule.split_once(' ') else {
                continue;
            };
            if location.starts_with(&format!("https://{domain}/")) {
                let config = live_config(ports, &SiteId(recorded.site.clone()))
                    .await?
                    .unwrap_or_default();
                let rules = taken_over(&config, &app, &route_path(manifest));
                if !rules.is_empty() {
                    warnings.push(format!(
                        "site {} now also serves other rules on the app's path ({}): its \
                         redirect stays temporary (302), a permanent one would take those over \
                         for good",
                        recorded.site,
                        rules.join("; ")
                    ));
                    continue;
                }
                redirects.push(Permanent {
                    site: recorded.site.clone(),
                    source: source.to_owned(),
                    location: location.to_owned(),
                });
            }
        }
        if !redirects.is_empty() {
            if certified {
                steps.push(Step::PermanentRedirect { redirects });
            } else {
                warnings.push(format!(
                    "the certificate of {domain} is not active yet: the redirect from the old \
                     address stays 302; run the cleanup stage again later to make it permanent"
                ));
            }
        }
    }
    if progress
        .redirects
        .iter()
        .any(|r| r.status == RedirectStatus::Found)
    {
        warnings.push(
            "redirects to a *.web.app address and that of the preview stay temporary (302); \
             they and the old sites are kept, Google advises at least a year"
                .to_owned(),
        );
    }

    // 2. The maintenance schemas.
    let new_db_pending = progress
        .maintenance
        .db
        .iter()
        .any(|db| db.which == DbWhich::New && db.state != ReadOnlyState::Dropped);
    let postgres = matches!(
        transfer,
        Some(Transfer::NeonToCloudSql | Transfer::MicroToCloudSql)
    );
    if postgres && new_db_pending {
        steps.push(Step::DropNewSchema {
            database: new_database(ports, &to.id, &app).await?,
        });
    }
    let old_db_pending = progress
        .maintenance
        .db
        .iter()
        .any(|db| db.which == DbWhich::Old && db.state != ReadOnlyState::Dropped);
    let old_service = find_service(ports, &from.id, &app).await?;
    if postgres && old_db_pending && old_service.is_some() {
        steps.push(Step::DropOldSchema);
    }

    // 3. The old account's access, the jobs.
    if let Some(old) = &old_service {
        let account = account_of(ports, old).await?;
        if holds_old_roles(ports, &to.id, &app, &account).await? {
            steps.push(Step::RevokeOldAccount { account });
        }
    }
    steps.push(Step::DeleteMoveJobs);

    // 4. The old side.
    let delete_vm = delete_data && transfer == Some(Transfer::MicroToCloudSql);
    let (spec, notes) =
        super::super::down::planned_changes(down_ports(ports), &from.id, &app, delete_vm, true)
            .await
            .map_err(|err| refused(err.to_string()))?;
    let changes: Vec<DownChange> = spec
        .changes
        .into_iter()
        .filter(|change| !left_out(change, delete_vm))
        .collect();
    if !changes.is_empty() {
        steps.push(Step::RemoveOldSide {
            changes,
            delete_data: delete_vm,
        });
    }
    warnings.extend(
        notes
            .into_iter()
            .filter(|note| !note.contains("Asset") && !note.contains("Firestore")),
    );

    // 5. Filter, export bucket, guard topic.
    steps.push(Step::DeleteFilterParts);
    let bucket = super::data::export_bucket(to.number);
    if let Some(found) = ports.buckets.get_bucket(&bucket).await? {
        match super::sql_teardown::check_owned(&found, to.number, &app) {
            Ok(()) => steps.push(Step::DeleteExportBucket { bucket }),
            Err(err) => warnings.push(err.to_string()),
        }
    }
    if to.labels.get(LABEL_GUARD).map(String::as_str) == Some(GUARD_IN_PROJECT) {
        let topic = guard_topic(&from.id, &app);
        if ports.pubsub.get_topic(&topic).await?.is_some() {
            steps.push(Step::DeleteGuardTopic { topic: topic.topic });
        }
    }

    // 6. The old data.
    let owned = from.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED);
    match transfer {
        Some(Transfer::Firestore) if delete_data => {
            let collections = manifest
                .graduate
                .as_ref()
                .map(|graduate| graduate.firestore_collections.clone())
                .unwrap_or_default();
            steps.push(Step::DeleteFirestoreData {
                groups: progress.collections.clone(),
                collections,
                owned,
            });
        }
        Some(Transfer::Firestore) => warnings.push(format!(
            "the old Firestore data of {app} stays in {}; `--delete-data={app}` deletes the \
             app's documents (by collection group: other apps' documents stay)",
            from.id
        )),
        Some(Transfer::MicroToCloudSql) if !delete_vm => warnings.push(format!(
            "the database VM of {app} and its data disk stay in {}; `--delete-data={app}` \
             deletes them",
            from.id
        )),
        Some(Transfer::NeonToCloudSql) => warnings.push(format!(
            "the Neon database of {app} is never touched: delete it in the Neon console when \
             you no longer need it"
        )),
        _ => {}
    }

    let left: Vec<Step> = steps
        .into_iter()
        .filter(|step| matches!(step, Step::Setup { .. }) || !progress.is_done(step.id().as_str()))
        .collect();
    let spec = GraduateSpec {
        app,
        direction: Direction::Up,
        stage: Stage::Cleanup,
        from_project: from.id,
        to_project: to.id,
        steps: StageSteps::Cleanup(left),
        cost_lines: Vec::new(),
        warnings,
    };
    let snapshot = snapshot(ports, &spec).await?;
    Ok(StageOutcome::Planned(StagePlan { spec, snapshot }))
}

/// How jobs reach the new Cloud SQL database (as the switch stage plans it).
async fn new_database(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    app: &str,
) -> Result<NewDatabase, GraduateError> {
    let name = sql_instance_name(to, app);
    let instance = ports.cloudsql.get_instance(&name).await?.ok_or_else(|| {
        refused(format!(
            "Cloud SQL instance {} of {to} is gone",
            name.instance
        ))
    })?;
    let service = find_service(ports, to, app)
        .await?
        .ok_or_else(|| refused(format!("service {app} of {to} is gone")))?;
    let major = instance
        .database_version
        .strip_prefix("POSTGRES_")
        .and_then(|major| major.parse::<u32>().ok())
        .ok_or_else(|| {
            refused(format!(
                "Cloud SQL instance {} runs {}, not POSTGRES_<major>",
                name.instance, instance.database_version
            ))
        })?;
    let image = PublicImage {
        registry: POSTGRES_REGISTRY.to_owned(),
        repository: POSTGRES_REPOSITORY.to_owned(),
        tag: format!("{major}-alpine"),
    };
    let digest = ports.registry.tag_digest(&image).await?;
    Ok(NewDatabase::CloudSql {
        connection: instance.connection_name,
        region: service.name.region.clone(),
        image: format!("{image}@{digest}"),
        account: account_of(ports, &service).await?,
    })
}

#[derive(Serialize)]
struct Digest<'a> {
    done_steps: &'a [StepId],
    old_sites: Vec<(String, Option<String>)>,
    old_services: Vec<String>,
}

/// What a cleanup plan depends on: the steps recorded so far, the releases of the old sites and
/// the old services.
async fn snapshot(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
) -> Result<StateSnapshot, GraduateError> {
    let number = ports
        .projects
        .get_project(&spec.to_project)
        .await?
        .ok_or_else(|| refused(format!("project {} is gone", spec.to_project)))?
        .number;
    let at = progress_location(number);
    let progress = match ports.objects.read(&at).await? {
        Some(stored) => parse_progress(&at, &stored.bytes)?,
        None => return Err(refused("the progress object of the move is gone")),
    };
    let mut old_sites = Vec::new();
    for site in ports.hosting.list_sites(&spec.from_project).await? {
        let release = ports
            .hosting
            .current_release(&site.id)
            .await?
            .and_then(|release| release.version.map(|version| version.0));
        old_sites.push((site.id.0, release));
    }
    let mut old_services: Vec<String> = ports
        .run
        .list_services(&spec.from_project)
        .await?
        .into_iter()
        .map(|service| service.name.service)
        .collect();
    old_services.sort();
    StateSnapshot::of(&Digest {
        done_steps: &progress.done_steps,
        old_sites,
        old_services,
    })
    .map_err(|err| refused(err.to_string()))
}

struct CleanupState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for CleanupState<'_> {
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
        snapshot(self.ports, spec).await.map_err(|err| match err {
            GraduateError::Port(err) => StateError::Port(err),
            other => StateError::Encode(other.to_string()),
        })
    }
}

/// An edited plan cannot do more than a cleanup: no deletion outside the old project, no
/// Hosting rule but the redirect it makes permanent, no data without the flag's steps.
fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    let old = format!("projects/{}/", spec.from_project);
    for step in steps {
        match step {
            Step::RemoveOldSide {
                changes,
                delete_data,
            } => {
                for change in changes {
                    // What the plan leaves out, the database VM and its disk too without
                    // `--delete-data`; never a Cloud SQL instance, Hosting rules or the schedule.
                    if left_out(change, *delete_data) {
                        return Err(reject(format!("it would run {change:?}")));
                    }
                    if let DownChange::DeleteService { service } = change
                        && !service.starts_with(&old)
                    {
                        return Err(reject(format!("it deletes service {service}")));
                    }
                }
            }
            Step::PermanentRedirect { redirects }
                if redirects.iter().any(|r| {
                    !r.source.starts_with("^/") || !r.location.starts_with("https://")
                }) =>
            {
                return Err(reject(
                    "it redirects outside the app's addresses".to_owned(),
                ));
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
    let (from_id, to_id) = (&spec.from_project, &spec.to_project);
    super::abort::route_quota(ports, from_id, to_id);
    let get = |id: &ProjectId| {
        let id = id.clone();
        async move {
            ports
                .projects
                .get_project(&id)
                .await?
                .ok_or_else(|| refused(format!("project {id} is gone")))
        }
    };
    let from = get(from_id).await?;
    let to = get(to_id).await?;
    check_guards(ports, [&from, &to]).await?;
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &CleanupState { ports },
        now,
    )
    .await?;
    store.remove(id).map_err(ApplyError::Store)?;
    let at = progress_location(to.number);
    let stored = ports
        .objects
        .read(&at)
        .await?
        .ok_or_else(|| refused("the progress object of the move is gone"))?;
    let observed = parse_progress(&at, &stored.bytes)?;
    let manifest = match steps.first() {
        Some(Step::Setup { manifest }) if manifest.name == spec.app => (**manifest).clone(),
        _ => {
            return Err(refused(
                "the plan is not one zcd made: its first step is not the setup of the cleanup",
            ));
        }
    };
    let setup = if steps.iter().any(|step| matches!(step, Step::DropOldSchema)) {
        Some(
            back_setup(
                ports,
                &manifest,
                from_id,
                to_id,
                to.number,
                &observed.collections,
            )
            .await?,
        )
    } else {
        None
    };
    let trip = OldProjectKillSwitch {
        objects: ports.objects,
        run: ports.run,
        project: from_id,
        number: from.number,
    };
    let mut runner = StepRunner::open(ports.objects, at, &trip, ports.clock, observed).await?;
    runner.recordable();
    let mut executor = Executor {
        ports,
        store,
        spec,
        manifest: &manifest,
        from: &from,
        to: &to,
        setup: setup.as_ref(),
        trip: &trip,
        now,
    };
    let result = runner.run_stage(Stage::Cleanup, steps, &mut executor).await;
    let lines = runner
        .lines()
        .iter()
        .map(|line| format!("done: {line}"))
        .collect();
    result.map_err(|err| engine_error(err, &spec.app))?;
    Ok(lines)
}

fn engine_error(err: EngineError<Error>, app: &str) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Step { step, error } => refused(format!(
            "step {step} failed: {error}; the steps before it are done, run `zcd graduate {app} \
             --stage cleanup --resume --confirm={app}` to plan the rest"
        )),
        other => refused(other.to_string()),
    }
}

struct Executor<'a, 'p> {
    ports: GraduatePorts<'a>,
    store: &'a dyn PlanStore,
    spec: &'p GraduateSpec,
    manifest: &'p Manifest,
    from: &'p Project,
    to: &'p Project,
    setup: Option<&'p super::data::Setup>,
    trip: &'p dyn TripCheck,
    now: SystemTime,
}

#[async_trait]
impl StepExecutor<Step> for Executor<'_, '_> {
    type Error = Error;

    async fn run(&mut self, step: &Step, _progress: &Progress) -> Result<StepDone, Error> {
        let ports = self.ports;
        let app = self.spec.app.as_str();
        let (from, to) = (&self.from.id, &self.to.id);
        match step {
            Step::Setup { .. } => Ok(StepDone::line(step.describe())),
            Step::PermanentRedirect { redirects } => {
                let verdict = self.trip.verdict().await;
                if verdict != Verdict::Clear {
                    return Err(Error::Refused(format!(
                        "the kill switch of {from} says: {verdict}; the old site is left as it is"
                    )));
                }
                let mut lines = Vec::new();
                for permanent in redirects {
                    lines.push(make_permanent(ports, permanent, self.manifest).await?);
                }
                let sites: Vec<String> = redirects.iter().map(|r| r.site.clone()).collect();
                Ok(
                    StepDone::line(lines.join("; ")).with_update(move |progress| {
                        for recorded in &mut progress.redirects {
                            if sites.contains(&recorded.site) {
                                recorded.status = RedirectStatus::MovedPermanently;
                            }
                        }
                    }),
                )
            }
            Step::DropNewSchema { database } => {
                Ok(drop_new_schema(ports, self.spec, database).await?)
            }
            Step::DropOldSchema => {
                let setup = self
                    .setup
                    .ok_or_else(|| Error::Refused(format!("{app} has no service in {from}")))?;
                let back = Back::new(
                    ports,
                    self.store,
                    setup,
                    from,
                    to,
                    (self.from.number, self.to.number),
                );
                Ok(back.drop_old_schema().await?)
            }
            Step::RevokeOldAccount { account } => {
                revoke_old_account(ports, to, app, account).await?;
                Ok(StepDone::line(step.describe()))
            }
            Step::DeleteMoveJobs => {
                let deleted = delete_move_jobs(ports, self.setup, from, to, app).await?;
                Ok(StepDone::line(format!(
                    "deleted {deleted} database job(s) of the move"
                )))
            }
            Step::RemoveOldSide {
                changes,
                delete_data,
            } => {
                let done = run_planned(ports, from, app, *delete_data, changes, self.now).await?;
                Ok(StepDone::line(if done.is_empty() {
                    "the old side was gone already".to_owned()
                } else {
                    done.join("; ")
                }))
            }
            Step::DeleteFilterParts => {
                let lines = delete_filter_parts(ports, self.manifest, self.from, self.to).await?;
                Ok(StepDone::line(if lines.is_empty() {
                    "no maintenance page secret or filter image of the move is left".to_owned()
                } else {
                    lines.join("; ")
                }))
            }
            Step::DeleteExportBucket { bucket } => {
                super::abort::check_export_bucket(bucket, self.to.number)?;
                match ports.buckets.delete_bucket(bucket).await {
                    Ok(()) | Err(PortError::NotFound { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
                Ok(StepDone::line(step.describe()))
            }
            Step::DeleteGuardTopic { topic } => {
                let name = guard_topic(from, app);
                if &name.topic != topic {
                    return Err(Error::Refused(format!("topic {topic} is not the guard's")));
                }
                match ports.pubsub.delete_topic(&name).await {
                    Ok(()) | Err(PortError::NotFound { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
                Ok(StepDone::line(step.describe()))
            }
            Step::DeleteFirestoreData {
                groups,
                collections,
                owned,
            } => {
                let scope = if *owned {
                    DatabaseScope::OwnedByApp
                } else {
                    DatabaseScope::Shared
                };
                let deleted = firestore_groups::delete_app_data(
                    ports.firestore_data,
                    FsDatabase {
                        project: from,
                        name: DEFAULT_DATABASE,
                    },
                    groups,
                    collections,
                    scope,
                )
                .await?;
                Ok(StepDone::line(match deleted {
                    firestore_groups::Deleted::Documents(count) => format!(
                        "deleted {count} document(s) of {app} in the Firestore database of {from}"
                    ),
                    firestore_groups::Deleted::Groups(groups) => format!(
                        "deleted the collection groups {} in the Firestore database of {from}",
                        groups.join(", ")
                    ),
                }))
            }
        }
    }
}

/// The path of the app on its old sites (`[route].path`, `/` without a route).
fn route_path(manifest: &Manifest) -> String {
    manifest
        .route
        .as_ref()
        .map_or_else(|| "/".to_owned(), |route| route.path.clone())
}

/// The redirect of `permanent` on its site becomes a 301, in a new version with everything
/// else of the live config. Refused while the site serves other rules on the app's path: a 301
/// would take them over for good.
async fn make_permanent(
    ports: GraduatePorts<'_>,
    permanent: &Permanent,
    manifest: &Manifest,
) -> Result<String, Error> {
    let site = SiteId(permanent.site.clone());
    let Some(live) = live_config(ports, &site).await? else {
        return Err(Error::Refused(format!(
            "Hosting site {} serves no version zcd can read",
            site.0
        )));
    };
    let rules = taken_over(&live, &manifest.name, &route_path(manifest));
    if !rules.is_empty() {
        return Err(Error::Refused(format!(
            "site {} serves other rules on the app's path ({}): its redirect stays 302",
            site.0,
            rules.join("; ")
        )));
    }
    let pattern = UrlPattern::Regex(permanent.source.clone());
    let mut wanted = live.clone();
    let mut found = false;
    for rule in &mut wanted.redirects {
        if rule.pattern == pattern && rule.location == permanent.location {
            rule.status_code = 301;
            found = true;
        }
    }
    if !found {
        return Err(Error::Refused(format!(
            "site {} has no redirect {} to {}: it changed since the switch stage",
            site.0, permanent.source, permanent.location
        )));
    }
    if wanted == live {
        return Ok(format!(
            "site {} redirects {} permanently already",
            site.0, permanent.source
        ));
    }
    let version = ports.hosting.create_version(&site, &wanted).await?;
    ports.hosting.release(&site, &version).await?;
    Ok(format!(
        "site {} redirects {} to {} permanently (301)",
        site.0, permanent.source, permanent.location
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(steps: Vec<Step>) -> (GraduateSpec, Vec<Step>) {
        let project = |id: &str| ProjectId::parse(id).expect("project");
        (
            GraduateSpec {
                app: "shop".into(),
                direction: Direction::Up,
                stage: Stage::Cleanup,
                from_project: project("zcd-home-4f2a1c"),
                to_project: project("zcd-shop-9b8c7d"),
                steps: StageSteps::Cleanup(steps.clone()),
                cost_lines: Vec::new(),
                warnings: Vec::new(),
            },
            steps,
        )
    }

    /// An edited plan cannot delete the database VM or its disk without `--delete-data`, nor a
    /// Cloud SQL instance at all.
    #[test]
    fn the_old_sides_data_goes_only_with_the_flag() {
        let vm = DownChange::DeleteVm {
            zone: "europe-west1-b".into(),
            instance: "zcd-pg-shop".into(),
        };
        let disk = DownChange::DeleteDataDisk {
            zone: "europe-west1-b".into(),
            disk: "zcd-pg-shop-data".into(),
            size_gb: 10,
        };
        let sql = DownChange::DeleteCloudSql {
            instance: "zcd-shop".into(),
        };
        for (change, delete_data, allowed) in [
            (vm.clone(), false, false),
            (disk.clone(), false, false),
            (vm, true, true),
            (disk, true, true),
            (sql.clone(), false, false),
            (sql, true, false),
        ] {
            let (spec, steps) = spec(vec![Step::RemoveOldSide {
                changes: vec![change.clone()],
                delete_data,
            }]);
            assert_eq!(
                check_steps(&spec, &steps).is_ok(),
                allowed,
                "{change:?} with --delete-data {delete_data}"
            );
        }
    }
}
