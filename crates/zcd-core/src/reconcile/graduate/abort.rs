//! `--abort` of `zcd graduate`: takes the move back while no user can have written to the new
//! database (until the switch stage lifts its read-only mode, or the cleanup stage makes the
//! redirect permanent; [`abort_allowed`]).
//!
//! The steps, in order (each recorded as it finishes, so a second `--abort` continues):
//!
//! 1. maintenance mode back on the old side ([`abort_sequence`]): read-only mode of the old
//!    database lifted while the maintenance filter still stands in front of both services, a
//!    write probe that must see the old database take writes, then one revision of the old
//!    service on the old database without the filter (the environment of its revision from
//!    before maintenance mode). The filter never leaves the old service before it points at the
//!    old database again: a write through it would otherwise reach the new database, which the
//!    abort throws away;
//! 2. the 302 on every old site goes, and the app's rewrites there come back (from the version
//!    the site served before the redirect); a custom domain the create stage bound on the new
//!    site next to the old one goes there. A domain the switch stage moved (or began to move)
//!    comes back the way it went: bound on the old site while the new one serves it, the DNS
//!    records Firebase asks for there, then deleted on the new site;
//! 3. the old CI may deploy again, the old scheduled rebuilds resume, the old services lose
//!    `zcd-graduated-to`, and the repository goes back to the old project (zcd.toml and the
//!    workflow, for the person to commit and push);
//! 4. the new side goes: the paid project's jobs, services, secrets, images, runtime account and
//!    CI identity (the logic of `zcd down`), its spend cap, the jobs and the export bucket of
//!    the move, the maintenance page and filter image in both projects, the old account's access
//!    to the paid project. The Cloud SQL instance goes without a flag while the move never
//!    restored into it (it is empty); with a copy in it only with `--delete-data=<app>` (export
//!    first), else it stays with its monthly price in the plan. A Firestore copy in the paid
//!    project stays without `--delete-data`;
//! 5. the pointer in the old project says `create` again: the paid project, its budget and
//!    guard stay, and the move starts again from there.
//!
//! The run ends with [`Progress::finish_abort`]: the next move starts with nothing done.

use std::collections::BTreeMap;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::create::{admin_secret, app_password_secret, spend_cap_display_name, sql_instance_name};
use super::data::Transfer;
use super::data::back::{Back, back_setup};
use super::engine::{
    EngineError, EngineStep, OldProjectKillSwitch, StepDone, StepExecutor, StepRunner, TripCheck,
};
use super::filter::{FILTER_PACKAGE, page_secret};
use super::labels::LABEL_MAINTENANCE;
use super::maintenance_model::{DataMove, MaintenanceStep, abort_sequence};
use super::progress::{
    self, PointerStage, Progress, RedirectStatus, STEP_RESTORE_DONE, StepId, abort_allowed,
    parse_progress, pointer_location, progress_location, write_pointer,
};
use super::switch::redirect_rule;
use super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, StageOutcome,
    StagePlan, StageSteps, sql_teardown,
};
use crate::changes::ChangeSet;
use crate::killswitch_image::{KILLSWITCH_REGION, system_repository};
use crate::ks_guard::Verdict;
use crate::ks_state::Timestamp;
use crate::manifest::{LABEL_PROJECT, Manifest};
use crate::plan::{
    ApplyError, CurrentState, Plan, PlanBody, PlanId, PlanStore, StateError, StateSnapshot,
    verify_for_apply,
};
use crate::ports::{
    BillingAccountId, BudgetName, HostingConfig, PortError, Principal, Project, ProjectId,
    ProjectNumber, QuotaRoutes, RepositoryName, Rewrite, RewriteTarget, RunJobName, SecretName,
    SiteId, UrlPattern,
};
use crate::preview::preview_service_name;
use crate::reconcile::down::{
    DownChange, DownError, DownPorts, DownSpec, planned_changes, run_changes,
};
use crate::reconcile::firestore::ROLE_DATASTORE_USER;
use crate::reconcile::init::{DEFAULT_REGION, HOST_ISOLATED, LABEL_HOST, LABEL_REGION};
use crate::reconcile::neon::database_secret;
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;

/// Roles the data and switch stages give the old service's account on the paid project.
pub(super) const OLD_ACCOUNT_ROLES: [&str; 3] = [
    "roles/cloudsql.client",
    "roles/datastore.viewer",
    ROLE_DATASTORE_USER,
];

/// The Cloud Run jobs of a move (`zcd-<app>-<purpose>`), in either project.
pub(super) const MOVE_JOBS: [&str; 15] = [
    "pg-survey",
    "pg-on-old",
    "pg-probe-old",
    "pg-off-old",
    "pg-drop-old",
    "pg-copy",
    "pg-verify-old",
    "pg-verify-new",
    "pg-on-new",
    "pg-probe-new",
    "pg-drop-new",
    "sql-roles",
    "switch-sql",
    "fs-probe",
    "probe",
];

/// One step of `--abort`, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// Always first: the app's zcd.toml as the plan read it (the later steps need it).
    Setup { manifest: Box<Manifest> },
    /// A step of maintenance mode taken back ([`abort_sequence`]).
    Maintenance { maintenance: MaintenanceStep },
    /// The maintenance schema of the old Postgres database goes (its triggers do nothing by
    /// now); a busy database keeps it.
    DropOldSchema,
    /// The 302 on an old site goes, and the app's rewrites there come back.
    RedirectBack {
        site: String,
        preview: bool,
        /// The Hosting `regex` source of the redirect.
        source: String,
    },
    /// The custom domain the create stage bound on the new site next to the old one goes there.
    UnbindNewDomain { domain: String, site: String },
    /// The custom domain the switch stage moved (or began to move) to the new site comes back
    /// to the old one the way it went: bound on the old site while the new one still serves it,
    /// exactly the DNS records Firebase asks for there (with backups), then deleted on the new
    /// site with the TXT records zcd wrote for it.
    MoveDomainBack {
        domain: String,
        /// The old site.
        site: String,
        /// The new site it leaves.
        paid_site: String,
    },
    /// The old CI's grants are back (its deploy role on the old services among them).
    RestoreOldCi,
    /// The old scheduled rebuilds resume.
    ResumeOldJobs { jobs: Vec<String> },
    /// The old services lose `zcd-graduated-to`: deploys there work again.
    UnmarkOldServices,
    /// The repository back to the old project.
    RevertRepo { changes: ChangeSet },
    /// The paid project's scheduled rebuild jobs go.
    DeletePaidJobs { jobs: Vec<String> },
    /// The Cloud SQL instance goes: exported first when it holds a copy (`--delete-data`).
    DeleteCloudSql { instance: String, export: bool },
    /// The new side in the paid project goes, as `zcd down` removes an app there.
    RemoveNewSide { changes: Vec<DownChange> },
    /// The spend cap budget of the paid project goes.
    DeleteSpendCap { budget: String },
    /// The Cloud Run jobs of the move go in both projects.
    DeleteMoveJobs,
    /// The old service's account loses its roles on the paid project.
    RevokeOldAccount { account: String },
    /// The maintenance page secret and the filter image go in both projects.
    DeleteFilterParts,
    /// The bucket of the Firestore export goes.
    DeleteExportBucket { bucket: String },
    /// The pointer in the old project says `create` again.
    Pointer,
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        match self {
            Self::Setup { .. } => StepId::known("abort-setup"),
            Self::Maintenance { maintenance } => maintenance.id(),
            Self::DropOldSchema => StepId::known("abort-drop-old-schema"),
            Self::RedirectBack { site, preview, .. } => {
                let kind = if *preview {
                    "abort-redirect-back-preview"
                } else {
                    "abort-redirect-back"
                };
                site_step(kind, site)
            }
            Self::UnbindNewDomain { .. } => StepId::known("abort-unbind-new-domain"),
            Self::MoveDomainBack { .. } => StepId::known("abort-move-domain-back"),
            Self::RestoreOldCi => StepId::known("abort-restore-old-ci"),
            Self::ResumeOldJobs { .. } => StepId::known("abort-resume-old-jobs"),
            Self::UnmarkOldServices => StepId::known("abort-unmark-old-services"),
            Self::RevertRepo { .. } => StepId::known("abort-revert-repo"),
            Self::DeletePaidJobs { .. } => StepId::known("abort-delete-paid-jobs"),
            Self::DeleteCloudSql { .. } => StepId::known("abort-delete-cloud-sql"),
            Self::RemoveNewSide { .. } => MaintenanceStep::RemoveNewService.id(),
            Self::DeleteSpendCap { .. } => StepId::known("abort-delete-spend-cap"),
            Self::DeleteMoveJobs => StepId::known("abort-delete-move-jobs"),
            Self::RevokeOldAccount { .. } => StepId::known("abort-revoke-old-account"),
            Self::DeleteFilterParts => StepId::known("abort-delete-filter-parts"),
            Self::DeleteExportBucket { .. } => StepId::known("abort-delete-export-bucket"),
            Self::Pointer => StepId::known("abort-pointer"),
        }
    }

    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::Setup { manifest } => format!(
                "record that the move of {} is being taken back",
                manifest.name
            ),
            Self::Maintenance { maintenance } => maintenance.describe(),
            Self::DropOldSchema => "drop the maintenance schema of the old database (it does \
                                    nothing by now; a busy database keeps it)"
                .to_owned(),
            Self::RedirectBack { site, source, .. } => format!(
                "remove the temporary redirect `{source}` on site {site} and give the app its \
                 rewrites there again"
            ),
            Self::UnbindNewDomain { domain, site } => format!(
                "delete custom domain {domain} on the new site {site} (the old site keeps \
                 serving it)"
            ),
            Self::MoveDomainBack {
                domain,
                site,
                paid_site,
            } => format!(
                "move {domain} back from site {paid_site} to site {site}: bind it on {site} while \
                 {paid_site} still serves it, write exactly the DNS records Firebase asks for \
                 (re-read every 30 s, with DNS backups), wait until {site} serves it, then delete \
                 it on {paid_site} and remove the TXT records zcd wrote for {paid_site}"
            ),
            Self::RestoreOldCi => "give the old CI its grants in the old project again (deploys \
                                   from the old workflow work again)"
                .to_owned(),
            Self::ResumeOldJobs { jobs } => {
                format!("resume the old scheduled rebuilds ({})", jobs.join(", "))
            }
            Self::UnmarkOldServices => {
                "remove the label zcd-graduated-to from the old services".to_owned()
            }
            Self::RevertRepo { changes } => format!(
                "change the repository back to the old project ({} file(s)); commit and push \
                 them afterwards",
                changes.changes.len()
            ),
            Self::DeletePaidJobs { jobs } => format!(
                "delete the scheduled rebuilds of the paid project ({})",
                jobs.join(", ")
            ),
            Self::DeleteCloudSql {
                instance,
                export: true,
            } => format!(
                "export the copy in Cloud SQL instance {instance} to a bucket of the paid \
                 project, then delete the instance with ALL its data"
            ),
            Self::DeleteCloudSql { instance, .. } => format!(
                "delete the empty Cloud SQL instance {instance} (the move never restored into \
                 it)"
            ),
            Self::RemoveNewSide { changes } => format!(
                "delete the new service and what came with it in the paid project ({} \
                 change(s), as `zcd down` removes an app)",
                changes.len()
            ),
            Self::DeleteSpendCap { .. } => {
                "delete the spend cap of the paid project (its budget and guard stay)".to_owned()
            }
            Self::DeleteMoveJobs => {
                "delete the database jobs of the move in both projects".to_owned()
            }
            Self::RevokeOldAccount { account } => {
                format!("remove the roles of {account} on the paid project")
            }
            Self::DeleteFilterParts => "delete the maintenance page secret and the maintenance \
                                        filter image in both projects"
                .to_owned(),
            Self::DeleteExportBucket { bucket } => {
                format!("delete the bucket gs://{bucket} of the Firestore export")
            }
            Self::Pointer => {
                "record in the old project that the move is back at its start".to_owned()
            }
        }
    }
}

/// `<kind>-<site in kebab parts>`.
pub(super) fn site_step(kind: &'static str, site: &str) -> StepId {
    let parts: Vec<&str> = site
        .split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect();
    StepId::parse(&format!("{kind}-{}", parts.join("-"))).unwrap_or_else(|_| StepId::known(kind))
}

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn touches_old_service(&self) -> bool {
        match self {
            Self::Maintenance { maintenance } => maintenance.touches_old_service(),
            Self::RedirectBack { .. }
            | Self::MoveDomainBack { .. }
            | Self::RestoreOldCi
            | Self::UnmarkOldServices => true,
            _ => false,
        }
    }
}

/// Why a step failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Port(#[from] PortError),
    #[error("{0}")]
    Refused(String),
}

impl From<super::data::Error> for Error {
    fn from(err: super::data::Error) -> Self {
        match err {
            super::data::Error::Port(err) => Self::Port(err),
            other => Self::Refused(other.to_string()),
        }
    }
}

impl From<super::ci::Error> for Error {
    fn from(err: super::ci::Error) -> Self {
        match err {
            super::ci::Error::Port(err) => Self::Port(err),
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

impl From<DownError> for Error {
    fn from(err: DownError) -> Self {
        Self::Refused(err.to_string())
    }
}

impl From<GraduateError> for Error {
    fn from(err: GraduateError) -> Self {
        match err {
            GraduateError::Port(err) => Self::Port(err),
            other => Self::Refused(other.to_string()),
        }
    }
}

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

/// The ports of `zcd down`.
pub(super) fn down_ports(ports: GraduatePorts<'_>) -> DownPorts<'_> {
    DownPorts {
        projects: ports.projects,
        run: ports.run,
        ar: ports.ar,
        hosting: ports.hosting,
        secrets: ports.secrets,
        iam: ports.iam,
        buckets: ports.buckets,
        wif: ports.wif,
        firestore: ports.firestore,
        compute: ports.compute,
        service_usage: ports.service_usage,
        asset: ports.asset,
        scheduler: ports.scheduler,
        cloudsql: ports.cloudsql,
        objects: ports.objects,
        pause: ports.pause,
        repo: None,
    }
}

/// Every call sends the project it is about.
pub(super) fn route_quota(ports: GraduatePorts<'_>, from: &ProjectId, to: &ProjectId) {
    ports.quota.route(&QuotaRoutes {
        per_project: BTreeMap::from([
            (from.clone(), Some(from.clone())),
            (to.clone(), Some(to.clone())),
        ]),
        default: Some(from.clone()),
    });
}

/// The move as recorded and both projects.
pub(super) struct Recorded {
    pub from: Project,
    pub to: Project,
    pub progress: Progress,
}

async fn get_project(ports: GraduatePorts<'_>, id: &ProjectId) -> Result<Project, GraduateError> {
    ports
        .projects
        .get_project(id)
        .await?
        .ok_or_else(|| refused(format!("project {id} is gone")))
}

/// The move of `manifest`'s app recorded in its old project.
pub(super) async fn recorded(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
) -> Result<Recorded, GraduateError> {
    let app = &manifest.name;
    let Some(project) = manifest.project.as_deref() else {
        return Err(refused(format!(
            "zcd.toml of {app} names no project: run `zcd init` first"
        )));
    };
    let from = ProjectId::parse(project)
        .map_err(|err| refused(format!("zcd.toml: project `{project}`: {err}")))?;
    let progress = progress::load(ports.projects, ports.objects, &from, app)
        .await?
        .ok_or_else(|| {
            refused(format!(
                "no move of {app} is recorded in {from}: nothing to take back (a create stage \
                 that stopped records the move once it finishes: run `zcd graduate` again)"
            ))
        })?;
    route_quota(ports, &from, &progress.to_project);
    let from = get_project(ports, &from).await?;
    let to = get_project(ports, &progress.to_project).await?;
    Ok(Recorded { from, to, progress })
}

/// The data move of `manifest`'s app (none when the recipe moves no data).
fn data_move(manifest: &Manifest) -> (Option<Transfer>, DataMove) {
    match Transfer::of(manifest) {
        Ok(transfer) => (Some(transfer), transfer.data_move()),
        Err(_) => (None, DataMove::Shared),
    }
}

/// The region of the paid project's repositories.
fn paid_region(to: &Project, manifest: &Manifest) -> String {
    manifest
        .region
        .clone()
        .or_else(|| to.labels.get(LABEL_REGION).cloned())
        .unwrap_or_else(|| DEFAULT_REGION.to_owned())
}

fn is_postgres(transfer: Option<Transfer>) -> bool {
    matches!(
        transfer,
        Some(Transfer::NeonToCloudSql | Transfer::MicroToCloudSql)
    )
}

/// Plans the abort, or says there is nothing to take back.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    direction: Direction,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    if direction == Direction::Down {
        return super::downgrade::abort::plan(ports, request).await;
    }
    let manifest = &request.manifest;
    let app = manifest.name.clone();
    if let Some(name) = &request.delete_data
        && name != &app
    {
        return Err(refused(format!(
            "--delete-data must repeat the app name: `--delete-data={app}`"
        )));
    }
    let Recorded { from, to, progress } = recorded(ports, manifest).await?;
    if progress.direction != Direction::Up {
        return Err(refused(format!(
            "the move of {app} recorded in {} is a downgrade: run `zcd downgrade --abort`",
            from.id
        )));
    }
    abort_allowed(&progress)?;
    if progress.done_steps.is_empty() {
        return Ok(StageOutcome::Nothing {
            stage: progress.stage,
            reason: format!("no step of the move of {app} is done: nothing to take back"),
        });
    }
    // Changes to the old service need its kill switch clear.
    let trip = OldProjectKillSwitch {
        objects: ports.objects,
        run: ports.run,
        project: &from.id,
        number: from.number,
    };
    let verdict = trip.verdict().await;
    if verdict != Verdict::Clear {
        return Err(GraduateError::Guard(verdict));
    }
    let mut warnings = Vec::new();
    let mut cost_lines = Vec::new();
    let mut steps = vec![Step::Setup {
        manifest: Box::new(manifest.clone()),
    }];
    let (transfer, data) = data_move(manifest);

    // 1. Maintenance mode back on the old side.
    let old_service = super::switch::find_service(ports, &from.id, &app).await?;
    let in_maintenance = old_service
        .as_ref()
        .is_some_and(|service| service.labels.contains_key(LABEL_MAINTENANCE));
    if progress.is_done("data-setup") || in_maintenance {
        let skipped = progress.maintenance.skipped;
        for step in abort_sequence(data) {
            let wanted = match step {
                MaintenanceStep::LiftOldReadOnly | MaintenanceStep::ProbeOldWritable => !skipped,
                MaintenanceStep::OldServiceBack => old_service.is_some(),
                _ => false,
            };
            if wanted {
                steps.push(Step::Maintenance { maintenance: step });
            }
        }
        if !skipped && is_postgres(transfer) {
            steps.push(Step::DropOldSchema);
        }
    }

    // 2. The old sites and the domain.
    let path = manifest
        .route
        .as_ref()
        .map_or_else(|| "/".to_owned(), |route| route.path.clone());
    let source = redirect_rule(&path);
    for site in ports.hosting.list_sites(&from.id).await? {
        let Some(config) = live_config(ports, &site.id).await? else {
            continue;
        };
        let ours = config
            .redirects
            .iter()
            .any(|rule| rule.pattern == UrlPattern::Regex(source.clone()));
        let recorded = progress.redirects.iter().find(|r| r.site == site.id.0);
        if recorded.is_some_and(|r| r.status == RedirectStatus::MovedPermanently) {
            return Err(refused(format!(
                "site {} redirects permanently (301): the move cannot be aborted; run `zcd \
                 downgrade` to move the app back",
                site.id.0
            )));
        }
        if ours || recorded.is_some() {
            let preview = site.id.0.ends_with("-preview");
            steps.push(Step::RedirectBack {
                site: site.id.0,
                preview,
                source: source.clone(),
            });
        }
    }
    if let Some(domain) = manifest.graduate.as_ref().and_then(|g| g.domain.clone()) {
        let old_bound = super::switch::bound_sites(ports, &from.id, &domain).await?;
        let new_bound = super::switch::bound_sites(ports, &to.id, &domain).await?;
        let moved = progress.is_done("switch-move-domain")
            || (old_bound.is_empty() && !new_bound.is_empty());
        // The switch stage may have written DNS records for the new site before it stopped.
        let begun = progress.is_done("switch-open-new-service") && !new_bound.is_empty();
        if moved || begun {
            let site = match old_bound.first() {
                Some(site) => site.clone(),
                None => old_site(ports, &progress, &from.id, &app).await?,
            };
            if ports.dns.is_none() {
                warnings.push(format!(
                    "the abort writes the DNS records of {domain} through Cloudflare: set \
                     CLOUDFLARE_API_TOKEN (a token with Zone Read and DNS Edit on its zone) in \
                     this terminal before `zcd apply`"
                ));
            }
            steps.push(Step::MoveDomainBack {
                domain: domain.clone(),
                site,
                paid_site: new_bound
                    .first()
                    .cloned()
                    .unwrap_or_else(|| to.id.to_string()),
            });
        } else {
            for site in new_bound {
                steps.push(Step::UnbindNewDomain {
                    domain: domain.clone(),
                    site,
                });
            }
        }
    }

    // 3. The CI, the schedule, the old services' label, the repository.
    let ci_target = super::ci::back::old_target(ports, manifest, &from, &to).await?;
    let mut pin = None;
    if let Some(target) = &ci_target {
        let (found, grants) = super::ci::back::old_identity(ports, target).await?;
        if grants > 0 {
            steps.push(Step::RestoreOldCi);
        }
        pin = Some(found);
    }
    let paused = super::ci::back::paused_jobs(ports, &from.id, &app).await?;
    if !paused.is_empty() {
        steps.push(Step::ResumeOldJobs { jobs: paused });
    }
    if !super::ci::back::marked_services(ports, &from.id, &app)
        .await?
        .is_empty()
    {
        steps.push(Step::UnmarkOldServices);
    }
    if let Some(repo) = ports.repo {
        let isolated = from.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED);
        let changes = super::ci::back::revert_changes(
            repo,
            &to.id,
            &from.id,
            isolated,
            ci_target.as_ref().zip(pin.as_ref()),
        )?;
        if !changes.changes.is_empty() {
            steps.push(Step::RevertRepo { changes });
        }
    } else if progress.is_done("ci-repo-changes") {
        warnings.push(format!(
            "the ci stage changed the repository of {app}: run `zcd graduate --abort` in it (or \
             pass --dir) to change it back, or set project = \"{}\" in zcd.toml by hand",
            from.id
        ));
    }
    let paid_jobs = super::ci::back::all_jobs(ports, &to.id, &app).await?;
    if !paid_jobs.is_empty() {
        steps.push(Step::DeletePaidJobs { jobs: paid_jobs });
    }

    // 4. The new side. The old account's roles there go first: by now the old service reads
    // the old database again, and `zcd down --delete-data` refuses a database another account
    // may use.
    let mut old_account = None;
    if let Some(old) = &old_service
        && let Some(account) = ports
            .run
            .template_summary(&old.name)
            .await?
            .and_then(|summary| summary.service_account)
        && holds_old_roles(ports, &to.id, &app, &account).await?
    {
        steps.push(Step::RevokeOldAccount {
            account: account.clone(),
        });
        old_account = Some(account);
    }
    let instance = sql_instance_name(&to.id, &app);
    let live_sql = match ports.cloudsql.get_instance(&instance).await {
        Ok(found) => found,
        Err(PortError::ServiceDisabled { .. }) => None,
        Err(err) => return Err(err.into()),
    };
    let restored = progress.is_done(STEP_RESTORE_DONE);
    let keep_sql = live_sql.is_some() && restored && request.delete_data.is_none();
    if let Some(found) = &live_sql {
        if keep_sql {
            warnings.push(format!(
                "Cloud SQL instance {} holds a copy of the old database and stays (it is billed \
                 every month until deleted): to delete it with the abort, run `zcd graduate \
                 {app} --abort --delete-data={app}` instead (it exports the copy first); after \
                 the abort, `zcd down {app} --project {} --delete-data={app}` deletes it",
                instance.instance, to.id
            ));
            cost_lines.push(format!(
                "kept: Cloud SQL instance {} ({}, {} GB), billed every month",
                instance.instance, found.tier, found.disk_gb
            ));
        } else {
            steps.push(Step::DeleteCloudSql {
                instance: instance.instance.clone(),
                export: restored,
            });
        }
    }
    // The plan sees the paid project as it will be once the old account's roles are gone (the
    // step before); the apply reads it again then.
    let without_old = WithoutMembers {
        inner: ports.projects,
        project: &to.id,
        members: old_account.as_deref().map(account_members),
    };
    let (spec, notes) = planned_changes(
        DownPorts {
            projects: &without_old,
            ..down_ports(ports)
        },
        &to.id,
        &app,
        request.delete_data.is_some(),
        true,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    let kept_secrets = [
        admin_secret(&to.id, &app).secret,
        app_password_secret(&to.id, &app).secret,
        database_secret(&to.id, &app).secret,
    ];
    let changes: Vec<DownChange> = spec
        .changes
        .into_iter()
        .filter(|change| {
            !(keep_sql
                && matches!(change, DownChange::DeleteSecret { secret, .. }
                    if kept_secrets.contains(secret)))
        })
        .collect();
    if !changes.is_empty() {
        steps.push(Step::RemoveNewSide { changes });
    }
    warnings.extend(notes.into_iter().filter(|note| !note.contains("Asset")));
    if transfer == Some(Transfer::Firestore) && request.delete_data.is_none() && restored {
        warnings.push(format!(
            "the Firestore copy in {} stays; `--delete-data={app}` deletes it",
            to.id
        ));
    }
    if let Some(budget) = spend_cap(ports, &to.id).await? {
        steps.push(Step::DeleteSpendCap { budget });
    }
    steps.push(Step::DeleteMoveJobs);
    steps.push(Step::DeleteFilterParts);
    let bucket = super::data::export_bucket(to.number);
    if let Some(found) = ports.buckets.get_bucket(&bucket).await? {
        match super::sql_teardown::check_owned(&found, to.number, &app) {
            Ok(()) => steps.push(Step::DeleteExportBucket { bucket }),
            Err(err) => warnings.push(err.to_string()),
        }
    }
    steps.push(Step::Pointer);

    let left: Vec<Step> = steps
        .into_iter()
        .filter(|step| matches!(step, Step::Setup { .. }) || !progress.is_done(step.id().as_str()))
        .collect();
    let spec = GraduateSpec {
        app,
        direction: Direction::Up,
        stage: progress.stage,
        from_project: from.id,
        to_project: to.id,
        steps: StageSteps::Abort(left),
        cost_lines,
        warnings,
    };
    let snapshot = snapshot(ports, &spec).await?;
    Ok(StageOutcome::Planned(StagePlan { spec, snapshot }))
}

/// [`ProjectsApi`] that reads the IAM policy of `project` without `members`: what it will be
/// once a planned step removed them.
struct WithoutMembers<'a> {
    inner: &'a dyn crate::ports::ProjectsApi,
    project: &'a ProjectId,
    members: Option<AccountMembers>,
}

#[async_trait]
impl crate::ports::ProjectsApi for WithoutMembers<'_> {
    async fn search_by_label(
        &self,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<Project>, PortError> {
        self.inner.search_by_label(key, value).await
    }

    async fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, PortError> {
        self.inner.get_project(id).await
    }

    async fn create_project(&self, _spec: &crate::ports::NewProject) -> Result<Project, PortError> {
        Err(PortError::Unsupported {
            message: "a plan creates no project".to_owned(),
        })
    }

    async fn set_labels(
        &self,
        _id: &ProjectId,
        _labels: &crate::ports::Labels,
        _etag: Option<&str>,
    ) -> Result<Project, PortError> {
        Err(PortError::Unsupported {
            message: "a plan changes no project".to_owned(),
        })
    }

    async fn get_iam_policy(&self, id: &ProjectId) -> Result<crate::ports::IamPolicy, PortError> {
        let mut policy = self.inner.get_iam_policy(id).await?;
        if id == self.project {
            for binding in &mut policy.bindings {
                binding
                    .members
                    .retain(|member| !self.members.as_ref().is_some_and(|m| m.matches(member)));
            }
        }
        Ok(policy)
    }

    async fn set_iam_policy(
        &self,
        _id: &ProjectId,
        _policy: &crate::ports::IamPolicy,
    ) -> Result<crate::ports::IamPolicy, PortError> {
        Err(PortError::Unsupported {
            message: "a plan changes no IAM policy".to_owned(),
        })
    }
}

/// The old site the app's domain goes back to: the one the switch stage redirected (not the
/// preview's), else one that routes to the app, else the old project's default site.
async fn old_site(
    ports: GraduatePorts<'_>,
    progress: &Progress,
    from: &ProjectId,
    app: &str,
) -> Result<String, GraduateError> {
    if let Some(recorded) = progress
        .redirects
        .iter()
        .find(|r| !r.site.ends_with("-preview"))
    {
        return Ok(recorded.site.clone());
    }
    for site in ports.hosting.list_sites(from).await? {
        if let Some(config) = live_config(ports, &site.id).await?
            && !app_rewrites(&config, app).is_empty()
        {
            return Ok(site.id.0);
        }
    }
    Ok(from.to_string())
}

/// The secrets of the paid project the data stage lets the old service's account read: the
/// connection string of the new database and its admin password.
fn old_account_secrets(to: &ProjectId, app: &str) -> [SecretName; 2] {
    [database_secret(to, app), admin_secret(to, app)]
}

/// The IAM members of a service account: `serviceAccount:<email>`, and the form Google gives
/// the bindings of a deleted one, `deleted:serviceAccount:<email>?uid=<n>`.
#[derive(Debug, Clone)]
pub(super) struct AccountMembers(String);

impl AccountMembers {
    /// `member` is this account, alive or deleted.
    pub(super) fn matches(&self, member: &Principal) -> bool {
        let email = self.0.as_str();
        if member.0.strip_prefix("serviceAccount:") == Some(email) {
            return true;
        }
        member
            .0
            .strip_prefix("deleted:serviceAccount:")
            .and_then(|rest| rest.strip_prefix(email))
            .is_some_and(|tail| tail.is_empty() || tail.starts_with("?uid="))
    }
}

/// `account` and its `deleted:` forms.
pub(super) fn account_members(account: &str) -> AccountMembers {
    AccountMembers(account.to_owned())
}

/// `account` holds one of [`OLD_ACCOUNT_ROLES`] on `to`, or may read one of the app's secrets
/// there (also in its `deleted:` form).
pub(super) async fn holds_old_roles(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    app: &str,
    account: &str,
) -> Result<bool, PortError> {
    let policy = ports.projects.get_iam_policy(to).await?;
    let members = account_members(account);
    if OLD_ACCOUNT_ROLES
        .iter()
        .any(|role| policy.has_member_matching(role, |member| members.matches(member)))
    {
        return Ok(true);
    }
    for secret in old_account_secrets(to, app) {
        let policy = match ports.secrets.get_secret_policy(&secret).await {
            Ok(policy) => policy,
            Err(PortError::NotFound { .. }) => continue,
            Err(err) => return Err(err),
        };
        if policy.has_member_matching(ROLE_SECRET_ACCESSOR, |member| members.matches(member)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The spend cap budget of `to`, if any.
async fn spend_cap(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
) -> Result<Option<String>, GraduateError> {
    let Some(account) = ports.billing.billing_info(to).await?.account else {
        return Ok(None);
    };
    Ok(spend_cap_of(ports, &account, to).await?)
}

async fn spend_cap_of(
    ports: GraduatePorts<'_>,
    account: &BillingAccountId,
    to: &ProjectId,
) -> Result<Option<String>, PortError> {
    let name = spend_cap_display_name(to);
    Ok(ports
        .budgets
        .list_budgets(account)
        .await?
        .into_iter()
        .find(|budget| budget.display_name == name)
        .map(|budget| budget.name.0))
}

/// The config of the version a site serves, `None` when it serves none.
pub(super) async fn live_config(
    ports: GraduatePorts<'_>,
    site: &SiteId,
) -> Result<Option<HostingConfig>, PortError> {
    let Some(release) = ports.hosting.current_release(site).await? else {
        return Ok(None);
    };
    let Some(version) = release.version else {
        return Ok(None);
    };
    Ok(ports
        .hosting
        .get_version(&version)
        .await?
        .map(|version| version.config))
}

/// Labels of the app's services in a project, sorted.
type ServiceLabels = Vec<(String, Vec<(String, String)>)>;

#[derive(Serialize)]
struct Digest<'a> {
    done_steps: &'a [StepId],
    old_labels: ServiceLabels,
    old_sites: Vec<(String, Option<String>)>,
}

/// What an abort plan depends on: the steps recorded so far, the labels of the old services and
/// the releases of the old sites.
async fn snapshot(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
) -> Result<StateSnapshot, GraduateError> {
    let number = get_project(ports, &spec.to_project).await?.number;
    let at = progress_location(number);
    let progress = match ports.objects.read(&at).await? {
        Some(stored) => parse_progress(&at, &stored.bytes)?,
        None => return Err(refused("the progress object of the move is gone")),
    };
    let preview = preview_service_name(&spec.app);
    let mut old_labels: ServiceLabels = ports
        .run
        .list_services(&spec.from_project)
        .await?
        .into_iter()
        .filter(|service| service.name.service == spec.app || service.name.service == preview)
        .map(|service| (service.name.service, service.labels.into_iter().collect()))
        .collect();
    old_labels.sort();
    let mut old_sites = Vec::new();
    for site in ports.hosting.list_sites(&spec.from_project).await? {
        let release = ports
            .hosting
            .current_release(&site.id)
            .await?
            .and_then(|release| release.version.map(|version| version.0));
        old_sites.push((site.id.0, release));
    }
    StateSnapshot::of(&Digest {
        done_steps: &progress.done_steps,
        old_labels,
        old_sites,
    })
    .map_err(|err| refused(err.to_string()))
}

struct AbortState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for AbortState<'_> {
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

/// An edited plan cannot do more than an abort: deletions of services and of the instance only
/// in the paid project, a domain unbound only on its sites.
fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    let paid = format!("projects/{}/", spec.to_project);
    for step in steps {
        match step {
            Step::RemoveNewSide { changes } => {
                for change in changes {
                    if let DownChange::DeleteService { service } = change
                        && !service.starts_with(&paid)
                    {
                        return Err(reject(format!("it deletes service {service}")));
                    }
                }
            }
            Step::DeleteCloudSql { instance, .. }
                if *instance != sql_instance_name(&spec.to_project, &spec.app).instance =>
            {
                return Err(reject(format!("it deletes Cloud SQL instance {instance}")));
            }
            Step::UnbindNewDomain { site, .. } if !site.starts_with(spec.to_project.as_str()) => {
                return Err(reject(format!("it unbinds the domain on site {site}")));
            }
            Step::MoveDomainBack {
                site, paid_site, ..
            } if !paid_site.starts_with(spec.to_project.as_str())
                || site.starts_with(spec.to_project.as_str()) =>
            {
                return Err(reject(format!(
                    "it moves the domain from site {paid_site} to site {site}"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Applies an abort plan and returns one line per step done.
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
    route_quota(ports, from_id, to_id);
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &AbortState { ports },
        now,
    )
    .await?;
    store.remove(id).map_err(ApplyError::Store)?;
    let from = get_project(ports, from_id).await?;
    let to = get_project(ports, to_id).await?;
    let at = progress_location(to.number);
    let stored = ports
        .objects
        .read(&at)
        .await?
        .ok_or_else(|| refused("the progress object of the move is gone"))?;
    let observed = parse_progress(&at, &stored.bytes)?;
    let manifest = planned_manifest(spec, steps)?;
    let old_side = steps
        .iter()
        .any(|step| matches!(step, Step::Maintenance { .. } | Step::DropOldSchema));
    let setup = if old_side {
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
    let result = runner.run_abort(steps, &mut executor).await;
    let lines = runner
        .lines()
        .iter()
        .map(|line| format!("done: {line}"))
        .collect();
    result.map_err(|err| engine_error(err, &spec.app))?;
    Ok(lines)
}

/// The zcd.toml of the plan's first step (the request turned to the old project).
fn planned_manifest(spec: &GraduateSpec, steps: &[Step]) -> Result<Manifest, GraduateError> {
    match steps.first() {
        Some(Step::Setup { manifest }) if manifest.name == spec.app => Ok((**manifest).clone()),
        _ => Err(refused(
            "the plan is not one zcd made: its first step is not the setup of the abort",
        )),
    }
}

fn engine_error(err: EngineError<Error>, app: &str) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Abort(refusal) => refusal.into(),
        EngineError::Step { step, error } => refused(format!(
            "step {step} of the abort failed: {error}; the steps before it are done, run `zcd \
             graduate {app} --abort` again to finish it"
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
            Step::Maintenance { maintenance } => self.maintenance(*maintenance).await,
            Step::DropOldSchema => Ok(self.back()?.drop_old_schema().await?),
            Step::RedirectBack {
                site,
                preview,
                source,
            } => {
                let verdict = self.trip.verdict().await;
                if verdict != Verdict::Clear {
                    return Err(Error::Refused(format!(
                        "the kill switch of {from} says: {verdict}; the old site is left as it is"
                    )));
                }
                let service = if *preview {
                    preview_service_name(app)
                } else {
                    app.to_owned()
                };
                let line = redirect_back(ports, &SiteId(site.clone()), &service, source).await?;
                let site = site.clone();
                Ok(StepDone::line(line).with_update(move |progress| {
                    progress.redirects.retain(|kept| kept.site != site);
                }))
            }
            Step::UnbindNewDomain { domain, site } => {
                match ports
                    .hosting
                    .delete_custom_domain(to, &SiteId(site.clone()), domain)
                    .await
                {
                    Ok(()) | Err(PortError::NotFound { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
                Ok(StepDone::line(step.describe()))
            }
            Step::MoveDomainBack {
                domain,
                site,
                paid_site,
            } => {
                let verdict = self.trip.verdict().await;
                if verdict != Verdict::Clear {
                    return Err(Error::Refused(format!(
                        "the kill switch of {from} says: {verdict}; the domain is left as it is"
                    )));
                }
                let lines = super::switch::domain_move::run(
                    ports,
                    &super::switch::domain_move::Move {
                        app,
                        from: to,
                        to: from,
                        domain,
                        site,
                        old_site: Some(paid_site),
                        accept_downtime: false,
                        again: "--abort",
                        command: "graduate",
                    },
                )
                .await?;
                Ok(StepDone::line(if lines.is_empty() {
                    format!("site {site} serves {domain} again")
                } else {
                    lines.join("; ")
                }))
            }
            Step::RestoreOldCi => {
                let target = super::ci::back::old_target(ports, self.manifest, self.from, self.to)
                    .await?
                    .ok_or_else(|| {
                        Error::Refused(format!(
                            "the old project {from} has no CI of {app} any more"
                        ))
                    })?;
                Ok(StepDone::line(
                    super::ci::back::restore_old_identity(ports, &target).await?,
                ))
            }
            Step::ResumeOldJobs { .. } => {
                let resumed = super::ci::back::resume_old_jobs(ports, from, app).await?;
                Ok(StepDone::line(format!(
                    "resumed {resumed} scheduled rebuild(s) of {app} in {from}"
                )))
            }
            Step::UnmarkOldServices => {
                super::ci::back::unmark_old_services(ports, from, app).await?;
                Ok(StepDone::line(step.describe()))
            }
            Step::RevertRepo { changes } => {
                let repo = ports.repo.ok_or_else(|| {
                    Error::Refused(format!(
                        "the plan changes the repository {}, and none was given",
                        changes.repository
                    ))
                })?;
                let target =
                    super::ci::back::old_target(ports, self.manifest, self.from, self.to).await?;
                let pin = match &target {
                    Some(target) => Some(super::ci::back::old_identity(ports, target).await?.0),
                    None => None,
                };
                let isolated =
                    self.from.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED);
                let wanted = super::ci::back::revert_changes(
                    repo,
                    to,
                    from,
                    isolated,
                    target.as_ref().zip(pin.as_ref()),
                )?;
                super::ci::back::write_revert(repo, changes, &wanted)?;
                Ok(StepDone::line(format!(
                    "{}: commit and push them so that CI deploys to {from} again",
                    step.describe()
                )))
            }
            Step::DeletePaidJobs { .. } => {
                let deleted = super::ci::back::delete_paid_jobs(ports, to, app).await?;
                Ok(StepDone::line(format!(
                    "deleted {deleted} scheduled rebuild(s) of {app} in {to}"
                )))
            }
            Step::DeleteCloudSql { instance, export } => {
                let name = sql_instance_name(to, app);
                if name.instance != *instance {
                    return Err(Error::Refused(format!(
                        "instance {instance} is not the app's"
                    )));
                }
                let mut lines = Vec::new();
                if *export && ports.cloudsql.get_instance(&name).await?.is_some() {
                    let at = Timestamp::from_system_time(self.now);
                    let uri = sql_teardown::export(
                        ports.cloudsql,
                        ports.buckets,
                        &name,
                        self.to.number,
                        app,
                        &at,
                    )
                    .await?;
                    lines.push(format!("exported the copy to {uri}"));
                }
                sql_teardown::unprotect(ports.cloudsql, &name).await?;
                if sql_teardown::delete(ports.cloudsql, &name).await? {
                    lines.push(format!("deleted Cloud SQL instance {instance}"));
                } else {
                    lines.push(format!("Cloud SQL instance {instance} was gone already"));
                }
                Ok(StepDone::line(lines.join("; ")))
            }
            Step::RemoveNewSide { changes } => {
                let delete_data = changes
                    .iter()
                    .any(|change| matches!(change, DownChange::DeleteDatabase { .. }));
                let done = run_planned(ports, to, app, delete_data, changes, self.now).await?;
                Ok(StepDone::line(if done.is_empty() {
                    "the new side was gone already".to_owned()
                } else {
                    done.join("; ")
                }))
            }
            Step::DeleteSpendCap { budget } => {
                match ports
                    .budgets
                    .delete_budget(&BudgetName(budget.clone()))
                    .await
                {
                    Ok(()) | Err(PortError::NotFound { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
                Ok(StepDone::line(step.describe()))
            }
            Step::DeleteMoveJobs => {
                let deleted = delete_move_jobs(ports, self.setup, from, to, app).await?;
                Ok(StepDone::line(format!(
                    "deleted {deleted} database job(s) of the move"
                )))
            }
            Step::RevokeOldAccount { account } => {
                revoke_old_account(ports, to, app, account).await?;
                Ok(StepDone::line(step.describe()))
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
                check_export_bucket(bucket, self.to.number)?;
                match ports.buckets.delete_bucket(bucket).await {
                    Ok(()) | Err(PortError::NotFound { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
                Ok(StepDone::line(step.describe()))
            }
            Step::Pointer => {
                let at = pointer_location(self.from.number, app);
                write_pointer(ports.objects, &at, to, PointerStage::Create, false).await?;
                Ok(StepDone::line(format!(
                    "gs://{}/{} says the move of {app} to {to} is back at its start",
                    at.bucket, at.object
                )))
            }
        }
    }
}

impl Executor<'_, '_> {
    fn back(&self) -> Result<Back<'_, '_>, Error> {
        let setup = self.setup.ok_or_else(|| {
            Error::Refused(format!(
                "{} has no service in {} to take back",
                self.spec.app, self.from.id
            ))
        })?;
        Ok(Back::new(
            self.ports,
            self.store,
            setup,
            &self.from.id,
            &self.to.id,
            (self.from.number, self.to.number),
        ))
    }

    async fn maintenance(&self, step: MaintenanceStep) -> Result<StepDone, Error> {
        let back = self.back()?;
        match step {
            MaintenanceStep::LiftOldReadOnly => Ok(back.lift_old().await?),
            MaintenanceStep::ProbeOldWritable => Ok(back.probe_old_writable().await?),
            MaintenanceStep::OldServiceBack => Ok(back.old_service_back().await?),
            other => Err(Error::Refused(format!(
                "{} is not a step of an abort",
                other.id()
            ))),
        }
    }
}

/// Runs the `zcd down` changes a plan listed, as `project` has them now: a change the project
/// no longer needs is skipped, one the plan did not list never runs.
pub(super) async fn run_planned(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
    delete_data: bool,
    listed: &[DownChange],
    now: SystemTime,
) -> Result<Vec<String>, Error> {
    let (current, _) = planned_changes(down_ports(ports), project, app, delete_data, true).await?;
    let changes: Vec<DownChange> = current
        .changes
        .iter()
        .filter(|change| listed.contains(change))
        .cloned()
        .collect();
    let spec = DownSpec { changes, ..current };
    Ok(run_changes(down_ports(ports), &spec, now).await?)
}

/// The 302 on `site` goes, and the rewrites to `service` it replaced come back (from the newest
/// version the site served with them), in their old order next to the site's other rewrites.
pub(super) async fn redirect_back(
    ports: GraduatePorts<'_>,
    site: &SiteId,
    service: &str,
    source: &str,
) -> Result<String, Error> {
    let Some(live) = live_config(ports, site).await? else {
        return Err(Error::Refused(format!(
            "Hosting site {} serves no version zcd can read",
            site.0
        )));
    };
    let pattern = UrlPattern::Regex(source.to_owned());
    let mut wanted = live.clone();
    wanted.redirects.retain(|rule| rule.pattern != pattern);
    if app_rewrites(&live, service).is_empty() {
        let Some(before) = config_before_redirect(ports, site, &pattern, service).await? else {
            return Err(Error::Refused(format!(
                "no earlier version of Hosting site {} routes to {service}: run `zcd route` for \
                 it after the abort",
                site.0
            )));
        };
        let theirs = app_rewrites(&before, service);
        let mut rewrites = Vec::new();
        for rewrite in &before.rewrites {
            if theirs.contains(rewrite) || live.rewrites.contains(rewrite) {
                rewrites.push(rewrite.clone());
            }
        }
        for rewrite in &live.rewrites {
            if !rewrites.contains(rewrite) {
                rewrites.push(rewrite.clone());
            }
        }
        wanted.rewrites = rewrites;
    }
    if wanted == live {
        return Ok(format!(
            "site {} routes to {service} without the redirect already",
            site.0
        ));
    }
    let version = ports.hosting.create_version(site, &wanted).await?;
    ports.hosting.release(site, &version).await?;
    Ok(format!(
        "site {} routes to {service} again (version {}), the temporary redirect is gone",
        site.0, version.0
    ))
}

fn app_rewrites(config: &HostingConfig, service: &str) -> Vec<Rewrite> {
    config
        .rewrites
        .iter()
        .filter(|rewrite| {
            matches!(&rewrite.target, RewriteTarget::Run { service_id, .. } if service_id == service)
        })
        .cloned()
        .collect()
}

/// The config of the newest release of `site` that routes to `service` without the redirect
/// `pattern`.
async fn config_before_redirect(
    ports: GraduatePorts<'_>,
    site: &SiteId,
    pattern: &UrlPattern,
    service: &str,
) -> Result<Option<HostingConfig>, PortError> {
    // Newest first.
    for release in ports.hosting.list_releases(site).await? {
        let Some(version) = release.version else {
            continue;
        };
        let Some(found) = ports.hosting.get_version(&version).await? else {
            continue;
        };
        if !app_rewrites(&found.config, service).is_empty()
            && !found
                .config
                .redirects
                .iter()
                .any(|rule| &rule.pattern == pattern)
        {
            return Ok(Some(found.config));
        }
    }
    Ok(None)
}

/// A step that deletes the export bucket names the one of the paid project (`to`).
pub(super) fn check_export_bucket(bucket: &str, to: ProjectNumber) -> Result<(), Error> {
    if bucket == super::data::export_bucket(to) {
        Ok(())
    } else {
        Err(Error::Refused(format!(
            "the plan is not one zcd made: it deletes bucket gs://{bucket}, not the export bucket \
             of the paid project"
        )))
    }
}

/// Deletes the Cloud Run jobs of the move in both projects; how many went.
pub(super) async fn delete_move_jobs(
    ports: GraduatePorts<'_>,
    setup: Option<&super::data::Setup>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
) -> Result<usize, PortError> {
    let mut regions = vec![KILLSWITCH_REGION.to_owned(), DEFAULT_REGION.to_owned()];
    if let Some(setup) = setup {
        regions.push(setup.old_region.clone());
        regions.push(setup.new_region.clone());
    }
    for project in [from, to] {
        for service in ports.run.list_services(project).await? {
            if service.name.service == app {
                regions.push(service.name.region);
            }
        }
    }
    regions.sort();
    regions.dedup();
    let mut deleted = 0;
    for project in [from, to] {
        for region in &regions {
            for purpose in MOVE_JOBS {
                let name = RunJobName {
                    project: project.clone(),
                    region: region.clone(),
                    job: format!("zcd-{app}-{purpose}"),
                };
                match ports.run_jobs.delete_job(&name).await {
                    Ok(()) => deleted += 1,
                    Err(PortError::NotFound { .. }) => {}
                    Err(err) => return Err(err),
                }
            }
        }
    }
    delete_job_account(ports, to, app).await?;
    Ok(deleted)
}

/// The account the Cloud SQL jobs ran as goes with them: first its read access to the
/// passwords and its role on the paid project, then the account.
async fn delete_job_account(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    app: &str,
) -> Result<(), PortError> {
    let account = super::create::job_account(to, app);
    let members = account_members(&account.email());
    for secret in [admin_secret(to, app), app_password_secret(to, app)] {
        revoke_secret_access(ports, &secret, &members).await?;
    }
    for _ in 0..5 {
        let mut policy = ports.projects.get_iam_policy(to).await?;
        if !policy.remove_members_matching(super::create::ROLE_SQL_CLIENT, |member| {
            members.matches(member)
        }) {
            break;
        }
        match ports.projects.set_iam_policy(to, &policy).await {
            Ok(_) => break,
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    match ports.iam.delete_service_account(&account).await {
        Ok(()) | Err(PortError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Removes `account` (and its `deleted:` form) from the roles the data stage gave it on `to`:
/// those on the project and the read access to the app's secrets there.
pub(super) async fn revoke_old_account(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    app: &str,
    account: &str,
) -> Result<(), PortError> {
    let members = account_members(account);
    for secret in old_account_secrets(to, app) {
        revoke_secret_access(ports, &secret, &members).await?;
    }
    for _ in 0..5 {
        let mut policy = ports.projects.get_iam_policy(to).await?;
        let mut changed = false;
        for role in OLD_ACCOUNT_ROLES {
            changed |= policy.remove_members_matching(role, |member| members.matches(member));
        }
        if !changed {
            return Ok(());
        }
        match ports.projects.set_iam_policy(to, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(PortError::Conflict {
        resource: format!("the IAM policy of {to}"),
    })
}

/// Removes `members` from the accessors of `secret` (a secret that is gone has none).
pub(super) async fn revoke_secret_access(
    ports: GraduatePorts<'_>,
    secret: &SecretName,
    members: &AccountMembers,
) -> Result<(), PortError> {
    for _ in 0..5 {
        let mut policy = match ports.secrets.get_secret_policy(secret).await {
            Ok(policy) => policy,
            Err(PortError::NotFound { .. }) => return Ok(()),
            Err(err) => return Err(err),
        };
        let changed =
            policy.remove_members_matching(ROLE_SECRET_ACCESSOR, |member| members.matches(member));
        if !changed {
            return Ok(());
        }
        match ports.secrets.set_secret_policy(secret, &policy).await {
            Ok(_) | Err(PortError::NotFound { .. }) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(PortError::Conflict {
        resource: format!("the IAM policy of secret {}", secret.secret),
    })
}

/// The maintenance page secret (when it is the app's) and the filter image (when no service of
/// the project runs a filter any more) of both projects; one line per thing deleted.
pub(super) async fn delete_filter_parts(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    from: &Project,
    to: &Project,
) -> Result<Vec<String>, PortError> {
    let app = &manifest.name;
    let mut lines = Vec::new();
    for project in [from, to] {
        let secret = page_secret(&project.id);
        // Only the app's own page: zcd labels it; one without the label is not zcd's.
        if let Some(found) = ports.secrets.get_secret(&secret).await?
            && found
                .labels
                .get(LABEL_PROJECT)
                .is_some_and(|owner| owner == app)
        {
            match ports.secrets.delete_secret(&secret).await {
                Ok(()) => lines.push(format!(
                    "deleted secret {} of {}",
                    secret.secret, project.id
                )),
                Err(PortError::NotFound { .. }) => {}
                Err(err) => return Err(err),
            }
        }
        let in_use = ports
            .run
            .list_services(&project.id)
            .await?
            .iter()
            .any(|service| !service.sidecars.is_empty());
        if in_use {
            continue;
        }
        let mut regions = vec![KILLSWITCH_REGION.to_owned()];
        if project.id == to.id {
            regions.push(paid_region(to, manifest));
        }
        regions.sort();
        regions.dedup();
        for region in regions {
            let repository = RepositoryName {
                location: region,
                ..system_repository(&project.id)
            };
            match ports.ar.delete_package(&repository, FILTER_PACKAGE).await {
                Ok(()) => lines.push(format!(
                    "deleted the maintenance filter image in {}/{} of {}",
                    repository.location, repository.repository, project.id
                )),
                Err(PortError::NotFound { .. }) => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_paid_projects_export_bucket_may_be_deleted() {
        let paid = ProjectNumber(222);
        assert!(check_export_bucket("zcd-move-222", paid).is_ok());
        for other in [
            "zcd-move-333",
            "zcd-state-222",
            "zcd-dist-222",
            "zcd-move-2222",
        ] {
            assert!(check_export_bucket(other, paid).is_err(), "{other}");
        }
    }

    /// Google lists a deleted account's bindings as `deleted:serviceAccount:<email>?uid=<n>`:
    /// the revocations find and remove that form too, and no other account.
    #[test]
    fn a_deleted_accounts_uid_form_is_its_member() {
        let email = "zcd-run-1@zcd-home-4f2a1c.iam.gserviceaccount.com";
        let members = account_members(email);
        for found in [
            format!("serviceAccount:{email}"),
            format!("deleted:serviceAccount:{email}"),
            format!("deleted:serviceAccount:{email}?uid=104739816027374523311"),
        ] {
            assert!(members.matches(&Principal(found.clone())), "{found}");
        }
        for other in [
            format!("serviceAccount:x{email}"),
            format!("deleted:serviceAccount:{email}x"),
            format!("deleted:serviceAccount:{email}x?uid=1"),
            format!("user:{email}"),
        ] {
            assert!(!members.matches(&Principal(other.clone())), "{other}");
        }
        let mut policy = crate::ports::IamPolicy {
            version: 1,
            etag: Some("e".into()),
            bindings: vec![crate::ports::IamBinding {
                role: ROLE_SECRET_ACCESSOR.to_owned(),
                members: vec![
                    Principal(format!("deleted:serviceAccount:{email}?uid=7")),
                    Principal("serviceAccount:other@p.iam.gserviceaccount.com".into()),
                ],
                condition: None,
            }],
        };
        assert!(policy.has_member_matching(ROLE_SECRET_ACCESSOR, |m| members.matches(m)));
        assert!(policy.remove_members_matching(ROLE_SECRET_ACCESSOR, |m| members.matches(m)));
        assert_eq!(
            policy.bindings[0].members,
            vec![Principal(
                "serviceAccount:other@p.iam.gserviceaccount.com".into()
            )]
        );
    }
}
