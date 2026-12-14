//! `zcd downgrade`: the app goes back from its paid project to its zero-cost project, in the same
//! five stages as `zcd graduate` with the direction `down`. The paid project is the old side, the
//! zero-cost project (`from_project` of the move) the new one.
//!
//! * `create` ([`create`]): the zero-cost project must exist (else: run `zcd init` first). The
//!   app's service there, sized by `[run]` with no minimum and closed until the switch stage,
//!   from a byte-for-byte copy of the image the paid service runs, with copies of its secrets and
//!   its own runtime account; its route (an app with its own domain in a shared project gets a
//!   site of its own, `<project>-<app>`: the shared site keeps the permanent redirect of the
//!   app's old path); the custom domain on that site, so Google issues its certificate early.
//!   A Cloud SQL app needs an empty Neon database linked with `zcd neon link`. The plan lists
//!   what the app loses.
//! * `ci`, `data`, `switch`: the stage modules with the direction `down` ([`super::ci`],
//!   [`super::data`], [`super::switch`]). The ci stage removes `[graduate]` from zcd.toml; the
//!   create stage recorded the table in the progress object for the later stages.
//! * `cleanup` ([`cleanup`], `--confirm=<app>`): refused while the Cloud SQL instance lives
//!   unless `--delete-data=<app>` (export, protection off, delete, as the first steps); then the
//!   spend cap goes, the kill-switch state loses the ceiling (schema 1) with an ack `rearm` at
//!   the month's spend so far (else that spend would close the project at once under the budget
//!   of 1), the paid labels go, `zcd init` gives the paid project its own kill switch and turns
//!   the budget to it, the guard in the zero-cost project goes with its topic and subscription,
//!   and the app's resources in the paid project go as `zcd down` would remove them. The project,
//!   its sites (one of them redirects with a 302) and the data of a downgrade stay.
//!
//! Steps of the stages that `zcd graduate` has no counterpart for are [`Step`]s of this module
//! (`StageSteps::Downgrade`); the plan's `stage` says which stage they belong to.

pub(super) mod abort;
pub mod cleanup;
pub(super) mod create;
pub mod objects;

use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::abort::{Recorded, delete_filter_parts, delete_move_jobs, recorded};
use super::create::{
    AppTarget, CopiedImage, RouteTarget, SecretCopy, gone_is_fine, merge_labels, run_check,
    run_copy_image, run_copy_secrets, run_domain_on, run_filter_image, run_firestore, run_preview,
    run_route_on, run_runtime_account, run_zero_cost_service,
};
use super::engine::{
    EngineError, EngineStep, ProjectKillSwitch, StepDone, StepExecutor, StepRunner,
};
use super::progress::{Progress, StepId, parse_progress, progress_location};
use super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StageSteps,
};
use crate::ks_guard::{MirrorSource, Verdict, check_human};
use crate::manifest::{Graduate, Manifest};
use crate::plan::{Plan, PlanBody, PlanId, PlanStore};
use crate::ports::{BudgetName, PortError, Project, ProjectId, SiteId};
use crate::reconcile::down::DownChange;

/// One step of the create or cleanup stage of a downgrade, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    // --- create -------------------------------------------------------------------------------
    /// The `[graduate]` table of zcd.toml in the progress object: the ci stage removes it from
    /// zcd.toml, the later stages read it there.
    Record { graduate: Box<Graduate> },
    /// The app's own runtime account in the zero-cost project, and who may act as it.
    RuntimeAccount { create: bool, actors: Vec<String> },
    /// The app's account may read the zero-cost project's Firestore `(default)` (only read until
    /// the switch stage).
    FirestoreReader { location: String, account: String },
    /// A byte-for-byte copy of an image the paid project runs, in the zero-cost project.
    CopyImage {
        which: CopiedImage,
        source: String,
        target: String,
    },
    /// The maintenance filter image in both projects.
    FilterImage { tag: String },
    /// Copies of the app's secrets of the paid project, the newest enabled version each.
    CopySecrets { copies: Vec<SecretCopy> },
    /// The app's service in the zero-cost project from `[run]` (min 0), closed until the switch
    /// stage.
    CreateService {
        region: String,
        manifest: Box<Manifest>,
    },
    /// The preview service in the zero-cost project.
    Preview {
        region: String,
        manifest: Box<Manifest>,
    },
    /// The app's (or its preview's) route on a site of the zero-cost project.
    Route {
        preview: bool,
        region: String,
        path: String,
        /// The app's own site, else the project's default (or preview) site.
        site: Option<String>,
        isolated: bool,
    },
    /// The app's custom domain on its site of the zero-cost project, for its certificate (the DNS
    /// records follow in the switch stage).
    Domain {
        domain: String,
        site: Option<String>,
    },
    /// A GET of the recipe's path on the closed service's run.app URL with an ID token.
    Check { path: String, region: String },

    // --- cleanup ------------------------------------------------------------------------------
    /// Always first: the app's zcd.toml as the plan read it.
    CleanupSetup { manifest: Box<Manifest> },
    /// `--delete-data`: the Cloud SQL instance is exported, unprotected and deleted.
    DeleteCloudSql { changes: Vec<DownChange> },
    /// Google's spend cap of the paid project goes.
    RemoveSpendCap { budget: String },
    /// The kill-switch state loses the ceiling (schema 1), with an ack `rearm` at the month's
    /// spend so far.
    ZeroCostState,
    /// The paid project's labels of the ceiling and the guard go.
    ProjectLabels { remove: Vec<String> },
    /// `zcd init` steps in the paid project: its own kill switch, its topic and subscription,
    /// the budget at the default amount notifying them. They are planned when the step runs
    /// (the steps before change what `zcd init` finds).
    Init {
        /// What `zcd init` asks for a project it would create (it creates none here).
        new_project_suffix: String,
    },
    /// The guard in the zero-cost project goes: its service, subscription, topic and account.
    DeleteGuard,
    /// The level mirror the guard wrote on the paid project's labels goes (its own kill switch
    /// mirrors the level on its service now).
    LevelLabels { remove: Vec<String> },
    /// The jobs of both moves go in both projects.
    DeleteMoveJobs,
    /// The paid service's account loses its read access to the zero-cost project's database
    /// secret (the copy job had it).
    RevokePaidAccount { account: String },
    /// The app's resources in the paid project, as `zcd down` removes them, without its Hosting
    /// rules (the paid site keeps the redirect) and data.
    RemovePaidSide { changes: Vec<DownChange> },
    /// The maintenance page secret and the filter image go in both projects.
    DeleteFilterParts,
    /// The bucket of the Firestore export goes.
    DeleteExportBucket { bucket: String },
    /// Always last: the pointer in the zero-cost project says the app is back (`zcd ls` stops
    /// listing it as moved).
    PointerBack,

    // --- abort --------------------------------------------------------------------------------
    /// Always first: the app's zcd.toml as the plan read it.
    AbortSetup { manifest: Box<Manifest> },
    /// The paid services lose `zcd-graduated-to`, their scheduled rebuilds resume.
    UnmarkPaid,
    /// What the downgrade made in the zero-cost project goes.
    RemoveZeroSide { changes: Vec<DownChange> },
    /// The custom domain the create stage bound on the zero-cost project's site goes.
    DeleteZeroDomain { site: String, domain: String },
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        StepId::known(match self {
            Self::Record { .. } => "downgrade-record",
            Self::RuntimeAccount { .. } => "downgrade-runtime-account",
            Self::FirestoreReader { .. } => "downgrade-firestore-reader",
            Self::CopyImage {
                which: CopiedImage::App,
                ..
            } => "downgrade-copy-app-image",
            Self::CopyImage {
                which: CopiedImage::Preview,
                ..
            } => "downgrade-copy-preview-image",
            Self::FilterImage { .. } => "downgrade-filter-image",
            Self::CopySecrets { .. } => "downgrade-secrets",
            Self::CreateService { .. } => "downgrade-create-service",
            Self::Preview { .. } => "downgrade-preview",
            Self::Route { preview: false, .. } => "downgrade-route",
            Self::Route { preview: true, .. } => "downgrade-preview-route",
            Self::Domain { .. } => "downgrade-domain",
            Self::Check { .. } => STEP_CHECK,
            Self::CleanupSetup { .. } => "downgrade-cleanup-setup",
            Self::DeleteCloudSql { .. } => "downgrade-delete-cloud-sql",
            Self::RemoveSpendCap { .. } => "downgrade-remove-spend-cap",
            Self::ZeroCostState => "downgrade-zero-cost-state",
            Self::ProjectLabels { .. } => "downgrade-project-labels",
            Self::Init { .. } => "downgrade-init",
            Self::DeleteGuard => "downgrade-delete-guard",
            Self::LevelLabels { .. } => "downgrade-level-labels",
            Self::DeleteMoveJobs => "downgrade-delete-move-jobs",
            Self::RevokePaidAccount { .. } => "downgrade-revoke-paid-account",
            Self::RemovePaidSide { .. } => "downgrade-remove-paid-side",
            Self::DeleteFilterParts => "downgrade-delete-filter-parts",
            Self::DeleteExportBucket { .. } => "downgrade-delete-export-bucket",
            Self::PointerBack => "downgrade-pointer-back",
            Self::AbortSetup { .. } => "downgrade-abort-setup",
            Self::UnmarkPaid => "downgrade-abort-unmark-paid",
            Self::RemoveZeroSide { .. } => "downgrade-abort-remove-zero-side",
            Self::DeleteZeroDomain { .. } => "downgrade-abort-delete-domain",
        })
    }

    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::Record { .. } => "record the [graduate] settings of zcd.toml in the progress \
                                    object (the ci stage removes the table from zcd.toml)"
                .to_owned(),
            Self::RuntimeAccount { create, actors } => format!(
                "{}the app's own runtime account in the zero-cost project ({} may act as it)",
                if *create { "create " } else { "" },
                if actors.is_empty() {
                    "nobody new".to_owned()
                } else {
                    actors.join(", ")
                }
            ),
            Self::FirestoreReader { location, .. } => format!(
                "let the app's account read Firestore (default) of the zero-cost project \
                 ({location}); it may write there only from the switch stage on"
            ),
            Self::CopyImage {
                which,
                source,
                target,
            } => format!(
                "copy the {} image {source} byte for byte to {target}",
                match which {
                    CopiedImage::App => "app",
                    CopiedImage::Preview => "preview",
                }
            ),
            Self::FilterImage { tag } => format!(
                "build the maintenance filter image ({tag}) into the paid project and copy it to \
                 the zero-cost project"
            ),
            Self::CopySecrets { copies } => format!(
                "copy {} secret(s) to the zero-cost project, the newest enabled version only, \
                 values never shown: {}",
                copies.len(),
                copies
                    .iter()
                    .map(|copy| format!("{} version {}", copy.secret, copy.version))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::CreateService { region, .. } => format!(
                "create the app's service in {region} of the zero-cost project, sized by [run] \
                 with no minimum, closed until the switch stage (no allUsers)"
            ),
            Self::Preview { region, .. } => format!(
                "create the preview service in {region} of the zero-cost project (password as \
                 before)"
            ),
            Self::Route {
                preview,
                site: Some(site),
                ..
            } => format!(
                "route the {} on site {site} of the zero-cost project (created if missing)",
                if *preview { "preview" } else { "app" }
            ),
            Self::Route { preview, .. } => format!(
                "route the {} on the zero-cost project's {}site",
                if *preview { "preview" } else { "app" },
                if *preview { "preview " } else { "default " }
            ),
            Self::Domain { domain, site } => format!(
                "create custom domain {domain} on {} of the zero-cost project, so Google issues \
                 its certificate before the switch (the DNS records follow in the switch stage)",
                site.as_deref()
                    .map_or_else(|| "the default site".to_owned(), |s| format!("site {s}"))
            ),
            Self::Check { path, .. } => format!(
                "check: GET {path} on the closed service's run.app URL with your ID token answers \
                 200"
            ),
            Self::CleanupSetup { manifest } => format!(
                "check both projects and record that the downgrade of {} is cleaned up",
                manifest.name
            ),
            Self::DeleteCloudSql { changes } => format!(
                "export the app's Cloud SQL database into a bucket of the paid project, turn off \
                 its deletion protection and DELETE the instance ({} change(s)): this cannot be \
                 undone",
                changes.len()
            ),
            Self::RemoveSpendCap { .. } => {
                "remove Google's Cloud Run spend cap of the paid project".to_owned()
            }
            Self::ZeroCostState => "remove the ceiling from the paid project's kill-switch \
                                    state (schema 1); the month's recorded spend so far counts \
                                    as acknowledged, so the budget of 1 does not close the \
                                    project at once (without a record of this month the first \
                                    budget message at half the budget closes it until `zcd \
                                    revive`)"
                .to_owned(),
            Self::ProjectLabels { remove } => {
                format!("remove the paid project's labels {}", remove.join(", "))
            }
            Self::Init { .. } => {
                "run the `zcd init` steps of the paid project: its own kill switch, \
                           topic and push subscription, the budget at the default amount \
                           notifying them"
                    .to_owned()
            }
            Self::DeleteGuard => "delete the guard of the paid project in the zero-cost project: \
                                  its service, push subscription, topic and service account"
                .to_owned(),
            Self::LevelLabels { remove } => format!(
                "remove the level mirror {} from the paid project's labels",
                remove.join(", ")
            ),
            Self::DeleteMoveJobs => {
                "delete the database jobs of the moves in both projects".to_owned()
            }
            Self::RevokePaidAccount { account } => format!(
                "remove the read access of {account} to the app's database secret in the \
                 zero-cost project"
            ),
            Self::RemovePaidSide { changes } => format!(
                "delete the app's resources in the paid project as `zcd down` would ({} \
                 change(s)); its Hosting rules (the redirect) and the project stay",
                changes.len()
            ),
            Self::DeleteFilterParts => "delete the maintenance page secret and the maintenance \
                                        filter image in both projects"
                .to_owned(),
            Self::DeleteExportBucket { bucket } => {
                format!("delete the bucket gs://{bucket} of the Firestore export")
            }
            Self::PointerBack => "record in the zero-cost project that the app is back (`zcd \
                                  ls` no longer lists it as moved)"
                .to_owned(),
            Self::AbortSetup { manifest } => format!(
                "take the downgrade of {} back: it keeps serving from the paid project",
                manifest.name
            ),
            Self::UnmarkPaid => "remove zcd-graduated-to from the paid services (deploys there \
                                 work again) and resume their scheduled rebuilds"
                .to_owned(),
            Self::RemoveZeroSide { changes } => format!(
                "delete what the downgrade made in the zero-cost project ({} change(s)): the \
                 app's service, preview, copied secrets and images, runtime account, routes and \
                 CI identity",
                changes.len()
            ),
            Self::DeleteZeroDomain { site, domain } => format!(
                "delete custom domain {domain} from site {site} of the zero-cost project (the \
                 paid site keeps serving it)"
            ),
        }
    }
}

/// ID of the end check of the create stage.
pub const STEP_CHECK: &str = "downgrade-check";

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn touches_old_service(&self) -> bool {
        matches!(self, Self::RemovePaidSide { .. })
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

impl From<GraduateError> for Error {
    fn from(err: GraduateError) -> Self {
        match err {
            GraduateError::Port(err) => Self::Port(err),
            other => Self::Refused(other.to_string()),
        }
    }
}

impl From<super::abort::Error> for Error {
    fn from(err: super::abort::Error) -> Self {
        match err {
            super::abort::Error::Port(err) => Self::Port(err),
            super::abort::Error::Refused(text) => Self::Refused(text),
        }
    }
}

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

// ---------------------------------------------------------------------------------------------
// What every stage of a downgrade starts from
// ---------------------------------------------------------------------------------------------

/// The request as the stages of a downgrade see it: about the zero-cost project (zcd.toml names
/// the paid project until the ci stage), with `[graduate]` back from the progress object once the
/// ci stage removed it from zcd.toml. Refused when the zero-cost project does not exist: the app
/// needs one to go back to (`zcd init`).
pub async fn zero_cost_request(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<GraduateRequest, GraduateError> {
    let app = request.manifest.name.clone();
    // zcd.toml still names the paid project: the move recorded there says where the app goes.
    if let Some(paid) = request
        .manifest
        .project
        .as_deref()
        .and_then(|id| ProjectId::parse(id).ok())
        && let Ok(Some(found)) = ports.projects.get_project(&paid).await
        && found.labels.get(super::labels::LABEL_GRADUATE) == Some(&app)
    {
        let at = progress_location(found.number);
        if let Some(stored) = ports.objects.read(&at).await? {
            let progress = parse_progress(&at, &stored.bytes)?;
            if ports
                .projects
                .get_project(&progress.from_project)
                .await?
                .is_none()
            {
                return Err(missing_zero_cost(&app, &progress.from_project));
            }
        }
    }
    let mut request = super::ci::as_old_project(ports, request).await?;
    let Some(project) = request.manifest.project.as_deref() else {
        return Err(refused(format!(
            "zcd.toml of {app} names no project: run `zcd init` first"
        )));
    };
    let from = ProjectId::parse(project)
        .map_err(|err| refused(format!("zcd.toml: project `{project}`: {err}")))?;
    if ports.projects.get_project(&from).await?.is_none() {
        return Err(missing_zero_cost(&app, &from));
    }
    if request.manifest.graduate.is_none()
        && let Some(progress) =
            super::progress::load(ports.projects, ports.objects, &from, &app).await?
        && progress.direction == Direction::Down
    {
        request.manifest.graduate = progress.graduate;
    }
    Ok(request)
}

/// Plans `stage` of a downgrade for a request [`zero_cost_request`] made.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    stage: Stage,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    match stage {
        Stage::Create => create::plan(ports, request).await,
        Stage::Ci => super::ci::plan(ports, Direction::Down, request).await,
        Stage::Data => super::data::plan(ports, Direction::Down, request).await,
        Stage::Switch => super::switch::plan(ports, Direction::Down, request).await,
        Stage::Cleanup => cleanup::plan(ports, request).await,
    }
}

/// zcd.toml back in the zero-cost project `from`: `project` and `isolated` as that project has
/// it ([`super::ci::back::restored_manifest`]), and without the `[graduate]` table (its lines up
/// to the next table go). Refused when the result would differ in anything else.
pub fn downgraded_manifest(text: &str, from: &ProjectId, isolated: bool) -> Result<String, String> {
    let before = Manifest::from_toml_str(text).map_err(|err| err.to_string())?;
    let mut stripped = String::with_capacity(text.len());
    let mut in_graduate = false;
    for line in text.split_inclusive('\n') {
        let head = line.trim_start();
        if head.starts_with('[') {
            let name = head
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or_default()
                .trim();
            in_graduate = name == "graduate" || name.starts_with("graduate.");
        }
        if !in_graduate {
            stripped.push_str(line);
        }
    }
    let out = super::ci::back::restored_manifest(&stripped, from, isolated)?;
    let after = Manifest::from_toml_str(&out).map_err(|err| err.to_string())?;
    let mut expected = before;
    expected.project = Some(from.to_string());
    expected.isolated = isolated;
    expected.graduate = None;
    if after != expected {
        return Err(format!(
            "zcd cannot change only `project`, `isolated` and the [graduate] table in this \
             zcd.toml; set project = \"{from}\" and remove [graduate] by hand"
        ));
    }
    Ok(out)
}

fn missing_zero_cost(app: &str, from: &ProjectId) -> GraduateError {
    refused(format!(
        "the zero-cost project {from} that {app} moves back to does not exist (or you cannot see \
         it): run `zcd init` first (with `--isolated {app}` for a project of its own), set \
         `project` in zcd.toml to it, then run `zcd downgrade` again"
    ))
}

/// Refuses while the kill switch of either project is tripped or untrustworthy (exit 20/21).
pub(super) async fn check_guards(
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

/// The move of a downgrade as recorded, with both projects: refused unless the recorded move is a
/// downgrade (`stage` names the stage asked for).
pub(super) async fn recorded_down(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    stage: Stage,
) -> Result<Recorded, GraduateError> {
    let found = recorded(ports, manifest).await?;
    if found.progress.direction != Direction::Down {
        return Err(refused(format!(
            "no downgrade of {} is recorded: run `zcd downgrade --stage create` before stage \
             {stage}",
            manifest.name
        )));
    }
    Ok(found)
}

/// The site a downgrade routes the app on in the zero-cost project `from`: its own site
/// `<from>-<app>` when the app has its own domain and the project is shared, or its default site
/// keeps a permanent redirect of the app (the domain cannot go to a site that sends it away);
/// else `None`, the default site.
pub fn own_site(
    from: &Project,
    app: &str,
    domain: Option<&str>,
    redirects: &[super::progress::Redirect],
) -> Result<Option<SiteId>, GraduateError> {
    if domain.is_none() {
        return Ok(None);
    }
    let shared = from
        .labels
        .get(crate::reconcile::init::LABEL_HOST)
        .map(String::as_str)
        != Some(crate::reconcile::init::HOST_ISOLATED);
    let permanent = redirects.iter().any(|redirect| {
        redirect.site == from.id.as_str()
            && redirect.status == super::progress::RedirectStatus::MovedPermanently
    });
    if !shared && !permanent {
        return Ok(None);
    }
    crate::reconcile::route::app_site_id(&from.id, app)
        .map(Some)
        .map_err(|err| refused(err.to_string()))
}

// ---------------------------------------------------------------------------------------------
// Applying the create and cleanup stages
// ---------------------------------------------------------------------------------------------

/// Applies a create or cleanup plan of a downgrade and returns one line per step done.
pub(super) async fn apply(
    ports: GraduatePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    plan: &Plan,
    target: Option<&ProjectId>,
    now: SystemTime,
    steps: &[Step],
) -> Result<Vec<String>, GraduateError> {
    let PlanBody::Downgrade(spec) = &plan.body else {
        return Err(refused(format!("plan {id} is not a downgrade plan")));
    };
    if spec.direction != Direction::Down {
        return Err(refused(format!(
            "plan {id} is a downgrade plan of another direction: it is corrupt"
        )));
    }
    let aborting = matches!(steps.first(), Some(Step::AbortSetup { .. }));
    match spec.stage {
        _ if aborting => abort::check_steps(spec, steps)?,
        Stage::Create => create::check_steps(spec, steps)?,
        Stage::Cleanup => cleanup::check_steps(spec, steps)?,
        other => {
            return Err(refused(format!(
                "plan {id} lists downgrade steps for stage {other}: it is corrupt"
            )));
        }
    }
    match spec.stage {
        _ if aborting => {
            let StageSteps::Downgrade(_) = &spec.steps else {
                return Err(refused(format!("plan {id} is corrupt")));
            };
            crate::plan::verify_for_apply(
                id,
                plan,
                target.unwrap_or(&plan.project),
                &AbortState { ports },
                now,
            )
            .await?;
        }
        Stage::Create => create::verify(ports, id, plan, target, now).await?,
        _ => cleanup::verify(ports, id, plan, target, now).await?,
    }
    // The live state moves from here on: the next step is a fresh plan.
    store.remove(id).map_err(crate::plan::ApplyError::Store)?;
    let from = project(ports, &spec.from_project).await?;
    let to = project(ports, &spec.to_project).await?;
    super::abort::route_quota(ports, &from.id, &to.id);
    let at = progress_location(to.number);
    let stored = ports
        .objects
        .read(&at)
        .await?
        .ok_or_else(|| refused("the progress object of the move is gone"))?;
    let observed = parse_progress(&at, &stored.bytes)?;
    let trip = ProjectKillSwitch {
        objects: ports.objects,
        mirror: MirrorSource::of(&to.labels, ports.run, ports.projects),
        project: &to.id,
        number: to.number,
    };
    let mut runner = StepRunner::open(
        ports.objects,
        at,
        &trip,
        ports.clock,
        Progress {
            direction: Direction::Down,
            ..observed
        },
    )
    .await?;
    runner.recordable();
    if spec.stage == Stage::Create {
        // Planned from the live resources: a planned step runs even when recorded before.
        let planned: Vec<StepId> = steps.iter().map(Step::id).collect();
        runner.forget(&planned);
    }
    let manifest = steps.iter().find_map(|step| match step {
        Step::CleanupSetup { manifest } => Some((**manifest).clone()),
        _ => None,
    });
    let mut executor = Executor {
        ports,
        store,
        spec,
        from: &from,
        to: &to,
        manifest,
        now,
    };
    let result = if aborting {
        runner.run_abort(steps, &mut executor).await
    } else {
        runner.run_stage(spec.stage, steps, &mut executor).await
    };
    let lines = runner
        .lines()
        .iter()
        .map(|line| format!("done: {line}"))
        .collect();
    result.map_err(|err| engine_error(err, &spec.app))?;
    Ok(lines)
}

async fn project(ports: GraduatePorts<'_>, id: &ProjectId) -> Result<Project, GraduateError> {
    ports
        .projects
        .get_project(id)
        .await?
        .ok_or_else(|| refused(format!("project {id} is gone")))
}

fn engine_error(err: EngineError<Error>, app: &str) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Step { step, error } => refused(format!(
            "step {step} failed: {error}; the steps before it are done, run `zcd downgrade {app} \
             --resume` to plan the rest"
        )),
        other => refused(other.to_string()),
    }
}

/// The drift check of an abort plan: the progress object's steps as the plan saw them.
struct AbortState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl crate::plan::CurrentState for AbortState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<crate::plan::StateSnapshot, crate::plan::StateError> {
        let PlanBody::Downgrade(spec) = body else {
            return Err(crate::plan::StateError::WrongKind {
                expected: "downgrade",
                found: body.kind(),
            });
        };
        let paid = self
            .ports
            .projects
            .get_project(&spec.to_project)
            .await
            .map_err(crate::plan::StateError::Port)?
            .ok_or_else(|| {
                crate::plan::StateError::Encode(format!("project {} is gone", spec.to_project))
            })?;
        let at = progress_location(paid.number);
        let stored = self
            .ports
            .objects
            .read(&at)
            .await
            .map_err(crate::plan::StateError::Port)?
            .ok_or_else(|| crate::plan::StateError::Encode("no progress object".to_owned()))?;
        let progress = parse_progress(&at, &stored.bytes).map_err(crate::plan::StateError::Port)?;
        crate::plan::StateSnapshot::of(&progress.done_steps)
    }
}

struct Executor<'a, 'p> {
    ports: GraduatePorts<'a>,
    store: &'a dyn PlanStore,
    spec: &'p GraduateSpec,
    /// The zero-cost project (the new side).
    from: &'p Project,
    /// The paid project (the old side).
    to: &'p Project,
    /// zcd.toml as the cleanup plan read it.
    manifest: Option<Manifest>,
    now: SystemTime,
}

#[async_trait]
impl StepExecutor<Step> for Executor<'_, '_> {
    type Error = Error;

    async fn run(&mut self, step: &Step, _progress: &Progress) -> Result<StepDone, Error> {
        let ports = self.ports;
        let app = self.spec.app.as_str();
        // The app's resources move from the paid project into the zero-cost one.
        let target = AppTarget {
            from: &self.to.id,
            to: &self.from.id,
            app,
            store: self.store,
        };
        let refused = |err: GraduateError| Error::Refused(err.to_string());
        let mut notes = Vec::new();
        match step {
            Step::Record { graduate } => {
                let graduate = (**graduate).clone();
                return Ok(
                    StepDone::line(step.describe()).with_update(move |progress| {
                        progress.graduate = Some(graduate.clone());
                    }),
                );
            }
            Step::RuntimeAccount { create, actors } => {
                run_runtime_account(ports, &target, *create, actors).await?;
            }
            Step::FirestoreReader { location, account } => {
                run_firestore(ports, &target, location, account).await?;
            }
            Step::CopyImage {
                source,
                target: into,
                ..
            } => {
                notes = run_copy_image(ports, source, into).await.map_err(refused)?;
            }
            Step::FilterImage { tag } => {
                // Built into the paid project, copied to the zero-cost one.
                let both = AppTarget {
                    from: &self.from.id,
                    to: &self.to.id,
                    app,
                    store: self.store,
                };
                notes = run_filter_image(ports, &both, tag).await.map_err(refused)?;
            }
            Step::CopySecrets { copies } => run_copy_secrets(ports, &target, copies).await?,
            Step::CreateService { region, manifest } => {
                run_zero_cost_service(ports, &target, manifest, region)
                    .await
                    .map_err(refused)?;
            }
            Step::Preview { region, manifest } => {
                run_preview(ports, &target, manifest, region)
                    .await
                    .map_err(refused)?;
            }
            Step::Route {
                preview,
                region,
                path,
                site,
                isolated,
            } => {
                let site = site.clone().map(SiteId);
                let on = RouteTarget {
                    project: &self.from.id,
                    site: site.as_ref(),
                    isolated: *isolated,
                };
                notes = run_route_on(ports, &target, on, path, region, *preview)
                    .await
                    .map_err(refused)?;
            }
            Step::Domain { domain, site } => {
                let site = site.clone().map(SiteId);
                notes = run_domain_on(ports, &target, site.as_ref(), domain)
                    .await
                    .map_err(refused)?;
            }
            Step::Check { path, region } => {
                notes.push(
                    run_check(ports, &target, region, path, "downgrade")
                        .await
                        .map_err(refused)?,
                );
            }
            Step::CleanupSetup { .. } => {}
            Step::DeleteCloudSql { changes } => {
                notes =
                    cleanup::delete_cloud_sql(ports, &self.to.id, app, changes, self.now).await?;
            }
            Step::RemoveSpendCap { budget } => {
                gone_is_fine(
                    ports
                        .budgets
                        .delete_budget(&BudgetName(budget.clone()))
                        .await,
                )?;
            }
            Step::ZeroCostState => notes.push(cleanup::zero_cost_state(ports, self.to).await?),
            Step::ProjectLabels { remove } | Step::LevelLabels { remove } => {
                let remove: Vec<&str> = remove.iter().map(String::as_str).collect();
                merge_labels(ports, &self.to.id, &Default::default(), &remove)
                    .await
                    .map_err(|err| Error::Refused(err.to_string()))?;
            }
            Step::Init { new_project_suffix } => {
                notes = cleanup::init(
                    ports,
                    &self.from.id,
                    self.to,
                    app,
                    self.manifest.as_ref(),
                    new_project_suffix,
                )
                .await?;
            }
            Step::DeleteGuard => notes = cleanup::delete_guard(ports, &self.from.id, app).await?,
            Step::DeleteMoveJobs => {
                let deleted =
                    delete_move_jobs(ports, None, &self.from.id, &self.to.id, app).await?;
                notes.push(format!("{deleted} job(s)"));
            }
            Step::RevokePaidAccount { account } => {
                cleanup::revoke_paid_account(ports, &self.from.id, app, account).await?;
            }
            Step::RemovePaidSide { changes } => {
                notes =
                    super::abort::run_planned(ports, &self.to.id, app, false, changes, self.now)
                        .await?;
            }
            Step::DeleteFilterParts => {
                let manifest = self
                    .manifest
                    .as_ref()
                    .ok_or_else(|| Error::Refused("the plan has no setup".to_owned()))?;
                notes = delete_filter_parts(ports, manifest, self.from, self.to).await?;
            }
            Step::DeleteExportBucket { bucket } => {
                super::abort::check_export_bucket(bucket, self.to.number)?;
                gone_is_fine(ports.buckets.delete_bucket(bucket).await)?;
            }
            Step::PointerBack => {
                let at = super::progress::pointer_location(self.from.number, app);
                super::progress::write_pointer(
                    ports.objects,
                    &at,
                    &self.to.id,
                    super::progress::PointerStage::Back,
                    true,
                )
                .await?;
            }
            Step::AbortSetup { .. } => {}
            Step::UnmarkPaid => notes = abort::unmark_paid(ports, self.to, app).await?,
            Step::RemoveZeroSide { changes } => {
                notes =
                    abort::remove_zero_side(ports, &self.from.id, app, changes, self.now).await?;
            }
            Step::DeleteZeroDomain { site, domain } => {
                abort::delete_zero_domain(ports, &self.from.id, site, domain).await?;
            }
        }
        let mut line = step.describe();
        for note in notes {
            line.push_str("; ");
            line.push_str(&note);
        }
        Ok(StepDone::line(line))
    }
}
