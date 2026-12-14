//! Stage `ci` of `zcd graduate`: deploys to the old project stop (`zcd-graduated-to` on the old
//! service), and the app's CI, its scheduled rebuilds and its repository changes move to the
//! paid project.
//!
//! **Steps**, in order, each planned only when its work is not done yet (the plan reads the live
//! resources, so a repeated plan of a finished stage has nothing to do):
//! 1. the label `zcd-graduated-to=<paid project>` on the old service and its preview: from then
//!    on `zcd deploy` refuses them with exit 22 (a person's deploy and the CI of this zcd
//!    version; an older zcd in the old workflow does not know the label, and its deploy roles go
//!    in the data stage);
//! 2. the old project's Cloud Scheduler jobs of the app are paused (resumed only by an abort);
//! 3. in the paid project, what `zcd ci` sets up there: the Workload Identity pool, the app's
//!    GitHub provider (the same repository and IDs as the old project's provider) and the CI
//!    roles on the paid project's service, accounts, image repositories and dist bucket;
//! 4. the image the old service runs now is copied byte for byte into the paid project (an old
//!    deploy since the create stage may have changed it), when the paid service exists;
//! 5. the repository changes: the workflow `zcd ci` writes for the paid project, and zcd.toml
//!    with `project` = the paid project and `isolated = true`. Nothing else is written, never a
//!    Dockerfile;
//! 6. with scheduled rebuilds: a copy of the GitHub token secret, then the dispatch service and
//!    the app's jobs in the paid project, paused;
//! 7. the end: once `git fetch` shows the new workflow and zcd.toml on the deploy branch of
//!    `origin`, the new jobs are resumed (with Cloud SQL only at the end of the data stage,
//!    which creates the service). Until the person commits and pushes, the stage waits there.
//!
//! The GitHub identity comes from the old project's provider (`zcd ci` made it there): its
//! attribute condition holds the repository's IDs, its mapping the repository and the branches.
//! A provider this zcd would not write is refused: run `zcd ci` in the old project first.
//!
//! After step 5 the repository's zcd.toml names the paid project. [`as_old_project`] turns such
//! a request back into one about the old project, so every stage still starts from it.
//!
//! `zcd downgrade` runs the same steps the other way: the paid project is the old side, the
//! zero-cost project the new one, and zcd.toml gets the zero-cost project back without its
//! `[graduate]` table (the create stage of the downgrade recorded it in the progress object).

pub(super) mod back;

use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::create::{ANNOTATION_COPIED_FROM, COPY_TAG, MoveQuota, paid_service, parse_pinned};
use super::engine::{
    EngineError, EngineStep, OldProjectKillSwitch, ProjectKillSwitch, StepDone, StepExecutor,
    StepRunner, TripCheck,
};
use super::image_copy::{copy_image, copy_needed, oci_repo, pinned};
use super::labels::{LABEL_GRADUATE, LABEL_GRADUATED_TO};
use super::progress::{self, Progress, StepId, progress_location};
use super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StagePlan, StageSteps,
};
use crate::changes::{
    ChangeError, ChangeSet, Proposed, RepoError, RepoFiles, RepoPath, protected_paths,
};
use crate::killswitch_image::{KILLSWITCH_PACKAGE, system_repository};
use crate::ks_guard::{MirrorSource, Verdict, killswitch_service};
use crate::manifest::{GraduateDatabase, Manifest, Scheduler};
use crate::plan::{
    ApplyError, CurrentState, Plan, PlanBody, PlanId, PlanStore, StateError, StateSnapshot,
    verify_for_apply,
};
use crate::ports::{
    JobName, JobState, OciRepo, PortError, Project, ProjectId, RepositoryName, SchedulerJob,
    Secret, SecretVersionName, SecretVersionState, Service, ServiceState, WifState,
    WorkloadIdentityPoolName, WorkloadIdentityProviderName,
};
use crate::preview::preview_service_name;
use crate::reconcile::app_account::needs_own_account;
use crate::reconcile::ci::{
    self as zcd_ci, ATTR_REPO_TARGET, CiError, CiPorts, CiSpec, CiTarget, POOL_ID,
    attribute_condition, provider_id, provider_spec,
};
use crate::reconcile::down::MANIFEST_PATH;
use crate::reconcile::init::{
    APP_REPOSITORY, DEFAULT_REGION, HOST_ISOLATED, LABEL_HOST, LABEL_REGION,
};
use crate::reconcile::schedule::{self, ANNOTATION_VERSION, SCHEDULER_API};
use crate::workflow::{self, DistPin, WORKFLOW_PATH};

/// One step of the stage, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// `zcd-graduated-to` on the old service and its preview: deploys there stop with exit 22.
    MarkOldService,
    /// The app's Cloud Scheduler jobs in the old project, paused.
    PauseOldJobs { jobs: Vec<String> },
    /// What `zcd ci` sets up in the paid project: pool, provider and CI roles (no scheduled
    /// rebuilds and no workflow: later steps).
    Identity { spec: Box<CiSpec> },
    /// The image the old service runs, copied byte for byte into the paid project.
    CopyImage { source: String, target: String },
    /// The workflow and zcd.toml of the app's repository.
    RepoChanges { changes: ChangeSet },
    /// The GitHub token secret of scheduled rebuilds, `version` of the old project's.
    CopyToken { version: String },
    /// The dispatch service and the app's Cloud Scheduler jobs in the paid project, paused.
    Schedule { jobs: Vec<String> },
    /// The pushed workflow and zcd.toml on the deploy branch; then the new jobs are resumed.
    Pushed(Box<PushCheck>),
}

/// What the last step of the stage checks on the deploy branch of `origin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushCheck {
    /// The app's repository where the plan was made (`RepoFiles::id`): `zcd apply` writes the
    /// repository changes and reads its `origin` remote there.
    pub repository: String,
    /// The deploy branch.
    pub branch: String,
    /// The CI of the paid project; `None`: the app has no CI, only zcd.toml moves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<CiTarget>,
    /// The zcd binary the new workflow pins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<DistPin>,
    /// Resume the app's jobs in the paid project once pushed (not with Cloud SQL: its service
    /// comes in the data stage).
    pub resume_jobs: bool,
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        StepId::known(match self {
            Self::MarkOldService => "ci-mark-old-service",
            Self::PauseOldJobs { .. } => "ci-pause-old-jobs",
            Self::Identity { .. } => "ci-identity",
            Self::CopyImage { .. } => "ci-copy-image",
            Self::RepoChanges { .. } => "ci-repo-changes",
            Self::CopyToken { .. } => "ci-copy-token",
            Self::Schedule { .. } => "ci-schedule",
            Self::Pushed(_) => "ci-pushed",
        })
    }

    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::MarkOldService => {
                "label the old service and its preview zcd-graduated-to: deploys to the old \
                 project stop (exit 22)"
                    .to_owned()
            }
            Self::PauseOldJobs { jobs } => format!(
                "pause the scheduled rebuilds of the old project ({})",
                jobs.join(", ")
            ),
            Self::Identity { spec } => {
                let lines: Vec<String> = spec
                    .changes
                    .iter()
                    .map(|change| spec.describe(change))
                    .collect();
                format!(
                    "set up the CI of {} in {}: {}",
                    spec.target.slug(),
                    spec.target.project,
                    lines.join("; ")
                )
            }
            Self::CopyImage { source, target } => {
                format!("copy the image the old service runs ({source}) to {target}")
            }
            Self::RepoChanges { changes } => format!(
                "write the repository changes ({}; diff below): commit and push them",
                changes
                    .changes
                    .iter()
                    .map(|change| change.describe())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::CopyToken { version } => format!(
                "copy the GitHub token of scheduled rebuilds (version {version}; the value is \
                 never shown)"
            ),
            Self::Schedule { jobs } => format!(
                "set up the scheduled rebuilds in the paid project, paused until the new \
                 workflow is pushed ({})",
                jobs.join(", ")
            ),
            Self::Pushed(check) => format!(
                "wait until origin/{} has the new {}{MANIFEST_PATH}{}",
                check.branch,
                if check.ci.is_some() {
                    format!("{WORKFLOW_PATH} and ")
                } else {
                    String::new()
                },
                if check.resume_jobs {
                    ", then resume the new scheduled rebuilds"
                } else {
                    ""
                }
            ),
        }
    }
}

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn touches_old_service(&self) -> bool {
        matches!(self, Self::MarkOldService)
    }
}

/// Why a step of the stage failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Ci(#[from] CiError),
    #[error(transparent)]
    Changes(#[from] ChangeError),
    #[error("{0}")]
    Refused(String),
    /// The person has not pushed the repository changes yet: the stage waits.
    #[error("{0}")]
    NotPushed(String),
}

impl From<GraduateError> for Error {
    fn from(err: GraduateError) -> Self {
        Self::Refused(err.to_string())
    }
}

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

// ---------------------------------------------------------------------------------------------
// The request after the repository changes
// ---------------------------------------------------------------------------------------------

/// The request as the stages see it: once the ci stage has written `project` = the paid project
/// (and `isolated = true`) into zcd.toml, a request about that project is turned back into one
/// about the old project (from the paid project's progress object), with `isolated` as the old
/// project has it. Any other request is returned as it is.
pub async fn as_old_project(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<GraduateRequest, GraduateError> {
    let manifest = &request.manifest;
    let Some(project) = manifest
        .project
        .as_deref()
        .and_then(|id| ProjectId::parse(id).ok())
    else {
        return Ok(request.clone());
    };
    let paid = match ports.projects.get_project(&project).await {
        Ok(Some(found)) => found,
        // Missing or not readable: the stage reports it in its own words.
        Ok(None) | Err(PortError::PermissionDenied { .. }) => return Ok(request.clone()),
        Err(err) => return Err(err.into()),
    };
    if paid.labels.get(LABEL_GRADUATE) != Some(&manifest.name) {
        return Ok(request.clone());
    }
    let at = progress_location(paid.number);
    let Some(stored) = ports.objects.read(&at).await? else {
        return Err(refused(format!(
            "zcd.toml names project {project}, the paid project of {}, but no move is recorded \
             there (gs://{}/{}); set `project` back to the zero-cost project",
            manifest.name, at.bucket, at.object
        )));
    };
    let recorded = progress::parse_progress(&at, &stored.bytes)?;
    if recorded.app != manifest.name || recorded.to_project != project {
        return Err(refused(format!(
            "gs://{}/{} records app {} moving to {}, not {} to {project}",
            at.bucket, at.object, recorded.app, recorded.to_project, manifest.name
        )));
    }
    let old = ports
        .projects
        .get_project(&recorded.from_project)
        .await?
        .ok_or_else(|| refused(format!("project {} is gone", recorded.from_project)))?;
    let mut request = request.clone();
    request.manifest.project = Some(recorded.from_project.to_string());
    request.manifest.isolated =
        old.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED);
    Ok(request)
}

/// zcd.toml with `project` = `to` and `isolated = true`, everything else as it was (comments
/// included). Refused when the result would differ from the manifest in anything else.
pub fn moved_manifest(text: &str, to: &ProjectId) -> Result<String, String> {
    let before = Manifest::from_toml_str(text).map_err(|err| err.to_string())?;
    let by_hand = format!("set project = \"{to}\" and isolated = true in zcd.toml by hand");
    let mut out = String::with_capacity(text.len() + 32);
    let mut top_level = true;
    let mut after_project = None;
    let mut isolated_done = false;
    for line in text.split_inclusive('\n') {
        let (body, ending) = split_ending(line);
        if body.trim_start().starts_with('[') {
            top_level = false;
        }
        match (top_level, key_of(body)) {
            (true, Some("project")) if after_project.is_none() => {
                out.push_str(&with_comment(&format!("project = \"{to}\""), body));
                out.push_str(ending);
                after_project = Some((out.len(), ending));
            }
            (true, Some("isolated")) if !isolated_done => {
                isolated_done = true;
                out.push_str(&with_comment("isolated = true", body));
                out.push_str(ending);
            }
            _ => out.push_str(line),
        }
    }
    let Some((at, ending)) = after_project else {
        return Err(format!(
            "zcd.toml has no top-level `project = ...` line; {by_hand}"
        ));
    };
    if !isolated_done {
        let line = match ending {
            "" => "\nisolated = true\n".to_owned(),
            ending => format!("isolated = true{ending}"),
        };
        out.insert_str(at, &line);
    }
    let after = Manifest::from_toml_str(&out).map_err(|err| err.to_string())?;
    let mut expected = before;
    expected.project = Some(to.to_string());
    expected.isolated = true;
    if after != expected {
        return Err(format!(
            "zcd cannot change only `project` and `isolated` in this zcd.toml; {by_hand}"
        ));
    }
    Ok(out)
}

fn split_ending(line: &str) -> (&str, &str) {
    let body = line.strip_suffix('\n').unwrap_or(line);
    let body = body.strip_suffix('\r').unwrap_or(body);
    (body, &line[body.len()..])
}

/// The bare key of a `key = value` line.
fn key_of(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(trimmed.len());
    let (key, rest) = trimmed.split_at(end);
    (!key.is_empty() && rest.trim_start().starts_with('=')).then_some(key)
}

/// `line` with the comment of `old` kept (project IDs and `true` hold no `#`).
fn with_comment(line: &str, old: &str) -> String {
    match old.find('#') {
        Some(at) => format!("{line} {}", &old[at..]),
        None => line.to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// The GitHub identity of the old project's CI
// ---------------------------------------------------------------------------------------------

/// The repository's IDs from an attribute condition this zcd writes.
fn condition_ids(condition: &str) -> Option<(u64, u64)> {
    let rest = condition.strip_prefix("assertion.repository_owner_id == '")?;
    let (owner, rest) = rest.split_once("' && assertion.repository_id == '")?;
    let repository = rest.strip_suffix('\'')?;
    let ids = (owner.parse().ok()?, repository.parse().ok()?);
    (attribute_condition(ids.0, ids.1) == condition).then_some(ids)
}

/// `(<owner>, <repo>, <branch>)` of every `workflow_ref` the mapping compares, in order.
fn workflow_refs(mapping: &str) -> Vec<(String, String, String)> {
    let marker = "assertion.workflow_ref == '";
    let suffix = format!("/{WORKFLOW_PATH}");
    let mut out = Vec::new();
    let mut rest = mapping;
    while let Some(at) = rest.find(marker) {
        rest = &rest[at + marker.len()..];
        let Some(end) = rest.find('\'') else { break };
        let value = &rest[..end];
        rest = &rest[end..];
        let parsed = value.split_once("@refs/heads/").and_then(|(path, branch)| {
            let (owner, repo) = path.strip_suffix(&suffix)?.split_once('/')?;
            Some((owner.to_owned(), repo.to_owned(), branch.to_owned()))
        });
        out.extend(parsed);
    }
    out
}

fn provider_name(project: &ProjectId, app: &str) -> WorkloadIdentityProviderName {
    WorkloadIdentityProviderName {
        pool: WorkloadIdentityPoolName {
            project: project.clone(),
            pool_id: POOL_ID.to_owned(),
        },
        provider_id: provider_id(app),
    }
}

/// The old project's CI of the app as a target in the paid project, `None` when the old project
/// has no provider for it. A provider this zcd would not write for the same inputs is refused.
pub(super) async fn paid_ci(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    from: &Project,
    paid: &Project,
) -> Result<Option<CiTarget>, GraduateError> {
    let app = &manifest.name;
    let name = provider_name(&from.id, app);
    let provider = match ports.wif.get_pool(&name.pool).await? {
        Some(pool) if pool.state != WifState::Deleted => ports.wif.get_provider(&name).await?,
        _ => None,
    };
    let Some(provider) = provider.filter(|p| p.state != WifState::Deleted) else {
        return Ok(None);
    };
    let fix = format!(
        "run `zcd ci` in the old project {} first (it brings the provider {} up to date), then \
         plan again",
        from.id, name.provider_id
    );
    let ids = provider
        .spec
        .attribute_condition
        .as_deref()
        .and_then(condition_ids);
    let refs = provider
        .spec
        .attribute_mapping
        .get(&format!("attribute.{ATTR_REPO_TARGET}"))
        .map(|mapping| workflow_refs(mapping))
        .unwrap_or_default();
    let (Some((owner_id, repository_id)), Some((owner, repo, deploy)), Some((_, _, scheduled))) =
        (ids, refs.first(), refs.get(1))
    else {
        return Err(refused(format!(
            "the provider {} of {} does not name the repository's IDs and branches the way this \
             zcd does; {fix}",
            name.provider_id, from.id
        )));
    };
    let project_region = paid
        .labels
        .get(LABEL_REGION)
        .cloned()
        .unwrap_or_else(|| DEFAULT_REGION.to_owned());
    let region = manifest
        .region
        .clone()
        .or_else(|| manifest.recipe.required_region().map(str::to_owned))
        .unwrap_or_else(|| project_region.clone());
    let old_target = CiTarget {
        project: from.id.clone(),
        project_number: from.number.0,
        app: app.clone(),
        owner: owner.clone(),
        repo: repo.clone(),
        owner_id,
        repository_id,
        region: region.clone(),
        repository_region: String::new(),
        deploy_branch: manifest
            .deploy
            .branch
            .clone()
            .unwrap_or_else(|| deploy.clone()),
        preview_branch: manifest.preview.as_ref().map(|p| p.branch.clone()),
        schedule: manifest.deploy.schedule.clone(),
        zcd_version: ports.dist.version.clone(),
        default_branch: Some(scheduled.clone()),
        scheduler: manifest.deploy.scheduler,
        own_runtime_account: needs_own_account(manifest),
    };
    if provider_spec(&old_target) != provider.spec {
        return Err(refused(format!(
            "the provider {} of {} is not the one this zcd writes for {} on branch {}; {fix}",
            name.provider_id,
            from.id,
            old_target.slug(),
            old_target.deploy_branch
        )));
    }
    Ok(Some(CiTarget {
        project: paid.id.clone(),
        project_number: paid.number.0,
        repository_region: if project_region == region {
            String::new()
        } else {
            project_region
        },
        ..old_target
    }))
}

fn ci_ports(ports: GraduatePorts<'_>) -> CiPorts<'_> {
    CiPorts {
        projects: ports.projects,
        wif: ports.wif,
        run: ports.run,
        iam: ports.iam,
        ar: ports.ar,
        buckets: ports.buckets,
        objects: ports.objects,
        service_usage: ports.service_usage,
        scheduler: ports.scheduler,
        secrets: ports.secrets,
        pause: ports.pause,
    }
}

/// A repository that holds nothing: `zcd ci`'s observation reads the workflow file only for its
/// own plan digest, and the steps here never write through it.
struct NoRepo;

impl RepoFiles for NoRepo {
    fn id(&self) -> String {
        String::new()
    }
    fn read(&self, _path: &RepoPath) -> Result<Option<Vec<u8>>, RepoError> {
        Ok(None)
    }
    fn write(&self, path: &RepoPath, _bytes: &[u8]) -> Result<(), RepoError> {
        Err(no_repository(path))
    }
    fn remove(&self, path: &RepoPath) -> Result<(), RepoError> {
        Err(no_repository(path))
    }
}

fn no_repository(path: &RepoPath) -> RepoError {
    RepoError::Io {
        path: path.to_string(),
        source: std::io::Error::other("no repository was given"),
    }
}

/// `zcd ci`'s observation of the paid project, with the dispatch image taken from the paid
/// project's `zcd-system` when it has no kill-switch service of its own (its guard runs in the
/// old project; the create stage built the image there anyway).
async fn observe_paid(
    ports: GraduatePorts<'_>,
    target: &CiTarget,
) -> Result<zcd_ci::Observed, GraduateError> {
    let mut observed = zcd_ci::observe(ci_ports(ports), target, &NoRepo)
        .await
        .map_err(|err| refused(err.to_string()))?;
    if let Some(wanted) = observed.schedule.wanted.as_mut()
        && wanted.dispatch_image.is_none()
        && ports
            .run
            .get_service(&killswitch_service(&target.project))
            .await?
            .is_none()
        && let Some(tag) = zcd_ci::embedded_killswitch_tag()
        && let Some(digest) = ports
            .ar
            .tag_digest(
                &system_repository(&target.project),
                KILLSWITCH_PACKAGE,
                &tag,
            )
            .await?
    {
        wanted.dispatch_image = Some(schedule::dispatch_image(&target.project, &digest));
    }
    Ok(observed)
}

// ---------------------------------------------------------------------------------------------
// Observation shared by the plan and its drift check
// ---------------------------------------------------------------------------------------------

/// The app's services in `project` (production and preview), wherever they run.
async fn app_services(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Vec<Service>, PortError> {
    let preview = preview_service_name(app);
    let mut found: Vec<Service> = ports
        .run
        .list_services(project)
        .await?
        .into_iter()
        .filter(|service| service.name.service == app || service.name.service == preview)
        .collect();
    found.sort_by(|a, b| a.name.service.cmp(&b.name.service));
    Ok(found)
}

/// The app's Cloud Scheduler jobs in `project` (`zcd-<app>-<n>` calling its dispatch service).
async fn app_jobs(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Vec<SchedulerJob>, PortError> {
    if ports
        .service_usage
        .service_state(project, SCHEDULER_API)
        .await?
        != ServiceState::Enabled
    {
        return Ok(Vec::new());
    }
    Ok(ports
        .scheduler
        .list_jobs(project, schedule::DISPATCH_REGION)
        .await?
        .into_iter()
        .filter(|job| {
            schedule::job_index(app, &job.name.job).is_some()
                && schedule::job_app(project, job).as_deref() == Some(app)
        })
        .collect())
}

/// What the drift check compares.
#[derive(Debug, Serialize)]
struct CiObserved {
    /// `zcd-graduated-to` of the app's old services.
    old_labels: Vec<(String, Option<String>)>,
    old_image: Option<String>,
    old_jobs: Vec<(String, String)>,
    paid_jobs: Vec<(String, String)>,
    ci: Option<zcd_ci::Observed>,
    old_token: Option<String>,
    paid_token: Option<String>,
}

fn job_states(jobs: &[SchedulerJob]) -> Vec<(String, String)> {
    jobs.iter()
        .map(|job| (job.name.job.clone(), format!("{:?}", job.state)))
        .collect()
}

async fn token_text(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Option<String>, PortError> {
    Ok(ports
        .secrets
        .get_secret(&schedule::token_secret(project, app))
        .await?
        .map(|secret| format!("{:?}", secret.annotations)))
}

async fn observe(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
    target: Option<&CiTarget>,
) -> Result<CiObserved, GraduateError> {
    let old = app_services(ports, from, app).await?;
    let ci = match target {
        Some(target) => Some(observe_paid(ports, target).await?),
        None => None,
    };
    Ok(CiObserved {
        old_labels: old
            .iter()
            .map(|s| {
                (
                    s.name.service.clone(),
                    s.labels.get(LABEL_GRADUATED_TO).cloned(),
                )
            })
            .collect(),
        old_image: old
            .iter()
            .find(|s| s.name.service == app)
            .and_then(|s| s.image.clone()),
        old_jobs: job_states(&app_jobs(ports, from, app).await?),
        paid_jobs: job_states(&app_jobs(ports, to, app).await?),
        ci,
        old_token: token_text(ports, from, app).await?,
        paid_token: token_text(ports, to, app).await?,
    })
}

async fn snapshot(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
    target: Option<&CiTarget>,
) -> Result<StateSnapshot, StateError> {
    let observed = observe(ports, from, to, app, target)
        .await
        .map_err(|err| StateError::Encode(err.to_string()))?;
    StateSnapshot::of(&observed)
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

/// The version of the old token secret to copy: the one its annotation names, else the newest
/// enabled one.
async fn token_version(
    ports: GraduatePorts<'_>,
    secret: &Secret,
) -> Result<Option<String>, PortError> {
    let enabled: Vec<String> = ports
        .secrets
        .list_versions(&secret.name)
        .await?
        .into_iter()
        .filter(|v| v.state == SecretVersionState::Enabled)
        .map(|v| v.name.version)
        .collect();
    if let Some(named) = secret.annotations.get(ANNOTATION_VERSION)
        && enabled.contains(named)
    {
        return Ok(Some(named.clone()));
    }
    Ok(enabled
        .into_iter()
        .filter_map(|v| v.parse::<u64>().ok())
        .max()
        .map(|v| v.to_string()))
}

fn token_source(from: &ProjectId, app: &str, version: &str) -> String {
    format!(
        "projects/{from}/secrets/{}/versions/{version}",
        schedule::token_secret_id(app)
    )
}

/// The repository changes: zcd.toml and, with CI, the workflow for the paid project.
fn repo_changes(
    repo: &dyn RepoFiles,
    manifest_text: &str,
    to: &ProjectId,
    down: Option<bool>,
    ci: Option<(&CiTarget, &DistPin)>,
) -> Result<ChangeSet, GraduateError> {
    let text = |err: &dyn std::fmt::Display| refused(err.to_string());
    let manifest = Manifest::from_toml_str(manifest_text).map_err(|err| text(&err))?;
    let protected = protected_paths(&manifest).map_err(|err| text(&err))?;
    let path = RepoPath::parse(MANIFEST_PATH).map_err(|err| text(&err))?;
    let content = match down {
        None => moved_manifest(manifest_text, to),
        Some(isolated) => super::downgrade::downgraded_manifest(manifest_text, to, isolated),
    };
    let mut proposals = vec![Proposed::Write {
        path,
        content: content.map_err(refused)?,
    }];
    if let Some((target, pin)) = ci {
        proposals.push(
            workflow::workflow_proposal(repo, &target.workflow(pin)).map_err(|err| text(&err))?,
        );
    }
    ChangeSet::plan(repo, proposals, &protected).map_err(|err| text(&err))
}

/// The repository's zcd.toml as text.
fn manifest_text(repo: &dyn RepoFiles) -> Result<String, GraduateError> {
    let path = RepoPath::parse(MANIFEST_PATH).map_err(|err| refused(err.to_string()))?;
    let bytes = repo
        .read(&path)
        .map_err(|err| refused(err.to_string()))?
        .ok_or_else(|| refused(format!("no {MANIFEST_PATH} in {}", repo.id())))?;
    String::from_utf8(bytes).map_err(|_| refused(format!("{MANIFEST_PATH} is not UTF-8")))
}

/// Whether `origin/<branch>` holds what the push check wants: zcd.toml naming the paid project
/// and, with CI, the workflow zcd renders for it. The inner `Err` says what is missing.
async fn pushed(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    down: Option<bool>,
    check: &PushCheck,
) -> Result<Result<(), String>, GraduateError> {
    let branch = &check.branch;
    let manifest = ports.remote.fetch_file(branch, MANIFEST_PATH).await?;
    let manifest_moved = manifest
        .as_deref()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| Manifest::from_toml_str(text).ok())
        .is_some_and(|m| {
            m.project.as_deref() == Some(to.as_str())
                && match down {
                    None => m.isolated,
                    Some(isolated) => m.isolated == isolated && m.graduate.is_none(),
                }
        });
    let mut missing = Vec::new();
    if !manifest_moved {
        missing.push(format!("{MANIFEST_PATH} with project = \"{to}\""));
    }
    if let (Some(target), Some(pin)) = (&check.ci, &check.pin) {
        let wanted =
            workflow::render(&target.workflow(pin)).map_err(|err| refused(err.to_string()))?;
        let found = ports.remote.fetch_file(branch, WORKFLOW_PATH).await?;
        if found.as_deref() != Some(wanted.as_bytes()) {
            missing.push(format!("the new {WORKFLOW_PATH}"));
        }
    }
    if missing.is_empty() {
        return Ok(Ok(()));
    }
    Ok(Err(format!(
        "origin/{branch} does not have {} yet: commit the repository changes, push them to \
         {branch}, then run `zcd {}` again",
        missing.join(" and "),
        if down.is_some() {
            "downgrade"
        } else {
            "graduate"
        }
    )))
}

/// The old project of zcd.toml.
fn from_project(manifest: &Manifest) -> Result<ProjectId, GraduateError> {
    manifest
        .project
        .as_deref()
        .and_then(|id| ProjectId::parse(id).ok())
        .ok_or_else(|| {
            refused(format!(
                "zcd.toml of {} names no valid project: run `zcd init` first",
                manifest.name
            ))
        })
}

/// Plans the stage, or says it has nothing left to do.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    direction: Direction,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.as_str();
    let from = from_project(manifest)?;
    let command = direction.command();
    let Some(recorded) = progress::load(ports.projects, ports.objects, &from, app)
        .await?
        .filter(|recorded| recorded.direction == direction)
    else {
        return Err(refused(format!(
            "{app} has no move recorded in {from}: run `zcd {command} --stage create` first"
        )));
    };
    let to = recorded.to_project.clone();
    let down = direction == Direction::Down;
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
    // Where the app comes from and where it goes.
    let (old, new) = if down { (&paid, &zero) } else { (&zero, &paid) };
    if recorded.stage_finished(Stage::Ci) {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Ci,
            reason: format!(
                "deploys of {app} go to {}: its CI, scheduled rebuilds and repository changes \
                 moved there",
                new.id
            ),
        });
    }
    let _quota = MoveQuota::new(ports.quota, &from, &to, true);

    // Neither kill switch may be tripped or untrustworthy.
    if down {
        super::downgrade::check_guards(ports, [&zero, &paid]).await?;
    } else {
        let trip = OldProjectKillSwitch {
            objects: ports.objects,
            run: ports.run,
            project: &from,
            number: zero.number,
        };
        let verdict = trip.verdict().await;
        if verdict != Verdict::Clear {
            return Err(GraduateError::Guard(verdict));
        }
        super::create::paid_guard(ports, &paid).await?;
    }
    let isolated_back =
        down.then(|| zero.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED));
    let (from, to) = (old.id.clone(), new.id.clone());

    let Some(repo) = ports.repo else {
        return Err(refused(format!(
            "the ci stage changes the repository of {app}: run `zcd {command}` in it (or pass \
             --dir)"
        )));
    };
    let cloud_sql = !down && manifest.graduate_database() == Some(GraduateDatabase::CloudSql);
    let mut steps = Vec::new();
    let mut warnings = Vec::new();

    // 1. The old services: deploys there stop.
    let old_services = app_services(ports, &from, app).await?;
    let Some(old_service) = old_services.iter().find(|s| s.name.service == app) else {
        return Err(refused(format!("{app} has no Cloud Run service in {from}")));
    };
    let marked = to.to_string();
    if old_services
        .iter()
        .any(|s| s.labels.get(LABEL_GRADUATED_TO) != Some(&marked))
    {
        steps.push(Step::MarkOldService);
    }

    // 2. The old jobs.
    let old_enabled: Vec<String> = app_jobs(ports, &from, app)
        .await?
        .into_iter()
        .filter(|job| job.state == JobState::Enabled)
        .map(|job| job.name.job)
        .collect();
    if !old_enabled.is_empty() {
        steps.push(Step::PauseOldJobs { jobs: old_enabled });
    }

    // 3. The CI identity in the paid project.
    let target = paid_ci(ports, manifest, old, new).await?;
    let mut ci = None;
    match &target {
        Some(target) => {
            let observed = observe_paid(ports, target).await?;
            let pin =
                zcd_ci::require_setup(target, &observed).map_err(|err| refused(err.to_string()))?;
            if !observed.prod_service && !cloud_sql {
                return Err(refused(format!(
                    "{app} has no Cloud Run service in {to}: finish the create stage first \
                     (`zcd {command} --stage create`)"
                )));
            }
            if !observed.prod_service {
                warnings.push(format!(
                    "with Cloud SQL the service {app} in {to} is created in the data stage: \
                     until then a CI deploy from the new workflow fails (the service does not \
                     exist yet), and the deploy role on it comes with it"
                ));
            }
            let changes = zcd_ci::identity_changes(target, &observed, false);
            if !changes.is_empty() {
                steps.push(Step::Identity {
                    spec: Box::new(ci_spec(target, &pin, changes)),
                });
            }
            ci = Some((target.clone(), pin));
        }
        None => warnings.push(format!(
            "{app} has no CI in {from} (no provider {}): only zcd.toml moves; set up CI in {to} \
             with `zcd ci` after the move",
            provider_id(app)
        )),
    }

    // 4. The image the old service runs now.
    let region = target
        .as_ref()
        .map(|t| t.region.clone())
        .or_else(|| manifest.region.clone())
        .or_else(|| new.labels.get(LABEL_REGION).cloned())
        .unwrap_or_else(|| DEFAULT_REGION.to_owned());
    let location = target
        .as_ref()
        .map_or(region.as_str(), |t| t.repository_location());
    if ports
        .run
        .get_service(&paid_service(&to, &region, app))
        .await?
        .is_some()
    {
        let Some((source, digest)) = old_service.image.as_deref().and_then(parse_pinned) else {
            return Err(refused(format!(
                "service {app} in {from} does not run an image by digest"
            )));
        };
        let into = oci_repo(
            &RepositoryName {
                project: to.clone(),
                location: location.to_owned(),
                repository: APP_REPOSITORY.to_owned(),
            },
            app,
        );
        if copy_needed(ports.oci, &into, &digest).await?
            || (!down && recorded.digest.as_deref() != Some(digest.as_str()))
        {
            steps.push(Step::CopyImage {
                source: pinned(&source, &digest),
                target: format!("{}/{}", into.host, into.path),
            });
        }
    }

    // 5. The repository.
    let text = manifest_text(repo)?;
    let changes = repo_changes(
        repo,
        &text,
        &to,
        isolated_back,
        ci.as_ref().map(|(t, p)| (t, p)),
    )?;
    if !changes.is_empty() {
        steps.push(Step::RepoChanges { changes });
    }

    // 6. Scheduled rebuilds.
    let mut resume_jobs = false;
    if let Some((target, _)) = &ci
        && !target.cloud_schedule().is_empty()
    {
        let copied = plan_token(ports, &from, &to, app, &mut steps).await?;
        let observed = observe_paid(ports, target).await?;
        let paid_enabled = app_jobs(ports, &to, app)
            .await?
            .iter()
            .any(|job| job.state == JobState::Enabled);
        if !copied
            || paid_enabled
            || !zcd_ci::schedule_changes(target, &observed.schedule).is_empty()
        {
            steps.push(Step::Schedule {
                jobs: (1..=target.cloud_schedule().len())
                    .map(|index| schedule::job_id(app, index))
                    .collect(),
            });
        }
        resume_jobs = !cloud_sql;
        if cloud_sql {
            warnings.push(format!(
                "the scheduled rebuilds of {app} in {to} stay paused until the data stage has \
                 created the service"
            ));
        }
    }
    if let Some((target, _)) = &ci
        && target.scheduler == Scheduler::Github
        && !target.schedule.is_empty()
    {
        warnings.push(format!(
            "{app} uses GitHub's own schedule: the old workflow keeps running it until the new \
             one is pushed. A zcd that knows this move refuses those deploys (exit 22); an older \
             zcd pinned in the old workflow still deploys to the old project, which is harmless \
             until the data stage removes its deploy roles"
        ));
    }

    // 7. The push.
    let check = PushCheck {
        repository: repo.id(),
        branch: match &ci {
            Some((target, _)) => target.deploy_branch.clone(),
            None => manifest.deploy.branch.clone().ok_or_else(|| {
                refused(format!(
                    "zcd.toml of {app} has no [deploy].branch: set it, so zcd knows where the \
                     moved zcd.toml must be pushed"
                ))
            })?,
        },
        pin: ci.as_ref().map(|(_, pin)| pin.clone()),
        ci: ci.map(|(target, _)| target),
        resume_jobs,
    };
    if steps.is_empty()
        && let Err(missing) = pushed(ports, &to, isolated_back, &check).await?
    {
        return Err(refused(missing));
    }
    let cost_lines = vec![
        if steps.iter().any(|s| matches!(s, Step::Schedule { .. })) {
            format!(
                "no monthly cost while the billing account of {to} has at most {} Cloud Scheduler \
             jobs (Google's free amount per account)",
                schedule::FREE_JOBS
            )
        } else {
            "no monthly cost".to_owned()
        },
    ];
    let snapshot = snapshot(ports, &from, &to, app, check.ci.as_ref())
        .await
        .map_err(|err| refused(err.to_string()))?;
    steps.push(Step::Pushed(Box::new(check)));
    Ok(StageOutcome::Planned(StagePlan {
        spec: GraduateSpec {
            app: app.to_owned(),
            direction,
            stage: Stage::Ci,
            from_project: zero.id.clone(),
            to_project: paid.id.clone(),
            steps: StageSteps::Ci(steps),
            cost_lines,
            warnings,
        },
        snapshot,
    }))
}

fn ci_spec(target: &CiTarget, pin: &DistPin, changes: Vec<zcd_ci::CiChange>) -> CiSpec {
    CiSpec {
        target: target.clone(),
        pin: pin.clone(),
        changes,
        workflow: ChangeSet {
            repository: String::new(),
            changes: Vec::new(),
        },
    }
}

/// Plans the token copy; `true` when the paid project has the copy already.
async fn plan_token(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
    steps: &mut Vec<Step>,
) -> Result<bool, GraduateError> {
    let secret_id = schedule::token_secret_id(app);
    let version = match ports
        .secrets
        .get_secret(&schedule::token_secret(from, app))
        .await?
    {
        Some(secret) => token_version(ports, &secret).await?,
        None => None,
    };
    let Some(version) = version else {
        return Err(refused(format!(
            "{app} has scheduled rebuilds but no enabled GitHub token in {from} (secret \
             {secret_id}): run `zcd ci --set-github-token` there yourself, in your own terminal, \
             then plan again"
        )));
    };
    let source = token_source(from, app, &version);
    if let Some(copy) = ports
        .secrets
        .get_secret(&schedule::token_secret(to, app))
        .await?
    {
        match copy.annotations.get(ANNOTATION_COPIED_FROM) {
            Some(copied) if copied == &source => return Ok(true),
            Some(_) => {}
            // A copy interrupted before its annotations were written: zcd's labels; the copy
            // step uses a version with the token's value again instead of adding one.
            None if copy.labels == schedule::token_labels(app) => {}
            None => {
                return Err(refused(format!(
                    "secret {secret_id} exists in {to} but zcd did not copy it there: delete it, \
                     then plan again"
                )));
            }
        }
    }
    steps.push(Step::CopyToken { version });
    Ok(false)
}

// ---------------------------------------------------------------------------------------------
// Applying
// ---------------------------------------------------------------------------------------------

/// The push check of a ci plan (every plan of the stage ends with it).
fn push_check(steps: &[Step]) -> Option<&PushCheck> {
    steps.iter().find_map(|step| match step {
        Step::Pushed(check) => Some(&**check),
        _ => None,
    })
}

/// The repository a ci plan (or an abort that changes the repository back) was made in, for
/// `zcd apply`: it writes the repository changes and reads the `origin` remote there. `None`
/// for plans of other stages.
pub fn plan_repository(spec: &GraduateSpec) -> Option<&str> {
    match &spec.steps {
        StageSteps::Ci(steps) => push_check(steps).map(|check| check.repository.as_str()),
        // An abort changes the repository back to the old project.
        StageSteps::Abort(steps) => steps.iter().find_map(|step| match step {
            super::abort::Step::RevertRepo { changes } => Some(changes.repository.as_str()),
            _ => None,
        }),
        _ => None,
    }
}

/// The drift check of a ci plan.
struct CiState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for CiState<'_> {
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
        let StageSteps::Ci(steps) = &spec.steps else {
            return Err(StateError::Encode("not a ci stage plan".to_owned()));
        };
        let target = push_check(steps).and_then(|check| check.ci.as_ref());
        snapshot(
            self.ports,
            spec.old_project(),
            spec.new_project(),
            &spec.app,
            target,
        )
        .await
    }
}

/// An edited plan cannot do more than a plan of the stage: one push check at the end, the CI of
/// the paid project for the repository the old provider names, only the workflow and zcd.toml
/// in the repository, and copies only into the paid project.
async fn check_steps(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    steps: &[Step],
) -> Result<(), GraduateError> {
    let reject = |why: &str| refused(format!("the plan is not one zcd made: {why}"));
    let Some(Step::Pushed(check)) = steps.last() else {
        return Err(reject("it does not end with the push check"));
    };
    let mut seen = std::collections::BTreeSet::new();
    if !steps.iter().all(|step| seen.insert(step.id())) {
        return Err(reject("a step is listed twice"));
    }
    if let Some(target) = &check.ci {
        target.check().map_err(|err| reject(&err.to_string()))?;
        check
            .pin
            .as_ref()
            .ok_or_else(|| reject("its CI pins no zcd binary"))?
            .check()
            .map_err(|err| reject(&err.to_string()))?;
        if &target.project != spec.new_project() || target.app != spec.app {
            return Err(reject("its CI is for another project or app"));
        }
        let from = ports
            .projects
            .get_project(spec.old_project())
            .await?
            .ok_or_else(|| refused(format!("project {} is gone", spec.old_project())))?;
        let old_target = CiTarget {
            project: from.id.clone(),
            project_number: from.number.0,
            repository_region: String::new(),
            ..target.clone()
        };
        let old = ports
            .wif
            .get_provider(&provider_name(spec.old_project(), &spec.app))
            .await?;
        if old.is_none_or(|old| old.spec != provider_spec(&old_target)) {
            return Err(reject(
                "its CI names another repository than the old project's provider",
            ));
        }
    }
    let app_repository = format!("{}/{APP_REPOSITORY}/{}", spec.new_project(), spec.app);
    for step in steps {
        match step {
            Step::Identity { spec: ci }
                if Some(&ci.target) != check.ci.as_ref() || Some(&ci.pin) != check.pin.as_ref() =>
            {
                return Err(reject("its CI steps name different targets"));
            }
            Step::CopyImage { target, .. }
                if target.split_once('/').map(|(_, path)| path)
                    != Some(app_repository.as_str()) =>
            {
                return Err(reject("it copies an image elsewhere than the paid project"));
            }
            Step::RepoChanges { changes }
                if changes.repository != check.repository
                    || changes.changes.iter().any(|change| {
                        ![MANIFEST_PATH, WORKFLOW_PATH].contains(&change.path.as_str())
                            || change.after.is_none()
                    }) =>
            {
                return Err(reject(&format!(
                    "its repository changes touch more than {MANIFEST_PATH} and {WORKFLOW_PATH}"
                )));
            }
            Step::Schedule { .. } | Step::CopyToken { .. } if check.ci.is_none() => {
                return Err(reject("it sets up scheduled rebuilds without CI"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Applies a plan of the stage and returns one line per step done. Until the repository changes
/// are pushed, the last line says so and the stage stays open.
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
    let from = &spec.from_project;
    let to = &spec.to_project;
    let _quota = MoveQuota::new(ports.quota, from, to, true);
    check_steps(ports, spec, steps).await?;
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &CiState { ports },
        now,
    )
    .await?;
    // The live state moves from here on: the next step is a fresh plan.
    store.remove(id).map_err(ApplyError::Store)?;
    let old = ports
        .projects
        .get_project(from)
        .await?
        .ok_or_else(|| refused(format!("project {from} is gone")))?;
    let paid = ports
        .projects
        .get_project(to)
        .await?
        .ok_or_else(|| refused(format!("project {to} is gone")))?;
    let recorded = progress::load(ports.projects, ports.objects, from, &spec.app)
        .await?
        .ok_or_else(|| refused(format!("{} has no move recorded in {from}", spec.app)))?;
    let up_trip = OldProjectKillSwitch {
        objects: ports.objects,
        run: ports.run,
        project: from,
        number: old.number,
    };
    // A downgrade leaves the paid project: its kill switch, read where its labels say.
    let down_trip = ProjectKillSwitch {
        objects: ports.objects,
        mirror: MirrorSource::of(&paid.labels, ports.run, ports.projects),
        project: to,
        number: paid.number,
    };
    let trip: &dyn TripCheck = match spec.direction {
        Direction::Up => &up_trip,
        Direction::Down => &down_trip,
    };
    let down = (spec.direction == Direction::Down)
        .then(|| old.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED));
    let mut runner = StepRunner::open(
        ports.objects,
        progress_location(paid.number),
        trip,
        ports.clock,
        recorded,
    )
    .await?;
    runner.recordable();
    // Planned from the live resources: a planned step runs even when recorded before.
    let planned: Vec<StepId> = steps.iter().map(Step::id).collect();
    runner.forget(&planned);
    let Some(check) = push_check(steps) else {
        return Err(refused("the plan has no push check"));
    };
    let mut executor = Executor {
        ports,
        spec,
        check,
        down,
    };
    let result = runner.run_stage(Stage::Ci, steps, &mut executor).await;
    let mut lines: Vec<String> = runner
        .lines()
        .iter()
        .map(|line| format!("done: {line}"))
        .collect();
    match result {
        Ok(()) => Ok(lines),
        Err(EngineError::Step {
            error: Error::NotPushed(message),
            ..
        }) => {
            lines.push(format!("next: {message}"));
            Ok(lines)
        }
        Err(err) => Err(engine_error(err, spec.direction)),
    }
}

fn engine_error(err: EngineError<Error>, direction: Direction) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Step { step, error } => refused(format!(
            "step {step} failed: {error}; the steps before it are done, run `zcd {} --resume` to \
             plan the rest",
            direction.command()
        )),
        other => refused(other.to_string()),
    }
}

struct Executor<'a, 'p> {
    ports: GraduatePorts<'a>,
    spec: &'p GraduateSpec,
    check: &'p PushCheck,
    /// A downgrade: whether the zero-cost project is the app's own.
    down: Option<bool>,
}

#[async_trait]
impl StepExecutor<Step> for Executor<'_, '_> {
    type Error = Error;

    async fn run(&mut self, step: &Step, _progress: &Progress) -> Result<StepDone, Error> {
        let ports = self.ports;
        let from = self.spec.old_project();
        let to = self.spec.new_project();
        let app = self.spec.app.as_str();
        match step {
            Step::MarkOldService => {
                for service in app_services(ports, from, app).await? {
                    let mut labels = service.labels.clone();
                    labels.insert(LABEL_GRADUATED_TO.to_owned(), to.to_string());
                    if labels != service.labels {
                        ports.run.set_labels(&service.name, &labels).await?;
                    }
                }
            }
            Step::PauseOldJobs { .. } => {
                for job in app_jobs(ports, from, app).await? {
                    if job.state == JobState::Enabled {
                        ports.scheduler.pause_job(&job.name).await?;
                    }
                }
            }
            Step::Identity { spec } => {
                let observed = observe_paid(ports, &spec.target).await?;
                if zcd_ci::require_setup(&spec.target, &observed)? != spec.pin
                    || zcd_ci::identity_changes(&spec.target, &observed, false) != spec.changes
                {
                    return Err(Error::Refused(
                        "the CI changes are not the ones zcd computes for the paid project now; \
                         plan again"
                            .to_owned(),
                    ));
                }
                zcd_ci::execute(ci_ports(ports), spec, &NoRepo).await?;
            }
            Step::CopyImage { source, target } => {
                let digest = self.copy(source, target).await?;
                return Ok(
                    StepDone::line(step.describe()).with_update(move |progress| {
                        progress.digest = Some(digest.clone());
                    }),
                );
            }
            Step::RepoChanges { changes } => self.write_repo(changes)?,
            Step::CopyToken { version } => self.copy_token(version).await?,
            Step::Schedule { .. } => self.schedule().await?,
            Step::Pushed(check) => {
                if let Err(missing) = pushed(ports, to, self.down, check).await? {
                    return Err(Error::NotPushed(missing));
                }
                if check.resume_jobs {
                    resume_new_jobs(ports, to, app).await?;
                }
            }
        }
        Ok(StepDone::line(step.describe()))
    }
}

impl Executor<'_, '_> {
    /// Copies the image and returns its digest.
    async fn copy(&self, source: &str, target: &str) -> Result<String, Error> {
        let Some((source, digest)) = parse_pinned(source) else {
            return Err(Error::Refused(format!(
                "`{source}` is not an image by digest"
            )));
        };
        let (host, path) = target
            .split_once('/')
            .ok_or_else(|| Error::Refused(format!("`{target}` is not a registry repository")))?;
        let target = OciRepo {
            host: host.to_owned(),
            path: path.to_owned(),
        };
        copy_image(
            self.ports.oci,
            self.ports.image_copy,
            &source,
            &digest,
            &target,
            COPY_TAG,
        )
        .await
        .map_err(|err| Error::Refused(err.to_string()))?;
        Ok(digest)
    }

    /// Writes the workflow and zcd.toml after checking they are what zcd computes now.
    fn write_repo(&self, changes: &ChangeSet) -> Result<(), Error> {
        let repo = self.ports.repo.ok_or_else(|| {
            Error::Refused(format!(
                "the plan changes the repository {}, and none was given",
                changes.repository
            ))
        })?;
        let text = manifest_text(repo)?;
        let ci = self.check.ci.as_ref().zip(self.check.pin.as_ref());
        if &repo_changes(repo, &text, self.spec.new_project(), self.down, ci)? != changes {
            return Err(Error::Refused(
                "the repository changes are not the ones zcd computes now; plan again".to_owned(),
            ));
        }
        let manifest =
            Manifest::from_toml_str(&text).map_err(|err| Error::Refused(err.to_string()))?;
        changes.apply(repo, &protected_paths(&manifest)?)?;
        Ok(())
    }

    /// Copies `version` of the old token secret (the value in memory only) with its labels and
    /// annotations; the copy names the version it holds and where it came from.
    async fn copy_token(&self, version: &str) -> Result<(), Error> {
        let ports = self.ports;
        let from = self.spec.old_project();
        let to = self.spec.new_project();
        let app = &self.spec.app;
        let source = schedule::token_secret(from, app);
        let into = schedule::token_secret(to, app);
        let found =
            ports
                .secrets
                .get_secret(&source)
                .await?
                .ok_or_else(|| PortError::NotFound {
                    resource: format!("secret {} of {from}", source.secret),
                })?;
        if ports.secrets.get_secret(&into).await?.is_none() {
            ports.secrets.create_secret(&into, &found.labels).await?;
        }
        // The token passes through memory only; it is never printed or logged.
        let value = ports
            .secrets
            .access_version(&SecretVersionName {
                secret: source.clone(),
                version: version.to_owned(),
            })
            .await?;
        // A copy an interrupted apply already added is used again: never a second enabled
        // version of the same token.
        let mut added = None;
        for kept in ports.secrets.list_versions(&into).await? {
            if kept.state == SecretVersionState::Enabled
                && ports.secrets.access_version(&kept.name).await? == value
            {
                added = Some(kept.name);
                break;
            }
        }
        let added = match added {
            Some(kept) => kept,
            None => ports.secrets.add_version(&into, &value).await?,
        };
        let mut annotations = found.annotations.clone();
        annotations.insert(ANNOTATION_VERSION.to_owned(), added.version.clone());
        annotations.insert(
            ANNOTATION_COPIED_FROM.to_owned(),
            token_source(from, app, version),
        );
        ports.secrets.merge_annotations(&into, &annotations).await?;
        Ok(())
    }

    /// `zcd ci`'s scheduled rebuilds in the paid project (the token is there by now), the app's
    /// jobs paused. Cloud Scheduler cannot create a job paused, so each job is paused right
    /// after it is written, and only then may the jobs' identity call the dispatch service: a
    /// slot that comes before the pause reaches nothing.
    async fn schedule(&self) -> Result<(), Error> {
        let ports = self.ports;
        let (Some(target), Some(pin)) = (&self.check.ci, &self.check.pin) else {
            return Err(Error::Refused("scheduled rebuilds need the CI".to_owned()));
        };
        let observed = observe_paid(ports, target).await?;
        zcd_ci::require_jobs(target, &observed.schedule)?;
        let (jobs, rest): (Vec<_>, Vec<_>) = zcd_ci::schedule_changes(target, &observed.schedule)
            .into_iter()
            .partition(|change| {
                matches!(
                    change,
                    zcd_ci::CiChange::CreateJob { .. } | zcd_ci::CiChange::UpdateJob { .. }
                )
            });
        let (invoker, rest): (Vec<_>, Vec<_>) = rest.into_iter().partition(|change| {
            matches!(
                change,
                zcd_ci::CiChange::Grant(grant)
                    if matches!(grant.resource, zcd_ci::GrantResource::Service { .. })
            )
        });
        let execute = |changes: Vec<zcd_ci::CiChange>| async move {
            if changes.is_empty() {
                return Ok(());
            }
            zcd_ci::execute(ci_ports(ports), &ci_spec(target, pin, changes), &NoRepo)
                .await
                .map(drop)
        };
        execute(rest).await?;
        for change in jobs {
            let index = match &change {
                zcd_ci::CiChange::CreateJob { index, .. }
                | zcd_ci::CiChange::UpdateJob { index, .. } => *index,
                _ => continue,
            };
            execute(vec![change]).await?;
            let name = schedule::job_name(&target.project, &target.app, index);
            if ports
                .scheduler
                .get_job(&name)
                .await?
                .is_some_and(|job| job.state == JobState::Enabled)
            {
                ports.scheduler.pause_job(&name).await?;
            }
        }
        execute(invoker).await?;
        for job in app_jobs(ports, &target.project, &target.app).await? {
            if job.state == JobState::Enabled {
                ports.scheduler.pause_job(&job.name).await?;
            }
        }
        Ok(())
    }
}

/// Resumes the app's paused Cloud Scheduler jobs in the paid project: the end of the ci stage,
/// or with Cloud SQL of the data stage (the service exists only from then on).
pub async fn resume_new_jobs(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    app: &str,
) -> Result<Vec<JobName>, PortError> {
    let mut resumed = Vec::new();
    for job in app_jobs(ports, to, app).await? {
        if job.state == JobState::Paused {
            ports.scheduler.resume_job(&job.name).await?;
            resumed.push(job.name);
        }
    }
    Ok(resumed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(id: &str) -> ProjectId {
        ProjectId::parse(id).expect("project")
    }

    const MANIFEST: &str = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\n# where it \
                            runs\nproject = \"zcd-home-4f2a1c\" # zcd init\n\n[deploy]\nbranch \
                            = \"main\"\n";

    #[test]
    fn zcd_toml_moves_project_and_isolation_only() {
        let to = project("zcd-shop-9b8c7d");
        let moved = moved_manifest(MANIFEST, &to).expect("moved");
        assert_eq!(
            moved,
            "schema = 1\nname = \"shop\"\nrecipe = \"static\"\n# where it runs\nproject = \
             \"zcd-shop-9b8c7d\" # zcd init\nisolated = true\n\n[deploy]\nbranch = \"main\"\n"
        );
        // Moving again changes nothing.
        assert_eq!(moved_manifest(&moved, &to).expect("again"), moved);
        // An existing `isolated` is rewritten in place; CRLF line endings stay.
        let crlf = "schema = 1\r\nname = \"shop\"\r\nrecipe = \"static\"\r\nisolated = \
                    false\r\nproject = \"zcd-home-4f2a1c\"\r\n";
        assert_eq!(
            moved_manifest(crlf, &to).expect("crlf"),
            "schema = 1\r\nname = \"shop\"\r\nrecipe = \"static\"\r\nisolated = true\r\nproject \
             = \"zcd-shop-9b8c7d\"\r\n"
        );
        // Without a final newline.
        let bare =
            "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"";
        assert_eq!(
            moved_manifest(bare, &to).expect("bare"),
            "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \
             \"zcd-shop-9b8c7d\"\nisolated = true\n"
        );
    }

    #[test]
    fn zcd_toml_without_a_top_level_project_line_is_refused() {
        let to = project("zcd-shop-9b8c7d");
        let none = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\n";
        assert!(moved_manifest(none, &to).is_err());
        let inline = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\n\n[deploy]\nbranch = \
                      \"main\"\n";
        assert!(moved_manifest(inline, &to).is_err());
    }

    #[test]
    fn the_old_provider_gives_back_its_ids_and_branches() {
        assert_eq!(condition_ids(&attribute_condition(12, 34)), Some((12, 34)));
        assert_eq!(
            condition_ids("assertion.repository_owner_id == '12' && assertion.repository == 'o/r'"),
            None
        );
        let mapping = format!(
            "x assertion.workflow_ref == 'owner/shop/{WORKFLOW_PATH}@refs/heads/main' y \
             assertion.workflow_ref == 'other' z assertion.workflow_ref == \
             'owner/shop/{WORKFLOW_PATH}@refs/heads/trunk'"
        );
        assert_eq!(
            workflow_refs(&mapping),
            vec![
                ("owner".into(), "shop".into(), "main".into()),
                ("owner".into(), "shop".into(), "trunk".into())
            ]
        );
    }

    #[test]
    fn step_ids_are_stable_and_distinct() {
        let check = PushCheck {
            repository: "/repo".into(),
            branch: "main".into(),
            ci: None,
            pin: None,
            resume_jobs: false,
        };
        let steps = [
            Step::MarkOldService,
            Step::PauseOldJobs { jobs: Vec::new() },
            Step::CopyImage {
                source: String::new(),
                target: String::new(),
            },
            Step::RepoChanges {
                changes: ChangeSet {
                    repository: String::new(),
                    changes: Vec::new(),
                },
            },
            Step::CopyToken {
                version: "1".into(),
            },
            Step::Schedule { jobs: Vec::new() },
            Step::Pushed(Box::new(check)),
        ];
        let ids: std::collections::BTreeSet<_> = steps.iter().map(Step::id).collect();
        assert_eq!(ids.len(), steps.len());
        for step in &steps {
            assert!(step.id().as_str().starts_with("ci-"));
            assert_eq!(StepId::parse(step.id().as_str()), Ok(step.id()));
            let json = serde_json::to_string(step).expect("encodes");
            assert_eq!(&serde_json::from_str::<Step>(&json).expect("decodes"), step);
        }
    }
}
