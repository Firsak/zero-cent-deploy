//! Stage `switch` of `zcd graduate`: the new service becomes public, the new Hosting site and the
//! app's own domain take the traffic, the old site redirects (302), and maintenance mode ends.
//!
//! The steps, in order (each recorded in the progress object as it finishes, so `--resume`
//! continues with the first one not done):
//!
//! 1. `allUsers` on the new service, its `zcd-graduate-private` label removed;
//! 2. a new version of each Hosting site of the app in the paid project: a URL requested before
//!    the route existed may still be cached as a 404 for ten minutes;
//! 3. the domain of `[graduate].domain` ([`domain_move`]): bound on the new site while it still
//!    serves from the old one, the DNS records exactly as Firebase asks for them, re-read every
//!    30 s, until the new site serves it; then it is deleted on the old site and the old site's
//!    TXT records zcd wrote go. When Google refuses the new binding, or does not take it next to
//!    the old one within 10 minutes, the stage stops: only `--accept-downtime=<app>` allows the
//!    fallback (the old binding goes first, about 35 minutes of errors);
//! 4. the new address answers 200 three times in a row over HTTPS with a valid certificate;
//! 5. a 302 redirect on each old site the app was routed on, in the version that removes the
//!    app's rewrites there ([`redirect_rule`]). Only 302: while `--abort` is possible no redirect
//!    is permanent; the cleanup stage makes the one to the app's own domain a 301;
//! 6. maintenance mode off ([`database_off`]): read-only mode of the new database lifted (from
//!    here on `--abort` is refused), a write probe that works, then revisions of both services
//!    without the maintenance filter;
//! 7. the maintenance schema of a new Postgres database dropped in the background: if a long
//!    transaction holds a table, the cleanup stage tries again (until then the triggers do
//!    nothing);
//! 8. the pointer in the old project says the app is at the switch stage.

mod database_off;
pub(super) mod domain_move;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::create::{check_path, sql_instance_name};
use super::engine::{
    EngineError, EngineStep, OldProjectKillSwitch, StepDone, StepExecutor, StepRunner, TripCheck,
    remaining,
};
use super::labels::LABEL_GRADUATE_PRIVATE;
use super::maintenance_model::{MaintenanceStep, Svc};
use super::progress::{
    PointerStage, Progress, StepId, parse_progress, pointer_location, progress_location,
    write_pointer,
};
use super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StagePlan, StageSteps,
};
use crate::killswitch_image::image_ref;
use crate::ks_guard::{MirrorSource, Verdict, check_human};
use crate::manifest::{GraduateDatabase, Manifest, Recipe};
use crate::plan::{
    ApplyError, CurrentState, Plan, PlanBody, PlanId, PlanStore, StateError, StateSnapshot,
    verify_for_apply,
};
use crate::ports::{
    HostingConfig, HttpProbeRequest, PortError, Principal, ProjectId, ProjectNumber, PublicImage,
    QuotaRoutes, Redirect, Rewrite, RewriteTarget, Service, SiteId, UrlPattern,
};
use crate::preview::preview_service_name;
use crate::reconcile::deploy::PUBLIC_INVOKER;
use crate::reconcile::init::ROLE_RUN_INVOKER;
use crate::reconcile::postgres::{POSTGRES_REGISTRY, POSTGRES_REPOSITORY};
use crate::reconcile::route::{preview_site_id, refuse_files, republish};

/// Polls of the new address and the pause between them: the certificate may still be reaching
/// every CDN edge (seen live: half a minute of mixed answers).
const CHECK_POLLS: u32 = 40;
const CHECK_PAUSE: Duration = Duration::from_secs(15);
/// Answers 200 in a row that count as working.
const CHECK_STREAK: u32 = 3;

/// How the new database is reached to lift its read-only mode, as the plan pins it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum NewDatabase {
    /// The Cloud SQL instance of the paid project: jobs run `postgres:<major>-alpine` (pinned)
    /// through the connector as the app's role.
    CloudSql {
        /// `<project>:<region>:<instance>`.
        connection: String,
        /// The region of the jobs (the new service's).
        region: String,
        /// `docker.io/library/postgres:<major>-alpine@sha256:…`.
        image: String,
        /// E-mail of the account the jobs run as (the new service's).
        account: String,
    },
    /// The paid project's Firestore `(default)`: the runtime accounts of both services get
    /// `datastore.user` there instead of `datastore.viewer`, and a probe job under each checks
    /// that writes work.
    Firestore { probes: Vec<FirestoreProbeJob> },
    /// `zcd downgrade`: the Neon database linked in the zero-cost project: jobs run
    /// `postgres:<major>-alpine` (pinned) there as the app's account, straight to Neon.
    Neon {
        /// The region of the jobs (the new service's).
        region: String,
        /// `docker.io/library/postgres:<major>-alpine@sha256:…`.
        image: String,
        /// E-mail of the account the jobs run as (the new service's).
        account: String,
    },
}

/// A probe job under one runtime account, in that account's project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirestoreProbeJob {
    /// The project of the account and of the job.
    pub project: ProjectId,
    /// E-mail of the runtime account.
    pub account: String,
    /// The kill-switch image of that project (it holds the probe).
    pub image: String,
}

/// One step of the stage, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// `allUsers` on the new service; `zcd-graduate-private` is removed.
    OpenNewService,
    /// A new version of a Hosting site of the app in the paid project, with its live config.
    RefreshSite { site: String, preview: bool },
    /// The domain moves to the new site ([`domain_move`]).
    MoveDomain {
        domain: String,
        /// The paid project's site that takes it.
        site: String,
        /// The old project's site that serves it now, if any.
        old_site: Option<String>,
        /// `--accept-downtime=<app>`: the fallback is allowed if the main path cannot work.
        accept_downtime: bool,
    },
    /// The new address answers 200 three times in a row over HTTPS.
    CheckNewAddress { url: String },
    /// `zcd downgrade`: the 302 a graduate left on a site of the zero-cost project goes, so the
    /// app's route there serves again (a 301 stays: browsers keep it anyway).
    Unredirect {
        site: String,
        preview: bool,
        /// The Hosting `regex` source of the redirect.
        source: String,
    },
    /// A 302 redirect on an old site, in the version that removes the app's rewrites there.
    Redirect {
        site: String,
        preview: bool,
        /// The Hosting `regex` source.
        source: String,
        /// The Hosting destination (`…/:rest`).
        location: String,
    },
    /// Read-only mode of the new database is lifted and a write probe passes: from here on
    /// `--abort` is refused.
    LiftNewReadOnly,
    /// A write probe sees the new database take writes.
    ProbeNewWritable { database: NewDatabase },
    /// A revision of the service without the maintenance filter, its `zcd-maintenance` label
    /// removed.
    FilterOff {
        service: Svc,
        /// The app's port (the filter took the requests until now).
        port: u16,
        /// Instances the service keeps at the service level (the paid service's minimum).
        min_instances: Option<u32>,
    },
    /// The maintenance schema of the new Postgres database is dropped; a busy database leaves it
    /// to the cleanup stage.
    DropNewSchema,
    /// The pointer in the old project records the switch stage.
    Pointer,
}

impl Step {
    /// The stable ID recorded in `done_steps` of the progress object.
    pub fn id(&self) -> StepId {
        match self {
            Self::OpenNewService => StepId::known("switch-open-new-service"),
            Self::RefreshSite { preview: false, .. } => StepId::known("switch-refresh-site"),
            Self::RefreshSite { preview: true, .. } => StepId::known("switch-refresh-preview-site"),
            Self::MoveDomain { .. } => StepId::known("switch-move-domain"),
            Self::CheckNewAddress { .. } => StepId::known("switch-check-new-address"),
            // One step per old site: the site ID names it.
            Self::Redirect { site, preview, .. } => {
                let kind = if *preview {
                    "redirect-preview"
                } else {
                    "redirect"
                };
                let site: Vec<&str> = site
                    .split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit())
                    .filter(|part| !part.is_empty())
                    .collect();
                let text = format!("switch-{kind}-{}", site.join("-"));
                StepId::parse(text.trim_end_matches('-'))
                    .unwrap_or_else(|_| StepId::known("switch-redirect"))
            }
            Self::Unredirect { site, preview, .. } => {
                let kind = if *preview {
                    "unredirect-preview"
                } else {
                    "unredirect"
                };
                let site: Vec<&str> = site
                    .split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit())
                    .filter(|part| !part.is_empty())
                    .collect();
                let text = format!("switch-{kind}-{}", site.join("-"));
                StepId::parse(text.trim_end_matches('-'))
                    .unwrap_or_else(|_| StepId::known("switch-unredirect"))
            }
            Self::LiftNewReadOnly => MaintenanceStep::LiftNewReadOnly.id(),
            Self::ProbeNewWritable { .. } => MaintenanceStep::ProbeNewWritable.id(),
            Self::FilterOff { service, .. } => {
                MaintenanceStep::FilterOff { service: *service }.id()
            }
            Self::DropNewSchema => StepId::known("switch-drop-new-schema"),
            Self::Pointer => StepId::known("switch-pointer"),
        }
    }

    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::OpenNewService => {
                "make the new service public (allUsers) and remove its zcd-graduate-private label"
                    .to_owned()
            }
            Self::RefreshSite { site, .. } => format!(
                "publish a new version of Hosting site {site} with its live config (clears \
                 404 answers the CDN cached before the route existed)"
            ),
            Self::MoveDomain {
                domain,
                site,
                old_site: Some(old),
                accept_downtime,
            } => format!(
                "move {domain} from site {old} to site {site}: bind it on {site} while {old} \
                 still serves it, write exactly the DNS records Firebase asks for (re-read every \
                 30 s), wait until {site} serves it, then delete it on {old} and remove the old \
                 site's TXT records zcd wrote{}",
                if *accept_downtime {
                    "; if Google refuses that, move it with downtime (--accept-downtime)"
                } else {
                    ""
                }
            ),
            Self::MoveDomain { domain, site, .. } => format!(
                "bind {domain} to site {site}: write exactly the DNS records Firebase asks for \
                 (re-read every 30 s) and wait until it serves the domain"
            ),
            Self::CheckNewAddress { url } => format!(
                "check that {url} answers 200 {CHECK_STREAK} times in a row over HTTPS with a \
                 valid certificate"
            ),
            Self::Redirect {
                site,
                source,
                location,
                ..
            } => format!(
                "redirect (302, temporary) `{source}` on site {site} to {location} in a version \
                 without the app's rewrites"
            ),
            Self::Unredirect { site, source, .. } => format!(
                "remove the temporary redirect (302) `{source}` from site {site}: the app's route \
                 there serves again"
            ),
            Self::LiftNewReadOnly => "make the new database writable; after this the move \
                                     cannot be aborted"
                .to_owned(),
            Self::ProbeNewWritable { .. } => {
                "check with a write probe that the new database takes writes".to_owned()
            }
            Self::FilterOff { service, .. } => {
                MaintenanceStep::FilterOff { service: *service }.describe()
            }
            Self::DropNewSchema => "drop the maintenance schema of the new database (if a long \
                                    transaction holds a table, the cleanup stage tries again)"
                .to_owned(),
            Self::Pointer => {
                "record in the old project that the app has reached the switch stage".to_owned()
            }
        }
    }
}

/// The site a move routes the app on in the new project: the paid project's default site, or
/// for a downgrade the zero-cost project's (its own site `<project>-<app>` when the create stage
/// gave it one, see [`super::downgrade::own_site`]).
async fn new_main_site(
    ports: GraduatePorts<'_>,
    direction: Direction,
    zero: &ProjectId,
    paid: &ProjectId,
    manifest: &Manifest,
    progress: &Progress,
) -> Result<String, GraduateError> {
    if direction == Direction::Up {
        return Ok(paid.to_string());
    }
    let project = ports
        .projects
        .get_project(zero)
        .await?
        .ok_or_else(|| refused(format!("project {zero} is gone")))?;
    let domain = manifest.graduate.as_ref().and_then(|g| g.domain.as_deref());
    Ok(
        super::downgrade::own_site(&project, &manifest.name, domain, &progress.redirects)?
            .map_or_else(|| zero.to_string(), |site| site.0),
    )
}

impl EngineStep for Step {
    fn id(&self) -> StepId {
        Step::id(self)
    }

    fn touches_old_service(&self) -> bool {
        matches!(
            self,
            Self::FilterOff {
                service: Svc::Old,
                ..
            } | Self::Redirect { .. }
        )
    }

    fn irreversible(&self) -> bool {
        matches!(self, Self::LiftNewReadOnly)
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

fn refused(message: impl Into<String>) -> GraduateError {
    GraduateError::Refused(message.into())
}

/// The Hosting `regex` that catches the app's old addresses under `path` (`[route].path`):
/// `^/<prefix>(?:/(?P<rest>.*))?$` catches `/p`, `/p/` and `/p/…` but not `/px`; an app on the
/// whole site (`/`) catches every path. Hosting keeps the query string itself (verified live).
pub fn redirect_rule(path: &str) -> String {
    let prefix = path.trim_end_matches('/');
    if prefix.is_empty() {
        "^/(?P<rest>.*)$".to_owned()
    } else {
        format!("^{}(?:/(?P<rest>.*))?$", regex_escape(prefix))
    }
}

/// The rewrites of `config` to other targets than `service` that a redirect of the app's paths
/// (`path`, [`redirect_rule`]) would take over: Hosting applies redirects before rewrites, and
/// RE2 cannot leave paths out. Counted are a rule under the app's path (or any rule, when the app
/// is on the whole site), a regex (zcd cannot tell what it matches), and, when `config` still
/// routes to `service`, a broader rule before it that serves some of the app's paths now. A
/// broader rule after it serves none of them (first match wins). One description per rule.
pub(super) fn taken_over(config: &HostingConfig, service: &str, path: &str) -> Vec<String> {
    let prefix = path.trim_end_matches('/');
    let below = format!("{prefix}/");
    let own = config
        .rewrites
        .iter()
        .position(|rewrite| targets(rewrite, service));
    config
        .rewrites
        .iter()
        .enumerate()
        .filter(|(index, rewrite)| {
            if targets(rewrite, service) {
                return false;
            }
            let UrlPattern::Glob(glob) = &rewrite.pattern else {
                return true;
            };
            let literal = glob
                .find(|c: char| "*?{}[]!()\\".contains(c))
                .map_or(glob.as_str(), |end| &glob[..end]);
            let inside =
                prefix.is_empty() || literal == prefix || literal.starts_with(below.as_str());
            let broader = below.starts_with(literal);
            inside || (broader && own.is_some_and(|own| *index < own))
        })
        .map(|(_, rewrite)| crate::routes::describe_rewrite(rewrite))
        .collect()
}

/// The warning of a redirect zcd leaves out because it would take over `rules` on `site`.
fn taken_over_warning(site: &str, path: &str, service: &str, rules: &[String]) -> String {
    format!(
        "site {site} also serves other rules on the app's path {path} ({}): a redirect there \
         would take them over (Hosting applies redirects before rewrites), so zcd puts no \
         redirect on {site} and leaves its rewrites to {service} as they are. Redirect the \
         app's own old addresses by hand (one redirect per path of the app in that site's \
         config), and remove the rewrites to {service} there before the cleanup stage deletes \
         the old service",
        rules.join("; ")
    )
}

/// The destination of [`redirect_rule`]: `<base>/:rest`, where `base` is the new address
/// without a trailing slash.
pub fn redirect_location(base: &str) -> String {
    format!("{}/:rest", base.trim_end_matches('/'))
}

/// `text` with the characters that mean something in RE2 escaped.
fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The database of `manifest`'s `[graduate]`: the recipe's unless it names one.
fn database_kind(manifest: &Manifest) -> GraduateDatabase {
    manifest
        .graduate
        .as_ref()
        .and_then(|graduate| graduate.database)
        .unwrap_or(match manifest.recipe {
            Recipe::Static => GraduateDatabase::NoDatabase,
            Recipe::ApiNeon => GraduateDatabase::Neon,
            Recipe::ApiFirestore => GraduateDatabase::Firestore,
            Recipe::ApiPostgresMicro => GraduateDatabase::CloudSql,
        })
}

/// The database a downgrade makes writable in the zero-cost project: Neon after the paid
/// project's Cloud SQL (named `CloudSql` here: its jobs read the instance's version), Firestore,
/// or none when the database stayed where it was.
async fn down_database(
    ports: GraduatePorts<'_>,
    paid: &ProjectId,
    manifest: &Manifest,
) -> Result<GraduateDatabase, GraduateError> {
    Ok(match manifest.recipe {
        Recipe::ApiFirestore => GraduateDatabase::Firestore,
        Recipe::ApiNeon => match ports
            .cloudsql
            .get_instance(&sql_instance_name(paid, &manifest.name))
            .await
        {
            Ok(Some(_)) => GraduateDatabase::CloudSql,
            Ok(None) | Err(PortError::ServiceDisabled { .. }) => GraduateDatabase::Neon,
            Err(err) => return Err(err.into()),
        },
        Recipe::Static | Recipe::ApiPostgresMicro => GraduateDatabase::NoDatabase,
    })
}

/// The service `service` (the app or its preview) in `project`, wherever it runs.
pub(super) async fn find_service(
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

/// The sites of `project` whose live config routes to `service`.
async fn routed_sites(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    service: &str,
) -> Result<Vec<SiteId>, PortError> {
    let mut found = Vec::new();
    for site in ports.hosting.list_sites(project).await? {
        let Some(config) = live_config(ports, &site.id).await? else {
            continue;
        };
        if config
            .rewrites
            .iter()
            .any(|rewrite| targets(rewrite, service))
        {
            found.push(site.id);
        }
    }
    Ok(found)
}

fn targets(rewrite: &Rewrite, service: &str) -> bool {
    matches!(&rewrite.target, RewriteTarget::Run { service_id, .. } if service_id == service)
}

/// The config of the version a site serves, `None` when it serves none.
async fn live_config(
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

/// The sites of `project` the domain is bound to (live).
pub(super) async fn bound_sites(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    domain: &str,
) -> Result<Vec<String>, PortError> {
    let mut bound = Vec::new();
    for site in ports.hosting.list_sites(project).await? {
        let live = ports
            .hosting
            .list_custom_domains(project, &site.id)
            .await?
            .iter()
            .any(|found| !found.is_deleted() && found.domain == domain);
        if live {
            bound.push(site.id.0);
        }
    }
    Ok(bound)
}

/// Refuses while the kill switch of either project is tripped or untrustworthy (exit 20/21).
async fn check_guards(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
) -> Result<(), GraduateError> {
    for project in [from, to] {
        let found = ports
            .projects
            .get_project(project)
            .await?
            .ok_or_else(|| refused(format!("project {project} is gone")))?;
        let verdict = check_human(
            ports.objects,
            MirrorSource::of(&found.labels, ports.run, ports.projects),
            project,
            found.number,
        )
        .await;
        if verdict != Verdict::Clear {
            return Err(GraduateError::Guard(verdict));
        }
    }
    Ok(())
}

/// Every call sends the project it is about: both projects pay by now.
fn route_quota(ports: GraduatePorts<'_>, from: &ProjectId, to: &ProjectId) {
    ports.quota.route(&QuotaRoutes {
        per_project: BTreeMap::from([
            (from.clone(), Some(from.clone())),
            (to.clone(), Some(to.clone())),
        ]),
        default: Some(from.clone()),
    });
}

/// The move as recorded, once both kill switches are clear.
async fn recorded_move(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    direction: Direction,
) -> Result<(ProjectId, Progress), GraduateError> {
    let app = &manifest.name;
    let Some(project) = manifest.project.as_deref() else {
        return Err(refused(format!(
            "zcd.toml of {app} names no project: run `zcd init` first"
        )));
    };
    let from = ProjectId::parse(project)
        .map_err(|err| refused(format!("zcd.toml: project `{project}`: {err}")))?;
    let progress = super::progress::load(ports.projects, ports.objects, &from, app)
        .await?
        .ok_or_else(|| {
            refused(format!(
                "no move of {app} is recorded in {from}: run `zcd {}` for its create stage first",
                direction.command()
            ))
        })?;
    if progress.direction != direction {
        return Err(refused(format!(
            "the move of {app} recorded in {from} goes the other way: run `zcd {}`",
            progress.direction.command()
        )));
    }
    route_quota(ports, &from, &progress.to_project);
    check_guards(ports, &from, &progress.to_project).await?;
    Ok((from, progress))
}

/// Plans the stage, or says it has nothing left to do.
pub(super) async fn plan(
    ports: GraduatePorts<'_>,
    direction: Direction,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.clone();
    let (zero, progress) = recorded_move(ports, manifest, direction).await?;
    let paid = progress.to_project.clone();
    let down = direction == Direction::Down;
    let command = direction.command();
    if progress.stage_finished(Stage::Switch) {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Switch,
            reason: format!("the switch stage of {app} is finished"),
        });
    }
    let graduate = manifest.graduate.as_ref();
    if graduate.is_none() && !down {
        return Err(refused("zcd.toml has no [graduate] table"));
    }
    let main_site = new_main_site(ports, direction, &zero, &paid, manifest, &progress).await?;
    // Where the app comes from and where it goes.
    let (from, to) = match direction {
        Direction::Up => (zero.clone(), paid.clone()),
        Direction::Down => (paid.clone(), zero.clone()),
    };
    if let Some(name) = &request.accept_downtime
        && name != &app
    {
        return Err(refused(format!(
            "--accept-downtime must repeat the app name: `--accept-downtime={app}`"
        )));
    }
    let mut warnings = Vec::new();
    let new_service = find_service(ports, &to, &app).await?.ok_or_else(|| {
        refused(format!(
            "service {app} does not exist in {to} yet: the create stage makes it (the data \
             stage for a Cloud SQL app)"
        ))
    })?;
    let old_service = find_service(ports, &from, &app).await?;
    let mut steps = vec![Step::OpenNewService];
    // The new project's sites of the app.
    let paid_sites: Vec<String> = ports
        .hosting
        .list_sites(&to)
        .await?
        .into_iter()
        .map(|site| site.id.0)
        .collect();
    if !paid_sites.contains(&main_site) {
        return Err(refused(format!(
            "{to} has no Hosting site {main_site}: run the create stage again"
        )));
    }
    let preview_site = preview_site_id(&to).map_err(|err| refused(err.to_string()))?;
    let has_preview = paid_sites.contains(&preview_site.0)
        && find_service(ports, &to, &preview_service_name(&app))
            .await?
            .is_some();
    // A downgrade: the temporary redirects the graduate left on the sites the app is routed on
    // again go first (a site answers a redirect before its rewrites).
    if down {
        for recorded in &progress.redirects {
            let preview = recorded.site == preview_site.0;
            if recorded.status != super::progress::RedirectStatus::Found
                || (recorded.site != main_site && !(preview && has_preview))
            {
                continue;
            }
            let Some((source, _)) = recorded.rule.split_once(' ') else {
                continue;
            };
            steps.push(Step::Unredirect {
                site: recorded.site.clone(),
                preview,
                source: source.to_owned(),
            });
        }
    }
    steps.push(Step::RefreshSite {
        site: main_site.clone(),
        preview: false,
    });
    if has_preview {
        steps.push(Step::RefreshSite {
            site: preview_site.0.clone(),
            preview: true,
        });
    }
    // The domain.
    let path = manifest
        .route
        .as_ref()
        .map_or_else(|| "/".to_owned(), |route| route.path.clone());
    let host = match graduate.and_then(|graduate| graduate.domain.as_ref()) {
        Some(domain) => {
            let old = bound_sites(ports, &from, domain).await?;
            if old.len() > 1 {
                return Err(refused(format!(
                    "{domain} is bound to several sites of {from} ({}): remove the extra ones",
                    old.join(", ")
                )));
            }
            if ports.dns.is_none() {
                warnings.push(format!(
                    "the apply writes the DNS records of {domain} through Cloudflare: set \
                     CLOUDFLARE_API_TOKEN (a token with Zone Read and DNS Edit on its zone) in \
                     this terminal before `zcd apply`"
                ));
            }
            steps.push(Step::MoveDomain {
                domain: domain.clone(),
                site: main_site.clone(),
                old_site: old.into_iter().next(),
                accept_downtime: request.accept_downtime.is_some(),
            });
            domain.clone()
        }
        None => format!("{main_site}.web.app"),
    };
    let prefix = path.trim_end_matches('/');
    steps.push(Step::CheckNewAddress {
        url: format!("https://{host}{}", check_path(manifest)),
    });
    // The redirects on the old sites.
    let source = redirect_rule(&path);
    let mut old_routes = vec![(
        app.clone(),
        false,
        redirect_location(&format!("https://{host}{prefix}")),
    )];
    if has_preview {
        let base = format!("https://{}.web.app{prefix}", preview_site.0);
        old_routes.push((preview_service_name(&app), true, redirect_location(&base)));
    }
    for (service, preview, location) in old_routes {
        for site in routed_sites(ports, &from, &service).await? {
            let config = live_config(ports, &site).await?.unwrap_or_default();
            let rules = taken_over(&config, &service, &path);
            if !rules.is_empty() {
                warnings.push(taken_over_warning(&site.0, &path, &service, &rules));
                continue;
            }
            steps.push(Step::Redirect {
                site: site.0,
                preview,
                source: source.clone(),
                location: location.clone(),
            });
        }
    }
    // Maintenance mode off.
    let kind = if down {
        down_database(ports, &paid, manifest).await?
    } else {
        database_kind(manifest)
    };
    let database = match kind {
        GraduateDatabase::CloudSql => {
            let name = sql_instance_name(&paid, &app);
            let instance = ports.cloudsql.get_instance(&name).await?.ok_or_else(|| {
                refused(format!(
                    "Cloud SQL instance {} of {to} is gone: the create stage makes it",
                    name.instance
                ))
            })?;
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
            let account = account_of(ports, &new_service).await?;
            let image = format!("{image}@{digest}");
            Some(if down {
                NewDatabase::Neon {
                    region: new_service.name.region.clone(),
                    image,
                    account,
                }
            } else {
                NewDatabase::CloudSql {
                    connection: instance.connection_name,
                    region: new_service.name.region.clone(),
                    image,
                    account,
                }
            })
        }
        GraduateDatabase::Firestore => {
            let tag = ports.killswitch_sources.tag();
            let mut probes = vec![FirestoreProbeJob {
                project: to.clone(),
                account: account_of(ports, &new_service).await?,
                image: image_ref(&to, &tag).to_string(),
            }];
            // A downgrade leaves the paid service on its own database.
            if let Some(old) = old_service.as_ref().filter(|_| !down) {
                probes.push(FirestoreProbeJob {
                    project: from.clone(),
                    account: account_of(ports, old).await?,
                    image: image_ref(&from, &tag).to_string(),
                });
            }
            Some(NewDatabase::Firestore { probes })
        }
        GraduateDatabase::Neon | GraduateDatabase::NoDatabase => None,
    };
    match &database {
        Some(database) => {
            steps.push(Step::LiftNewReadOnly);
            steps.push(Step::ProbeNewWritable {
                database: database.clone(),
            });
        }
        None => warnings.push(format!(
            "{app} keeps its database (or has none): both services use the same one, so there \
             is no read-only mode to lift"
        )),
    }
    let port = manifest.port();
    // The paid service of a downgrade keeps its filter until the cleanup stage deletes it.
    if old_service.is_some() && !down {
        steps.push(Step::FilterOff {
            service: Svc::Old,
            port,
            min_instances: None,
        });
    }
    steps.push(Step::FilterOff {
        service: Svc::New,
        port,
        min_instances: if down {
            None
        } else {
            graduate.map(|graduate| graduate.min_instances)
        },
    });
    if matches!(
        database,
        Some(NewDatabase::CloudSql { .. } | NewDatabase::Neon { .. })
    ) {
        steps.push(Step::DropNewSchema);
    }
    if !down {
        steps.push(Step::Pointer);
    }
    let left: Vec<Step> = remaining(&progress, &steps).into_iter().cloned().collect();
    if left.is_empty() {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Switch,
            reason: format!("every step of the switch stage of {app} is done"),
        });
    }
    if left
        .iter()
        .any(|step| matches!(step, Step::LiftNewReadOnly))
    {
        warnings.push(if down {
            "after the step that makes the new database writable, `zcd downgrade --abort` is \
             refused: users may write there. From then on the way is `zcd downgrade --resume` to \
             finish this stage"
                .to_owned()
        } else {
            "after the step that makes the new database writable, `zcd graduate --abort` is \
             refused: users may write there. From then on the way back is `zcd graduate \
             --resume` to finish this stage, then `zcd downgrade`"
                .to_owned()
        });
    }
    if progress.maintenance.on {
        warnings.push(format!(
            "maintenance mode stays on until the last steps of this stage: the domain move takes \
             about 4 to 6 minutes once its DNS records are written (about 35 minutes more on the \
             fallback path), the check of the new address about a minute{}. Meanwhile users see \
             the maintenance page when they save, deploys of {app} are refused with exit code 23, \
             and an interrupted apply continues with `zcd {command} {app} --resume`",
            if matches!(database, Some(NewDatabase::Firestore { .. })) {
                ", and Firestore takes 7 to 10 minutes to let the app write again"
            } else {
                ""
            }
        ));
    }
    let spec = GraduateSpec {
        app: app.clone(),
        direction,
        stage: Stage::Switch,
        from_project: zero,
        to_project: paid,
        steps: StageSteps::Switch(left),
        cost_lines: Vec::new(),
        warnings,
    };
    let snapshot = snapshot(ports, &spec).await?;
    Ok(StageOutcome::Planned(StagePlan { spec, snapshot }))
}

/// E-mail of the account `service` runs as.
pub(super) async fn account_of(
    ports: GraduatePorts<'_>,
    service: &Service,
) -> Result<String, GraduateError> {
    ports
        .run
        .template_summary(&service.name)
        .await?
        .and_then(|summary| summary.service_account)
        .ok_or_else(|| {
            refused(format!(
                "cannot read the account of service {} in {}",
                service.name.service, service.name.project
            ))
        })
}

/// Labels and invokers of the new service.
type ServiceDigest = (Vec<(String, String)>, Vec<String>);

#[derive(Serialize)]
struct Digest<'a> {
    done_steps: &'a [StepId],
    new_service: Option<ServiceDigest>,
    old_sites: Vec<(String, Option<String>)>,
}

/// What a switch plan depends on: the steps recorded so far, the new service's labels and
/// invokers, and the releases of the old sites it redirects.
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
    let new_service = match find_service(ports, spec.new_project(), &spec.app).await? {
        Some(service) => {
            let invokers = ports
                .run
                .iam_members(&service.name, ROLE_RUN_INVOKER)
                .await?
                .into_iter()
                .map(|member| member.0)
                .collect();
            Some((service.labels.into_iter().collect(), invokers))
        }
        None => None,
    };
    let mut old_sites = Vec::new();
    if let StageSteps::Switch(steps) = &spec.steps {
        for step in steps {
            if let Step::Redirect { site, .. } | Step::Unredirect { site, .. } = step {
                let release = ports
                    .hosting
                    .current_release(&SiteId(site.clone()))
                    .await?
                    .and_then(|release| release.version.map(|version| version.0));
                old_sites.push((site.clone(), release));
            }
        }
    }
    StateSnapshot::of(&Digest {
        done_steps: &progress.done_steps,
        new_service,
        old_sites,
    })
    .map_err(|err| refused(err.to_string()))
}

struct SwitchState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for SwitchState<'_> {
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
        snapshot(self.ports, spec).await.map_err(|err| match err {
            GraduateError::Port(err) => StateError::Port(err),
            other => StateError::Encode(other.to_string()),
        })
    }
}

/// An edited plan cannot do more than a plan of the stage: the domain only to the paid
/// project's site, redirects only to an HTTPS address, probes only in the two projects.
fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    for step in steps {
        match step {
            Step::Redirect {
                source, location, ..
            } if !source.starts_with("^/") || !location.starts_with("https://") => {
                return Err(reject(format!("it redirects {source} to {location}")));
            }
            Step::ProbeNewWritable {
                database: NewDatabase::Firestore { probes },
            } if probes.iter().any(|probe| {
                probe.project != spec.to_project && probe.project != spec.from_project
            }) =>
            {
                return Err(reject("its probe runs in another project".to_owned()));
            }
            Step::MoveDomain { site, .. }
                if site != spec.new_project().as_str()
                    && (spec.direction == Direction::Up
                        || crate::reconcile::route::app_site_id(&spec.from_project, &spec.app)
                            .map_or(true, |own| &own.0 != site)) =>
            {
                return Err(reject(format!("it moves the domain to site {site}")));
            }
            Step::Unredirect { .. } if spec.direction == Direction::Up => {
                return Err(reject("it removes a redirect of a graduate".to_owned()));
            }
            Step::ProbeNewWritable {
                database: NewDatabase::Neon { .. },
            } if spec.direction == Direction::Up => {
                return Err(reject("it probes Neon in a graduate".to_owned()));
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
    let (PlanBody::Graduate(spec) | PlanBody::Downgrade(spec)) = &plan.body else {
        return Err(refused(format!("plan {id} is not a graduate plan")));
    };
    check_steps(spec, steps)?;
    let (from, to) = (&spec.from_project, &spec.to_project);
    route_quota(ports, from, to);
    check_guards(ports, from, to).await?;
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &SwitchState { ports },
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
    let at = progress_location(paid.number);
    let stored = ports
        .objects
        .read(&at)
        .await?
        .ok_or_else(|| refused("the progress object of the move is gone"))?;
    let observed = parse_progress(&at, &stored.bytes)?;
    let up_trip = OldProjectKillSwitch {
        objects: ports.objects,
        run: ports.run,
        project: from,
        number: old.number,
    };
    // A downgrade leaves the paid project: its kill switch, where its labels say.
    let down_trip = super::engine::ProjectKillSwitch {
        objects: ports.objects,
        mirror: MirrorSource::of(&paid.labels, ports.run, ports.projects),
        project: to,
        number: paid.number,
    };
    let trip: &dyn TripCheck = match spec.direction {
        Direction::Up => &up_trip,
        Direction::Down => &down_trip,
    };
    let mut runner = StepRunner::open(ports.objects, at, trip, ports.clock, observed).await?;
    runner.recordable();
    let database = steps.iter().find_map(|step| match step {
        Step::ProbeNewWritable { database } => Some(database.clone()),
        _ => None,
    });
    let mut executor = Executor {
        ports,
        spec,
        database,
        old_number: old.number,
        trip,
    };
    let result = runner.run_stage(Stage::Switch, steps, &mut executor).await;
    let lines = runner
        .lines()
        .iter()
        .map(|line| format!("done: {line}"))
        .collect();
    result.map_err(|err| engine_error(err, spec))?;
    Ok(lines)
}

fn engine_error(err: EngineError<Error>, spec: &GraduateSpec) -> GraduateError {
    match err {
        EngineError::Guard { verdict, .. } => GraduateError::Guard(verdict),
        EngineError::Port(err) => GraduateError::Port(err),
        EngineError::Step { step, error } => refused(format!(
            "step {step} failed: {error}; the steps before it are done, run `zcd {} {} --resume` \
             to plan the rest",
            spec.direction.command(),
            spec.app
        )),
        other => refused(other.to_string()),
    }
}

struct Executor<'a, 'p> {
    ports: GraduatePorts<'a>,
    spec: &'p GraduateSpec,
    /// The new database, from the plan's probe step.
    database: Option<NewDatabase>,
    old_number: ProjectNumber,
    /// The old project's kill switch, read again right before a change to an old site.
    trip: &'p dyn TripCheck,
}

#[async_trait]
impl StepExecutor<Step> for Executor<'_, '_> {
    type Error = Error;

    async fn run(&mut self, step: &Step, progress: &Progress) -> Result<StepDone, Error> {
        let ports = self.ports;
        let (from, to) = (self.spec.old_project(), self.spec.new_project());
        let app = &self.spec.app;
        match step {
            Step::OpenNewService => {
                let service = find_service(ports, to, app)
                    .await?
                    .ok_or_else(|| Error::Refused(format!("service {app} of {to} is gone")))?;
                ports
                    .run
                    .add_iam_binding(
                        &service.name,
                        ROLE_RUN_INVOKER,
                        &Principal(PUBLIC_INVOKER.to_owned()),
                    )
                    .await?;
                if service.labels.contains_key(LABEL_GRADUATE_PRIVATE) {
                    let mut labels = service.labels.clone();
                    labels.remove(LABEL_GRADUATE_PRIVATE);
                    ports.run.set_labels(&service.name, &labels).await?;
                }
                Ok(StepDone::line(step.describe()))
            }
            Step::RefreshSite { site, .. } => {
                let site = SiteId(site.clone());
                match republish(ports.hosting, &site, None).await? {
                    Some(version) => Ok(StepDone::line(format!(
                        "published {} on Hosting site {}",
                        version.0, site.0
                    ))),
                    None => Err(Error::Refused(format!(
                        "Hosting site {} serves no version zcd can publish again: run the \
                         create stage again for its route",
                        site.0
                    ))),
                }
            }
            Step::MoveDomain {
                domain,
                site,
                old_site,
                accept_downtime,
            } => {
                let lines = domain_move::run(
                    ports,
                    &domain_move::Move {
                        app,
                        from,
                        to,
                        domain,
                        site,
                        old_site: old_site.as_deref(),
                        accept_downtime: *accept_downtime,
                        again: "--resume",
                        command: self.spec.direction.command(),
                    },
                )
                .await?;
                Ok(StepDone::line(lines.join("; ")))
            }
            Step::CheckNewAddress { url } => check_address(ports, url).await,
            Step::Redirect {
                site,
                preview,
                source,
                location,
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
                    app.clone()
                };
                redirect(ports, &SiteId(site.clone()), &service, source, location).await?;
                let (site, source, location) = (site.clone(), source.clone(), location.clone());
                Ok(StepDone::line(format!(
                    "site {site} redirects {source} to {location} (302)"
                ))
                .with_update(move |progress| {
                    progress.redirects.retain(|kept| kept.site != site);
                    progress.redirects.push(super::progress::Redirect {
                        site: site.clone(),
                        status: super::progress::RedirectStatus::Found,
                        rule: format!("{source} {location}"),
                    });
                }))
            }
            Step::Unredirect {
                site,
                preview,
                source,
            } => {
                let service = if *preview {
                    preview_service_name(app)
                } else {
                    app.clone()
                };
                let line =
                    super::abort::redirect_back(ports, &SiteId(site.clone()), &service, source)
                        .await
                        .map_err(|err| match err {
                            super::abort::Error::Port(err) => Error::Port(err),
                            super::abort::Error::Refused(text) => Error::Refused(text),
                        })?;
                let site = site.clone();
                Ok(StepDone::line(line).with_update(move |progress| {
                    progress.redirects.retain(|kept| kept.site != site);
                }))
            }
            Step::LiftNewReadOnly => {
                let database = self
                    .database
                    .as_ref()
                    .ok_or_else(|| Error::Refused("the plan names no new database".to_owned()))?;
                database_off::lift(ports, self.spec, database).await
            }
            Step::ProbeNewWritable { database } => {
                database_off::probe(ports, self.spec, database, progress).await
            }
            Step::FilterOff {
                service,
                port,
                min_instances,
            } => {
                let project = match service {
                    Svc::Old => from,
                    Svc::New => to,
                };
                database_off::filter_off(ports, project, app, *port, *min_instances).await
            }
            Step::DropNewSchema => match &self.database {
                Some(database) => database_off::drop_schema(ports, self.spec, database).await,
                None => Ok(StepDone::line("no maintenance schema to drop")),
            },
            Step::Pointer => {
                let at = pointer_location(self.old_number, app);
                write_pointer(ports.objects, &at, to, PointerStage::Switch, true).await?;
                Ok(StepDone::line(format!(
                    "gs://{}/{} says the app is at the switch stage in {to}",
                    at.bucket, at.object
                )))
            }
        }
    }
}

/// Drops the maintenance schema of the new Cloud SQL database (the cleanup stage, when the
/// switch stage left it to a busy database).
pub(super) async fn drop_new_schema(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    database: &NewDatabase,
) -> Result<StepDone, Error> {
    database_off::drop_schema(ports, spec, database).await
}

/// `url` answers 200 [`CHECK_STREAK`] times in a row (a TLS error is a failed probe).
async fn check_address(ports: GraduatePorts<'_>, url: &str) -> Result<StepDone, Error> {
    let mut streak = 0;
    let mut last = String::new();
    for attempt in 1..=CHECK_POLLS {
        let answer = ports
            .probe
            .get(&HttpProbeRequest {
                url: url.to_owned(),
                basic_auth: None,
            })
            .await;
        match answer {
            Ok(response) if response.status == 200 => {
                streak += 1;
                if streak >= CHECK_STREAK {
                    return Ok(StepDone::line(format!(
                        "{url} answered 200 {CHECK_STREAK} times in a row"
                    )));
                }
                continue;
            }
            Ok(response) => last = format!("HTTP {}", response.status),
            Err(err) => last = err.to_string(),
        }
        streak = 0;
        ports
            .pause
            .pause(
                CHECK_PAUSE,
                &format!("waiting for {url} to answer 200 ({attempt}/{CHECK_POLLS}): {last}"),
            )
            .await;
    }
    Err(Error::Refused(format!(
        "{url} did not answer 200 {CHECK_STREAK} times in a row (last: {last}); the old address \
         still serves the app"
    )))
}

/// A new version of `site` with a 302 for `source` and without the rewrites to `service`.
async fn redirect(
    ports: GraduatePorts<'_>,
    site: &SiteId,
    service: &str,
    source: &str,
    location: &str,
) -> Result<(), Error> {
    let Some(release) = ports.hosting.current_release(site).await? else {
        return Err(Error::Refused(format!(
            "Hosting site {} serves no version",
            site.0
        )));
    };
    let live = match &release.version {
        Some(version) => ports.hosting.get_version(version).await?,
        None => None,
    }
    .ok_or_else(|| {
        Error::Refused(format!(
            "Hosting site {} is disabled or serves no version zcd can read",
            site.0
        ))
    })?;
    let rule = Redirect {
        pattern: UrlPattern::Regex(source.to_owned()),
        location: location.to_owned(),
        status_code: 302,
    };
    let wanted = with_redirect(&live.config, service, &rule);
    if wanted == live.config {
        return Ok(());
    }
    refuse_files(ports.hosting, &live).await?;
    let version = ports.hosting.create_version(site, &wanted).await?;
    ports.hosting.release(site, &version).await?;
    Ok(())
}

/// `config` without the rewrites to `service` and with `rule` first among the redirects (once).
fn with_redirect(config: &HostingConfig, service: &str, rule: &Redirect) -> HostingConfig {
    let mut wanted = config.clone();
    wanted.rewrites.retain(|rewrite| !targets(rewrite, service));
    wanted.redirects.retain(|kept| kept.pattern != rule.pattern);
    wanted.redirects.insert(0, rule.clone());
    wanted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_ids_are_stable_and_valid() {
        let steps = [
            Step::OpenNewService,
            Step::RefreshSite {
                site: "s".into(),
                preview: false,
            },
            Step::RefreshSite {
                site: "s".into(),
                preview: true,
            },
            Step::MoveDomain {
                domain: "d".into(),
                site: "s".into(),
                old_site: None,
                accept_downtime: false,
            },
            Step::CheckNewAddress { url: "u".into() },
            Step::Redirect {
                site: "s".into(),
                preview: false,
                source: "^/(?P<rest>.*)$".into(),
                location: "https://x/:rest".into(),
            },
            Step::Redirect {
                site: "s".into(),
                preview: true,
                source: "^/(?P<rest>.*)$".into(),
                location: "https://x/:rest".into(),
            },
            Step::LiftNewReadOnly,
            Step::ProbeNewWritable {
                database: NewDatabase::Firestore { probes: Vec::new() },
            },
            Step::FilterOff {
                service: Svc::Old,
                port: 8080,
                min_instances: None,
            },
            Step::FilterOff {
                service: Svc::New,
                port: 8080,
                min_instances: Some(1),
            },
            Step::DropNewSchema,
            Step::Pointer,
        ];
        let ids: std::collections::BTreeSet<StepId> = steps.iter().map(Step::id).collect();
        assert_eq!(ids.len(), steps.len());
        for step in &steps {
            assert_eq!(StepId::parse(step.id().as_str()), Ok(step.id()));
            let json = serde_json::to_string(step).expect("encodes");
            let back: Step = serde_json::from_str(&json).expect("decodes");
            assert_eq!(&back, step);
        }
        assert!(Step::LiftNewReadOnly.irreversible());
        // A redirect changes the old site: the old project's kill switch is read right before.
        let redirect = Step::Redirect {
            site: "s".into(),
            preview: false,
            source: "^/(?P<rest>.*)$".into(),
            location: "https://x/:rest".into(),
        };
        assert!(EngineStep::touches_old_service(&redirect));
        assert!(
            Step::FilterOff {
                service: Svc::Old,
                port: 1,
                min_instances: None
            }
            .touches_old_service()
        );
    }

    #[test]
    fn the_redirect_rule_escapes_the_prefix() {
        assert_eq!(redirect_rule("/"), "^/(?P<rest>.*)$");
        assert_eq!(redirect_rule("/shop"), "^/shop(?:/(?P<rest>.*))?$");
        assert_eq!(redirect_rule("/shop/"), "^/shop(?:/(?P<rest>.*))?$");
        assert_eq!(redirect_rule("/a.b"), "^/a\\.b(?:/(?P<rest>.*))?$");
        assert_eq!(
            redirect_location("https://shop.example.com/"),
            "https://shop.example.com/:rest"
        );
    }

    #[test]
    fn the_redirect_version_drops_only_the_apps_rewrites() {
        let rewrite = |service: &str| Rewrite {
            pattern: UrlPattern::Glob(format!("/{service}/**")),
            target: RewriteTarget::Run {
                service_id: service.into(),
                region: "europe-west1".into(),
            },
        };
        let config = HostingConfig {
            rewrites: vec![rewrite("shop"), rewrite("blog")],
            ..HostingConfig::default()
        };
        let rule = Redirect {
            pattern: UrlPattern::Regex(redirect_rule("/shop")),
            location: "https://new/:rest".into(),
            status_code: 302,
        };
        let once = with_redirect(&config, "shop", &rule);
        assert_eq!(once.rewrites, vec![rewrite("blog")]);
        assert_eq!(once.redirects, vec![rule.clone()]);
        assert_eq!(
            with_redirect(&once, "shop", &rule),
            once,
            "applied again: the same"
        );
    }
}
