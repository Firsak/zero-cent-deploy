//! `zcd route`.
//!
//! Shape, like `zcd init` and `zcd revive`:
//! 1. [`plan_route`] reads the project, the kill-switch state, the app's Cloud Run service and the
//!    Hosting site, merges the app's rule into the live config ([`crate::routes`]) and stores the
//!    plan (`PlanBody::Route`). Nothing is written. No change: no plan, "0 changes".
//! 2. [`apply_route`] (`zcd apply <plan-id>`, with the plugin, Claude Code asks first) checks the kill switch again, refuses drift,
//!    recomputes the plan from the live state (an edited plan file is refused), then:
//!    1. creates the site if the plan says so;
//!    2. creates a **config-only** version (no files) and finalizes it;
//!    3. **re-reads** the live release and the kill switch right before releasing: a
//!       release by someone else or a trip in the meantime aborts, and the unreleased version is
//!       deleted;
//!    4. releases the version;
//!    5. **verifies** afterwards: the live release is ours and serves the planned config. If the
//!       kill switch tripped during the release, the release may have re-opened a site it had
//!       just disabled, so the site is disabled again and the command fails.
//!
//! Refusals, in this order: `isolated` in zcd.toml that does not fit the project (an isolated
//! app is routed only on its own project's sites); the kill switch
//! tripped (exit 20) or its state missing, corrupt or rebuilt (exit 21); a disabled site
//! (`SITE_DISABLE`: merging onto it would start from an empty config and drop the other apps'
//! rules); a foreign rule on the same path ([`crate::routes::RouteConflict`]).
//!
//! `--remove` deletes the app's own rule the same way.
//!
//! **`--rebuild` (plans only).** When the version the kill switch disabled is gone, revive cannot
//! re-release it. `zcd route --rebuild` builds a new version from the full config the kill switch
//! recorded (`config_json` of the site in `restore_pending`, else in `intent`), so the site gets
//! back exactly the pre-trip config, every app's rules included. Only at trip level 0, and only
//! for a site that is disabled, never released, or whose live version is gone: on a serving site
//! it would replace newer routes with the recorded ones.
//!
//! **Site.** `--site`, else the site whose default domain `[route].domain` is
//! (`<site>.web.app`), else the project's site that has `[route].domain` bound, else the
//! project's default site (ID = project ID, created by `addFirebase`), else a new site with that
//! ID. Without a port that lists a site's custom domains, a second domain in one project needs
//! `--site`. A third role, the app's own site `<project>-<app>` ([`app_site_id`]), is named
//! explicitly by `zcd downgrade` for an app with its own domain in a shared project.
//!
//! **Preview** (`--preview`). The rule `[route].path` goes to the app's preview service
//! `<app>-preview` (same path as production, so the app's nginx prefix rewrite stays as it is)
//! on a second site of the same project, the **preview site**: `--site`, else the site of
//! `[preview].domain` (the same two lookups as above), else the site `<project>-preview`
//! ([`preview_site_id`]), which apply creates when it is missing. A preview never falls back to
//! the project's default site: that site serves production, and the preview's basic auth and
//! `no-store` must not mix with it. A domain that leads to the default site is refused unless
//! `--site` names it. Every refusal of `zcd route` applies; a missing `<app>-preview` service
//! points to `zcd deploy --preview`.

use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ks_guard::{
    EXIT_TRIPPED, InvalidReason, MirrorSource, Verdict, check_mirror_ahead, judge,
};
use crate::ks_state::{KsState, SiteIntent, state_object};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, store_plan, verify_for_apply,
};
use crate::ports::{
    HostingApi, HostingConfig, HostingVersion, PortError, Project, ProjectId, ProjectNumber,
    ProjectsApi, Release, ReleaseKind, RunApi, ServiceName, SiteId, StateStore, VersionName,
};
use crate::preview::preview_service_name;
use crate::reconcile::deploy::isolation_mismatch;
use crate::reconcile::init::{HOST_ISOLATED, LABEL_APP, LABEL_HOST};
use crate::reconcile::revive::hosting_config_from_json;
use crate::routes::{
    AppRoute, RouteConflict, RouteEdit, describe_rewrite, merge_route, remove_route, route_glob,
};

/// Suffix of the default preview site: `<project>-preview`.
pub const PREVIEW_SITE_SUFFIX: &str = "-preview";
/// Longest Hosting site ID Firebase accepts (a site ID is also a host name label and unique
/// across all of Firebase).
pub const MAX_SITE_ID_CHARS: usize = 30;

/// Which site a route or a domain goes to when neither `--site` nor the domain names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteRole {
    /// The app itself: the project's default site.
    Production,
    /// The app's preview: the site `<project>-preview`, never the default site.
    Preview,
}

impl SiteRole {
    /// `Preview` for `--preview`.
    pub fn of(preview: bool) -> Self {
        if preview {
            Self::Preview
        } else {
            Self::Production
        }
    }
}

/// The default preview site of `project`: `<project>-preview`. A project ID is a valid host name
/// label, so the only rule the suffix can break is the length.
pub fn preview_site_id(project: &ProjectId) -> Result<SiteId, RouteError> {
    let id = format!("{project}{PREVIEW_SITE_SUFFIX}");
    if id.len() > MAX_SITE_ID_CHARS {
        return Err(RouteError::PreviewSiteIdTooLong {
            site: id,
            project: project.clone(),
        });
    }
    Ok(SiteId(id))
}

/// The own site of `app` in a shared project: `<project>-<app>`, a third site role next to the
/// default site (production of every app) and the preview site. `zcd downgrade` routes an app
/// with its own domain there: the default site serves the other apps, and keeps the permanent
/// redirect of the app's old path for good, so the domain cannot go back to it. Callers pass the
/// result as the explicit site of a route or domain request; apply creates it when it is
/// missing.
pub fn app_site_id(project: &ProjectId, app: &str) -> Result<SiteId, RouteError> {
    let id = format!("{project}-{app}");
    let preview = preview_site_id(project).ok();
    if id.len() > MAX_SITE_ID_CHARS || preview.is_some_and(|site| site.0 == id) {
        return Err(RouteError::AppSiteIdInvalid {
            site: id,
            app: app.to_owned(),
            project: project.clone(),
        });
    }
    Ok(SiteId(id))
}

/// The Cloud Run service an app's rule targets: `app`, or `<app>-preview` for the preview.
fn target_service(app: &str, preview: bool) -> String {
    if preview {
        preview_service_name(app)
    } else {
        app.to_owned()
    }
}

/// The ports `zcd route` uses.
#[derive(Clone, Copy)]
pub struct RoutePorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    /// The state bucket (`killswitch/state.json`).
    pub objects: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
    pub hosting: &'a dyn HostingApi,
}

/// What `zcd route` was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub project: ProjectId,
    /// `--site`: exactly this site.
    pub site: Option<SiteId>,
    /// `[route].domain` (`[preview].domain` with `preview`): the site this domain is bound to.
    pub domain: Option<String>,
    /// `--preview`: the rule of the app's preview service `<app>-preview` on the preview site
    /// (module docs). Not used by `Rebuild`.
    pub preview: bool,
    pub action: RouteAction,
}

/// The three forms of `zcd route`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    /// Add or replace the app's rule (`zcd route`).
    Set {
        /// `zcd.toml` `name`: the Cloud Run service ID.
        app: String,
        /// `zcd.toml` `region`; `None` takes the region the service runs in.
        region: Option<String>,
        /// `[route].path`.
        path: String,
        /// `zcd.toml` `isolated`.
        isolated: bool,
    },
    /// Delete the app's rule (`zcd route --remove`).
    Remove { app: String },
    /// Rebuild the site from the recorded config (`zcd route --rebuild`, plans only).
    Rebuild,
}

/// The change a route plan makes (part of the plan id).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum RouteChange {
    /// The app's rule is added or replaced.
    Set {
        app: String,
        region: String,
        path: String,
        glob: String,
        /// What happens to the rewrites, for the plan text.
        edit: String,
    },
    /// The app's rules are deleted.
    Remove { app: String, removed: Vec<String> },
    /// The site's config is rebuilt from the kill switch's record.
    Rebuild {
        /// `restore_pending` or `intent`.
        source: String,
        config_json: Map<String, Value>,
    },
}

/// Body of a route plan (`PlanBody::Route`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub project: ProjectId,
    pub site: String,
    /// The site does not exist yet: apply creates it first.
    pub create_site: bool,
    /// Name of the live release the plan was computed against (`None`: never released).
    pub base_release: Option<String>,
    /// `--preview`: the change is about `<app>-preview` (the `app` of [`RouteChange`] stays the
    /// manifest name).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preview: bool,
    /// `isolated = true` in zcd.toml: the app runs in a project of its own (apply checks the
    /// project's labels again).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
    pub change: RouteChange,
}

impl RouteSpec {
    /// The request that reproduces this plan (apply recomputes and compares).
    fn request(&self) -> RouteRequest {
        let action = match &self.change {
            RouteChange::Set {
                app, region, path, ..
            } => RouteAction::Set {
                app: app.clone(),
                region: Some(region.clone()),
                path: path.clone(),
                isolated: self.isolated,
            },
            RouteChange::Remove { app, .. } => RouteAction::Remove { app: app.clone() },
            RouteChange::Rebuild { .. } => RouteAction::Rebuild,
        };
        RouteRequest {
            project: self.project.clone(),
            site: Some(SiteId(self.site.clone())),
            domain: None,
            preview: self.preview,
            action,
        }
    }

    /// The steps `zcd apply` will run, in order, for the plan text.
    pub fn steps(&self) -> Vec<String> {
        let mut steps = Vec::new();
        if self.create_site {
            let role = if self.preview { "preview " } else { "" };
            steps.push(format!("create {role}Hosting site {}", self.site));
        }
        steps.push(match &self.change {
            RouteChange::Set {
                app,
                region,
                glob,
                edit,
                ..
            } => format!(
                "route {glob} to Cloud Run {} ({region}): {edit}",
                target_service(app, self.preview)
            ),
            RouteChange::Remove { app, removed } => format!(
                "remove the route of {}: {}",
                target_service(app, self.preview),
                removed.join(", ")
            ),
            RouteChange::Rebuild { source, .. } => format!(
                "rebuild the config of site {} from the record in the kill-switch state \
                 ({source})",
                self.site
            ),
        });
        steps.push(
            "new config-only version, re-read the site and the kill switch, release, verify"
                .to_owned(),
        );
        steps
    }
}

/// The site a route goes to and how it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteChoice {
    pub id: SiteId,
    pub exists: bool,
    /// `https://<site>.web.app`.
    pub default_url: String,
    /// Why this site, for the plan text.
    pub how: String,
}

/// Result of [`plan_route`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // built once per command
pub enum RoutePlan {
    /// The live config already is what was asked for: no plan stored.
    Nothing {
        project: ProjectId,
        site: SiteChoice,
        reason: String,
    },
    /// A stored plan.
    Planned {
        spec: RouteSpec,
        site: SiteChoice,
        /// The rewrites after the change, in first-match order, described.
        rewrites: Vec<String>,
        /// Where the app answers once applied (`Set` only).
        url: Option<String>,
        /// Warnings printed with the plan (not part of the plan id).
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// Result of a successful [`apply_route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteApplied {
    pub project: ProjectId,
    pub site: SiteId,
    pub version: VersionName,
    /// Executed steps, in order.
    pub done: Vec<String>,
    pub warnings: Vec<String>,
    /// Where the app answers (`Set` only).
    pub url: Option<String>,
}

/// Why `zcd route` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    /// The kill switch is tripped (exit 20) or its state is not trustworthy (exit 21).
    #[error("{0}")]
    Guard(Verdict),
    /// `isolated` in zcd.toml does not fit the project's `zcd-host`/`zcd-app` labels: an
    /// isolated app is routed only on the sites of its own project, never under the shared host.
    #[error("refusing to route {app} in project {project}: {detail}")]
    WrongProject {
        app: String,
        project: ProjectId,
        detail: String,
    },
    #[error(transparent)]
    Conflict(#[from] RouteConflict),
    #[error("project {0} does not exist or is not visible to you")]
    ProjectMissing(ProjectId),
    #[error(
        "site {site} is disabled (SITE_DISABLE, the kill switch closed it): merging onto it would \
         start from an empty config and drop the other apps' rules. Run `zcd revive` first"
    )]
    SiteDisabled { site: String },
    #[error(
        "Cloud Run service {app} does not exist in project {project}{}; deploy it first with \
         `zcd deploy{}`",
        .region.as_deref().map(|r| format!(" region {r}")).unwrap_or_default(),
        .preview.then_some(" --preview").unwrap_or_default()
    )]
    ServiceMissing {
        /// The service: the app, or `<app>-preview`.
        app: String,
        project: ProjectId,
        region: Option<String>,
        /// The missing service is the app's preview.
        preview: bool,
    },
    #[error(
        "Cloud Run service {app} runs in several regions ({}); set `region` in zcd.toml",
        .regions.join(", ")
    )]
    RegionAmbiguous { app: String, regions: Vec<String> },
    #[error("site {site} does not exist in project {project}")]
    SiteMissing { site: String, project: ProjectId },
    #[error(
        "no site to {action}: no site of {project} has the domain bound and the default site \
         {project} does not exist; pass --site"
    )]
    NoSite {
        action: &'static str,
        project: ProjectId,
    },
    #[error(
        "no site to {action}: no site of {project} has the domain bound and the preview site \
         {site} does not exist yet; `zcd route --preview` creates it, or pass --site"
    )]
    NoPreviewSite {
        action: &'static str,
        site: String,
        project: ProjectId,
    },
    #[error(
        "the preview site of project {project} would be {site}, longer than the \
         {MAX_SITE_ID_CHARS} characters Firebase allows for a site ID; pass --site with a \
         shorter ID (lowercase letters, digits and hyphens)"
    )]
    PreviewSiteIdTooLong { site: String, project: ProjectId },
    #[error(
        "the own site of app {app} in project {project} would be {site}, which is not a site ID \
         Firebase allows (at most {MAX_SITE_ID_CHARS} characters, and not the preview site): \
         rename the app or route it yourself with `zcd route --site`"
    )]
    AppSiteIdInvalid {
        site: String,
        app: String,
        project: ProjectId,
    },
    #[error(
        "the preview would go to site {site}, the project's default site ({how}), which serves \
         production: the preview needs a site of its own. Set [preview].domain to another \
         domain, or pass --site"
    )]
    PreviewOnProductionSite { site: String, how: String },
    #[error(
        "Hosting site ID {site} is taken: site IDs are unique across all Firebase projects. Pass \
         --site with another ID (at most {MAX_SITE_ID_CHARS} lowercase letters, digits and \
         hyphens)"
    )]
    SiteTaken { site: String },
    #[error(
        "the live version {version} of site {site} no longer exists; run `zcd route --rebuild` \
         or `zcd deploy` again"
    )]
    LiveVersionGone { site: String, version: String },
    #[error(
        "site {site} serves version {version} with {files} file(s): zcd publishes config-only \
         versions (rewrites to Cloud Run), and a new version made from this one would drop those \
         files. zcd does not change routes on a site that serves files; use a site of its own \
         (`--site`), or change this site's rewrites with the tool that deployed its files"
    )]
    LiveVersionHasFiles {
        site: String,
        version: String,
        files: u64,
    },
    #[error(
        "site {site} is serving version {version}: --rebuild would replace its live config with \
         the one recorded at the trip and drop newer routes. Use `zcd route` to change routes"
    )]
    Serving { site: String, version: String },
    #[error(
        "the kill-switch state records no config for site {site} (neither restore_pending nor \
         intent); --rebuild needs the record of a trip that has not been fully revived"
    )]
    NoRecordedConfig { site: String },
    #[error(
        "the kill-switch state records configs for several sites ({}); pass --site",
        .sites.join(", ")
    )]
    RebuildSiteAmbiguous { sites: Vec<String> },
    #[error("the recorded config of site {site} cannot be rebuilt: {reason}")]
    Unrebuildable { site: String, reason: String },
    #[error(
        "site {site} changed while routing: the plan started from release {expected}, \
         the live release is now {found}. Nothing was released{cleanup}; run `zcd route` again"
    )]
    ChangedMeanwhile {
        site: String,
        expected: String,
        found: String,
        cleanup: String,
    },
    #[error(
        "the kill switch tripped while version {version} was being released on site {site}; the \
         site was disabled again{outcome}. Run `zcd revive`, then `zcd route` again"
    )]
    TrippedDuringRelease {
        site: String,
        version: String,
        outcome: String,
    },
    #[error("released, but the check afterwards failed on site {site}: {message}")]
    VerifyFailed { site: String, message: String },
    #[error(
        "plan {id} no longer matches what `zcd route` plans for the live state (edited plan file, \
         or a change the digest does not cover); run `zcd route` again"
    )]
    PlanMismatch { id: PlanId },
    #[error("cannot read {what}: {source}")]
    Read { what: String, source: PortError },
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

impl RouteError {
    /// Process exit code: 20/21 for the kill-switch guard, 1 otherwise.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Guard(verdict) => verdict.exit_code().unwrap_or(1),
            Self::TrippedDuringRelease { .. } => EXIT_TRIPPED,
            _ => 1,
        }
    }
}

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> RouteError {
    let what = what.into();
    move |source| RouteError::Read { what, source }
}

// ---------------------------------------------------------------------------------------------
// Shared with `zcd domain`
// ---------------------------------------------------------------------------------------------

/// Reads `killswitch/state.json` like [`crate::ks_guard::check_state`] (fail closed: a missing,
/// corrupt or unreadable object is [`Verdict::Invalid`]) and also returns the parsed state.
pub async fn guarded_state(
    objects: &dyn StateStore,
    mirror: MirrorSource<'_>,
    project: &ProjectId,
    number: ProjectNumber,
) -> (Verdict, Option<KsState>) {
    match objects.read(&state_object(number)).await {
        Ok(None) => (Verdict::Invalid(InvalidReason::Missing), None),
        Ok(Some(object)) => match KsState::parse(&object.bytes) {
            Ok(state) => match judge(&state) {
                // The mirror may be ahead of the state (closed while it refused writes).
                Verdict::Clear => (check_mirror_ahead(mirror, project).await, Some(state)),
                verdict => (verdict, Some(state)),
            },
            Err(err) => (
                Verdict::Invalid(InvalidReason::Corrupt(err.to_string())),
                None,
            ),
        },
        Err(err) => (
            Verdict::Invalid(InvalidReason::Unreadable(err.to_string())),
            None,
        ),
    }
}

/// The project, or [`RouteError::ProjectMissing`].
pub async fn read_project(
    projects: &dyn ProjectsApi,
    id: &ProjectId,
) -> Result<Project, RouteError> {
    projects
        .get_project(id)
        .await
        .map_err(read(format!("project {id}")))?
        .ok_or_else(|| RouteError::ProjectMissing(id.clone()))
}

/// Picks the site (see the module docs; `role` decides the fallback when neither `explicit` nor
/// `domain` names one). `may_create` allows a site that does not exist yet.
pub async fn resolve_site(
    hosting: &dyn HostingApi,
    project: &ProjectId,
    explicit: Option<&SiteId>,
    domain: Option<&str>,
    role: SiteRole,
    may_create: bool,
    action: &'static str,
) -> Result<SiteChoice, RouteError> {
    let sites = hosting
        .list_sites(project)
        .await
        .map_err(read(format!("the Hosting sites of {project}")))?;
    let url_of = |id: &SiteId| {
        sites
            .iter()
            .find(|site| &site.id == id)
            .map(|site| site.default_url.clone())
            .unwrap_or_else(|| format!("https://{}.web.app", id.0))
    };
    let choice = |id: SiteId, how: String| {
        let exists = sites.iter().any(|site| site.id == id);
        SiteChoice {
            default_url: url_of(&id),
            id,
            exists,
            how,
        }
    };
    if let Some(id) = explicit {
        let found = choice(id.clone(), "--site".to_owned());
        if !found.exists && !may_create {
            return Err(RouteError::SiteMissing {
                site: id.0.clone(),
                project: project.clone(),
            });
        }
        return Ok(found);
    }
    // A preview found through its domain must not land on the site that serves production.
    let not_production = |found: SiteChoice| {
        if role == SiteRole::Preview && found.id.0 == project.to_string() {
            Err(RouteError::PreviewOnProductionSite {
                site: found.id.0,
                how: found.how,
            })
        } else {
            Ok(found)
        }
    };
    // `<site>.web.app` / `<site>.firebaseapp.com` is the site's own default domain (what
    // examples/static and e2e/run.sh put in [route].domain): no custom domain to look up.
    if let Some(id) = domain.and_then(default_domain_site) {
        let found = choice(
            id.clone(),
            format!("{} is its default domain", domain.unwrap_or("")),
        );
        if !found.exists && !may_create {
            return Err(RouteError::SiteMissing {
                site: id.0,
                project: project.clone(),
            });
        }
        return not_production(found);
    }
    if let Some(domain) = domain {
        for site in &sites {
            let bound = hosting
                .get_custom_domain(&site.id, domain)
                .await
                .map_err(read(format!("the custom domains of site {}", site.id.0)))?;
            // A deleted custom domain that Firebase still returns binds nothing.
            if bound.is_some_and(|found| !found.is_deleted()) {
                return not_production(choice(
                    site.id.clone(),
                    format!("custom domain {domain} is bound to it"),
                ));
            }
        }
    }
    let (fallback, what, flag) = match role {
        SiteRole::Production => (
            SiteId(project.to_string()),
            "the project's default site",
            "",
        ),
        SiteRole::Preview => (
            preview_site_id(project)?,
            "the project's preview site",
            " --preview",
        ),
    };
    let unbound = domain
        .map(|d| format!("; {d} is not bound to any site yet (`zcd domain {d}{flag}` binds it)"))
        .unwrap_or_default();
    let found = choice(fallback, format!("{what}{unbound}"));
    if !found.exists && !may_create {
        return Err(match role {
            SiteRole::Production => RouteError::NoSite {
                action,
                project: project.clone(),
            },
            SiteRole::Preview => RouteError::NoPreviewSite {
                action,
                site: found.id.0,
                project: project.clone(),
            },
        });
    }
    Ok(found)
}

/// The site whose default domain `domain` is (`<site>.web.app`, `<site>.firebaseapp.com`).
pub fn default_domain_site(domain: &str) -> Option<SiteId> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let id = domain
        .strip_suffix(".web.app")
        .or_else(|| domain.strip_suffix(".firebaseapp.com"))?;
    let valid = !id.is_empty()
        && !id.contains('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    valid.then(|| SiteId(id.to_owned()))
}

/// CDN purge: a **new** version with the live config, released. Re-releasing the live
/// version itself is refused by the API. `Ok(None)` when there is nothing to republish (never
/// released, or disabled: republishing would re-open what the kill switch closed). A live version
/// with files is refused (`FailedPrecondition`): the config-only copy would drop them. With
/// `message`, the release carries it as its description ([`HostingApi::release_with_message`]).
pub async fn republish(
    hosting: &dyn HostingApi,
    site: &SiteId,
    message: Option<&str>,
) -> Result<Option<VersionName>, PortError> {
    let Some(current) = hosting.current_release(site).await? else {
        return Ok(None);
    };
    if current.kind == ReleaseKind::SiteDisable {
        return Ok(None);
    }
    let Some(name) = current.version else {
        return Ok(None);
    };
    let Some(live) = hosting.get_version(&name).await? else {
        return Ok(None);
    };
    refuse_files(hosting, &live).await?;
    let fresh = hosting.create_version(site, &live.config).await?;
    match message {
        Some(message) => hosting.release_with_message(site, &fresh, message).await?,
        None => hosting.release(site, &fresh).await?,
    };
    Ok(Some(fresh))
}

/// `FailedPrecondition` when `version` serves site files (outside Firebase's reserved `/__/`
/// paths): zcd makes config-only versions, and a copy of this one would drop them. Lists the
/// files only when `fileCount` is above 0.
pub async fn refuse_files(
    hosting: &dyn HostingApi,
    version: &HostingVersion,
) -> Result<(), PortError> {
    if version.file_count == 0 {
        return Ok(());
    }
    let files = hosting.site_file_count(version).await?;
    if files == 0 {
        return Ok(());
    }
    Err(PortError::FailedPrecondition {
        message: format!(
            "version {} serves {files} file(s); zcd publishes only config-only versions and \
             would drop them, so it does not publish a new version of this site",
            version.name.0
        ),
    })
}

// ---------------------------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------------------------

/// What the plan depends on.
struct Observed {
    project: Project,
    site: SiteChoice,
    release: Option<Release>,
    /// The version the live release serves; `None` when never released or disabled.
    live: Option<HostingVersion>,
    /// The live release names a version that no longer exists.
    live_gone: Option<String>,
    /// `Set`: the region of the app's service.
    region: Option<String>,
    /// `Rebuild`: where the config was recorded and the config.
    recorded: Option<(String, Map<String, Value>)>,
}

#[derive(Serialize)]
struct Digest<'a> {
    site: &'a str,
    site_exists: bool,
    release: Option<(&'a str, &'static str, Option<&'a str>)>,
    live: Option<String>,
    live_gone: Option<&'a str>,
    region: Option<&'a str>,
    recorded: Option<&'a Map<String, Value>>,
}

fn kind_text(kind: ReleaseKind) -> &'static str {
    match kind {
        ReleaseKind::Deploy => "DEPLOY",
        ReleaseKind::Rollback => "ROLLBACK",
        ReleaseKind::SiteDisable => "SITE_DISABLE",
    }
}

impl Observed {
    fn snapshot(&self) -> Result<StateSnapshot, StateError> {
        StateSnapshot::of(&Digest {
            site: &self.site.id.0,
            site_exists: self.site.exists,
            release: self.release.as_ref().map(|r| {
                (
                    r.name.as_str(),
                    kind_text(r.kind),
                    r.version.as_ref().map(|v| v.0.as_str()),
                )
            }),
            // HostingConfig is not serialisable; its Debug form is deterministic.
            live: self.live.as_ref().map(|v| format!("{:?}", v.config)),
            live_gone: self.live_gone.as_deref(),
            region: self.region.as_deref(),
            recorded: self.recorded.as_ref().map(|(_, config)| config),
        })
    }

    fn disabled(&self) -> bool {
        self.release
            .as_ref()
            .is_some_and(|r| r.kind == ReleaseKind::SiteDisable)
    }
}

/// The recorded site configs of a state: `restore_pending` first (a revive in progress), then
/// `intent`.
fn recorded_sites(state: &KsState) -> Vec<(&'static str, &str, &SiteIntent)> {
    let pending = state.restore_pending.iter().flat_map(|p| {
        p.sites
            .iter()
            .map(|(site, body)| ("restore_pending", site, body))
    });
    let intent = state
        .intent
        .iter()
        .flat_map(|i| i.sites.iter().map(|(site, body)| ("intent", site, body)));
    pending
        .chain(intent)
        .filter(|(_, _, body)| body.config_json.is_some())
        .map(|(source, site, body)| (source, site.as_str(), body))
        .collect()
}

async fn observe(
    ports: RoutePorts<'_>,
    request: &RouteRequest,
    project: Project,
    state: &KsState,
) -> Result<Observed, RouteError> {
    let id = &request.project;
    let role = SiteRole::of(request.preview);
    let (site, region, recorded) = match &request.action {
        RouteAction::Set { app, region, .. } => {
            let region = service_region(ports, id, app, request.preview, region.as_deref()).await?;
            let site = resolve_site(
                ports.hosting,
                id,
                request.site.as_ref(),
                request.domain.as_deref(),
                role,
                true,
                "route",
            )
            .await?;
            (site, Some(region), None)
        }
        RouteAction::Remove { .. } => {
            let site = resolve_site(
                ports.hosting,
                id,
                request.site.as_ref(),
                request.domain.as_deref(),
                role,
                false,
                "remove the route from",
            )
            .await?;
            (site, None, None)
        }
        RouteAction::Rebuild => {
            let records = recorded_sites(state);
            let wanted = match &request.site {
                Some(site) => site.0.clone(),
                None => {
                    let mut names: Vec<String> = records
                        .iter()
                        .map(|(_, site, _)| (*site).to_owned())
                        .collect();
                    names.sort();
                    names.dedup();
                    match names.as_slice() {
                        [single] => single.clone(),
                        [] => {
                            return Err(RouteError::NoRecordedConfig {
                                site: "<any>".into(),
                            });
                        }
                        _ => return Err(RouteError::RebuildSiteAmbiguous { sites: names }),
                    }
                }
            };
            let Some((source, _, body)) = records.iter().find(|(_, site, _)| *site == wanted)
            else {
                return Err(RouteError::NoRecordedConfig { site: wanted });
            };
            let config = body.config_json.clone().unwrap_or_default();
            let site = resolve_site(
                ports.hosting,
                id,
                Some(&SiteId(wanted.clone())),
                None,
                SiteRole::Production,
                false,
                "rebuild",
            )
            .await?;
            (site, None, Some(((*source).to_owned(), config)))
        }
    };
    let mut obs = Observed {
        project,
        site,
        release: None,
        live: None,
        live_gone: None,
        region,
        recorded,
    };
    if obs.site.exists {
        let site_id = obs.site.id.clone();
        obs.release = ports
            .hosting
            .current_release(&site_id)
            .await
            .map_err(read(format!("the live release of site {}", site_id.0)))?;
        if let Some(release) = obs
            .release
            .as_ref()
            .filter(|r| r.kind != ReleaseKind::SiteDisable)
            && let Some(version) = &release.version
        {
            match ports
                .hosting
                .get_version(version)
                .await
                .map_err(read(format!("version {}", version.0)))?
            {
                Some(live) => obs.live = Some(live),
                None => obs.live_gone = Some(version.0.clone()),
            }
        }
    }
    Ok(obs)
}

/// Region of the Cloud Run service of `app` (its preview with `preview`): checked when given,
/// looked up otherwise.
async fn service_region(
    ports: RoutePorts<'_>,
    project: &ProjectId,
    app: &str,
    preview: bool,
    region: Option<&str>,
) -> Result<String, RouteError> {
    let service = target_service(app, preview);
    let app = service.as_str();
    if let Some(region) = region {
        let name = ServiceName {
            project: project.clone(),
            region: region.to_owned(),
            service: app.to_owned(),
        };
        return match ports
            .run
            .get_service(&name)
            .await
            .map_err(read(format!("Cloud Run service {app}")))?
        {
            Some(_) => Ok(region.to_owned()),
            None => Err(RouteError::ServiceMissing {
                app: app.to_owned(),
                project: project.clone(),
                region: Some(region.to_owned()),
                preview,
            }),
        };
    }
    let mut regions: Vec<String> = ports
        .run
        .list_services(project)
        .await
        .map_err(read(format!("the Cloud Run services of {project}")))?
        .into_iter()
        .filter(|service| service.name.service == app)
        .map(|service| service.name.region)
        .collect();
    regions.sort();
    regions.dedup();
    match regions.as_slice() {
        [single] => Ok(single.clone()),
        [] => Err(RouteError::ServiceMissing {
            app: app.to_owned(),
            project: project.clone(),
            region: None,
            preview,
        }),
        _ => Err(RouteError::RegionAmbiguous {
            app: app.to_owned(),
            regions,
        }),
    }
}

// ---------------------------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------------------------

#[allow(clippy::large_enum_variant)] // built once per command
enum Decision {
    Nothing(String),
    Change {
        spec: RouteSpec,
        config: HostingConfig,
        notes: Vec<String>,
        url: Option<String>,
    },
}

fn edit_text(edit: &RouteEdit) -> String {
    match edit {
        RouteEdit::Unchanged => "unchanged".to_owned(),
        RouteEdit::Added { position } => format!("add as rewrite #{}", position + 1),
        RouteEdit::Retargeted { position, previous } => format!(
            "rewrite #{} changes target (was {})",
            position + 1,
            describe_rewrite(previous)
        ),
        RouteEdit::Moved { position, previous } => format!(
            "replace {} with rewrite #{}",
            previous
                .iter()
                .map(describe_rewrite)
                .collect::<Vec<_>>()
                .join(", "),
            position + 1
        ),
        RouteEdit::Removed { previous } => format!(
            "remove {}",
            previous
                .iter()
                .map(describe_rewrite)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Refusals and the merge, from the observation (pure).
fn decide(request: &RouteRequest, obs: &Observed) -> Result<Decision, RouteError> {
    let site = &obs.site.id.0;
    let spec = |change: RouteChange| RouteSpec {
        project: request.project.clone(),
        site: site.clone(),
        create_site: !obs.site.exists,
        base_release: obs.release.as_ref().map(|r| r.name.clone()),
        preview: request.preview && !matches!(request.action, RouteAction::Rebuild),
        isolated: matches!(request.action, RouteAction::Set { isolated: true, .. }),
        change,
    };
    if let RouteAction::Rebuild = request.action {
        if let Some(live) = &obs.live {
            return Err(RouteError::Serving {
                site: site.clone(),
                version: live.name.0.clone(),
            });
        }
        let (source, config_json) = obs
            .recorded
            .clone()
            .ok_or_else(|| RouteError::NoRecordedConfig { site: site.clone() })?;
        let config =
            hosting_config_from_json(&config_json).map_err(|reason| RouteError::Unrebuildable {
                site: site.clone(),
                reason,
            })?;
        return Ok(Decision::Change {
            spec: spec(RouteChange::Rebuild {
                source,
                config_json,
            }),
            config,
            notes: Vec::new(),
            url: None,
        });
    }
    if obs.disabled() {
        return Err(RouteError::SiteDisabled { site: site.clone() });
    }
    if let Some(version) = &obs.live_gone {
        return Err(RouteError::LiveVersionGone {
            site: site.clone(),
            version: version.clone(),
        });
    }
    let base = obs
        .live
        .as_ref()
        .map(|v| v.config.clone())
        .unwrap_or_default();
    match &request.action {
        RouteAction::Set { app, path, .. } => {
            let service = target_service(app, request.preview);
            let region = obs.region.clone().unwrap_or_default();
            let merged = merge_route(
                &base,
                &AppRoute {
                    service_id: service.clone(),
                    region: region.clone(),
                    path: path.clone(),
                },
            )?;
            let url = Some(format!(
                "{}{}",
                obs.site.default_url.trim_end_matches('/'),
                if path == "/" {
                    "/".to_owned()
                } else {
                    format!("{path}/")
                }
            ));
            if !merged.edit.is_change() && obs.site.exists {
                return Ok(Decision::Nothing(format!(
                    "{service} is already routed at {path} ({}) on site {site}",
                    route_glob(path)
                )));
            }
            Ok(Decision::Change {
                spec: spec(RouteChange::Set {
                    app: app.clone(),
                    region,
                    path: path.clone(),
                    glob: route_glob(path),
                    edit: edit_text(&merged.edit),
                }),
                config: merged.config,
                notes: merged.notes,
                url,
            })
        }
        RouteAction::Remove { app } => {
            let service = target_service(app, request.preview);
            let merged = remove_route(&base, &service);
            let RouteEdit::Removed { previous } = &merged.edit else {
                return Ok(Decision::Nothing(format!(
                    "site {site} has no route of {service}"
                )));
            };
            Ok(Decision::Change {
                spec: spec(RouteChange::Remove {
                    app: app.clone(),
                    removed: previous.iter().map(describe_rewrite).collect(),
                }),
                config: merged.config,
                notes: Vec::new(),
                url: None,
            })
        }
        RouteAction::Rebuild => unreachable!("handled above"),
    }
}

/// The refusals that come before reading Hosting: wrong project for the app, kill switch.
async fn preflight(
    ports: RoutePorts<'_>,
    request: &RouteRequest,
) -> Result<(Project, KsState), RouteError> {
    let project = read_project(ports.projects, &request.project).await?;
    if let RouteAction::Set { app, isolated, .. } = &request.action {
        // Hosting rewrites reach only services of the site's own project, and `zcd route`
        // only edits sites of `request.project`: an isolated app is routed on its own
        // project's sites, a shared app on the shared host's.
        let label = |key: &str| project.labels.get(key).map(String::as_str);
        let host = label(LABEL_HOST);
        let mismatch = (*isolated || host == Some(HOST_ISOLATED))
            .then(|| isolation_mismatch(*isolated, app, host, label(LABEL_APP)))
            .flatten();
        if let Some(detail) = mismatch {
            return Err(RouteError::WrongProject {
                app: app.clone(),
                project: request.project.clone(),
                detail,
            });
        }
    }
    let mirror = MirrorSource::of(&project.labels, ports.run, ports.projects);
    let (verdict, state) =
        guarded_state(ports.objects, mirror, &request.project, project.number).await;
    match (verdict, state) {
        (Verdict::Clear, Some(state)) => Ok((project, state)),
        (verdict, _) => Err(RouteError::Guard(verdict)),
    }
}

/// A change publishes a config-only version: never on a site whose live version serves site
/// files. Lists the live version's files only when its `fileCount` is above 0.
async fn refuse_live_files(ports: RoutePorts<'_>, obs: &Observed) -> Result<(), RouteError> {
    let Some(live) = obs.live.as_ref().filter(|live| live.file_count > 0) else {
        return Ok(());
    };
    let files = ports
        .hosting
        .site_file_count(live)
        .await
        .map_err(read(format!("the files of version {}", live.name.0)))?;
    if files == 0 {
        return Ok(());
    }
    Err(RouteError::LiveVersionHasFiles {
        site: obs.site.id.0.clone(),
        version: live.name.0.clone(),
        files,
    })
}

// ---------------------------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------------------------

/// `zcd route`: reads, decides and stores the plan. Writes nothing to Google Cloud.
pub async fn plan_route(
    ports: RoutePorts<'_>,
    request: &RouteRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<RoutePlan, RouteError> {
    let (project, state) = preflight(ports, request).await?;
    let obs = observe(ports, request, project, &state).await?;
    match decide(request, &obs)? {
        Decision::Nothing(reason) => Ok(RoutePlan::Nothing {
            project: request.project.clone(),
            site: obs.site,
            reason,
        }),
        Decision::Change {
            spec,
            config,
            notes,
            url,
        } => {
            refuse_live_files(ports, &obs).await?;
            let mut notes = notes;
            notes.extend(crate::audit::ceiling_alert_note(&state, now));
            let snapshot = obs.snapshot().map_err(PlanError::State)?;
            let stored = store_plan(
                &request.project,
                PlanBody::Route(Box::new(spec.clone())),
                snapshot,
                store,
                now,
            )?;
            Ok(RoutePlan::Planned {
                spec,
                site: obs.site,
                rewrites: config.rewrites.iter().map(describe_rewrite).collect(),
                url,
                notes,
                stored,
            })
        }
    }
}

/// Plan-digest observer for `zcd apply`.
pub struct RouteState<'a> {
    ports: RoutePorts<'a>,
}

impl<'a> RouteState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: RoutePorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for RouteState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Route(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "route",
                found: body.kind(),
            });
        };
        let to_state = |err: RouteError| match err {
            RouteError::Read { source, .. } | RouteError::Port(source) => StateError::Port(source),
            other => StateError::Encode(other.to_string()),
        };
        let request = spec.request();
        let (project, state) = preflight(self.ports, &request).await.map_err(to_state)?;
        observe(self.ports, &request, project, &state)
            .await
            .map_err(to_state)?
            .snapshot()
    }
}

// ---------------------------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------------------------

/// `zcd apply <plan-id>` for a route plan (see the module docs for the steps).
pub async fn apply_route(
    ports: RoutePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<RouteApplied, RouteError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Route(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "route",
            found: plan.body.kind(),
        }
        .into());
    };
    let request = spec.request();
    // The kill switch first: a trip since the plan is exit 20, not "drift".
    let (project, state) = preflight(ports, &request).await?;
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &RouteState::new(ports),
        now,
    )
    .await?;
    let obs = observe(ports, &request, project, &state).await?;
    let (config, url) = match decide(&request, &obs)? {
        Decision::Change {
            spec: fresh,
            config,
            url,
            ..
        } if fresh == **spec => (config, url),
        _ => return Err(RouteError::PlanMismatch { id: id.clone() }),
    };
    refuse_live_files(ports, &obs).await?;
    let result = execute(ports, spec, &obs, config, url)
        .await
        .map(|mut applied| {
            applied
                .warnings
                .extend(crate::audit::ceiling_alert_note(&state, now));
            applied
        });
    store.remove(id).map_err(ApplyError::Store)?;
    result
}

fn release_text(release: Option<&Release>) -> String {
    match release {
        None => "<none>".to_owned(),
        Some(r) => format!(
            "{} ({}{})",
            r.name,
            kind_text(r.kind),
            r.version
                .as_ref()
                .map(|v| format!(" {}", v.0))
                .unwrap_or_default()
        ),
    }
}

async fn execute(
    ports: RoutePorts<'_>,
    spec: &RouteSpec,
    obs: &Observed,
    config: HostingConfig,
    url: Option<String>,
) -> Result<RouteApplied, RouteError> {
    let site = SiteId(spec.site.clone());
    let hosting = ports.hosting;
    let mut done = Vec::new();
    let mut warnings = Vec::new();
    if spec.create_site {
        hosting
            .create_site(&spec.project, &site)
            .await
            .map_err(|err| match err {
                // The plan saw no such site in this project, and a drift would have been
                // refused: another Firebase project holds the ID.
                PortError::AlreadyExists { .. } => RouteError::SiteTaken {
                    site: site.0.clone(),
                },
                other => RouteError::Port(other),
            })?;
        done.push(format!("created site {}", site.0));
    }
    let version = hosting.create_version(&site, &config).await?;
    done.push(format!(
        "created version {} (config only, {} rewrites)",
        version.0,
        config.rewrites.len()
    ));

    // Re-read right before the release.
    let live = hosting.current_release(&site).await?;
    let (verdict, _) = guarded_state(
        ports.objects,
        MirrorSource::of(&obs.project.labels, ports.run, ports.projects),
        &obs.project.id,
        obs.project.number,
    )
    .await;
    if verdict != Verdict::Clear || live != obs.release {
        let cleanup = match hosting.delete_version(&version).await {
            Ok(()) => format!(" and the unreleased version {} was deleted", version.0),
            Err(err) => format!(
                "; the unreleased version {} is left over ({err}), Hosting deletes such \
                 versions on its own",
                version.0
            ),
        };
        if verdict != Verdict::Clear {
            return Err(RouteError::Guard(verdict));
        }
        return Err(RouteError::ChangedMeanwhile {
            site: site.0,
            expected: release_text(obs.release.as_ref()),
            found: release_text(live.as_ref()),
            cleanup,
        });
    }
    let release = hosting.release(&site, &version).await?;
    done.push(format!(
        "released {} on site {} ({})",
        version.0, site.0, release.name
    ));

    // Verify after the release.
    match guarded_state(
        ports.objects,
        MirrorSource::of(&obs.project.labels, ports.run, ports.projects),
        &obs.project.id,
        obs.project.number,
    )
    .await
    .0
    {
        Verdict::Clear => {}
        Verdict::Tripped(_) => {
            let outcome = match hosting.disable_site(&site).await {
                Ok(release) => format!(" ({})", release.name),
                Err(err) => format!(
                    " - FAILED ({err}); the kill switch disables it again on its next message"
                ),
            };
            return Err(RouteError::TrippedDuringRelease {
                site: site.0,
                version: version.0,
                outcome,
            });
        }
        invalid @ Verdict::Invalid(_) => warnings.push(format!(
            "could not confirm the kill switch after the release: {invalid}"
        )),
    }
    let live = hosting.current_release(&site).await?;
    if live.as_ref().and_then(|r| r.version.as_ref()) != Some(&version) {
        return Err(RouteError::VerifyFailed {
            site: site.0,
            message: format!(
                "the live release is {}, not {} (another release came after it)",
                release_text(live.as_ref()),
                version.0
            ),
        });
    }
    match hosting.get_version(&version).await? {
        Some(stored) if stored.config == config => {}
        Some(_) => {
            return Err(RouteError::VerifyFailed {
                site: site.0,
                message: format!("version {} does not serve the planned config", version.0),
            });
        }
        None => {
            return Err(RouteError::VerifyFailed {
                site: site.0,
                message: format!("version {} is gone", version.0),
            });
        }
    }
    done.push(format!(
        "verified: {} is live and serves the planned config",
        version.0
    ));
    Ok(RouteApplied {
        project: spec.project.clone(),
        site,
        version,
        done,
        warnings,
        url,
    })
}
