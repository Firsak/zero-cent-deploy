//! `zcd route` on in-memory fakes.
//!
//! The shared host `zcd-home-4f2a1c` has its default site `zcd-home-4f2a1c` serving another
//! blog (`/my-blog`); the app under test is `blog` in `europe-west1`. The kill-switch
//! states are the golden files of `killswitch/tests/fixtures/state/`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::ks_guard::{EXIT_STATE_INVALID, EXIT_TRIPPED, Verdict};
use zcd_core::ks_state::state_object;
use zcd_core::plan::{ApplyError, PlanId};
use zcd_core::ports::{
    CustomDomain, HeaderRule, HostingApi, HostingConfig, HostingVersion, HostingVersionInfo,
    Ingress, Labels, PortError, Project, ProjectId, ProjectNumber, ProjectState, Release,
    ReleaseKind, Rewrite, RewriteTarget, Service, ServiceName, Site, SiteId, UrlPattern,
    VersionName,
};
use zcd_core::reconcile::route::{
    RouteAction, RouteChange, RouteError, RoutePlan, RoutePorts, RouteRequest, apply_route,
    plan_route,
};
use zcd_testkit::{
    FakeHosting, FakeProjects, FakeRun, FakeStateStore, HostingCall, MemoryPlanStore, StateCall,
    block_on,
};

const PROJECT: &str = "zcd-home-4f2a1c";
const NUMBER: u64 = 123_456_789_012;
const T0: u64 = 1_795_199_400;

const FRESH: &[u8] = include_bytes!("../../../killswitch/tests/fixtures/state/fresh.json");
const TRIPPED50: &[u8] = include_bytes!("../../../killswitch/tests/fixtures/state/tripped50.json");
const REBUILT: &[u8] = include_bytes!("../../../killswitch/tests/fixtures/state/rebuilt.json");
const MIDWAY: &[u8] =
    include_bytes!("../../../killswitch/tests/fixtures/state/restore_pending_midway.json");

type Hook = Box<dyn FnOnce(&FakeHosting) + Send>;

/// [`FakeHosting`] with one-shot hooks that run right after a call succeeded: something else
/// happening on the site between two steps of `zcd apply`.
#[derive(Default)]
struct Hosting {
    inner: FakeHosting,
    after_create_version: Mutex<Option<Hook>>,
    after_release: Mutex<Option<Hook>>,
}

impl Hosting {
    fn run_hook(&self, hook: &Mutex<Option<Hook>>) {
        let hook = hook.lock().expect("hook").take();
        if let Some(hook) = hook {
            hook(&self.inner);
        }
    }
}

#[async_trait]
impl HostingApi for Hosting {
    async fn list_sites(&self, project: &ProjectId) -> Result<Vec<Site>, PortError> {
        self.inner.list_sites(project).await
    }
    async fn create_site(&self, project: &ProjectId, site: &SiteId) -> Result<Site, PortError> {
        self.inner.create_site(project, site).await
    }
    async fn current_release(&self, site: &SiteId) -> Result<Option<Release>, PortError> {
        self.inner.current_release(site).await
    }
    async fn get_version(&self, v: &VersionName) -> Result<Option<HostingVersion>, PortError> {
        self.inner.get_version(v).await
    }
    async fn site_file_count(&self, v: &HostingVersion) -> Result<u64, PortError> {
        self.inner.site_file_count(v).await
    }
    async fn create_version(
        &self,
        site: &SiteId,
        config: &HostingConfig,
    ) -> Result<VersionName, PortError> {
        let created = self.inner.create_version(site, config).await?;
        self.run_hook(&self.after_create_version);
        Ok(created)
    }
    async fn release(&self, site: &SiteId, version: &VersionName) -> Result<Release, PortError> {
        let released = self.inner.release(site, version).await?;
        self.run_hook(&self.after_release);
        Ok(released)
    }
    async fn disable_site(&self, site: &SiteId) -> Result<Release, PortError> {
        self.inner.disable_site(site).await
    }
    async fn create_custom_domain(&self, s: &SiteId, d: &str) -> Result<CustomDomain, PortError> {
        self.inner.create_custom_domain(s, d).await
    }
    async fn get_custom_domain(
        &self,
        s: &SiteId,
        d: &str,
    ) -> Result<Option<CustomDomain>, PortError> {
        self.inner.get_custom_domain(s, d).await
    }
    async fn list_versions(&self, s: &SiteId) -> Result<Vec<HostingVersionInfo>, PortError> {
        self.inner.list_versions(s).await
    }
    async fn list_releases(&self, s: &SiteId) -> Result<Vec<Release>, PortError> {
        self.inner.list_releases(s).await
    }
    async fn delete_version(&self, v: &VersionName) -> Result<(), PortError> {
        self.inner.delete_version(v).await
    }
}

fn project() -> ProjectId {
    ProjectId::parse(PROJECT).expect("project")
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn site() -> SiteId {
    SiteId(PROJECT.into())
}

fn run_rule(glob: &str, service: &str, region: &str) -> Rewrite {
    Rewrite {
        pattern: UrlPattern::Glob(glob.into()),
        target: RewriteTarget::Run {
            service_id: service.into(),
            region: region.into(),
        },
    }
}

/// What the site serves before the test: another blog and its cache header.
fn live_config() -> HostingConfig {
    HostingConfig {
        rewrites: vec![run_rule("/my-blog{,/**}", "my-blog", "europe-west1")],
        headers: vec![HeaderRule {
            pattern: UrlPattern::Glob("/my-blog/_astro/**".into()),
            headers: BTreeMap::from([(
                "Cache-Control".into(),
                "public, max-age=31536000, immutable".into(),
            )]),
        }],
        ..HostingConfig::default()
    }
}

struct World {
    projects: FakeProjects,
    objects: Arc<FakeStateStore>,
    run: FakeRun,
    hosting: Hosting,
    store: MemoryPlanStore,
}

impl World {
    fn new(state: &[u8], labels: Labels) -> Self {
        let objects = FakeStateStore::new();
        objects.put(&state_object(ProjectNumber(NUMBER)), state);
        let service = |name: &str, region: &str| Service {
            name: ServiceName {
                project: project(),
                region: region.into(),
                service: name.into(),
            },
            ingress: Ingress::All,
            labels: Labels::new(),
            uri: None,
            latest_ready_revision: None,
            scaling: Default::default(),
            traffic: Vec::new(),
            image: None,
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        };
        let hosting = Hosting {
            inner: FakeHosting::new()
                .with_site(Site {
                    id: site(),
                    project: project(),
                    default_url: format!("https://{PROJECT}.web.app"),
                })
                .with_live_config(&site(), live_config()),
            ..Hosting::default()
        };
        Self {
            projects: FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd shared host".into(),
                labels,
                state: ProjectState::Active,
                parent: None,
                etag: None,
            }),
            objects: Arc::new(objects),
            run: FakeRun::new()
                .with_service(service("blog", "europe-west1"))
                .with_service(service("my-blog", "europe-west1")),
            hosting,
            store: MemoryPlanStore::new(),
        }
    }

    fn shared(state: &[u8]) -> Self {
        Self::new(state, [("zcd-host".to_owned(), "shared".to_owned())].into())
    }

    fn ports(&self) -> RoutePorts<'_> {
        RoutePorts {
            projects: &self.projects,
            objects: &*self.objects,
            run: &self.run,
            hosting: &self.hosting,
        }
    }

    fn live(&self) -> (Release, HostingConfig) {
        let release = self
            .hosting
            .inner
            .releases(&site())
            .last()
            .cloned()
            .expect("released");
        let version = release.version.clone().expect("a version");
        let config = self
            .hosting
            .inner
            .version(&version)
            .expect("version")
            .config;
        (release, config)
    }

    fn plan(&self, request: &RouteRequest) -> Result<RoutePlan, RouteError> {
        block_on(plan_route(self.ports(), request, &self.store, at(T0)))
    }

    fn planned_id(&self, request: &RouteRequest) -> PlanId {
        match self.plan(request).expect("plan") {
            RoutePlan::Planned { stored, .. } => stored.id,
            other => panic!("expected a plan, got {other:?}"),
        }
    }

    fn apply(&self, id: &PlanId) -> Result<zcd_core::reconcile::route::RouteApplied, RouteError> {
        block_on(apply_route(
            self.ports(),
            &self.store,
            id,
            None,
            at(T0 + 30),
        ))
    }

    fn hosting_mutations(&self) -> Vec<HostingCall> {
        self.hosting
            .inner
            .calls()
            .into_iter()
            .filter(|call| {
                matches!(
                    call,
                    HostingCall::CreateSite { .. }
                        | HostingCall::CreateVersion { .. }
                        | HostingCall::Release { .. }
                        | HostingCall::DisableSite(_)
                        | HostingCall::DeleteVersion(_)
                        | HostingCall::CreateCustomDomain { .. }
                )
            })
            .collect()
    }
}

fn set_blog(region: Option<&str>) -> RouteRequest {
    RouteRequest {
        project: project(),
        site: None,
        domain: Some("example.com".into()),
        preview: false,
        action: RouteAction::Set {
            app: "blog".into(),
            region: region.map(str::to_owned),
            path: "/blog".into(),
            isolated: false,
        },
    }
}

fn merged_config() -> HostingConfig {
    let mut config = live_config();
    config
        .rewrites
        .push(run_rule("/blog{,/**}", "blog", "europe-west1"));
    config
}

#[test]
fn route_plans_without_writing_then_releases_a_config_only_version() {
    let world = World::shared(FRESH);
    let plan = world.plan(&set_blog(None)).expect("plan");
    let RoutePlan::Planned {
        spec,
        site: chosen,
        rewrites,
        url,
        stored,
        ..
    } = plan
    else {
        panic!("expected a plan");
    };
    // The region comes from the service, explicitly.
    assert_eq!(
        spec.change,
        RouteChange::Set {
            app: "blog".into(),
            region: "europe-west1".into(),
            path: "/blog".into(),
            glob: "/blog{,/**}".into(),
            edit: "add as rewrite #2".into(),
        }
    );
    assert!(chosen.exists);
    assert!(chosen.how.contains("default site"), "{}", chosen.how);
    assert_eq!(rewrites.len(), 2);
    assert_eq!(
        url.as_deref(),
        Some("https://zcd-home-4f2a1c.web.app/blog/")
    );
    assert!(
        world.hosting_mutations().is_empty(),
        "planning writes nothing"
    );
    let (before, _) = world.live();

    let applied = world.apply(&stored.id).expect("applied");
    let (release, config) = world.live();
    assert_ne!(release, before);
    assert_eq!(release.version.as_ref(), Some(&applied.version));
    assert_eq!(config, merged_config(), "foreign rule and header untouched");
    // Config-only version, released once; re-read before the release, verified after.
    let calls = world.hosting.inner.calls();
    let create = calls
        .iter()
        .position(|c| matches!(c, HostingCall::CreateVersion { .. }))
        .expect("create");
    let release_at = calls
        .iter()
        .position(|c| matches!(c, HostingCall::Release { .. }))
        .expect("release");
    assert!(
        calls[create..release_at]
            .iter()
            .any(|c| matches!(c, HostingCall::CurrentRelease(_))),
        "re-read between create and release: {calls:?}"
    );
    assert!(
        calls[release_at..]
            .iter()
            .any(|c| matches!(c, HostingCall::GetVersion(v) if *v == applied.version)),
        "verified after the release: {calls:?}"
    );
    assert!(world.store.is_empty(), "the plan is consumed");

    // The same route again: nothing to do, no plan.
    let again = world.plan(&set_blog(Some("europe-west1"))).expect("plan");
    assert!(matches!(again, RoutePlan::Nothing { .. }), "{again:?}");
    assert!(world.store.is_empty());
}

#[test]
fn remove_deletes_only_the_apps_rule() {
    let world = World::shared(FRESH);
    let id = world.planned_id(&set_blog(None));
    world.apply(&id).expect("applied");
    let remove = RouteRequest {
        action: RouteAction::Remove { app: "blog".into() },
        ..set_blog(None)
    };
    let id = world.planned_id(&remove);
    world.apply(&id).expect("removed");
    assert_eq!(world.live().1, live_config());
}

#[test]
fn a_tripped_or_untrustworthy_kill_switch_refuses_with_20_or_21() {
    for (state, code) in [(TRIPPED50, EXIT_TRIPPED), (REBUILT, EXIT_STATE_INVALID)] {
        let world = World::shared(state);
        let err = world.plan(&set_blog(None)).expect_err("refused");
        assert!(matches!(err, RouteError::Guard(_)), "{err:?}");
        assert_eq!(err.exit_code(), code, "{err}");
        assert!(world.hosting.inner.calls().is_empty(), "no Hosting call");
        assert!(world.store.is_empty());
    }
    // A missing state object fails closed too.
    let world = World::shared(FRESH);
    world.objects.fail_next(
        |call| matches!(call, StateCall::Read(_)),
        PortError::Unavailable {
            message: "boom".into(),
        },
    );
    let err = world.plan(&set_blog(None)).expect_err("refused");
    assert_eq!(err.exit_code(), EXIT_STATE_INVALID, "{err}");
    // The state says 0, the mirror says tripped (closed while the state refused writes).
    for (labels, code) in [
        (vec![("zcd-ks-level", "50")], EXIT_TRIPPED),
        (
            vec![
                ("zcd-ks-level", "50"),
                ("zcd-ks-degraded", "20261120t100000z"),
            ],
            EXIT_STATE_INVALID,
        ),
    ] {
        let world = World::shared(FRESH);
        world.run.insert_service(Service {
            name: zcd_core::ks_guard::killswitch_service(&project()),
            ingress: Ingress::Internal,
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            uri: None,
            latest_ready_revision: None,
            scaling: Default::default(),
            traffic: Vec::new(),
            image: None,
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        });
        let err = world.plan(&set_blog(None)).expect_err("mirror ahead");
        assert_eq!(err.exit_code(), code, "{err}");
        assert!(world.hosting.inner.calls().is_empty(), "no Hosting call");
    }
}

#[test]
fn a_disabled_site_is_refused() {
    let world = World::shared(FRESH);
    world.hosting.inner.simulate_site_disable(&site());
    let err = world.plan(&set_blog(None)).expect_err("refused");
    assert!(matches!(err, RouteError::SiteDisabled { .. }), "{err:?}");
    assert!(err.to_string().contains("SITE_DISABLE"), "{err}");
    assert!(world.hosting_mutations().is_empty());
}

#[test]
fn a_site_whose_live_version_serves_files_is_never_republished_config_only() {
    // The live version was deployed with files (e.g. `firebase deploy`): a config-only copy
    // would drop them, so route refuses.
    let world = World::shared(FRESH);
    let (release, config) = world.live();
    world.hosting.inner.insert_version(HostingVersion {
        name: release.version.expect("a version"),
        status: zcd_core::ports::VersionStatus::Finalized,
        config,
        file_count: 3,
    });
    world.hosting.inner.clear_calls();
    let err = world.plan(&set_blog(None)).expect_err("refused");
    assert!(
        matches!(err, RouteError::LiveVersionHasFiles { files: 3, .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("3 file(s)"), "{err}");
    assert!(world.hosting_mutations().is_empty());
    assert!(world.store.is_empty(), "no plan stored");
    // The CDN purge of `zcd domain` refuses the same site.
    let err = block_on(zcd_core::reconcile::route::republish(
        &world.hosting,
        &site(),
        None,
    ))
    .expect_err("refused");
    assert!(
        matches!(err, PortError::FailedPrecondition { .. }),
        "{err:?}"
    );
    assert!(world.hosting_mutations().is_empty());
}

#[test]
fn a_hosting_port_that_cannot_set_a_message_still_releases_the_new_version() {
    // This wrapper does not implement `release_with_message`: the default releases through the
    // wrapper's own `release`, without the message. The CDN is still cleared; a later `zcd
    // domain` run finds no release with the message and only refreshes once more.
    let world = World::shared(FRESH);
    let (before, config) = world.live();
    let released = Arc::new(Mutex::new(false));
    let flag = released.clone();
    *world.hosting.after_release.lock().expect("hook") = Some(Box::new(move |_| {
        *flag.lock().expect("flag") = true;
    }));
    let version = block_on(zcd_core::reconcile::route::republish(
        &world.hosting,
        &site(),
        Some("zcd domain example.com: CDN refresh"),
    ))
    .expect("released")
    .expect("a live version");
    assert!(
        *released.lock().expect("flag"),
        "through the port's release"
    );
    let (after, after_config) = world.live();
    assert_ne!(after.name, before.name);
    assert_eq!(after.version.as_ref(), Some(&version));
    assert_eq!(after.message, None);
    assert_eq!(after_config, config);
}

#[test]
fn firebase_reserved_files_do_not_count_as_site_files() {
    // Every live version holds `/__/firebase/init.js` and `init.json` (fileCount 2): route
    // lists them and goes ahead, at plan and again at apply.
    let world = World::shared(FRESH);
    let (release, config) = world.live();
    let live = release.version.expect("a version");
    world.hosting.inner.insert_version_with_files(
        HostingVersion {
            name: live.clone(),
            status: zcd_core::ports::VersionStatus::Finalized,
            config,
            file_count: 0,
        },
        &["/__/firebase/init.js", "/__/firebase/init.json"],
    );
    assert_eq!(
        world.hosting.inner.version(&live).map(|v| v.file_count),
        Some(2)
    );
    world.hosting.inner.clear_calls();
    let id = world.planned_id(&set_blog(None));
    let listings = |world: &World| {
        world
            .hosting
            .inner
            .calls()
            .into_iter()
            .filter(|call| matches!(call, HostingCall::SiteFileCount(v) if *v == live))
            .count()
    };
    assert_eq!(listings(&world), 1);
    world.apply(&id).expect("applied");
    assert_eq!(listings(&world), 2);
}

#[test]
fn an_isolated_app_is_routed_only_in_its_own_project() {
    let isolated_request = || {
        let mut request = set_blog(None);
        if let RouteAction::Set { isolated, .. } = &mut request.action {
            *isolated = true;
        }
        request
    };
    let wrong = |err: RouteError, needle: &str| {
        assert!(matches!(err, RouteError::WrongProject { .. }), "{err:?}");
        assert!(err.to_string().contains(needle), "{needle}: {err}");
    };
    // zcd.toml says isolated = true, the project is the shared host.
    let world = World::shared(FRESH);
    wrong(
        world.plan(&isolated_request()).expect_err("refused"),
        "the project is the shared host",
    );
    assert!(world.hosting.inner.calls().is_empty());
    // Another app's own project.
    let world = World::new(
        FRESH,
        [
            ("zcd-host".to_owned(), "isolated".to_owned()),
            ("zcd-app".to_owned(), "notes".to_owned()),
        ]
        .into(),
    );
    wrong(
        world.plan(&isolated_request()).expect_err("refused"),
        "app notes",
    );
    // Its own project, but zcd.toml says isolated = false.
    let own: Labels = [
        ("zcd-host".to_owned(), "isolated".to_owned()),
        ("zcd-app".to_owned(), "blog".to_owned()),
    ]
    .into();
    let world = World::new(FRESH, own.clone());
    wrong(
        world.plan(&set_blog(None)).expect_err("refused"),
        "set isolated = true",
    );
    assert!(world.hosting.inner.calls().is_empty());
    // Its own project and isolated = true: routed on that project's site.
    let world = World::new(FRESH, own);
    let id = world.planned_id(&isolated_request());
    world.apply(&id).expect("routed");
    assert_eq!(world.live().1, merged_config());
}

#[test]
fn a_release_by_someone_else_before_ours_aborts() {
    let world = World::shared(FRESH);
    let id = world.planned_id(&set_blog(None));
    // Right after our version is created, another release lands on the site.
    *world.hosting.after_create_version.lock().expect("hook") = Some(Box::new(|inner| {
        let other = block_on(inner.create_version(&site(), &live_config())).expect("version");
        block_on(inner.release(&site(), &other)).expect("release");
    }));
    let err = world.apply(&id).expect_err("aborted");
    assert!(
        matches!(err, RouteError::ChangedMeanwhile { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("was deleted"), "{err}");
    assert_eq!(
        world.live().1,
        live_config(),
        "our version was never released"
    );
    let releases = world
        .hosting
        .inner
        .calls()
        .into_iter()
        .filter(|c| matches!(c, HostingCall::Release { .. }))
        .count();
    assert_eq!(releases, 1, "only the other release");
}

#[test]
fn a_trip_during_the_release_disables_the_site_again() {
    let world = World::shared(FRESH);
    let id = world.planned_id(&set_blog(None));
    // The kill switch trips between our pre-release check and our release, so the release
    // re-opened a site it had just disabled.
    let objects = Arc::clone(&world.objects);
    *world.hosting.after_release.lock().expect("hook") = Some(Box::new(move |_| {
        objects.put(&state_object(ProjectNumber(NUMBER)), TRIPPED50);
    }));
    let err = world.apply(&id).expect_err("tripped");
    assert!(
        matches!(err, RouteError::TrippedDuringRelease { .. }),
        "{err:?}"
    );
    assert_eq!(err.exit_code(), EXIT_TRIPPED);
    let releases = world.hosting.inner.releases(&site());
    assert_eq!(
        releases.last().map(|r| r.kind),
        Some(ReleaseKind::SiteDisable),
        "disabled again"
    );
}

#[test]
fn drift_between_plan_and_apply_is_refused() {
    let world = World::shared(FRESH);
    let id = world.planned_id(&set_blog(None));
    let other = block_on(
        world
            .hosting
            .inner
            .create_version(&site(), &HostingConfig::default()),
    )
    .expect("version");
    block_on(world.hosting.inner.release(&site(), &other)).expect("release");
    world.hosting.inner.clear_calls();
    let err = world.apply(&id).expect_err("stale");
    assert!(
        matches!(err, RouteError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.hosting_mutations().is_empty());
}

#[test]
fn a_missing_service_is_refused() {
    let world = World::shared(FRESH);
    let mut request = set_blog(None);
    if let RouteAction::Set { app, .. } = &mut request.action {
        *app = "ghost".into();
    }
    let err = world.plan(&request).expect_err("refused");
    assert!(matches!(err, RouteError::ServiceMissing { .. }), "{err:?}");
}

// ---------------------------------------------------------------------------------------------
// --rebuild
// ---------------------------------------------------------------------------------------------

/// The config the golden states record for site `zcd-home`, as zcd models it.
fn pre_trip_config() -> HostingConfig {
    HostingConfig {
        rewrites: vec![
            run_rule("/my-blog/**", "my-blog", "europe-west1"),
            run_rule("/prompt-injection/**", "prompt-injection", "europe-west1"),
        ],
        headers: vec![HeaderRule {
            pattern: UrlPattern::Glob("/my-blog/_astro/**".into()),
            headers: BTreeMap::from([(
                "Cache-Control".into(),
                "public, max-age=31536000, immutable".into(),
            )]),
        }],
        ..HostingConfig::default()
    }
}

/// Site `zcd-home` was serving version v1 with the pre-trip config; the kill switch disabled
/// it and v1 is gone since.
fn rebuild_world(state: &[u8]) -> World {
    let world = World::shared(state);
    let zcd_home = SiteId("zcd-home".into());
    let hosting = FakeHosting::new()
        .with_site(Site {
            id: zcd_home.clone(),
            project: project(),
            default_url: "https://zcd-home.web.app".into(),
        })
        .with_live_config(&zcd_home, pre_trip_config());
    hosting.simulate_site_disable(&zcd_home);
    let v1 = hosting.releases(&zcd_home)[0].version.clone().expect("v1");
    hosting.remove_version(&v1);
    World {
        hosting: Hosting {
            inner: hosting,
            ..Hosting::default()
        },
        ..world
    }
}

fn rebuild() -> RouteRequest {
    RouteRequest {
        project: project(),
        site: None,
        domain: None,
        preview: false,
        action: RouteAction::Rebuild,
    }
}

#[test]
fn rebuild_restores_exactly_the_pre_trip_config() {
    // restore_pending_midway: trip level 0, the revive has not reached the site yet.
    let world = rebuild_world(MIDWAY);
    let plan = world.plan(&rebuild()).expect("plan");
    let RoutePlan::Planned { spec, stored, .. } = plan else {
        panic!("expected a plan, got {plan:?}");
    };
    assert_eq!(spec.site, "zcd-home");
    assert!(
        matches!(&spec.change, RouteChange::Rebuild { source, .. } if source == "restore_pending")
    );
    world.apply(&stored.id).expect("applied");
    let zcd_home = SiteId("zcd-home".into());
    let release = world
        .hosting
        .inner
        .releases(&zcd_home)
        .last()
        .cloned()
        .expect("release");
    assert_eq!(release.kind, ReleaseKind::Deploy);
    let version = release.version.expect("version");
    assert_eq!(
        world.hosting.inner.version(&version).expect("v").config,
        pre_trip_config()
    );
}

#[test]
fn rebuild_is_refused_while_tripped_and_on_a_serving_site() {
    let world = rebuild_world(TRIPPED50);
    let err = world.plan(&rebuild()).expect_err("tripped");
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert!(matches!(err, RouteError::Guard(Verdict::Tripped(_))));

    let world = World::shared(MIDWAY);
    // The recorded site serves a live version: rebuilding would drop newer routes.
    let zcd_home = SiteId("zcd-home".into());
    let hosting = FakeHosting::new()
        .with_site(Site {
            id: zcd_home.clone(),
            project: project(),
            default_url: "https://zcd-home.web.app".into(),
        })
        .with_live_config(&zcd_home, pre_trip_config());
    let world = World {
        hosting: Hosting {
            inner: hosting,
            ..Hosting::default()
        },
        ..world
    };
    let err = world.plan(&rebuild()).expect_err("serving");
    assert!(matches!(err, RouteError::Serving { .. }), "{err:?}");

    // Nothing recorded: a fresh state has no intent and no restore_pending.
    let world = rebuild_world(FRESH);
    let err = world.plan(&rebuild()).expect_err("nothing recorded");
    assert!(
        matches!(err, RouteError::NoRecordedConfig { .. }),
        "{err:?}"
    );
}

#[test]
fn a_web_app_domain_names_its_site_without_a_custom_domain_lookup() {
    // examples/static and e2e/run.sh set [route].domain = "<site>.web.app".
    let world = World::shared(FRESH);
    let request = RouteRequest {
        domain: Some(format!("{PROJECT}.web.app")),
        ..set_blog(None)
    };
    let plan = world.plan(&request).expect("plan");
    let RoutePlan::Planned { site, spec, .. } = plan else {
        panic!("expected a plan, got {plan:?}");
    };
    assert_eq!(spec.site, PROJECT);
    assert!(site.how.contains("default domain"), "{}", site.how);
    assert!(
        !world
            .hosting
            .inner
            .calls()
            .iter()
            .any(|call| matches!(call, zcd_testkit::HostingCall::GetCustomDomain { .. })),
        "no custom domain lookup"
    );
    assert_eq!(
        zcd_core::reconcile::route::default_domain_site("Blog-X.firebaseapp.com."),
        Some(SiteId("blog-x".into()))
    );
    for other in ["example.com", "a.b.web.app", ".web.app", "web.app"] {
        assert_eq!(
            zcd_core::reconcile::route::default_domain_site(other),
            None,
            "{other}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// --preview
// ---------------------------------------------------------------------------------------------

/// `<project>-preview`, the default preview site.
fn preview_site() -> SiteId {
    SiteId(format!("{PROJECT}-preview"))
}

fn preview_service() -> Service {
    Service {
        name: ServiceName {
            project: project(),
            region: "europe-west1".into(),
            service: "blog-preview".into(),
        },
        ingress: Ingress::All,
        labels: Labels::new(),
        uri: None,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

/// `zcd route --preview` of `blog` without `[preview].domain`.
fn set_preview() -> RouteRequest {
    RouteRequest {
        domain: None,
        preview: true,
        ..set_blog(None)
    }
}

fn remove_preview() -> RouteRequest {
    RouteRequest {
        action: RouteAction::Remove { app: "blog".into() },
        ..set_preview()
    }
}

/// The shared host with the deployed preview service `blog-preview`.
fn preview_world(state: &[u8]) -> World {
    let world = World::shared(state);
    world.run.insert_service(preview_service());
    world
}

fn live_on(world: &World, site: &SiteId) -> HostingConfig {
    let release = world
        .hosting
        .inner
        .releases(site)
        .last()
        .cloned()
        .expect("released");
    let version = release.version.expect("a version");
    world
        .hosting
        .inner
        .version(&version)
        .expect("version")
        .config
}

fn site_creations(world: &World) -> usize {
    world
        .hosting
        .inner
        .calls()
        .iter()
        .filter(|call| matches!(call, HostingCall::CreateSite { .. }))
        .count()
}

#[test]
fn preview_route_creates_the_preview_site_once_and_leaves_production_alone() {
    let world = preview_world(FRESH);
    let plan = world.plan(&set_preview()).expect("plan");
    let RoutePlan::Planned {
        spec,
        site: chosen,
        rewrites,
        url,
        stored,
        ..
    } = plan
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.site, preview_site().0);
    assert!(spec.create_site && spec.preview);
    assert!(!chosen.exists);
    assert!(chosen.how.contains("preview site"), "{}", chosen.how);
    // The same path as production: the app's nginx prefix rewrite stays as it is.
    assert_eq!(
        spec.change,
        RouteChange::Set {
            app: "blog".into(),
            region: "europe-west1".into(),
            path: "/blog".into(),
            glob: "/blog{,/**}".into(),
            edit: "add as rewrite #1".into(),
        }
    );
    assert_eq!(
        spec.steps()[..2],
        [
            format!("create preview Hosting site {PROJECT}-preview"),
            "route /blog{,/**} to Cloud Run blog-preview (europe-west1): add as rewrite #1"
                .to_owned(),
        ]
    );
    assert_eq!(
        rewrites,
        ["glob /blog{,/**} → Cloud Run blog-preview (europe-west1)"]
    );
    assert_eq!(
        url.as_deref(),
        Some("https://zcd-home-4f2a1c-preview.web.app/blog/")
    );
    assert!(
        world.hosting_mutations().is_empty(),
        "planning writes nothing"
    );

    let applied = world.apply(&stored.id).expect("applied");
    assert_eq!(applied.site, preview_site());
    assert_eq!(site_creations(&world), 1);
    assert_eq!(
        live_on(&world, &preview_site()),
        HostingConfig {
            rewrites: vec![run_rule("/blog{,/**}", "blog-preview", "europe-west1")],
            ..HostingConfig::default()
        }
    );
    assert_eq!(world.live().1, live_config(), "production untouched");

    // Planned again: 0 changes, no plan, no second site.
    let again = world.plan(&set_preview()).expect("plan");
    let RoutePlan::Nothing { reason, site, .. } = again else {
        panic!("expected nothing, got {again:?}");
    };
    assert_eq!(site.id, preview_site());
    assert!(
        reason.contains("blog-preview is already routed"),
        "{reason}"
    );
    assert!(world.store.is_empty());
    assert_eq!(site_creations(&world), 1);

    // Production goes to the default site, never to the preview site.
    let RoutePlan::Planned { spec, .. } = world.plan(&set_blog(None)).expect("plan") else {
        panic!("expected a plan");
    };
    assert_eq!(spec.site, PROJECT);
    assert!(!spec.preview);
}

#[test]
fn preview_remove_deletes_only_the_preview_rule() {
    let world = preview_world(FRESH);
    // Before the preview site exists there is nothing to remove from.
    let err = world.plan(&remove_preview()).expect_err("no preview site");
    assert!(matches!(err, RouteError::NoPreviewSite { .. }), "{err:?}");
    assert!(err.to_string().contains("`zcd route --preview`"), "{err}");

    world
        .apply(&world.planned_id(&set_preview()))
        .expect("routed");
    world
        .apply(&world.planned_id(&set_blog(None)))
        .expect("routed");
    let RoutePlan::Planned { spec, stored, .. } = world.plan(&remove_preview()).expect("plan")
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.site, preview_site().0);
    assert_eq!(
        spec.steps()[0],
        "remove the route of blog-preview: glob /blog{,/**} → Cloud Run blog-preview \
         (europe-west1)"
    );
    world.apply(&stored.id).expect("removed");
    assert!(live_on(&world, &preview_site()).rewrites.is_empty());
    assert_eq!(
        world.live().1,
        merged_config(),
        "the production rule of blog stays"
    );
    // The site stays; removing again changes nothing.
    assert!(matches!(
        world.plan(&remove_preview()).expect("plan"),
        RoutePlan::Nothing { .. }
    ));
}

#[test]
fn preview_route_has_the_refusals_of_route() {
    // No preview service yet: deploy it first.
    let world = World::shared(FRESH);
    let err = world.plan(&set_preview()).expect_err("no service");
    assert!(
        matches!(&err, RouteError::ServiceMissing { app, preview: true, .. } if app == "blog-preview"),
        "{err:?}"
    );
    assert!(err.to_string().contains("`zcd deploy --preview`"), "{err}");

    // Kill switch tripped or untrusted.
    for (state, code) in [(TRIPPED50, EXIT_TRIPPED), (REBUILT, EXIT_STATE_INVALID)] {
        let world = preview_world(state);
        let err = world.plan(&set_preview()).expect_err("refused");
        assert_eq!(err.exit_code(), code, "{err}");
        assert!(world.hosting.inner.calls().is_empty(), "no Hosting call");
    }

    // An isolated project with no app label is nobody's own project.
    let world = World::new(
        FRESH,
        [("zcd-host".to_owned(), "isolated".to_owned())].into(),
    );
    world.run.insert_service(preview_service());
    let err = world.plan(&set_preview()).expect_err("refused");
    assert!(matches!(err, RouteError::WrongProject { .. }), "{err:?}");

    // A preview site the kill switch disabled.
    let world = preview_world(FRESH);
    world
        .apply(&world.planned_id(&set_preview()))
        .expect("routed");
    world.hosting.inner.simulate_site_disable(&preview_site());
    let err = world.plan(&set_preview()).expect_err("disabled");
    assert!(matches!(err, RouteError::SiteDisabled { .. }), "{err:?}");

    // A foreign rule on the path of the preview site.
    let world = preview_world(FRESH);
    let created = block_on(world.hosting.inner.create_site(&project(), &preview_site()));
    created.expect("site");
    let foreign = HostingConfig {
        rewrites: vec![run_rule("/blog{,/**}", "someone-else", "europe-west1")],
        ..HostingConfig::default()
    };
    let version = block_on(
        world
            .hosting
            .inner
            .create_version(&preview_site(), &foreign),
    )
    .expect("version");
    block_on(world.hosting.inner.release(&preview_site(), &version)).expect("release");
    world.hosting.inner.clear_calls();
    let err = world.plan(&set_preview()).expect_err("conflict");
    assert!(matches!(err, RouteError::Conflict(_)), "{err:?}");
    assert!(world.hosting_mutations().is_empty());
}

#[test]
fn a_preview_never_falls_back_to_the_production_site() {
    let world = preview_world(FRESH);
    // [preview].domain naming the default site is refused...
    let request = RouteRequest {
        domain: Some(format!("{PROJECT}.web.app")),
        ..set_preview()
    };
    let err = world.plan(&request).expect_err("production site");
    assert!(
        matches!(err, RouteError::PreviewOnProductionSite { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("pass --site"), "{err}");
    // ...and so is a custom domain bound to it.
    world.hosting.inner.set_custom_domain(
        &site(),
        CustomDomain {
            domain: "preview.example.com".into(),
            host_state: "HOST_ACTIVE".into(),
            ownership_state: "OWNERSHIP_ACTIVE".into(),
            cert_state: "CERT_ACTIVE".into(),
            required_records: Vec::new(),
            present_records: Vec::new(),
            updated_at: None,
            deleted_at: None,
            purge_at: None,
        },
    );
    let request = RouteRequest {
        domain: Some("preview.example.com".into()),
        ..set_preview()
    };
    let err = world.plan(&request).expect_err("production site");
    assert!(
        matches!(err, RouteError::PreviewOnProductionSite { .. }),
        "{err:?}"
    );
    // An unbound [preview].domain falls back to the preview site and says how to bind it.
    let request = RouteRequest {
        domain: Some("staging.example.com".into()),
        ..set_preview()
    };
    let RoutePlan::Planned { site: chosen, .. } = world.plan(&request).expect("plan") else {
        panic!("expected a plan");
    };
    assert_eq!(chosen.id, preview_site());
    assert!(
        chosen
            .how
            .contains("`zcd domain staging.example.com --preview` binds it"),
        "{}",
        chosen.how
    );
    // `--site` is taken as given, even the default site.
    let request = RouteRequest {
        site: Some(site()),
        ..set_preview()
    };
    let RoutePlan::Planned { spec, .. } = world.plan(&request).expect("plan") else {
        panic!("expected a plan");
    };
    assert_eq!(spec.site, PROJECT);
    // A custom domain bound to another site of the project picks that site.
    let other = SiteId("blog-staging".into());
    block_on(world.hosting.inner.create_site(&project(), &other)).expect("site");
    world.hosting.inner.set_custom_domain(
        &other,
        CustomDomain {
            domain: "staging.example.com".into(),
            host_state: "HOST_ACTIVE".into(),
            ownership_state: "OWNERSHIP_ACTIVE".into(),
            cert_state: "CERT_ACTIVE".into(),
            required_records: Vec::new(),
            present_records: Vec::new(),
            updated_at: None,
            deleted_at: None,
            purge_at: None,
        },
    );
    let request = RouteRequest {
        domain: Some("staging.example.com".into()),
        ..set_preview()
    };
    let RoutePlan::Planned { site: chosen, .. } = world.plan(&request).expect("plan") else {
        panic!("expected a plan");
    };
    assert_eq!(chosen.id, other);
    assert!(chosen.how.contains("is bound to it"), "{}", chosen.how);
}

#[test]
fn the_preview_site_id_follows_firebase_rules() {
    // A site ID has at most 30 characters; the project ID is already a valid label.
    let fits = ProjectId::parse("zcd-home-4f2a1c-abcdef").expect("22 characters");
    assert_eq!(
        zcd_core::reconcile::route::preview_site_id(&fits).expect("30 characters"),
        SiteId("zcd-home-4f2a1c-abcdef-preview".into())
    );
    let long = ProjectId::parse("zcd-home-4f2a1c-abcdefg").expect("23 characters");
    let err = zcd_core::reconcile::route::preview_site_id(&long).expect_err("31 characters");
    assert!(
        matches!(err, RouteError::PreviewSiteIdTooLong { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("pass --site"), "{err}");

    // An ID another Firebase project holds fails the apply with a hint, before any version.
    let world = preview_world(FRESH);
    let id = world.planned_id(&set_preview());
    world.hosting.inner.fail_next(
        |call| matches!(call, HostingCall::CreateSite { .. }),
        PortError::AlreadyExists {
            resource: format!("sites/{PROJECT}-preview"),
        },
    );
    let err = world.apply(&id).expect_err("taken");
    assert!(matches!(err, RouteError::SiteTaken { .. }), "{err:?}");
    assert!(err.to_string().contains("--site"), "{err}");
    assert!(
        !world
            .hosting
            .inner
            .calls()
            .iter()
            .any(|call| matches!(call, HostingCall::CreateVersion { .. })),
        "no version on a site that is not ours"
    );
}

/// `restore_pending_midway` with a second recorded site: the preview site, disabled at the
/// trip like the default one.
fn midway_with_preview_site() -> Vec<u8> {
    let mut state: serde_json::Value = serde_json::from_slice(MIDWAY).expect("json");
    state["restore_pending"]["sites"]["zcd-home-preview"] = serde_json::json!({
        "config_json": {
            "rewrites": [{
                "glob": "/blog{,/**}",
                "run": {"region": "europe-west1", "serviceId": "blog-preview"}
            }]
        },
        "prior_version": "sites/zcd-home-preview/versions/p1"
    });
    let state = zcd_core::ks_state::KsState::parse(state.to_string().as_bytes()).expect("valid");
    state.to_canonical_bytes().expect("encode")
}

#[test]
fn rebuild_with_two_recorded_sites_needs_site_and_rebuilds_that_one() {
    let world = rebuild_world(&midway_with_preview_site());
    let preview = SiteId("zcd-home-preview".into());
    block_on(world.hosting.inner.create_site(&project(), &preview)).expect("site");
    world.hosting.inner.simulate_site_disable(&preview);
    world.hosting.inner.clear_calls();

    let err = world.plan(&rebuild()).expect_err("ambiguous");
    assert!(
        matches!(&err, RouteError::RebuildSiteAmbiguous { sites } if sites.len() == 2),
        "{err:?}"
    );
    let request = RouteRequest {
        site: Some(preview.clone()),
        ..rebuild()
    };
    let RoutePlan::Planned { spec, stored, .. } = world.plan(&request).expect("plan") else {
        panic!("expected a plan");
    };
    assert_eq!(spec.site, "zcd-home-preview");
    world.apply(&stored.id).expect("applied");
    assert_eq!(
        live_on(&world, &preview),
        HostingConfig {
            rewrites: vec![run_rule("/blog{,/**}", "blog-preview", "europe-west1")],
            ..HostingConfig::default()
        }
    );
    // The default site stays disabled until its own rebuild.
    let home = world
        .hosting
        .inner
        .releases(&SiteId("zcd-home".into()))
        .last()
        .cloned()
        .expect("release");
    assert_eq!(home.kind, ReleaseKind::SiteDisable);
}
