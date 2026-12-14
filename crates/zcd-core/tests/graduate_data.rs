//! The data stage of `zcd graduate` on in-memory fakes, after the create stage ran: every kind
//! of transfer (no database, Neon staying, Neon or the Postgres VM into Cloud SQL, Firestore),
//! the plan's refusals and texts, an interruption after every step continued with `--resume`, a
//! copy that does not match, a database that stays busy, and the flags that leave maintenance
//! mode or its filter out.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::changes::RepoFiles;
use zcd_core::domain::{BackupFile, BackupOrigin, DnsBackups};
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{KsState, LABEL_KS_LEVEL, Timestamp, state_object};
use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BuildFile, EnvValue, ExecutionOutcome, IdTokenSource,
    Ingress, Labels, NewService, OciRepo, PortError, Principal, ProjectId, ProjectNumber,
    ProjectsApi, QuotaRoutes, QuotaRouting, RevisionTemplate, RunApi, RunJobName, SecretValue,
    ServiceName, Site, SiteId, Sku, TopicName,
};
use zcd_core::reconcile::deploy::{AuditFinding, EmbeddedAudit};
use zcd_core::reconcile::graduate::create::{
    GUARD_TOPIC_PREFIX, HOSTING_EGRESS_SKU, HOSTING_SERVICE_ID,
};
use zcd_core::reconcile::graduate::image_copy::oci_repo;
use zcd_core::reconcile::graduate::progress::{
    DbWhich, Progress, ReadOnlyState, StepId, progress_location, stage_done_id,
};
use zcd_core::reconcile::graduate::{
    BillingChoice, GraduateError, GraduatePlan, GraduatePorts, GraduateRequest, Stage, StageSteps,
    apply_graduate, plan_graduate,
};
use zcd_core::reconcile::init::{
    DistBinary, FixedQuota, InitPorts, InitRequest, apply_init, plan_init,
};
use zcd_core::reconcile::revive::history::{history_object_name, interval_start};
use zcd_core::reconcile::{Clock, NoPause, Pause};
use zcd_testkit::catalog::money;
use zcd_testkit::{
    FakeAlerting, FakeAr, FakeAsset, FakeBilling, FakeBuckets, FakeBudgets, FakeCatalog,
    FakeCloudSql, FakeCompute, FakeFirebase, FakeFirestore, FakeFirestoreData, FakeGitHub,
    FakeHosting, FakeHttpProbe, FakeIam, FakeImageBuilder, FakeLocalSmoke, FakeLogging,
    FakeMonitoring, FakeOci, FakePasswords, FakeProjects, FakePubSub, FakeRegistry,
    FakeRemoteBranch, FakeRun, FakeRunJobs, FakeScheduler, FakeSecrets, FakeServiceUsage,
    FakeStateStore, FakeWorkloadIdentity, MemoryPlanStore, RunJobsCall, ScriptedExecution,
    SteppingClock, block_on,
};

const OLD_ACCOUNT: &str = "000000-000000-000000";
const PAID_ACCOUNT: &str = "111111-111111-111111";
const HOME: &str = "zcd-home-4f2a1c";
const PAID: &str = "zcd-shop-9b8c7d";
const T0: u64 = 1_796_032_800; // 2026-11-30T10:00:00Z

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project(id: &str) -> ProjectId {
    ProjectId::parse(id).expect("project id")
}

fn account(id: &str, open: bool) -> BillingAccount {
    BillingAccount {
        id: BillingAccountId(id.into()),
        display_name: "My Billing Account".into(),
        open,
        currency_code: "EUR".into(),
    }
}

fn sources() -> KillswitchSources {
    KillswitchSources::from_files(vec![
        BuildFile {
            path: "Dockerfile".into(),
            bytes: b"FROM python:3.12-slim\n".to_vec(),
        },
        BuildFile {
            path: "requirements.txt".into(),
            bytes: b"requests==2.32.5\n".to_vec(),
        },
        BuildFile {
            path: "zcd_killswitch/main.py".into(),
            bytes: b"print('kill switch')\n".to_vec(),
        },
    ])
    .expect("valid sources")
}

fn dist() -> DistBinary {
    DistBinary {
        version: "0.3.0".into(),
        target: "x86_64-unknown-linux-musl".into(),
        bytes: b"\x7fELF zcd".to_vec(),
    }
}

/// Cloud Run and Hosting list prices.
fn base_catalog() -> FakeCatalog {
    FakeCatalog::synthetic().with_skus(
        HOSTING_SERVICE_ID,
        "EUR",
        vec![Sku {
            sku_id: HOSTING_EGRESS_SKU.into(),
            description: "Outgoing Bandwidth".into(),
            usage_unit: "GiBy".into(),
            unit_price: money("EUR", "0.1347"),
            regions: vec!["global".into()],
        }],
    )
}

fn request(manifest: Manifest, billing: Option<BillingChoice>) -> GraduateRequest {
    GraduateRequest {
        manifest,
        billing,
        // Once the stage is done, the next plan without `--stage` is the ci stage's.
        stage: Some(zcd_core::reconcile::graduate::Stage::Create),
        resume: false,
        abort: false,
        delete_data: None,
        confirm: None,
        accept_downtime: None,
        no_maintenance: None,
        no_maintenance_filter: false,
        accept_hard_stop: None,
        database: None,
        new_project_suffix: "9b8c7d".into(),
    }
}

fn own() -> Option<BillingChoice> {
    Some(BillingChoice::Own(BillingAccountId(PAID_ACCOUNT.into())))
}

/// Records the quota routes the reconciler sets.
#[derive(Default)]
struct Routes(Mutex<Vec<QuotaRoutes>>);

impl QuotaRouting for Routes {
    fn route(&self, routes: &QuotaRoutes) {
        self.0.lock().expect("lock").push(routes.clone());
    }
}

/// ID tokens of a person, for the closed new service.
struct Tokens;

#[async_trait]
impl IdTokenSource for Tokens {
    async fn id_token(&self, _audience: &str) -> Result<SecretValue, PortError> {
        Ok(SecretValue::new(b"id-token".to_vec()))
    }
}

struct NoBackups;

impl DnsBackups for NoBackups {
    fn save(&self, _: &str, _: &BackupFile, _: BackupOrigin) -> std::io::Result<String> {
        Err(std::io::Error::other("no DNS in this test"))
    }
    fn list(&self, _: &str) -> std::io::Result<Vec<(BackupFile, String, BackupOrigin)>> {
        Ok(Vec::new())
    }
}

/// Builds into both registry fakes: Artifact Registry (tags, sizes) and the OCI registry API
/// (manifests and blobs a copy reads), under the digest of the OCI fake.
struct SystemBuilder {
    ar: std::sync::Arc<FakeAr>,
    oci: std::sync::Arc<FakeOci>,
}

#[async_trait]
impl zcd_core::ports::ImageBuilder for SystemBuilder {
    async fn build_and_push(
        &self,
        context: &zcd_core::ports::BuildContext,
        image: &zcd_core::ports::DockerImageRef,
    ) -> Result<String, PortError> {
        let layer = format!(
            "{:?}",
            context.files().iter().map(|f| &f.path).collect::<Vec<_>>()
        );
        let digest = self.oci.put_image(
            &oci_repo(&image.repository, &image.package),
            &image.tag,
            &[layer.as_str()],
        );
        self.ar.push_tagged(
            &image.repository,
            zcd_core::ports::DockerImage {
                package: image.package.clone(),
                digest: digest.clone(),
                tags: vec![image.tag.clone()],
                size_bytes: 1024,
                uploaded_at: UNIX_EPOCH,
            },
        )?;
        Ok(digest)
    }
}

struct NoAudit;

#[async_trait]
impl EmbeddedAudit for NoAudit {
    async fn audit(
        &self,
        _project: &ProjectId,
        _service: &str,
        _ci: bool,
    ) -> Result<Vec<AuditFinding>, PortError> {
        Ok(Vec::new())
    }
}

/// Every fake the create stage talks to, with the old project made by `zcd init`.
struct World {
    projects: FakeProjects,
    billing: FakeBilling,
    budgets: FakeBudgets,
    service_usage: FakeServiceUsage,
    firebase: FakeFirebase,
    logging: FakeLogging,
    iam: FakeIam,
    buckets: FakeBuckets,
    objects: FakeStateStore,
    ar: std::sync::Arc<FakeAr>,
    builder: FakeImageBuilder,
    run: FakeRun,
    pubsub: FakePubSub,
    alerting: FakeAlerting,
    hosting: FakeHosting,
    compute: FakeCompute,
    secrets: FakeSecrets,
    passwords: FakePasswords,
    registry: FakeRegistry,
    wif: FakeWorkloadIdentity,
    scheduler: FakeScheduler,
    github: FakeGitHub,
    firestore: FakeFirestore,
    monitoring: FakeMonitoring,
    asset: FakeAsset,
    probe: FakeHttpProbe,
    smoke: FakeLocalSmoke,
    cloudsql: FakeCloudSql,
    run_jobs: FakeRunJobs,
    oci: std::sync::Arc<FakeOci>,
    system_builder: SystemBuilder,
    firestore_data: FakeFirestoreData,
    catalog: FakeCatalog,
    remote: FakeRemoteBranch,
    sources: KillswitchSources,
    dist: DistBinary,
    clock: SteppingClock,
    routes: Routes,
    plans: MemoryPlanStore,
    /// The guard of the paid project answers test messages (see [`Guard`]).
    guard_answers: bool,
    /// Test messages the simulated guard has answered, and the reasons of every pause.
    guard_seen: Mutex<usize>,
    pauses: Mutex<Vec<String>>,
}

/// The guard of the paid project, simulated in the pauses of the kill-switch gate: a test
/// message on its topic trips the paid project's state to 50 and mirrors the level on its labels.
struct Guard<'w> {
    world: &'w World,
}

#[async_trait]
impl Pause for Guard<'_> {
    async fn pause(&self, _duration: Duration, reason: &str) {
        let world = self.world;
        world.pauses.lock().expect("lock").push(reason.to_owned());
        let published = world.published().len();
        if !world.guard_answers || published <= *world.guard_seen.lock().expect("lock") {
            return;
        }
        let paid = project(PAID);
        let Some(found) = world.projects.project(&paid) else {
            return;
        };
        // A guard inside the paid project mirrors the level on its own service.
        let inside = world.run.service(&killswitch_service(&paid));
        let mirrored = match &inside {
            Some(service) => &service.labels,
            None => &found.labels,
        };
        if mirrored.get(LABEL_KS_LEVEL).map(String::as_str) == Some("50") {
            return;
        }
        *world.guard_seen.lock().expect("lock") = published;
        let now = world.clock.now();
        let interval = interval_start(now);
        let at = state_object(found.number);
        let stored = world.objects.object(&at).expect("paid state");
        let mut state: serde_json::Value = serde_json::from_slice(&stored.bytes).expect("json");
        let tripped_at = Timestamp::from_system_time(now);
        state["trip_level"] = 50.into();
        state["tripped_at"] = tripped_at.as_str().into();
        state["trip_interval"] = interval.as_str().into();
        state["last_interval_seen"] = interval.as_str().into();
        state["trip_key"] = format!("{}/50", interval.as_str()).into();
        state["intent"] = serde_json::json!({
            "billing_account": null,
            "services": {},
            "sites": {},
            "vms": [],
            "status": "acting",
            "unlink_requested_at": null,
        });
        let state = KsState::parse(state.to_string().as_bytes()).expect("tripped state");
        world
            .objects
            .put(&at, &state.to_canonical_bytes().expect("encode"));
        let line = format!(
            "{{\"budget\":\"25\",\"cost\":\"12.5\",\"currency\":\"EUR\",\"interval\":\"{i}\",\
             \"key\":\"{i}|12.5|test\",\"level\":50,\"message_id\":\"1000\",\
             \"publish_time\":\"{t}\",\"recorded_at\":\"{t}\",\"test\":true,\"threshold\":0.5}}\n",
            i = interval.as_str(),
            t = tripped_at.as_str()
        );
        let history = zcd_core::ports::ObjectName {
            bucket: at.bucket.clone(),
            object: history_object_name(&interval),
        };
        world.objects.put(&history, line.as_bytes());
        if let Some(service) = inside {
            let mut labels = service.labels.clone();
            labels.insert(LABEL_KS_LEVEL.into(), "50".into());
            block_on(world.run.set_labels(&service.name, &labels)).expect("mirror");
            return;
        }
        let mut labels = found.labels.clone();
        labels.insert(LABEL_KS_LEVEL.into(), "50".into());
        block_on(zcd_core::ports::ProjectsApi::set_labels(
            &world.projects,
            &paid,
            &labels,
            None,
        ))
        .expect("mirror");
    }

    async fn time_limit(&self, _duration: Duration) {}
}

impl World {
    fn new() -> Self {
        let ar = std::sync::Arc::new(FakeAr::new());
        let oci = std::sync::Arc::new(FakeOci::new());
        let catalog = base_catalog();
        let world = Self {
            projects: FakeProjects::new(),
            billing: FakeBilling::new()
                .with_account(account(OLD_ACCOUNT, true))
                .with_account(account(PAID_ACCOUNT, true))
                .with_account_permissions(
                    &BillingAccountId(PAID_ACCOUNT.into()),
                    &zcd_core::reconcile::graduate::create::ACCOUNT_PERMISSIONS,
                )
                .with_account_permissions(
                    &BillingAccountId(OLD_ACCOUNT.into()),
                    &zcd_core::reconcile::graduate::create::ACCOUNT_PERMISSIONS,
                ),
            budgets: FakeBudgets::new(),
            service_usage: FakeServiceUsage::new(),
            firebase: FakeFirebase::new(),
            logging: FakeLogging::new(),
            iam: FakeIam::new(),
            buckets: FakeBuckets::new(),
            objects: FakeStateStore::new(),
            builder: FakeImageBuilder::pushing_to(ar.clone()),
            system_builder: SystemBuilder {
                ar: ar.clone(),
                oci: oci.clone(),
            },
            ar,
            run: FakeRun::new(),
            pubsub: FakePubSub::new(),
            alerting: FakeAlerting::new(),
            // The paid project's default site, as Firebase makes it.
            hosting: FakeHosting::new().with_site(Site {
                id: SiteId(PAID.into()),
                project: project(PAID),
                default_url: format!("https://{PAID}.web.app"),
            }),
            compute: FakeCompute::new(),
            secrets: FakeSecrets::new(),
            passwords: FakePasswords::new(),
            registry: FakeRegistry::new(),
            wif: FakeWorkloadIdentity::new(),
            scheduler: FakeScheduler::new(),
            github: FakeGitHub::accepting("owner/shop"),
            firestore: FakeFirestore::new(),
            monitoring: FakeMonitoring::new(),
            asset: FakeAsset::new(),
            probe: FakeHttpProbe::new(),
            smoke: FakeLocalSmoke::new(),
            cloudsql: FakeCloudSql::new(),
            run_jobs: FakeRunJobs::new(),
            oci,
            firestore_data: FakeFirestoreData::new(),
            catalog,
            remote: FakeRemoteBranch::new(),
            sources: sources(),
            dist: dist(),
            clock: SteppingClock::at(at(T0)),
            routes: Routes::default(),
            plans: MemoryPlanStore::new(),
            guard_answers: true,
            guard_seen: Mutex::new(0),
            pauses: Mutex::new(Vec::new()),
        };
        world.init_home();
        world.deploy_home();
        world
    }

    /// The app's service in the zero-cost project, running an image by digest, and the answers
    /// of the paid project's service and site.
    fn deploy_home(&self) {
        let repo = OciRepo {
            host: "europe-west1-docker.pkg.dev".into(),
            path: format!("{HOME}/zcd-apps/shop"),
        };
        let digest = self
            .oci
            .put_image(&repo, "r1", &["app-layer-1", "app-layer-2"]);
        let name = ServiceName {
            project: project(HOME),
            region: "europe-west1".into(),
            service: "shop".into(),
        };
        let template = RevisionTemplate {
            revision: None,
            image: format!("{}/{}@{digest}", repo.host, repo.path),
            port: 8080,
            memory: "512Mi".into(),
            cpu: 1,
            min_instances: 0,
            max_instances: 2,
            concurrency: None,
            request_timeout: None,
            // The app's own account, as `zcd deploy` runs a data recipe.
            service_account: old_account(),
            env: Vec::new(),
            labels: Labels::new(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        };
        block_on(self.run.create_service(
            &name,
            &NewService {
                template,
                ingress: Ingress::All,
                labels: [("zcd-project".to_owned(), "shop".to_owned())].into(),
            },
        ))
        .expect("old service");
        self.probe.set_bearer_response(
            "https://shop-fake.europe-west1.run.app/",
            zcd_testkit::http_response(200, &[]),
        );
        self.clear_calls();
    }

    fn init_ports(&self) -> InitPorts<'_> {
        InitPorts {
            projects: &self.projects,
            billing: &self.billing,
            budgets: &self.budgets,
            service_usage: &self.service_usage,
            firebase: &self.firebase,
            logging: &self.logging,
            iam: &self.iam,
            buckets: &self.buckets,
            objects: &self.objects,
            ar: &*self.ar,
            builder: &self.builder,
            run: &self.run,
            pubsub: &self.pubsub,
            alerting: &self.alerting,
            pause: &NoPause,
            quota: &FixedQuota,
        }
    }

    /// The zero-cost project as `zcd init` leaves it.
    fn init_home(&self) {
        let request = InitRequest {
            billing_account: Some(BillingAccountId(OLD_ACCOUNT.into())),
            new_project_suffix: "4f2a1c".into(),
            ..InitRequest::default()
        };
        let now = at(T0 - 3600);
        // The old project runs an older zcd: the create stage uploads this one to its dist.
        let older = DistBinary {
            version: "0.2.1".into(),
            ..dist()
        };
        let plan = block_on(plan_init(
            self.init_ports(),
            &request,
            &self.sources,
            &older,
            &self.plans,
            now,
        ))
        .expect("init plan");
        let stored = plan.stored.expect("init stored a plan");
        block_on(apply_init(
            self.init_ports(),
            &self.plans,
            &stored.id,
            None,
            &self.sources,
            &older,
            now,
        ))
        .expect("init apply");
        self.clear_calls();
    }

    fn guard_topic(&self) -> TopicName {
        TopicName {
            project: project(HOME),
            topic: format!("{GUARD_TOPIC_PREFIX}shop"),
        }
    }

    /// The paid project's own budget topic, used when the guard runs inside it.
    fn paid_topic(&self) -> TopicName {
        TopicName {
            project: project(PAID),
            topic: "zcd-ks-budget".into(),
        }
    }

    /// Test messages on the guard's topic, wherever the guard runs.
    fn published(&self) -> Vec<zcd_core::ports::PubSubMessage> {
        [self.guard_topic(), self.paid_topic()]
            .iter()
            .flat_map(|topic| self.pubsub.published(topic))
            .map(|(_, message)| message)
            .collect()
    }

    fn ports<'w>(&'w self, pause: &'w dyn Pause) -> GraduatePorts<'w> {
        self.ports_with(pause, &self.objects)
    }

    fn ports_with<'w>(
        &'w self,
        pause: &'w dyn Pause,
        objects: &'w dyn zcd_core::ports::StateStore,
    ) -> GraduatePorts<'w> {
        GraduatePorts {
            projects: &self.projects,
            billing: &self.billing,
            budgets: &self.budgets,
            service_usage: &self.service_usage,
            firebase: &self.firebase,
            logging: &self.logging,
            iam: &self.iam,
            buckets: &self.buckets,
            objects,
            ar: &*self.ar,
            builder: &self.system_builder,
            app_builder: &self.builder,
            run: &self.run,
            pubsub: &self.pubsub,
            alerting: &self.alerting,
            hosting: &self.hosting,
            compute: &self.compute,
            secrets: &self.secrets,
            passwords: &self.passwords,
            registry: &self.registry,
            wif: &self.wif,
            scheduler: &self.scheduler,
            github: &self.github,
            firestore: &self.firestore,
            monitoring: &self.monitoring,
            asset: &self.asset,
            probe: &self.probe,
            id_tokens: &Tokens,
            smoke: &self.smoke,
            audit: &NoAudit,
            dns: None,
            dns_backups: &NoBackups,
            neon: None,
            cloudsql: &self.cloudsql,
            run_jobs: &self.run_jobs,
            oci: &*self.oci,
            image_copy: &*self.oci,
            firestore_data: &self.firestore_data,
            catalog: &self.catalog,
            remote: &self.remote,
            repo: None::<&dyn RepoFiles>,
            killswitch_sources: &self.sources,
            dist: &self.dist,
            pause,
            clock: &self.clock,
            quota: &self.routes,
        }
    }

    fn plan(&self, request: &GraduateRequest) -> Result<GraduatePlan, GraduateError> {
        let guard = Guard { world: self };
        block_on(plan_graduate(
            self.ports(&guard),
            request,
            &self.plans,
            self.clock.now(),
        ))
    }

    fn apply(&self, plan: &GraduatePlan) -> Result<Vec<String>, GraduateError> {
        let GraduatePlan::Planned { stored, .. } = plan else {
            panic!("nothing was planned");
        };
        let guard = Guard { world: self };
        block_on(apply_graduate(
            self.ports(&guard),
            &self.plans,
            &stored.id,
            None,
            self.clock.now(),
        ))
        .map(|applied| applied.lines)
    }

    /// Plans and applies until nothing is left; returns the step lists of each plan.
    fn converge(&self, request: &GraduateRequest) -> Vec<Vec<String>> {
        let mut plans = Vec::new();
        for _ in 0..3 {
            let plan = self.plan(request).expect("plan");
            match &plan {
                GraduatePlan::Nothing { .. } => return plans,
                GraduatePlan::Planned { spec, .. } => plans.push(spec.steps.describe()),
            }
            self.apply(&plan).expect("apply");
        }
        panic!("the create stage did not converge: {plans:#?}");
    }

    fn clear_calls(&self) {
        self.projects.clear_calls();
        self.billing.clear_calls();
        self.budgets.clear_calls();
        self.objects.clear_calls();
        self.pubsub.clear_calls();
        self.service_usage.clear_calls();
        self.iam.clear_calls();
        self.buckets.clear_calls();
        self.run.clear_calls();
    }

    fn paid_number(&self) -> ProjectNumber {
        self.projects.project(&project(PAID)).expect("paid").number
    }

    fn progress(&self) -> Progress {
        let stored = self
            .objects
            .object(&progress_location(self.paid_number()))
            .expect("progress object");
        serde_json::from_slice(&stored.bytes).expect("progress")
    }

    /// The create stage to its end, then the ci stage recorded as done (another part of zcd).
    fn through_ci(&self, manifest: &Manifest) {
        self.converge(&request(manifest.clone(), own()));
        let at = progress_location(self.paid_number());
        let mut progress = self.progress();
        progress.mark_done(StepId::parse("ci-mark-old-service").expect("id"));
        progress.mark_done(stage_done_id(Stage::Ci));
        progress.stage = Stage::Ci;
        self.objects
            .put(&at, &serde_json::to_vec_pretty(&progress).expect("encode"));
        self.clear_calls();
        self.run_jobs.clear_calls();
    }

    fn data_plan(&self, request: &GraduateRequest) -> Result<GraduatePlan, GraduateError> {
        self.data_plan_with(request, &self.objects)
    }

    fn data_plan_with(
        &self,
        request: &GraduateRequest,
        objects: &dyn zcd_core::ports::StateStore,
    ) -> Result<GraduatePlan, GraduateError> {
        let pause = self.clock.pause();
        block_on(plan_graduate(
            self.ports_with(&pause, objects),
            request,
            &self.plans,
            self.clock.now(),
        ))
    }

    fn data_apply(&self, plan: &GraduatePlan) -> Result<Vec<String>, GraduateError> {
        self.data_apply_with(plan, &self.objects)
    }

    fn data_apply_with(
        &self,
        plan: &GraduatePlan,
        objects: &dyn zcd_core::ports::StateStore,
    ) -> Result<Vec<String>, GraduateError> {
        let GraduatePlan::Planned { stored, .. } = plan else {
            panic!("nothing was planned");
        };
        let pause = self.clock.pause();
        block_on(apply_graduate(
            self.ports_with(&pause, objects),
            &self.plans,
            &stored.id,
            None,
            self.clock.now(),
        ))
        .map(|applied| applied.lines)
    }

    /// Plans and applies the data stage until nothing is left.
    fn data_converge(&self, request: &GraduateRequest) -> Vec<Vec<String>> {
        let mut plans = Vec::new();
        for _ in 0..3 {
            let plan = self.data_plan(request).expect("data plan");
            match &plan {
                GraduatePlan::Nothing { .. } => return plans,
                GraduatePlan::Planned { .. } => plans.push(data_ids(&plan)),
            }
            self.data_apply(&plan).expect("data apply");
        }
        panic!("the data stage did not converge: {plans:#?}");
    }

    fn service(&self, project_id: &str, name: &str) -> Option<zcd_core::ports::Service> {
        self.run.service(&ServiceName {
            project: project(project_id),
            region: "europe-west1".into(),
            service: name.into(),
        })
    }

    fn template(&self, project_id: &str) -> RevisionTemplate {
        self.run
            .template(&ServiceName {
                project: project(project_id),
                region: "europe-west1".into(),
                service: "shop".into(),
            })
            .expect("template")
    }

    fn executions(&self, job: &str) -> usize {
        self.run_jobs
            .calls()
            .into_iter()
            .filter(|call| matches!(call, RunJobsCall::RunJob { name, .. } if name.job == job))
            .count()
    }

    fn job_spec(&self, job: &str) -> zcd_core::ports::JobSpec {
        self.run_jobs
            .calls()
            .into_iter()
            .find_map(|call| match call {
                RunJobsCall::UpsertJob { name, spec } if name.job == job => Some(*spec),
                _ => None,
            })
            .unwrap_or_else(|| panic!("job {job} never ran"))
    }
}

fn data_request(manifest: Manifest) -> GraduateRequest {
    GraduateRequest {
        stage: Some(Stage::Data),
        ..request(manifest, None)
    }
}

fn data_ids(plan: &GraduatePlan) -> Vec<String> {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return Vec::new();
    };
    let StageSteps::Data(steps) = &spec.steps else {
        panic!("not a data plan: {:?}", spec.steps);
    };
    steps.iter().map(|step| step.id().to_string()).collect()
}

fn plan_text(plan: &GraduatePlan) -> String {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return String::new();
    };
    let mut shown = spec.cost_lines.clone();
    shown.extend(spec.warnings.iter().cloned());
    shown.extend(spec.steps.describe());
    shown.join("\n")
}

fn sku(id: &str, description: &str, unit: &str, price: &str, region: &str) -> Sku {
    Sku {
        sku_id: id.into(),
        description: description.into(),
        usage_unit: unit.into(),
        unit_price: money("EUR", price),
        regions: vec![region.into()],
    }
}

/// The account the old service runs as: the app's own zcd account in the zero-cost project.
fn old_account() -> String {
    zcd_core::reconcile::neon::app_runtime_account(&project(HOME), "shop").email()
}

fn recipe_manifest(recipe: &str, extra: &str) -> Manifest {
    Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"shop\"\nrecipe = \"{recipe}\"\nproject = \"{HOME}\"\n\n{extra}"
    ))
    .expect("manifest")
}

// ---------------------------------------------------------------------------------------------
// A Postgres database behind the scripted jobs
// ---------------------------------------------------------------------------------------------

/// What the jobs of the data stage find in the old and the new Postgres database.
#[derive(Debug, Clone)]
struct Db {
    old_on: bool,
    new_on: bool,
    /// Runs of the "on" script that time out on a lock before one gets through.
    busy: u32,
    /// The table may not get a trigger (owned by another role, no TRIGGER privilege).
    no_trigger: bool,
    /// Rows the copy brings over (the old table has 3).
    copied_rows: u64,
    copied: bool,
    /// `server_version_num` of the old server.
    server: u32,
    /// `pg_database_size` of the old database.
    bytes: u64,
}

impl Default for Db {
    fn default() -> Self {
        Self {
            old_on: false,
            new_on: false,
            busy: 0,
            no_trigger: false,
            copied_rows: 3,
            copied: false,
            server: 160_004,
            bytes: 5 << 20,
        }
    }
}

type Shared = std::sync::Arc<Mutex<Db>>;

fn notice(json: &str) -> String {
    format!("psql:/tmp/zcd.sql:12: NOTICE:  zcd-pg {json}")
}

fn done(lines: Vec<String>) -> ScriptedExecution {
    ScriptedExecution {
        outcome: ExecutionOutcome::Succeeded,
        log: lines,
        running_polls: 1,
    }
}

fn probe_lines(on: bool) -> Vec<String> {
    let (blocked, function) = if on { (1, "on") } else { (0, "absent") };
    vec![notice(&format!(
        r#"{{"kind":"probe","expect":"on","tables":1,"blocked":{blocked},"denied":0,"missing_triggers":{missing},"function":"{function}"}}"#,
        missing = u8::from(!on)
    ))]
}

fn verify_lines(rows: u64) -> Vec<String> {
    vec![
        notice(&format!(
            r#"{{"kind":"verify-table","name":"public.orders","rows":{rows},"pk_md5":"{}","owner":true,"privileges":true}}"#,
            if rows == 3 { "abc" } else { "short" }
        )),
        notice(
            r#"{"kind":"verify-catalog","constraints":"1 a","indexes":"1 b","functions":"0 c","views":"0 d","triggers":"0 e","defaults":"1 f"}"#,
        ),
        notice(r#"{"kind":"verify-done","tables":1,"maintenance_objects":0}"#),
    ]
}

/// Scripts every Postgres job of the data stage against `db`: the old database's in the old
/// project, the new one's in the paid project.
fn install_postgres(world: &World, db: &Shared, new_region: &'static str) {
    let old = |purpose: &str| RunJobName {
        project: project(HOME),
        region: "europe-west1".into(),
        job: format!("zcd-shop-{purpose}"),
    };
    let new = |purpose: &str| RunJobName {
        project: project(PAID),
        region: new_region.into(),
        job: format!("zcd-shop-{purpose}"),
    };
    let jobs = &world.run_jobs;
    let state = db.clone();
    jobs.script_job(&old("pg-survey"), move |_| {
        let db = state.lock().expect("lock").clone();
        let allowed = !db.no_trigger;
        done(vec![
            notice(&format!(
                r#"{{"kind":"survey-table","name":"public.orders","partitioned":false,"extension":false,"owned":{allowed},"trigger":{allowed}}}"#
            )),
            notice(&format!(
                r#"{{"kind":"survey-done","tables":1,"schema":{on},"function":"{f}","foreign_objects":0,"server_version_num":{v},"database_bytes":{b}}}"#,
                on = db.old_on,
                f = if db.old_on { "on" } else { "absent" },
                v = db.server,
                b = db.bytes
            )),
        ])
    });
    let state = db.clone();
    jobs.script_job(&old("pg-on-old"), move |_| {
        let mut db = state.lock().expect("lock");
        if db.busy > 0 {
            db.busy -= 1;
            return ScriptedExecution {
                outcome: ExecutionOutcome::Failed {
                    message: "exit 3".into(),
                },
                log: vec![
                    "psql:/tmp/zcd.sql:9: ERROR:  zcd-pg busy: canceling statement due to lock timeout"
                        .into(),
                ],
                running_polls: 0,
            };
        }
        db.old_on = true;
        done(vec![notice(r#"{"kind":"on-done","tables":1}"#)])
    });
    let state = db.clone();
    jobs.script_job(&old("pg-probe-old"), move |_| {
        done(probe_lines(state.lock().expect("lock").old_on))
    });
    let state = db.clone();
    jobs.script_job(&old("pg-copy"), move |_| {
        state.lock().expect("lock").copied = true;
        done(vec!["zcd-pg copy-done".into()])
    });
    jobs.script_job(&old("pg-verify-old"), |_| done(verify_lines(3)));
    let state = db.clone();
    jobs.script_job(&new("pg-verify-new"), move |_| {
        let db = state.lock().expect("lock");
        done(verify_lines(if db.copied { db.copied_rows } else { 0 }))
    });
    let state = db.clone();
    jobs.script_job(&new("pg-on-new"), move |_| {
        state.lock().expect("lock").new_on = true;
        done(vec![notice(r#"{"kind":"on-done","tables":1}"#)])
    });
    let state = db.clone();
    jobs.script_job(&new("pg-probe-new"), move |_| {
        done(probe_lines(state.lock().expect("lock").new_on))
    });
}

/// A world whose app moves from Neon (or the Postgres VM) to Cloud SQL, with its create stage
/// done and the ci stage recorded.
fn cloud_sql_world(recipe: &str) -> (World, Manifest, Shared) {
    let mut world = World::new();
    world.catalog = base_catalog().with_skus(
        zcd_core::reconcile::graduate::create::CLOUD_SQL_SERVICE_ID,
        "EUR",
        vec![
            sku(
                "S-I",
                "Cloud SQL for PostgreSQL: Zonal - Micro instance in Belgium",
                "h",
                "0.0096",
                "europe-west1",
            ),
            sku(
                "S-D",
                "Cloud SQL for PostgreSQL: Zonal - Standard storage in Belgium",
                "GiBy.mo",
                "0.083",
                "europe-west1",
            ),
            sku(
                "S-B",
                "Cloud SQL for PostgreSQL: Backups in Belgium",
                "GiBy.mo",
                "0.074",
                "europe-west1",
            ),
        ],
    );
    if recipe == "api-postgres-micro" {
        // The VM's recipe runs in us-central1: Cloud Run's prices there too.
        let run: Vec<Sku> = block_on(zcd_core::ports::CatalogApi::skus(
            &FakeCatalog::synthetic(),
            "152E-C115-5142",
            "EUR",
        ))
        .expect("synthetic prices")
        .into_iter()
        .map(|mut sku| {
            sku.regions.push("us-central1".into());
            sku
        })
        .collect();
        let sql: Vec<Sku> = block_on(zcd_core::ports::CatalogApi::skus(
            &world.catalog,
            zcd_core::reconcile::graduate::create::CLOUD_SQL_SERVICE_ID,
            "EUR",
        ))
        .expect("sql prices")
        .into_iter()
        .map(|mut sku| {
            sku.regions = vec!["us-central1".into()];
            sku.description = sku.description.replace("Belgium", "Iowa");
            sku
        })
        .collect();
        world.catalog = std::mem::take(&mut world.catalog)
            .with_skus("152E-C115-5142", "EUR", run)
            .with_skus(
                zcd_core::reconcile::graduate::create::CLOUD_SQL_SERVICE_ID,
                "EUR",
                sql,
            );
    }
    world.registry = FakeRegistry::new().with_tag(
        zcd_core::ports::PublicImage {
            registry: "docker.io".into(),
            repository: "library/postgres".into(),
            tag: "17-alpine".into(),
        },
        &format!("sha256:{}", "b".repeat(64)),
    );
    world.run_jobs.script(|_| {
        ScriptedExecution::ends(ExecutionOutcome::Succeeded).with_log(&["zcd-pg roles-done"])
    });
    let old_url = zcd_core::reconcile::neon::database_secret(&project(HOME), "shop");
    world.secrets.insert_secret(
        &old_url,
        zcd_core::reconcile::neon::database_labels("shop"),
        Default::default(),
        Some(SecretValue::new(
            b"postgresql://u:p@ep-1-pooler.neon.tech/db".to_vec(),
        )),
    );
    let (region, new_region) = if recipe == "api-postgres-micro" {
        ("region = \"us-central1\"\n", "us-central1")
    } else {
        ("", "europe-west1")
    };
    let manifest = Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"shop\"\nrecipe = \"{recipe}\"\nproject = \"{HOME}\"\n{region}\n\
         [graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n"
    ))
    .expect("manifest");
    world.through_ci(&manifest);
    world.probe.set_bearer_response(
        &format!("https://shop-fake.{new_region}.run.app/health"),
        zcd_testkit::http_response(200, &[]),
    );
    // A Workload Identity principal of the old CI may deploy the old service.
    block_on(world.run.add_iam_binding(
        &ServiceName {
            project: project(HOME),
            region: "europe-west1".into(),
            service: "shop".into(),
        },
        "roles/run.developer",
        &zcd_core::ports::Principal(
            "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/\
             zcd-github/attribute.repo_target/owner/shop:prod"
                .into(),
        ),
    ))
    .expect("old CI role");
    let db = Shared::default();
    install_postgres(&world, &db, new_region);
    world.clear_calls();
    world.run_jobs.clear_calls();
    (world, manifest, db)
}

/// Fails the `n`-th write of the progress object (0-based): the step before it took effect, its
/// record did not, as if the apply was killed right after the step.
struct Interrupted<'w> {
    inner: &'w FakeStateStore,
    fail_at: usize,
    writes: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl zcd_core::ports::StateStore for Interrupted<'_> {
    async fn read(
        &self,
        object: &zcd_core::ports::ObjectName,
    ) -> Result<Option<zcd_core::ports::StoredObject>, PortError> {
        self.inner.read(object).await
    }

    async fn write(
        &self,
        object: &zcd_core::ports::ObjectName,
        bytes: &[u8],
        precondition: zcd_core::ports::WritePrecondition,
    ) -> Result<zcd_core::ports::Generation, PortError> {
        if object.object == "graduate/progress.json" {
            let n = self
                .writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == self.fail_at {
                return Err(PortError::Unavailable {
                    message: "the apply was interrupted".into(),
                });
            }
        }
        self.inner.write(object, bytes, precondition).await
    }

    async fn list(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<zcd_core::ports::ObjectName>, PortError> {
        self.inner.list(bucket, prefix).await
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

const CLOUD_SQL_STEPS: [&str; 12] = [
    "data-setup",
    "data-revoke-old-ci",
    "data-old-account-access",
    "data-filter-on-old",
    "data-old-read-only",
    "data-probe-old-read-only",
    "restore-done",
    "data-verify",
    "data-new-read-only",
    "data-create-new-service",
    "data-old-service-to-new-db",
    "data-unpause-schedule",
];

/// `zcd ci` ran in the old project for `owner/shop`: its pool and GitHub provider.
fn old_provider(world: &World) {
    use zcd_core::ports::{
        WorkloadIdentityApi, WorkloadIdentityPoolName, WorkloadIdentityProviderName,
    };
    use zcd_core::reconcile::ci::{CiTarget, POOL_ID, pool_spec, provider_id, provider_spec};
    let target = CiTarget {
        project: project(HOME),
        project_number: world
            .projects
            .project(&project(HOME))
            .expect("home")
            .number
            .0,
        app: "shop".into(),
        owner: "owner".into(),
        repo: "shop".into(),
        owner_id: 1001,
        repository_id: 2002,
        region: "europe-west1".into(),
        repository_region: String::new(),
        deploy_branch: "main".into(),
        preview_branch: None,
        schedule: Vec::new(),
        zcd_version: "0.3.0".into(),
        default_branch: Some("main".into()),
        scheduler: Default::default(),
        own_runtime_account: true,
    };
    let pool = WorkloadIdentityPoolName {
        project: project(HOME),
        pool_id: POOL_ID.into(),
    };
    block_on(world.wif.create_pool(&pool, &pool_spec())).expect("pool");
    block_on(world.wif.create_provider(
        &WorkloadIdentityProviderName {
            pool,
            provider_id: provider_id("shop"),
        },
        &provider_spec(&target),
    ))
    .expect("provider");
}

/// An old service that runs as an account zcd did not deploy it with gets no database access or
/// secrets of the paid project: the plan refuses before anything changes.
#[test]
fn an_old_service_on_a_foreign_account_refuses_the_data_stage() {
    let (world, manifest, _db) = cloud_sql_world("api-neon");
    let name = ServiceName {
        project: project(HOME),
        region: "europe-west1".into(),
        service: "shop".into(),
    };
    world.run.simulate_template_change(&name, |template| {
        template.service_account = format!("someone@{HOME}.iam.gserviceaccount.com");
    });
    world.clear_calls();
    world.secrets.clear_calls();
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("a foreign account");
    let text = err.to_string();
    assert!(text.contains("someone@"), "{text}");
    assert!(text.contains(&old_account()), "{text}");
    assert!(text.contains("zcd deploy"), "{text}");
    assert!(
        world
            .secrets
            .calls()
            .iter()
            .all(|call| !matches!(call, zcd_testkit::SecretsCall::GrantAccessor { .. }))
    );
}

#[test]
fn neon_moves_into_cloud_sql_under_maintenance_mode() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    old_provider(&world);
    // The paid project's schedule waits, paused, for the service.
    let job = zcd_core::ports::SchedulerJob {
        name: zcd_core::ports::JobName {
            project: project(PAID),
            location: "us-central1".into(),
            job: "zcd-shop-1".into(),
        },
        description: String::new(),
        schedule: "0 6 * * *".into(),
        time_zone: "Etc/UTC".into(),
        http: Some(zcd_core::ports::HttpJobTarget {
            uri: "https://zcd-dispatch-abc-uc.a.run.app/".into(),
            method: "POST".into(),
            headers: Default::default(),
            body: zcd_core::reconcile::schedule::job_body("shop"),
            oidc_service_account: None,
            oidc_audience: None,
        }),
        retry: None,
        attempt_deadline: None,
        state: zcd_core::ports::JobState::Paused,
    };
    world.scheduler.insert_job(job.clone());
    block_on(zcd_core::ports::ServiceUsageApi::batch_enable(
        &world.service_usage,
        &project(PAID),
        &[zcd_core::reconcile::schedule::SCHEDULER_API.to_owned()],
    ))
    .expect("scheduler api");

    let request = data_request(manifest);
    let plan = world.data_plan(&request).expect("plan");
    assert_eq!(data_ids(&plan), CLOUD_SQL_STEPS);
    let text = plan_text(&plan);
    for expected in [
        "maintenance mode lasts from this stage to the end of the switch stage: about 10 minutes",
        "the maintenance filter (0.1 vCPU and 128 MiB",
        "for the window",
        "saving shows a maintenance page (HTTP 503)",
        "read-only transaction",
        "refused with exit 23",
        "zcd graduate --resume",
        "zcd graduate --abort",
        "covers 1 tables",
        "the new service of shop is created in this stage",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // The plan read the tables with one read-only job, and removed it.
    assert_eq!(world.executions("zcd-shop-pg-survey"), 1);
    assert!(world.run_jobs.calls().iter().any(
        |call| matches!(call, RunJobsCall::DeleteJob(name) if name.job == "zcd-shop-pg-survey")
    ));

    world.data_apply(&plan).expect("apply");
    let progress = world.progress();
    for id in CLOUD_SQL_STEPS {
        assert!(progress.is_done(id), "{id}");
    }
    assert!(progress.stage_finished(Stage::Data));
    assert!(progress.maintenance.on && progress.maintenance.filter);
    assert!(progress.maintenance.since.is_some());
    assert_eq!(progress.maintenance.planned_secs, Some(600));
    let states: Vec<_> = progress
        .maintenance
        .db
        .iter()
        .map(|db| (db.which, db.state))
        .collect();
    assert_eq!(
        states,
        [
            (DbWhich::Old, ReadOnlyState::On),
            (DbWhich::New, ReadOnlyState::On)
        ]
    );
    let db = db.lock().expect("lock").clone();
    assert!(db.old_on && db.new_on && db.copied);

    // The old CI may no longer deploy.
    assert!(
        world
            .run
            .iam_members(
                &ServiceName {
                    project: project(HOME),
                    region: "europe-west1".into(),
                    service: "shop".into(),
                },
                "roles/run.developer"
            )
            .is_empty()
    );
    // The old service: maintenance label, the filter, the new database through the connector.
    let old = world.service(HOME, "shop").expect("old service");
    assert_eq!(
        old.labels.get("zcd-maintenance").map(String::as_str),
        Some("on")
    );
    let template = world.template(HOME);
    assert_eq!(template.sidecars.len(), 1);
    assert_eq!(template.sidecars[0].name, "zcd-maintenance");
    let connection = format!("{PAID}:europe-west1:zcd-shop");
    assert_eq!(
        template.cloudsql_instances,
        std::slice::from_ref(&connection)
    );
    let url = template
        .env
        .iter()
        .find(|var| var.name == "DATABASE_URL")
        .expect("database variable");
    assert!(
        matches!(&url.value, EnvValue::Secret { secret, .. } if secret.project == project(PAID)),
        "{url:?}"
    );
    assert!(template.env.iter().any(|var| var.name == "ZCD_MAINTENANCE"));
    // The new service: closed, in maintenance mode, the same image digest, the connector.
    let new = world.service(PAID, "shop").expect("new service");
    assert_eq!(
        new.labels.get("zcd-graduate-private").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        new.labels.get("zcd-maintenance").map(String::as_str),
        Some("on")
    );
    let new_template = world.template(PAID);
    assert_eq!(
        new_template.cloudsql_instances,
        std::slice::from_ref(&connection)
    );
    assert_eq!(new_template.sidecars.len(), 1);
    assert!(
        world
            .run
            .iam_members(&new.name, "roles/run.invoker")
            .is_empty(),
        "no allUsers before the switch stage"
    );
    // The copy: from the old project, through the connector, secrets only by reference.
    let copy = world.job_spec("zcd-shop-pg-copy");
    assert_eq!(copy.cloudsql_instances, [connection]);
    assert!(copy.vpc_egress.is_none());
    for var in &copy.env {
        if var.name.contains("URL") || var.name.contains("PASSWORD") {
            assert!(matches!(var.value, EnvValue::Secret { .. }), "{var:?}");
        }
    }
    assert!(
        copy.service_account
            .ends_with(&format!("@{HOME}.iam.gserviceaccount.com"))
    );
    // The old account may use the new instance and read its secrets.
    let policy = block_on(zcd_core::ports::ProjectsApi::get_iam_policy(
        &world.projects,
        &project(PAID),
    ))
    .expect("policy");
    assert!(policy.has_member(
        "roles/cloudsql.client",
        &zcd_core::ports::Principal(format!("serviceAccount:{}", copy.service_account))
    ));
    // The paid project's CI may deploy the new service, and nothing more on it.
    let developers = world.run.iam_members(&new.name, "roles/run.developer");
    assert_eq!(developers.len(), 1, "{developers:?}");
    assert!(
        developers[0]
            .0
            .contains(&format!("projects/{}/", world.paid_number().0))
            && developers[0].0.ends_with("owner/shop:prod"),
        "{developers:?}"
    );
    // The schedule resumed.
    assert_eq!(
        world.scheduler.job(&job.name).expect("job").state,
        zcd_core::ports::JobState::Enabled
    );
    // The pointer says data.
    let pointer = world
        .objects
        .object(&zcd_core::reconcile::graduate::progress::pointer_location(
            world.projects.project(&project(HOME)).expect("home").number,
            "shop",
        ))
        .expect("pointer");
    assert!(String::from_utf8_lossy(&pointer.bytes).contains("\"data\""));
    // A repeated plan has nothing to do; deploys there are refused meanwhile.
    assert!(matches!(
        world.data_plan(&request).expect("again"),
        GraduatePlan::Nothing { .. }
    ));
}

#[test]
fn the_postgres_vm_moves_into_cloud_sql_through_its_network() {
    let (world, manifest, _db) = cloud_sql_world("api-postgres-micro");
    world.data_converge(&data_request(manifest));
    for job in [
        "zcd-shop-pg-survey",
        "zcd-shop-pg-on-old",
        "zcd-shop-pg-copy",
    ] {
        assert!(world.job_spec(job).vpc_egress.is_some(), "{job}");
    }
    // Jobs on the new instance go through the connector, not the VM's network.
    assert!(world.job_spec("zcd-shop-pg-on-new").vpc_egress.is_none());
    // The old service leaves the VM's network for the connector.
    let template = world.template(HOME);
    assert!(template.vpc_egress.is_none());
    assert_eq!(template.cloudsql_instances.len(), 1);
}

#[test]
fn a_postgres_vm_moves_only_to_cloud_sql() {
    let (world, manifest, _db) = cloud_sql_world("api-neon");
    for database in ["neon", "firestore", "none"] {
        let mut other = manifest.clone();
        other.recipe = zcd_core::manifest::Recipe::ApiPostgresMicro;
        if let Some(graduate) = other.graduate.as_mut() {
            graduate.database = Some(database.parse_database());
        }
        let err = world.data_plan(&data_request(other)).expect_err("refused");
        assert!(err.to_string().contains("only to cloud-sql"), "{err}");
    }
    assert!(world.run_jobs.calls().is_empty(), "nothing ran");
}

trait ParseDatabase {
    fn parse_database(&self) -> zcd_core::manifest::GraduateDatabase;
}

impl ParseDatabase for &str {
    fn parse_database(&self) -> zcd_core::manifest::GraduateDatabase {
        use zcd_core::manifest::GraduateDatabase;
        match *self {
            "neon" => GraduateDatabase::Neon,
            "firestore" => GraduateDatabase::Firestore,
            _ => GraduateDatabase::NoDatabase,
        }
    }
}

#[test]
fn a_table_without_the_trigger_privilege_refuses_the_plan() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    db.lock().expect("lock").no_trigger = true;
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("refused");
    assert!(
        err.to_string()
            .contains("may not put a trigger on public.orders"),
        "{err}"
    );
    assert_eq!(world.executions("zcd-shop-pg-on-old"), 0);
}

/// A copy job that does not finish in time is stopped, and has stopped, before zcd deletes it:
/// a copy still running must not write the new database next to the next one.
#[test]
fn a_copy_that_runs_out_of_time_is_stopped_before_its_job_goes() {
    let (world, manifest, _db) = cloud_sql_world("api-neon");
    world.run_jobs.script_job(
        &RunJobName {
            project: project(HOME),
            region: "europe-west1".into(),
            job: "zcd-shop-pg-copy".into(),
        },
        |_| ScriptedExecution::ends(ExecutionOutcome::Succeeded).running_for(1_000_000),
    );
    let plan = world.data_plan(&data_request(manifest)).expect("plan");
    let err = world.data_apply(&plan).expect_err("out of time");
    assert!(err.to_string().contains("zcd stopped it"), "{err}");
    let calls = world.run_jobs.calls();
    let cancelled = calls
        .iter()
        .position(|call| matches!(call, RunJobsCall::CancelExecution(name) if name.0.contains("zcd-shop-pg-copy")))
        .expect("the execution was cancelled");
    let deleted = calls
        .iter()
        .position(
            |call| matches!(call, RunJobsCall::DeleteJob(name) if name.job == "zcd-shop-pg-copy"),
        )
        .expect("the job went");
    assert!(cancelled < deleted, "{calls:#?}");
    assert!(
        world
            .run_jobs
            .executions()
            .iter()
            .filter(|execution| execution.job.job == "zcd-shop-pg-copy")
            .count()
            <= 1
    );
}

/// The plan of a Postgres move runs a read-only survey job and says so; once the stage is
/// finished, a repeated plan has nothing to do and runs no job at all.
#[test]
fn a_finished_data_stage_plans_nothing_and_runs_no_survey() {
    let (world, manifest, _db) = cloud_sql_world("api-neon");
    let plan = world
        .data_plan(&data_request(manifest.clone()))
        .expect("plan");
    assert!(
        plan_text(&plan).contains("read-only job (zcd-shop-pg-survey)"),
        "{}",
        plan_text(&plan)
    );
    world.data_apply(&plan).expect("apply");
    world.run_jobs.clear_calls();
    let again = world.data_plan(&data_request(manifest)).expect("again");
    assert!(matches!(again, GraduatePlan::Nothing { .. }), "{again:?}");
    assert_eq!(world.executions("zcd-shop-pg-survey"), 0);
}

/// The copy job keeps the dump in its in-memory `/tmp`: it gets about three times the old
/// database's size (at least 1 GiB, 2 vCPUs above 4 GiB), and a database that would need more
/// than 8 GiB is refused by the plan, before maintenance mode turns on.
#[test]
fn the_copy_job_is_sized_from_the_database_and_a_too_large_one_is_refused() {
    use zcd_core::ports::JobResources;
    use zcd_core::reconcile::graduate::data::copy_resources;
    let gib = 1u64 << 30;
    let resources = |cpu: &str, memory: &str| {
        Ok(JobResources {
            cpu: cpu.into(),
            memory: memory.into(),
        })
    };
    assert_eq!(copy_resources(5 << 20), resources("1", "1024Mi"));
    assert_eq!(copy_resources(gib), resources("1", "3072Mi"));
    assert_eq!(copy_resources(2 * gib), resources("2", "6144Mi"));
    assert!(copy_resources(3 * gib).is_err());

    let (world, manifest, db) = cloud_sql_world("api-neon");
    db.lock().expect("lock").bytes = 2 * gib;
    world
        .data_apply(
            &world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan"),
        )
        .expect("apply");
    let copy = world.job_spec("zcd-shop-pg-copy");
    assert_eq!(copy.resources, resources("2", "6144Mi").ok());

    let (world, manifest, db) = cloud_sql_world("api-neon");
    db.lock().expect("lock").bytes = 3 * gib;
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("too large");
    assert!(err.to_string().contains("3.0 GiB"), "{err}");
    assert!(
        err.to_string().contains("maintenance mode is not on"),
        "{err}"
    );
    assert!(
        !world
            .service(HOME, "shop")
            .expect("old")
            .labels
            .contains_key("zcd-maintenance")
    );
}

#[test]
fn a_newer_old_server_than_the_instance_refuses_the_plan() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    db.lock().expect("lock").server = 180_001;
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("refused");
    assert!(err.to_string().contains("runs Postgres 18"), "{err}");
}

#[test]
fn a_database_that_stays_locked_stops_with_the_reason_after_seven_attempts() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    db.lock().expect("lock").busy = 100;
    let request = data_request(manifest);
    let plan = world.data_plan(&request).expect("plan");
    let err = world.data_apply(&plan).expect_err("busy");
    let text = err.to_string();
    assert!(text.contains("long write transaction"), "{text}");
    assert!(text.contains("7 attempts 10 s apart"), "{text}");
    assert_eq!(world.executions("zcd-shop-pg-on-old"), 7);
    // Maintenance mode stays on (the filter), the old database is not read-only.
    let progress = world.progress();
    assert!(progress.maintenance.on);
    assert!(progress.is_done("data-filter-on-old"));
    assert!(!progress.is_done("data-old-read-only"));
    // Once the transaction ends, --resume goes on from the lock.
    db.lock().expect("lock").busy = 0;
    let resumed = world.data_plan(&GraduateRequest {
        resume: true,
        ..request.clone()
    });
    let resumed = resumed.expect("resumed plan");
    assert_eq!(data_ids(&resumed)[1], "data-old-read-only");
    world.data_apply(&resumed).expect("resumed apply");
    assert!(world.progress().stage_finished(Stage::Data));
}

#[test]
fn a_copy_that_does_not_match_stops_the_stage_with_maintenance_on() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    db.lock().expect("lock").copied_rows = 2;
    let request = data_request(manifest);
    let plan = world.data_plan(&request).expect("plan");
    let err = world.data_apply(&plan).expect_err("mismatch");
    let text = err.to_string();
    assert!(text.contains("does not match the old database"), "{text}");
    assert!(
        text.contains("3 rows in the old database, 2 in the new one"),
        "{text}"
    );
    let progress = world.progress();
    assert!(progress.maintenance.on);
    assert!(progress.is_done("restore-done"));
    assert!(!progress.is_done("data-verify"));
    assert!(
        world.service(PAID, "shop").is_none(),
        "nothing points at the copy"
    );
    assert!(
        !world.template(HOME).cloudsql_instances.iter().any(|_| true),
        "the old service still uses the old database"
    );
    // --resume copies again, then compares.
    db.lock().expect("lock").copied_rows = 3;
    let resumed = world.data_plan(&request).expect("resumed");
    assert_eq!(&data_ids(&resumed)[1..3], ["restore-done", "data-verify"]);
    world.data_apply(&resumed).expect("apply");
    assert_eq!(world.executions("zcd-shop-pg-copy"), 2);
    assert!(world.progress().stage_finished(Stage::Data));
}

#[test]
fn an_interruption_after_any_step_resumes_in_the_same_direction() {
    // Progress writes of an apply that is not interrupted.
    let writes = {
        let (world, manifest, _db) = cloud_sql_world("api-neon");
        let plan = world.data_plan(&data_request(manifest)).expect("plan");
        let counting = Interrupted {
            inner: &world.objects,
            fail_at: usize::MAX,
            writes: Default::default(),
        };
        world.data_apply_with(&plan, &counting).expect("apply");
        counting.writes.into_inner()
    };
    assert!(writes >= CLOUD_SQL_STEPS.len(), "{writes}");
    let mut interrupted_steps = std::collections::BTreeSet::new();
    for fail_at in 0..writes {
        let (world, manifest, _db) = cloud_sql_world("api-neon");
        let request = data_request(manifest);
        let plan = world.data_plan(&request).expect("plan");
        let interrupted = Interrupted {
            inner: &world.objects,
            fail_at,
            writes: Default::default(),
        };
        let err = world
            .data_apply_with(&plan, &interrupted)
            .expect_err("interrupted");
        assert!(err.to_string().contains("interrupted"), "{fail_at}: {err}");
        let recorded = world.progress();
        // The interrupted step took effect but is not recorded: the resumed plan starts with it
        // (or with the copy, until it is compared) and lists only what follows it in the order
        // that turns maintenance mode on.
        let resumed = world
            .data_plan(&GraduateRequest {
                resume: true,
                ..request.clone()
            })
            .expect("resumed plan");
        let ids = data_ids(&resumed);
        let first = CLOUD_SQL_STEPS[1..]
            .iter()
            .position(|id| !recorded.is_done(id))
            .map(|index| index + 1)
            .expect("a step is left");
        interrupted_steps.insert(CLOUD_SQL_STEPS[first]);
        let mut expected: Vec<&str> = vec!["data-setup"];
        if recorded.is_done("restore-done") && !recorded.is_done("data-verify") {
            expected.push("restore-done");
        }
        for id in &CLOUD_SQL_STEPS[first..] {
            if !expected.contains(id) {
                expected.push(id);
            }
        }
        assert_eq!(ids, expected, "interrupted at write {fail_at}");
        assert!(
            !ids.iter()
                .any(|id| id.starts_with("switch-") || id.starts_with("abort-")),
            "{ids:?}"
        );
        world.data_apply(&resumed).expect("resumed apply");
        let progress = world.progress();
        assert!(progress.stage_finished(Stage::Data), "{fail_at}");
        assert!(progress.maintenance.on && progress.maintenance.filter);
        let unique: std::collections::BTreeSet<_> = progress.done_steps.iter().collect();
        assert_eq!(unique.len(), progress.done_steps.len(), "no step twice");
        assert_eq!(world.template(HOME).sidecars.len(), 1, "{fail_at}");
        assert!(world.service(PAID, "shop").is_some());
        assert!(matches!(
            world.data_plan(&request).expect("again"),
            GraduatePlan::Nothing { .. }
        ));
    }
    // Every step after the setup was interrupted once (the setup's record is the first write).
    assert_eq!(interrupted_steps.into_iter().collect::<Vec<_>>(), {
        let mut all = CLOUD_SQL_STEPS[1..].to_vec();
        all.sort_unstable();
        all
    });
}

#[test]
fn without_the_filter_only_the_database_is_read_only() {
    let (world, manifest, _db) = cloud_sql_world("api-neon");
    let request = GraduateRequest {
        no_maintenance_filter: true,
        ..data_request(manifest)
    };
    let plan = world.data_plan(&request).expect("plan");
    let text = plan_text(&plan);
    assert!(text.contains("--no-maintenance-filter"), "{text}");
    assert!(text.contains("users will see the app's errors"), "{text}");
    assert!(!text.contains("0.1 vCPU and 128 MiB"), "{text}");
    world.data_apply(&plan).expect("apply");
    let template = world.template(HOME);
    assert!(template.sidecars.is_empty());
    assert!(template.env.iter().any(|var| var.name == "ZCD_MAINTENANCE"));
    assert!(world.template(PAID).sidecars.is_empty());
    let progress = world.progress();
    assert!(progress.maintenance.on && !progress.maintenance.filter);
    assert!(progress.is_done("data-old-read-only"));
}

#[test]
fn skipping_maintenance_mode_copies_without_it_and_warns() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    let other = GraduateRequest {
        no_maintenance: Some("blog".into()),
        ..data_request(manifest.clone())
    };
    let err = world.data_plan(&other).expect_err("wrong name");
    assert!(err.to_string().contains("--no-maintenance=shop"), "{err}");
    let request = GraduateRequest {
        no_maintenance: Some("shop".into()),
        ..data_request(manifest)
    };
    let plan = world.data_plan(&request).expect("plan");
    assert_eq!(
        data_ids(&plan),
        [
            "data-setup",
            "data-revoke-old-ci",
            "data-old-account-access",
            "restore-done",
            "data-create-new-service",
            "data-old-service-to-new-db",
            "data-unpause-schedule",
        ]
    );
    assert!(
        plan_text(&plan).contains("writes to the old database during the copy may be lost"),
        "{}",
        plan_text(&plan)
    );
    world.data_apply(&plan).expect("apply");
    let db = db.lock().expect("lock").clone();
    assert!(!db.old_on && !db.new_on && db.copied);
    let progress = world.progress();
    assert!(progress.maintenance.skipped && !progress.maintenance.on);
    assert!(
        !world
            .service(HOME, "shop")
            .expect("old")
            .labels
            .contains_key("zcd-maintenance")
    );
    assert!(world.template(HOME).sidecars.is_empty());
}

/// Without maintenance mode the old service points at the new database, which was never
/// read-only: from the moment that step starts users may write there, so an abort is refused
/// (it would throw those writes away and put the old service on a revision it cannot run).
#[test]
fn without_maintenance_mode_an_abort_is_refused_once_the_old_service_may_write_the_new_database() {
    let skip = |manifest: Manifest| GraduateRequest {
        no_maintenance: Some("shop".into()),
        ..data_request(manifest)
    };
    let writes = {
        let (world, manifest, _db) = cloud_sql_world("api-neon");
        let plan = world.data_plan(&skip(manifest)).expect("plan");
        let counting = Interrupted {
            inner: &world.objects,
            fail_at: usize::MAX,
            writes: Default::default(),
        };
        world.data_apply_with(&plan, &counting).expect("apply");
        counting.writes.into_inner()
    };
    let mut refused = 0;
    for fail_at in 0..=writes {
        let (world, manifest, _db) = cloud_sql_world("api-neon");
        let plan = world.data_plan(&skip(manifest.clone())).expect("plan");
        let interrupted = Interrupted {
            inner: &world.objects,
            fail_at,
            writes: Default::default(),
        };
        let _ = world.data_apply_with(&plan, &interrupted);
        let on_new_db = world.template(HOME).env.iter().any(|var| {
            matches!(&var.value, EnvValue::Secret { secret, .. } if secret.project == project(PAID))
        });
        match world.plan(&abort_request(manifest, false)) {
            Err(err) => {
                assert!(err.to_string().contains("writable"), "{fail_at}: {err}");
                refused += 1;
            }
            Ok(_) => assert!(
                !on_new_db,
                "{fail_at}: the old service writes to the new database, yet the abort is planned"
            ),
        }
    }
    assert!(refused > 0);
}

#[test]
fn a_tripped_old_project_refuses_the_stage_with_exit_20() {
    let (world, manifest, _db) = cloud_sql_world("api-neon");
    let service = killswitch_service(&project(HOME));
    let mut found = block_on(world.run.get_service(&service))
        .expect("read")
        .expect("kill switch");
    found.labels.insert(LABEL_KS_LEVEL.into(), "50".into());
    block_on(world.run.set_labels(&service, &found.labels)).expect("label");
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("tripped");
    assert_eq!(err.exit_code(), 20, "{err}");
    assert!(world.run_jobs.calls().is_empty());
}

#[test]
fn a_static_app_and_a_neon_app_move_no_data() {
    for (recipe, extra) in [
        ("static", "[graduate]\nceiling = 25\n"),
        (
            "api-neon",
            "[graduate]\nceiling = 25\ndatabase = \"neon\"\n",
        ),
    ] {
        let world = World::new();
        let manifest = recipe_manifest(recipe, extra);
        if recipe == "api-neon" {
            world.secrets.insert_secret(
                &zcd_core::reconcile::neon::database_secret(&project(HOME), "shop"),
                zcd_core::reconcile::neon::database_labels("shop"),
                Default::default(),
                Some(SecretValue::new(b"postgresql://neon".to_vec())),
            );
            world.probe.set_bearer_response(
                "https://shop-fake.europe-west1.run.app/health",
                zcd_testkit::http_response(200, &[]),
            );
        }
        world.through_ci(&manifest);
        let request = data_request(manifest);
        let plan = world.data_plan(&request).expect("plan");
        assert_eq!(
            data_ids(&plan),
            ["data-setup", "data-revoke-old-ci"],
            "{recipe}"
        );
        let text = plan_text(&plan);
        assert!(text.contains("no maintenance mode"), "{text}");
        if recipe == "api-neon" {
            assert!(text.contains("Neon plan"), "{text}");
        }
        world.data_apply(&plan).expect("apply");
        assert!(world.run_jobs.calls().is_empty(), "{recipe}: no job");
        let progress = world.progress();
        assert!(progress.stage_finished(Stage::Data) && !progress.maintenance.on);
        assert!(matches!(
            world.data_plan(&request).expect("again"),
            GraduatePlan::Nothing { .. }
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Firestore
// ---------------------------------------------------------------------------------------------

fn firestore_world() -> (World, Manifest) {
    let mut world = World::new();
    // The create stage made the paid project's (default).
    world.firestore_data = FakeFirestoreData::new().with_database(&project(PAID), "(default)");
    world.catalog = base_catalog().with_skus(
        zcd_core::reconcile::graduate::create::FIRESTORE_SERVICE_ID,
        "EUR",
        vec![
            sku(
                "F-R",
                "Cloud Firestore Read Ops",
                "count",
                "0.00000031",
                "eur3",
            ),
            sku(
                "F-W",
                "Cloud Firestore Entity Writes",
                "count",
                "0.00000093",
                "eur3",
            ),
            sku(
                "F-D",
                "Cloud Firestore Entity Deletes",
                "count",
                "0.00000010",
                "eur3",
            ),
            sku(
                "F-S",
                "Cloud Firestore Stored Data",
                "GiBy.mo",
                "0.17",
                "eur3",
            ),
        ],
    );
    world
        .firestore
        .insert_database(zcd_core::ports::FirestoreDatabase {
            project: project(HOME),
            id: "(default)".into(),
            location: "eur3".into(),
            database_type: "FIRESTORE_NATIVE".into(),
            delete_protection: true,
        });
    world.probe.set_bearer_response(
        "https://shop-fake.europe-west1.run.app/health",
        zcd_testkit::http_response(200, &[]),
    );
    let manifest = recipe_manifest(
        "api-firestore",
        "[graduate]\nceiling = 25\nfirestore_collections = [\"orders\"]\n",
    );
    world.through_ci(&manifest);
    for (path, fields) in [
        ("orders/o1", "{\"n\":1}"),
        ("orders/o2", "{\"n\":2}"),
        ("orders/o1/lines/l1", "{\"q\":3}"),
        ("blog/b1", "{\"t\":\"other app\"}"),
    ] {
        world
            .firestore_data
            .put_document(&project(HOME), "(default)", path, fields);
    }
    // The old service's account writes the old project's Firestore.
    let old = Principal(format!("serviceAccount:{}", old_account()));
    let mut policy =
        block_on(ProjectsApi::get_iam_policy(&world.projects, &project(HOME))).expect("policy");
    policy.add_member("roles/datastore.user", &old);
    block_on(ProjectsApi::set_iam_policy(
        &world.projects,
        &project(HOME),
        &policy,
    ))
    .expect("set policy");
    world.clear_calls();
    world.run_jobs.clear_calls();
    (world, manifest)
}

fn probe_job() -> RunJobName {
    RunJobName {
        project: project(HOME),
        region: "europe-west1".into(),
        job: "zcd-shop-fs-probe".into(),
    }
}

/// The probe job: its first run (the wait for the role change) prints `result` for each probe,
/// with writes still going through for every other one of the first `flicker`; each later run
/// (the short confirmation) prints `result` three times.
fn script_probe(world: &World, flicker: usize, result: &'static str) {
    let runs = std::sync::atomic::AtomicUsize::new(0);
    world.run_jobs.script_job(&probe_job(), move |_| {
        let first = runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        let count = if first { 60 } else { 3 };
        let lines: Vec<String> = (0..count)
            .map(|n| {
                if first && n < flicker && n % 2 == 0 {
                    "probe: written".to_owned()
                } else {
                    format!("probe: {result}")
                }
            })
            .collect();
        ScriptedExecution {
            outcome: ExecutionOutcome::Succeeded,
            log: lines,
            running_polls: if first { 1000 } else { 1 },
        }
    });
}

fn old_policy(world: &World) -> zcd_core::ports::IamPolicy {
    block_on(ProjectsApi::get_iam_policy(&world.projects, &project(HOME))).expect("policy")
}

/// The copy goes only into empty collection groups of the paid project: an import keeps the
/// documents it does not overwrite. A document already there refuses the plan before maintenance
/// mode turns on.
#[test]
fn a_firestore_move_into_a_group_that_holds_documents_is_refused_before_anything_changes() {
    let (world, manifest) = firestore_world();
    world
        .firestore_data
        .put_document(&project(PAID), "(default)", "orders/stale", "{}");
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("not empty");
    assert!(err.to_string().contains("is not empty"), "{err}");
    assert!(
        err.to_string().contains("maintenance mode is not on"),
        "{err}"
    );
    assert!(
        !world
            .service(HOME, "shop")
            .expect("old")
            .labels
            .contains_key("zcd-maintenance")
    );
}

#[test]
fn firestore_moves_by_collection_group_once_the_role_change_settled() {
    let (world, manifest) = firestore_world();
    // Writes still go through for the first 3.5 minutes, then every probe is refused.
    script_probe(&world, 14, "denied");
    let request = data_request(manifest);
    let plan = world.data_plan(&request).expect("plan");
    assert_eq!(
        data_ids(&plan),
        [
            "data-setup",
            "data-revoke-old-ci",
            "data-old-account-access",
            "data-export-bucket",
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
    assert!(
        plan_text(&plan).contains("about 30 minutes"),
        "{}",
        plan_text(&plan)
    );
    let started = world.clock.now();
    world.data_apply(&plan).expect("apply");
    // The role changed in one write and the stage waited at least 7 minutes for it.
    assert!(
        world.clock.now().duration_since(started).expect("later") >= Duration::from_secs(7 * 60)
    );
    let old = Principal(format!("serviceAccount:{}", old_account()));
    let policy = old_policy(&world);
    assert!(policy.has_member("roles/datastore.viewer", &old));
    assert!(!policy.has_member("roles/datastore.user", &old));
    // The app's documents (its subcollection too), not the other app's.
    let mut copied = world.firestore_data.documents(&project(PAID), "(default)");
    copied.sort();
    assert_eq!(copied, ["orders/o1", "orders/o1/lines/l1", "orders/o2"]);
    let progress = world.progress();
    assert_eq!(progress.collections, ["lines", "orders"]);
    assert!(progress.stage_finished(Stage::Data));
    // The export bucket: both Firestore service agents may write and list it.
    let bucket = format!("zcd-move-{}", world.paid_number().0);
    let bucket_policy = world.buckets.bucket_policy(&bucket).expect("bucket");
    let home_number = world.projects.project(&project(HOME)).expect("home").number;
    for number in [home_number, world.paid_number()] {
        let agent = Principal(format!(
            "serviceAccount:service-{}@gcp-sa-firestore.iam.gserviceaccount.com",
            number.0
        ));
        assert!(bucket_policy.has_member("roles/storage.objectAdmin", &agent));
        assert!(bucket_policy.has_member("roles/storage.legacyBucketReader", &agent));
    }
    // Both services in maintenance mode; the old one reads the paid project's Firestore.
    assert_eq!(world.template(PAID).sidecars.len(), 1);
    let template = world.template(HOME);
    assert_eq!(template.sidecars.len(), 1);
    let project_var = template
        .env
        .iter()
        .find(|var| var.name == "GOOGLE_CLOUD_PROJECT")
        .expect("project variable");
    assert_eq!(project_var.value, EnvValue::Literal(PAID.into()));
    let paid = block_on(ProjectsApi::get_iam_policy(&world.projects, &project(PAID)))
        .expect("paid policy");
    assert!(paid.has_member("roles/datastore.viewer", &old));
    // The probe job runs the old project's kill-switch image, without retries of its own.
    let probe = world.job_spec("zcd-shop-fs-probe");
    assert_eq!(probe.args, ["python", "-m", "zcd_killswitch.probe"]);
    assert!(
        probe.image.contains("/zcd-system/killswitch"),
        "{}",
        probe.image
    );
    assert!(matches!(
        world.data_plan(&request).expect("again"),
        GraduatePlan::Nothing { .. }
    ));
}

#[test]
fn a_firestore_role_change_that_never_settles_gives_the_role_back() {
    let (world, manifest) = firestore_world();
    script_probe(&world, 0, "written");
    let plan = world.data_plan(&data_request(manifest)).expect("plan");
    let err = world.data_apply(&plan).expect_err("timed out");
    assert!(err.to_string().contains("within 15 minutes"), "{err}");
    let old = Principal(format!("serviceAccount:{}", old_account()));
    let policy = old_policy(&world);
    assert!(policy.has_member("roles/datastore.user", &old));
    assert!(!policy.has_member("roles/datastore.viewer", &old));
    let progress = world.progress();
    assert!(!progress.is_done("data-old-read-only"));
    assert!(progress.maintenance.on, "the filter stays");
    assert!(
        world
            .firestore_data
            .documents(&project(PAID), "(default)")
            .is_empty()
    );
}

#[test]
fn another_apps_documents_in_a_collection_group_refuse_the_plan() {
    let (world, manifest) = firestore_world();
    world
        .firestore_data
        .put_document(&project(HOME), "(default)", "blog/b1/lines/x1", "{}");
    let err = world
        .data_plan(&data_request(manifest))
        .expect_err("foreign");
    assert!(err.to_string().contains("`lines`"), "{err}");
    assert!(err.to_string().contains("blog/b1/lines/x1"), "{err}");
}

#[test]
fn after_the_ci_stage_zcd_toml_names_the_paid_project_and_the_stage_still_runs() {
    let world = World::new();
    let manifest = recipe_manifest("static", "[graduate]\nceiling = 25\n");
    world.through_ci(&manifest);
    let moved = Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \"{PAID}\"\nisolated = \
         true\n\n[graduate]\nceiling = 25\n"
    ))
    .expect("moved manifest");
    let plan = world.data_plan(&data_request(moved)).expect("plan");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("nothing planned");
    };
    assert_eq!(spec.from_project, project(HOME));
    assert_eq!(spec.to_project, project(PAID));
    world.data_apply(&plan).expect("apply");
    assert!(world.progress().stage_finished(Stage::Data));
}

/// The extension loop of both copy scripts, run by `sh` in a directory with a file: an
/// extension named `*` reaches psql as `*`, not as the names of the files there.
#[cfg(unix)]
#[test]
#[allow(clippy::disallowed_types)]
fn extension_names_in_the_copy_scripts_are_not_expanded_as_globs() {
    use zcd_core::reconcile::graduate::data::{copy_script, neon_copy_script};
    for script in [copy_script(), neon_copy_script()] {
        let first = script.lines().next().expect("first line");
        let start = script.find("for ext in $exts").expect("loop");
        let end = start + script[start..].find("done\n").expect("end") + "done\n".len();
        let stubbed = format!(
            "{first}\nd=$(mktemp -d); cd \"$d\"; : > victim\n\
             ZCD_CONNECTION=p:r:i; dst=x; exts='*'\n\
             psql() {{ for a; do case $a in ext=*) printf '%s\\n' \"${{a#ext=}}\";; esac; done; \
             cat >/dev/null; }}\n{}cd /; rm -rf \"$d\"\n",
            &script[start..end]
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&stubbed)
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "*\n", "{stubbed}");
    }
}

/// The restore list as the copy job's shell builds it (`grep -Ev`, `sed`).
#[cfg(unix)]
#[test]
#[allow(clippy::disallowed_types)]
fn the_restore_list_leaves_out_zcd_objects_and_extension_entries() {
    let toc = "; Archive created at 2026-12-14\n\
               ;\n\
               1; 3079 16385 EXTENSION - pgcrypto \n\
               4321; 0 0 COMMENT - EXTENSION pgcrypto \n\
               8; 2615 16400 SCHEMA - zcd_maintenance app\n\
               220; 1255 16401 FUNCTION zcd_maintenance block() app\n\
               230; 2620 16402 TRIGGER public orders zcd_maintenance_block app\n\
               216; 1259 16390 TABLE public orders app\n\
               217; 1259 16391 TABLE public zcd_maintenance_notes app\n";
    let script = format!(
        "printf '%s' \"$TOC\" | grep -Ev '{}' | grep -Ev \
         '{}'; printf '%s' \"$TOC\" | sed -n -E 's/^[0-9]+; [0-9]+ \
         [0-9]+ EXTENSION - ([^ ]+)( .*)?$/ext=\\1/p'",
        zcd_core::reconcile::graduate::pg_sql::RESTORE_LIST_EXCLUDE,
        zcd_core::reconcile::graduate::data::EXTENSION_LIST_EXCLUDE,
    );
    let out = std::process::Command::new("sh")
        .args(["-c", &script])
        .env("TOC", toc)
        .output()
        .expect("sh runs");
    let text = String::from_utf8(out.stdout).expect("utf-8");
    assert!(text.contains("TABLE public orders app"), "{text}");
    assert!(text.contains("zcd_maintenance_notes"), "{text}");
    assert!(text.contains("ext=pgcrypto"), "{text}");
    for gone in [
        "EXTENSION - pgcrypto",
        "COMMENT - EXTENSION",
        "SCHEMA - zcd_maintenance",
        "FUNCTION zcd_maintenance",
        "TRIGGER public orders",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
}

// ---------------------------------------------------------------------------------------------
// --abort from the data stage
// ---------------------------------------------------------------------------------------------

/// What an abort must give back exactly: the old service (its revision's environment, image,
/// containers, database connections, labels, deploy roles) and the old database's mode.
#[derive(Debug, PartialEq)]
struct OldSide {
    image: String,
    env: Vec<zcd_core::ports::EnvVar>,
    sidecars: usize,
    cloudsql: Vec<String>,
    labels: Labels,
    developers: Vec<String>,
    old_read_only: bool,
}

fn old_side(world: &World, db: &Shared) -> OldSide {
    let template = world.template(HOME);
    let service = world.service(HOME, "shop").expect("old service");
    let mut developers: Vec<String> = block_on(RunApi::iam_members(
        &world.run,
        &service.name,
        "roles/run.developer",
    ))
    .expect("members")
    .into_iter()
    .map(|member| member.0)
    .collect();
    developers.sort();
    OldSide {
        image: template.image,
        env: template.env,
        sidecars: template.sidecars.len(),
        cloudsql: template.cloudsql_instances,
        labels: service.labels,
        developers,
        old_read_only: db.lock().expect("lock").old_on,
    }
}

/// The old CI as `zcd ci` set it up: its provider and its deploy role on the old service.
fn old_ci(world: &World) {
    old_provider(world);
    // The app's own runtime account in the old project (`zcd neon link` made it).
    block_on(zcd_core::ports::IamApi::create_service_account(
        &world.iam,
        &zcd_core::reconcile::app_account::app_runtime_account(&project(HOME), "shop"),
        &zcd_core::ports::NewServiceAccount {
            display_name: "shop".into(),
            description: String::new(),
        },
    ))
    .expect("account");
    let name = ServiceName {
        project: project(HOME),
        region: "europe-west1".into(),
        service: "shop".into(),
    };
    for member in block_on(RunApi::iam_members(
        &world.run,
        &name,
        "roles/run.developer",
    ))
    .expect("members")
    {
        block_on(
            world
                .run
                .remove_iam_binding(&name, "roles/run.developer", &member),
        )
        .expect("remove");
    }
    let target = zcd_core::reconcile::ci::CiTarget {
        project: project(HOME),
        project_number: world
            .projects
            .project(&project(HOME))
            .expect("home")
            .number
            .0,
        app: "shop".into(),
        owner: "owner".into(),
        repo: "shop".into(),
        owner_id: 1001,
        repository_id: 2002,
        region: "europe-west1".into(),
        repository_region: String::new(),
        deploy_branch: "main".into(),
        preview_branch: None,
        schedule: Vec::new(),
        zcd_version: "0.3.0".into(),
        default_branch: Some("main".into()),
        scheduler: Default::default(),
        own_runtime_account: true,
    };
    let prod = zcd_core::reconcile::ci::principals(&target).prod;
    block_on(
        world
            .run
            .add_iam_binding(&name, "roles/run.developer", &prod),
    )
    .expect("grant");
}

/// `pg-off-old` makes the old database writable again, and `pg-drop-old` drops its schema.
fn script_off(world: &World, db: &Shared) {
    let state = db.clone();
    world.run_jobs.script_job(
        &RunJobName {
            project: project(HOME),
            region: "europe-west1".into(),
            job: "zcd-shop-pg-off-old".into(),
        },
        move |_| {
            state.lock().expect("lock").old_on = false;
            done(vec![notice(r#"{"kind":"off-done","schema":true}"#)])
        },
    );
    world.run_jobs.script_job(
        &RunJobName {
            project: project(HOME),
            region: "europe-west1".into(),
            job: "zcd-shop-pg-drop-old".into(),
        },
        |_| done(vec![notice(r#"{"kind":"drop-done","dropped":true}"#)]),
    );
}

fn abort_request(manifest: Manifest, delete_data: bool) -> GraduateRequest {
    GraduateRequest {
        abort: true,
        stage: None,
        delete_data: delete_data.then(|| "shop".to_owned()),
        ..request(manifest, None)
    }
}

fn abort_ids(plan: &GraduatePlan) -> Vec<String> {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return Vec::new();
    };
    let StageSteps::Abort(steps) = &spec.steps else {
        panic!("not an abort plan: {spec:?}");
    };
    steps.iter().map(|step| step.id().to_string()).collect()
}

fn sql_instance(world: &World) -> Option<zcd_core::ports::SqlInstance> {
    world
        .cloudsql
        .instance(&zcd_core::reconcile::graduate::create::sql_instance_name(
            &project(PAID),
            "shop",
        ))
}

/// An abort after an interruption at any point of the data stage gives the old side back exactly
/// as it was before the stage: the old service on the old database without the filter, the old
/// CI's deploy role, the old database writable. The new side goes; an empty Cloud SQL instance
/// goes without a flag, one with a copy only with `--delete-data` (exported first).
#[test]
fn an_abort_from_every_point_of_the_data_stage_gives_the_old_side_back_exactly() {
    let writes = {
        let (world, manifest, _db) = cloud_sql_world("api-neon");
        let plan = world.data_plan(&data_request(manifest)).expect("plan");
        let counting = Interrupted {
            inner: &world.objects,
            fail_at: usize::MAX,
            writes: Default::default(),
        };
        world.data_apply_with(&plan, &counting).expect("apply");
        counting.writes.into_inner()
    };
    let mut changed = 0;
    for fail_at in 0..=writes {
        for delete_data in [false, true] {
            let (world, manifest, db) = cloud_sql_world("api-neon");
            old_ci(&world);
            script_off(&world, &db);
            // The app's database in the instance, as the roles job of the create stage makes it.
            let _ = block_on(zcd_core::ports::CloudSqlApi::create_database(
                &world.cloudsql,
                &zcd_core::reconcile::graduate::create::sql_instance_name(&project(PAID), "shop"),
                "app",
            ));
            world.clear_calls();
            let before = old_side(&world, &db);
            let plan = world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan");
            let interrupted = Interrupted {
                inner: &world.objects,
                fail_at,
                writes: Default::default(),
            };
            let finished = world.data_apply_with(&plan, &interrupted).is_ok();
            assert_eq!(finished, fail_at == writes, "{fail_at}");
            if old_side(&world, &db) != before {
                changed += 1;
            }
            let restored = world.progress().is_done("restore-done");
            let abort = world
                .plan(&abort_request(manifest.clone(), delete_data))
                .expect("abort plan");
            let ids = abort_ids(&abort);
            assert_eq!(
                ids.first().map(String::as_str),
                Some("abort-setup"),
                "{ids:?}"
            );
            if let Some(lift) = ids.iter().position(|id| id == "abort-lift-old-read-only") {
                // The filter leaves the old service only after the old database is writable.
                let back = ids
                    .iter()
                    .position(|id| id == "abort-old-service-back")
                    .expect("the old service comes back");
                let probe = ids
                    .iter()
                    .position(|id| id == "abort-probe-old-writable")
                    .expect("probed");
                assert!(lift < probe && probe < back, "{ids:?}");
            }
            world
                .data_apply(&abort)
                .unwrap_or_else(|err| panic!("{fail_at}/{delete_data}: abort failed: {err}"));
            assert_eq!(
                old_side(&world, &db),
                before,
                "interrupted at write {fail_at}"
            );
            let progress = world.progress();
            assert!(progress.done_steps.is_empty(), "{:?}", progress.done_steps);
            assert!(world.service(PAID, "shop").is_none(), "{fail_at}");
            match (restored, delete_data) {
                (true, false) => {
                    let kept = sql_instance(&world).expect("a copy stays without the flag");
                    assert!(kept.deletion_protection);
                }
                _ => assert!(sql_instance(&world).is_none(), "{fail_at}/{delete_data}"),
            }
            let exported = world.cloudsql.calls().iter().any(|call| {
                matches!(call, zcd_testkit::CloudSqlCall::ExportDatabase { gs_uri, .. }
                    if gs_uri.starts_with("gs://zcd-sql-export-"))
            });
            assert_eq!(exported, restored && delete_data, "{fail_at}/{delete_data}");
            // Done: a second abort has nothing to take back.
            assert!(matches!(
                world
                    .plan(&abort_request(manifest.clone(), delete_data))
                    .expect("again"),
                GraduatePlan::Nothing { .. }
            ));
        }
    }
    // Most interruptions left the old side changed: the abort had something to give back.
    assert!(changed > writes, "{changed} of {}", 2 * (writes + 1));
}

/// The data stage lets the old service's account read the new database's connection string and
/// admin password in the paid project. An abort that keeps the Cloud SQL copy (and with it those
/// secrets) takes that read access away as well as the account's project roles.
#[test]
fn an_abort_that_keeps_the_copy_removes_the_old_accounts_access_to_its_secrets() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    script_off(&world, &db);
    world
        .data_apply(
            &world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan"),
        )
        .expect("data");
    let old = Principal(format!("serviceAccount:{}", old_account()));
    let secrets = [
        zcd_core::reconcile::neon::database_secret(&project(PAID), "shop"),
        zcd_core::reconcile::graduate::create::admin_secret(&project(PAID), "shop"),
    ];
    let readers = |world: &World| {
        secrets
            .iter()
            .filter(|secret| {
                block_on(zcd_core::ports::SecretsApi::get_secret_policy(
                    &world.secrets,
                    secret,
                ))
                .is_ok_and(|policy| policy.has_member("roles/secretmanager.secretAccessor", &old))
            })
            .count()
    };
    assert_eq!(readers(&world), 2, "the data stage gave the access");
    let abort = world
        .plan(&abort_request(manifest, false))
        .expect("abort plan");
    world.data_apply(&abort).expect("abort");
    assert!(sql_instance(&world).is_some(), "the copy stays");
    assert_eq!(
        readers(&world),
        0,
        "the old account reads no secret of the paid project"
    );
}

/// A `zcd-maint-page` secret that no label ties to this app is not zcd's to delete: an abort
/// leaves it, as it leaves another app's.
#[test]
fn an_abort_keeps_a_maintenance_page_secret_without_the_apps_label() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    script_off(&world, &db);
    world
        .data_apply(
            &world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan"),
        )
        .expect("data");
    let page = zcd_core::reconcile::graduate::filter::page_secret(&project(HOME));
    world.secrets.insert_secret(
        &page,
        Labels::new(),
        Default::default(),
        Some(SecretValue::new(b"<p>someone's page</p>".to_vec())),
    );
    let abort = world
        .plan(&abort_request(manifest, false))
        .expect("abort plan");
    world.data_apply(&abort).expect("abort");
    assert!(
        block_on(zcd_core::ports::SecretsApi::get_secret(
            &world.secrets,
            &page
        ))
        .expect("read")
        .is_some(),
        "the unlabelled secret stays"
    );
}

/// The export bucket has a predictable name, so anyone may create it first: zcd exports the
/// copy only into a bucket of the paid project with its own label, and never into someone
/// else's.
#[test]
fn an_abort_never_exports_the_copy_into_a_bucket_someone_else_made() {
    let (world, manifest, db) = cloud_sql_world("api-neon");
    script_off(&world, &db);
    world
        .data_apply(
            &world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan"),
        )
        .expect("data");
    let taken = zcd_core::reconcile::graduate::sql_teardown::export_bucket(world.paid_number());
    block_on(zcd_core::ports::BucketsApi::create_bucket(
        &world.buckets,
        &project("zcd-other-1a2b3c"),
        &zcd_core::ports::BucketSpec {
            name: taken.clone(),
            location: "europe-west1".into(),
            labels: Labels::new(),
        },
    ))
    .expect("someone else's bucket");
    world.cloudsql.clear_calls();
    let abort = world
        .plan(&abort_request(manifest, true))
        .expect("abort plan");
    let err = world.data_apply(&abort).expect_err("refused");
    assert!(err.to_string().contains("is not the one zcd made"), "{err}");
    assert!(
        !world
            .cloudsql
            .calls()
            .iter()
            .any(|call| matches!(call, zcd_testkit::CloudSqlCall::ExportDatabase { .. })),
        "nothing was exported"
    );
    assert!(sql_instance(&world).is_some(), "the instance stays");
}

/// An abort of a Firestore move after the data stage: the old account may write the old
/// database again (once the probes agree), the old service reads it again without the filter,
/// the new side goes; the copy in the paid project and the old documents stay.
#[test]
fn an_abort_of_a_firestore_move_gives_the_old_database_back_and_keeps_the_copy() {
    let (world, manifest) = firestore_world();
    let before = (
        world.template(HOME).env,
        world.service(HOME, "shop").expect("old").labels,
    );
    script_probe(&world, 14, "denied");
    world
        .data_apply(
            &world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan"),
        )
        .expect("data");
    // From now on the old account's writes go through again.
    script_probe(&world, 0, "written");
    let abort = world
        .data_plan(&abort_request(manifest.clone(), false))
        .expect("abort plan");
    let ids = abort_ids(&abort);
    for id in [
        "abort-lift-old-read-only",
        "abort-probe-old-writable",
        "abort-old-service-back",
        "abort-remove-new-service",
        "abort-delete-export-bucket",
    ] {
        assert!(ids.iter().any(|found| found == id), "{id}: {ids:?}");
    }
    world.data_apply(&abort).expect("abort");
    let old = Principal(format!("serviceAccount:{}", old_account()));
    let policy = old_policy(&world);
    assert!(policy.has_member("roles/datastore.user", &old));
    assert!(!policy.has_member("roles/datastore.viewer", &old));
    let paid = block_on(ProjectsApi::get_iam_policy(&world.projects, &project(PAID)))
        .expect("paid policy");
    assert!(!paid.has_member("roles/datastore.viewer", &old));
    assert_eq!(
        (
            world.template(HOME).env,
            world.service(HOME, "shop").expect("old").labels
        ),
        before
    );
    assert!(world.template(HOME).sidecars.is_empty());
    assert!(world.service(PAID, "shop").is_none());
    let bucket = format!("zcd-move-{}", world.paid_number().0);
    assert!(
        block_on(zcd_core::ports::BucketsApi::get_bucket(
            &world.buckets,
            &bucket
        ))
        .expect("read")
        .is_none(),
        "export bucket gone"
    );
    // No data was deleted anywhere without --delete-data.
    let mut copied = world.firestore_data.documents(&project(PAID), "(default)");
    copied.sort();
    assert_eq!(copied, ["orders/o1", "orders/o1/lines/l1", "orders/o2"]);
    assert_eq!(
        world
            .firestore_data
            .documents(&project(HOME), "(default)")
            .len(),
        4
    );
    assert!(
        abort_text(&abort).contains("Firestore copy"),
        "{}",
        abort_text(&abort)
    );
}

/// `--abort --delete-data` of a Firestore move deletes the copy in the paid project: the old
/// account's read role there goes first, so `zcd down`'s check (nobody else uses the database)
/// passes, at the plan and at the apply.
#[test]
fn an_abort_with_delete_data_deletes_the_firestore_copy() {
    let (world, manifest) = firestore_world();
    script_probe(&world, 14, "denied");
    world
        .data_apply(
            &world
                .data_plan(&data_request(manifest.clone()))
                .expect("plan"),
        )
        .expect("data");
    script_probe(&world, 0, "written");
    let abort = world
        .data_plan(&abort_request(manifest, true))
        .expect("abort plan");
    let ids = abort_ids(&abort);
    let revoke = ids
        .iter()
        .position(|id| id == "abort-revoke-old-account")
        .unwrap_or_else(|| panic!("{ids:?}"));
    let remove = ids
        .iter()
        .position(|id| id == "abort-remove-new-service")
        .unwrap_or_else(|| panic!("{ids:?}"));
    assert!(revoke < remove, "{ids:?}");
    assert!(
        world
            .firestore
            .database(&project(PAID), "(default)")
            .is_some(),
        "the create stage made the paid database"
    );
    world.data_apply(&abort).expect("abort");
    assert_eq!(
        world.firestore.database(&project(PAID), "(default)"),
        None,
        "the copy is gone with the paid database"
    );
    assert_eq!(
        world
            .firestore_data
            .documents(&project(HOME), "(default)")
            .len(),
        4,
        "the old data stays"
    );
}

fn abort_text(plan: &GraduatePlan) -> String {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return String::new();
    };
    spec.warnings.join("\n")
}
