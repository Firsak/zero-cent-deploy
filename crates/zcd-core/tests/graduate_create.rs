//! The first two parts of `zcd graduate`'s create stage on in-memory fakes: the checks before the
//! plan, the steps up to the spend cap with the guard in the old project (or, when Google refuses
//! a budget notifying another project's topic, inside the paid project), a repeated plan with
//! nothing to do, and a resume after an interruption at each kind of step.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::changes::RepoFiles;
use zcd_core::domain::{BackupFile, BackupOrigin, DnsBackups};
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{
    Amount, HardStopMode, KsState, LABEL_KS_LEVEL, OnCeiling, Timestamp, TripLevel, state_object,
};
use zcd_core::manifest::Manifest;
use zcd_core::plan::PlanBody;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BudgetsApi, BuildFile, IdTokenSource, Ingress, Labels, Money,
    NewService, OciRepo, PortError, ProjectId, ProjectNumber, QuotaRoutes, QuotaRouting,
    RevisionTemplate, RunApi, SecretValue, ServiceName, Site, SiteId, Sku, TopicName,
};
use zcd_core::reconcile::deploy::{AuditFinding, EmbeddedAudit};
use zcd_core::reconcile::graduate::create::{
    GUARD_TOPIC_PREFIX, HOSTING_EGRESS_SKU, HOSTING_SERVICE_ID, Step, spend_cap_display_name,
};
use zcd_core::reconcile::graduate::image_copy::oci_repo;
use zcd_core::reconcile::graduate::prices::{GraduatePrices, prices_object};
use zcd_core::reconcile::graduate::progress::{Progress, progress_location};
use zcd_core::reconcile::graduate::{
    BillingChoice, GraduateError, GraduatePlan, GraduatePorts, GraduateRequest, StageSteps,
    apply_graduate, plan_graduate,
};
use zcd_core::reconcile::init::{
    DistBinary, FixedQuota, InitPorts, InitRequest, apply_init, budget_display_name, plan_init,
};
use zcd_core::reconcile::revive::history::{history_object_name, interval_start};
use zcd_core::reconcile::{Clock, NoPause, Pause};
use zcd_testkit::catalog::money;
use zcd_testkit::{
    BillingCall, BudgetsCall, FakeAlerting, FakeAr, FakeAsset, FakeBilling, FakeBuckets,
    FakeBudgets, FakeCatalog, FakeCloudSql, FakeCompute, FakeFirebase, FakeFirestore,
    FakeFirestoreData, FakeGitHub, FakeHosting, FakeHttpProbe, FakeIam, FakeImageBuilder,
    FakeLocalSmoke, FakeLogging, FakeMonitoring, FakeOci, FakePasswords, FakeProjects, FakePubSub,
    FakeRegistry, FakeRemoteBranch, FakeRun, FakeRunJobs, FakeScheduler, FakeSecrets,
    FakeServiceUsage, FakeStateStore, FakeWorkloadIdentity, IamCall, MemoryPlanStore, ProjectsCall,
    PubSubCall, RunCall, StateCall, SteppingClock, block_on,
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

fn manifest(graduate: &str) -> Manifest {
    Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \"{HOME}\"\n\n{graduate}"
    ))
    .expect("manifest")
}

const GRADUATE: &str = "[graduate]\nceiling = 25\n";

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
            service_account: format!("zcd-run@{HOME}.iam.gserviceaccount.com"),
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
        GraduatePorts {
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

    /// Calls that change something in Google Cloud.
    fn mutations(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.extend(
            self.projects
                .calls()
                .into_iter()
                .filter(|c| {
                    matches!(
                        c,
                        ProjectsCall::CreateProject(_)
                            | ProjectsCall::SetLabels { .. }
                            | ProjectsCall::SetIamPolicy { .. }
                    )
                })
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.billing
                .calls()
                .into_iter()
                .filter(|c| matches!(c, BillingCall::LinkBilling { .. }))
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.budgets
                .calls()
                .into_iter()
                .filter(|c| !matches!(c, BudgetsCall::ListBudgets(_)))
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.objects
                .calls()
                .into_iter()
                .filter(|c| matches!(c, StateCall::Write { .. }))
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.pubsub
                .calls()
                .into_iter()
                .filter(|c| {
                    !matches!(
                        c,
                        PubSubCall::GetTopic(_)
                            | PubSubCall::GetTopicPolicy(_)
                            | PubSubCall::GetSubscription(_)
                    )
                })
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.iam
                .calls()
                .into_iter()
                .filter(|c| {
                    matches!(
                        c,
                        IamCall::CreateServiceAccount { .. }
                            | IamCall::CreateCustomRole { .. }
                            | IamCall::UpdateCustomRole { .. }
                            | IamCall::SetServiceAccountPolicy { .. }
                            | IamCall::DeleteServiceAccount(_)
                    )
                })
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.run
                .calls()
                .into_iter()
                .filter(|c| {
                    matches!(
                        c,
                        RunCall::CreateService { .. }
                            | RunCall::UpdateTemplate { .. }
                            | RunCall::SetLabels { .. }
                            | RunCall::SetIngress { .. }
                            | RunCall::SetScaling { .. }
                            | RunCall::DeleteService(_)
                            | RunCall::AddIamBinding { .. }
                            | RunCall::RemoveIamBinding { .. }
                    )
                })
                .map(|c| format!("{c:?}")),
        );
        out.extend(
            self.buckets
                .calls()
                .into_iter()
                .filter(|c| {
                    matches!(
                        c,
                        zcd_testkit::BucketsCall::CreateBucket { .. }
                            | zcd_testkit::BucketsCall::SetBucketPolicy { .. }
                    )
                })
                .map(|c| format!("{c:?}")),
        );
        out
    }

    fn paid_number(&self) -> ProjectNumber {
        self.projects.project(&project(PAID)).expect("paid").number
    }

    fn paid_labels(&self) -> Labels {
        self.projects.project(&project(PAID)).expect("paid").labels
    }

    fn paid_state(&self) -> KsState {
        let stored = self
            .objects
            .object(&state_object(self.paid_number()))
            .expect("paid state");
        KsState::parse(&stored.bytes).expect("valid")
    }

    fn progress(&self) -> Progress {
        let stored = self
            .objects
            .object(&progress_location(self.paid_number()))
            .expect("progress object");
        serde_json::from_slice(&stored.bytes).expect("progress")
    }
}

fn step_kinds(plan: &GraduatePlan) -> Vec<String> {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return Vec::new();
    };
    let StageSteps::Create(steps) = &spec.steps else {
        panic!("not a create plan");
    };
    steps.iter().map(|step| step.id().to_string()).collect()
}

fn amount(text: &str) -> Amount {
    text.parse().expect("amount")
}

#[test]
fn the_create_stage_sets_up_the_paid_project_and_a_closed_service() {
    let world = World::new();
    let request = request(manifest(GRADUATE), own());
    let plan = world.plan(&request).expect("plan");
    assert_eq!(
        step_kinds(&plan),
        [
            "create-project",
            "create-link-billing",
            "create-init",
            "create-old-dist",
            "create-prices",
            "create-guard-topic",
            "create-budget",
            "create-guard",
            "create-state",
            "create-mirrors",
            "create-gate",
            "create-spend-cap",
            "create-copy-app-image",
            "create-filter-image",
            "create-service",
            "create-route",
            "create-pointer",
            "create-check",
        ]
    );
    assert!(world.mutations().is_empty(), "{:?}", world.mutations());
    let GraduatePlan::Planned { spec, .. } = &plan else {
        unreachable!()
    };
    let mut shown = spec.cost_lines.clone();
    shown.extend(spec.warnings.iter().cloned());
    shown.extend(spec.steps.describe());
    insta::assert_snapshot!("graduate_create_plan", shown.join("\n"));
    let StageSteps::Create(steps) = &spec.steps else {
        unreachable!()
    };
    let Step::Init { init, .. } = &steps[2] else {
        panic!("init step")
    };
    assert!(
        init.changes.iter().all(|c| !matches!(
            c,
            zcd_core::reconcile::init::InitChange::CreateTopic
                | zcd_core::reconcile::init::InitChange::CreatePushSubscription
                | zcd_core::reconcile::init::InitChange::CreateKillswitchService { .. }
        )),
        "no kill switch of its own while the guard runs in the old project"
    );

    let lines = world.apply(&plan).expect("apply");
    assert_eq!(lines.len(), 18, "{lines:#?}");

    // The project, its labels and billing.
    let labels = world.paid_labels();
    for (key, value) in [
        ("zcd-host", "isolated"),
        ("zcd-app", "shop"),
        ("zcd-graduate", "shop"),
        ("zcd-g2", "passed"),
        ("zcd-ks-level", "0"),
        ("zcd-grad-currency", "eur"),
        ("zcd-grad-ceiling", "2500"),
        ("zcd-grad-on-ceiling", "stop"),
    ] {
        assert_eq!(labels.get(key).map(String::as_str), Some(value), "{key}");
    }
    assert!(
        !labels.contains_key("zcd-purpose"),
        "the test label is gone"
    );
    let info = block_on(zcd_core::ports::BillingApi::billing_info(
        &world.billing,
        &project(PAID),
    ))
    .expect("billing");
    assert_eq!(
        info.account,
        Some(BillingAccountId(PAID_ACCOUNT.into())),
        "linked to its own account"
    );
    assert!(
        block_on(world.run.get_service(&killswitch_service(&project(PAID))))
            .expect("read")
            .is_none(),
        "no kill switch in the paid project"
    );

    // Budget, state, prices, cap.
    let budgets = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(PAID_ACCOUNT.into())),
    )
    .expect("ok");
    let guard_budget = budgets
        .iter()
        .find(|b| b.display_name == budget_display_name(&project(PAID)))
        .expect("guard budget");
    assert_eq!(
        guard_budget.amount,
        Some(Money {
            currency_code: "EUR".into(),
            units: 25,
            nanos: 0
        })
    );
    assert_eq!(guard_budget.threshold_percents, vec![50, 90, 100]);
    assert_eq!(
        guard_budget.pubsub_topic.as_deref(),
        Some("projects/zcd-home-4f2a1c/topics/zcd-ks-budget-shop")
    );
    let state = world.paid_state();
    let graduate = state.graduate.clone().expect("graduate settings");
    assert_eq!(state.schema, 2);
    assert_eq!(state.trip_level, TripLevel::L0, "revived after the gate");
    assert_eq!(graduate.ceiling, amount("25"));
    assert_eq!(graduate.on_ceiling, OnCeiling::Stop);
    assert_eq!(state.hard_stop.mode, HardStopMode::Off);
    assert_eq!(
        guard_budget.name.0.rsplit('/').next(),
        Some(graduate.budget_id.as_str())
    );
    let prices = GraduatePrices::parse(
        &world
            .objects
            .object(&prices_object(world.paid_number()))
            .expect("prices")
            .bytes,
    )
    .expect("valid prices");
    assert_eq!(
        prices.prices_sha256().expect("sha"),
        graduate.prices_sha256,
        "the state names the prices it was planned with"
    );
    assert_eq!(prices.reserve_min, amount("1"));
    let cap = budgets
        .iter()
        .find(|b| b.display_name == spend_cap_display_name(&project(PAID)))
        .expect("spend cap budget");
    assert!(cap.amount.as_ref().is_some_and(|m| m.units > 10));

    // The gate: one test message with the real budget ID.
    let published = world.published();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].attributes["budgetId"], graduate.budget_id);
    assert_eq!(published[0].attributes["zcd_test"], "1");

    // Progress after the bucket existed; the stage is recorded as done.
    let progress = world.progress();
    for id in [
        "create-project",
        "create-gate",
        "create-spend-cap",
        "stage-create-done",
    ] {
        assert!(progress.is_done(id), "{id}: {:?}", progress.done_steps);
    }

    // The app in the paid project: the old image by its source digest, closed, sized by
    // [graduate], routed on the paid project's site, and recorded in the old project.
    let old = block_on(world.run.get_service(&ServiceName {
        project: project(HOME),
        region: "europe-west1".into(),
        service: "shop".into(),
    }))
    .expect("read")
    .expect("old service");
    let digest = old
        .image
        .as_deref()
        .and_then(|i| i.split_once('@'))
        .expect("pinned")
        .1;
    let paid_service = ServiceName {
        project: project(PAID),
        region: "europe-west1".into(),
        service: "shop".into(),
    };
    let service = world.run.service(&paid_service).expect("paid service");
    assert_eq!(
        service
            .labels
            .get("zcd-graduate-private")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        service.labels.get("zcd-project").map(String::as_str),
        Some("shop")
    );
    assert_eq!(
        service.image.as_deref(),
        Some(format!("europe-west1-docker.pkg.dev/{PAID}/zcd-apps/shop@{digest}").as_str()),
        "deployed by the source digest"
    );
    assert!(
        world
            .run
            .iam_members(&paid_service, "roles/run.invoker")
            .is_empty(),
        "no allUsers before the switch stage"
    );
    assert_eq!(
        service.scaling.min_instances, 1,
        "minimum at the service level"
    );
    let template = world.run.template(&paid_service).expect("template");
    assert_eq!(template.min_instances, 0);
    assert_eq!(template.max_instances, 10);
    assert_eq!(
        template.service_account,
        format!("zcd-run@{PAID}.iam.gserviceaccount.com")
    );
    assert!(world.oci.has_manifest(
        &OciRepo {
            host: "europe-west1-docker.pkg.dev".into(),
            path: format!("{PAID}/zcd-apps/shop"),
        },
        digest
    ));
    for owner in [HOME, PAID] {
        let filter = OciRepo {
            host: "us-central1-docker.pkg.dev".into(),
            path: format!("{owner}/zcd-system/maintenance"),
        };
        let tag = zcd_core::reconcile::graduate::filter::FilterSources::embedded()
            .expect("sources")
            .tag();
        assert!(
            world.oci.tag_digest(&filter, &tag).is_some(),
            "filter in {owner}"
        );
    }
    let live = world
        .hosting
        .releases(&SiteId(PAID.into()))
        .last()
        .cloned()
        .expect("released");
    let version = world
        .hosting
        .version(live.version.as_ref().expect("version"))
        .expect("live version");
    assert!(
        format!("{:?}", version.config).contains("\"shop\""),
        "{:?}",
        version.config
    );
    let home_number = world.projects.project(&project(HOME)).expect("home").number;
    let pointer = world
        .objects
        .object(&zcd_core::reconcile::graduate::progress::pointer_location(
            home_number,
            "shop",
        ))
        .expect("pointer");
    let pointer: serde_json::Value = serde_json::from_slice(&pointer.bytes).expect("json");
    assert_eq!(pointer["to_project"], PAID);
    assert_eq!(pointer["stage"], "create");
    assert!(progress.is_done("create-check"));
    assert_eq!(
        world.probe.bearer_urls(),
        ["https://shop-fake.europe-west1.run.app/"]
    );

    // Calls into the paid project before its billing link carried no quota project.
    let routes = world.routes.0.lock().expect("lock").clone();
    assert!(
        routes
            .iter()
            .any(|r| r.for_target(Some(&project(PAID))).is_none())
    );
    assert_eq!(
        routes
            .last()
            .and_then(|r| r.for_target(Some(&project(PAID)))),
        Some(&project(PAID))
    );

    // A repeated plan has nothing to do.
    world.clear_calls();
    assert!(matches!(
        world.plan(&request).expect("plan"),
        GraduatePlan::Nothing { .. }
    ));
    assert!(world.mutations().is_empty());
}

#[test]
fn a_new_ceiling_updates_only_the_budget_state_mirrors_and_cap() {
    let world = World::new();
    world.converge(&request(manifest(GRADUATE), own()));
    // Once the paid project exists the plan takes its billing account: no flag needed.
    let plans = world.converge(&request(manifest("[graduate]\nceiling = 40\n"), None));
    assert_eq!(plans.len(), 1, "{plans:#?}");
    let plan = world
        .plan(&request(manifest("[graduate]\nceiling = 40\n"), None))
        .expect("plan");
    assert!(matches!(plan, GraduatePlan::Nothing { .. }));
    assert_eq!(
        world.paid_state().graduate.expect("graduate").ceiling,
        amount("40")
    );
    assert_eq!(
        world
            .paid_labels()
            .get("zcd-grad-ceiling")
            .map(String::as_str),
        Some("4000")
    );
    assert_eq!(world.published().len(), 1, "the gate does not run again");
    let caps: Vec<_> = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(PAID_ACCOUNT.into())),
    )
    .expect("budgets")
    .into_iter()
    .filter(|b| b.display_name == spend_cap_display_name(&project(PAID)))
    .collect();
    assert_eq!(caps.len(), 1, "the old cap is replaced, not kept");
}

#[test]
fn alert_only_sets_no_spend_cap_and_removes_one() {
    let world = World::new();
    world.converge(&request(manifest(GRADUATE), own()));
    world.converge(&request(
        manifest("[graduate]\nceiling = 25\non_ceiling = \"alert\"\n"),
        own(),
    ));
    let budgets = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(PAID_ACCOUNT.into())),
    )
    .expect("ok");
    assert!(
        !budgets
            .iter()
            .any(|b| b.display_name == spend_cap_display_name(&project(PAID)))
    );
}

#[test]
fn an_interrupted_apply_resumes_from_what_is_missing() {
    type Inject = fn(&World);
    let cases: [(&str, Inject); 7] = [
        ("link billing", |w| {
            w.billing.fail_next(
                |c| matches!(c, BillingCall::LinkBilling { .. }),
                unavailable(),
            )
        }),
        ("budget", |w| {
            w.budgets.fail_next(
                |c| matches!(c, BudgetsCall::CreateBudget { .. }),
                unavailable(),
            )
        }),
        ("prices", |w| {
            w.objects.fail_next(
                |c| matches!(c, StateCall::Write { object, .. } if object.object.ends_with("graduate-prices.json")),
                unavailable(),
            )
        }),
        ("state", |w| {
            w.objects.fail_next(
                |c| matches!(c, StateCall::Write { object, bytes, .. }
                    if object.object == "killswitch/state.json" && String::from_utf8_lossy(bytes).contains("\"graduate\"")),
                unavailable(),
            )
        }),
        ("mirrors", |w| {
            w.projects.fail_next(
                |c| matches!(c, ProjectsCall::SetLabels { labels, .. } if labels.contains_key("zcd-grad-ceiling") && !labels.contains_key("zcd-purpose")),
                unavailable(),
            )
        }),
        ("gate", |w| {
            w.pubsub
                .fail_next(|c| matches!(c, PubSubCall::Publish { .. }), unavailable())
        }),
        ("spend cap", |w| {
            w.budgets.fail_next(
                |c| matches!(c, BudgetsCall::CreateSpendCapBudget { .. }),
                unavailable(),
            )
        }),
    ];
    for (name, inject) in cases {
        let world = World::new();
        let request = request(manifest(GRADUATE), own());
        let plan = world.plan(&request).expect("plan");
        inject(&world);
        assert!(world.apply(&plan).is_err(), "{name}: the apply fails");
        let resumed = world.plan(&request).expect("resume plan");
        let kinds = step_kinds(&resumed);
        assert!(!kinds.is_empty(), "{name}: something is left");
        assert!(
            !kinds.contains(&"create-project".to_owned()),
            "{name}: the project is not made again: {kinds:?}"
        );
        world.apply(&resumed).expect("resumed apply");
        assert!(
            matches!(
                world.plan(&request).expect("plan"),
                GraduatePlan::Nothing { .. }
            ),
            "{name}: done after the resume"
        );
        assert_eq!(world.published().len(), 1, "{name}: one test message");
        assert!(world.progress().is_done("stage-create-done"), "{name}");
    }
}

fn unavailable() -> PortError {
    PortError::Unavailable {
        message: "connection reset".into(),
    }
}

/// Every refusal comes before any change in Google Cloud.
#[test]
fn refusals_change_nothing() {
    let shared_with_own = Some(BillingChoice::Own(BillingAccountId(OLD_ACCOUNT.into())));
    type Setup = Box<dyn Fn(&World)>;
    let cases: Vec<(&str, GraduateRequest, Setup, &str)> = vec![
        (
            "no graduate table",
            request(manifest(""), own()),
            Box::new(|_| {}),
            "no [graduate] table",
        ),
        (
            "no billing flag",
            request(manifest(GRADUATE), None),
            Box::new(|_| {}),
            "--billing-account",
        ),
        (
            "the old project's account",
            request(manifest(GRADUATE), shared_with_own),
            Box::new(|_| {}),
            "--share-billing-account",
        ),
        (
            "unlink without consent",
            request(
                manifest("[graduate]\nceiling = 25\non_ceiling = \"unlink\"\n"),
                own(),
            ),
            Box::new(|_| {}),
            "--accept-hard-stop=shop",
        ),
        (
            "too many decimals for the currency",
            request(manifest("[graduate]\nceiling = 25.125\n"), own()),
            Box::new(|_| {}),
            "graduate.ceiling",
        ),
        (
            "ceiling too low",
            request(manifest("[graduate]\nceiling = 5\n"), own()),
            Box::new(|_| {}),
            "the ceiling must be at least",
        ),
        (
            "missing permission",
            request(manifest(GRADUATE), own()),
            Box::new(|w: &World| {
                w.billing.fail_next(
                    |c| matches!(c, BillingCall::TestAccountPermissions { .. }),
                    PortError::PermissionDenied {
                        message: "denied".into(),
                    },
                )
            }),
            "denied",
        ),
        (
            "old project's hard stop on",
            request(manifest(GRADUATE), own()),
            Box::new(|w: &World| {
                let number = w.projects.project(&project(HOME)).expect("home").number;
                let at = state_object(number);
                let mut state =
                    KsState::parse(&w.objects.object(&at).expect("state").bytes).expect("state");
                state.hard_stop.mode = HardStopMode::On;
                w.objects
                    .put(&at, &state.to_canonical_bytes().expect("encode"));
            }),
            "hard stop",
        ),
    ];
    for (name, request, setup, expected) in cases {
        let world = World::new();
        setup(&world);
        world.clear_calls();
        let err = world.plan(&request).expect_err(name);
        assert!(
            err.to_string().contains(expected),
            "{name}: {err} (expected `{expected}`)"
        );
        assert!(
            !err.to_string().contains(PAID_ACCOUNT),
            "{name}: the account is masked: {err}"
        );
        assert!(
            world.mutations().is_empty(),
            "{name}: {:?}",
            world.mutations()
        );
        assert_eq!(err.exit_code(), 1, "{name}");
    }
}

/// The old project's hard stop is checked again at apply: one turned on after the plan stops the
/// apply before any change.
#[test]
fn an_old_hard_stop_turned_on_after_the_plan_refuses_the_apply() {
    let world = World::new();
    let plan = world
        .plan(&request(manifest(GRADUATE), own()))
        .expect("plan");
    let number = world.projects.project(&project(HOME)).expect("home").number;
    let at = state_object(number);
    let mut state =
        KsState::parse(&world.objects.object(&at).expect("state").bytes).expect("state");
    state.hard_stop.mode = HardStopMode::On;
    world
        .objects
        .put(&at, &state.to_canonical_bytes().expect("encode"));
    world.clear_calls();
    let err = world.apply(&plan).expect_err("refused");
    assert!(err.to_string().contains("hard stop"), "{err}");
    assert!(world.mutations().is_empty(), "{:?}", world.mutations());
}

#[test]
fn a_tripped_old_project_refuses_with_exit_20() {
    let world = World::new();
    let service = killswitch_service(&project(HOME));
    let mut found = block_on(world.run.get_service(&service))
        .expect("read")
        .expect("kill switch");
    found.labels.insert(LABEL_KS_LEVEL.into(), "50".into());
    block_on(world.run.set_labels(&service, &found.labels)).expect("label");
    world.clear_calls();
    let err = world
        .plan(&request(manifest(GRADUATE), own()))
        .expect_err("tripped");
    assert_eq!(err.exit_code(), 20, "{err}");
    assert!(world.mutations().is_empty());
}

#[test]
fn sharing_the_account_warns_about_the_free_tier() {
    let world = World::new();
    let plan = world
        .plan(&request(manifest(GRADUATE), Some(BillingChoice::Shared)))
        .expect("plan");
    let GraduatePlan::Planned { spec, .. } = plan else {
        panic!("planned")
    };
    let warning = spec
        .warnings
        .iter()
        .find(|w| w.contains("free tier"))
        .expect("free tier warning");
    assert!(warning.contains("…-0000"), "{warning}");
    assert!(warning.contains("1460%"), "{warning}");
}

#[test]
fn a_guard_that_never_answers_stops_the_gate_and_resume_retries_it() {
    let mut world = World::new();
    world.guard_answers = false;
    let request = request(manifest(GRADUATE), own());
    let plan = world.plan(&request).expect("plan");
    let err = world.apply(&plan).expect_err("no guard");
    assert!(err.to_string().contains("did not mirror level 50"), "{err}");
    assert!(world.paid_labels().contains_key("zcd-purpose"));
    world.guard_answers = true;
    let resumed = world.plan(&request).expect("resume");
    assert_eq!(
        step_kinds(&resumed),
        [
            "create-gate",
            "create-spend-cap",
            "create-copy-app-image",
            "create-filter-image",
            "create-service",
            "create-route",
            "create-pointer",
            "create-check",
        ]
    );
    world.apply(&resumed).expect("apply");
    assert_eq!(
        world.paid_labels().get("zcd-g2").map(String::as_str),
        Some("passed")
    );
}

#[test]
fn an_edited_plan_cannot_set_up_more_than_the_stage_does() {
    let world = World::new();
    let plan = world
        .plan(&request(manifest(GRADUATE), own()))
        .expect("plan");
    let GraduatePlan::Planned { stored, .. } = &plan else {
        panic!("planned")
    };
    let mut loaded = zcd_core::plan::load_plan(&world.plans, &stored.id).expect("load");
    let PlanBody::Graduate(spec) = &mut loaded.body else {
        panic!("graduate")
    };
    let StageSteps::Create(steps) = &mut spec.steps else {
        panic!("create")
    };
    let Step::Project { labels, .. } = &mut steps[0] else {
        panic!("project step")
    };
    labels.insert("zcd-purpose".into(), "test".into());
    let edited = zcd_core::plan::store_plan(
        &loaded.project,
        loaded.body.clone(),
        zcd_core::plan::StateSnapshot::of(&"x").expect("snapshot"),
        &world.plans,
        world.clock.now(),
    )
    .expect("store");
    let guard = Guard { world: &world };
    let err = block_on(apply_graduate(
        world.ports(&guard),
        &world.plans,
        &edited.id,
        None,
        world.clock.now(),
    ))
    .expect_err("refused");
    assert!(err.to_string().contains("not one zcd made"), "{err}");
    assert!(world.mutations().is_empty());
}

#[test]
fn the_plan_reads_traffic_of_the_old_project_into_the_ceiling() {
    let world = World::new();
    // 300 GiB of Hosting egress in 30 days: well over the free amount.
    world
        .monitoring
        .set_hosting_sent_bytes(&project(HOME), 300 * (1 << 30));
    let err = world
        .plan(&request(manifest(GRADUATE), own()))
        .expect_err("the reserve grows past the ceiling");
    assert!(err.to_string().contains("reserve"), "{err}");
}

/// A later `zcd init` of the paid project keeps it without a kill switch of its own: its guard
/// runs in the old project.
#[test]
fn a_repeated_init_of_the_paid_project_sets_up_no_kill_switch_there() {
    let world = World::new();
    world.converge(&request(manifest(GRADUATE), own()));
    let request = InitRequest {
        project: Some(project(PAID)),
        isolated: Some("shop".into()),
        new_project_suffix: "9b8c7d".into(),
        ..InitRequest::default()
    };
    let plan = block_on(plan_init(
        world.init_ports(),
        &request,
        &world.sources,
        &world.dist,
        &world.plans,
        world.clock.now(),
    ))
    .expect("init plan");
    use zcd_core::reconcile::init::InitChange;
    let guard_changes: Vec<&InitChange> = plan
        .spec
        .changes
        .iter()
        .filter(|change| {
            matches!(
                change,
                InitChange::CreateKillswitchService { .. }
                    | InitChange::CreateTopic
                    | InitChange::CreatePushSubscription
                    | InitChange::GrantKillswitchInvoker { .. }
                    | InitChange::CreateBudget
                    | InitChange::UpdateBudget { .. }
            )
        })
        .collect();
    assert!(guard_changes.is_empty(), "{guard_changes:?}");
    assert!(
        plan.notes
            .iter()
            .any(|note| note.contains("guard runs in the app's old project")),
        "{:?}",
        plan.notes
    );
}

/// The guard of the paid project runs in the old project: its own account, a role on the paid
/// project, an internal service of the kill-switch image that targets the paid project, and the
/// push subscription of the topic the paid project's budget notifies.
#[test]
fn the_guard_runs_in_the_old_project_with_rights_on_the_paid_one() {
    use zcd_core::ks_guard::guard_service;
    use zcd_core::ks_state::state_bucket;
    use zcd_core::ports::{EnvValue, IamApi, Ingress, ProjectsApi, ServiceAccountName};
    use zcd_core::reconcile::graduate::create::{
        guard_account, guard_permissions, guard_role, guard_subscription,
    };
    let world = World::new();
    let request = request(manifest(GRADUATE), own());
    world.converge(&request);
    let (home, paid) = (project(HOME), project(PAID));
    let account = guard_account(&home, "shop");
    assert_eq!(account.account_id, "zcd-ksg-8d9001d32c6a703d95921a");
    assert!(
        block_on(world.iam.get_service_account(&account))
            .expect("read")
            .is_some()
    );
    let member = account.member();

    // The service.
    let name = guard_service(&home, "shop");
    let service = world.run.service(&name).expect("guard service");
    assert_eq!(name.region, "us-central1");
    assert_eq!(service.ingress, Ingress::Internal);
    let summary = block_on(world.run.template_summary(&name))
        .expect("read")
        .expect("template");
    assert_eq!(summary.service_account, Some(account.email()));
    assert!(
        summary
            .image
            .as_deref()
            .is_some_and(|image| image.contains("/zcd-home-4f2a1c/zcd-system/killswitch:src-")),
        "{:?}",
        summary.image
    );
    let env: Vec<(String, String)> = summary
        .env
        .iter()
        .map(|var| match &var.value {
            EnvValue::Literal(value) => (var.name.clone(), value.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        env,
        vec![
            (
                "ZCD_STATE_BUCKET".to_owned(),
                state_bucket(world.paid_number())
            ),
            ("ZCD_TARGET_PROJECT".to_owned(), PAID.to_owned()),
        ]
    );
    let push = ServiceAccountName {
        project: home.clone(),
        account_id: "zcd-ks-push".into(),
    };
    assert_eq!(
        block_on(RunApi::iam_members(&world.run, &name, "roles/run.invoker")).expect("read"),
        vec![push.member()]
    );

    // The topic and its push subscription.
    let subscription = world
        .pubsub
        .subscription(&guard_subscription(&home, "shop"))
        .expect("subscription");
    assert_eq!(subscription.topic, Some(world.guard_topic()));
    let config = subscription.push.expect("push");
    assert_eq!(Some(config.endpoint.clone()), service.uri);
    assert_eq!(config.oidc_service_account, Some(push.email()));

    // Its rights on the paid project.
    let role = world.iam.role(&guard_role(&paid)).expect("guard role");
    assert_eq!(role.spec.permissions, guard_permissions());
    let policy = block_on(world.projects.get_iam_policy(&paid)).expect("policy");
    for role in [
        guard_role(&paid).role(),
        "roles/billing.projectManager".to_owned(),
    ] {
        assert!(policy.has_member(&role, &member), "{role}");
    }
    // The traffic tripwire reads metrics through its custom role; no broader monitoring role.
    assert!(role.spec.permissions.contains("monitoring.timeSeries.list"));
    assert!(!policy.has_member("roles/monitoring.viewer", &member));
    for runtime in ["zcd-run", "zcd-run-preview"] {
        let policy = block_on(world.iam.get_service_account_policy(&ServiceAccountName {
            project: paid.clone(),
            account_id: runtime.into(),
        }))
        .expect("policy");
        assert!(
            policy.has_member("roles/iam.serviceAccountUser", &member),
            "{runtime}"
        );
    }
    let bucket = world
        .buckets
        .bucket_policy(&state_bucket(world.paid_number()))
        .expect("bucket policy");
    assert!(bucket.has_member("roles/storage.objectAdmin", &member));
    assert!(
        world.run.service(&killswitch_service(&paid)).is_none(),
        "no kill-switch service in the paid project"
    );

    // The gate went through the guard's topic; a repeated plan changes nothing.
    assert_eq!(world.published().len(), 1);
    assert_eq!(
        world.pubsub.published(&world.guard_topic()).len(),
        1,
        "the test message went to the guard"
    );
    world.clear_calls();
    assert!(matches!(
        world.plan(&request).expect("plan"),
        GraduatePlan::Nothing { .. }
    ));
    assert!(world.mutations().is_empty(), "{:?}", world.mutations());
}

/// Once the old project runs the guard, its hard stop is refused: an unlink would stop the guard
/// with everything else.
#[test]
fn the_old_project_refuses_a_hard_stop_once_it_runs_the_guard() {
    use zcd_core::reconcile::init::InitError;
    let world = World::new();
    world.converge(&request(manifest(GRADUATE), own()));
    let consent = InitRequest {
        project: Some(project(HOME)),
        accept_hard_stop: Some(project(HOME)),
        new_project_suffix: "4f2a1c".into(),
        ..InitRequest::default()
    };
    let err = block_on(plan_init(
        world.init_ports(),
        &consent,
        &world.sources,
        &world.dist,
        &world.plans,
        world.clock.now(),
    ))
    .expect_err("refused");
    assert!(matches!(err, InitError::HardStopGuard { .. }), "{err}");
    assert!(err.to_string().contains("zcd-ks-shop"), "{err}");
}

/// A guard that never answers stops the gate whichever its step, and an interrupted guard step
/// resumes with only what is left.
#[test]
fn an_interrupted_guard_step_resumes_with_what_is_missing() {
    let world = World::new();
    let request = request(manifest(GRADUATE), own());
    let plan = world.plan(&request).expect("plan");
    world.run.fail_next(
        |c| matches!(c, RunCall::CreateService { name, .. } if name.service == "zcd-ks-shop"),
        unavailable(),
    );
    let err = world.apply(&plan).expect_err("guard service fails");
    assert!(err.to_string().contains("create-guard"), "{err}");
    let resumed = world.plan(&request).expect("resume");
    let GraduatePlan::Planned { spec, .. } = &resumed else {
        panic!("planned")
    };
    let StageSteps::Create(steps) = &spec.steps else {
        panic!("create")
    };
    let Some(Step::Guard { changes, .. }) = steps.iter().find(|s| matches!(s, Step::Guard { .. }))
    else {
        panic!("guard step: {:?}", step_kinds(&resumed))
    };
    use zcd_core::reconcile::graduate::create::GuardChange;
    assert_eq!(
        changes,
        &vec![
            GuardChange::CreateService,
            GuardChange::GrantInvoker,
            GuardChange::CreateSubscription
        ],
        "the account and its roles are there already"
    );
    world.apply(&resumed).expect("resumed");
    assert!(matches!(
        world.plan(&request).expect("plan"),
        GraduatePlan::Nothing { .. }
    ));
}

/// Google refuses a budget whose topic is in another project: the paid project gets a kill
/// switch of its own, the budget notifies its topic, the gate runs through it, and the reserve
/// grows by what the paused guard would no longer stop until the 1st.
#[test]
fn a_refused_cross_project_topic_moves_the_guard_into_the_paid_project() {
    use zcd_core::ks_guard::guard_service;
    use zcd_core::reconcile::graduate::create::GuardPlacement;
    use zcd_core::reconcile::init::InitChange;
    let world = World::new();
    // 20 GiB of Hosting egress in 30 days: more than the free amount.
    world
        .monitoring
        .set_hosting_sent_bytes(&project(HOME), 20 * (1 << 30));
    let request = request(manifest(GRADUATE), own());
    let plan = world.plan(&request).expect("plan");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned")
    };
    let normal_cost = spec.cost_lines[0].clone();
    // Stop after the project exists, so the fake knows its number.
    world.billing.fail_next(
        |c| matches!(c, BillingCall::LinkBilling { .. }),
        unavailable(),
    );
    assert!(world.apply(&plan).is_err());
    world
        .budgets
        .refuse_cross_project_topic(world.paid_number(), project(PAID));
    let resumed = world.plan(&request).expect("resume");
    let err = world.apply(&resumed).expect_err("the budget is refused");
    let text = err.to_string();
    assert!(text.contains("zcd-ks-guard=in-project"), "{text}");
    assert!(text.contains("create-budget"), "{text}");
    assert_eq!(
        world.paid_labels().get("zcd-ks-guard").map(String::as_str),
        Some("in-project")
    );

    let fallback = world.plan(&request).expect("fallback plan");
    let kinds = step_kinds(&fallback);
    assert!(
        !kinds.iter().any(|k| k.starts_with("create-guard")),
        "{kinds:?}"
    );
    let GraduatePlan::Planned { spec, .. } = &fallback else {
        panic!("planned")
    };
    let StageSteps::Create(steps) = &spec.steps else {
        panic!("create")
    };
    let Some(Step::Init { init, placement }) =
        steps.iter().find(|s| matches!(s, Step::Init { .. }))
    else {
        panic!("init step: {kinds:?}")
    };
    assert_eq!(*placement, GuardPlacement::PaidProject);
    type Wanted = fn(&InitChange) -> bool;
    let wanted: [(&str, Wanted); 3] = [
        ("kill-switch service", |c| {
            matches!(c, InitChange::CreateKillswitchService { .. })
        }),
        ("topic", |c| matches!(c, InitChange::CreateTopic)),
        ("push subscription", |c| {
            matches!(c, InitChange::CreatePushSubscription)
        }),
    ];
    for (what, found) in wanted {
        assert!(init.changes.iter().any(found), "{what}: {:?}", init.changes);
    }
    assert_ne!(spec.cost_lines[0], normal_cost, "the reserve grew");
    assert!(
        spec.cost_lines
            .iter()
            .any(|line| line.contains("the reserve includes") && line.contains("31 days")),
        "{:?}",
        spec.cost_lines
    );
    assert!(
        spec.warnings
            .iter()
            .any(|w| w.contains("the guard runs inside")),
        "{:?}",
        spec.warnings
    );
    world.apply(&fallback).expect("fallback apply");
    world.converge(&request);

    // The budget notifies the paid project's own topic; its kill switch answered the gate.
    let budgets = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(PAID_ACCOUNT.into())),
    )
    .expect("budgets");
    let guard_budget = budgets
        .iter()
        .find(|b| b.display_name == budget_display_name(&project(PAID)))
        .expect("guard budget");
    assert_eq!(
        guard_budget.pubsub_topic.as_deref(),
        Some("projects/zcd-shop-9b8c7d/topics/zcd-ks-budget")
    );
    assert!(
        world
            .run
            .service(&killswitch_service(&project(PAID)))
            .is_some()
    );
    assert!(
        world
            .run
            .service(&guard_service(&project(HOME), "shop"))
            .is_none()
    );
    assert_eq!(world.pubsub.published(&world.paid_topic()).len(), 1);
    assert_eq!(
        world.paid_labels().get("zcd-g2").map(String::as_str),
        Some("passed")
    );
    assert_eq!(world.paid_state().trip_level, TripLevel::L0);
    world.clear_calls();
    assert!(matches!(
        world.plan(&request).expect("plan"),
        GraduatePlan::Nothing { .. }
    ));
    assert!(world.mutations().is_empty(), "{:?}", world.mutations());
}

// ---------------------------------------------------------------------------------------------
// The app's resources in the paid project
// ---------------------------------------------------------------------------------------------

fn sku(id: &str, description: &str, unit: &str, price: &str, region: &str) -> Sku {
    Sku {
        sku_id: id.into(),
        description: description.into(),
        usage_unit: unit.into(),
        unit_price: money("EUR", price),
        regions: vec![region.into()],
    }
}

fn recipe_manifest(recipe: &str, extra: &str) -> Manifest {
    Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"shop\"\nrecipe = \"{recipe}\"\nproject = \"{HOME}\"\n\n{extra}"
    ))
    .expect("manifest")
}

fn secret(project_id: &str, id: &str) -> zcd_core::ports::SecretName {
    zcd_core::ports::SecretName {
        project: project(project_id),
        secret: id.into(),
    }
}

/// Every step after the spend cap prints what it adds per month.
fn assert_priced(plan: &GraduatePlan) {
    let GraduatePlan::Planned { spec, .. } = plan else {
        panic!("nothing planned");
    };
    let StageSteps::Create(steps) = &spec.steps else {
        panic!("not a create plan");
    };
    let start = steps
        .iter()
        .position(|step| step.id().as_str() == "create-spend-cap")
        .map_or(0, |at| at + 1);
    for step in &steps[start..] {
        let text = step.describe();
        assert!(
            text.contains("per month") || text.ends_with("no monthly cost"),
            "{text}"
        );
    }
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

#[test]
fn a_static_app_moves_with_its_secrets_preview_and_new_domain() {
    let world = World::new();
    // The old project: the preview and three secrets of the app, one without an enabled
    // version.
    let preview_repo = OciRepo {
        host: "europe-west1-docker.pkg.dev".into(),
        path: format!("{HOME}/zcd-apps-preview/shop-preview"),
    };
    let preview_digest = world.oci.put_image(&preview_repo, "p1", &["overlay"]);
    block_on(world.run.create_service(
        &ServiceName {
            project: project(HOME),
            region: "europe-west1".into(),
            service: "shop-preview".into(),
        },
        &NewService {
            template: RevisionTemplate {
                revision: None,
                image: format!(
                    "{}/{}@{preview_digest}",
                    preview_repo.host, preview_repo.path
                ),
                port: 8081,
                memory: "256Mi".into(),
                cpu: 1,
                min_instances: 0,
                max_instances: 2,
                concurrency: None,
                request_timeout: None,
                service_account: format!("zcd-run-preview@{HOME}.iam.gserviceaccount.com"),
                env: Vec::new(),
                labels: Labels::new(),
                vpc_egress: None,
                cloudsql_instances: Vec::new(),
                sidecars: Vec::new(),
            },
            ingress: Ingress::All,
            labels: [("zcd-project".to_owned(), "shop".to_owned())].into(),
        },
    ))
    .expect("old preview");
    let key = zcd_core::reconcile::app_secrets::app_secret_id("shop", "API_KEY");
    world.secrets.insert_secret(
        &secret(HOME, &key),
        zcd_core::reconcile::app_secrets::app_secret_labels("shop"),
        Default::default(),
        Some(SecretValue::new(b"old-key".to_vec())),
    );
    world
        .secrets
        .push_version(&secret(HOME, &key), SecretValue::new(b"new-key".to_vec()));
    let preview_secret = zcd_core::preview::preview_secret_id("shop");
    world.secrets.insert_secret(
        &secret(HOME, &preview_secret),
        [("zcd-project".to_owned(), "shop".to_owned())].into(),
        Default::default(),
        Some(SecretValue::new(b"preview:$5$hash".to_vec())),
    );
    let legacy = zcd_core::reconcile::app_secrets::app_secret_id("shop", "LEGACY");
    world.secrets.insert_secret(
        &secret(HOME, &legacy),
        zcd_core::reconcile::app_secrets::app_secret_labels("shop"),
        Default::default(),
        Some(SecretValue::new(b"gone".to_vec())),
    );
    world.secrets.set_state(
        &zcd_core::ports::SecretVersionName {
            secret: secret(HOME, &legacy),
            version: "1".into(),
        },
        zcd_core::ports::SecretVersionState::Disabled,
    );
    world.clear_calls();
    let manifest = manifest(
        "[secrets]\nnames = [\"API_KEY\"]\n\n[preview]\nbranch = \"preview\"\n\n[graduate]\nceiling \
         = 25\ndomain = \"shop.example.com\"\n",
    );
    let request = request(manifest, own());
    let plan = world.plan(&request).expect("plan");
    let kinds = step_kinds(&plan);
    for id in [
        "create-runtime-account",
        "create-copy-app-image",
        "create-filter-image",
        "create-secrets",
        "create-service",
        "create-copy-preview-image",
        "create-preview",
        "create-route",
        "create-preview-route",
        "create-domain",
        "create-pointer",
        "create-check",
    ] {
        assert!(kinds.iter().any(|kind| kind == id), "{id}: {kinds:?}");
    }
    assert_priced(&plan);
    let text = plan_text(&plan);
    assert!(
        text.contains("zcd-shop-LEGACY of zcd-home-4f2a1c has no enabled version"),
        "{text}"
    );
    assert!(
        !text.contains("new-key") && !text.contains("old-key"),
        "{text}"
    );
    world.apply(&plan).expect("apply");

    // The secrets: the newest enabled version, its value never printed, the disabled one not
    // copied, each readable by its runtime account.
    let copied = world
        .secrets
        .payload(&zcd_core::ports::SecretVersionName {
            secret: secret(PAID, &key),
            version: "1".into(),
        })
        .expect("copied");
    assert_eq!(copied.expose(), b"new-key");
    assert_eq!(
        world
            .secrets
            .annotations(&secret(PAID, &key))
            .expect("annotations")
            .get("zcd-copied-from")
            .map(String::as_str),
        Some(format!("projects/{HOME}/secrets/{key}/versions/2").as_str())
    );
    let own_account = zcd_core::reconcile::app_account::app_runtime_account(&project(PAID), "shop");
    assert!(
        world
            .secrets
            .accessors(&secret(PAID, &key))
            .contains(&own_account.member())
    );
    assert!(
        world
            .secrets
            .accessors(&secret(PAID, &preview_secret))
            .contains(
                &zcd_core::ports::ServiceAccountName {
                    project: project(PAID),
                    account_id: "zcd-run-preview".into(),
                }
                .member()
            )
    );
    assert!(
        block_on(zcd_core::ports::SecretsApi::get_secret(
            &world.secrets,
            &secret(PAID, &legacy)
        ))
        .expect("read")
        .is_none(),
        "a secret without an enabled version is not copied"
    );

    // The app's own account: the guard and the paid kill-switch account may act as it.
    let policy = world
        .iam
        .account_policy(&own_account)
        .expect("account policy");
    let guard = zcd_core::reconcile::graduate::create::guard_account(&project(HOME), "shop");
    assert!(policy.has_member("roles/iam.serviceAccountUser", &guard.member()));

    // The service runs as it, with the copied secret pinned.
    let paid_service = ServiceName {
        project: project(PAID),
        region: "europe-west1".into(),
        service: "shop".into(),
    };
    let template = world.run.template(&paid_service).expect("template");
    assert_eq!(template.service_account, own_account.email());
    assert!(
        format!("{:?}", template.env).contains("API_KEY"),
        "{:?}",
        template.env
    );

    // The preview: the old overlay by its digest, public behind its password; its route.
    let preview = world
        .run
        .service(&ServiceName {
            project: project(PAID),
            region: "europe-west1".into(),
            service: "shop-preview".into(),
        })
        .expect("preview");
    assert_eq!(
        preview.image.as_deref(),
        Some(
            format!(
                "europe-west1-docker.pkg.dev/{PAID}/zcd-apps-preview/shop-preview@{preview_digest}"
            )
            .as_str()
        )
    );
    assert!(!preview.labels.contains_key("zcd-graduate-private"));
    assert!(
        !world
            .hosting
            .releases(&SiteId(format!("{PAID}-preview")))
            .is_empty(),
        "the preview site is routed"
    );

    // The new domain exists on the paid project's site (its certificate starts now).
    let domain = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &SiteId(PAID.into()),
        "shop.example.com",
    ))
    .expect("read");
    assert!(domain.is_some(), "custom domain created");

    // The only waits: the kill-switch gate and the new domain's certificate record.
    let pauses = world.pauses.lock().expect("lock").clone();
    assert!(
        pauses
            .iter()
            .all(|p| p.contains("guard to mirror") || p.contains("certificate record")),
        "{pauses:?}"
    );
    let again = world.plan(&request).expect("plan again");
    assert!(
        matches!(again, GraduatePlan::Nothing { .. }),
        "{:?}",
        step_kinds(&again)
    );

    // A newer value in the old project is copied again. An apply cut right after that copy
    // added its version: the next one uses that version instead of adding a second copy.
    world
        .secrets
        .push_version(&secret(HOME, &key), SecretValue::new(b"newer-key".to_vec()));
    let plan = world.plan(&request).expect("plan the new copy");
    assert!(
        step_kinds(&plan)
            .iter()
            .any(|kind| kind == "create-secrets")
    );
    let cut = key.clone();
    world.secrets.fail_next(
        move |call| {
            matches!(call, zcd_testkit::SecretsCall::MergeAnnotations { name, .. }
                if name.secret == cut)
        },
        unavailable(),
    );
    world.apply(&plan).expect_err("cut after the copy");
    let plan = world.plan(&request).expect("plan again");
    world.apply(&plan).expect("apply");
    let copies = block_on(zcd_core::ports::SecretsApi::list_versions(
        &world.secrets,
        &secret(PAID, &key),
    ))
    .expect("versions")
    .into_iter()
    .filter(|v| {
        v.state == zcd_core::ports::SecretVersionState::Enabled
            && world
                .secrets
                .payload(&v.name)
                .is_some_and(|p| p.expose() == b"newer-key")
    })
    .count();
    assert_eq!(copies, 1, "one enabled copy of the newer value");
}

#[test]
fn a_firestore_app_gets_its_database_and_prices_its_operations() {
    let mut world = World::new();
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
    world.monitoring.set_firestore_ops(
        &project(HOME),
        zcd_core::ports::FirestoreMeter::Reads,
        30_000_000,
    );
    world.probe.set_bearer_response(
        "https://shop-fake.europe-west1.run.app/health",
        zcd_testkit::http_response(200, &[]),
    );
    let request = request(recipe_manifest("api-firestore", GRADUATE), own());
    let plan = world.plan(&request).expect("plan");
    let kinds = step_kinds(&plan);
    for id in [
        "create-runtime-account",
        "create-database",
        "create-service",
        "create-check",
    ] {
        assert!(kinds.iter().any(|kind| kind == id), "{id}: {kinds:?}");
    }
    assert_priced(&plan);
    let text = plan_text(&plan);
    // F: 1 GiB of storage; the reads of the last 30 days (9.43 EUR a month at 730 hours) go into the reserve
    // (1.5 times that).
    assert!(text.contains("fixed 0.17 EUR"), "{text}");
    assert!(text.contains("reserve 14.15 EUR"), "{text}");
    world.apply(&plan).expect("apply");
    let created = world
        .firestore
        .database(&project(PAID), "(default)")
        .expect("database");
    assert_eq!(created.location, "eur3");
    let policy = block_on(zcd_core::ports::ProjectsApi::get_iam_policy(
        &world.projects,
        &project(PAID),
    ))
    .expect("policy");
    let own_account = zcd_core::reconcile::app_account::app_runtime_account(&project(PAID), "shop");
    assert!(policy.has_member("roles/datastore.viewer", &own_account.member()));
    assert!(!policy.has_member("roles/datastore.user", &own_account.member()));
    let template = world
        .run
        .template(&ServiceName {
            project: project(PAID),
            region: "europe-west1".into(),
            service: "shop".into(),
        })
        .expect("template");
    assert!(
        format!("{:?}", template.env).contains(PAID),
        "the paid project's Firestore"
    );
    assert_eq!(
        world.probe.bearer_urls(),
        ["https://shop-fake.europe-west1.run.app/health"]
    );
    assert!(matches!(
        world.plan(&request).expect("again"),
        GraduatePlan::Nothing { .. }
    ));
}

#[test]
fn a_cloud_sql_app_gets_its_instance_and_roles_but_no_service_yet() {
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
            sku(
                "S-X",
                "Cloud SQL for PostgreSQL: Zonal - Micro instance in Iowa",
                "h",
                "0.0105",
                "us-central1",
            ),
        ],
    );
    world.registry = FakeRegistry::new().with_tag(
        zcd_core::ports::PublicImage {
            registry: "docker.io".into(),
            repository: "library/postgres".into(),
            tag: "17-alpine".into(),
        },
        &format!("sha256:{}", "b".repeat(64)),
    );
    world.run_jobs.script(|_| {
        zcd_testkit::ScriptedExecution::ends(zcd_core::ports::ExecutionOutcome::Succeeded)
            .with_log(&["zcd-pg roles-done"])
    });
    // The Neon connection string stays in the old project.
    let neon = zcd_core::reconcile::neon::database_secret(&project(HOME), "shop");
    world.secrets.insert_secret(
        &neon,
        zcd_core::reconcile::neon::database_labels("shop"),
        Default::default(),
        Some(SecretValue::new(b"postgresql://neon".to_vec())),
    );
    let request = request(
        recipe_manifest(
            "api-neon",
            "[graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n",
        ),
        own(),
    );
    let plan = world.plan(&request).expect("plan");
    let kinds = step_kinds(&plan);
    for id in [
        "create-runtime-account",
        "create-database",
        "create-database-roles",
        "create-copy-app-image",
        "create-pointer",
    ] {
        assert!(kinds.iter().any(|kind| kind == id), "{id}: {kinds:?}");
    }
    for id in [
        "create-service",
        "create-route",
        "create-check",
        "create-secrets",
    ] {
        assert!(!kinds.iter().any(|kind| kind == id), "{id}: {kinds:?}");
    }
    assert_priced(&plan);
    let text = plan_text(&plan);
    // F: 730 h × 0.0096 + 10 GB × 0.083 + 1 GiB × 0.074.
    assert!(text.contains("fixed 7.92 EUR"), "{text}");
    assert!(text.contains("POSTGRES_17"), "{text}");
    assert!(text.contains("created in the data stage"), "{text}");
    world.apply(&plan).expect("apply");

    let name = zcd_core::reconcile::graduate::create::sql_instance_name(&project(PAID), "shop");
    let instance = world.cloudsql.instance(&name).expect("instance");
    assert!(!instance.storage_auto_resize);
    assert!(instance.deletion_protection && instance.backups);
    assert_eq!(instance.disk_kind, zcd_core::ports::SqlDiskKind::Hdd);
    assert!(world.cloudsql.user_password(&name, "postgres").is_some());
    // The roles job reads both passwords from Secret Manager, never from its spec.
    let job = world
        .run_jobs
        .calls()
        .into_iter()
        .find_map(|call| match call {
            zcd_testkit::RunJobsCall::UpsertJob { spec, .. } => Some(*spec),
            _ => None,
        })
        .expect("roles job ran");
    assert_eq!(
        job.cloudsql_instances,
        std::slice::from_ref(&instance.connection_name)
    );
    for var in &job.env {
        if var.name == "PGPASSWORD" || var.name == "ZCD_APP_PASSWORD" {
            assert!(
                matches!(var.value, zcd_core::ports::EnvValue::Secret { .. }),
                "{var:?}"
            );
        }
    }
    let url = world
        .secrets
        .payload(&zcd_core::ports::SecretVersionName {
            secret: zcd_core::reconcile::neon::database_secret(&project(PAID), "shop"),
            version: "1".into(),
        })
        .expect("connection string");
    let url = String::from_utf8(url.expose().to_vec()).expect("utf-8");
    assert!(
        url.ends_with(&format!(
            "@/app?host=/cloudsql/{}",
            instance.connection_name
        )),
        "the new database, not Neon"
    );
    let policy = block_on(zcd_core::ports::ProjectsApi::get_iam_policy(
        &world.projects,
        &project(PAID),
    ))
    .expect("policy");
    let own_account = zcd_core::reconcile::app_account::app_runtime_account(&project(PAID), "shop");
    assert!(policy.has_member("roles/cloudsql.client", &own_account.member()));
    // The roles job runs as an account of its own; the app's account never reads the admin's
    // password, only the job's account does.
    let job_account = zcd_core::reconcile::graduate::create::job_account(&project(PAID), "shop");
    assert_eq!(job.service_account, job_account.email());
    let admin = zcd_core::reconcile::graduate::create::admin_secret(&project(PAID), "shop");
    let readers = block_on(zcd_core::ports::SecretsApi::get_secret_policy(
        &world.secrets,
        &admin,
    ))
    .expect("admin secret policy");
    let accessor = "roles/secretmanager.secretAccessor";
    assert!(!readers.has_member(accessor, &own_account.member()));
    assert!(readers.has_member(accessor, &job_account.member()));
    assert!(
        world
            .run
            .service(&ServiceName {
                project: project(PAID),
                region: "europe-west1".into(),
                service: "shop".into(),
            })
            .is_none(),
        "the service comes in the data stage"
    );
    assert!(matches!(
        world.plan(&request).expect("again"),
        GraduatePlan::Nothing { .. }
    ));
}

#[test]
fn a_closed_service_that_does_not_answer_200_stops_the_stage_until_it_does() {
    let world = World::new();
    let url = "https://shop-fake.europe-west1.run.app/";
    world
        .probe
        .set_bearer_response(url, zcd_testkit::http_response(503, &[]));
    let request = request(manifest(GRADUATE), own());
    let plan = world.plan(&request).expect("plan");
    let err = world.apply(&plan).expect_err("the check fails");
    assert!(err.to_string().contains("did not answer 200"), "{err}");
    assert!(err.to_string().contains("HTTP 503"), "{err}");
    assert!(!world.progress().is_done("stage-create-done"));
    assert!(world.progress().is_done("create-service"));
    world
        .probe
        .set_bearer_response(url, zcd_testkit::http_response(200, &[]));
    let resumed = world.plan(&request).expect("resume");
    assert_eq!(step_kinds(&resumed), ["create-check"]);
    world.apply(&resumed).expect("apply");
    assert!(world.progress().is_done("stage-create-done"));
    assert!(matches!(
        world.plan(&request).expect("again"),
        GraduatePlan::Nothing { .. }
    ));
}
