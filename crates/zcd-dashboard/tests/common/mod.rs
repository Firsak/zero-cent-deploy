//! A [`Backend`] over the in-memory fakes: the sample world of `zcd_testkit::inventory` plus
//! the ports the audit and Cloud Monitoring need, optional latency per call, and a Monitoring
//! port that never answers.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, Response};
use jiff::tz::TimeZone;
use tower::ServiceExt;
use zcd_core::audit::{AuditPorts, LocalFacts};
use zcd_core::ports::{
    Bucket, FirestoreApi, IamBinding, IamPolicy, Labels, MonitoringApi, NeonApi, PortError,
    ProjectId, ProjectNumber, RunMeter, ServiceName,
};
use zcd_core::reconcile::app_account::killswitch_member;
use zcd_dashboard::{AccessToken, Backend, COOKIE, Dashboard, Reads, TOKEN_BYTES, router};
use zcd_testkit::inventory::{
    ISOLATED, ISOLATED_NUMBER, InventoryFakes, SHARED, SHARED_NUMBER, now, project_id,
    seed_linked_account, seed_linked_database,
};
use zcd_testkit::{
    FakeAr, FakeBilling, FakeBuckets, FakeBudgets, FakeCloudSql, FakeHttpProbe, FakeIam,
    FakeLogging, FakeMonitoring, FakeScheduler, FakeSecrets, FakeServiceUsage,
    FakeWorkloadIdentity,
};

/// The port the router believes it listens on.
pub const PORT: u16 = 47_123;
/// The `Host` a browser sends for [`PORT`].
pub const HOST: &str = "127.0.0.1:47123";

/// Every fake a page reads.
pub struct World {
    pub inventory: InventoryFakes,
    pub monitoring: FakeMonitoring,
    pub billing: FakeBilling,
    pub budgets: FakeBudgets,
    pub ar: FakeAr,
    pub buckets: FakeBuckets,
    pub service_usage: FakeServiceUsage,
    pub logging: FakeLogging,
    pub iam: FakeIam,
    pub wif: FakeWorkloadIdentity,
    pub secrets: FakeSecrets,
    pub scheduler: FakeScheduler,
    pub http: FakeHttpProbe,
    pub cloudsql: FakeCloudSql,
}

fn service(project: &str, region: &str, name: &str) -> ServiceName {
    ServiceName {
        project: project_id(project),
        region: region.to_owned(),
        service: name.to_owned(),
    }
}

/// The kill-switch state bucket of `project`, as `zcd init` leaves it.
fn with_state_bucket(buckets: FakeBuckets, project: &str, number: ProjectNumber) -> FakeBuckets {
    let project = project_id(project);
    let name = format!("zcd-state-{}", number.0);
    let bucket = Bucket {
        name: name.clone(),
        location: "us-central1".into(),
        storage_class: "STANDARD".into(),
        uniform_access: true,
        public_access_prevented: true,
        labels: Labels::new(),
        retention: None,
        default_event_based_hold: false,
        project_number: None,
    };
    let policy = IamPolicy {
        version: 1,
        etag: None,
        bindings: vec![IamBinding {
            role: "roles/storage.objectAdmin".into(),
            members: vec![killswitch_member(&project)],
            condition: None,
        }],
    };
    buckets
        .with_bucket(&project, bucket)
        .with_policy(&name, &policy)
}

impl World {
    /// The sample world of two projects, with Cloud Monitoring numbers.
    pub fn sample() -> Self {
        let world = Self {
            inventory: InventoryFakes::two_projects(),
            monitoring: FakeMonitoring::new(),
            billing: FakeBilling::new(),
            budgets: FakeBudgets::new(),
            ar: FakeAr::new(),
            buckets: with_state_bucket(
                with_state_bucket(FakeBuckets::new(), SHARED, SHARED_NUMBER),
                ISOLATED,
                ISOLATED_NUMBER,
            ),
            service_usage: FakeServiceUsage::new(),
            logging: FakeLogging::new(),
            iam: FakeIam::new(),
            wif: FakeWorkloadIdentity::new(),
            secrets: FakeSecrets::new(),
            scheduler: FakeScheduler::new(),
            http: FakeHttpProbe::new(),
            cloudsql: FakeCloudSql::new(),
        };
        // The audit and the inventory read the same Secret Manager.
        seed_linked_database(&world.secrets);
        seed_linked_account(&world.iam);
        let shared = project_id(SHARED);
        let isolated = project_id(ISOLATED);
        let monitoring = &world.monitoring;
        monitoring.set_run_usage(&shared, RunMeter::Requests, 12_345);
        monitoring.set_run_usage(&shared, RunMeter::VcpuSeconds, 1_200);
        monitoring.set_run_usage(&shared, RunMeter::GibSeconds, 600);
        monitoring.set_run_usage(&isolated, RunMeter::Requests, 655);
        monitoring.set_run_usage(&isolated, RunMeter::VcpuSeconds, 34);
        monitoring.set_run_usage(&isolated, RunMeter::GibSeconds, 17);
        monitoring.set_hosting_sent_bytes(&shared, 10 * 1024 * 1024);
        monitoring.set_request_count(&service(SHARED, "us-central1", "zcd-killswitch"), 72);
        monitoring.set_request_count(&service(SHARED, "europe-west1", "blog"), 4_321);
        monitoring.set_request_count(&service(ISOLATED, "europe-west1", "shop"), 98);
        world
    }

    /// [`World::sample`] with app services added to the shared project until there are
    /// `count` services in all.
    pub fn with_services(count: usize) -> Self {
        let world = Self::sample();
        for index in 0..count.saturating_sub(5) {
            world
                .inventory
                .add_app_service(SHARED, "europe-west1", &format!("app-{index}"));
        }
        world
    }
}

/// Cloud Monitoring of the world whose Hosting egress call never answers.
pub struct HangingHosting {
    world: Arc<World>,
}

#[async_trait]
impl MonitoringApi for HangingHosting {
    async fn run_request_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.world
            .monitoring
            .run_request_count(service, window)
            .await
    }

    async fn run_success_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.world
            .monitoring
            .run_success_count(service, window)
            .await
    }

    async fn hosting_sent_bytes(&self, _: &ProjectId, _: Duration) -> Result<u64, PortError> {
        std::future::pending().await
    }

    async fn run_usage(
        &self,
        project: &ProjectId,
        meter: RunMeter,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.world
            .monitoring
            .run_usage(project, meter, window)
            .await
    }
}

/// Why every read fails while [`FakeBackend::down`] is set.
pub const DOWN: &str = "Google does not answer";

/// The fakes as one backend.
pub struct FakeBackend {
    pub world: Arc<World>,
    pub latency: Duration,
    /// The Hosting egress call never answers.
    pub hang_hosting: bool,
    /// A project whose reads cannot be built.
    pub broken_project: Option<&'static str>,
    /// While set, no reads can be built at all (Google does not answer).
    pub down: Arc<AtomicBool>,
}

impl FakeBackend {
    pub fn new(world: World) -> Self {
        Self {
            world: Arc::new(world),
            latency: Duration::ZERO,
            hang_hosting: false,
            broken_project: None,
            down: Arc::new(AtomicBool::new(false)),
        }
    }

    fn reads(&self) -> Box<dyn Reads> {
        Box::new(FakeReads {
            world: Arc::clone(&self.world),
            hanging: self.hang_hosting.then(|| HangingHosting {
                world: Arc::clone(&self.world),
            }),
        })
    }
}

impl Backend for FakeBackend {
    fn search(&self) -> Result<Box<dyn Reads>, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err(DOWN.to_owned());
        }
        Ok(self.reads())
    }

    fn project(&self, project: &ProjectId) -> Result<Box<dyn Reads>, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err(DOWN.to_owned());
        }
        if self.broken_project == Some(project.as_str()) {
            return Err("cannot set up the adapters".to_owned());
        }
        Ok(self.reads())
    }

    fn local_facts(&self) -> LocalFacts {
        LocalFacts {
            zcd_version: "0.1.0-alpha.1".to_owned(),
            ..LocalFacts::default()
        }
    }

    fn now(&self) -> SystemTime {
        now()
    }

    /// UTC, so pages do not depend on the machine running the tests.
    fn time_zone(&self) -> TimeZone {
        TimeZone::UTC
    }

    fn latency(&self) -> Duration {
        self.latency
    }
}

struct FakeReads {
    world: Arc<World>,
    hanging: Option<HangingHosting>,
}

impl Reads for FakeReads {
    fn ports(&self) -> AuditPorts<'_> {
        let world = &*self.world;
        let inventory = &world.inventory;
        AuditPorts {
            projects: &inventory.projects,
            run: &inventory.run,
            hosting: &inventory.hosting,
            billing: &world.billing,
            budgets: &world.budgets,
            ar: &world.ar,
            objects: &inventory.objects,
            buckets: &world.buckets,
            monitoring: match &self.hanging {
                Some(hanging) => hanging,
                None => &world.monitoring,
            },
            service_usage: &world.service_usage,
            logging: &world.logging,
            compute: &inventory.compute,
            iam: &world.iam,
            wif: &world.wif,
            secrets: &world.secrets,
            scheduler: &world.scheduler,
            http: &world.http,
            firestore: Some(&inventory.firestore),
            cloudsql: Some(&world.cloudsql),
        }
    }

    fn firestore(&self) -> Option<&dyn FirestoreApi> {
        Some(&self.world.inventory.firestore)
    }

    fn neon(&self) -> Option<&dyn NeonApi> {
        Some(&self.world.inventory.neon)
    }
}

/// The token of every test router.
pub fn token() -> AccessToken {
    AccessToken::from_bytes([0x42; TOKEN_BYTES])
}

/// The `Cookie` header a browser sends once it has opened the printed URL.
pub fn cookie() -> String {
    format!("{COOKIE}={}", token().expose())
}

/// The router over `backend`.
pub fn app(backend: FakeBackend) -> Router {
    router(Arc::new(backend), PORT, token())
}

/// The dashboard over `backend` (for the prefetch).
pub fn dashboard(backend: FakeBackend) -> Dashboard {
    Dashboard::new(Arc::new(backend), PORT, token())
}

/// One request through the router (no socket).
pub async fn send(app: &Router, request: Request<Body>) -> Response<Body> {
    app.clone().oneshot(request).await.expect("infallible")
}

/// A GET of `path` with the allowed `Host` and the run's cookie.
pub fn get(path: &str) -> Request<Body> {
    Request::get(path)
        .header("host", HOST)
        .header("cookie", cookie())
        .body(Body::empty())
        .expect("request")
}

/// The body as text.
pub async fn text(response: Response<Body>) -> String {
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

/// GET `path`: status, body and how long it took (tokio time: virtual under paused time).
pub async fn page(app: &Router, path: &str) -> (u16, String, Duration) {
    let started = Instant::now();
    let response = send(app, get(path)).await;
    let status = response.status().as_u16();
    let body = text(response).await;
    (status, body, started.elapsed())
}

/// GET every path at once, as the shell's script does: status, body and time of each.
pub async fn all(app: &Router, paths: &[&str]) -> Vec<(u16, String, Duration)> {
    futures_util::future::join_all(paths.iter().map(|path| page(app, path))).await
}

/// The panels of each screen.
pub const OVERVIEW: [&str; 5] = [
    "/panel/overview/spend",
    "/panel/overview/free-tier",
    "/panel/overview/hosting",
    "/panel/overview/kill-switch",
    "/panel/overview/paid",
];
pub const SERVICES: [&str; 1] = ["/panel/services/services"];
pub const DATA: [&str; 3] = [
    "/panel/data/firestore",
    "/panel/data/vms",
    "/panel/data/neon",
];
pub const WARNINGS: [&str; 2] = ["/panel/warnings/findings", "/panel/warnings/not-run"];
/// The screens' routes.
pub const SHELLS: [&str; 4] = ["/", "/services", "/data", "/warnings"];

/// Every panel route.
pub fn panels() -> Vec<&'static str> {
    OVERVIEW
        .iter()
        .chain(&SERVICES)
        .chain(&DATA)
        .chain(&WARNINGS)
        .copied()
        .collect()
}

impl World {
    /// Calls recorded by every fake.
    pub fn calls(&self) -> usize {
        let inventory = &self.inventory;
        inventory.projects.calls().len()
            + inventory.run.calls().len()
            + inventory.hosting.calls().len()
            + inventory.compute.calls().len()
            + inventory.objects.calls().len()
            + inventory.firestore.calls().len()
            + inventory.neon.calls().len()
            + self.monitoring.calls().len()
            + self.billing.calls().len()
            + self.budgets.calls().len()
            + self.ar.calls().len()
            + self.buckets.calls().len()
            + self.service_usage.calls().len()
            + self.logging.calls().len()
            + self.iam.calls().len()
            + self.wif.calls().len()
            + self.secrets.calls().len()
            + self.scheduler.calls().len()
            + self.http.calls().len()
    }
}
