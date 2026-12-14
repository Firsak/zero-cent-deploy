//! The switch stage of `zcd graduate` on in-memory fakes: the new service opens, the app's domain
//! moves to the new site (records only as Firebase asks for them, read again every 30 s; the
//! old binding goes only once the new site serves the domain; the fallback only with
//! `--accept-downtime`), the old site redirects with a 302, and maintenance mode ends with the
//! new database writable.
//!
//! The world starts where the data stage left it: both projects exist with clear kill switches,
//! the move is recorded up to the data stage, both services run the maintenance filter.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::changes::RepoFiles;
use zcd_core::domain::{BackupFile, BackupOrigin, DnsBackup, DnsBackups, backup_file_name};
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{
    HardStop, HardStopMode, KsState, LABEL_KS_LEVEL, Timestamp, state_object,
};
use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    BuildFile, CustomDomain, DnsApi, DnsRecordKind, DnsRecordSpec, EnvValue, EnvVar,
    ExecutionOutcome, HostingConfig, IdTokenSource, Ingress, Labels, NewService, PortError,
    Project, ProjectId, ProjectNumber, ProjectState, PublicImage, QuotaRoutes, QuotaRouting,
    RequiredDnsRecord, RevisionTemplate, Rewrite, RewriteTarget, RunApi, RunJobName, SecretValue,
    ServiceName, Site, SiteId, SqlDiskKind, SqlInstance, SqlInstanceName, SqlInstanceState,
    UrlPattern, ZoneId,
};
use zcd_core::reconcile::deploy::{AuditFinding, EmbeddedAudit};
use zcd_core::reconcile::graduate::filter::{filter_sidecar, with_filter};
use zcd_core::reconcile::graduate::labels::{
    LABEL_GRADUATE, LABEL_GRADUATE_PRIVATE, LABEL_MAINTENANCE,
};
use zcd_core::reconcile::graduate::progress::{
    DbReadOnly, DbWhich, Pointer, PointerStage, Progress, ReadOnlyState, RedirectStatus,
    STEP_NEW_DB_READ_ONLY_LIFTED, StepId, abort_allowed, pointer_location, progress_location,
    stage_done_id,
};
use zcd_core::reconcile::graduate::switch::{Step, redirect_rule};
use zcd_core::reconcile::graduate::{
    BillingMode, Direction, GraduateError, GraduatePlan, GraduatePorts, GraduateRequest, Stage,
    StageSteps, apply_graduate, plan_graduate,
};
use zcd_core::reconcile::init::DistBinary;
use zcd_core::reconcile::{Clock, Pause};
use zcd_testkit::{
    DnsCall, FakeAlerting, FakeAr, FakeAsset, FakeBilling, FakeBuckets, FakeBudgets, FakeCatalog,
    FakeCloudSql, FakeCompute, FakeDns, FakeFirebase, FakeFirestore, FakeFirestoreData, FakeGitHub,
    FakeHosting, FakeHttpProbe, FakeIam, FakeImageBuilder, FakeLocalSmoke, FakeLogging,
    FakeMonitoring, FakeOci, FakePasswords, FakeProjects, FakePubSub, FakeRegistry,
    FakeRemoteBranch, FakeRun, FakeRunJobs, FakeScheduler, FakeSecrets, FakeServiceUsage,
    FakeStateStore, FakeWorkloadIdentity, HostingCall, MemoryPlanStore, ScriptedExecution,
    SteppingClock, block_on, http_response,
};

const HOME: &str = "zcd-home-4f2a1c";
const PAID: &str = "zcd-shop-9b8c7d";
const HOME_NUMBER: u64 = 111;
const PAID_NUMBER: u64 = 222;
const DOMAIN: &str = "shop.example.com";
const APEX: &str = "example.com";
const ZONE: &str = "zone-1";
const T0: u64 = 1_796_032_800; // 2026-11-30T10:00:00Z

fn project(id: &str) -> ProjectId {
    ProjectId::parse(id).expect("project id")
}

fn zone() -> ZoneId {
    ZoneId(ZONE.into())
}

fn site(id: &str) -> SiteId {
    SiteId(id.into())
}

fn manifest(recipe: &str, extra: &str) -> Manifest {
    Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"shop\"\nrecipe = \"{recipe}\"\nproject = \"{HOME}\"\n\n{extra}"
    ))
    .expect("manifest")
}

fn request(manifest: Manifest) -> GraduateRequest {
    GraduateRequest {
        manifest,
        billing: None,
        stage: Some(Stage::Switch),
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

#[derive(Default)]
struct Routes(Mutex<Vec<QuotaRoutes>>);

impl QuotaRouting for Routes {
    fn route(&self, routes: &QuotaRoutes) {
        self.0.lock().expect("lock").push(routes.clone());
    }
}

struct Tokens;

#[async_trait]
impl IdTokenSource for Tokens {
    async fn id_token(&self, _audience: &str) -> Result<SecretValue, PortError> {
        Ok(SecretValue::new(b"id-token".to_vec()))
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

/// DNS backups on "this machine", in memory.
#[derive(Default)]
struct MemBackups(Mutex<Vec<(String, BackupFile, BackupOrigin)>>);

impl DnsBackups for MemBackups {
    fn save(
        &self,
        domain: &str,
        file: &BackupFile,
        origin: BackupOrigin,
    ) -> std::io::Result<String> {
        let mut all = self.0.lock().expect("lock");
        if all
            .iter()
            .any(|(d, f, _)| d == domain && f.name == file.name)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                file.name.clone(),
            ));
        }
        all.push((domain.to_owned(), file.clone(), origin));
        Ok(format!("mem/{domain}/{}", file.name))
    }
    fn list(&self, domain: &str) -> std::io::Result<Vec<(BackupFile, String, BackupOrigin)>> {
        Ok(self
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter(|(d, _, _)| d == domain)
            .map(|(d, f, o)| (f.clone(), format!("mem/{d}/{}", f.name), *o))
            .collect())
    }
}

fn record(name: &str, kind: DnsRecordKind, content: &str) -> RequiredDnsRecord {
    RequiredDnsRecord {
        name: name.into(),
        kind,
        content: content.into(),
    }
}

fn custom(
    domain: &str,
    host: &str,
    ownership: &str,
    required: Vec<RequiredDnsRecord>,
) -> CustomDomain {
    CustomDomain {
        domain: domain.into(),
        host_state: host.into(),
        ownership_state: ownership.into(),
        cert_state: "CERT_ACTIVE".into(),
        required_records: required,
        present_records: Vec::new(),
        updated_at: Some("2026-11-29T00:00:00Z".into()),
        deleted_at: None,
        purge_at: None,
    }
}

/// Firebase moving on while zcd waits.
type OnPause = Box<dyn FnMut(&World, usize, &str) + Send>;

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
    ar: FakeAr,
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
    oci: FakeOci,
    firestore_data: FakeFirestoreData,
    catalog: FakeCatalog,
    remote: FakeRemoteBranch,
    dns: FakeDns,
    backups: MemBackups,
    sources: KillswitchSources,
    dist: DistBinary,
    clock: SteppingClock,
    routes: Routes,
    plans: MemoryPlanStore,
    /// What happens in Firebase while zcd waits: called on every pause with the number of pauses
    /// so far and the reason.
    on_pause: Mutex<OnPause>,
    pauses: AtomicUsize,
    reasons: Mutex<Vec<String>>,
}

/// The world's pause: time passes on the stepping clock, then Firebase moves on.
struct Hook<'w> {
    world: &'w World,
}

#[async_trait]
impl Pause for Hook<'_> {
    async fn pause(&self, duration: Duration, reason: &str) {
        let world = self.world;
        world.clock.advance(duration);
        world.reasons.lock().expect("lock").push(reason.to_owned());
        let n = world.pauses.fetch_add(1, Ordering::Relaxed) + 1;
        world.sync_dns_to_firebase();
        let mut hook = world.on_pause.lock().expect("lock");
        hook(world, n, reason);
    }

    async fn time_limit(&self, _duration: Duration) {}
}

fn app_template(project_id: &str, account: &str) -> RevisionTemplate {
    RevisionTemplate {
        revision: None,
        image: format!(
            "europe-west1-docker.pkg.dev/{project_id}/zcd-apps/shop@sha256:{}",
            "ab".repeat(32)
        ),
        port: 8080,
        memory: "512Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 10,
        concurrency: None,
        request_timeout: None,
        service_account: format!("{account}@{project_id}.iam.gserviceaccount.com"),
        env: vec![EnvVar {
            name: "DATABASE_URL".into(),
            value: EnvValue::Secret {
                secret: zcd_core::ports::SecretName {
                    project: project(PAID),
                    secret: "zcd-shop-database-url".into(),
                },
                version: "2".into(),
            },
        }],
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

fn filtered(template: RevisionTemplate) -> RevisionTemplate {
    let sidecar = filter_sidecar(
        &format!(
            "us-central1-docker.pkg.dev/{PAID}/zcd-system/maintenance@sha256:{}",
            "cd".repeat(32)
        ),
        template.port,
        &[],
        None,
    )
    .expect("filter");
    with_filter(&template, sidecar).expect("with filter")
}

fn service_name(project_id: &str, service: &str) -> ServiceName {
    ServiceName {
        project: project(project_id),
        region: "europe-west1".into(),
        service: service.into(),
    }
}

/// The sites' live configs: the old site routes `path` to the app (and `/blog` to another app
/// when `shared`), the new one routes `path` to the app.
fn hosting(path: &str, shared: bool) -> FakeHosting {
    let rewrite = |service: &str, glob: String| Rewrite {
        pattern: UrlPattern::Glob(glob),
        target: RewriteTarget::Run {
            service_id: service.into(),
            region: "europe-west1".into(),
        },
    };
    let glob = if path == "/" {
        "**".to_owned()
    } else {
        format!("{path}/**")
    };
    let mut old = vec![rewrite("shop", glob.clone())];
    if shared {
        old.push(rewrite("blog", "/blog/**".into()));
    }
    FakeHosting::new()
        .with_site(Site {
            id: site(HOME),
            project: project(HOME),
            default_url: format!("https://{HOME}.web.app"),
        })
        .with_site(Site {
            id: site(PAID),
            project: project(PAID),
            default_url: format!("https://{PAID}.web.app"),
        })
        .with_live_config(
            &site(HOME),
            HostingConfig {
                rewrites: old,
                ..HostingConfig::default()
            },
        )
        .with_live_config(
            &site(PAID),
            HostingConfig {
                rewrites: vec![rewrite("shop", glob)],
                ..HostingConfig::default()
            },
        )
}

impl World {
    fn new(path: &str, shared: bool) -> Self {
        let world = Self {
            projects: FakeProjects::new()
                .with_project(Project {
                    id: project(HOME),
                    number: ProjectNumber(HOME_NUMBER),
                    display_name: HOME.into(),
                    labels: Labels::new(),
                    state: ProjectState::Active,
                    parent: None,
                    etag: None,
                })
                .with_project(Project {
                    id: project(PAID),
                    number: ProjectNumber(PAID_NUMBER),
                    display_name: PAID.into(),
                    labels: [
                        (LABEL_GRADUATE.to_owned(), "shop".to_owned()),
                        (LABEL_KS_LEVEL.to_owned(), "0".to_owned()),
                    ]
                    .into(),
                    state: ProjectState::Active,
                    parent: None,
                    etag: None,
                }),
            billing: FakeBilling::new(),
            budgets: FakeBudgets::new(),
            service_usage: FakeServiceUsage::new(),
            firebase: FakeFirebase::new(),
            logging: FakeLogging::new(),
            iam: FakeIam::new(),
            buckets: FakeBuckets::new(),
            objects: FakeStateStore::new(),
            ar: FakeAr::new(),
            builder: FakeImageBuilder::new(),
            run: FakeRun::new(),
            pubsub: FakePubSub::new(),
            alerting: FakeAlerting::new(),
            hosting: hosting(path, shared),
            compute: FakeCompute::new(),
            secrets: FakeSecrets::new(),
            passwords: FakePasswords::new(),
            registry: FakeRegistry::new().with_tag(
                PublicImage {
                    registry: "docker.io".into(),
                    repository: "library/postgres".into(),
                    tag: "17-alpine".into(),
                },
                &format!("sha256:{}", "ef".repeat(32)),
            ),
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
            oci: FakeOci::new(),
            firestore_data: FakeFirestoreData::new(),
            catalog: FakeCatalog::synthetic(),
            remote: FakeRemoteBranch::new(),
            dns: FakeDns::new().with_zone(APEX, zone()),
            backups: MemBackups::default(),
            sources: sources(),
            dist: DistBinary {
                version: "0.3.0".into(),
                target: "x86_64-unknown-linux-musl".into(),
                bytes: b"\x7fELF zcd".to_vec(),
            },
            clock: SteppingClock::at(UNIX_EPOCH + Duration::from_secs(T0)),
            routes: Routes::default(),
            plans: MemoryPlanStore::new(),
            on_pause: Mutex::new(Box::new(|_, _, _| {})),
            pauses: AtomicUsize::new(0),
            reasons: Mutex::new(Vec::new()),
        };
        world.seed();
        world
    }

    /// Both projects as the data stage leaves them.
    fn seed(&self) {
        let hard_stop = |id: &str| HardStop {
            mode: HardStopMode::Off,
            consented_by: None,
            consented_at: None,
            project_id: id.into(),
        };
        for (number, id) in [(HOME_NUMBER, HOME), (PAID_NUMBER, PAID)] {
            let state = KsState::fresh(hard_stop(id));
            self.objects.put(
                &state_object(ProjectNumber(number)),
                &state.to_canonical_bytes().expect("state"),
            );
        }
        // The old project's kill switch with its mirror.
        let killswitch = killswitch_service(&project(HOME));
        block_on(self.run.create_service(
            &killswitch,
            &NewService {
                template: app_template(HOME, "zcd-killswitch"),
                ingress: Ingress::Internal,
                labels: [(LABEL_KS_LEVEL.to_owned(), "0".to_owned())].into(),
            },
        ))
        .expect("kill switch");
        // Both services in maintenance mode.
        let maintenance = (LABEL_MAINTENANCE.to_owned(), "on".to_owned());
        let app = ("zcd-project".to_owned(), "shop".to_owned());
        block_on(self.run.create_service(
            &service_name(HOME, "shop"),
            &NewService {
                template: filtered(app_template(HOME, "zcd-run")),
                ingress: Ingress::All,
                labels: [app.clone(), maintenance.clone()].into(),
            },
        ))
        .expect("old service");
        block_on(
            self.run.create_service(
                &service_name(PAID, "shop"),
                &NewService {
                    template: filtered(app_template(PAID, "zcd-run-1a2b3c")),
                    ingress: Ingress::All,
                    labels: [
                        app,
                        maintenance,
                        (LABEL_GRADUATE_PRIVATE.to_owned(), "true".to_owned()),
                    ]
                    .into(),
                },
            ),
        )
        .expect("new service");
        // The move, recorded up to the data stage.
        let mut progress = Progress::start(
            "shop",
            Direction::Up,
            project(HOME),
            project(PAID),
            BillingMode::Own,
            Timestamp::from_system_time(UNIX_EPOCH + Duration::from_secs(T0 - 7200)),
        );
        for stage in [Stage::Create, Stage::Ci, Stage::Data] {
            progress.mark_done(stage_done_id(stage));
        }
        progress.stage = Stage::Data;
        progress.maintenance.on = true;
        progress.maintenance.filter = true;
        progress.maintenance.db = vec![
            DbReadOnly {
                which: DbWhich::Old,
                state: ReadOnlyState::On,
                last_probe: None,
            },
            DbReadOnly {
                which: DbWhich::New,
                state: ReadOnlyState::On,
                last_probe: None,
            },
        ];
        self.put_progress(&progress);
        let pointer = Pointer {
            to_project: project(PAID),
            stage: PointerStage::Data,
        };
        self.objects.put(
            &pointer_location(ProjectNumber(HOME_NUMBER), "shop"),
            &serde_json::to_vec(&pointer).expect("pointer"),
        );
        self.run.clear_calls();
    }

    fn put_progress(&self, progress: &Progress) {
        self.objects.put(
            &progress_location(ProjectNumber(PAID_NUMBER)),
            &serde_json::to_vec(progress).expect("progress"),
        );
    }

    fn progress(&self) -> Progress {
        let stored = self
            .objects
            .object(&progress_location(ProjectNumber(PAID_NUMBER)))
            .expect("progress");
        serde_json::from_slice(&stored.bytes).expect("progress json")
    }

    /// The domain bound on the old site, its records in DNS, and a backup from before it
    /// pointed at Firebase.
    fn bind_old(&self, domain: &str, records: Vec<RequiredDnsRecord>) {
        for r in &records {
            self.dns.insert_record(
                &zone(),
                DnsRecordSpec {
                    name: r.name.clone(),
                    kind: r.kind.clone(),
                    content: r.content.clone(),
                    ttl: 1,
                    proxied: false,
                },
            );
        }
        let mut old = custom(domain, "HOST_ACTIVE", "OWNERSHIP_ACTIVE", Vec::new());
        old.present_records = records;
        self.hosting.set_custom_domain(&site(HOME), old);
        let before = DnsBackup {
            schema: 1,
            domain: domain.into(),
            zone: ZONE.into(),
            taken_at: T0 - 86_400,
            names: vec![domain.into(), format!("_acme-challenge.{domain}")],
            records: Vec::new(),
        };
        self.backups
            .save(
                domain,
                &BackupFile {
                    name: backup_file_name(before.taken_at, 0),
                    bytes: before.to_bytes().expect("backup"),
                },
                BackupOrigin::ThisMachine,
            )
            .expect("backup saved");
    }

    /// What Firebase finds in DNS follows the zone.
    fn sync_dns_to_firebase(&self) {
        let records: Vec<RequiredDnsRecord> = self
            .dns
            .records(&zone())
            .into_iter()
            .map(|r| RequiredDnsRecord {
                name: r.spec.name,
                kind: r.spec.kind,
                content: r.spec.content,
            })
            .collect();
        self.hosting.set_records_in_dns(&records);
    }

    fn dns_records(&self) -> Vec<(String, String, String)> {
        let mut all: Vec<(String, String, String)> = self
            .dns
            .records(&zone())
            .into_iter()
            .map(|r| {
                (
                    zcd_core::domain::kind_text(&r.spec.kind),
                    r.spec.name,
                    r.spec.content,
                )
            })
            .collect();
        all.sort();
        all
    }

    fn ports<'w>(&'w self, pause: &'w dyn Pause, dns: bool) -> GraduatePorts<'w> {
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
            ar: &self.ar,
            builder: &self.builder,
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
            dns: dns.then_some(&self.dns as &dyn DnsApi),
            dns_backups: &self.backups,
            neon: None,
            cloudsql: &self.cloudsql,
            run_jobs: &self.run_jobs,
            oci: &self.oci,
            image_copy: &self.oci,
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
        let hook = Hook { world: self };
        block_on(plan_graduate(
            self.ports(&hook, true),
            request,
            &self.plans,
            self.clock.now(),
        ))
    }

    fn apply(&self, plan: &GraduatePlan) -> Result<Vec<String>, GraduateError> {
        let GraduatePlan::Planned { stored, .. } = plan else {
            panic!("nothing was planned");
        };
        let hook = Hook { world: self };
        block_on(apply_graduate(
            self.ports(&hook, true),
            &self.plans,
            &stored.id,
            None,
            self.clock.now(),
        ))
        .map(|applied| applied.lines)
    }

    fn on_pause(&self, hook: impl FnMut(&World, usize, &str) + Send + 'static) {
        *self.on_pause.lock().expect("lock") = Box::new(hook);
    }
}

fn steps(plan: &GraduatePlan) -> Vec<Step> {
    match plan {
        GraduatePlan::Planned { spec, .. } => match &spec.steps {
            StageSteps::Switch(steps) => steps.clone(),
            other => panic!("not a switch plan: {other:?}"),
        },
        GraduatePlan::Nothing { reason, .. } => panic!("nothing planned: {reason}"),
    }
}

const STATIC_WITH_DOMAIN: &str = "[graduate]\nceiling = 25\ndomain = \"shop.example.com\"\n";

fn cname(to: &str) -> RequiredDnsRecord {
    record(DOMAIN, DnsRecordKind::Cname, &format!("{to}.web.app"))
}

fn acme(domain: &str, value: &str) -> RequiredDnsRecord {
    record(
        &format!("_acme-challenge.{domain}"),
        DnsRecordKind::Txt,
        value,
    )
}

/// The world of a static app on its own old site with its own domain, the new site holding the
/// domain next to the old one (`OWNERSHIP_MISMATCH`) and asking for `required`.
fn moving_world(required: Vec<RequiredDnsRecord>) -> World {
    let world = World::new("/", false);
    world.bind_old(DOMAIN, vec![cname(HOME), acme(DOMAIN, "old-acme")]);
    world.hosting.set_custom_domain(
        &site(PAID),
        custom(DOMAIN, "HOST_UNHOSTED", "OWNERSHIP_MISMATCH", required),
    );
    world
        .probe
        .set_response(&format!("https://{DOMAIN}/"), http_response(200, &[]));
    world
}

/// Firebase as seen live: the new site serves the domain once every record it asks for is in
/// DNS; the old site then has a mismatch.
fn take_over_when_in_dns(world: &World, domain: &str) {
    let Some(mut new) = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(PAID),
        domain,
    ))
    .expect("read") else {
        return;
    };
    if new.is_deleted() || new.host_state == "HOST_ACTIVE" || !new.required_records.is_empty() {
        return;
    }
    // `get` shows the records found in DNS as present; store them as asked for again.
    let mut asked = new.present_records.clone();
    asked.append(&mut new.required_records);
    new.required_records = asked;
    new.present_records = Vec::new();
    new.host_state = "HOST_ACTIVE".into();
    new.ownership_state = "OWNERSHIP_ACTIVE".into();
    world.hosting.set_custom_domain(&site(PAID), new);
}

/// Firebase on the way back: the old site takes the domain next to the new one at once, and
/// serves it once every record it asks for is in DNS.
fn back_when_in_dns(world: &World, domain: &str) {
    let Some(mut old) = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(HOME),
        domain,
    ))
    .expect("read") else {
        return;
    };
    if old.is_deleted() || old.host_state == "HOST_ACTIVE" {
        return;
    }
    if old.required_records.is_empty() {
        old.host_state = "HOST_ACTIVE".into();
        old.ownership_state = "OWNERSHIP_ACTIVE".into();
    } else {
        old.ownership_state = "OWNERSHIP_MISMATCH".into();
        let mut asked = old.present_records.clone();
        asked.append(&mut old.required_records);
        old.required_records = asked;
        old.present_records = Vec::new();
    }
    world.hosting.set_custom_domain(&site(HOME), old);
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

/// An abort after the switch moved the app's domain to the new site brings it back the way it
/// went: bound on the old site while the new one still serves it, the records Firebase asks for
/// there, then deleted on the new site. No downtime, no `zcd downgrade` needed.
#[test]
fn an_abort_after_the_domain_moved_brings_it_back_to_the_old_site() {
    let world = moving_world(vec![cname(PAID)]);
    world.on_pause(|world, _, _| take_over_when_in_dns(world, DOMAIN));
    let manifest = manifest("static", STATIC_WITH_DOMAIN);
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    assert_eq!(
        world.dns_records(),
        vec![("CNAME".into(), DOMAIN.into(), format!("{PAID}.web.app"))]
    );
    world.on_pause(|world, _, _| back_when_in_dns(world, DOMAIN));
    let abort = world
        .plan(&abort_request(manifest.clone()))
        .expect("an abort is planned");
    let ids = abort_ids(&abort);
    let back = ids
        .iter()
        .position(|id| id == "abort-move-domain-back")
        .unwrap_or_else(|| panic!("{ids:?}"));
    let redirect = ids
        .iter()
        .position(|id| id.starts_with("abort-redirect-back"))
        .expect("the redirect goes");
    assert!(
        redirect < back,
        "the old site routes to the app again first: {ids:?}"
    );
    world.apply(&abort).expect("abort");
    let records = world.dns_records();
    assert!(
        records.contains(&("CNAME".into(), DOMAIN.into(), format!("{HOME}.web.app"))),
        "{records:?}"
    );
    assert_eq!(
        records.iter().filter(|r| r.0 == "CNAME").count(),
        1,
        "{records:?}"
    );
    let old = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(HOME),
        DOMAIN,
    ))
    .expect("read")
    .expect("bound");
    assert!(!old.is_deleted() && old.host_state == "HOST_ACTIVE");
    let new = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(PAID),
        DOMAIN,
    ))
    .expect("read")
    .expect("readable");
    assert!(new.is_deleted());
    assert!(world.progress().done_steps.is_empty());
}

/// A switch stopped inside the domain move (the DNS already points at the new site, which
/// never took over): the abort puts the records back for the old site itself, then unbinds the
/// domain on the new site.
#[test]
fn an_abort_after_a_partial_domain_move_puts_the_old_records_back() {
    let world = moving_world(vec![cname(PAID)]);
    let manifest = manifest("static", STATIC_WITH_DOMAIN);
    let err = world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect_err("the new site never serves the domain");
    assert!(err.to_string().contains("did not serve"), "{err}");
    assert_eq!(
        world.dns_records(),
        vec![
            ("CNAME".into(), DOMAIN.into(), format!("{PAID}.web.app")),
            (
                "TXT".into(),
                format!("_acme-challenge.{DOMAIN}"),
                "old-acme".into()
            ),
        ]
    );
    // Firebase sees the old site's CNAME missing from DNS.
    let mut old = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(HOME),
        DOMAIN,
    ))
    .expect("read")
    .expect("bound");
    old.present_records
        .retain(|record| record.kind != DnsRecordKind::Cname);
    old.required_records = vec![cname(HOME)];
    world.hosting.set_custom_domain(&site(HOME), old);
    world.on_pause(|_, _, _| {});
    let abort = world
        .plan(&abort_request(manifest))
        .expect("an abort is planned");
    assert!(
        abort_ids(&abort).contains(&"abort-move-domain-back".to_owned()),
        "{:?}",
        abort_ids(&abort)
    );
    world.apply(&abort).expect("abort");
    assert_eq!(
        world.dns_records(),
        vec![
            ("CNAME".into(), DOMAIN.into(), format!("{HOME}.web.app")),
            (
                "TXT".into(),
                format!("_acme-challenge.{DOMAIN}"),
                "old-acme".into()
            ),
        ]
    );
    let new = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(PAID),
        DOMAIN,
    ))
    .expect("read")
    .expect("readable");
    assert!(new.is_deleted());
}

fn dns_writes(world: &World) -> Vec<DnsCall> {
    world
        .dns
        .calls()
        .into_iter()
        .filter(|call| {
            matches!(
                call,
                DnsCall::CreateRecord { .. }
                    | DnsCall::UpdateRecord { .. }
                    | DnsCall::DeleteRecord { .. }
            )
        })
        .collect()
}

fn deletes_of_old_domain(world: &World) -> usize {
    world
        .hosting
        .calls()
        .into_iter()
        .filter(|call| {
            matches!(call, HostingCall::DeleteCustomDomain { project: p, site: s, .. }
                if p == &project(HOME) && s == &site(HOME))
        })
        .count()
}

#[test]
fn the_domain_moves_and_a_txt_record_asked_for_on_the_third_poll_is_added() {
    let world = moving_world(vec![cname(PAID)]);
    // Firebase asks for a certificate record only at the second wait of the move, then serves
    // the domain from the new site once it is in DNS.
    let asked = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    world.on_pause(move |world, _, reason| {
        if reason.starts_with("waiting for site") && seen.fetch_add(1, Ordering::Relaxed) == 1 {
            let mut new = block_on(zcd_core::ports::HostingApi::get_custom_domain(
                &world.hosting,
                &site(PAID),
                DOMAIN,
            ))
            .expect("read")
            .expect("bound");
            let mut asked = new.present_records.clone();
            asked.append(&mut new.required_records);
            asked.push(acme(DOMAIN, "new-acme"));
            new.required_records = asked;
            new.present_records = Vec::new();
            world.hosting.set_custom_domain(&site(PAID), new);
        }
        if seen.load(Ordering::Relaxed) >= 2 {
            take_over_when_in_dns(world, DOMAIN);
        }
    });
    let request = request(manifest("static", STATIC_WITH_DOMAIN));
    let plan = world.plan(&request).expect("plan");
    let planned = steps(&plan);
    assert!(planned.iter().any(|step| matches!(step,
        Step::MoveDomain { old_site: Some(old), accept_downtime: false, .. } if old == HOME)));
    let lines = world.apply(&plan).expect("apply");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("deleted custom domain")),
        "{lines:#?}"
    );

    // Exactly what Firebase asked for: the CNAME replaced in place, the TXT appended later; the
    // old site's certificate value zcd wrote is gone.
    assert_eq!(
        world.dns_records(),
        vec![
            ("CNAME".into(), DOMAIN.into(), format!("{PAID}.web.app")),
            (
                "TXT".into(),
                format!("_acme-challenge.{DOMAIN}"),
                "new-acme".into()
            ),
        ]
    );
    let writes = dns_writes(&world);
    let cname_at = writes
        .iter()
        .position(|call| matches!(call, DnsCall::UpdateRecord { spec, .. } if spec.kind == DnsRecordKind::Cname))
        .expect("CNAME replaced");
    let txt_at = writes
        .iter()
        .position(
            |call| matches!(call, DnsCall::CreateRecord { spec, .. } if spec.content == "new-acme"),
        )
        .expect("TXT added");
    assert!(cname_at < txt_at, "{writes:#?}");
    assert!(
        !writes
            .iter()
            .any(|call| matches!(call, DnsCall::CreateRecord { spec, .. } if spec.kind == DnsRecordKind::Cname)),
        "no second address record next to the old one: {writes:#?}"
    );
    // The re-reads came every 30 s.
    let waits: Vec<String> = world
        .reasons
        .lock()
        .expect("lock")
        .iter()
        .filter(|reason| reason.starts_with("waiting for site"))
        .cloned()
        .collect();
    assert!(waits.len() >= 2, "{waits:#?}");
    // The old binding went only after the new site served the domain.
    assert_eq!(deletes_of_old_domain(&world), 1);
    let old = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(HOME),
        DOMAIN,
    ))
    .expect("read")
    .expect("still readable");
    assert!(old.is_deleted());

    // The rest of the stage.
    let new = world
        .run
        .service(&service_name(PAID, "shop"))
        .expect("new service");
    assert!(!new.labels.contains_key(LABEL_GRADUATE_PRIVATE));
    assert!(!new.labels.contains_key(LABEL_MAINTENANCE));
    assert!(
        world
            .run
            .iam_members(&service_name(PAID, "shop"), "roles/run.invoker")
            .iter()
            .any(|member| member.0 == "allUsers")
    );
    let progress = world.progress();
    assert!(progress.stage_finished(Stage::Switch));
    assert_eq!(progress.redirects.len(), 1);
    assert_eq!(progress.redirects[0].status, RedirectStatus::Found);
    let pointer: Pointer = serde_json::from_slice(
        &world
            .objects
            .object(&pointer_location(ProjectNumber(HOME_NUMBER), "shop"))
            .expect("pointer")
            .bytes,
    )
    .expect("pointer json");
    assert_eq!(pointer.stage, PointerStage::Switch);
    // A repeated plan has nothing to do.
    assert!(matches!(
        world.plan(&request).expect("plan"),
        GraduatePlan::Nothing { .. }
    ));
}

#[test]
fn a_txt_record_firebase_never_asks_for_is_never_written() {
    let world = moving_world(vec![cname(PAID)]);
    world.on_pause(|world, _, _| take_over_when_in_dns(world, DOMAIN));
    let request = request(manifest("static", STATIC_WITH_DOMAIN));
    let plan = world.plan(&request).expect("plan");
    world.apply(&plan).expect("apply");
    assert!(
        !dns_writes(&world).iter().any(|call| matches!(call,
            DnsCall::CreateRecord { spec, .. } if spec.kind == DnsRecordKind::Txt)),
        "{:#?}",
        dns_writes(&world)
    );
    assert_eq!(
        world.dns_records(),
        vec![("CNAME".into(), DOMAIN.into(), format!("{PAID}.web.app"))]
    );
}

#[test]
fn an_apex_domain_gets_the_address_records_firebase_asks_for() {
    let world = World::new("/", false);
    world.bind_old(
        APEX,
        vec![
            record(APEX, DnsRecordKind::A, "199.36.158.100"),
            record(APEX, DnsRecordKind::Txt, &format!("hosting-site={HOME}")),
            acme(APEX, "old-acme"),
        ],
    );
    // The new site asks for an A record with another address than the old one: zcd takes it
    // from what Firebase lists, not from what it knows.
    world.hosting.set_custom_domain(
        &site(PAID),
        custom(
            APEX,
            "HOST_UNHOSTED",
            "OWNERSHIP_MISMATCH",
            vec![
                record(APEX, DnsRecordKind::A, "199.36.158.101"),
                record(APEX, DnsRecordKind::Txt, &format!("hosting-site={PAID}")),
            ],
        ),
    );
    world
        .probe
        .set_response(&format!("https://{APEX}/"), http_response(200, &[]));
    world.on_pause(|world, _, _| take_over_when_in_dns(world, APEX));
    let request = request(manifest(
        "static",
        "[graduate]\nceiling = 25\ndomain = \"example.com\"\n",
    ));
    let plan = world.plan(&request).expect("plan");
    world.apply(&plan).expect("apply");
    assert_eq!(
        world.dns_records(),
        vec![
            ("A".into(), APEX.into(), "199.36.158.101".into()),
            ("TXT".into(), APEX.into(), format!("hosting-site={PAID}")),
        ]
    );
}

#[test]
fn the_fallback_is_refused_without_its_flag_and_the_old_binding_stays() {
    let world = World::new("/", false);
    world.bind_old(DOMAIN, vec![cname(HOME), acme(DOMAIN, "old-acme")]);
    world
        .probe
        .set_response(&format!("https://{DOMAIN}/"), http_response(200, &[]));
    world.hosting.fail_next(
        |call| matches!(call, HostingCall::CreateCustomDomain { .. }),
        PortError::FailedPrecondition {
            message: "the domain is in use".into(),
        },
    );
    let records_before = world.dns_records();
    let request = request(manifest("static", STATIC_WITH_DOMAIN));
    let plan = world.plan(&request).expect("plan");
    let err = world.apply(&plan).expect_err("stops");
    let text = err.to_string();
    assert!(text.contains("--accept-downtime=shop"), "{text}");
    assert!(text.contains("refused"), "{text}");
    assert_eq!(world.dns_records(), records_before, "no DNS change");
    assert_eq!(deletes_of_old_domain(&world), 0, "the old binding stays");
    let progress = world.progress();
    assert!(progress.is_done("switch-open-new-service"));
    assert!(!progress.is_done("switch-move-domain"));
    // The same with a flag for another app is refused before anything.
    let mut other = request.clone();
    other.accept_downtime = Some("blog".into());
    assert!(world.plan(&other).is_err());
}

#[test]
fn with_its_flag_the_fallback_frees_the_domain_first_when_firebase_will_not_share_it() {
    let world = World::new("/", false);
    world.bind_old(DOMAIN, vec![cname(HOME), acme(DOMAIN, "old-acme")]);
    world
        .probe
        .set_response(&format!("https://{DOMAIN}/"), http_response(200, &[]));
    // A new binding never shows OWNERSHIP_MISMATCH; once the old site lets go, the new one
    // serves the domain after its records are in DNS.
    world.on_pause(|world, _, _| {
        if deletes_of_old_domain(world) > 0 {
            take_over_when_in_dns(world, DOMAIN);
        }
    });
    let mut request = request(manifest("static", STATIC_WITH_DOMAIN));
    request.accept_downtime = Some("shop".into());
    let plan = world.plan(&request).expect("plan");
    assert!(steps(&plan).iter().any(|step| matches!(
        step,
        Step::MoveDomain {
            accept_downtime: true,
            ..
        }
    )));
    world.apply(&plan).expect("apply");
    // Ten minutes of waiting for the new site to take the domain next to the old one.
    let binds = world
        .reasons
        .lock()
        .expect("lock")
        .iter()
        .filter(|reason| reason.contains("next to the old site"))
        .count();
    assert_eq!(binds, 19);
    // The old binding went before any record changed.
    let calls = world.hosting.calls();
    assert!(
        calls
            .iter()
            .any(|call| matches!(call, HostingCall::DeleteCustomDomain { .. }))
    );
    assert_eq!(deletes_of_old_domain(&world), 1);
    let new = block_on(zcd_core::ports::HostingApi::get_custom_domain(
        &world.hosting,
        &site(PAID),
        DOMAIN,
    ))
    .expect("read")
    .expect("bound");
    assert_eq!(new.host_state, "HOST_ACTIVE");
    assert!(world.dns_records().contains(&(
        "CNAME".into(),
        DOMAIN.into(),
        format!("{PAID}.web.app")
    )));
}

#[test]
fn the_redirect_regex_catches_the_prefix_and_below_but_not_a_longer_name() {
    let rule = regex::Regex::new(&redirect_rule("/p")).expect("valid RE2-style regex");
    for (path, rest) in [("/p", ""), ("/p/", ""), ("/p/x", "x"), ("/p/x/y?", "x/y?")] {
        let caught = rule
            .captures(path)
            .unwrap_or_else(|| panic!("{path} is caught"));
        assert_eq!(
            caught.name("rest").map_or("", |m| m.as_str()),
            rest,
            "{path}"
        );
    }
    for path in ["/px", "/pp/x", "/", "/x/p"] {
        assert!(!rule.is_match(path), "{path} is not caught");
    }
    let root = regex::Regex::new(&redirect_rule("/")).expect("regex");
    assert_eq!(&root.captures("/a/b").expect("caught")["rest"], "a/b");
}

#[test]
fn the_old_shared_site_redirects_only_the_app_with_a_302() {
    let world = World::new("/shop", true);
    world.probe.set_response(
        &format!("https://{PAID}.web.app/shop/"),
        http_response(200, &[]),
    );
    let request = request(manifest(
        "static",
        "[route]\npath = \"/shop\"\ndomain = \"apps.example.com\"\n\n[graduate]\nceiling = 25\n",
    ));
    let plan = world.plan(&request).expect("plan");
    world.apply(&plan).expect("apply");
    let release = block_on(zcd_core::ports::HostingApi::current_release(
        &world.hosting,
        &site(HOME),
    ))
    .expect("read")
    .expect("released");
    let live = world
        .hosting
        .version(&release.version.expect("version"))
        .expect("live version");
    assert_eq!(live.config.redirects.len(), 1);
    let redirect = &live.config.redirects[0];
    assert_eq!(redirect.status_code, 302);
    assert_eq!(
        redirect.pattern,
        UrlPattern::Regex("^/shop(?:/(?P<rest>.*))?$".into())
    );
    assert_eq!(
        redirect.location,
        format!("https://{PAID}.web.app/shop/:rest")
    );
    // The other app keeps its rewrite; the moved app has none left there.
    let services: Vec<&str> = live
        .config
        .rewrites
        .iter()
        .map(|rewrite| match &rewrite.target {
            RewriteTarget::Run { service_id, .. } => service_id.as_str(),
            _ => "",
        })
        .collect();
    assert_eq!(services, vec!["blog"]);
}

fn run_rule(service: &str, glob: &str) -> Rewrite {
    Rewrite {
        pattern: UrlPattern::Glob(glob.into()),
        target: RewriteTarget::Run {
            service_id: service.into(),
            region: "europe-west1".into(),
        },
    }
}

/// The old site serves `rewrites` from now on.
fn set_old_site(world: &World, rewrites: Vec<Rewrite>) {
    let mut config = live_old_site(world);
    config.rewrites = rewrites;
    let version = block_on(zcd_core::ports::HostingApi::create_version(
        &world.hosting,
        &site(HOME),
        &config,
    ))
    .expect("version");
    block_on(zcd_core::ports::HostingApi::release(
        &world.hosting,
        &site(HOME),
        &version,
    ))
    .expect("release");
}

fn has_redirect_step(plan: &GraduatePlan) -> bool {
    steps(plan)
        .iter()
        .any(|step| matches!(step, Step::Redirect { .. }))
}

fn plan_warnings(plan: &GraduatePlan) -> String {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return String::new();
    };
    spec.warnings.join("\n")
}

/// A redirect on the old site would take over every other rule it matches (Hosting applies
/// redirects before rewrites): an app on the whole shared site, or one with another app's
/// narrower route under its prefix, gets no redirect there, with a warning that says why and
/// what to do by hand. A broader rule after the app's (another app on `/`) serves none of the
/// app's paths and does not stop the redirect.
#[test]
fn a_redirect_that_would_take_over_other_rules_of_the_old_site_is_left_out() {
    for (path, rewrites, placed) in [
        (
            "/",
            vec![run_rule("blog", "/blog{,/**}"), run_rule("shop", "**")],
            false,
        ),
        (
            "/shop",
            vec![
                run_rule("admin", "/shop/admin{,/**}"),
                run_rule("shop", "/shop{,/**}"),
            ],
            false,
        ),
        (
            "/shop",
            vec![run_rule("shop", "/shop{,/**}"), run_rule("blog", "**")],
            true,
        ),
    ] {
        let world = World::new(path, true);
        set_old_site(&world, rewrites.clone());
        let check = if path == "/" { "/" } else { "/shop/" };
        world.probe.set_response(
            &format!("https://{PAID}.web.app{check}"),
            http_response(200, &[]),
        );
        let route = if path == "/" {
            String::new()
        } else {
            format!("[route]\npath = \"{path}\"\ndomain = \"apps.example.com\"\n\n")
        };
        let manifest = manifest("static", &format!("{route}[graduate]\nceiling = 25\n"));
        let plan = world.plan(&request(manifest)).expect("plan");
        assert_eq!(has_redirect_step(&plan), placed, "{path} {rewrites:?}");
        let warnings = plan_warnings(&plan);
        assert_eq!(
            warnings.contains("would take them over"),
            !placed,
            "{warnings}"
        );
        world.apply(&plan).expect("apply");
        let live = live_old_site(&world);
        if placed {
            assert_eq!(live.redirects.len(), 1);
        } else {
            assert!(live.redirects.is_empty(), "{live:?}");
            assert_eq!(live.rewrites, rewrites, "the old site is left as it is");
            assert!(world.progress().redirects.is_empty());
        }
    }
}

/// A rule another app put under the moved app's path after the switch stage keeps the redirect
/// temporary: the cleanup stage never makes it permanent.
#[test]
fn the_cleanup_keeps_a_302_when_the_old_site_serves_another_rule_on_the_apps_path() {
    let world = moving_world(vec![cname(PAID)]);
    world.on_pause(|world, _, _| take_over_when_in_dns(world, DOMAIN));
    let manifest = manifest("static", STATIC_WITH_DOMAIN);
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    assert_eq!(live_old_site(&world).redirects.len(), 1);
    set_old_site(&world, vec![run_rule("blog", "/blog{,/**}")]);
    let plan = world
        .plan(&cleanup_request(manifest.clone(), false))
        .expect("cleanup plan");
    let StageSteps::Cleanup(steps) = (match &plan {
        GraduatePlan::Planned { spec, .. } => &spec.steps,
        GraduatePlan::Nothing { .. } => panic!("planned"),
    }) else {
        panic!("a cleanup plan");
    };
    assert!(
        !steps
            .iter()
            .any(|step| step.id().as_str() == "redirect-301"),
        "{steps:#?}"
    );
    assert!(
        plan_warnings(&plan).contains("stays temporary"),
        "{}",
        plan_warnings(&plan)
    );
    world.apply(&plan).expect("cleanup");
    assert_eq!(live_old_site(&world).redirects[0].status_code, 302);
}

const CLOUD_SQL: &str = "[graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n";

/// A Cloud SQL app: the instance of the paid project and the job of each script.
fn cloud_sql_world() -> World {
    let mut world = World::new("/", false);
    world.cloudsql = FakeCloudSql::new().with_instance(
        SqlInstance {
            name: SqlInstanceName {
                project: project(PAID),
                instance: "zcd-shop".into(),
            },
            state: SqlInstanceState::Runnable,
            connection_name: format!("{PAID}:europe-west1:zcd-shop"),
            database_version: "POSTGRES_17".into(),
            tier: "db-f1-micro".into(),
            disk_kind: SqlDiskKind::Hdd,
            disk_gb: 10,
            disk_used_bytes: None,
            service_account_email: "p222@gcp-sa-cloud-sql.iam.gserviceaccount.com".into(),
            deletion_protection: true,
            backups: true,
            storage_auto_resize: false,
        },
        &["app"],
    );
    world.probe.set_response(
        &format!("https://{PAID}.web.app/health"),
        http_response(200, &[]),
    );
    // After the data stage both services reach the instance through the connector.
    for (project_id, account) in [(HOME, "zcd-run"), (PAID, "zcd-run-1a2b3c")] {
        let mut template = app_template(project_id, account);
        template.cloudsql_instances = vec![format!("{PAID}:europe-west1:zcd-shop")];
        world
            .run
            .seed_template(&service_name(project_id, "shop"), filtered(template));
    }
    world
}

fn sql_log(kind: &str) -> ScriptedExecution {
    let line = match kind {
        "off" => r#"psql:/tmp/zcd.sql:20: NOTICE:  zcd-pg {"kind" : "off-done", "schema" : true}"#,
        "probe" => {
            r#"psql:/tmp/zcd.sql:40: NOTICE:  zcd-pg {"kind" : "probe", "expect" : "off", "tables" : 3, "blocked" : 0, "denied" : 0, "missing_triggers" : 0, "function" : "off"}"#
        }
        _ => r#"psql:/tmp/zcd.sql:30: NOTICE:  zcd-pg {"kind" : "drop-done", "dropped" : true}"#,
    };
    ScriptedExecution::ends(ExecutionOutcome::Succeeded).with_log(&[line])
}

#[test]
fn maintenance_mode_ends_with_the_new_database_writable_and_no_abort_after_that() {
    let world = cloud_sql_world();
    world.run_jobs.script(|n| match n {
        1 => sql_log("off"),
        2 => sql_log("probe"),
        _ => sql_log("drop"),
    });
    let request = request(manifest("api-neon", CLOUD_SQL));
    let plan = world.plan(&request).expect("plan");
    let planned = steps(&plan);
    let lift = planned
        .iter()
        .position(|step| matches!(step, Step::LiftNewReadOnly))
        .expect("lift");
    let filter_off = planned
        .iter()
        .position(|step| matches!(step, Step::FilterOff { .. }))
        .expect("filter off");
    let redirect = planned
        .iter()
        .position(|step| matches!(step, Step::Redirect { .. }))
        .expect("redirect");
    assert!(redirect < lift && lift < filter_off, "{planned:#?}");
    world.apply(&plan).expect("apply");

    let progress = world.progress();
    assert!(progress.is_done(STEP_NEW_DB_READ_ONLY_LIFTED));
    assert!(progress.is_done("new-db-read-only-lifted-started"));
    assert!(abort_allowed(&progress).is_err());
    let new_db = progress
        .maintenance
        .db
        .iter()
        .find(|db| db.which == DbWhich::New)
        .expect("new db");
    assert_eq!(new_db.state, ReadOnlyState::Dropped);
    assert!(new_db.last_probe.as_ref().is_some_and(|probe| probe.ok));
    assert!(!progress.maintenance.on);
    // Both services run without the filter, on the template they had.
    for project_id in [HOME, PAID] {
        let name = service_name(project_id, "shop");
        let template = world.run.template(&name).expect("template");
        assert!(template.sidecars.is_empty(), "{project_id}");
        assert!(
            !template
                .env
                .iter()
                .any(|var| var.name == "ZCD_MAINTENANCE" || var.name == "PORT")
        );
        assert_eq!(template.port, 8080);
        assert!(template.env.iter().any(|var| var.name == "DATABASE_URL"));
        assert_eq!(
            template.cloudsql_instances,
            [format!("{PAID}:europe-west1:zcd-shop")],
            "{project_id}: the connector stays"
        );
        let service = world.run.service(&name).expect("service");
        assert!(!service.labels.contains_key(LABEL_MAINTENANCE));
    }
    assert_eq!(
        world
            .run
            .service(&service_name(PAID, "shop"))
            .expect("service")
            .scaling
            .min_instances,
        1
    );
    // The jobs ran as the app's role through the connector, the password a secret reference.
    let job = world.run_jobs.executions()[0].spec.clone();
    assert_eq!(
        job.cloudsql_instances,
        vec![format!("{PAID}:europe-west1:zcd-shop")]
    );
    assert!(
        job.env
            .iter()
            .any(|var| var.name == "PGUSER" && var.value == EnvValue::Literal("app".into()))
    );
    assert!(
        job.env
            .iter()
            .any(|var| var.name == "PGPASSWORD" && matches!(var.value, EnvValue::Secret { .. }))
    );
}

#[test]
fn an_abort_is_refused_once_lifting_read_only_mode_started_even_if_it_failed() {
    let world = cloud_sql_world();
    world.run_jobs.script(|_| ExecutionOutcome::Failed {
        message: "connection refused".into(),
    });
    let request = request(manifest("api-neon", CLOUD_SQL));
    let plan = world.plan(&request).expect("plan");
    let err = world.apply(&plan).expect_err("the lift fails");
    assert!(
        err.to_string().contains(STEP_NEW_DB_READ_ONLY_LIFTED),
        "{err}"
    );
    let progress = world.progress();
    assert!(!progress.is_done(STEP_NEW_DB_READ_ONLY_LIFTED));
    assert!(progress.done_or_started(STEP_NEW_DB_READ_ONLY_LIFTED));
    assert!(
        abort_allowed(&progress).is_err(),
        "the lift may have taken effect"
    );
    // The redirect is done and recorded; the resume plans only the rest.
    assert!(progress.is_done(&format!("switch-redirect-{HOME}")));
    let again = world.plan(&request).expect("plan");
    let left = steps(&again);
    assert!(matches!(left[0], Step::LiftNewReadOnly), "{left:#?}");
}

#[test]
fn a_tripped_old_project_refuses_the_stage_with_exit_20() {
    let world = World::new("/", false);
    let killswitch = killswitch_service(&project(HOME));
    block_on(world.run.set_labels(
        &killswitch,
        &[(LABEL_KS_LEVEL.to_owned(), "50".to_owned())].into(),
    ))
    .expect("labels");
    let err = world
        .plan(&request(manifest("static", "[graduate]\nceiling = 25\n")))
        .expect_err("refused");
    assert_eq!(err.exit_code(), 20, "{err}");
}

#[test]
fn a_plan_before_the_data_stage_is_finished_is_refused() {
    let world = World::new("/", false);
    let mut progress = world.progress();
    progress
        .done_steps
        .retain(|id| id != &stage_done_id(Stage::Data));
    world.put_progress(&progress);
    let err = world
        .plan(&request(manifest("static", "[graduate]\nceiling = 25\n")))
        .expect_err("refused");
    assert!(err.to_string().contains("stage data"), "{err}");
    let _ = StepId::parse("switch-move-domain").expect("id");
}

#[test]
fn a_firestore_app_writes_again_once_the_probes_agree_long_enough() {
    let world = World::new("/", false);
    world.probe.set_response(
        &format!("https://{PAID}.web.app/health"),
        http_response(200, &[]),
    );
    // Every probe after the change writes: 60 probes 15 s apart reach the 7 minutes.
    let lines: Vec<String> = (1..=60)
        .map(|n| format!("{{\"action\": \"probe\", \"result\": \"written\", \"probe\": {n}}}"))
        .collect();
    world.run_jobs.script(move |_| {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        ScriptedExecution::ends(ExecutionOutcome::Succeeded).with_log(&refs)
    });
    let request = request(manifest("api-firestore", "[graduate]\nceiling = 25\n"));
    let plan = world.plan(&request).expect("plan");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        spec.warnings.iter().any(|w| w.contains("7 to 10 minutes")),
        "{:#?}",
        spec.warnings
    );
    world.apply(&plan).expect("apply");
    // Both runtime accounts may write in the paid project, none only read.
    let policy = world.projects.iam_policy(&project(PAID)).expect("policy");
    for account in [
        format!("serviceAccount:zcd-run-1a2b3c@{PAID}.iam.gserviceaccount.com"),
        format!("serviceAccount:zcd-run@{HOME}.iam.gserviceaccount.com"),
    ] {
        let member = zcd_core::ports::Principal(account.clone());
        assert!(
            policy.has_member("roles/datastore.user", &member),
            "{account}"
        );
        assert!(
            !policy.has_member("roles/datastore.viewer", &member),
            "{account}"
        );
    }
    // One probe job under each account, in its own project, against the paid project.
    let jobs: Vec<(String, zcd_core::ports::JobSpec)> = world
        .run_jobs
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            zcd_testkit::RunJobsCall::UpsertJob { name, spec } => {
                Some((name.project.to_string(), *spec))
            }
            _ => None,
        })
        .collect();
    let projects: Vec<&str> = jobs.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(projects, vec![PAID, HOME]);
    assert!(jobs.iter().all(|(_, spec)| spec.env.iter().any(|var| {
        var.name == "ZCD_TARGET_PROJECT" && var.value == EnvValue::Literal(PAID.into())
    })));
    let progress = world.progress();
    assert!(abort_allowed(&progress).is_err());
    assert!(progress.stage_finished(Stage::Switch));
}

/// A probe job runs its 60 probes for 15 minutes, whatever they find: the stage waits for it as
/// long as the job's time limit, not only the 10 minutes of an SQL job.
#[test]
fn the_stage_waits_for_a_probe_job_that_runs_its_whole_15_minutes() {
    let world = World::new("/", false);
    world.probe.set_response(
        &format!("https://{PAID}.web.app/health"),
        http_response(200, &[]),
    );
    let lines: Vec<String> = (1..=60)
        .map(|n| format!("{{\"action\": \"probe\", \"result\": \"written\", \"probe\": {n}}}"))
        .collect();
    // 15 minutes at one poll every 5 s.
    world.run_jobs.script(move |_| {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        ScriptedExecution::ends(ExecutionOutcome::Succeeded)
            .with_log(&refs)
            .running_for(180)
    });
    let request = request(manifest("api-firestore", "[graduate]\nceiling = 25\n"));
    let plan = world.plan(&request).expect("plan");
    world.apply(&plan).expect("the probe jobs finish");
    assert!(world.progress().stage_finished(Stage::Switch));
}

// ---------------------------------------------------------------------------------------------
// --abort after the switch stage, and the cleanup stage
// ---------------------------------------------------------------------------------------------

fn abort_request(manifest: Manifest) -> GraduateRequest {
    GraduateRequest {
        abort: true,
        stage: None,
        ..request(manifest)
    }
}

fn cleanup_request(manifest: Manifest, delete_data: bool) -> GraduateRequest {
    GraduateRequest {
        stage: Some(Stage::Cleanup),
        confirm: Some("shop".into()),
        delete_data: delete_data.then(|| "shop".to_owned()),
        ..request(manifest)
    }
}

fn live_old_site(world: &World) -> HostingConfig {
    let release = block_on(zcd_core::ports::HostingApi::current_release(
        &world.hosting,
        &site(HOME),
    ))
    .expect("read")
    .expect("released");
    world
        .hosting
        .version(&release.version.expect("version"))
        .expect("live version")
        .config
}

/// A static app has no database to lift: until the cleanup stage makes a redirect permanent the
/// move can be aborted, and the old shared site gets back exactly the rules it had (the app's
/// rewrite where it was, no redirect).
#[test]
fn an_abort_after_the_switch_of_a_static_app_gives_the_old_site_its_rules_back() {
    let world = World::new("/shop", true);
    world.probe.set_response(
        &format!("https://{PAID}.web.app/shop/"),
        http_response(200, &[]),
    );
    let manifest = manifest(
        "static",
        "[route]\npath = \"/shop\"\ndomain = \"apps.example.com\"\n\n[graduate]\nceiling = 25\n",
    );
    let before = live_old_site(&world);
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    assert_ne!(live_old_site(&world), before, "the switch redirected");
    let abort = world.plan(&abort_request(manifest.clone())).expect("abort");
    world.apply(&abort).expect("abort applied");
    let after = live_old_site(&world);
    assert_eq!(after.rewrites, before.rewrites);
    assert_eq!(after.redirects, before.redirects);
    assert!(world.run.service(&service_name(PAID, "shop")).is_none());
    let progress = world.progress();
    assert!(progress.redirects.is_empty() && progress.done_steps.is_empty());
    let pointer: Pointer = serde_json::from_slice(
        &world
            .objects
            .object(&pointer_location(ProjectNumber(HOME_NUMBER), "shop"))
            .expect("pointer")
            .bytes,
    )
    .expect("pointer json");
    assert_eq!(pointer.stage, PointerStage::Create);
}

/// The cleanup stage finds the old Postgres database still read-only (the switch stage leaves it
/// so): it turns the maintenance function off before the drop (which refuses an "on"
/// function), and a refused drop is an error, never a done step.
#[test]
fn the_cleanup_makes_the_old_database_writable_before_it_drops_the_maintenance_schema() {
    let world = cloud_sql_world();
    world.run_jobs.script(|n| match n {
        1 => sql_log("off"),
        2 => sql_log("probe"),
        _ => sql_log("drop"),
    });
    let old_on = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let job = |purpose: &str| RunJobName {
        project: project(HOME),
        region: "europe-west1".into(),
        job: format!("zcd-shop-{purpose}"),
    };
    let off = old_on.clone();
    world.run_jobs.script_job(&job("pg-off-old"), move |_| {
        off.store(false, Ordering::SeqCst);
        sql_log("off")
    });
    let drop = old_on.clone();
    world.run_jobs.script_job(&job("pg-drop-old"), move |_| {
        if drop.load(Ordering::SeqCst) {
            ScriptedExecution::ends(ExecutionOutcome::Failed {
                message: "exit code 3".into(),
            })
            .with_log(&[
                "psql:/tmp/zcd.sql:12: ERROR:  zcd-pg refused: the maintenance function is on, \
                 not off: turn maintenance mode off first",
            ])
        } else {
            sql_log("drop")
        }
    });
    let manifest = manifest("api-neon", CLOUD_SQL);
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    let plan = world
        .plan(&cleanup_request(manifest, false))
        .expect("cleanup plan");
    world.apply(&plan).expect("cleanup");
    assert!(
        !old_on.load(Ordering::SeqCst),
        "the old database is writable"
    );
    let old = world
        .progress()
        .maintenance
        .db
        .into_iter()
        .find(|db| db.which == DbWhich::Old)
        .expect("old database");
    assert_eq!(old.state, ReadOnlyState::Dropped);
}

#[test]
fn an_abort_once_the_new_database_is_writable_is_refused() {
    let world = cloud_sql_world();
    world.run_jobs.script(|n| match n {
        1 => sql_log("off"),
        2 => sql_log("probe"),
        _ => sql_log("drop"),
    });
    let manifest = manifest("api-neon", CLOUD_SQL);
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    let err = world
        .plan(&abort_request(manifest))
        .expect_err("refused after the lift");
    assert!(err.to_string().contains("writable"), "{err}");
    assert!(world.run.service(&service_name(PAID, "shop")).is_some());
}

/// The cleanup stage turns the 302 to the app's own domain into a 301 (its certificate is
/// active), keeps the old site with the redirect, deletes the old service, and records `done`;
/// from then on `--abort` is refused.
#[test]
fn the_cleanup_makes_the_redirect_to_the_own_domain_permanent_and_keeps_the_old_site() {
    let world = moving_world(vec![cname(PAID)]);
    world.on_pause(|world, _, _| take_over_when_in_dns(world, DOMAIN));
    let manifest = manifest("static", STATIC_WITH_DOMAIN);
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    // Without the consent nothing is planned.
    let err = world
        .plan(&GraduateRequest {
            confirm: None,
            ..cleanup_request(manifest.clone(), false)
        })
        .expect_err("needs --confirm");
    assert!(err.to_string().contains("--confirm=shop"), "{err}");
    let plan = world
        .plan(&cleanup_request(manifest.clone(), false))
        .expect("cleanup plan");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    let StageSteps::Cleanup(steps) = &spec.steps else {
        panic!("a cleanup plan");
    };
    assert!(
        steps
            .iter()
            .any(|step| step.id().as_str() == "redirect-301"),
        "{steps:#?}"
    );
    world.apply(&plan).expect("cleanup");
    // The old site stays, its redirect is permanent.
    let sites: Vec<String> = block_on(zcd_core::ports::HostingApi::list_sites(
        &world.hosting,
        &project(HOME),
    ))
    .expect("sites")
    .into_iter()
    .map(|site| site.id.0)
    .collect();
    assert!(sites.contains(&HOME.to_owned()));
    let live = live_old_site(&world);
    assert_eq!(live.redirects.len(), 1);
    assert_eq!(live.redirects[0].status_code, 301);
    assert_eq!(
        live.redirects[0].location,
        format!("https://{DOMAIN}/:rest")
    );
    assert!(world.run.service(&service_name(HOME, "shop")).is_none());
    let progress = world.progress();
    assert!(progress.stage_finished(Stage::Cleanup));
    assert_eq!(
        progress.redirects[0].status,
        RedirectStatus::MovedPermanently
    );
    let pointer: Pointer = serde_json::from_slice(
        &world
            .objects
            .object(&pointer_location(ProjectNumber(HOME_NUMBER), "shop"))
            .expect("pointer")
            .bytes,
    )
    .expect("pointer json");
    assert_eq!(pointer.stage, PointerStage::Done);
    let err = world
        .plan(&abort_request(manifest.clone()))
        .expect_err("no abort");
    assert!(err.to_string().contains("301"), "{err}");
    assert!(matches!(
        world
            .plan(&cleanup_request(manifest, false))
            .expect("again"),
        GraduatePlan::Nothing { .. }
    ));
}

/// A redirect to `*.web.app` stays 302: only the app's own domain gets a 301.
#[test]
fn the_cleanup_keeps_a_302_to_the_web_app_address() {
    let world = World::new("/shop", true);
    world.probe.set_response(
        &format!("https://{PAID}.web.app/shop/"),
        http_response(200, &[]),
    );
    let manifest = manifest(
        "static",
        "[route]\npath = \"/shop\"\ndomain = \"apps.example.com\"\n\n[graduate]\nceiling = 25\n",
    );
    world
        .apply(&world.plan(&request(manifest.clone())).expect("plan"))
        .expect("switch");
    world
        .apply(
            &world
                .plan(&cleanup_request(manifest, false))
                .expect("cleanup plan"),
        )
        .expect("cleanup");
    let live = live_old_site(&world);
    assert_eq!(live.redirects[0].status_code, 302);
    let blog: Vec<&Rewrite> = live
        .rewrites
        .iter()
        .filter(|rewrite| matches!(&rewrite.target, RewriteTarget::Run { service_id, .. } if service_id == "blog"))
        .collect();
    assert_eq!(blog.len(), 1, "the other app keeps its route");
}

/// Old Firestore data stays without `--delete-data`; with it, only the app's documents of the
/// shared `(default)` go (found by collection group), never another app's of the same group.
#[test]
fn the_cleanup_deletes_old_firestore_data_only_with_the_flag_and_only_the_apps() {
    for delete_data in [false, true] {
        let world = World::new("/", false);
        world.probe.set_response(
            &format!("https://{PAID}.web.app/health"),
            http_response(200, &[]),
        );
        let lines: Vec<String> = (1..=60)
            .map(|n| format!("{{\"action\": \"probe\", \"result\": \"written\", \"probe\": {n}}}"))
            .collect();
        world.run_jobs.script(move |_| {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            ScriptedExecution::ends(ExecutionOutcome::Succeeded).with_log(&refs)
        });
        for (path, fields) in [
            ("orders/o1", "{\"n\":1}"),
            ("orders/o1/lines/l1", "{\"q\":3}"),
            ("blog/b1/lines/x1", "{\"t\":\"other app\"}"),
        ] {
            world
                .firestore_data
                .put_document(&project(HOME), "(default)", path, fields);
        }
        let manifest = manifest(
            "api-firestore",
            "[graduate]\nceiling = 25\nfirestore_collections = [\"orders\"]\n",
        );
        world
            .apply(&world.plan(&request(manifest.clone())).expect("plan"))
            .expect("switch");
        let mut progress = world.progress();
        progress.collections = vec!["lines".into(), "orders".into()];
        world.put_progress(&progress);
        let plan = world
            .plan(&cleanup_request(manifest, delete_data))
            .expect("cleanup plan");
        world.apply(&plan).expect("cleanup");
        let mut left = world.firestore_data.documents(&project(HOME), "(default)");
        left.sort();
        if delete_data {
            assert_eq!(left, ["blog/b1/lines/x1"], "only the app's documents went");
        } else {
            assert_eq!(left.len(), 3, "no data without the flag: {left:?}");
        }
    }
}
