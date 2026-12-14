//! `zcd downgrade` on in-memory fakes: the app goes back from its paid project to its zero-cost
//! project in the five stages, and the paid project ends as a zero-cost project whose month's
//! spend so far does not close it at once.
//!
//! The world starts where a finished `zcd graduate` left it: the static app `shop` serves from
//! the paid project, the zero-cost project's site redirects its path there with a 302, the guard
//! of the paid project runs in the zero-cost project, and the paid project carries the ceiling.

use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::changes::RepoFiles;
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::ks_guard::{guard_service, killswitch_service};
use zcd_core::ks_state::{
    Amount, GraduateState, HardStop, HardStopMode, KsState, LABEL_KS_LEVEL, OnCeiling, Timestamp,
    TripLevel, state_object,
};
use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BillingInfo, Budget, BudgetName, BuildFile,
    CreditTypesTreatment, DnsApi, EnvVar, ExecutionOutcome, HostingConfig, IdTokenSource, Ingress,
    Labels, Money, NewService, ObjectName, OciRepo, PortError, Project, ProjectId, ProjectNumber,
    ProjectState, QuotaRoutes, QuotaRouting, Redirect, RevisionTemplate, Rewrite, RewriteTarget,
    RunApi, RunJobName, SecretValue, ServiceAccount, ServiceName, Site, SiteId, SqlDiskKind,
    SqlInstance, SqlInstanceName, SqlInstanceState, UrlPattern,
};
use zcd_core::reconcile::deploy::{AuditFinding, EmbeddedAudit};
use zcd_core::reconcile::graduate::create::{guard_account, spend_cap_display_name};
use zcd_core::reconcile::graduate::downgrade::cleanup::downgrade_ack;
use zcd_core::reconcile::graduate::downgrade::{Step, downgraded_manifest};
use zcd_core::reconcile::graduate::labels::{
    LABEL_GRADUATE, LABEL_GRADUATE_PRIVATE, LABEL_GRADUATED_TO,
};
use zcd_core::reconcile::graduate::progress::{
    Pointer, PointerStage, Progress, RedirectStatus, pointer_location, progress_location,
    stage_done_id,
};
use zcd_core::reconcile::graduate::{
    BillingMode, Direction, GraduateError, GraduatePlan, GraduatePorts, GraduateRequest, Stage,
    StageSteps, apply_downgrade, plan_downgrade,
};
use zcd_core::reconcile::init::{DistBinary, HOST_ISOLATED, LABEL_APP, LABEL_HOST};
use zcd_core::reconcile::neon::{ANNOTATION_NEON_PROJECT, app_runtime_account, database_secret};
use zcd_core::reconcile::revive::history::{history_object_name, interval_start, trip_threshold};
use zcd_core::reconcile::{Clock, Pause};
use zcd_testkit::{
    BudgetsCall, FakeAlerting, FakeAr, FakeAsset, FakeBilling, FakeBuckets, FakeBudgets,
    FakeCatalog, FakeCloudSql, FakeCompute, FakeFirebase, FakeFirestore, FakeFirestoreData,
    FakeGitHub, FakeHosting, FakeHttpProbe, FakeIam, FakeImageBuilder, FakeLocalSmoke, FakeLogging,
    FakeMonitoring, FakeOci, FakePasswords, FakeProjects, FakePubSub, FakeRegistry,
    FakeRemoteBranch, FakeRun, FakeRunJobs, FakeScheduler, FakeSecrets, FakeServiceUsage,
    FakeStateStore, FakeWorkloadIdentity, MemoryPlanStore, MemoryRepo, RunJobsCall,
    ScriptedExecution, SteppingClock, block_on, http_response,
};

const HOME: &str = "zcd-home-4f2a1c";
const PAID: &str = "zcd-shop-9b8c7d";
const HOME_NUMBER: u64 = 111;
const PAID_NUMBER: u64 = 222;
const ACCOUNT: &str = "000000-000000-000000";
const T0: u64 = 1_796_032_800; // 2026-11-30T10:00:00Z
const REGION: &str = "europe-west1";

fn project(id: &str) -> ProjectId {
    ProjectId::parse(id).expect("project id")
}

fn site(id: &str) -> SiteId {
    SiteId(id.into())
}

fn hard_stop(id: &str) -> HardStop {
    HardStop {
        mode: HardStopMode::Off,
        consented_by: None,
        consented_at: None,
        project_id: id.into(),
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

struct Wait<'c> {
    clock: &'c SteppingClock,
}

#[async_trait]
impl Pause for Wait<'_> {
    async fn pause(&self, duration: Duration, _reason: &str) {
        self.clock.advance(duration);
    }

    async fn time_limit(&self, _duration: Duration) {}
}

const MANIFEST: &str = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \
                        \"zcd-shop-9b8c7d\"\nisolated = true\n\n[deploy]\nbranch = \"main\"\n\n\
                        [graduate]\nceiling = 25\n";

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
    repo: MemoryRepo,
    sources: KillswitchSources,
    dist: DistBinary,
    clock: SteppingClock,
    routes: Routes,
    plans: MemoryPlanStore,
}

fn template(project_id: &str, account: &str, image: String) -> RevisionTemplate {
    RevisionTemplate {
        revision: None,
        image,
        port: 8080,
        memory: "512Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 10,
        concurrency: None,
        request_timeout: None,
        service_account: format!("{account}@{project_id}.iam.gserviceaccount.com"),
        env: Vec::<EnvVar>::new(),
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

fn service_name(project_id: &str, service: &str) -> ServiceName {
    ServiceName {
        project: project(project_id),
        region: REGION.into(),
        service: service.into(),
    }
}

fn redirect_source() -> String {
    "^/(?P<rest>.*)$".to_owned()
}

impl World {
    fn new() -> Self {
        Self::build(MANIFEST, None, true)
    }

    /// The world with `manifest` in the repository, the paid project's Cloud SQL instance and
    /// the zero-cost project (or not).
    fn build(manifest: &str, instance: Option<SqlInstance>, home: bool) -> Self {
        let paid_labels: Labels = [
            (LABEL_GRADUATE.to_owned(), "shop".to_owned()),
            (LABEL_KS_LEVEL.to_owned(), "0".to_owned()),
            (LABEL_HOST.to_owned(), HOST_ISOLATED.to_owned()),
            (LABEL_APP.to_owned(), "shop".to_owned()),
        ]
        .into();
        let account = BillingAccountId(ACCOUNT.into());
        let money = |units: i64| Money {
            currency_code: "EUR".into(),
            units,
            nanos: 0,
        };
        let world = Self {
            projects: {
                let projects = FakeProjects::new();
                if home {
                    projects.with_project(Project {
                        id: project(HOME),
                        number: ProjectNumber(HOME_NUMBER),
                        display_name: HOME.into(),
                        labels: Labels::new(),
                        state: ProjectState::Active,
                        parent: None,
                        etag: None,
                    })
                } else {
                    projects
                }
            }
            .with_project(Project {
                id: project(PAID),
                number: ProjectNumber(PAID_NUMBER),
                display_name: PAID.into(),
                labels: paid_labels,
                state: ProjectState::Active,
                parent: None,
                etag: None,
            }),
            billing: FakeBilling::new()
                .with_account(BillingAccount {
                    id: account.clone(),
                    display_name: "mine".into(),
                    open: true,
                    currency_code: "EUR".into(),
                })
                .with_link(BillingInfo {
                    project: project(PAID),
                    account: Some(account.clone()),
                    enabled: true,
                }),
            budgets: FakeBudgets::new().with_budget(
                account.clone(),
                Budget {
                    name: BudgetName(format!("billingAccounts/{ACCOUNT}/budgets/cap")),
                    display_name: spend_cap_display_name(&project(PAID)),
                    amount: Some(money(25)),
                    projects: vec![ProjectNumber(PAID_NUMBER)],
                    threshold_percents: vec![50, 80, 100],
                    credit_types: CreditTypesTreatment::ExcludeAll,
                    pubsub_topic: None,
                },
            ),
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
            hosting: FakeHosting::new()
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
                        redirects: vec![Redirect {
                            pattern: UrlPattern::Regex(redirect_source()),
                            location: format!("https://{PAID}.web.app/:rest"),
                            status_code: 302,
                        }],
                        ..HostingConfig::default()
                    },
                )
                .with_live_config(
                    &site(PAID),
                    HostingConfig {
                        rewrites: vec![Rewrite {
                            pattern: UrlPattern::Glob("**".into()),
                            target: RewriteTarget::Run {
                                service_id: "shop".into(),
                                region: REGION.into(),
                            },
                        }],
                        ..HostingConfig::default()
                    },
                ),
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
            cloudsql: match instance {
                Some(instance) => FakeCloudSql::new().with_instance(instance, &["app"]),
                None => FakeCloudSql::new(),
            },
            run_jobs: FakeRunJobs::new(),
            oci: FakeOci::new(),
            firestore_data: FakeFirestoreData::new(),
            catalog: FakeCatalog::synthetic(),
            remote: FakeRemoteBranch::new(),
            repo: MemoryRepo::new("memory://shop").with_file("zcd.toml", manifest),
            sources: sources(),
            dist: DistBinary {
                version: "0.3.0".into(),
                target: "x86_64-unknown-linux-musl".into(),
                bytes: b"\x7fELF zcd".to_vec(),
            },
            clock: SteppingClock::at(UNIX_EPOCH + Duration::from_secs(T0)),
            routes: Routes::default(),
            plans: MemoryPlanStore::new(),
        };
        world.seed();
        world
    }

    /// The paid project's spend this month so far, as the kill switch recorded it.
    fn spend(&self, cost: &str) {
        let interval = interval_start(self.clock.now());
        let line = format!(
            "{{\"key\":\"k1\",\"interval\":\"{}\",\"cost\":\"{cost}\",\"budget\":\"25\",\
             \"level\":0}}\n",
            interval.as_str()
        );
        self.objects.put(
            &ObjectName {
                bucket: format!("zcd-state-{PAID_NUMBER}"),
                object: history_object_name(&interval),
            },
            line.as_bytes(),
        );
    }

    fn seed(&self) {
        // Kill-switch states: the zero-cost project's, the paid project's with its ceiling.
        self.objects.put(
            &state_object(ProjectNumber(HOME_NUMBER)),
            &KsState::fresh(hard_stop(HOME))
                .to_canonical_bytes()
                .expect("state"),
        );
        let graduate = GraduateState {
            app: "shop".into(),
            ceiling: "25".parse::<Amount>().expect("amount"),
            currency: "EUR".into(),
            fixed_monthly: Amount::ZERO,
            on_ceiling: OnCeiling::Stop,
            budget_id: "zcd".into(),
            prices_sha256: "ab".repeat(32),
            ceiling_alert: None,
        };
        self.objects.put(
            &state_object(ProjectNumber(PAID_NUMBER)),
            &KsState::fresh_graduate(hard_stop(PAID), graduate)
                .to_canonical_bytes()
                .expect("state"),
        );
        self.spend("3.2");
        // The zero-cost project's kill switch and the paid project's guard there.
        let level = [(LABEL_KS_LEVEL.to_owned(), "0".to_owned())];
        for (name, account) in [
            (killswitch_service(&project(HOME)), "zcd-killswitch"),
            (guard_service(&project(HOME), "shop"), "zcd-guard-shop"),
        ] {
            block_on(self.run.create_service(
                &name,
                &NewService {
                    template: template(HOME, account, "ks@sha256:1".into()),
                    ingress: Ingress::Internal,
                    labels: level.clone().into(),
                },
            ))
            .expect("kill switch");
        }
        let guard = guard_account(&project(HOME), "shop");
        self.iam.insert_service_account(ServiceAccount {
            email: guard.email(),
            name: guard,
            unique_id: "1".into(),
            display_name: "guard".into(),
            disabled: false,
        });
        // The app in the paid project, by digest.
        let repo = OciRepo {
            host: format!("{REGION}-docker.pkg.dev"),
            path: format!("{PAID}/zcd-apps/shop"),
        };
        let digest = self.oci.put_image(&repo, "r1", &["app"]);
        block_on(self.run.create_service(
            &service_name(PAID, "shop"),
            &NewService {
                template: template(
                    PAID,
                    "zcd-run",
                    format!("{}/{}@{digest}", repo.host, repo.path),
                ),
                ingress: Ingress::All,
                labels: [("zcd-project".to_owned(), "shop".to_owned())].into(),
            },
        ))
        .expect("paid service");
        // The graduate, finished: all its stages and the redirect of the old site.
        let mut progress = Progress::start(
            "shop",
            Direction::Up,
            project(HOME),
            project(PAID),
            BillingMode::Own,
            Timestamp::from_system_time(UNIX_EPOCH + Duration::from_secs(T0 - 86_400)),
        );
        for stage in Stage::ALL {
            progress.mark_done(stage_done_id(stage));
        }
        progress.stage = Stage::Cleanup;
        progress
            .redirects
            .push(zcd_core::reconcile::graduate::progress::Redirect {
                site: HOME.into(),
                status: RedirectStatus::Found,
                rule: format!("{} https://{PAID}.web.app/:rest", redirect_source()),
            });
        self.objects.put(
            &progress_location(ProjectNumber(PAID_NUMBER)),
            &serde_json::to_vec(&progress).expect("progress"),
        );
        self.objects.put(
            &pointer_location(ProjectNumber(HOME_NUMBER), "shop"),
            &serde_json::to_vec(&Pointer {
                to_project: project(PAID),
                stage: PointerStage::Done,
            })
            .expect("pointer"),
        );
        // The new address answers once the app is routed there.
        self.probe
            .set_response(&format!("https://{HOME}.web.app/"), http_response(200, &[]));
        self.probe.set_bearer_response(
            &format!("https://shop-fake.{REGION}.run.app/"),
            http_response(200, &[]),
        );
    }

    /// The config of the version `site` serves.
    fn live(&self, id: &str) -> HostingConfig {
        use zcd_core::ports::HostingApi;
        let release = block_on(self.hosting.current_release(&site(id)))
            .expect("release")
            .expect("released");
        let version = release.version.expect("a version");
        block_on(self.hosting.get_version(&version))
            .expect("version")
            .expect("exists")
            .config
    }

    fn progress(&self) -> Progress {
        let stored = self
            .objects
            .object(&progress_location(ProjectNumber(PAID_NUMBER)))
            .expect("progress");
        serde_json::from_slice(&stored.bytes).expect("progress json")
    }

    fn paid_state(&self) -> KsState {
        let stored = self
            .objects
            .object(&state_object(ProjectNumber(PAID_NUMBER)))
            .expect("state");
        KsState::parse(&stored.bytes).expect("state parses")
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
            dns: None::<&dyn DnsApi>,
            dns_backups: &NoBackups,
            neon: None,
            cloudsql: &self.cloudsql,
            run_jobs: &self.run_jobs,
            oci: &self.oci,
            image_copy: &self.oci,
            firestore_data: &self.firestore_data,
            catalog: &self.catalog,
            remote: &self.remote,
            repo: Some(&self.repo as &dyn RepoFiles),
            killswitch_sources: &self.sources,
            dist: &self.dist,
            pause,
            clock: &self.clock,
            quota: &self.routes,
        }
    }

    fn request(&self) -> GraduateRequest {
        let text = String::from_utf8(self.repo.file("zcd.toml").expect("zcd.toml")).expect("utf8");
        GraduateRequest {
            manifest: Manifest::from_toml_str(&text).expect("manifest"),
            billing: None,
            stage: None,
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

    fn plan(&self, request: &GraduateRequest) -> Result<GraduatePlan, GraduateError> {
        let pause = Wait { clock: &self.clock };
        block_on(plan_downgrade(
            self.ports(&pause),
            request,
            &self.plans,
            self.clock.now(),
        ))
    }

    fn apply(&self, plan: &GraduatePlan) -> Result<Vec<String>, GraduateError> {
        let GraduatePlan::Planned { stored, .. } = plan else {
            panic!("nothing was planned: {plan:?}");
        };
        let pause = Wait { clock: &self.clock };
        block_on(apply_downgrade(
            self.ports(&pause),
            &self.plans,
            &stored.id,
            None,
            self.clock.now(),
        ))
        .map(|applied| applied.lines)
    }

    /// Plans and applies the next stage.
    fn stage(&self, request: &GraduateRequest) -> (Stage, Vec<String>) {
        let plan = self.plan(request).expect("planned");
        let GraduatePlan::Planned { spec, .. } = &plan else {
            panic!("nothing was planned: {plan:?}");
        };
        let stage = spec.stage;
        let lines = self.apply(&plan).expect("applied");
        (stage, lines)
    }

    /// The person commits and pushes the repository to `origin/main`.
    fn push(&self) {
        for path in self.repo.paths() {
            let bytes = self.repo.file(path.as_str()).expect("file");
            self.remote.push_file("main", path.as_str(), bytes);
        }
    }
}

struct NoBackups;

impl zcd_core::domain::DnsBackups for NoBackups {
    fn save(
        &self,
        _domain: &str,
        _file: &zcd_core::domain::BackupFile,
        _origin: zcd_core::domain::BackupOrigin,
    ) -> std::io::Result<String> {
        Ok(String::new())
    }

    fn list(
        &self,
        _domain: &str,
    ) -> std::io::Result<
        Vec<(
            zcd_core::domain::BackupFile,
            String,
            zcd_core::domain::BackupOrigin,
        )>,
    > {
        Ok(Vec::new())
    }
}

#[test]
fn a_static_app_goes_back_in_five_stages_and_its_paid_project_stays_open() {
    let world = World::new();

    // create: the app's service in the zero-cost project, closed, from [run], routed on its site.
    let (stage, lines) = world.stage(&world.request());
    assert_eq!(stage, Stage::Create, "{lines:#?}");
    let zero = block_on(world.run.get_service(&service_name(HOME, "shop")))
        .expect("read")
        .expect("zero-cost service");
    assert_eq!(
        zero.labels.get(LABEL_GRADUATE_PRIVATE).map(String::as_str),
        Some("true")
    );
    assert!(
        world
            .run
            .iam_members(&zero.name, "roles/run.invoker")
            .iter()
            .all(|member| member.0 != "allUsers"),
        "closed until the switch stage"
    );
    assert_eq!(world.progress().direction, Direction::Down);
    assert!(world.progress().graduate.is_some(), "[graduate] recorded");

    // ci: zcd.toml back to the zero-cost project without [graduate]; waits for the push.
    let (stage, lines) = world.stage(&world.request());
    assert_eq!(stage, Stage::Ci);
    assert!(
        lines.iter().any(|line| line.starts_with("next:")),
        "{lines:#?}"
    );
    let text = String::from_utf8(world.repo.file("zcd.toml").expect("file")).expect("utf8");
    let moved = Manifest::from_toml_str(&text).expect("manifest");
    assert_eq!(moved.project.as_deref(), Some(HOME));
    assert!(!moved.isolated && moved.graduate.is_none(), "{text}");
    let paid = block_on(world.run.get_service(&service_name(PAID, "shop")))
        .expect("read")
        .expect("paid service");
    assert_eq!(
        paid.labels.get(LABEL_GRADUATED_TO).map(String::as_str),
        Some(HOME),
        "deploys to the paid project stop"
    );
    world.push();
    let (stage, _) = world.stage(&world.request());
    assert_eq!(stage, Stage::Ci);
    assert!(world.progress().stage_finished(Stage::Ci));

    // data: a static app moves no data.
    let (stage, _) = world.stage(&world.request());
    assert_eq!(stage, Stage::Data);

    // switch: the zero-cost site serves the app again, the paid site redirects with a 302.
    let (stage, lines) = world.stage(&world.request());
    assert_eq!(stage, Stage::Switch, "{lines:#?}");
    let home = world.live(HOME);
    assert!(home.redirects.is_empty(), "the 302 is gone: {home:?}");
    assert!(home.rewrites.iter().any(
        |r| matches!(&r.target, RewriteTarget::Run { service_id, .. } if service_id == "shop")
    ));
    let paid_site = world.live(PAID);
    assert_eq!(paid_site.redirects.len(), 1);
    assert_eq!(paid_site.redirects[0].status_code, 302);
    assert!(
        paid_site.redirects[0]
            .location
            .starts_with(&format!("https://{HOME}.web.app"))
    );
    let zero = block_on(world.run.get_service(&service_name(HOME, "shop")))
        .expect("read")
        .expect("zero-cost service");
    assert!(!zero.labels.contains_key(LABEL_GRADUATE_PRIVATE));

    // cleanup: refused without --confirm, then the paid project becomes a zero-cost one.
    let err = world.plan(&world.request()).expect_err("needs --confirm");
    assert!(err.to_string().contains("--confirm=shop"), "{err}");
    let mut confirmed = world.request();
    confirmed.confirm = Some("shop".into());
    world.budgets.clear_calls();
    let (stage, lines) = world.stage(&confirmed);
    assert_eq!(stage, Stage::Cleanup, "{lines:#?}");
    assert!(world.progress().stage_finished(Stage::Cleanup));

    // The spend cap is deleted, never the zcd budget.
    let deleted: Vec<BudgetName> = world
        .budgets
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            BudgetsCall::DeleteBudget(name) => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(
        deleted,
        vec![BudgetName(format!("billingAccounts/{ACCOUNT}/budgets/cap"))]
    );
    // The state has no ceiling, the month's spend is acknowledged.
    let state = world.paid_state();
    assert!(state.graduate.is_none());
    assert_eq!(state.schema, KsState::schema_for(false));
    let ack = state.ack.clone().expect("ack");
    let interval = interval_start(world.clock.now());
    assert_eq!(
        ack.cost_at_ack
            .get(&interval)
            .map(ToString::to_string)
            .as_deref(),
        Some("3.2")
    );
    // The paid project's labels of the ceiling and the guard are gone; the guard too.
    let labels = world.projects.project(&project(PAID)).expect("paid").labels;
    assert!(!labels.contains_key(LABEL_GRADUATE), "{labels:?}");
    assert!(!labels.contains_key(LABEL_KS_LEVEL), "{labels:?}");
    assert!(
        block_on(
            world
                .run
                .get_service(&guard_service(&project(HOME), "shop"))
        )
        .expect("read")
        .is_none()
    );
    // The app's service in the paid project goes; the project and its site stay.
    assert!(
        block_on(world.run.get_service(&service_name(PAID, "shop")))
            .expect("read")
            .is_none()
    );
    assert_eq!(
        world.live(PAID).redirects.len(),
        1,
        "the paid site keeps its redirect"
    );

    // A repeated plan has nothing left to do.
    assert!(matches!(
        world.plan(&confirmed).expect("planned"),
        GraduatePlan::Nothing {
            stage: Stage::Cleanup,
            ..
        }
    ));
}

#[test]
fn after_the_downgrade_the_months_spend_does_not_close_the_project() {
    let interval = interval_start(UNIX_EPOCH + Duration::from_secs(T0));
    let history = format!(
        "{{\"key\":\"k1\",\"interval\":\"{}\",\"cost\":\"3.2\",\"budget\":\"25\",\"level\":0}}\n",
        interval.as_str()
    );
    let ack = downgrade_ack(&interval, Some(history.as_bytes()), None, None);
    // The zero-cost budget of 1: without the ack 3.20 would be 320 % of it at once.
    let budget = Amount::ONE;
    let at = |level| trip_threshold(level, budget, Some(&ack), &interval).expect("threshold");
    assert_eq!(at(TripLevel::L50).to_string(), "3.7");
    assert_eq!(at(TripLevel::L100).to_string(), "4.2");
    assert!(at(TripLevel::L50) > "3.2".parse::<Amount>().expect("amount"));
    assert_eq!(
        trip_threshold(TripLevel::L50, budget, None, &interval)
            .expect("threshold")
            .to_string(),
        "0.5",
        "without the ack the spend so far would trip at once"
    );
    // The state's own record of this month (a ceiling alert, an earlier ack) counts too: the
    // higher one.
    let recorded = downgrade_ack(
        &interval,
        Some(history.as_bytes()),
        None,
        Some("4.5".parse().expect("amount")),
    );
    assert_eq!(
        recorded
            .cost_at_ack
            .get(&interval)
            .map(ToString::to_string)
            .as_deref(),
        Some("4.5")
    );
}

/// Without any record of this month's spend zcd does not make one up (the old ceiling would let
/// the zero-cost project spend up to it unseen): the spend counts as 0, and the first budget
/// message at half the budget closes the project until `zcd revive`.
#[test]
fn without_a_record_of_this_months_spend_the_first_message_at_half_the_budget_closes_it() {
    let interval = interval_start(UNIX_EPOCH + Duration::from_secs(T0));
    let without = downgrade_ack(&interval, None, None, None);
    assert_eq!(without.cost_at_ack.get(&interval), Some(&Amount::ZERO));
    assert_eq!(
        trip_threshold(TripLevel::L50, Amount::ONE, Some(&without), &interval)
            .expect("threshold")
            .to_string(),
        "0.5"
    );

    // The whole downgrade: the state of the paid project acknowledges nothing for this month.
    let world = World::new();
    world.objects.put(
        &ObjectName {
            bucket: format!("zcd-state-{PAID_NUMBER}"),
            object: history_object_name(&interval),
        },
        b"",
    );
    // create, ci (applied before and after the push), data, switch.
    world.stage(&world.request());
    world.stage(&world.request());
    world.push();
    for _ in 0..3 {
        world.stage(&world.request());
    }
    let mut confirmed = world.request();
    confirmed.confirm = Some("shop".into());
    let (stage, lines) = world.stage(&confirmed);
    assert_eq!(stage, Stage::Cleanup);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("no spend of this month is recorded yet")),
        "{lines:#?}"
    );
    let ack = world.paid_state().ack.expect("ack");
    assert_eq!(
        trip_threshold(TripLevel::L50, Amount::ONE, Some(&ack), &interval)
            .expect("threshold")
            .to_string(),
        "0.5"
    );
}

#[test]
fn the_downgraded_zcd_toml_loses_only_the_graduate_table() {
    let home = project(HOME);
    let text = "schema = 1\nname = \"shop\" # mine\nrecipe = \"static\"\nproject = \
                \"zcd-shop-9b8c7d\"\nisolated = true\n\n[graduate]\nceiling = 25\n\
                domain = \"shop.example.com\"\n\n[run]\nport = 8080\n";
    let out = downgraded_manifest(text, &home, false).expect("downgraded");
    assert_eq!(
        out,
        "schema = 1\nname = \"shop\" # mine\nrecipe = \"static\"\nproject = \
         \"zcd-home-4f2a1c\"\n\n[run]\nport = 8080\n"
    );
    let isolated = downgraded_manifest(text, &home, true).expect("downgraded");
    assert!(isolated.contains("isolated = true\n"), "{isolated}");
    assert!(!isolated.contains("[graduate]"), "{isolated}");
}

#[test]
fn a_missing_zero_cost_project_refuses_with_zcd_init() {
    let world = World::build(MANIFEST, None, false);
    let err = world.plan(&world.request()).expect_err("refused");
    assert!(err.to_string().contains("run `zcd init` first"), "{err}");
}

/// A Cloud SQL app of recipe api-neon: the paid project has its instance, the zero-cost project
/// a linked Neon database.
fn cloud_sql_world(neon_objects: &'static [&'static str]) -> World {
    cloud_sql_world_on(neon_objects, 170_004)
}

/// [`cloud_sql_world`] with the Neon database on `neon_version` (`server_version_num`).
fn cloud_sql_world_on(neon_objects: &'static [&'static str], neon_version: u32) -> World {
    let instance = SqlInstance {
        name: SqlInstanceName {
            project: project(PAID),
            instance: "zcd-shop".into(),
        },
        state: SqlInstanceState::Runnable,
        connection_name: format!("{PAID}:{REGION}:zcd-shop"),
        database_version: "POSTGRES_17".into(),
        tier: "db-f1-micro".into(),
        disk_kind: SqlDiskKind::Hdd,
        disk_gb: 10,
        disk_used_bytes: None,
        service_account_email: "p222@gcp-sa-cloud-sql.iam.gserviceaccount.com".into(),
        deletion_protection: true,
        backups: true,
        storage_auto_resize: false,
    };
    let world = World::build(
        &MANIFEST.replace("recipe = \"static\"", "recipe = \"api-neon\""),
        Some(instance),
        true,
    );
    // `zcd neon link` made the app's runtime account and its connection string.
    let runtime = app_runtime_account(&project(HOME), "shop");
    world.iam.insert_service_account(ServiceAccount {
        email: runtime.email(),
        name: runtime,
        unique_id: "2".into(),
        display_name: "shop".into(),
        disabled: false,
    });
    world.secrets.insert_secret(
        &database_secret(&project(HOME), "shop"),
        [("zcd-project".to_owned(), "shop".to_owned())].into(),
        [(ANNOTATION_NEON_PROJECT.to_owned(), "neon-1".to_owned())].into(),
        Some(SecretValue::new(
            b"postgresql://u:p@ep-1-pooler.neon.tech/db".to_vec(),
        )),
    );
    let mut lines: Vec<String> = neon_objects
        .iter()
        .map(|object| {
            let (what, name) = object.split_once(' ').expect("kind and name");
            format!(
                "NOTICE:  zcd-pg {{\"kind\":\"object\",\"what\":\"{what}\",\"name\":\"{name}\"}}"
            )
        })
        .collect();
    lines.push(format!(
        "NOTICE:  zcd-pg {{\"kind\":\"objects-done\",\"objects\":{},\"server_version_num\":{neon_version}}}",
        neon_objects.len()
    ));
    world.run_jobs.script_job(
        &RunJobName {
            project: project(HOME),
            region: REGION.into(),
            job: "zcd-shop-pg-survey".into(),
        },
        move |_| {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            ScriptedExecution::ends(ExecutionOutcome::Succeeded).with_log(&refs)
        },
    );
    world.registry.set_tag(
        zcd_core::ports::PublicImage {
            registry: "docker.io".into(),
            repository: "library/postgres".into(),
            tag: "17-alpine".into(),
        },
        &format!("sha256:{}", "ef".repeat(32)),
    );
    world
}

/// The SQL of every job that ran, decoded.
fn job_scripts(world: &World) -> Vec<String> {
    world
        .run_jobs
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            RunJobsCall::UpsertJob { spec, .. } => {
                spec.env
                    .into_iter()
                    .find_map(|var| match (var.name.as_str(), var.value) {
                        ("ZCD_SQL", zcd_core::ports::EnvValue::Literal(text)) => Some(text),
                        _ => None,
                    })
            }
            _ => None,
        })
        .map(|text| String::from_utf8(unbase64(&text)).expect("utf8"))
        .collect()
}

/// Standard base64 with padding.
fn unbase64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for byte in text.bytes().filter(|b| *b != b'=') {
        let value = ALPHABET.iter().position(|c| *c == byte).expect("base64") as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

#[test]
fn cloud_sql_goes_back_only_into_an_empty_neon_database_and_nothing_foreign_is_dropped() {
    let world = cloud_sql_world(&["table public.theirs", "schema other"]);
    let err = world.plan(&world.request()).expect_err("not empty");
    let text = err.to_string();
    assert!(text.contains("is not empty"), "{text}");
    assert!(text.contains("table public.theirs"), "{text}");
    let scripts = job_scripts(&world);
    assert_eq!(scripts.len(), 1, "only the survey ran");
    for script in &scripts {
        assert!(script.contains("BEGIN READ ONLY;"), "{script}");
        assert!(!script.contains("DROP"), "{script}");
    }
    assert!(
        block_on(world.run.get_service(&service_name(HOME, "shop")))
            .expect("read")
            .is_none(),
        "nothing was created"
    );

    // An empty Neon database: the plan goes on and moves the data back to Neon.
    let empty = cloud_sql_world(&[]);
    let plan = empty.plan(&empty.request()).expect("planned");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        spec.cost_lines
            .iter()
            .any(|line| line.contains("Cloud SQL database goes")),
        "{:#?}",
        spec.cost_lines
    );
    let StageSteps::Downgrade(steps) = &spec.steps else {
        panic!("downgrade steps");
    };
    assert!(
        steps
            .iter()
            .any(|step| matches!(step, Step::CreateService { .. }))
    );
    // The Cloud SQL secrets stay in the paid project.
    let copied: Vec<String> = steps
        .iter()
        .filter_map(|step| match step {
            Step::CopySecrets { copies } => Some(copies.iter().map(|c| c.secret.clone())),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(copied.is_empty(), "{copied:?}");
}

/// Neon on an older Postgres than the Cloud SQL instance refuses the plan before anything is made;
/// the same or a newer one is fine.
#[test]
fn cloud_sql_goes_back_only_into_a_neon_postgres_not_older_than_its_own() {
    let older = cloud_sql_world_on(&[], 160_004);
    let err = older.plan(&older.request()).expect_err("older Neon");
    let text = err.to_string();
    assert!(text.contains("runs Postgres 16, older than"), "{text}");
    assert!(text.contains("17"), "{text}");
    assert!(
        block_on(older.run.get_service(&service_name(HOME, "shop")))
            .expect("read")
            .is_none(),
        "nothing was created"
    );
    let newer = cloud_sql_world_on(&[], 180_001);
    assert!(matches!(
        newer.plan(&newer.request()).expect("planned"),
        GraduatePlan::Planned { .. }
    ));
}

#[test]
fn an_abort_before_the_data_stage_takes_the_downgrade_back() {
    let world = World::new();
    let (stage, _) = world.stage(&world.request());
    assert_eq!(stage, Stage::Create);
    assert!(
        block_on(world.run.get_service(&service_name(HOME, "shop")))
            .expect("read")
            .is_some()
    );
    let mut abort = world.request();
    abort.abort = true;
    let plan = world.plan(&abort).expect("planned");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned: {plan:?}");
    };
    let StageSteps::Downgrade(steps) = &spec.steps else {
        panic!("downgrade steps");
    };
    assert!(matches!(steps.first(), Some(Step::AbortSetup { .. })));
    world.apply(&plan).expect("applied");
    // The zero-cost project's service goes; the paid one serves on.
    assert!(
        block_on(world.run.get_service(&service_name(HOME, "shop")))
            .expect("read")
            .is_none()
    );
    let paid = block_on(world.run.get_service(&service_name(PAID, "shop")))
        .expect("read")
        .expect("paid service");
    assert!(!paid.labels.contains_key(LABEL_GRADUATED_TO));
    // The zero-cost site keeps the redirect to the paid project.
    assert_eq!(world.live(HOME).redirects.len(), 1);
    let progress = world.progress();
    assert!(!progress.aborting());
    assert!(!progress.stage_finished(Stage::Create));
    assert_eq!(progress.redirects.len(), 1, "the redirects stay recorded");
}

#[test]
fn an_abort_after_the_data_stage_started_is_refused() {
    let world = World::new();
    world.stage(&world.request());
    let mut progress = world.progress();
    progress.mark_done(
        zcd_core::reconcile::graduate::progress::StepId::parse("data-setup").expect("id"),
    );
    world.objects.put(
        &progress_location(ProjectNumber(PAID_NUMBER)),
        &serde_json::to_vec(&progress).expect("progress"),
    );
    let mut abort = world.request();
    abort.abort = true;
    let err = world.plan(&abort).expect_err("refused");
    assert!(err.to_string().contains("--resume"), "{err}");
}

#[test]
fn an_own_domain_in_a_shared_project_gets_a_site_of_its_own() {
    use zcd_core::reconcile::graduate::downgrade::own_site;
    use zcd_core::reconcile::graduate::progress::Redirect as Recorded;
    use zcd_core::reconcile::route::app_site_id;
    let zero = |labels: Labels| Project {
        id: project(HOME),
        number: ProjectNumber(HOME_NUMBER),
        display_name: HOME.into(),
        labels,
        state: ProjectState::Active,
        parent: None,
        etag: None,
    };
    let shared = zero(Labels::new());
    let isolated = zero([(LABEL_HOST.to_owned(), HOST_ISOLATED.to_owned())].into());
    let own = SiteId(format!("{HOME}-shop"));
    let domain = Some("shop.example.com");
    assert_eq!(
        own_site(&shared, "shop", domain, &[]).expect("site"),
        Some(own.clone())
    );
    assert_eq!(own_site(&shared, "shop", None, &[]).expect("site"), None);
    assert_eq!(
        own_site(&isolated, "shop", domain, &[]).expect("site"),
        None
    );
    // A permanent redirect on the default site: the domain cannot go back there.
    let permanent = Recorded {
        site: HOME.into(),
        status: RedirectStatus::MovedPermanently,
        rule: format!("{} https://shop.example.com/:rest", redirect_source()),
    };
    assert_eq!(
        own_site(&isolated, "shop", domain, &[permanent]).expect("site"),
        Some(own)
    );
    // Site IDs have at most 30 characters.
    assert!(app_site_id(&project(HOME), "a-very-long-app-name").is_err());
}
