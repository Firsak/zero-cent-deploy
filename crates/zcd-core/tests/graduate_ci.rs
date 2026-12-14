//! The ci stage of `zcd graduate` on in-memory fakes: the old service is labelled (a deploy there
//! exits 22), the old jobs pause, the CI identity, the token copy and paused jobs appear in the
//! paid project, the repository gets the new workflow and zcd.toml (never a Dockerfile), and the
//! stage ends once the person has pushed them.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::changes::{FileChange, RepoFiles, RepoPath};
use zcd_core::domain::{BackupFile, BackupOrigin, DnsBackups};
use zcd_core::killswitch_image::{self, KILLSWITCH_PACKAGE, KillswitchSources, system_repository};
use zcd_core::ks_guard::{EXIT_GRADUATED, killswitch_service};
use zcd_core::ks_state::{
    HardStop, HardStopMode, KsState, LABEL_KS_LEVEL, Timestamp, state_object,
};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{Plan, PlanBody, PlanId, PlanStore, canonical_json};
use zcd_core::ports::{
    ArApi, Bucket, BucketsApi, CleanupPolicy, CustomRoleSpec, DockerImage, IamApi, IdTokenSource,
    Ingress, JobState, Labels, NewService, ObjectName, OciRepo, PortError, Project, ProjectId,
    ProjectNumber, ProjectState, QuotaRoutes, QuotaRouting, RepositoryName, RevisionTemplate,
    RunApi, SecretValue, Service, ServiceAccount, ServiceAccountName, ServiceName, WifState,
};
use zcd_core::reconcile::ci::{CiPorts, CiRequest, GitHubIds, apply_ci, plan_ci};
use zcd_core::reconcile::deploy::{
    AuditFinding, Caller, DeployPorts, DeployRequest, EmbeddedAudit, Trigger, Variant, deploy,
};
use zcd_core::reconcile::graduate::ci::{Step, as_old_project, moved_manifest};
use zcd_core::reconcile::graduate::labels::LABEL_GRADUATED_TO;
use zcd_core::reconcile::graduate::progress::{
    Pointer, PointerStage, Progress, pointer_location, progress_location, stage_done_id,
};
use zcd_core::reconcile::graduate::{
    BillingMode, Direction, GraduateError, GraduatePlan, GraduatePorts, GraduateRequest, Stage,
    StageSteps, apply_graduate, plan_graduate,
};
use zcd_core::reconcile::init::{CI_ROLE_PERMISSIONS, DistBinary, ci_role_name};
use zcd_core::reconcile::schedule;
use zcd_core::reconcile::{Clock, NoPause, Pause};
use zcd_core::workflow::WORKFLOW_PATH;
use zcd_core::{git_remote, preview};
use zcd_testkit::{
    FakeAlerting, FakeAr, FakeAsset, FakeBilling, FakeBuckets, FakeBudgets, FakeCatalog,
    FakeCloudSql, FakeCompute, FakeFirebase, FakeFirestore, FakeFirestoreData, FakeGitHub,
    FakeHosting, FakeHttpProbe, FakeIam, FakeImageBuilder, FakeLocalSmoke, FakeLogging,
    FakeMonitoring, FakeOci, FakePasswords, FakeProjects, FakePubSub, FakeRegistry,
    FakeRemoteBranch, FakeRun, FakeRunJobs, FakeScheduler, FakeSecrets, FakeServiceUsage,
    FakeStateStore, FakeWorkloadIdentity, MemoryPlanStore, MemoryRepo, SchedulerCall,
    SteppingClock, block_on,
};

const HOME: &str = "zcd-home-4f2a1c";
const HOME_NUMBER: u64 = 100_000_000_042;
const PAID: &str = "zcd-shop-9b8c7d";
const PAID_NUMBER: u64 = 100_000_000_077;
const VERSION: &str = "0.3.0";
const REGION: &str = "europe-west1";
const T0: u64 = 1_796_032_800; // 2026-11-30T10:00:00Z
const KS_DIGEST: &str = "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";

const MANIFEST: &str = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \
                        \"zcd-home-4f2a1c\"\n\n[run]\nport = 80\n\n[deploy]\nbranch = \
                        \"main\"\nschedule = [\"17 2 * * 3\"]\n\n[graduate]\nceiling = 25\n";
const DOCKERFILE: &str = "FROM nginx:1.29-alpine\nCOPY . /usr/share/nginx/html\n";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project(id: &str) -> ProjectId {
    ProjectId::parse(id).expect("project id")
}

fn home() -> ProjectId {
    project(HOME)
}

fn paid() -> ProjectId {
    project(PAID)
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn app_repository(id: &ProjectId) -> RepositoryName {
    RepositoryName {
        project: id.clone(),
        location: REGION.into(),
        repository: "zcd-apps".into(),
    }
}

fn app_oci(id: &ProjectId) -> OciRepo {
    OciRepo {
        host: format!("{REGION}-docker.pkg.dev"),
        path: format!("{id}/zcd-apps/shop"),
    }
}

fn embedded_tag() -> String {
    KillswitchSources::embedded().expect("embedded").tag()
}

fn service_name(id: &ProjectId, service: &str) -> ServiceName {
    ServiceName {
        project: id.clone(),
        region: REGION.into(),
        service: service.into(),
    }
}

fn job(id: &ProjectId) -> zcd_core::ports::JobName {
    schedule::job_name(id, "shop", 1)
}

struct Quota;

impl QuotaRouting for Quota {
    fn route(&self, _routes: &QuotaRoutes) {}
}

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

/// The old project with the app deployed and its CI set up by `zcd ci` (provider, roles,
/// workflow, a scheduled rebuild), and the paid project after the create stage: its accounts,
/// CI role, repositories, dist binary, the kill-switch image (no kill-switch service: the guard
/// runs in the old project) and the closed service.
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
    oci: FakeOci,
    firestore_data: FakeFirestoreData,
    catalog: FakeCatalog,
    remote: FakeRemoteBranch,
    sources: KillswitchSources,
    dist: DistBinary,
    clock: SteppingClock,
    plans: MemoryPlanStore,
    repo: MemoryRepo,
}

fn project_record(id: &str, number: u64, pairs: &[(&str, &str)]) -> Project {
    Project {
        id: project(id),
        number: ProjectNumber(number),
        display_name: id.into(),
        labels: labels(pairs),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    }
}

fn dist_bucket(id: &ProjectId, number: u64) -> (ProjectId, Bucket) {
    (
        id.clone(),
        Bucket {
            name: format!("zcd-dist-{number}"),
            location: "us-central1".into(),
            storage_class: "STANDARD".into(),
            uniform_access: true,
            public_access_prevented: true,
            labels: Labels::new(),
            retention: None,
            default_event_based_hold: false,
            project_number: None,
        },
    )
}

fn ci_role_spec() -> CustomRoleSpec {
    CustomRoleSpec {
        title: "zcd CI deploy".into(),
        description: String::new(),
        permissions: CI_ROLE_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
    }
}

impl World {
    fn new(manifest: &str) -> Self {
        let ar = std::sync::Arc::new(FakeAr::new());
        let world = Self {
            projects: FakeProjects::new()
                .with_project(project_record(
                    HOME,
                    HOME_NUMBER,
                    &[
                        ("zcd-host", "shared"),
                        ("zcd-region", REGION),
                        ("zcd-g2", "passed"),
                    ],
                ))
                .with_project(project_record(
                    PAID,
                    PAID_NUMBER,
                    &[
                        ("zcd-graduate", "shop"),
                        ("zcd-host", "isolated"),
                        ("zcd-app", "shop"),
                        ("zcd-region", REGION),
                    ],
                )),
            billing: FakeBilling::new(),
            budgets: FakeBudgets::new(),
            service_usage: FakeServiceUsage::new(),
            firebase: FakeFirebase::new(),
            logging: FakeLogging::new(),
            iam: FakeIam::new(),
            buckets: {
                let (home_id, home_bucket) = dist_bucket(&home(), HOME_NUMBER);
                let (paid_id, paid_bucket) = dist_bucket(&paid(), PAID_NUMBER);
                FakeBuckets::new()
                    .with_bucket(&home_id, home_bucket)
                    .with_bucket(&paid_id, paid_bucket)
            },
            objects: FakeStateStore::new(),
            builder: FakeImageBuilder::pushing_to(ar.clone()),
            ar,
            run: FakeRun::new(),
            pubsub: FakePubSub::new(),
            alerting: FakeAlerting::new(),
            hosting: FakeHosting::new(),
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
            oci: FakeOci::new(),
            firestore_data: FakeFirestoreData::new(),
            catalog: FakeCatalog::synthetic(),
            remote: FakeRemoteBranch::new(),
            sources: KillswitchSources::embedded().expect("embedded"),
            dist: DistBinary {
                version: VERSION.into(),
                target: "x86_64-unknown-linux-musl".into(),
                bytes: b"\x7fELF zcd".to_vec(),
            },
            clock: SteppingClock::at(at(T0)),
            plans: MemoryPlanStore::new(),
            repo: MemoryRepo::new("memory://shop")
                .with_file("zcd.toml", manifest)
                .with_file("Dockerfile", DOCKERFILE),
        };
        let parsed = Manifest::from_toml_str(manifest).expect("manifest");
        for (id, number) in [(home(), HOME_NUMBER), (paid(), PAID_NUMBER)] {
            world.init_project(&id, number);
            // An app with its own runtime account has it in both projects.
            if zcd_core::reconcile::app_account::needs_own_account(&parsed) {
                let account_id = zcd_core::reconcile::app_account::production_account_id(&parsed);
                let name = ServiceAccountName {
                    project: id.clone(),
                    account_id: account_id.clone(),
                };
                world.iam.insert_service_account(ServiceAccount {
                    email: name.email(),
                    name,
                    unique_id: format!("{number}9"),
                    display_name: account_id,
                    disabled: false,
                });
            }
        }
        world.seed_old_killswitch();
        world.deploy_old("r1");
        world.old_ci(manifest);
        world.paid_service(manifest);
        world.record_create();
        world
    }

    /// What `zcd init` leaves in a project for CI: runtime accounts, the CI role, the image
    /// repositories, the dist binary, the kill-switch image and a clear kill-switch state.
    fn init_project(&self, id: &ProjectId, number: u64) {
        for (unique, account_id) in [("1", "zcd-run"), ("2", "zcd-run-preview")] {
            let name = ServiceAccountName {
                project: id.clone(),
                account_id: account_id.into(),
            };
            self.iam.insert_service_account(ServiceAccount {
                email: name.email(),
                name,
                unique_id: format!("{number}{unique}"),
                display_name: account_id.into(),
                disabled: false,
            });
        }
        block_on(
            self.iam
                .create_custom_role(&ci_role_name(id), &ci_role_spec()),
        )
        .expect("role");
        let preview_repository = RepositoryName {
            repository: "zcd-apps-preview".into(),
            ..app_repository(id)
        };
        for repository in [app_repository(id), preview_repository] {
            block_on(self.ar.create_repository(
                &repository,
                &CleanupPolicy {
                    keep_count: 2,
                    dry_run: false,
                },
            ))
            .expect("repository");
        }
        let bucket = format!("zcd-dist-{number}");
        let binary = ObjectName {
            bucket: bucket.clone(),
            object: format!("zcd/{VERSION}/zcd-x86_64-unknown-linux-musl"),
        };
        block_on(
            self.buckets
                .upload_object(&binary, b"\x7fELF", "application/octet-stream", None),
        )
        .expect("binary");
        self.objects.put(
            &ObjectName {
                bucket,
                object: format!("{}.sha256", binary.object),
            },
            format!("{}  zcd-x86_64-unknown-linux-musl\n", "ab".repeat(32)).as_bytes(),
        );
        self.ar.push_image(
            &system_repository(id),
            DockerImage {
                package: KILLSWITCH_PACKAGE.into(),
                digest: KS_DIGEST.into(),
                tags: vec![embedded_tag()],
                size_bytes: 50_000_000,
                uploaded_at: at(T0 - 3600),
            },
        );
        let state = KsState::fresh(HardStop {
            mode: HardStopMode::Off,
            consented_by: None,
            consented_at: None,
            project_id: id.to_string(),
        });
        self.objects.put(
            &state_object(ProjectNumber(number)),
            &state.to_canonical_bytes().expect("state"),
        );
    }

    /// The old project's kill switch running this zcd's image, its level mirror at 0.
    fn seed_old_killswitch(&self) {
        self.run.insert_service(Service {
            name: killswitch_service(&home()),
            ingress: Ingress::Internal,
            labels: labels(&[("zcd-purpose", "killswitch"), (LABEL_KS_LEVEL, "0")]),
            uri: Some("https://zcd-killswitch-abc.a.run.app".into()),
            latest_ready_revision: Some("zcd-killswitch-00001-abc".into()),
            scaling: Default::default(),
            traffic: Vec::new(),
            image: Some(killswitch_image::image_ref(&home(), &embedded_tag()).to_string()),
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        });
    }

    fn template(image: String, account: String) -> RevisionTemplate {
        RevisionTemplate {
            revision: None,
            image,
            port: 80,
            memory: "512Mi".into(),
            cpu: 1,
            min_instances: 0,
            max_instances: 2,
            concurrency: None,
            request_timeout: None,
            service_account: account,
            env: Vec::new(),
            labels: Labels::new(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        }
    }

    /// Deploys `tag` of the app to the old project (a new image digest each time).
    fn deploy_old(&self, tag: &str) -> String {
        let repo = app_oci(&home());
        let digest = self.oci.put_image(&repo, tag, &[tag, "app-layer"]);
        let image = format!("{}/{}@{digest}", repo.host, repo.path);
        let name = service_name(&home(), "shop");
        let template = Self::template(image, format!("zcd-run@{HOME}.iam.gserviceaccount.com"));
        if self.run.service(&name).is_some() {
            block_on(self.run.update_template(
                &name,
                &template,
                &[],
                zcd_core::ports::ServiceScalingWrite::Reset,
            ))
            .expect("redeploy");
        } else {
            block_on(self.run.create_service(
                &name,
                &NewService {
                    template,
                    ingress: Ingress::All,
                    labels: labels(&[("zcd-project", "shop")]),
                },
            ))
            .expect("old service");
        }
        digest
    }

    fn ci_ports(&self) -> CiPorts<'_> {
        CiPorts {
            projects: &self.projects,
            wif: &self.wif,
            run: &self.run,
            iam: &self.iam,
            ar: &*self.ar,
            buckets: &self.buckets,
            objects: &self.objects,
            service_usage: &self.service_usage,
            scheduler: &self.scheduler,
            secrets: &self.secrets,
            pause: &NoPause,
        }
    }

    /// `zcd ci --set-github-token` and `zcd ci` in the old project.
    fn old_ci(&self, manifest: &str) {
        self.secrets.insert_secret(
            &schedule::token_secret(&home(), "shop"),
            schedule::token_labels("shop"),
            schedule::token_annotations("owner/shop", "main", None),
            Some(SecretValue::new("github_pat_test")),
        );
        let request = CiRequest {
            project: home(),
            manifest: Manifest::from_toml_str(manifest).expect("manifest"),
            github: git_remote::parse("git@github.com:owner/shop.git").expect("remote"),
            github_ids: GitHubIds {
                owner_id: 1001,
                repository_id: 2002,
            },
            default_branch: Some("main".into()),
            zcd_version: VERSION.into(),
        };
        let plan = block_on(plan_ci(
            self.ci_ports(),
            &request,
            &self.repo,
            &self.plans,
            at(T0 - 600),
        ))
        .expect("old ci plan");
        let zcd_core::reconcile::ci::CiPlan::Planned { stored, .. } = plan else {
            panic!("the old ci had nothing to do");
        };
        block_on(apply_ci(
            self.ci_ports(),
            &self.repo,
            &self.plans,
            &stored.id,
            None,
            at(T0 - 590),
        ))
        .expect("old ci apply");
    }

    /// The closed service the create stage made (not with Cloud SQL), with the old image
    /// copied.
    fn paid_service(&self, manifest: &str) {
        let manifest = Manifest::from_toml_str(manifest).expect("manifest");
        if manifest.graduate_database() == Some(zcd_core::manifest::GraduateDatabase::CloudSql) {
            return;
        }
        let repo = app_oci(&paid());
        let digest = self
            .oci
            .put_image(&repo, "zcd-graduate", &["r1", "app-layer"]);
        block_on(self.run.create_service(
            &service_name(&paid(), "shop"),
            &NewService {
                template: Self::template(
                    format!("{}/{}@{digest}", repo.host, repo.path),
                    format!("zcd-run@{PAID}.iam.gserviceaccount.com"),
                ),
                ingress: Ingress::All,
                labels: labels(&[("zcd-project", "shop"), ("zcd-graduate-private", "true")]),
            },
        ))
        .expect("paid service");
    }

    /// The progress and the pointer of a finished create stage.
    fn record_create(&self) {
        let mut progress = Progress::start(
            "shop",
            Direction::Up,
            home(),
            paid(),
            BillingMode::Own,
            Timestamp::from_system_time(at(T0 - 7200)),
        );
        progress.mark_done(stage_done_id(Stage::Create));
        self.objects.put(
            &progress_location(ProjectNumber(PAID_NUMBER)),
            &serde_json::to_vec(&progress).expect("progress"),
        );
        let pointer = Pointer {
            to_project: paid(),
            stage: PointerStage::Create,
        };
        self.objects.put(
            &pointer_location(ProjectNumber(HOME_NUMBER), "shop"),
            &serde_json::to_vec(&pointer).expect("pointer"),
        );
    }

    fn ports(&self) -> GraduatePorts<'_> {
        self.ports_with(&self.repo)
    }

    fn ports_with<'w>(&'w self, repo: &'w dyn RepoFiles) -> GraduatePorts<'w> {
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
            dns: None,
            dns_backups: &NoBackups,
            neon: None,
            cloudsql: &self.cloudsql,
            run_jobs: &self.run_jobs,
            oci: &self.oci,
            image_copy: &self.oci,
            firestore_data: &self.firestore_data,
            catalog: &self.catalog,
            remote: &self.remote,
            repo: Some(repo),
            killswitch_sources: &self.sources,
            dist: &self.dist,
            pause: &NoPause as &dyn Pause,
            clock: &self.clock,
            quota: &Quota,
        }
    }

    /// The request of `zcd graduate` in the app's repository, with zcd.toml as it is now.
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

    fn plan(&self) -> Result<GraduatePlan, GraduateError> {
        block_on(plan_graduate(
            self.ports(),
            &self.request(),
            &self.plans,
            self.clock.now(),
        ))
    }

    fn apply(&self, plan: &GraduatePlan) -> Result<Vec<String>, GraduateError> {
        let GraduatePlan::Planned { stored, .. } = plan else {
            panic!("nothing was planned");
        };
        block_on(apply_graduate(
            self.ports(),
            &self.plans,
            &stored.id,
            None,
            self.clock.now(),
        ))
        .map(|applied| applied.lines)
    }

    /// The person commits and pushes the repository to `origin/main`.
    fn push(&self) {
        for path in self.repo.paths() {
            let bytes = self.repo.file(path.as_str()).expect("file");
            self.remote.push_file("main", path.as_str(), bytes);
        }
    }

    fn progress(&self) -> Progress {
        let stored = self
            .objects
            .object(&progress_location(ProjectNumber(PAID_NUMBER)))
            .expect("progress");
        serde_json::from_slice(&stored.bytes).expect("progress json")
    }

    fn job_state(&self, project: &ProjectId) -> Option<JobState> {
        self.scheduler.job(&job(project)).map(|job| job.state)
    }
}

fn steps(plan: &GraduatePlan) -> Vec<Step> {
    let GraduatePlan::Planned { spec, .. } = plan else {
        return Vec::new();
    };
    let StageSteps::Ci(steps) = &spec.steps else {
        panic!("not a ci plan: {:?}", spec.steps);
    };
    steps.clone()
}

fn ids(plan: &GraduatePlan) -> Vec<String> {
    steps(plan).iter().map(|s| s.id().to_string()).collect()
}

fn warnings(plan: &GraduatePlan) -> Vec<String> {
    match plan {
        GraduatePlan::Planned { spec, .. } => spec.warnings.clone(),
        GraduatePlan::Nothing { .. } => Vec::new(),
    }
}

#[test]
fn the_ci_stage_moves_the_ci_and_ends_once_the_changes_are_pushed() {
    let world = World::new(MANIFEST);
    // An old deploy after the create stage: the ci stage copies this image.
    let fresh = world.deploy_old("r2");
    let plan = world.plan().expect("plan");
    assert_eq!(
        ids(&plan),
        [
            "ci-mark-old-service",
            "ci-pause-old-jobs",
            "ci-identity",
            "ci-copy-image",
            "ci-repo-changes",
            "ci-copy-token",
            "ci-schedule",
            "ci-pushed",
        ]
    );
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert_eq!(spec.stage, Stage::Ci);
    assert_eq!(spec.to_project, paid());
    // The plan writes nothing.
    assert_eq!(world.job_state(&home()), Some(JobState::Enabled));
    assert!(
        !world
            .run
            .service(&service_name(&home(), "shop"))
            .expect("old")
            .labels
            .contains_key(LABEL_GRADUATED_TO)
    );
    let Step::RepoChanges { changes } = &steps(&plan)[4] else {
        panic!("repo changes");
    };
    let paths: Vec<&str> = changes.changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, [WORKFLOW_PATH, "zcd.toml"]);

    let lines = world.apply(&plan).expect("apply");
    assert!(
        lines.last().is_some_and(|line| line.starts_with("next: ")
            && line.contains("origin/main")
            && line.contains("push")),
        "{lines:#?}"
    );
    // Deploys to the old project stop, its jobs pause.
    assert_eq!(
        world
            .run
            .service(&service_name(&home(), "shop"))
            .expect("old")
            .labels
            .get(LABEL_GRADUATED_TO)
            .map(String::as_str),
        Some(PAID)
    );
    assert_eq!(world.job_state(&home()), Some(JobState::Paused));
    // The paid project: provider for the same repository, the fresh image, the token copy,
    // its job paused.
    let provider = world
        .wif
        .provider(&zcd_core::ports::WorkloadIdentityProviderName {
            pool: zcd_core::ports::WorkloadIdentityPoolName {
                project: paid(),
                pool_id: "zcd-github".into(),
            },
            provider_id: "gh-shop".into(),
        })
        .expect("provider in the paid project");
    assert_eq!(provider.state, WifState::Active);
    assert_eq!(
        provider.spec.attribute_condition.as_deref(),
        Some("assertion.repository_owner_id == '1001' && assertion.repository_id == '2002'")
    );
    assert!(world.oci.has_manifest(&app_oci(&paid()), &fresh));
    assert_eq!(world.progress().digest.as_deref(), Some(fresh.as_str()));
    let copy = schedule::token_secret(&paid(), "shop");
    let annotations = world.secrets.annotations(&copy).expect("token copy");
    assert_eq!(
        annotations.get("zcd-copied-from").map(String::as_str),
        Some(format!("projects/{HOME}/secrets/zcd-shop-github-dispatch/versions/1").as_str())
    );
    let version = annotations
        .get(schedule::ANNOTATION_VERSION)
        .expect("version");
    assert_eq!(
        world.secrets.payload(&zcd_core::ports::SecretVersionName {
            secret: copy.clone(),
            version: version.clone(),
        }),
        Some(SecretValue::new("github_pat_test"))
    );
    assert_eq!(world.job_state(&paid()), Some(JobState::Paused));
    // The repository: the new workflow and zcd.toml, the Dockerfile untouched.
    assert_eq!(
        world.repo.file("Dockerfile").as_deref(),
        Some(DOCKERFILE.as_bytes())
    );
    let manifest = String::from_utf8(world.repo.file("zcd.toml").expect("zcd.toml")).expect("utf8");
    assert_eq!(
        manifest,
        moved_manifest(MANIFEST, &paid()).expect("moved"),
        "only project and isolated change"
    );
    let workflow = String::from_utf8(world.repo.file(WORKFLOW_PATH).expect("workflow")).unwrap();
    assert!(workflow.contains(PAID), "{workflow}");
    // The stage is not finished: it waits for the push.
    let progress = world.progress();
    assert!(!progress.stage_finished(Stage::Ci));
    assert!(progress.is_done("ci-schedule"));
    assert!(!progress.is_done("ci-pushed"));

    // zcd.toml names the paid project now; the next plan still starts from the old one and
    // refuses until the push.
    let refused = world.plan().expect_err("not pushed yet");
    assert!(refused.to_string().contains("does not have"), "{refused}");
    let moved = world.request();
    assert_eq!(moved.manifest.project.as_deref(), Some(PAID));
    let back = block_on(as_old_project(world.ports(), &moved)).expect("old project");
    assert_eq!(back.manifest.project.as_deref(), Some(HOME));
    assert!(!back.manifest.isolated);

    world.push();
    let plan = world.plan().expect("plan after the push");
    assert_eq!(ids(&plan), ["ci-pushed"]);
    world.apply(&plan).expect("apply");
    assert_eq!(world.job_state(&paid()), Some(JobState::Enabled));
    assert_eq!(world.job_state(&home()), Some(JobState::Paused));
    assert!(world.progress().stage_finished(Stage::Ci));
    let request = GraduateRequest {
        stage: Some(Stage::Ci),
        ..world.request()
    };
    let again = block_on(plan_graduate(
        world.ports(),
        &request,
        &world.plans,
        world.clock.now(),
    ));
    assert!(
        matches!(
            again,
            Ok(GraduatePlan::Nothing {
                stage: Stage::Ci,
                ..
            })
        ),
        "{again:?}"
    );
}

#[test]
fn a_deploy_to_the_old_project_after_the_first_step_exits_22() {
    let world = World::new(MANIFEST);
    let plan = world.plan().expect("plan");
    world.apply(&plan).expect("apply");
    let ports = DeployPorts {
        projects: &world.projects,
        objects: &world.objects,
        run: &world.run,
        ar: &*world.ar,
        builder: &world.builder,
        images: &world.builder,
        secrets: &world.secrets,
        iam: &world.iam,
        firestore: &world.firestore,
        compute: &world.compute,
        billing: &world.billing,
        budgets: &world.budgets,
        passwords: &world.passwords,
        smoke: &world.smoke,
        probe: &world.probe,
        audit: &NoAudit,
        repo: &world.repo,
        head: None,
        pause: &NoPause,
    };
    for caller in [Caller::Human, Caller::Ci] {
        let request = DeployRequest {
            manifest: Manifest::from_toml_str(MANIFEST).expect("old manifest"),
            project: home(),
            caller,
            trigger: Trigger::Push,
            commit: None,
            no_cache: false,
            variant: Variant::Production,
            adopt: false,
            rotate_password: false,
        };
        let refused = block_on(deploy(ports, &request, &world.plans, world.clock.now()))
            .expect_err("the old service moved");
        assert_eq!(refused.exit_code(), EXIT_GRADUATED, "{refused}");
    }
}

#[test]
fn with_cloud_sql_the_plan_warns_that_ci_deploys_wait_for_the_data_stage() {
    // An api-neon app moving to Cloud SQL: its service comes in the data stage.
    let manifest = MANIFEST
        .replace("recipe = \"static\"", "recipe = \"api-neon\"")
        .replace(
            "[graduate]\nceiling = 25\n",
            "[graduate]\nceiling = 25\ndatabase = \"cloud-sql\"\n",
        );
    let world = World::new(&manifest);
    let plan = world.plan().expect("plan");
    let found = ids(&plan);
    assert!(!found.contains(&"ci-copy-image".to_owned()), "{found:?}");
    assert!(
        warnings(&plan)
            .iter()
            .any(|w| w.contains("data stage") && w.contains("CI deploy")),
        "{:#?}",
        warnings(&plan)
    );
    let Some(Step::Pushed(check)) = steps(&plan).last().cloned() else {
        panic!("push check last");
    };
    assert!(!check.resume_jobs, "the jobs wait for the data stage");
    // No deploy role on a service that does not exist yet.
    let Some(Step::Identity { spec }) = steps(&plan)
        .into_iter()
        .find(|s| matches!(s, Step::Identity { .. }))
    else {
        panic!("identity step");
    };
    assert!(spec.changes.iter().all(|change| !matches!(
        change,
        zcd_core::reconcile::ci::CiChange::Grant(grant)
            if matches!(grant.resource, zcd_core::reconcile::ci::GrantResource::Service { .. })
    )));
    world.apply(&plan).expect("apply");
    world.push();
    let plan = world.plan().expect("after the push");
    world.apply(&plan).expect("apply");
    assert_eq!(world.job_state(&paid()), Some(JobState::Paused));
    assert!(world.progress().stage_finished(Stage::Ci));
}

#[test]
fn the_dockerfile_is_never_part_of_the_repository_changes() {
    let world = World::new(MANIFEST);
    let plan = world.plan().expect("plan");
    let GraduatePlan::Planned { stored, .. } = &plan else {
        panic!("planned");
    };
    // An edited plan that also rewrites the Dockerfile is refused before anything changes.
    let bytes = world.plans.load(&stored.id).expect("load").expect("stored");
    let mut edited: Plan = serde_json::from_slice(&bytes).expect("plan");
    let PlanBody::Graduate(spec) = &mut edited.body else {
        panic!("graduate plan");
    };
    let StageSteps::Ci(steps) = &mut spec.steps else {
        panic!("ci plan");
    };
    let Some(Step::RepoChanges { changes }) = steps
        .iter_mut()
        .find(|step| matches!(step, Step::RepoChanges { .. }))
    else {
        panic!("repo changes");
    };
    changes.changes.insert(
        0,
        FileChange {
            path: RepoPath::parse("Dockerfile").expect("path"),
            before_sha256: Some(zcd_core::plan::sha256_hex(DOCKERFILE.as_bytes())),
            after: Some("FROM scratch\n".into()),
            diff: String::new(),
        },
    );
    let canonical = canonical_json(&edited).expect("canonical");
    let forged = PlanId::of_canonical(canonical.as_bytes());
    world
        .plans
        .save(&forged, canonical.as_bytes())
        .expect("save");
    let plan = GraduatePlan::Planned {
        spec: Box::new(match &edited.body {
            PlanBody::Graduate(spec) => (**spec).clone(),
            _ => unreachable!(),
        }),
        stored: zcd_core::plan::StoredPlan {
            id: forged,
            plan: edited,
        },
    };
    let refused = world.apply(&plan).expect_err("edited");
    assert!(
        refused.to_string().contains("not one zcd made"),
        "{refused}"
    );
    assert_eq!(
        world.repo.file("Dockerfile").as_deref(),
        Some(DOCKERFILE.as_bytes())
    );
    assert_eq!(world.job_state(&home()), Some(JobState::Enabled));
    assert!(
        !world
            .scheduler
            .calls()
            .iter()
            .any(|call| matches!(call, SchedulerCall::PauseJob(_)))
    );
}

#[test]
fn a_provider_this_zcd_does_not_write_is_refused() {
    let world = World::new(MANIFEST);
    let name = zcd_core::ports::WorkloadIdentityProviderName {
        pool: zcd_core::ports::WorkloadIdentityPoolName {
            project: home(),
            pool_id: "zcd-github".into(),
        },
        provider_id: "gh-shop".into(),
    };
    let mut provider = world.wif.provider(&name).expect("old provider");
    provider.spec.attribute_condition = Some("assertion.repository_owner == 'owner'".into());
    world.wif.insert_provider(provider);
    let refused = world.plan().expect_err("refused");
    assert!(refused.to_string().contains("zcd ci"), "{refused}");
    assert_eq!(world.job_state(&home()), Some(JobState::Enabled));
}

#[test]
fn a_tripped_old_project_refuses_with_exit_20() {
    let world = World::new(MANIFEST);
    let old = killswitch_service(&home());
    let mut service = world.run.service(&old).expect("kill switch");
    service.labels.insert(LABEL_KS_LEVEL.into(), "50".into());
    world.run.insert_service(service);
    let refused = world.plan().expect_err("tripped");
    assert_eq!(refused.exit_code(), 20, "{refused}");
}

#[test]
fn an_app_without_ci_moves_only_zcd_toml() {
    let world = World::new(MANIFEST);
    let name = zcd_core::ports::WorkloadIdentityProviderName {
        pool: zcd_core::ports::WorkloadIdentityPoolName {
            project: home(),
            pool_id: "zcd-github".into(),
        },
        provider_id: "gh-shop".into(),
    };
    world.wif.simulate_provider_deleted(&name);
    let plan = world.plan().expect("plan");
    assert_eq!(
        ids(&plan),
        [
            "ci-mark-old-service",
            "ci-pause-old-jobs",
            "ci-copy-image",
            "ci-repo-changes",
            "ci-pushed",
        ]
    );
    assert!(
        warnings(&plan).iter().any(|w| w.contains("no CI")),
        "{:#?}",
        warnings(&plan)
    );
    let Step::RepoChanges { changes } = &steps(&plan)[3] else {
        panic!("repo changes");
    };
    let paths: Vec<&str> = changes.changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, ["zcd.toml"]);
}

#[test]
fn the_preview_is_labelled_too() {
    let world = World::new(MANIFEST);
    let preview = service_name(&home(), &preview::preview_service_name("shop"));
    world.run.insert_service(Service {
        name: preview.clone(),
        ingress: Ingress::All,
        labels: labels(&[("zcd-project", "shop")]),
        uri: None,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    });
    let plan = world.plan().expect("plan");
    world.apply(&plan).expect("apply");
    assert_eq!(
        world
            .run
            .service(&preview)
            .expect("preview")
            .labels
            .get(LABEL_GRADUATED_TO)
            .map(String::as_str),
        Some(PAID)
    );
}

/// Cloud Scheduler cannot create a job paused: the new job is paused before its identity may
/// call the dispatch service, so a slot in between reaches nothing.
#[test]
fn the_new_job_is_paused_before_it_may_call_the_dispatch_service() {
    let world = World::new(MANIFEST);
    let plan = world.plan().expect("plan");
    world.run.fail_next(
        |call| {
            matches!(
                call,
                zcd_testkit::RunCall::AddIamBinding { name, role, .. }
                    if name.service == "zcd-dispatch" && role == "roles/run.invoker"
            )
        },
        PortError::Unavailable {
            message: "Cloud Run is down".into(),
        },
    );
    world.apply(&plan).expect_err("stopped at the invoker");
    assert_eq!(world.job_state(&paid()), Some(JobState::Paused));
}

/// An apply interrupted after the token copy was added (before it was recorded) uses that copy
/// again on `--resume`: the paid project never holds two enabled versions of the token.
#[test]
fn a_resumed_token_copy_adds_no_second_version() {
    let world = World::new(MANIFEST);
    let plan = world.plan().expect("plan");
    world.secrets.fail_next(
        |call| matches!(call, zcd_testkit::SecretsCall::MergeAnnotations { .. }),
        PortError::Unavailable {
            message: "Secret Manager is down".into(),
        },
    );
    world.apply(&plan).expect_err("interrupted after the add");
    let request = GraduateRequest {
        resume: true,
        ..world.request()
    };
    let plan = block_on(plan_graduate(
        world.ports(),
        &request,
        &world.plans,
        world.clock.now(),
    ))
    .expect("resume plan");
    world.apply(&plan).expect("apply");
    let copy = schedule::token_secret(&paid(), "shop");
    let enabled = block_on(zcd_core::ports::SecretsApi::list_versions(
        &world.secrets,
        &copy,
    ))
    .expect("versions")
    .into_iter()
    .filter(|version| version.state == zcd_core::ports::SecretVersionState::Enabled)
    .count();
    assert_eq!(enabled, 1);
}

#[test]
fn an_interrupted_apply_resumes_with_what_is_left() {
    let world = World::new(MANIFEST);
    let plan = world.plan().expect("plan");
    world.secrets.fail_next(
        |call| matches!(call, zcd_testkit::SecretsCall::AddVersion { .. }),
        PortError::Unavailable {
            message: "Secret Manager is down".into(),
        },
    );
    let failed = world.apply(&plan).expect_err("the token copy fails");
    assert!(failed.to_string().contains("--resume"), "{failed}");
    // The steps before it are recorded and done.
    let progress = world.progress();
    assert!(progress.is_done("ci-repo-changes"));
    assert!(!progress.is_done("ci-copy-token"));
    assert_eq!(world.job_state(&home()), Some(JobState::Paused));
    let request = GraduateRequest {
        resume: true,
        ..world.request()
    };
    let plan = block_on(plan_graduate(
        world.ports(),
        &request,
        &world.plans,
        world.clock.now(),
    ))
    .expect("resume plan");
    assert_eq!(ids(&plan), ["ci-copy-token", "ci-schedule", "ci-pushed"]);
    world.apply(&plan).expect("apply");
    assert_eq!(world.job_state(&paid()), Some(JobState::Paused));
    assert_eq!(
        world
            .scheduler
            .calls()
            .iter()
            .filter(|call| matches!(call, SchedulerCall::PauseJob(_)))
            .count(),
        2,
        "the old job once, the new job once"
    );
}
