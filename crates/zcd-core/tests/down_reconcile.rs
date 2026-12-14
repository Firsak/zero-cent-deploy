//! `zcd down <name>` on in-memory fakes.
//!
//! The world: project `zcd-home-4f2a1c` with two apps deployed from two repositories, `blog`
//! (service, preview service, preview secret, two Hosting routes, schedule in its workflow) and
//! `notes`, plus the kill switch. `zcd down blog` must remove everything of `blog`, leave every
//! byte of `notes` and the kill switch alone, and verify the result with explicit checks and an
//! Asset search that lags like the real index.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::plan::{ApplyError, PlanBody, PlanId, PlanStore, canonical_json, load_plan};
use zcd_core::ports::{
    ArApi, AssetApi, AssetRef, Bucket, BucketsApi, CleanupPolicy, DockerImage, HeaderRule,
    HostingApi, HostingConfig, IamApi, IamBinding, IamPolicy, Labels, PortError, Principal,
    Project, ProjectId, ProjectNumber, ProjectState, ProjectsApi, RepositoryName, Rewrite,
    RewriteTarget, RunApi, SecretName, SecretValue, SecretsApi, Service, ServiceAccount,
    ServiceAccountName, ServiceName, Site, SiteId, UrlPattern, WifState, WorkloadIdentityApi,
    WorkloadIdentityPool, WorkloadIdentityPoolName, WorkloadIdentityPoolSpec,
    WorkloadIdentityProvider, WorkloadIdentityProviderName,
};
use zcd_core::reconcile::down::{
    ACCOUNT_GONE_ATTEMPTS, ACCOUNT_GONE_PAUSE, ASSET_POLL_ATTEMPTS, ASSET_POLL_PAUSE, DownChange,
    DownError, DownPlan, DownPorts, DownRequest, DownSpec, PolicyRef, apply_down, manifest_project,
    plan_down,
};
use zcd_core::reconcile::schedule;
use zcd_core::workflow::WORKFLOW_PATH;
use zcd_testkit::{
    ArCall, BucketsCall, FakeAr, FakeBuckets, FakeHosting, FakeIam, FakeProjects, FakeRun,
    FakeScheduler, FakeSecrets, FakeWorkloadIdentity, HostingCall, IamCall, MemoryPlanStore,
    MemoryRepo, ProjectsCall, RecordingPause, RunCall, SchedulerCall, SecretsCall, WifCall,
    block_on,
};

const PROJECT: &str = "zcd-home-4f2a1c";
const NUMBER: u64 = 123_456_789_012;
const EU: &str = "europe-west1";
const US: &str = "us-central1";
const T0: u64 = 1_800_000_000;
const POOL: &str = "principalSet://iam.googleapis.com/projects/123456789012/locations/global/\
                    workloadIdentityPools/zcd-github/attribute.repo_target/";
const ME: &str = "user:me@example.com";

const WORKFLOW: &str = "name: zcd deploy\non:\n  push:\n    branches: [production]\n  \
                        workflow_dispatch:\n  # zcd:schedule:begin\n  schedule:\n    - cron: \
                        \"17 2 * * 3\"\n    - cron: \"17 4 * * 3\"\n  # zcd:schedule:end\njobs:\n  \
                        deploy:\n    runs-on: ubuntu-latest\n";
const WORKFLOW_AFTER: &str = "name: zcd deploy\non:\n  push:\n    branches: [production]\n  \
                              workflow_dispatch:\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n";

fn project() -> ProjectId {
    ProjectId::parse(PROJECT).expect("project")
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The CI identity of `<owner>/<repo>:<target>`.
fn ci(target: &str) -> String {
    format!("{POOL}{target}")
}

fn labels(app: Option<&str>) -> Labels {
    app.map(|app| [("zcd-project".to_owned(), app.to_owned())].into())
        .unwrap_or_default()
}

fn service_name(name: &str, region: &str) -> ServiceName {
    ServiceName {
        project: project(),
        region: region.into(),
        service: name.into(),
    }
}

fn key(name: &str, region: &str) -> String {
    format!("projects/{PROJECT}/locations/{region}/services/{name}")
}

fn apps_repo(region: &str) -> RepositoryName {
    RepositoryName {
        project: project(),
        location: region.into(),
        repository: "zcd-apps".into(),
    }
}

fn image_ref(package: &str, suffix: &str) -> String {
    format!("{EU}-docker.pkg.dev/{PROJECT}/zcd-apps/{package}{suffix}")
}

fn docker_image(package: &str, digest: &str) -> DockerImage {
    DockerImage {
        package: package.into(),
        digest: digest.into(),
        tags: Vec::new(),
        size_bytes: 10_000_000,
        uploaded_at: at(T0 - 86_400),
    }
}

fn run_route(glob: &str, service: &str) -> Rewrite {
    Rewrite {
        pattern: UrlPattern::Glob(glob.into()),
        target: RewriteTarget::Run {
            service_id: service.into(),
            region: EU.into(),
        },
    }
}

fn binding(role: &str, members: &[&str]) -> IamBinding {
    IamBinding {
        role: role.into(),
        members: members.iter().map(|m| Principal((*m).to_owned())).collect(),
        condition: None,
    }
}

fn policy(bindings: Vec<IamBinding>) -> IamPolicy {
    IamPolicy {
        version: 3,
        etag: None,
        bindings,
    }
}

fn run_sa() -> ServiceAccountName {
    ServiceAccountName {
        project: project(),
        account_id: "zcd-run".into(),
    }
}

fn dist() -> String {
    format!("zcd-dist-{NUMBER}")
}

/// The provider `zcd ci` makes for `app`: `gh-<app>` in the pool `zcd-github`.
fn provider(app: &str) -> WorkloadIdentityProviderName {
    WorkloadIdentityProviderName {
        pool: WorkloadIdentityPoolName {
            project: project(),
            pool_id: "zcd-github".into(),
        },
        provider_id: format!("gh-{app}"),
    }
}

fn provider_state(world: &World, app: &str) -> Option<WifState> {
    world.wif.provider(&provider(app)).map(|found| found.state)
}

/// Asset index that lags: answers with the queued result lists in order, then with
/// `settled` forever. Only resources labelled `zcd-project=<value>` are returned.
struct LaggingAsset {
    queue: Mutex<VecDeque<Vec<AssetRef>>>,
    settled: Mutex<Vec<AssetRef>>,
    searches: Mutex<u32>,
}

impl LaggingAsset {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            settled: Mutex::new(Vec::new()),
            searches: Mutex::new(0),
        }
    }

    fn then(&self, answer: Vec<AssetRef>) {
        self.queue.lock().expect("lock").push_back(answer);
    }

    fn settle(&self, answer: Vec<AssetRef>) {
        *self.settled.lock().expect("lock") = answer;
    }

    fn searches(&self) -> u32 {
        *self.searches.lock().expect("lock")
    }
}

#[async_trait]
impl AssetApi for LaggingAsset {
    async fn search_by_label(
        &self,
        _project: &ProjectId,
        _key: &str,
        _value: Option<&str>,
    ) -> Result<Vec<AssetRef>, PortError> {
        *self.searches.lock().expect("lock") += 1;
        let next = self.queue.lock().expect("lock").pop_front();
        Ok(next.unwrap_or_else(|| self.settled.lock().expect("lock").clone()))
    }
}

fn asset(kind: &str, name: &str, app: &str) -> AssetRef {
    AssetRef {
        name: format!("//{name}"),
        asset_type: kind.into(),
        location: Some(EU.into()),
        labels: labels(Some(app)),
    }
}

/// The resources of `blog` as the lagging index still lists them right after the delete, plus
/// a `blog-old` resource the token match also returns (it must be filtered out).
fn stale_blog_assets() -> Vec<AssetRef> {
    vec![
        asset(
            "run.googleapis.com/Service",
            &format!("run.googleapis.com/{}", key("blog", EU)),
            "blog",
        ),
        asset(
            "secretmanager.googleapis.com/Secret",
            "secretmanager.googleapis.com/projects/zcd-home-4f2a1c/secrets/blog-preview-htpasswd",
            "blog",
        ),
        asset(
            "run.googleapis.com/Service",
            &format!("run.googleapis.com/{}", key("blog-old", EU)),
            "blog-old",
        ),
    ]
}

struct World {
    projects: FakeProjects,
    run: FakeRun,
    ar: FakeAr,
    hosting: FakeHosting,
    secrets: FakeSecrets,
    iam: FakeIam,
    buckets: FakeBuckets,
    wif: FakeWorkloadIdentity,
    asset: LaggingAsset,
    scheduler: FakeScheduler,
    firestore: zcd_testkit::FakeFirestore,
    compute: zcd_testkit::FakeCompute,
    service_usage: zcd_testkit::FakeServiceUsage,
    cloudsql: zcd_testkit::FakeCloudSql,
    objects: zcd_testkit::FakeStateStore,
    pause: RecordingPause,
    repo: MemoryRepo,
}

impl World {
    fn ports(&self) -> DownPorts<'_> {
        DownPorts {
            projects: &self.projects,
            run: &self.run,
            ar: &self.ar,
            hosting: &self.hosting,
            secrets: &self.secrets,
            iam: &self.iam,
            buckets: &self.buckets,
            wif: &self.wif,
            asset: &self.asset,
            scheduler: &self.scheduler,
            firestore: &self.firestore,
            compute: &self.compute,
            service_usage: &self.service_usage,
            cloudsql: &self.cloudsql,
            objects: &self.objects,
            pause: &self.pause,
            repo: Some(&self.repo),
        }
    }

    fn clear_calls(&self) {
        self.projects.clear_calls();
        self.run.clear_calls();
        self.ar.clear_calls();
        self.hosting.clear_calls();
        self.secrets.clear_calls();
        self.iam.clear_calls();
        self.buckets.clear_calls();
        self.wif.clear_calls();
    }

    fn add_service(&self, name: &str, region: &str, app: Option<&str>, image: &str, ci: &[&str]) {
        self.run.insert_service(Service {
            name: service_name(name, region),
            ingress: zcd_core::ports::Ingress::All,
            labels: labels(app),
            uri: None,
            latest_ready_revision: None,
            scaling: Default::default(),
            traffic: Vec::new(),
            image: Some(image.into()),
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        });
        for member in ci {
            block_on(self.run.add_iam_binding(
                &service_name(name, region),
                "roles/run.developer",
                &Principal((*member).to_owned()),
            ))
            .expect("binding");
        }
    }

    fn add_secret(&self, name: &str, app: Option<&str>, versions: usize) {
        let secret = SecretName {
            project: project(),
            secret: name.into(),
        };
        block_on(self.secrets.create_secret(&secret, &labels(app))).expect("secret");
        for index in 0..versions {
            block_on(
                self.secrets
                    .add_version(&secret, &SecretValue::new(format!("v{index}"))),
            )
            .expect("version");
        }
    }

    /// Asserts that nothing was written to any fake or to the repository.
    fn assert_read_only(&self) {
        assert!(
            !self.run.calls().iter().any(|call| matches!(
                call,
                RunCall::DeleteService(_)
                    | RunCall::RemoveIamBinding { .. }
                    | RunCall::AddIamBinding { .. }
                    | RunCall::SetLabels { .. }
            )),
            "{:?}",
            self.run.calls()
        );
        assert!(!self.hosting.calls().iter().any(|call| matches!(
            call,
            HostingCall::CreateVersion { .. } | HostingCall::Release { .. }
        )));
        assert!(!self.ar.calls().iter().any(|call| matches!(
            call,
            ArCall::DeletePackage { .. } | ArCall::SetRepositoryPolicy { .. }
        )));
        assert!(
            !self
                .secrets
                .calls()
                .iter()
                .any(|call| matches!(call, SecretsCall::DeleteSecret(_)))
        );
        assert!(
            !self
                .iam
                .calls()
                .iter()
                .any(|call| matches!(call, IamCall::SetServiceAccountPolicy { .. }))
        );
        assert!(
            !self
                .projects
                .calls()
                .iter()
                .any(|call| matches!(call, ProjectsCall::SetIamPolicy { .. }))
        );
        assert!(
            !self
                .buckets
                .calls()
                .iter()
                .any(|call| matches!(call, BucketsCall::SetBucketPolicy { .. }))
        );
        assert!(
            !self
                .wif
                .calls()
                .iter()
                .any(|call| matches!(call, WifCall::DeleteProvider(_)))
        );
        assert_eq!(self.repo.mutations(), 0);
    }
}

fn world() -> World {
    let projects = FakeProjects::new().with_project(Project {
        id: project(),
        number: ProjectNumber(NUMBER),
        display_name: "zcd shared host".into(),
        labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    });
    let site = |id: &str| Site {
        id: SiteId(id.into()),
        project: project(),
        default_url: format!("https://{id}.web.app"),
    };
    let hosting = FakeHosting::new()
        .with_site(site("zcd-home"))
        .with_site(site("zcd-home-preview"))
        .with_live_config(
            &SiteId("zcd-home".into()),
            HostingConfig {
                rewrites: vec![
                    run_route("/notes{,/**}", "notes"),
                    run_route("/blog{,/**}", "blog"),
                ],
                headers: vec![HeaderRule {
                    pattern: UrlPattern::Glob("**".into()),
                    headers: [("cache-control".to_owned(), "public, max-age=300".to_owned())]
                        .into(),
                }],
                ..HostingConfig::default()
            },
        )
        .with_live_config(
            &SiteId("zcd-home-preview".into()),
            HostingConfig {
                rewrites: vec![run_route("/blog{,/**}", "blog-preview")],
                ..HostingConfig::default()
            },
        );
    let buckets = FakeBuckets::new().with_bucket(
        &project(),
        Bucket {
            name: dist(),
            location: US.into(),
            storage_class: "STANDARD".into(),
            uniform_access: true,
            public_access_prevented: true,
            labels: Labels::new(),
            retention: None,
            default_event_based_hold: false,
            project_number: None,
        },
    );
    let world = World {
        projects,
        run: FakeRun::new(),
        ar: FakeAr::new(),
        hosting,
        secrets: FakeSecrets::new(),
        iam: FakeIam::new(),
        buckets,
        wif: FakeWorkloadIdentity::new(),
        asset: LaggingAsset::new(),
        scheduler: FakeScheduler::new(),
        firestore: zcd_testkit::FakeFirestore::new(),
        compute: zcd_testkit::FakeCompute::new(),
        service_usage: zcd_testkit::FakeServiceUsage::new(),
        cloudsql: zcd_testkit::FakeCloudSql::new(),
        objects: zcd_testkit::FakeStateStore::new(),
        pause: RecordingPause::new(),
        repo: MemoryRepo::new("/work/blog")
            .with_file(
                "zcd.toml",
                "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n",
            )
            .with_file(WORKFLOW_PATH, WORKFLOW),
    };
    let (blog, preview, notes) = (
        ci("Firsak/blog:prod"),
        ci("Firsak/blog:other"),
        ci("Firsak/notes:prod"),
    );
    world.add_service(
        "blog",
        EU,
        Some("blog"),
        &image_ref("blog", "@sha256:b2"),
        &[&blog, ME],
    );
    world.add_service(
        "blog-preview",
        EU,
        Some("blog"),
        &image_ref("blog-preview", ":main"),
        &[&preview],
    );
    world.add_service(
        "notes",
        EU,
        Some("notes"),
        &image_ref("notes", ":v1"),
        &[&notes],
    );
    world.add_service(
        "zcd-killswitch",
        US,
        None,
        &format!("{US}-docker.pkg.dev/{PROJECT}/zcd-system/killswitch:src-0123456789ab"),
        &[],
    );
    for (package, digest) in [
        ("blog", "sha256:b1"),
        ("blog", "sha256:b2"),
        ("blog-preview", "sha256:p1"),
        ("notes", "sha256:n1"),
    ] {
        world
            .ar
            .push_image(&apps_repo(EU), docker_image(package, digest));
    }
    world.add_secret("blog-preview-htpasswd", Some("blog"), 2);
    world.add_secret("notes-db", Some("notes"), 1);
    world.add_secret("unlabelled", None, 1);

    world.iam.insert_service_account(ServiceAccount {
        name: run_sa(),
        email: run_sa().email(),
        unique_id: "1".into(),
        display_name: "zcd runtime".into(),
        disabled: false,
    });
    let ks = format!("serviceAccount:zcd-killswitch@{PROJECT}.iam.gserviceaccount.com");
    block_on(world.iam.set_service_account_policy(
        &run_sa(),
        &policy(vec![binding(
            "roles/iam.serviceAccountUser",
            &[&blog, &preview, &notes, &ks],
        )]),
    ))
    .expect("sa policy");
    block_on(world.ar.set_repository_policy(
        &apps_repo(EU),
        &policy(vec![binding(
            "roles/artifactregistry.repoAdmin",
            &[&blog, &preview, &notes],
        )]),
    ))
    .expect("ar policy");
    block_on(world.projects.set_iam_policy(
        &project(),
        &policy(vec![
            binding("roles/owner", &[ME]),
            binding("roles/run.viewer", &[&blog, &notes]),
        ]),
    ))
    .expect("project policy");
    block_on(world.buckets.set_bucket_policy(
        &dist(),
        &policy(vec![binding(
            "roles/storage.objectViewer",
            &[&blog, &notes],
        )]),
    ))
    .expect("bucket policy");
    for app in ["blog", "notes"] {
        world.wif.insert_provider(WorkloadIdentityProvider {
            name: provider(app),
            spec: zcd_core::ports::OidcProviderSpec {
                display_name: format!("zcd {app}"),
                description: String::new(),
                disabled: false,
                issuer_uri: zcd_core::ports::GITHUB_OIDC_ISSUER.into(),
                allowed_audiences: Vec::new(),
                attribute_mapping: Default::default(),
                attribute_condition: Some("assertion.repository_id == '1'".into()),
            },
            state: WifState::Active,
        });
    }
    world.clear_calls();
    world
}

fn request() -> DownRequest {
    DownRequest {
        project: project(),
        app: "blog".into(),
        repo_required: false,
        delete_data: false,
    }
}

/// A compact view of a change for assertions.
fn summary(change: &DownChange) -> String {
    let short = |member: &str| member.trim_start_matches(POOL).to_owned();
    match change {
        DownChange::RemoveWifMember {
            policy,
            member,
            roles,
        } => {
            let place = match policy {
                PolicyRef::RunServiceAccount => "zcd-run".to_owned(),
                PolicyRef::PreviewServiceAccount => "zcd-run-preview".to_owned(),
                PolicyRef::Repository {
                    location,
                    repository,
                } => format!("ar {location}/{repository}"),
                PolicyRef::Project => "project".to_owned(),
                PolicyRef::DistBucket { bucket } => format!("bucket {bucket}"),
            };
            format!("wif {place} {} {}", short(member), roles.join(","))
        }
        DownChange::RemoveServiceBinding {
            service, member, ..
        } => format!(
            "binding {} {}",
            service.rsplit('/').next().unwrap_or_default(),
            short(member)
        ),
        DownChange::DeleteProvider { provider_id } => format!("provider {provider_id}"),
        DownChange::RemoveRoutes { site, routes, .. } => {
            format!("routes {site} {}", routes.join("; "))
        }
        DownChange::DeleteSecret { secret, versions } => format!("secret {secret} {versions}"),
        DownChange::DeletePackage {
            package, versions, ..
        } => format!("package {package} {versions}"),
        DownChange::DeleteService { service } => {
            format!("service {}", service.rsplit('/').next().unwrap_or_default())
        }
        DownChange::RemoveSchedule { change } => format!("schedule {}", change.path),
        DownChange::DeleteJob { job } => format!("job {job}"),
        DownChange::DeleteDispatch => "dispatch".to_owned(),
        DownChange::DeleteServiceAccount { account_id } => format!("account {account_id}"),
        DownChange::RemoveTokenReader {
            secret,
            member,
            roles,
        } => format!(
            "reader {secret} {} {}",
            member.split('@').next().unwrap_or_default(),
            roles.join(",")
        ),
        DownChange::RemoveDataAccess { member, roles } => format!(
            "data {} {}",
            member.split('@').next().unwrap_or_default(),
            roles.join(",")
        ),
        DownChange::UnprotectDatabase { location } => format!("unprotect {location}"),
        DownChange::DeleteDatabase { location } => format!("database {location}"),
        DownChange::KeepDataDisk { device, .. } => format!("keep-disk {device}"),
        DownChange::DeleteVm { instance, .. } => format!("vm {instance}"),
        DownChange::DeleteDataDisk { disk, size_gb, .. } => format!("disk {disk} {size_gb}"),
        DownChange::DeleteAddress { address, .. } => format!("address {address}"),
        DownChange::DeleteFirewall { firewall } => format!("firewall {firewall}"),
        DownChange::RemoveVmGrant { policy, roles, .. } => {
            let place = match policy {
                PolicyRef::Project => "project".to_owned(),
                PolicyRef::Repository { repository, .. } => repository.clone(),
                other => format!("{other:?}"),
            };
            format!("vm-grant {place} {}", roles.join(","))
        }
        DownChange::DeleteSubnet { subnet, .. } => format!("subnet {subnet}"),
        DownChange::DeleteNetwork { network } => format!("network {network}"),
        DownChange::ExportCloudSql { instance } => format!("export {instance}"),
        DownChange::UnprotectCloudSql { instance } => format!("unprotect {instance}"),
        DownChange::DeleteCloudSql { instance } => format!("sql {instance}"),
    }
}

fn planned(plan: DownPlan) -> (DownSpec, Vec<String>, PlanId) {
    match plan {
        DownPlan::Planned {
            spec,
            notes,
            stored,
        } => (spec, notes, stored.id),
        DownPlan::Nothing { notes, .. } => panic!("expected a plan, got nothing: {notes:?}"),
    }
}

fn expected_blog_plan() -> Vec<String> {
    [
        "wif zcd-run Firsak/blog:other roles/iam.serviceAccountUser",
        "wif zcd-run Firsak/blog:prod roles/iam.serviceAccountUser",
        "wif ar europe-west1/zcd-apps Firsak/blog:other roles/artifactregistry.repoAdmin",
        "wif ar europe-west1/zcd-apps Firsak/blog:prod roles/artifactregistry.repoAdmin",
        "wif project Firsak/blog:prod roles/run.viewer",
        "wif bucket zcd-dist-123456789012 Firsak/blog:prod roles/storage.objectViewer",
        "binding blog Firsak/blog:prod",
        "binding blog-preview Firsak/blog:other",
        "provider gh-blog",
        "routes zcd-home glob /blog{,/**} → Cloud Run blog (europe-west1)",
        "routes zcd-home-preview glob /blog{,/**} → Cloud Run blog-preview (europe-west1)",
        "secret blog-preview-htpasswd 2",
        "package blog 2",
        "package blog-preview 1",
        "service blog",
        "service blog-preview",
        "schedule .github/workflows/zcd-deploy.yml",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn live_rewrites(world: &World, site: &str) -> Vec<String> {
    let release = world
        .hosting
        .releases(&SiteId(site.into()))
        .pop()
        .expect("released");
    let version = world
        .hosting
        .version(&release.version.expect("a version"))
        .expect("stored");
    version
        .config
        .rewrites
        .iter()
        .map(zcd_core::routes::describe_rewrite)
        .collect()
}

fn members_of(policy: Option<IamPolicy>, role: &str) -> Vec<String> {
    let mut members: Vec<String> = policy
        .expect("policy")
        .bindings
        .into_iter()
        .filter(|binding| binding.role == role)
        .flat_map(|binding| binding.members.into_iter().map(|m| m.0))
        .map(|m| m.trim_start_matches(POOL).to_owned())
        .collect();
    members.sort();
    members
}

#[test]
fn plan_lists_everything_of_the_app_and_writes_nothing() {
    let world = world();
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert_eq!(
        spec.changes.iter().map(summary).collect::<Vec<_>>(),
        expected_blog_plan()
    );
    assert_eq!(spec.repository.as_deref(), Some("/work/blog"));
    // The sites themselves stay, the preview site of `zcd route --preview` included.
    assert_eq!(
        notes,
        [
            "Hosting site(s) zcd-home, zcd-home-preview stay: zcd down removes only the app's \
             rewrites, since a site may serve other apps; their custom domains stay bound"
        ]
    );
    world.assert_read_only();
    // The plan is stored as `down` and carries the workflow diff for the human gate.
    let plan = load_plan(&store, &id).expect("stored");
    assert_eq!(plan.body.kind(), "down");
    let DownChange::RemoveSchedule { change } = spec.changes.last().expect("changes") else {
        panic!("the workflow edit comes last");
    };
    assert!(
        change.diff.contains("-  # zcd:schedule:begin"),
        "{}",
        change.diff
    );
    assert!(
        change.diff.contains("-    - cron: \"17 2 * * 3\""),
        "{}",
        change.diff
    );
    assert_eq!(change.after.as_deref(), Some(WORKFLOW_AFTER));
    assert_eq!(
        spec.describe(&spec.changes[13]),
        "delete Artifact Registry package blog-preview in europe-west1/zcd-apps (1 version(s))"
    );
}

#[test]
fn apply_removes_the_app_keeps_the_other_app_and_waits_for_the_asset_index() {
    let world = world();
    let store = MemoryPlanStore::new();
    // Plan-time search, then two stale answers after apply, then the settled index.
    world.asset.then(stale_blog_assets());
    world.asset.then(stale_blog_assets());
    world.asset.then(stale_blog_assets()[1..].to_vec());
    world.asset.settle(stale_blog_assets()[2..].to_vec());
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");

    assert_eq!(
        applied.done.len(),
        expected_blog_plan().len(),
        "{applied:?}"
    );
    assert!(applied.unchanged.is_empty(), "{:?}", applied.unchanged);
    assert_eq!(applied.asset_searches, 3);
    assert_eq!(
        world.pause.pauses(),
        [ASSET_POLL_PAUSE, ASSET_POLL_PAUSE],
        "{:?}",
        world.pause.reasons()
    );
    assert!(
        world.pause.reasons()[0].contains("labelled zcd-project=blog"),
        "{:?}",
        world.pause.reasons()
    );
    assert!(store.is_empty(), "the applied plan is removed");

    // Cloud Run: blog and its preview are gone; notes and the kill switch are untouched.
    assert!(world.run.service(&service_name("blog", EU)).is_none());
    assert!(
        world
            .run
            .service(&service_name("blog-preview", EU))
            .is_none()
    );
    assert!(world.run.service(&service_name("notes", EU)).is_some());
    assert!(
        world
            .run
            .service(&service_name("zcd-killswitch", US))
            .is_some()
    );
    assert_eq!(
        world
            .run
            .iam_members(&service_name("notes", EU), "roles/run.developer")
            .into_iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [ci("Firsak/notes:prod")]
    );
    // AR: only notes is left.
    let left: Vec<String> = world
        .ar
        .images(&apps_repo(EU))
        .into_iter()
        .map(|image| format!("{}@{}", image.package, image.digest))
        .collect();
    assert_eq!(left, ["notes@sha256:n1"]);
    // Secrets: blog's is gone with all versions, the others stay.
    for (secret, exists) in [
        ("blog-preview-htpasswd", false),
        ("notes-db", true),
        ("unlabelled", true),
    ] {
        let name = SecretName {
            project: project(),
            secret: secret.into(),
        };
        assert_eq!(
            block_on(world.secrets.get_secret(&name))
                .expect("read")
                .is_some(),
            exists,
            "{secret}"
        );
    }
    // Hosting: the other app's route and the header rule survive; blog's routes are gone.
    assert_eq!(
        live_rewrites(&world, "zcd-home"),
        ["glob /notes{,/**} → Cloud Run notes (europe-west1)"]
    );
    assert!(live_rewrites(&world, "zcd-home-preview").is_empty());
    let sites: Vec<String> = block_on(world.hosting.list_sites(&project()))
        .expect("sites")
        .into_iter()
        .map(|site| site.id.0)
        .collect();
    assert_eq!(sites, ["zcd-home", "zcd-home-preview"], "both sites stay");
    let home = world.hosting.releases(&SiteId("zcd-home".into()));
    let live = world
        .hosting
        .version(
            home.last()
                .and_then(|r| r.version.as_ref())
                .expect("version"),
        )
        .expect("stored");
    assert_eq!(live.config.headers.len(), 1, "headers stay");
    // IAM: blog's CI identities are gone everywhere, notes' and the kill switch's stay.
    assert_eq!(
        members_of(
            world.iam.account_policy(&run_sa()),
            "roles/iam.serviceAccountUser"
        ),
        [
            "Firsak/notes:prod".to_owned(),
            format!("serviceAccount:zcd-killswitch@{PROJECT}.iam.gserviceaccount.com"),
        ]
    );
    assert_eq!(
        members_of(
            world.ar.repository_policy(&apps_repo(EU)),
            "roles/artifactregistry.repoAdmin"
        ),
        ["Firsak/notes:prod"]
    );
    assert_eq!(
        members_of(world.projects.iam_policy(&project()), "roles/run.viewer"),
        ["Firsak/notes:prod"]
    );
    assert_eq!(
        members_of(world.projects.iam_policy(&project()), "roles/owner"),
        [ME]
    );
    assert_eq!(
        members_of(
            world.buckets.bucket_policy(&dist()),
            "roles/storage.objectViewer"
        ),
        ["Firsak/notes:prod"]
    );
    // The workflow lost its schedule, nothing else.
    assert_eq!(
        world.repo.file(WORKFLOW_PATH).as_deref(),
        Some(WORKFLOW_AFTER.as_bytes())
    );
    // WIF: blog's provider is deleted (restorable for 30 days), notes' stays.
    assert_eq!(provider_state(&world, "blog"), Some(WifState::Deleted));
    assert_eq!(provider_state(&world, "notes"), Some(WifState::Active));
    // Explicit checks cover what carries no label: packages, rewrites, IAM, the workflow.
    for expected in [
        "package blog in europe-west1/zcd-apps: gone",
        "Hosting site zcd-home: no route to the app",
        "bucket zcd-dist-123456789012: no binding of",
        "Workload Identity provider gh-blog: deleted",
        ".github/workflows/zcd-deploy.yml: no zcd schedule",
    ] {
        assert!(
            applied.checks.iter().any(|check| check.contains(expected)),
            "{expected}: {:?}",
            applied.checks
        );
    }

    // Down again: nothing is left.
    let again = block_on(plan_down(world.ports(), &request(), &store, at(T0 + 60))).expect("plan");
    assert!(matches!(again, DownPlan::Nothing { .. }), "{again:?}");
    assert!(store.is_empty());
}

#[test]
fn an_index_that_never_empties_fails_the_verification_after_a_bounded_wait() {
    let world = world();
    let store = MemoryPlanStore::new();
    world.asset.settle(stale_blog_assets());
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let err =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect_err("stale");
    let DownError::Unverified { failures, done, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(
        failures.contains(&format!(
            "after {ASSET_POLL_ATTEMPTS} search(es) (index lag:"
        )),
        "{failures}"
    );
    assert!(failures.contains("blog-preview-htpasswd"), "{failures}");
    assert!(
        !failures.contains("blog-old"),
        "exact label match: {failures}"
    );
    assert!(
        done.contains("delete Cloud Run service blog (europe-west1)"),
        "{done}"
    );
    // 1 plan-time search + ASSET_POLL_ATTEMPTS, with a pause between two polls.
    assert_eq!(world.asset.searches(), 1 + ASSET_POLL_ATTEMPTS);
    assert_eq!(
        world.pause.pauses(),
        vec![ASSET_POLL_PAUSE; (ASSET_POLL_ATTEMPTS - 1) as usize]
    );
    // A later `zcd down blog` has nothing to delete and says what the index still shows.
    let again = block_on(plan_down(world.ports(), &request(), &store, at(T0 + 300))).expect("plan");
    let DownPlan::Nothing { notes, .. } = again else {
        panic!("{again:?}");
    };
    assert!(
        notes
            .iter()
            .any(|note| note.contains("Asset Search still lists") && note.contains("index lags")),
        "{notes:?}"
    );
}

#[test]
fn labelled_types_zcd_down_does_not_delete_are_named_and_stop_the_poll_early() {
    let world = world();
    let store = MemoryPlanStore::new();
    let bucket = asset(
        "storage.googleapis.com/Bucket",
        "storage.googleapis.com/blog-uploads",
        "blog",
    );
    world.asset.settle(vec![bucket]);
    let (_, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        notes.iter().any(|note| note.contains("blog-uploads")
            && note.contains("zcd down does not delete this type")),
        "{notes:?}"
    );
    let err =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect_err("left");
    assert!(err.to_string().contains("delete it by hand"), "{err}");
    assert!(
        world.pause.pauses().is_empty(),
        "no waiting for what never goes"
    );
}

#[test]
fn resources_not_labelled_for_the_app_are_left_alone() {
    let world = world();
    // A service named like the app's preview, but not labelled for it; it runs blog's package.
    world.add_service("blog-preview", US, None, &image_ref("blog", ":old"), &[]);
    // A secret named like blog's, labelled for another app.
    world.add_secret("blog-token", Some("notes"), 1);
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, notes, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let changes: Vec<String> = spec.changes.iter().map(summary).collect();
    assert!(
        !changes.contains(&"package blog 2".to_owned()),
        "{changes:?}"
    );
    assert!(changes.contains(&"package blog-preview 1".to_owned()));
    assert!(
        !changes.iter().any(|c| c.contains("blog-token")),
        "{changes:?}"
    );
    assert_eq!(
        changes.iter().filter(|c| c.starts_with("service ")).count(),
        2,
        "{changes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("blog-preview (us-central1) has no zcd-project label")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|note| note.contains(
            "package blog in europe-west1/zcd-apps is also \
                                              run by blog-preview"
        )),
        "{notes:?}"
    );
}

#[test]
fn a_ci_identity_shared_with_another_app_keeps_its_shared_bindings() {
    let world = world();
    // `docs` is deployed from blog's repository too: same CI identity.
    world.add_service(
        "docs",
        EU,
        Some("docs"),
        &image_ref("docs", ":v1"),
        &[&ci("Firsak/blog:prod")],
    );
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, notes, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let changes: Vec<String> = spec.changes.iter().map(summary).collect();
    assert!(
        !changes
            .iter()
            .any(|c| c.starts_with("wif ") && c.contains("Firsak/blog:prod")),
        "{changes:?}"
    );
    assert!(changes.contains(&"binding blog Firsak/blog:prod".to_owned()));
    assert!(
        changes.contains(&"wif zcd-run Firsak/blog:other roles/iam.serviceAccountUser".to_owned())
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("Firsak/blog:prod") && note.contains("docs")),
        "{notes:?}"
    );
}

#[test]
fn a_moved_preview_goes_with_its_grants_and_images_and_the_shared_pair_stays() {
    // blog's preview runs as zcd-run-preview from zcd-apps-preview; so does notes' preview.
    let world = world();
    let preview_repo = RepositoryName {
        repository: "zcd-apps-preview".into(),
        ..apps_repo(EU)
    };
    let preview_sa = ServiceAccountName {
        project: project(),
        account_id: "zcd-run-preview".into(),
    };
    let (blog_preview, notes_preview) = (ci("Firsak/blog:other"), ci("Firsak/notes:other"));
    block_on(world.run.delete_service(&service_name("blog-preview", EU))).expect("delete");
    let preview_image = |package: &str| {
        format!("{EU}-docker.pkg.dev/{PROJECT}/zcd-apps-preview/{package}@sha256:p1")
    };
    world.add_service(
        "blog-preview",
        EU,
        Some("blog"),
        &preview_image("blog-preview"),
        &[&blog_preview],
    );
    world.add_service(
        "notes-preview",
        EU,
        Some("notes"),
        &preview_image("notes-preview"),
        &[&notes_preview],
    );
    block_on(world.ar.create_repository(
        &preview_repo,
        &CleanupPolicy {
            keep_count: 2,
            dry_run: false,
        },
    ))
    .expect("preview repository");
    for package in ["blog-preview", "notes-preview"] {
        world
            .ar
            .push_image(&preview_repo, docker_image(package, "sha256:p1"));
    }
    // The old preview image in zcd-apps is gone (the move deleted it).
    world.ar.forget_repository(&apps_repo(EU));
    for (package, digest) in [
        ("blog", "sha256:b1"),
        ("blog", "sha256:b2"),
        ("notes", "sha256:n1"),
    ] {
        world
            .ar
            .push_image(&apps_repo(EU), docker_image(package, digest));
    }
    block_on(world.ar.set_repository_policy(
        &preview_repo,
        &policy(vec![binding(
            "roles/artifactregistry.repoAdmin",
            &[&blog_preview, &notes_preview],
        )]),
    ))
    .expect("preview repository policy");
    world.iam.insert_service_account(ServiceAccount {
        name: preview_sa.clone(),
        email: preview_sa.email(),
        unique_id: "2".into(),
        display_name: "zcd zcd-run-preview".into(),
        disabled: false,
    });
    let ks = format!("serviceAccount:zcd-killswitch@{PROJECT}.iam.gserviceaccount.com");
    block_on(world.iam.set_service_account_policy(
        &preview_sa,
        &policy(vec![binding(
            "roles/iam.serviceAccountUser",
            &[&blog_preview, &notes_preview, &ks],
        )]),
    ))
    .expect("preview account policy");
    world.clear_calls();

    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let changes: Vec<String> = spec.changes.iter().map(summary).collect();
    for wanted in [
        "wif zcd-run-preview Firsak/blog:other roles/iam.serviceAccountUser",
        "wif ar europe-west1/zcd-apps-preview Firsak/blog:other roles/artifactregistry.repoAdmin",
        // What an older zcd granted the preview principal goes too.
        "wif zcd-run Firsak/blog:other roles/iam.serviceAccountUser",
        "wif ar europe-west1/zcd-apps Firsak/blog:other roles/artifactregistry.repoAdmin",
        "package blog-preview 1",
        "service blog-preview",
    ] {
        assert!(
            changes.contains(&wanted.to_owned()),
            "{wanted}: {changes:#?}"
        );
    }
    assert!(
        !changes.iter().any(|change| change.contains("notes")),
        "{changes:#?}"
    );
    let DownChange::DeletePackage { repository, .. } = spec
        .changes
        .iter()
        .find(|change| matches!(change, DownChange::DeletePackage { package, .. } if package == "blog-preview"))
        .expect("preview package")
    else {
        unreachable!()
    };
    assert_eq!(repository, "zcd-apps-preview");

    world.asset.settle(Vec::new());
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    // The shared pair stays for notes' preview and the kill switch.
    assert_eq!(
        members_of(
            world.iam.account_policy(&preview_sa),
            "roles/iam.serviceAccountUser"
        ),
        ["Firsak/notes:other".to_owned(), ks]
    );
    assert_eq!(
        members_of(
            world.ar.repository_policy(&preview_repo),
            "roles/artifactregistry.repoAdmin"
        ),
        ["Firsak/notes:other"]
    );
    assert!(
        block_on(world.iam.get_service_account(&preview_sa))
            .expect("read")
            .is_some()
    );
    let left: Vec<String> = world
        .ar
        .images(&preview_repo)
        .into_iter()
        .map(|image| image.package)
        .collect();
    assert_eq!(left, ["notes-preview"]);
}

#[test]
fn every_ci_grant_of_both_principals_goes_even_without_the_preview_service() {
    // `zcd ci` gave both principals of Firsak/blog run.viewer and browser on the project and
    // objectViewer on the dist bucket. The preview service is already gone, so only the
    // production principal is still visible on a service; the preview principal is derived
    // from it.
    let world = world();
    block_on(world.run.delete_service(&service_name("blog-preview", EU))).expect("delete");
    let (blog, preview, notes) = (
        ci("Firsak/blog:prod"),
        ci("Firsak/blog:other"),
        ci("Firsak/notes:prod"),
    );
    block_on(world.projects.set_iam_policy(
        &project(),
        &policy(vec![
            binding("roles/owner", &[ME]),
            binding("roles/run.viewer", &[&blog, &preview, &notes]),
            binding("roles/browser", &[&blog, &preview, &notes]),
        ]),
    ))
    .expect("project policy");
    block_on(world.buckets.set_bucket_policy(
        &dist(),
        &policy(vec![binding(
            "roles/storage.objectViewer",
            &[&blog, &preview, &notes],
        )]),
    ))
    .expect("bucket policy");
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let wif: Vec<String> = spec
        .changes
        .iter()
        .map(summary)
        .filter(|change| change.starts_with("wif "))
        .collect();
    assert_eq!(
        wif,
        [
            "wif zcd-run Firsak/blog:other roles/iam.serviceAccountUser",
            "wif zcd-run Firsak/blog:prod roles/iam.serviceAccountUser",
            "wif ar europe-west1/zcd-apps Firsak/blog:other roles/artifactregistry.repoAdmin",
            "wif ar europe-west1/zcd-apps Firsak/blog:prod roles/artifactregistry.repoAdmin",
            "wif project Firsak/blog:other roles/browser,roles/run.viewer",
            "wif project Firsak/blog:prod roles/browser,roles/run.viewer",
            "wif bucket zcd-dist-123456789012 Firsak/blog:other roles/storage.objectViewer",
            "wif bucket zcd-dist-123456789012 Firsak/blog:prod roles/storage.objectViewer",
        ]
    );
    world.asset.settle(Vec::new());
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    for role in ["roles/run.viewer", "roles/browser"] {
        assert_eq!(
            members_of(world.projects.iam_policy(&project()), role),
            ["Firsak/notes:prod"],
            "{role}"
        );
    }
    assert_eq!(
        members_of(
            world.buckets.bucket_policy(&dist()),
            "roles/storage.objectViewer"
        ),
        ["Firsak/notes:prod"]
    );
    assert_eq!(
        members_of(
            world.iam.account_policy(&run_sa()),
            "roles/iam.serviceAccountUser"
        ),
        [
            "Firsak/notes:prod".to_owned(),
            format!("serviceAccount:zcd-killswitch@{PROJECT}.iam.gserviceaccount.com")
        ]
    );
}

#[test]
fn down_removes_only_the_roles_zcd_granted() {
    // A principal of another pool is run.developer on blog (bound by hand) and holds
    // roles/editor on the project; blog's own CI principal holds an extra role zcd never grants.
    let world = world();
    let foreign = "principalSet://iam.googleapis.com/projects/123456789012/locations/global/\
                   workloadIdentityPools/other-pool/attribute.repository/Firsak/blog";
    let blog = ci("Firsak/blog:prod");
    block_on(world.run.add_iam_binding(
        &service_name("blog", EU),
        "roles/run.developer",
        &Principal(foreign.to_owned()),
    ))
    .expect("binding");
    block_on(world.projects.set_iam_policy(
        &project(),
        &policy(vec![
            binding("roles/owner", &[ME]),
            binding("roles/editor", &[foreign, &blog]),
            binding("roles/run.viewer", &[&blog, foreign]),
        ]),
    ))
    .expect("project policy");
    block_on(world.buckets.set_bucket_policy(
        &dist(),
        &policy(vec![
            binding("roles/storage.objectViewer", &[&blog, foreign]),
            binding("roles/storage.objectAdmin", &[&blog]),
        ]),
    ))
    .expect("bucket policy");
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let changes: Vec<String> = spec.changes.iter().map(summary).collect();
    // The foreign principal: only its run.developer binding on the app's own service.
    let foreign_changes: Vec<&String> = changes
        .iter()
        .filter(|change| change.contains("other-pool"))
        .collect();
    assert_eq!(foreign_changes.len(), 1, "{changes:#?}");
    assert!(
        foreign_changes[0].starts_with("binding blog "),
        "{changes:#?}"
    );
    // blog's principal: exactly the roles `zcd ci` grants, never roles/editor or objectAdmin.
    assert!(
        changes.contains(&"wif project Firsak/blog:prod roles/run.viewer".to_owned()),
        "{changes:#?}"
    );
    assert!(
        changes.contains(
            &"wif bucket zcd-dist-123456789012 Firsak/blog:prod roles/storage.objectViewer"
                .to_owned()
        ),
        "{changes:#?}"
    );
    assert!(
        !changes
            .iter()
            .any(|change| change.contains("roles/editor") || change.contains("objectAdmin")),
        "{changes:#?}"
    );

    world.asset.settle(Vec::new());
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    let project_policy = world.projects.iam_policy(&project());
    let mut editors = members_of(project_policy.clone(), "roles/editor");
    editors.sort();
    assert_eq!(
        editors,
        ["Firsak/blog:prod".to_owned(), foreign.to_owned(),],
        "roles/editor is not zcd's to remove"
    );
    assert_eq!(
        members_of(project_policy, "roles/run.viewer"),
        [foreign.to_owned()],
        "a foreign pool keeps its project roles"
    );
    let bucket = world.buckets.bucket_policy(&dist());
    assert_eq!(
        members_of(bucket.clone(), "roles/storage.objectViewer"),
        [foreign.to_owned()]
    );
    assert_eq!(
        members_of(bucket, "roles/storage.objectAdmin"),
        ["Firsak/blog:prod"]
    );
}

#[test]
fn the_kill_switch_and_a_disabled_site_are_refused() {
    let world = world();
    world.add_service(
        "zcd-killswitch",
        US,
        Some("blog"),
        &format!("{US}-docker.pkg.dev/{PROJECT}/zcd-system/killswitch:src-0123456789ab"),
        &[],
    );
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect_err("refused");
    assert!(
        err.to_string().contains("never deletes the kill switch"),
        "{err}"
    );
    assert!(store.is_empty());

    let world = self::world();
    world
        .hosting
        .simulate_site_disable(&SiteId("zcd-home-preview".into()));
    let err = block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect_err("refused");
    assert!(
        err.to_string()
            .contains("Hosting site zcd-home-preview is disabled"),
        "{err}"
    );
    assert!(err.to_string().contains("zcd revive"), "{err}");
    assert!(store.is_empty());
    world.assert_read_only();
}

#[test]
fn a_site_that_serves_files_is_never_republished_config_only() {
    // The preview site was deployed with files: removing the app's rewrite would publish a
    // config-only copy and drop them, so down refuses before planning anything.
    let world = world();
    let site = SiteId("zcd-home-preview".into());
    let live = world
        .hosting
        .releases(&site)
        .last()
        .and_then(|release| release.version.clone())
        .expect("live version");
    let config = world.hosting.version(&live).expect("version").config;
    world
        .hosting
        .insert_version(zcd_core::ports::HostingVersion {
            name: live,
            status: zcd_core::ports::VersionStatus::Finalized,
            config,
            file_count: 12,
        });
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect_err("refused");
    assert!(matches!(err, DownError::Refused { .. }), "{err:?}");
    assert!(err.to_string().contains("12 file(s)"), "{err}");
    assert!(store.is_empty());
    world.assert_read_only();
}

#[test]
fn firebase_reserved_files_do_not_block_removing_the_apps_rewrites() {
    // Every live version holds `/__/firebase/init.js` and `init.json`: not site files.
    let world = world();
    let site = SiteId("zcd-home-preview".into());
    let live = world
        .hosting
        .releases(&site)
        .last()
        .and_then(|release| release.version.clone())
        .expect("live version");
    let config = world.hosting.version(&live).expect("version").config;
    world.hosting.insert_version_with_files(
        zcd_core::ports::HostingVersion {
            name: live.clone(),
            status: zcd_core::ports::VersionStatus::Finalized,
            config,
            file_count: 0,
        },
        &["/__/firebase/init.js", "/__/firebase/init.json"],
    );
    let store = MemoryPlanStore::new();
    planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        world
            .hosting
            .calls()
            .contains(&HostingCall::SiteFileCount(live))
    );
}

#[test]
fn drift_and_an_edited_plan_are_refused_before_anything_is_deleted() {
    // Drift: a new secret version between plan and apply.
    let world = world();
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let secret = SecretName {
        project: project(),
        secret: "blog-preview-htpasswd".into(),
    };
    block_on(world.secrets.add_version(&secret, &SecretValue::new("v9"))).expect("version");
    world.clear_calls();
    let err =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect_err("drift");
    assert!(
        matches!(err, DownError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    world.assert_read_only();

    // An edited plan whose id was recomputed: it also deletes `notes`.
    let world = self::world();
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let mut plan = load_plan(&store, &id).expect("stored");
    let PlanBody::Down(spec) = &mut plan.body else {
        panic!("down plan");
    };
    spec.changes.push(DownChange::DeleteService {
        service: key("notes", EU),
    });
    let forged = canonical_json(&plan).expect("encode");
    let forged_id = PlanId::of_canonical(forged.as_bytes());
    store.save(&forged_id, forged.as_bytes()).expect("save");
    world.clear_calls();
    let err = block_on(apply_down(
        world.ports(),
        &store,
        &forged_id,
        None,
        at(T0 + 30),
    ))
    .expect_err("rejected");
    assert!(matches!(err, DownError::PlanRejected(_)), "{err:?}");
    world.assert_read_only();
    assert!(world.run.service(&service_name("notes", EU)).is_some());
}

#[test]
fn a_deleted_provider_is_not_a_leftover_and_a_lone_active_one_is_deleted() {
    // Deleted already (an earlier `zcd down` stopped later on): nothing to do for it.
    let world = world();
    world.wif.simulate_provider_deleted(&provider("blog"));
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| summary(c).starts_with("provider ")),
        "{:?}",
        spec.changes
    );
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert!(
        !world
            .wif
            .calls()
            .iter()
            .any(|call| matches!(call, WifCall::DeleteProvider(_)))
    );
    assert_eq!(provider_state(&world, "blog"), Some(WifState::Deleted));

    // Everything else is gone, only an active provider is left: down deletes just that.
    world.wif.insert_provider(WorkloadIdentityProvider {
        state: WifState::Active,
        ..world.wif.provider(&provider("blog")).expect("provider")
    });
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0 + 60))).expect("plan"));
    assert_eq!(
        spec.changes.iter().map(summary).collect::<Vec<_>>(),
        ["provider gh-blog"]
    );
    assert_eq!(
        spec.describe(&spec.changes[0]),
        "delete the Workload Identity provider gh-blog of pool zcd-github: the app's GitHub runs \
         can no longer sign in (Google keeps it restorable for 30 days)"
    );
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 90))).expect("verified");
    assert_eq!(
        applied.checks,
        ["Workload Identity provider gh-blog: deleted"]
    );
    assert_eq!(provider_state(&world, "blog"), Some(WifState::Deleted));
    assert_eq!(provider_state(&world, "notes"), Some(WifState::Active));
    assert!(matches!(
        block_on(plan_down(world.ports(), &request(), &store, at(T0 + 120))).expect("plan"),
        DownPlan::Nothing { .. }
    ));
}

/// The fake, except that `delete_provider` takes effect and then answers like the adapter's
/// repeat of a DELETE whose first attempt timed out: FAILED_PRECONDITION, already deleted.
struct RepeatedDelete<'a>(&'a FakeWorkloadIdentity);

#[async_trait]
impl WorkloadIdentityApi for RepeatedDelete<'_> {
    async fn get_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<Option<WorkloadIdentityPool>, PortError> {
        self.0.get_pool(name).await
    }

    async fn create_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError> {
        self.0.create_pool(name, spec).await
    }

    async fn update_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError> {
        self.0.update_pool(name, spec).await
    }

    async fn undelete_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<WorkloadIdentityPool, PortError> {
        self.0.undelete_pool(name).await
    }

    async fn get_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<Option<WorkloadIdentityProvider>, PortError> {
        self.0.get_provider(name).await
    }

    async fn list_providers(
        &self,
        pool: &WorkloadIdentityPoolName,
    ) -> Result<Vec<WorkloadIdentityProvider>, PortError> {
        self.0.list_providers(pool).await
    }

    async fn create_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &zcd_core::ports::OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        self.0.create_provider(name, spec).await
    }

    async fn update_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &zcd_core::ports::OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        self.0.update_provider(name, spec).await
    }

    async fn undelete_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        self.0.undelete_provider(name).await
    }

    async fn delete_provider(&self, name: &WorkloadIdentityProviderName) -> Result<(), PortError> {
        self.0.delete_provider(name).await?;
        Err(PortError::FailedPrecondition {
            message: format!("provider {name} is deleted"),
        })
    }
}

#[test]
fn a_provider_delete_repeated_after_it_took_effect_is_done() {
    let world = world();
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let repeated = RepeatedDelete(&world.wif);
    let ports = DownPorts {
        wif: &repeated,
        ..world.ports()
    };
    let applied = block_on(apply_down(ports, &store, &id, None, at(T0 + 30))).expect("verified");
    assert!(
        applied
            .done
            .iter()
            .any(|line| line.contains("Workload Identity provider gh-blog")),
        "{:?}",
        applied.done
    );
    assert_eq!(provider_state(&world, "blog"), Some(WifState::Deleted));

    // FAILED_PRECONDITION for a provider that is still active stays an error.
    let world = self::world();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    world.wif.fail_next(
        |call| matches!(call, WifCall::DeleteProvider(_)),
        PortError::FailedPrecondition {
            message: "the provider is being updated".into(),
        },
    );
    let err = block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30)))
        .expect_err("not deleted");
    assert!(err.to_string().contains("failed precondition"), "{err}");
    assert_eq!(provider_state(&world, "blog"), Some(WifState::Active));
}

#[test]
fn an_interrupted_apply_is_finished_by_running_down_again() {
    let world = world();
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    world.ar.fail_next(
        |call| matches!(call, ArCall::DeletePackage { package, .. } if package == "blog-preview"),
        PortError::Unavailable {
            message: "AR is down".into(),
        },
    );
    let err =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect_err("stops");
    let DownError::Interrupted { step, done, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(step.contains("package blog-preview"), "{step}");
    assert!(
        done.contains("delete Artifact Registry package blog in"),
        "{done}"
    );
    assert!(
        err.to_string().contains("Run `zcd down blog` again"),
        "{err}"
    );
    // The services are still there, so the rest is found again.
    let (spec, _, id) = planned(
        block_on(plan_down(world.ports(), &request(), &store, at(T0 + 60))).expect("replan"),
    );
    assert_eq!(
        spec.changes.iter().map(summary).collect::<Vec<_>>(),
        [
            "package blog-preview 1",
            "service blog",
            "service blog-preview",
            "schedule .github/workflows/zcd-deploy.yml",
        ]
    );
    // The schedule edit was not reached; the CI identity was already removed.
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 90))).expect("finished");
    assert!(world.run.service(&service_name("blog", EU)).is_none());
    assert_eq!(
        world.repo.file(WORKFLOW_PATH).as_deref(),
        Some(WORKFLOW_AFTER.as_bytes())
    );
}

#[test]
fn the_workflow_is_edited_only_in_the_apps_repository() {
    let world = world();
    let store = MemoryPlanStore::new();
    let other = MemoryRepo::new("/work/notes")
        .with_file("zcd.toml", "schema = 1\nname = \"notes\"\n")
        .with_file(WORKFLOW_PATH, WORKFLOW);
    let ports = DownPorts {
        repo: Some(&other),
        ..world.ports()
    };
    // Found in the current directory: a note, and no workflow change.
    let (spec, notes, _) =
        planned(block_on(plan_down(ports, &request(), &store, at(T0))).expect("plan"));
    assert!(spec.repository.is_none());
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| matches!(c, DownChange::RemoveSchedule { .. }))
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("its zcd.toml names `notes`")),
        "{notes:?}"
    );
    // Named with --repo: an error.
    let required = DownRequest {
        repo_required: true,
        ..request()
    };
    let err = block_on(plan_down(ports, &required, &store, at(T0))).expect_err("wrong repo");
    assert!(matches!(err, DownError::Repository(_)), "{err:?}");
    assert_eq!(other.mutations(), 0);

    // A schedule outside zcd's markers is left to the human.
    let world = self::world();
    let unmarked = MemoryRepo::new("/work/blog")
        .with_file("zcd.toml", "name = \"blog\"\n")
        .with_file(
            WORKFLOW_PATH,
            "on:\n  schedule:\n    - cron: \"0 0 * * *\"\n",
        );
    let ports = DownPorts {
        repo: Some(&unmarked),
        ..world.ports()
    };
    let (spec, notes, _) =
        planned(block_on(plan_down(ports, &request(), &store, at(T0))).expect("plan"));
    assert_eq!(spec.repository.as_deref(), Some("/work/blog"));
    assert!(
        notes
            .iter()
            .any(|note| note.contains("schedule outside the # zcd:schedule:begin")),
        "{notes:?}"
    );
}

#[test]
fn a_concurrent_iam_change_is_retried_with_a_fresh_read() {
    let world = world();
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    world.projects.fail_next(
        |call| matches!(call, ProjectsCall::SetIamPolicy { .. }),
        PortError::Conflict {
            resource: format!("projects/{PROJECT}"),
        },
    );
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    assert_eq!(
        members_of(world.projects.iam_policy(&project()), "roles/run.viewer"),
        ["Firsak/notes:prod"]
    );
    let writes = world
        .projects
        .calls()
        .iter()
        .filter(|call| matches!(call, ProjectsCall::SetIamPolicy { .. }))
        .count();
    assert_eq!(writes, 2, "one conflict, one successful write");
}

#[test]
fn the_manifest_names_the_project_only_for_its_own_app() {
    let repo = |manifest: &str| MemoryRepo::new("/work/blog").with_file("zcd.toml", manifest);
    let own = repo("schema = 1\nname = \"blog\"\nproject = \"zcd-e2e-0a1b2c\"\n");
    assert_eq!(
        manifest_project(&own, "blog").expect("read"),
        Some("zcd-e2e-0a1b2c".to_owned())
    );
    assert_eq!(manifest_project(&own, "notes").expect("read"), None);
    let without = repo("schema = 1\nname = \"blog\"\n");
    assert_eq!(manifest_project(&without, "blog").expect("read"), None);
    let broken = repo("name = \"blog\"\nproject = [");
    assert_eq!(manifest_project(&broken, "blog").expect("read"), None);
    let empty = MemoryRepo::new("/work/blog");
    assert_eq!(manifest_project(&empty, "blog").expect("read"), None);
}

// ---------------------------------------------------------------------------------------------
// Scheduled rebuilds
// ---------------------------------------------------------------------------------------------

impl World {
    /// A Cloud Scheduler job of `app` as `zcd ci` creates it.
    fn add_job(&self, app: &str, index: usize) {
        let spec = schedule::job_spec(
            &project(),
            app,
            index,
            "17 2 * * 3",
            "https://zcd-dispatch-fake.us-central1.run.app",
        );
        self.scheduler.insert_job(zcd_core::ports::SchedulerJob {
            name: schedule::job_name(&project(), app, index),
            description: spec.description,
            schedule: spec.schedule,
            time_zone: spec.time_zone,
            http: Some(spec.http),
            retry: Some(spec.retry),
            attempt_deadline: Some(spec.attempt_deadline),
            state: zcd_core::ports::JobState::Enabled,
        });
    }

    /// The shared dispatch service, its two service accounts and `blog`'s jobs and token.
    fn with_scheduled_rebuilds(self) -> Self {
        self.run.insert_service(Service {
            name: schedule::dispatch_service(&project()),
            ingress: zcd_core::ports::Ingress::Internal,
            labels: schedule::dispatch_labels(),
            uri: Some("https://zcd-dispatch-fake.us-central1.run.app".into()),
            latest_ready_revision: None,
            scaling: Default::default(),
            traffic: Vec::new(),
            image: Some(format!(
                "{US}-docker.pkg.dev/{PROJECT}/zcd-system/killswitch@sha256:{}",
                "4f".repeat(32)
            )),
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        });
        for account_id in [schedule::SA_DISPATCH, schedule::SA_SCHEDULER] {
            let name = schedule::account(&project(), account_id);
            self.iam.insert_service_account(ServiceAccount {
                email: name.email(),
                name,
                unique_id: account_id.into(),
                display_name: account_id.into(),
                disabled: false,
            });
        }
        self.add_job("blog", 1);
        self.add_job("blog", 2);
        self.secrets.insert_secret(
            &schedule::token_secret(&project(), "blog"),
            schedule::token_labels("blog"),
            schedule::token_annotations("Firsak/blog", "production", None),
            Some(SecretValue::new("github_pat_test")),
        );
        self.clear_calls();
        self.scheduler.clear_calls();
        self
    }
}

#[test]
fn the_last_app_with_scheduled_rebuilds_takes_the_dispatch_path_along() {
    let world = world().with_scheduled_rebuilds();
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert_eq!(
        &steps[..2],
        ["job zcd-blog-1", "job zcd-blog-2"],
        "jobs first"
    );
    assert!(
        steps.contains(&"secret zcd-blog-github-dispatch 1".to_owned()),
        "{steps:?}"
    );
    let services = steps
        .iter()
        .position(|s| s == "service blog")
        .expect("service");
    let dispatch = steps
        .iter()
        .position(|s| s == "dispatch")
        .expect("dispatch");
    assert!(services < dispatch, "{steps:?}");
    assert_eq!(
        steps[dispatch..dispatch + 3],
        ["dispatch", "account zcd-dispatch", "account zcd-scheduler"]
    );
    assert!(
        notes.iter().any(|n| n.contains("stays valid on GitHub")),
        "{notes:?}"
    );
    assert!(
        world
            .scheduler
            .calls()
            .iter()
            .all(|c| matches!(c, SchedulerCall::ListJobs { .. })),
        "a plan only reads"
    );
    world.assert_read_only();

    world.asset.settle(Vec::new());
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    assert!(world.scheduler.jobs().is_empty());
    assert!(
        world
            .run
            .service(&schedule::dispatch_service(&project()))
            .is_none()
    );
    for account_id in [schedule::SA_DISPATCH, schedule::SA_SCHEDULER] {
        assert!(
            block_on(
                world
                    .iam
                    .get_service_account(&schedule::account(&project(), account_id))
            )
            .expect("read")
            .is_none()
        );
    }
    for check in [
        "Cloud Scheduler job zcd-blog-1: gone",
        "service zcd-dispatch (us-central1): gone",
        "service account zcd-scheduler: gone",
    ] {
        assert!(
            applied.checks.iter().any(|c| c == check),
            "{:?}",
            applied.checks
        );
    }
    // The kill switch stays.
    assert!(
        world
            .run
            .service(&service_name("zcd-killswitch", US))
            .is_some()
    );
}

#[test]
fn the_dispatch_path_stays_while_another_app_schedules_rebuilds() {
    let world = world().with_scheduled_rebuilds();
    world.add_job("notes", 1);
    // A job named like one of `shop`'s, drifted to no HTTP call: still `shop`'s to keep.
    let mut stray = world
        .scheduler
        .job(&schedule::job_name(&project(), "notes", 1))
        .expect("job");
    stray.name.job = "zcd-shop-1".into();
    stray.http = None;
    world.scheduler.insert_job(stray);
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert!(steps.contains(&"job zcd-blog-1".to_owned()), "{steps:?}");
    assert!(
        !steps
            .iter()
            .any(|s| s == "dispatch" || s.starts_with("account ")),
        "{steps:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("zcd-dispatch and the service accounts") && n.contains("notes")),
        "{notes:?}"
    );
    world.asset.settle(Vec::new());
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    let left: Vec<String> = world
        .scheduler
        .jobs()
        .into_iter()
        .map(|job| job.name.job)
        .collect();
    assert_eq!(left, ["zcd-notes-1", "zcd-shop-1"]);
    assert!(
        world
            .run
            .service(&schedule::dispatch_service(&project()))
            .is_some()
    );
}

#[test]
fn the_dispatch_account_leaves_other_token_secrets_before_it_is_deleted() {
    let world = world().with_scheduled_rebuilds();
    // `notes` stored a token once and no longer schedules rebuilds: its secret still lets the
    // dispatch account read it, and lists the deleted form of an account deleted before.
    let notes = schedule::token_secret(&project(), "notes");
    world.secrets.insert_secret(
        &notes,
        schedule::token_labels("notes"),
        schedule::token_annotations("Firsak/notes", "main", None),
        Some(SecretValue::new("github_pat_notes")),
    );
    let live = schedule::account(&project(), schedule::SA_DISPATCH).member();
    let deleted = Principal(format!("deleted:{}?uid=4242", live.0));
    let someone = Principal("user:someone@example.com".into());
    world.secrets.add_foreign_binding(
        &notes,
        IamBinding {
            role: "roles/secretmanager.secretAccessor".into(),
            members: vec![live.clone(), deleted.clone(), someone.clone()],
            condition: None,
        },
    );
    world.secrets.add_foreign_binding(
        &notes,
        IamBinding {
            role: "roles/secretmanager.viewer".into(),
            members: vec![live.clone()],
            condition: None,
        },
    );
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    let dispatch = steps
        .iter()
        .position(|s| s == "dispatch")
        .expect("dispatch");
    assert_eq!(
        steps[dispatch..dispatch + 5],
        [
            "dispatch",
            "reader zcd-notes-github-dispatch deleted:serviceAccount:zcd-dispatch \
             roles/secretmanager.secretAccessor",
            "reader zcd-notes-github-dispatch serviceAccount:zcd-dispatch \
             roles/secretmanager.secretAccessor,roles/secretmanager.viewer",
            "account zcd-dispatch",
            "account zcd-scheduler",
        ],
        "{steps:?}"
    );
    world.assert_read_only();
    world.asset.settle(Vec::new());
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    let policy = world.secrets.policy(&notes).expect("policy");
    for role in [
        "roles/secretmanager.secretAccessor",
        "roles/secretmanager.viewer",
    ] {
        assert!(!policy.has_member(role, &live), "{policy:?}");
        assert!(!policy.has_member(role, &deleted), "{policy:?}");
    }
    // Nobody else loses anything, and the secret of `notes` stays.
    assert!(policy.has_member("roles/secretmanager.secretAccessor", &someone));
    assert!(world.secrets.annotations(&notes).is_some());
    assert!(
        applied.checks.iter().any(|c| c
            == "secret zcd-notes-github-dispatch: no binding of \
                serviceAccount:zcd-dispatch@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        "{:?}",
        applied.checks
    );
}

#[test]
fn look_alike_jobs_are_left_and_drifted_jobs_of_other_apps_keep_the_dispatch_path() {
    let world = world().with_scheduled_rebuilds();
    // A job of another tool in the place of blog's third job: not blog's dispatch call.
    let mut foreign = world
        .scheduler
        .job(&schedule::job_name(&project(), "blog", 1))
        .expect("job");
    foreign.name.job = "zcd-blog-3".into();
    let http = foreign.http.as_mut().expect("http");
    http.uri = "https://hooks.example.com/rebuild".into();
    http.oidc_service_account = None;
    world.scheduler.insert_job(foreign);
    // `notes`' only job, edited by hand to call something else: notes still has rebuilds.
    world.add_job("notes", 1);
    let mut drifted = world
        .scheduler
        .job(&schedule::job_name(&project(), "notes", 1))
        .expect("job");
    drifted.http = None;
    world.scheduler.insert_job(drifted);
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert!(!steps.contains(&"job zcd-blog-3".to_owned()), "{steps:?}");
    assert!(
        !steps
            .iter()
            .any(|s| s == "dispatch" || s.starts_with("account ")),
        "{steps:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("zcd-blog-3") && n.contains("zcd down leaves it")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("still schedule rebuilds") && n.contains("notes")),
        "{notes:?}"
    );
    world.asset.settle(Vec::new());
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    let left: Vec<String> = world
        .scheduler
        .jobs()
        .into_iter()
        .map(|job| job.name.job)
        .collect();
    assert_eq!(left, ["zcd-blog-3", "zcd-notes-1"]);
}

#[test]
fn an_app_without_scheduled_rebuilds_leaves_the_dispatch_path_alone() {
    let world = world().with_scheduled_rebuilds();
    // `notes` never scheduled rebuilds; the shared path is blog's.
    let store = MemoryPlanStore::new();
    let notes_down = DownRequest {
        app: "notes".into(),
        ..request()
    };
    let ports = DownPorts {
        repo: None,
        ..world.ports()
    };
    let (spec, _, _) =
        planned(block_on(plan_down(ports, &notes_down, &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert!(
        !steps
            .iter()
            .any(|s| s.starts_with("job ") || s == "dispatch" || s.starts_with("account ")),
        "{steps:?}"
    );
}

#[test]
fn a_dispatch_service_labelled_for_the_app_is_refused_and_a_disabled_scheduler_is_no_job() {
    let world = world();
    world.add_service(
        "zcd-dispatch",
        US,
        Some("blog"),
        &format!("{US}-docker.pkg.dev/{PROJECT}/zcd-system/killswitch@sha256:00"),
        &[],
    );
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect_err("refused");
    assert!(
        err.to_string().contains("shared service zcd-dispatch"),
        "{err}"
    );
    assert!(store.is_empty());

    let world = self::world();
    world.scheduler.fail_next(
        |call| matches!(call, SchedulerCall::ListJobs { .. }),
        PortError::ServiceDisabled {
            service: "cloudscheduler.googleapis.com".into(),
            project: PROJECT.into(),
        },
    );
    let (spec, _, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| matches!(c, DownChange::DeleteJob { .. }))
    );
}

#[test]
fn the_database_secret_goes_and_the_plan_says_the_neon_database_stays() {
    use zcd_core::reconcile::neon::{database_labels, database_secret};

    let world = world();
    world.secrets.insert_secret(
        &database_secret(&project(), "blog"),
        database_labels("blog"),
        Default::default(),
        Some(zcd_core::ports::SecretValue::new("postgresql://x")),
    );
    let store = MemoryPlanStore::new();
    let (spec, notes, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        spec.changes.iter().any(|change| matches!(
            change,
            DownChange::DeleteSecret { secret, .. } if secret == "zcd-blog-database-url"
        )),
        "{:?}",
        spec.changes
    );
    let neon: Vec<&String> = notes.iter().filter(|note| note.contains("Neon")).collect();
    assert_eq!(neon.len(), 1, "{notes:?}");
    assert!(
        neon[0].starts_with(
            "The Neon database behind zcd-blog-database-url stays: zcd down deletes only the \
             secret"
        ),
        "{}",
        neon[0]
    );
    world.assert_read_only();
}

#[test]
fn the_apps_secrets_go_and_another_apps_stay() {
    use zcd_core::reconcile::app_secrets::{app_secret, app_secret_labels};

    let world = world();
    for (app, name) in [
        ("blog", "API_KEY"),
        ("blog", "STRIPE_KEY"),
        ("shop", "API_KEY"),
    ] {
        world.secrets.insert_secret(
            &app_secret(&project(), app, name),
            app_secret_labels(app),
            Default::default(),
            Some(zcd_core::ports::SecretValue::new("value")),
        );
    }
    let store = MemoryPlanStore::new();
    let (spec, _, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let deleted: Vec<&str> = spec
        .changes
        .iter()
        .filter_map(|change| match change {
            DownChange::DeleteSecret { secret, .. } => Some(secret.as_str()),
            _ => None,
        })
        .collect();
    assert!(deleted.contains(&"zcd-blog-API_KEY"), "{deleted:?}");
    assert!(deleted.contains(&"zcd-blog-STRIPE_KEY"), "{deleted:?}");
    assert!(!deleted.contains(&"zcd-shop-API_KEY"), "{deleted:?}");
    world.assert_read_only();
}

#[test]
fn the_apps_own_runtime_account_is_deleted_after_its_services() {
    use zcd_core::ports::{ServiceAccount, ServiceAccountName};
    use zcd_core::reconcile::neon::{app_runtime_account, app_runtime_account_id};

    let world = world();
    let own = app_runtime_account(&project(), "blog");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "7".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    // Another app's own account is never touched.
    let shop = app_runtime_account(&project(), "shop");
    world.iam.insert_service_account(ServiceAccount {
        email: shop.email(),
        name: shop.clone(),
        unique_id: "8".into(),
        display_name: "zcd runtime of shop".into(),
        disabled: false,
    });
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let delete = DownChange::DeleteServiceAccount {
        account_id: app_runtime_account_id("blog"),
    };
    let at_index = |wanted: &DownChange| spec.changes.iter().position(|c| c == wanted);
    let last_service = spec
        .changes
        .iter()
        .rposition(|c| matches!(c, DownChange::DeleteService { .. }))
        .expect("services are deleted");
    assert!(
        at_index(&delete).is_some_and(|index| index > last_service),
        "{:?}",
        spec.changes
    );
    assert!(
        spec.describe(&delete).contains(
            "the runtime account of blog (`zcd neon link` or `zcd secret set` creates it again)"
        ),
        "{}",
        spec.describe(&delete)
    );
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 1))).expect("applied");
    assert_eq!(
        block_on(world.iam.get_service_account(&own)).expect("read"),
        None
    );
    let kept: Option<ServiceAccountName> = block_on(world.iam.get_service_account(&shop))
        .expect("read")
        .map(|account| account.name);
    assert_eq!(kept, Some(shop));
}

#[test]
fn the_runtime_account_step_names_the_command_that_made_it() {
    use zcd_core::ports::{SecretValue, ServiceAccount};
    use zcd_core::reconcile::app_account::{app_runtime_account, app_runtime_account_id};
    use zcd_core::reconcile::app_secrets::{
        app_secret, app_secret_labels, bundle_labels, bundle_secret,
    };
    use zcd_core::reconcile::neon::{database_labels, database_secret};

    for (case, wanted) in [
        ("separate", "(`zcd secret set` creates it again)"),
        ("bundle", "(`zcd secret set` creates it again)"),
        ("neon", "(`zcd neon link` creates it again)"),
    ] {
        let world = world();
        let (secret, labels) = match case {
            "separate" => (
                app_secret(&project(), "blog", "API_KEY"),
                app_secret_labels("blog"),
            ),
            "bundle" => (bundle_secret(&project(), "blog"), bundle_labels("blog")),
            _ => (database_secret(&project(), "blog"), database_labels("blog")),
        };
        world.secrets.insert_secret(
            &secret,
            labels,
            Default::default(),
            Some(SecretValue::new("value")),
        );
        let own = app_runtime_account(&project(), "blog");
        world.iam.insert_service_account(ServiceAccount {
            email: own.email(),
            name: own.clone(),
            unique_id: "7".into(),
            display_name: "zcd runtime of blog".into(),
            disabled: false,
        });
        let store = MemoryPlanStore::new();
        let (spec, _, _) =
            planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
        let text = spec.describe(&DownChange::DeleteServiceAccount {
            account_id: app_runtime_account_id("blog"),
        });
        assert!(text.ends_with(wanted), "{case}: {text}");
    }
}

/// `blog` as an api-firestore app after `zcd firestore init`: its own account with
/// `roles/datastore.user` and the `(default)` database; with `shared`, `shop` uses it too.
fn with_firestore(world: &World, shared: bool) {
    use zcd_core::ports::{FirestoreDatabase, ProjectsApi, ServiceAccount};
    use zcd_core::reconcile::app_account::app_runtime_account;

    let mut policy = block_on(world.projects.get_iam_policy(&project())).expect("policy");
    let apps: &[&str] = if shared { &["blog", "shop"] } else { &["blog"] };
    for app in apps {
        let own = app_runtime_account(&project(), app);
        world.iam.insert_service_account(ServiceAccount {
            email: own.email(),
            name: own.clone(),
            unique_id: "7".into(),
            display_name: format!("zcd runtime of {app}"),
            disabled: false,
        });
        policy.add_member("roles/datastore.user", &own.member());
    }
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("roles");
    world.firestore.insert_database(FirestoreDatabase {
        project: project(),
        id: "(default)".into(),
        location: EU.into(),
        database_type: "FIRESTORE_NATIVE".into(),
        delete_protection: true,
    });
    world.clear_calls();
}

#[test]
fn down_keeps_the_firestore_data_and_says_how_to_delete_it() {
    use zcd_core::reconcile::app_account::{app_runtime_account, app_runtime_account_id};

    let world = world();
    with_firestore(&world, false);
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    let own = app_runtime_account(&project(), "blog");
    let data = format!(
        "data serviceAccount:{} roles/datastore.user",
        own.account_id
    );
    let account = format!("account {}", app_runtime_account_id("blog"));
    let index = |wanted: &str| steps.iter().position(|step| step == wanted);
    assert!(
        index(&data).is_some_and(|data| index(&account).is_some_and(|account| data < account)),
        "the role goes before the account: {steps:?}"
    );
    assert!(
        !steps.iter().any(|step| step.starts_with("database ")),
        "{steps:?}"
    );
    assert!(
        spec.describe(
            spec.changes
                .iter()
                .find(|c| matches!(c, DownChange::DeleteServiceAccount { .. }))
                .expect("account")
        )
        .contains("(`zcd firestore init` creates it again)")
    );
    let kept: Vec<&String> = notes
        .iter()
        .filter(|note| note.starts_with("The Firestore database (default)"))
        .collect();
    assert_eq!(kept.len(), 1, "{notes:?}");
    assert!(kept[0].contains("all its data stay"), "{}", kept[0]);
    assert!(kept[0].contains("--delete-data=blog"), "{}", kept[0]);
    assert!(
        kept[0].contains("before you apply it") && kept[0].contains("can no longer tell"),
        "{}",
        kept[0]
    );

    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    assert!(
        world.firestore.database(&project(), "(default)").is_some(),
        "the data stays"
    );
    assert!(
        !world
            .projects
            .iam_policy(&project())
            .expect("policy")
            .has_member("roles/datastore.user", &own.member()),
        "the app's Firestore access is gone"
    );
}

#[test]
fn a_deleted_account_iam_still_returns_for_a_moment_is_read_again() {
    let world = world();
    with_firestore(&world, false);
    // IAM returns the account to the first two reads after its deletion.
    world.iam.simulate_deletion_lag(2);
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert_eq!(world.pause.pauses(), vec![ACCOUNT_GONE_PAUSE; 2]);
}

#[test]
fn a_deleted_account_iam_keeps_returning_fails_the_verification() {
    use zcd_core::reconcile::app_account::app_runtime_account_id;

    let world = world();
    with_firestore(&world, false);
    world.iam.simulate_deletion_lag(ACCOUNT_GONE_ATTEMPTS);
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let err = block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30)))
        .expect_err("unverified");
    let DownError::Unverified { failures, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(
        failures.contains(&format!(
            "service account {} still exists",
            app_runtime_account_id("blog")
        )),
        "{failures}"
    );
    assert_eq!(
        world.pause.pauses(),
        vec![ACCOUNT_GONE_PAUSE; (ACCOUNT_GONE_ATTEMPTS - 1) as usize]
    );
}

#[test]
fn down_with_delete_data_deletes_the_database_after_the_services() {
    let world = world();
    with_firestore(&world, false);
    let store = MemoryPlanStore::new();
    let wipe = DownRequest {
        delete_data: true,
        ..request()
    };
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &wipe, &store, at(T0))).expect("plan"));
    assert!(spec.delete_data);
    assert!(
        notes
            .iter()
            .any(|note| note.contains("data of apps removed earlier with `zcd down`")),
        "{notes:?}"
    );
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    let database = steps
        .iter()
        .position(|step| step == "database europe-west1")
        .expect("deleted");
    assert_eq!(
        steps.get(database - 1).map(String::as_str),
        Some("unprotect europe-west1"),
        "protection goes off in a step of its own, right before: {steps:?}"
    );
    let last_service = steps
        .iter()
        .rposition(|step| step.starts_with("service "))
        .expect("services");
    let data = steps
        .iter()
        .position(|step| step.starts_with("data "))
        .expect("role");
    assert!(last_service < database && database < data, "{steps:?}");
    let text = spec.describe(&spec.changes[database]);
    assert!(
        text.contains("with ALL its data: this cannot be undone"),
        "{text}"
    );

    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert_eq!(world.firestore.database(&project(), "(default)"), None);
}

/// `--delete-data` in the middle of a move between projects (`zcd graduate`) would delete data
/// the move may still need: refused while a service of the app is in maintenance mode or marked
/// as moved, or while a move of the app is recorded with steps done and not cleaned up. A move
/// taken back (nothing done any more) or cleaned up does not stop it.
#[test]
fn delete_data_is_refused_in_the_middle_of_a_move() {
    use zcd_core::reconcile::graduate::progress::{
        Progress, StepId, progress_location, stage_done_id,
    };
    use zcd_core::reconcile::graduate::{BillingMode, Direction, Stage};
    let wipe = DownRequest {
        delete_data: true,
        ..request()
    };
    for label in ["zcd-maintenance", "zcd-graduated-to"] {
        let world = world();
        with_firestore(&world, false);
        let blog = block_on(RunApi::list_services(&world.run, &project()))
            .expect("services")
            .into_iter()
            .find(|service| service.name.service == "blog")
            .expect("blog");
        let mut labels = blog.labels.clone();
        labels.insert(label.into(), "on".into());
        block_on(RunApi::set_labels(&world.run, &blog.name, &labels)).expect("label");
        let store = MemoryPlanStore::new();
        let err = block_on(plan_down(world.ports(), &wipe, &store, at(T0))).expect_err(label);
        assert!(err.to_string().contains("middle of a move"), "{err}");
        assert!(store.is_empty());
        // Without --delete-data the app can still go.
        assert!(block_on(plan_down(world.ports(), &request(), &store, at(T0))).is_ok());
    }
    let progress = |steps: &[StepId]| {
        let mut progress = Progress::start(
            "blog",
            Direction::Down,
            ProjectId::parse("zcd-blog-1a2b3c").expect("project"),
            project(),
            BillingMode::Own,
            zcd_core::ks_state::Timestamp::parse("2026-12-13T09:00:00Z").expect("time"),
        );
        for step in steps {
            progress.mark_done(step.clone());
        }
        progress
    };
    for (steps, refused) in [
        (vec![stage_done_id(Stage::Create)], true),
        (Vec::new(), false),
        (
            vec![stage_done_id(Stage::Create), stage_done_id(Stage::Cleanup)],
            false,
        ),
    ] {
        let world = world();
        with_firestore(&world, false);
        world.objects.put(
            &progress_location(ProjectNumber(NUMBER)),
            &serde_json::to_vec(&progress(&steps)).expect("json"),
        );
        let store = MemoryPlanStore::new();
        let planned = block_on(plan_down(world.ports(), &wipe, &store, at(T0)));
        assert_eq!(planned.is_err(), refused, "{steps:?}: {planned:?}");
        // A downgrade under way is taken back by `zcd downgrade --abort`, not graduate's.
        if let Err(err) = planned {
            let text = err.to_string();
            assert!(text.contains("`zcd downgrade blog --abort`"), "{text}");
            assert!(!text.contains("zcd graduate"), "{text}");
        }
    }
}

#[test]
fn delete_data_is_refused_while_another_app_uses_the_database_or_the_app_never_did() {
    let world = world();
    with_firestore(&world, true);
    let store = MemoryPlanStore::new();
    let wipe = DownRequest {
        delete_data: true,
        ..request()
    };
    let err = block_on(plan_down(world.ports(), &wipe, &store, at(T0))).expect_err("shared");
    let text = err.to_string();
    let shop = zcd_core::reconcile::app_account::app_runtime_account(&project(), "shop");
    assert!(text.contains("also used by other apps"), "{text}");
    assert!(text.contains(&shop.email()), "{text}");
    assert!(text.contains("without --delete-data"), "{text}");
    assert!(store.is_empty());
    assert_eq!(world.firestore.mutations(), Vec::new());

    // A static app never held a Firestore role: the database is not shown to be its.
    let world = self::world();
    world
        .firestore
        .insert_database(zcd_core::ports::FirestoreDatabase {
            project: project(),
            id: "(default)".into(),
            location: EU.into(),
            database_type: "FIRESTORE_NATIVE".into(),
            delete_protection: true,
        });
    let err = block_on(plan_down(world.ports(), &wipe, &store, at(T0))).expect_err("not its");
    assert!(
        err.to_string()
            .contains("holds no unconditional Firestore role"),
        "{err}"
    );
    assert!(store.is_empty());

    // Without --delete-data the shared database is no reason to refuse.
    let world = self::world();
    with_firestore(&world, true);
    let (spec, _, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| matches!(c, DownChange::DeleteDatabase { .. }))
    );
}

/// `member` gets `role` on the project.
fn add_role(world: &World, role: &str, member: &str) {
    use zcd_core::ports::{Principal, ProjectsApi};

    let mut policy = block_on(world.projects.get_iam_policy(&project())).expect("policy");
    policy.add_member(role, &Principal(member.to_owned()));
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("role");
    world.clear_calls();
}

/// `with_firestore` for blog alone, plus `member` with `role` on the project.
fn with_firestore_and(world: &World, role: &str, member: &str) {
    with_firestore(world, false);
    add_role(world, role, member);
}

fn wipe() -> DownRequest {
    DownRequest {
        delete_data: true,
        ..request()
    }
}

#[test]
fn delete_data_is_refused_for_any_other_member_with_a_data_role_but_owners() {
    let gone = format!(
        "deleted:serviceAccount:{}?uid=123",
        zcd_core::reconcile::app_account::app_runtime_account(&project(), "old").email()
    );
    let shared = format!(
        "serviceAccount:zcd-run@{}.iam.gserviceaccount.com",
        project()
    );
    for (role, member, wanted) in [
        // The own account of a removed app, by its shape: its data may still be there.
        (
            "roles/datastore.user",
            gone.as_str(),
            "also used by other apps",
        ),
        (
            "roles/datastore.viewer",
            shared.as_str(),
            "may use the database",
        ),
        (
            "roles/datastore.owner",
            "group:team@example.com",
            "may use the database",
        ),
    ] {
        let world = world();
        with_firestore_and(&world, role, member);
        let store = MemoryPlanStore::new();
        let err = block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect_err("refused");
        let text = err.to_string();
        assert!(text.contains(wanted) && text.contains(member), "{text}");
        assert!(store.is_empty());
    }

    // A project owner who also holds a data role is not counted: owners can do everything.
    let world = world();
    with_firestore_and(&world, "roles/datastore.user", "user:me@example.com");
    add_role(&world, "roles/owner", "user:me@example.com");
    let store = MemoryPlanStore::new();
    block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect("planned");
}

#[test]
fn delete_data_is_refused_for_a_database_in_datastore_mode() {
    use zcd_core::ports::{FirestoreApi, FirestoreDatabase};

    let world = world();
    with_firestore(&world, false);
    block_on(
        world
            .firestore
            .set_delete_protection(&project(), "(default)", false),
    )
    .expect("unprotected");
    block_on(world.firestore.delete_database(&project(), "(default)")).expect("deleted");
    world.firestore.insert_database(FirestoreDatabase {
        project: project(),
        id: "(default)".into(),
        location: EU.into(),
        database_type: "DATASTORE_MODE".into(),
        delete_protection: true,
    });
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect_err("refused");
    assert!(err.to_string().contains("DATASTORE_MODE"), "{err}");
}

#[test]
fn a_failed_deletion_turns_the_protection_on_again_and_names_the_flag_to_repeat() {
    use zcd_testkit::FirestoreCall;

    let world = world();
    with_firestore(&world, false);
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect("plan"));
    world.firestore.fail_next(
        |call| matches!(call, FirestoreCall::DeleteDatabase { .. }),
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let err = block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30)))
        .expect_err("interrupted");
    let text = err.to_string();
    let DownError::Interrupted { done, .. } = &err else {
        panic!("expected an interruption, got {err:?}");
    };
    assert!(
        done.contains("turn off delete protection of the Firestore database"),
        "the done list shows the protection went off: {done}"
    );
    assert!(
        text.contains("zcd turned its delete protection on"),
        "{text}"
    );
    // A 5xx once the request was sent does not settle the outcome.
    assert!(
        text.contains("may have been deleted")
            && text.contains(
                "check with `gcloud firestore databases describe --database='(default)' \
                 --project zcd-home-4f2a1c`"
            )
            && !text.contains("not deleted"),
        "{text}"
    );
    assert!(
        text.contains("Run `zcd down blog --delete-data=blog` again"),
        "{text}"
    );
    let database = world
        .firestore
        .database(&project(), "(default)")
        .expect("kept");
    assert!(database.delete_protection, "protected again");
}

#[test]
fn the_roles_are_read_again_right_before_the_deletion() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use zcd_testkit::{FirestoreCall, ProjectsCall};

    let world = world();
    with_firestore(&world, false);
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect("plan"));
    // The first read of the project policy after the protection went off fails: that is the
    // read right before the deletion (the drift check and the plan read it earlier).
    let unprotected = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&unprotected);
    world.firestore.fail_next(
        move |call| {
            if matches!(
                call,
                FirestoreCall::SetDeleteProtection { enabled: false, .. }
            ) {
                seen.store(true, Ordering::SeqCst);
            }
            false
        },
        PortError::Unavailable {
            message: "never".into(),
        },
    );
    let seen = Arc::clone(&unprotected);
    world.projects.fail_next(
        move |call| matches!(call, ProjectsCall::GetIamPolicy(_)) && seen.load(Ordering::SeqCst),
        PortError::PermissionDenied {
            message: "resourcemanager.projects.getIamPolicy".into(),
        },
    );
    let err = block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30)))
        .expect_err("interrupted");
    let text = err.to_string();
    assert!(text.contains("could not be read again"), "{text}");
    assert!(text.contains("was not deleted"), "{text}");
    assert!(
        text.contains("zcd turned its delete protection on"),
        "{text}"
    );
    assert!(
        !world
            .firestore
            .calls()
            .iter()
            .any(|call| matches!(call, FirestoreCall::DeleteDatabase { .. })),
        "no deletion was sent"
    );
    assert!(
        world
            .firestore
            .database(&project(), "(default)")
            .is_some_and(|database| database.delete_protection)
    );
}

#[test]
fn conditional_data_roles_are_named_not_removed() {
    use zcd_core::ports::{IamBinding, IamCondition, ProjectsApi};
    use zcd_core::reconcile::app_account::app_runtime_account;

    let world = world();
    with_firestore(&world, false);
    let own = app_runtime_account(&project(), "blog");
    let mut policy = block_on(world.projects.get_iam_policy(&project())).expect("policy");
    policy.bindings.push(IamBinding {
        role: "roles/datastore.viewer".into(),
        members: vec![own.member()],
        condition: Some(IamCondition {
            title: "until-2027".into(),
            description: None,
            expression: "request.time < timestamp('2027-01-01T00:00:00Z')".into(),
            location: None,
        }),
    });
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("role");
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, notes, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let removed: Vec<&Vec<String>> = spec
        .changes
        .iter()
        .filter_map(|change| match change {
            DownChange::RemoveDataAccess { roles, .. } => Some(roles),
            _ => None,
        })
        .collect();
    assert_eq!(removed, [&vec!["roles/datastore.user".to_owned()]]);
    let note = notes
        .iter()
        .find(|note| note.contains("conditional roles/datastore.viewer"))
        .expect("named");
    assert!(
        note.contains("gcloud projects remove-iam-policy-binding")
            && note.contains("--condition-from-file=condition.yaml")
            && note.contains(
                "`expression: \"request.time < timestamp('2027-01-01T00:00:00Z')\"`, `title: \
                 \"until-2027\"`"
            ),
        "{note}"
    );
}

#[test]
fn a_settled_failure_says_not_deleted_and_protects_a_database_that_was_unprotected_before() {
    use zcd_core::ports::FirestoreApi;
    use zcd_testkit::FirestoreCall;

    let world = world();
    with_firestore(&world, false);
    block_on(
        world
            .firestore
            .set_delete_protection(&project(), "(default)", false),
    )
    .expect("unprotected by hand");
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect("plan"));
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| matches!(c, DownChange::UnprotectDatabase { .. })),
        "nothing to turn off"
    );
    world.firestore.fail_next(
        |call| matches!(call, FirestoreCall::DeleteDatabase { .. }),
        PortError::PermissionDenied {
            message: "datastore.databases.delete".into(),
        },
    );
    let err = block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30)))
        .expect_err("interrupted");
    let text = err.to_string();
    assert!(text.contains("was not deleted"), "{text}");
    assert!(
        text.contains("zcd turned its delete protection on"),
        "{text}"
    );
    assert!(
        world
            .firestore
            .database(&project(), "(default)")
            .is_some_and(|database| database.delete_protection),
        "a failed deletion always leaves the protection on"
    );
}

#[test]
fn a_plain_down_says_when_the_kept_database_has_no_delete_protection() {
    use zcd_core::ports::FirestoreApi;

    let world = world();
    with_firestore(&world, false);
    block_on(
        world
            .firestore
            .set_delete_protection(&project(), "(default)", false),
    )
    .expect("unprotected");
    world.clear_calls();
    let store = MemoryPlanStore::new();
    let (_, notes, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let kept = notes
        .iter()
        .find(|note| note.starts_with("The Firestore database (default)"))
        .expect("note");
    assert!(
        kept.contains("delete protection is OFF")
            && kept.contains(
                "`gcloud firestore databases update --database='(default)' --delete-protection \
                 --project zcd-home-4f2a1c`"
            ),
        "{kept}"
    );
}

#[test]
fn an_owner_service_account_with_a_data_role_still_counts() {
    let world = world();
    let robot = "serviceAccount:robot@zcd-home-4f2a1c.iam.gserviceaccount.com";
    with_firestore_and(&world, "roles/datastore.user", robot);
    add_role(&world, "roles/owner", robot);
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect_err("refused");
    assert!(err.to_string().contains(robot), "{err}");
}

#[test]
fn service_accounts_with_a_broad_role_are_named_in_the_plan() {
    let world = world();
    let compute = "serviceAccount:123-compute@developer.gserviceaccount.com";
    with_firestore_and(&world, "roles/editor", compute);
    add_role(
        &world,
        "roles/editor",
        "serviceAccount:123@cloudservices.gserviceaccount.com",
    );
    let store = MemoryPlanStore::new();
    let (_, notes, _) =
        planned(block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect("plan"));
    let note = notes
        .iter()
        .find(|note| note.contains("can also read and change the data"))
        .expect("named");
    assert!(note.starts_with(compute), "{note}");
    assert!(
        !note.contains("cloudservices"),
        "Google's own agent is left out: {note}"
    );
}

#[test]
fn a_member_granted_during_the_apply_stops_the_deletion() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use zcd_testkit::FirestoreCall;

    let world = world();
    with_firestore(&world, false);
    let store = MemoryPlanStore::new();
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &wipe(), &store, at(T0))).expect("plan"));
    // Someone grants a data role once the protection went off: after the drift check, before
    // the deletion.
    let unprotected = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&unprotected);
    world.firestore.fail_next(
        move |call| {
            if matches!(
                call,
                FirestoreCall::SetDeleteProtection { enabled: false, .. }
            ) {
                seen.store(true, Ordering::SeqCst);
            }
            false
        },
        PortError::Unavailable {
            message: "never".into(),
        },
    );
    world.projects.grant_when(
        unprotected,
        &project(),
        "roles/datastore.user",
        Principal("user:new@example.com".into()),
    );
    let err = block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30)))
        .expect_err("interrupted");
    let text = err.to_string();
    assert!(
        text.contains("was not deleted: since the plan was made")
            && text.contains("user:new@example.com"),
        "{text}"
    );
    assert!(
        !world
            .firestore
            .calls()
            .iter()
            .any(|call| matches!(call, FirestoreCall::DeleteDatabase { .. })),
        "no deletion was sent"
    );
    assert!(
        world
            .firestore
            .database(&project(), "(default)")
            .is_some_and(|database| database.delete_protection)
    );
}

/// The database VMs of `apps` after `zcd postgres init`: the shared zcd network and subnet, and
/// per app a firewall rule, an internal address, the protected VM with its data disk, the VM's
/// account with its two grants, the app's own runtime account, the password secret and the
/// image copy in zcd-system.
fn with_postgres(world: World, apps: &[&str]) -> World {
    use zcd_core::ports::{
        Address, AttachedDisk, Disk, Firewall, FirewallAllow, Instance, InstanceStatus, Network,
        NetworkInterface, Subnetwork,
    };
    use zcd_core::reconcile::app_account::app_runtime_account;
    use zcd_core::reconcile::postgres::{
        DATA_DEVICE, NETWORK, NETWORK_DESCRIPTION, POSTGRES_REGION, POSTGRES_ZONE, ROLE_AR_READER,
        ROLE_LOG_WRITER, SUBNET, SUBNET_DESCRIPTION, SUBNET_RANGE, address_description,
        address_name, data_disk_name, data_labels, firewall_description, firewall_name,
        network_tag, password_secret_id, system_repository, vm_account, vm_account_spec,
        vm_instance, vm_labels, vm_name,
    };

    let mut compute = zcd_testkit::FakeCompute::new()
        .with_network(Network {
            project: project(),
            name: NETWORK.into(),
            description: NETWORK_DESCRIPTION.into(),
            auto_subnets: false,
        })
        .with_subnetwork(Subnetwork {
            project: project(),
            region: POSTGRES_REGION.into(),
            name: SUBNET.into(),
            description: SUBNET_DESCRIPTION.into(),
            network: NETWORK.into(),
            ip_cidr_range: SUBNET_RANGE.into(),
            private_google_access: true,
        });
    let mut policy = block_on(world.projects.get_iam_policy(&project())).expect("policy");
    let system = system_repository(&project());
    let mut readers = Vec::new();
    for (index, app) in apps.iter().enumerate() {
        let ip = format!("10.80.0.{}", index + 2);
        let mut vm = Instance::bare(vm_instance(&project(), app), InstanceStatus::Running);
        vm.machine_type = "e2-micro".into();
        vm.labels = vm_labels(app);
        vm.tags = vec![network_tag(app)];
        vm.service_accounts = vec![vm_account(&project(), app).email()];
        vm.network_interfaces = vec![NetworkInterface {
            network: NETWORK.into(),
            subnetwork: SUBNET.into(),
            network_ip: Some(ip.clone()),
        }];
        vm.disks = vec![
            AttachedDisk {
                device_name: "persistent-disk-0".into(),
                disk: vm_name(app),
                size_gb: 10,
                boot: true,
                auto_delete: true,
            },
            AttachedDisk {
                device_name: DATA_DEVICE.into(),
                disk: data_disk_name(app),
                size_gb: 10,
                boot: false,
                auto_delete: false,
            },
        ];
        vm.deletion_protection = true;
        let disk = |name: String, labels: Labels| Disk {
            project: project(),
            location: POSTGRES_ZONE.into(),
            name,
            disk_type: "pd-standard".into(),
            size_gb: 10,
            users: vec![vm_name(app)],
            labels,
            attached_before: false,
        };
        compute = compute
            .with_instance_details(vm)
            .with_disk(disk(vm_name(app), Labels::new()))
            .with_disk(disk(data_disk_name(app), data_labels(app)))
            .with_firewall(Firewall {
                project: project(),
                name: firewall_name(app),
                description: firewall_description(app),
                network: NETWORK.into(),
                direction: "INGRESS".into(),
                priority: 1000,
                source_ranges: vec![SUBNET_RANGE.into()],
                source_tags: Vec::new(),
                source_service_accounts: Vec::new(),
                target_tags: vec![network_tag(app)],
                target_service_accounts: Vec::new(),
                destination_ranges: Vec::new(),
                allowed: vec![FirewallAllow {
                    protocol: "tcp".into(),
                    ports: vec!["5432".into()],
                }],
                denies: false,
                disabled: false,
            })
            .with_address(Address {
                project: project(),
                region: POSTGRES_REGION.into(),
                name: address_name(app),
                description: address_description(app),
                address: Some(ip),
                address_type: "INTERNAL".into(),
                subnetwork: SUBNET.into(),
                users: vec![vm_name(app)],
            });
        let spec = vm_account_spec(app);
        let account = vm_account(&project(), app);
        world.iam.insert_service_account(ServiceAccount {
            email: account.email(),
            name: account.clone(),
            unique_id: format!("2{index}"),
            display_name: spec.display_name,
            disabled: false,
        });
        let own = app_runtime_account(&project(), app);
        world.iam.insert_service_account(ServiceAccount {
            email: own.email(),
            name: own,
            unique_id: format!("3{index}"),
            display_name: format!("zcd runtime of {app}"),
            disabled: false,
        });
        policy.add_member(ROLE_LOG_WRITER, &account.member());
        readers.push(account.member().0);
        world.add_secret(&password_secret_id(app), Some(app), 1);
    }
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("roles");
    world.ar.push_image(
        &system,
        DockerImage {
            package: "postgres".into(),
            digest: format!("sha256:{}", "1a".repeat(32)),
            tags: vec!["17-alpine-1a1a1a1a1a1a".into()],
            size_bytes: 110_000_000,
            uploaded_at: UNIX_EPOCH,
        },
    );
    let readers: Vec<&str> = readers.iter().map(String::as_str).collect();
    block_on(
        world
            .ar
            .set_repository_policy(&system, &policy_of(ROLE_AR_READER, &readers)),
    )
    .expect("reader");
    world.clear_calls();
    World {
        compute,
        service_usage: zcd_testkit::FakeServiceUsage::new()
            .with_enabled(&project(), &[zcd_core::reconcile::postgres::COMPUTE_API]),
        ..world
    }
}

fn policy_of(role: &str, members: &[&str]) -> IamPolicy {
    policy(vec![binding(role, members)])
}

#[test]
fn down_deletes_the_database_vm_and_keeps_its_data_disk() {
    use zcd_core::reconcile::postgres::{
        NETWORK, POSTGRES_REGION, POSTGRES_ZONE, ROLE_LOG_WRITER, SUBNET, address_name,
        data_disk_name, firewall_name, system_repository, vm_account, vm_instance,
    };

    let world = with_postgres(world(), &["blog"]);
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    let index = |wanted: &str| {
        steps
            .iter()
            .position(|step| step == wanted)
            .unwrap_or_else(|| panic!("no step {wanted}: {steps:?}"))
    };
    let last_service = steps
        .iter()
        .rposition(|step| step.starts_with("service "))
        .expect("services");
    let vm = index("vm zcd-pg-blog-vm");
    let address = index("address zcd-pg-blog-ip");
    let firewall = index("firewall zcd-pg-blog-5432");
    let subnet = index("subnet zcd-net-us-central1");
    let network = index("network zcd-net");
    assert!(
        last_service < vm && vm < address && address < subnet && firewall < network,
        "{steps:?}"
    );
    assert!(subnet < network, "{steps:?}");
    assert!(index("vm-grant zcd-system roles/artifactregistry.reader") > vm);
    assert!(index("vm-grant project roles/logging.logWriter") > vm);
    let vm_account_step = index(&format!(
        "account {}",
        zcd_core::reconcile::postgres::vm_account_id("blog")
    ));
    assert!(vm_account_step > vm, "{steps:?}");
    assert!(
        steps.contains(&"package postgres 1".to_owned()),
        "{steps:?}"
    );
    assert!(
        steps.contains(&"secret zcd-blog-db-password 1".to_owned()),
        "{steps:?}"
    );
    assert!(
        !steps.iter().any(|step| step.starts_with("disk ")),
        "the data disk stays: {steps:?}"
    );
    let own = spec
        .changes
        .iter()
        .find(|change| {
            matches!(change, DownChange::DeleteServiceAccount { account_id }
                if account_id.starts_with("zcd-run-"))
        })
        .expect("the app's own account");
    assert!(
        spec.describe(own)
            .contains("(`zcd postgres init` creates it again)"),
        "{}",
        spec.describe(own)
    );
    let kept: Vec<&String> = notes
        .iter()
        .filter(|note| note.starts_with("The data disk zcd-pg-blog-data"))
        .collect();
    assert_eq!(kept.len(), 1, "{notes:?}");
    assert!(kept[0].contains("--delete-data=blog"), "{}", kept[0]);
    assert!(
        !notes.iter().any(|note| note.contains("Firestore")),
        "{notes:?}"
    );
    world.assert_read_only();
    assert!(world.compute.mutations().is_empty());

    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    let project = project();
    assert_eq!(world.compute.instance(&vm_instance(&project, "blog")), None);
    let disk = world
        .compute
        .disk(&project, POSTGRES_ZONE, &data_disk_name("blog"))
        .expect("the data disk stays");
    assert!(disk.users.is_empty());
    assert_eq!(
        world
            .compute
            .disk(&project, POSTGRES_ZONE, "zcd-pg-blog-vm"),
        None,
        "the boot disk goes with the VM"
    );
    assert_eq!(
        world
            .compute
            .address(&project, POSTGRES_REGION, &address_name("blog")),
        None
    );
    assert_eq!(
        world.compute.firewall(&project, &firewall_name("blog")),
        None
    );
    assert_eq!(
        world.compute.subnetwork(&project, POSTGRES_REGION, SUBNET),
        None
    );
    assert_eq!(world.compute.network(&project, NETWORK), None);
    let account = vm_account(&project, "blog");
    assert_eq!(
        block_on(world.iam.get_service_account(&account)).expect("read"),
        None
    );
    assert!(
        !world
            .projects
            .iam_policy(&project)
            .expect("policy")
            .has_member(ROLE_LOG_WRITER, &account.member())
    );
    assert!(
        world
            .ar
            .images(&system_repository(&project))
            .iter()
            .all(|image| image.package != "postgres")
    );
}

#[test]
fn down_with_delete_data_deletes_the_data_disk_right_after_the_vm() {
    use zcd_core::reconcile::postgres::{POSTGRES_ZONE, data_disk_name};

    let world = with_postgres(world(), &["blog"]);
    let store = MemoryPlanStore::new();
    let wipe = DownRequest {
        delete_data: true,
        ..request()
    };
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &wipe, &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    let vm = steps
        .iter()
        .position(|step| step == "vm zcd-pg-blog-vm")
        .expect("vm");
    assert_eq!(
        steps.get(vm + 1).map(String::as_str),
        Some("disk zcd-pg-blog-data 10"),
        "{steps:?}"
    );
    let text = spec.describe(&spec.changes[vm + 1]);
    assert!(
        text.contains("with ALL the Postgres data of blog: this cannot be undone"),
        "{text}"
    );
    assert!(
        spec.describe(&spec.changes[vm])
            .contains("stays until the next step"),
        "{}",
        spec.describe(&spec.changes[vm])
    );
    assert!(
        !notes.iter().any(|note| note.starts_with("The data disk")),
        "{notes:?}"
    );
    assert!(
        !steps.iter().any(|step| step.starts_with("database ")),
        "the Firestore database is not this app's data: {steps:?}"
    );

    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert_eq!(
        world
            .compute
            .disk(&project(), POSTGRES_ZONE, &data_disk_name("blog")),
        None
    );
}

#[test]
fn a_data_disk_set_to_go_with_the_vm_is_kept_first() {
    use zcd_core::reconcile::postgres::{DATA_DEVICE, POSTGRES_ZONE, data_disk_name, vm_instance};

    let world = with_postgres(world(), &["blog"]);
    world
        .compute
        .edit_instance(&vm_instance(&project(), "blog"), |vm| {
            for disk in &mut vm.disks {
                disk.auto_delete = true;
            }
        });
    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    let vm = steps
        .iter()
        .position(|step| step == "vm zcd-pg-blog-vm")
        .expect("vm");
    assert_eq!(
        steps.get(vm.wrapping_sub(1)).map(String::as_str),
        Some(format!("keep-disk {DATA_DEVICE}").as_str()),
        "{steps:?}"
    );
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert!(
        world
            .compute
            .disk(&project(), POSTGRES_ZONE, &data_disk_name("blog"))
            .is_some(),
        "the data disk stays"
    );

    // With --delete-data the disk goes anyway: no keep step.
    let world = with_postgres(self::world(), &["blog"]);
    world
        .compute
        .edit_instance(&vm_instance(&project(), "blog"), |vm| {
            for disk in &mut vm.disks {
                disk.auto_delete = true;
            }
        });
    let wipe = DownRequest {
        delete_data: true,
        ..request()
    };
    let (spec, _, _) =
        planned(block_on(plan_down(world.ports(), &wipe, &store, at(T0))).expect("plan"));
    assert!(
        !spec
            .changes
            .iter()
            .any(|change| matches!(change, DownChange::KeepDataDisk { .. })),
        "{:?}",
        spec.changes
    );
}

#[test]
fn a_subnet_cloud_run_still_holds_waits_for_a_later_down() {
    use zcd_core::reconcile::postgres::{NETWORK, POSTGRES_REGION, SUBNET};
    use zcd_testkit::SubnetHolds;

    // The app's service sends egress into the zcd subnet: Google keeps its addresses there for
    // a while after the service is deleted.
    let holds = SubnetHolds::new();
    let base = with_postgres(world(), &["blog"]);
    let world = World {
        run: base.run.with_subnet_holds(holds.clone()),
        compute: base.compute.with_subnet_holds(holds.clone()),
        repo: MemoryRepo::new("/work/blog")
            .with_file(
                "zcd.toml",
                "schema = 1\nname = \"blog\"\nrecipe = \"api-postgres-micro\"\n",
            )
            .with_file(WORKFLOW_PATH, WORKFLOW),
        ..base
    };
    world.add_service(
        "blog",
        US,
        Some("blog"),
        &image_ref("blog", "@sha256:b2"),
        &[],
    );
    holds.hold(&service_name("blog", US), SUBNET);

    let store = MemoryPlanStore::new();
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert_eq!(
        steps[steps.len() - 2..],
        [
            "subnet zcd-net-us-central1".to_owned(),
            "network zcd-net".to_owned()
        ],
        "the network goes last: {steps:?}"
    );
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert_eq!(applied.later.len(), 2, "{applied:?}");
    assert!(
        applied.later[0].contains("delete the subnet"),
        "{applied:?}"
    );
    assert!(
        applied.later[0].contains(
            "(in use: used by \
             'projects/zcd-home-4f2a1c/regions/us-central1/addresses/serverless-ipv4-blog')"
        ),
        "the blocker is quoted: {applied:?}"
    );
    assert!(
        applied.later[1].ends_with("(after the subnet)"),
        "{applied:?}"
    );
    assert!(applied.subnet_held, "Cloud Run holds it");
    let project = project();
    assert!(
        world
            .compute
            .subnetwork(&project, POSTGRES_REGION, SUBNET)
            .is_some()
    );
    assert!(world.compute.network(&project, NETWORK).is_some());
    assert!(
        zcd_core::reconcile::down::subnet_later_text("blog").contains("run `zcd down blog` again")
    );

    // Still held: a second down plans only the network and defers it again.
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0 + 60))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert_eq!(
        steps,
        ["subnet zcd-net-us-central1", "network zcd-net"],
        "{steps:?}"
    );
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 90))).expect("verified");
    assert_eq!(applied.later.len(), 2);

    // Once Cloud Run released it, the next down removes both.
    holds.time_passes();
    let (_, _, id) = planned(
        block_on(plan_down(world.ports(), &request(), &store, at(T0 + 120))).expect("plan"),
    );
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 150))).expect("verified");
    assert!(applied.later.is_empty(), "{applied:?}");
    assert_eq!(
        world.compute.subnetwork(&project, POSTGRES_REGION, SUBNET),
        None
    );
    assert_eq!(world.compute.network(&project, NETWORK), None);
}

#[test]
fn a_router_keeps_the_network_and_another_blocker_is_named() {
    use zcd_core::ports::Router;
    use zcd_core::reconcile::postgres::{NETWORK, POSTGRES_REGION};
    use zcd_testkit::ComputeCall;

    // A Cloud Router in the zcd network: the network and its subnet stay, and the plan says why.
    let base = with_postgres(world(), &["blog"]);
    let world = World {
        compute: base.compute.with_router(Router {
            project: project(),
            region: POSTGRES_REGION.into(),
            name: "nat-router".into(),
            network: NETWORK.into(),
            nats: Vec::new(),
        }),
        ..base
    };
    let store = MemoryPlanStore::new();
    let (spec, notes, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        !spec
            .changes
            .iter()
            .any(|change| matches!(change, DownChange::DeleteNetwork { .. })),
        "{:?}",
        spec.changes
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("Cloud Router nat-router (us-central1)")),
        "{notes:?}"
    );

    // Something the plan did not see: the step waits, names it, and gets no Cloud Run text.
    let world = with_postgres(self::world(), &["blog"]);
    let (_, _, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    world.compute.fail_next(
        |call| matches!(call, ComputeCall::DeleteNetwork(_)),
        PortError::FailedPrecondition {
            message: "The network resource 'projects/zcd-home-4f2a1c/global/networks/zcd-net' is \
                      already being used by 'projects/zcd-home-4f2a1c/global/routes/to-office'"
                .into(),
        },
    );
    let applied =
        block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    assert_eq!(applied.later.len(), 1, "{applied:?}");
    assert!(
        applied.later[0]
            .ends_with("(in use: used by 'projects/zcd-home-4f2a1c/global/routes/to-office')"),
        "{applied:?}"
    );
    assert!(!applied.subnet_held);
    assert!(
        zcd_core::reconcile::down::network_in_use_text("blog")
            .contains("run `zcd down blog` again")
    );
}

#[test]
fn an_app_without_postgres_reads_little_of_compute_engine() {
    // The Compute API is off: no VM, disk or network to read.
    let world = world();
    let store = MemoryPlanStore::new();
    planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(
        world.compute.calls().is_empty(),
        "{:?}",
        world.compute.calls()
    );

    // On, but no sign of a database VM: the VM list and the data disk, nothing more.
    let world = World {
        service_usage: zcd_testkit::FakeServiceUsage::new()
            .with_enabled(&project(), &[zcd_core::reconcile::postgres::COMPUTE_API]),
        cloudsql: zcd_testkit::FakeCloudSql::new(),
        objects: zcd_testkit::FakeStateStore::new(),
        ..self::world()
    };
    let (spec, _, _) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let reads: Vec<String> = world
        .compute
        .calls()
        .iter()
        .map(|call| format!("{call:?}"))
        .collect();
    assert_eq!(reads.len(), 2, "{reads:?}");
    assert!(reads[0].starts_with("ListInstances"), "{reads:?}");
    assert!(reads[1].starts_with("GetDisk"), "{reads:?}");
    assert!(
        !spec
            .changes
            .iter()
            .any(|change| matches!(change, DownChange::DeleteNetwork { .. })),
        "{:?}",
        spec.changes
    );
}

#[test]
fn the_shared_network_and_image_stay_while_another_apps_vm_uses_them() {
    use zcd_core::reconcile::postgres::{
        NETWORK, POSTGRES_REGION, SUBNET, firewall_name, system_repository, vm_instance,
    };

    let world = with_postgres(world(), &["blog", "notes"]);
    let store = MemoryPlanStore::new();
    let (spec, notes, id) =
        planned(block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect("plan"));
    let steps: Vec<String> = spec.changes.iter().map(summary).collect();
    assert!(steps.contains(&"vm zcd-pg-blog-vm".to_owned()), "{steps:?}");
    assert!(
        !steps.iter().any(|step| step.starts_with("subnet ")
            || step.starts_with("network ")
            || step == "package postgres 1"
            || step.contains("notes")),
        "{steps:?}"
    );
    assert!(
        notes.iter().any(|note| note
            == "The zcd network zcd-net and its subnet stay: VM zcd-pg-notes-vm (us-central1-a), \
                firewall rule zcd-pg-notes-5432 still use(s) it"),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("the database VM(s) of notes use it")),
        "{notes:?}"
    );

    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("verified");
    let project = project();
    assert!(
        world
            .compute
            .instance(&vm_instance(&project, "notes"))
            .is_some()
    );
    assert!(
        world
            .compute
            .firewall(&project, &firewall_name("notes"))
            .is_some()
    );
    assert!(world.compute.network(&project, NETWORK).is_some());
    assert!(
        world
            .compute
            .subnetwork(&project, POSTGRES_REGION, SUBNET)
            .is_some()
    );
    assert!(
        world
            .ar
            .images(&system_repository(&project))
            .iter()
            .any(|image| image.package == "postgres")
    );
}

#[test]
fn delete_data_is_refused_for_a_disk_without_zcds_labels_or_attached_elsewhere() {
    use zcd_core::reconcile::postgres::{POSTGRES_ZONE, data_disk_name};

    let wipe = DownRequest {
        delete_data: true,
        ..request()
    };
    let unlabelled = with_postgres(world(), &["blog"]);
    let mut disk = unlabelled
        .compute
        .disk(&project(), POSTGRES_ZONE, &data_disk_name("blog"))
        .expect("disk");
    disk.labels = Labels::new();
    let unlabelled = World {
        compute: zcd_testkit::FakeCompute::new().with_disk(disk.clone()),
        ..unlabelled
    };
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(unlabelled.ports(), &wipe, &store, at(T0))).expect_err("refused");
    assert!(err.to_string().contains("lacks zcd's labels"), "{err}");
    assert!(store.is_empty());

    disk.labels = zcd_core::reconcile::postgres::data_labels("blog");
    disk.users = vec!["zcd-pg-blog-vm".into(), "debug".into()];
    let shared = World {
        compute: zcd_testkit::FakeCompute::new().with_disk(disk),
        service_usage: zcd_testkit::FakeServiceUsage::new()
            .with_enabled(&project(), &[zcd_core::reconcile::postgres::COMPUTE_API]),
        ..world()
    };
    let err = block_on(plan_down(shared.ports(), &wipe, &store, at(T0))).expect_err("refused");
    assert!(
        err.to_string().contains("is attached to the VM debug"),
        "{err}"
    );
    assert!(shared.compute.mutations().is_empty());
}

/// A Cloud SQL instance of the app in its paid project (as `zcd graduate` creates it).
fn sql_instance() -> zcd_core::ports::SqlInstance {
    use zcd_core::ports::{SqlDiskKind, SqlInstance, SqlInstanceState};
    let name = zcd_core::reconcile::graduate::create::sql_instance_name(&project(), "blog");
    SqlInstance {
        connection_name: format!("{}:{EU}:{}", project(), name.instance),
        name,
        state: SqlInstanceState::Runnable,
        database_version: "POSTGRES_17".into(),
        tier: "db-f1-micro".into(),
        disk_kind: SqlDiskKind::Hdd,
        disk_gb: 10,
        disk_used_bytes: None,
        service_account_email: "p1-abc@gcp-sa-cloud-sql.iam.gserviceaccount.com".into(),
        deletion_protection: true,
        backups: true,
        storage_auto_resize: false,
    }
}

/// `world()` as the app's paid project (label `zcd-graduate`).
fn paid_world(cloudsql: zcd_testkit::FakeCloudSql) -> World {
    use zcd_core::ports::ProjectsApi;
    let world = World {
        cloudsql,
        ..world()
    };
    let mut labels = world.projects.project(&project()).expect("project").labels;
    labels.insert("zcd-graduate".into(), "blog".into());
    block_on(world.projects.set_labels(&project(), &labels, None)).expect("labels");
    world.projects.clear_calls();
    world
}

/// `zcd down` in an app's paid project while its Cloud SQL instance lives: refused before
/// anything is planned, with the command that deletes it; nothing is written. With
/// `--delete-data` the plan ends with the export, the protection off and the deletion.
#[test]
fn down_in_a_paid_project_refuses_a_live_cloud_sql_instance() {
    let world =
        paid_world(zcd_testkit::FakeCloudSql::new().with_instance(sql_instance(), &["app"]));
    let store = MemoryPlanStore::new();
    let err = block_on(plan_down(world.ports(), &request(), &store, at(T0))).expect_err("live");
    let text = err.to_string();
    assert!(matches!(err, DownError::CloudSqlLive { .. }), "{err:?}");
    assert!(text.contains("zcd-blog is live"), "{text}");
    assert!(
        text.contains(&format!(
            "zcd down blog --project {} --delete-data=blog",
            project()
        )),
        "{text}"
    );
    world.assert_read_only();
    assert!(world.cloudsql.instance(&sql_instance().name).is_some());
}

/// With `--delete-data` the instance is exported into a bucket of the paid project first, then
/// its deletion protection goes off and it is deleted: the export comes before anything that
/// destroys data.
#[test]
fn down_with_delete_data_exports_the_cloud_sql_database_before_deleting_it() {
    use zcd_testkit::CloudSqlCall;
    let world =
        paid_world(zcd_testkit::FakeCloudSql::new().with_instance(sql_instance(), &["app"]));
    let store = MemoryPlanStore::new();
    let deleting = DownRequest {
        delete_data: true,
        ..request()
    };
    let (spec, _, id) =
        planned(block_on(plan_down(world.ports(), &deleting, &store, at(T0))).expect("plan"));
    let tail: Vec<&DownChange> = spec.changes.iter().rev().take(3).rev().collect();
    let instance = sql_instance().name.instance;
    assert_eq!(
        tail,
        [
            &DownChange::ExportCloudSql {
                instance: instance.clone()
            },
            &DownChange::UnprotectCloudSql {
                instance: instance.clone()
            },
            &DownChange::DeleteCloudSql {
                instance: instance.clone()
            },
        ]
    );
    world.assert_read_only();
    world.asset.settle(Vec::new());
    block_on(apply_down(world.ports(), &store, &id, None, at(T0 + 30))).expect("applied");
    assert!(world.cloudsql.instance(&sql_instance().name).is_none());
    let calls = world.cloudsql.calls();
    let export = calls
        .iter()
        .position(|call| {
            matches!(call, CloudSqlCall::ExportDatabase { gs_uri, database, .. }
            if database == "app" && gs_uri.starts_with("gs://zcd-sql-export-"))
        })
        .expect("exported");
    let unprotect = calls
        .iter()
        .position(|call| matches!(call, CloudSqlCall::SetDeletionProtection { on: false, .. }))
        .expect("unprotected");
    let delete = calls
        .iter()
        .position(|call| matches!(call, CloudSqlCall::DeleteInstance(_)))
        .expect("deleted");
    assert!(export < unprotect && unprotect < delete, "{calls:?}");
}

/// Without the instance, or in a zero-cost project, `zcd down` plans as before; a zero-cost
/// project never reads Cloud SQL.
#[test]
fn down_reads_cloud_sql_only_in_a_paid_project() {
    let store = MemoryPlanStore::new();
    let paid = paid_world(zcd_testkit::FakeCloudSql::new());
    let (spec, _, _) =
        planned(block_on(plan_down(paid.ports(), &request(), &store, at(T0))).expect("plan"));
    assert_eq!(
        spec.changes.iter().map(summary).collect::<Vec<_>>(),
        expected_blog_plan()
    );
    assert_eq!(paid.cloudsql.calls().len(), 1);

    let free = world();
    planned(block_on(plan_down(free.ports(), &request(), &store, at(T0))).expect("plan"));
    assert!(free.cloudsql.calls().is_empty());
}
