//! `zcd ci` on in-memory fakes: plan writes nothing, apply
//! creates the WIF identity, the CI roles and the workflow, a second run has 0 changes, and
//! drift, edited plans and foreign workflow files are refused.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::changes::RepoFiles;
use zcd_core::git_remote;
use zcd_core::killswitch_image::{self, KILLSWITCH_PACKAGE, KillswitchSources, system_repository};
use zcd_core::ks_guard::killswitch_service;
use zcd_core::manifest::Manifest;
use zcd_core::plan::{ApplyError, Plan, PlanBody, PlanId, PlanStore, canonical_json};
use zcd_core::ports::{
    ArApi, Bucket, BucketsApi, CleanupPolicy, CustomRoleSpec, DockerImage, GITHUB_OIDC_ISSUER,
    IamApi, IamBinding, IamCondition, Ingress, JobName, JobState, Labels, ObjectName,
    OidcProviderSpec, PortError, Principal, Project, ProjectId, ProjectNumber, ProjectState,
    ProjectsApi, RepositoryName, RunApi, SchedulerJob, SecretValue, SecretsApi, Service,
    ServiceAccount, ServiceAccountName, ServiceName, ServiceUsageApi, WifState,
    WorkloadIdentityApi, WorkloadIdentityProvider,
};
use zcd_core::reconcile::ci::{
    CiChange, CiError, CiPlan, CiPorts, CiRequest, CiSpec, GitHubIds, Grant, GrantResource,
    POOL_ID, apply_ci, plan_ci, provider_spec,
};
use zcd_core::reconcile::init::{CI_ROLE_PERMISSIONS, ci_role_name};
use zcd_core::reconcile::schedule;
use zcd_core::workflow::{self, WORKFLOW_PATH, WorkflowError};
use zcd_testkit::{
    ArCall, BucketsCall, FakeAr, FakeBuckets, FakeIam, FakeProjects, FakeRun, FakeScheduler,
    FakeSecrets, FakeServiceUsage, FakeStateStore, FakeWorkloadIdentity, IamCall, MemoryPlanStore,
    MemoryRepo, ProjectsCall, RecordingPause, RunCall, SchedulerCall, SecretsCall, WifCall,
    block_on,
};

const PROJECT: &str = "zcd-home-4f2a1c";
const NUMBER: u64 = 100000000042;
const VERSION: &str = "0.1.0-alpha.1";
const T0: u64 = 1_794_045_600; // 2026-11-07T10:00:00Z

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project() -> ProjectId {
    ProjectId::parse(PROJECT).expect("project id")
}

fn sha(byte: &str) -> String {
    byte.repeat(32)
}

fn service(name: &str) -> ServiceName {
    ServiceName {
        project: project(),
        region: "europe-west1".into(),
        service: name.into(),
    }
}

fn run_service(name: &str) -> Service {
    Service {
        name: service(name),
        ingress: Ingress::All,
        labels: Labels::from([("zcd-project".to_owned(), "blog".to_owned())]),
        uri: Some(format!("https://{name}-abc.a.run.app")),
        latest_ready_revision: Some(format!("{name}-00001-abc")),
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

fn app_repository() -> RepositoryName {
    RepositoryName {
        project: project(),
        location: "europe-west1".into(),
        repository: "zcd-apps".into(),
    }
}

fn preview_repository() -> RepositoryName {
    RepositoryName {
        repository: "zcd-apps-preview".into(),
        ..app_repository()
    }
}

fn dist_object(version: &str, suffix: &str) -> ObjectName {
    ObjectName {
        bucket: format!("zcd-dist-{NUMBER}"),
        object: format!("zcd/{version}/zcd-x86_64-unknown-linux-musl{suffix}"),
    }
}

const MANIFEST: &str = r#"
schema = 1
name = "blog"
recipe = "static"
[run]
port = 80
[deploy]
branch = "production"
schedule = ["17 2 * * 3"]
scheduler = "github"
[preview]
branch = "main"
"#;

/// Everything `zcd ci` talks to, seeded like a project after `zcd init` and a first deploy.
struct World {
    projects: FakeProjects,
    wif: FakeWorkloadIdentity,
    run: FakeRun,
    iam: FakeIam,
    ar: FakeAr,
    buckets: FakeBuckets,
    objects: FakeStateStore,
    service_usage: FakeServiceUsage,
    scheduler: FakeScheduler,
    secrets: FakeSecrets,
    pause: RecordingPause,
    plans: MemoryPlanStore,
    repo: MemoryRepo,
}

impl World {
    fn new() -> Self {
        let projects = FakeProjects::new().with_project(Project {
            id: project(),
            number: ProjectNumber(NUMBER),
            display_name: "zcd home".into(),
            labels: Labels::from([
                ("zcd-host".to_owned(), "shared".to_owned()),
                ("zcd-region".to_owned(), "europe-west1".to_owned()),
            ]),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        });
        let iam = FakeIam::new();
        for (id, account_id) in [("1", "zcd-run"), ("2", "zcd-run-preview")] {
            let runtime = ServiceAccountName {
                project: project(),
                account_id: account_id.into(),
            };
            iam.insert_service_account(ServiceAccount {
                email: runtime.email(),
                name: runtime,
                unique_id: id.into(),
                display_name: format!("zcd {account_id}"),
                disabled: false,
            });
        }
        block_on(iam.create_custom_role(&ci_role_name(&project()), &ci_role_spec()))
            .expect("CI role");
        let ar = FakeAr::new();
        for repository in [app_repository(), preview_repository()] {
            block_on(ar.create_repository(
                &repository,
                &CleanupPolicy {
                    keep_count: 2,
                    dry_run: false,
                },
            ))
            .expect("image repository");
        }
        let buckets = FakeBuckets::new().with_bucket(
            &project(),
            Bucket {
                name: format!("zcd-dist-{NUMBER}"),
                location: "us-central1".into(),
                storage_class: "STANDARD".into(),
                uniform_access: true,
                public_access_prevented: true,
                labels: Labels::new(),
                retention: None,
                default_event_based_hold: false,
                project_number: None,
            },
        );
        let world = Self {
            projects,
            wif: FakeWorkloadIdentity::new(),
            run: FakeRun::new().with_service(run_service("blog")),
            iam,
            ar,
            buckets,
            objects: FakeStateStore::new(),
            service_usage: FakeServiceUsage::new(),
            scheduler: FakeScheduler::new(),
            secrets: FakeSecrets::new(),
            pause: RecordingPause::new(),
            plans: MemoryPlanStore::new(),
            repo: MemoryRepo::new("memory://blog").with_file("zcd.toml", MANIFEST),
        };
        world.upload_dist(VERSION, &sha("ab"));
        world.clear_calls();
        world
    }

    fn upload_dist(&self, version: &str, sha256: &str) {
        block_on(self.buckets.upload_object(
            &dist_object(version, ""),
            b"\x7fELF",
            "application/octet-stream",
            None,
        ))
        .expect("binary");
        self.objects.put(
            &dist_object(version, ".sha256"),
            format!("{sha256}  zcd-x86_64-unknown-linux-musl\n").as_bytes(),
        );
    }

    fn clear_calls(&self) {
        self.projects.clear_calls();
        self.wif.clear_calls();
        self.run.clear_calls();
        self.iam.clear_calls();
        self.ar.clear_calls();
        self.buckets.clear_calls();
    }

    fn ports(&self) -> CiPorts<'_> {
        CiPorts {
            projects: &self.projects,
            wif: &self.wif,
            run: &self.run,
            iam: &self.iam,
            ar: &self.ar,
            buckets: &self.buckets,
            objects: &self.objects,
            service_usage: &self.service_usage,
            scheduler: &self.scheduler,
            secrets: &self.secrets,
            pause: &self.pause,
        }
    }

    fn request(&self) -> CiRequest {
        self.request_for(MANIFEST, VERSION)
    }

    fn request_for(&self, manifest: &str, version: &str) -> CiRequest {
        CiRequest {
            project: project(),
            manifest: Manifest::from_toml_str(manifest).expect("manifest"),
            github: git_remote::parse("git@github.com:Firsak/blog.git").expect("remote"),
            github_ids: GitHubIds {
                owner_id: 1001,
                repository_id: 2002,
            },
            default_branch: Some("main".into()),
            zcd_version: version.into(),
        }
    }

    fn plan(&self, request: &CiRequest, now: SystemTime) -> Result<CiPlan, CiError> {
        block_on(plan_ci(self.ports(), request, &self.repo, &self.plans, now))
    }

    fn apply(
        &self,
        id: &PlanId,
        now: SystemTime,
    ) -> Result<zcd_core::reconcile::ci::CiApplied, CiError> {
        block_on(apply_ci(
            self.ports(),
            &self.repo,
            &self.plans,
            id,
            None,
            now,
        ))
    }

    /// Calls that change Google Cloud.
    fn writes(&self) -> usize {
        let wif = self
            .wif
            .calls()
            .iter()
            .filter(|c| !matches!(c, WifCall::GetPool(_) | WifCall::GetProvider(_)))
            .count();
        let run = self
            .run
            .calls()
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    RunCall::AddIamBinding { .. } | RunCall::RemoveIamBinding { .. }
                )
            })
            .count();
        let iam = self
            .iam
            .calls()
            .iter()
            .filter(|c| matches!(c, IamCall::SetServiceAccountPolicy { .. }))
            .count();
        let ar = self
            .ar
            .calls()
            .iter()
            .filter(|c| matches!(c, ArCall::SetRepositoryPolicy { .. }))
            .count();
        let projects = self
            .projects
            .calls()
            .iter()
            .filter(|c| matches!(c, ProjectsCall::SetIamPolicy { .. }))
            .count();
        let buckets = self
            .buckets
            .calls()
            .iter()
            .filter(|c| matches!(c, BucketsCall::SetBucketPolicy { .. }))
            .count();
        wif + run + iam + ar + projects + buckets
    }
}

/// The CI role as `zcd init` creates it.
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

fn planned(plan: CiPlan) -> (Box<CiSpec>, Vec<String>, PlanId) {
    match plan {
        CiPlan::Planned {
            spec,
            notes,
            stored,
        } => (spec, notes, stored.id),
        CiPlan::UpToDate { .. } => panic!("expected a plan"),
    }
}

fn principal(attribute: &str, value: &str) -> Principal {
    Principal(format!(
        "principalSet://iam.googleapis.com/projects/{NUMBER}/locations/global/\
         workloadIdentityPools/{POOL_ID}/attribute.{attribute}/{value}"
    ))
}

#[test]
fn first_plan_writes_nothing_and_apply_converges() {
    let world = World::new();
    let (spec, notes, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));

    // Planning only reads: no Google Cloud write, no repository write.
    assert_eq!(world.writes(), 0);
    assert_eq!(world.repo.mutations(), 0);
    assert_eq!(world.plans.len(), 1);

    let ops: Vec<&CiChange> = spec.changes.iter().collect();
    assert!(matches!(ops[0], CiChange::CreatePool));
    assert!(matches!(ops[1], CiChange::CreateProvider));
    assert!(matches!(ops.last(), Some(CiChange::WriteWorkflow)));
    // The preview service does not exist yet: no grant on it, a note instead.
    let grants: Vec<&Grant> = spec
        .changes
        .iter()
        .filter_map(|c| match c {
            CiChange::Grant(g) => Some(g),
            _ => None,
        })
        .collect();
    // Only the production principal's six roles.
    assert_eq!(grants.len(), 6);
    let prod = principal("repo_target", "Firsak/blog:prod");
    assert!(grants.iter().all(|g| g.member == prod.0));
    assert!(grants.iter().all(|g| !matches!(
        &g.resource,
        GrantResource::Service { service, .. } if service == "blog-preview"
    )));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("blog-preview does not exist"))
    );
    assert!(notes.iter().any(|n| n.contains("main, production")));
    // One plain line on branch protection; zcd asks GitHub nothing about it.
    assert!(
        notes.contains(
            &"Pushes and manual runs on production and scheduled runs with the workflow file of \
              main deploy production: protect both branches in the GitHub repository settings \
              (branch protection)."
                .to_owned()
        ),
        "{notes:?}"
    );
    assert_eq!(spec.workflow.changes.len(), 1);
    assert!(spec.workflow.changes[0].diff.contains("+# zcd:managed v1"));

    let applied = world.apply(&id, at(T0 + 60)).expect("apply");
    assert_eq!(applied.done.len(), spec.changes.len());
    assert!(world.plans.is_empty(), "an applied plan is deleted");

    // WIF: pool and provider with the repository condition.
    let target = &spec.target;
    let provider = world
        .wif
        .provider(&target.provider())
        .expect("provider created");
    assert_eq!(provider.spec, provider_spec(target));
    assert_eq!(
        provider.spec.attribute_condition.as_deref(),
        Some("assertion.repository_owner_id == '1001' && assertion.repository_id == '2002'")
    );
    assert_eq!(provider.spec.issuer_uri, GITHUB_OIDC_ISSUER);

    // Roles, all to the production principal; no preview service, so no preview roles.
    let prod = principal("repo_target", "Firsak/blog:prod");
    assert_shared_roles(&world, &prod);
    assert_eq!(
        world
            .run
            .iam_members(&service("blog"), "roles/run.developer"),
        vec![prod.clone()]
    );
    let other = principal("repo_target", "Firsak/blog:other");
    assert!(
        !world
            .projects
            .iam_policy(&project())
            .expect("policy")
            .bindings
            .iter()
            .any(|b| b.members.contains(&other)),
        "non-production runs get nothing while there is no preview service"
    );

    // The workflow is exactly the rendered one, with the bucket's sha256 pinned.
    let written =
        String::from_utf8(world.repo.file(WORKFLOW_PATH).expect("workflow")).expect("utf-8");
    assert_eq!(
        Some(written.as_str()),
        spec.workflow.changes[0].after.as_deref()
    );
    assert_eq!(
        workflow::read_pin(&written).expect("pin"),
        Some(workflow::DistPin {
            version: VERSION.into(),
            sha256: sha("ab"),
        })
    );
    assert!(written.contains(&format!(
        "workload_identity_provider: projects/{NUMBER}/locations/global/workloadIdentityPools/\
         zcd-github/providers/gh-blog\n"
    )));

    // A second run changes nothing (idempotent) and stores no plan.
    world.clear_calls();
    match world.plan(&world.request(), at(T0 + 120)).expect("plan") {
        CiPlan::UpToDate { spec, .. } => assert!(spec.changes.is_empty()),
        CiPlan::Planned { spec, .. } => panic!("expected 0 changes, got {:?}", spec.changes),
    }
    assert_eq!(world.writes(), 0);
    assert!(world.plans.is_empty());
}

/// `member` holds actAs on `zcd-run` and repoAdmin on `zcd-apps` (the production principal) or
/// on `zcd-run-preview` and `zcd-apps-preview` (the preview principal) and nothing on the
/// other pair, objectViewer on the dist bucket and exactly `run.viewer` and the CI role on the
/// project.
fn assert_shared_roles(world: &World, member: &Principal) {
    let preview = member.0.ends_with(":other");
    let account = |account_id: &str| ServiceAccountName {
        project: project(),
        account_id: account_id.into(),
    };
    let (own, foreign) = if preview {
        (
            (account("zcd-run-preview"), preview_repository()),
            (account("zcd-run"), app_repository()),
        )
    } else {
        (
            (account("zcd-run"), app_repository()),
            (account("zcd-run-preview"), preview_repository()),
        )
    };
    let act_as = |sa: &ServiceAccountName| {
        world
            .iam
            .account_policy(sa)
            .is_some_and(|policy| policy.has_member("roles/iam.serviceAccountUser", member))
    };
    let admin = |repository: &RepositoryName| {
        world
            .ar
            .repository_policy(repository)
            .is_some_and(|policy| policy.has_member("roles/artifactregistry.repoAdmin", member))
    };
    assert!(act_as(&own.0), "actAs on {}", own.0.account_id);
    assert!(admin(&own.1), "repoAdmin on {}", own.1.repository);
    assert!(!act_as(&foreign.0), "no actAs on {}", foreign.0.account_id);
    assert!(
        !admin(&foreign.1),
        "no repoAdmin on {}",
        foreign.1.repository
    );
    assert!(
        world
            .buckets
            .bucket_policy(&format!("zcd-dist-{NUMBER}"))
            .expect("policy")
            .has_member("roles/storage.objectViewer", member)
    );
    let project_roles: Vec<String> = world
        .projects
        .iam_policy(&project())
        .expect("policy")
        .bindings
        .iter()
        .filter(|b| b.members.contains(member))
        .map(|b| b.role.clone())
        .collect();
    assert_eq!(
        project_roles,
        [
            "roles/run.viewer",
            "projects/zcd-home-4f2a1c/roles/zcdCiDeploy",
        ],
        "no other project role"
    );
}

#[test]
fn deploying_from_the_default_branch_names_that_branch_to_protect() {
    let world = World::new();
    let manifest = MANIFEST
        .replace("branch = \"production\"", "branch = \"main\"")
        .replace("[preview]\nbranch = \"main\"\n", "");
    let (_, notes, _) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0))
            .expect("plan"),
    );
    assert!(
        notes.contains(
            &"Pushes, manual and scheduled runs deploy production from main: protect main in \
              the GitHub repository settings (branch protection)."
                .to_owned()
        ),
        "{notes:?}"
    );
}

#[test]
fn preview_service_gets_the_non_production_identity_only() {
    let world = World::new();
    world.run.insert_service(run_service("blog-preview"));
    let (_, notes, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    assert!(!notes.iter().any(|n| n.contains("does not exist")));
    world.apply(&id, at(T0 + 1)).expect("apply");
    let other = principal("repo_target", "Firsak/blog:other");
    let prod = principal("repo_target", "Firsak/blog:prod");
    assert_eq!(
        world
            .run
            .iam_members(&service("blog-preview"), "roles/run.developer"),
        vec![other.clone()]
    );
    assert_eq!(
        world
            .run
            .iam_members(&service("blog"), "roles/run.developer"),
        vec![prod.clone()]
    );
    assert_shared_roles(&world, &prod);
    assert_shared_roles(&world, &other);
}

#[test]
fn missing_prerequisites_are_refused_before_any_plan() {
    // No production service: the first deploy (by a human) creates it.
    let world = World::new();
    let no_service = World {
        run: FakeRun::new(),
        ..World::new()
    };
    let err = no_service
        .plan(&no_service.request(), at(T0))
        .expect_err("refused");
    assert!(
        matches!(&err, CiError::Missing { what, .. } if what.contains("Cloud Run service blog")),
        "{err}"
    );
    assert!(no_service.plans.is_empty());

    // The running zcd version is not in the dist bucket.
    let err = world
        .plan(&world.request_for(MANIFEST, "9.9.9"), at(T0))
        .expect_err("refused");
    assert!(
        matches!(&err, CiError::Missing { what, .. } if what.contains("zcd 9.9.9")),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("run `zcd init` with the release build of this zcd version"),
        "{err}"
    );
    assert!(world.plans.is_empty());
    assert_eq!(world.writes(), 0);

    // The CI role is missing (or deleted, or lost its permission, or is not at launch stage
    // GA, e.g. DISABLED and granting nothing): `zcd init` makes it.
    for spoil in ["missing", "deleted", "emptied", "DISABLED", "ALPHA"] {
        let world = World::new();
        let role = ci_role_name(&project());
        match spoil {
            "missing" => {
                let fresh = World {
                    iam: FakeIam::new(),
                    ..World::new()
                };
                fresh.iam.insert_service_account(ServiceAccount {
                    email: format!("zcd-run@{PROJECT}.iam.gserviceaccount.com"),
                    name: ServiceAccountName {
                        project: project(),
                        account_id: "zcd-run".into(),
                    },
                    unique_id: "1".into(),
                    display_name: "zcd run".into(),
                    disabled: false,
                });
                let err = fresh.plan(&fresh.request(), at(T0)).expect_err("refused");
                assert!(
                    matches!(&err, CiError::Missing { what, fix }
                        if what.contains("custom role zcdCiDeploy") && fix == "run `zcd init` first"),
                    "{err}"
                );
                assert!(fresh.plans.is_empty());
                continue;
            }
            "deleted" => world.iam.simulate_role_deleted(&role),
            "DISABLED" | "ALPHA" => world.iam.simulate_role_stage(&role, spoil),
            _ => {
                let etag = world.iam.role(&role).and_then(|r| r.etag);
                block_on(world.iam.update_custom_role(
                    &role,
                    &CustomRoleSpec {
                        permissions: Default::default(),
                        ..ci_role_spec()
                    },
                    etag.as_deref(),
                ))
                .expect("emptied");
            }
        }
        let err = world.plan(&world.request(), at(T0)).expect_err("refused");
        assert!(
            matches!(&err, CiError::Missing { what, .. } if what.contains("zcdCiDeploy")),
            "{spoil}: {err}"
        );
        assert!(world.plans.is_empty());
    }

    // No [deploy].branch and no known default branch.
    let mut request = world.request_for(
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n",
        VERSION,
    );
    request.default_branch = None;
    assert!(matches!(
        world.plan(&request, at(T0)),
        Err(CiError::NoDeployBranch)
    ));
}

#[test]
fn a_foreign_workflow_file_is_never_overwritten() {
    let foreign = "name: my deploy\non: push\njobs: {}\n";
    let world = World {
        repo: MemoryRepo::new("memory://blog").with_file(WORKFLOW_PATH, foreign),
        ..World::new()
    };
    let err = world.plan(&world.request(), at(T0)).expect_err("refused");
    assert!(
        matches!(err, CiError::Workflow(WorkflowError::Foreign)),
        "{err}"
    );
    assert_eq!(
        world.repo.file(WORKFLOW_PATH),
        Some(foreign.as_bytes().to_vec())
    );
    assert!(world.plans.is_empty());
}

#[test]
fn a_loosened_provider_is_tightened_again() {
    let world = World::new();
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");

    // Someone drops the repository from the condition (any repository of the owner).
    let mut loose: OidcProviderSpec = provider_spec(&spec.target);
    loose.attribute_condition = Some("assertion.repository_owner_id == '1001'".into());
    world.wif.insert_provider(WorkloadIdentityProvider {
        name: spec.target.provider(),
        spec: loose,
        state: WifState::Active,
    });
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0 + 10)).expect("plan"));
    assert_eq!(spec.changes, vec![CiChange::UpdateProvider]);
    world.apply(&id, at(T0 + 11)).expect("apply");
    assert_eq!(
        block_on(world.wif.get_provider(&spec.target.provider()))
            .expect("read")
            .expect("provider")
            .spec,
        provider_spec(&spec.target)
    );
}

#[test]
fn a_provider_that_pins_names_is_patched_to_the_immutable_ids() {
    let world = World::new();
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");
    // What older zcd versions wrote: owner and repository by name.
    let mut by_name = provider_spec(&spec.target);
    by_name.attribute_condition = Some(
        "assertion.repository_owner == 'Firsak' && assertion.repository == 'Firsak/blog'".into(),
    );
    world.wif.insert_provider(WorkloadIdentityProvider {
        name: spec.target.provider(),
        spec: by_name,
        state: WifState::Active,
    });
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0 + 10)).expect("plan"));
    assert_eq!(spec.changes, vec![CiChange::UpdateProvider]);
    assert!(
        spec.describe(&spec.changes[0])
            .contains("only tokens of Firsak/blog (owner ID 1001, repository ID 2002)"),
        "{}",
        spec.describe(&spec.changes[0])
    );
    world.apply(&id, at(T0 + 11)).expect("apply");
    assert_eq!(
        world
            .wif
            .provider(&spec.target.provider())
            .expect("provider")
            .spec
            .attribute_condition
            .as_deref(),
        Some("assertion.repository_owner_id == '1001' && assertion.repository_id == '2002'")
    );
}

#[test]
fn legacy_bindings_of_this_repository_go_and_nobody_elses() {
    let world = World::new();
    world.run.insert_service(run_service("blog-preview"));
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");

    // An older zcd granted roles/browser to both principals of Firsak/blog. Another
    // repository's principal and a person hold it too, and a conditional binding names blog.
    let (prod, other) = (
        principal("repo_target", "Firsak/blog:prod"),
        principal("repo_target", "Firsak/blog:other"),
    );
    let notes = principal("repo_target", "Firsak/notes:prod");
    let me = Principal("user:me@example.com".into());
    let conditional = IamBinding {
        role: "roles/browser".into(),
        members: vec![prod.clone()],
        condition: Some(IamCondition {
            title: "office hours".into(),
            description: None,
            expression: "request.time.getHours('Europe/Berlin') < 18".into(),
            location: None,
        }),
    };
    let mut policy = world.projects.iam_policy(&project()).expect("policy");
    policy.bindings.push(IamBinding {
        role: "roles/browser".into(),
        members: vec![prod.clone(), notes.clone(), other.clone(), me.clone()],
        condition: None,
    });
    policy.bindings.push(conditional.clone());
    // And serviceUsageConsumer to the production principal.
    policy.bindings.push(IamBinding {
        role: "roles/serviceusage.serviceUsageConsumer".into(),
        members: vec![prod.clone()],
        condition: None,
    });
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("policy");
    world.clear_calls();

    let (spec, _, id) = planned(world.plan(&world.request(), at(T0 + 10)).expect("plan"));
    let revoke = |role: &str, member: &Principal| {
        CiChange::Revoke(Grant {
            resource: GrantResource::Project,
            role: role.into(),
            member: member.0.clone(),
        })
    };
    assert_eq!(
        spec.changes,
        vec![
            revoke("roles/browser", &prod),
            revoke("roles/serviceusage.serviceUsageConsumer", &prod),
            revoke("roles/browser", &other),
        ]
    );
    assert_eq!(
        spec.describe(&spec.changes[0]),
        "remove roles/browser on the project zcd-home-4f2a1c from production runs of \
         Firsak/blog (an older zcd granted it; deploys of this zcd version no longer need it)"
    );
    assert_eq!(world.writes(), 0, "planning only reads");
    world.apply(&id, at(T0 + 11)).expect("apply");

    let policy = world.projects.iam_policy(&project()).expect("policy");
    let unconditional: Vec<&IamBinding> = policy
        .bindings
        .iter()
        .filter(|b| b.role == "roles/browser" && b.condition.is_none())
        .collect();
    assert_eq!(unconditional.len(), 1);
    assert_eq!(unconditional[0].members, [notes, me]);
    assert!(policy.bindings.contains(&conditional), "conditions stay");
    assert!(
        !policy
            .bindings
            .iter()
            .any(|b| b.role == "roles/serviceusage.serviceUsageConsumer"),
        "the binding left empty is dropped"
    );
    // Every role of the current model is still there (prod also keeps the conditional binding).
    assert_shared_roles(&world, &other);
    assert!(policy.has_member("roles/run.viewer", &prod));
    assert!(policy.has_member(&ci_role_name(&project()).role(), &prod));
    assert!(matches!(
        world.plan(&world.request(), at(T0 + 20)).expect("plan"),
        CiPlan::UpToDate { .. }
    ));
}

#[test]
fn the_old_preview_grants_stay_until_the_workflow_pins_this_version() {
    // CI set up by an older zcd: its workflow pins that version, and the preview principal holds
    // actAs on zcd-run and repoAdmin on zcd-apps (that version deploys the preview as zcd-run
    // into zcd-apps).
    let world = World::new();
    world.run.insert_service(run_service("blog-preview"));
    world.upload_dist("0.0.9", &sha("09"));
    let (_, _, id) = planned(
        world
            .plan(&world.request_for(MANIFEST, "0.0.9"), at(T0))
            .expect("plan"),
    );
    world.apply(&id, at(T0 + 1)).expect("apply");
    let (prod, other) = (
        principal("repo_target", "Firsak/blog:prod"),
        principal("repo_target", "Firsak/blog:other"),
    );
    let runtime = ServiceAccountName {
        project: project(),
        account_id: "zcd-run".into(),
    };
    let mut policy = world.iam.account_policy(&runtime).expect("policy");
    policy.add_member("roles/iam.serviceAccountUser", &other);
    block_on(world.iam.set_service_account_policy(&runtime, &policy)).expect("policy");
    let mut policy = world
        .ar
        .repository_policy(&app_repository())
        .expect("policy");
    policy.add_member("roles/artifactregistry.repoAdmin", &other);
    block_on(world.ar.set_repository_policy(&app_repository(), &policy)).expect("policy");
    let revokes = vec![
        CiChange::Revoke(Grant {
            resource: GrantResource::ServiceAccount {
                account_id: "zcd-run".into(),
            },
            role: "roles/iam.serviceAccountUser".into(),
            member: other.0.clone(),
        }),
        CiChange::Revoke(Grant {
            resource: GrantResource::Repository {
                location: "europe-west1".into(),
                repository: "zcd-apps".into(),
            },
            role: "roles/artifactregistry.repoAdmin".into(),
            member: other.0.clone(),
        }),
    ];
    let held = |member: &Principal| {
        (
            world
                .iam
                .account_policy(&runtime)
                .expect("policy")
                .has_member("roles/iam.serviceAccountUser", member),
            world
                .ar
                .repository_policy(&app_repository())
                .expect("policy")
                .has_member("roles/artifactregistry.repoAdmin", member),
        )
    };

    // This version writes a new pin: until it is committed, a preview run of the old file still
    // deploys as zcd-run into zcd-apps, so both stay for now.
    let (spec, notes, id) = planned(world.plan(&world.request(), at(T0 + 10)).expect("plan"));
    assert_eq!(spec.changes, vec![CiChange::WriteWorkflow]);
    let note = "Preview runs keep roles/iam.serviceAccountUser on zcd-run and \
                roles/artifactregistry.repoAdmin on zcd-apps for now: a committed workflow that \
                pins an older zcd deploys the preview with them. Commit \
                .github/workflows/zcd-deploy.yml on main, production, then run `zcd ci` again to \
                remove them; from then on a push to the preview branch reaches neither \
                production's runtime account nor its images.";
    assert!(notes.contains(&note.to_owned()), "{notes:?}");
    world.apply(&id, at(T0 + 11)).expect("apply");
    assert_eq!(held(&other), (true, true));

    // The workflow file is current (and committed): the next run removes them, from the preview
    // principal only.
    let (spec, notes, id) = planned(world.plan(&world.request(), at(T0 + 20)).expect("plan"));
    assert_eq!(spec.changes, revokes);
    assert_eq!(
        spec.describe(&spec.changes[0]),
        "remove roles/iam.serviceAccountUser on the service account \
         zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com from preview runs of Firsak/blog (an \
         older zcd granted it; deploys of this zcd version no longer need it)"
    );
    assert!(!notes.iter().any(|n| n.contains("keep")), "{notes:?}");
    world.apply(&id, at(T0 + 21)).expect("apply");
    assert_eq!(held(&other), (false, false));
    assert_eq!(held(&prod), (true, true), "production keeps its roles");
    assert_shared_roles(&world, &prod);
    assert_shared_roles(&world, &other);
    assert!(matches!(
        world.plan(&world.request(), at(T0 + 30)).expect("plan"),
        CiPlan::UpToDate { .. }
    ));
}

#[test]
fn a_preview_an_older_zcd_deployed_is_named_with_the_deploy_that_moves_it() {
    let world = World::new();
    let mut old = run_service("blog-preview");
    old.image =
        Some("europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog-preview@sha256:00".into());
    world.run.insert_service(old);
    let (_, notes, _) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    assert!(
        notes.contains(
            &"The preview service blog-preview still runs an image of zcd-apps as an older zcd \
              deployed it: run `zcd deploy --preview` once on your machine. That deploy moves it \
              to its own account zcd-run-preview and repository zcd-apps-preview; CI refuses to \
              deploy the preview until then."
                .to_owned()
        ),
        "{notes:?}"
    );
    // A moved preview gets no such note.
    let world = World::new();
    let mut moved = run_service("blog-preview");
    moved.image = Some(
        "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps-preview/blog-preview@sha256:00"
            .into(),
    );
    world.run.insert_service(moved);
    let (_, notes, _) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    assert!(!notes.iter().any(|n| n.contains("older zcd")), "{notes:?}");
}

#[test]
fn the_preview_branch_is_named_for_protection_too() {
    let world = World::new();
    let (_, notes, _) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    assert!(
        notes.contains(
            &"Pushes and manual runs on main deploy the preview blog-preview and run its code \
              behind the preview password: protect main too, like production."
                .to_owned()
        ),
        "{notes:?}"
    );
    // Without [preview] there is no such branch.
    let manifest = MANIFEST.replace("[preview]\nbranch = \"main\"\n", "");
    let (_, notes, _) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0))
            .expect("plan"),
    );
    assert!(
        !notes.iter().any(|n| n.contains("deploy the preview")),
        "{notes:?}"
    );
}

#[test]
fn ci_with_preview_needs_the_preview_account_and_repository() {
    // A project set up by an older `zcd init`: no zcd-apps-preview.
    let without = World::new();
    without.run.insert_service(run_service("blog-preview"));
    let fresh = FakeAr::new();
    block_on(fresh.create_repository(
        &app_repository(),
        &CleanupPolicy {
            keep_count: 2,
            dry_run: false,
        },
    ))
    .expect("app repository");
    let world = World {
        ar: fresh,
        ..without
    };
    match world.plan(&world.request(), at(T0)) {
        Err(CiError::Missing { what, fix }) => {
            assert_eq!(
                what,
                "the Artifact Registry repository zcd-apps-preview in europe-west1 (preview \
                 images)"
            );
            assert!(fix.contains("zcd init"), "{fix}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    // Without [preview] neither is needed.
    let manifest = MANIFEST.replace("[preview]\nbranch = \"main\"\n", "");
    assert!(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0))
            .is_ok()
    );
}

#[test]
fn the_old_quota_role_stays_until_the_workflow_pins_this_version() {
    // CI set up by an older zcd: its workflow pins that version, and its principal holds
    // roles/browser and serviceUsageConsumer (which that version needs: it sends the project
    // as quota project from CI).
    let world = World::new();
    world.upload_dist("0.0.9", &sha("09"));
    let (_, _, id) = planned(
        world
            .plan(&world.request_for(MANIFEST, "0.0.9"), at(T0))
            .expect("plan"),
    );
    world.apply(&id, at(T0 + 1)).expect("apply");
    let prod = principal("repo_target", "Firsak/blog:prod");
    let mut policy = world.projects.iam_policy(&project()).expect("policy");
    for role in ["roles/browser", "roles/serviceusage.serviceUsageConsumer"] {
        policy.bindings.push(IamBinding {
            role: role.into(),
            members: vec![prod.clone()],
            condition: None,
        });
    }
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("policy");
    let revoke = |role: &str| {
        CiChange::Revoke(Grant {
            resource: GrantResource::Project,
            role: role.into(),
            member: prod.0.clone(),
        })
    };

    // This version writes a new pin: until it is committed, runs of the old file still send the
    // quota project, so only roles/browser goes now (zcdCiDeploy covers what it gave them).
    let (spec, notes, id) = planned(world.plan(&world.request(), at(T0 + 10)).expect("plan"));
    assert_eq!(
        spec.changes,
        vec![revoke("roles/browser"), CiChange::WriteWorkflow]
    );
    let note = "roles/serviceusage.serviceUsageConsumer stays on this repository's CI for now: \
                committed workflow files that pin an older zcd still need it. Commit \
                .github/workflows/zcd-deploy.yml on main, production, then run `zcd ci` again \
                to remove the old quota role.";
    assert!(notes.contains(&note.to_owned()), "{notes:?}");
    let applied = world.apply(&id, at(T0 + 11)).expect("apply");
    assert!(
        applied.notes.contains(&note.to_owned()),
        "{:?}",
        applied.notes
    );
    let policy = world.projects.iam_policy(&project()).expect("policy");
    assert!(policy.has_member("roles/serviceusage.serviceUsageConsumer", &prod));
    assert!(!policy.has_member("roles/browser", &prod));

    // The workflow file is current (and committed): the next run removes the role.
    let (spec, notes, id) = planned(world.plan(&world.request(), at(T0 + 20)).expect("plan"));
    assert_eq!(
        spec.changes,
        vec![revoke("roles/serviceusage.serviceUsageConsumer")]
    );
    assert!(!notes.iter().any(|n| n.contains("stays on")), "{notes:?}");
    world.apply(&id, at(T0 + 21)).expect("apply");
    assert!(
        !world
            .projects
            .iam_policy(&project())
            .expect("policy")
            .has_member("roles/serviceusage.serviceUsageConsumer", &prod)
    );
    assert!(matches!(
        world.plan(&world.request(), at(T0 + 30)).expect("plan"),
        CiPlan::UpToDate { .. }
    ));

    // An edited plan cannot pull the quota role's removal forward into a workflow write.
    let world = World::new();
    let mut policy = world.projects.iam_policy(&project()).unwrap_or_default();
    policy.bindings.push(IamBinding {
        role: "roles/serviceusage.serviceUsageConsumer".into(),
        members: vec![prod.clone()],
        condition: None,
    });
    block_on(world.projects.set_iam_policy(&project(), &policy)).expect("policy");
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    assert!(
        !spec
            .changes
            .contains(&revoke("roles/serviceusage.serviceUsageConsumer"))
    );
    let quota = revoke("roles/serviceusage.serviceUsageConsumer");
    let forged = forge(&world, &id, |spec| {
        let last = spec.changes.len() - 1;
        spec.changes.insert(last, quota.clone());
    });
    world.clear_calls();
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(matches!(err, CiError::PlanRejected(_)), "{err}");
    // Nor by dropping the workflow write that holds it back.
    let forged = forge(&world, &id, |spec| {
        spec.changes.pop();
        spec.changes.push(quota.clone());
        spec.workflow.changes.clear();
    });
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(
        matches!(&err, CiError::PlanRejected(why) if why.contains("leaves out the workflow")),
        "{err}"
    );
    assert_eq!(world.writes(), 0);
    assert_eq!(world.repo.mutations(), 0);
}

#[test]
fn deleted_pool_and_provider_are_restored() {
    let world = World::new();
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");
    world.wif.simulate_provider_deleted(&spec.target.provider());
    world.wif.simulate_pool_deleted(&spec.target.pool());
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0 + 10)).expect("plan"));
    assert_eq!(
        spec.changes,
        vec![CiChange::UndeletePool, CiChange::UndeleteProvider]
    );
    world.apply(&id, at(T0 + 11)).expect("apply");
    assert!(matches!(
        world.plan(&world.request(), at(T0 + 20)).expect("plan"),
        CiPlan::UpToDate { .. }
    ));
}

#[test]
fn a_provider_deleted_by_down_is_restored_and_updated_never_created_again() {
    let world = World::new();
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");
    // `zcd down` soft-deletes the provider: its ID stays reserved for 30 days.
    block_on(world.wif.delete_provider(&spec.target.provider())).expect("deleted");
    world.clear_calls();
    // Meanwhile the app deploys from another branch, so the mapping changes too.
    let moved = MANIFEST.replace("branch = \"production\"", "branch = \"release\"");
    let (spec, _, id) = planned(
        world
            .plan(&world.request_for(&moved, VERSION), at(T0 + 10))
            .expect("plan"),
    );
    assert_eq!(
        spec.changes[..2],
        [CiChange::UndeleteProvider, CiChange::UpdateProvider]
    );
    assert!(!spec.changes.contains(&CiChange::CreateProvider));
    world.apply(&id, at(T0 + 11)).expect("apply");
    let provider = world.wif.provider(&spec.target.provider()).expect("kept");
    assert_eq!(provider.state, WifState::Active);
    assert_eq!(provider.spec, provider_spec(&spec.target));
    assert!(
        !world
            .wif
            .calls()
            .iter()
            .any(|call| matches!(call, WifCall::CreateProvider { .. }))
    );
}

#[test]
fn drift_between_plan_and_apply_is_refused() {
    let world = World::new();
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    // Someone creates the pool in between.
    block_on(world.wif.create_pool(
        &zcd_core::ports::WorkloadIdentityPoolName {
            project: project(),
            pool_id: POOL_ID.into(),
        },
        &zcd_core::reconcile::ci::pool_spec(),
    ))
    .expect("pool");
    world.clear_calls();
    let err = world.apply(&id, at(T0 + 60)).expect_err("drift");
    assert!(
        matches!(err, CiError::Apply(ApplyError::Drift { .. })),
        "{err}"
    );
    assert_eq!(world.writes(), 0);
    assert_eq!(world.repo.mutations(), 0);

    // The same for the workflow file.
    let world = World::new();
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world
        .repo
        .write(
            &zcd_core::changes::RepoPath::parse(WORKFLOW_PATH).expect("path"),
            b"# zcd:managed v1\nname: edited by hand\n",
        )
        .expect("write");
    let err = world.apply(&id, at(T0 + 60)).expect_err("drift");
    assert!(
        matches!(err, CiError::Apply(ApplyError::Drift { .. })),
        "{err}"
    );
    assert_eq!(world.writes(), 0);

    // Expired and wrong-project plans are refused like every plan.
    let world = World::new();
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    assert!(matches!(
        world.apply(&id, at(T0 + 16 * 60)),
        Err(CiError::Apply(ApplyError::Expired { .. }))
    ));
    let other = ProjectId::parse("zcd-other-123456").expect("project");
    assert!(matches!(
        block_on(apply_ci(
            world.ports(),
            &world.repo,
            &world.plans,
            &id,
            Some(&other),
            at(T0 + 1)
        )),
        Err(CiError::Apply(ApplyError::WrongProject { .. }))
    ));
}

/// Re-stores `edit(plan)` under its new id, as someone with write access to the plan directory
/// could; the state digest stays valid, so only zcd's own recomputation can catch it.
fn forge(world: &World, id: &PlanId, edit: impl FnOnce(&mut CiSpec)) -> PlanId {
    let bytes = world.plans.plan_bytes(id).expect("stored plan");
    let mut plan: Plan = serde_json::from_slice(&bytes).expect("plan json");
    let PlanBody::Ci(spec) = &mut plan.body else {
        panic!("not a ci plan")
    };
    edit(spec);
    let canonical = canonical_json(&plan).expect("canonical");
    let forged = PlanId::of_canonical(canonical.as_bytes());
    world
        .plans
        .save(&forged, canonical.as_bytes())
        .expect("save");
    forged
}

#[test]
fn edited_plans_cannot_add_roles_or_loosen_the_identity() {
    // An extra grant (Owner on the project for every non-production run).
    let world = World::new();
    let (spec, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    let every = principal("repo_target", "Firsak/blog:other");
    let forged = forge(&world, &id, |spec| {
        spec.changes.insert(
            2,
            CiChange::Grant(Grant {
                resource: GrantResource::Project,
                role: "roles/owner".into(),
                member: every.0.clone(),
            }),
        );
    });
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(matches!(err, CiError::PlanRejected(_)), "{err}");
    assert_eq!(world.writes(), 0);

    // A removal zcd does not plan (run.viewer of the production runs).
    let forged = forge(&world, &id, |spec| {
        spec.changes.push(CiChange::Revoke(Grant {
            resource: GrantResource::Project,
            role: "roles/run.viewer".into(),
            member: principal("repo_target", "Firsak/blog:prod").0,
        }));
    });
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(matches!(err, CiError::PlanRejected(_)), "{err}");
    assert_eq!(world.writes(), 0);

    // Another repository in the target (the condition would admit it).
    let forged = forge(&world, &id, |spec| spec.target.repo = "other".into());
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(
        matches!(
            err,
            CiError::PlanRejected(_) | CiError::Apply(ApplyError::Drift { .. })
        ),
        "{err}"
    );
    assert_eq!(world.writes(), 0);

    // A workflow other than the rendered one.
    let forged = forge(&world, &id, |spec| {
        let change = &mut spec.workflow.changes[0];
        change.after = change
            .after
            .as_ref()
            .map(|text| text.replace("id-token: write", "id-token: write\n  actions: write"));
    });
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(matches!(err, CiError::PlanRejected(_)), "{err}");
    assert_eq!(world.writes(), 0);
    assert_eq!(world.repo.mutations(), 0);

    // Another zcd binary pinned (workflow rendered consistently with the forged pin).
    let forged = forge(&world, &id, |spec| {
        let evil = workflow::DistPin {
            version: VERSION.into(),
            sha256: sha("ee"),
        };
        let change = &mut spec.workflow.changes[0];
        change.after = change
            .after
            .as_ref()
            .map(|text| workflow::update_pin(text, &evil).expect("pin"));
        spec.pin = evil;
    });
    let err = world.apply(&forged, at(T0 + 1)).expect_err("rejected");
    assert!(matches!(err, CiError::PlanRejected(_)), "{err}");
    assert_eq!(world.writes(), 0);

    // The untouched plan still applies.
    world.apply(&id, at(T0 + 1)).expect("apply");
    assert!(world.wif.provider(&spec.target.provider()).is_some());
}

#[test]
fn a_new_zcd_version_changes_only_the_pin() {
    let world = World::new();
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");
    let before = String::from_utf8(world.repo.file(WORKFLOW_PATH).expect("file")).expect("utf-8");

    world.upload_dist("0.1.0-alpha.2", &sha("cd"));
    let (spec, _, id) = planned(
        world
            .plan(&world.request_for(MANIFEST, "0.1.0-alpha.2"), at(T0 + 10))
            .expect("plan"),
    );
    assert_eq!(spec.changes, vec![CiChange::WriteWorkflow]);
    let diff = &spec.workflow.changes[0].diff;
    let changed: Vec<&str> = diff
        .lines()
        .filter(|l| {
            (l.starts_with('+') || l.starts_with('-'))
                && !l.starts_with("+++")
                && !l.starts_with("---")
        })
        .collect();
    assert_eq!(changed.len(), 4, "{diff}");
    assert!(
        changed
            .iter()
            .all(|l| l.contains("ZCD_VERSION") || l.contains("ZCD_SHA256"))
    );
    world.apply(&id, at(T0 + 11)).expect("apply");
    let after = String::from_utf8(world.repo.file(WORKFLOW_PATH).expect("file")).expect("utf-8");
    assert_eq!(
        workflow::update_pin(
            &before,
            &workflow::DistPin {
                version: "0.1.0-alpha.2".into(),
                sha256: sha("cd"),
            }
        )
        .expect("update"),
        after
    );
}

#[test]
fn down_and_upgrade_proposals_edit_only_their_blocks() {
    let world = World::new();
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");

    let removal = workflow::schedule_removal_proposal(&world.repo)
        .expect("managed")
        .expect("has a schedule");
    let zcd_core::changes::Proposed::Write { content, .. } = removal else {
        panic!("a write")
    };
    assert!(!content.contains("cron:"));
    assert!(content.contains("workflow_dispatch:"));

    let pin = workflow::DistPin {
        version: VERSION.into(),
        sha256: sha("ab"),
    };
    assert_eq!(
        workflow::pin_update_proposal(&world.repo, &pin).expect("managed"),
        None,
        "same pin: nothing to change"
    );
    let empty = MemoryRepo::new("memory://empty");
    assert_eq!(workflow::schedule_removal_proposal(&empty), Ok(None));
    assert_eq!(workflow::pin_update_proposal(&empty, &pin), Ok(None));
}

// ---------------------------------------------------------------------------------------------
// Scheduled rebuilds through Cloud Scheduler (`scheduler = "cloud"`, the default)
// ---------------------------------------------------------------------------------------------

/// The manifest with Cloud Scheduler (the default) and the given cron entries.
fn cloud_manifest(entries: &[&str]) -> String {
    let list: Vec<String> = entries.iter().map(|e| format!("\"{e}\"")).collect();
    MANIFEST.replace("scheduler = \"github\"\n", "").replace(
        "schedule = [\"17 2 * * 3\"]",
        &format!("schedule = [{}]", list.join(", ")),
    )
}

fn embedded_tag() -> String {
    KillswitchSources::embedded().expect("embedded").tag()
}

const KS_DIGEST: &str = "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";

impl World {
    /// The kill-switch service of `zcd init` running the image tagged `tag`, and that image.
    fn seed_killswitch(&self, tag: &str) {
        let image = killswitch_image::image_ref(&project(), tag).to_string();
        self.run.insert_service(Service {
            name: killswitch_service(&project()),
            ingress: Ingress::Internal,
            labels: Labels::from([("zcd-purpose".to_owned(), "killswitch".to_owned())]),
            uri: Some("https://zcd-killswitch-abc.a.run.app".into()),
            latest_ready_revision: Some("zcd-killswitch-00001-abc".into()),
            scaling: Default::default(),
            traffic: Vec::new(),
            image: Some(image),
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        });
        self.ar.push_image(
            &system_repository(&project()),
            DockerImage {
                package: KILLSWITCH_PACKAGE.into(),
                digest: KS_DIGEST.into(),
                tags: vec![tag.to_owned()],
                size_bytes: 50_000_000,
                uploaded_at: at(T0 - 3600),
            },
        );
    }

    /// The token secret as `zcd ci --set-github-token` stores it.
    fn seed_token(&self, slug: &str, expires: Option<&str>) {
        self.secrets.insert_secret(
            &schedule::token_secret(&project(), "blog"),
            schedule::token_labels("blog"),
            schedule::token_annotations(slug, "production", expires),
            Some(SecretValue::new("github_pat_test")),
        );
    }

    /// A world ready for Cloud Scheduler: kill switch of this zcd and a token for the repo.
    fn cloud() -> Self {
        let world = Self::new();
        world.seed_killswitch(&embedded_tag());
        world.seed_token("Firsak/blog", None);
        world
    }

    fn schedule_writes(&self) -> usize {
        let scheduler = self
            .scheduler
            .calls()
            .iter()
            .filter(|c| {
                !matches!(
                    c,
                    SchedulerCall::ListJobs { .. }
                        | SchedulerCall::ListAllJobs(_)
                        | SchedulerCall::GetJob(_)
                )
            })
            .count();
        let run = self
            .run
            .calls()
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    RunCall::CreateService { .. }
                        | RunCall::UpdateTemplate { .. }
                        | RunCall::SetIngress { .. }
                )
            })
            .count();
        let iam = self
            .iam
            .calls()
            .iter()
            .filter(|c| matches!(c, IamCall::CreateServiceAccount { .. }))
            .count();
        scheduler + run + iam + self.service_usage.enabled(&project()).len()
    }

    /// Plans and applies `manifest`; returns the applied plan's changes.
    fn converge(&self, manifest: &str, now: u64) -> Vec<CiChange> {
        let (spec, _, id) = planned(
            self.plan(&self.request_for(manifest, VERSION), at(now))
                .expect("plan"),
        );
        self.apply(&id, at(now + 1)).expect("apply");
        spec.changes
    }

    fn up_to_date(&self, manifest: &str, now: u64) {
        match self
            .plan(&self.request_for(manifest, VERSION), at(now))
            .expect("plan")
        {
            CiPlan::UpToDate { .. } => {}
            CiPlan::Planned { spec, .. } => panic!("expected 0 changes, got {:?}", spec.changes),
        }
    }
}

fn job(index: usize) -> JobName {
    schedule::job_name(&project(), "blog", index)
}

fn dispatch_member(account_id: &str) -> Principal {
    schedule::account(&project(), account_id).member()
}

#[test]
fn cloud_schedules_without_a_token_are_refused_with_the_command_to_run_yourself() {
    let world = World::new();
    world.seed_killswitch(&embedded_tag());
    let manifest = cloud_manifest(&["17 2 * * 3"]);
    let err = world
        .plan(&world.request_for(&manifest, VERSION), at(T0))
        .expect_err("refused");
    let CiError::Missing { what, fix } = &err else {
        panic!("{err}")
    };
    assert!(what.contains("zcd-blog-github-dispatch"), "{what}");
    assert!(
        fix.contains("`zcd ci --set-github-token` yourself"),
        "{fix}"
    );
    assert!(fix.contains("never paste the token"), "{fix}");
    assert!(
        fix.contains("Only select repositories\": Firsak/blog"),
        "{fix}"
    );
    assert!(fix.contains("Actions: Read and write"), "{fix}");
    assert_eq!(world.writes() + world.schedule_writes(), 0);
    assert!(world.plans.is_empty());

    // A token stored for another repository is no token for this one.
    world.seed_token("Firsak/other", None);
    let err = world
        .plan(&world.request_for(&manifest, VERSION), at(T0))
        .expect_err("refused");
    assert!(
        matches!(&err, CiError::Missing { what, .. } if what.contains("holds one for Firsak/other")),
        "{err}"
    );
}

#[test]
fn cloud_schedules_need_the_killswitch_image_of_this_zcd() {
    let world = World::new();
    world.seed_killswitch("src-000000000000");
    world.seed_token("Firsak/blog", None);
    let err = world
        .plan(
            &world.request_for(&cloud_manifest(&["17 2 * * 3"]), VERSION),
            at(T0),
        )
        .expect_err("refused");
    let CiError::Missing { what, fix } = &err else {
        panic!("{err}")
    };
    assert!(what.contains("killswitch:src-000000000000"), "{what}");
    assert!(fix.contains("zcd init --project zcd-home-4f2a1c"), "{fix}");
    assert!(world.plans.is_empty());
}

#[test]
fn cloud_schedules_create_the_dispatch_path_once() {
    let world = World::cloud();
    // A job of another app whose name starts like this app's.
    let foreign = JobName {
        job: "zcd-blog-preview-1".into(),
        ..job(1)
    };
    world.scheduler.insert_job(SchedulerJob {
        name: foreign.clone(),
        description: String::new(),
        schedule: "0 1 * * *".into(),
        time_zone: "Etc/UTC".into(),
        http: None,
        retry: None,
        attempt_deadline: None,
        state: JobState::Enabled,
    });
    let manifest = cloud_manifest(&["17 2 * * 3", "0  6 * * 1"]);
    let (spec, notes, id) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0))
            .expect("plan"),
    );
    assert_eq!(
        world.writes() + world.schedule_writes(),
        0,
        "a plan only reads"
    );

    let scheduling: Vec<&CiChange> = spec
        .changes
        .iter()
        .filter(|c| match c {
            CiChange::Grant(grant) => {
                grant.member.contains("zcd-dispatch@") || grant.member.contains("zcd-scheduler@")
            }
            CiChange::EnableScheduler
            | CiChange::CreateServiceAccount { .. }
            | CiChange::CreateDispatch { .. }
            | CiChange::CreateJob { .. } => true,
            _ => false,
        })
        .collect();
    let secret = GrantResource::Secret {
        secret: "zcd-blog-github-dispatch".into(),
    };
    let dispatch = GrantResource::Service {
        region: "us-central1".into(),
        service: "zcd-dispatch".into(),
    };
    let grant = |role: &str, account: &str, resource: &GrantResource| {
        CiChange::Grant(Grant {
            role: role.into(),
            member: dispatch_member(account).0,
            resource: resource.clone(),
        })
    };
    assert_eq!(
        scheduling,
        [
            &CiChange::EnableScheduler,
            &CiChange::CreateServiceAccount {
                account_id: "zcd-dispatch".into()
            },
            &CiChange::CreateServiceAccount {
                account_id: "zcd-scheduler".into()
            },
            &grant(
                "roles/secretmanager.secretAccessor",
                "zcd-dispatch",
                &secret
            ),
            &grant("roles/secretmanager.viewer", "zcd-dispatch", &secret),
            &CiChange::CreateDispatch {
                image: format!(
                    "us-central1-docker.pkg.dev/{PROJECT}/zcd-system/killswitch@{KS_DIGEST}"
                )
            },
            &grant("roles/run.invoker", "zcd-scheduler", &dispatch),
            &CiChange::CreateJob {
                job: "zcd-blog-1".into(),
                index: 1,
                schedule: "17 2 * * 3".into()
            },
            &CiChange::CreateJob {
                job: "zcd-blog-2".into(),
                index: 2,
                schedule: "0 6 * * 1".into()
            },
        ]
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("2 Cloud Scheduler job(s)") && n.contains("3 per billing account")),
        "{notes:?}"
    );
    // The cost note counts the jobs zcd can see: the one of another app here, two more after.
    assert!(
        notes.iter().any(|n| n.contains(
            "The zcd projects have 1 job(s) now (zcd-home-4f2a1c: 1), 3 after this plan."
        ) && n.contains("non-zcd projects")),
        "{notes:?}"
    );
    // The workflow has no `schedule:` block: Cloud Scheduler starts it.
    let after = spec.workflow.changes[0].after.as_deref().expect("written");
    assert!(!after.contains("cron:"), "{after}");
    assert!(after.contains("trigger:"), "{after}");

    world.apply(&id, at(T0 + 1)).expect("apply");

    assert!(
        world
            .service_usage
            .enabled(&project())
            .contains("cloudscheduler.googleapis.com")
    );
    let name = schedule::dispatch_service(&project());
    let service = world.run.service(&name).expect("dispatch service");
    assert_eq!(service.ingress, Ingress::Internal);
    assert_eq!(service.labels, schedule::dispatch_labels());
    let template = world.run.template(&name).expect("template");
    assert_eq!(
        template,
        schedule::dispatch_template(
            &project(),
            &format!("us-central1-docker.pkg.dev/{PROJECT}/zcd-system/killswitch@{KS_DIGEST}")
        )
    );
    assert_eq!(
        world.run.iam_members(&name, "roles/run.invoker"),
        vec![dispatch_member("zcd-scheduler")],
        "only the scheduler identity may call it"
    );
    let token = schedule::token_secret(&project(), "blog");
    assert_eq!(
        world.secrets.accessors(&token),
        vec![dispatch_member("zcd-dispatch")]
    );
    assert!(world.secrets.policy(&token).expect("policy").has_member(
        "roles/secretmanager.viewer",
        &dispatch_member("zcd-dispatch")
    ));

    let uri = service.uri.expect("uri");
    let first = world.scheduler.job(&job(1)).expect("job 1");
    let http = first.http.expect("http target");
    // Cloud Scheduler gives the root URL back with a trailing slash; the audience stays as sent.
    assert_eq!(http.uri, format!("{uri}/"));
    assert_eq!(http.method, "POST");
    assert_eq!(http.body, br#"{"app":"blog"}"#);
    assert_eq!(
        http.oidc_service_account.as_deref(),
        Some(format!("zcd-scheduler@{PROJECT}.iam.gserviceaccount.com").as_str())
    );
    assert_eq!(http.oidc_audience.as_deref(), Some(uri.as_str()));
    assert_eq!(first.time_zone, "Etc/UTC");
    assert_eq!(first.schedule, "17 2 * * 3");
    assert_eq!(
        world.scheduler.job(&job(2)).expect("job 2").schedule,
        "0 6 * * 1"
    );
    assert!(
        world.scheduler.job(&foreign).is_some(),
        "not this app's job"
    );

    world.clear_calls();
    world.scheduler.clear_calls();
    world.up_to_date(&manifest, T0 + 10);
}

#[test]
fn changed_and_removed_entries_update_and_delete_their_jobs() {
    let world = World::cloud();
    world.converge(&cloud_manifest(&["17 2 * * 3", "0 6 * * 1"]), T0);

    let manifest = cloud_manifest(&["30 3 * * 3"]);
    let changes = world.converge(&manifest, T0 + 10);
    assert_eq!(
        changes
            .iter()
            .filter(|c| !matches!(c, CiChange::WriteWorkflow))
            .collect::<Vec<_>>(),
        [
            &CiChange::UpdateJob {
                job: "zcd-blog-1".into(),
                index: 1,
                schedule: "30 3 * * 3".into(),
                changes: vec!["schedule `17 2 * * 3` → `30 3 * * 3`".into()],
            },
            &CiChange::DeleteJob {
                job: "zcd-blog-2".into()
            },
        ]
    );
    assert_eq!(
        world.scheduler.job(&job(1)).expect("job").schedule,
        "30 3 * * 3"
    );
    assert!(world.scheduler.job(&job(2)).is_none());
    world.up_to_date(&manifest, T0 + 20);

    // A paused job keeps its state and gets a note; zcd does not resume it.
    let mut paused = world.scheduler.job(&job(1)).expect("job");
    paused.state = JobState::Paused;
    world.scheduler.insert_job(paused);
    match world
        .plan(&world.request_for(&manifest, VERSION), at(T0 + 30))
        .expect("plan")
    {
        CiPlan::UpToDate { notes, .. } => assert!(
            notes.iter().any(|n| n.contains("zcd-blog-1 is Paused")),
            "{notes:?}"
        ),
        CiPlan::Planned { spec, .. } => panic!("expected 0 changes, got {:?}", spec.changes),
    }
}

#[test]
fn a_public_dispatch_service_and_stale_annotations_are_fixed_again() {
    let world = World::cloud();
    let manifest = cloud_manifest(&["17 2 * * 3"]);
    world.converge(&manifest, T0);
    let name = schedule::dispatch_service(&project());
    world.run.simulate_ingress_change(&name, Ingress::All);
    block_on(
        world
            .run
            .add_iam_binding(&name, "roles/run.invoker", &Principal("allUsers".into())),
    )
    .expect("binding");
    // Any other identity may not start rebuilds either, a service account of the project too.
    let other = "serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com";
    block_on(
        world
            .run
            .add_iam_binding(&name, "roles/run.invoker", &Principal(other.into())),
    )
    .expect("binding");
    let token = schedule::token_secret(&project(), "blog");
    let mut annotations = world.secrets.annotations(&token).expect("annotations");
    annotations.insert("zcd-ref".into(), "main".into());
    block_on(world.secrets.set_annotations(&token, &annotations)).expect("annotations");

    let changes = world.converge(&manifest, T0 + 10);
    assert_eq!(
        changes,
        [
            CiChange::UpdateTokenAnnotations {
                workflow: "zcd-deploy.yml".into(),
                branch: "production".into(),
            },
            CiChange::CloseDispatchIngress,
            CiChange::RemoveDispatchInvoker {
                member: "allUsers".into()
            },
            CiChange::RemoveDispatchInvoker {
                member: other.into()
            },
        ]
    );
    assert_eq!(
        world.run.service(&name).expect("service").ingress,
        Ingress::Internal
    );
    assert_eq!(
        world.run.iam_members(&name, "roles/run.invoker"),
        vec![dispatch_member("zcd-scheduler")]
    );
    assert_eq!(
        world
            .secrets
            .annotations(&token)
            .expect("annotations")
            .get("zcd-ref")
            .map(String::as_str),
        Some("production")
    );
    world.up_to_date(&manifest, T0 + 20);
}

#[test]
fn a_new_killswitch_image_moves_the_dispatch_service_along() {
    let world = World::cloud();
    let manifest = cloud_manifest(&["17 2 * * 3"]);
    world.converge(&manifest, T0);
    // `zcd init` of a newer zcd pushed a new image under the same tag.
    let newer = "sha256:".to_owned() + &"e".repeat(64);
    world
        .ar
        .push_tagged(
            &system_repository(&project()),
            DockerImage {
                package: KILLSWITCH_PACKAGE.into(),
                digest: newer.clone(),
                tags: vec![embedded_tag()],
                size_bytes: 50_000_000,
                uploaded_at: at(T0),
            },
        )
        .expect("push");
    let changes = world.converge(&manifest, T0 + 10);
    let [CiChange::UpdateDispatch { image, changes }] = changes.as_slice() else {
        panic!("{changes:?}")
    };
    assert!(image.ends_with(&newer), "{image}");
    assert!(changes.iter().any(|c| c.contains("image")), "{changes:?}");
    world.up_to_date(&manifest, T0 + 20);
}

#[test]
fn dispatch_instances_kept_at_the_service_level_are_planned_away() {
    let world = World::cloud();
    let manifest = cloud_manifest(&["17 2 * * 3"]);
    world.converge(&manifest, T0);
    let dispatch = zcd_core::reconcile::schedule::dispatch_service(&project());
    world.run.simulate_scaling_change(
        &dispatch,
        zcd_core::ports::ServiceScaling {
            manual: true,
            manual_instances: Some(1),
            ..Default::default()
        },
    );
    let changes = world.converge(&manifest, T0 + 10);
    let [CiChange::UpdateDispatch { changes, .. }] = changes.as_slice() else {
        panic!("{changes:?}")
    };
    assert_eq!(
        changes,
        &["service-level scaling manual, 1 instance(s) → automatic, min 0".to_owned()]
    );
    assert_eq!(
        world
            .run
            .service(&dispatch)
            .expect("dispatch")
            .scaling
            .always_on(),
        0
    );
    world.up_to_date(&manifest, T0 + 20);
}

#[test]
fn switching_to_github_schedules_deletes_the_jobs_and_writes_the_block() {
    let world = World::cloud();
    world.converge(&cloud_manifest(&["17 2 * * 3"]), T0);
    let github = MANIFEST.to_owned();
    let (spec, notes, id) = planned(
        world
            .plan(&world.request_for(&github, VERSION), at(T0 + 10))
            .expect("plan"),
    );
    // The token stays; the plan says how to remove it, and deletes nothing itself.
    assert!(
        notes.iter().any(|n| n.contains(
            "`gcloud secrets delete zcd-blog-github-dispatch --project zcd-home-4f2a1c`"
        ) && n.contains("revoke the token")),
        "{notes:?}"
    );
    assert_eq!(
        spec.changes,
        [
            CiChange::DeleteJob {
                job: "zcd-blog-1".into()
            },
            CiChange::WriteWorkflow,
        ]
    );
    assert!(
        spec.workflow.changes[0]
            .after
            .as_deref()
            .expect("written")
            .contains("- cron: '17 2 * * 3'")
    );
    world.apply(&id, at(T0 + 11)).expect("apply");
    assert!(world.scheduler.jobs().is_empty());
    // The shared dispatch service stays for other apps; `zcd down` removes it with the last one.
    assert!(
        world
            .run
            .service(&schedule::dispatch_service(&project()))
            .is_some()
    );
    world.up_to_date(&github, T0 + 20);
    assert!(
        world
            .secrets
            .annotations(&schedule::token_secret(&project(), "blog"))
            .is_some(),
        "the token secret stays"
    );
}

#[test]
fn a_job_that_only_has_the_name_of_the_apps_job_is_never_touched() {
    let world = World::cloud();
    block_on(
        world
            .service_usage
            .batch_enable(&project(), &[schedule::SCHEDULER_API.to_owned()]),
    )
    .expect("enable");
    // Another tool's job named like blog's first one: a Pub/Sub target, not the dispatch call.
    world.scheduler.insert_job(SchedulerJob {
        name: job(1),
        description: "nightly export".into(),
        schedule: "0 1 * * *".into(),
        time_zone: "Etc/UTC".into(),
        http: None,
        retry: None,
        attempt_deadline: None,
        state: JobState::Enabled,
    });
    let err = world
        .plan(
            &world.request_for(&cloud_manifest(&["17 2 * * 3"]), VERSION),
            at(T0),
        )
        .expect_err("refused");
    let text = err.to_string();
    assert!(
        text.contains("zcd-blog-1") && text.contains("does not overwrite it"),
        "{text}"
    );
    assert!(
        text.contains("gcloud scheduler jobs delete zcd-blog-1 --location us-central1"),
        "{text}"
    );
    assert!(world.plans.is_empty());
    // Without Cloud Scheduler rebuilds the app needs no job: it stays, named in a note.
    let (spec, notes) = match world
        .plan(&world.request_for(MANIFEST, VERSION), at(T0 + 1))
        .expect("plan")
    {
        CiPlan::Planned { spec, notes, .. } | CiPlan::UpToDate { spec, notes } => (spec, notes),
    };
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| matches!(c, CiChange::DeleteJob { .. })),
        "{:?}",
        spec.changes
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("zcd-blog-1") && n.contains("leaves it alone")),
        "{notes:?}"
    );
    // A second entry needs only the free place 2: the foreign job at 1 still blocks it.
    assert!(
        world
            .plan(
                &world.request_for(&cloud_manifest(&["17 2 * * 3", "0 6 * * 1"]), VERSION),
                at(T0 + 2),
            )
            .is_err()
    );
}

#[test]
fn apply_waits_out_new_accounts_and_the_just_enabled_scheduler_api() {
    let world = World::cloud();
    let email = schedule::account(&project(), "zcd-dispatch").email();
    world.secrets.fail_next(
        |call| matches!(call, SecretsCall::SetSecretPolicy { .. }),
        PortError::InvalidArgument {
            message: format!("Service account {email} does not exist."),
        },
    );
    world.scheduler.fail_next(
        |call| matches!(call, SchedulerCall::CreateJob { .. }),
        PortError::ServiceDisabled {
            service: "cloudscheduler.googleapis.com".into(),
            project: PROJECT.into(),
        },
    );
    world.converge(&cloud_manifest(&["17 2 * * 3"]), T0);
    assert_eq!(world.pause.pauses().len(), 2, "{:?}", world.pause.reasons());
    assert!(world.scheduler.job(&job(1)).is_some());

    // Any other refusal is no propagation delay: apply stops.
    let world = World::cloud();
    world.scheduler.fail_next(
        |call| matches!(call, SchedulerCall::CreateJob { .. }),
        PortError::PermissionDenied {
            message: "cloudscheduler.jobs.create".into(),
        },
    );
    let (_, _, id) = planned(
        world
            .plan(
                &world.request_for(&cloud_manifest(&["17 2 * * 3"]), VERSION),
                at(T0),
            )
            .expect("plan"),
    );
    let err = world.apply(&id, at(T0 + 1)).expect_err("stops");
    assert!(
        err.to_string().contains("cloudscheduler.jobs.create"),
        "{err}"
    );
    assert!(world.pause.pauses().is_empty());
}

#[test]
fn apply_waits_out_act_as_refusals_on_the_accounts_it_created() {
    let act_as = |account: &str| PortError::PermissionDenied {
        message: format!(
            "Permission 'iam.serviceaccounts.actAs' denied on service account {} (or it may \
             not exist).",
            schedule::account(&project(), account).email()
        ),
    };
    // The dispatch service runs as the new zcd-dispatch@, the job signs as zcd-scheduler@.
    let world = World::cloud();
    world.run.fail_next(
        |call| matches!(call, RunCall::CreateService { .. }),
        act_as("zcd-dispatch"),
    );
    world.scheduler.fail_next(
        |call| matches!(call, SchedulerCall::CreateJob { .. }),
        act_as("zcd-scheduler"),
    );
    world.converge(&cloud_manifest(&["17 2 * * 3"]), T0);
    assert_eq!(world.pause.pauses().len(), 2, "{:?}", world.pause.reasons());
    assert!(world.scheduler.job(&job(1)).is_some());

    // actAs on an account this apply did not create is a real refusal.
    let world = World::cloud();
    world.scheduler.fail_next(
        |call| matches!(call, SchedulerCall::CreateJob { .. }),
        act_as("zcd-run"),
    );
    let (_, _, id) = planned(
        world
            .plan(
                &world.request_for(&cloud_manifest(&["17 2 * * 3"]), VERSION),
                at(T0),
            )
            .expect("plan"),
    );
    let err = world.apply(&id, at(T0 + 1)).expect_err("stops");
    assert!(err.to_string().contains("actAs"), "{err}");
    assert!(world.pause.pauses().is_empty());
}

#[test]
fn an_api_neon_apps_production_ci_acts_only_as_the_apps_own_account() {
    use zcd_core::reconcile::neon::app_runtime_account;

    let world = World::new();
    let prod = principal("repo_target", "Firsak/blog:prod");
    let other = principal("repo_target", "Firsak/blog:other");
    let shared = ServiceAccountName {
        project: project(),
        account_id: "zcd-run".into(),
    };
    let acts_as = |account: &ServiceAccountName, member: &Principal| {
        world
            .iam
            .account_policy(account)
            .is_some_and(|policy| policy.has_member("roles/iam.serviceAccountUser", member))
    };
    // An earlier `zcd ci` of the app as a static site: production CI acts as zcd-run.
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");
    assert!(acts_as(&shared, &prod));

    // As api-neon, without the app's own account (`zcd neon link` makes it): refused.
    let manifest = MANIFEST.replace("recipe = \"static\"", "recipe = \"api-neon\"");
    let own = app_runtime_account(&project(), "blog");
    let err = world
        .plan(&world.request_for(&manifest, VERSION), at(T0 + 2))
        .expect_err("no own account");
    let CiError::Missing { what, fix } = &err else {
        panic!("expected a missing account, got {err:?}");
    };
    assert!(what.contains(&own.account_id), "{what}");
    assert!(fix.contains("zcd neon link"), "{fix}");

    // With it: production CI may act as the app's account only, and its grant on zcd-run goes.
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "3".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    let (spec, _, id) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 3))
            .expect("plan"),
    );
    assert!(spec.target.own_runtime_account);
    world.apply(&id, at(T0 + 4)).expect("apply");
    assert!(
        acts_as(&own, &prod),
        "production CI acts as the app's account"
    );
    assert!(!acts_as(&shared, &prod), "and no longer as zcd-run");
    assert!(
        !acts_as(&own, &other),
        "the preview principal never acts as it"
    );
    // A second run changes nothing.
    assert!(matches!(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 5))
            .expect("plan"),
        CiPlan::UpToDate { .. }
    ));
}

#[test]
fn an_app_with_secrets_needs_its_own_account_for_ci() {
    use zcd_core::reconcile::app_account::app_runtime_account;

    let world = World::new();
    let manifest = format!("{MANIFEST}\n[secrets]\nnames = [\"API_KEY\"]\n");
    let own = app_runtime_account(&project(), "blog");
    let err = world
        .plan(&world.request_for(&manifest, VERSION), at(T0))
        .expect_err("no own account");
    let CiError::Missing { what, fix } = &err else {
        panic!("expected a missing account, got {err:?}");
    };
    assert!(what.contains(&own.account_id), "{what}");
    assert!(fix.contains("zcd secret set"), "{fix}");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own,
        unique_id: "3".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    let (spec, _, _) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 1))
            .expect("plan"),
    );
    assert!(spec.target.own_runtime_account);
}

#[test]
fn an_api_firestore_apps_production_ci_acts_only_as_the_apps_own_account() {
    use zcd_core::reconcile::app_account::app_runtime_account;

    let world = World::new();
    let prod = principal("repo_target", "Firsak/blog:prod");
    let manifest = MANIFEST.replace("recipe = \"static\"", "recipe = \"api-firestore\"");
    let own = app_runtime_account(&project(), "blog");

    // Without the app's own account (`zcd firestore init` makes it): refused with that command.
    let err = world
        .plan(&world.request_for(&manifest, VERSION), at(T0))
        .expect_err("no own account");
    let CiError::Missing { what, fix } = &err else {
        panic!("expected a missing account, got {err:?}");
    };
    assert!(what.contains(&own.account_id), "{what}");
    assert!(fix.contains("zcd firestore init"), "{fix}");

    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "3".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    let (spec, _, id) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 1))
            .expect("plan"),
    );
    assert!(spec.target.own_runtime_account);
    world.apply(&id, at(T0 + 2)).expect("apply");
    assert!(
        world
            .iam
            .account_policy(&own)
            .is_some_and(|policy| policy.has_member("roles/iam.serviceAccountUser", &prod)),
        "production CI acts as the app's account"
    );
    // A second run changes nothing.
    assert!(matches!(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 3))
            .expect("plan"),
        CiPlan::UpToDate { .. }
    ));
}

#[test]
fn an_api_postgres_micro_app_deploys_to_us_central1_and_pushes_to_the_project_region() {
    use zcd_core::reconcile::neon::app_runtime_account;

    // The project's images live in europe-west1; the app's service must run in us-central1
    // (the region of its database VM). The recipe has no previews.
    let world = World::new();
    let manifest = MANIFEST
        .replace("recipe = \"static\"", "recipe = \"api-postgres-micro\"")
        .replace("[preview]\nbranch = \"main\"\n", "");
    let own = app_runtime_account(&project(), "blog");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "3".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    world.run.insert_service(Service {
        name: ServiceName {
            region: "us-central1".into(),
            ..service("blog")
        },
        ..run_service("blog")
    });
    let (spec, _, id) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0))
            .expect("plan"),
    );
    assert_eq!(spec.target.region, "us-central1");
    assert_eq!(spec.target.repository_location(), "europe-west1");
    assert_eq!(spec.target.preview_branch, None);
    let grants: Vec<&Grant> = spec
        .changes
        .iter()
        .filter_map(|c| match c {
            CiChange::Grant(g) => Some(g),
            _ => None,
        })
        .collect();
    for grant in &grants {
        match &grant.resource {
            GrantResource::Service { region, .. } => assert_eq!(region, "us-central1", "{grant:?}"),
            GrantResource::Repository { location, .. } => {
                assert_eq!(location, "europe-west1", "{grant:?}");
            }
            _ => {}
        }
    }
    assert!(grants.iter().any(|g| matches!(
        &g.resource,
        GrantResource::Repository { location, repository }
            if location == "europe-west1" && repository == "zcd-apps"
    )));
    assert!(grants.iter().any(|g| matches!(
        &g.resource,
        GrantResource::Service { region, service } if region == "us-central1" && service == "blog"
    )));
    world.apply(&id, at(T0 + 1)).expect("apply");
    let workflow =
        String::from_utf8(world.repo.file(WORKFLOW_PATH).expect("workflow")).expect("utf-8");
    assert!(
        workflow.contains("configure-docker europe-west1-docker.pkg.dev"),
        "{workflow}"
    );
    assert!(matches!(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 2))
            .expect("plan"),
        CiPlan::UpToDate { .. }
    ));
}

#[test]
fn a_production_identity_that_deploys_another_app_keeps_its_grant_on_zcd_run() {
    use zcd_core::ports::RunApi;
    use zcd_core::reconcile::neon::app_runtime_account;

    let world = World::new();
    let prod = principal("repo_target", "Firsak/blog:prod");
    let shared = ServiceAccountName {
        project: project(),
        account_id: "zcd-run".into(),
    };
    let (_, _, id) = planned(world.plan(&world.request(), at(T0)).expect("plan"));
    world.apply(&id, at(T0 + 1)).expect("apply");
    // A second app from the same repository: its service lets the same identity deploy.
    let mut shop = run_service("shop");
    shop.labels = Labels::from([("zcd-project".to_owned(), "shop".to_owned())]);
    world.run.insert_service(shop);
    block_on(
        world
            .run
            .add_iam_binding(&service("shop"), "roles/run.developer", &prod),
    )
    .expect("shop's CI");
    let own = app_runtime_account(&project(), "blog");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "3".into(),
        display_name: "zcd runtime of blog".into(),
        disabled: false,
    });
    let manifest = MANIFEST.replace("recipe = \"static\"", "recipe = \"api-neon\"");
    let (spec, notes, id) = planned(
        world
            .plan(&world.request_for(&manifest, VERSION), at(T0 + 2))
            .expect("plan"),
    );
    assert!(
        !spec
            .changes
            .iter()
            .any(|change| matches!(change, CiChange::Revoke(grant) if grant.member == prod.0)),
        "{:?}",
        spec.changes
    );
    assert!(
        notes.iter().any(|note| note.starts_with(
            "Production CI of Firsak/blog keeps roles/iam.serviceAccountUser on zcd-run: it also \
             deploys shop"
        )),
        "{notes:?}"
    );
    assert!(
        !notes
            .iter()
            .any(|note| note.starts_with("Preview runs keep")),
        "{notes:?}"
    );
    world.apply(&id, at(T0 + 3)).expect("apply");
    let acts_as = |account: &ServiceAccountName| {
        world
            .iam
            .account_policy(account)
            .is_some_and(|policy| policy.has_member("roles/iam.serviceAccountUser", &prod))
    };
    assert!(acts_as(&shared), "shop still deploys as zcd-run");
    assert!(acts_as(&own));
}
