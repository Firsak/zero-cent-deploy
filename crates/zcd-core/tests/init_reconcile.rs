//! `zcd init` on in-memory fakes (image reuse, budget reset).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::killswitch_image::{KillswitchSources, image_ref, system_repository};
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{
    Ack, AckMode, Amount, GraduateState, HardStopMode, KsState, OnCeiling, Timestamp, TripLevel,
    state_object,
};
use zcd_core::plan::{ApplyError, PlanBody};
use zcd_core::ports::{
    ArApi, BillingAccount, BillingAccountId, BillingApi, BillingInfo, BudgetsApi, BuildFile,
    CleanupPolicy, CreditTypesTreatment, IamApi, IamPolicy, Ingress, Labels, Money, NEVER_ENABLE,
    PortError, Principal, Project, ProjectId, ProjectNumber, ProjectState, PubSubApi,
    RepositoryName, RunApi, Service, ServiceAccountName, ServiceName, StateStore, SubscriptionName,
    WritePrecondition, ZCD_BUDGET_CREDIT_TYPES,
};
use zcd_core::reconcile::init::{
    DistBinary, FixedQuota, InitChange, InitError, InitPlan, InitPorts, InitRequest,
    KILLSWITCH_PERMISSIONS, PROJECT_QUOTA_URL, PUSH_RETRY, QUOTA_INCREASE_URL, QuotaScope,
    REQUIRED_APIS, apply_init, budget_display_name, dist_bucket, plan_init,
};
use zcd_core::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, NoPause};
use zcd_testkit::{
    AlertingCall, BillingCall, FakeAlerting, FakeAr, FakeBilling, FakeBuckets, FakeBudgets,
    FakeFirebase, FakeIam, FakeImageBuilder, FakeLogging, FakeProjects, FakePubSub, FakeRun,
    FakeServiceUsage, FakeStateStore, FirebaseCall, IamCall, ImageBuilderCall, MemoryPlanStore,
    ProjectsCall, RecordingPause, RunCall, ServiceUsageCall, block_on,
};

const ACCOUNT: &str = "000000-000000-000000";
const NEW_PROJECT: &str = "zcd-home-4f2a1c";
const T0: u64 = 1_794_045_600; // 2026-11-07T10:00:00Z

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project() -> ProjectId {
    ProjectId::parse(NEW_PROJECT).expect("project id")
}

/// The mirror labels `zcd init` sets last: the hard stop and the default tripwire settings.
fn mirror_labels(hard_stop: &str) -> Labels {
    [
        ("zcd-fast-alerts".to_owned(), "off".to_owned()),
        ("zcd-hard-stop".to_owned(), hard_stop.to_owned()),
        ("zcd-tripwire".to_owned(), "10".to_owned()),
    ]
    .into()
}

/// Every fake `zcd init` talks to.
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
    ar: Arc<FakeAr>,
    builder: FakeImageBuilder,
    run: FakeRun,
    pubsub: FakePubSub,
    alerting: FakeAlerting,
    plans: MemoryPlanStore,
    /// Project the quota probe expects.
    target: ProjectId,
}

impl World {
    fn new() -> Self {
        Self::with_billing(FakeBilling::new().with_account(account(ACCOUNT, true)))
    }

    fn with_billing(billing: FakeBilling) -> Self {
        let ar = Arc::new(FakeAr::new());
        Self {
            projects: FakeProjects::new(),
            billing,
            budgets: FakeBudgets::new(),
            service_usage: FakeServiceUsage::new(),
            firebase: FakeFirebase::new(),
            logging: FakeLogging::new(),
            iam: FakeIam::new(),
            buckets: FakeBuckets::new(),
            objects: FakeStateStore::new(),
            builder: FakeImageBuilder::pushing_to(ar.clone()),
            ar,
            run: FakeRun::new(),
            pubsub: FakePubSub::new(),
            alerting: FakeAlerting::new(),
            plans: MemoryPlanStore::new(),
            target: project(),
        }
    }

    fn ports(&self) -> InitPorts<'_> {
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

    fn plan(&self, request: &InitRequest, now: SystemTime) -> Result<InitPlan, InitError> {
        block_on(plan_init(
            self.ports(),
            request,
            &sources(),
            &dist(),
            &self.plans,
            now,
        ))
    }

    fn apply(&self, plan: &InitPlan, now: SystemTime) -> Result<(), InitError> {
        let stored = plan.stored.as_ref().expect("a plan was stored");
        block_on(apply_init(
            self.ports(),
            &self.plans,
            &stored.id,
            None,
            &sources(),
            &dist(),
            now,
        ))
        .map(|_| ())
    }

    /// Plans and applies; returns the plan.
    fn converge(&self, request: &InitRequest, now: SystemTime) -> InitPlan {
        let plan = self.plan(request, now).expect("plan");
        self.apply(&plan, now).expect("apply");
        plan
    }

    fn number(&self) -> ProjectNumber {
        self.projects.project(&project()).expect("project").number
    }

    fn state(&self) -> KsState {
        let stored = self
            .objects
            .object(&state_object(self.number()))
            .expect("state object");
        KsState::parse(&stored.bytes).expect("valid state")
    }

    fn builds(&self) -> usize {
        self.builder
            .calls()
            .iter()
            .filter(|call| matches!(call, ImageBuilderCall::BuildAndPush { .. }))
            .count()
    }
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
        version: "0.0.1-alpha.1".into(),
        target: "x86_64-unknown-linux-musl".into(),
        bytes: b"\x7fELF zcd".to_vec(),
    }
}

fn request() -> InitRequest {
    InitRequest {
        new_project_suffix: "4f2a1c".into(),
        operator: Some("owner@example.com".into()),
        ..InitRequest::default()
    }
}

/// Every (role, member) pair of a policy (unconditional or not).
fn pairs(policy: Option<IamPolicy>) -> BTreeSet<(String, String)> {
    policy
        .map(|policy| {
            policy
                .bindings
                .into_iter()
                .flat_map(|binding| {
                    let role = binding.role;
                    binding
                        .members
                        .into_iter()
                        .map(move |member| (role.clone(), member.0))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn pair(role: &str, member: &str) -> (String, String) {
    (role.to_owned(), member.to_owned())
}

#[test]
fn the_kill_switch_keeps_acting_as_every_apps_own_account() {
    use zcd_core::ports::ServiceAccount;
    use zcd_core::reconcile::neon::app_runtime_account_id;

    let world = World::new();
    world.converge(&request(), at(T0));
    // `zcd neon link` made todo's own account; its kill-switch binding was removed by hand.
    let own = account_sa(&app_runtime_account_id("todo"));
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "77".into(),
        display_name: "zcd runtime of todo".into(),
        disabled: false,
    });
    // Look-alikes get nothing: an ID that is no hash, an app's ID with a foreign display name,
    // and a display name whose app does not hash to the ID.
    let other = account_sa("zcd-run-notanappaccount");
    let foreign_name = account_sa(&app_runtime_account_id("blog"));
    let wrong_hash = account_sa(&app_runtime_account_id("shop"));
    for (account, display_name, id) in [
        (&other, "someone", "78"),
        (&foreign_name, "someone else", "79"),
        (&wrong_hash, "zcd runtime of todo", "80"),
    ] {
        world.iam.insert_service_account(ServiceAccount {
            email: account.email(),
            name: account.clone(),
            unique_id: id.into(),
            display_name: display_name.into(),
            disabled: false,
        });
    }
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    let described: Vec<String> = plan
        .spec
        .changes
        .iter()
        .map(|change| plan.spec.describe(change))
        .collect();
    assert_eq!(
        described,
        [format!(
            "grant roles/iam.serviceAccountUser on service account {} to \
             serviceAccount:zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com",
            own.account_id
        )]
    );
    world.apply(&plan, at(T0 + 90)).expect("apply");
    let ks = Principal(format!(
        "serviceAccount:zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com"
    ));
    assert!(
        world
            .iam
            .account_policy(&own)
            .is_some_and(|policy| policy.has_member("roles/iam.serviceAccountUser", &ks))
    );
    for look_alike in [&other, &foreign_name, &wrong_hash] {
        assert!(
            !world
                .iam
                .account_policy(look_alike)
                .is_some_and(|policy| policy.has_member("roles/iam.serviceAccountUser", &ks)),
            "{look_alike:?}"
        );
    }
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
}

fn account_sa(id: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project(),
        account_id: id.into(),
    }
}

fn ops(plan: &InitPlan) -> Vec<String> {
    plan.spec
        .changes
        .iter()
        .map(|change| {
            let json = serde_json::to_value(change).expect("serialisable");
            json["op"].as_str().expect("op tag").to_owned()
        })
        .collect()
}

#[test]
fn first_init_creates_everything_and_the_second_reports_zero_changes() {
    let world = World::new();
    let plan = world.plan(&request(), at(T0)).expect("plan");
    assert_eq!(plan.spec.project, project());
    assert_eq!(plan.spec.region, "europe-west1");
    assert_eq!(plan.spec.currency, "EUR");
    assert_eq!(plan.spec.hard_stop.mode, HardStopMode::Off);
    assert!(
        plan.notes[0].starts_with("hard stop: OFF"),
        "{:?}",
        plan.notes
    );
    assert_eq!(
        ops(&plan),
        [
            "create-project",
            "enable-apis",
            "link-billing",
            "enable-apis",
            "add-firebase",
            "create-service-account",
            "create-service-account",
            "create-service-account",
            "create-service-account",
            "create-custom-role",
            "create-ci-role",
            "grant-project-role",
            "grant-project-role",
            "grant-service-account-role",
            "grant-service-account-role",
            "grant-service-account-role",
            "create-bucket",
            "create-bucket",
            "grant-bucket-role",
            "upload-dist",
            "create-state",
            "create-repository",
            "enforce-cleanup",
            "create-repository",
            "enforce-cleanup",
            "create-repository",
            "enforce-cleanup",
            "build-image",
            "create-killswitch-service",
            "grant-killswitch-invoker",
            "create-topic",
            "create-push-subscription",
            "create-budget",
            // The hard-stop mirror after the state that records the decision.
            "merge-project-labels",
        ]
    );
    let InitChange::CreateProject { labels } = &plan.spec.changes[0] else {
        panic!("create-project first");
    };
    assert!(
        !labels.contains_key("zcd-hard-stop"),
        "no hard-stop label before the state: {labels:?}"
    );
    assert_eq!(
        plan.spec.changes.last(),
        Some(&InitChange::MergeProjectLabels {
            set: mirror_labels("off")
        })
    );
    // Planning wrote nothing to Google Cloud.
    assert!(world.projects.project(&project()).is_none());
    assert_eq!(world.builds(), 0);

    world.apply(&plan, at(T0 + 60)).expect("apply");
    assert!(world.plans.is_empty(), "an applied plan is deleted");

    // The host project.
    let host = world.projects.project(&project()).expect("created");
    assert_eq!(
        host.labels.get("zcd-host").map(String::as_str),
        Some("shared")
    );
    assert_eq!(
        host.labels.get("zcd-hard-stop").map(String::as_str),
        Some("off")
    );
    let number = world.number();
    let info = block_on(world.billing.billing_info(&project())).expect("info");
    assert_eq!(info.account, Some(BillingAccountId(ACCOUNT.into())));
    let enabled = world.service_usage.enabled(&project());
    for api in REQUIRED_APIS {
        assert!(enabled.contains(api), "{api} enabled");
    }
    for api in NEVER_ENABLE {
        assert!(
            !enabled.contains(api),
            "{api} must never be enabled (a scanning API)"
        );
    }

    // IAM: exactly these grants, nothing else for any principal.
    let ks_text = format!("serviceAccount:zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com");
    let push_text = format!("serviceAccount:zcd-ks-push@{NEW_PROJECT}.iam.gserviceaccount.com");
    let push = Principal(push_text.clone());
    assert_eq!(
        pairs(world.projects.iam_policy(&project())),
        BTreeSet::from([
            pair(
                &format!("projects/{NEW_PROJECT}/roles/zcdKillswitch"),
                &ks_text
            ),
            pair("roles/billing.projectManager", &ks_text),
        ])
    );
    // The service accounts, the preview's runtime account among them.
    for account in [
        "zcd-killswitch",
        "zcd-ks-push",
        "zcd-run",
        "zcd-run-preview",
    ] {
        assert!(
            block_on(world.iam.get_service_account(&account_sa(account)))
                .expect("read")
                .is_some(),
            "{account}"
        );
    }
    // actAs on zcd-run (app services), zcd-run-preview (previews) and on itself (its own
    // zcd-ks-level label).
    for account in ["zcd-run", "zcd-run-preview", "zcd-killswitch"] {
        assert_eq!(
            pairs(world.iam.account_policy(&account_sa(account))),
            BTreeSet::from([pair("roles/iam.serviceAccountUser", &ks_text)]),
            "{account}"
        );
    }
    assert_eq!(
        pairs(world.iam.account_policy(&account_sa("zcd-ks-push"))),
        BTreeSet::new()
    );
    assert_eq!(
        pairs(
            world
                .buckets
                .bucket_policy(&format!("zcd-state-{}", number.0))
        ),
        BTreeSet::from([pair("roles/storage.objectAdmin", &ks_text)])
    );
    assert_eq!(
        pairs(world.buckets.bucket_policy(&dist_bucket(number))),
        BTreeSet::new(),
        "the kill switch has no rights on the dist bucket"
    );
    let role = world
        .iam
        .role(&zcd_core::ports::CustomRoleName {
            project: project(),
            role_id: "zcdKillswitch".into(),
        })
        .expect("custom role");
    assert_eq!(
        role.spec.permissions,
        KILLSWITCH_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect::<BTreeSet<_>>()
    );
    assert!(
        !role.spec.permissions.contains("run.operations.get"),
        "the kill switch polls services.get"
    );
    // The CI role exists for `zcd ci` with exactly one permission; init grants it to nobody.
    let ci_role = world
        .iam
        .role(&zcd_core::reconcile::init::ci_role_name(&project()))
        .expect("CI role");
    assert_eq!(
        ci_role.spec.permissions,
        BTreeSet::from(["resourcemanager.projects.get".to_owned()])
    );

    // Kill switch service: internal, single instance, invoked only by the push SA.
    let service = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill switch service");
    assert_eq!(service.ingress, Ingress::Internal);
    assert_eq!(
        service.labels.get("zcd-ks-level").map(String::as_str),
        Some("0")
    );
    let template = world
        .run
        .template(&killswitch_service(&project()))
        .expect("template");
    assert_eq!(template.min_instances, 0);
    assert_eq!(template.max_instances, 1);
    assert_eq!(template.concurrency, Some(1));
    assert_eq!(template.request_timeout, Some(Duration::from_secs(600)));
    assert_eq!((template.memory.as_str(), template.cpu), ("512Mi", 1));
    assert_eq!(
        template.service_account,
        format!("zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com")
    );
    assert_eq!(
        world
            .run
            .iam_members(&killswitch_service(&project()), "roles/run.invoker"),
        [push]
    );

    // State object: fresh, hard stop off.
    let state = world.state();
    assert_eq!(state.trip_level, TripLevel::L0);
    assert_eq!(state.hard_stop.mode, HardStopMode::Off);
    assert_eq!(state.hard_stop.project_id, NEW_PROJECT);

    // Image repositories: the kill switch's, the apps' and the previews' (same region and
    // cleanup as the apps').
    for (location, repository) in [
        ("us-central1", "zcd-system"),
        ("europe-west1", "zcd-apps"),
        ("europe-west1", "zcd-apps-preview"),
    ] {
        let found = block_on(world.ar.get_repository(&RepositoryName {
            project: project(),
            location: location.into(),
            repository: repository.into(),
        }))
        .expect("read")
        .unwrap_or_else(|| panic!("{repository} created"));
        assert_eq!(
            found.cleanup,
            Some(CleanupPolicy {
                keep_count: 2,
                dry_run: false
            }),
            "{repository}"
        );
    }

    // Dist binary and its checksum.
    let binary = zcd_core::ports::ObjectName {
        bucket: dist_bucket(number),
        object: "zcd/0.0.1-alpha.1/zcd-x86_64-unknown-linux-musl".into(),
    };
    assert_eq!(world.buckets.object_bytes(&binary), Some(dist().bytes));

    // Budget: 1 EUR, 50 % / 100 %, free tier and discounts only, this project,
    // the budget topic.
    let budgets = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(ACCOUNT.into())),
    )
    .expect("budgets");
    assert_eq!(budgets.len(), 1);
    assert_eq!(budgets[0].display_name, budget_display_name(&project()));
    assert_eq!(
        budgets[0].amount,
        Some(Money {
            currency_code: "EUR".into(),
            units: 1,
            nanos: 0
        })
    );
    assert_eq!(budgets[0].projects, [number]);
    assert_eq!(budgets[0].threshold_percents, [50, 100]);
    assert_eq!(
        budgets[0].credit_types,
        CreditTypesTreatment::IncludeSpecified(
            ZCD_BUDGET_CREDIT_TYPES
                .iter()
                .map(|t| (*t).to_owned())
                .collect()
        )
    );
    assert_eq!(
        budgets[0].pubsub_topic.as_deref(),
        Some(format!("projects/{NEW_PROJECT}/topics/zcd-ks-budget").as_str())
    );

    // Push subscription: OIDC of zcd-ks-push, ack 600 s, backoff 10–600 s, never expires.
    let pushed = block_on(world.pubsub.get_subscription(&SubscriptionName {
        project: project(),
        subscription: "zcd-ks-budget-push".into(),
    }))
    .expect("read")
    .expect("subscription");
    assert_eq!(pushed.retry_policy, Some(PUSH_RETRY));
    assert_eq!(
        (PUSH_RETRY.minimum_backoff, PUSH_RETRY.maximum_backoff),
        (Duration::from_secs(10), Duration::from_secs(600))
    );
    assert_eq!(pushed.ack_deadline_seconds, 600);
    assert_eq!(pushed.expiration_ttl, None);
    assert_eq!(
        pushed.push.and_then(|p| p.oidc_service_account),
        Some(push_text.replace("serviceAccount:", ""))
    );

    // The second run changes nothing and builds nothing.
    let second = world.plan(&request(), at(T0 + 120)).expect("second plan");
    assert_eq!(ops(&second), Vec::<String>::new());
    assert!(second.stored.is_none(), "no plan is stored for 0 changes");
    assert_eq!(world.builds(), 1);
    assert_eq!(second.spec.image_tag, plan.spec.image_tag);
}

#[test]
fn a_project_of_an_older_init_gets_the_preview_account_and_repository() {
    let world = World::new();
    world.converge(&request(), at(T0));
    // An older zcd made no preview account (and so no actAs on it) and no preview repository.
    block_on(
        world
            .iam
            .delete_service_account(&account_sa("zcd-run-preview")),
    )
    .expect("delete");
    world.ar.forget_repository(&RepositoryName {
        project: project(),
        location: "europe-west1".into(),
        repository: "zcd-apps-preview".into(),
    });
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    let described: Vec<String> = plan
        .spec
        .changes
        .iter()
        .map(|change| plan.spec.describe(change))
        .collect();
    assert_eq!(
        described,
        [
            format!("create service account zcd-run-preview@{NEW_PROJECT}.iam.gserviceaccount.com"),
            format!(
                "grant roles/iam.serviceAccountUser on service account zcd-run-preview to \
                 serviceAccount:zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com"
            ),
            "create Artifact Registry repository zcd-apps-preview in europe-west1 (cleanup keep \
             2, dry-run)"
                .to_owned(),
            "enforce cleanup keep 2 on zcd-apps-preview in europe-west1 (older versions are \
             deleted)"
                .to_owned(),
        ]
    );
    world.apply(&plan, at(T0 + 90)).expect("apply");
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
}

#[test]
fn the_image_is_built_once_and_reused_with_the_same_tag_and_digest() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let image = image_ref(&project(), &sources().tag());
    let digest = block_on(zcd_core::killswitch_image::existing_digest(
        &*world.ar, &image,
    ))
    .expect("read")
    .expect("pushed");
    assert_eq!(world.builds(), 1);
    // Delete the service only: the next init recreates it from the same image, no build.
    block_on(world.run.delete_service(&killswitch_service(&project()))).expect("delete");
    let plan = world.converge(&request(), at(T0 + 60));
    assert_eq!(ops(&plan)[0], "create-killswitch-service");
    assert_eq!(world.builds(), 1);
    let again = block_on(zcd_core::killswitch_image::existing_digest(
        &*world.ar, &image,
    ))
    .expect("read")
    .expect("still there");
    assert_eq!(again, digest);
    assert_eq!(
        world.ar.images(&system_repository(&project())).len(),
        1,
        "one image version"
    );
}

#[test]
fn changed_sources_rebuild_and_update_the_service_image() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let mut files = sources().files().to_vec();
    files[2].bytes.extend_from_slice(b"# v2\n");
    let newer = KillswitchSources::from_files(files).expect("valid");
    let plan = block_on(plan_init(
        world.ports(),
        &request(),
        &newer,
        &dist(),
        &world.plans,
        at(T0 + 60),
    ))
    .expect("plan");
    assert_eq!(ops(&plan), ["build-image", "update-killswitch-image"]);
}

#[test]
fn the_dispatch_service_follows_every_new_killswitch_image() {
    use zcd_core::reconcile::schedule;

    let world = World::new();
    world.converge(&request(), at(T0));
    let dispatch = schedule::dispatch_service(&project());
    let old = schedule::dispatch_image(&project(), &format!("sha256:{}", "0".repeat(64)));
    let seed = |labels: Labels| {
        world.run.insert_service(Service {
            name: dispatch.clone(),
            ingress: Ingress::Internal,
            labels,
            uri: Some("https://zcd-dispatch-fake.us-central1.run.app".into()),
            latest_ready_revision: None,
            scaling: Default::default(),
            traffic: Vec::new(),
            image: Some(old.clone()),
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        })
    };
    // A service of that name that is not zcd's is never touched.
    seed(Labels::new());
    assert_eq!(
        ops(&world.plan(&request(), at(T0 + 10)).expect("plan")),
        Vec::<String>::new()
    );
    // zcd's dispatch service on an older image moves to the kill switch's digest.
    seed(schedule::dispatch_labels());
    let plan = world.converge(&request(), at(T0 + 20));
    assert_eq!(ops(&plan), ["update-dispatch-image"]);
    let digest = block_on(zcd_core::killswitch_image::existing_digest(
        &*world.ar,
        &image_ref(&project(), &sources().tag()),
    ))
    .expect("read")
    .expect("pushed");
    let wanted = schedule::dispatch_image(&project(), &digest);
    assert_eq!(
        world.run.template(&dispatch).expect("template"),
        schedule::dispatch_template(&project(), &wanted)
    );
    assert_eq!(
        ops(&world.plan(&request(), at(T0 + 30)).expect("plan")),
        Vec::<String>::new()
    );

    // New sources: the image is built, the kill switch and then the dispatch service move.
    let mut files = sources().files().to_vec();
    files[2].bytes.extend_from_slice(b"# v2\n");
    let newer = KillswitchSources::from_files(files).expect("valid");
    let plan = block_on(plan_init(
        world.ports(),
        &request(),
        &newer,
        &dist(),
        &world.plans,
        at(T0 + 60),
    ))
    .expect("plan");
    assert_eq!(
        ops(&plan),
        [
            "build-image",
            "update-killswitch-image",
            "update-dispatch-image"
        ]
    );
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &newer,
        &dist(),
        at(T0 + 61),
    ))
    .expect("apply");
    let built = block_on(zcd_core::killswitch_image::existing_digest(
        &*world.ar,
        &image_ref(&project(), &newer.tag()),
    ))
    .expect("read")
    .expect("built");
    assert_ne!(built, digest);
    assert_eq!(
        world.run.template(&dispatch).expect("template").image,
        schedule::dispatch_image(&project(), &built)
    );
}

/// The guard of a paid project (`zcd-ks-<app>`) runs a kill-switch image of this project too:
/// the prune never deletes it.
#[test]
fn the_prune_keeps_the_image_a_guard_runs() {
    use std::time::{Duration, UNIX_EPOCH};
    use zcd_core::ports::DockerImage;

    let world = World::new();
    world.converge(&request(), at(T0));
    let repository = system_repository(&project());
    world.ar.push_image(
        &repository,
        DockerImage {
            package: "killswitch".into(),
            digest: "sha256:guard".into(),
            tags: Vec::new(),
            size_bytes: 1,
            uploaded_at: UNIX_EPOCH + Duration::from_secs(0),
        },
    );
    let mut guard = app_service(&project(), "zcd-ks-shop");
    guard.name = zcd_core::ks_guard::guard_service(&project(), "shop");
    guard.image = Some(format!(
        "us-central1-docker.pkg.dev/{}/zcd-system/killswitch@sha256:guard",
        project()
    ));
    world.run.insert_service(guard);

    let mut files = sources().files().to_vec();
    files[2].bytes.extend_from_slice(b"# v2\n");
    let newer = KillswitchSources::from_files(files).expect("valid");
    let plan = block_on(plan_init(
        world.ports(),
        &request(),
        &newer,
        &dist(),
        &world.plans,
        at(T0 + 60),
    ))
    .expect("plan");
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &newer,
        &dist(),
        at(T0 + 61),
    ))
    .expect("apply");
    let left: Vec<String> = world
        .ar
        .images(&repository)
        .into_iter()
        .map(|image| image.digest)
        .collect();
    assert!(
        left.contains(&"sha256:guard".to_owned()),
        "the guard's image stays: {left:?}"
    );
}

#[test]
fn old_killswitch_images_are_pruned_but_never_the_ones_that_run() {
    use std::time::{Duration, UNIX_EPOCH};
    use zcd_core::ports::DockerImage;

    let world = World::new();
    world.converge(&request(), at(T0));
    let repository = system_repository(&project());
    // Uploaded at the same (fake) instant as the built images: ties keep the earlier one, so
    // the image that ran before stays as "the one before the new one".
    let stale = |digest: &str, age: u64| DockerImage {
        package: "killswitch".into(),
        digest: digest.into(),
        tags: Vec::new(),
        size_bytes: 1,
        uploaded_at: UNIX_EPOCH + Duration::from_secs(age),
    };
    let running = world.ar.images(&repository)[0].digest.clone();
    world.ar.push_image(&repository, stale("sha256:old1", 0));

    // New sources: the build makes it 3 versions; the plan shows the prune as its last step.
    let mut files = sources().files().to_vec();
    files[2].bytes.extend_from_slice(b"# v2\n");
    let newer = KillswitchSources::from_files(files).expect("valid");
    let plan = block_on(plan_init(
        world.ports(),
        &request(),
        &newer,
        &dist(),
        &world.plans,
        at(T0 + 60),
    ))
    .expect("plan");
    assert_eq!(
        ops(&plan),
        [
            "build-image",
            "update-killswitch-image",
            "prune-killswitch-images"
        ]
    );
    assert!(
        plan.spec
            .describe(plan.spec.changes.last().expect("step"))
            .contains("keep 2")
    );
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &newer,
        &dist(),
        at(T0 + 61),
    ))
    .expect("apply");
    let left: Vec<String> = world
        .ar
        .images(&repository)
        .into_iter()
        .map(|image| image.digest)
        .collect();
    let built = block_on(zcd_core::killswitch_image::existing_digest(
        &*world.ar,
        &image_ref(&project(), &newer.tag()),
    ))
    .expect("read")
    .expect("built");
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.contains(&built), "the new image stays: {left:?}");
    assert!(
        left.contains(&running),
        "the image of the previous revision stays: {left:?}"
    );

    // Versions beyond 2 without a build (the cleanup policy has not run yet) are pruned too,
    // and a rerun changes nothing.
    world.ar.push_image(&repository, stale("sha256:old2", 0));
    let plan = block_on(plan_init(
        world.ports(),
        &request(),
        &newer,
        &dist(),
        &world.plans,
        at(T0 + 120),
    ))
    .expect("plan");
    assert_eq!(ops(&plan), ["prune-killswitch-images"]);
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &newer,
        &dist(),
        at(T0 + 121),
    ))
    .expect("apply");
    assert_eq!(world.ar.images(&repository).len(), 2);
    let again = block_on(plan_init(
        world.ports(),
        &request(),
        &newer,
        &dist(),
        &world.plans,
        at(T0 + 180),
    ))
    .expect("plan");
    assert_eq!(ops(&again), Vec::<String>::new());
}

#[test]
fn apply_refuses_drift_and_changed_inputs() {
    let world = World::new();
    world.converge(&request(), at(T0));

    // Drift: the kill switch was opened behind zcd's back between plan and apply.
    block_on(
        world
            .run
            .set_labels(&killswitch_service(&project()), &Labels::new()),
    )
    .expect("drop labels");
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert_eq!(ops(&plan), ["set-killswitch-level-label"]);
    world
        .run
        .simulate_ingress_change(&killswitch_service(&project()), Ingress::All);
    let err = world.apply(&plan, at(T0 + 61)).expect_err("drift");
    assert!(
        matches!(err, InitError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );

    // A different zcd binary between plan and apply.
    let plan = world.plan(&request(), at(T0 + 120)).expect("plan");
    let stored = plan.stored.as_ref().expect("stored");
    let mut other = dist();
    other.bytes.push(0);
    let err = block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &sources(),
        &other,
        at(T0 + 121),
    ))
    .expect_err("binary changed");
    assert!(matches!(err, InitError::DistChanged { .. }), "{err:?}");
    let text = err.to_string();
    assert!(text.contains("run `zcd init` again"), "{text}");
    assert!(text.contains("ZCD_DIST_BINARY"), "{text}");
    assert!(text.contains("x86_64-unknown-linux-musl"), "{text}");

    // Another target project.
    let other_project = ProjectId::parse("zcd-other-123456").expect("id");
    let err = block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        Some(&other_project),
        &sources(),
        &dist(),
        at(T0 + 122),
    ))
    .expect_err("wrong project");
    assert!(
        matches!(err, InitError::Apply(ApplyError::WrongProject { .. })),
        "{err:?}"
    );
    // The repair plan itself is still valid and closes the kill switch again.
    world.apply(&plan, at(T0 + 123)).expect("apply");
    assert_eq!(
        world
            .run
            .service(&killswitch_service(&project()))
            .expect("service")
            .ingress,
        Ingress::Internal
    );
}

#[test]
fn hard_stop_consent_is_bound_to_the_target_project() {
    let world = World::new();
    let wrong = InitRequest {
        accept_hard_stop: Some(ProjectId::parse("zcd-other-123456").expect("id")),
        ..request()
    };
    let err = world.plan(&wrong, at(T0)).expect_err("mismatch");
    assert!(matches!(err, InitError::HardStopMismatch { .. }), "{err}");
    assert!(world.plans.is_empty());

    let consent = InitRequest {
        accept_hard_stop: Some(project()),
        ..request()
    };
    let plan = world.converge(&consent, at(T0));
    assert!(
        plan.notes[0].starts_with("hard stop: ON"),
        "{:?}",
        plan.notes
    );
    let state = world.state();
    assert_eq!(state.hard_stop.mode, HardStopMode::On);
    assert_eq!(
        state.hard_stop.consented_by.as_deref(),
        Some("owner@example.com")
    );
    assert_eq!(
        state.hard_stop.consented_at.as_ref().map(Timestamp::as_str),
        Some("2026-11-07T10:00:00Z")
    );
    let labels = world.projects.project(&project()).expect("project").labels;
    assert_eq!(labels.get("zcd-hard-stop").map(String::as_str), Some("on"));

    // A later init without the flag keeps the consent; nothing changes.
    let again = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(again.stored.is_none());
    assert!(again.notes[0].starts_with("hard stop: ON"));
}

#[test]
fn hard_stop_can_be_turned_on_later_with_a_cas_write() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let consent = InitRequest {
        accept_hard_stop: Some(project()),
        ..request()
    };
    let plan = world.converge(&consent, at(T0 + 60));
    // The state records the consent first, then the label mirrors it.
    assert_eq!(ops(&plan), ["enable-hard-stop", "merge-project-labels"]);
    assert_eq!(world.state().hard_stop.mode, HardStopMode::On);
}

#[test]
fn reinit_after_raise_budget_resets_the_budget_and_the_ack() {
    let world = World::new();
    world.converge(&request(), at(T0));
    // `zcd revive --raise-budget 3` happened: budget amount 3, ack in raise_budget mode.
    let budget = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(ACCOUNT.into())),
    )
    .expect("budgets")
    .remove(0);
    block_on(world.budgets.set_budget_amount(
        &budget.name,
        &zcd_core::ports::Money {
            currency_code: "EUR".into(),
            units: 3,
            nanos: 0,
        },
    ))
    .expect("raise");
    let object = state_object(world.number());
    let stored = world.objects.object(&object).expect("state");
    let mut state = KsState::parse(&stored.bytes).expect("state");
    state.ack = Some(Ack {
        mode: AckMode::RaiseBudget,
        acked_through_interval: Some(Timestamp::parse("2026-11-01T07:00:00Z").expect("ts")),
        tripped_level: TripLevel::L100,
        cost_at_ack: [(
            Timestamp::parse("2026-11-01T07:00:00Z").expect("ts"),
            "1.05".parse::<Amount>().expect("amount"),
        )]
        .into(),
        budget_amount: Some(Amount::from_units(3)),
        raised_at: Some(Timestamp::parse("2026-11-21T09:00:00Z").expect("ts")),
    });
    block_on(world.objects.write(
        &object,
        &state.to_canonical_bytes().expect("encode"),
        WritePrecondition::GenerationMatch(stored.generation),
    ))
    .expect("write");

    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert_eq!(ops(&plan), ["update-budget", "reset-raised-budget"]);
    let InitChange::UpdateBudget { differences, .. } = &plan.spec.changes[0] else {
        panic!("budget change first");
    };
    assert_eq!(differences, &["amount 3 EUR → 1 EUR"]);
    let PlanBody::Init(stored_spec) = &plan.stored.as_ref().expect("stored").plan.body else {
        panic!("init plan");
    };
    assert_eq!(stored_spec.changes, plan.spec.changes);

    world.apply(&plan, at(T0 + 61)).expect("apply");
    let after = world.budgets.budget(&budget.name).expect("budget");
    assert_eq!(after.amount.map(|m| (m.units, m.nanos)), Some((1, 0)));
    let ack = world.state().ack.expect("ack kept");
    assert_eq!(ack.mode, AckMode::Rearm);
    assert_eq!(ack.budget_amount, None);
    assert_eq!(ack.raised_at, None);
    assert_eq!(ack.tripped_level, TripLevel::L100, "the rest of ack stays");
    assert!(
        world
            .plan(&request(), at(T0 + 120))
            .expect("plan")
            .stored
            .is_none()
    );
}

#[test]
fn billing_quota_failure_names_the_increase_form() {
    let world = World::new();
    let plan = world.plan(&request(), at(T0)).expect("plan");
    world.billing.fail_next(
        |call| matches!(call, BillingCall::LinkBilling { .. }),
        PortError::QuotaExceeded {
            message: "Cloud billing quota exceeded".into(),
        },
    );
    let err = world.apply(&plan, at(T0 + 1)).expect_err("quota");
    let text = err.to_string();
    assert!(text.contains("step 3/"), "{text}");
    assert!(text.contains(QUOTA_INCREASE_URL), "{text}");
    assert!(world.plans.is_empty(), "a started plan is consumed");
    // The next init plans what is left.
    let rest = world.plan(&request(), at(T0 + 2)).expect("plan");
    assert_eq!(ops(&rest)[0], "link-billing");
}

#[test]
fn billing_account_choice() {
    let two = World::with_billing(
        FakeBilling::new()
            .with_account(account(ACCOUNT, true))
            .with_account(account("111111-111111-111111", true))
            .with_account(account("222222-222222-222222", false)),
    );
    let err = two.plan(&request(), at(T0)).expect_err("ambiguous");
    assert!(
        matches!(&err, InitError::SeveralBillingAccounts { accounts } if accounts.len() == 2),
        "{err}"
    );
    let chosen = InitRequest {
        billing_account: Some(BillingAccountId("111111-111111-111111".into())),
        ..request()
    };
    let plan = two.plan(&chosen, at(T0)).expect("plan");
    assert_eq!(plan.spec.billing_account, "111111-111111-111111");
    let closed = InitRequest {
        billing_account: Some(BillingAccountId("222222-222222-222222".into())),
        ..request()
    };
    assert!(matches!(
        two.plan(&closed, at(T0)),
        Err(InitError::UnknownBillingAccount(_))
    ));

    let none = World::with_billing(FakeBilling::new());
    assert!(matches!(
        none.plan(&request(), at(T0)),
        Err(InitError::NoBillingAccount)
    ));
}

#[test]
fn without_the_account_list_init_says_it_needs_it_for_the_currency() {
    let world = World::with_billing(FakeBilling::new().with_account(account(ACCOUNT, true)));
    for flag in [None, Some(ACCOUNT), Some("…-0000")] {
        world.billing.fail_next(
            |call| matches!(call, BillingCall::ListBillingAccounts),
            PortError::PermissionDenied {
                message: "billing.accounts.list".into(),
            },
        );
        let request = InitRequest {
            billing_account: flag.map(|id| BillingAccountId(id.into())),
            ..request()
        };
        let err = world.plan(&request, at(T0)).expect_err("needs the list");
        assert!(
            matches!(err, InitError::BillingAccountsUnreadable),
            "{flag:?}: {err}"
        );
        assert!(err.to_string().contains("roles/billing.viewer"), "{err}");
    }
}

#[test]
fn a_full_id_typed_in_lower_case_names_the_account() {
    let world =
        World::with_billing(FakeBilling::new().with_account(account("01AB23-45CD67-89EF01", true)));
    let lower = InitRequest {
        billing_account: Some(BillingAccountId("01ab23-45cd67-89ef01".into())),
        ..request()
    };
    let plan = world.plan(&lower, at(T0)).expect("plan");
    assert_eq!(plan.spec.billing_account, "01AB23-45CD67-89EF01");
}

#[test]
fn billing_accounts_are_listed_masked_and_picked_by_their_end() {
    let two = World::with_billing(
        FakeBilling::new()
            .with_account(account(ACCOUNT, true))
            .with_account(account("111111-222222-333333", true))
            .with_account(account("222222-222222-222222", false)),
    );
    let text = two
        .plan(&request(), at(T0))
        .expect_err("ambiguous")
        .to_string();
    assert!(text.contains("…-0000, …-3333"), "{text}");
    assert!(
        text.contains("--billing-account <the last 4 characters>"),
        "{text}"
    );
    assert!(
        !text.contains(ACCOUNT) && !text.contains("111111"),
        "{text}"
    );
    // The end as zcd printed it picks that open account.
    for short in ["…-3333", "3333", "-3333"] {
        let chosen = InitRequest {
            billing_account: Some(BillingAccountId(short.into())),
            ..request()
        };
        let plan = two.plan(&chosen, at(T0)).expect("plan");
        assert_eq!(plan.spec.billing_account, "111111-222222-333333", "{short}");
        // The plan names the account it picked masked; never its display name, the user's own
        // text that may name a person.
        let link = plan
            .spec
            .changes
            .iter()
            .find(|change| matches!(change, InitChange::LinkBilling { .. }))
            .expect("link step");
        assert_eq!(
            plan.spec.describe(link),
            "link billing account …-3333 (EUR)"
        );
    }
    // A closed account's end, or one no account has, picks nothing.
    for short in ["…-2222", "…-9999"] {
        let unknown = InitRequest {
            billing_account: Some(BillingAccountId(short.into())),
            ..request()
        };
        assert!(
            matches!(
                two.plan(&unknown, at(T0)),
                Err(InitError::BillingAccountPick(_))
            ),
            "{short}"
        );
    }
    let same_end = World::with_billing(
        FakeBilling::new()
            .with_account(account("012345-6789AB-CDEF01", true))
            .with_account(account("01AB23-45CD67-89EF01", true)),
    );
    let ambiguous = InitRequest {
        billing_account: Some(BillingAccountId("EF01".into())),
        ..request()
    };
    let text = same_end
        .plan(&ambiguous, at(T0))
        .expect_err("ambiguous end")
        .to_string();
    assert!(text.contains("ends several billing accounts"), "{text}");
}

#[test]
fn existing_projects_are_found_by_label_and_foreign_ones_refused() {
    let host = Project {
        id: ProjectId::parse("zcd-home-abcdef").expect("id"),
        number: ProjectNumber(424_242),
        display_name: "zcd".into(),
        labels: [
            ("zcd-host".to_owned(), "shared".to_owned()),
            ("zcd-region".to_owned(), "us-central1".to_owned()),
        ]
        .into(),
        state: ProjectState::Active,
        parent: None,
        etag: Some("e1".into()),
    };
    let foreign = Project {
        id: ProjectId::parse("authors-blog-123").expect("id"),
        labels: Labels::new(),
        ..host.clone()
    };
    let mut world = World::new();
    world.projects = FakeProjects::new()
        .with_project(host.clone())
        .with_project(foreign.clone());
    let plan = world.plan(&request(), at(T0)).expect("plan");
    assert_eq!(plan.spec.project, host.id);
    assert_eq!(plan.spec.region, "us-central1", "the project label wins");
    assert_eq!(plan.spec.project_number, Some(424_242));
    assert!(!ops(&plan).contains(&"create-project".to_owned()));

    let err = world
        .plan(
            &InitRequest {
                project: Some(foreign.id.clone()),
                ..request()
            },
            at(T0),
        )
        .expect_err("foreign");
    assert!(matches!(err, InitError::ForeignProject { .. }), "{err}");

    let mut twice = World::new();
    let second_host = Project {
        id: ProjectId::parse("zcd-home-bbbbbb").expect("id"),
        ..host.clone()
    };
    twice.projects = FakeProjects::new()
        .with_project(host)
        .with_project(second_host);
    assert!(matches!(
        twice.plan(&request(), at(T0)),
        Err(InitError::SeveralHosts { .. })
    ));
}

#[test]
fn a_corrupt_state_object_stops_init() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let object = state_object(world.number());
    world.objects.put(&object, b"{not json");
    let err = world.plan(&request(), at(T0 + 60)).expect_err("corrupt");
    assert!(matches!(err, InitError::StateCorrupt(_)), "{err}");
}

#[test]
fn a_missing_level_label_is_restored_from_the_state() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    block_on(world.run.set_labels(&name, &Labels::new())).expect("drop labels");
    let plan = world.converge(&request(), at(T0 + 60));
    assert_eq!(ops(&plan), ["set-killswitch-level-label"]);
    assert_eq!(
        world
            .run
            .service(&name)
            .expect("service")
            .labels
            .get("zcd-ks-level")
            .map(String::as_str),
        Some("0")
    );
}

#[test]
fn a_public_kill_switch_is_closed_again() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    block_on(
        world
            .run
            .add_iam_binding(&name, "roles/run.invoker", &Principal("allUsers".into())),
    )
    .expect("bind");
    let plan = world.converge(&request(), at(T0 + 60));
    assert_eq!(ops(&plan), ["remove-killswitch-invoker"]);
    assert!(
        !world
            .run
            .iam_members(&name, "roles/run.invoker")
            .contains(&Principal("allUsers".into()))
    );
}

#[test]
fn a_published_dist_version_is_never_replaced_by_another_build() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let sha_object = |version: &str| zcd_core::ports::ObjectName {
        bucket: dist_bucket(world.number()),
        object: format!("zcd/{version}/zcd-x86_64-unknown-linux-musl.sha256"),
    };
    let sha_text = |version: &str| {
        world
            .objects
            .object(&sha_object(version))
            .map(|object| String::from_utf8(object.bytes).expect("utf-8"))
    };
    let published = dist().info().sha256;
    let plan_with = |binary: &DistBinary, seconds: u64| {
        block_on(plan_init(
            world.ports(),
            &request(),
            &sources(),
            binary,
            &world.plans,
            at(T0 + seconds),
        ))
        .expect("plan")
    };

    // Same version, another build: workflows pin the published sha, so nothing is uploaded.
    let mut rebuilt = dist();
    rebuilt.bytes.extend_from_slice(b" rebuilt");
    let plan = plan_with(&rebuilt, 60);
    assert!(ops(&plan).is_empty(), "{:?}", ops(&plan));
    assert!(plan.stored.is_none());
    let note = plan
        .notes
        .iter()
        .find(|note| note.contains("published build of zcd 0.0.1-alpha.1"))
        .expect("note");
    assert!(note.contains(&published[..12]), "{note}");
    assert!(note.contains(&rebuilt.info().sha256[..12]), "{note}");
    assert!(note.contains("publish it under a new version"), "{note}");
    assert_eq!(
        sha_text("0.0.1-alpha.1"),
        Some(format!("{published}  zcd-x86_64-unknown-linux-musl\n"))
    );

    // A new version is uploaded next to the published one.
    let next = DistBinary {
        version: "0.0.1-alpha.2".into(),
        ..rebuilt.clone()
    };
    let plan = plan_with(&next, 120);
    assert_eq!(ops(&plan), ["upload-dist"]);
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &sources(),
        &next,
        at(T0 + 121),
    ))
    .expect("apply");
    assert_eq!(
        sha_text("0.0.1-alpha.2"),
        Some(format!(
            "{}  zcd-x86_64-unknown-linux-musl\n",
            next.info().sha256
        ))
    );
    assert_eq!(
        sha_text("0.0.1-alpha.1"),
        Some(format!("{published}  zcd-x86_64-unknown-linux-musl\n"))
    );

    // A `.sha256` that names no hash publishes nothing: it is repaired.
    world
        .objects
        .put(&sha_object("0.0.1-alpha.1"), b"garbage\n");
    assert_eq!(ops(&plan_with(&dist(), 180)), ["upload-dist"]);
}

#[test]
fn a_service_disabled_answer_right_after_enabling_is_retried() {
    let world = World::new();
    let plan = world.plan(&request(), at(T0)).expect("plan");
    world.firebase.fail_next(
        |_| true,
        PortError::ServiceDisabled {
            service: "firebase.googleapis.com".into(),
            project: NEW_PROJECT.into(),
        },
    );
    world.apply(&plan, at(T0 + 1)).expect("retried");
    assert!(
        world
            .plan(&request(), at(T0 + 2))
            .expect("plan")
            .stored
            .is_none()
    );
}

#[test]
fn acting_as_a_service_account_created_by_the_same_apply_is_waited_out() {
    let world = World::new();
    let pause = RecordingPause::new();
    let email = format!("zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com");
    let (_, applied) = plan_and_apply_with_pause(&world, &pause, at(T0), || {
        world.run.fail_next(
            |call| matches!(call, RunCall::CreateService { .. }),
            PortError::PermissionDenied {
                message: format!(
                    "Permission 'iam.serviceaccounts.actAs' denied on service account {email} \
                     (or it may not exist)."
                ),
            },
        );
    });
    applied.expect("waited out");
    assert_eq!(pause.pauses().len(), 1, "{:?}", pause.reasons());
    assert!(world.run.service(&killswitch_service(&project())).is_some());
}

/// What the other APIs answered for 10–30 s after a billing link (live test 2026-11-11).
fn billing_disabled() -> PortError {
    PortError::BillingDisabled {
        message: "The billing account for the owning project is disabled in state absent".into(),
    }
}

/// Plans `zcd init` at `now` with `pause` as the pause port, runs `before_apply`, then applies:
/// the plan's steps and the apply result.
fn plan_and_apply_with_pause(
    world: &World,
    pause: &RecordingPause,
    now: SystemTime,
    before_apply: impl FnOnce(),
) -> (Vec<String>, Result<(), InitError>) {
    let ports = InitPorts {
        pause,
        ..world.ports()
    };
    let plan = block_on(plan_init(
        ports,
        &request(),
        &sources(),
        &dist(),
        &world.plans,
        now,
    ))
    .expect("plan");
    before_apply();
    let stored = plan.stored.as_ref().expect("stored");
    let applied = block_on(apply_init(
        ports,
        &world.plans,
        &stored.id,
        None,
        &sources(),
        &dist(),
        now,
    ))
    .map(|_| ());
    (ops(&plan), applied)
}

fn refuse_add_firebase(world: &World, count: u32) {
    for _ in 0..count {
        world.firebase.fail_next(
            |call| matches!(call, FirebaseCall::AddFirebase(_)),
            billing_disabled(),
        );
    }
}

#[test]
fn a_fresh_billing_link_that_has_not_propagated_is_waited_out() {
    let world = World::new();
    let pause = RecordingPause::new();
    // Firebase runs after the link step and answers as if billing were off, twice.
    let (steps, applied) =
        plan_and_apply_with_pause(&world, &pause, at(T0), || refuse_add_firebase(&world, 2));
    assert!(steps.contains(&"link-billing".to_owned()), "{steps:?}");
    applied.expect("retried");
    assert_eq!(pause.pauses(), vec![BILLING_PROPAGATION_PAUSE; 2]);
    assert!(
        pause.reasons()[0].starts_with(&format!("billing of {NEW_PROJECT} is linked, but step ")),
        "{:?}",
        pause.reasons()
    );
    assert!(
        world
            .plan(&request(), at(T0 + 2))
            .expect("plan")
            .stored
            .is_none()
    );
}

#[test]
fn init_billing_retries_run_out_after_18_attempts() {
    let world = World::new();
    let pause = RecordingPause::new();
    let (_, applied) = plan_and_apply_with_pause(&world, &pause, at(T0), || {
        refuse_add_firebase(&world, BILLING_PROPAGATION_ATTEMPTS);
    });
    let err = applied.expect_err("out of attempts");
    assert!(
        matches!(
            &err,
            InitError::Step { source, .. }
                if matches!(**source, InitError::Port(PortError::BillingDisabled { .. }))
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("wait a minute"), "{err}");
    let all = usize::try_from(BILLING_PROPAGATION_ATTEMPTS - 1).expect("small");
    assert_eq!(pause.pauses(), vec![BILLING_PROPAGATION_PAUSE; all]);
    let adds = world
        .firebase
        .calls()
        .iter()
        .filter(|call| matches!(call, FirebaseCall::AddFirebase(_)))
        .count();
    assert_eq!(adds, all + 1);
}

#[test]
fn a_plan_without_a_link_step_retries_billing_disabled() {
    // Billing was linked by an earlier init: a later plan has no link step.
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    block_on(world.run.set_labels(&name, &Labels::new())).expect("drop labels");
    let pause = RecordingPause::new();
    let (steps, applied) = plan_and_apply_with_pause(&world, &pause, at(T0 + 60), || {
        for _ in 0..2 {
            world.run.fail_next(
                |call| matches!(call, RunCall::SetLabels { .. }),
                billing_disabled(),
            );
        }
    });
    assert_eq!(steps, ["set-killswitch-level-label"]);
    applied.expect("retried");
    assert_eq!(pause.pauses(), vec![BILLING_PROPAGATION_PAUSE; 2]);
    assert_eq!(
        world
            .run
            .service(&name)
            .expect("service")
            .labels
            .get("zcd-ks-level")
            .map(String::as_str),
        Some("0")
    );
}

#[test]
fn billing_disabled_before_the_link_step_is_not_retried() {
    let world = World::new();
    let pause = RecordingPause::new();
    let (_, applied) = plan_and_apply_with_pause(&world, &pause, at(T0), || {
        world.projects.fail_next(
            |call| matches!(call, ProjectsCall::CreateProject(_)),
            billing_disabled(),
        );
    });
    let err = applied.expect_err("billing is not linked yet");
    assert!(
        matches!(
            &err,
            InitError::Step { index: 1, source, .. }
                if matches!(**source, InitError::Port(PortError::BillingDisabled { .. }))
        ),
        "{err:?}"
    );
    assert!(pause.pauses().is_empty());
}

#[test]
fn required_apis_never_include_scanning() {
    for api in NEVER_ENABLE {
        assert!(!REQUIRED_APIS.contains(&api));
    }
}

#[test]
fn a_push_subscription_pointing_elsewhere_stops_init() {
    let world = World::new();
    let topic = zcd_core::ports::TopicName {
        project: project(),
        topic: "zcd-ks-budget".into(),
    };
    world.converge(&request(), at(T0));
    // Somebody recreated the subscription with another endpoint.
    let name = zcd_core::ports::SubscriptionName {
        project: project(),
        subscription: "zcd-ks-budget-push".into(),
    };
    let mut world = world;
    world.pubsub = FakePubSub::new();
    block_on(zcd_core::ports::PubSubApi::create_topic(
        &world.pubsub,
        &topic,
        &Labels::new(),
    ))
    .expect("topic");
    block_on(zcd_core::ports::PubSubApi::create_push_subscription(
        &world.pubsub,
        &name,
        &zcd_core::ports::NewPushSubscription {
            topic,
            push: zcd_core::ports::PushConfig {
                endpoint: "https://elsewhere.example.com/".into(),
                oidc_service_account: None,
                oidc_audience: None,
            },
            ack_deadline_seconds: 600,
            message_retention: Duration::from_secs(3600),
            retry_policy: None,
            labels: Labels::new(),
        },
    ))
    .expect("subscription");
    let err = world.plan(&request(), at(T0 + 60)).expect_err("drift");
    let text = err.to_string();
    assert!(matches!(err, InitError::SubscriptionDrift { .. }), "{text}");
    assert!(
        text.contains("gcloud pubsub subscriptions delete zcd-ks-budget-push"),
        "{text}"
    );
    assert!(world.plans.is_empty());
}

// ---------------------------------------------------------------------------------------------
// First run on a fresh account (quota project only once the project pays)
// ---------------------------------------------------------------------------------------------

/// Which quota mode was active when (counts of the fakes' calls at each switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Bootstrap,
    Project,
}

#[derive(Debug, Clone, Copy)]
struct Switch {
    mode: Mode,
    projects: usize,
    billing: usize,
    service_usage: usize,
    budgets: usize,
}

/// Records every quota switch together with how many calls each fake had seen by then.
struct QuotaProbe<'a> {
    world: &'a World,
    switches: std::sync::Mutex<Vec<Switch>>,
}

impl<'a> QuotaProbe<'a> {
    fn new(world: &'a World) -> Self {
        Self {
            world,
            switches: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn record(&self, mode: Mode) {
        let switch = Switch {
            mode,
            projects: self.world.projects.calls().len(),
            billing: self.world.billing.calls().len(),
            service_usage: self.world.service_usage.calls().len(),
            budgets: self.world.budgets.calls().len(),
        };
        self.switches.lock().expect("lock").push(switch);
    }

    /// Mode in effect for the `index`-th call of a fake (`count` picks that fake's counter).
    fn mode_at(&self, index: usize, count: impl Fn(&Switch) -> usize) -> Mode {
        self.switches
            .lock()
            .expect("lock")
            .iter()
            .filter(|switch| count(switch) <= index)
            .last()
            .map_or(Mode::Bootstrap, |switch| switch.mode)
    }

    fn modes<C: Clone>(&self, calls: &[C], count: impl Fn(&Switch) -> usize) -> Vec<(C, Mode)> {
        calls
            .iter()
            .enumerate()
            .map(|(index, call)| (call.clone(), self.mode_at(index, &count)))
            .collect()
    }
}

impl QuotaScope for QuotaProbe<'_> {
    fn bootstrap(&self) {
        self.record(Mode::Bootstrap);
    }

    fn use_project(&self, project: &ProjectId) {
        assert_eq!(
            project, &self.world.target,
            "the quota project is the target"
        );
        self.record(Mode::Project);
    }
}

#[test]
fn bootstrap_on_a_fresh_account_uses_no_quota_project_until_the_project_can_be_one() {
    let world = World::new();
    let probe = QuotaProbe::new(&world);
    let ports = InitPorts {
        quota: &probe,
        ..world.ports()
    };
    let plan = block_on(plan_init(
        ports,
        &request(),
        &sources(),
        &dist(),
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        ports,
        &world.plans,
        &stored.id,
        None,
        &sources(),
        &dist(),
        at(T0 + 30),
    ))
    .expect("apply");

    // Search → none → create → bootstrap APIs: without a quota project; everything after the
    // bootstrap APIs are on bills the new project.
    let projects = probe.modes(&world.projects.calls(), |s| s.projects);
    assert!(matches!(
        projects.first(),
        Some((ProjectsCall::SearchByLabel { .. }, Mode::Bootstrap))
    ));
    let created = projects
        .iter()
        .position(|(call, _)| matches!(call, ProjectsCall::CreateProject(_)))
        .expect("created");
    for (call, mode) in &projects[..=created] {
        assert_eq!(*mode, Mode::Bootstrap, "{call:?}");
    }
    for (call, mode) in &projects[created + 1..] {
        assert_eq!(*mode, Mode::Project, "{call:?}");
    }
    // Service Usage: the bootstrap APIs without a quota project, the rest with the project.
    let enables: Vec<_> = probe
        .modes(&world.service_usage.calls(), |s| s.service_usage)
        .into_iter()
        .filter(|(call, _)| matches!(call, ServiceUsageCall::BatchEnable { .. }))
        .map(|(_, mode)| mode)
        .collect();
    assert_eq!(enables, [Mode::Bootstrap, Mode::Project]);
    // Billing is linked without a quota project: a project created minutes ago cannot
    // be one yet (live, 2026-11-11).
    let billing = probe.modes(&world.billing.calls(), |s| s.billing);
    assert!(
        billing.iter().any(
            |(call, mode)| matches!(call, BillingCall::LinkBilling { .. })
                && *mode == Mode::Bootstrap
        ),
        "{billing:?}"
    );
    assert!(
        billing
            .iter()
            .filter(|(call, _)| matches!(call, BillingCall::ListBillingAccounts))
            .all(|(_, mode)| *mode == Mode::Bootstrap),
        "{billing:?}"
    );
    // The Budgets API never runs without a quota project.
    let budgets = probe.modes(&world.budgets.calls(), |s| s.budgets);
    assert!(!budgets.is_empty());
    assert!(
        budgets.iter().all(|(_, mode)| *mode == Mode::Project),
        "{budgets:?}"
    );

    // A second run starts in bootstrap mode and switches as soon as it sees billing.
    probe.switches.lock().expect("lock").clear();
    world.projects.clear_calls();
    let again = block_on(plan_init(
        ports,
        &request(),
        &sources(),
        &dist(),
        &world.plans,
        at(T0 + 60),
    ))
    .expect("plan");
    assert!(again.stored.is_none(), "0 changes");
    let after: Vec<_> = probe.modes(&world.projects.calls(), |s| s.projects);
    assert!(
        after
            .iter()
            .any(|(call, mode)| matches!(call, ProjectsCall::GetIamPolicy(_))
                && *mode == Mode::Project),
        "{after:?}"
    );
}

/// A zcd host made outside zcd: linked to billing, with the Cloud Billing API off in it.
fn linked_host_with_billing_api_off() -> World {
    let mut world = World::with_billing(
        FakeBilling::new()
            .with_account(account(ACCOUNT, true))
            .with_link(BillingInfo {
                project: project(),
                account: Some(BillingAccountId(ACCOUNT.into())),
                enabled: true,
            }),
    );
    world.projects = FakeProjects::new().with_project(Project {
        id: project(),
        number: ProjectNumber(424_242),
        display_name: "zcd".into(),
        labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    });
    world.service_usage = FakeServiceUsage::new().with_enabled(
        &project(),
        &[
            "cloudresourcemanager.googleapis.com",
            "serviceusage.googleapis.com",
        ],
    );
    world
}

#[test]
fn billing_is_read_while_its_api_is_off_in_the_project() {
    // Was: billing_info was read only with cloudbilling on, so a linked project showed "link".
    let world = linked_host_with_billing_api_off();
    let probe = QuotaProbe::new(&world);
    let ports = InitPorts {
        quota: &probe,
        ..world.ports()
    };
    let plan = block_on(plan_init(
        ports,
        &request(),
        &sources(),
        &dist(),
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    assert!(
        !ops(&plan).contains(&"link-billing".to_owned()),
        "{:?}",
        ops(&plan)
    );
    assert!(plan.spec.changes.iter().any(|change| matches!(
        change,
        InitChange::EnableApis { services } if services.contains(&"cloudbilling.googleapis.com".to_owned())
    )));
    // getBillingInfo needs no quota project: asked without one while the API is off.
    let billing = probe.modes(&world.billing.calls(), |s| s.billing);
    assert!(
        billing
            .iter()
            .any(|(call, mode)| matches!(call, BillingCall::BillingInfo(_))
                && *mode == Mode::Bootstrap),
        "{billing:?}"
    );
}

#[test]
fn an_unreadable_billing_info_is_unknown_not_unlinked() {
    let world = linked_host_with_billing_api_off();
    world.billing.fail_next(
        |call| matches!(call, BillingCall::BillingInfo(_)),
        PortError::Unavailable {
            message: "503 from getBillingInfo".into(),
        },
    );
    let plan = world.plan(&request(), at(T0)).expect("plan");
    let link = plan
        .spec
        .changes
        .iter()
        .find(|change| matches!(change, InitChange::LinkBilling { .. }))
        .expect("link step");
    assert_eq!(
        link,
        &InitChange::LinkBilling {
            account: ACCOUNT.into(),
            unknown: true
        }
    );
    let line = plan.spec.describe(link);
    assert!(
        line.starts_with("billing state unknown → link billing account …-0000 (")
            && line.contains("idempotent"),
        "{line}"
    );
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("could not be read") && n.contains("503 from getBillingInfo")),
        "{:?}",
        plan.notes
    );
    // Readable again at apply: the plan was made on an unknown value, so it is drift; nothing is
    // linked, and the next plan sees the link.
    let err = world.apply(&plan, at(T0 + 30)).expect_err("drift");
    assert!(
        matches!(err, InitError::Apply(ApplyError::Drift { .. })),
        "{err}"
    );
    assert!(
        !world
            .billing
            .calls()
            .iter()
            .any(|call| matches!(call, BillingCall::LinkBilling { .. }))
    );
    let again = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(!ops(&again).contains(&"link-billing".to_owned()));
}

#[test]
fn a_known_link_serialises_the_link_step_as_before() {
    // `unknown` is left out of the plan JSON when false: older plans and digests stay valid.
    let json = serde_json::to_value(InitChange::LinkBilling {
        account: ACCOUNT.into(),
        unknown: false,
    })
    .expect("json");
    assert_eq!(
        json,
        serde_json::json!({"op": "link-billing", "account": ACCOUNT})
    );
}

// ---------------------------------------------------------------------------------------------
// Isolated apps
// ---------------------------------------------------------------------------------------------

const APP: &str = "notes-api";
const ISOLATED_PROJECT: &str = "zcd-notes-api-4f2a1c";

fn isolated_project() -> ProjectId {
    ProjectId::parse(ISOLATED_PROJECT).expect("project id")
}

fn isolated_request() -> InitRequest {
    InitRequest {
        isolated: Some(APP.into()),
        ..request()
    }
}

fn number_of(world: &World, project: &ProjectId) -> ProjectNumber {
    world.projects.project(project).expect("project").number
}

/// Every IAM member string on the project and on its state bucket.
fn members(world: &World, project: &ProjectId) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for policy in [
        world.projects.iam_policy(project),
        world
            .buckets
            .bucket_policy(&format!("zcd-state-{}", number_of(world, project).0)),
    ]
    .into_iter()
    .flatten()
    {
        for binding in policy.bindings {
            out.extend(binding.members.into_iter().map(|member| member.0));
        }
    }
    out
}

#[test]
fn isolated_init_builds_an_own_project_with_its_own_budget_and_kill_switch() {
    let mut world = World::new();
    world.converge(&request(), at(T0));
    world.target = isolated_project();

    let plan = world.plan(&isolated_request(), at(T0 + 60)).expect("plan");
    assert_eq!(plan.spec.project, isolated_project());
    assert_eq!(plan.spec.isolated_app.as_deref(), Some(APP));
    assert!(
        plan.notes
            .iter()
            .any(|note| note.contains("cannot be routed under the shared domain")),
        "{:?}",
        plan.notes
    );
    assert_eq!(ops(&plan)[0], "create-project");
    // Nothing in the plan names the shared project.
    for change in &plan.spec.changes {
        let text = plan.spec.describe(change);
        assert!(!text.contains(NEW_PROJECT), "{text}");
    }
    world.apply(&plan, at(T0 + 90)).expect("apply");

    let created = world
        .projects
        .project(&isolated_project())
        .expect("created");
    assert_eq!(
        created.labels.get("zcd-host").map(String::as_str),
        Some("isolated")
    );
    assert_eq!(created.labels.get("zcd-app").map(String::as_str), Some(APP));
    assert_eq!(created.display_name, "zcd notes-api");
    let iso_number = number_of(&world, &isolated_project());

    // Its own budget (the shared one stays), topic, state and kill switch.
    let budgets = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(ACCOUNT.into())),
    )
    .expect("budgets");
    assert_eq!(budgets.len(), 2);
    let own = budgets
        .iter()
        .find(|b| b.display_name == budget_display_name(&isolated_project()))
        .expect("own budget");
    assert_eq!(own.projects, [iso_number]);
    assert_eq!(
        own.pubsub_topic.as_deref(),
        Some(format!("projects/{ISOLATED_PROJECT}/topics/zcd-ks-budget").as_str())
    );
    assert!(
        world.objects.object(&state_object(iso_number)).is_some(),
        "own state object"
    );
    let ks = world
        .run
        .service(&killswitch_service(&isolated_project()))
        .expect("own kill switch");
    assert_eq!(ks.ingress, Ingress::Internal);

    // The isolated kill-switch SA has roles only on its own project.
    for member in members(&world, &project()) {
        assert!(
            !member.contains(ISOLATED_PROJECT),
            "shared project binding {member}"
        );
    }
    for member in members(&world, &isolated_project()) {
        assert!(!member.contains(NEW_PROJECT), "isolated binding {member}");
    }
    let iso_ks = Principal(format!(
        "serviceAccount:zcd-killswitch@{ISOLATED_PROJECT}.iam.gserviceaccount.com"
    ));
    let iso_policy = world
        .projects
        .iam_policy(&isolated_project())
        .expect("policy");
    assert!(iso_policy.has_member(
        &format!("projects/{ISOLATED_PROJECT}/roles/zcdKillswitch"),
        &iso_ks
    ));
    // The same pair for previews as the shared host: its own runtime account (the kill switch
    // may act as it) and its own image repository.
    let iso_preview = ServiceAccountName {
        project: isolated_project(),
        account_id: "zcd-run-preview".into(),
    };
    assert!(
        world
            .iam
            .account_policy(&iso_preview)
            .expect("policy")
            .has_member("roles/iam.serviceAccountUser", &iso_ks)
    );
    assert!(
        block_on(world.ar.get_repository(&RepositoryName {
            project: isolated_project(),
            location: "europe-west1".into(),
            repository: "zcd-apps-preview".into(),
        }))
        .expect("read")
        .is_some()
    );

    // Both converge to 0 changes; the shared host is still found by its label.
    let again = world.plan(&isolated_request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
    world.target = project();
    let shared = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert_eq!(shared.spec.project, project());
    assert!(shared.stored.is_none(), "{:?}", ops(&shared));
}

fn app_service(project: &ProjectId, name: &str) -> Service {
    Service {
        name: ServiceName {
            project: project.clone(),
            region: "europe-west1".into(),
            service: name.into(),
        },
        ingress: Ingress::All,
        labels: Labels::new(),
        uri: Some(format!("https://{name}.run.app")),
        latest_ready_revision: Some(format!("{name}-00001")),
        scaling: Default::default(),
        traffic: Vec::new(),
        image: Some("europe-west1-docker.pkg.dev/p/zcd-apps/app:1".into()),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

/// The 50 % step as the kill switch of `ks_project` can perform it: it closes every
/// service except itself in each project where its SA holds the custom role. Returns the
/// projects it acted on.
fn enforce_50(world: &World, ks_project: &ProjectId, projects: &[ProjectId]) -> Vec<ProjectId> {
    let member = Principal(format!(
        "serviceAccount:zcd-killswitch@{ks_project}.iam.gserviceaccount.com"
    ));
    let mut acted = Vec::new();
    for project in projects {
        let reach = world.projects.iam_policy(project).is_some_and(|policy| {
            policy.bindings.iter().any(|binding| {
                binding.role.ends_with("/roles/zcdKillswitch") && binding.members.contains(&member)
            })
        });
        if !reach {
            continue;
        }
        let own = killswitch_service(ks_project);
        for service in block_on(world.run.list_services(project)).expect("list") {
            if service.name != own && service.ingress != Ingress::Internal {
                block_on(world.run.set_ingress(&service.name, Ingress::Internal)).expect("close");
            }
        }
        acted.push(project.clone());
    }
    acted
}

#[test]
fn enforcement_in_the_isolated_project_changes_no_shared_service() {
    let mut world = World::new();
    world.converge(&request(), at(T0));
    world.target = isolated_project();
    world.converge(&isolated_request(), at(T0 + 60));
    for (project, name) in [
        (project(), "blog-a"),
        (project(), "blog-b"),
        (isolated_project(), APP),
    ] {
        world.run.insert_service(app_service(&project, name));
    }
    let before: Vec<_> = block_on(world.run.list_services(&project())).expect("list");

    let acted = enforce_50(
        &world,
        &isolated_project(),
        &[project(), isolated_project()],
    );
    assert_eq!(
        acted,
        [isolated_project()],
        "no reach into the shared project"
    );
    let after: Vec<_> = block_on(world.run.list_services(&project())).expect("list");
    assert_eq!(before, after, "shared services unchanged");
    let app = world
        .run
        .service(&app_service(&isolated_project(), APP).name)
        .expect("app");
    assert_eq!(app.ingress, Ingress::Internal);
}

#[test]
fn isolated_project_choice_and_refusals() {
    let base = Project {
        id: isolated_project(),
        number: ProjectNumber(515_151),
        display_name: "zcd".into(),
        labels: Labels::new(),
        state: ProjectState::Active,
        parent: None,
        etag: Some("e1".into()),
    };
    let labelled = |id: &str, labels: &[(&str, &str)]| Project {
        id: ProjectId::parse(id).expect("id"),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..base.clone()
    };
    let with_project = |id: &str| InitRequest {
        project: Some(ProjectId::parse(id).expect("id")),
        ..isolated_request()
    };

    let mut world = World::new();
    world.projects = FakeProjects::new()
        .with_project(labelled(
            "zcd-home-abcdef",
            &[("zcd-host", "shared"), ("zcd-region", "europe-west1")],
        ))
        .with_project(labelled(
            "zcd-other-app-111111",
            &[("zcd-host", "isolated"), ("zcd-app", "other-app")],
        ))
        .with_project(labelled("zcd-ks-test-5e6f70", &[("zcd-purpose", "test")]))
        .with_project(labelled(
            "zcd-notes-api-222222",
            &[("zcd-host", "isolated"), ("zcd-app", APP)],
        ));

    // Found by zcd-app + zcd-host=isolated.
    let found = world.plan(&isolated_request(), at(T0)).expect("plan");
    assert_eq!(found.spec.project.as_str(), "zcd-notes-api-222222");
    // A test project can host an isolated app.
    let test = world
        .plan(&with_project("zcd-ks-test-5e6f70"), at(T0))
        .expect("test project");
    assert_eq!(
        test.spec.changes.first(),
        Some(&InitChange::MergeProjectLabels {
            set: [
                ("zcd-app".to_owned(), APP.to_owned()),
                ("zcd-host".to_owned(), "isolated".to_owned()),
                ("zcd-region".to_owned(), "europe-west1".to_owned()),
            ]
            .into()
        })
    );
    assert_eq!(
        test.spec.changes.last(),
        Some(&InitChange::MergeProjectLabels {
            set: mirror_labels("off")
        })
    );
    for (id, why) in [
        ("zcd-home-abcdef", "shared host"),
        ("zcd-other-app-111111", "app `other-app`"),
    ] {
        let err = world.plan(&with_project(id), at(T0)).expect_err(id);
        assert!(
            matches!(&err, InitError::ForeignProject { reason, .. } if reason.contains(why)),
            "{err}"
        );
    }
    let bad = InitRequest {
        isolated: Some("Notes_API".into()),
        ..request()
    };
    assert!(matches!(
        world.plan(&bad, at(T0)),
        Err(InitError::Invalid(_))
    ));

    world.projects = FakeProjects::new()
        .with_project(labelled(
            "zcd-notes-api-222222",
            &[("zcd-host", "isolated"), ("zcd-app", APP)],
        ))
        .with_project(labelled(
            "zcd-notes-api-333333",
            &[("zcd-host", "isolated"), ("zcd-app", APP)],
        ));
    assert!(matches!(
        world.plan(&isolated_request(), at(T0)),
        Err(InitError::SeveralIsolated { .. })
    ));

    // Long app names are cut so the new ID stays within 30 characters.
    let long = InitRequest {
        isolated: Some("a-very-long-application-name".into()),
        ..request()
    };
    let fresh = World::new().plan(&long, at(T0)).expect("plan");
    assert_eq!(
        fresh.spec.project.as_str(),
        "zcd-a-very-long-applica-4f2a1c"
    );
}

#[test]
fn a_used_up_project_quota_explains_the_fix() {
    let mut world = World::new();
    world.target = isolated_project();
    let plan = world.plan(&isolated_request(), at(T0)).expect("plan");
    world.projects.fail_next(
        |call| matches!(call, ProjectsCall::CreateProject(_)),
        PortError::QuotaExceeded {
            message: "Project creation quota exceeded".into(),
        },
    );
    let text = world
        .apply(&plan, at(T0 + 1))
        .expect_err("quota")
        .to_string();
    assert!(text.contains("step 1/"), "{text}");
    assert!(text.contains(PROJECT_QUOTA_URL), "{text}");
    assert!(text.contains("gcloud projects delete"), "{text}");
}

// ---------------------------------------------------------------------------------------------
// Kill-switch template drift and the musl-only dist binary
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_switch_template_drift_is_rewritten_without_touching_ingress() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    world.run.simulate_template_change(&name, |template| {
        template.max_instances = 3;
        template.concurrency = Some(80);
        template.request_timeout = Some(Duration::from_secs(300));
        template.service_account = "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into();
        template.env.clear();
    });
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert_eq!(ops(&plan), ["update-killswitch-template"]);
    let InitChange::UpdateKillswitchTemplate { differences } = &plan.spec.changes[0] else {
        panic!("{:?}", plan.spec.changes);
    };
    let text = differences.join("; ");
    for needle in [
        "max instances 3 → 1",
        "concurrency 80 → 1",
        "timeout 300 s → 600 s",
        "service account zcd-run@",
        "env <none> → ZCD_STATE_BUCKET=zcd-state-",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    world.run.clear_calls();
    world.apply(&plan, at(T0 + 90)).expect("apply");
    let calls = world.run.calls();
    assert!(
        calls.iter().any(
            |call| matches!(call, RunCall::UpdateTemplate { traffic, .. } if traffic.is_empty())
        ),
        "{calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|call| matches!(call, RunCall::SetIngress { .. })),
        "{calls:?}"
    );
    let template = world.run.template(&name).expect("template");
    assert_eq!(template.max_instances, 1);
    assert_eq!(template.concurrency, Some(1));
    assert!(
        world
            .plan(&request(), at(T0 + 120))
            .expect("plan")
            .stored
            .is_none()
    );
}

#[test]
fn kill_switch_instances_kept_at_the_service_level_are_planned_away() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    world.run.simulate_scaling_change(
        &name,
        zcd_core::ports::ServiceScaling {
            min_instances: 1,
            ..Default::default()
        },
    );
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert_eq!(ops(&plan), ["update-killswitch-template"]);
    let InitChange::UpdateKillswitchTemplate { differences } = &plan.spec.changes[0] else {
        panic!("{:?}", plan.spec.changes);
    };
    assert_eq!(
        differences,
        &["service-level scaling automatic, min 1 → automatic, min 0".to_owned()]
    );
    world.apply(&plan, at(T0 + 90)).expect("apply");
    let service = world.run.service(&name).expect("service");
    assert_eq!(service.scaling.always_on(), 0);
    // A service-level maximum alone keeps nothing running: no change.
    world.run.simulate_scaling_change(
        &name,
        zcd_core::ports::ServiceScaling {
            max_instances: Some(20),
            ..Default::default()
        },
    );
    assert!(
        world
            .plan(&request(), at(T0 + 120))
            .expect("plan")
            .stored
            .is_none()
    );
}

#[test]
fn a_zcd_that_is_not_the_musl_build_skips_the_dist_upload_with_a_warning() {
    let world = World::new();
    let gnu = DistBinary {
        target: "x86_64-unknown-linux-gnu".into(),
        ..dist()
    };
    let plan = block_on(plan_init(
        world.ports(),
        &request(),
        &sources(),
        &gnu,
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    assert!(!ops(&plan).contains(&"upload-dist".to_owned()));
    let warning = plan
        .notes
        .iter()
        .find(|note| note.starts_with("warning: this zcd is a x86_64-unknown-linux-gnu build"))
        .expect("warning");
    assert!(
        warning.contains("zcd/0.0.1-alpha.1/zcd-x86_64-unknown-linux-musl"),
        "{warning}"
    );
    assert!(warning.contains("missing"), "{warning}");
    // It names the way out on macOS: the musl build through ZCD_DIST_BINARY.
    assert!(warning.contains("ZCD_DIST_BINARY"), "{warning}");
    let stored = plan.stored.as_ref().expect("stored");
    block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &sources(),
        &gnu,
        at(T0 + 30),
    ))
    .expect("apply");
    let binary = zcd_core::ports::ObjectName {
        bucket: dist_bucket(world.number()),
        object: "zcd/0.0.1-alpha.1/zcd-x86_64-unknown-linux-musl".into(),
    };
    assert_eq!(
        world.buckets.object_bytes(&binary),
        None,
        "nothing uploaded"
    );
    // 0 changes stays reachable with a non-musl build.
    let again = block_on(plan_init(
        world.ports(),
        &request(),
        &sources(),
        &gnu,
        &world.plans,
        at(T0 + 60),
    ))
    .expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
}

// ---------------------------------------------------------------------------------------------
// Review fixes: never relink a tripped project, lost state, consent binding,
// edited plans, template drift, push retry, quota and budgets
// ---------------------------------------------------------------------------------------------

const NOV: &str = "2026-11-01T07:00:00Z";

/// Converged with the hard stop on, then the kill switch tripped at `level` with intent
/// `status`; billing unlinked when `unlinked`.
fn tripped_world(level: TripLevel, status: &str, unlinked: bool) -> World {
    let world = World::new();
    world.converge(
        &InitRequest {
            accept_hard_stop: Some(project()),
            ..request()
        },
        at(T0),
    );
    let object = state_object(world.number());
    let stored = world.objects.object(&object).expect("state");
    let mut state: serde_json::Value = serde_json::from_slice(&stored.bytes).expect("json");
    state["trip_level"] = level.as_u8().into();
    state["trip_interval"] = NOV.into();
    state["last_interval_seen"] = NOV.into();
    state["tripped_at"] = "2026-11-20T10:02:11Z".into();
    state["trip_key"] = format!("{NOV}/{}", level.as_u8()).into();
    state["intent"] = serde_json::json!({
        "billing_account": format!("billingAccounts/{ACCOUNT}"),
        "services": {},
        "sites": {},
        "status": status,
        "unlink_requested_at": if status == "acting" {
            serde_json::Value::Null
        } else {
            "2026-11-21T08:15:00Z".into()
        },
        "vms": [],
    });
    let state = KsState::parse(state.to_string().as_bytes()).expect("valid tripped state");
    world
        .objects
        .put(&object, &state.to_canonical_bytes().expect("encode"));
    block_on(world.run.set_labels(
        &killswitch_service(&project()),
        &[("zcd-ks-level".to_owned(), level.label().to_owned())].into(),
    ))
    .expect("mirror");
    if unlinked {
        world.billing.simulate_unlink(&project());
    }
    world
}

#[test]
fn init_never_links_billing_again_under_a_trip() {
    // The kill switch unlinked billing at 100 % (intent done): revive's job, not init's.
    let world = tripped_world(TripLevel::L100, "done", true);
    world.billing.clear_calls();
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::RelinkRefused { .. }), "{text}");
    assert!(
        text.contains("zcd revive --project zcd-home-4f2a1c"),
        "{text}"
    );
    assert!(text.contains("intent done"), "{text}");
    assert!(world.plans.is_empty());
    assert!(
        !world
            .billing
            .calls()
            .iter()
            .any(|c| matches!(c, BillingCall::LinkBilling { .. }))
    );
    // Unlinking under way, or a 50 % trip with billing unlinked by hand: refused too.
    for (level, status) in [(TripLevel::L100, "unlinking"), (TripLevel::L50, "acting")] {
        let world = tripped_world(level, status, true);
        let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
        assert!(matches!(err, InitError::RelinkRefused { .. }), "{err}");
    }
    // Billing still linked at 50 %: init converges without touching billing.
    let linked = tripped_world(TripLevel::L50, "acting", false);
    let plan = linked.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(
        !ops(&plan).contains(&"link-billing".to_owned()),
        "{:?}",
        ops(&plan)
    );
}

#[test]
fn an_unreadable_state_with_billing_off_is_not_relinked() {
    // After an unlink GCS refuses the owner too: the state cannot be known, so no link.
    let world = World::new();
    world.converge(&request(), at(T0));
    world.billing.simulate_unlink(&project());
    let object = state_object(world.number());
    world.objects.fail_next(
        move |call| matches!(call, zcd_testkit::StateCall::Read(read) if *read == object),
        PortError::PermissionDenied {
            message: "The billing account for the owning project is disabled".into(),
        },
    );
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::RelinkRefused { .. }), "{text}");
    assert!(text.contains("cannot be read"), "{text}");

    // Billing unlinked by a person, state readable and not tripped: init links it again.
    let plan = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert_eq!(ops(&plan), ["link-billing"]);
}

#[test]
fn a_billing_disabled_state_read_with_billing_off_is_not_relinked() {
    // The same refusal as above, as the adapter classifies it now (BillingDisabled).
    let world = World::new();
    world.converge(&request(), at(T0));
    world.billing.simulate_unlink(&project());
    let object = state_object(world.number());
    world.objects.fail_next(
        move |call| matches!(call, zcd_testkit::StateCall::Read(read) if *read == object),
        billing_disabled(),
    );
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::RelinkRefused { .. }), "{text}");
    assert!(text.contains("cannot be read"), "{text}");
}

#[test]
fn a_lost_state_under_tripped_mirrors_is_not_recreated() {
    let mut world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    // The state object is gone; the kill switch had tripped.
    world.objects = zcd_testkit::FakeStateStore::new();
    block_on(world.run.set_labels(
        &name,
        &[("zcd-ks-level".to_owned(), "50".to_owned())].into(),
    ))
    .expect("mirror");
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::StateLost { .. }), "{text}");
    assert!(text.contains("zcd-ks-level=50"), "{text}");
    // How the state comes back, and how to hurry it in a test project.
    assert!(text.contains("next budget message"), "{text}");
    assert!(
        text.contains(&format!(
            "`zcd killswitch test --level 50 --project {NEW_PROJECT}` (with the plugin, Claude Code asks first)"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "`zcd doctor --repair-state --project {NEW_PROJECT}` (with the plugin, Claude Code asks first)"
        )),
        "{text}"
    );

    // Mirror back at 0, but a service still carries its prior ingress.
    block_on(
        world
            .run
            .set_labels(&name, &[("zcd-ks-level".to_owned(), "0".to_owned())].into()),
    )
    .expect("mirror");
    let mut closed = app_service(&project(), "blog");
    closed.ingress = Ingress::Internal;
    closed.labels = [("zcd-prev-ingress".to_owned(), "all".to_owned())].into();
    world.run.insert_service(closed);
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::StateLost { .. }), "{text}");
    assert!(text.contains("services/blog"), "{text}");

    // Only a prior service-level scaling mirror (the service was internal already): a trip too.
    let mut kept = app_service(&project(), "blog");
    kept.ingress = Ingress::Internal;
    kept.labels = [(
        "zcd-prev-scaling".to_owned(),
        "manual-min0-manual3".to_owned(),
    )]
    .into();
    world.run.insert_service(kept);
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::StateLost { .. }), "{text}");
    assert!(
        text.contains("1 service(s) carry the zcd-prev-scaling mirror"),
        "{text}"
    );
    assert!(!text.contains("zcd-prev-ingress mirror"), "{text}");

    // No mirror shows a trip: a fresh state is written.
    world.run.insert_service(app_service(&project(), "blog"));
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(
        ops(&plan).contains(&"create-state".to_owned()),
        "{:?}",
        ops(&plan)
    );
}

#[test]
fn a_lost_state_without_a_kill_switch_names_the_commands_to_put_services_back() {
    // Nothing can rebuild the state, so waiting is no way out.
    let mut world = World::new();
    world.converge(&request(), at(T0));
    world.objects = zcd_testkit::FakeStateStore::new();
    block_on(world.run.delete_service(&killswitch_service(&project()))).expect("deleted");
    let mut closed = app_service(&project(), "blog");
    closed.ingress = Ingress::Internal;
    closed.labels = [("zcd-prev-ingress".to_owned(), "all".to_owned())].into();
    world.run.insert_service(closed);
    let mut lb = app_service(&project(), "notes");
    lb.ingress = Ingress::Internal;
    lb.labels = [(
        "zcd-prev-ingress".to_owned(),
        "internal-and-cloud-load-balancing".to_owned(),
    )]
    .into();
    world.run.insert_service(lb);
    // Both mirrors on one service, only the scaling one on another.
    let mut warm = app_service(&project(), "api");
    warm.ingress = Ingress::Internal;
    warm.labels = [
        ("zcd-prev-ingress".to_owned(), "all".to_owned()),
        ("zcd-prev-scaling".to_owned(), "auto-min2-max20".to_owned()),
    ]
    .into();
    world.run.insert_service(warm);
    let mut manual = app_service(&project(), "worker");
    manual.ingress = Ingress::Internal;
    manual.labels = [(
        "zcd-prev-scaling".to_owned(),
        "manual-min0-manual3".to_owned(),
    )]
    .into();
    world.run.insert_service(manual);
    let err = world.plan(&request(), at(T0 + 60)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, InitError::StateLost { .. }), "{text}");
    assert!(
        text.contains("The kill-switch service zcd-killswitch does not exist"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "\n  gcloud run services update api --region europe-west1 --project {NEW_PROJECT} \
             --ingress all --scaling auto --min 2 --max 20 \
             --remove-labels zcd-prev-ingress,zcd-prev-scaling"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "\n  gcloud run services update worker --region europe-west1 --project {NEW_PROJECT} \
             --scaling 3 --remove-labels zcd-prev-scaling"
        )),
        "{text}"
    );
    assert!(!text.contains("next budget message"), "{text}");
    assert!(
        text.contains(&format!(
            "\n  gcloud run services update blog --region europe-west1 --project {NEW_PROJECT} \
             --ingress all --remove-labels zcd-prev-ingress"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "\n  gcloud run services update notes --region europe-west1 --project {NEW_PROJECT} \
             --ingress internal-and-cloud-load-balancing --remove-labels zcd-prev-ingress"
        )),
        "{text}"
    );
}

#[test]
fn a_state_bound_to_another_project_is_refused() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let object = state_object(world.number());
    let stored = world.objects.object(&object).expect("state");
    let mut state = KsState::parse(&stored.bytes).expect("state");
    state.hard_stop.project_id = "zcd-other-123456".into();
    world
        .objects
        .put(&object, &state.to_canonical_bytes().expect("encode"));
    for request in [
        request(),
        InitRequest {
            accept_hard_stop: Some(project()),
            ..request()
        },
    ] {
        let err = world.plan(&request, at(T0 + 60)).expect_err("refused");
        assert!(matches!(err, InitError::HardStopProject { .. }), "{err}");
        assert!(err.to_string().contains("zcd-other-123456"), "{err}");
    }
}

#[test]
fn the_hard_stop_of_a_graduated_project_is_not_turned_on_by_init() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let object = state_object(world.number());
    let stored = world.objects.object(&object).expect("state");
    let mut state = KsState::parse(&stored.bytes).expect("state");
    assert_eq!(state.hard_stop.mode, HardStopMode::Off);
    state.set_graduate(Some(GraduateState {
        app: "notes".into(),
        ceiling: "10".parse().expect("amount"),
        currency: "EUR".into(),
        fixed_monthly: "8".parse().expect("amount"),
        on_ceiling: OnCeiling::Stop,
        budget_id: "budget-1".into(),
        prices_sha256: "ab".repeat(32),
        ceiling_alert: None,
    }));
    world
        .objects
        .put(&object, &state.to_canonical_bytes().expect("encode"));
    let err = world
        .plan(
            &InitRequest {
                accept_hard_stop: Some(project()),
                ..request()
            },
            at(T0 + 60),
        )
        .expect_err("refused");
    assert!(matches!(err, InitError::HardStopGraduated { .. }), "{err}");
    let text = err.to_string();
    assert!(text.contains("graduated app notes"), "{text}");
    assert!(
        text.contains("zcd graduate --accept-hard-stop=notes"),
        "{text}"
    );
    // Without the consent flag init leaves the hard stop alone and plans as usual.
    world.plan(&request(), at(T0 + 60)).expect("plans");
}

/// Stores `edit`ed copy of `plan` under a fresh id, the way someone editing the plan file and
/// recomputing its id would (the snapshot is the live one, so only the change check can stop it).
fn tampered(world: &World, plan: &InitPlan, edit: impl FnOnce(&mut Vec<InitChange>)) -> String {
    let mut spec = plan.spec.clone();
    edit(&mut spec.changes);
    let body = PlanBody::Init(Box::new(spec));
    let snapshot = block_on(zcd_core::plan::CurrentState::snapshot(
        &zcd_core::reconcile::init::InitState::new(world.ports()),
        &project(),
        &body,
    ))
    .expect("snapshot");
    let stored = zcd_core::plan::store_plan(&project(), body, snapshot, &world.plans, at(T0))
        .expect("stored");
    let err = block_on(apply_init(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        &sources(),
        &dist(),
        at(T0 + 1),
    ))
    .expect_err("an edited plan is refused");
    assert!(matches!(err, InitError::PlanRejected(_)), "{err:?}");
    err.to_string()
}

#[test]
fn an_edited_plan_cannot_grant_other_roles_or_run_another_image() {
    let world = World::new();
    let plan = world.plan(&request(), at(T0)).expect("plan");
    let ks = format!("serviceAccount:zcd-killswitch@{NEW_PROJECT}.iam.gserviceaccount.com");
    let text = tampered(&world, &plan, |changes| {
        changes.push(InitChange::GrantProjectRole {
            role: "roles/owner".into(),
            member: ks.clone(),
        });
    });
    assert!(text.contains("roles/owner"), "{text}");
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::GrantServiceAccountRole {
            account_id: "zcd-run".into(),
            role: "roles/iam.serviceAccountTokenCreator".into(),
            member: "user:attacker@example.com".into(),
        });
    });
    tampered(&world, &plan, |changes| {
        for change in changes.iter_mut() {
            if let InitChange::BuildImage { image }
            | InitChange::CreateKillswitchService { image, .. } = change
            {
                *image = "docker.io/someone/else:latest".into();
            }
        }
    });
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::EnableApis {
            services: vec!["containerscanning.googleapis.com".into()],
        });
    });
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::UpdateCiRole {
            add: ["resourcemanager.projects.setIamPolicy".to_owned()].into(),
            remove: BTreeSet::new(),
            stage: None,
        });
    });
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::UpdateBudget {
            budget: "billingAccounts/111111-111111-111111/budgets/theirs".into(),
            differences: Vec::new(),
        });
    });
    tampered(&world, &plan, |changes| {
        changes.insert(
            0,
            InitChange::MergeProjectLabels {
                set: [("zcd-hard-stop".to_owned(), "on".to_owned())].into(),
            },
        );
    });
    // Nothing was executed; the untouched plan still applies.
    assert!(world.projects.project(&project()).is_none());
    world
        .apply(&plan, at(T0 + 2))
        .expect("the real plan applies");
}

#[test]
fn the_ci_role_is_brought_back_to_its_one_permission_and_a_deleted_one_stops_init() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = zcd_core::reconcile::init::ci_role_name(&project());
    // Someone widened it by hand.
    let role = world.iam.role(&name).expect("CI role");
    block_on(world.iam.update_custom_role(
        &name,
        &zcd_core::ports::CustomRoleSpec {
            permissions: BTreeSet::from([
                "resourcemanager.projects.get".to_owned(),
                "resourcemanager.projects.getIamPolicy".to_owned(),
            ]),
            ..role.spec.clone()
        },
        role.etag.as_deref(),
    ))
    .expect("widened");
    let plan = world.converge(&request(), at(T0 + 60));
    assert_eq!(ops(&plan), ["update-ci-role"]);
    assert_eq!(
        plan.spec.describe(&plan.spec.changes[0]),
        "update custom role zcdCiDeploy: add [], remove [resourcemanager.projects.getIamPolicy]"
    );
    assert_eq!(
        world.iam.role(&name).expect("CI role").spec.permissions,
        BTreeSet::from(["resourcemanager.projects.get".to_owned()])
    );
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));

    // Deleted: its ID stays reserved, so init names the undelete command instead.
    world.iam.simulate_role_deleted(&name);
    let err = world.plan(&request(), at(T0 + 180)).expect_err("refused");
    assert!(
        err.to_string()
            .contains("gcloud iam roles undelete zcdCiDeploy --project"),
        "{err}"
    );
}

#[test]
fn custom_roles_at_another_launch_stage_are_put_back_to_ga() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let ci = zcd_core::reconcile::init::ci_role_name(&project());
    let ks = zcd_core::ports::CustomRoleName {
        project: project(),
        role_id: "zcdKillswitch".into(),
    };
    for role in [&ci, &ks] {
        assert_eq!(world.iam.role(role).expect("role").stage, "GA");
    }
    // A DISABLED role grants nothing; ALPHA is what IAM reports when the stage is left out.
    world.iam.simulate_role_stage(&ci, "DISABLED");
    world.iam.simulate_role_stage(&ks, "ALPHA");
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert_eq!(ops(&plan), ["update-custom-role", "update-ci-role"]);
    let described: Vec<String> = plan
        .spec
        .changes
        .iter()
        .map(|change| plan.spec.describe(change))
        .collect();
    assert_eq!(
        described,
        [
            "update custom role zcdKillswitch: add [], remove []; launch stage ALPHA → GA",
            "update custom role zcdCiDeploy: add [], remove []; launch stage DISABLED → GA",
        ]
    );
    world.converge(&request(), at(T0 + 60));
    for role in [&ci, &ks] {
        assert_eq!(world.iam.role(role).expect("role").stage, "GA");
    }
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
}

#[test]
fn warm_instances_memory_and_cpu_drift_is_rewritten() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let name = killswitch_service(&project());
    world.run.simulate_template_change(&name, |template| {
        template.min_instances = 1;
        template.memory = "2Gi".into();
        template.cpu = 2;
    });
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert_eq!(ops(&plan), ["update-killswitch-template"]);
    let InitChange::UpdateKillswitchTemplate { differences } = &plan.spec.changes[0] else {
        panic!("{:?}", plan.spec.changes);
    };
    let text = differences.join("; ");
    for needle in ["min instances 1 → 0", "memory 2Gi → 512Mi", "cpu 2 → 1"] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    world.apply(&plan, at(T0 + 61)).expect("apply");
    let template = world.run.template(&name).expect("template");
    assert_eq!(
        (
            template.min_instances,
            template.memory.as_str(),
            template.cpu
        ),
        (0, "512Mi", 1)
    );
    assert!(
        world
            .plan(&request(), at(T0 + 120))
            .expect("plan")
            .stored
            .is_none()
    );
}

/// A converged world whose push subscription was made outside zcd with `edit` applied.
fn world_with_subscription(edit: impl FnOnce(&mut zcd_core::ports::Subscription)) -> World {
    let mut world = World::new();
    world.converge(&request(), at(T0));
    let name = SubscriptionName {
        project: project(),
        subscription: "zcd-ks-budget-push".into(),
    };
    let mut subscription = world.pubsub.subscription(&name).expect("subscription");
    edit(&mut subscription);
    world.pubsub = zcd_testkit::FakePubSub::new();
    let topic = zcd_core::ports::TopicName {
        project: project(),
        topic: "zcd-ks-budget".into(),
    };
    block_on(world.pubsub.create_topic(&topic, &Labels::new())).expect("topic");
    world.pubsub.insert_subscription(subscription);
    world
}

fn patches(world: &World) -> Vec<zcd_core::ports::SubscriptionPatch> {
    world
        .pubsub
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            zcd_testkit::PubSubCall::PatchSubscription { patch, .. } => Some(patch),
            _ => None,
        })
        .collect()
}

#[test]
fn a_push_subscription_without_retry_backoff_is_patched_in_place() {
    // Was "delete and recreate", which loses the queued budget messages.
    let world = world_with_subscription(|s| s.retry_policy = None);
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    let update = plan
        .spec
        .changes
        .iter()
        .find(|c| matches!(c, InitChange::UpdatePushSubscription { .. }))
        .expect("update step");
    let line = plan.spec.describe(update);
    assert!(
        line.contains("no retry policy (immediate redelivery) → retry backoff 10–600 s"),
        "{line}"
    );
    assert!(line.contains("queued messages stay"), "{line}");
    world.apply(&plan, at(T0 + 90)).expect("apply");
    assert_eq!(
        patches(&world),
        vec![zcd_core::ports::SubscriptionPatch {
            retry_policy: Some(PUSH_RETRY),
            ..Default::default()
        }]
    );
    assert!(
        !world
            .pubsub
            .calls()
            .iter()
            .any(|call| matches!(call, zcd_testkit::PubSubCall::CreatePushSubscription { .. })),
        "never recreated"
    );
    let name = SubscriptionName {
        project: project(),
        subscription: "zcd-ks-budget-push".into(),
    };
    assert_eq!(
        world
            .pubsub
            .subscription(&name)
            .and_then(|s| s.retry_policy),
        Some(PUSH_RETRY)
    );
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(
        !ops(&again).contains(&"update-push-subscription".to_owned()),
        "{:?}",
        ops(&again)
    );
}

#[test]
fn a_subscription_that_outlived_the_kill_switch_is_patched_after_it_is_recreated() {
    // The service is gone, so the plan cannot compare the endpoint; apply checks it right after
    // recreating the service and patches the rest.
    let world = world_with_subscription(|s| s.retry_policy = None);
    block_on(world.run.delete_service(&killswitch_service(&project()))).expect("deleted");
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(!ops(&plan).contains(&"update-push-subscription".to_owned()));
    world.apply(&plan, at(T0 + 90)).expect("apply");
    assert_eq!(
        patches(&world),
        vec![zcd_core::ports::SubscriptionPatch {
            retry_policy: Some(PUSH_RETRY),
            ..Default::default()
        }]
    );
}

#[test]
fn every_patchable_subscription_setting_is_patched_in_one_call() {
    // A subscription made with gcloud defaults: 31-day expiry, 10 s ack deadline, no backoff,
    // no OIDC audience and another signer; same endpoint, so it is patched, not deleted.
    let world = world_with_subscription(|s| {
        s.retry_policy = None;
        s.ack_deadline_seconds = 10;
        s.expiration_ttl = Some(Duration::from_secs(31 * 86_400));
        if let Some(push) = s.push.as_mut() {
            push.oidc_service_account = Some("someone@example.iam.gserviceaccount.com".into());
            push.oidc_audience = None;
        }
    });
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    let differences = plan
        .spec
        .changes
        .iter()
        .find_map(|c| match c {
            InitChange::UpdatePushSubscription { differences } => Some(differences.clone()),
            _ => None,
        })
        .expect("update step");
    assert_eq!(differences.len(), 4, "{differences:?}");
    assert!(differences[0].starts_with("OIDC token"), "{differences:?}");
    assert_eq!(differences[1], "ack deadline 10 s → 600 s");
    assert_eq!(
        differences[3],
        "expires after 31 days of inactivity → never expires"
    );
    world.apply(&plan, at(T0 + 90)).expect("apply");
    let applied = patches(&world);
    assert_eq!(applied.len(), 1, "{applied:?}");
    let patch = &applied[0];
    let uri = block_on(world.run.get_service(&killswitch_service(&project())))
        .expect("read")
        .and_then(|service| service.uri)
        .expect("uri");
    assert_eq!(
        patch.push,
        Some(zcd_core::ports::PushConfig {
            endpoint: uri.clone(),
            oidc_service_account: Some(format!(
                "zcd-ks-push@{NEW_PROJECT}.iam.gserviceaccount.com"
            )),
            oidc_audience: Some(uri),
        })
    );
    assert_eq!(patch.ack_deadline_seconds, Some(600));
    assert_eq!(patch.retry_policy, Some(PUSH_RETRY));
    assert!(patch.never_expire);
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(!ops(&again).contains(&"update-push-subscription".to_owned()));
}

#[test]
fn service_disabled_from_service_usage_is_a_read_error_not_an_empty_project() {
    let world = World::new();
    world.converge(&request(), at(T0));
    // As its own quota project the call fails, without one it works: that is fine.
    world.service_usage.fail_next(
        |call| matches!(call, ServiceUsageCall::ListEnabled(_)),
        PortError::ServiceDisabled {
            service: "serviceusage.googleapis.com".into(),
            project: NEW_PROJECT.into(),
        },
    );
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(plan.stored.is_none(), "{:?}", ops(&plan));
    // Both fail (charged to another project): a read error, never "nothing enabled".
    for _ in 0..2 {
        world.service_usage.fail_next(
            |call| matches!(call, ServiceUsageCall::ListEnabled(_)),
            PortError::ServiceDisabled {
                service: "serviceusage.googleapis.com".into(),
                project: "764086051850".into(),
            },
        );
    }
    let err = world.plan(&request(), at(T0 + 60)).expect_err("read error");
    assert!(matches!(err, InitError::Read { .. }), "{err:?}");
    assert!(world.plans.is_empty());
}

#[test]
fn create_budget_reuses_a_budget_of_the_same_name() {
    let world = World::new();
    let plan = world.plan(&request(), at(T0)).expect("plan");
    // An earlier, interrupted run left a budget the observation could not see.
    let account = BillingAccountId(ACCOUNT.into());
    block_on(world.budgets.create_budget(
        &account,
        &zcd_core::ports::BudgetSpec {
            display_name: budget_display_name(&project()),
            amount: Money {
                currency_code: "EUR".into(),
                units: 5,
                nanos: 0,
            },
            projects: Vec::new(),
            threshold_percents: vec![90],
            credit_types: CreditTypesTreatment::IncludeAll,
            pubsub_topic: None,
        },
    ))
    .expect("leftover budget");
    world.apply(&plan, at(T0 + 30)).expect("apply");
    let budgets = block_on(world.budgets.list_budgets(&account)).expect("budgets");
    assert_eq!(budgets.len(), 1, "no second budget: {budgets:?}");
    assert_eq!(
        budgets[0].amount.as_ref().map(|m| (m.units, m.nanos)),
        Some((1, 0))
    );
    assert_eq!(budgets[0].threshold_percents, [50, 100]);
}

#[test]
fn an_invisible_project_id_is_created_and_a_taken_one_stops_at_create() {
    // Resource Manager answers 403 both for a missing project and for one the caller cannot see
    // (live, 2026-11-11): both are planned as a new project.
    let id = ProjectId::parse("zcd-e2e-abcdef").expect("id");
    let with_id = InitRequest {
        project: Some(id.clone()),
        ..request()
    };
    let denied = || PortError::PermissionDenied {
        message: "Permission 'resourcemanager.projects.get' denied (or it may not exist)".into(),
    };

    // Every read of the project answers 403 while it does not exist (the plan reads it twice).
    let deny_reads = |world: &World, times: usize| {
        for _ in 0..times {
            world
                .projects
                .fail_next(|call| matches!(call, ProjectsCall::GetProject(_)), denied());
        }
    };
    let mut world = World::new();
    world.target = id.clone();
    deny_reads(&world, 2);
    let plan = world.plan(&with_id, at(T0)).expect("plan");
    assert_eq!(ops(&plan)[0], "create-project");
    // Apply reads the project only after creating it (the fake answers None before that).
    world.apply(&plan, at(T0 + 1)).expect("created");

    // Taken by a project the caller cannot see: create answers 409 and nothing else runs.
    let mut taken = World::new();
    taken.target = id.clone();
    deny_reads(&taken, 2);
    let plan = taken.plan(&with_id, at(T0)).expect("plan");
    taken.projects.fail_next(
        |call| matches!(call, ProjectsCall::CreateProject(_)),
        PortError::AlreadyExists {
            resource: format!("projects/{id}"),
        },
    );
    let text = taken
        .apply(&plan, at(T0 + 1))
        .expect_err("taken")
        .to_string();
    assert!(text.contains("step 1/"), "{text}");
    assert!(text.contains("already taken"), "{text}");
    assert!(
        !taken
            .billing
            .calls()
            .iter()
            .any(|call| matches!(call, BillingCall::LinkBilling { .. })),
        "no billing link after a refused create"
    );
}

#[test]
fn a_fresh_project_that_is_not_yet_a_usable_quota_project_is_waited_out() {
    // Live 2026-11-11: right after create and link, calls with the new project as the quota
    // project answer 403 "serviceusage.services.use" for a few minutes.
    let mut world = World::new();
    world.target = isolated_project();
    let plan = world.plan(&isolated_request(), at(T0)).expect("plan");
    for _ in 0..2 {
        world.service_usage.fail_next(
            |call| matches!(call, ServiceUsageCall::BatchEnable { .. }),
            PortError::PermissionDenied {
                message: "Caller does not have required permission to use project \
                          zcd-notes-api-222222. Grant the caller the \
                          roles/serviceusage.serviceUsageConsumer role, or a custom role with \
                          the serviceusage.services.use permission"
                    .into(),
            },
        );
    }
    world.apply(&plan, at(T0 + 1)).expect("waited out");

    // Live 2026-11-11: right after a service account is created, a policy naming it is
    // rejected with 400 "Service account ... does not exist" for a few seconds.
    let mut world = World::new();
    world.target = isolated_project();
    let plan = world.plan(&isolated_request(), at(T0)).expect("plan");
    world.iam.fail_next(
        |call| matches!(call, IamCall::SetServiceAccountPolicy { .. }),
        PortError::InvalidArgument {
            message: "Service account zcd-killswitch@zcd-notes-api-4f2a1c.iam.gserviceaccount.com \
                      does not exist."
                .into(),
        },
    );
    world.apply(&plan, at(T0 + 1)).expect("waited out");

    // A 404 naming the new account is waited out too: the account is matched, not the text.
    let mut world = World::new();
    world.target = isolated_project();
    let plan = world.plan(&isolated_request(), at(T0)).expect("plan");
    world.iam.fail_next(
        |call| matches!(call, IamCall::SetServiceAccountPolicy { .. }),
        PortError::NotFound {
            resource: "projects/zcd-notes-api-4f2a1c/serviceAccounts/\
                       zcd-killswitch@zcd-notes-api-4f2a1c.iam.gserviceaccount.com"
                .into(),
        },
    );
    world.apply(&plan, at(T0 + 1)).expect("waited out");

    // An error naming an account this apply did not create is not waited for.
    let mut world = World::new();
    world.target = isolated_project();
    let plan = world.plan(&isolated_request(), at(T0)).expect("plan");
    world.iam.fail_next(
        |call| matches!(call, IamCall::SetServiceAccountPolicy { .. }),
        PortError::InvalidArgument {
            message: "Service account someone-else@zcd-notes-api-4f2a1c.iam.gserviceaccount.com \
                      does not exist."
                .into(),
        },
    );
    let err = world.apply(&plan, at(T0 + 1)).expect_err("refused");
    assert!(
        matches!(&err, InitError::Step { source, .. }
            if matches!(**source, InitError::Port(PortError::InvalidArgument { .. }))),
        "{err}"
    );

    // A plain 403 on an existing project is not waited for.
    let existing = World::new();
    existing.converge(&request(), at(T0));
    existing.billing.simulate_unlink(&project());
    let plan = existing.plan(&request(), at(T0 + 60)).expect("plan");
    existing.billing.fail_next(
        |call| matches!(call, BillingCall::LinkBilling { .. }),
        PortError::PermissionDenied {
            message: "Caller does not have required permission to use project".into(),
        },
    );
    let err = existing.apply(&plan, at(T0 + 61)).expect_err("refused");
    assert!(matches!(err, InitError::Step { .. }), "{err}");
}

fn budget_topic() -> zcd_core::ports::TopicName {
    zcd_core::ports::TopicName {
        project: project(),
        topic: zcd_core::reconcile::init::BUDGET_TOPIC.to_owned(),
    }
}

fn notification_agent(world: &World) -> String {
    zcd_core::reconcile::init::tripwire::notification_agent(world.number())
}

fn publisher_members(world: &World) -> BTreeSet<(String, String)> {
    pairs(world.pubsub.topic_policy(&budget_topic()))
        .into_iter()
        .filter(|(role, _)| role == "roles/pubsub.publisher")
        .collect()
}

#[test]
fn an_older_kill_switch_role_gains_the_metrics_read_and_the_tripwire_mirrors() {
    let world = World::new();
    world.converge(&request(), at(T0));
    assert!(KILLSWITCH_PERMISSIONS.contains(&"monitoring.timeSeries.list"));
    // A project from before the tripwire: the role without the metrics read, no mirrors.
    let name = zcd_core::ports::CustomRoleName {
        project: project(),
        role_id: zcd_core::reconcile::init::KILLSWITCH_ROLE_ID.to_owned(),
    };
    let role = world.iam.role(&name).expect("kill-switch role");
    let mut older = role.spec.permissions.clone();
    older.remove("monitoring.timeSeries.list");
    block_on(world.iam.update_custom_role(
        &name,
        &zcd_core::ports::CustomRoleSpec {
            permissions: older,
            ..role.spec.clone()
        },
        role.etag.as_deref(),
    ))
    .expect("older role");
    let mut labels = world.projects.project(&project()).expect("project").labels;
    labels.remove("zcd-tripwire");
    labels.remove("zcd-fast-alerts");
    block_on(zcd_core::ports::ProjectsApi::set_labels(
        &world.projects,
        &project(),
        &labels,
        None,
    ))
    .expect("older labels");

    let plan = world.converge(&request(), at(T0 + 60));
    assert_eq!(ops(&plan), ["update-custom-role", "merge-project-labels"]);
    assert_eq!(
        plan.spec.describe(&plan.spec.changes[0]),
        "update custom role zcdKillswitch: add [monitoring.timeSeries.list], remove []"
    );
    assert!(
        world
            .iam
            .role(&name)
            .expect("role")
            .spec
            .permissions
            .contains("monitoring.timeSeries.list")
    );
    let labels = world.projects.project(&project()).expect("project").labels;
    assert_eq!(labels.get("zcd-tripwire").map(String::as_str), Some("10"));
    assert_eq!(
        labels.get("zcd-fast-alerts").map(String::as_str),
        Some("off")
    );
    // The default leaves the state without a tripwire block.
    assert!(world.state().tripwire.is_none());
    assert!(
        plan.notes
            .iter()
            .any(|note| note.starts_with("traffic tripwire: on at 10 %")),
        "{:?}",
        plan.notes
    );
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
}

#[test]
fn the_tripwire_percent_is_written_to_the_state_then_mirrored() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let custom = InitRequest {
        tripwire: Some(25),
        ..request()
    };
    let plan = world.converge(&custom, at(T0 + 60));
    assert_eq!(ops(&plan), ["set-tripwire", "merge-project-labels"]);
    assert_eq!(
        plan.spec.describe(&plan.spec.changes[0]),
        "set the traffic tripwire in killswitch/state.json: 25 % of the budget per hour, fast \
         alerts off (CAS write)"
    );
    assert_eq!(
        plan.spec.changes[1],
        InitChange::MergeProjectLabels {
            set: [("zcd-tripwire".to_owned(), "25".to_owned())].into()
        }
    );
    assert_eq!(world.state().tripwire_percent(), 25);
    // Without the flag the setting is kept.
    let again = world.plan(&request(), at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));

    let off = InitRequest {
        tripwire: Some(0),
        ..request()
    };
    let plan = world.converge(&off, at(T0 + 180));
    assert_eq!(ops(&plan), ["set-tripwire", "merge-project-labels"]);
    assert!(
        plan.notes
            .iter()
            .any(|note| note.starts_with("traffic tripwire: OFF")),
        "{:?}",
        plan.notes
    );
    assert_eq!(world.state().tripwire_percent(), 0);
    assert_eq!(
        world
            .projects
            .project(&project())
            .expect("project")
            .labels
            .get("zcd-tripwire")
            .map(String::as_str),
        Some("off")
    );
}

#[test]
fn a_new_project_records_a_non_default_tripwire_in_its_first_state() {
    let world = World::new();
    let plan = world.converge(
        &InitRequest {
            tripwire: Some(40),
            ..request()
        },
        at(T0),
    );
    assert!(!ops(&plan).contains(&"set-tripwire".to_owned()));
    assert_eq!(world.state().tripwire_percent(), 40);
    assert_eq!(
        plan.spec.changes.last(),
        Some(&InitChange::MergeProjectLabels {
            set: [
                ("zcd-fast-alerts".to_owned(), "off".to_owned()),
                ("zcd-hard-stop".to_owned(), "off".to_owned()),
                ("zcd-tripwire".to_owned(), "40".to_owned()),
            ]
            .into()
        })
    );
}

#[test]
fn fast_alerts_create_a_channel_a_grant_and_a_policy_and_init_without_the_flag_removes_them() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let fast = InitRequest {
        fast_alerts: true,
        ..request()
    };
    let plan = world.plan(&fast, at(T0 + 60)).expect("plan");
    assert_eq!(
        ops(&plan),
        [
            "create-alert-channel",
            "grant-alert-publisher",
            "create-alert-policy",
            "set-tripwire",
            "merge-project-labels",
        ]
    );
    // The price before apply.
    let price = plan
        .notes
        .iter()
        .find(|note| note.starts_with("fast alerts: NOT FREE"))
        .expect("price note");
    assert!(
        price.contains("$0.35 a month per metric reference"),
        "{price}"
    );
    assert!(price.contains("2027-09-01"), "{price}");
    assert!(
        plan.spec
            .describe(&plan.spec.changes[2])
            .contains("2 conditions"),
        "{}",
        plan.spec.describe(&plan.spec.changes[2])
    );
    world.apply(&plan, at(T0 + 60)).expect("apply");

    let channels = world.alerting.channels(&project());
    assert_eq!(channels.len(), 1);
    assert_eq!(
        channels[0].topic.as_deref(),
        Some(budget_topic().resource().as_str())
    );
    assert_eq!(
        channels[0]
            .user_labels
            .get("zcd-purpose")
            .map(String::as_str),
        Some("tripwire")
    );
    let policies = world.alerting.policies(&project());
    assert_eq!(policies.len(), 1);
    assert_eq!(
        policies[0].notification_channels,
        [channels[0].name.clone()]
    );
    assert_eq!(policies[0].conditions, 2);
    let created = world
        .alerting
        .calls()
        .into_iter()
        .find_map(|call| match call {
            AlertingCall::CreatePolicy { spec, .. } => Some(spec),
            _ => None,
        })
        .expect("policy created");
    assert_eq!(created.conditions[0].threshold, 225_796);
    assert_eq!(created.conditions[1].threshold, 276_169);
    assert_eq!(
        publisher_members(&world),
        BTreeSet::from([pair("roles/pubsub.publisher", &notification_agent(&world))])
    );
    assert!(world.state().fast_alerts());
    assert_eq!(
        world
            .projects
            .project(&project())
            .expect("project")
            .labels
            .get("zcd-fast-alerts")
            .map(String::as_str),
        Some("on")
    );
    let again = world.plan(&fast, at(T0 + 120)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));

    // A new threshold replaces the policy and keeps the channel.
    let higher = InitRequest {
        tripwire: Some(30),
        ..fast.clone()
    };
    let plan = world.converge(&higher, at(T0 + 180));
    assert_eq!(
        ops(&plan),
        [
            "delete-alert-policy",
            "create-alert-policy",
            "set-tripwire",
            "merge-project-labels",
        ]
    );
    assert_eq!(world.alerting.policies(&project()).len(), 1);
    assert_eq!(world.alerting.channels(&project()), channels);

    // Not sticky: init without the flag removes all of it.
    let plain = world.plan(&request(), at(T0 + 240)).expect("plan");
    assert_eq!(
        ops(&plain),
        [
            "delete-alert-policy",
            "delete-alert-channel",
            "revoke-alert-publisher",
            "set-tripwire",
            "merge-project-labels",
        ]
    );
    assert!(
        !plain
            .notes
            .iter()
            .any(|note| note.starts_with("fast alerts")),
        "{:?}",
        plain.notes
    );
    world.apply(&plain, at(T0 + 240)).expect("apply");
    assert!(world.alerting.policies(&project()).is_empty());
    assert!(world.alerting.channels(&project()).is_empty());
    assert!(publisher_members(&world).is_empty());
    assert!(!world.state().fast_alerts());
    let again = world.plan(&request(), at(T0 + 300)).expect("plan");
    assert!(again.stored.is_none(), "{:?}", ops(&again));
}

#[test]
fn foreign_alert_policies_and_channels_are_left_alone() {
    let world = World::new();
    world.converge(&request(), at(T0));
    world.alerting.insert_policy(
        &project(),
        zcd_core::ports::AlertPolicy {
            name: format!("projects/{NEW_PROJECT}/alertPolicies/77"),
            display_name: "my own uptime check".into(),
            user_labels: Labels::new(),
            notification_channels: vec![format!("projects/{NEW_PROJECT}/notificationChannels/78")],
            conditions: 1,
        },
    );
    world.alerting.insert_channel(
        &project(),
        zcd_core::ports::NotificationChannel {
            name: format!("projects/{NEW_PROJECT}/notificationChannels/78"),
            channel_type: "email".into(),
            topic: None,
            user_labels: [("zcd-purpose".to_owned(), "other".to_owned())].into(),
        },
    );
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(plan.stored.is_none(), "{:?}", ops(&plan));
}

#[test]
fn fast_alerts_need_the_tripwire_and_an_edited_plan_cannot_delete_other_resources() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let err = world
        .plan(
            &InitRequest {
                tripwire: Some(0),
                fast_alerts: true,
                ..request()
            },
            at(T0 + 60),
        )
        .expect_err("refused");
    assert!(err.to_string().contains("--fast-alerts needs"), "{err}");

    let plan = world
        .plan(
            &InitRequest {
                tripwire: Some(20),
                ..request()
            },
            at(T0 + 60),
        )
        .expect("plan");
    let text = tampered(&world, &plan, |changes| {
        changes.push(InitChange::DeleteAlertPolicy {
            policy: "projects/someone-else/alertPolicies/1".into(),
        });
    });
    assert!(text.contains("someone-else"), "{text}");
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::DeleteAlertChannel {
            channel: format!("projects/{NEW_PROJECT}/notificationChannels/../../x"),
        });
    });
    // Fast alerts the request did not ask for.
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::CreateAlertChannel);
    });
    tampered(&world, &plan, |changes| {
        for change in changes.iter_mut() {
            if let InitChange::SetTripwire { percent, .. } = change {
                *percent = Some(100);
            }
        }
    });
    tampered(&world, &plan, |changes| {
        changes.push(InitChange::MergeProjectLabels {
            set: [("zcd-tripwire".to_owned(), "off".to_owned())].into(),
        });
    });
    world
        .apply(&plan, at(T0 + 61))
        .expect("the real plan applies");
}

// ---------------------------------------------------------------------------------------------
// An app's paid project (label `zcd-graduate`)
// ---------------------------------------------------------------------------------------------

/// The topic of the guard of `notes` in its old project, which the paid project's budget
/// notifies.
const GUARD_TOPIC: &str = "projects/zcd-home-0a1b2c/topics/zcd-ks-budget-notes";

fn notes_ceiling() -> GraduateState {
    GraduateState {
        app: "notes".into(),
        ceiling: "10".parse().expect("amount"),
        currency: "EUR".into(),
        fixed_monthly: "8".parse().expect("amount"),
        on_ceiling: OnCeiling::Stop,
        budget_id: "budget-1".into(),
        prices_sha256: "ab".repeat(32),
        ceiling_alert: None,
    }
}

impl World {
    /// After a first `zcd init`: the project as `zcd graduate` leaves it, with `graduate` in
    /// the state (`in_state`) and the project labels `extra`, its zcd budget at the ceiling
    /// (thresholds 50/90/100, the guard's topic), and its spend-cap budget.
    fn graduated(&self, in_state: bool, extra: &Labels) -> zcd_core::ports::BudgetName {
        let object = state_object(self.number());
        let stored = self.objects.object(&object).expect("state");
        let mut state = KsState::parse(&stored.bytes).expect("state");
        if in_state {
            state.set_graduate(Some(notes_ceiling()));
        }
        self.objects
            .put(&object, &state.to_canonical_bytes().expect("encode"));
        let mut labels = self.projects.project(&project()).expect("project").labels;
        labels.insert("zcd-graduate".into(), "notes".into());
        labels.extend(extra.clone());
        block_on(zcd_core::ports::ProjectsApi::set_labels(
            &self.projects,
            &project(),
            &labels,
            None,
        ))
        .expect("labels");
        let budget = self.zcd_budget();
        block_on(self.budgets.update_budget(
            &budget.name,
            &zcd_core::ports::BudgetSpec {
                display_name: budget.display_name.clone(),
                amount: eur(10),
                projects: budget.projects.clone(),
                threshold_percents: zcd_core::reconcile::init::PAID_BUDGET_THRESHOLDS.to_vec(),
                credit_types: budget.credit_types.clone(),
                pubsub_topic: Some(GUARD_TOPIC.into()),
            },
        ))
        .expect("budget at the ceiling");
        let cap = block_on(self.budgets.create_spend_cap_budget(
            &BillingAccountId(ACCOUNT.into()),
            &zcd_core::ports::SpendCapBudgetSpec {
                display_name: zcd_core::reconcile::graduate::create::spend_cap_display_name(
                    &project(),
                ),
                amount: eur(9),
                project: self.number(),
                service: zcd_core::ports::CLOUD_RUN_SERVICE_ID.into(),
            },
        ))
        .expect("spend cap");
        self.budgets.clear_calls();
        cap.name
    }

    fn zcd_budget(&self) -> zcd_core::ports::Budget {
        block_on(self.budgets.list_budgets(&BillingAccountId(ACCOUNT.into())))
            .expect("budgets")
            .into_iter()
            .find(|budget| budget.display_name == budget_display_name(&project()))
            .expect("zcd budget")
    }

    fn set_budget_amount(&self, units: i64) {
        block_on(
            self.budgets
                .set_budget_amount(&self.zcd_budget().name, &eur(units)),
        )
        .expect("amount");
    }
}

fn eur(units: i64) -> Money {
    Money {
        currency_code: "EUR".into(),
        units,
        nanos: 0,
    }
}

/// A repeated `zcd init` in a paid project keeps its budget at the ceiling (not 1), with the
/// e-mail thresholds 50/90/100 and the guard's topic, and never touches the spend-cap budget.
#[test]
fn a_paid_projects_budget_stays_at_its_ceiling() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let cap = world.graduated(true, &Labels::new());
    let cap_before = world.budgets.budget(&cap).expect("cap");
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(
        !ops(&plan).iter().any(|op| op.contains("budget")),
        "{:?}",
        ops(&plan)
    );

    // Someone set the budget to 1 by hand: back to the ceiling, the rest as it is.
    world.set_budget_amount(1);
    let plan = world.plan(&request(), at(T0 + 120)).expect("plan");
    let update = plan
        .spec
        .changes
        .iter()
        .find_map(|change| match change {
            InitChange::UpdateBudget { differences, .. } => Some(differences.clone()),
            _ => None,
        })
        .expect("budget update");
    assert_eq!(update, ["amount 1 EUR → 10 EUR"]);
    world.apply(&plan, at(T0 + 121)).expect("apply");
    let budget = world.zcd_budget();
    assert_eq!(budget.amount, Some(eur(10)));
    assert_eq!(budget.threshold_percents, [50, 90, 100]);
    assert_eq!(budget.pubsub_topic.as_deref(), Some(GUARD_TOPIC));
    assert_eq!(world.budgets.budget(&cap), Some(cap_before));
    assert_eq!(
        world.budgets.stored_spend_cap(&cap).map(|cap| cap.input),
        Some(zcd_core::ports::SpendCapInput::Configured)
    );
    assert!(
        world
            .budgets
            .calls()
            .iter()
            .all(|call| !format!("{call:?}").contains(&cap.0)),
        "the spend-cap budget is never written"
    );
    let again = world.plan(&request(), at(T0 + 180)).expect("plan");
    assert!(
        !ops(&again).iter().any(|op| op.contains("budget")),
        "{:?}",
        ops(&again)
    );
}

/// Without `graduate` in the state the ceiling comes from the `zcd-grad-*` mirror labels.
#[test]
fn a_paid_projects_budget_follows_the_mirror_labels_without_the_state() {
    let world = World::new();
    world.converge(&request(), at(T0));
    let mirrors = zcd_core::reconcile::graduate::mirrors::Mirrors::from_state(&notes_ceiling())
        .expect("mirrors");
    world.graduated(false, &mirrors.to_labels());
    world.set_budget_amount(1);
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(plan.spec.changes.iter().any(|change| matches!(
        change,
        InitChange::UpdateBudget { differences, .. } if differences == &["amount 1 EUR → 10 EUR"]
    )));
}

/// Neither the state nor the mirrors tell the ceiling: the budget step is skipped with an
/// error, the budget is left as it is. A paid project without a zcd budget gets none from init.
#[test]
fn a_paid_projects_budget_step_is_skipped_when_the_ceiling_is_unknown() {
    let world = World::new();
    world.converge(&request(), at(T0));
    world.graduated(false, &Labels::new());
    world.set_budget_amount(1);
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(
        !ops(&plan).iter().any(|op| op.contains("budget")),
        "{:?}",
        ops(&plan)
    );
    assert!(
        plan.notes.iter().any(|note| note.starts_with("error:")
            && note.contains("ceiling is unknown")
            && note.contains("budget step is skipped")),
        "{:?}",
        plan.notes
    );

    let world = World::new();
    world.converge(&request(), at(T0));
    world.graduated(true, &Labels::new());
    block_on(world.budgets.delete_budget(&world.zcd_budget().name)).expect("delete");
    let plan = world.plan(&request(), at(T0 + 60)).expect("plan");
    assert!(
        !ops(&plan).iter().any(|op| op.contains("budget")),
        "{:?}",
        ops(&plan)
    );
    assert!(
        plan.notes
            .iter()
            .any(|note| note.starts_with("error:") && note.contains("has no budget")),
        "{:?}",
        plan.notes
    );
}

/// The project that runs the guard of a paid project: a hard stop would stop the guard too.
#[test]
fn the_hard_stop_is_refused_in_a_project_with_a_guard() {
    let world = World::new();
    world.converge(&request(), at(T0));
    world.run.insert_service(Service {
        name: zcd_core::ks_guard::guard_service(&project(), "notes"),
        ..app_service(&project(), "zcd-ks-notes")
    });
    let consent = InitRequest {
        accept_hard_stop: Some(project()),
        ..request()
    };
    let err = world.plan(&consent, at(T0 + 60)).expect_err("refused");
    assert!(matches!(err, InitError::HardStopGuard { .. }), "{err}");
    let text = err.to_string();
    assert!(
        text.contains("paid project of notes (zcd-ks-notes)"),
        "{text}"
    );
    assert!(text.contains("on_ceiling = \"unlink\""), "{text}");
    assert_eq!(world.state().hard_stop.mode, HardStopMode::Off);
    // Without the flag init plans as usual; a look-alike in another region is no guard.
    world.plan(&request(), at(T0 + 60)).expect("plans");
    let world = World::new();
    world.converge(&request(), at(T0));
    world
        .run
        .insert_service(app_service(&project(), "zcd-ks-notes"));
    world
        .plan(&consent, at(T0 + 60))
        .expect("not a guard: europe-west1");
}
