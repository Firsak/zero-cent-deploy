//! `zcd audit` end to end over the in-memory fakes: a converged project is clean, warnings
//! never fail a deploy, errors do, and missing permissions (the CI profile, or 403 on every
//! read) never produce an error.

use std::time::{Duration, UNIX_EPOCH};

use zcd_core::audit::{
    AuditInput, AuditPorts, Outcome, Profile, RuleId, Severity, SkipReason, SourceFile,
    app_wif_provider, deploy_errors, run,
};
use zcd_core::killswitch_image::KILLSWITCH_REGION;
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{
    HardStop, HardStopMode, KsState, LABEL_FAST_ALERTS, LABEL_HARD_STOP, LABEL_KS_LEVEL,
    LABEL_TRIPWIRE,
};
use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    BillingAccountId, BillingInfo, Bucket, Budget, BudgetName, CreditTypesTreatment, DockerImage,
    GITHUB_OIDC_ISSUER, HeaderRule, HostingConfig, IamBinding, IamPolicy, Ingress, Labels, Money,
    NewService, ObjectName, OidcProviderSpec, PortError, Project, ProjectId, ProjectNumber,
    ProjectState, RepositoryName, RevisionTemplate, Rewrite, RewriteTarget, RunApi, ServiceAccount,
    ServiceAccountName, ServiceName, Site, SiteId, UrlPattern, WifState, WorkloadIdentityProvider,
};
use zcd_core::reconcile::app_account::killswitch_member;
use zcd_core::reconcile::init::{
    APP_REPOSITORY, LABEL_HOST, LABEL_REGION, PREVIEW_REPOSITORY, REQUIRED_APIS, SA_KILLSWITCH,
    SA_RUN, SA_RUN_PREVIEW, budget_display_name, dist_bucket,
};
use zcd_testkit::{
    ArCall, FakeAr, FakeBilling, FakeBuckets, FakeBudgets, FakeCompute, FakeHosting, FakeHttpProbe,
    FakeIam, FakeLogging, FakeMonitoring, FakeProjects, FakeRun, FakeScheduler, FakeSecrets,
    FakeServiceUsage, FakeStateStore, FakeWorkloadIdentity, StateCall, block_on, http_response,
};

const NUMBER: u64 = 123_456_789_012;
const ACCOUNT: &str = "000000-000000-000000";
const VERSION: &str = "0.1.0";
const SHA: &str = "abababababababababababababababababababababababababababababababab";
/// 2026-11-10T09:00:00Z.
const NOW: u64 = 1_794_301_200;
/// How many calls an injected 403 covers: more than the audit makes to any one port.
const DENIALS: usize = 64;

fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

fn sa(account: &str) -> String {
    ServiceAccountName {
        project: project_id(),
        account_id: account.into(),
    }
    .email()
}

fn denied() -> PortError {
    PortError::PermissionDenied {
        message: "caller lacks the permission".into(),
    }
}

struct World {
    projects: FakeProjects,
    run: FakeRun,
    hosting: FakeHosting,
    billing: FakeBilling,
    budgets: FakeBudgets,
    ar: FakeAr,
    objects: FakeStateStore,
    buckets: FakeBuckets,
    monitoring: FakeMonitoring,
    service_usage: FakeServiceUsage,
    logging: FakeLogging,
    compute: FakeCompute,
    iam: FakeIam,
    wif: FakeWorkloadIdentity,
    secrets: FakeSecrets,
    scheduler: FakeScheduler,
    firestore: zcd_testkit::FakeFirestore,
    http: FakeHttpProbe,
}

impl World {
    fn ports(&self) -> AuditPorts<'_> {
        AuditPorts {
            projects: &self.projects,
            run: &self.run,
            hosting: &self.hosting,
            billing: &self.billing,
            budgets: &self.budgets,
            ar: &self.ar,
            objects: &self.objects,
            buckets: &self.buckets,
            monitoring: &self.monitoring,
            service_usage: &self.service_usage,
            logging: &self.logging,
            compute: &self.compute,
            iam: &self.iam,
            wif: &self.wif,
            secrets: &self.secrets,
            scheduler: &self.scheduler,
            http: &self.http,
            firestore: Some(&self.firestore),
            cloudsql: None,
        }
    }

    fn create(&self, region: &str, name: &str, spec: NewService) {
        let name = ServiceName {
            project: project_id(),
            region: region.into(),
            service: name.into(),
        };
        block_on(self.run.create_service(&name, &spec)).expect("create service");
    }

    /// Every read of the ports CI has no role for fails with 403; projects too when
    /// `deny_project`.
    fn deny_what_ci_lacks(&self, deny_project: bool) {
        for _ in 0..DENIALS {
            self.hosting.fail_next(|_| true, denied());
            self.billing.fail_next(|_| true, denied());
            self.budgets.fail_next(|_| true, denied());
            self.buckets.fail_next(|_| true, denied());
            self.monitoring.fail_next(|_| true, denied());
            self.service_usage.fail_next(|_| true, denied());
            self.logging.fail_next(|_| true, denied());
            self.compute.fail_next(|_| true, denied());
            self.iam.fail_next(|_| true, denied());
            self.wif.fail_next(|_| true, denied());
            self.secrets.fail_next(|_| true, denied());
            self.scheduler.fail_next(|_| true, denied());
            self.objects.fail_next(
                |call| matches!(call, StateCall::Read(object) if object.bucket.starts_with("zcd-state-")),
                denied(),
            );
            if deny_project {
                self.projects.fail_next(|_| true, denied());
            }
        }
    }

    /// Every port answers 403 to everything.
    fn deny_everything(&self) {
        self.fail_everything(denied);
    }

    /// Every port answers `error()` to everything.
    fn fail_everything(&self, error: fn() -> PortError) {
        for _ in 0..DENIALS {
            self.projects.fail_next(|_| true, error());
            self.run.fail_next(|_| true, error());
            self.hosting.fail_next(|_| true, error());
            self.billing.fail_next(|_| true, error());
            self.budgets.fail_next(|_| true, error());
            self.ar.fail_next(|_| true, error());
            self.objects.fail_next(|_| true, error());
            self.buckets.fail_next(|_| true, error());
            self.monitoring.fail_next(|_| true, error());
            self.service_usage.fail_next(|_| true, error());
            self.logging.fail_next(|_| true, error());
            self.compute.fail_next(|_| true, error());
            self.iam.fail_next(|_| true, error());
            self.wif.fail_next(|_| true, error());
            self.secrets.fail_next(|_| true, error());
            self.scheduler.fail_next(|_| true, error());
            self.http.fail_next(|_| true, error());
            self.firestore.fail_next(|_| true, error());
        }
    }
}

fn template(min: u32, max: u32, account: &str) -> RevisionTemplate {
    RevisionTemplate {
        revision: None,
        image: "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:b".into(),
        port: 80,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: min,
        max_instances: max,
        concurrency: None,
        request_timeout: None,
        service_account: sa(account),
        env: Vec::new(),
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

fn image(digest: &str) -> DockerImage {
    DockerImage {
        package: "blog".into(),
        digest: digest.into(),
        tags: Vec::new(),
        size_bytes: 15_000_000,
        uploaded_at: UNIX_EPOCH,
    }
}

fn manifest() -> Manifest {
    Manifest::from_toml_str(
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n\
         [run]\nport = 80\n[route]\ndomain = \"example.com\"\npath = \"/my-blog\"\n",
    )
    .expect("manifest")
}

fn input(profile: Profile) -> AuditInput {
    let mut input = AuditInput::new(project_id(), profile, UNIX_EPOCH + Duration::from_secs(NOW));
    input.local.manifest = Some(manifest());
    input.local.zcd_version = VERSION.into();
    input.local.nginx_configs = vec![SourceFile {
        path: "nginx.conf".into(),
        content: "server {\n  rewrite ^/my-blog(?:/(.*))?$ /$1 last;\n}\n".into(),
    }];
    input.local.workflows = vec![SourceFile {
        path: ".github/workflows/zcd-deploy.yml".into(),
        content: format!("env:\n  ZCD_VERSION: {VERSION}\n  ZCD_SHA256: {SHA}\n"),
    }];
    if profile == Profile::Ci {
        input.local.github_actions = true;
        input.local.credentials_env = Some("/home/runner/work/_temp/gha-creds.json".into());
    }
    input
}

/// A converged shared host with one static app behind Hosting.
fn converged() -> World {
    let project = project_id();
    let number = ProjectNumber(NUMBER);
    let world = World {
        projects: FakeProjects::new().with_project(Project {
            id: project.clone(),
            number,
            display_name: "zcd home".into(),
            labels: [
                (LABEL_HOST, "shared"),
                (LABEL_REGION, "europe-west1"),
                (LABEL_HARD_STOP, "off"),
                (LABEL_TRIPWIRE, "10"),
                (LABEL_FAST_ALERTS, "off"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        }),
        run: FakeRun::new(),
        hosting: FakeHosting::new()
            .with_site(Site {
                id: SiteId(project.to_string()),
                project: project.clone(),
                default_url: format!("https://{project}.web.app"),
            })
            .with_live_config(
                &SiteId(project.to_string()),
                HostingConfig {
                    rewrites: vec![Rewrite {
                        pattern: UrlPattern::Glob("/my-blog{,/**}".into()),
                        target: RewriteTarget::Run {
                            service_id: "blog".into(),
                            region: "europe-west1".into(),
                        },
                    }],
                    headers: Vec::<HeaderRule>::new(),
                    ..HostingConfig::default()
                },
            ),
        billing: FakeBilling::new().with_link(BillingInfo {
            project: project.clone(),
            account: Some(BillingAccountId(ACCOUNT.into())),
            enabled: true,
        }),
        budgets: FakeBudgets::new().with_budget(
            BillingAccountId(ACCOUNT.into()),
            Budget {
                name: BudgetName(format!("billingAccounts/{ACCOUNT}/budgets/b1")),
                display_name: budget_display_name(&project),
                amount: Some(Money {
                    currency_code: "EUR".into(),
                    units: 1,
                    nanos: 0,
                }),
                projects: vec![number],
                threshold_percents: vec![50, 100],
                credit_types: CreditTypesTreatment::IncludeAll,
                pubsub_topic: Some(format!("projects/{project}/topics/zcd-ks-budget")),
            },
        ),
        ar: FakeAr::new(),
        objects: FakeStateStore::new(),
        buckets: FakeBuckets::new()
            .with_bucket(&project, bucket(&format!("zcd-state-{NUMBER}")))
            .with_policy(
                &format!("zcd-state-{NUMBER}"),
                &IamPolicy {
                    version: 1,
                    etag: None,
                    bindings: vec![IamBinding {
                        role: "roles/storage.objectAdmin".into(),
                        members: vec![killswitch_member(&project)],
                        condition: None,
                    }],
                },
            )
            .with_bucket(&project, bucket(&dist_bucket(number))),
        monitoring: FakeMonitoring::new(),
        service_usage: FakeServiceUsage::new().with_enabled(&project, &REQUIRED_APIS),
        logging: FakeLogging::new(),
        compute: FakeCompute::new(),
        iam: FakeIam::new(),
        wif: FakeWorkloadIdentity::new(),
        secrets: FakeSecrets::new(),
        scheduler: FakeScheduler::new(),
        firestore: zcd_testkit::FakeFirestore::new(),
        http: FakeHttpProbe::new(),
    };
    world.create(
        KILLSWITCH_REGION,
        "zcd-killswitch",
        NewService {
            template: template(0, 1, SA_KILLSWITCH),
            ingress: Ingress::Internal,
            labels: Labels::from([(LABEL_KS_LEVEL.to_owned(), "0".to_owned())]),
        },
    );
    world.create(
        "europe-west1",
        "blog",
        NewService {
            template: template(0, 2, SA_RUN),
            ingress: Ingress::All,
            labels: Labels::from([("zcd-project".to_owned(), "blog".to_owned())]),
        },
    );
    let apps = RepositoryName {
        project: project.clone(),
        location: "europe-west1".into(),
        repository: APP_REPOSITORY.into(),
    };
    world.ar.push_image(&apps, image("sha256:a"));
    world.ar.push_image(&apps, image("sha256:b"));
    let state = KsState::fresh(HardStop {
        mode: HardStopMode::Off,
        consented_by: None,
        consented_at: None,
        project_id: project.to_string(),
    });
    world.objects.put(
        &zcd_core::ks_state::state_object(number),
        &state.to_canonical_bytes().expect("state"),
    );
    world.objects.put(
        &ObjectName {
            bucket: dist_bucket(number),
            object: format!("zcd/{VERSION}/zcd-x86_64-unknown-linux-musl.sha256"),
        },
        format!("{SHA}  zcd-x86_64-unknown-linux-musl\n").as_bytes(),
    );
    world
        .monitoring
        .set_request_count(&killswitch_service(&project), 9);
    world.iam.insert_service_account(ServiceAccount {
        name: ServiceAccountName {
            project: project.clone(),
            account_id: SA_RUN.into(),
        },
        email: sa(SA_RUN),
        unique_id: "1".into(),
        display_name: "zcd runtime".into(),
        disabled: false,
    });
    world.wif.insert_provider(WorkloadIdentityProvider {
        name: app_wif_provider(&project, "blog"),
        spec: OidcProviderSpec {
            display_name: "GitHub".into(),
            description: String::new(),
            disabled: false,
            issuer_uri: GITHUB_OIDC_ISSUER.into(),
            allowed_audiences: Vec::new(),
            attribute_mapping: [("google.subject", "assertion.sub")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            attribute_condition: Some(
                "assertion.repository_owner_id == '10000001' && assertion.repository_id == '14'"
                    .into(),
            ),
        },
        state: WifState::Active,
    });
    world.http.set_response(
        "https://blog-fake.europe-west1.run.app/my-blog/",
        http_response(200, &[("Cache-Control", "public, max-age=300")]),
    );
    world
}

fn bucket(name: &str) -> Bucket {
    Bucket {
        name: name.into(),
        location: "us-central1".into(),
        storage_class: "STANDARD".into(),
        uniform_access: true,
        public_access_prevented: true,
        labels: Labels::new(),
        retention: None,
        default_event_based_hold: false,
        project_number: None,
    }
}

fn outcome(report: &zcd_core::audit::AuditReport, rule: RuleId) -> &Outcome {
    &report
        .results
        .iter()
        .find(|result| result.rule == rule)
        .expect("rule result")
        .outcome
}

#[test]
fn a_converged_project_has_no_findings() {
    let world = converged();
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let findings: Vec<_> = report.findings().collect();
    assert!(findings.is_empty(), "{findings:#?}");
    assert_eq!(report.unknown(), 0, "{report:#?}");
    for result in &report.results {
        assert!(
            matches!(
                result.outcome,
                Outcome::Pass
                    | Outcome::Skipped {
                        reason: SkipReason::NotApplicable,
                        ..
                    }
            ),
            "{}: {:?}",
            result.rule,
            result.outcome
        );
    }
    assert!(!report.fails(Severity::Warning));
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Full))).is_empty());
}

#[test]
fn the_audit_only_reads() {
    let world = converged();
    world.run.clear_calls();
    world.objects.clear_calls();
    block_on(run(world.ports(), &input(Profile::Full)));
    assert!(
        world
            .objects
            .calls()
            .iter()
            .all(|call| matches!(call, StateCall::Read(_)))
    );
    assert!(world.run.calls().iter().all(|call| matches!(
        call,
        zcd_testkit::RunCall::ListServices(_)
            | zcd_testkit::RunCall::TemplateSummary(_)
            | zcd_testkit::RunCall::GetService(_)
    )));
    assert!(world.firestore.mutations().is_empty());
}

#[test]
fn warnings_fail_the_standalone_audit_but_never_a_deploy() {
    let world = converged();
    let project = project_id();
    // Silent kill switch and Hosting egress near the free quota.
    world
        .monitoring
        .set_request_count(&killswitch_service(&project), 0);
    world
        .monitoring
        .set_hosting_sent_bytes(&project, 350 * 1024 * 1024);
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let rules: Vec<RuleId> = report.findings().map(|finding| finding.rule).collect();
    assert_eq!(rules, [RuleId::Heartbeat, RuleId::HostingEgress]);
    assert!(report.fails(Severity::Warning));
    assert!(!report.fails(Severity::Error));
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Full))).is_empty());
}

#[test]
fn errors_fail_the_deploy() {
    let world = converged();
    world.create(
        "europe-west1",
        "warm",
        NewService {
            template: template(1, 2, SA_RUN),
            ingress: Ingress::Internal,
            labels: Labels::new(),
        },
    );
    let errors = block_on(deploy_errors(world.ports(), &input(Profile::Full)));
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert_eq!(errors[0].rule, RuleId::MinInstances);
    assert_eq!(errors[0].resource, "service warm (europe-west1)");
}

/// The rules CI cannot run with its roles.
const CI_SKIPPED: [RuleId; 25] = [
    RuleId::LogRetention,
    RuleId::Budget,
    RuleId::ScanningApis,
    RuleId::VmDiskType,
    RuleId::VmExternalIp,
    RuleId::UnlinkingBillingOn,
    RuleId::SaKeys,
    RuleId::PublicBucket,
    RuleId::WifCondition,
    RuleId::PublicSecret,
    RuleId::Cost,
    RuleId::ArTotal,
    RuleId::Heartbeat,
    RuleId::EgressBilledRegion,
    RuleId::BudgetRaised,
    RuleId::InvalidBudget,
    RuleId::KsLevelMirror,
    RuleId::HardStopMirror,
    RuleId::HostingEgress,
    RuleId::OrphanWifProvider,
    RuleId::DispatchToken,
    RuleId::SchedulerJobs,
    RuleId::FirestoreDatabase,
    RuleId::FirestoreRules,
    RuleId::DatastoreAccess,
];

#[test]
fn ci_profile_skips_what_ci_cannot_read_and_sends_no_such_request() {
    let world = converged();
    world.deny_what_ci_lacks(false);
    let report = block_on(run(world.ports(), &input(Profile::Ci)));
    assert!(report.errors().is_empty(), "{:#?}", report.errors());
    assert_eq!(report.findings().count(), 0);
    for rule in CI_SKIPPED {
        assert!(
            matches!(
                outcome(&report, rule),
                Outcome::Skipped {
                    reason: SkipReason::Perm,
                    ..
                }
            ),
            "{rule}: {:?}",
            outcome(&report, rule)
        );
    }
    // What CI can read still runs.
    for rule in [
        RuleId::MinInstances,
        RuleId::MaxInstances,
        RuleId::CpuAlwaysAllocated,
        RuleId::RuntimeSa,
        RuleId::KillSwitch,
        RuleId::Images,
        RuleId::Region,
        RuleId::PrefixMismatch,
        RuleId::CacheHeaders,
        RuleId::DistMismatch,
    ] {
        assert_eq!(outcome(&report, rule), &Outcome::Pass, "{rule}");
    }
    // No request went to an API the CI identity has no role for.
    assert!(world.hosting.calls().is_empty());
    assert!(world.billing.calls().is_empty());
    assert!(world.budgets.calls().is_empty());
    assert!(world.buckets.calls().is_empty());
    assert!(world.monitoring.calls().is_empty());
    assert!(world.service_usage.calls().is_empty());
    assert!(world.logging.calls().is_empty());
    assert!(world.compute.calls().is_empty());
    assert!(world.iam.calls().is_empty());
    assert!(world.wif.calls().is_empty());
    assert!(world.secrets.calls().is_empty());
    assert!(world.scheduler.calls().is_empty());
    assert!(world.firestore.calls().is_empty());
    assert!(world.objects.calls().iter().all(
        |call| matches!(call, StateCall::Read(object) if object.bucket.starts_with("zcd-dist-"))
    ));
    assert!(
        world
            .projects
            .calls()
            .iter()
            .all(|call| matches!(call, zcd_testkit::ProjectsCall::GetProject(_)))
    );
    // A deploy in CI goes on.
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Ci))).is_empty());
}

#[test]
fn ci_profile_reads_the_preview_repository_a_preview_run_may_read() {
    // A preview run's identity holds repoAdmin on zcd-apps-preview only: zcd-apps answers 403.
    let world = converged();
    world.deny_what_ci_lacks(false);
    world.create(
        "europe-west1",
        "blog-preview",
        NewService {
            template: template(0, 2, SA_RUN_PREVIEW),
            ingress: Ingress::All,
            labels: Labels::from([("zcd-project".to_owned(), "blog".to_owned())]),
        },
    );
    let previews = RepositoryName {
        project: project_id(),
        location: "europe-west1".into(),
        repository: PREVIEW_REPOSITORY.into(),
    };
    for digest in ["sha256:p1", "sha256:p2", "sha256:p3"] {
        world.ar.push_image(
            &previews,
            DockerImage {
                package: "blog-preview".into(),
                ..image(digest)
            },
        );
    }
    for _ in 0..DENIALS {
        world.ar.fail_next(
            |call| match call {
                ArCall::GetRepository(name) | ArCall::ListImages(name) => {
                    name.repository == APP_REPOSITORY
                }
                _ => false,
            },
            PortError::PermissionDenied {
                message: "artifactregistry.repositories.get".into(),
            },
        );
    }
    let report = block_on(run(world.ports(), &input(Profile::Ci)));
    // The preview's own package is checked (three versions), the other repository is skipped.
    let images: Vec<_> = report
        .findings()
        .filter(|finding| finding.rule == RuleId::Images)
        .collect();
    assert_eq!(images.len(), 1, "{report:#?}");
    assert!(
        images[0].resource.contains("zcd-apps-preview/blog-preview"),
        "{:?}",
        images[0]
    );
    assert_eq!(outcome(&report, RuleId::RuntimeSa), &Outcome::Pass);
    assert_eq!(report.unknown(), 0, "{report:#?}");

    // Neither repository readable: the rule is skipped for permissions, as before.
    let world = converged();
    world.deny_what_ci_lacks(false);
    for _ in 0..DENIALS {
        world.ar.fail_next(
            |call| matches!(call, ArCall::GetRepository(_) | ArCall::ListImages(_)),
            PortError::PermissionDenied {
                message: "artifactregistry.repositories.get".into(),
            },
        );
    }
    let report = block_on(run(world.ports(), &input(Profile::Ci)));
    assert!(
        matches!(
            outcome(&report, RuleId::Images),
            Outcome::Skipped {
                reason: SkipReason::Perm,
                ..
            }
        ),
        "{:?}",
        outcome(&report, RuleId::Images)
    );
}

#[test]
fn ci_profile_with_every_read_denied_never_blocks_a_deploy() {
    // The CI identity holds no `roles/browser` (no project IAM policy) and might lose any
    // other read too: each 403 is a skipped rule, never a finding, never an unknown.
    let world = converged();
    world.deny_everything();
    let report = block_on(run(world.ports(), &input(Profile::Ci)));
    assert!(report.errors().is_empty(), "{:#?}", report.errors());
    assert_eq!(report.findings().count(), 0);
    assert_eq!(report.unknown(), 0, "{report:#?}");
    for result in &report.results {
        let local = matches!(result.rule, RuleId::PrefixMismatch | RuleId::CredentialsEnv);
        assert!(
            matches!(result.outcome, Outcome::Skipped { .. })
                || (local && result.outcome == Outcome::Pass),
            "{}: {:?}",
            result.rule,
            result.outcome
        );
    }
    // The project's IAM policy is never asked for in CI.
    assert!(
        world
            .projects
            .calls()
            .iter()
            .all(|call| matches!(call, zcd_testkit::ProjectsCall::GetProject(_))),
        "{:?}",
        world.projects.calls()
    );
    let world = converged();
    world.deny_everything();
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Ci))).is_empty());
}

/// 403s that are no permission problem: an API switched off, billing off or linked moments ago.
const OTHER_403S: [fn() -> PortError; 2] = [
    || PortError::ServiceDisabled {
        service: "run".into(),
        project: "zcd-home-4f2a1c".into(),
    },
    || PortError::BillingDisabled {
        message: "The billing account for the owning project is disabled".into(),
    },
];

#[test]
fn ci_profile_with_other_403s_never_blocks_a_deploy() {
    for error in OTHER_403S {
        let world = converged();
        world.fail_everything(error);
        let report = block_on(run(world.ports(), &input(Profile::Ci)));
        assert!(report.errors().is_empty(), "{:#?}", report.errors());
        assert_eq!(report.findings().count(), 0, "{report:#?}");
        // A read that failed for another reason is unknown, not skipped: nothing is known.
        assert!(report.unknown() > 0, "{report:#?}");
        for result in &report.results {
            let local = matches!(result.rule, RuleId::PrefixMismatch | RuleId::CredentialsEnv);
            assert!(
                matches!(
                    result.outcome,
                    Outcome::Skipped { .. } | Outcome::Unknown { .. }
                ) || (local && result.outcome == Outcome::Pass),
                "{}: {:?}",
                result.rule,
                result.outcome
            );
        }
        assert!(!report.fails(Severity::Error));
        let world = converged();
        world.fail_everything(error);
        assert!(block_on(deploy_errors(world.ports(), &input(Profile::Ci))).is_empty());
    }
}

#[test]
fn ci_without_project_read_permission_still_has_no_error() {
    let world = converged();
    world.deny_what_ci_lacks(true);
    let report = block_on(run(world.ports(), &input(Profile::Ci)));
    assert!(report.errors().is_empty(), "{:#?}", report.errors());
    for rule in [RuleId::Region, RuleId::DistMismatch] {
        assert!(
            matches!(
                outcome(&report, rule),
                Outcome::Skipped {
                    reason: SkipReason::Perm,
                    ..
                }
            ),
            "{rule}"
        );
    }
    assert_eq!(outcome(&report, RuleId::MinInstances), &Outcome::Pass);
}

#[test]
fn ci_profile_still_finds_errors_it_can_see() {
    let world = converged();
    world.deny_what_ci_lacks(false);
    world.create(
        "europe-west1",
        "wide",
        NewService {
            template: template(0, 5, SA_RUN),
            ingress: Ingress::Internal,
            labels: Labels::new(),
        },
    );
    let errors = block_on(deploy_errors(world.ports(), &input(Profile::Ci)));
    let rules: Vec<RuleId> = errors.iter().map(|finding| finding.rule).collect();
    assert_eq!(rules, [RuleId::MaxInstances]);
}

#[test]
fn a_caller_without_any_permission_gets_no_error() {
    let world = converged();
    world.deny_everything();
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert!(report.errors().is_empty(), "{:#?}", report.errors());
    for result in &report.results {
        // Only the rules over local files still run.
        let local = matches!(result.rule, RuleId::PrefixMismatch | RuleId::CredentialsEnv);
        assert!(
            matches!(result.outcome, Outcome::Skipped { .. })
                || (local && result.outcome == Outcome::Pass),
            "{}: {:?}",
            result.rule,
            result.outcome
        );
    }
}

#[test]
fn a_failed_read_is_unknown_not_a_finding() {
    let world = converged();
    world.logging.fail_next(
        |_| true,
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert!(matches!(
        outcome(&report, RuleId::LogRetention),
        Outcome::Unknown { .. }
    ));
    assert_eq!(report.findings().count(), 0);
    assert!(report.fails(Severity::Warning));
    assert!(!report.fails(Severity::Error));
}

#[test]
fn a_live_project_with_problems_is_reported() {
    let world = converged();
    let project = project_id();
    // A service on the default compute SA that the kill switch cannot close.
    world.create(
        "europe-west1",
        "rogue",
        NewService {
            template: RevisionTemplate {
                service_account: format!("{NUMBER}-compute@developer.gserviceaccount.com"),
                ..template(0, 2, SA_RUN)
            },
            ingress: Ingress::Internal,
            labels: Labels::new(),
        },
    );
    // A third image of the same package.
    world.ar.push_image(
        &RepositoryName {
            project: project.clone(),
            location: "europe-west1".into(),
            repository: APP_REPOSITORY.into(),
        },
        image("sha256:c"),
    );
    // The mirror label says 50 although the state says 0.
    block_on(world.run.set_labels(
        &killswitch_service(&project),
        &Labels::from([(LABEL_KS_LEVEL.to_owned(), "50".to_owned())]),
    ))
    .expect("labels");
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let rules: Vec<RuleId> = report.findings().map(|finding| finding.rule).collect();
    assert_eq!(
        rules,
        [RuleId::Images, RuleId::RuntimeSa, RuleId::KsLevelMirror]
    );
    let errors: Vec<RuleId> = report.errors().iter().map(|finding| finding.rule).collect();
    assert_eq!(errors, [RuleId::Images, RuleId::RuntimeSa]);
}

#[test]
fn wif_condition_checks_the_provider_of_every_known_app() {
    // `zcd ci` makes one provider per app, `gh-<app>` in the pool `zcd-github`. The audit
    // knows `blog` from zcd.toml and its service label, `notes` from a service label only.
    let world = converged();
    let project = project_id();
    world.create(
        "europe-west1",
        "notes",
        NewService {
            template: template(0, 2, SA_RUN),
            ingress: Ingress::Internal,
            labels: Labels::from([("zcd-project".to_owned(), "notes".to_owned())]),
        },
    );
    world.wif.insert_provider(WorkloadIdentityProvider {
        name: app_wif_provider(&project, "notes"),
        spec: OidcProviderSpec {
            display_name: "zcd notes".into(),
            description: String::new(),
            disabled: false,
            issuer_uri: GITHUB_OIDC_ISSUER.into(),
            allowed_audiences: Vec::new(),
            attribute_mapping: [("google.subject", "assertion.sub")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            // Owner only: another repository of the same owner gets in.
            attribute_condition: Some("assertion.repository_owner == 'Firsak'".into()),
        },
        state: WifState::Active,
    });
    world.wif.clear_calls();
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let findings: Vec<_> = report
        .findings()
        .filter(|finding| finding.rule == RuleId::WifCondition)
        .collect();
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert!(
        findings[0].resource.ends_with("/providers/gh-notes"),
        "{}",
        findings[0].resource
    );
    // Exactly the providers of the known apps were read; no fixed `github` provider.
    let read: Vec<String> = world
        .wif
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            zcd_testkit::WifCall::GetProvider(name) => Some(name.provider_id),
            _ => None,
        })
        .collect();
    assert_eq!(read, ["gh-blog", "gh-notes"]);
}

#[test]
fn a_label_that_is_no_app_name_is_not_a_provider() {
    // Label values may hold lowercase letters of any script and up to 63 characters; zcd app
    // names cannot. Such a label must not panic the audit or send a lookup for it.
    let world = converged();
    world.create(
        "europe-west1",
        "travel",
        NewService {
            template: template(0, 2, SA_RUN),
            ingress: Ingress::Internal,
            // 40 Cyrillic letters and dashes.
            labels: Labels::from([(
                "zcd-project".to_owned(),
                "\u{431}\u{43b}\u{43e}\u{433}-".repeat(8),
            )]),
        },
    );
    world.wif.clear_calls();
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert_eq!(outcome(&report, RuleId::WifCondition), &Outcome::Pass);
    assert_eq!(outcome(&report, RuleId::OrphanWifProvider), &Outcome::Pass);
    let read: Vec<String> = world
        .wif
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            zcd_testkit::WifCall::GetProvider(name) => Some(name.provider_id),
            _ => None,
        })
        .collect();
    assert_eq!(read, ["gh-blog"]);
}

#[test]
fn a_provider_whose_app_has_no_service_is_a_warning() {
    let world = converged();
    let project = project_id();
    let old = app_wif_provider(&project, "old");
    world.wif.insert_provider(WorkloadIdentityProvider {
        name: old.clone(),
        spec: OidcProviderSpec {
            display_name: "zcd old".into(),
            description: "GitHub Actions of Firsak/old for the zcd app old".into(),
            disabled: false,
            issuer_uri: GITHUB_OIDC_ISSUER.into(),
            allowed_audiences: Vec::new(),
            attribute_mapping: Default::default(),
            attribute_condition: Some(
                "assertion.repository_owner_id == '1' && assertion.repository_id == '2'".into(),
            ),
        },
        state: WifState::Active,
    });
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let findings: Vec<_> = report.findings().collect();
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].rule, RuleId::OrphanWifProvider);
    assert!(findings[0].resource.ends_with("/providers/gh-old"));
    assert!(
        findings[0]
            .fix
            .contains("`zcd down old --project zcd-home-4f2a1c`"),
        "{}",
        findings[0].fix
    );
    // A warning: it fails the standalone audit, never a deploy.
    assert!(report.fails(Severity::Warning));
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Full))).is_empty());

    // Deleted (as `zcd down` leaves it): no longer listed, nothing to report.
    world.wif.simulate_provider_deleted(&old);
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert_eq!(outcome(&report, RuleId::OrphanWifProvider), &Outcome::Pass);
}

#[test]
fn scheduled_rebuilds_are_audited_through_the_ports() {
    use zcd_core::ports::{JobState, Principal, SchedulerApi, SchedulerJob, ServiceUsageApi};
    use zcd_core::reconcile::schedule;

    let world = converged();
    let project = project_id();
    // A dispatch service that someone opened to the internet.
    world.create(
        schedule::DISPATCH_REGION,
        schedule::DISPATCH_SERVICE,
        NewService {
            template: schedule::dispatch_template(&project, "img"),
            ingress: Ingress::All,
            labels: schedule::dispatch_labels(),
        },
    );
    block_on(world.run.add_iam_binding(
        &schedule::dispatch_service(&project),
        "roles/run.invoker",
        &Principal("allUsers".into()),
    ))
    .expect("binding");
    // Four jobs of `notes`, which has no token, while Cloud Scheduler is on.
    block_on(
        world
            .service_usage
            .batch_enable(&project, &[schedule::SCHEDULER_API.to_owned()]),
    )
    .expect("enable");
    for index in 1..=4 {
        let spec = schedule::job_spec(
            &project,
            "notes",
            index,
            "0 3 * * *",
            "https://zcd-dispatch-fake.us-central1.run.app",
        );
        world.scheduler.insert_job(SchedulerJob {
            name: schedule::job_name(&project, "notes", index),
            description: spec.description,
            schedule: spec.schedule,
            time_zone: spec.time_zone,
            http: Some(spec.http),
            retry: Some(spec.retry),
            attempt_deadline: Some(spec.attempt_deadline),
            state: JobState::Enabled,
        });
    }
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let rules: Vec<RuleId> = report.findings().map(|finding| finding.rule).collect();
    assert_eq!(
        rules,
        [
            RuleId::PublicDispatch,
            RuleId::PublicDispatch,
            RuleId::DispatchToken,
            RuleId::SchedulerJobs,
            // It runs `img`, not the kill switch's image.
            RuleId::DispatchImage,
        ],
        "{:#?}",
        report.findings().collect::<Vec<_>>()
    );
    // An error about zcd-dispatch, not about the app being deployed.
    assert!(
        report
            .errors()
            .iter()
            .all(|finding| finding.about_other_service("blog"))
    );

    // A token that expires soon is a warning; with it and 3 jobs, only the dispatch stays.
    world.secrets.insert_secret(
        &schedule::token_secret(&project, "notes"),
        schedule::token_labels("notes"),
        schedule::token_annotations("Firsak/notes", "main", Some("2026-11-12")),
        Some(zcd_core::ports::SecretValue::new("github_pat_test")),
    );
    world.scheduler.clear_calls();
    block_on(
        world
            .scheduler
            .delete_job(&schedule::job_name(&project, "notes", 4)),
    )
    .expect("delete");
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let tokens: Vec<&str> = report
        .findings()
        .filter(|finding| finding.rule == RuleId::DispatchToken)
        .map(|finding| finding.message.as_str())
        .collect();
    assert_eq!(
        tokens,
        [
            "the GitHub token of notes expires on 2026-11-12, in 2 day(s): scheduled rebuilds stop then"
        ]
    );
    assert!(
        !report
            .findings()
            .any(|finding| finding.rule == RuleId::SchedulerJobs)
    );
}

/// `zcd-dispatch` and an enabled Cloud Scheduler job for each of `apps`, each app with a token
/// secret holding no version yet.
fn schedule_rebuilds(world: &World, apps: &[&str]) -> zcd_core::ports::ServiceName {
    use zcd_core::ports::{JobState, SchedulerJob, ServiceUsageApi};
    use zcd_core::reconcile::schedule;

    let project = project_id();
    world.create(
        schedule::DISPATCH_REGION,
        schedule::DISPATCH_SERVICE,
        NewService {
            template: schedule::dispatch_template(&project, "img"),
            ingress: Ingress::Internal,
            labels: schedule::dispatch_labels(),
        },
    );
    block_on(
        world
            .service_usage
            .batch_enable(&project, &[schedule::SCHEDULER_API.to_owned()]),
    )
    .expect("enable");
    for app in apps {
        let spec = schedule::job_spec(
            &project,
            app,
            1,
            "17 2 * * 3",
            "https://zcd-dispatch-fake.us-central1.run.app",
        );
        world.scheduler.insert_job(SchedulerJob {
            name: schedule::job_name(&project, app, 1),
            description: spec.description,
            schedule: spec.schedule,
            time_zone: spec.time_zone,
            http: Some(spec.http),
            retry: Some(spec.retry),
            attempt_deadline: Some(spec.attempt_deadline),
            state: JobState::Enabled,
        });
        world.secrets.insert_secret(
            &schedule::token_secret(&project, app),
            schedule::token_labels(app),
            schedule::token_annotations(&format!("Firsak/{app}"), "main", Some("2027-06-01")),
            None,
        );
    }
    schedule::dispatch_service(&project)
}

/// A refusal of `app`, `seconds` before NOW: GitHub answered 401.
fn refusal_401(app: &str, seconds: u64) -> zcd_core::ports::DispatchRefusal {
    zcd_core::ports::DispatchRefusal {
        at: UNIX_EPOCH + Duration::from_secs(NOW - seconds),
        app: Some(app.into()),
        repo: Some(format!("Firsak/{app}")),
        reason: Some("github-refused".into()),
        http_status: Some(401),
    }
}

fn dispatch_findings(report: &zcd_core::audit::AuditReport) -> Vec<zcd_core::audit::Finding> {
    report
        .findings()
        .filter(|finding| finding.rule == RuleId::DispatchRefused)
        .cloned()
        .collect()
}

#[test]
fn refused_dispatches_are_read_from_the_log_and_never_block_a_deploy() {
    use zcd_core::ports::{DISPATCH_EVENTS_MAX, SecretValue, SecretsApi};
    use zcd_core::reconcile::schedule;
    use zcd_testkit::LoggingCall;

    let world = converged();
    let project = project_id();
    // Without zcd-dispatch the log is not read.
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert_eq!(outcome(&report, RuleId::DispatchRefused), &Outcome::Pass);
    assert!(
        world
            .logging
            .calls()
            .iter()
            .all(|call| matches!(call, LoggingCall::DefaultBucket(_))),
        "{:?}",
        world.logging.calls()
    );

    // `notes` and `blog` rebuild through Cloud Scheduler.
    let dispatch = schedule_rebuilds(&world, &["notes", "blog"]);
    let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(NOW - seconds);
    // A revoked token 30 minutes ago; a refusal 8 days ago is outside the window.
    world
        .logging
        .push_refusal(&dispatch, refusal_401("notes", 1800));
    world
        .logging
        .push_refusal(&dispatch, refusal_401("notes", 8 * 86_400));
    world.logging.clear_calls();
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let found = dispatch_findings(&report);
    assert_eq!(
        found.len(),
        1,
        "{:#?}",
        report.findings().collect::<Vec<_>>()
    );
    assert_eq!(
        found[0].resource,
        "scheduled rebuilds of notes (Firsak/notes)"
    );
    assert!(
        found[0].message.contains("refused 1 scheduled rebuild(s)"),
        "{found:?}"
    );
    assert!(found[0].message.contains("GitHub answered 401"));
    assert!(found[0].message.contains("None was accepted after it"));
    // One read of the refusals over the window, one of what followed the latest refusal.
    let calls: Vec<LoggingCall> = world
        .logging
        .calls()
        .into_iter()
        .filter(|call| !matches!(call, LoggingCall::DefaultBucket(_)))
        .collect();
    assert_eq!(
        calls,
        [
            LoggingCall::DispatchRefusals {
                service: dispatch.clone(),
                since: at(7 * 86_400),
            },
            LoggingCall::DispatchedAfter {
                service: dispatch.clone(),
                app: "notes".into(),
                after: at(1800),
            },
        ]
    );
    // A warning: the standalone audit fails, a deploy goes on.
    assert_eq!(found[0].severity, Severity::Warning);
    assert!(report.fails(Severity::Warning));
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Full))).is_empty());

    // An accepted rebuild after it clears it.
    world.logging.push_dispatched(&dispatch, "notes", at(600));
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert_eq!(outcome(&report, RuleId::DispatchRefused), &Outcome::Pass);

    // Cloud Logging answers only empty pages with a next-page token: nothing is known.
    world.logging.set_empty_pages(3);
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert!(
        matches!(
            outcome(&report, RuleId::DispatchRefused),
            Outcome::Unknown { .. }
        ),
        "{:?}",
        outcome(&report, RuleId::DispatchRefused)
    );
    world.logging.set_empty_pages(0);

    // `blog` rebuilds weekly and was refused two days ago, while `notes` was refused more often
    // since than one read returns: blog's refusal is beyond the cap. It is not reported, but
    // the rule says that older refusals were not read, so it never passes cleanly.
    world
        .logging
        .push_refusal(&dispatch, refusal_401("blog", 2 * 86_400));
    for seconds in 1..=DISPATCH_EVENTS_MAX as u64 {
        world
            .logging
            .push_refusal(&dispatch, refusal_401("notes", seconds));
    }
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let found = dispatch_findings(&report);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found[0]
            .message
            .contains(&format!("refused at least {DISPATCH_EVENTS_MAX} scheduled")),
        "{found:?}"
    );
    assert_eq!(found[1].resource, "the log of zcd-dispatch");
    assert!(
        found[1]
            .message
            .contains("so an app refused only before then is not reported here"),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .all(|finding| !finding.resource.contains("blog"))
    );

    // CI holds no Logging role: no read, skipped (perm), and the deploy goes on.
    world.logging.clear_calls();
    let report = block_on(run(world.ports(), &input(Profile::Ci)));
    assert!(
        matches!(
            outcome(&report, RuleId::DispatchRefused),
            Outcome::Skipped {
                reason: SkipReason::Perm,
                ..
            }
        ),
        "{:?}",
        outcome(&report, RuleId::DispatchRefused)
    );
    assert!(world.logging.calls().is_empty());
    assert!(block_on(deploy_errors(world.ports(), &input(Profile::Ci))).is_empty());

    // A person without permission to read logs: 403, skipped (perm), never an error; on the
    // follow-up read as on the first.
    for denied_call in [
        (|call: &LoggingCall| matches!(call, LoggingCall::DispatchRefusals { .. }))
            as fn(&LoggingCall) -> bool,
        |call: &LoggingCall| matches!(call, LoggingCall::DispatchedAfter { .. }),
    ] {
        world.logging.fail_next(denied_call, denied());
        let report = block_on(run(world.ports(), &input(Profile::Full)));
        assert!(matches!(
            outcome(&report, RuleId::DispatchRefused),
            Outcome::Skipped {
                reason: SkipReason::Perm,
                ..
            }
        ));
        assert!(report.errors().is_empty(), "{:#?}", report.errors());
    }
    // Another failure of a follow-up read keeps the refusals already read: still reported.
    let before = dispatch_findings(&block_on(run(world.ports(), &input(Profile::Full)))).len();
    assert!(before > 0);
    world.logging.fail_next(
        |call: &LoggingCall| matches!(call, LoggingCall::DispatchedAfter { .. }),
        PortError::Unavailable {
            message: "backend error".into(),
        },
    );
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert_eq!(dispatch_findings(&report).len(), before, "{report:#?}");
    assert!(report.errors().is_empty(), "{:#?}", report.errors());

    // A new token stored after the latest refusal: taken as fixed until the next scheduled run
    // tells. The read still stopped at its cap, so that finding stays.
    block_on(world.secrets.add_version(
        &schedule::token_secret(&project, "notes"),
        &SecretValue::new("github_pat_new"),
    ))
    .expect("add version");
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let found = dispatch_findings(&report);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].resource, "the log of zcd-dispatch");
}

#[test]
fn refused_apps_are_followed_up_up_to_the_cap() {
    use zcd_core::audit::DISPATCH_APPS_MAX;
    use zcd_core::reconcile::schedule;
    use zcd_testkit::{LoggingCall, SecretsCall};

    let world = converged();
    let apps = ["a1", "a2", "a3", "a4", "a5", "a6"];
    assert_eq!(apps.len(), DISPATCH_APPS_MAX + 1);
    let dispatch = schedule_rebuilds(&world, &apps);
    // `a1` has the newest refusal, `a6` the oldest.
    for (index, app) in apps.iter().enumerate() {
        world
            .logging
            .push_refusal(&dispatch, refusal_401(app, 600 * (index as u64 + 1)));
    }
    world.logging.clear_calls();
    world.secrets.clear_calls();
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let found = dispatch_findings(&report);
    assert_eq!(found.len(), apps.len(), "{found:#?}");
    // The apps with the newest refusals are checked; the last one is named as not checked.
    let followed: Vec<String> = world
        .logging
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            LoggingCall::DispatchedAfter { app, .. } => Some(app),
            _ => None,
        })
        .collect();
    assert_eq!(followed, ["a1", "a2", "a3", "a4", "a5"]);
    // One more read of the token secret's versions for each app checked than for the one not
    // checked (`secret-versions` reads every secret's versions too).
    let calls = world.secrets.calls();
    let token_reads = |app: &str| {
        let secret = schedule::token_secret_id(app);
        calls
            .iter()
            .filter(|call| matches!(call, SecretsCall::ListVersions(name) if name.secret == secret))
            .count()
    };
    let unchecked = token_reads("a6");
    for app in &apps[..DISPATCH_APPS_MAX] {
        assert_eq!(token_reads(app), unchecked + 1, "{app}");
    }
    for finding in &found[..DISPATCH_APPS_MAX] {
        assert!(
            finding.message.contains("None was accepted after it"),
            "{finding:?}"
        );
    }
    assert!(
        found[DISPATCH_APPS_MAX]
            .message
            .contains("Whether one was accepted after it was not checked"),
        "{found:?}"
    );
    assert!(found[DISPATCH_APPS_MAX].resource.contains("a6"));
}

#[test]
fn scheduler_jobs_add_up_over_every_zcd_project_and_location() {
    use zcd_core::ports::{JobName, JobState, SchedulerJob, ServiceUsageApi};
    use zcd_core::reconcile::schedule;

    let project_with = |id: &str, labels: &[(&str, &str)]| Project {
        id: ProjectId::parse(id).expect("project"),
        number: ProjectNumber(7),
        display_name: id.into(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    };
    let base = converged();
    let world = World {
        projects: base
            .projects
            .with_project(project_with(
                "zcd-notes-9b8a7c",
                &[(LABEL_HOST, "isolated")],
            ))
            .with_project(project_with("family-photos-123456", &[])),
        ..base
    };
    block_on(
        world
            .service_usage
            .batch_enable(&project_id(), &[schedule::SCHEDULER_API.to_owned()]),
    )
    .expect("enable");
    let job = |project: &str, location: &str, id: &str| SchedulerJob {
        name: JobName {
            project: ProjectId::parse(project).expect("project"),
            location: location.into(),
            job: id.into(),
        },
        description: String::new(),
        schedule: "0 3 * * *".into(),
        time_zone: "Etc/UTC".into(),
        http: None,
        retry: None,
        attempt_deadline: None,
        state: JobState::Enabled,
    };
    // Two jobs of other tools here, in two locations; two in another zcd project; five in a
    // project without zcd, which the audit never reads.
    world
        .scheduler
        .insert_job(job("zcd-home-4f2a1c", "us-central1", "export"));
    world
        .scheduler
        .insert_job(job("zcd-home-4f2a1c", "europe-west1", "backup"));
    world
        .scheduler
        .insert_job(job("zcd-notes-9b8a7c", "us-central1", "a"));
    world
        .scheduler
        .insert_job(job("zcd-notes-9b8a7c", "asia-east1", "b"));
    for n in 0..5 {
        world
            .scheduler
            .insert_job(job("family-photos-123456", "us-central1", &format!("p{n}")));
    }
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let Outcome::Findings { findings } = outcome(&report, RuleId::SchedulerJobs) else {
        panic!("{:?}", outcome(&report, RuleId::SchedulerJobs))
    };
    let message = &findings[0].message;
    assert!(message.starts_with("4 jobs"), "{message}");
    assert!(
        message.contains("zcd-home-4f2a1c: 2, zcd-notes-9b8a7c: 2"),
        "{message}"
    );
    assert!(!message.contains("family-photos"), "{message}");
    let listed: Vec<String> = world
        .scheduler
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            zcd_testkit::SchedulerCall::ListAllJobs(project) => Some(project.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(listed, ["zcd-home-4f2a1c", "zcd-notes-9b8a7c"]);
}

#[test]
fn active_secret_versions_add_up_over_the_zcd_projects() {
    use zcd_core::ports::{SecretName, SecretValue};

    let project_with = |id: &str, labels: &[(&str, &str)]| Project {
        id: ProjectId::parse(id).expect("project"),
        number: ProjectNumber(7),
        display_name: id.into(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    };
    let base = converged();
    let world = World {
        projects: base
            .projects
            .with_project(project_with(
                "zcd-notes-9b8a7c",
                &[(LABEL_HOST, "isolated")],
            ))
            .with_project(project_with("family-photos-123456", &[])),
        ..base
    };
    let seed = |project: &str, secret: &str| {
        world.secrets.insert_secret(
            &SecretName {
                project: ProjectId::parse(project).expect("project"),
                secret: secret.into(),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("value")),
        );
    };
    for n in 0..4 {
        seed("zcd-home-4f2a1c", &format!("s{n}"));
    }
    for n in 0..3 {
        seed("zcd-notes-9b8a7c", &format!("n{n}"));
    }
    // A project without zcd is never read.
    for n in 0..9 {
        seed("family-photos-123456", &format!("p{n}"));
    }
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let Outcome::Findings { findings } = outcome(&report, RuleId::SecretVersions) else {
        panic!("{:?}", outcome(&report, RuleId::SecretVersions))
    };
    let message = &findings[0].message;
    assert!(message.starts_with("7 active secret versions"), "{message}");
    assert!(
        message.contains("zcd-home-4f2a1c: 4, zcd-notes-9b8a7c: 3"),
        "{message}"
    );
    assert!(!message.contains("family-photos"), "{message}");
    assert!(
        world
            .secrets
            .calls()
            .iter()
            .all(|call| !format!("{call:?}").contains("family-photos")),
        "the non-zcd project is never read"
    );
}

#[test]
fn a_preview_routed_on_the_preview_site_is_not_billed_egress() {
    use zcd_core::ports::HostingApi;
    let world = converged();
    let project = project_id();
    world.create(
        "europe-west1",
        "blog-preview",
        NewService {
            template: template(0, 2, SA_RUN),
            ingress: Ingress::All,
            labels: Labels::from([("zcd-project".to_owned(), "blog".to_owned())]),
        },
    );
    // Public and on no site yet: a finding that points to `zcd route --preview`.
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    let Outcome::Findings { findings } = outcome(&report, RuleId::EgressBilledRegion) else {
        panic!("expected a finding: {report:#?}");
    };
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].resource, "service blog-preview (europe-west1)");
    assert!(
        findings[0].fix.contains("`zcd route --preview`"),
        "{}",
        findings[0].fix
    );

    // The rewrite on the second site of the project (`<project>-preview`) counts.
    let site = SiteId(format!("{project}-preview"));
    block_on(world.hosting.create_site(&project, &site)).expect("site");
    let config = HostingConfig {
        rewrites: vec![Rewrite {
            pattern: UrlPattern::Glob("/my-blog{,/**}".into()),
            target: RewriteTarget::Run {
                service_id: "blog-preview".into(),
                region: "europe-west1".into(),
            },
        }],
        ..HostingConfig::default()
    };
    let version = block_on(world.hosting.create_version(&site, &config)).expect("version");
    block_on(world.hosting.release(&site, &version)).expect("release");
    let report = block_on(run(world.ports(), &input(Profile::Full)));
    assert_eq!(
        outcome(&report, RuleId::EgressBilledRegion),
        &Outcome::Pass,
        "{report:#?}"
    );
}
