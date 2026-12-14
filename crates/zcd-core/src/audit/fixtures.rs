//! Test fixtures: a converged project where every rule passes ([`clean`]). Each rule test makes
//! one change to it ("bad") and checks the rule against both.

use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

use crate::ks_state::{
    HardStop, HardStopMode, KsState, LABEL_FAST_ALERTS, LABEL_HARD_STOP, LABEL_KS_LEVEL,
    LABEL_TRIPWIRE,
};
use crate::manifest::Manifest;
use crate::ports::{
    BillingAccountId, BillingInfo, Budget, BudgetName, CreditTypesTreatment, DockerImage,
    IamBinding, IamPolicy, Ingress, LogBucket, Money, OidcProviderSpec, Principal, Project,
    ProjectId, ProjectNumber, ProjectState, Repository, RepositoryName, SecretName, Service,
    ServiceName, SiteId, TemplateSummary, WifState, WorkloadIdentityProvider,
};
use crate::reconcile::init::{LABEL_HOST, LABEL_REGION, REQUIRED_APIS};

use super::snapshot::{
    AccountKeys, BucketPolicy, CacheProbe, DistObjects, Observed, RepositoryView, RoutedService,
    ServiceView, Snapshot, StateBucketView, StateObject,
};
use super::{
    Finding, LocalFacts, Outcome, Profile, RuleId, SkipReason, SourceFile, app_wif_provider,
    evaluate_rule,
};

pub const NUMBER: u64 = 123_456_789_012;
pub const VERSION: &str = "0.1.0";
pub const SHA: &str = "abababababababababababababababababababababababababababababababab";
/// 2026-11-10T09:00:00Z.
pub const NOW: u64 = 1_794_301_200;

pub fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

fn sa(account: &str) -> String {
    format!("{account}@zcd-home-4f2a1c.iam.gserviceaccount.com")
}

pub fn static_manifest() -> Manifest {
    Manifest::from_toml_str(
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n\
         [run]\nport = 80\n[route]\ndomain = \"example.com\"\npath = \"/my-blog\"\n",
    )
    .expect("manifest")
}

fn template(min: u32, max: u32, account: &str) -> TemplateSummary {
    TemplateSummary {
        image: Some("img".into()),
        min_instances: Some(min),
        max_instances: Some(max),
        concurrency: None,
        request_timeout: None,
        memory: Some("256Mi".into()),
        cpu: Some("1".into()),
        cpu_idle: Some(true),
        service_account: Some(sa(account)),
        env: Vec::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

fn service(region: &str, name: &str, ingress: Ingress, labels: &[(&str, &str)]) -> Service {
    Service {
        name: ServiceName {
            project: project_id(),
            region: region.into(),
            service: name.into(),
        },
        ingress,
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        uri: Some(format!("https://{name}-abc.a.run.app")),
        latest_ready_revision: Some(format!("{name}-00001-abc")),
        scaling: Default::default(),
        traffic: Vec::new(),
        image: Some("img".into()),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

/// A policy with one unconditional binding of `role` to `member`.
pub fn private_policy(role: &str, member: &str) -> IamPolicy {
    IamPolicy {
        version: 1,
        etag: Some("e".into()),
        bindings: vec![IamBinding {
            role: role.into(),
            members: vec![Principal(member.into())],
            condition: None,
        }],
    }
}

/// A converged shared host with one routed static app; every rule passes.
pub fn clean() -> Snapshot {
    let project = project_id();
    let mut provider_mapping = BTreeMap::new();
    provider_mapping.insert("google.subject".to_owned(), "assertion.sub".to_owned());
    Snapshot {
        project: project.clone(),
        profile: Profile::Full,
        now: UNIX_EPOCH + Duration::from_secs(NOW),
        local: LocalFacts {
            manifest: Some(static_manifest()),
            nginx_configs: vec![SourceFile {
                path: "nginx.conf".into(),
                content: "server {\n  listen 80;\n  rewrite ^/my-blog(?:/(.*))?$ /$1 \
                          last;\n  location / { root /usr/share/nginx/html; }\n}\n"
                    .into(),
            }],
            astro_configs: vec![SourceFile {
                path: "astro.config.mjs".into(),
                content: "export default defineConfig({ base: '/my-blog/' });".into(),
            }],
            workflows: vec![SourceFile {
                path: ".github/workflows/zcd-deploy.yml".into(),
                content: format!("env:\n  ZCD_VERSION: {VERSION}\n  ZCD_SHA256: {SHA}\n"),
            }],
            zcd_version: VERSION.into(),
            zcd_sha256: None,
            zcd_dist_error: None,
            credentials_env: None,
            github_actions: false,
        },
        project_meta: Observed::Ok(Project {
            id: project.clone(),
            number: ProjectNumber(NUMBER),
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
        services: Observed::Ok(vec![
            ServiceView {
                service: service(
                    "us-central1",
                    "zcd-killswitch",
                    Ingress::Internal,
                    &[(LABEL_KS_LEVEL, "0")],
                ),
                template: Some(template(0, 1, "zcd-killswitch")),
            },
            ServiceView {
                service: service(
                    "europe-west1",
                    "blog",
                    Ingress::All,
                    &[("zcd-project", "blog")],
                ),
                template: Some(template(0, 2, "zcd-run")),
            },
        ]),
        repositories: Observed::Ok(vec![RepositoryView {
            repository: Repository {
                name: RepositoryName {
                    project: project.clone(),
                    location: "europe-west1".into(),
                    repository: "zcd-apps".into(),
                },
                size_bytes: 20_000_000,
                cleanup: None,
            },
            images: ["sha256:a", "sha256:b"]
                .into_iter()
                .map(|digest| DockerImage {
                    package: "blog".into(),
                    digest: digest.into(),
                    tags: Vec::new(),
                    size_bytes: 10_000_000,
                    uploaded_at: UNIX_EPOCH,
                })
                .collect(),
        }]),
        ar_bytes: Observed::Ok(vec![(project.clone(), 70_000_000)]),
        log_bucket: Observed::Ok(LogBucket {
            retention_days: 30,
            locked: false,
        }),
        billing: Observed::Ok(BillingInfo {
            project: project.clone(),
            account: Some(BillingAccountId("000000-000000-000000".into())),
            enabled: true,
        }),
        budget: Observed::Ok(Some(Budget {
            name: BudgetName("billingAccounts/000000-000000-000000/budgets/b1".into()),
            display_name: format!("zcd budget {project}"),
            amount: Some(Money {
                currency_code: "EUR".into(),
                units: 1,
                nanos: 0,
            }),
            projects: vec![ProjectNumber(NUMBER)],
            threshold_percents: vec![50, 100],
            credit_types: CreditTypesTreatment::IncludeAll,
            pubsub_topic: Some(format!("projects/{project}/topics/zcd-ks-budget")),
        })),
        state: Observed::Ok(StateObject::Present(Box::new(KsState::fresh(HardStop {
            mode: HardStopMode::Off,
            consented_by: None,
            consented_at: None,
            project_id: project.to_string(),
        })))),
        history: Observed::Ok(None),
        heartbeat: Observed::Ok(7),
        hosting_bytes: Observed::Ok(10 * 1024 * 1024),
        routes: Observed::Ok(vec![RoutedService {
            site: SiteId(project.to_string()),
            service_id: "blog".into(),
            region: "europe-west1".into(),
        }]),
        enabled_apis: Observed::Ok(REQUIRED_APIS.iter().map(|api| (*api).to_owned()).collect()),
        instances: Observed::Ok(Vec::new()),
        disks: Observed::Ok(Vec::new()),
        sa_keys: Observed::Ok(vec![AccountKeys {
            email: sa("zcd-run"),
            keys: Vec::new(),
        }]),
        buckets: Observed::Ok(vec![
            BucketPolicy {
                bucket: format!("zcd-state-{NUMBER}"),
                policy: Some(private_policy(
                    "roles/storage.objectAdmin",
                    &format!("serviceAccount:{}", sa("zcd-killswitch")),
                )),
            },
            BucketPolicy {
                bucket: format!("zcd-dist-{NUMBER}"),
                policy: Some(private_policy(
                    "roles/storage.objectViewer",
                    "principalSet://iam.googleapis.com/projects/1/locations/global/\
                     workloadIdentityPools/zcd-github/attribute.repository/Firsak/blog",
                )),
            },
        ]),
        state_bucket: Observed::Ok(StateBucketView {
            name: format!("zcd-state-{NUMBER}"),
            bucket: Some(crate::ports::Bucket {
                name: format!("zcd-state-{NUMBER}"),
                location: "us-central1".into(),
                storage_class: "STANDARD".into(),
                uniform_access: true,
                public_access_prevented: true,
                labels: BTreeMap::new(),
                retention: None,
                default_event_based_hold: false,
                project_number: None,
            }),
            object: Some(crate::ports::ObjectInfo {
                name: crate::ks_state::state_object(ProjectNumber(NUMBER)),
                generation: crate::ports::Generation(7),
                size_bytes: 600,
                content_type: Some("application/json".into()),
                event_based_hold: false,
                temporary_hold: false,
                retain_until: None,
            }),
        }),
        wif: Observed::Ok(vec![WorkloadIdentityProvider {
            name: app_wif_provider(&project, "blog"),
            spec: OidcProviderSpec {
                display_name: "GitHub".into(),
                description: String::new(),
                disabled: false,
                issuer_uri: crate::ports::GITHUB_OIDC_ISSUER.into(),
                allowed_audiences: Vec::new(),
                attribute_mapping: provider_mapping,
                attribute_condition: Some(
                    "assertion.repository_owner_id == '10000001' && assertion.repository_id == \
                     '14'"
                        .into(),
                ),
            },
            state: WifState::Active,
        }]),
        wif_pool: Observed::Ok(vec![WorkloadIdentityProvider {
            name: app_wif_provider(&project, "blog"),
            spec: OidcProviderSpec {
                display_name: "zcd blog".into(),
                description: "GitHub Actions of Firsak/blog for the zcd app blog".into(),
                disabled: false,
                issuer_uri: crate::ports::GITHUB_OIDC_ISSUER.into(),
                allowed_audiences: Vec::new(),
                attribute_mapping: BTreeMap::new(),
                attribute_condition: Some("assertion.repository_id == '14'".into()),
            },
            state: WifState::Active,
        }]),
        secrets: Observed::Ok(vec![(
            SecretName {
                project: project.clone(),
                secret: "blog-preview-htpasswd".into(),
            },
            private_policy(
                "roles/secretmanager.secretAccessor",
                &format!("serviceAccount:{}", sa("zcd-run")),
            ),
        )]),
        cache_probe: Observed::Ok(CacheProbe {
            url: "https://blog-abc.a.run.app/my-blog/".into(),
            status: 200,
            cache_control: Some("public, max-age=300".into()),
        }),
        dist: Observed::Ok(DistObjects {
            bucket: format!("zcd-dist-{NUMBER}"),
            sha256: BTreeMap::from([(VERSION.to_owned(), Some(SHA.to_owned()))]),
        }),
        dispatch_invokers: Observed::Ok(None),
        scheduler_jobs: Observed::Ok(Vec::new()),
        scheduler_counts: Observed::Ok(vec![(project_id(), 0)]),
        secret_versions: Observed::Ok(vec![(project_id(), 1)]),
        dispatch_tokens: Observed::Ok(BTreeMap::new()),
        dispatch_log: Observed::Ok(None),
        database_secrets: Observed::Ok(Vec::new()),
        app_secrets: Observed::Ok(Vec::new()),
        own_accounts: Observed::Ok(Vec::new()),
        firestore: Observed::Ok(super::snapshot::FirestoreView {
            databases: Vec::new(),
            rules: None,
        }),
        data_access: Observed::Ok(super::snapshot::DataAccess::default()),
        postgres: Observed::Ok(super::snapshot::PostgresView::default()),
        account_compute: Observed::Ok(Default::default()),
        graduate: Observed::Ok(Default::default()),
        free_tier_use: Observed::Ok(Default::default()),
    }
}

/// The app service view (`blog`).
pub fn app_view(snapshot: &mut Snapshot) -> &mut ServiceView {
    match &mut snapshot.services {
        Observed::Ok(services) => services
            .iter_mut()
            .find(|view| view.service.name.service == "blog")
            .expect("blog"),
        _ => panic!("services are not observed"),
    }
}

/// The app's template.
pub fn app_template(snapshot: &mut Snapshot) -> &mut TemplateSummary {
    app_view(snapshot).template.as_mut().expect("template")
}

/// The kill-switch service view.
pub fn killswitch_view(snapshot: &mut Snapshot) -> &mut ServiceView {
    match &mut snapshot.services {
        Observed::Ok(services) => services
            .iter_mut()
            .find(|view| view.service.name.service == "zcd-killswitch")
            .expect("kill switch"),
        _ => panic!("services are not observed"),
    }
}

pub fn assert_pass(rule: RuleId, snapshot: &Snapshot) {
    let result = evaluate_rule(rule, snapshot);
    assert_eq!(result.outcome, Outcome::Pass, "{rule} should pass");
}

pub fn assert_findings(rule: RuleId, snapshot: &Snapshot, count: usize) -> Vec<Finding> {
    match evaluate_rule(rule, snapshot).outcome {
        Outcome::Findings { findings } => {
            assert_eq!(findings.len(), count, "{rule}: {findings:#?}");
            for finding in &findings {
                assert_eq!(finding.rule, rule);
                // A finding may be milder than its rule (`wif-condition` by name), never harsher.
                assert!(finding.severity <= rule.severity(), "{finding}");
                assert!(!finding.fix.is_empty(), "{rule} has a fix");
            }
            findings
        }
        other => panic!("{rule} should find {count}, got {other:?}"),
    }
}

pub fn assert_skipped(rule: RuleId, snapshot: &Snapshot) {
    let outcome = evaluate_rule(rule, snapshot).outcome;
    assert!(
        matches!(outcome, Outcome::Skipped { .. }),
        "{rule} should be skipped, got {outcome:?}"
    );
}

pub fn assert_skipped_perm(rule: RuleId, snapshot: &Snapshot) {
    let outcome = evaluate_rule(rule, snapshot).outcome;
    assert!(
        matches!(
            outcome,
            Outcome::Skipped {
                reason: SkipReason::Perm,
                ..
            }
        ),
        "{rule} should be skipped (perm), got {outcome:?}"
    );
}

pub fn assert_unknown(rule: RuleId, snapshot: &Snapshot) {
    let outcome = evaluate_rule(rule, snapshot).outcome;
    assert!(
        matches!(outcome, Outcome::Unknown { .. }),
        "{rule} should be unknown, got {outcome:?}"
    );
}

#[test]
fn the_clean_fixture_passes_every_rule() {
    let report = super::evaluate(&clean());
    for result in &report.results {
        assert_eq!(result.outcome, Outcome::Pass, "{}", result.rule);
    }
    assert_eq!(report.results.len(), RuleId::ALL.len());
}
