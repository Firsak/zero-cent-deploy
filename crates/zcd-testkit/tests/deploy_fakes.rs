//! The port methods added for deploy, audit and teardown on their fakes: each behaves like its API
//! where those reconcilers rely on it, records calls and honours injected
//! faults. Every fake is used through `dyn Port`, as reconcilers will.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zcd_core::ports::*;
use zcd_testkit::*;

fn project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("valid project id")
}

fn unavailable() -> PortError {
    PortError::Unavailable {
        message: "injected".into(),
    }
}

fn blog() -> ServiceName {
    ServiceName {
        project: project(),
        region: "europe-west1".into(),
        service: "blog".into(),
    }
}

fn template(revision: &str, commit: &str) -> RevisionTemplate {
    RevisionTemplate {
        revision: Some(revision.into()),
        image: format!("europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:{commit}"),
        port: 80,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 2,
        concurrency: None,
        request_timeout: None,
        service_account: "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
        env: Vec::new(),
        labels: [("zcd-cold-ms".to_owned(), "812".to_owned())].into(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

#[test]
fn run_fake_records_revisions_and_models_a_failed_candidate() {
    let fake = Arc::new(FakeRun::new());
    let run: Arc<dyn RunApi> = fake.clone();
    let spec = NewService {
        template: template("blog-00001-a", "c1"),
        ingress: Ingress::All,
        labels: Labels::new(),
    };
    block_on(run.create_service(&blog(), &spec)).expect("created");
    block_on(run.update_template(
        &blog(),
        &template("blog-00002-b", "c2"),
        &[],
        ServiceScalingWrite::Reset,
    ))
    .expect("candidate");
    let candidate = RevisionName {
        service: blog(),
        revision: "blog-00002-b".into(),
    };
    let read = block_on(run.get_revision(&candidate))
        .expect("read")
        .expect("exists");
    assert_eq!(read.readiness, RevisionReadiness::Ready);
    assert_eq!(read.labels["zcd-cold-ms"], "812");
    fake.simulate_revision_failed(&candidate, "container failed to start");
    assert!(matches!(
        block_on(run.get_revision(&candidate))
            .expect("read")
            .expect("exists")
            .readiness,
        RevisionReadiness::Failed { .. }
    ));
    let names: Vec<String> = block_on(run.list_revisions(&blog()))
        .expect("listed")
        .into_iter()
        .map(|revision| revision.name.revision)
        .collect();
    assert_eq!(names, ["blog-00002-b", "blog-00001-a"]);
    let summary = block_on(run.template_summary(&blog()))
        .expect("summary")
        .expect("exists");
    assert_eq!(summary.cpu_idle, Some(true));
    let ghost = ServiceName {
        service: "ghost".into(),
        ..blog()
    };
    assert!(matches!(
        block_on(run.list_revisions(&ghost)),
        Err(PortError::NotFound { .. })
    ));
    fake.fail_next(
        |call| matches!(call, RunCall::GetRevision(_)),
        unavailable(),
    );
    assert!(block_on(run.get_revision(&candidate)).is_err());
}

#[test]
fn hosting_fake_lists_versions_and_releases_and_protects_the_live_version() {
    let site = SiteId("zcd-home-4f2a1c".into());
    let fake = Arc::new(
        FakeHosting::new()
            .with_site(Site {
                id: site.clone(),
                project: project(),
                default_url: "https://zcd-home-4f2a1c.web.app".into(),
            })
            .with_live_config(&site, HostingConfig::default()),
    );
    let hosting: Arc<dyn HostingApi> = fake.clone();
    let first = block_on(hosting.current_release(&site))
        .expect("release")
        .and_then(|release| release.version)
        .expect("live");
    let second =
        block_on(hosting.create_version(&site, &HostingConfig::default())).expect("version");
    block_on(hosting.release(&site, &second)).expect("released");
    let versions = block_on(hosting.list_versions(&site)).expect("versions");
    assert_eq!(
        versions.iter().map(|v| v.name.clone()).collect::<Vec<_>>(),
        [second.clone(), first.clone()]
    );
    let releases = block_on(hosting.list_releases(&site)).expect("releases");
    assert_eq!(releases[0].version.as_ref(), Some(&second));
    assert_eq!(releases.len(), 2);
    assert!(matches!(
        block_on(hosting.delete_version(&second)),
        Err(PortError::FailedPrecondition { .. })
    ));
    block_on(hosting.delete_version(&first)).expect("old version deleted");
    assert_eq!(block_on(hosting.get_version(&first)), Ok(None));
    // Like the live API, a custom domain and its records exist only after the create. The
    // create's own answer still has the certificate in CERT_PREPARING without its
    // `_acme-challenge` record; a later read lists it.
    assert_eq!(
        block_on(hosting.get_custom_domain(&site, "blog.example.com")),
        Ok(None)
    );
    let states = |domain: &CustomDomain| {
        (
            domain.host_state.clone(),
            domain.ownership_state.clone(),
            domain.cert_state.clone(),
        )
    };
    let kinds = |domain: &CustomDomain| -> Vec<(DnsRecordKind, String, String)> {
        domain
            .required_records
            .iter()
            .map(|r| (r.kind.clone(), r.name.clone(), r.content.clone()))
            .collect()
    };
    let cname = (
        DnsRecordKind::Cname,
        "blog.example.com".to_owned(),
        format!("{}.web.app", site.0),
    );
    let created =
        block_on(hosting.create_custom_domain(&site, "blog.example.com")).expect("created");
    assert_eq!(
        states(&created),
        (
            "HOST_UNHOSTED".into(),
            "OWNERSHIP_MISSING".into(),
            "CERT_PREPARING".into()
        )
    );
    assert_eq!(kinds(&created), std::slice::from_ref(&cname));
    let read = block_on(hosting.get_custom_domain(&site, "blog.example.com"))
        .expect("read")
        .expect("exists");
    assert_eq!(
        states(&read),
        (
            "HOST_UNHOSTED".into(),
            "OWNERSHIP_MISSING".into(),
            "CERT_VALIDATING".into()
        )
    );
    assert_eq!(
        kinds(&read),
        [
            cname,
            (
                DnsRecordKind::Txt,
                "_acme-challenge.blog.example.com".to_owned(),
                "fake-acme-challenge".to_owned()
            ),
        ]
    );
    assert!(matches!(
        block_on(hosting.create_custom_domain(&site, "blog.example.com")),
        Err(PortError::AlreadyExists { .. })
    ));
    fake.fail_next(
        |call| matches!(call, HostingCall::ListReleases(_)),
        unavailable(),
    );
    assert!(block_on(hosting.list_releases(&site)).is_err());
}

#[test]
fn ar_fake_lists_repositories_and_guards_policies_with_etags() {
    let fake = Arc::new(FakeAr::new());
    let ar: Arc<dyn ArApi> = fake.clone();
    let apps = RepositoryName {
        project: project(),
        location: "europe-west1".into(),
        repository: "zcd-apps".into(),
    };
    let policy = CleanupPolicy {
        keep_count: 2,
        dry_run: false,
    };
    block_on(ar.create_repository(&apps, &policy)).expect("created");
    assert_eq!(
        block_on(ar.list_repositories(&project(), "europe-west1"))
            .expect("listed")
            .len(),
        1
    );
    assert!(
        block_on(ar.list_repositories(&project(), "us-central1"))
            .expect("listed")
            .is_empty()
    );
    let mut read = block_on(ar.get_repository_policy(&apps)).expect("policy");
    let stale = read.clone();
    let ci = Principal("principalSet://iam.googleapis.com/projects/1/x".into());
    assert!(read.add_member("roles/artifactregistry.writer", &ci));
    block_on(ar.set_repository_policy(&apps, &read)).expect("written");
    assert!(matches!(
        block_on(ar.set_repository_policy(&apps, &stale)),
        Err(PortError::Conflict { .. })
    ));
    assert!(
        fake.repository_policy(&apps)
            .expect("stored")
            .has_member("roles/artifactregistry.writer", &ci)
    );
    let missing = RepositoryName {
        repository: "nope".into(),
        ..apps
    };
    assert!(matches!(
        block_on(ar.get_repository_policy(&missing)),
        Err(PortError::NotFound { .. })
    ));
}

#[test]
fn image_builder_fake_pushes_app_builds_into_the_registry() {
    let registry = Arc::new(FakeAr::new());
    let apps = RepositoryName {
        project: project(),
        location: "europe-west1".into(),
        repository: "zcd-apps".into(),
    };
    block_on(registry.create_repository(
        &apps,
        &CleanupPolicy {
            keep_count: 2,
            dry_run: false,
        },
    ))
    .expect("repo");
    let fake = Arc::new(FakeImageBuilder::pushing_to(registry.clone()));
    fake.set_app_image_bytes(10 * 1024 * 1024);
    let builder: Arc<dyn AppImageBuilder> = fake.clone();
    let build = |tag: &str| AppBuild {
        repo_root: PathBuf::from("/work/blog"),
        context_dir: PathBuf::from("/work/blog"),
        dockerfile: "Dockerfile".into(),
        build_args: [("ZCD_BUILD_DATE".to_owned(), "2026-11-11".to_owned())].into(),
        no_cache: true,
        image: DockerImageRef {
            repository: apps.clone(),
            package: "blog".into(),
            tag: tag.into(),
        },
    };
    let first = block_on(builder.build_app(&build("c1"))).expect("built");
    let second = block_on(builder.build_app(&build("c2"))).expect("built");
    assert_ne!(first, second);
    assert_eq!(block_on(builder.build_app(&build("c1"))), Ok(first.clone()));
    let images = registry.images(&apps);
    assert_eq!(images.len(), 3);
    assert_eq!(images[0].size_bytes, 10 * 1024 * 1024);
    assert!(matches!(&fake.calls()[0], ImageBuilderCall::BuildApp(b) if b.no_cache));
}

#[test]
fn local_smoke_and_http_probe_fakes() {
    let smoke = Arc::new(FakeLocalSmoke::new());
    let local: Arc<dyn LocalSmoke> = smoke.clone();
    let spec = LocalSmokeSpec {
        image: "img:good".into(),
        port: 80,
        path: "/blog/".into(),
        env: Default::default(),
        timeout: Duration::from_secs(30),
    };
    let measured = block_on(local.smoke(&spec)).expect("default");
    assert_eq!(measured.cold_start, Duration::from_millis(800));
    smoke.set_result(
        "img:bad",
        Err(PortError::FailedPrecondition {
            message: "no 200 within 30 s".into(),
        }),
    );
    let broken = LocalSmokeSpec {
        image: "img:bad".into(),
        ..spec
    };
    assert!(block_on(local.smoke(&broken)).is_err());

    let fake = Arc::new(FakeHttpProbe::new());
    let probe: Arc<dyn HttpProbe> = fake.clone();
    let url = "https://zcd-cand---blog-fake.europe-west1.run.app/blog/";
    fake.set_response(
        url,
        http_response(401, &[("Cache-Control", "private, no-store")]),
    );
    fake.set_authenticated_response(url, http_response(200, &[]));
    let anonymous = HttpProbeRequest {
        url: url.into(),
        basic_auth: None,
    };
    let answer = block_on(probe.get(&anonymous)).expect("answer");
    assert_eq!(answer.status, 401);
    assert_eq!(answer.headers["cache-control"], "private, no-store");
    let with_password = HttpProbeRequest {
        url: url.into(),
        basic_auth: Some(("preview".into(), SecretValue::new("s3cret"))),
    };
    assert_eq!(
        block_on(probe.get(&with_password)).expect("answer").status,
        200
    );
    assert!(!format!("{:?}", fake.calls()).contains("s3cret"));
    assert!(matches!(
        block_on(probe.get(&HttpProbeRequest {
            url: "https://unknown.example/".into(),
            basic_auth: None,
        })),
        Err(PortError::Unavailable { .. })
    ));
}

#[test]
fn iam_fake_lists_accounts_and_user_managed_keys() {
    let fake = Arc::new(FakeIam::new());
    let iam: Arc<dyn IamApi> = fake.clone();
    let run_sa = ServiceAccountName {
        project: project(),
        account_id: "zcd-run".into(),
    };
    block_on(iam.create_service_account(
        &run_sa,
        &NewServiceAccount {
            display_name: "zcd runtime".into(),
            description: String::new(),
        },
    ))
    .expect("created");
    let compute_email = "100000000042-compute@developer.gserviceaccount.com";
    fake.insert_service_account(ServiceAccount {
        name: ServiceAccountName {
            project: project(),
            account_id: "100000000042-compute".into(),
        },
        email: compute_email.into(),
        unique_id: "2".into(),
        display_name: "Compute Engine default service account".into(),
        disabled: false,
    });
    fake.add_user_managed_key(
        compute_email,
        ServiceAccountKey {
            name: format!(
                "projects/{}/serviceAccounts/{compute_email}/keys/k1",
                project()
            ),
            key_id: "k1".into(),
            valid_after: None,
            valid_before: None,
            disabled: false,
        },
    );
    assert_eq!(
        block_on(iam.list_service_accounts(&project()))
            .expect("listed")
            .len(),
        2
    );
    assert_eq!(
        block_on(iam.list_user_managed_keys(&project(), compute_email))
            .expect("keys")
            .len(),
        1
    );
    assert_eq!(
        block_on(iam.list_user_managed_keys(&project(), &run_sa.email())),
        Ok(Vec::new())
    );
    assert!(matches!(
        block_on(iam.list_user_managed_keys(&project(), "ghost@x.iam.gserviceaccount.com")),
        Err(PortError::NotFound { .. })
    ));
}

#[test]
fn compute_monitoring_and_secrets_fakes_answer_the_audit_reads() {
    let vm = InstanceName {
        project: project(),
        zone: "us-central1-a".into(),
        instance: "pg-micro".into(),
    };
    let fake = Arc::new(
        FakeCompute::new()
            .with_instance_details(Instance {
                name: vm.clone(),
                status: InstanceStatus::Running,
                external_access: true,
                external_ips: vec!["34.122.1.2".into()],
                machine_type: String::new(),
                labels: Default::default(),
                tags: Vec::new(),
                service_accounts: Vec::new(),
                network_interfaces: Vec::new(),
                disks: Vec::new(),
                deletion_protection: false,
                metadata: Default::default(),
                last_start: None,
            })
            .with_disk(Disk {
                project: project(),
                location: "us-central1-a".into(),
                name: "pg-micro".into(),
                disk_type: "pd-balanced".into(),
                size_gb: 10,
                users: vec!["pg-micro".into()],
                labels: Default::default(),
                attached_before: false,
            }),
    );
    let compute: Arc<dyn ComputeApi> = fake.clone();
    let instances = block_on(compute.list_instances(&project())).expect("instances");
    assert!(instances[0].external_access);
    fake.set_status(&vm, InstanceStatus::Terminated);
    // A status change keeps the address configuration.
    assert!(block_on(compute.list_instances(&project())).expect("instances")[0].external_access);
    assert_eq!(
        block_on(compute.list_disks(&project())).expect("disks")[0].disk_type,
        "pd-balanced"
    );

    let monitoring = Arc::new(FakeMonitoring::new());
    monitoring.set_hosting_sent_bytes(&project(), 400 * 1024 * 1024);
    let api: Arc<dyn MonitoringApi> = monitoring.clone();
    assert_eq!(
        block_on(api.hosting_sent_bytes(&project(), Duration::from_secs(86_400))),
        Ok(400 * 1024 * 1024)
    );

    let secrets = Arc::new(FakeSecrets::new());
    let api: Arc<dyn SecretsApi> = secrets.clone();
    let name = SecretName {
        project: project(),
        secret: "blog-preview-htpasswd".into(),
    };
    let labels: Labels = [("zcd-project".to_owned(), "blog".to_owned())].into();
    block_on(api.create_secret(&name, &labels)).expect("created");
    let runtime =
        Principal("serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    block_on(api.grant_accessor(&name, &runtime)).expect("granted");
    secrets.add_foreign_binding(
        &name,
        IamBinding {
            role: "roles/secretmanager.secretAccessor".into(),
            members: vec![Principal("allUsers".into())],
            condition: None,
        },
    );
    let policy = block_on(api.get_secret_policy(&name)).expect("policy");
    assert!(policy.has_member("roles/secretmanager.secretAccessor", &runtime));
    assert!(policy.has_member(
        "roles/secretmanager.secretAccessor",
        &Principal("allUsers".into())
    ));
    let listed = block_on(api.list_secrets(&project())).expect("listed");
    assert_eq!(listed[0].labels, labels);
    secrets.fail_next(
        |call| matches!(call, SecretsCall::ListSecrets(_)),
        unavailable(),
    );
    assert!(block_on(api.list_secrets(&project())).is_err());
}

#[test]
fn workload_identity_fake_follows_the_iam_lifecycle() {
    let fake = Arc::new(FakeWorkloadIdentity::new());
    let wif: Arc<dyn WorkloadIdentityApi> = fake.clone();
    let pool = WorkloadIdentityPoolName {
        project: project(),
        pool_id: "zcd-github".into(),
    };
    let provider = WorkloadIdentityProviderName {
        pool: pool.clone(),
        provider_id: "github".into(),
    };
    let pool_spec = WorkloadIdentityPoolSpec {
        display_name: "zcd GitHub Actions".into(),
        description: String::new(),
        disabled: false,
    };
    let spec = OidcProviderSpec {
        display_name: "GitHub".into(),
        description: String::new(),
        disabled: false,
        issuer_uri: GITHUB_OIDC_ISSUER.into(),
        allowed_audiences: Vec::new(),
        attribute_mapping: [("google.subject".to_owned(), "assertion.sub".to_owned())].into(),
        attribute_condition: Some("assertion.repository_owner == 'Firsak'".into()),
    };
    // A provider needs its pool, and GitHub tokens need a condition.
    assert!(matches!(
        block_on(wif.create_provider(&provider, &spec)),
        Err(PortError::NotFound { .. })
    ));
    block_on(wif.create_pool(&pool, &pool_spec)).expect("pool");
    let open = OidcProviderSpec {
        attribute_condition: None,
        ..spec.clone()
    };
    assert!(matches!(
        block_on(wif.create_provider(&provider, &open)),
        Err(PortError::InvalidArgument { .. })
    ));
    block_on(wif.create_provider(&provider, &spec)).expect("provider");
    assert_eq!(
        block_on(wif.get_provider(&provider))
            .expect("read")
            .expect("exists")
            .spec
            .attribute_condition,
        spec.attribute_condition
    );
    fake.simulate_pool_deleted(&pool);
    assert!(matches!(
        block_on(wif.create_pool(&pool, &pool_spec)),
        Err(PortError::AlreadyExists { .. })
    ));
    assert!(matches!(
        block_on(wif.update_pool(&pool, &pool_spec)),
        Err(PortError::FailedPrecondition { .. })
    ));
    assert_eq!(
        block_on(wif.undelete_pool(&pool)).expect("undeleted").state,
        WifState::Active
    );
    fake.fail_next(
        |call| matches!(call, WifCall::UpdateProvider { .. }),
        unavailable(),
    );
    assert!(block_on(wif.update_provider(&provider, &spec)).is_err());
    assert!(matches!(
        fake.calls().last(),
        Some(WifCall::UpdateProvider { .. })
    ));
}
