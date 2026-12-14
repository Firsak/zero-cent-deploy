//! Every fake behaves like its API where zcd relies on it, records calls, and honours injected
//! faults. Each test uses the fake through `dyn Port`, as reconcilers will.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use zcd_core::ports::*;
use zcd_testkit::*;

fn project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("valid project id")
}

#[test]
fn token_source_is_static_and_recorded() {
    let fake = Arc::new(StaticTokenSource::default());
    let source: Arc<dyn TokenSource> = fake.clone();
    assert_eq!(
        block_on(source.access_token()).expect("token").secret(),
        FAKE_TOKEN
    );
    let info = block_on(source.describe()).expect("info");
    assert_eq!(info.kind, CredentialKind::AuthorizedUser);
    fake.fail_next(
        |call| *call == TokenCall::AccessToken,
        PortError::Unauthenticated {
            message: "expired".into(),
        },
    );
    assert!(block_on(source.access_token()).is_err());
    assert_eq!(fake.token_requests(), 2);
    assert_eq!(
        fake.calls(),
        [
            TokenCall::AccessToken,
            TokenCall::Describe,
            TokenCall::AccessToken
        ]
    );
}

#[test]
fn run_fake_reports_missing_services_and_injected_faults() {
    let fake = Arc::new(FakeRun::new());
    let run: Arc<dyn RunApi> = fake.clone();
    let name = ServiceName {
        project: project(),
        region: "europe-west1".into(),
        service: "ghost".into(),
    };
    assert_eq!(block_on(run.get_service(&name)), Ok(None));
    assert!(matches!(
        block_on(run.set_ingress(&name, Ingress::Internal)),
        Err(PortError::NotFound { .. })
    ));
    fake.fail_next(
        |call| matches!(call, RunCall::ListServices(_)),
        PortError::ServiceDisabled {
            service: "run.googleapis.com".into(),
            project: project().to_string(),
        },
    );
    assert!(matches!(
        block_on(run.list_services(&project())),
        Err(PortError::ServiceDisabled { .. })
    ));
    assert_eq!(block_on(run.list_services(&project())), Ok(Vec::new()));
    let member = Principal("allUsers".into());
    assert!(block_on(run.add_iam_binding(&name, "roles/run.invoker", &member)).is_err());
    assert_eq!(fake.calls().len(), 5);
}

fn blog_service() -> ServiceName {
    ServiceName {
        project: project(),
        region: "us-central1".into(),
        service: "blog".into(),
    }
}

fn run_template(revision: &str) -> RevisionTemplate {
    RevisionTemplate {
        revision: Some(revision.into()),
        image: "us-central1-docker.pkg.dev/zcd-home-4f2a1c/blog/blog:src-1".into(),
        port: 80,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 2,
        concurrency: None,
        request_timeout: None,
        service_account: "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
        env: Vec::new(),
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

/// The fake mirrors the Cloud Run rules that deploy and the kill switch rely on:
/// a template patch never touches ingress, and `set_labels` replaces the whole map.
#[test]
fn run_fake_keeps_ingress_on_template_patches_and_replaces_labels() {
    let fake = Arc::new(FakeRun::new());
    let run: Arc<dyn RunApi> = fake.clone();
    let labels: Labels = [("zcd-project".to_owned(), "blog".to_owned())].into();
    block_on(run.create_service(
        &blog_service(),
        &NewService {
            template: run_template("blog-00001-aaa"),
            ingress: Ingress::All,
            labels: labels.clone(),
        },
    ))
    .expect("create");

    // Kill switch (Python, out of band) closes the service mid-deploy.
    fake.simulate_ingress_change(&blog_service(), Ingress::Internal);

    let candidate = [
        TrafficTarget {
            revision: TrafficRevision::Latest,
            percent: 100,
            tag: None,
        },
        TrafficTarget {
            revision: TrafficRevision::Named("blog-00002-bbb".into()),
            percent: 0,
            tag: Some("zcd-cand".into()),
        },
    ];
    let deployed = block_on(run.update_template(
        &blog_service(),
        &run_template("blog-00002-bbb"),
        &candidate,
        ServiceScalingWrite::Reset,
    ))
    .expect("deploy");
    assert_eq!(
        deployed.ingress,
        Ingress::Internal,
        "template patch must not touch ingress"
    );
    assert_eq!(
        deployed.latest_ready_revision.as_deref(),
        Some("blog-00002-bbb")
    );
    assert_eq!(
        deployed.traffic[1].uri.as_deref(),
        Some("https://zcd-cand---blog-fake.us-central1.run.app")
    );

    // set_labels replaces the whole map, which is why callers merge first.
    let replaced = block_on(run.set_labels(
        &blog_service(),
        &[("zcd-commit".to_owned(), "abc".to_owned())].into(),
    ))
    .expect("labels");
    assert!(!replaced.labels.contains_key("zcd-project"));

    assert!(matches!(
        fake.calls().as_slice(),
        [
            RunCall::CreateService { .. },
            RunCall::UpdateTemplate { .. },
            RunCall::SetLabels { .. }
        ]
    ));
}

/// Like the REST adapter: sidecars are reported by name, the app's env gets its `PORT` once a
/// sidecar takes the requests, a template write drops containers zcd did not write, and a
/// kept minimum is set at the service level with the maximum kept (refused above it).
#[test]
fn run_fake_models_sidecars_and_kept_instances() {
    let fake = Arc::new(FakeRun::new());
    let run: Arc<dyn RunApi> = fake.clone();
    block_on(run.create_service(
        &blog_service(),
        &NewService {
            template: run_template("blog-00001-aaa"),
            ingress: Ingress::All,
            labels: Labels::new(),
        },
    ))
    .expect("create");
    let mut service = fake.service(&blog_service()).expect("service");
    service.unexpected_containers = vec!["proxy".into()];
    service.scaling.max_instances = Some(20);
    fake.insert_service(service);

    let mut filtered = run_template("blog-00002-bbb");
    filtered.sidecars.push(Sidecar {
        name: FILTER_CONTAINER.into(),
        image: "filter".into(),
        port: Some(8081),
        cpu: FILTER_CPU.into(),
        memory: FILTER_MEMORY.into(),
        env: Vec::new(),
        depends_on_app: true,
        secret_volume: None,
    });
    // Above the revision maximum, then above the service-level one: refused, nothing changes.
    for (template, min, why) in [
        (filtered.clone(), 3, "revision maximum 2"),
        (
            RevisionTemplate {
                max_instances: 30,
                ..filtered.clone()
            },
            21,
            "service-level maximum 20",
        ),
    ] {
        let err = block_on(run.update_template(
            &blog_service(),
            &template,
            &[],
            ServiceScalingWrite::Keep { min },
        ))
        .expect_err("refused");
        assert!(
            matches!(&err, PortError::InvalidArgument { message } if message.contains(why)),
            "{err:?}"
        );
    }
    // Like the REST adapter: a sidecar other than the filter, or one setting PORT, is refused.
    let mut renamed = filtered.clone();
    renamed.sidecars[0].name = "proxy".into();
    let mut own_port = filtered.clone();
    own_port.sidecars[0].env.push(EnvVar {
        name: "PORT".into(),
        value: EnvValue::Literal("8081".into()),
    });
    for bad in [renamed, own_port] {
        assert!(matches!(
            block_on(run.update_template(&blog_service(), &bad, &[], ServiceScalingWrite::Reset)),
            Err(PortError::InvalidArgument { .. })
        ));
        assert!(matches!(
            block_on(run.create_service(
                &ServiceName {
                    service: "other".into(),
                    ..blog_service()
                },
                &NewService {
                    template: bad.clone(),
                    ingress: Ingress::All,
                    labels: Labels::new(),
                },
            )),
            Err(PortError::InvalidArgument { .. })
        ));
    }
    assert_eq!(
        fake.service(&blog_service())
            .expect("service")
            .unexpected_containers,
        ["proxy"]
    );
    let deployed = block_on(run.update_template(
        &blog_service(),
        &filtered,
        &[],
        ServiceScalingWrite::Keep { min: 1 },
    ))
    .expect("deploy");
    assert_eq!(deployed.sidecars, [FILTER_CONTAINER]);
    assert!(deployed.unexpected_containers.is_empty());
    assert_eq!(deployed.image.as_deref(), Some(filtered.image.as_str()));
    assert_eq!(
        deployed.scaling,
        ServiceScaling {
            min_instances: 1,
            max_instances: Some(20),
            ..ServiceScaling::default()
        }
    );
    let revision = block_on(run.get_revision(&RevisionName {
        service: blog_service(),
        revision: "blog-00002-bbb".into(),
    }))
    .expect("read")
    .expect("exists");
    assert_eq!(revision.sidecars, [FILTER_CONTAINER]);
    assert_eq!(revision.env, filtered.app_env());
    let summary = block_on(run.template_summary(&blog_service()))
        .expect("read")
        .expect("exists");
    assert_eq!(summary.sidecars, [FILTER_CONTAINER]);
    assert_eq!(summary.cpu_idle, Some(true));

    let plain = block_on(run.update_template(
        &blog_service(),
        &run_template("blog-00003-ccc"),
        &[],
        ServiceScalingWrite::Reset,
    ))
    .expect("deploy");
    assert!(plain.sidecars.is_empty());
    assert_eq!(plain.scaling.min_instances, 0);
    assert_eq!(plain.scaling.max_instances, Some(20));
}

#[test]
fn hosting_fake_rejects_rereleasing_the_live_version() {
    let site = SiteId("zcd-home-4f2a1c".into());
    let config = HostingConfig {
        rewrites: vec![Rewrite {
            pattern: UrlPattern::Glob("/blog/**".into()),
            target: RewriteTarget::Run {
                service_id: "blog".into(),
                region: "europe-west1".into(),
            },
        }],
        ..HostingConfig::default()
    };
    let fake = Arc::new(FakeHosting::new());
    let hosting: Arc<dyn HostingApi> = fake.clone();
    block_on(hosting.create_site(&project(), &site)).expect("site");
    assert_eq!(block_on(hosting.current_release(&site)), Ok(None));

    let v1 = block_on(hosting.create_version(&site, &config)).expect("version");
    let first = block_on(hosting.release(&site, &v1)).expect("release");
    assert_eq!(first.kind, ReleaseKind::Deploy);
    assert!(matches!(
        block_on(hosting.release(&site, &v1)),
        Err(PortError::FailedPrecondition { .. })
    ));

    // Kill switch disables the site; revive re-releases the prior version (ROLLBACK).
    fake.simulate_site_disable(&site);
    let live = block_on(hosting.current_release(&site))
        .expect("read")
        .expect("release");
    assert_eq!((live.kind, live.version), (ReleaseKind::SiteDisable, None));
    let back = block_on(hosting.release(&site, &v1)).expect("rollback");
    assert_eq!(back.kind, ReleaseKind::Rollback);

    let stored = block_on(hosting.get_version(&v1))
        .expect("get")
        .expect("exists");
    assert_eq!(stored.config, config);
    assert_eq!(fake.releases(&site).len(), 3);

    // As seen live: the create's answer lists only the address record (the certificate is
    // still CERT_PREPARING); a later read adds the `_acme-challenge` TXT.
    let domain = block_on(hosting.create_custom_domain(&site, "blog.example.com")).expect("domain");
    assert_eq!(domain.cert_state, "CERT_PREPARING");
    assert_eq!(domain.required_records.len(), 1);
    assert!(matches!(
        block_on(hosting.create_custom_domain(&site, "blog.example.com")),
        Err(PortError::AlreadyExists { .. })
    ));
    let read = block_on(hosting.get_custom_domain(&site, "blog.example.com"))
        .expect("read")
        .expect("exists");
    assert_eq!(read.cert_state, "CERT_VALIDATING");
    assert_eq!(read.required_records.len(), 2);
    assert_eq!(read.required_records[0], domain.required_records[0]);
    let missing = SiteId("nope".into());
    assert!(matches!(
        block_on(hosting.current_release(&missing)),
        Err(PortError::NotFound { .. })
    ));
}

#[test]
fn hosting_fake_soft_deletes_custom_domains_as_seen_live() {
    let site = SiteId("zcd-home-4f2a1c".into());
    let fake = Arc::new(FakeHosting::new());
    let hosting: Arc<dyn HostingApi> = fake.clone();
    block_on(hosting.create_site(&project(), &site)).expect("site");
    let name = "blog.example.com";
    block_on(hosting.create_custom_domain(&site, name)).expect("domain");
    let mut active = block_on(hosting.get_custom_domain(&site, name))
        .expect("read")
        .expect("exists");
    assert!(!active.is_deleted());
    active.host_state = "HOST_ACTIVE".into();
    active.ownership_state = "OWNERSHIP_ACTIVE".into();
    fake.set_custom_domain(&site, active.clone());

    // Deleted: still readable with its old states and records, left out of the list.
    fake.simulate_custom_domain_delete(&site, name, "2026-11-28T20:15:18Z", "2026-12-28T20:15:18Z");
    let deleted = block_on(hosting.get_custom_domain(&site, name))
        .expect("read")
        .expect("still readable");
    assert_eq!(deleted.deleted_at.as_deref(), Some("2026-11-28T20:15:18Z"));
    assert_eq!(deleted.purge_at.as_deref(), Some("2026-12-28T20:15:18Z"));
    assert_eq!(
        (deleted.host_state.as_str(), &deleted.required_records),
        ("HOST_ACTIVE", &active.required_records)
    );
    assert_eq!(
        block_on(hosting.list_custom_domains(&project(), &site)),
        Ok(Vec::new())
    );

    // A create of the same name replaces it with a fresh domain, listed again.
    block_on(hosting.create_custom_domain(&site, name)).expect("created anew");
    let fresh = block_on(hosting.get_custom_domain(&site, name))
        .expect("read")
        .expect("exists");
    assert_eq!(
        (
            fresh.host_state.as_str(),
            fresh.ownership_state.as_str(),
            fresh.deleted_at.as_deref(),
            fresh.purge_at.as_deref()
        ),
        ("HOST_UNHOSTED", "OWNERSHIP_MISSING", None, None)
    );
    assert_eq!(
        block_on(hosting.list_custom_domains(&project(), &site)),
        Ok(vec![fresh])
    );
    // A create over a live domain is still refused.
    assert!(matches!(
        block_on(hosting.create_custom_domain(&site, name)),
        Err(PortError::AlreadyExists { .. })
    ));
}

#[test]
fn hosting_fake_reports_records_found_in_dns_and_update_times_as_the_adapter_does() {
    let site = SiteId("zcd-home-4f2a1c".into());
    let fake = Arc::new(FakeHosting::new());
    let hosting: Arc<dyn HostingApi> = fake.clone();
    block_on(hosting.create_site(&project(), &site)).expect("site");
    let name = "blog.example.com";
    let challenge = |content: &str| RequiredDnsRecord {
        name: format!("_acme-challenge.{name}"),
        kind: DnsRecordKind::Txt,
        content: content.into(),
    };
    // Firebase finds the challenge TXT with the value it asks for, and an old one elsewhere.
    fake.set_records_in_dns(&[
        RequiredDnsRecord {
            name: format!("_acme-challenge.{name}."),
            ..challenge("fake-acme-challenge")
        },
        challenge("old"),
    ]);
    let created = block_on(hosting.create_custom_domain(&site, name)).expect("domain");
    let read = block_on(hosting.get_custom_domain(&site, name))
        .expect("read")
        .expect("exists");
    assert_eq!(
        read.required_records
            .iter()
            .map(|r| r.kind.clone())
            .collect::<Vec<_>>(),
        [DnsRecordKind::Cname]
    );
    assert_eq!(read.present_records, [challenge("fake-acme-challenge")]);
    // Each create gives a new updateTime; a delete sets it to the delete time.
    let first = created.updated_at.clone().expect("updateTime");
    assert_eq!(read.updated_at.as_deref(), Some(first.as_str()));
    fake.simulate_custom_domain_delete(&site, name, "2026-11-28T20:15:18Z", "2026-12-28T20:15:18Z");
    let deleted = block_on(hosting.get_custom_domain(&site, name))
        .expect("read")
        .expect("exists");
    assert_eq!(deleted.updated_at.as_deref(), Some("2026-11-28T20:15:18Z"));
    let anew = block_on(hosting.create_custom_domain(&site, name)).expect("created anew");
    assert!(
        anew.updated_at.is_some() && anew.updated_at.as_deref() != Some(first.as_str()),
        "{anew:?}"
    );

    // A release with a message keeps it, in the history and in the recorded call.
    let version = block_on(hosting.create_version(&site, &HostingConfig::default())).expect("v");
    let release =
        block_on(hosting.release_with_message(&site, &version, "refreshed")).expect("release");
    assert_eq!(release.message.as_deref(), Some("refreshed"));
    let listed = block_on(hosting.list_releases(&site)).expect("listed");
    assert_eq!(listed[0].message.as_deref(), Some("refreshed"));
    assert!(fake.calls().contains(&HostingCall::Release {
        site: site.clone(),
        version,
        message: Some("refreshed".into()),
    }));
}

#[test]
fn billing_and_budgets_fakes() {
    let account = BillingAccount {
        id: BillingAccountId("000000-000000-000000".into()),
        display_name: "Main".into(),
        open: true,
        currency_code: "EUR".into(),
    };
    let fake = Arc::new(FakeBilling::new().with_account(account.clone()));
    let billing: Arc<dyn BillingApi> = fake.clone();
    let info = block_on(billing.billing_info(&project())).expect("info");
    assert!(!info.enabled);
    let linked = block_on(billing.link_billing(&project(), &account.id)).expect("link");
    assert!(linked.enabled);
    fake.simulate_unlink(&project());
    assert!(
        !block_on(billing.billing_info(&project()))
            .expect("info")
            .enabled
    );
    let unknown = BillingAccountId("111111-111111-111111".into());
    assert!(matches!(
        block_on(billing.link_billing(&project(), &unknown)),
        Err(PortError::NotFound { .. })
    ));
    assert_eq!(
        block_on(billing.list_billing_accounts()),
        Ok(vec![account.clone()])
    );
    // Linked projects are counted per account; the kill switch's unlink frees the slot.
    assert_eq!(block_on(billing.count_linked_projects(&account.id)), Ok(0));
    block_on(billing.link_billing(&project(), &account.id)).expect("relink");
    assert_eq!(block_on(billing.count_linked_projects(&account.id)), Ok(1));
    let other = ProjectId::parse("zcd-other-1a2b3c").expect("valid project id");
    let fake = Arc::new(
        FakeBilling::new()
            .with_account(account.clone())
            .with_link(BillingInfo {
                project: other.clone(),
                account: Some(account.id.clone()),
                enabled: true,
            })
            .with_link(BillingInfo {
                project: project(),
                account: Some(account.id.clone()),
                enabled: true,
            }),
    );
    let billing: Arc<dyn BillingApi> = fake.clone();
    assert_eq!(block_on(billing.count_linked_projects(&account.id)), Ok(2));
    fake.simulate_unlink(&other);
    assert_eq!(block_on(billing.count_linked_projects(&account.id)), Ok(1));
    assert!(matches!(
        block_on(billing.count_linked_projects(&unknown)),
        Err(PortError::NotFound { .. })
    ));
    fake.fail_next(
        |call| matches!(call, BillingCall::CountLinkedProjects(_)),
        PortError::PermissionDenied {
            message: "billing.resourceAssociations.list".into(),
        },
    );
    assert!(matches!(
        block_on(billing.count_linked_projects(&account.id)),
        Err(PortError::PermissionDenied { .. })
    ));
    assert_eq!(
        fake.calls().last(),
        Some(&BillingCall::CountLinkedProjects(account.id.clone()))
    );

    let fake = Arc::new(FakeBudgets::new());
    let budgets: Arc<dyn BudgetsApi> = fake.clone();
    let one_eur = Money {
        currency_code: "EUR".into(),
        units: 1,
        nanos: 0,
    };
    let created = block_on(budgets.create_budget(
        &account.id,
        &BudgetSpec {
            display_name: "zcd-zcd-home-4f2a1c".into(),
            amount: one_eur.clone(),
            projects: vec![ProjectNumber(100_000_000_879)],
            threshold_percents: vec![50, 100],
            credit_types: CreditTypesTreatment::IncludeSpecified(vec!["FREE_TIER".into()]),
            pubsub_topic: Some("projects/zcd-home-4f2a1c/topics/zcd-ks-budget".into()),
        },
    ))
    .expect("budget");
    let raised = Money {
        units: 5,
        ..one_eur
    };
    let updated = block_on(budgets.set_budget_amount(&created.name, &raised)).expect("raise");
    assert_eq!(updated.amount, Some(raised));
    assert_eq!(
        block_on(budgets.list_budgets(&account.id))
            .expect("list")
            .len(),
        1
    );
    assert!(
        block_on(budgets.list_budgets(&unknown))
            .expect("list")
            .is_empty()
    );
    assert_eq!(fake.calls().len(), 4);
}

#[test]
fn artifact_registry_fake() {
    let repo = RepositoryName {
        project: project(),
        location: "us-central1".into(),
        repository: "blog".into(),
    };
    let fake = Arc::new(FakeAr::new());
    let ar: Arc<dyn ArApi> = fake.clone();
    assert_eq!(block_on(ar.get_repository(&repo)), Ok(None));
    let policy = CleanupPolicy {
        keep_count: 2,
        dry_run: true,
    };
    block_on(ar.create_repository(&repo, &policy)).expect("create");
    let image = |digest: &str, size| DockerImage {
        package: "blog".into(),
        digest: digest.into(),
        tags: vec![],
        size_bytes: size,
        uploaded_at: UNIX_EPOCH,
    };
    fake.push_image(&repo, image("sha256:a", 10));
    fake.push_image(&repo, image("sha256:b", 20));
    let enforced = CleanupPolicy {
        dry_run: false,
        ..policy
    };
    let updated = block_on(ar.set_cleanup_policy(&repo, &enforced)).expect("policy");
    assert_eq!((updated.size_bytes, updated.cleanup), (30, Some(enforced)));
    block_on(ar.delete_image(&repo, "blog", "sha256:a")).expect("delete");
    assert!(block_on(ar.delete_image(&repo, "blog", "sha256:a")).is_err());
    assert_eq!(block_on(ar.list_images(&repo)).expect("list").len(), 1);
    block_on(ar.delete_package(&repo, "blog")).expect("delete package");
    assert!(fake.images(&repo).is_empty());
}

#[test]
fn state_store_fake_enforces_generation_preconditions() {
    let object = ObjectName {
        bucket: "zcd-state-100000000879".into(),
        object: "killswitch/state.json".into(),
    };
    let fake = Arc::new(FakeStateStore::new());
    let store: Arc<dyn StateStore> = fake.clone();
    assert_eq!(block_on(store.read(&object)), Ok(None));
    let g1 = block_on(store.write(
        &object,
        b"{\"trip_level\":0}",
        WritePrecondition::DoesNotExist,
    ))
    .expect("create");
    assert!(matches!(
        block_on(store.write(&object, b"{}", WritePrecondition::DoesNotExist)),
        Err(PortError::Conflict { .. })
    ));
    let g2 = block_on(store.write(
        &object,
        b"{\"trip_level\":50}",
        WritePrecondition::GenerationMatch(g1),
    ))
    .expect("cas");
    assert!(g2 > g1);
    // A writer still holding g1 lost the race.
    assert!(matches!(
        block_on(store.write(&object, b"{}", WritePrecondition::GenerationMatch(g1))),
        Err(PortError::Conflict { .. })
    ));
    let read = block_on(store.read(&object))
        .expect("read")
        .expect("exists");
    assert_eq!(
        (read.bytes.as_slice(), read.generation),
        (&b"{\"trip_level\":50}"[..], g2)
    );
    assert_eq!(fake.object_names(), [object]);
}

#[test]
fn monitoring_and_asset_fakes() {
    let service = ServiceName {
        project: project(),
        region: "us-central1".into(),
        service: "zcd-killswitch".into(),
    };
    let fake = Arc::new(FakeMonitoring::new());
    let monitoring: Arc<dyn MonitoringApi> = fake.clone();
    let day = Duration::from_secs(26 * 3600);
    assert_eq!(block_on(monitoring.run_request_count(&service, day)), Ok(0));
    fake.set_request_count(&service, 3);
    assert_eq!(block_on(monitoring.run_request_count(&service, day)), Ok(3));
    assert_eq!(
        fake.calls()[0],
        MonitoringCall::RunRequestCount {
            service: service.clone(),
            window: day
        }
    );

    let fake = Arc::new(FakeAsset::new());
    let asset: Arc<dyn AssetApi> = fake.clone();
    let labelled = AssetRef {
        name: "//run.googleapis.com/projects/zcd-home-4f2a1c/locations/us-central1/services/blog"
            .into(),
        asset_type: "run.googleapis.com/Service".into(),
        location: Some("us-central1".into()),
        labels: [("zcd-project".to_owned(), "blog".to_owned())].into(),
    };
    fake.add_asset(&project(), labelled.clone());
    assert_eq!(
        block_on(asset.search_by_label(&project(), "zcd-project", None)),
        Ok(vec![labelled.clone()])
    );
    assert_eq!(
        block_on(asset.search_by_label(&project(), "zcd-project", Some("other"))),
        Ok(vec![])
    );
    assert_eq!(
        block_on(asset.search_by_label(&project(), "zcd-purpose", None)),
        Ok(vec![])
    );
}

#[test]
fn secrets_fake_keeps_payloads_out_of_debug_output() {
    let name = SecretName {
        project: project(),
        secret: "blog-preview-htpasswd".into(),
    };
    let fake = Arc::new(FakeSecrets::new());
    let secrets: Arc<dyn SecretsApi> = fake.clone();
    block_on(secrets.create_secret(&name, &Labels::new())).expect("create");
    assert!(matches!(
        block_on(secrets.create_secret(&name, &Labels::new())),
        Err(PortError::AlreadyExists { .. })
    ));
    let v1 = block_on(secrets.add_version(&name, &SecretValue::new("user:hash"))).expect("v1");
    let v2 = block_on(secrets.add_version(&name, &SecretValue::new("user:hash2"))).expect("v2");
    assert_eq!((v1.version.as_str(), v2.version.as_str()), ("1", "2"));
    block_on(secrets.destroy_version(&v1)).expect("destroy");
    let versions = block_on(secrets.list_versions(&name)).expect("list");
    assert_eq!(versions[0].state, SecretVersionState::Destroyed);
    assert_eq!(fake.payload(&v1), None);
    assert_eq!(fake.payload(&v2), Some(SecretValue::new("user:hash2")));
    let runtime =
        Principal("serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    block_on(secrets.grant_accessor(&name, &runtime)).expect("grant");
    assert_eq!(fake.accessors(&name), [runtime]);
    assert!(!format!("{:?}", fake.calls()).contains("user:hash"));
    block_on(secrets.delete_secret(&name)).expect("delete");
    assert_eq!(block_on(secrets.get_secret(&name)), Ok(None));
}

#[test]
fn dns_fake_finds_the_most_specific_zone() {
    let apex = ZoneId("zone-apex".into());
    let sub = ZoneId("zone-sub".into());
    let fake = Arc::new(
        FakeDns::new()
            .with_zone("example.com", apex.clone())
            .with_zone("dev.example.com", sub.clone()),
    );
    let dns: Arc<dyn DnsApi> = fake.clone();
    assert_eq!(
        block_on(dns.find_zone("blog.example.com")),
        Ok(Some(apex.clone()))
    );
    assert_eq!(
        block_on(dns.find_zone("app.dev.example.com.")),
        Ok(Some(sub))
    );
    assert_eq!(block_on(dns.find_zone("example.org")), Ok(None));
    assert_eq!(block_on(dns.find_zone("notexample.com")), Ok(None));

    let spec = DnsRecordSpec {
        name: "blog.example.com".into(),
        kind: DnsRecordKind::A,
        content: "199.36.158.100".into(),
        ttl: 300,
        proxied: false,
    };
    let created = block_on(dns.create_record(&apex, &spec)).expect("create");
    assert_eq!(
        block_on(dns.list_records(&apex, "blog.example.com")),
        Ok(vec![created.clone()])
    );
    let moved = DnsRecordSpec {
        content: "199.36.158.101".into(),
        ..spec
    };
    assert_eq!(
        block_on(dns.update_record(&apex, &created.id, &moved))
            .expect("update")
            .spec,
        moved
    );
    block_on(dns.delete_record(&apex, &created.id)).expect("delete");
    assert!(matches!(
        block_on(dns.delete_record(&apex, &created.id)),
        Err(PortError::NotFound { .. })
    ));
}

#[test]
fn neon_fake_resolves_the_default_branch() {
    let project = NeonProject {
        id: "proj-1".into(),
        name: "blog".into(),
        region_id: "aws-us-east-2".into(),
    };
    let branches = vec![
        NeonBranch {
            id: "br-main".into(),
            name: "main".into(),
            is_default: true,
        },
        NeonBranch {
            id: "br-dev".into(),
            name: "dev".into(),
            is_default: false,
        },
    ];
    let fake = Arc::new(FakeNeon::new().with_project(project.clone(), branches.clone()));
    fake.set_connection_uri("proj-1", "br-main", SecretValue::new("postgres://main"));
    let neon: Arc<dyn NeonApi> = fake.clone();
    assert_eq!(block_on(neon.list_projects()), Ok(vec![project]));
    assert_eq!(block_on(neon.list_branches("proj-1")), Ok(branches));
    assert_eq!(
        block_on(neon.connection_uri("proj-1", None)),
        Ok(SecretValue::new("postgres://main"))
    );
    assert!(matches!(
        block_on(neon.connection_uri("proj-1", Some("br-dev"))),
        Err(PortError::NotFound { .. })
    ));
    assert_eq!(
        fake.calls().last(),
        Some(&NeonCall::ConnectionUri {
            project_id: "proj-1".into(),
            branch_id: Some("br-dev".into())
        })
    );
}

#[test]
fn service_usage_fake_never_enables_scanning_apis() {
    let fake = Arc::new(FakeServiceUsage::new().with_enabled(&project(), &["run.googleapis.com"]));
    let usage: Arc<dyn ServiceUsageApi> = fake.clone();
    assert_eq!(
        block_on(usage.service_state(&project(), "run.googleapis.com")),
        Ok(ServiceState::Enabled)
    );
    assert_eq!(
        block_on(usage.service_state(&project(), "pubsub.googleapis.com")),
        Ok(ServiceState::Disabled)
    );
    let wanted = vec![
        "pubsub.googleapis.com".to_owned(),
        "containerscanning.googleapis.com".to_owned(),
    ];
    assert!(matches!(
        block_on(usage.batch_enable(&project(), &wanted)),
        Err(PortError::Forbidden { .. })
    ));
    assert_eq!(
        fake.enabled(&project()).len(),
        1,
        "nothing of the request was enabled"
    );
    block_on(usage.batch_enable(&project(), &wanted[..1])).expect("enable");
    assert_eq!(
        block_on(usage.list_enabled(&project()))
            .expect("list")
            .into_iter()
            .collect::<Vec<_>>(),
        ["pubsub.googleapis.com", "run.googleapis.com"]
    );
    assert_eq!(fake.calls().len(), 5);
}

#[test]
fn projects_fake_finds_by_label_and_checks_etags() {
    let fake = Arc::new(FakeProjects::new());
    let projects: Arc<dyn ProjectsApi> = fake.clone();
    let spec = NewProject {
        id: project(),
        display_name: "zcd home".into(),
        labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
        parent: None,
    };
    let created = block_on(projects.create_project(&spec)).expect("create");
    assert_eq!(created.state, ProjectState::Active);
    assert!(matches!(
        block_on(projects.create_project(&spec)),
        Err(PortError::AlreadyExists { .. })
    ));
    assert_eq!(
        block_on(projects.search_by_label("zcd-host", Some("shared"))),
        Ok(vec![created.clone()])
    );
    assert_eq!(
        block_on(projects.search_by_label("zcd-host", Some("isolated"))),
        Ok(vec![])
    );
    assert_eq!(
        block_on(projects.search_by_label("zcd-host", None)).map(|p| p.len()),
        Ok(1)
    );

    // Label writes: the etag of the read wins once; a stale one is a conflict.
    let mut labels = created.labels.clone();
    labels.insert("zcd-hard-stop".into(), "on".into());
    let updated = block_on(projects.set_labels(&project(), &labels, created.etag.as_deref()))
        .expect("labels");
    assert_ne!(updated.etag, created.etag);
    assert!(matches!(
        block_on(projects.set_labels(&project(), &labels, created.etag.as_deref())),
        Err(PortError::Conflict { .. })
    ));

    // IAM: read, edit, write; a second write with the old etag loses.
    let mut policy = block_on(projects.get_iam_policy(&project())).expect("policy");
    let ks =
        Principal("serviceAccount:zcd-killswitch@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    assert!(policy.add_member("roles/billing.projectManager", &ks));
    let written = block_on(projects.set_iam_policy(&project(), &policy)).expect("set");
    assert_eq!(written.version, IAM_POLICY_VERSION);
    assert!(matches!(
        block_on(projects.set_iam_policy(&project(), &policy)),
        Err(PortError::Conflict { .. })
    ));
    assert!(
        fake.iam_policy(&project())
            .expect("stored")
            .has_member("roles/billing.projectManager", &ks)
    );
    let ghost = ProjectId::parse("zcd-ghost-000000").expect("id");
    assert!(matches!(
        block_on(projects.get_iam_policy(&ghost)),
        Err(PortError::NotFound { .. })
    ));
}

#[test]
fn iam_fake_accounts_roles_and_account_policies() {
    let fake = Arc::new(FakeIam::new());
    let iam: Arc<dyn IamApi> = fake.clone();
    let runtime = ServiceAccountName {
        project: project(),
        account_id: "zcd-run".into(),
    };
    assert_eq!(block_on(iam.get_service_account(&runtime)), Ok(None));
    let spec = NewServiceAccount {
        display_name: "zcd runtime".into(),
        description: "runs the apps".into(),
    };
    let account = block_on(iam.create_service_account(&runtime, &spec)).expect("create");
    assert_eq!(
        account.email,
        "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    assert!(matches!(
        block_on(iam.create_service_account(&runtime, &spec)),
        Err(PortError::AlreadyExists { .. })
    ));

    // `iam.serviceAccountUser` on the runtime SA for the kill switch.
    let ks = ServiceAccountName {
        project: project(),
        account_id: "zcd-killswitch".into(),
    };
    let mut policy = block_on(iam.get_service_account_policy(&runtime)).expect("policy");
    assert!(policy.add_member("roles/iam.serviceAccountUser", &ks.member()));
    block_on(iam.set_service_account_policy(&runtime, &policy)).expect("set");
    assert!(
        fake.account_policy(&runtime)
            .expect("stored")
            .has_member("roles/iam.serviceAccountUser", &ks.member())
    );
    assert!(matches!(
        block_on(iam.get_service_account_policy(&ks)),
        Err(PortError::NotFound { .. })
    ));

    let role = CustomRoleName {
        project: project(),
        role_id: "zcdKillswitch".into(),
    };
    let role_spec = CustomRoleSpec {
        title: "zcd kill switch".into(),
        description: String::new(),
        permissions: ["run.services.get".to_owned()].into(),
    };
    let created = block_on(iam.create_custom_role(&role, &role_spec)).expect("role");
    let mut wider = role_spec.clone();
    wider.permissions.insert("run.services.update".into());
    let updated =
        block_on(iam.update_custom_role(&role, &wider, created.etag.as_deref())).expect("update");
    assert_eq!(updated.spec, wider);
    assert!(matches!(
        block_on(iam.update_custom_role(&role, &wider, created.etag.as_deref())),
        Err(PortError::Conflict { .. })
    ));
    fake.simulate_role_deleted(&role);
    assert!(
        block_on(iam.get_custom_role(&role))
            .expect("get")
            .expect("kept")
            .deleted
    );
    assert!(matches!(
        block_on(iam.create_custom_role(&role, &role_spec)),
        Err(PortError::AlreadyExists { .. })
    ));
}

#[test]
fn pubsub_fake_topics_push_subscriptions_and_publish() {
    let fake = Arc::new(FakePubSub::new());
    let pubsub: Arc<dyn PubSubApi> = fake.clone();
    let topic = TopicName {
        project: project(),
        topic: "zcd-ks-budget".into(),
    };
    let sub = SubscriptionName {
        project: project(),
        subscription: "zcd-ks-budget-push".into(),
    };
    let spec = NewPushSubscription {
        topic: topic.clone(),
        push: PushConfig {
            endpoint: "https://zcd-killswitch-fake.a.run.app/".into(),
            oidc_service_account: Some(
                "zcd-ks-push@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
            ),
            oidc_audience: None,
        },
        ack_deadline_seconds: 600,
        message_retention: Duration::from_secs(7 * 24 * 3600),
        retry_policy: None,
        labels: Labels::new(),
    };
    assert!(matches!(
        block_on(pubsub.create_push_subscription(&sub, &spec)),
        Err(PortError::NotFound { .. })
    ));
    block_on(pubsub.create_topic(&topic, &Labels::new())).expect("topic");
    assert!(matches!(
        block_on(pubsub.create_topic(&topic, &Labels::new())),
        Err(PortError::AlreadyExists { .. })
    ));
    let created = block_on(pubsub.create_push_subscription(&sub, &spec)).expect("sub");
    assert_eq!(created.expiration_ttl, None);
    assert_eq!(created.ack_deadline_seconds, 600);
    assert_eq!(block_on(pubsub.get_subscription(&sub)), Ok(Some(created)));

    let billing =
        Principal("serviceAccount:billing-budget-alert@system.gserviceaccount.com".into());
    let mut policy = block_on(pubsub.get_topic_policy(&topic)).expect("policy");
    policy.add_member("roles/pubsub.publisher", &billing);
    block_on(pubsub.set_topic_policy(&topic, &policy)).expect("set");
    assert!(
        fake.topic_policy(&topic)
            .expect("stored")
            .has_member("roles/pubsub.publisher", &billing)
    );

    let message = PubSubMessage {
        data: br#"{"costAmount":0.5,"budgetAmount":1}"#.to_vec(),
        attributes: [("schemaVersion".to_owned(), "1.0".to_owned())].into(),
    };
    let id = block_on(pubsub.publish(&topic, &message)).expect("publish");
    assert_eq!(fake.published(&topic), [(id, message)]);
}

#[test]
fn buckets_fake_creates_private_buckets_and_conditional_uploads() {
    let fake = Arc::new(FakeBuckets::new());
    let buckets: Arc<dyn BucketsApi> = fake.clone();
    let dist = "zcd-dist-100000000042";
    let binary = ObjectName {
        bucket: dist.into(),
        object: "zcd/0.1.0/zcd-x86_64-unknown-linux-musl".into(),
    };
    assert!(matches!(
        block_on(buckets.upload_object(&binary, b"ELF", "application/octet-stream", None)),
        Err(PortError::NotFound { .. })
    ));
    let spec = BucketSpec {
        name: dist.into(),
        location: "US-CENTRAL1".into(),
        labels: Labels::new(),
    };
    let bucket = block_on(buckets.create_bucket(&project(), &spec)).expect("bucket");
    assert_eq!(bucket.location, "us-central1");
    assert!(bucket.uniform_access && bucket.public_access_prevented);
    assert_eq!(fake.owner(dist), Some(project()));
    assert!(matches!(
        block_on(buckets.create_bucket(&project(), &spec)),
        Err(PortError::AlreadyExists { .. })
    ));

    let first = block_on(buckets.upload_object(
        &binary,
        b"ELF-1",
        "application/octet-stream",
        Some(WritePrecondition::DoesNotExist),
    ))
    .expect("upload");
    assert!(matches!(
        block_on(buckets.upload_object(
            &binary,
            b"ELF-2",
            "application/octet-stream",
            Some(WritePrecondition::DoesNotExist)
        )),
        Err(PortError::Conflict { .. })
    ));
    let second =
        block_on(buckets.upload_object(&binary, b"ELF-2", "application/octet-stream", None))
            .expect("overwrite");
    assert!(second > first);
    let info = block_on(buckets.object_info(&binary))
        .expect("info")
        .expect("exists");
    assert_eq!((info.generation, info.size_bytes), (second, 5));
    assert_eq!(fake.object_bytes(&binary), Some(b"ELF-2".to_vec()));
    assert!(
        !format!("{:?}", fake.calls()).contains("ELF"),
        "bytes are not logged"
    );

    let mut policy = block_on(buckets.get_bucket_policy(dist)).expect("policy");
    let ci = Principal("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/zcd-gh/attribute.repo_target/o/r:prod".into());
    policy.add_member("roles/storage.objectViewer", &ci);
    block_on(buckets.set_bucket_policy(dist, &policy)).expect("set");
    assert!(matches!(
        block_on(buckets.set_bucket_policy(dist, &policy)),
        Err(PortError::Conflict { .. })
    ));
}

#[test]
fn logging_and_firebase_fakes() {
    let fake = Arc::new(FakeLogging::new());
    let logging: Arc<dyn LoggingApi> = fake.clone();
    assert_eq!(
        block_on(logging.default_bucket(&project())).map(|b| b.retention_days),
        Ok(30)
    );
    assert_eq!(
        block_on(logging.set_default_retention(&project(), 7)).map(|b| b.retention_days),
        Ok(7)
    );
    let locked = ProjectId::parse("zcd-locked-000000").expect("id");
    let fake = Arc::new(FakeLogging::new().with_bucket(
        &locked,
        LogBucket {
            retention_days: 400,
            locked: true,
        },
    ));
    let logging: Arc<dyn LoggingApi> = fake.clone();
    assert!(matches!(
        block_on(logging.set_default_retention(&locked, 30)),
        Err(PortError::FailedPrecondition { .. })
    ));

    let fake =
        Arc::new(FakeFirebase::new().with_number(&project(), ProjectNumber(100_000_000_042)));
    let firebase: Arc<dyn FirebaseApi> = fake.clone();
    assert_eq!(
        block_on(firebase.get_firebase_project(&project())),
        Ok(None)
    );
    let added = block_on(firebase.add_firebase(&project())).expect("add");
    assert_eq!(added.number, ProjectNumber(100_000_000_042));
    assert_eq!(added.default_site, Some(SiteId("zcd-home-4f2a1c".into())));
    assert!(matches!(
        block_on(firebase.add_firebase(&project())),
        Err(PortError::AlreadyExists { .. })
    ));
    assert_eq!(
        fake.calls(),
        [
            FirebaseCall::GetFirebaseProject(project()),
            FirebaseCall::AddFirebase(project()),
            FirebaseCall::AddFirebase(project()),
        ]
    );
}

#[test]
fn budgets_fake_update_restores_every_managed_field() {
    let account = BillingAccountId("000000-000000-000000".into());
    let fake = Arc::new(FakeBudgets::new());
    let budgets: Arc<dyn BudgetsApi> = fake.clone();
    let spec = BudgetSpec {
        display_name: "zcd-zcd-home-4f2a1c".into(),
        amount: Money {
            currency_code: "EUR".into(),
            units: 1,
            nanos: 0,
        },
        projects: vec![ProjectNumber(100_000_000_042)],
        threshold_percents: vec![50, 100],
        credit_types: CreditTypesTreatment::IncludeSpecified(
            ZCD_BUDGET_CREDIT_TYPES
                .iter()
                .map(|t| (*t).to_owned())
                .collect(),
        ),
        pubsub_topic: Some("projects/zcd-home-4f2a1c/topics/zcd-ks-budget".into()),
    };
    let created = block_on(budgets.create_budget(&account, &spec)).expect("create");
    let raised = Money {
        units: 3,
        ..spec.amount.clone()
    };
    block_on(budgets.set_budget_amount(&created.name, &raised)).expect("raise");
    let reset = block_on(budgets.update_budget(&created.name, &spec)).expect("reset");
    assert_eq!(reset, created);
    let ghost = BudgetName("billingAccounts/000000-000000-000000/budgets/ghost".into());
    assert!(matches!(
        block_on(budgets.update_budget(&ghost, &spec)),
        Err(PortError::NotFound { .. })
    ));
}

/// A build pushes into the registry; the tag lookup then finds the digest, so a second
/// `zcd init` with the same sources builds nothing.
#[test]
fn image_builder_fake_pushes_and_tag_lookup_finds_it() {
    let repo = RepositoryName {
        project: project(),
        location: "us-central1".into(),
        repository: "zcd-system".into(),
    };
    let registry = Arc::new(FakeAr::new());
    let ar: Arc<dyn ArApi> = registry.clone();
    block_on(ar.create_repository(
        &repo,
        &CleanupPolicy {
            keep_count: 2,
            dry_run: true,
        },
    ))
    .expect("repo");
    let builder = Arc::new(FakeImageBuilder::pushing_to(registry.clone()));
    let images: Arc<dyn ImageBuilder> = builder.clone();
    let context = BuildContext::new(vec![
        BuildFile {
            path: "Dockerfile".into(),
            bytes: b"FROM python:3.12-slim".to_vec(),
        },
        BuildFile {
            path: "main.py".into(),
            bytes: b"print(1)".to_vec(),
        },
    ])
    .expect("context");
    let image = DockerImageRef {
        repository: repo.clone(),
        package: "killswitch".into(),
        tag: "src-0123456789ab".into(),
    };
    assert_eq!(
        block_on(ar.tag_digest(&repo, "killswitch", "src-0123456789ab")),
        Ok(None)
    );
    let digest = block_on(images.build_and_push(&context, &image)).expect("build");
    assert!(digest.starts_with("sha256:") && digest.len() == 7 + 64);
    assert_eq!(
        block_on(ar.tag_digest(&repo, "killswitch", "src-0123456789ab")),
        Ok(Some(digest.clone()))
    );
    // Same sources, same digest; the tag moves to the newest push.
    assert_eq!(
        block_on(images.build_and_push(&context, &image)),
        Ok(digest)
    );
    let tagged: Vec<_> = registry
        .images(&repo)
        .into_iter()
        .filter(|i| !i.tags.is_empty())
        .collect();
    assert_eq!(tagged.len(), 1);
    assert_eq!(
        builder.calls()[0],
        ImageBuilderCall::BuildAndPush {
            files: vec!["Dockerfile".into(), "main.py".into()],
            platform: "linux/amd64".into(),
            image: image.clone(),
        }
    );
    let missing = DockerImageRef {
        repository: RepositoryName {
            repository: "nope".into(),
            ..repo
        },
        ..image
    };
    assert!(matches!(
        block_on(images.build_and_push(&context, &missing)),
        Err(PortError::NotFound { .. })
    ));
}
