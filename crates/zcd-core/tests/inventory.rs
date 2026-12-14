//! The inventory of `zcd ls` over the sample world of `zcd_testkit::inventory`: two zcd
//! projects, Neon on and off, failing reads, `--project`.

use std::sync::Mutex;
use zcd_core::inventory::{
    CostView, DatabaseKind, InventoryPorts, KillSwitchView, ReleaseView, ServiceRole, SourceView,
    collect, find, read_found,
};
use zcd_core::ks_state::HardStopMode;

use zcd_core::ports::{PortError, ProjectId, SiteId};
use zcd_core::reconcile::init::QuotaScope;
use zcd_testkit::inventory::{ISOLATED, InventoryFakes, SHARED, SHARED_NUMBER, now, project_id};
use zcd_testkit::{HostingCall, NeonCall, ProjectsCall, RunCall, StateCall, block_on};

fn denied() -> PortError {
    PortError::PermissionDenied {
        message: "run.services.list".into(),
    }
}

#[test]
fn two_projects_list_services_domains_databases_and_spend() {
    let fakes = InventoryFakes::two_projects();
    let inventory = block_on(collect(fakes.ports(false), None, now()));

    assert_eq!(inventory.schema, 1);
    assert_eq!(inventory.billing_month_start, "2026-11-01T07:00:00Z");
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);
    assert!(!inventory.nothing_read);

    // The project pending deletion and the unlabelled one are left out.
    let projects: Vec<&str> = inventory
        .projects
        .iter()
        .map(|p| p.project.as_str())
        .collect();
    assert_eq!(projects, [SHARED, ISOLATED]);
    let shared = &inventory.projects[0];
    assert_eq!(shared.host.as_deref(), Some("shared"));
    assert_eq!(shared.region.as_deref(), Some("europe-west1"));
    assert_eq!(shared.kill_switch, KillSwitchView::Ok);
    assert_eq!(shared.kill_switch_level, Some(0));
    // 0.05, not the 0.5 of the `zcd killswitch test` record.
    assert_eq!(shared.cost_this_month.as_deref(), Some("0.05"));
    assert_eq!(shared.cost, CostView::Recorded);
    assert!(shared.complete);
    let isolated = &inventory.projects[1];
    assert_eq!(isolated.app.as_deref(), Some("shop"));
    assert_eq!(isolated.cost_this_month, None);
    assert_eq!(isolated.cost, CostView::NoData);

    let services: Vec<(&str, &str, ServiceRole)> = inventory
        .services
        .iter()
        .map(|s| (s.project.as_str(), s.service.as_str(), s.role))
        .collect();
    assert_eq!(
        services,
        [
            (SHARED, "blog", ServiceRole::App),
            (SHARED, "blog-preview", ServiceRole::Preview),
            (SHARED, "zcd-dispatch", ServiceRole::System),
            (SHARED, "zcd-killswitch", ServiceRole::System),
            (ISOLATED, "shop", ServiceRole::App),
        ]
    );
    let blog = &inventory.services[0];
    assert_eq!(blog.app.as_deref(), Some("blog"));
    assert_eq!(
        blog.latest_ready_revision.as_deref(),
        Some("blog-00003-xyz")
    );
    assert_eq!(
        (blog.image_mb, blog.cold_start_ms, blog.build_s),
        (Some(48), Some(812), Some(84))
    );
    assert_eq!(blog.trigger.as_deref(), Some("push"));
    assert_eq!(blog.commit.as_deref(), Some("abcdef0123456"));
    assert_eq!((blog.min_instances, blog.max_instances), (Some(0), Some(2)));
    assert_eq!(
        blog.url.as_deref(),
        Some("https://blog-fake.europe-west1.run.app")
    );
    let killswitch = &inventory.services[3];
    assert_eq!(killswitch.app, None);
    let shop = &inventory.services[4];
    assert_eq!((shop.image_mb, shop.cold_start_ms), (None, None));

    type SiteSummary<'a> = (&'a str, ReleaseView, Vec<&'a str>, Vec<(&'a str, &'a str)>);
    let sites: Vec<SiteSummary<'_>> = inventory
        .domains
        .iter()
        .map(|site| {
            (
                site.site.as_str(),
                site.release,
                site.custom_domains
                    .iter()
                    .map(|d| d.domain.as_str())
                    .collect(),
                site.routes
                    .iter()
                    .map(|r| (r.path.as_str(), r.service.as_str()))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        sites,
        [
            (
                SHARED,
                ReleaseView::Live,
                vec!["example.com"],
                vec![("/blog", "blog")]
            ),
            (
                "zcd-home-4f2a1c-preview",
                ReleaseView::Live,
                vec!["preview.example.com"],
                vec![("/blog", "blog-preview")]
            ),
        ]
    );
    assert_eq!(
        inventory.domains[0].default_domain,
        "zcd-home-4f2a1c.web.app"
    );

    let databases: Vec<(DatabaseKind, Option<&str>, &str)> = inventory
        .databases
        .iter()
        .map(|d| (d.kind, d.project.as_deref(), d.name.as_str()))
        .collect();
    assert_eq!(
        databases,
        [
            (DatabaseKind::Firestore, Some(SHARED), "(default)"),
            (DatabaseKind::Vm, Some(ISOLATED), "pg-micro"),
        ]
    );
    assert_eq!(inventory.sources.firestore, SourceView::Included);
    assert_eq!(inventory.sources.neon, SourceView::NotConfigured);
    assert!(
        fakes.neon.calls().is_empty(),
        "Neon is asked only with a key"
    );
}

#[test]
fn neon_projects_are_listed_with_their_default_branch() {
    let fakes = InventoryFakes::two_projects();
    let inventory = block_on(collect(fakes.ports(true), None, now()));
    let neon = inventory
        .databases
        .iter()
        .find(|d| d.kind == DatabaseKind::Neon)
        .expect("neon row");
    assert_eq!(neon.project, None);
    assert_eq!(neon.name, "shop-db");
    assert_eq!(neon.id.as_deref(), Some("quiet-river-12345678"));
    assert_eq!(neon.location.as_deref(), Some("aws-eu-central-1"));
    assert_eq!(neon.detail.as_deref(), Some("main"));
    assert_eq!(inventory.sources.neon, SourceView::Included);
    assert_eq!(
        fakes.neon.calls(),
        [
            NeonCall::ListProjects,
            NeonCall::ListBranches("quiet-river-12345678".into())
        ]
    );

    // A failing Neon is a warning; the Google Cloud rows stay.
    let fakes = InventoryFakes::two_projects();
    fakes.neon.fail_next(
        |call| *call == NeonCall::ListProjects,
        PortError::Unauthenticated {
            message: "Neon rejected NEON_API_KEY".into(),
        },
    );
    let inventory = block_on(collect(fakes.ports(true), None, now()));
    assert_eq!(inventory.warnings.len(), 1);
    assert_eq!(inventory.warnings[0].project, None);
    assert_eq!(inventory.warnings[0].source, "Neon projects");
    assert_eq!(inventory.services.len(), 5);
    assert!(inventory.projects.iter().all(|p| p.complete));
}

#[test]
fn database_secrets_name_the_app_that_uses_a_neon_project() {
    use zcd_core::inventory::LinkedApp;
    use zcd_core::ports::{Annotations, SecretValue};
    use zcd_core::reconcile::neon::{ANNOTATION_NEON_PROJECT, database_labels, database_secret};

    let fakes = InventoryFakes::two_projects();
    let inventory = block_on(collect(fakes.ports(true), None, now()));
    let neon = inventory
        .databases
        .iter()
        .find(|d| d.kind == DatabaseKind::Neon)
        .expect("neon row");
    assert_eq!(
        neon.linked_apps,
        [LinkedApp {
            project: ISOLATED.into(),
            app: "shop".into(),
            branch: Some("br-main-1".into()),
        }]
    );
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);
    // Only the database secrets carry links: other rows have none.
    assert!(
        inventory
            .databases
            .iter()
            .filter(|d| d.kind != DatabaseKind::Neon)
            .all(|d| d.linked_apps.is_empty())
    );

    // A link to a Neon project the key does not see is a warning, once Neon was listed.
    let fakes = InventoryFakes::two_projects();
    fakes.secrets.insert_secret(
        &database_secret(&project_id(SHARED), "blog"),
        database_labels("blog"),
        Annotations::from([(ANNOTATION_NEON_PROJECT.to_owned(), "other-77".to_owned())]),
        Some(SecretValue::new("postgresql://x")),
    );
    let inventory = block_on(collect(fakes.ports(true), None, now()));
    assert_eq!(inventory.warnings.len(), 1, "{:?}", inventory.warnings);
    assert_eq!(inventory.warnings[0].project.as_deref(), Some(SHARED));
    assert_eq!(inventory.warnings[0].source, "database secret of blog");
    assert!(inventory.warnings[0].message.contains("other-77"));
    // Without a key nothing is said about it: neither Neon nor Secret Manager is asked.
    fakes.secrets.clear_calls();
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);
    assert!(
        fakes.secrets.calls().is_empty(),
        "no database links are read without a Neon key"
    );

    // A secret named like a database secret but without its labels links nothing.
    let fakes = InventoryFakes::two_projects();
    let mut foreign = database_labels("blog");
    foreign.remove("zcd-purpose");
    fakes.secrets.insert_secret(
        &database_secret(&project_id(SHARED), "blog"),
        foreign,
        Annotations::from([(ANNOTATION_NEON_PROJECT.to_owned(), "other-77".to_owned())]),
        None,
    );
    let inventory = block_on(collect(fakes.ports(true), None, now()));
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);

    // An unreadable Secret Manager is a warning on that project; the rest still prints.
    let fakes = InventoryFakes::two_projects();
    fakes.secrets.fail_next(
        |call| matches!(call, zcd_testkit::SecretsCall::ListSecrets(p) if p.as_str() == ISOLATED),
        denied(),
    );
    let inventory = block_on(collect(fakes.ports(true), None, now()));
    assert_eq!(inventory.warnings.len(), 1, "{:?}", inventory.warnings);
    assert_eq!(inventory.warnings[0].source, "database secrets");
    assert!(inventory.databases.iter().all(|d| d.linked_apps.is_empty()));
}

#[test]
fn firestore_names_the_apps_whose_own_account_holds_a_data_role() {
    use zcd_core::inventory::LinkedApp;
    use zcd_core::ports::{Principal, ProjectsApi};
    use zcd_core::reconcile::app_account::app_runtime_account;

    let fakes = InventoryFakes::two_projects();
    let shared = project_id(SHARED);
    let mut policy = block_on(fakes.projects.get_iam_policy(&shared)).expect("policy");
    // The app with a service, an app without one, the shared account and a person.
    policy.add_member(
        "roles/datastore.user",
        &app_runtime_account(&shared, "blog").member(),
    );
    policy.add_member(
        "roles/datastore.user",
        &app_runtime_account(&shared, "ghost").member(),
    );
    policy.add_member(
        "roles/datastore.owner",
        &Principal(format!(
            "serviceAccount:zcd-run@{SHARED}.iam.gserviceaccount.com"
        )),
    );
    policy.add_member(
        "roles/datastore.viewer",
        &Principal("user:someone@example.com".into()),
    );
    block_on(fakes.projects.set_iam_policy(&shared, &policy)).expect("grant");

    let inventory = block_on(collect(fakes.ports(false), None, now()));
    let firestore = inventory
        .databases
        .iter()
        .find(|d| d.kind == DatabaseKind::Firestore)
        .expect("firestore row");
    assert_eq!(
        firestore.linked_apps,
        [LinkedApp {
            project: SHARED.into(),
            app: "blog".into(),
            branch: None,
        }]
    );
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);

    // An unreadable IAM policy is a warning; the database row still prints, without apps.
    let fakes = InventoryFakes::two_projects();
    fakes.projects.fail_next(
        |call| matches!(call, ProjectsCall::GetIamPolicy(p) if p.as_str() == SHARED),
        denied(),
    );
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    assert_eq!(inventory.warnings.len(), 1, "{:?}", inventory.warnings);
    assert_eq!(inventory.warnings[0].source, "project IAM policy");
    let firestore = inventory
        .databases
        .iter()
        .find(|d| d.kind == DatabaseKind::Firestore)
        .expect("firestore row");
    assert!(firestore.linked_apps.is_empty());
}

#[test]
fn a_database_vm_names_its_app_by_its_own_labels() {
    use zcd_core::inventory::LinkedApp;
    use zcd_core::ports::{Instance, InstanceName, InstanceStatus};
    use zcd_core::reconcile::postgres::{vm_instance, vm_labels};

    // zcd's database VM of todo, and a VM with the same labels under another name.
    let mut vm = Instance::bare(
        vm_instance(&project_id(ISOLATED), "todo"),
        InstanceStatus::Running,
    );
    vm.labels = vm_labels("todo");
    let mut other = Instance::bare(
        InstanceName {
            project: project_id(ISOLATED),
            zone: "us-central1-a".to_owned(),
            instance: "pg-micro".to_owned(),
        },
        InstanceStatus::Running,
    );
    other.labels = vm_labels("todo");
    let fakes = InventoryFakes {
        compute: zcd_testkit::FakeCompute::new()
            .with_instance_details(vm)
            .with_instance_details(other),
        ..InventoryFakes::two_projects()
    };
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    let unlinked = inventory
        .databases
        .iter()
        .find(|d| d.name == "pg-micro")
        .expect("the other vm");
    assert!(unlinked.linked_apps.is_empty());
    let vm = inventory
        .databases
        .iter()
        .find(|d| d.name == "zcd-pg-todo-vm")
        .expect("vm row");
    assert_eq!(vm.kind, DatabaseKind::Vm);
    assert_eq!(
        vm.linked_apps,
        [LinkedApp {
            project: ISOLATED.into(),
            app: "todo".into(),
            branch: None,
        }]
    );
    assert_eq!(vm.detail.as_deref(), Some("RUNNING"));
}

#[test]
fn a_failing_api_marks_its_project_and_keeps_the_rest() {
    let fakes = InventoryFakes::two_projects();
    fakes.run.fail_next(
        |call| matches!(call, RunCall::ListServices(p) if p.as_str() == ISOLATED),
        denied(),
    );
    fakes.hosting.fail_next(
        |call| matches!(call, HostingCall::ListCustomDomains { site, .. } if site.0 == SHARED),
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    assert!(!inventory.nothing_read);
    let warnings: Vec<(Option<&str>, &str)> = inventory
        .warnings
        .iter()
        .map(|w| (w.project.as_deref(), w.source.as_str()))
        .collect();
    assert_eq!(
        warnings,
        [
            (Some(SHARED), "custom domains of site zcd-home-4f2a1c"),
            (Some(ISOLATED), "Cloud Run services"),
        ]
    );
    assert!(
        inventory.warnings[1]
            .message
            .starts_with("permission denied")
    );
    let complete: Vec<bool> = inventory.projects.iter().map(|p| p.complete).collect();
    assert_eq!(complete, [false, false]);
    // The site row stays, without its custom domain; the isolated app is missing.
    assert!(inventory.domains[0].custom_domains.is_empty());
    assert_eq!(inventory.domains[0].routes.len(), 1);
    assert!(inventory.services.iter().all(|s| s.project == SHARED));
    // Everything else of the isolated project was still read.
    assert_eq!(inventory.projects[1].kill_switch, KillSwitchView::Ok);
    assert!(inventory.databases.iter().any(|d| d.name == "pg-micro"));
}

#[test]
fn the_project_flag_reads_only_that_project() {
    let fakes = InventoryFakes::two_projects();
    let isolated = project_id(ISOLATED);
    let inventory = block_on(collect(fakes.ports(false), Some(&isolated), now()));
    let projects: Vec<&str> = inventory
        .projects
        .iter()
        .map(|p| p.project.as_str())
        .collect();
    assert_eq!(projects, [ISOLATED]);
    assert_eq!(
        fakes.projects.calls(),
        [ProjectsCall::GetProject(isolated.clone())]
    );
    assert!(
        fakes
            .run
            .calls()
            .iter()
            .all(|call| !format!("{call:?}").contains(SHARED)),
        "{:?}",
        fakes.run.calls()
    );
    assert!(inventory.services.iter().all(|s| s.project == ISOLATED));
    assert!(inventory.domains.is_empty());
}

#[test]
fn an_unreadable_project_keeps_a_marked_row_and_nothing_is_read() {
    let fakes = InventoryFakes::two_projects();
    fakes.projects.fail_next(
        |call| matches!(call, ProjectsCall::GetProject(_)),
        PortError::PermissionDenied {
            message: "resourcemanager.projects.get".into(),
        },
    );
    let shared = project_id(SHARED);
    let inventory = block_on(collect(fakes.ports(false), Some(&shared), now()));
    assert!(inventory.nothing_read);
    assert_eq!(inventory.projects.len(), 1);
    let row = &inventory.projects[0];
    assert!(!row.complete);
    assert_eq!(row.kill_switch, KillSwitchView::Unreadable);
    assert_eq!(row.cost, CostView::Unreadable);
    assert_eq!(inventory.warnings.len(), 1);
    assert!(fakes.run.calls().is_empty(), "nothing else is read");

    // A project that does not exist is not something read either.
    let missing = project_id("zcd-nope-000000");
    let inventory = block_on(collect(fakes.ports(false), Some(&missing), now()));
    assert!(inventory.nothing_read);
    assert_eq!(inventory.warnings[0].message, "the project does not exist");
}

#[test]
fn a_failed_project_search_reads_nothing_unless_neon_answers() {
    for neon in [false, true] {
        let fakes = InventoryFakes::two_projects();
        fakes.projects.fail_next(
            |call| matches!(call, ProjectsCall::SearchByLabel { .. }),
            PortError::Unauthenticated {
                message: "no credentials".into(),
            },
        );
        let inventory = block_on(collect(fakes.ports(neon), None, now()));
        assert_eq!(inventory.nothing_read, !neon, "neon {neon}");
        assert!(inventory.projects.is_empty());
        assert_eq!(inventory.warnings[0].source, "zcd projects");
    }
}

#[test]
fn a_disabled_site_shows_the_routes_it_served_and_states_are_reported() {
    let fakes = InventoryFakes::two_projects();
    fakes.hosting.simulate_site_disable(&SiteId(SHARED.into()));
    fakes.objects.put(
        &zcd_core::ks_state::state_object(SHARED_NUMBER),
        b"{not json",
    );
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    assert_eq!(inventory.domains[0].release, ReleaseView::Disabled);
    assert_eq!(inventory.domains[0].routes[0].path, "/blog");
    assert_eq!(inventory.projects[0].kill_switch, KillSwitchView::Corrupt);
    assert_eq!(inventory.projects[0].kill_switch_level, None);
    // A corrupt state is a finding of its own, not a failed read.
    assert!(inventory.projects[0].complete);
}

#[test]
fn without_a_firestore_port_firestore_is_not_supported() {
    let fakes = InventoryFakes::two_projects();
    let ports = InventoryPorts {
        firestore: None,
        ..fakes.ports(false)
    };
    let inventory = block_on(collect(ports, None, now()));
    assert_eq!(inventory.sources.firestore, SourceView::NotSupported);
    assert!(
        inventory
            .databases
            .iter()
            .all(|d| d.kind != DatabaseKind::Firestore)
    );
    assert!(fakes.firestore.calls().is_empty());
}

#[test]
fn the_inventory_only_reads_and_is_deterministic() {
    let fakes = InventoryFakes::two_projects();
    let first = block_on(collect(fakes.ports(true), None, now()));
    let second = block_on(collect(fakes.ports(true), None, now()));
    assert_eq!(first, second);
    for call in fakes.run.calls() {
        assert!(
            matches!(
                call,
                RunCall::ListServices(_) | RunCall::TemplateSummary(_) | RunCall::GetRevision(_)
            ),
            "{call:?}"
        );
    }
    for call in fakes.hosting.calls() {
        assert!(
            matches!(
                call,
                HostingCall::ListSites(_)
                    | HostingCall::ListCustomDomains { .. }
                    | HostingCall::ListReleases(_)
                    | HostingCall::GetVersion(_)
            ),
            "{call:?}"
        );
    }
    assert!(
        fakes
            .objects
            .calls()
            .iter()
            .all(|call| matches!(call, StateCall::Read(_) | StateCall::List { .. }))
    );
}

/// Records the quota-project switches: `none` or the project id.
#[derive(Default)]
struct RecordingQuota(Mutex<Vec<String>>);

impl QuotaScope for RecordingQuota {
    fn bootstrap(&self) {
        self.0.lock().expect("lock").push("none".into());
    }

    fn use_project(&self, project: &ProjectId) {
        self.0.lock().expect("lock").push(project.to_string());
    }
}

#[test]
fn each_project_is_read_with_itself_as_quota_project() {
    let fakes = InventoryFakes::two_projects();
    let quota = RecordingQuota::default();
    let ports = InventoryPorts {
        quota: &quota,
        budgets: None,
        ..fakes.ports(true)
    };
    block_on(collect(ports, None, now()));
    // The search runs without one; Neon (not Google) after the switch back.
    assert_eq!(
        *quota.0.lock().expect("lock"),
        ["none", SHARED, ISOLATED, "none"]
    );
}

#[test]
fn rows_carry_the_state_and_the_spend_records_for_the_dashboard() {
    let fakes = InventoryFakes::two_projects();
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    let shared = &inventory.projects[0];
    let state = shared.state.as_ref().expect("state");
    assert_eq!(state.hard_stop.mode, HardStopMode::Off);
    // The test record (0.5) is no spend; the real ones come oldest first, with their currency.
    let spend: Vec<(String, String)> = shared
        .spend
        .iter()
        .map(|point| (point.at.as_str().to_owned(), point.cost.to_string()))
        .collect();
    assert_eq!(
        spend,
        [
            ("2026-11-01T08:10:00Z".to_owned(), "0".to_owned()),
            ("2026-11-09T21:40:00Z".to_owned(), "0.05".to_owned()),
        ]
    );
    assert!(
        shared
            .spend
            .iter()
            .all(|point| point.currency.as_deref() == Some("EUR"))
    );
    // Neither is part of the JSON.
    let json = serde_json::to_value(&inventory).expect("json");
    assert!(json["projects"][0].get("state").is_none());
    assert!(json["projects"][0].get("spend").is_none());
    let isolated = &inventory.projects[1];
    assert!(isolated.state.is_some());
    assert!(isolated.spend.is_empty());
}

#[test]
fn ports_per_project_give_the_same_document_and_name_projects_without_ports() {
    let fakes = InventoryFakes::two_projects();
    let ports = fakes.ports(true);
    let expected = block_on(collect(ports, None, now()));
    let found = block_on(find(ports, None, now()));
    let listed: Vec<&str> = found.projects().map(ProjectId::as_str).collect();
    assert_eq!(listed, [SHARED, ISOLATED]);
    assert!(found.warnings().is_empty());
    let inventory = block_on(read_found(ports, found, &|_| Ok(ports)));
    assert_eq!(inventory, expected);

    let found = block_on(find(ports, None, now()));
    let inventory = block_on(read_found(ports, found, &|project| {
        if project.as_str() == ISOLATED {
            Err("cannot set up the adapters".to_owned())
        } else {
            Ok(ports)
        }
    }));
    let isolated = &inventory.projects[1];
    assert!(!isolated.complete);
    assert_eq!(isolated.kill_switch, KillSwitchView::Unreadable);
    let warning = inventory.warnings.last().expect("warning");
    assert_eq!(warning.source, format!("project {ISOLATED}"));
    assert_eq!(warning.message, "cannot set up the adapters");
    assert!(inventory.services.iter().all(|s| s.project == SHARED));
    assert!(!inventory.nothing_read);
}

/// `shop` moved to a paid project of its own (the isolated project of the sample world stands in
/// for it): its row carries the ceiling, the forecast, Google's spend cap, the mirror (the higher
/// of the project label and its own kill switch), the move and a ceiling reached in alert mode;
/// the zero-cost project lists the app by its pointer.
#[test]
fn a_paid_project_shows_its_ceiling_spend_cap_and_move() {
    use zcd_core::inventory::SpendCapView;
    use zcd_core::ks_state::{
        Amount, CeilingAlert, GraduateState, HardStop, KsState, OnCeiling, Timestamp, state_object,
    };
    use zcd_core::ports::{
        BillingAccountId, BillingInfo, BudgetsApi, CLOUD_RUN_SERVICE_ID, Money, ProjectNumber,
        SpendCapBudgetSpec, SpendCapOutput,
    };
    use zcd_core::reconcile::graduate::create::spend_cap_display_name;
    use zcd_core::reconcile::graduate::progress::{
        Pointer, PointerStage, Progress, pointer_location, progress_location,
    };
    use zcd_core::reconcile::graduate::{BillingMode, Direction};
    use zcd_testkit::FakeProjects;
    use zcd_testkit::inventory::ISOLATED_NUMBER;

    let mut fakes = InventoryFakes::two_projects();
    let paid = project_id(ISOLATED);
    let shared = project_id(SHARED);
    let mut isolated = fakes.projects.project(&paid).expect("isolated");
    isolated.labels.insert("zcd-graduate".into(), "shop".into());
    isolated.labels.insert("zcd-ks-level".into(), "50".into());
    fakes.projects = FakeProjects::new()
        .with_project(fakes.projects.project(&shared).expect("shared"))
        .with_project(isolated);
    let ts = |text: &str| Timestamp::parse(text).expect("timestamp");
    let mut state = KsState::fresh_graduate(
        HardStop {
            mode: zcd_core::ks_state::HardStopMode::Off,
            consented_by: None,
            consented_at: None,
            project_id: ISOLATED.into(),
        },
        GraduateState {
            app: "shop".into(),
            ceiling: "20".parse().expect("ceiling"),
            currency: "EUR".into(),
            fixed_monthly: Amount::ZERO,
            on_ceiling: OnCeiling::Alert,
            budget_id: "b2".into(),
            prices_sha256: "ab".repeat(32),
            ceiling_alert: Some(CeilingAlert {
                interval: ts("2026-11-01T07:00:00Z"),
                cost: "21".parse().expect("cost"),
                at: ts("2026-11-11T10:00:00Z"),
            }),
        },
    );
    state.trip_level = zcd_core::ks_state::TripLevel::L0;
    fakes.objects.put(
        &state_object(ISOLATED_NUMBER),
        &state.to_canonical_bytes().expect("state"),
    );
    fakes.objects.put(
        &zcd_testkit::inventory::history_object(ISOLATED_NUMBER),
        zcd_testkit::inventory::history_line_at("6", false, "2026-11-09T21:40:00Z").as_bytes(),
    );
    let mut progress = Progress::start(
        "shop",
        Direction::Up,
        shared.clone(),
        paid.clone(),
        BillingMode::Own,
        ts("2026-11-02T09:00:00Z"),
    );
    progress.maintenance.on = true;
    progress.maintenance.since = Some(ts("2026-11-11T09:00:00Z"));
    fakes.objects.put(
        &progress_location(ISOLATED_NUMBER),
        &serde_json::to_vec(&progress).expect("progress"),
    );
    fakes.objects.put(
        &pointer_location(SHARED_NUMBER, "shop"),
        &serde_json::to_vec(&Pointer {
            to_project: paid.clone(),
            stage: PointerStage::Data,
        })
        .expect("pointer"),
    );
    let account = BillingAccountId("111111-111111-111111".into());
    fakes.billing = zcd_testkit::FakeBilling::new().with_link(BillingInfo {
        project: paid.clone(),
        account: Some(account.clone()),
        enabled: true,
    });
    let budget = block_on(fakes.budgets.create_spend_cap_budget(
        &account,
        &SpendCapBudgetSpec {
            display_name: spend_cap_display_name(&paid),
            amount: Money {
                currency_code: "EUR".into(),
                units: 15,
                nanos: 0,
            },
            project: ProjectNumber(ISOLATED_NUMBER.0),
            service: CLOUD_RUN_SERVICE_ID.into(),
        },
    ))
    .expect("spend cap");
    fakes
        .budgets
        .simulate_output(&budget.name, SpendCapOutput::Enforced);

    let inventory = block_on(collect(fakes.ports(false), None, now()));
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);
    let row = inventory
        .projects
        .iter()
        .find(|row| row.project == ISOLATED)
        .expect("paid row");
    let graduate = row.graduate.as_ref().expect("graduate row");
    assert_eq!(graduate.app, "shop");
    assert_eq!(graduate.ceiling.as_deref(), Some("20.00 EUR"));
    assert_eq!(graduate.on_ceiling.as_deref(), Some("alert"));
    assert_eq!(graduate.spend_cap, SpendCapView::Enforced);
    // 6 EUR in the first 11 days and 5 hours of a month of 30 days and 1 hour, rounded up.
    assert_eq!(graduate.forecast.as_deref(), Some("16.09 EUR"));
    assert_eq!(graduate.mirror_level, Some(50));
    let progress = graduate.move_progress.as_ref().expect("move");
    assert_eq!(
        (progress.direction.as_str(), progress.stage.as_str()),
        ("up", "create")
    );
    assert!(progress.maintenance);
    let alert = graduate.ceiling_alert.as_ref().expect("alert");
    assert_eq!(alert.cost, "21.00 EUR");
    let shared_row = &inventory.projects[0];
    assert!(shared_row.graduate.is_none());
    assert_eq!(shared_row.moved_apps.len(), 1);
    assert_eq!(shared_row.moved_apps[0].app, "shop");
    assert_eq!(shared_row.moved_apps[0].to_project, ISOLATED);
    assert_eq!(shared_row.moved_apps[0].stage, "data");
    // The zero-cost project reads no budgets.
    let json = serde_json::to_value(&inventory).expect("json");
    assert_eq!(json["projects"][1]["graduate"]["spend_cap"], "enforced");
    assert_eq!(json["projects"][0]["graduate"], serde_json::Value::Null);

    // After a full downgrade the pointer says the app is back: it is not listed as moved.
    fakes.objects.put(
        &pointer_location(SHARED_NUMBER, "shop"),
        &serde_json::to_vec(&Pointer {
            to_project: paid.clone(),
            stage: PointerStage::Back,
        })
        .expect("pointer"),
    );
    let inventory = block_on(collect(fakes.ports(false), None, now()));
    assert!(inventory.warnings.is_empty(), "{:?}", inventory.warnings);
    assert!(inventory.projects[0].moved_apps.is_empty());
}
