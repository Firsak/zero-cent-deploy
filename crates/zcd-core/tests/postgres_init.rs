//! `zcd postgres init` on fakes: the consent to the free-tier VM, the plan and its apply on a
//! fresh project, 0 changes on a second run, a kept data disk, new credentials while the VM
//! runs, refusals of foreign resources, a second VM and too much disk (also across the zcd
//! projects of the billing account), drift that is repaired, the deploy check, and the start-up
//! configuration of an existing VM brought up to date by its revision (running or stopped, its
//! image, a concurrent metadata change, a restart that did not finish, the kill-switch guard
//! before and after zcd's own stop).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::ports::PortError;

use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{
    HardStop, HardStopMode, Intent, IntentStatus, KsState, TripLevel, state_object,
};
use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    BillingAccountId, BillingInfo, ComputeApi, Disk, DockerImage, FirewallAllow, Ingress,
    InstanceName, InstanceStatus, Network, NewFirewall, Project, ProjectId, ProjectNumber,
    ProjectState, PublicImage, SecretName, SecretVersionName, SecretsApi, Service, ServiceAccount,
};
use zcd_core::reconcile::app_account::{app_runtime_account, killswitch_member};
use zcd_core::reconcile::init::ROLE_SA_USER;
use zcd_core::reconcile::neon::database_secret;
use zcd_core::reconcile::postgres::{
    ANNOTATION_ADDRESS, ANNOTATION_PASSWORD_VERSION, COMPUTE_API, DATA_DEVICE, LABEL_RESTARTING,
    METADATA_IMAGE, METADATA_NEW_DATA_DISK, METADATA_STARTUP_REVISION, METADATA_STARTUP_WRITTEN,
    METADATA_USER_DATA, NETWORK, POSTGRES_REGION, POSTGRES_ZONE, PostgresChange, PostgresError,
    PostgresPlan, PostgresPorts, PostgresProblem, PostgresRequest, PostgresSpec, ROLE_AR_READER,
    ROLE_LOG_WRITER, SUBNET, SUBNET_RANGE, address_name, apply_postgres_init, check_postgres_setup,
    data_disk_name, data_labels, firewall_name, network_tag, password_secret, plan_postgres_init,
    system_repository, vm_account, vm_instance,
};
use zcd_testkit::{
    ComputeCall, FakeAr, FakeBilling, FakeCompute, FakeIam, FakeImageBuilder, FakePasswords,
    FakeProjects, FakeRegistry, FakeRun, FakeSecrets, FakeServiceUsage, FakeStateStore,
    ImageBuilderCall, MemoryPlanStore, RecordingPause, StateCall, block_on, metadata_fingerprint,
};

const T0: u64 = 1_794_045_600;
const ACCOUNT: &str = "billingAccounts/0X0X0X-0X0X0X-0X0X0X";
const NUMBER: ProjectNumber = ProjectNumber(123_456_789_012);

/// The kill-switch state of `project`: armed, or tripped at `level` (with the intent of a trip
/// that stopped the database VM).
fn ks_state(level: TripLevel) -> Vec<u8> {
    ks_state_with(|state| {
        state.trip_level = level;
        if level > TripLevel::L0 {
            state.intent = Some(Intent {
                billing_account: None,
                services: BTreeMap::new(),
                sites: BTreeMap::new(),
                vms: [format!(
                    "projects/zcd-home-4f2a1c/zones/{POSTGRES_ZONE}/instances/zcd-pg-todo-vm"
                )]
                .into(),
                status: IntentStatus::Acting,
                unlink_requested_at: None,
                scaling: Default::default(),
                alerted: Default::default(),
            });
        }
    })
}

/// An armed kill-switch state, changed by `edit`.
fn ks_state_with(edit: impl FnOnce(&mut KsState)) -> Vec<u8> {
    let mut state = KsState::fresh(HardStop {
        mode: HardStopMode::Off,
        consented_by: None,
        consented_at: None,
        project_id: "zcd-home-4f2a1c".into(),
    });
    edit(&mut state);
    state.to_canonical_bytes().expect("encode")
}

/// A state the kill switch rebuilt from its mirror labels: readable, but not to be trusted.
fn ks_rebuilt() -> Vec<u8> {
    ks_state_with(|state| state.rebuilt = true)
}

/// A read of the kill-switch state that fails.
fn unreadable() -> PortError {
    PortError::Unavailable {
        message: "backend error".into(),
    }
}

fn reads_state(call: &StateCall) -> bool {
    matches!(call, StateCall::Read(_))
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

fn upstream() -> String {
    format!("sha256:{}", "1a".repeat(32))
}

fn source() -> PublicImage {
    PublicImage {
        registry: "docker.io".into(),
        repository: "library/postgres".into(),
        tag: "17-alpine".into(),
    }
}

struct World {
    projects: FakeProjects,
    billing: FakeBilling,
    service_usage: FakeServiceUsage,
    iam: FakeIam,
    compute: FakeCompute,
    ar: Arc<FakeAr>,
    secrets: FakeSecrets,
    registry: FakeRegistry,
    builder: FakeImageBuilder,
    passwords: FakePasswords,
    pause: RecordingPause,
    plans: MemoryPlanStore,
    /// The kill-switch state (armed) and its service with the `zcd-ks-level` mirror at 0.
    objects: Arc<FakeStateStore>,
    run: FakeRun,
}

impl World {
    fn new() -> Self {
        Self::with_region("us-central1")
    }

    fn with_region(region: &str) -> Self {
        let projects = FakeProjects::new().with_project(Project {
            id: project_id(),
            number: NUMBER,
            display_name: "zcd".into(),
            labels: [
                ("zcd-host".to_owned(), "shared".to_owned()),
                ("zcd-region".to_owned(), region.to_owned()),
            ]
            .into(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        });
        let ar = Arc::new(FakeAr::new());
        // `zcd init` made zcd-system for the kill-switch image.
        ar.push_image(
            &system_repository(&project_id()),
            DockerImage {
                package: "killswitch".into(),
                digest: format!("sha256:{}", "0b".repeat(32)),
                tags: vec!["src-0123456789ab".into()],
                size_bytes: 48_000_000,
                uploaded_at: UNIX_EPOCH,
            },
        );
        Self {
            projects,
            billing: FakeBilling::new().with_link(linked(project_id(), ACCOUNT)),
            service_usage: FakeServiceUsage::new(),
            iam: FakeIam::new(),
            compute: FakeCompute::new(),
            builder: FakeImageBuilder::pushing_to(ar.clone()),
            ar,
            secrets: FakeSecrets::new(),
            registry: FakeRegistry::new().with_tag(source(), &upstream()),
            passwords: FakePasswords::new(),
            pause: RecordingPause::new(),
            plans: MemoryPlanStore::new(),
            objects: {
                let objects = Arc::new(FakeStateStore::new());
                objects.put(&state_object(NUMBER), &ks_state(TripLevel::L0));
                objects
            },
            run: FakeRun::new().with_service(Service {
                name: killswitch_service(&project_id()),
                ingress: Ingress::Internal,
                labels: [("zcd-ks-level".to_owned(), "0".to_owned())].into(),
                uri: None,
                latest_ready_revision: None,
                scaling: Default::default(),
                traffic: Vec::new(),
                image: None,
                sidecars: Vec::new(),
                unexpected_containers: Vec::new(),
            }),
        }
    }

    /// A project where the Compute API is on and `compute` holds what is already there.
    fn with_compute(compute: FakeCompute) -> Self {
        Self {
            service_usage: FakeServiceUsage::new().with_enabled(&project_id(), &[COMPUTE_API]),
            compute,
            ..Self::new()
        }
    }

    fn ports(&self) -> PostgresPorts<'_> {
        PostgresPorts {
            projects: &self.projects,
            billing: &self.billing,
            service_usage: &self.service_usage,
            iam: &self.iam,
            compute: &self.compute,
            ar: &*self.ar,
            secrets: &self.secrets,
            registry: &self.registry,
            builder: &self.builder,
            passwords: &self.passwords,
            pause: &self.pause,
            objects: &*self.objects,
            run: &self.run,
        }
    }

    fn plan(&self, request: &PostgresRequest) -> Result<PostgresPlan, PostgresError> {
        block_on(plan_postgres_init(
            self.ports(),
            request,
            &self.plans,
            at(T0),
        ))
    }

    fn planned(&self, request: &PostgresRequest) -> (Vec<PostgresChange>, Vec<String>, String) {
        match self.plan(request).expect("plan") {
            PostgresPlan::Planned {
                spec,
                notes,
                stored,
            } => (spec.changes, notes, stored.id.to_string()),
            other => panic!("expected a plan, got {other:?}"),
        }
    }

    fn apply(
        &self,
        id: &str,
    ) -> Result<zcd_core::reconcile::postgres::PostgresApplied, PostgresError> {
        block_on(apply_postgres_init(
            self.ports(),
            &self.plans,
            &zcd_core::plan::PlanId::parse(id).expect("id"),
            None,
            at(T0 + 60),
        ))
    }

    fn setup(&self) {
        let (_, _, id) = self.planned(&request(true));
        self.apply(&id).expect("applied");
    }
}

/// Billing of `project` on `account`, enabled.
fn linked(project: ProjectId, account: &str) -> BillingInfo {
    BillingInfo {
        project,
        account: Some(BillingAccountId(account.into())),
        enabled: true,
    }
}

/// Another zcd project.
fn zcd_project(id: &ProjectId) -> Project {
    Project {
        id: id.clone(),
        number: ProjectNumber(223_456_789_012),
        display_name: "zcd".into(),
        labels: [("zcd-host".to_owned(), "isolated".to_owned())].into(),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    }
}

fn request(accept: bool) -> PostgresRequest {
    PostgresRequest {
        project: project_id(),
        manifest: Manifest::from_toml_str(
            "schema = 1\nname = \"todo\"\nrecipe = \"api-postgres-micro\"\nproject = \
             \"zcd-home-4f2a1c\"\n",
        )
        .expect("manifest"),
        accept_free_tier_vm: accept,
        disk_size_gb: None,
    }
}

fn newest(secrets: &FakeSecrets, name: &SecretName) -> SecretVersionName {
    let versions = block_on(secrets.list_versions(name)).expect("versions");
    versions
        .into_iter()
        .max_by_key(|version| version.name.version.parse::<u64>().unwrap_or(0))
        .expect("a version")
        .name
}

#[test]
fn a_fresh_project_needs_the_consent_then_gets_everything_and_a_rerun_plans_nothing() {
    let world = World::new();
    let refused = world.plan(&request(false)).expect_err("consent missing");
    let text = refused.to_string();
    assert!(
        text.starts_with("warning: this creates the e2-micro VM zcd-pg-todo-vm"),
        "{text}"
    );
    assert!(
        text.contains("--accept-free-tier-vm"),
        "the exact flag: {text}"
    );
    assert!(text.contains("one e2-micro per billing account"), "{text}");
    assert!(world.plans.is_empty(), "no plan without consent");
    assert!(world.compute.mutations().is_empty());

    let (changes, notes, id) = world.planned(&request(true));
    assert_eq!(
        changes,
        vec![
            PostgresChange::EnableCompute,
            PostgresChange::CreateNetwork,
            PostgresChange::CreateSubnet,
            PostgresChange::CreateFirewall,
            PostgresChange::ReserveAddress,
            PostgresChange::CreateAccount,
            PostgresChange::AllowKillSwitch,
            PostgresChange::CreateVmAccount,
            PostgresChange::GrantImageRead,
            PostgresChange::GrantLogWrite,
            PostgresChange::CopyImage {
                source: upstream(),
                tag: "17-alpine-1a1a1a1a1a1a".into(),
            },
            PostgresChange::CreatePasswordSecret,
            PostgresChange::RestrictPasswordSecret,
            PostgresChange::CreateUrlSecret,
            PostgresChange::RestrictUrlSecret,
            PostgresChange::StoreCredentials {
                password_versions: Vec::new(),
                url_versions: Vec::new(),
            },
            PostgresChange::CreateVm {
                data_disk_gb: 10,
                reuse: false,
            },
        ]
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("6 free active versions")),
        "{notes:?}"
    );
    assert!(
        world.compute.mutations().is_empty(),
        "planning writes nothing"
    );
    assert!(world.builder.calls().is_empty());

    let applied = world.apply(&id).expect("applied");
    assert_eq!(applied.address.as_deref(), Some("10.80.0.2"));
    let project = project_id();
    assert!(world.service_usage.enabled(&project).contains(COMPUTE_API));

    // The network: custom mode, one /24 subnet with Private Google Access.
    let network = world.compute.network(&project, NETWORK).expect("network");
    assert!(!network.auto_subnets);
    let subnet = world
        .compute
        .subnetwork(&project, POSTGRES_REGION, SUBNET)
        .expect("subnet");
    assert_eq!(subnet.ip_cidr_range, SUBNET_RANGE);
    assert!(subnet.private_google_access);

    // The firewall rule: 5432 from the subnet to the VM's tag, nothing else.
    let rule = world
        .compute
        .firewall(&project, &firewall_name("todo"))
        .expect("rule");
    assert_eq!(rule.source_ranges, [SUBNET_RANGE]);
    assert!(rule.source_tags.is_empty());
    assert_eq!(rule.target_tags, [network_tag("todo")]);
    assert!(rule.allows_tcp(5432));
    assert!(!rule.allows_tcp(22));

    // The reserved internal address, used by the VM.
    let address = world
        .compute
        .address(&project, POSTGRES_REGION, &address_name("todo"))
        .expect("address");
    assert_eq!(address.address.as_deref(), Some("10.80.0.2"));
    assert_eq!(address.address_type, "INTERNAL");
    assert_eq!(address.users.len(), 1);

    // The VM: e2-micro, no external address, its own account, protected, data disk kept.
    let vm = world
        .compute
        .instance(&vm_instance(&project, "todo"))
        .expect("vm");
    assert_eq!(vm.machine_type, "e2-micro");
    assert!(!vm.external_access);
    assert!(vm.deletion_protection);
    assert_eq!(vm.service_accounts, [vm_account(&project, "todo").email()]);
    assert_eq!(
        vm.network_interfaces[0].network_ip.as_deref(),
        Some("10.80.0.2")
    );
    assert_eq!(vm.tags, [network_tag("todo")]);
    let data = vm
        .disks
        .iter()
        .find(|disk| disk.device_name == DATA_DEVICE)
        .expect("data disk attached");
    assert!(!data.auto_delete, "the data disk outlives the VM");
    let disk = world
        .compute
        .disk(&project, POSTGRES_ZONE, &data_disk_name("todo"))
        .expect("disk");
    assert_eq!(disk.disk_type, "pd-standard");
    assert_eq!(disk.labels, data_labels("todo"));
    assert!(!disk.labels.contains_key("zcd-project"));

    // The image: copied from the pinned digest, the VM runs the copy by digest.
    let built = world.builder.calls();
    assert!(
        matches!(&built[..], [ImageBuilderCall::BuildAndPush { files, image, .. }]
            if files == &["Dockerfile"] && image.tag == "17-alpine-1a1a1a1a1a1a"),
        "{built:?}"
    );
    let image = &vm.metadata[METADATA_IMAGE];
    assert!(
        image.starts_with("us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/postgres@sha256:")
    );
    let user_data = &vm.metadata[METADATA_USER_DATA];
    assert!(user_data.contains(image.as_str()));
    assert!(user_data.contains("--publish 10.80.0.2:5432:5432"));
    assert!(
        !user_data.contains(&FakePasswords::password(1)),
        "no secret in the metadata"
    );

    // The VM's account: reads the image and writes logs, nothing more.
    let vm_member = vm_account(&project, "todo").member();
    assert!(
        world
            .ar
            .repository_policy(&system_repository(&project))
            .expect("policy")
            .has_member(ROLE_AR_READER, &vm_member)
    );
    assert!(
        world
            .projects
            .iam_policy(&project)
            .expect("policy")
            .has_member(ROLE_LOG_WRITER, &vm_member)
    );
    let app_account = app_runtime_account(&project, "todo");
    assert!(
        world
            .iam
            .account_policy(&app_account)
            .expect("policy")
            .has_member(ROLE_SA_USER, &killswitch_member(&project))
    );

    // The secrets: one version each, one reader each, the URL built from both.
    let password = password_secret(&project, "todo");
    let url = database_secret(&project, "todo");
    assert_eq!(world.secrets.accessors(&password), [vm_member]);
    assert_eq!(world.secrets.accessors(&url), [app_account.member()]);
    let stored_password = world
        .secrets
        .payload(&newest(&world.secrets, &password))
        .expect("password");
    assert_eq!(
        stored_password.expose(),
        FakePasswords::password(1).as_bytes()
    );
    let stored_url = world
        .secrets
        .payload(&newest(&world.secrets, &url))
        .expect("url");
    assert_eq!(
        stored_url.expose(),
        b"postgres://app:fixed-password-1@10.80.0.2:5432/app"
    );
    let annotations = world.secrets.annotations(&url).expect("annotations");
    assert_eq!(annotations[ANNOTATION_ADDRESS], "10.80.0.2");
    assert_eq!(
        annotations[ANNOTATION_PASSWORD_VERSION],
        newest(&world.secrets, &password).version
    );
    assert_eq!(world.passwords.drawn(), 1);

    // A second run: nothing to do, and no new read of the upstream tag.
    world.registry.clear_calls();
    match world.plan(&request(false)).expect("again") {
        PostgresPlan::UpToDate { .. } => {}
        other => panic!("expected 0 changes, got {other:?}"),
    }
    assert!(world.registry.calls().is_empty(), "the VM keeps its image");
    block_on(check_postgres_setup(&world.compute, &project, "todo")).expect("deploy check");
}

#[test]
fn new_credentials_while_the_vm_runs_restart_it_and_destroy_the_old_versions() {
    let world = World::new();
    world.setup();
    let project = project_id();
    let url = database_secret(&project, "todo");
    let old = newest(&world.secrets, &url);
    block_on(world.secrets.destroy_version(&old)).expect("destroyed");

    let (changes, notes, id) = world.planned(&request(false));
    assert_eq!(
        changes,
        vec![
            PostgresChange::StoreCredentials {
                password_versions: vec!["1".into()],
                url_versions: Vec::new(),
            },
            PostgresChange::RestartVm,
        ]
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("run `zcd deploy` after this apply")),
        "{notes:?}"
    );
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let name = vm_instance(&project, "todo");
    assert_eq!(
        world.compute.mutations(),
        vec![
            ComputeCall::SetInstanceLabels(name.clone()),
            ComputeCall::StopInstance(name.clone()),
            ComputeCall::StartInstance(name.clone()),
            ComputeCall::SetInstanceLabels(name),
        ],
        "the mark, the restart, the mark removed"
    );
    let password = password_secret(&project, "todo");
    let versions = block_on(world.secrets.list_versions(&password)).expect("versions");
    assert_eq!(
        versions
            .iter()
            .filter(|version| version.state == zcd_core::ports::SecretVersionState::Enabled)
            .count(),
        1,
        "exactly one active password"
    );
    assert_eq!(
        world
            .secrets
            .payload(&newest(&world.secrets, &url))
            .expect("url")
            .expose(),
        b"postgres://app:fixed-password-2@10.80.0.2:5432/app"
    );
}

#[test]
fn a_kept_data_disk_is_attached_again() {
    let project = project_id();
    let mut kept = Disk {
        project: project.clone(),
        location: POSTGRES_ZONE.into(),
        name: data_disk_name("todo"),
        disk_type: "pd-standard".into(),
        size_gb: 15,
        users: Vec::new(),
        labels: data_labels("todo"),
        attached_before: true,
    };
    let world = World::with_compute(FakeCompute::new().with_disk(kept.clone()));
    let (changes, _, id) = world.planned(&request(true));
    assert!(changes.contains(&PostgresChange::CreateVm {
        data_disk_gb: 15,
        reuse: true,
    }));
    world.apply(&id).expect("applied");
    kept.users = vec!["zcd-pg-todo-vm".into()];
    assert_eq!(
        world
            .compute
            .disk(&project, POSTGRES_ZONE, &data_disk_name("todo")),
        Some(kept.clone())
    );
    // It may hold data: the VM never formats it.
    let vm = world
        .compute
        .instance(&vm_instance(&project, "todo"))
        .expect("vm");
    assert!(!vm.metadata.contains_key(METADATA_NEW_DATA_DISK));

    // A zcd data disk that was never attached holds nothing: formatted like a new one.
    kept.users = Vec::new();
    kept.attached_before = false;
    let world = World::with_compute(FakeCompute::new().with_disk(kept));
    let (_, _, id) = world.planned(&request(true));
    world.apply(&id).expect("applied");
    let vm = world
        .compute
        .instance(&vm_instance(&project, "todo"))
        .expect("vm");
    assert_eq!(vm.metadata[METADATA_NEW_DATA_DISK], "true");
}

#[test]
fn foreign_resources_with_zcds_names_are_refused() {
    let project = project_id();
    let world = World::with_compute(FakeCompute::new().with_network(Network {
        project: project.clone(),
        name: NETWORK.into(),
        description: "made by hand".into(),
        auto_subnets: false,
    }));
    let err = world.plan(&request(true)).expect_err("refused");
    assert!(matches!(err, PostgresError::Foreign { .. }), "{err}");
    assert!(err.to_string().contains("zcd-net"), "{err}");

    let other = World::new();
    other.iam.insert_service_account(ServiceAccount {
        name: vm_account(&project, "todo"),
        email: vm_account(&project, "todo").email(),
        unique_id: "1".into(),
        display_name: "someone else".into(),
        disabled: false,
    });
    let err = other.plan(&request(true)).expect_err("refused");
    assert!(err.to_string().contains("not zcd's"), "{err}");

    let disk = World::with_compute(FakeCompute::new().with_disk(Disk {
        project: project.clone(),
        location: POSTGRES_ZONE.into(),
        name: data_disk_name("todo"),
        disk_type: "pd-standard".into(),
        size_gb: 10,
        users: Vec::new(),
        labels: Default::default(),
        attached_before: false,
    }));
    assert!(matches!(
        disk.plan(&request(true)),
        Err(PostgresError::Foreign { .. })
    ));
    assert!(disk.compute.mutations().is_empty());
}

#[test]
fn a_second_vm_and_too_much_disk_are_refused() {
    let project = project_id();
    let other = InstanceName {
        project: project.clone(),
        zone: "us-central1-b".into(),
        instance: "web".into(),
    };
    let world =
        World::with_compute(FakeCompute::new().with_instance(other, InstanceStatus::Running));
    let err = world.plan(&request(true)).expect_err("refused");
    assert!(matches!(err, PostgresError::SecondVm { .. }), "{err}");
    assert!(err.to_string().contains("web (us-central1-b)"), "{err}");

    let big = World::new();
    let mut request = request(true);
    request.disk_size_gb = Some(25);
    let err = big.plan(&request).expect_err("refused");
    assert!(err.to_string().contains("--disk-size 25"), "{err}");

    let crowded = World::with_compute(FakeCompute::new().with_disk(Disk {
        project: project.clone(),
        location: "us-central1-c".into(),
        name: "old".into(),
        disk_type: "pd-standard".into(),
        size_gb: 15,
        users: Vec::new(),
        labels: Default::default(),
        attached_before: false,
    }));
    let err = crowded.plan(&self::request(true)).expect_err("refused");
    assert!(
        matches!(err, PostgresError::DiskBudget { total: 35, .. }),
        "{err}"
    );
}

#[test]
fn private_google_access_turned_off_is_turned_on_again() {
    let world = World::new();
    world.setup();
    let project = project_id();
    world
        .compute
        .edit_subnetwork(&project, POSTGRES_REGION, SUBNET, |subnet| {
            subnet.private_google_access = false;
        });
    assert_eq!(
        block_on(check_postgres_setup(&world.compute, &project, "todo")),
        Err(PostgresProblem::NoPrivateAccess)
    );
    let (changes, _, id) = world.planned(&request(false));
    assert_eq!(changes, vec![PostgresChange::EnablePrivateAccess]);
    world.apply(&id).expect("applied");
    block_on(check_postgres_setup(&world.compute, &project, "todo")).expect("ready");
}

#[test]
fn a_changed_vm_is_not_repaired_in_place() {
    let world = World::new();
    world.setup();
    let project = project_id();
    world
        .compute
        .edit_instance(&vm_instance(&project, "todo"), |vm| {
            vm.external_access = true;
        });
    let err = world.plan(&request(false)).expect_err("refused");
    assert!(matches!(err, PostgresError::VmDrift { .. }), "{err}");
    assert!(err.to_string().contains("external address"), "{err}");
    assert!(err.to_string().contains("zcd down todo"), "{err}");
}

#[test]
fn the_deploy_check_explains_a_stopped_vm() {
    let world = World::new();
    let project = project_id();
    assert_eq!(
        block_on(check_postgres_setup(&world.compute, &project, "todo")),
        Err(PostgresProblem::NoSubnet)
    );
    world.setup();
    world
        .compute
        .set_status(&vm_instance(&project, "todo"), InstanceStatus::Terminated);
    let problem =
        block_on(check_postgres_setup(&world.compute, &project, "todo")).expect_err("stopped");
    assert!(problem.text().contains("TERMINATED"), "{}", problem.text());
    assert!(problem.text().contains("zcd revive"), "{}", problem.text());
    // `zcd revive` starts it again.
    block_on(world.compute.start_instance(&vm_instance(&project, "todo"))).expect("started");
    block_on(check_postgres_setup(&world.compute, &project, "todo")).expect("ready");
}

#[test]
fn another_recipe_or_region_is_refused_before_anything_is_read() {
    let world = World::new();
    let mut neon = request(true);
    neon.manifest = Manifest::from_toml_str("schema = 1\nname = \"todo\"\nrecipe = \"api-neon\"\n")
        .expect("manifest");
    assert!(matches!(
        world.plan(&neon),
        Err(PostgresError::NotApiPostgresMicro { .. })
    ));
    assert!(world.projects.calls().is_empty());
    assert!(world.compute.calls().is_empty());

    // A services region other than the VM's: the cross-region image pulls are in the plan's
    // warning, the one the approval shows.
    let eu = World::with_region("europe-west1");
    let PostgresPlan::Planned { spec, .. } = eu.plan(&request(true)).expect("plan") else {
        panic!("expected a plan");
    };
    let warning = spec.outline_warning().expect("warning");
    assert!(
        warning.contains("pulls its images from europe-west1"),
        "{warning}"
    );
    assert!(warning.contains("zcd init --isolated todo"), "{warning}");
}

#[test]
fn the_free_vm_and_the_30_gb_count_across_the_zcd_projects_of_the_billing_account() {
    let other = ProjectId::parse("zcd-other-000001").expect("project");
    let elsewhere = ProjectId::parse("zcd-elsewhere-01").expect("project");
    let micro = |project: &ProjectId, name: &str, status: InstanceStatus| {
        let mut vm = zcd_core::ports::Instance::bare(
            InstanceName {
                project: project.clone(),
                zone: "us-central1-a".into(),
                instance: name.into(),
            },
            status,
        );
        vm.machine_type = "e2-micro".into();
        vm
    };
    let world = |status: InstanceStatus, disk_gb: u64| {
        let mut world = World::with_compute(
            FakeCompute::new()
                .with_instance_details(micro(&other, "notes-vm", status))
                // A project on another billing account has its own free VM.
                .with_instance_details(micro(&elsewhere, "far-vm", InstanceStatus::Running))
                .with_disk(Disk {
                    project: other.clone(),
                    location: "us-central1-a".into(),
                    name: "notes-data".into(),
                    disk_type: "pd-standard".into(),
                    size_gb: disk_gb,
                    users: Vec::new(),
                    labels: Default::default(),
                    attached_before: false,
                }),
        );
        world.projects = world
            .projects
            .with_project(zcd_project(&other))
            .with_project(zcd_project(&elsewhere));
        world.billing = FakeBilling::new()
            .with_link(linked(project_id(), ACCOUNT))
            .with_link(linked(other.clone(), ACCOUNT))
            .with_link(linked(
                elsewhere.clone(),
                "billingAccounts/111111-222222-333333",
            ));
        world
    };

    // A running e2-micro of another zcd project on the account uses the free VM.
    let running = world(InstanceStatus::Running, 5);
    let err = running.plan(&request(true)).expect_err("refused");
    assert!(matches!(err, PostgresError::AccountVm { .. }), "{err}");
    assert!(
        err.to_string().contains("notes-vm (zcd-other-000001)"),
        "{err}"
    );
    assert!(!err.to_string().contains("far-vm"), "{err}");
    assert!(running.compute.mutations().is_empty());

    // Stopped, it does not: the consent and the plan say so.
    let stopped = world(InstanceStatus::Terminated, 5);
    let consent = stopped
        .plan(&request(false))
        .expect_err("consent")
        .to_string();
    assert!(
        consent.contains("stopped e2-micro VM(s) notes-vm (zcd-other-000001)"),
        "{consent}"
    );
    let (_, notes, _) = stopped.planned(&request(true));
    assert!(
        notes
            .iter()
            .any(|note| note.contains("do not use the free VM")),
        "{notes:?}"
    );

    // Its disks count toward the 30 GB: 10 boot + 10 data + 15 there.
    let crowded = world(InstanceStatus::Terminated, 15);
    let err = crowded.plan(&request(true)).expect_err("refused");
    assert!(
        matches!(err, PostgresError::DiskBudget { total: 35, .. }),
        "{err}"
    );
    assert!(err.to_string().contains("zcd-other-000001 15 GB"), "{err}");

    // Another zcd project that cannot be read: named, with how to unblock.
    let unreadable = world(InstanceStatus::Terminated, 5);
    unreadable.compute.fail_next(
        move |call| matches!(call, ComputeCall::ListInstances(p) if p.as_str() == "zcd-other-000001"),
        zcd_core::ports::PortError::PermissionDenied {
            message: "compute.instances.list".into(),
        },
    );
    let err = unreadable.plan(&request(true)).expect_err("refused");
    assert!(
        matches!(err, PostgresError::AccountUnreadable { .. }),
        "{err}"
    );
    let text = err.to_string();
    assert!(text.contains("of zcd-other-000001"), "{text}");
    assert!(
        text.contains("move zcd-other-000001 to another billing account"),
        "{text}"
    );
}

#[test]
fn drift_of_the_data_disk_the_firewall_rule_and_a_missed_restart_is_repaired() {
    let world = World::new();
    world.setup();
    let project = project_id();
    let vm = vm_instance(&project, "todo");

    // The data disk set to be deleted with the VM: kept again.
    world.compute.edit_instance(&vm, |vm| {
        for disk in &mut vm.disks {
            if disk.device_name == DATA_DEVICE {
                disk.auto_delete = true;
            }
        }
    });
    let (changes, _, id) = world.planned(&request(false));
    assert_eq!(changes, vec![PostgresChange::KeepDataDisk]);
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    assert_eq!(
        world.compute.mutations(),
        vec![ComputeCall::SetDiskAutoDelete(
            vm.clone(),
            DATA_DEVICE.into(),
            false
        )]
    );

    // A widened firewall rule: patched back in place, never deleted.
    block_on(world.compute.patch_firewall(
        &project,
        &NewFirewall {
            name: firewall_name("todo"),
            description: zcd_core::reconcile::postgres::firewall_description("todo"),
            network: NETWORK.into(),
            priority: 1000,
            source_ranges: vec!["0.0.0.0/0".into()],
            target_tags: Vec::new(),
            allowed: vec![FirewallAllow {
                protocol: "tcp".into(),
                ports: vec!["5432".into()],
            }],
        },
    ))
    .expect("widened");
    let (changes, _, id) = world.planned(&request(false));
    assert_eq!(changes, vec![PostgresChange::UpdateFirewall]);
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    assert_eq!(
        world.compute.mutations(),
        vec![ComputeCall::PatchFirewall(firewall_name("todo"))]
    );
    let rule = world
        .compute
        .firewall(&project, &firewall_name("todo"))
        .expect("rule");
    assert_eq!(rule.source_ranges, [SUBNET_RANGE]);
    assert_eq!(rule.target_tags, [network_tag("todo")]);

    // A VM that started before the newest password (an apply that stopped before the restart):
    // restarted, so that Postgres reads the password.
    world
        .compute
        .edit_instance(&vm, |vm| vm.last_start = Some(UNIX_EPOCH));
    let (changes, _, id) = world.planned(&request(false));
    assert_eq!(changes, vec![PostgresChange::RestartVm]);
    world.apply(&id).expect("applied");
    match world.plan(&request(false)).expect("again") {
        PostgresPlan::UpToDate { .. } => {}
        other => panic!("expected 0 changes, got {other:?}"),
    }
}

#[test]
fn the_hard_stop_note_warns_about_the_data_disk() {
    let mut world = World::new();
    let mut project = zcd_project(&project_id());
    project.labels = [
        ("zcd-host".to_owned(), "shared".to_owned()),
        ("zcd-region".to_owned(), "us-central1".to_owned()),
        (
            zcd_core::ks_state::LABEL_HARD_STOP.to_owned(),
            zcd_core::ks_state::HardStopMode::On.label().to_owned(),
        ),
    ]
    .into();
    world.projects = FakeProjects::new().with_project(project);
    let (_, notes, _) = world.planned(&request(true));
    assert!(
        notes
            .iter()
            .any(|note| note.contains("the VM's data disk included")),
        "{notes:?}"
    );
}

/// What a VM made by an older zcd has: the first template, whose packet filter matched the
/// packet's source (and dropped Postgres' replies), and no revision.
fn make_older(world: &World, name: &InstanceName) {
    world.compute.edit_instance(name, |vm| {
        let user_data = vm.metadata.get_mut(METADATA_USER_DATA).expect("user-data");
        let older = user_data.replace("! --ctorigsrc", "! -s");
        assert_ne!(&older, user_data, "the template has the fixed rule");
        *user_data = older;
        vm.metadata.remove(METADATA_STARTUP_REVISION);
    });
}

/// The VM's last start (Google's `lastStartTimestamp`) in seconds since the epoch: what zcd
/// records with a rewritten configuration and in its restart mark.
fn last_start(world: &World, name: &InstanceName) -> String {
    world
        .compute
        .instance(name)
        .expect("vm")
        .last_start
        .expect("started")
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
        .to_string()
}

/// The plan of a rerun without the consent, which must have changes.
fn planned_spec(world: &World) -> (PostgresSpec, Vec<String>, String) {
    match world.plan(&request(false)).expect("plan") {
        PostgresPlan::Planned {
            spec,
            notes,
            stored,
        } => (spec, notes, stored.id.to_string()),
        other => panic!("expected a plan, got {other:?}"),
    }
}

/// A rerun that plans nothing; its notes.
fn up_to_date(world: &World) -> Vec<String> {
    match world.plan(&request(false)).expect("again") {
        PostgresPlan::UpToDate { notes, .. } => notes,
        other => panic!("expected 0 changes, got {other:?}"),
    }
}

fn has(notes: &[String], text: &str) -> bool {
    notes.iter().any(|note| note.contains(text))
}

fn restart_mark(world: &World, name: &InstanceName) -> Option<String> {
    world
        .compute
        .labels(name)
        .expect("labels")
        .get(LABEL_RESTARTING)
        .cloned()
}

#[test]
fn an_older_start_up_configuration_is_replaced_alone_and_the_running_vm_restarted() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    // What this zcd renders, as the create wrote it.
    let created = world.compute.instance(&name).expect("vm").metadata;
    assert_eq!(
        created[METADATA_STARTUP_REVISION], "2",
        "a new VM records its revision"
    );
    assert!(!created.contains_key(METADATA_STARTUP_WRITTEN));
    make_older(&world, &name);
    // An item zcd does not know.
    world.compute.edit_instance(&name, |vm| {
        vm.metadata
            .insert("enable-oslogin".into(), "FALSE\nkept as is ".into());
    });
    let before = world.compute.instance(&name).expect("vm").metadata;
    let image = created[METADATA_IMAGE].clone();
    let started = last_start(&world, &name);

    let (spec, notes, id) = planned_spec(&world);
    assert_eq!(
        spec.changes,
        vec![
            PostgresChange::UpdateStartup {
                image: image.clone(),
                previous_image: None,
                same_text: false,
            },
            PostgresChange::RestartVm,
        ],
        "the update, then one restart"
    );
    let update = spec.describe(&spec.changes[0]);
    assert!(
        update.starts_with(
            "update the start-up configuration (cloud-init user-data) of the VM zcd-pg-todo-vm \
             to revision 2"
        ),
        "{update}"
    );
    assert!(update.contains("the data disk is not touched"), "{update}");
    assert!(update.contains("keeps its Postgres image"), "{update}");
    let restart = spec.describe(&spec.changes[1]);
    assert!(
        restart.contains("so it boots with its new start-up configuration"),
        "{restart}"
    );
    let warning = spec.outline_warning().expect("warning");
    assert!(
        warning.contains("updates the start-up configuration of the VM zcd-pg-todo-vm"),
        "{warning}"
    );
    assert!(
        warning.contains("restarts the VM zcd-pg-todo-vm"),
        "{warning}"
    );
    assert!(!warning.contains("next start"), "{warning}");
    assert!(!has(&notes, "does not start"), "{notes:?}");

    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let mut wanted = before.clone();
    wanted.insert(
        METADATA_USER_DATA.into(),
        created[METADATA_USER_DATA].clone(),
    );
    wanted.insert(METADATA_STARTUP_REVISION.into(), "2".into());
    wanted.insert(METADATA_STARTUP_WRITTEN.into(), started.clone());
    assert_eq!(
        world.compute.mutations(),
        vec![
            ComputeCall::SetInstanceMetadata {
                name: name.clone(),
                fingerprint: metadata_fingerprint(&before),
                items: wanted.clone(),
            },
            ComputeCall::SetInstanceLabels(name.clone()),
            ComputeCall::StopInstance(name.clone()),
            ComputeCall::StartInstance(name.clone()),
            ComputeCall::SetInstanceLabels(name.clone()),
        ],
        "the fingerprint of the read, then the mark, stop and start, the mark removed"
    );
    // Every other item exactly as it was, the configuration exactly what a new VM gets.
    let after = world.compute.instance(&name).expect("vm");
    assert_eq!(after.metadata, wanted);
    assert_eq!(after.status, InstanceStatus::Running);
    assert_ne!(last_start(&world, &name), started, "it booted since");
    assert_eq!(restart_mark(&world, &name), None, "the mark is gone again");
    assert_eq!(world.passwords.drawn(), 1, "no new credentials");
    up_to_date(&world);
}

#[test]
fn the_revision_decides_not_the_text() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    let created = world.compute.instance(&name).expect("vm").metadata;

    // Another comment (or an edit by hand) under this zcd's revision: left as it is, no restart.
    world.compute.edit_instance(&name, |vm| {
        let user_data = vm.metadata.get_mut(METADATA_USER_DATA).expect("user-data");
        *user_data = user_data.replacen("#cloud-config\n", "#cloud-config\n# edited\n", 1);
    });
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            "differs from the one this version of zcd makes, but has its revision 2"
        ),
        "{notes:?}"
    );
    // With zcd's record of the image nothing is read from the text: an unreadable one is left
    // as it is, without a warning.
    world.compute.edit_instance(&name, |vm| {
        vm.metadata
            .insert(METADATA_USER_DATA.into(), "#cloud-config\n".into());
    });
    let notes = up_to_date(&world);
    assert!(has(&notes, "but has its revision 2"), "{notes:?}");
    assert!(!has(&notes, "does not update"), "{notes:?}");

    // A newer zcd's revision: left as it is too, whatever the text.
    world.compute.edit_instance(&name, |vm| {
        vm.metadata
            .insert(METADATA_STARTUP_REVISION.into(), "3".into());
    });
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            "has revision 3, made by a newer zcd (this one makes revision 2): zcd leaves it as \
             it is. Update zcd"
        ),
        "{notes:?}"
    );

    // This zcd's text without a revision (or with an unreadable one): only the revision is
    // recorded, and there is no restart.
    for revision in [None, Some("two")] {
        world.compute.edit_instance(&name, |vm| {
            vm.metadata = created.clone();
            match revision {
                None => vm.metadata.remove(METADATA_STARTUP_REVISION),
                Some(value) => vm
                    .metadata
                    .insert(METADATA_STARTUP_REVISION.into(), value.into()),
            };
        });
        let before = world.compute.instance(&name).expect("vm").metadata;
        let (spec, _, id) = planned_spec(&world);
        assert_eq!(
            spec.changes,
            vec![PostgresChange::UpdateStartup {
                image: created[METADATA_IMAGE].clone(),
                previous_image: None,
                same_text: true,
            }],
            "{revision:?}"
        );
        let line = spec.describe(&spec.changes[0]);
        assert!(
            line.starts_with(
                "record revision 2 of the start-up configuration on the VM zcd-pg-todo-vm"
            ),
            "{line}"
        );
        assert_eq!(spec.outline_warning(), None);
        world.compute.clear_calls();
        world.apply(&id).expect("applied");
        let mut wanted = before.clone();
        wanted.insert(METADATA_STARTUP_REVISION.into(), "2".into());
        assert_eq!(
            world.compute.mutations(),
            vec![ComputeCall::SetInstanceMetadata {
                name: name.clone(),
                fingerprint: metadata_fingerprint(&before),
                items: wanted,
            }],
            "no written time, no restart"
        );
        up_to_date(&world);
    }
}

#[test]
fn a_stopped_vm_gets_the_new_configuration_but_is_not_started() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    let created = world.compute.instance(&name).expect("vm").metadata;
    // The kill switch stopped it.
    world.compute.set_status(&name, InstanceStatus::Terminated);
    make_older(&world, &name);
    let started = last_start(&world, &name);

    let (spec, notes, id) = planned_spec(&world);
    assert!(
        matches!(
            &spec.changes[..],
            [PostgresChange::UpdateStartup {
                previous_image: None,
                same_text: false,
                ..
            }]
        ),
        "{:?}",
        spec.changes
    );
    let warning = spec.outline_warning().expect("warning");
    assert!(
        warning.contains("applies at its next start (`zcd revive` or a manual start)"),
        "{warning}"
    );
    assert!(!warning.contains("restarts"), "{warning}");
    assert!(
        has(
            &notes,
            "zcd does not start the VM zcd-pg-todo-vm: it gets the new start-up configuration at \
             its next start"
        ),
        "{notes:?}"
    );

    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let mutations = world.compute.mutations();
    assert!(
        matches!(&mutations[..], [ComputeCall::SetInstanceMetadata { .. }]),
        "no start: {mutations:?}"
    );
    let after = world.compute.instance(&name).expect("vm");
    assert_eq!(after.status, InstanceStatus::Terminated);
    let mut wanted = created.clone();
    wanted.insert(METADATA_STARTUP_WRITTEN.into(), started);
    assert_eq!(after.metadata, wanted);
    up_to_date(&world);
    // `zcd revive` starts it later; nothing more to do then either.
    block_on(world.compute.start_instance(&name)).expect("started");
    up_to_date(&world);
}

#[test]
fn a_vm_on_its_way_up_or_suspended_is_left_for_a_later_init() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    make_older(&world, &name);
    for status in [
        InstanceStatus::Provisioning,
        InstanceStatus::Staging,
        InstanceStatus::Suspended,
    ] {
        world.compute.set_status(&name, status.clone());
        let notes = up_to_date(&world);
        assert!(
            has(
                &notes,
                &format!(
                    "but the VM is {}: zcd does not change it now. Run `zcd postgres init` again \
                     once the VM is RUNNING or TERMINATED",
                    status.as_api()
                )
            ),
            "{notes:?}"
        );
    }
    world.compute.set_status(&name, InstanceStatus::Running);
    let (spec, _, _) = planned_spec(&world);
    assert!(
        matches!(spec.changes[0], PostgresChange::UpdateStartup { .. }),
        "{:?}",
        spec.changes
    );
}

#[test]
fn an_image_zcd_cannot_vouch_for_is_left_with_a_warning_and_the_rest_goes_on() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    let created = world.compute.instance(&name).expect("vm").metadata;
    let image = created[METADATA_IMAGE].clone();
    let digest = format!("sha256:{}", "cd".repeat(32));
    // An older configuration that runs `current`, with zcd's record `recorded`.
    let older_with = |current: &str, recorded: &str| {
        let text = created[METADATA_USER_DATA]
            .replace(image.as_str(), current)
            .replace("! --ctorigsrc", "! -s");
        assert!(text.contains(current));
        let recorded = recorded.to_owned();
        world.compute.edit_instance(&name, move |vm| {
            vm.metadata.insert(METADATA_USER_DATA.into(), text);
            vm.metadata.insert(METADATA_IMAGE.into(), recorded);
            vm.metadata.remove(METADATA_STARTUP_REVISION);
        });
    };

    // Another major version, while the data disk's autoDelete drifted: the disk is kept again,
    // the configuration is left as it is with a warning.
    older_with(
        &format!("docker.io/library/postgres:16-alpine@{digest}"),
        &image,
    );
    world.compute.edit_instance(&name, |vm| {
        for disk in &mut vm.disks {
            if disk.device_name == DATA_DEVICE {
                disk.auto_delete = true;
            }
        }
    });
    let (spec, notes, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::KeepDataDisk]);
    let warning = spec.outline_warning().expect("warning");
    assert!(
        warning.contains(
            "does not update the older start-up configuration of the VM zcd-pg-todo-vm (no \
             revision, this zcd makes revision 2)"
        ),
        "{warning}"
    );
    assert!(warning.contains("(Postgres 16)"), "{warning}");
    assert!(warning.contains("(Postgres 17)"), "{warning}");
    assert!(
        warning.contains("only within one major version"),
        "{warning}"
    );
    assert!(!has(&notes, "does not update"), "the warning, not twice");
    world.apply(&id).expect("the disk is kept");
    // Alone, the warning is a note of "0 changes".
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            "zcd does not update the older start-up configuration"
        ),
        "{notes:?}"
    );

    // A version zcd cannot tell: left as it is rather than guessed.
    let unknown =
        format!("us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/postgres@{digest}");
    older_with(&unknown, &image);
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            &format!("cannot tell the Postgres major version of {unknown}")
        ),
        "{notes:?}"
    );
    // A moving tag is no pinned reference: zcd cannot tell which image runs.
    older_with("docker.io/library/postgres:17-alpine", &image);
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            "cannot tell which Postgres image its current configuration runs"
        ),
        "{notes:?}"
    );
    // Below 10, the minor number is part of the major version: 9.5 is not 9.6.
    let other = format!("sha256:{}", "ef".repeat(32));
    older_with(
        &format!("docker.io/library/postgres:9.5-alpine@{digest}"),
        &format!("docker.io/library/postgres:9.6-alpine@{other}"),
    );
    let notes = up_to_date(&world);
    assert!(
        has(&notes, "(Postgres 9.5)") && has(&notes, "(Postgres 9.6)"),
        "{notes:?}"
    );

    // The same major version under another reference: planned, both images named.
    let same = format!("docker.io/library/postgres:17-alpine@{digest}");
    older_with(&same, &image);
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(
        spec.changes,
        vec![
            PostgresChange::UpdateStartup {
                image: image.clone(),
                previous_image: Some(same.clone()),
                same_text: false,
            },
            PostgresChange::RestartVm,
        ]
    );
    let line = spec.describe(&spec.changes[0]);
    assert!(
        line.contains(&format!(
            "its Postgres image changes from {same} to {image} (the same major version)"
        )),
        "{line}"
    );
    world.apply(&id).expect("applied");
    let after = world.compute.instance(&name).expect("vm").metadata;
    assert_eq!(after[METADATA_USER_DATA], created[METADATA_USER_DATA]);
    assert_eq!(after[METADATA_STARTUP_REVISION], "2");
    up_to_date(&world);
}

#[test]
fn a_concurrent_metadata_change_is_read_again_once() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    let created = world.compute.instance(&name).expect("vm").metadata;
    let new_user_data = created[METADATA_USER_DATA].clone();
    let started = last_start(&world, &name);
    let written = |items: &BTreeMap<String, String>| {
        let mut items = items.clone();
        items.insert(METADATA_USER_DATA.into(), new_user_data.clone());
        items.insert(METADATA_STARTUP_REVISION.into(), "2".into());
        items.insert(METADATA_STARTUP_WRITTEN.into(), started.clone());
        items
    };

    // The fake keeps Google's rule: a stale fingerprint is a conflict and changes nothing.
    make_older(&world, &name);
    let before = world.compute.instance(&name).expect("vm").metadata;
    let stale = block_on(
        world
            .compute
            .set_instance_metadata(&name, &created, "stale"),
    );
    assert!(
        matches!(stale, Err(zcd_core::ports::PortError::Conflict { .. })),
        "{stale:?}"
    );
    assert_eq!(world.compute.instance(&name).expect("vm").metadata, before);

    // Another item changes between zcd's read and its write: read again, written again with the
    // new fingerprint and the new item.
    let (_, _, id) = planned_spec(&world);
    world
        .compute
        .change_metadata_before_next_write(&name, |items| {
            items.insert("ssh-keys".into(), "someone:ssh-ed25519 AAAA".into());
        });
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let mut raced = before.clone();
    raced.insert("ssh-keys".into(), "someone:ssh-ed25519 AAAA".into());
    assert_eq!(
        world.compute.mutations(),
        vec![
            ComputeCall::SetInstanceMetadata {
                name: name.clone(),
                fingerprint: metadata_fingerprint(&before),
                items: written(&before),
            },
            ComputeCall::SetInstanceMetadata {
                name: name.clone(),
                fingerprint: metadata_fingerprint(&raced),
                items: written(&raced),
            },
            ComputeCall::SetInstanceLabels(name.clone()),
            ComputeCall::StopInstance(name.clone()),
            ComputeCall::StartInstance(name.clone()),
            ComputeCall::SetInstanceLabels(name.clone()),
        ]
    );
    assert_eq!(
        world.compute.instance(&name).expect("vm").metadata,
        written(&raced)
    );
    up_to_date(&world);

    // Someone else wrote the wanted configuration meanwhile: done, the restart still follows.
    make_older(&world, &name);
    let (_, _, id) = planned_spec(&world);
    let current = new_user_data.clone();
    world
        .compute
        .change_metadata_before_next_write(&name, move |items| {
            items.insert(METADATA_USER_DATA.into(), current);
            items.insert(METADATA_STARTUP_REVISION.into(), "2".into());
        });
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let mutations = world.compute.mutations();
    assert!(
        matches!(
            &mutations[..],
            [
                ComputeCall::SetInstanceMetadata { .. },
                ComputeCall::SetInstanceLabels(_),
                ComputeCall::StopInstance(_),
                ComputeCall::StartInstance(_),
                ComputeCall::SetInstanceLabels(_)
            ]
        ),
        "{mutations:?}"
    );
    up_to_date(&world);

    // The configuration itself changes meanwhile into something else: refused, no restart.
    make_older(&world, &name);
    let (_, _, id) = planned_spec(&world);
    world
        .compute
        .change_metadata_before_next_write(&name, |items| {
            items.insert(
                METADATA_USER_DATA.into(),
                "#cloud-config\n# by hand\n".into(),
            );
        });
    world.compute.clear_calls();
    let err = world.apply(&id).expect_err("changed meanwhile");
    let text = err.to_string();
    assert!(
        text.contains("changed while zcd updated its start-up configuration"),
        "{text}"
    );
    assert!(text.contains("run `zcd postgres init` again"), "{text}");
    let mutations = world.compute.mutations();
    assert!(
        matches!(&mutations[..], [ComputeCall::SetInstanceMetadata { .. }]),
        "no restart: {mutations:?}"
    );
    assert_eq!(
        world.compute.instance(&name).expect("vm").metadata[METADATA_USER_DATA],
        "#cloud-config\n# by hand\n"
    );
}

#[test]
fn new_credentials_and_an_older_configuration_share_one_restart() {
    let world = World::new();
    world.setup();
    let name = vm_instance(&project_id(), "todo");
    let url = database_secret(&project_id(), "todo");
    block_on(world.secrets.destroy_version(&newest(&world.secrets, &url))).expect("destroyed");
    make_older(&world, &name);

    let (spec, _, id) = planned_spec(&world);
    assert!(
        matches!(
            &spec.changes[..],
            [
                PostgresChange::StoreCredentials { .. },
                PostgresChange::UpdateStartup { .. },
                PostgresChange::RestartVm,
            ]
        ),
        "one restart, after both: {:?}",
        spec.changes
    );
    let restart = spec.describe(&spec.changes[2]);
    assert!(
        restart.contains(
            "so Postgres takes the newest password and the VM boots with its new start-up \
             configuration"
        ),
        "{restart}"
    );
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let mutations = world.compute.mutations();
    assert!(
        matches!(
            &mutations[..],
            [
                ComputeCall::SetInstanceMetadata { .. },
                ComputeCall::SetInstanceLabels(_),
                ComputeCall::StopInstance(_),
                ComputeCall::StartInstance(_),
                ComputeCall::SetInstanceLabels(_)
            ]
        ),
        "{mutations:?}"
    );
    up_to_date(&world);
}

#[test]
fn a_restart_that_did_not_finish_is_repaired_by_the_next_init() {
    let name = vm_instance(&project_id(), "todo");

    // The stop fails after the configuration was written: the next init restarts the VM and
    // writes nothing again.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let started = last_start(&world, &name);
    let (_, _, id) = planned_spec(&world);
    world.compute.fail_next(
        |call| matches!(call, ComputeCall::StopInstance(_)),
        unreadable(),
    );
    let err = world.apply(&id).expect_err("stop failed");
    assert!(err.to_string().contains("done before it"), "{err}");
    let vm = world.compute.instance(&name).expect("vm");
    assert_eq!(vm.status, InstanceStatus::Running);
    assert_eq!(vm.metadata[METADATA_STARTUP_WRITTEN], started);
    // Only the VM's last start, still the one recorded with the configuration, says that it
    // still runs the older configuration.
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(
        spec.changes,
        vec![PostgresChange::RestartVm],
        "no second write"
    );
    let line = spec.describe(&spec.changes[0]);
    assert!(
        line.contains("it has not started since zcd last wrote them"),
        "{line}"
    );
    world.compute.clear_calls();
    world.apply(&id).expect("restarted");
    assert_eq!(
        world.compute.mutations(),
        vec![
            ComputeCall::StopInstance(name.clone()),
            ComputeCall::StartInstance(name.clone()),
            ComputeCall::SetInstanceLabels(name.clone()),
        ],
        "the mark of the failed stop is already the right one; removed after the start"
    );
    assert_eq!(restart_mark(&world, &name), None);
    up_to_date(&world);
    // Any later boot ends it, whatever the clocks say: the VM's own start time changed.
    block_on(world.compute.stop_instance(&name)).expect("stopped");
    block_on(world.compute.start_instance(&name)).expect("started");
    up_to_date(&world);

    // The start fails after zcd's own stop: the VM stays stopped with zcd's mark (its last start
    // before the stop), and the next init starts it.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let started = last_start(&world, &name);
    let (_, _, id) = planned_spec(&world);
    world.compute.fail_next(
        |call| matches!(call, ComputeCall::StartInstance(_)),
        unreadable(),
    );
    world.apply(&id).expect_err("start failed");
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(restart_mark(&world, &name), Some(started.clone()));
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::StartVm]);
    let line = spec.describe(&spec.changes[0]);
    assert!(
        line.starts_with(
            "start the VM zcd-pg-todo-vm again: an earlier restart by zcd stopped it and did not \
             start it"
        ),
        "{line}"
    );
    let warning = spec.outline_warning().expect("warning");
    assert!(
        warning.contains("starts the VM zcd-pg-todo-vm again"),
        "{warning}"
    );
    world.compute.clear_calls();
    world.apply(&id).expect("started");
    assert_eq!(
        world.compute.mutations(),
        vec![
            ComputeCall::StartInstance(name.clone()),
            ComputeCall::SetInstanceLabels(name.clone()),
        ]
    );
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    up_to_date(&world);

    // A mark that outlived its restart (the VM started since): removed, and a VM stopped since
    // is not started.
    let mut labels = world.compute.labels(&name).expect("labels");
    labels.insert(LABEL_RESTARTING.into(), started.clone());
    world.compute.label_by_hand(&name, labels.clone());
    world.compute.set_status(&name, InstanceStatus::Terminated);
    assert_ne!(last_start(&world, &name), started);
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::ClearRestartMark]);
    world.compute.clear_calls();
    world.apply(&id).expect("cleared");
    assert!(
        !world
            .compute
            .calls()
            .iter()
            .any(|call| matches!(call, ComputeCall::StartInstance(_))),
        "never started"
    );
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(restart_mark(&world, &name), None);
    // Running with a mark left behind, even one of its current start: removed as well.
    world.compute.set_status(&name, InstanceStatus::Running);
    labels.insert(LABEL_RESTARTING.into(), last_start(&world, &name));
    world.compute.label_by_hand(&name, labels);
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::ClearRestartMark]);
    world.apply(&id).expect("cleared");
    assert_eq!(restart_mark(&world, &name), None);
    up_to_date(&world);
}

#[test]
fn a_vm_still_stopping_keeps_the_mark_until_it_has_stopped() {
    let name = vm_instance(&project_id(), "todo");
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    // zcd's restart marked the VM and asked for the stop; the apply ended before Google
    // finished it.
    let (_, _, id) = planned_spec(&world);
    world.compute.fail_next(
        |call| matches!(call, ComputeCall::StopInstance(_)),
        unreadable(),
    );
    world.apply(&id).expect_err("stop not finished");
    let mark = last_start(&world, &name);
    assert_eq!(restart_mark(&world, &name), Some(mark.clone()));
    for status in [InstanceStatus::Stopping, InstanceStatus::Suspending] {
        world.compute.set_status(&name, status.clone());
        world.compute.clear_calls();
        let notes = up_to_date(&world);
        assert!(
            has(
                &notes,
                &format!(
                    "the VM zcd-pg-todo-vm is still stopping ({}) after zcd's restart stopped it",
                    status.as_api()
                )
            ),
            "{notes:?}"
        );
        assert!(has(&notes, "Run `zcd postgres init` again"), "{notes:?}");
        assert_eq!(restart_mark(&world, &name), Some(mark.clone()), "kept");
        assert!(world.compute.mutations().is_empty());
    }
    // Stopped now: started again, the mark removed.
    world.compute.set_status(&name, InstanceStatus::Terminated);
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::StartVm]);
    world.apply(&id).expect("started");
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    up_to_date(&world);
}

#[test]
fn the_kill_switch_wins_over_a_restart() {
    let name = vm_instance(&project_id(), "todo");

    // The kill switch stops the VM while zcd writes its configuration: zcd neither stops nor
    // starts it, and does not mark it.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let (_, _, id) = planned_spec(&world);
    world.compute.change_before_next(
        &name,
        |call| matches!(call, ComputeCall::SetInstanceMetadata { .. }),
        |vm| vm.status = InstanceStatus::Terminated,
    );
    world.compute.clear_calls();
    let applied = world.apply(&id).expect("applied");
    let mutations = world.compute.mutations();
    assert!(
        matches!(&mutations[..], [ComputeCall::SetInstanceMetadata { .. }]),
        "no stop, no start: {mutations:?}"
    );
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(restart_mark(&world, &name), None, "zcd did not stop it");
    assert!(
        has(
            &applied.notes,
            "zcd did not restart the VM zcd-pg-todo-vm: it is TERMINATED now"
        ),
        "{:?}",
        applied.notes
    );
    up_to_date(&world);

    // The kill switch trips while zcd's restart has the VM stopped: zcd does not start it, and
    // no later init does until `zcd revive`.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let started = last_start(&world, &name);
    let (_, _, id) = planned_spec(&world);
    let objects = world.objects.clone();
    world.compute.change_before_next(
        &name,
        |call| matches!(call, ComputeCall::StopInstance(_)),
        move |_| {
            objects.put(&state_object(NUMBER), &ks_state(TripLevel::L50));
        },
    );
    world.compute.clear_calls();
    let err = world.apply(&id).expect_err("no start");
    let text = err.to_string();
    assert!(
        text.contains(
            "zcd stopped the VM zcd-pg-todo-vm for its restart, and the kill switch tripped \
             meanwhile"
        ),
        "{text}"
    );
    assert!(
        text.contains("run `zcd revive` first, then `zcd postgres init`, which starts it"),
        "{text}"
    );
    let mutations = world.compute.mutations();
    assert!(
        matches!(
            &mutations[..],
            [
                ComputeCall::SetInstanceMetadata { .. },
                ComputeCall::SetInstanceLabels(_),
                ComputeCall::StopInstance(_)
            ]
        ),
        "no start, the mark stays: {mutations:?}"
    );
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(restart_mark(&world, &name), Some(started));
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            "an earlier restart by zcd stopped the VM zcd-pg-todo-vm and did not start it, and \
             zcd does not start it now"
        ),
        "{notes:?}"
    );
    assert!(has(&notes, "Run `zcd revive` first"), "{notes:?}");
    // After `zcd revive` the kill switch is armed again: the next init starts the VM.
    world
        .objects
        .put(&state_object(NUMBER), &ks_state(TripLevel::L0));
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::StartVm]);
    world.apply(&id).expect("started");
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    up_to_date(&world);
}

#[test]
fn zcd_stops_nothing_while_the_kill_switch_guard_is_not_clear() {
    let name = vm_instance(&project_id(), "todo");
    let url = database_secret(&project_id(), "todo");

    // A rebuilt state when the plan is made: the configuration is written, the restart and new
    // credentials wait, and the note says why.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    block_on(world.secrets.destroy_version(&newest(&world.secrets, &url))).expect("destroyed");
    world.objects.put(&state_object(NUMBER), &ks_rebuilt());
    let (spec, notes, id) = planned_spec(&world);
    assert!(
        matches!(&spec.changes[..], [PostgresChange::UpdateStartup { .. }]),
        "no restart, no new credentials: {:?}",
        spec.changes
    );
    assert!(
        has(
            &notes,
            "zcd does not restart the VM zcd-pg-todo-vm although it is due"
        ),
        "{notes:?}"
    );
    assert!(has(&notes, "rebuilt from mirror labels"), "{notes:?}");
    assert!(has(&notes, "New credentials wait as well"), "{notes:?}");
    world.compute.clear_calls();
    world.apply(&id).expect("applied");
    let mutations = world.compute.mutations();
    assert!(
        matches!(&mutations[..], [ComputeCall::SetInstanceMetadata { .. }]),
        "no stop: {mutations:?}"
    );
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    assert_eq!(world.passwords.drawn(), 1, "no new credentials");
    // Unreadable when the plan is made: the same.
    world
        .objects
        .put(&state_object(NUMBER), &ks_state(TripLevel::L0));
    world.objects.fail_next(reads_state, unreadable());
    let notes = up_to_date(&world);
    assert!(
        has(&notes, "cannot read the kill-switch state"),
        "{notes:?}"
    );
    // Clear again: the restart and the credentials follow.
    let (spec, _, id) = planned_spec(&world);
    assert!(
        matches!(
            &spec.changes[..],
            [
                PostgresChange::StoreCredentials { .. },
                PostgresChange::RestartVm
            ]
        ),
        "{:?}",
        spec.changes
    );
    world.apply(&id).expect("restarted");
    up_to_date(&world);

    // The guard turns rebuilt, or cannot be read, after the plan: the apply writes the
    // configuration but reads the guard before it marks or stops the VM, and stops nothing.
    for spoil in ["rebuilt", "unreadable"] {
        let world = World::new();
        world.setup();
        make_older(&world, &name);
        let (spec, _, id) = planned_spec(&world);
        assert!(spec.changes.contains(&PostgresChange::RestartVm));
        let objects = world.objects.clone();
        world.compute.change_before_next(
            &name,
            |call| matches!(call, ComputeCall::SetInstanceMetadata { .. }),
            move |_| {
                if spoil == "rebuilt" {
                    objects.put(&state_object(NUMBER), &ks_rebuilt());
                } else {
                    objects.fail_next(reads_state, unreadable());
                }
            },
        );
        world.compute.clear_calls();
        let applied = world.apply(&id).expect("applied");
        let mutations = world.compute.mutations();
        assert!(
            matches!(&mutations[..], [ComputeCall::SetInstanceMetadata { .. }]),
            "{spoil}: no stop: {mutations:?}"
        );
        assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
        assert_eq!(restart_mark(&world, &name), None, "{spoil}: not marked");
        assert!(
            has(
                &applied.notes,
                "zcd did not restart the VM zcd-pg-todo-vm: the kill-switch guard does not allow \
                 zcd to stop it"
            ),
            "{spoil}: {:?}",
            applied.notes
        );
    }
}

#[test]
fn after_its_own_stop_zcd_keeps_the_vm_stopped_only_for_a_trip() {
    let name = vm_instance(&project_id(), "todo");
    let spoil_at_stop = |world: &World, edit: Box<dyn Fn(&FakeStateStore) + Send + Sync>| {
        let objects = world.objects.clone();
        world.compute.change_before_next(
            &name,
            |call| matches!(call, ComputeCall::StopInstance(_)),
            move |_| edit(&objects),
        );
    };

    // A state that is readable but not to be trusted: the kill switch did not trip, and zcd
    // itself stopped the VM, so it starts it again.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let (_, _, id) = planned_spec(&world);
    spoil_at_stop(
        &world,
        Box::new(|objects| {
            objects.put(&state_object(NUMBER), &ks_rebuilt());
        }),
    );
    world.compute.clear_calls();
    let paused = world.pause.pauses().len();
    world.apply(&id).expect("started again");
    let mutations = world.compute.mutations();
    assert!(
        matches!(
            &mutations[..],
            [
                ComputeCall::SetInstanceMetadata { .. },
                ComputeCall::SetInstanceLabels(_),
                ComputeCall::StopInstance(_),
                ComputeCall::StartInstance(_),
                ComputeCall::SetInstanceLabels(_)
            ]
        ),
        "{mutations:?}"
    );
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    assert_eq!(world.pause.pauses().len(), paused, "no pause");

    // The guard cannot be read once after the stop: read again after a pause, then started.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let (_, _, id) = planned_spec(&world);
    spoil_at_stop(
        &world,
        Box::new(|objects| objects.fail_next(reads_state, unreadable())),
    );
    let paused = world.pause.pauses().len();
    world.apply(&id).expect("started again");
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    assert_eq!(
        world.pause.pauses()[paused..],
        [Duration::from_secs(10)],
        "one pause"
    );
    assert!(
        has(
            &world.pause.reasons()[paused..],
            "the kill-switch guard cannot be read before zcd starts the VM zcd-pg-todo-vm again"
        ),
        "{:?}",
        world.pause.reasons()
    );

    // Unreadable at every read: zcd cannot tell whether the kill switch tripped, so the VM
    // stays stopped with the mark, and the next init starts it once the guard reads clear.
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let started = last_start(&world, &name);
    let (_, _, id) = planned_spec(&world);
    spoil_at_stop(
        &world,
        Box::new(|objects| {
            for _ in 0..3 {
                objects.fail_next(reads_state, unreadable());
            }
        }),
    );
    let paused = world.pause.pauses().len();
    let err = world.apply(&id).expect_err("kept stopped");
    let text = err.to_string();
    assert!(
        text.contains("zcd cannot tell whether the kill switch tripped meanwhile"),
        "{text}"
    );
    assert!(
        text.contains("run `zcd postgres init` again once the kill switch can be read"),
        "{text}"
    );
    assert_eq!(
        world.pause.pauses().len() - paused,
        2,
        "three reads, two pauses"
    );
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(restart_mark(&world, &name), Some(started));
    // Still unreadable when the next plan is made: no start, and the note says why.
    world.objects.fail_next(reads_state, unreadable());
    let notes = up_to_date(&world);
    assert!(
        has(
            &notes,
            "an earlier restart by zcd stopped the VM zcd-pg-todo-vm and did not start it, and \
             zcd does not start it now: cannot read the kill-switch state"
        ),
        "{notes:?}"
    );
    assert!(
        has(
            &notes,
            "Run `zcd postgres init` again once the kill switch can be read"
        ),
        "{notes:?}"
    );
    // Readable but rebuilt: the kill switch did not trip, so the VM zcd stopped starts again.
    world.objects.put(&state_object(NUMBER), &ks_rebuilt());
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::StartVm]);
    world.apply(&id).expect("started");
    assert_eq!(world.compute.status(&name), Some(InstanceStatus::Running));
    assert_eq!(restart_mark(&world, &name), None);
    up_to_date(&world);
}

#[test]
fn a_vm_that_started_since_the_plan_is_not_started_by_its_apply() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let name = vm_instance(&project_id(), "todo");
    let world = World::new();
    world.setup();
    make_older(&world, &name);
    let (_, _, id) = planned_spec(&world);
    world.compute.fail_next(
        |call| matches!(call, ComputeCall::StartInstance(_)),
        unreadable(),
    );
    world.apply(&id).expect_err("start failed");
    // The plan of the start, and how often a plan reads the VM.
    world.compute.clear_calls();
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::StartVm]);
    let reads = world
        .compute
        .calls()
        .iter()
        .filter(|call| matches!(call, ComputeCall::GetInstance(_)))
        .count();
    // Its owner starts and stops the VM after the apply checked the plan (two reads like the
    // plan's), right before the apply's own read: its last start is no longer the marked one.
    let seen = Arc::new(AtomicUsize::new(0));
    world.compute.change_before_next(
        &name,
        move |call| {
            matches!(call, ComputeCall::GetInstance(_))
                && seen.fetch_add(1, Ordering::SeqCst) == 2 * reads
        },
        |vm| vm.last_start = Some(zcd_testkit::clock::tick()),
    );
    world.compute.clear_calls();
    let applied = world.apply(&id).expect("applied");
    let mutations = world.compute.mutations();
    assert!(mutations.is_empty(), "not started: {mutations:?}");
    assert!(
        has(
            &applied.notes,
            "zcd did not start the VM zcd-pg-todo-vm: it started since that restart"
        ),
        "{:?}",
        applied.notes
    );
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    // The next init removes the mark and leaves the VM stopped.
    let (spec, _, id) = planned_spec(&world);
    assert_eq!(spec.changes, vec![PostgresChange::ClearRestartMark]);
    world.apply(&id).expect("cleared");
    assert_eq!(
        world.compute.status(&name),
        Some(InstanceStatus::Terminated)
    );
    up_to_date(&world);
}
