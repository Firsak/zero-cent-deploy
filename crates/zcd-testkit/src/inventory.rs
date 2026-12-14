//! Fakes behind the inventory (`zcd ls`, the dashboard), with a sample world of two zcd
//! projects, so the core, CLI and dashboard tests read the same data:
//!
//! * [`SHARED`] (`zcd-host=shared`): the app `blog` with its preview `blog-preview` (both with the
//!   revision labels a deploy writes), the kill switch and `zcd-dispatch`; the Hosting sites
//!   [`SHARED`] (custom domain `example.com`, active) and `<shared>-preview` (custom domain
//!   `preview.example.com`, certificate still propagating), each routing `/blog`; a Firestore
//!   database; a kill-switch state at level 0 and a spend history in EUR with 0 and then 0.05 this
//!   month (and a `zcd killswitch test` record of 0.5 that must not count).
//! * [`ISOLATED`] (`zcd-host=isolated`, `zcd-app=shop`): the app `shop` without revision labels,
//!   a VM, a kill-switch state and no spend history.
//! * Not listed: a zcd project pending deletion and a project without the `zcd-host` label.
//! * Neon: the project `shop-db` with the default branch `main`, which `shop` uses: [`ISOLATED`]
//!   holds the database secret `zcd-shop-database-url` of `zcd neon link` naming it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::inventory::InventoryPorts;
use zcd_core::ks_state::{HardStop, HardStopMode, KsState, state_bucket, state_object};
use zcd_core::ports::{
    CustomDomain, FirestoreDatabase, HostingConfig, Ingress, InstanceName, InstanceStatus, Labels,
    NeonBranch, NeonProject, NewService, ObjectName, Project, ProjectId, ProjectNumber,
    ProjectState, RevisionTemplate, Rewrite, RewriteTarget, RunApi, SecretValue, SecretsApi,
    ServiceName, Site, SiteId, UrlPattern,
};
use zcd_core::reconcile::init::FixedQuota;
use zcd_core::reconcile::neon::{
    ANNOTATION_NEON_BRANCH, ANNOTATION_NEON_PROJECT, app_runtime_member, database_labels,
    database_secret,
};

use crate::{
    FakeCompute, FakeFirestore, FakeHosting, FakeNeon, FakeProjects, FakeRun, FakeSecrets,
    FakeStateStore, block_on,
};

/// The shared host project of the sample world.
pub const SHARED: &str = "zcd-home-4f2a1c";
/// The isolated project of the app `shop`.
pub const ISOLATED: &str = "zcd-shop-7b1d2e";
/// Project number of [`SHARED`] (its state bucket is `zcd-state-<number>`).
pub const SHARED_NUMBER: ProjectNumber = ProjectNumber(123_456_789_012);
/// Project number of [`ISOLATED`].
pub const ISOLATED_NUMBER: ProjectNumber = ProjectNumber(222_333_444_555);
/// 2026-11-12T12:00:00Z: the billing month starts at 2026-11-01T07:00:00Z.
pub const NOW_SECS: u64 = 1_794_484_800;
/// `costIntervalStart` of the billing month of [`NOW_SECS`].
pub const INTERVAL: &str = "2026-11-01T07:00:00Z";

/// The fakes the inventory reads.
#[derive(Default)]
pub struct InventoryFakes {
    pub projects: FakeProjects,
    pub run: FakeRun,
    pub hosting: FakeHosting,
    pub compute: FakeCompute,
    pub objects: FakeStateStore,
    pub firestore: FakeFirestore,
    pub neon: FakeNeon,
    pub secrets: FakeSecrets,
    /// Billing and budgets: the spend cap of a paid project.
    pub billing: crate::FakeBilling,
    pub budgets: crate::FakeBudgets,
}

/// The own runtime account of `shop` in [`ISOLATED`] as `zcd neon link` leaves it: zcd's display
/// name, and the kill switch may act as it (no call recorded).
pub fn seed_linked_account(iam: &crate::FakeIam) {
    use zcd_core::ports::{IamApi, ServiceAccount};
    use zcd_core::reconcile::neon::{app_runtime_account, killswitch_member};
    let project = project_id(ISOLATED);
    let account = app_runtime_account(&project, "shop");
    iam.insert_service_account(ServiceAccount {
        email: account.email(),
        name: account.clone(),
        unique_id: "4242".into(),
        display_name: "zcd runtime of shop".into(),
        disabled: false,
    });
    let mut policy =
        block_on(iam.get_service_account_policy(&account)).unwrap_or_else(|err| panic!("{err}"));
    policy.add_member("roles/iam.serviceAccountUser", &killswitch_member(&project));
    block_on(iam.set_service_account_policy(&account, &policy))
        .unwrap_or_else(|err| panic!("{err}"));
    iam.clear_calls();
}

/// Seeds the database secret of `shop` in [`ISOLATED`] as `zcd neon link` leaves it: one
/// version, readable by the app's own account, annotated with the Neon project `shop-db` and its
/// branch `main` (no call recorded).
pub fn seed_linked_database(secrets: &FakeSecrets) {
    let name = database_secret(&project_id(ISOLATED), "shop");
    secrets.insert_secret(
        &name,
        database_labels("shop"),
        [
            (
                ANNOTATION_NEON_PROJECT.to_owned(),
                "quiet-river-12345678".to_owned(),
            ),
            (ANNOTATION_NEON_BRANCH.to_owned(), "br-main-1".to_owned()),
        ]
        .into(),
        Some(SecretValue::new(
            "postgresql://shop:fake@ep-fake.neon.tech/neondb",
        )),
    );
    block_on(secrets.grant_accessor(&name, &app_runtime_member(&project_id(ISOLATED), "shop")))
        .unwrap_or_else(|err| panic!("{err}"));
    secrets.clear_calls();
}

/// A valid project ID of the sample world.
pub fn project_id(id: &str) -> ProjectId {
    ProjectId::parse(id).unwrap_or_else(|err| panic!("{err}"))
}

/// [`NOW_SECS`] as a time.
pub fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW_SECS)
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn project(
    id: &str,
    number: ProjectNumber,
    pairs: &[(&str, &str)],
    state: ProjectState,
) -> Project {
    Project {
        id: project_id(id),
        number,
        display_name: id.to_owned(),
        labels: labels(pairs),
        state,
        parent: None,
        etag: None,
    }
}

/// A service as `zcd deploy` (or `zcd init` / `zcd ci`) creates it.
struct NewRun<'a> {
    project: &'a str,
    region: &'a str,
    service: &'a str,
    revision: &'a str,
    ingress: Ingress,
    app: Option<&'a str>,
    max_instances: u32,
    revision_labels: &'a [(&'a str, &'a str)],
}

fn create(run: &FakeRun, spec: NewRun<'_>) {
    let name = ServiceName {
        project: project_id(spec.project),
        region: spec.region.to_owned(),
        service: spec.service.to_owned(),
    };
    let service_labels = spec
        .app
        .map(|app| labels(&[("zcd-project", app)]))
        .unwrap_or_default();
    // A preview runs as its own account from its own repository, as `zcd deploy --preview` makes
    // it.
    let preview = spec
        .app
        .is_some_and(|app| spec.service == format!("{app}-preview"));
    let (repository, account) = if preview {
        ("zcd-apps-preview", "zcd-run-preview")
    } else {
        ("zcd-apps", "zcd-run")
    };
    let template = RevisionTemplate {
        revision: Some(spec.revision.to_owned()),
        image: format!(
            "{}-docker.pkg.dev/{}/{repository}/{}:1",
            spec.region, spec.project, spec.service
        ),
        port: 8080,
        memory: "256Mi".to_owned(),
        cpu: 1,
        min_instances: 0,
        max_instances: spec.max_instances,
        concurrency: None,
        request_timeout: None,
        service_account: format!("{account}@{}.iam.gserviceaccount.com", spec.project),
        env: Vec::new(),
        labels: labels(spec.revision_labels),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    };
    let created = block_on(run.create_service(
        &name,
        &NewService {
            template,
            ingress: spec.ingress,
            labels: service_labels,
        },
    ));
    if let Err(err) = created {
        panic!("seeding {}: {err}", spec.service);
    }
}

fn route(path_glob: &str, service: &str) -> Rewrite {
    Rewrite {
        pattern: UrlPattern::Glob(path_glob.to_owned()),
        target: RewriteTarget::Run {
            service_id: service.to_owned(),
            region: "europe-west1".to_owned(),
        },
    }
}

fn site(project: &str, id: &str) -> Site {
    Site {
        id: SiteId(id.to_owned()),
        project: project_id(project),
        default_url: format!("https://{id}.web.app"),
    }
}

fn domain(name: &str, host_state: &str, cert_state: &str) -> CustomDomain {
    CustomDomain {
        domain: name.to_owned(),
        host_state: host_state.to_owned(),
        ownership_state: "OWNERSHIP_ACTIVE".to_owned(),
        cert_state: cert_state.to_owned(),
        required_records: Vec::new(),
        present_records: Vec::new(),
        updated_at: None,
        deleted_at: None,
        purge_at: None,
    }
}

/// A fresh kill-switch state (level 0, hard stop off) for `project`.
pub fn fresh_state(project: &str) -> Vec<u8> {
    KsState::fresh(HardStop {
        mode: HardStopMode::Off,
        consented_by: None,
        consented_at: None,
        project_id: project.to_owned(),
    })
    .to_canonical_bytes()
    .unwrap_or_else(|err| panic!("state: {err}"))
}

/// One spend-history line of [`INTERVAL`] as the kill switch writes it.
pub fn history_line(cost: &str, test: bool) -> String {
    let test = if test { ",\"test\":true" } else { "" };
    format!(
        "{{\"budget\":\"1\",\"cost\":\"{cost}\",\"interval\":\"{INTERVAL}\",\
         \"key\":\"{INTERVAL}|{cost}\",\"level\":0{test}}}\n"
    )
}

/// [`history_line`] with the currency `EUR` and the time Pub/Sub published the message.
pub fn history_line_at(cost: &str, test: bool, publish_time: &str) -> String {
    let test = if test { ",\"test\":true" } else { "" };
    format!(
        "{{\"budget\":\"1\",\"cost\":\"{cost}\",\"currency\":\"EUR\",\
         \"interval\":\"{INTERVAL}\",\"key\":\"{INTERVAL}|{cost}\",\"level\":0,\
         \"publish_time\":\"{publish_time}\"{test}}}\n"
    )
}

/// `gs://zcd-state-<number>/history/2026-11.jsonl`.
pub fn history_object(number: ProjectNumber) -> ObjectName {
    ObjectName {
        bucket: state_bucket(number),
        object: "history/2026-11.jsonl".to_owned(),
    }
}

impl InventoryFakes {
    /// No project, no service, nothing.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The sample world described in the module docs.
    pub fn two_projects() -> Self {
        let projects = FakeProjects::new()
            .with_project(project(
                SHARED,
                SHARED_NUMBER,
                &[("zcd-host", "shared"), ("zcd-region", "europe-west1")],
                ProjectState::Active,
            ))
            .with_project(project(
                ISOLATED,
                ISOLATED_NUMBER,
                &[
                    ("zcd-host", "isolated"),
                    ("zcd-app", "shop"),
                    ("zcd-region", "europe-west1"),
                ],
                ProjectState::Active,
            ))
            .with_project(project(
                "zcd-gone-0a0b0c",
                ProjectNumber(9),
                &[("zcd-host", "isolated")],
                ProjectState::DeleteRequested,
            ))
            .with_project(project(
                "someone-else-1",
                ProjectNumber(8),
                &[],
                ProjectState::Active,
            ));

        let run = FakeRun::new();
        create(
            &run,
            NewRun {
                project: SHARED,
                region: "europe-west1",
                service: "blog",
                revision: "blog-00003-xyz",
                ingress: Ingress::All,
                app: Some("blog"),
                max_instances: 2,
                revision_labels: &[
                    ("zcd-image-mb", "48"),
                    ("zcd-build-s", "84"),
                    ("zcd-cold-ms", "812"),
                    ("zcd-peak-mib", "30"),
                    ("zcd-trigger", "push"),
                    ("zcd-commit", "abcdef0123456"),
                ],
            },
        );
        create(
            &run,
            NewRun {
                project: SHARED,
                region: "europe-west1",
                service: "blog-preview",
                revision: "blog-preview-00002-abc",
                ingress: Ingress::All,
                app: Some("blog"),
                max_instances: 1,
                revision_labels: &[
                    ("zcd-image-mb", "49"),
                    ("zcd-cold-ms", "790"),
                    ("zcd-trigger", "manual"),
                ],
            },
        );
        create(
            &run,
            NewRun {
                project: SHARED,
                region: "us-central1",
                service: "zcd-killswitch",
                revision: "zcd-killswitch-00001-ks",
                ingress: Ingress::Internal,
                app: None,
                max_instances: 1,
                revision_labels: &[],
            },
        );
        create(
            &run,
            NewRun {
                project: SHARED,
                region: "us-central1",
                service: "zcd-dispatch",
                revision: "zcd-dispatch-00001-dp",
                ingress: Ingress::Internal,
                app: None,
                max_instances: 1,
                revision_labels: &[],
            },
        );
        create(
            &run,
            NewRun {
                project: ISOLATED,
                region: "europe-west1",
                service: "shop",
                revision: "shop-00001-aaa",
                ingress: Ingress::All,
                app: Some("shop"),
                max_instances: 2,
                revision_labels: &[],
            },
        );
        run.clear_calls();

        let preview_site = format!("{SHARED}-preview");
        let hosting = FakeHosting::new()
            .with_site(site(SHARED, SHARED))
            .with_site(site(SHARED, &preview_site))
            .with_live_config(
                &SiteId(SHARED.to_owned()),
                HostingConfig {
                    rewrites: vec![route("/blog{,/**}", "blog")],
                    ..HostingConfig::default()
                },
            )
            .with_live_config(
                &SiteId(preview_site.clone()),
                HostingConfig {
                    rewrites: vec![route("/blog{,/**}", "blog-preview")],
                    ..HostingConfig::default()
                },
            );
        hosting.set_custom_domain(
            &SiteId(SHARED.to_owned()),
            domain("example.com", "HOST_ACTIVE", "CERT_ACTIVE"),
        );
        hosting.set_custom_domain(
            &SiteId(preview_site),
            domain("preview.example.com", "HOST_ACTIVE", "CERT_PROPAGATING"),
        );

        let compute = FakeCompute::new().with_instance(
            InstanceName {
                project: project_id(ISOLATED),
                zone: "us-central1-a".to_owned(),
                instance: "pg-micro".to_owned(),
            },
            InstanceStatus::Running,
        );

        let objects = FakeStateStore::new();
        objects.put(&state_object(SHARED_NUMBER), &fresh_state(SHARED));
        objects.put(
            &history_object(SHARED_NUMBER),
            format!(
                "{}{}{}",
                history_line_at("0", false, "2026-11-01T08:10:00Z"),
                history_line_at("0.5", true, "2026-11-05T10:00:00Z"),
                history_line_at("0.05", false, "2026-11-09T21:40:00Z")
            )
            .as_bytes(),
        );
        objects.put(&state_object(ISOLATED_NUMBER), &fresh_state(ISOLATED));

        let firestore = FakeFirestore::new().with_database(FirestoreDatabase {
            project: project_id(SHARED),
            id: "(default)".to_owned(),
            location: "eur3".to_owned(),
            database_type: "FIRESTORE_NATIVE".to_owned(),
            delete_protection: true,
        });

        let neon = FakeNeon::new().with_project(
            NeonProject {
                id: "quiet-river-12345678".to_owned(),
                name: "shop-db".to_owned(),
                region_id: "aws-eu-central-1".to_owned(),
            },
            vec![
                NeonBranch {
                    id: "br-dev-2".to_owned(),
                    name: "dev".to_owned(),
                    is_default: false,
                },
                NeonBranch {
                    id: "br-main-1".to_owned(),
                    name: "main".to_owned(),
                    is_default: true,
                },
            ],
        );

        let secrets = FakeSecrets::new();
        seed_linked_database(&secrets);

        Self {
            projects,
            run,
            hosting,
            compute,
            objects,
            firestore,
            neon,
            secrets,
            billing: crate::FakeBilling::new(),
            budgets: crate::FakeBudgets::new(),
        }
    }

    /// Adds the app `service` to `project` as `zcd deploy` creates it, with the revision labels
    /// of a deploy (tests that need more services than the sample world has). Like the seeding
    /// of [`Self::two_projects`], it clears the calls the Cloud Run fake recorded.
    pub fn add_app_service(&self, project: &str, region: &str, service: &str) {
        let revision = format!("{service}-00001-new");
        create(
            &self.run,
            NewRun {
                project,
                region,
                service,
                revision: &revision,
                ingress: Ingress::All,
                app: Some(service),
                max_instances: 1,
                revision_labels: &[
                    ("zcd-image-mb", "20"),
                    ("zcd-cold-ms", "500"),
                    ("zcd-trigger", "push"),
                ],
            },
        );
        self.run.clear_calls();
    }

    /// The ports over these fakes: Firestore and Secret Manager always, Neon only when `neon`
    /// (as with a Neon API key), and a quota scope that ignores the switches.
    pub fn ports(&self, neon: bool) -> InventoryPorts<'_> {
        InventoryPorts {
            projects: &self.projects,
            run: &self.run,
            hosting: &self.hosting,
            compute: &self.compute,
            objects: &self.objects,
            firestore: Some(&self.firestore),
            neon: if neon { Some(&self.neon) } else { None },
            secrets: Some(&self.secrets),
            quota: &FixedQuota,
            budgets: Some(zcd_core::inventory::BudgetReads {
                billing: &self.billing,
                budgets: &self.budgets,
            }),
        }
    }
}
