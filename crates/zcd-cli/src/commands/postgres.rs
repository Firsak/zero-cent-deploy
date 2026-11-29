//! `zcd postgres init` and the `postgres-init` branch of `zcd apply`.
//!
//! `zcd postgres init [--accept-free-tier-vm] [--disk-size <GB>]` reads zcd.toml (recipe
//! `api-postgres-micro`) and prints a plan for the app's Postgres on a free e2-micro VM in
//! `us-central1` (`zcd_core::reconcile::postgres`): the zcd network and subnet, a firewall rule,
//! a reserved internal address, the app's own runtime account, the VM's account, a copy of the
//! official Postgres image in `zcd-system`, the password and connection-string secrets and the
//! VM with its data disk; or "0 changes". A plan that creates the VM is refused with a warning
//! until `--accept-free-tier-vm` is given. `zcd apply <plan-id>` executes the plan (it builds
//! the image copy with the local docker); the password is never printed.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::SystemTime;

use clap::{Args, Subcommand};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::ProjectId;
use zcd_core::reconcile::neon::database_secret_id;
use zcd_core::reconcile::postgres::{
    POSTGRES_REGION, POSTGRES_ZONE, PostgresApplied, PostgresError, PostgresPlan, PostgresPorts,
    PostgresRequest, PostgresSpec, apply_postgres_init, plan_postgres_init, vm_name,
};
use zcd_ext::DockerHubRegistry;
use zcd_gcp::{
    ArRest, BillingRest, ComputeRest, IamRest, NetworkPolicy, ProjectsRest, QuotaProject, RunRest,
    SecretsRest, ServiceUsageRest, StorageRest,
};

use crate::commands::deploy::OsPasswords;
use crate::commands::init::bootstrap_client;
use crate::commands::route::project_of;
use crate::docker::DockerBuildx;

/// `zcd postgres` subcommands.
#[derive(Debug, Subcommand)]
pub enum PostgresCommand {
    /// Plan the Postgres of the api-postgres-micro app of zcd.toml: the zcd network, a firewall
    /// rule that admits only the zcd subnet, a reserved internal address, the e2-micro VM with a
    /// data disk that outlives it, and the DATABASE_URL secret of the service.
    ///
    /// Only reads Google Cloud (and the Postgres tag on Docker Hub). Prints the plan and its id,
    /// or "0 changes"; `zcd apply <id>` executes it. A plan that creates the VM is refused until
    /// --accept-free-tier-vm is given: only one e2-micro per billing account is free.
    Init(InitArgs),
}

/// `zcd postgres init` arguments.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Consent to creating the e2-micro VM and its disks: free only while it is the billing
    /// account's one free e2-micro and the disks stay within 30 GB of pd-standard.
    #[arg(long)]
    pub accept_free_tier_vm: bool,
    /// Size of a new data disk in GB (10-20, default 10; with the 10 GB boot disk at most 30).
    #[arg(long, value_name = "GB")]
    pub disk_size: Option<u64>,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

/// Every adapter `zcd postgres init` needs, owned.
pub struct PostgresApis {
    projects: ProjectsRest,
    billing: BillingRest,
    service_usage: ServiceUsageRest,
    iam: IamRest,
    compute: ComputeRest,
    ar: ArRest,
    secrets: SecretsRest,
    registry: DockerHubRegistry,
    builder: DockerBuildx,
    /// The kill-switch state object and service (the guard before a VM start).
    storage: StorageRest,
    run: RunRest,
}

impl PostgresApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> PostgresPorts<'_> {
        PostgresPorts {
            projects: &self.projects,
            billing: &self.billing,
            service_usage: &self.service_usage,
            iam: &self.iam,
            compute: &self.compute,
            ar: &self.ar,
            secrets: &self.secrets,
            registry: &self.registry,
            builder: &self.builder,
            passwords: &OsPasswords,
            pause: &crate::pause::TokioPause,
            objects: &self.storage,
            run: &self.run,
        }
    }
}

/// Real adapters with the zcd project as quota project.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<PostgresApis, String> {
    let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
    client.set_quota_project(QuotaProject::Project(project.clone()));
    Ok(PostgresApis {
        projects: ProjectsRest::new(client.clone()),
        billing: BillingRest::new(client.clone()),
        service_usage: ServiceUsageRest::new(client.clone()),
        iam: IamRest::new(client.clone()),
        compute: ComputeRest::new(client.clone()).map_err(|err| err.to_string())?,
        ar: ArRest::new(client.clone()),
        storage: StorageRest::new(client.clone()),
        run: RunRest::new(client.clone()),
        secrets: SecretsRest::new(client),
        registry: DockerHubRegistry::from_env().map_err(|err| err.to_string())?,
        builder: DockerBuildx::default(),
    })
}

/// The request of `args`: zcd.toml in `--dir`, the project of `--project` or zcd.toml.
pub fn request(args: &InitArgs) -> Result<PostgresRequest, String> {
    let path = args.dir.join("zcd.toml");
    let manifest: Manifest = crate::commands::route::load_manifest(&path)?;
    let project = project_of(args.project.clone(), Some(&manifest))?;
    Ok(PostgresRequest {
        project,
        manifest,
        accept_free_tier_vm: args.accept_free_tier_vm,
        disk_size_gb: args.disk_size,
    })
}

fn header(spec: &PostgresSpec) -> String {
    format!(
        "zcd postgres init: app {} in {}, database VM {} in {POSTGRES_ZONE} (the service runs in \
         {POSTGRES_REGION})",
        spec.app,
        spec.project,
        vm_name(&spec.app)
    )
}

/// Text of a Postgres plan, or of "0 changes".
pub fn render_plan(plan: &PostgresPlan) -> String {
    let mut out = String::new();
    match plan {
        PostgresPlan::UpToDate { spec, notes } => {
            let _ = writeln!(
                out,
                "{}\n0 changes: the network, the firewall rule, the address, the VM with its \
                 data disk and the secret {} are in place.",
                header(spec),
                database_secret_id(&spec.app)
            );
            for note in notes {
                let _ = writeln!(out, "\nnote: {note}");
            }
        }
        PostgresPlan::Planned {
            spec,
            notes,
            stored,
        } => {
            let _ = writeln!(out, "{}\n", header(spec));
            if let Some(warning) = spec.outline_warning() {
                let _ = writeln!(out, "warning: {warning}\n");
            }
            let _ = writeln!(out, "{} changes:", spec.changes.len());
            for (index, change) in spec.changes.iter().enumerate() {
                let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(change));
            }
            for note in notes {
                let _ = writeln!(out, "\nnote: {note}");
            }
            let _ = write!(
                out,
                "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
                stored.id,
                PLAN_TTL_SECS / 60,
                stored.id
            );
        }
    }
    out
}

/// Text after a successful apply. Never the password or the connection string.
pub fn render_applied(applied: &PostgresApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    for note in &applied.notes {
        let _ = writeln!(out, "note: {note}");
    }
    let _ = writeln!(
        out,
        "\nPostgres is set up for {} in {}: VM {} at {} (internal only). On its first start the \
         VM formats its data disk and starts Postgres, which takes a few minutes; a later start \
         or restart keeps the data and takes a minute or two. The next `zcd \
         deploy` of the app runs it with DATABASE_URL from the secret {} and Direct VPC egress.",
        applied.app,
        applied.project,
        vm_name(&applied.app),
        applied.address.as_deref().unwrap_or("its reserved address"),
        database_secret_id(&applied.app)
    );
    if let Some(err) = &applied.plan_left {
        let _ = writeln!(
            out,
            "note: the used plan file could not be deleted ({err}); it cannot be applied again, \
             since the state it was made for has changed"
        );
    }
    out
}

/// `zcd postgres init`: plans and prints. Read-only towards Google Cloud.
pub async fn init(
    ports: PostgresPorts<'_>,
    request: &PostgresRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, PostgresError> {
    let plan = plan_postgres_init(ports, request, store, now).await?;
    Ok(render_plan(&plan))
}

/// The `postgres-init` branch of `zcd apply <plan-id>`.
pub async fn apply(
    ports: PostgresPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, PostgresError> {
    let applied = apply_postgres_init(ports, store, id, target, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use zcd_core::ports::{DockerImage, Project, ProjectNumber, ProjectState, PublicImage};
    use zcd_core::reconcile::postgres::system_repository;
    use zcd_testkit::{
        FakeAr, FakeBilling, FakeCompute, FakeIam, FakeImageBuilder, FakePasswords, FakeProjects,
        FakeRegistry, FakeRun, FakeSecrets, FakeServiceUsage, FakeStateStore, MemoryPlanStore,
        RecordingPause, block_on,
    };

    use super::*;

    fn project_id() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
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
        objects: FakeStateStore,
        run: FakeRun,
    }

    impl World {
        fn new() -> Self {
            let projects = FakeProjects::new().with_project(Project {
                id: project_id(),
                number: ProjectNumber(123_456_789_012),
                display_name: "zcd".into(),
                labels: [
                    ("zcd-host".to_owned(), "shared".to_owned()),
                    ("zcd-region".to_owned(), "us-central1".to_owned()),
                ]
                .into(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            });
            let ar = Arc::new(FakeAr::new());
            ar.push_image(
                &system_repository(&project_id()),
                DockerImage {
                    package: "killswitch".into(),
                    digest: format!("sha256:{}", "0b".repeat(32)),
                    tags: vec!["src-0123456789ab".into()],
                    size_bytes: 48_000_000,
                    uploaded_at: std::time::UNIX_EPOCH,
                },
            );
            let source = PublicImage {
                registry: "docker.io".into(),
                repository: "library/postgres".into(),
                tag: "17-alpine".into(),
            };
            Self {
                projects,
                billing: FakeBilling::new(),
                service_usage: FakeServiceUsage::new(),
                iam: FakeIam::new(),
                compute: FakeCompute::new(),
                builder: FakeImageBuilder::pushing_to(ar.clone()),
                ar,
                secrets: FakeSecrets::new(),
                registry: FakeRegistry::new()
                    .with_tag(source, &format!("sha256:{}", "1a".repeat(32))),
                passwords: FakePasswords::new(),
                pause: RecordingPause::new(),
                plans: MemoryPlanStore::new(),
                objects: FakeStateStore::new(),
                run: FakeRun::new(),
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
                objects: &self.objects,
                run: &self.run,
            }
        }
    }

    fn request(recipe: &str, accept: bool) -> PostgresRequest {
        PostgresRequest {
            project: project_id(),
            manifest: Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\nproject = \
                 \"zcd-home-4f2a1c\"\n"
            ))
            .expect("manifest"),
            accept_free_tier_vm: accept,
            disk_size_gb: None,
        }
    }

    fn plan_id(text: &str) -> PlanId {
        let id = text
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        PlanId::parse(id).expect("plan id")
    }

    #[test]
    fn init_refuses_without_consent_then_plans_applies_and_reports_0_changes() {
        let world = World::new();
        let now = SystemTime::now();
        let refused = block_on(init(
            world.ports(),
            &request("api-postgres-micro", false),
            &world.plans,
            now,
        ))
        .expect_err("consent missing")
        .to_string();
        assert!(
            refused.contains("run the command again with: --accept-free-tier-vm"),
            "{refused}"
        );
        assert!(world.plans.is_empty(), "no plan without consent");

        let text = block_on(init(
            world.ports(),
            &request("api-postgres-micro", true),
            &world.plans,
            now,
        ))
        .expect("plan");
        assert!(
            text.starts_with(
                "zcd postgres init: app todo in zcd-home-4f2a1c, database VM zcd-pg-todo-vm in \
                 us-central1-a"
            ),
            "{text}"
        );
        assert!(text.contains("warning: "), "{text}");
        assert!(text.contains("17 changes:"), "{text}");
        assert!(
            text.contains("note: Free tier (Google's free tier page)"),
            "{text}"
        );
        assert!(
            world.compute.mutations().is_empty(),
            "planning writes nothing"
        );

        let applied = block_on(apply(
            world.ports(),
            &world.plans,
            &plan_id(&text),
            None,
            now,
        ))
        .expect("applied");
        assert!(
            applied.contains("Postgres is set up for todo in zcd-home-4f2a1c: VM zcd-pg-todo-vm at 10.80.0.2 (internal only)"),
            "{applied}"
        );
        // The password exists only in Secret Manager: never in what the command prints.
        let password = FakePasswords::password(1);
        for output in [&text, &applied] {
            assert!(!output.contains(&password), "{output}");
            assert!(
                output
                    .match_indices("postgres://")
                    .all(|(at, _)| output[at..].starts_with("postgres://app:***@")),
                "only the masked connection string: {output}"
            );
        }
        assert!(
            !applied.lines().any(|line| line.starts_with("next:")),
            "e2e/run.sh reruns the planning command after a `next:` line: {applied}"
        );

        let again = block_on(init(
            world.ports(),
            &request("api-postgres-micro", false),
            &world.plans,
            now,
        ))
        .expect("again");
        assert!(again.contains("\n0 changes: the network"), "{again}");
        assert!(!again.contains("apply it with"), "{again}");
    }

    #[test]
    fn init_refuses_another_recipe_before_reading_anything() {
        let world = World::new();
        let err = block_on(init(
            world.ports(),
            &request("api-neon", true),
            &world.plans,
            SystemTime::now(),
        ))
        .expect_err("refused");
        assert!(
            matches!(err, PostgresError::NotApiPostgresMicro { .. }),
            "{err}"
        );
        assert!(world.projects.calls().is_empty());
        assert!(world.compute.calls().is_empty());
    }
}
