//! `zcd firestore init` and the `firestore-init` branch of `zcd apply`.
//!
//! `zcd firestore init [--accept-location <location>] [--keep-rules|--replace-rules]` reads
//! zcd.toml (recipe
//! `api-firestore`) and prints a plan for the app's Firestore setup
//! (`zcd_core::reconcile::firestore`): the Firestore and Firebase Rules APIs, the app's own
//! runtime account with `roles/datastore.user`, the `(default)` database in the service region
//! and deny-all security rules; or "0 changes". A plan that creates the database (or uses one in
//! another region) is refused with a warning until `--accept-location` repeats its location: it
//! can never change. Released rules that are not zcd's deny-all are refused until --keep-rules
//! keeps or --replace-rules replaces them. `zcd apply <plan-id>` executes the plan.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::SystemTime;

use clap::{Args, Subcommand};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::ProjectId;
use zcd_core::reconcile::app_account::app_runtime_account;
use zcd_core::reconcile::firestore::{
    DEFAULT_DATABASE, FirestoreApplied, FirestoreError, FirestorePlan, FirestorePorts,
    FirestoreRequest, FirestoreSpec, ROLE_DATASTORE_USER, apply_firestore_init,
    plan_firestore_init,
};
use zcd_gcp::{
    FirestoreRest, IamRest, NetworkPolicy, ProjectsRest, QuotaProject, ServiceUsageRest,
};

use crate::commands::init::bootstrap_client;
use crate::commands::route::project_of;

/// `zcd firestore` subcommands.
#[derive(Debug, Subcommand)]
pub enum FirestoreCommand {
    /// Plan the Firestore setup of the api-firestore app of zcd.toml: its own runtime account
    /// with Firestore access, the (default) database in the service region with delete
    /// protection, and deny-all security rules.
    ///
    /// Only reads Google Cloud. Prints the plan and its id, or "0 changes"; `zcd apply <id>`
    /// executes it. A database's location can never change: a plan that creates one is refused
    /// until --accept-location repeats its region.
    Init(InitArgs),
}

/// `zcd firestore init` arguments.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Consent to a location that can never change: the region the (default) database is
    /// created in (the service region), or the location of an existing one in another region.
    #[arg(long, value_name = "LOCATION")]
    pub accept_location: Option<String>,
    /// Leave the security rules of the (default) database as they are (default: release rules
    /// that deny every client; the service's IAM access does not use rules).
    #[arg(long)]
    pub keep_rules: bool,
    /// Replace released security rules that are not zcd's deny-all rules with deny-all rules:
    /// browser and mobile clients that rely on them lose access.
    #[arg(long, conflicts_with = "keep_rules")]
    pub replace_rules: bool,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

/// Every adapter `zcd firestore init` needs, owned.
pub struct FirestoreApis {
    projects: ProjectsRest,
    service_usage: ServiceUsageRest,
    iam: IamRest,
    firestore: FirestoreRest,
}

impl FirestoreApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> FirestorePorts<'_> {
        FirestorePorts {
            projects: &self.projects,
            service_usage: &self.service_usage,
            iam: &self.iam,
            firestore: &self.firestore,
            pause: &crate::pause::TokioPause,
        }
    }
}

/// Real adapters with the zcd project as quota project.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<FirestoreApis, String> {
    let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
    client.set_quota_project(QuotaProject::Project(project.clone()));
    Ok(FirestoreApis {
        projects: ProjectsRest::new(client.clone()),
        service_usage: ServiceUsageRest::new(client.clone()),
        iam: IamRest::new(client.clone()),
        firestore: FirestoreRest::new(client),
    })
}

/// The request of `args`: zcd.toml in `--dir`, the project of `--project` or zcd.toml.
pub fn request(args: &InitArgs) -> Result<FirestoreRequest, String> {
    let path = args.dir.join("zcd.toml");
    let manifest: Manifest = crate::commands::route::load_manifest(&path)?;
    let project = project_of(args.project.clone(), Some(&manifest))?;
    Ok(FirestoreRequest {
        project,
        manifest,
        accept_location: args.accept_location.clone(),
        keep_rules: args.keep_rules,
        replace_rules: args.replace_rules,
    })
}

fn header(spec: &FirestoreSpec) -> String {
    format!(
        "zcd firestore init: app {} in {}, database {DEFAULT_DATABASE} in {} (the service runs \
         in {})",
        spec.app, spec.project, spec.location, spec.region
    )
}

/// Text of a Firestore plan, or of "0 changes".
pub fn render_plan(plan: &FirestorePlan) -> String {
    let mut out = String::new();
    match plan {
        FirestorePlan::UpToDate { spec, notes } => {
            let _ = writeln!(
                out,
                "{}\n0 changes: {DEFAULT_DATABASE} exists with delete protection, {} holds \
                 {ROLE_DATASTORE_USER} and the kill switch may act as it{}.",
                header(spec),
                app_runtime_account(&spec.project, &spec.app).email(),
                if spec.keep_rules {
                    ""
                } else {
                    ", and the security rules deny every client"
                }
            );
            for note in notes {
                let _ = writeln!(out, "\nnote: {note}");
            }
        }
        FirestorePlan::Planned {
            spec,
            notes,
            stored,
        } => {
            let _ = writeln!(out, "{}\n", header(spec));
            if let Some(warning) = spec.location_warning() {
                let _ = writeln!(out, "warning: {warning}.\n");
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

/// Text after a successful apply.
pub fn render_applied(applied: &FirestoreApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    let account = app_runtime_account(&applied.project, &applied.app).email();
    let _ = writeln!(
        out,
        "\nFirestore is ready for {} in {}: database {DEFAULT_DATABASE} in {}, reached by {account} \
         through IAM. The first `zcd deploy` of the app runs it as that account with \
         GOOGLE_CLOUD_PROJECT and FIRESTORE_DATABASE set.",
        applied.app, applied.project, applied.location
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

/// `zcd firestore init`: plans and prints. Read-only towards Google Cloud.
pub async fn init(
    ports: FirestorePorts<'_>,
    request: &FirestoreRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, FirestoreError> {
    let plan = plan_firestore_init(ports, request, store, now).await?;
    Ok(render_plan(&plan))
}

/// The `firestore-init` branch of `zcd apply <plan-id>`.
pub async fn apply(
    ports: FirestorePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, FirestoreError> {
    let applied = apply_firestore_init(ports, store, id, target, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use zcd_core::ports::{Project, ProjectNumber, ProjectState};
    use zcd_core::reconcile::firestore::{DENY_ALL_RULES, RULES_RELEASE};
    use zcd_testkit::{
        FakeFirestore, FakeIam, FakeProjects, FakeServiceUsage, MemoryPlanStore, block_on,
    };

    use super::*;

    fn project_id() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    struct World {
        projects: FakeProjects,
        service_usage: FakeServiceUsage,
        iam: FakeIam,
        firestore: FakeFirestore,
        plans: MemoryPlanStore,
    }

    impl World {
        fn new() -> Self {
            let projects = FakeProjects::new().with_project(Project {
                id: project_id(),
                number: ProjectNumber(123_456_789_012),
                display_name: "zcd".into(),
                labels: [
                    ("zcd-host".to_owned(), "shared".to_owned()),
                    ("zcd-region".to_owned(), "europe-west1".to_owned()),
                ]
                .into(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            });
            Self {
                projects,
                service_usage: FakeServiceUsage::new(),
                iam: FakeIam::new(),
                firestore: FakeFirestore::new(),
                plans: MemoryPlanStore::new(),
            }
        }

        fn ports(&self) -> FirestorePorts<'_> {
            FirestorePorts {
                projects: &self.projects,
                service_usage: &self.service_usage,
                iam: &self.iam,
                firestore: &self.firestore,
                pause: &zcd_core::reconcile::NoPause,
            }
        }
    }

    fn request(recipe: &str, accept: Option<&str>) -> FirestoreRequest {
        FirestoreRequest {
            project: project_id(),
            manifest: Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\nproject = \
                 \"zcd-home-4f2a1c\"\n"
            ))
            .expect("manifest"),
            accept_location: accept.map(str::to_owned),
            keep_rules: false,
            replace_rules: false,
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
            &request("api-firestore", None),
            &world.plans,
            now,
        ))
        .expect_err("consent missing")
        .to_string();
        assert!(
            refused.starts_with("warning: this creates the Firestore database (default)"),
            "{refused}"
        );
        assert!(refused.contains("can never change"), "{refused}");
        assert!(
            refused.contains("--accept-location europe-west1"),
            "the exact flag: {refused}"
        );
        assert!(world.plans.is_empty(), "no plan without consent");

        let text = block_on(init(
            world.ports(),
            &request("api-firestore", Some("europe-west1")),
            &world.plans,
            now,
        ))
        .expect("plan");
        assert!(
            text.starts_with("zcd firestore init: app todo in zcd-home-4f2a1c, database (default) in europe-west1"),
            "{text}"
        );
        assert!(
            text.contains("warning: creates the Firestore database"),
            "{text}"
        );
        assert!(text.contains("6 changes:"), "{text}");
        assert!(
            text.contains("note: zcd-home-4f2a1c is a shared project"),
            "{text}"
        );
        assert!(
            world.firestore.mutations().is_empty(),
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
            applied.contains("Firestore is ready for todo in zcd-home-4f2a1c"),
            "{applied}"
        );
        assert!(
            !applied.lines().any(|line| line.starts_with("next:")),
            "e2e/run.sh reruns the planning command after a `next:` line: {applied}"
        );
        let database = world
            .firestore
            .database(&project_id(), DEFAULT_DATABASE)
            .expect("created");
        assert_eq!(database.location, "europe-west1");
        assert!(database.delete_protection);
        assert_eq!(
            world
                .firestore
                .released_files(&project_id(), RULES_RELEASE)
                .map(|files| files[0].content.clone()),
            Some(DENY_ALL_RULES.to_owned())
        );

        let again = block_on(init(
            world.ports(),
            &request("api-firestore", None),
            &world.plans,
            now,
        ))
        .expect("again");
        assert!(again.contains("\n0 changes: (default) exists"), "{again}");
        assert!(!again.contains("apply it with"), "{again}");
    }

    #[test]
    fn init_refuses_another_recipe_before_reading_anything() {
        let world = World::new();
        let err = block_on(init(
            world.ports(),
            &request("api-neon", Some("europe-west1")),
            &world.plans,
            SystemTime::now(),
        ))
        .expect_err("refused");
        assert!(
            matches!(err, FirestoreError::NotApiFirestore { .. }),
            "{err}"
        );
        assert!(world.projects.calls().is_empty());
    }
}
