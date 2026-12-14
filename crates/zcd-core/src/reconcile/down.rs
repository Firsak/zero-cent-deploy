//! `zcd down <name>`.
//!
//! Shape, like `zcd init` and `zcd revive`:
//! 1. [`plan_down`] reads everything of the app through [`DownPorts`] and stores the ordered
//!    deletions as a plan (`PlanBody::Down`). Nothing is written to Google Cloud or to the
//!    repository. With nothing left it stores no plan ("nothing to delete").
//! 2. [`apply_down`] (`zcd apply <plan-id>`, gated by the PreToolUse hook)
//!    re-observes and refuses drift, recomputes the plan from what it sees and refuses a stored
//!    plan that differs (a hand-edited plan file with a recomputed id cannot delete anything
//!    else), runs the steps in order, checks every step explicitly, then polls Asset Search
//!    until no resource labelled `zcd-project=<name>` is left. The index lags about 45 s,
//!    so the poll pauses [`ASSET_POLL_PAUSE`] between at most [`ASSET_POLL_ATTEMPTS`] searches.
//!
//! **What belongs to the app.** Only what carries the label `zcd-project=<name>`, or hangs off a
//! resource that does:
//! * Cloud Run services labelled `zcd-project=<name>` (the app and `<name>-preview`). A service
//!   only *named* like the app but not labelled for it is left alone and named in the plan. The
//!   kill-switch service is refused outright, even when labelled.
//! * Secrets labelled `zcd-project=<name>`, deleted with all their versions (their IAM bindings
//!   go with them). The database secret of `zcd neon link` is one of them; the Neon project
//!   behind it is never touched, and the plan says so.
//! * Artifact Registry packages that the app's services run (parsed from their images): the
//!   app's in `zcd-apps`, its preview's in `zcd-apps-preview`. A package that another service
//!   also runs, a package in `zcd-system`, in another project or outside Artifact Registry is
//!   kept and named in the plan. The shared repositories and runtime accounts (`zcd-apps`,
//!   `zcd-apps-preview`, `zcd-run`, `zcd-run-preview`) belong to `zcd init` and stay.
//! * The app's own runtime account `zcd-run-<hash>` (`api-neon`, `api-firestore`, made by `zcd
//!   neon link` or `zcd firestore init`), after the app's services: the bindings on it (its CI,
//!   the kill switch) go with it. Before it goes, its Firestore roles on the project
//!   (`roles/datastore.*`, also in their `deleted:` form) are removed: Google would otherwise keep
//!   them on the project policy for up to 60 days.
//! * **Data is never deleted by default.** The Firestore `(default)` database of an
//!   `api-firestore` app stays, and the plan says so and how to delete it. With
//!   `--delete-data=<name>` (a gate of its own, repeating the app name like `--confirm`) the plan
//!   turns off its delete protection (a step of its own) and deletes it with all its data, after
//!   the app's services and before the account's roles (a failed deletion can be repeated; zcd
//!   then turns the protection it turned off back on). Refused: while any other member holds a
//!   Firestore data role on the project (another app's own account by its shape, also a deleted
//!   one; `zcd-run`, people, groups), apart from people who own the project; when the app's own account
//!   holds no unconditional Firestore role (nothing shows the database is the app's); and for a
//!   database not in native mode. Right before the deletion the roles are read again. Only the
//!   unconditional role bindings of the account are removed; conditional ones are named with the
//!   command that removes them.
//! * The database VM of an `api-postgres-micro` app (`zcd postgres init`), after the app's
//!   services: its deletion protection goes off and it is deleted with its boot disk; then its
//!   reserved address, its firewall rule, the roles of its own account and the account. **Its data
//!   disk stays** (it carries no `zcd-project` label, so the verification does not count it; a
//!   later `zcd postgres init` attaches it again) unless `--delete-data=<name>` deletes it too,
//!   refused while another VM uses the disk or the disk lacks zcd's labels; a data disk whose
//!   auto-delete was turned on gets it turned off before the VM goes. The image copy in
//!   `zcd-system` goes when no other app has a database VM. The zcd network and its subnet go
//!   when no other VM or firewall rule uses the network, as the very last steps: Cloud Run holds
//!   the subnet for 1-2 h after the services that used it are gone, so an "in use" answer there
//!   is reported as waiting for a later `zcd down <name>` ([`subnet_later_text`]), which finds
//!   the leftover network through zcd.toml (recipe `api-postgres-micro`), the kept data disk or
//!   the VM's account. Without the Compute Engine API none of this is read.
//! * Hosting rewrites that send traffic to the app's services, on every site of the project,
//!   plus dangling rewrites to a missing `<name>` / `<name>-preview` service, in any shape (a
//!   rule to a deleted service only fails). A new config-only version without them is released;
//!   every other rule (other apps' rewrites, redirects, headers) stays, in its order.
//! * The CI identity of the app (WIF `principalSet`), found as a member of
//!   `roles/run.developer` on the app's services. A principal of zcd's pool names its repository,
//!   so both of that repository's principals (production and preview) are covered, with exactly
//!   the bindings `zcd ci` makes ([`super::ci::repository_grants`]): `serviceAccountUser` on
//!   `zcd-run` and `repoAdmin` on `zcd-apps` (production), the same two on `zcd-run-preview` and
//!   `zcd-apps-preview` (preview; older zcd versions granted the preview those on `zcd-run` and
//!   `zcd-apps`), `run.viewer` and the CI role on the project (and `browser` and
//!   `serviceUsageConsumer`, which older zcd versions granted), `objectViewer` on
//!   `zcd-dist-<projnum>`. Only those roles are removed, and not while another
//!   app's service grants the identity too (two apps deployed from one repository share it);
//!   any other role the identity holds stays. Any other WIF member (another pool, a binding made
//!   by hand) loses only its `run.developer` binding on the app's own services, nothing shared or
//!   project-wide. The bindings on the app's services go last.
//! * The app's GitHub OIDC provider `gh-<name>` in the pool `zcd-github`
//!   ([`super::ci::provider_id`]), deleted once the bindings are gone. Google keeps a deleted
//!   provider for 30 days (state `DELETED`, the ID stays reserved): it exchanges no new tokens,
//!   counts as gone for the verification, and a later `zcd ci` restores it instead of creating
//!   it.
//! * Hosting rewrites are removed with [`crate::routes::remove_service_rewrites`], the rewrite
//!   model `zcd route` uses.
//! * The app's Cloud Scheduler jobs `zcd-<name>-<n>` (scheduled rebuilds, named by
//!   [`super::schedule::job_id`]; Cloud Scheduler jobs carry no labels). The GitHub token secret
//!   of the scheduled rebuilds is labelled for the app and goes with the other secrets.
//! * The shared path of scheduled rebuilds (the Cloud Run service `zcd-dispatch` and the service
//!   accounts `zcd-dispatch` and `zcd-scheduler`), but only when this app used it (it has jobs or
//!   a token secret) and no other app still has a zcd job: then nothing calls it any more, and
//!   an identity with no work left is one less to watch. `zcd ci` creates all three again when
//!   an app schedules rebuilds later. While another app has jobs they stay and the plan says so.
//!   Before the account `zcd-dispatch` goes, its read access to the token secrets of other apps
//!   (left from rebuilds they no longer schedule) is removed: Google would otherwise keep those
//!   bindings as `deleted:serviceAccount:...` members for up to 60 days, and `zcd ci` grants
//!   the new account again when such an app schedules rebuilds. Only the two roles `zcd ci`
//!   grants are removed, and only for that account (its `deleted:` form included).
//! * The schedule in the app's workflow ([`WORKFLOW_PATH`]): the lines between
//!   [`SCHEDULE_BEGIN`] and [`SCHEDULE_END`] are removed as a repository file change (the diff is
//!   in the plan), executed by the same `zcd apply`. The repository is the one whose
//!   `zcd.toml` names the app.
//!
//! **Order**, so that a failed run can simply be repeated and still finds the rest: the
//! Cloud Scheduler jobs (no scheduled rebuild starts while the app goes), CI identity (CI cannot
//! push a new image while the app is removed; the service-level bindings, which reveal the
//! identity, and then the provider go last in that group), then routes (Hosting stops sending
//! traffic), secrets, packages (found through the services' images, so before the services),
//! services, the shared dispatch path, workflow.
//!
//! **Refusals:** an invalid app name; the kill-switch or the dispatch service labelled for the
//! app; a Hosting
//! site disabled by the kill switch (`SITE_DISABLE`: its routes cannot be edited without
//! enabling it, so `zcd revive` comes first, as for `zcd route`); a repository given explicitly
//! whose `zcd.toml` names another app.
//!
//! **Not covered here:** Hosting sites and custom domains (sites carry no labels and may serve
//! other apps; the preview site of `zcd route --preview` is one of them, the plan names the
//! sites that stay), DNS records, the WIF pool (shared by every app), and labelled resources of types
//! other than those above: the plan names them, and the verification fails while they exist.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::Pause;
use super::ci::{
    GrantResource, POOL_ID, ROLE_RUN_DEVELOPER, principal_repository, provider_id,
    repository_grants,
};
use super::deploy::build::{ArImage, parse_ar_image};
use super::firestore::{self, DEFAULT_DATABASE, NATIVE_MODE, ROLE_OWNER};
use super::graduate::sql_teardown;
use super::init::{SA_RUN, SA_RUN_PREVIEW};
use super::postgres;
use super::revive::{parse_service_name, service_key};
use super::schedule::{
    self, DISPATCH_REGION, DISPATCH_SERVICE, ROLE_SECRET_ACCESSOR, ROLE_SECRET_VIEWER, SA_DISPATCH,
    SA_SCHEDULER,
};
use crate::changes::{ChangeSet, FileChange, Proposed, RepoError, RepoFiles, RepoPath};
use crate::killswitch_image::SYSTEM_REPOSITORY;
use crate::ks_guard::KILLSWITCH_SERVICE;
use crate::manifest::LABEL_PROJECT;
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, sha256_hex, store_plan, verify_for_apply,
};
use crate::ports::{
    ArApi, AssetApi, AssetRef, BucketsApi, CloudSqlApi, ComputeApi, FirestoreApi, HostingApi,
    HostingConfig, IamApi, IamPolicy, InstanceName, JobName, PortError, Principal, ProjectId,
    ProjectNumber, ProjectsApi, ReleaseKind, RepositoryName, Rewrite, RunApi, SchedulerApi,
    SecretName, SecretsApi, ServiceAccountName, ServiceState, ServiceUsageApi, SiteId,
    SqlInstanceName, StateStore, VersionName, WifState, WorkloadIdentityApi,
    WorkloadIdentityPoolName, WorkloadIdentityProviderName,
};
use crate::preview::preview_service_name;
use crate::routes::{RouteEdit, describe_rewrite, remove_service_rewrites};
use crate::workflow::{SCHEDULE_BEGIN, SCHEDULE_END, WORKFLOW_PATH};

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------

/// The manifest at the repository root; its `name` must be the app.
pub const MANIFEST_PATH: &str = "zcd.toml";
/// Asset searches after apply, the first one included. The index lags about 45 s.
pub const ASSET_POLL_ATTEMPTS: u32 = 13;
/// Pause between two of those searches: at most 12 pauses, 180 s.
pub const ASSET_POLL_PAUSE: Duration = Duration::from_secs(15);
/// Reads of a deleted service account before `zcd down` reports it as left, the first included.
pub const ACCOUNT_GONE_ATTEMPTS: u32 = 7;
/// Pause between two of those reads: at most 6 pauses, 30 s.
pub const ACCOUNT_GONE_PAUSE: Duration = Duration::from_secs(5);
/// Read-modify-write attempts on an IAM policy after a concurrent change (etag conflict).
const IAM_ATTEMPTS: u32 = 3;
/// Asset types `zcd down` deletes (a revision goes with its service). Anything else labelled
/// for the app is named in the plan and fails the verification while it exists.
const HANDLED_ASSET_TYPES: [&str; 5] = [
    "run.googleapis.com/Service",
    "run.googleapis.com/Revision",
    "secretmanager.googleapis.com/Secret",
    "compute.googleapis.com/Instance",
    "compute.googleapis.com/Disk",
];

// ---------------------------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------------------------

/// The ports `zcd down` uses.
#[derive(Clone, Copy)]
pub struct DownPorts<'a> {
    /// Project number (dist bucket) and the project IAM policy.
    pub projects: &'a dyn ProjectsApi,
    pub run: &'a dyn RunApi,
    pub ar: &'a dyn ArApi,
    pub hosting: &'a dyn HostingApi,
    pub secrets: &'a dyn SecretsApi,
    /// IAM policies of the `zcd-run` and `zcd-run-preview` service accounts.
    pub iam: &'a dyn IamApi,
    /// IAM policy of the `zcd-dist-<projnum>` bucket.
    pub buckets: &'a dyn BucketsApi,
    /// The app's GitHub OIDC provider in the pool `zcd-github`.
    pub wif: &'a dyn WorkloadIdentityApi,
    /// The Firestore `(default)` database (`--delete-data`, and the note that the data stays).
    pub firestore: &'a dyn FirestoreApi,
    /// The database VM, its disks, address and firewall rule, and the zcd network.
    pub compute: &'a dyn ComputeApi,
    /// Whether the Compute Engine API is on (without it there is no VM to read).
    pub service_usage: &'a dyn ServiceUsageApi,
    pub asset: &'a dyn AssetApi,
    /// The app's Cloud Scheduler jobs (scheduled rebuilds).
    pub scheduler: &'a dyn SchedulerApi,
    /// The Cloud SQL instance of an app's paid project (label `zcd-graduate`).
    pub cloudsql: &'a dyn CloudSqlApi,
    /// The state buckets: whether the app is in the middle of a move (`--delete-data` is refused
    /// then).
    pub objects: &'a dyn StateStore,
    /// Waits between Asset searches after apply.
    pub pause: &'a dyn Pause,
    /// The app's repository (workflow schedule); `None` leaves the workflow alone.
    pub repo: Option<&'a dyn RepoFiles>,
}

/// What the user asked for (`zcd down <name>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownRequest {
    pub project: ProjectId,
    /// The app name (`zcd-project` label value).
    pub app: String,
    /// The repository was named explicitly (`--repo`): a `zcd.toml` naming another app is an
    /// error instead of a note.
    pub repo_required: bool,
    /// `--delete-data=<name>`: also delete the app's data (its Firestore database, or the data
    /// disk of its database VM) with all of it.
    pub delete_data: bool,
}

// ---------------------------------------------------------------------------------------------
// Plan body
// ---------------------------------------------------------------------------------------------

/// An IAM policy that may hold a binding of the app's CI identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PolicyRef {
    /// The runtime service account `zcd-run@` (`roles/iam.serviceAccountUser`).
    RunServiceAccount,
    /// The runtime service account of previews `zcd-run-preview@`
    /// (`roles/iam.serviceAccountUser`).
    PreviewServiceAccount,
    /// The app repository `zcd-apps` or the preview repository `zcd-apps-preview`
    /// (`roles/artifactregistry.repoAdmin`).
    Repository {
        location: String,
        repository: String,
    },
    /// The project (`roles/run.viewer`).
    Project,
    /// The dist bucket (`roles/storage.objectViewer`).
    DistBucket { bucket: String },
}

impl PolicyRef {
    /// Where the policy is, for people.
    pub fn describe(&self, project: &ProjectId) -> String {
        match self {
            Self::RunServiceAccount => format!("service account {}", run_sa(project).email()),
            Self::PreviewServiceAccount => format!(
                "service account {}",
                account(project, SA_RUN_PREVIEW).email()
            ),
            Self::Repository {
                location,
                repository,
            } => format!("Artifact Registry repository {location}/{repository}"),
            Self::Project => format!("project {project}"),
            Self::DistBucket { bucket } => format!("bucket {bucket}"),
        }
    }
}

/// One step of a down plan, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DownChange {
    /// Removes the app's CI identity from these roles of a shared policy.
    RemoveWifMember {
        policy: PolicyRef,
        member: String,
        roles: Vec<String>,
    },
    /// Removes a service-level binding of the CI identity on one of the app's services.
    RemoveServiceBinding {
        /// `projects/<p>/locations/<r>/services/<s>`.
        service: String,
        role: String,
        member: String,
    },
    /// Soft-deletes the app's GitHub OIDC provider in the pool `zcd-github`.
    DeleteProvider { provider_id: String },
    /// Releases a new config-only version of `site` without the app's rewrites (`routes`, as
    /// text). `version` is the live version the plan saw.
    RemoveRoutes {
        site: String,
        version: String,
        routes: Vec<String>,
    },
    /// Deletes a secret with all its versions.
    DeleteSecret { secret: String, versions: usize },
    /// Deletes an AR package with all its versions.
    DeletePackage {
        location: String,
        repository: String,
        package: String,
        versions: usize,
    },
    /// Deletes a Cloud Run service (its revisions and IAM policy go with it).
    DeleteService {
        /// `projects/<p>/locations/<r>/services/<s>`.
        service: String,
    },
    /// Removes the schedule block from the workflow in the app's repository.
    RemoveSchedule { change: FileChange },
    /// Deletes one of the app's Cloud Scheduler jobs (in the dispatch region).
    DeleteJob { job: String },
    /// Deletes the shared Cloud Run service `zcd-dispatch`: no app has scheduled rebuilds left.
    DeleteDispatch,
    /// Deletes a service account of the scheduled rebuilds (`zcd-dispatch`, `zcd-scheduler`):
    /// no app has scheduled rebuilds left.
    DeleteServiceAccount { account_id: String },
    /// Removes `member` (the account `zcd-dispatch`, or its `deleted:` form) from `roles` on
    /// the token secret of another app, before that account is deleted.
    RemoveTokenReader {
        secret: String,
        member: String,
        roles: Vec<String>,
    },
    /// Removes the app's own account (`member`, or its `deleted:` form) from its Firestore
    /// `roles` on the project, before the account is deleted.
    RemoveDataAccess { member: String, roles: Vec<String> },
    /// `--delete-data`: turns off delete protection of the Firestore `(default)` database, so
    /// that [`DownChange::DeleteDatabase`] can delete it.
    UnprotectDatabase { location: String },
    /// `--delete-data`: deletes the Firestore `(default)` database with all its data.
    DeleteDatabase { location: String },
    /// Turns `autoDelete` of the data disk off on the app's database VM, so that deleting the
    /// VM keeps the disk.
    KeepDataDisk {
        zone: String,
        instance: String,
        device: String,
    },
    /// Turns off deletion protection of the app's database VM and deletes it; its boot disk
    /// goes with it, its data disk stays.
    DeleteVm { zone: String, instance: String },
    /// `--delete-data`: deletes the data disk of the app's database VM with all its data.
    DeleteDataDisk {
        zone: String,
        disk: String,
        size_gb: u64,
    },
    /// Releases the VM's reserved internal address.
    DeleteAddress { region: String, address: String },
    /// Deletes the app's firewall rule.
    DeleteFirewall { firewall: String },
    /// Removes the VM's account from `roles` on `policy`, before the account is deleted.
    RemoveVmGrant {
        policy: PolicyRef,
        member: String,
        roles: Vec<String>,
    },
    /// Deletes the zcd subnet: no other VM or firewall rule uses the network. Last in the plan:
    /// Cloud Run may hold it for a while after the services are gone.
    DeleteSubnet { region: String, subnet: String },
    /// Deletes the zcd network (after the subnet).
    DeleteNetwork { network: String },
    /// `--delete-data` in an app's paid project: exports the app's database of its Cloud SQL
    /// instance as a SQL dump into a bucket of the project (it stays with the project).
    ExportCloudSql { instance: String },
    /// Turns off deletion protection of the Cloud SQL instance, after the export.
    UnprotectCloudSql { instance: String },
    /// Deletes the Cloud SQL instance with all its data.
    DeleteCloudSql { instance: String },
}

/// `true` for the steps that may have to wait for Cloud Run to release the subnet.
fn is_network_step(change: &DownChange) -> bool {
    matches!(
        change,
        DownChange::DeleteSubnet { .. } | DownChange::DeleteNetwork { .. }
    )
}

/// For an error that says a resource is still in use by another one: the part that names the
/// blocker (`used by '<resource>'`), or the whole message when it names none.
fn in_use(err: &PortError) -> Option<String> {
    match err {
        PortError::FailedPrecondition { message } | PortError::InvalidArgument { message } => {
            // ASCII lowercasing keeps byte offsets, so they index `message` too.
            let text = message.to_ascii_lowercase();
            let used =
                text.contains("being used") || text.contains("in use") || text.contains("in_use");
            used.then(|| match text.find("used by") {
                Some(at) => message[at..].trim().to_owned(),
                None => message.clone(),
            })
        }
        _ => None,
    }
}

/// `true` when the blocker is the addresses Cloud Run's Direct VPC egress keeps in the subnet
/// (`serverless-…`): they go 1-2 h after the services.
fn cloud_run_hold(blocker: &str) -> bool {
    blocker.to_ascii_lowercase().contains("serverless")
}

/// Why a network step waits, for the apply report: Cloud Run still holds the subnet.
pub fn subnet_later_text(app: &str) -> String {
    format!(
        "Cloud Run releases the subnet 1-2 h after its services are gone (Google's Direct VPC \
         egress page); run `zcd down {app}` again then to remove the subnet and the network"
    )
}

/// Why a network step waits, for the apply report: something else uses the network.
pub fn network_in_use_text(app: &str) -> String {
    format!(
        "something still uses the zcd network (named above): remove it if nothing needs it, then \
         run `zcd down {app}` again to remove the subnet and the network"
    )
}

/// The body of a down plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownSpec {
    pub project: ProjectId,
    pub app: String,
    /// [`RepoFiles::id`] of the app's repository when the plan read it (workflow schedule).
    pub repository: Option<String>,
    /// `--delete-data`: the plan was made to delete the app's Firestore data too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delete_data: bool,
    pub changes: Vec<DownChange>,
}

impl DownSpec {
    /// One line per change, for the plan and the apply report. The workflow diff is printed
    /// separately ([`DownChange::RemoveSchedule`] holds it).
    pub fn describe(&self, change: &DownChange) -> String {
        match change {
            DownChange::RemoveWifMember {
                policy,
                member,
                roles,
            } => format!(
                "remove CI identity {member} from {} on {}",
                roles.join(", "),
                policy.describe(&self.project)
            ),
            DownChange::RemoveServiceBinding {
                service,
                role,
                member,
            } => format!(
                "remove {role} of CI identity {member} on Cloud Run service {}",
                service_text(service)
            ),
            DownChange::DeleteProvider { provider_id } => format!(
                "delete the Workload Identity provider {provider_id} of pool {POOL_ID}: the app's \
                 GitHub runs can no longer sign in (Google keeps it restorable for 30 days)"
            ),
            DownChange::RemoveRoutes {
                site,
                version,
                routes,
            } => format!(
                "Hosting site {site}: release a config-only version without {} (live version \
                 {version}; every other rule stays)",
                routes.join("; ")
            ),
            DownChange::DeleteSecret { secret, versions } => {
                format!("delete secret {secret} with all {versions} version(s)")
            }
            DownChange::DeletePackage {
                location,
                repository,
                package,
                versions,
            } => format!(
                "delete Artifact Registry package {package} in {location}/{repository} \
                 ({versions} version(s))"
            ),
            DownChange::DeleteService { service } => format!(
                "delete Cloud Run service {} (its revisions and service-level IAM go with it)",
                service_text(service)
            ),
            DownChange::RemoveSchedule { change } => format!(
                "remove the zcd schedule block from {} in {}",
                change.path,
                self.repository.as_deref().unwrap_or("the app's repository")
            ),
            DownChange::DeleteJob { job } => format!(
                "delete the Cloud Scheduler job {job} ({DISPATCH_REGION}): the app's scheduled \
                 rebuilds stop"
            ),
            DownChange::DeleteDispatch => format!(
                "delete the Cloud Run service {DISPATCH_SERVICE} ({DISPATCH_REGION}): no app has \
                 scheduled rebuilds any more (`zcd ci` creates it again when one does)"
            ),
            DownChange::DeleteServiceAccount { account_id }
                if super::app_account::is_app_runtime_account_id(account_id) =>
            {
                // An account with Firestore roles is an api-firestore app's, one next to a
                // database VM an api-postgres-micro app's, one next to a Neon connection string
                // an api-neon app's, and one next to app secrets only `zcd secret set`'s.
                let deletes_secret = |wanted: &dyn Fn(&str) -> bool| {
                    self.changes.iter().any(|change| {
                        matches!(change, DownChange::DeleteSecret { secret, .. } if wanted(secret))
                    })
                };
                let app_prefix = format!("zcd-{}-", self.app);
                let again = if self
                    .changes
                    .iter()
                    .any(|change| matches!(change, DownChange::RemoveDataAccess { .. }))
                {
                    "zcd firestore init"
                } else if self.changes.iter().any(|change| {
                    matches!(
                        change,
                        DownChange::DeleteVm { .. } | DownChange::DeleteFirewall { .. }
                    )
                }) {
                    "zcd postgres init"
                } else if deletes_secret(&|secret| {
                    secret == super::neon::database_secret_id(&self.app)
                }) {
                    "zcd neon link"
                } else if deletes_secret(&|secret| {
                    secret == super::app_secrets::bundle_secret_id(&self.app)
                        || secret.strip_prefix(&app_prefix).is_some_and(|name| {
                            crate::manifest::secret_name_problem(name).is_none()
                        })
                }) {
                    "zcd secret set"
                } else {
                    "zcd neon link` or `zcd secret set"
                };
                format!(
                    "delete the service account {}, the runtime account of {} (`{again}` creates \
                     it again)",
                    schedule::account(&self.project, account_id).email(),
                    self.app
                )
            }
            DownChange::DeleteServiceAccount { account_id }
                if account_id == &postgres::vm_account_id(&self.app) =>
            {
                format!(
                    "delete the service account {}, the database VM's account of {}",
                    schedule::account(&self.project, account_id).email(),
                    self.app
                )
            }
            DownChange::DeleteServiceAccount { account_id } => format!(
                "delete the service account {} of the scheduled rebuilds (`zcd ci` creates it \
                 again when an app schedules rebuilds)",
                schedule::account(&self.project, account_id).email()
            ),
            DownChange::RemoveTokenReader {
                secret,
                member,
                roles,
            } => format!(
                "remove {member} from {} on the secret {secret} of another app (the account \
                 goes; `zcd ci` grants the new one when that app schedules rebuilds again)",
                roles.join(", ")
            ),
            DownChange::RemoveDataAccess { member, roles } => format!(
                "remove {member} from {} on project {}: the app's Firestore access",
                roles.join(", "),
                self.project
            ),
            DownChange::UnprotectDatabase { location } => format!(
                "turn off delete protection of the Firestore database {DEFAULT_DATABASE} \
                 ({location}) of {}, so that the next step can delete it",
                self.project
            ),
            DownChange::DeleteDatabase { location } => format!(
                "delete the Firestore database {DEFAULT_DATABASE} ({location}) of {} with ALL its \
                 data: this cannot be undone",
                self.project
            ),
            DownChange::KeepDataDisk {
                instance, device, ..
            } => format!(
                "turn off autoDelete of the data disk {} (device {device}) on the VM {instance}, \
                 so that deleting the VM keeps it",
                postgres::data_disk_name(&self.app)
            ),
            DownChange::DeleteVm { zone, instance } => format!(
                "turn off deletion protection of the database VM {instance} ({zone}) and delete \
                 it with its boot disk (the data disk {} stays{})",
                postgres::data_disk_name(&self.app),
                if self.delete_data {
                    " until the next step"
                } else {
                    ""
                }
            ),
            DownChange::DeleteDataDisk {
                zone,
                disk,
                size_gb,
            } => format!(
                "delete the data disk {disk} ({zone}, {size_gb} GB) with ALL the Postgres data of \
                 {}: this cannot be undone",
                self.app
            ),
            DownChange::DeleteAddress { region, address } => {
                format!("release the internal address {address} ({region})")
            }
            DownChange::DeleteFirewall { firewall } => {
                format!("delete the firewall rule {firewall}")
            }
            DownChange::RemoveVmGrant {
                policy,
                member,
                roles,
            } => format!(
                "remove the database VM's account {member} from {} on {}",
                roles.join(", "),
                policy.describe(&self.project)
            ),
            DownChange::DeleteSubnet { region, subnet } => format!(
                "delete the subnet {subnet} ({region}): no other VM or firewall rule uses the zcd \
                 network (if Cloud Run still holds it, this waits for a later `zcd down`)"
            ),
            DownChange::DeleteNetwork { network } => {
                format!("delete the VPC network {network} (`zcd postgres init` creates it again)")
            }
            DownChange::ExportCloudSql { instance } => format!(
                "export the database of Cloud SQL instance {instance} as a SQL dump to a bucket \
                 of {} (gs://zcd-sql-export-<project number>/, kept with the project)",
                self.project
            ),
            DownChange::UnprotectCloudSql { instance } => format!(
                "turn off deletion protection of Cloud SQL instance {instance}, so that the next \
                 step can delete it"
            ),
            DownChange::DeleteCloudSql { instance } => format!(
                "delete Cloud SQL instance {instance} of {} with ALL its data (the export above \
                 is the only copy): this cannot be undone",
                self.project
            ),
        }
    }
}

/// `projects/<p>/locations/<r>/services/<s>` → `<s> (<r>)`.
fn service_text(key: &str) -> String {
    parse_service_name(key).map_or_else(
        || key.to_owned(),
        |name| format!("{} ({})", name.service, name.region),
    )
}

// ---------------------------------------------------------------------------------------------
// Errors and results
// ---------------------------------------------------------------------------------------------

/// Why `zcd down` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DownError {
    #[error("app name `{0}` does not match ^[a-z][a-z0-9-]{{0,38}}$")]
    InvalidApp(String),
    #[error("cannot read {what}: {source}")]
    Read {
        what: String,
        #[source]
        source: PortError,
    },
    #[error("refusing `zcd down {app}`: {reason}")]
    Refused { app: String, reason: String },
    #[error(
        "refusing `zcd down {app}`: {project} is the paid project of {app}, and its Cloud SQL \
         instance {instance} is live (it is billed every hour, also with the app gone). {}",
        cloud_sql_next(.project, .app, .instance, *.delete_data)
    )]
    CloudSqlLive {
        project: ProjectId,
        app: String,
        instance: String,
        /// `--delete-data` was given.
        delete_data: bool,
    },
    /// The app's repository (workflow schedule) is not the right one or cannot be used.
    #[error("{0}")]
    Repository(String),
    #[error(transparent)]
    Repo(#[from] RepoError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
    /// The stored plan is not what `zcd down` plans for the current state (edited plan file).
    #[error("the down plan was rejected: {0}")]
    PlanRejected(String),
    /// A step failed; the steps before it are done. Every step is idempotent and the order keeps
    /// the rest findable, so a new `zcd down` plans what is left.
    #[error(
        "`zcd down {app}` stopped at: {step}: {reason}{done}\nRun `{again}` again: it plans only what is left."
    )]
    Interrupted {
        app: String,
        step: String,
        reason: String,
        done: String,
        /// The command to repeat (with `--delete-data` when the plan had it).
        again: String,
    },
    /// The Firestore database was not deleted; says in which state its delete protection is.
    #[error("{0}")]
    DatabaseKept(String),
    /// Every step ran, but an explicit check or the Asset search still finds something.
    #[error("`zcd down {app}` ran every step{done}\nbut the result is not verified:\n{failures}")]
    Unverified {
        app: String,
        done: String,
        failures: String,
    },
}

/// The way out of [`DownError::CloudSqlLive`].
fn cloud_sql_next(project: &ProjectId, app: &str, instance: &str, delete_data: bool) -> String {
    if delete_data {
        format!(
            "`zcd down {app} --project {project} --delete-data={app}` exports the database of \
             {instance}, then deletes the instance"
        )
    } else {
        format!(
            "Delete it with its data: `zcd down {app} --project {project} --delete-data={app}`, \
             or move the app back first with `zcd downgrade {app}`"
        )
    }
}

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> DownError {
    let what = what.into();
    move |source| DownError::Read { what, source }
}

fn done_lines(done: &[String]) -> String {
    if done.is_empty() {
        return String::new();
    }
    let mut out = String::from("\ndone before:");
    for line in done {
        out.push_str("\n  - ");
        out.push_str(line);
    }
    out
}

/// Outcome of [`plan_down`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownPlan {
    /// Nothing of the app is left; no plan was stored.
    Nothing {
        project: ProjectId,
        app: String,
        notes: Vec<String>,
    },
    /// A stored plan.
    Planned {
        spec: DownSpec,
        /// What the plan leaves alone and why, and labelled leftovers it cannot delete.
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// Result of a successful, verified [`apply_down`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownApplied {
    pub project: ProjectId,
    pub app: String,
    /// Steps that changed something, in order.
    pub done: Vec<String>,
    /// Steps that found their resource already gone.
    pub unchanged: Vec<String>,
    /// Steps that have to wait because the zcd network is still in use, each with what uses it.
    pub later: Vec<String>,
    /// The blocker is the addresses Cloud Run keeps in the subnet ([`subnet_later_text`]);
    /// otherwise something else uses the network ([`network_in_use_text`]).
    pub subnet_held: bool,
    /// Explicit checks that passed (resources that carry no label included).
    pub checks: Vec<String>,
    /// Asset searches until the index showed nothing labelled for the app.
    pub asset_searches: u32,
}

// ---------------------------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------------------------

/// Checks an app name against the manifest rule `^[a-z][a-z0-9-]{0,38}$`.
pub fn check_app(app: &str) -> Result<(), DownError> {
    let valid = (1..=39).contains(&app.len())
        && app.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && app
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(DownError::InvalidApp(app.to_owned()))
    }
}

/// `true` for a Workload Identity Federation member (`principalSet://` or `principal://` of a
/// pool), the only kind of member `zcd down` removes from shared policies.
pub fn is_wif_member(member: &str) -> bool {
    (member.starts_with("principalSet://iam.googleapis.com/")
        || member.starts_with("principal://iam.googleapis.com/"))
        && member.contains("/workloadIdentityPools/")
}

/// Splits `config` into the config without the app's Cloud Run rewrites (any shape, see
/// [`remove_service_rewrites`]) and the removed rewrites. Every other rule stays as it is, in
/// its order (first match wins).
fn without_app_rewrites(
    config: &HostingConfig,
    routes: &AppRoutes,
) -> (HostingConfig, Vec<Rewrite>) {
    let merged = remove_service_rewrites(config, |id, region| routes.is_app(id, region));
    let removed = match merged.edit {
        RouteEdit::Removed { previous } => previous,
        _ => Vec::new(),
    };
    (merged.config, removed)
}

/// What [`remove_schedule_block`] found in a workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleEdit {
    /// The workflow without its marked schedule block(s).
    Removed(String),
    /// No schedule at all.
    NoSchedule,
    /// A `schedule:` key outside zcd's markers: a person wrote it, zcd leaves it.
    Unmarked,
    /// A begin marker without an end marker or the reverse: zcd does not guess.
    Unbalanced,
}

/// Removes every block from a [`SCHEDULE_BEGIN`] line to the next [`SCHEDULE_END`] line, both
/// markers included (compared after trimming). The workflow generator must write the
/// schedule inside such markers.
pub fn remove_schedule_block(text: &str) -> ScheduleEdit {
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    let mut found = false;
    for line in text.split_inclusive('\n') {
        match line.trim() {
            SCHEDULE_BEGIN if inside => return ScheduleEdit::Unbalanced,
            SCHEDULE_BEGIN => {
                inside = true;
                found = true;
            }
            SCHEDULE_END if !inside => return ScheduleEdit::Unbalanced,
            SCHEDULE_END => inside = false,
            _ if inside => {}
            _ => out.push_str(line),
        }
    }
    if inside {
        ScheduleEdit::Unbalanced
    } else if found {
        ScheduleEdit::Removed(out)
    } else if text
        .lines()
        .any(|line| line.trim_start().starts_with("schedule:"))
    {
        ScheduleEdit::Unmarked
    } else {
        ScheduleEdit::NoSchedule
    }
}

/// The app's provider in the pool `zcd-github`, by its ID (as a plan names it).
fn provider_name(project: &ProjectId, provider_id: &str) -> WorkloadIdentityProviderName {
    WorkloadIdentityProviderName {
        pool: WorkloadIdentityPoolName {
            project: project.clone(),
            pool_id: POOL_ID.to_owned(),
        },
        provider_id: provider_id.to_owned(),
    }
}

fn run_sa(project: &ProjectId) -> ServiceAccountName {
    account(project, SA_RUN)
}

fn account(project: &ProjectId, account_id: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: account_id.to_owned(),
    }
}

fn push_note(notes: &mut Vec<String>, note: String) {
    if !notes.contains(&note) {
        notes.push(note);
    }
}

// ---------------------------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------------------------

/// One Cloud Run service as `zcd down` sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ServiceObs {
    key: String,
    region: String,
    service: String,
    /// Value of [`LABEL_PROJECT`], if any.
    app: Option<String>,
    image: Option<String>,
    /// Members of [`ROLE_RUN_DEVELOPER`] on the service, sorted.
    developers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SecretObs {
    secret: String,
    versions: usize,
}

/// A package the app's services run, with its number of versions (0: already gone).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct PackageObs {
    location: String,
    repository: String,
    package: String,
    versions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ReleaseObs {
    Version(String),
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SiteObs {
    site: String,
    release: Option<ReleaseObs>,
    /// The app's rewrites in the live version, as text.
    app_routes: Vec<String>,
    /// Site files the live version serves outside Firebase's reserved `/__/` paths (a
    /// config-only copy would drop them); counted only when the app routes through the site.
    files: u64,
}

/// The app's CI identities in one policy: member → roles of unconditional bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct PolicyObs {
    policy: PolicyRef,
    exists: bool,
    members: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "change", rename_all = "kebab-case")]
enum WorkflowEdit {
    Missing,
    NoSchedule,
    Unmarked,
    Unbalanced,
    NotUtf8,
    Edit(FileChange),
}

/// The app's OIDC provider, if it exists (a deleted one included).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProviderObs {
    provider_id: String,
    deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct WorkflowObs {
    repository: String,
    edit: WorkflowEdit,
}

/// Cloud Scheduler and the shared dispatch path, as `zcd down` sees them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ScheduleObs {
    /// The app's jobs (`zcd-<app>-<n>` calling the dispatch service for the app), sorted.
    jobs: Vec<String>,
    /// Jobs named like the app's that are not its dispatch call: left alone, sorted.
    foreign: Vec<String>,
    /// Other apps whose jobs may still use the dispatch path, sorted: named `zcd-<other>-<n>`
    /// (drifted or not), or calling the dispatch service for another app.
    other_apps: Vec<String>,
    /// The service `zcd-dispatch` exists.
    dispatch: bool,
    /// The existing service accounts of the scheduled rebuilds.
    accounts: Vec<String>,
    /// Token secrets of other apps on which the account `zcd-dispatch` (or its `deleted:`
    /// form) holds a role `zcd ci` grants: member → roles, by secret.
    token_readers: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// Everything a down plan depends on. Its digest is the plan's state digest; Asset Search
/// results are not part of it (the index lags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Observed {
    project_number: u64,
    services: Vec<ServiceObs>,
    secrets: Vec<SecretObs>,
    packages: Vec<PackageObs>,
    sites: Vec<SiteObs>,
    policies: Vec<PolicyObs>,
    provider: Option<ProviderObs>,
    workflow: Option<WorkflowObs>,
    schedule: ScheduleObs,
    /// The app's own runtime account (`api-neon`, `api-firestore`) exists.
    app_account: bool,
    /// The unconditional Firestore roles of the app's own account (or its `deleted:` form) on
    /// the project: member → roles, sorted.
    data_access: BTreeMap<String, Vec<String>>,
    /// Its conditional Firestore role bindings, which zcd does not remove.
    conditional_access: Vec<ConditionalObs>,
    /// The Firestore `(default)` database, read when the app's account holds a Firestore role
    /// or the plan deletes data.
    database: Option<DatabaseObs>,
    /// With `--delete-data`: everyone else who may use the database (see [`OtherUsers`]).
    other_users: OtherUsers,
    /// The database VM of an `api-postgres-micro` app and what hangs off it.
    postgres: postgres::PostgresDown,
}

/// The Firestore `(default)` database as `zcd down` sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DatabaseObs {
    location: String,
    database_type: String,
    delete_protection: bool,
}

/// A conditional Firestore role binding of the app's own account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ConditionalObs {
    member: String,
    role: String,
    title: String,
    expression: String,
    description: Option<String>,
}

/// Members other than the app's own account (and its `deleted:` form) that hold a Firestore
/// data role on the project, conditional bindings included, apart from people (`user:`) who own
/// the project; and the service accounts whose broad role includes the data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct OtherUsers {
    /// Shaped like the own account of another app (`zcd-run-<hash>`), deleted ones included:
    /// their data is in the same database.
    app_accounts: Vec<String>,
    /// Every other member (`zcd-run`, `zcd-run-preview`, other accounts, groups, people who
    /// are not owners).
    members: Vec<String>,
    /// Service accounts without a data role whose broad role (editor, Firebase admin,
    /// import/export) includes the data, Google's own agents apart: named, not refused.
    broad: Vec<String>,
}

impl OtherUsers {
    fn of(project: &ProjectId, policy: &IamPolicy, own: &Principal) -> Self {
        let deleted = format!("deleted:{}?uid=", own.0);
        // People who own the project can do everything anyway; an owner service account is
        // something that runs, and counts.
        let owners: BTreeSet<&str> = policy
            .bindings
            .iter()
            .filter(|binding| binding.role == ROLE_OWNER)
            .flat_map(|binding| binding.members.iter().map(|member| member.0.as_str()))
            .filter(|member| member.starts_with("user:"))
            .collect();
        let mut out = Self::default();
        let data = firestore::data_role_members(policy);
        for (member, _) in &data {
            if *member == own.0 || member.starts_with(&deleted) || owners.contains(member.as_str())
            {
                continue;
            }
            if firestore::app_account_by_shape(project, member).is_some() {
                out.app_accounts.push(member.clone());
            } else {
                out.members.push(member.clone());
            }
        }
        for binding in policy
            .bindings
            .iter()
            .filter(|binding| firestore::BROAD_DATA_ROLES.contains(&binding.role.as_str()))
        {
            for member in &binding.members {
                if member.0.starts_with("serviceAccount:")
                    && member.0 != own.0
                    && !firestore::is_google_agent(project, &member.0)
                    && !data.iter().any(|(found, _)| *found == member.0)
                {
                    out.broad.push(member.0.clone());
                }
            }
        }
        for list in [&mut out.app_accounts, &mut out.members, &mut out.broad] {
            list.sort();
            list.dedup();
        }
        out
    }

    /// Why the database cannot be deleted, or `None`.
    fn refusal(&self, project: &ProjectId) -> Option<String> {
        if !self.app_accounts.is_empty() {
            return Some(format!(
                "the Firestore database {DEFAULT_DATABASE} of {project} is also used by other \
                 apps: their own accounts hold Firestore roles ({}; a deleted account's role \
                 still marks data it wrote). Deleting it would delete their data too",
                self.app_accounts.join(", ")
            ));
        }
        (!self.members.is_empty()).then(|| {
            format!(
                "besides the app's own account, {} hold(s) a Firestore data role on {project} and \
                 may use the database {DEFAULT_DATABASE}: zcd cannot tell whose data is in it. \
                 Remove those roles first if nothing needs them",
                self.members.join(", ")
            )
        })
    }
}

/// Which Cloud Run rewrites belong to the app: those to its labelled services, and dangling
/// ones to `<app>` / `<app>-preview` where no such service exists.
struct AppRoutes {
    app: String,
    owned: BTreeSet<(String, String)>,
    existing: BTreeSet<(String, String)>,
}

impl AppRoutes {
    fn new(app: &str, owned: &[ServiceObs], existing: &[ServiceObs]) -> Self {
        let pairs = |services: &[ServiceObs], only_app: bool| {
            services
                .iter()
                .filter(|s| !only_app || s.app.as_deref() == Some(app))
                .map(|s| (s.service.clone(), s.region.clone()))
                .collect()
        };
        Self {
            app: app.to_owned(),
            owned: pairs(owned, true),
            existing: pairs(existing, false),
        }
    }

    fn is_app(&self, service_id: &str, region: &str) -> bool {
        let key = (service_id.to_owned(), region.to_owned());
        self.owned.contains(&key)
            || ((service_id == self.app || service_id == preview_service_name(&self.app))
                && !self.existing.contains(&key))
    }
}

/// Packages the app's services run, and why others are kept.
fn app_packages(
    project: &ProjectId,
    app: &str,
    services: &[ServiceObs],
) -> (BTreeSet<ArImage>, Vec<String>) {
    let mut packages = BTreeSet::new();
    let mut notes = Vec::new();
    for service in services.iter().filter(|s| s.app.as_deref() == Some(app)) {
        let Some(image) = &service.image else {
            continue;
        };
        let name = &service.service;
        let Some(parsed) = parse_ar_image(image) else {
            push_note(
                &mut notes,
                format!(
                    "service {name} runs {image}, which is not in Artifact Registry: no package \
                     to delete"
                ),
            );
            continue;
        };
        if parsed.project != project.as_str() {
            push_note(
                &mut notes,
                format!(
                    "service {name} runs an image of project {}: zcd down deletes packages of \
                     {project} only",
                    parsed.project
                ),
            );
            continue;
        }
        if parsed.repository == SYSTEM_REPOSITORY {
            push_note(
                &mut notes,
                format!(
                    "service {name} runs an image from {SYSTEM_REPOSITORY} (kill switch): kept"
                ),
            );
            continue;
        }
        let users: Vec<&str> = services
            .iter()
            .filter(|other| other.app.as_deref() != Some(app))
            .filter(|other| {
                other.image.as_deref().and_then(parse_ar_image).as_ref() == Some(&parsed)
            })
            .map(|other| other.service.as_str())
            .collect();
        if users.is_empty() {
            packages.insert(parsed);
        } else {
            push_note(
                &mut notes,
                format!(
                    "package {} in {}/{} is also run by {} (not labelled {LABEL_PROJECT}={app}): \
                     kept",
                    parsed.package,
                    parsed.location,
                    parsed.repository,
                    users.join(", ")
                ),
            );
        }
    }
    (packages, notes)
}

/// The app's CI identities: WIF members of `roles/run.developer` on the app's services.
fn app_members(app: &str, services: &[ServiceObs]) -> BTreeSet<String> {
    services
        .iter()
        .filter(|s| s.app.as_deref() == Some(app))
        .flat_map(|s| s.developers.iter())
        .filter(|member| is_wif_member(member))
        .cloned()
        .collect()
}

/// What `zcd ci` granted the app's CI identities on shared policies: per policy, per member, the
/// roles. A WIF member of `roles/run.developer` on one of the app's services reveals the
/// repository when it is a principal of the zcd pool ([`principal_repository`]); then both of
/// that repository's principals (production and preview) count, with exactly the bindings
/// [`repository_grants`] lists, so a preview principal is found even after its preview service is
/// gone. Any other WIF member (another pool, a hand-made binding) gets nothing here: zcd removes
/// only its `run.developer` binding on the app's own services, never a shared or project-wide
/// role it did not grant.
fn ci_grants_by_policy(
    project: &ProjectId,
    number: ProjectNumber,
    app: &str,
    services: &[ServiceObs],
    repository_region: &str,
) -> BTreeMap<PolicyRef, BTreeMap<String, BTreeSet<String>>> {
    let regions: BTreeSet<&str> = services
        .iter()
        .filter(|s| s.app.as_deref() == Some(app))
        .map(|s| s.region.as_str())
        .collect();
    let repositories: BTreeSet<(String, String)> = app_members(app, services)
        .iter()
        .filter_map(|member| principal_repository(member, number))
        .collect();
    let mut granted: BTreeMap<PolicyRef, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for (owner, repo) in &repositories {
        for region in &regions {
            for grant in
                repository_grants(project, number, app, owner, repo, region, repository_region)
            {
                let scope = match grant.resource {
                    GrantResource::Service { .. } => None,
                    GrantResource::ServiceAccount { account_id } if account_id == SA_RUN => {
                        Some(PolicyRef::RunServiceAccount)
                    }
                    GrantResource::ServiceAccount { account_id }
                        if account_id == SA_RUN_PREVIEW =>
                    {
                        Some(PolicyRef::PreviewServiceAccount)
                    }
                    GrantResource::ServiceAccount { .. } => None,
                    GrantResource::Repository {
                        location,
                        repository,
                    } => Some(PolicyRef::Repository {
                        location,
                        repository,
                    }),
                    GrantResource::Project => Some(PolicyRef::Project),
                    GrantResource::Bucket { bucket } => Some(PolicyRef::DistBucket { bucket }),
                    // Not a CI grant: the token secret goes with the app's secrets.
                    GrantResource::Secret { .. } => None,
                };
                if let Some(scope) = scope {
                    granted
                        .entry(scope)
                        .or_default()
                        .entry(grant.member)
                        .or_default()
                        .insert(grant.role);
                }
            }
        }
    }
    granted
}

async fn read_policy(
    ports: DownPorts<'_>,
    project: &ProjectId,
    policy: &PolicyRef,
) -> Result<Option<IamPolicy>, PortError> {
    let result = match policy {
        PolicyRef::RunServiceAccount => {
            ports.iam.get_service_account_policy(&run_sa(project)).await
        }
        PolicyRef::PreviewServiceAccount => {
            ports
                .iam
                .get_service_account_policy(&account(project, SA_RUN_PREVIEW))
                .await
        }
        PolicyRef::Repository {
            location,
            repository,
        } => {
            ports
                .ar
                .get_repository_policy(&repository_name(project, location, repository))
                .await
        }
        PolicyRef::Project => ports.projects.get_iam_policy(project).await,
        PolicyRef::DistBucket { bucket } => ports.buckets.get_bucket_policy(bucket).await,
    };
    match result {
        Ok(found) => Ok(Some(found)),
        Err(PortError::NotFound { .. }) => Ok(None),
        Err(err) => Err(err),
    }
}

async fn write_policy(
    ports: DownPorts<'_>,
    project: &ProjectId,
    policy: &PolicyRef,
    edited: &IamPolicy,
) -> Result<(), PortError> {
    match policy {
        PolicyRef::RunServiceAccount => {
            ports
                .iam
                .set_service_account_policy(&run_sa(project), edited)
                .await
        }
        PolicyRef::PreviewServiceAccount => {
            ports
                .iam
                .set_service_account_policy(&account(project, SA_RUN_PREVIEW), edited)
                .await
        }
        PolicyRef::Repository {
            location,
            repository,
        } => {
            ports
                .ar
                .set_repository_policy(&repository_name(project, location, repository), edited)
                .await
        }
        PolicyRef::Project => ports.projects.set_iam_policy(project, edited).await,
        PolicyRef::DistBucket { bucket } => ports.buckets.set_bucket_policy(bucket, edited).await,
    }
    .map(|_| ())
}

fn repository_name(project: &ProjectId, location: &str, repository: &str) -> RepositoryName {
    RepositoryName {
        project: project.clone(),
        location: location.to_owned(),
        repository: repository.to_owned(),
    }
}

/// Roles of unconditional bindings that hold `member`, sorted.
fn member_roles(policy: &IamPolicy, member: &str) -> Vec<String> {
    let roles: BTreeSet<String> = policy
        .bindings
        .iter()
        .filter(|binding| {
            binding.is_unconditional() && binding.members.iter().any(|m| m.0 == member)
        })
        .map(|binding| binding.role.clone())
        .collect();
    roles.into_iter().collect()
}

async fn observe(
    ports: DownPorts<'_>,
    project: &ProjectId,
    app: &str,
    repo: Option<&dyn RepoFiles>,
    delete_data: bool,
) -> Result<Observed, DownError> {
    let meta = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .ok_or_else(|| DownError::Read {
            what: format!("project {project}"),
            source: PortError::NotFound {
                resource: format!("projects/{project}"),
            },
        })?;
    let number = meta.number;
    // The image repositories live in the project region, whatever region a service runs in.
    let repository_region = meta
        .labels
        .get(super::init::LABEL_REGION)
        .map_or(super::init::DEFAULT_REGION, String::as_str)
        .to_owned();

    let mut services = Vec::new();
    for service in ports
        .run
        .list_services(project)
        .await
        .map_err(read("the Cloud Run services"))?
    {
        let developers = match ports
            .run
            .iam_members(&service.name, ROLE_RUN_DEVELOPER)
            .await
        {
            Ok(members) => members,
            Err(PortError::NotFound { .. }) => continue,
            Err(err) => {
                return Err(read(format!(
                    "the IAM policy of service {}",
                    service.name.service
                ))(err));
            }
        };
        let mut developers: Vec<String> = developers.into_iter().map(|m| m.0).collect();
        developers.sort();
        developers.dedup();
        services.push(ServiceObs {
            key: service_key(&service.name),
            region: service.name.region.clone(),
            service: service.name.service.clone(),
            app: service.labels.get(LABEL_PROJECT).cloned(),
            image: service.image.clone(),
            developers,
        });
    }
    services.sort_by(|a, b| a.key.cmp(&b.key));

    let mut secrets = Vec::new();
    let mut other_tokens = Vec::new();
    for secret in ports
        .secrets
        .list_secrets(project)
        .await
        .map_err(read("the secrets"))?
    {
        let owner = secret.labels.get(LABEL_PROJECT).map(String::as_str);
        if owner != Some(app) {
            if let Some(other) = owner
                && secret.name.secret == schedule::token_secret_id(other)
            {
                other_tokens.push(secret.name);
            }
            continue;
        }
        let versions = match ports.secrets.list_versions(&secret.name).await {
            Ok(versions) => versions.len(),
            Err(PortError::NotFound { .. }) => continue,
            Err(err) => {
                return Err(read(format!(
                    "the versions of secret {}",
                    secret.name.secret
                ))(err));
            }
        };
        secrets.push(SecretObs {
            secret: secret.name.secret,
            versions,
        });
    }
    secrets.sort_by(|a, b| a.secret.cmp(&b.secret));

    let (wanted, _) = app_packages(project, app, &services);
    let mut by_repository: BTreeMap<(String, String), Vec<&ArImage>> = BTreeMap::new();
    for image in &wanted {
        by_repository
            .entry((image.location.clone(), image.repository.clone()))
            .or_default()
            .push(image);
    }
    let mut packages = Vec::new();
    for ((location, repository), images) in &by_repository {
        let listed = match ports
            .ar
            .list_images(&repository_name(project, location, repository))
            .await
        {
            Ok(listed) => listed,
            Err(PortError::NotFound { .. }) => Vec::new(),
            Err(err) => {
                return Err(read(format!("the images of {location}/{repository}"))(err));
            }
        };
        for image in images {
            let digests: BTreeSet<&str> = listed
                .iter()
                .filter(|found| found.package == image.package)
                .map(|found| found.digest.as_str())
                .collect();
            packages.push(PackageObs {
                location: location.clone(),
                repository: repository.clone(),
                package: image.package.clone(),
                versions: digests.len(),
            });
        }
    }
    packages.sort();

    let routes = AppRoutes::new(app, &services, &services);
    let mut sites = Vec::new();
    for site in ports
        .hosting
        .list_sites(project)
        .await
        .map_err(read("the Hosting sites"))?
    {
        let release = ports
            .hosting
            .current_release(&site.id)
            .await
            .map_err(read(format!(
                "the live release of Hosting site {}",
                site.id.0
            )))?;
        let (release, app_routes, files) = match release {
            None => (None, Vec::new(), 0),
            Some(release) if release.kind == ReleaseKind::SiteDisable => {
                (Some(ReleaseObs::Disabled), Vec::new(), 0)
            }
            Some(release) => match release.version {
                None => (None, Vec::new(), 0),
                Some(version) => {
                    let live = ports
                        .hosting
                        .get_version(&version)
                        .await
                        .map_err(read(format!("Hosting version {}", version.0)))?
                        .ok_or_else(|| DownError::Read {
                            what: format!("Hosting version {}", version.0),
                            source: PortError::NotFound {
                                resource: version.0.clone(),
                            },
                        })?;
                    let (_, removed) = without_app_rewrites(&live.config, &routes);
                    // Listed only when down would publish a config-only copy of this version.
                    let files = if removed.is_empty() || live.file_count == 0 {
                        0
                    } else {
                        ports
                            .hosting
                            .site_file_count(&live)
                            .await
                            .map_err(read(format!("the files of Hosting version {}", version.0)))?
                    };
                    (
                        Some(ReleaseObs::Version(version.0)),
                        removed.iter().map(describe_rewrite).collect(),
                        files,
                    )
                }
            },
        };
        sites.push(SiteObs {
            site: site.id.0,
            release,
            app_routes,
            files,
        });
    }
    sites.sort_by(|a, b| a.site.cmp(&b.site));

    let mut policies = Vec::new();
    for (scope, granted) in ci_grants_by_policy(project, number, app, &services, &repository_region)
    {
        let found = read_policy(ports, project, &scope)
            .await
            .map_err(read(format!(
                "the IAM policy of {}",
                scope.describe(project)
            )))?;
        let mut held = BTreeMap::new();
        if let Some(policy) = &found {
            for (member, roles) in &granted {
                // Only the roles `zcd ci` grants there; anything else the member holds stays.
                let held_roles: Vec<String> = member_roles(policy, member)
                    .into_iter()
                    .filter(|role| roles.contains(role))
                    .collect();
                if !held_roles.is_empty() {
                    held.insert(member.clone(), held_roles);
                }
            }
        }
        policies.push(PolicyObs {
            policy: scope,
            exists: found.is_some(),
            members: held,
        });
    }

    let provider_id = provider_id(app);
    let provider = ports
        .wif
        .get_provider(&provider_name(project, &provider_id))
        .await
        .map_err(read(format!(
            "the Workload Identity provider {provider_id}"
        )))?
        .map(|found| ProviderObs {
            provider_id,
            deleted: found.state == WifState::Deleted,
        });

    let workflow = match repo {
        None => None,
        Some(repo) => Some(WorkflowObs {
            repository: repo.id(),
            edit: observe_workflow(repo)?,
        }),
    };
    let schedule = observe_schedule(ports, project, app, &services, &other_tokens).await?;
    let own = super::app_account::app_runtime_account(project, app);
    let app_account = ports
        .iam
        .get_service_account(&own)
        .await
        .map_err(read(format!("service account {}", own.email())))?
        .is_some();
    // zcd.toml of the app in the repository: an api-postgres-micro app may have left the shared
    // network behind (Cloud Run held its subnet) for this down to remove.
    let postgres_app = match repo {
        Some(repo) => {
            let table = manifest_table(repo)?;
            manifest_field(table.as_ref(), "name").as_deref() == Some(app)
                && manifest_field(table.as_ref(), "recipe").as_deref()
                    == Some(crate::manifest::Recipe::ApiPostgresMicro.as_str())
        }
        None => false,
    };
    let compute_on = ports
        .service_usage
        .service_state(project, postgres::COMPUTE_API)
        .await
        .map_err(read(format!("the state of {}", postgres::COMPUTE_API)))?
        == ServiceState::Enabled;
    let pg = postgres::observe_down(
        compute_on.then_some(ports.compute),
        ports.iam,
        ports.ar,
        ports.projects,
        project,
        app,
        postgres_app,
    )
    .await
    .map_err(read("the database VM, its disks and the zcd network"))?;
    // `--delete-data` of an app with a database VM means its data disk, not Firestore.
    let data = observe_data(ports, project, &own, delete_data && !pg.is_app()).await?;

    Ok(Observed {
        project_number: number.0,
        services,
        secrets,
        packages,
        sites,
        policies,
        provider,
        workflow,
        schedule,
        app_account,
        data_access: data.access,
        conditional_access: data.conditional,
        database: data.database,
        other_users: data.other_users,
        postgres: pg,
    })
}

/// What [`observe_data`] found.
struct DataObs {
    access: BTreeMap<String, Vec<String>>,
    conditional: Vec<ConditionalObs>,
    database: Option<DatabaseObs>,
    other_users: OtherUsers,
}

/// The Firestore roles of the app's own account on the project, the `(default)` database (when
/// the account holds a role or `delete_data`) and, with `delete_data`, everyone else who may use
/// it.
async fn observe_data(
    ports: DownPorts<'_>,
    project: &ProjectId,
    own: &ServiceAccountName,
    delete_data: bool,
) -> Result<DataObs, DownError> {
    let policy = ports
        .projects
        .get_iam_policy(project)
        .await
        .map_err(read(format!("the IAM policy of project {project}")))?;
    let member = own.member();
    let deleted = format!("deleted:{}?uid=", member.0);
    let mut access: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut conditional = Vec::new();
    for binding in policy
        .bindings
        .iter()
        .filter(|binding| firestore::DATA_ROLES.contains(&binding.role.as_str()))
    {
        for found in &binding.members {
            if found.0 != member.0 && !found.0.starts_with(&deleted) {
                continue;
            }
            match &binding.condition {
                None => access
                    .entry(found.0.clone())
                    .or_default()
                    .push(binding.role.clone()),
                Some(condition) => conditional.push(ConditionalObs {
                    member: found.0.clone(),
                    role: binding.role.clone(),
                    title: condition.title.clone(),
                    expression: condition.expression.clone(),
                    description: condition.description.clone(),
                }),
            }
        }
    }
    for roles in access.values_mut() {
        roles.sort();
        roles.dedup();
    }
    conditional.sort_by(|a, b| (&a.member, &a.role, &a.title).cmp(&(&b.member, &b.role, &b.title)));
    if access.is_empty() && conditional.is_empty() && !delete_data {
        return Ok(DataObs {
            access,
            conditional,
            database: None,
            other_users: OtherUsers::default(),
        });
    }
    let database = match ports
        .firestore
        .get_database(project, firestore::DEFAULT_DATABASE)
        .await
    {
        Ok(found) => found.map(|found| DatabaseObs {
            location: found.location,
            database_type: found.database_type,
            delete_protection: found.delete_protection,
        }),
        // The Firestore API is off: no database exists.
        Err(PortError::ServiceDisabled { .. }) => None,
        Err(err) => {
            return Err(read(format!(
                "the Firestore database {}",
                firestore::DEFAULT_DATABASE
            ))(err));
        }
    };
    let other_users = if delete_data {
        OtherUsers::of(project, &policy, &member)
    } else {
        OtherUsers::default()
    };
    Ok(DataObs {
        access,
        conditional,
        database,
        other_users,
    })
}

/// The app's Cloud Scheduler jobs, the apps of the other zcd jobs and the shared dispatch path.
async fn observe_schedule(
    ports: DownPorts<'_>,
    project: &ProjectId,
    app: &str,
    services: &[ServiceObs],
    other_tokens: &[SecretName],
) -> Result<ScheduleObs, DownError> {
    let listed = match ports.scheduler.list_jobs(project, DISPATCH_REGION).await {
        Ok(jobs) => jobs,
        // Cloud Scheduler is not enabled: no job exists.
        Err(PortError::ServiceDisabled { .. }) => Vec::new(),
        Err(err) => return Err(read("the Cloud Scheduler jobs")(err)),
    };
    let mut jobs = Vec::new();
    let mut foreign = Vec::new();
    let mut other_apps = BTreeSet::new();
    for job in &listed {
        let ours = schedule::job_index(app, &job.name.job).is_some();
        if ours && schedule::job_app(project, job).as_deref() == Some(app) {
            jobs.push(job.name.job.clone());
            continue;
        }
        if ours {
            foreign.push(job.name.job.clone());
        }
        let called = schedule::body_app(job).filter(|_| schedule::calls_dispatch(project, job));
        for other in [schedule::name_app(&job.name.job), called]
            .into_iter()
            .flatten()
        {
            if other != app {
                other_apps.insert(other);
            }
        }
    }
    jobs.sort();
    foreign.sort();
    let dispatch = service_key(&schedule::dispatch_service(project));
    let mut accounts = Vec::new();
    for account_id in [SA_DISPATCH, SA_SCHEDULER] {
        let found = ports
            .iam
            .get_service_account(&schedule::account(project, account_id))
            .await
            .map_err(read(format!("the service account {account_id}")))?;
        if found.is_some() {
            accounts.push(account_id.to_owned());
        }
    }
    let mut token_readers = BTreeMap::new();
    for secret in other_tokens {
        let policy = match ports.secrets.get_secret_policy(secret).await {
            Ok(policy) => policy,
            Err(PortError::NotFound { .. }) => continue,
            Err(err) => {
                return Err(read(format!("the IAM policy of secret {}", secret.secret))(
                    err,
                ));
            }
        };
        let readers = dispatch_readers(project, &policy);
        if !readers.is_empty() {
            token_readers.insert(secret.secret.clone(), readers);
        }
    }
    Ok(ScheduleObs {
        jobs,
        foreign,
        other_apps: other_apps.into_iter().collect(),
        dispatch: services.iter().any(|s| s.key == dispatch),
        accounts,
        token_readers,
    })
}

/// The members of `policy` that are the account `zcd-dispatch` of `project` (or its
/// `deleted:` form), with the roles `zcd ci` grants it on a token secret.
fn dispatch_readers(project: &ProjectId, policy: &IamPolicy) -> BTreeMap<String, Vec<String>> {
    let live = schedule::account(project, SA_DISPATCH).member().0;
    let deleted = format!("deleted:{live}?uid=");
    let mut readers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for binding in policy.bindings.iter().filter(|binding| {
        binding.is_unconditional()
            && [ROLE_SECRET_ACCESSOR, ROLE_SECRET_VIEWER].contains(&binding.role.as_str())
    }) {
        for member in &binding.members {
            if member.0 == live || member.0.starts_with(&deleted) {
                readers
                    .entry(member.0.clone())
                    .or_default()
                    .push(binding.role.clone());
            }
        }
    }
    for roles in readers.values_mut() {
        roles.sort();
        roles.dedup();
    }
    readers
}

fn workflow_path() -> RepoPath {
    // A constant, valid repository path.
    RepoPath::parse(WORKFLOW_PATH).unwrap_or_else(|_| unreachable!("WORKFLOW_PATH is valid"))
}

fn observe_workflow(repo: &dyn RepoFiles) -> Result<WorkflowEdit, DownError> {
    let path = workflow_path();
    let Some(bytes) = repo.read(&path)? else {
        return Ok(WorkflowEdit::Missing);
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(WorkflowEdit::NotUtf8);
    };
    Ok(match remove_schedule_block(text) {
        ScheduleEdit::NoSchedule => WorkflowEdit::NoSchedule,
        ScheduleEdit::Unmarked => WorkflowEdit::Unmarked,
        ScheduleEdit::Unbalanced => WorkflowEdit::Unbalanced,
        ScheduleEdit::Removed(after) => {
            let planned = ChangeSet::plan(
                repo,
                vec![Proposed::Write {
                    path,
                    content: after,
                }],
                &[],
            )
            .map_err(|err| DownError::Repository(err.to_string()))?;
            match planned.changes.into_iter().next() {
                Some(change) => WorkflowEdit::Edit(change),
                None => WorkflowEdit::NoSchedule,
            }
        }
    })
}

/// The repository's `zcd.toml` as a TOML table, `None` if missing or unreadable.
fn manifest_table(repo: &dyn RepoFiles) -> Result<Option<toml::Table>, DownError> {
    let path =
        RepoPath::parse(MANIFEST_PATH).unwrap_or_else(|_| unreachable!("MANIFEST_PATH is valid"));
    let Some(bytes) = repo.read(&path)? else {
        return Ok(None);
    };
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(text).ok()))
}

/// A string field of the repository's `zcd.toml`.
fn manifest_field(table: Option<&toml::Table>, key: &str) -> Option<String> {
    table?.get(key)?.as_str().map(str::to_owned)
}

/// The `name` of the repository's `zcd.toml`, `None` if missing or unreadable.
fn manifest_name(repo: &dyn RepoFiles) -> Result<Option<String>, DownError> {
    Ok(manifest_field(manifest_table(repo)?.as_ref(), "name"))
}

/// The `project` of the repository's `zcd.toml` when its `name` is `app`: the project
/// `zcd down <app>` targets without `--project`. `None` when the manifest is missing, names
/// another app or no project.
pub fn manifest_project(repo: &dyn RepoFiles, app: &str) -> Result<Option<String>, DownError> {
    let table = manifest_table(repo)?;
    if manifest_field(table.as_ref(), "name").as_deref() != Some(app) {
        return Ok(None);
    }
    Ok(manifest_field(table.as_ref(), "project"))
}

/// The repository to edit, if it is the app's; a note when it is not used.
fn app_repository<'a>(
    repo: Option<&'a dyn RepoFiles>,
    app: &str,
    required: bool,
) -> Result<(Option<&'a dyn RepoFiles>, Option<String>), DownError> {
    let Some(repo) = repo else {
        return Ok((
            None,
            Some(format!(
                "no repository of `{app}` was given: the schedule in its {WORKFLOW_PATH} is not \
                 touched; run `zcd down {app}` in that repository (or pass --repo) to remove it"
            )),
        ));
    };
    let named = manifest_name(repo)?;
    if named.as_deref() == Some(app) {
        return Ok((Some(repo), None));
    }
    let found = match named {
        Some(other) => format!("its {MANIFEST_PATH} names `{other}`"),
        None => format!("it has no {MANIFEST_PATH} with a name"),
    };
    let message = format!(
        "repository {} is not the one of `{app}`: {found}",
        repo.id()
    );
    if required {
        Err(DownError::Repository(message))
    } else {
        Ok((
            None,
            Some(format!(
                "{message}; the workflow schedule is not touched (pass --repo <dir> of `{app}`)"
            )),
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------------------------

struct Decision {
    changes: Vec<DownChange>,
    notes: Vec<String>,
}

/// The ordered steps for what was observed. Pure: `apply_down` runs it again on a fresh
/// observation and refuses a stored plan that differs.
fn decide(
    project: &ProjectId,
    app: &str,
    obs: &Observed,
    delete_data: bool,
) -> Result<Decision, DownError> {
    let refuse = |reason: String| {
        Err(DownError::Refused {
            app: app.to_owned(),
            reason,
        })
    };
    if let Some(ks) = obs
        .services
        .iter()
        .find(|s| s.service == KILLSWITCH_SERVICE && s.app.as_deref() == Some(app))
    {
        return refuse(format!(
            "the kill-switch service {} carries {LABEL_PROJECT}={app}; zcd down never deletes \
             the kill switch. Remove that label by hand if it is a mistake",
            service_text(&ks.key)
        ));
    }
    if let Some(dispatch) = obs.services.iter().find(|s| {
        s.service == DISPATCH_SERVICE
            && s.region == DISPATCH_REGION
            && s.app.as_deref() == Some(app)
    }) {
        return refuse(format!(
            "the shared service {} of scheduled rebuilds carries {LABEL_PROJECT}={app}; zcd down \
             deletes it only once no app has scheduled rebuilds. Remove that label by hand if it \
             is a mistake",
            service_text(&dispatch.key)
        ));
    }
    if let Some(site) = obs
        .sites
        .iter()
        .find(|s| s.release == Some(ReleaseObs::Disabled))
    {
        return refuse(format!(
            "Hosting site {} is disabled (SITE_DISABLE, the kill switch tripped): its routes \
             cannot be edited without enabling it. Run `zcd revive` first, then `zcd down {app}`",
            site.site
        ));
    }
    if let Some(site) = obs
        .sites
        .iter()
        .find(|s| s.files > 0 && !s.app_routes.is_empty())
    {
        return refuse(format!(
            "Hosting site {} routes to the app, and its live version serves {} file(s): zcd \
             publishes config-only versions and would drop those files. Remove the app's \
             rewrites from that site with the tool that deployed its files, then run `zcd down \
             {app}` again",
            site.site, site.files
        ));
    }

    let pg = &obs.postgres;
    if delete_data && let Some(disk) = &pg.data_disk {
        if !disk.zcd {
            return refuse(format!(
                "--delete-data: the disk {} lacks zcd's labels for {app} ({}={app}, \
                 zcd-purpose={}): zcd does not delete it. Run `zcd down {app}` without \
                 --delete-data",
                postgres::data_disk_name(app),
                postgres::LABEL_DATA_OF,
                postgres::PURPOSE_DATA
            ));
        }
        if let Some(other) = disk
            .users
            .iter()
            .find(|user| **user != postgres::vm_name(app))
        {
            return refuse(format!(
                "--delete-data: the data disk {} is attached to the VM {other}, not only to the \
                 database VM of {app}. Nothing was changed",
                postgres::data_disk_name(app)
            ));
        }
    }
    let delete_firestore = delete_data && !pg.is_app();
    if delete_firestore && let Some(database) = &obs.database {
        if database.database_type != NATIVE_MODE {
            return refuse(format!(
                "--delete-data: the Firestore database {DEFAULT_DATABASE} of {project} is in mode \
                 {}, not {NATIVE_MODE}: no api-firestore app wrote it, and zcd does not delete it. \
                 Run `zcd down {app}` without --delete-data",
                database.database_type
            ));
        }
        if let Some(reason) = obs.other_users.refusal(project) {
            return refuse(format!(
                "--delete-data: {reason}. Nothing was changed; run `zcd down {app}` without \
                 --delete-data to keep the data"
            ));
        }
        if obs.data_access.is_empty() {
            return refuse(format!(
                "--delete-data: the own account of {app} holds no unconditional Firestore role \
                 in {project}, so nothing shows that the database {DEFAULT_DATABASE} is the \
                 app's; zcd does not delete it. Run `zcd down {app}` without --delete-data"
            ));
        }
    }

    let mut changes = Vec::new();
    let mut notes = Vec::new();
    let app_services: Vec<&ServiceObs> = obs
        .services
        .iter()
        .filter(|s| s.app.as_deref() == Some(app))
        .collect();
    let preview = preview_service_name(app);
    for lookalike in obs
        .services
        .iter()
        .filter(|s| s.app.as_deref() != Some(app) && (s.service == app || s.service == preview))
    {
        let label = lookalike.app.as_deref().map_or_else(
            || format!("has no {LABEL_PROJECT} label"),
            |other| format!("is labelled {LABEL_PROJECT}={other}"),
        );
        notes.push(format!(
            "service {} {label}: not the app's, left in place",
            service_text(&lookalike.key)
        ));
    }

    // 0. The Cloud Scheduler jobs: no scheduled rebuild starts while the app goes.
    for job in &obs.schedule.jobs {
        changes.push(DownChange::DeleteJob { job: job.clone() });
    }
    for job in &obs.schedule.foreign {
        notes.push(format!(
            "Cloud Scheduler job {job} ({DISPATCH_REGION}) has the name zcd gives a scheduled \
             rebuild of {app}, but it does not call {DISPATCH_SERVICE} for {app}: zcd down leaves \
             it; delete it by hand if it is yours"
        ));
    }

    // 1. The CI identities (found and derived, see `ci_identities`) on shared policies, unless
    //    another app's service grants the same identity too.
    let members: BTreeSet<&str> = obs
        .policies
        .iter()
        .flat_map(|policy| policy.members.keys().map(String::as_str))
        .collect();
    let mut shared: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for member in members {
        let others: Vec<&str> = obs
            .services
            .iter()
            .filter(|s| s.app.as_deref() != Some(app) && s.developers.iter().any(|d| d == member))
            .map(|s| s.service.as_str())
            .collect();
        if !others.is_empty() {
            shared.insert(member, others);
        }
    }
    for policy in &obs.policies {
        for (member, roles) in &policy.members {
            if shared.contains_key(member.as_str()) {
                continue;
            }
            changes.push(DownChange::RemoveWifMember {
                policy: policy.policy.clone(),
                member: member.clone(),
                roles: roles.clone(),
            });
        }
    }
    for (member, others) in &shared {
        notes.push(format!(
            "CI identity {member} is also {ROLE_RUN_DEVELOPER} on {} (another app from the same \
             repository): its bindings on the runtime accounts, the project, the dist bucket \
             and the AR repositories are kept",
            others.join(", ")
        ));
    }
    // 2. The CI identity on the app's own services (they reveal it, so they go last).
    for service in &app_services {
        for member in service.developers.iter().filter(|m| is_wif_member(m)) {
            changes.push(DownChange::RemoveServiceBinding {
                service: service.key.clone(),
                role: ROLE_RUN_DEVELOPER.to_owned(),
                member: member.clone(),
            });
        }
    }
    // 3. The app's provider (its bindings go first, so a failed run still finds them).
    if let Some(provider) = obs.provider.as_ref().filter(|p| !p.deleted) {
        changes.push(DownChange::DeleteProvider {
            provider_id: provider.provider_id.clone(),
        });
    }
    // 4. Routes.
    let mut route_sites = Vec::new();
    for site in &obs.sites {
        if let (Some(ReleaseObs::Version(version)), false) =
            (&site.release, site.app_routes.is_empty())
        {
            changes.push(DownChange::RemoveRoutes {
                site: site.site.clone(),
                version: version.clone(),
                routes: site.app_routes.clone(),
            });
            route_sites.push(site.site.as_str());
        }
    }
    if !route_sites.is_empty() {
        notes.push(format!(
            "Hosting site(s) {} stay: zcd down removes only the app's rewrites, since a site \
             may serve other apps; their custom domains stay bound",
            route_sites.join(", ")
        ));
    }
    // 5. Secrets.
    for secret in &obs.secrets {
        changes.push(DownChange::DeleteSecret {
            secret: secret.secret.clone(),
            versions: secret.versions,
        });
    }
    let database = super::neon::database_secret_id(app);
    if obs.secrets.iter().any(|s| s.secret == database) {
        notes.push(format!(
            "The Neon database behind {database} stays: zcd down deletes only the secret with its \
             connection string and the app's runtime account, never a Neon project or its data \
             (delete it in the Neon console if nothing needs it)"
        ));
    }
    // 6. Packages.
    let (_, package_notes) = app_packages(project, app, &obs.services);
    for note in package_notes {
        push_note(&mut notes, note);
    }
    for package in obs.packages.iter().filter(|p| p.versions > 0) {
        changes.push(DownChange::DeletePackage {
            location: package.location.clone(),
            repository: package.repository.clone(),
            package: package.package.clone(),
            versions: package.versions,
        });
    }
    // 7. Services, then the app's own runtime account (`api-neon`): nothing runs as it any more,
    // and the bindings on it (its CI, the kill switch) go with it.
    for service in &app_services {
        changes.push(DownChange::DeleteService {
            service: service.key.clone(),
        });
    }
    // 7a. The database VM of an api-postgres-micro app and what hangs off it.
    postgres_steps(project, app, pg, delete_data, &mut changes, &mut notes);
    // 7b. The Firestore data (only when asked), then the account's Firestore roles: a failed
    // deletion of the database can be repeated while the roles still show it is the app's.
    match (&obs.database, delete_firestore) {
        (Some(database), true) => {
            if database.delete_protection {
                changes.push(DownChange::UnprotectDatabase {
                    location: database.location.clone(),
                });
            }
            changes.push(DownChange::DeleteDatabase {
                location: database.location.clone(),
            });
            notes.push(format!(
                "--delete-data deletes everything in {DEFAULT_DATABASE}, not only what {app} \
                 wrote: the database may also hold data of apps removed earlier with `zcd down`"
            ));
            if !obs.other_users.broad.is_empty() {
                notes.push(format!(
                    "{} can also read and change the data of {DEFAULT_DATABASE} (a broad role: \
                     editor, Firebase admin or import/export): whatever runs as them may use it",
                    obs.other_users.broad.join(", ")
                ));
            }
        }
        (None, true) => notes.push(format!(
            "--delete-data: {project} has no Firestore database {DEFAULT_DATABASE}, nothing to \
             delete"
        )),
        // An api-postgres-micro app: the Firestore database is not its data.
        (Some(_), false) if pg.is_app() => {}
        (Some(database), false) => notes.push(format!(
            "The Firestore database {DEFAULT_DATABASE} ({}) of {project} and all its data stay: \
             zcd down never deletes data unless asked. To delete it too (this cannot be undone), \
             plan this down again with `zcd down {app} --delete-data={app}` before you apply it \
             (refused while anyone else may use the database). Once this down has run, zcd can \
             no longer tell that the database is the app's{}",
            database.location,
            if database.delete_protection {
                String::new()
            } else {
                format!(
                    ". Its delete protection is OFF, so one wrong command deletes it: turn it on \
                     with {} (zcd cannot once the app is gone)",
                    firestore::protect_command(project)
                )
            }
        )),
        (None, false) => {}
    }
    for binding in &obs.conditional_access {
        let condition = crate::ports::IamCondition {
            title: binding.title.clone(),
            description: binding.description.clone(),
            expression: binding.expression.clone(),
            location: None,
        };
        notes.push(format!(
            "{} keeps a conditional {} binding on {project} (\"{}\"): zcd removes only \
             unconditional ones. Remove it with {}",
            binding.member,
            binding.role,
            binding.title,
            firestore::remove_binding_command(
                project,
                &binding.member,
                &binding.role,
                Some(&condition)
            )
        ));
    }
    for (member, roles) in &obs.data_access {
        changes.push(DownChange::RemoveDataAccess {
            member: member.clone(),
            roles: roles.clone(),
        });
    }
    if obs.app_account {
        changes.push(DownChange::DeleteServiceAccount {
            account_id: super::app_account::app_runtime_account_id(app),
        });
    }
    // 7c. The shared dispatch path, once this app used it and no other app has zcd jobs.
    let token = schedule::token_secret_id(app);
    let token_secret = obs.secrets.iter().any(|s| s.secret == token);
    if token_secret {
        notes.push(format!(
            "The GitHub token in {token} stays valid on GitHub: revoke it there (Settings → \
             Developer settings → Fine-grained tokens) if nothing else uses it"
        ));
    }
    let schedule = &obs.schedule;
    if !schedule.jobs.is_empty() || token_secret {
        if schedule.other_apps.is_empty() {
            if schedule.dispatch {
                changes.push(DownChange::DeleteDispatch);
            }
            for (secret, readers) in &schedule.token_readers {
                for (member, roles) in readers {
                    changes.push(DownChange::RemoveTokenReader {
                        secret: secret.clone(),
                        member: member.clone(),
                        roles: roles.clone(),
                    });
                }
            }
            changes.extend(schedule.accounts.iter().map(|account_id| {
                DownChange::DeleteServiceAccount {
                    account_id: account_id.clone(),
                }
            }));
        } else if schedule.dispatch || !schedule.accounts.is_empty() {
            notes.push(format!(
                "{DISPATCH_SERVICE} and the service accounts of scheduled rebuilds stay: {} \
                 still schedule rebuilds",
                schedule.other_apps.join(", ")
            ));
        }
    }
    // 8. The workflow schedule.
    if let Some(workflow) = &obs.workflow {
        let where_ = format!("{WORKFLOW_PATH} in {}", workflow.repository);
        match &workflow.edit {
            WorkflowEdit::Edit(change) => changes.push(DownChange::RemoveSchedule {
                change: change.clone(),
            }),
            WorkflowEdit::Missing | WorkflowEdit::NoSchedule => {}
            WorkflowEdit::Unmarked => notes.push(format!(
                "{where_} has a schedule outside the {SCHEDULE_BEGIN} / {SCHEDULE_END} markers: \
                 zcd leaves it; remove it by hand"
            )),
            WorkflowEdit::Unbalanced => notes.push(format!(
                "{where_} has unbalanced {SCHEDULE_BEGIN} / {SCHEDULE_END} markers: zcd does not \
                 guess; remove the schedule by hand"
            )),
            WorkflowEdit::NotUtf8 => notes.push(format!(
                "{where_} is not UTF-8 text: zcd leaves it; remove the schedule by hand"
            )),
        }
    }
    // 9. The zcd network, last.
    changes.extend(network_steps(pg));
    Ok(Decision { changes, notes })
}

/// The steps for the database VM of an `api-postgres-micro` app, after its services: the VM,
/// its data disk (only with `--delete-data`), its address and firewall rule, its account's roles
/// and the account and the image copy when nothing else uses it. The zcd network goes last of
/// the whole plan ([`network_steps`]).
/// The zcd subnet and network, last of the whole plan: Cloud Run holds the subnet for a while
/// after the services that used it are gone, and the other steps must not wait for that.
fn network_steps(pg: &postgres::PostgresDown) -> Vec<DownChange> {
    let mut steps = Vec::new();
    if !pg.network_goes() {
        return steps;
    }
    if pg.subnet {
        steps.push(DownChange::DeleteSubnet {
            region: postgres::POSTGRES_REGION.to_owned(),
            subnet: postgres::SUBNET.to_owned(),
        });
    }
    if pg.network {
        steps.push(DownChange::DeleteNetwork {
            network: postgres::NETWORK.to_owned(),
        });
    }
    steps
}

fn postgres_steps(
    project: &ProjectId,
    app: &str,
    pg: &postgres::PostgresDown,
    delete_data: bool,
    changes: &mut Vec<DownChange>,
    notes: &mut Vec<String>,
) {
    if pg.foreign_vm {
        notes.push(format!(
            "a VM named {} exists without zcd's labels for {app}: zcd down leaves it",
            postgres::vm_name(app)
        ));
    }
    if pg.vm.is_some() && pg.data_auto_delete && !delete_data {
        changes.push(DownChange::KeepDataDisk {
            zone: postgres::POSTGRES_ZONE.to_owned(),
            instance: postgres::vm_name(app),
            device: postgres::DATA_DEVICE.to_owned(),
        });
    }
    if pg.vm.is_some() {
        changes.push(DownChange::DeleteVm {
            zone: postgres::POSTGRES_ZONE.to_owned(),
            instance: postgres::vm_name(app),
        });
    }
    match (&pg.data_disk, delete_data) {
        (Some(disk), true) => changes.push(DownChange::DeleteDataDisk {
            zone: postgres::POSTGRES_ZONE.to_owned(),
            disk: postgres::data_disk_name(app),
            size_gb: disk.size_gb,
        }),
        (Some(disk), false) => notes.push(format!(
            "The data disk {} ({} GB, {}) and all the Postgres data of {app} stay: zcd down never \
             deletes data unless asked. A later `zcd postgres init` attaches it to a new VM. To \
             delete it too (this cannot be undone), plan this down again with `zcd down {app} \
             --delete-data={app}`. A kept pd-standard disk counts toward the 30 GB-month of the \
             free tier",
            postgres::data_disk_name(app),
            disk.size_gb,
            postgres::POSTGRES_ZONE
        )),
        (None, _) => {}
    }
    if pg.address {
        changes.push(DownChange::DeleteAddress {
            region: postgres::POSTGRES_REGION.to_owned(),
            address: postgres::address_name(app),
        });
    }
    if pg.firewall {
        changes.push(DownChange::DeleteFirewall {
            firewall: postgres::firewall_name(app),
        });
    }
    let member = postgres::vm_account(project, app).member().0;
    if pg.image_read {
        changes.push(DownChange::RemoveVmGrant {
            policy: PolicyRef::Repository {
                location: postgres::POSTGRES_REGION.to_owned(),
                repository: SYSTEM_REPOSITORY.to_owned(),
            },
            member: member.clone(),
            roles: vec![postgres::ROLE_AR_READER.to_owned()],
        });
    }
    if pg.log_write {
        changes.push(DownChange::RemoveVmGrant {
            policy: PolicyRef::Project,
            member,
            roles: vec![postgres::ROLE_LOG_WRITER.to_owned()],
        });
    }
    if pg.vm_account {
        changes.push(DownChange::DeleteServiceAccount {
            account_id: postgres::vm_account_id(app),
        });
    }
    if !(pg.is_app() || pg.postgres_app) {
        return;
    }
    if !pg.network_goes() && (pg.network || pg.subnet) {
        notes.push(format!(
            "The zcd network {} and its subnet stay: {} still use(s) it",
            postgres::NETWORK,
            pg.network_users.join(", ")
        ));
    }
    if pg.other_apps.is_empty() {
        if pg.image_versions > 0 {
            changes.push(DownChange::DeletePackage {
                location: postgres::POSTGRES_REGION.to_owned(),
                repository: SYSTEM_REPOSITORY.to_owned(),
                package: postgres::POSTGRES_PACKAGE.to_owned(),
                versions: pg.image_versions,
            });
        }
    } else {
        notes.push(format!(
            "The Postgres image copy in {SYSTEM_REPOSITORY} stays: the database VM(s) of {} use \
             it",
            pg.other_apps.join(", ")
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------------------------

/// Resources the Asset index lists as labelled for the app (exact value: the index matches
/// label values as tokens).
async fn labelled_assets(
    asset: &dyn AssetApi,
    project: &ProjectId,
    app: &str,
) -> Result<Vec<AssetRef>, PortError> {
    let mut found: Vec<AssetRef> = asset
        .search_by_label(project, LABEL_PROJECT, Some(app))
        .await?
        .into_iter()
        .filter(|asset| asset.labels.get(LABEL_PROJECT).map(String::as_str) == Some(app))
        .collect();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

fn handled(asset: &AssetRef) -> bool {
    HANDLED_ASSET_TYPES.contains(&asset.asset_type.as_str())
}

/// `--delete-data` while the app is in the middle of a move between projects (`zcd graduate`):
/// the move may still need the data (an abort gives the old database back, the copy may not be
/// compared yet). Refused while a service of the app carries `zcd-maintenance` or
/// `zcd-graduated-to`, or a move of the app is recorded with steps done and not cleaned up: the
/// pointer in this project (it is the zero-cost one) or the progress object of this project (it
/// is the paid one). An object zcd cannot read refuses too.
async fn refuse_mid_move(
    ports: DownPorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<(), DownError> {
    use super::graduate::labels::{LABEL_GRADUATED_TO, LABEL_MAINTENANCE};
    use super::graduate::progress::{self, Progress, parse_progress, progress_location};
    use super::graduate::{Direction, Stage};
    // The command that takes the move back: `zcd graduate` or `zcd downgrade`, as recorded;
    // both when no record says.
    let refuse_in = |why: String, direction: Option<Direction>| DownError::Refused {
        app: app.to_owned(),
        reason: format!(
            "{why}: {app} is in the middle of a move between projects, and --delete-data would \
             delete data the move may still need. Finish the move (its cleanup stage deletes \
             the old data with --delete-data={app}) or take it back with {} first",
            match direction {
                Some(direction) => format!("`zcd {} {app} --abort`", direction.command()),
                None => format!(
                    "`zcd graduate {app} --abort` (or `zcd downgrade {app} --abort` for a move \
                     back)"
                ),
            }
        ),
    };
    let refuse = |why: String| refuse_in(why, None);
    let preview = preview_service_name(app);
    let services = ports
        .run
        .list_services(project)
        .await
        .map_err(read(format!("the Cloud Run services of {project}")))?;
    for service in &services {
        if service.name.service != app && service.name.service != preview {
            continue;
        }
        for label in [LABEL_MAINTENANCE, LABEL_GRADUATED_TO] {
            if service.labels.contains_key(label) {
                return Err(refuse(format!(
                    "service {} carries the label {label}",
                    service.name.service
                )));
            }
        }
    }
    let unfinished = |progress: &Progress| {
        progress.app == app
            && !progress.done_steps.is_empty()
            && !progress.stage_finished(Stage::Cleanup)
    };
    let moving = progress::load(ports.projects, ports.objects, project, app)
        .await
        .map_err(|err| refuse(format!("the record of its move cannot be read ({err})")))?;
    if let Some(moving) = moving.as_ref().filter(|found| unfinished(found)) {
        return Err(refuse_in(
            format!("a move of {app} out of {project} is recorded"),
            Some(moving.direction),
        ));
    }
    let number = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .map(|found| found.number);
    if let Some(number) = number {
        let at = progress_location(number);
        let stored = ports
            .objects
            .read(&at)
            .await
            .map_err(read(format!("gs://{}/{}", at.bucket, at.object)))?;
        if let Some(stored) = stored {
            let recorded = parse_progress(&at, &stored.bytes)
                .map_err(|err| refuse(format!("the record of its move cannot be read ({err})")))?;
            if unfinished(&recorded) {
                return Err(refuse_in(
                    format!("a move of {app} into {project} is recorded"),
                    Some(recorded.direction),
                ));
            }
        }
    }
    Ok(())
}

/// An app's paid project (label `zcd-graduate`) whose Cloud SQL instance still exists: refused
/// before anything is planned without `--delete-data` (removing the app would leave the
/// instance running and billed); with it, the instance to export and delete.
async fn refuse_live_cloud_sql(
    ports: DownPorts<'_>,
    project: &ProjectId,
    app: &str,
    delete_data: bool,
) -> Result<Option<String>, DownError> {
    let paid = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .is_some_and(|found| crate::ks_guard::is_paid_project(&found.labels));
    if !paid {
        return Ok(None);
    }
    let name = crate::reconcile::graduate::create::sql_instance_name(project, app);
    let live = match ports.cloudsql.get_instance(&name).await {
        Ok(found) => found.is_some(),
        // Without the Cloud SQL Admin API there is no instance.
        Err(PortError::ServiceDisabled { .. }) => false,
        Err(err) => return Err(read(format!("Cloud SQL instance {}", name.instance))(err)),
    };
    if live && !delete_data {
        return Err(DownError::CloudSqlLive {
            project: project.clone(),
            app: app.to_owned(),
            instance: name.instance,
            delete_data,
        });
    }
    Ok(live.then_some(name.instance))
}

/// The changes with the end of the Cloud SQL instance (export, protection off, deletion) last:
/// the services that used it are gone by then.
fn with_cloud_sql(mut changes: Vec<DownChange>, instance: Option<String>) -> Vec<DownChange> {
    if let Some(instance) = instance {
        changes.push(DownChange::ExportCloudSql {
            instance: instance.clone(),
        });
        changes.push(DownChange::UnprotectCloudSql {
            instance: instance.clone(),
        });
        changes.push(DownChange::DeleteCloudSql { instance });
    }
    changes
}

/// What `zcd down <app>` would delete in `project` now, as a spec that is not stored and never
/// reads the app's repository: the changes in order and the plan's notes. `zcd graduate` runs it
/// on the project the app left (cleanup) and on the paid project (`--abort`), keeps the changes
/// it wants and runs them with [`run_changes`]. With `own_cloud_sql` the caller handles the Cloud
/// SQL instance itself: it is neither refused nor in the changes.
pub async fn planned_changes(
    ports: DownPorts<'_>,
    project: &ProjectId,
    app: &str,
    delete_data: bool,
    own_cloud_sql: bool,
) -> Result<(DownSpec, Vec<String>), DownError> {
    check_app(app)?;
    let instance = if own_cloud_sql {
        None
    } else {
        refuse_live_cloud_sql(ports, project, app, delete_data).await?
    };
    let observed = observe(ports, project, app, None, delete_data).await?;
    let Decision { changes, notes } = decide(project, app, &observed, delete_data)?;
    Ok((
        DownSpec {
            project: project.clone(),
            app: app.to_owned(),
            repository: None,
            delete_data,
            changes: with_cloud_sql(changes, instance),
        },
        notes,
    ))
}

/// Runs the changes of `spec` (from [`planned_changes`], possibly fewer) in order, against what
/// the project holds now; one line per change done. A network step that waits for Cloud Run to
/// release the subnet is reported, not failed. Nothing is verified afterwards: the caller keeps
/// some of the app's resources on purpose.
pub async fn run_changes(
    ports: DownPorts<'_>,
    spec: &DownSpec,
    now: SystemTime,
) -> Result<Vec<String>, DownError> {
    let observed = observe(ports, &spec.project, &spec.app, None, spec.delete_data).await?;
    let mut done = Vec::new();
    for change in &spec.changes {
        let step = spec.describe(change);
        match execute(ports, spec, &observed, None, change, now).await {
            Ok(true) => done.push(step),
            Ok(false) => {}
            Err(DownError::Read { source, .. })
                if is_network_step(change) && in_use(&source).is_some() =>
            {
                done.push(format!(
                    "{step}: still in use ({}); {}",
                    in_use(&source).unwrap_or_default(),
                    subnet_later_text(&spec.app)
                ));
            }
            Err(err) => {
                return Err(DownError::Interrupted {
                    app: spec.app.clone(),
                    step,
                    reason: err.to_string(),
                    done: done_lines(&done),
                    again: format!("zcd graduate {} --resume", spec.app),
                });
            }
        }
    }
    Ok(done)
}

pub async fn plan_down(
    ports: DownPorts<'_>,
    request: &DownRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<DownPlan, DownError> {
    let app = request.app.as_str();
    let project = &request.project;
    check_app(app)?;
    let (repo, repo_note) = app_repository(ports.repo, app, request.repo_required)?;
    if request.delete_data {
        refuse_mid_move(ports, project, app).await?;
    }
    let instance = refuse_live_cloud_sql(ports, project, app, request.delete_data).await?;
    let observed = observe(ports, project, app, repo, request.delete_data).await?;
    let Decision { changes, mut notes } = decide(project, app, &observed, request.delete_data)?;
    let changes = with_cloud_sql(changes, instance);
    if let Some(note) = repo_note {
        notes.push(note);
    }
    // Advisory only (the index lags): labelled resources zcd down does not delete, and, with
    // nothing left to delete, what the index still shows (a re-check after an unverified run).
    match labelled_assets(ports.asset, project, app).await {
        Ok(found) => {
            for asset in &found {
                if !handled(asset) {
                    notes.push(format!(
                        "{} ({}) is labelled {LABEL_PROJECT}={app}, but zcd down does not delete \
                         this type: delete it by hand, or the verification after apply fails",
                        asset.name, asset.asset_type
                    ));
                } else if changes.is_empty() {
                    notes.push(format!(
                        "Asset Search still lists {} ({}), which no longer exists: the index \
                         lags about 45 s; run `zcd down {app}` again in a minute to re-check",
                        asset.name, asset.asset_type
                    ));
                }
            }
        }
        Err(err) => notes.push(format!(
            "Asset search failed ({err}); the verification after apply searches again"
        )),
    }
    if changes.is_empty() {
        return Ok(DownPlan::Nothing {
            project: project.clone(),
            app: app.to_owned(),
            notes,
        });
    }
    let spec = DownSpec {
        project: project.clone(),
        app: app.to_owned(),
        repository: repo.map(|repo| repo.id()),
        delete_data: request.delete_data,
        changes,
    };
    let snapshot = StateSnapshot::of(&observed).map_err(PlanError::from)?;
    let stored = store_plan(
        project,
        PlanBody::Down(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(DownPlan::Planned {
        spec,
        notes,
        stored,
    })
}

/// [`CurrentState`] of a down plan: the digest of everything the plan depends on.
pub struct DownState<'a> {
    ports: DownPorts<'a>,
}

impl<'a> DownState<'a> {
    pub fn new(ports: DownPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for DownState<'_> {
    async fn snapshot(
        &self,
        project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Down(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "down",
                found: body.kind(),
            });
        };
        let repo = spec_repository(self.ports.repo, spec)
            .map_err(|err| StateError::Encode(err.to_string()))?;
        let observed = observe(self.ports, project, &spec.app, repo, spec.delete_data)
            .await
            .map_err(|err| match err {
                DownError::Read { source, .. } => StateError::Port(source),
                DownError::Repo(err) => StateError::Repo(err),
                other => StateError::Encode(other.to_string()),
            })?;
        StateSnapshot::of(&observed)
    }
}

/// The repository a stored plan edits, which the caller must have opened.
fn spec_repository<'a>(
    repo: Option<&'a dyn RepoFiles>,
    spec: &DownSpec,
) -> Result<Option<&'a dyn RepoFiles>, DownError> {
    match (&spec.repository, repo) {
        (None, _) => Ok(None),
        (Some(planned), Some(repo)) if repo.id() == *planned => Ok(Some(repo)),
        (Some(planned), _) => Err(DownError::Repository(format!(
            "the plan removes the schedule from the workflow of repository {planned}, which is \
             not available here"
        ))),
    }
}

// ---------------------------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------------------------

/// `zcd apply <plan-id>` for a down plan: refuses another kind, another project, an expired
/// plan, drift, and a plan that differs from what `zcd down` plans now; then deletes, checks and
/// waits for the Asset index. The plan file is deleted once execution starts, also after a
/// failure: the next step is a fresh `zcd down`.
pub async fn apply_down(
    ports: DownPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<DownApplied, DownError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Down(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "down",
            found: plan.body.kind(),
        }
        .into());
    };
    check_app(&spec.app)?;
    if spec.project != plan.project {
        return Err(DownError::PlanRejected(format!(
            "it is for project {}, stored for {}",
            spec.project, plan.project
        )));
    }
    if spec.delete_data {
        refuse_mid_move(ports, &spec.project, &spec.app).await?;
    }
    let repo = spec_repository(ports.repo, spec)?;
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &DownState::new(ports),
        now,
    )
    .await?;
    let project = &plan.project;
    let app = spec.app.as_str();
    let instance = refuse_live_cloud_sql(ports, project, app, spec.delete_data).await?;
    let observed = observe(ports, project, app, repo, spec.delete_data).await?;
    let decision = decide(project, app, &observed, spec.delete_data)?;
    if with_cloud_sql(decision.changes, instance) != spec.changes {
        return Err(DownError::PlanRejected(format!(
            "its steps are not what `zcd down {app}` plans for the current state; run `zcd down \
             {app}` again"
        )));
    }
    store.remove(id).map_err(ApplyError::Store)?;

    let mut done = Vec::new();
    let mut unchanged = Vec::new();
    let mut later = Vec::new();
    let mut subnet_held = false;
    let mut waiting: Vec<DownChange> = Vec::new();
    for change in &spec.changes {
        let step = spec.describe(change);
        // The network cannot go before its subnet.
        if is_network_step(change) && !waiting.is_empty() {
            later.push(format!("{step} (after the subnet)"));
            waiting.push(change.clone());
            continue;
        }
        match execute(ports, spec, &observed, repo, change, now).await {
            Ok(true) => done.push(step),
            Ok(false) => unchanged.push(step),
            Err(DownError::Read { source, .. })
                if is_network_step(change) && in_use(&source).is_some() =>
            {
                let blocker = in_use(&source).unwrap_or_default();
                subnet_held |=
                    matches!(change, DownChange::DeleteSubnet { .. }) && cloud_run_hold(&blocker);
                later.push(format!("{step} (in use: {blocker})"));
                waiting.push(change.clone());
            }
            Err(err) => {
                return Err(DownError::Interrupted {
                    app: app.to_owned(),
                    step,
                    reason: err.to_string(),
                    done: done_lines(&done),
                    again: if spec.delete_data {
                        format!("zcd down {app} --delete-data={app}")
                    } else {
                        format!("zcd down {app}")
                    },
                });
            }
        }
    }

    let (checks, mut failures) = check_after(ports, spec, &observed, repo, &waiting).await;
    let (remaining, searches) = poll_assets(ports, project, app).await;
    match remaining {
        Ok(left) => {
            for asset in left {
                failures.push(format!(
                    "Asset Search still lists {} ({}) labelled {LABEL_PROJECT}={app} after {searches} \
                     search(es){}",
                    asset.name,
                    asset.asset_type,
                    if handled(&asset) {
                        " (index lag: run `zcd down` again in a few minutes to re-check)"
                    } else {
                        " (zcd down does not delete this type: delete it by hand)"
                    }
                ));
            }
        }
        Err(err) => failures.push(format!("Asset search failed: {err}")),
    }
    if !failures.is_empty() {
        let mut text = String::new();
        for failure in &failures {
            text.push_str("  - ");
            text.push_str(failure);
            text.push('\n');
        }
        return Err(DownError::Unverified {
            app: app.to_owned(),
            done: done_lines(&done),
            failures: text.trim_end().to_owned(),
        });
    }
    Ok(DownApplied {
        project: project.clone(),
        app: app.to_owned(),
        done,
        unchanged,
        later,
        subnet_held,
        checks,
        asset_searches: searches,
    })
}

/// Runs one step; `Ok(false)` when its resource was already gone.
async fn execute(
    ports: DownPorts<'_>,
    spec: &DownSpec,
    observed: &Observed,
    repo: Option<&dyn RepoFiles>,
    change: &DownChange,
    now: SystemTime,
) -> Result<bool, DownError> {
    let project = &spec.project;
    let gone = |result: Result<(), PortError>| match result {
        Ok(()) => Ok(true),
        Err(PortError::NotFound { .. }) => Ok(false),
        Err(err) => Err(DownError::Read {
            what: "the change".into(),
            source: err,
        }),
    };
    match change {
        DownChange::RemoveWifMember {
            policy,
            member,
            roles,
        } => remove_member(ports, project, policy, member, roles).await,
        DownChange::RemoveServiceBinding {
            service,
            role,
            member,
        } => {
            let name = parse_service_name(service)
                .ok_or_else(|| DownError::PlanRejected(format!("`{service}` is not a service")))?;
            gone(
                ports
                    .run
                    .remove_iam_binding(&name, role, &Principal(member.clone()))
                    .await,
            )
        }
        DownChange::DeleteProvider { provider_id } => {
            let name = provider_name(project, provider_id);
            match ports.wif.delete_provider(&name).await {
                // The adapter repeats a DELETE that timed out or got a 5xx. When the first one
                // took effect, the repeat finds the provider deleted and gets
                // FAILED_PRECONDITION: read it back and count a deleted provider as done.
                Err(PortError::FailedPrecondition { message }) => {
                    let deleted = ports
                        .wif
                        .get_provider(&name)
                        .await
                        .map_err(|source| DownError::Read {
                            what: format!("the provider {provider_id} after its deletion"),
                            source,
                        })?
                        .is_none_or(|provider| provider.state == WifState::Deleted);
                    if deleted {
                        Ok(true)
                    } else {
                        gone(Err(PortError::FailedPrecondition { message }))
                    }
                }
                result => gone(result),
            }
        }
        DownChange::RemoveRoutes { site, version, .. } => {
            let routes = AppRoutes::new(&spec.app, &observed.services, &observed.services);
            remove_routes(ports, site, version, &routes).await
        }
        DownChange::DeleteSecret { secret, .. } => gone(
            ports
                .secrets
                .delete_secret(&SecretName {
                    project: project.clone(),
                    secret: secret.clone(),
                })
                .await,
        ),
        DownChange::DeletePackage {
            location,
            repository,
            package,
            ..
        } => gone(
            ports
                .ar
                .delete_package(&repository_name(project, location, repository), package)
                .await,
        ),
        DownChange::DeleteService { service } => {
            let name = parse_service_name(service)
                .ok_or_else(|| DownError::PlanRejected(format!("`{service}` is not a service")))?;
            gone(ports.run.delete_service(&name).await)
        }
        DownChange::DeleteJob { job } => {
            gone(ports.scheduler.delete_job(&job_name(project, job)).await)
        }
        DownChange::DeleteDispatch => gone(
            ports
                .run
                .delete_service(&schedule::dispatch_service(project))
                .await,
        ),
        DownChange::DeleteServiceAccount { account_id } => gone(
            ports
                .iam
                .delete_service_account(&schedule::account(project, account_id))
                .await,
        ),
        DownChange::RemoveTokenReader {
            secret,
            member,
            roles,
        } => remove_token_reader(ports, &secret_name(project, secret), member, roles).await,
        DownChange::RemoveDataAccess { member, roles } => {
            remove_member(ports, project, &PolicyRef::Project, member, roles).await
        }
        DownChange::UnprotectDatabase { .. } => {
            match ports
                .firestore
                .set_delete_protection(project, firestore::DEFAULT_DATABASE, false)
                .await
            {
                Ok(_) => Ok(true),
                Err(err) => gone(Err(err)),
            }
        }
        DownChange::DeleteDatabase { .. } => delete_database(ports, spec).await,
        DownChange::KeepDataDisk {
            zone,
            instance,
            device,
        } => {
            let name = InstanceName {
                project: project.clone(),
                zone: zone.clone(),
                instance: instance.clone(),
            };
            gone(
                ports
                    .compute
                    .set_disk_auto_delete(&name, device, false)
                    .await,
            )
        }
        DownChange::DeleteVm { zone, instance } => {
            let name = InstanceName {
                project: project.clone(),
                zone: zone.clone(),
                instance: instance.clone(),
            };
            // Read again right before: deleting a VM whose data disk has autoDelete on would
            // delete the data, which only --delete-data may.
            let disk = postgres::data_disk_name(&spec.app);
            let found =
                ports
                    .compute
                    .get_instance(&name)
                    .await
                    .map_err(|source| DownError::Read {
                        what: format!("the VM {instance}"),
                        source,
                    })?;
            if !spec.delete_data
                && found.as_ref().is_some_and(|vm| {
                    vm.disks
                        .iter()
                        .any(|attached| attached.disk == disk && attached.auto_delete)
                })
            {
                return Err(DownError::PlanRejected(format!(
                    "the data disk {disk} would be deleted with the VM {instance} (autoDelete is \
                     on); run `zcd down {}` again, which turns it off first",
                    spec.app
                )));
            }
            match ports.compute.set_deletion_protection(&name, false).await {
                Ok(()) => {}
                Err(PortError::NotFound { .. }) => return Ok(false),
                Err(err) => return gone(Err(err)),
            }
            gone(ports.compute.delete_instance(&name).await)
        }
        DownChange::DeleteDataDisk { zone, disk, .. } => {
            gone(ports.compute.delete_disk(project, zone, disk).await)
        }
        DownChange::DeleteAddress { region, address } => {
            gone(ports.compute.delete_address(project, region, address).await)
        }
        DownChange::DeleteFirewall { firewall } => {
            gone(ports.compute.delete_firewall(project, firewall).await)
        }
        DownChange::RemoveVmGrant {
            policy,
            member,
            roles,
        } => remove_member(ports, project, policy, member, roles).await,
        DownChange::DeleteSubnet { region, subnet } => gone(
            ports
                .compute
                .delete_subnetwork(project, region, subnet)
                .await,
        ),
        DownChange::DeleteNetwork { network } => {
            gone(ports.compute.delete_network(project, network).await)
        }
        DownChange::ExportCloudSql { instance } => {
            let name = sql_name(project, instance);
            let number = ports
                .projects
                .get_project(project)
                .await
                .map_err(read(format!("project {project}")))?
                .ok_or_else(|| DownError::Refused {
                    app: spec.app.clone(),
                    reason: format!("project {project} is gone"),
                })?
                .number;
            let at = crate::ks_state::Timestamp::from_system_time(now);
            sql_teardown::export(ports.cloudsql, ports.buckets, &name, number, &spec.app, &at)
                .await
                .map_err(read(format!("the export of Cloud SQL instance {instance}")))?;
            Ok(true)
        }
        DownChange::UnprotectCloudSql { instance } => {
            sql_teardown::unprotect(ports.cloudsql, &sql_name(project, instance))
                .await
                .map_err(read(format!("Cloud SQL instance {instance}")))?;
            Ok(true)
        }
        DownChange::DeleteCloudSql { instance } => {
            sql_teardown::delete(ports.cloudsql, &sql_name(project, instance))
                .await
                .map_err(read(format!("Cloud SQL instance {instance}")))
        }
        DownChange::RemoveSchedule { change } => {
            let repo = repo
                .ok_or_else(|| DownError::Repository("the app's repository is not open".into()))?;
            let set = ChangeSet {
                repository: spec.repository.clone().unwrap_or_default(),
                changes: vec![change.clone()],
            };
            set.apply(repo, &[])
                .map_err(|err| DownError::Repository(err.to_string()))?;
            Ok(true)
        }
    }
}

/// Deletes `(default)`, after reading the data roles again: someone who gained one since the
/// plan may have data in it. When the deletion does not happen, or its outcome is unknown, zcd
/// turns delete protection on (best effort), and the error says which state it is in.
async fn delete_database(ports: DownPorts<'_>, spec: &DownSpec) -> Result<bool, DownError> {
    let project = &spec.project;
    let database = firestore::DEFAULT_DATABASE;
    let own = super::app_account::app_runtime_account(project, &spec.app).member();
    let refusal = match ports.projects.get_iam_policy(project).await {
        Ok(policy) => OtherUsers::of(project, &policy, &own)
            .refusal(project)
            .map(|reason| format!("since the plan was made, {reason}")),
        Err(err) => Some(format!(
            "the IAM policy of {project} could not be read again before the deletion: {err}"
        )),
    };
    // `Some(text)`: settled, not deleted; `None`: unknown (a timeout or a 5xx once the request
    // was sent may still have deleted it).
    let (settled, cause) = match refusal {
        Some(reason) => (true, reason),
        None => match ports.firestore.delete_database(project, database).await {
            Ok(()) => return Ok(true),
            Err(PortError::NotFound { .. }) => return Ok(false),
            Err(err @ (PortError::Unavailable { .. } | PortError::Unsupported { .. })) => {
                (false, err.to_string())
            }
            Err(err) => (true, err.to_string()),
        },
    };
    let protection = match ports
        .firestore
        .set_delete_protection(project, database, true)
        .await
    {
        Ok(_) => "zcd turned its delete protection on".to_owned(),
        // Gone: the deletion went through after all.
        Err(PortError::NotFound { .. }) if !settled => return Ok(true),
        Err(PortError::NotFound { .. }) => return Ok(false),
        Err(err) => format!(
            "its delete protection may be OFF (turning it on failed: {err}); turn it on with {}",
            firestore::protect_command(project)
        ),
    };
    let what = if settled {
        format!("was not deleted: {cause}")
    } else {
        format!(
            "may have been deleted ({cause}); check with `gcloud firestore databases describe \
             --database='{database}' --project {project}`"
        )
    };
    Err(DownError::DatabaseKept(format!(
        "the Firestore database {database} of {project} {what}; {protection}"
    )))
}

async fn remove_member(
    ports: DownPorts<'_>,
    project: &ProjectId,
    policy: &PolicyRef,
    member: &str,
    roles: &[String],
) -> Result<bool, DownError> {
    let what = || format!("the IAM policy of {}", policy.describe(project));
    let principal = Principal(member.to_owned());
    let mut attempt = 1;
    loop {
        let Some(mut current) = read_policy(ports, project, policy)
            .await
            .map_err(read(what()))?
        else {
            return Ok(false);
        };
        let mut changed = false;
        for role in roles {
            changed |= current.remove_member(role, &principal);
        }
        if !changed {
            return Ok(false);
        }
        match write_policy(ports, project, policy, &current).await {
            Ok(()) => return Ok(true),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(read(what())(err)),
        }
    }
}

fn secret_name(project: &ProjectId, secret: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: secret.to_owned(),
    }
}

/// Removes `member` from `roles` on a secret's policy (read-modify-write with its etag, retried
/// on a concurrent change); `Ok(false)` when there was nothing to remove.
async fn remove_token_reader(
    ports: DownPorts<'_>,
    name: &SecretName,
    member: &str,
    roles: &[String],
) -> Result<bool, DownError> {
    let what = || format!("the IAM policy of secret {}", name.secret);
    let principal = Principal(member.to_owned());
    let mut attempt = 1;
    loop {
        let mut policy = match ports.secrets.get_secret_policy(name).await {
            Ok(policy) => policy,
            Err(PortError::NotFound { .. }) => return Ok(false),
            Err(err) => return Err(read(what())(err)),
        };
        let mut changed = false;
        for role in roles {
            changed |= policy.remove_member(role, &principal);
        }
        if !changed {
            return Ok(false);
        }
        match ports.secrets.set_secret_policy(name, &policy).await {
            Ok(_) => return Ok(true),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(read(what())(err)),
        }
    }
}

async fn remove_routes(
    ports: DownPorts<'_>,
    site: &str,
    version: &str,
    routes: &AppRoutes,
) -> Result<bool, DownError> {
    let site_id = SiteId(site.to_owned());
    let changed = |why: &str| DownError::Refused {
        app: routes.app.clone(),
        reason: format!("Hosting site {site} {why} since the plan; run `zcd down` again"),
    };
    let live = ports
        .hosting
        .current_release(&site_id)
        .await
        .map_err(read(format!("the live release of Hosting site {site}")))?;
    let planned = VersionName(version.to_owned());
    match &live {
        Some(release)
            if release.kind != ReleaseKind::SiteDisable
                && release.version.as_ref() == Some(&planned) => {}
        _ => return Err(changed("changed its live release")),
    }
    let config = ports
        .hosting
        .get_version(&planned)
        .await
        .map_err(read(format!("Hosting version {version}")))?
        .ok_or_else(|| changed("lost its live version"))?
        .config;
    let (rest, removed) = without_app_rewrites(&config, routes);
    if removed.is_empty() {
        return Ok(false);
    }
    let created = ports
        .hosting
        .create_version(&site_id, &rest)
        .await
        .map_err(read(format!("a new version of Hosting site {site}")))?;
    ports
        .hosting
        .release(&site_id, &created)
        .await
        .map_err(read(format!("the release of {}", created.0)))?;
    // Read back what is live now.
    let after = ports
        .hosting
        .current_release(&site_id)
        .await
        .map_err(read(format!("the live release of Hosting site {site}")))?;
    if after.and_then(|release| release.version) != Some(created.clone()) {
        return Err(changed("does not serve the new version"));
    }
    Ok(true)
}

/// Explicit checks of every step, including resources the Asset index cannot see by label
/// (packages, rewrites, IAM bindings, the workflow). Returns passed checks and failures.
async fn check_after(
    ports: DownPorts<'_>,
    spec: &DownSpec,
    observed: &Observed,
    repo: Option<&dyn RepoFiles>,
    waiting: &[DownChange],
) -> (Vec<String>, Vec<String>) {
    let project = &spec.project;
    let mut checks = Vec::new();
    let mut failures = Vec::new();
    let existing: Vec<ServiceObs> = match ports.run.list_services(project).await {
        Ok(services) => services
            .into_iter()
            .map(|service| ServiceObs {
                key: service_key(&service.name),
                region: service.name.region.clone(),
                service: service.name.service.clone(),
                app: service.labels.get(LABEL_PROJECT).cloned(),
                image: service.image,
                developers: Vec::new(),
            })
            .collect(),
        Err(err) => {
            failures.push(format!("cannot list the Cloud Run services: {err}"));
            Vec::new()
        }
    };
    let routes = AppRoutes::new(&spec.app, &observed.services, &existing);
    let mut verdict = |ok: Result<bool, PortError>, passed: String, failed: String| match ok {
        Ok(true) => checks.push(passed),
        Ok(false) => failures.push(failed),
        Err(err) => failures.push(format!("cannot check: {failed}: {err}")),
    };
    for change in spec
        .changes
        .iter()
        .filter(|change| !waiting.contains(change))
    {
        match change {
            DownChange::RemoveWifMember {
                policy,
                member,
                roles,
            } => {
                let place = policy.describe(project);
                let result = read_policy(ports, project, policy).await.map(|found| {
                    found.is_none_or(|policy| {
                        roles
                            .iter()
                            .all(|role| !policy.has_member(role, &Principal(member.clone())))
                    })
                });
                verdict(
                    result,
                    format!("{place}: no binding of {member}"),
                    format!("{place} still binds {member}"),
                );
            }
            // The service's IAM policy is deleted with the service (checked below).
            DownChange::RemoveServiceBinding { .. } => {}
            DownChange::DeleteProvider { provider_id } => {
                // A deleted provider stays readable for 30 days: it counts as gone.
                let result = ports
                    .wif
                    .get_provider(&provider_name(project, provider_id))
                    .await
                    .map(|found| found.is_none_or(|p| p.state == WifState::Deleted));
                verdict(
                    result,
                    format!("Workload Identity provider {provider_id}: deleted"),
                    format!("Workload Identity provider {provider_id} is not deleted"),
                );
            }
            DownChange::RemoveRoutes { site, .. } => {
                let result = site_free_of_app_routes(ports, site, &routes).await;
                verdict(
                    result,
                    format!("Hosting site {site}: no route to the app"),
                    format!("Hosting site {site} still routes to the app"),
                );
            }
            DownChange::DeleteSecret { secret, .. } => {
                let name = SecretName {
                    project: project.clone(),
                    secret: secret.clone(),
                };
                verdict(
                    ports.secrets.get_secret(&name).await.map(|s| s.is_none()),
                    format!("secret {secret}: gone"),
                    format!("secret {secret} still exists"),
                );
            }
            DownChange::DeletePackage {
                location,
                repository,
                package,
                ..
            } => {
                let result = match ports
                    .ar
                    .list_images(&repository_name(project, location, repository))
                    .await
                {
                    Ok(images) => Ok(images.iter().all(|image| &image.package != package)),
                    Err(PortError::NotFound { .. }) => Ok(true),
                    Err(err) => Err(err),
                };
                verdict(
                    result,
                    format!("package {package} in {location}/{repository}: gone"),
                    format!("package {package} in {location}/{repository} still has images"),
                );
            }
            DownChange::DeleteService { service } => {
                let result = match parse_service_name(service) {
                    Some(name) => ports.run.get_service(&name).await.map(|s| s.is_none()),
                    None => Ok(false),
                };
                verdict(
                    result,
                    format!("service {}: gone", service_text(service)),
                    format!("service {} still exists", service_text(service)),
                );
            }
            DownChange::RemoveSchedule { change } => {
                let expected = change
                    .after
                    .as_deref()
                    .map(|text| sha256_hex(text.as_bytes()));
                let result = match repo {
                    Some(repo) => repo
                        .read(&change.path)
                        .map(|bytes| bytes.as_deref().map(sha256_hex) == expected)
                        .map_err(|err| PortError::Unavailable {
                            message: err.to_string(),
                        }),
                    None => Ok(false),
                };
                verdict(
                    result,
                    format!("{}: no zcd schedule", change.path),
                    format!("{} does not hold the planned content", change.path),
                );
            }
            DownChange::DeleteJob { job } => {
                let result = match ports.scheduler.get_job(&job_name(project, job)).await {
                    Ok(found) => Ok(found.is_none()),
                    Err(PortError::ServiceDisabled { .. }) => Ok(true),
                    Err(err) => Err(err),
                };
                verdict(
                    result,
                    format!("Cloud Scheduler job {job}: gone"),
                    format!("Cloud Scheduler job {job} still exists"),
                );
            }
            DownChange::DeleteDispatch => {
                let result = ports
                    .run
                    .get_service(&schedule::dispatch_service(project))
                    .await
                    .map(|s| s.is_none());
                verdict(
                    result,
                    format!("service {DISPATCH_SERVICE} ({DISPATCH_REGION}): gone"),
                    format!("service {DISPATCH_SERVICE} ({DISPATCH_REGION}) still exists"),
                );
            }
            DownChange::RemoveTokenReader {
                secret,
                member,
                roles,
            } => {
                let result = match ports
                    .secrets
                    .get_secret_policy(&secret_name(project, secret))
                    .await
                {
                    Ok(policy) => Ok(roles
                        .iter()
                        .all(|role| !policy.has_member(role, &Principal(member.clone())))),
                    Err(PortError::NotFound { .. }) => Ok(true),
                    Err(err) => Err(err),
                };
                verdict(
                    result,
                    format!("secret {secret}: no binding of {member}"),
                    format!("secret {secret} still binds {member}"),
                );
            }
            DownChange::RemoveDataAccess { member, roles } => {
                let result = ports.projects.get_iam_policy(project).await.map(|policy| {
                    roles
                        .iter()
                        .all(|role| !policy.has_member(role, &Principal(member.clone())))
                });
                verdict(
                    result,
                    format!("project {project}: no Firestore role of {member}"),
                    format!("project {project} still grants {member} a Firestore role"),
                );
            }
            DownChange::UnprotectDatabase { .. } => {
                let result = match ports
                    .firestore
                    .get_database(project, firestore::DEFAULT_DATABASE)
                    .await
                {
                    Ok(found) => Ok(found.is_none_or(|database| !database.delete_protection)),
                    Err(PortError::ServiceDisabled { .. }) => Ok(true),
                    Err(err) => Err(err),
                };
                verdict(
                    result,
                    format!("Firestore database {DEFAULT_DATABASE}: delete protection off"),
                    format!("Firestore database {DEFAULT_DATABASE} still has delete protection"),
                );
            }
            DownChange::DeleteDatabase { .. } => {
                let result = match ports
                    .firestore
                    .get_database(project, firestore::DEFAULT_DATABASE)
                    .await
                {
                    Ok(found) => Ok(found.is_none()),
                    Err(PortError::ServiceDisabled { .. }) => Ok(true),
                    Err(err) => Err(err),
                };
                verdict(
                    result,
                    format!("Firestore database {DEFAULT_DATABASE}: deleted"),
                    format!("Firestore database {DEFAULT_DATABASE} still exists"),
                );
            }
            DownChange::DeleteServiceAccount { account_id } => {
                let result = account_gone(ports, project, account_id).await;
                verdict(
                    result,
                    format!("service account {account_id}: gone"),
                    format!("service account {account_id} still exists"),
                );
            }
            DownChange::KeepDataDisk { zone, .. } => {
                let disk = postgres::data_disk_name(&spec.app);
                let result = ports
                    .compute
                    .get_disk(project, zone, &disk)
                    .await
                    .map(|found| found.is_some());
                verdict(
                    result,
                    format!("data disk {disk}: kept"),
                    format!("data disk {disk} is gone although it was to stay"),
                );
            }
            DownChange::DeleteVm { zone, instance } => {
                let name = InstanceName {
                    project: project.clone(),
                    zone: zone.clone(),
                    instance: instance.clone(),
                };
                let result = ports
                    .compute
                    .get_instance(&name)
                    .await
                    .map(|found| found.is_none());
                verdict(
                    result,
                    format!("VM {instance}: gone"),
                    format!("VM {instance} still exists"),
                );
            }
            DownChange::DeleteDataDisk { zone, disk, .. } => {
                let result = ports
                    .compute
                    .get_disk(project, zone, disk)
                    .await
                    .map(|found| found.is_none());
                verdict(
                    result,
                    format!("disk {disk}: gone"),
                    format!("disk {disk} still exists"),
                );
            }
            DownChange::DeleteAddress { region, address } => {
                let result = ports
                    .compute
                    .get_address(project, region, address)
                    .await
                    .map(|found| found.is_none());
                verdict(
                    result,
                    format!("address {address}: released"),
                    format!("address {address} is still reserved"),
                );
            }
            DownChange::DeleteFirewall { firewall } => {
                let result = ports
                    .compute
                    .list_firewalls(project)
                    .await
                    .map(|rules| rules.iter().all(|rule| rule.name != *firewall));
                verdict(
                    result,
                    format!("firewall rule {firewall}: gone"),
                    format!("firewall rule {firewall} still exists"),
                );
            }
            DownChange::RemoveVmGrant {
                policy,
                member,
                roles,
            } => {
                let place = policy.describe(project);
                let result = read_policy(ports, project, policy).await.map(|found| {
                    found.is_none_or(|policy| {
                        roles
                            .iter()
                            .all(|role| !policy.has_member(role, &Principal(member.clone())))
                    })
                });
                verdict(
                    result,
                    format!("{place}: no binding of {member}"),
                    format!("{place} still binds {member}"),
                );
            }
            DownChange::DeleteSubnet { region, subnet } => {
                let result = ports
                    .compute
                    .get_subnetwork(project, region, subnet)
                    .await
                    .map(|found| found.is_none());
                verdict(
                    result,
                    format!("subnet {subnet}: gone"),
                    format!("subnet {subnet} still exists"),
                );
            }
            DownChange::DeleteNetwork { network } => {
                let result = ports
                    .compute
                    .get_network(project, network)
                    .await
                    .map(|found| found.is_none());
                verdict(
                    result,
                    format!("network {network}: gone"),
                    format!("network {network} still exists"),
                );
            }
            DownChange::ExportCloudSql { .. } | DownChange::UnprotectCloudSql { .. } => {}
            DownChange::DeleteCloudSql { instance } => {
                let result = ports
                    .cloudsql
                    .get_instance(&sql_name(project, instance))
                    .await
                    .map(|found| found.is_none());
                verdict(
                    result,
                    format!("Cloud SQL instance {instance}: gone"),
                    format!("Cloud SQL instance {instance} still exists"),
                );
            }
        }
    }
    (checks, failures)
}

fn sql_name(project: &ProjectId, instance: &str) -> SqlInstanceName {
    SqlInstanceName {
        project: project.clone(),
        instance: instance.to_owned(),
    }
}

/// The job `job` in the dispatch region.
fn job_name(project: &ProjectId, job: &str) -> JobName {
    JobName {
        project: project.clone(),
        location: DISPATCH_REGION.to_owned(),
        job: job.to_owned(),
    }
}

async fn site_free_of_app_routes(
    ports: DownPorts<'_>,
    site: &str,
    routes: &AppRoutes,
) -> Result<bool, PortError> {
    let release = ports
        .hosting
        .current_release(&SiteId(site.to_owned()))
        .await?;
    let Some(version) = release.and_then(|release| release.version) else {
        return Ok(false);
    };
    let Some(live) = ports.hosting.get_version(&version).await? else {
        return Ok(false);
    };
    let (_, left) = without_app_rewrites(&live.config, routes);
    Ok(left.is_empty())
}

/// `true` once a read of the deleted service account finds nothing. Right after the deletion IAM
/// can still return the account (verified live: one read right after `zcd down` found it, the
/// next run's did not), so a found account is read again, at most [`ACCOUNT_GONE_ATTEMPTS`]
/// times with [`ACCOUNT_GONE_PAUSE`] in between.
async fn account_gone(
    ports: DownPorts<'_>,
    project: &ProjectId,
    account_id: &str,
) -> Result<bool, PortError> {
    let name = schedule::account(project, account_id);
    let mut reads = 0;
    loop {
        reads += 1;
        let gone = ports.iam.get_service_account(&name).await?.is_none();
        if gone || reads >= ACCOUNT_GONE_ATTEMPTS {
            return Ok(gone);
        }
        let reason = format!(
            "IAM still returns the deleted service account {account_id}; it lags a few \
             seconds, reading again ({reads}/{ACCOUNT_GONE_ATTEMPTS})"
        );
        ports.pause.pause(ACCOUNT_GONE_PAUSE, &reason).await;
    }
}

/// Searches until nothing is labelled for the app, at most [`ASSET_POLL_ATTEMPTS`] times with
/// [`ASSET_POLL_PAUSE`] in between. Stops early when only types zcd down does not delete
/// are left: they will not disappear. Returns what is left and the number of searches.
async fn poll_assets(
    ports: DownPorts<'_>,
    project: &ProjectId,
    app: &str,
) -> (Result<Vec<AssetRef>, PortError>, u32) {
    let mut searches = 0;
    loop {
        searches += 1;
        let found = match labelled_assets(ports.asset, project, app).await {
            Ok(found) => found,
            Err(PortError::Unavailable { .. }) if searches < ASSET_POLL_ATTEMPTS => {
                ports
                    .pause
                    .pause(ASSET_POLL_PAUSE, "Asset Search is unavailable, retrying")
                    .await;
                continue;
            }
            Err(err) => return (Err(err), searches),
        };
        if found.is_empty() || searches >= ASSET_POLL_ATTEMPTS || !found.iter().any(handled) {
            return (Ok(found), searches);
        }
        let reason = format!(
            "Asset Search still lists {} resource(s) labelled {LABEL_PROJECT}={app}; its index \
             lags about 45 s, searching again ({searches}/{ASSET_POLL_ATTEMPTS})",
            found.len()
        );
        ports.pause.pause(ASSET_POLL_PAUSE, &reason).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{HeaderRule, Redirect, RewriteTarget, UrlPattern};

    fn rewrite(glob: &str, service: &str, region: &str) -> Rewrite {
        Rewrite {
            pattern: UrlPattern::Glob(glob.into()),
            target: RewriteTarget::Run {
                service_id: service.into(),
                region: region.into(),
            },
        }
    }

    #[test]
    fn app_rewrites_are_removed_and_everything_else_keeps_its_order() {
        let config = HostingConfig {
            rewrites: vec![
                rewrite("/notes{,/**}", "notes", "europe-west1"),
                rewrite("/blog{,/**}", "blog", "europe-west1"),
                Rewrite {
                    pattern: UrlPattern::Glob("/old".into()),
                    target: RewriteTarget::Path("/index.html".into()),
                },
                rewrite("/blog-preview{,/**}", "blog-preview", "europe-west1"),
                rewrite("/blog-eu{,/**}", "blog", "us-central1"),
                rewrite("/zz{,/**}", "zz", "europe-west1"),
            ],
            redirects: vec![Redirect {
                pattern: UrlPattern::Glob("/blog".into()),
                location: "/blog/".into(),
                status_code: 301,
            }],
            headers: vec![HeaderRule {
                pattern: UrlPattern::Glob("**".into()),
                headers: [("x-a".to_owned(), "1".to_owned())].into(),
            }],
            clean_urls: Some(true),
            trailing_slash: None,
        };
        let merged = remove_service_rewrites(&config, |id, region| {
            region == "europe-west1" && (id == "blog" || id == "blog-preview")
        });
        let RouteEdit::Removed { previous: removed } = &merged.edit else {
            panic!("expected removed rewrites, got {:?}", merged.edit);
        };
        let rest = &merged.config;
        assert_eq!(
            removed.iter().map(describe_rewrite).collect::<Vec<_>>(),
            [
                "glob /blog{,/**} → Cloud Run blog (europe-west1)",
                "glob /blog-preview{,/**} → Cloud Run blog-preview (europe-west1)",
            ]
        );
        assert_eq!(
            rest.rewrites
                .iter()
                .map(describe_rewrite)
                .collect::<Vec<_>>(),
            [
                "glob /notes{,/**} → Cloud Run notes (europe-west1)",
                "glob /old → path /index.html",
                "glob /blog-eu{,/**} → Cloud Run blog (us-central1)",
                "glob /zz{,/**} → Cloud Run zz (europe-west1)",
            ]
        );
        assert_eq!(rest.redirects, config.redirects);
        assert_eq!(rest.headers, config.headers);
        assert_eq!(rest.clean_urls, Some(true));
    }

    #[test]
    fn dangling_rewrites_to_the_app_name_belong_to_the_app_unless_a_foreign_service_has_it() {
        let service = |name: &str, region: &str, app: Option<&str>| ServiceObs {
            key: format!("projects/zcd-home-4f2a1c/locations/{region}/services/{name}"),
            region: region.into(),
            service: name.into(),
            app: app.map(str::to_owned),
            image: None,
            developers: Vec::new(),
        };
        let services = [
            service("blog-worker", "europe-west1", Some("blog")),
            service("blog", "us-central1", None),
        ];
        let routes = AppRoutes::new("blog", &services, &services);
        assert!(routes.is_app("blog-worker", "europe-west1"), "labelled");
        assert!(routes.is_app("blog", "europe-west1"), "dangling app name");
        assert!(
            routes.is_app("blog-preview", "asia-east1"),
            "dangling preview"
        );
        assert!(
            !routes.is_app("blog", "us-central1"),
            "an unlabelled service has it"
        );
        assert!(
            !routes.is_app("blog-worker", "us-central1"),
            "not that region"
        );
        assert!(!routes.is_app("notes", "europe-west1"));
    }

    #[test]
    fn schedule_blocks_between_markers_are_removed() {
        let text = "on:\n  push:\n    branches: [main]\n  # zcd:schedule:begin\n  schedule:\n    \
                    - cron: \"17 2 * * 3\"\n  # zcd:schedule:end\n  workflow_dispatch:\n";
        assert_eq!(
            remove_schedule_block(text),
            ScheduleEdit::Removed(
                "on:\n  push:\n    branches: [main]\n  workflow_dispatch:\n".into()
            )
        );
        assert_eq!(
            remove_schedule_block("on:\n  push:\n"),
            ScheduleEdit::NoSchedule
        );
        assert_eq!(
            remove_schedule_block("on:\n  schedule:\n    - cron: \"0 0 * * *\"\n"),
            ScheduleEdit::Unmarked
        );
        for unbalanced in [
            "  # zcd:schedule:begin\n  schedule:\n",
            "  # zcd:schedule:end\n",
            "# zcd:schedule:begin\n# zcd:schedule:begin\n# zcd:schedule:end\n",
        ] {
            assert_eq!(
                remove_schedule_block(unbalanced),
                ScheduleEdit::Unbalanced,
                "{unbalanced}"
            );
        }
        // CRLF line endings and a last line without a newline survive.
        assert_eq!(
            remove_schedule_block("a\r\n# zcd:schedule:begin\r\nx\r\n# zcd:schedule:end\r\nb"),
            ScheduleEdit::Removed("a\r\nb".into())
        );
    }

    #[test]
    fn artifact_registry_images_are_parsed() {
        let image = |location: &str, repository: &str, package: &str| ArImage {
            location: location.into(),
            project: "zcd-home-4f2a1c".into(),
            repository: repository.into(),
            package: package.into(),
        };
        assert_eq!(
            parse_ar_image("europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:3f2a"),
            Some(image("europe-west1", "zcd-apps", "blog"))
        );
        assert_eq!(
            parse_ar_image(
                "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog/web@sha256:00ff"
            ),
            Some(image("europe-west1", "zcd-apps", "blog/web"))
        );
        assert_eq!(
            parse_ar_image("us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch"),
            Some(image("us-central1", "zcd-system", "killswitch"))
        );
        for other in [
            "docker.io/library/nginx:1.29-alpine",
            "nginx",
            "gcr.io/p/blog:1",
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps",
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/:tag",
            "-docker.pkg.dev/p/r/x",
        ] {
            assert_eq!(parse_ar_image(other), None, "{other}");
        }
    }

    #[test]
    fn wif_members_and_app_names() {
        assert!(is_wif_member(
            "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/\
             zcd-github/attribute.repo_target/Firsak/blog:prod"
        ));
        assert!(is_wif_member(
            "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/\
             subject/x"
        ));
        for other in [
            "user:me@example.com",
            "serviceAccount:zcd-run@p.iam.gserviceaccount.com",
            "allUsers",
            "principalSet://iam.googleapis.com/locations/global/workforcePools/p/group/g",
        ] {
            assert!(!is_wif_member(other), "{other}");
        }
        for ok in ["blog", "a", "my-blog", &"a".repeat(39)] {
            assert!(check_app(ok).is_ok(), "{ok}");
        }
        for bad in ["", "Blog", "1blog", "blog_x", &"a".repeat(40), "../x"] {
            assert!(
                matches!(check_app(bad), Err(DownError::InvalidApp(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn plan_bodies_round_trip_through_canonical_json() {
        let spec = DownSpec {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            app: "blog".into(),
            repository: None,
            delete_data: false,
            changes: vec![
                DownChange::RemoveWifMember {
                    policy: PolicyRef::DistBucket {
                        bucket: "zcd-dist-1".into(),
                    },
                    member: "principalSet://x".into(),
                    roles: vec!["roles/storage.objectViewer".into()],
                },
                DownChange::RemoveWifMember {
                    policy: PolicyRef::RunServiceAccount,
                    member: "principalSet://x".into(),
                    roles: vec!["roles/iam.serviceAccountUser".into()],
                },
                DownChange::DeleteService {
                    service: "projects/zcd-home-4f2a1c/locations/europe-west1/services/blog".into(),
                },
            ],
        };
        let body = PlanBody::Down(Box::new(spec));
        let json = crate::plan::canonical_json(&body).expect("encodes");
        assert!(json.contains(r#""kind":"down""#), "{json}");
        assert!(json.contains(r#""kind":"run-service-account""#), "{json}");
        let back: PlanBody = serde_json::from_str(&json).expect("decodes");
        assert_eq!(back, body);
    }
}
