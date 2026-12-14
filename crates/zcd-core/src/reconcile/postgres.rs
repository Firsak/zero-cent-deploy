//! `zcd postgres init`: the Postgres of an `api-postgres-micro` app on a free e2-micro VM in
//! `us-central1`, reached by the Cloud Run service through Direct VPC egress.
//!
//! **Why a command of its own.** Creating the VM and its data disk is spend-free only while the
//! VM is the billing account's one free e2-micro and the disks stay inside the free 30 GB-month
//! of pd-standard, and zcd sees only zcd projects. That is a person's decision with an explicit
//! consent (`--accept-free-tier-vm`), never part of a deploy: CI never creates it.
//!
//! **Steps**, in order (each only when needed; [`vm`] has the names):
//! 1. the Compute Engine API;
//! 2. the zcd network (custom mode) and its /24 subnet in `us-central1` with Private Google
//!    Access, shared by every `api-postgres-micro` app of the project; a network or subnet of
//!    that name that is not zcd's is refused;
//! 3. the app's firewall rule: TCP 5432 only from the zcd subnet, only to the VM's network tag.
//!    Nothing else is opened (no SSH, never `0.0.0.0/0`). Ingress rules cannot tell Cloud Run
//!    services apart (no network tags or service identity for Direct VPC egress), and any
//!    service of the project can be attached to the subnet: in a shared project another app's
//!    service could reach port 5432, so the random password is the guard and `--isolated` gives
//!    the database a project of its own. No Cloud NAT and no external IP: the VM needs neither;
//! 4. a reserved static internal address for the VM (a stable connection string);
//! 5. the app's own runtime account ([`super::app_account`]), which the kill switch may act as;
//! 6. the VM's own account `zcd-db-<hash>`, with `artifactregistry.reader` on `zcd-system` and
//!    `logging.logWriter` on the project (never the default compute account, which is editor);
//! 7. a copy of the official `postgres:17-alpine` image in `zcd-system` (`us-central1`), built
//!    `FROM` the digest the tag points at when the plan is made: the VM has no internet access
//!    and pulls through Private Google Access. A copy that is already there is reused; a VM keeps
//!    the image it was created with;
//! 8. two secrets, each with exactly one version that is the newest: the Postgres password
//!    (random, drawn at apply time, never printed; only the VM's account reads it) and the app's
//!    `DATABASE_URL` (`postgres://app:<password>@<address>:5432/app`; only the app's own runtime
//!    account reads it). The role `app` owns the app's database and is no superuser; the
//!    superuser has no password, so it is reachable only inside the VM. New credentials while
//!    the VM runs restart it (also when an earlier restart did not happen: the VM started before
//!    the newest password), and the VM sets the role's password from the secret at every start;
//! 9. the VM: e2-micro, Container-Optimized OS with a cloud-init start-up
//!    ([`vm::render_cloud_init`]), no access config, pd-standard boot disk of 10 GB, a separate
//!    pd-standard data disk (10 GB unless `--disk-size`; boot and data together at most 30 GB)
//!    that outlives the VM (`autoDelete` off, restored when it was turned on), shielded VM,
//!    deletion protection. A data disk `zcd down` kept is attached again and formatted only
//!    when it was never attached (it holds no data). The start-up configuration of an existing
//!    VM whose revision ([`STARTUP_REVISION`]) is missing or older is rewritten with
//!    `instances.setMetadata`, which changes only its `user-data` item, the revision and when it
//!    was written; a running VM is then stopped and started (a graceful shutdown and a fresh
//!    boot, so no packet filter rule of the old configuration stays loaded), a VM that is not
//!    running gets it at its next start. A restart an earlier apply did not finish is repaired:
//!    a running VM that has not booted since the configuration was written is restarted, a VM
//!    that zcd's own restart stopped (label `zcd-pg-restarting`) is started, unless the kill
//!    switch tripped. Both marks hold the VM's own `lastStartTimestamp`, compared only for
//!    equality, never with zcd's clock. A restart needs the kill-switch guard of `zcd deploy`
//!    to be clear before zcd stops anything. The data disk is never touched. The VM keeps its
//!    Postgres image (see `startup_decision`).
//!
//! **One free e2-micro and 30 GB per billing account.** Before it plans (and again right before
//! it creates) the VM, zcd reads the VMs and disks of every zcd project on the same billing
//! account: a running e2-micro there, a VM in this project, or more than 30 GB of pd-standard
//! refuse the plan; stopped e2-micros are named in the warning.
//!
//! **0 changes** when all of that is in place. The plan's digest covers every observation, so
//! `zcd apply` refuses a plan made against another state.

mod vm;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use vm::*;

use super::app_account::{
    app_runtime_account, create_app_account, is_apps_account, killswitch_member,
};
use crate::ks_guard::{InvalidReason, MirrorSource, Verdict, check_human};
use crate::ks_state::{HardStopMode, LABEL_HARD_STOP};
use crate::manifest::{Manifest, Recipe};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, sha256_hex, store_plan, verify_for_apply,
};
use crate::ports::{
    Annotations, ArApi, BillingAccountId, BillingApi, BuildContext, BuildFile, ComputeApi,
    DataDisk, DockerImageRef, FirewallAllow, IamApi, IamBinding, IamPolicy, ImageBuilder,
    ImageRegistry, InstanceName, InstanceStatus, NewDiskSpec, NewFirewall, NewInstance,
    NewInternalAddress, NewSubnetwork, PortError, Principal, ProjectId, ProjectNumber,
    ProjectState, ProjectsApi, RunApi, SecretName, SecretValue, SecretVersionName,
    SecretVersionState, SecretsApi, ServiceUsageApi, StateStore, is_image_digest,
};
use crate::preview::PasswordSource;
use crate::reconcile::deploy::isolation_mismatch;
use crate::reconcile::down::check_app;
use crate::reconcile::init::{
    DEFAULT_REGION, HOST_ISOLATED, HOST_SHARED, LABEL_APP, LABEL_HOST, LABEL_REGION, ROLE_SA_USER,
    names_new_account,
};
use crate::reconcile::neon::{
    ANNOTATION_FINGERPRINT, database_labels, database_secret, database_secret_app,
};
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;
use crate::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, Pause};

/// What only the app's own account may do (its description).
const ACCOUNT_PURPOSE: &str = "the only account that may read its Postgres connection string";
/// OAuth scope of the VM's account: IAM decides.
const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// How often a policy write is retried after a concurrent change (etag).
const IAM_ATTEMPTS: u32 = 3;
/// Writes of the VM's metadata: the first, and one more after a concurrent change.
const METADATA_ATTEMPTS: u32 = 2;
/// Attempts while a just-enabled API still answers `SERVICE_DISABLED`.
const API_ATTEMPTS: u32 = 10;
/// Pause between those attempts: at most 9 pauses, 180 s.
const API_PAUSE: Duration = Duration::from_secs(20);
/// Reads of the kill-switch guard after zcd stopped the VM, while it cannot be read.
const GUARD_ATTEMPTS: u32 = 3;
/// Pause between those reads.
const GUARD_PAUSE: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------------------
// Inputs, plan and results
// ---------------------------------------------------------------------------------------------

/// The ports `zcd postgres init` uses.
#[derive(Clone, Copy)]
pub struct PostgresPorts<'a> {
    /// The project's labels and IAM policy (the VM's log writing).
    pub projects: &'a dyn ProjectsApi,
    /// The Compute Engine API.
    pub service_usage: &'a dyn ServiceUsageApi,
    /// The app's own account, the VM's account and who may act as them.
    pub iam: &'a dyn IamApi,
    pub compute: &'a dyn ComputeApi,
    /// `zcd-system`: the copy of the Postgres image and who may read it.
    pub ar: &'a dyn ArApi,
    pub secrets: &'a dyn SecretsApi,
    /// The tag of the official image (read when a copy is needed).
    pub registry: &'a dyn ImageRegistry,
    /// Builds and pushes the copy (local docker).
    pub builder: &'a dyn ImageBuilder,
    /// Draws the Postgres password at apply time.
    pub passwords: &'a dyn PasswordSource,
    /// Waits while a just-created account or a just-enabled API propagates.
    pub pause: &'a dyn Pause,
    /// The billing account of this project and of the other zcd projects (the free allowance is
    /// per billing account).
    pub billing: &'a dyn BillingApi,
    /// The kill-switch state object and, next, its service with the `zcd-ks-level` mirror: zcd
    /// starts a VM its own restart stopped only while the guard `zcd deploy` uses allows it.
    pub objects: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
}

/// What `zcd postgres init` was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresRequest {
    /// The zcd project (`--project`, else `project` in zcd.toml).
    pub project: ProjectId,
    pub manifest: Manifest,
    /// `--accept-free-tier-vm`: consent to the VM and its data disk.
    pub accept_free_tier_vm: bool,
    /// `--disk-size <GB>`: size of a new data disk.
    pub disk_size_gb: Option<u64>,
}

/// One change of a Postgres plan, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PostgresChange {
    /// Enables the Compute Engine API.
    EnableCompute,
    /// Creates the zcd network.
    CreateNetwork,
    /// Creates the zcd subnet.
    CreateSubnet,
    /// Turns Private Google Access of the zcd subnet on.
    EnablePrivateAccess,
    /// Creates the app's firewall rule.
    CreateFirewall,
    /// Puts zcd's firewall rule of the app back into shape (`firewalls.patch`).
    UpdateFirewall,
    /// Reserves the VM's internal address.
    ReserveAddress,
    /// Creates the app's own runtime account.
    CreateAccount,
    /// Lets the kill switch act as that account.
    AllowKillSwitch,
    /// Creates the VM's account.
    CreateVmAccount,
    /// Lets the VM's account read `zcd-system`.
    GrantImageRead,
    /// Lets the VM's account write logs.
    GrantLogWrite,
    /// Copies the official image, pinned by `source` (`sha256:...`), into `zcd-system` as `tag`.
    CopyImage { source: String, tag: String },
    /// Creates the password secret.
    CreatePasswordSecret,
    /// Sets the password secret's policy to the VM's account only.
    RestrictPasswordSecret,
    /// Creates the connection-string secret.
    CreateUrlSecret,
    /// Sets the connection-string secret's policy to the app's own account only.
    RestrictUrlSecret,
    /// Draws a password, stores it and the connection string as the newest versions, and
    /// destroys these older versions.
    StoreCredentials {
        password_versions: Vec<String>,
        url_versions: Vec<String>,
    },
    /// Creates the VM with a new data disk of `data_disk_gb`, or with the kept one (`reuse`).
    CreateVm { data_disk_gb: u64, reuse: bool },
    /// Turns deletion protection of the VM on.
    ProtectVm,
    /// Turns `autoDelete` of the data disk off again: deleting the VM must never take it.
    KeepDataDisk,
    /// Replaces the VM's start-up configuration (the `user-data` metadata item) with the one
    /// this zcd renders for `image`, and records its revision and when it was written, keeping
    /// every other metadata item. `previous_image` is the image the old configuration ran, when
    /// it is another one (of the same major version). `same_text`: the text already is this
    /// zcd's, only the revision is missing: nothing else is written and no restart follows.
    UpdateStartup {
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_image: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        same_text: bool,
    },
    /// Stops and starts the VM, so Postgres takes the new password and the VM boots with its
    /// newest start-up configuration.
    RestartVm,
    /// Starts the VM that an earlier restart by zcd stopped and did not start (label
    /// `zcd-pg-restarting`).
    StartVm,
    /// Removes the label `zcd-pg-restarting` once the restart it marks is over.
    ClearRestartMark,
}

/// Body of a Postgres plan (`PlanBody::PostgresInit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresSpec {
    pub project: ProjectId,
    pub app: String,
    /// `isolated` in zcd.toml: the project must be the shared host, or the app's own project.
    pub isolated: bool,
    /// Size of the data disk the VM gets (an existing one keeps its size).
    pub data_disk_gb: u64,
    /// `--disk-size`, when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_gb: Option<u64>,
    /// `--accept-free-tier-vm`, when the plan needed it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accepted_free_tier_vm: bool,
    /// The image tag in `zcd-system` a new VM runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_tag: Option<String>,
    /// The project region when it is not `us-central1`: the app's images are pulled from there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images_region: Option<String>,
    /// Why the older start-up configuration of the VM is left as it is (zcd cannot rule out
    /// another Postgres major version); part of the plan's warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_warning: Option<String>,
    pub changes: Vec<PostgresChange>,
}

impl PostgresSpec {
    /// One line per change, for plans and errors.
    pub fn describe(&self, change: &PostgresChange) -> String {
        let project = &self.project;
        let app = &self.app;
        match change {
            PostgresChange::EnableCompute => format!("enable {COMPUTE_API} in {project}"),
            PostgresChange::CreateNetwork => format!(
                "create the VPC network {NETWORK} (custom mode, no automatic subnets), shared by \
                 the api-postgres-micro apps of {project}"
            ),
            PostgresChange::CreateSubnet => format!(
                "create the subnet {SUBNET} ({SUBNET_RANGE}) in {POSTGRES_REGION} with Private \
                 Google Access: the database VMs and the services' Direct VPC egress use it"
            ),
            PostgresChange::EnablePrivateAccess => format!(
                "turn on Private Google Access of the subnet {SUBNET}: without it the VM can \
                 neither pull its image nor read its password"
            ),
            PostgresChange::CreateFirewall => format!(
                "create the firewall rule {}: TCP {POSTGRES_PORT} only from the subnet \
                 {SUBNET_RANGE} to the VM (tag {}); nothing else is opened",
                firewall_name(app),
                network_tag(app)
            ),
            PostgresChange::UpdateFirewall => format!(
                "patch zcd's firewall rule {} back to TCP {POSTGRES_PORT} only from \
                 {SUBNET_RANGE} to tag {} (it differs from what zcd makes)",
                firewall_name(app),
                network_tag(app)
            ),
            PostgresChange::ReserveAddress => format!(
                "reserve the internal address {} in {SUBNET} for the VM (a stable connection \
                 string; never an external address)",
                address_name(app)
            ),
            PostgresChange::CreateAccount => format!(
                "create the service account {} (\"zcd runtime of {app}\"): the app's own runtime \
                 account, the only one that reads the connection string",
                app_runtime_account(project, app).email()
            ),
            PostgresChange::AllowKillSwitch => format!(
                "let the kill switch {} act as {} ({ROLE_SA_USER}): it closes the service by \
                 changing its ingress",
                killswitch_member(project)
                    .0
                    .trim_start_matches("serviceAccount:"),
                app_runtime_account(project, app).email()
            ),
            PostgresChange::CreateVmAccount => format!(
                "create the service account {} (\"zcd database VM of {app}\"): the VM's own \
                 identity, not the default compute account",
                vm_account(project, app).email()
            ),
            PostgresChange::GrantImageRead => format!(
                "grant {ROLE_AR_READER} on the Artifact Registry repository \
                 {POSTGRES_REGION}/zcd-system to {}",
                vm_account(project, app).email()
            ),
            PostgresChange::GrantLogWrite => format!(
                "grant {ROLE_LOG_WRITER} on project {project} to {} (the VM's logs)",
                vm_account(project, app).email()
            ),
            PostgresChange::CopyImage { source, tag } => format!(
                "copy {POSTGRES_REGISTRY}/{POSTGRES_REPOSITORY}:{POSTGRES_TAG}@{source} into \
                 {}/{project}/zcd-system/{POSTGRES_PACKAGE}:{tag} (docker buildx; the VM has no \
                 internet access)",
                registry_host()
            ),
            PostgresChange::CreatePasswordSecret => format!(
                "create the secret {} (labels zcd-project={app}, zcd-purpose={PURPOSE_PASSWORD})",
                password_secret_id(app)
            ),
            PostgresChange::RestrictPasswordSecret => format!(
                "set the policy of secret {} to exactly one binding: {ROLE_SECRET_ACCESSOR} for \
                 {}",
                password_secret_id(app),
                vm_account(project, app).email()
            ),
            PostgresChange::CreateUrlSecret => format!(
                "create the secret {} (labels zcd-project={app}, zcd-purpose=database-url)",
                database_secret(project, app).secret
            ),
            PostgresChange::RestrictUrlSecret => format!(
                "set the policy of secret {} to exactly one binding: {ROLE_SECRET_ACCESSOR} for \
                 {}",
                database_secret(project, app).secret,
                app_runtime_account(project, app).email()
            ),
            PostgresChange::StoreCredentials {
                password_versions,
                url_versions,
            } => {
                let mut text = format!(
                    "draw a new Postgres password (never printed) and store it in {} and the \
                     connection string postgres://{DB_USER}:***@<address>:{POSTGRES_PORT}/{DB_NAME} \
                     in {}, one new version each",
                    password_secret_id(app),
                    database_secret(project, app).secret
                );
                let old = password_versions.len() + url_versions.len();
                if old > 0 {
                    let _ = write!(text, "; then destroy the {old} older version(s)");
                }
                text
            }
            PostgresChange::CreateVm {
                data_disk_gb,
                reuse,
            } => format!(
                "create the VM {} ({MACHINE_TYPE}, {POSTGRES_ZONE}, Container-Optimized OS, no \
                 external address, runs as {}, deletion protection on) with a {BOOT_DISK_GB} GB \
                 {DISK_TYPE} boot disk and {}",
                vm_name(app),
                vm_account(project, app).email(),
                if *reuse {
                    format!(
                        "the kept data disk {} ({data_disk_gb} GB, its data stays)",
                        data_disk_name(app)
                    )
                } else {
                    format!(
                        "a new {data_disk_gb} GB {DISK_TYPE} data disk {} that outlives the VM",
                        data_disk_name(app)
                    )
                }
            ),
            PostgresChange::ProtectVm => {
                format!("turn on deletion protection of the VM {}", vm_name(app))
            }
            PostgresChange::KeepDataDisk => format!(
                "turn off autoDelete of the data disk {} on the VM {}: deleting the VM must never \
                 delete the data",
                data_disk_name(app),
                vm_name(app)
            ),
            PostgresChange::UpdateStartup {
                image,
                previous_image,
                same_text,
            } => {
                if *same_text {
                    return format!(
                        "record revision {STARTUP_REVISION} of the start-up configuration on the \
                         VM {}: its text already is the one this version of zcd makes (no \
                         restart)",
                        vm_name(app)
                    );
                }
                let mut text = format!(
                    "update the start-up configuration (cloud-init user-data) of the VM {} to \
                     revision {STARTUP_REVISION}, the one this version of zcd makes; every other \
                     metadata item stays, and the data disk is not touched",
                    vm_name(app)
                );
                match previous_image {
                    Some(previous) => {
                        let _ = write!(
                            text,
                            "; its Postgres image changes from {previous} to {image} (the same \
                             major version)"
                        );
                    }
                    None => text.push_str("; the VM keeps its Postgres image"),
                }
                text
            }
            PostgresChange::RestartVm => {
                let password = self
                    .changes
                    .iter()
                    .any(|change| matches!(change, PostgresChange::StoreCredentials { .. }));
                let why = match (self.rewrites_startup(), password) {
                    (true, true) => {
                        "Postgres takes the newest password and the VM boots with its new \
                         start-up configuration"
                    }
                    (true, false) => "it boots with its new start-up configuration",
                    (false, true) => "Postgres takes the newest password",
                    (false, false) => {
                        "it runs with the newest password and start-up configuration: it has not \
                         started since zcd last wrote them (a restart an earlier apply did not \
                         finish)"
                    }
                };
                format!(
                    "stop and start the VM {} so {why} (a short outage)",
                    vm_name(app)
                )
            }
            PostgresChange::StartVm => format!(
                "start the VM {} again: an earlier restart by zcd stopped it and did not start it",
                vm_name(app)
            ),
            PostgresChange::ClearRestartMark => format!(
                "remove the label {LABEL_RESTARTING} from the VM {}: the restart by zcd it marks \
                 is over",
                vm_name(app)
            ),
        }
    }

    /// `true` when the plan rewrites the start-up configuration of the existing VM (not only
    /// its revision).
    fn rewrites_startup(&self) -> bool {
        self.changes.iter().any(|change| {
            matches!(
                change,
                PostgresChange::UpdateStartup {
                    same_text: false,
                    ..
                }
            )
        })
    }

    /// `true` when the plan creates the VM (and so needs the consent).
    pub fn creates_vm(&self) -> bool {
        self.changes
            .iter()
            .any(|change| matches!(change, PostgresChange::CreateVm { .. }))
    }

    /// The warning of the plan's outline (`zcd plan show`, the approval dialog).
    pub fn outline_warning(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.creates_vm() {
            parts.push(format!(
                "creates the e2-micro VM {} and {} GB of pd-standard disks: free only while it is \
                 the billing account's one free e2-micro and its disks stay within 30 GB \
                 (another project on the same billing account may already use them; zcd sees \
                 only zcd projects)",
                vm_name(&self.app),
                BOOT_DISK_GB + self.data_disk_gb
            ));
        }
        let restarts = self.changes.contains(&PostgresChange::RestartVm);
        let starts = self.changes.contains(&PostgresChange::StartVm);
        if self.rewrites_startup() {
            parts.push(format!(
                "updates the start-up configuration of the VM {} (its data disk is not touched){}",
                vm_name(&self.app),
                if restarts || starts {
                    ""
                } else {
                    "; the VM is not running, so the new configuration applies at its next start \
                     (`zcd revive` or a manual start)"
                }
            ));
        }
        if let Some(warning) = &self.startup_warning {
            parts.push(warning.clone());
        }
        if restarts {
            parts.push(format!(
                "restarts the VM {}: Postgres is unreachable for a minute or two",
                vm_name(&self.app)
            ));
        }
        if starts {
            parts.push(format!(
                "starts the VM {} again, which an earlier restart by zcd stopped",
                vm_name(&self.app)
            ));
        }
        if let Some(region) = &self.images_region {
            parts.push(format!(
                "the project's services region is {region}: this app's service runs in \
                 {POSTGRES_REGION} next to its VM and pulls its images from {region}, a transfer \
                 Google may bill (not verified; see Google's Artifact Registry pricing page). A \
                 project of its own avoids it: `zcd init --isolated {} --region {POSTGRES_REGION}`",
                self.app
            ));
        }
        (!parts.is_empty()).then(|| format!("{}.", parts.join("; ")))
    }
}

/// Result of [`plan_postgres_init`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostgresPlan {
    /// Everything is in place: no plan.
    UpToDate {
        spec: PostgresSpec,
        notes: Vec<String>,
    },
    /// A stored plan for `zcd apply`.
    Planned {
        spec: PostgresSpec,
        /// Printed with the plan, not part of its id.
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// What a successful [`apply_postgres_init`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresApplied {
    pub project: ProjectId,
    pub app: String,
    /// The VM's internal address, when known.
    pub address: Option<String>,
    /// Executed steps, in order.
    pub done: Vec<String>,
    /// What a step found changed and left alone (a restart of a VM stopped meanwhile).
    pub notes: Vec<String>,
    /// Why the used plan file could not be deleted, when it could not (the apply itself ran).
    pub plan_left: Option<String>,
}

/// Why `zcd postgres init` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum PostgresError {
    #[error(
        "zcd postgres init sets up the database VM of the api-postgres-micro recipe, but zcd.toml \
         says recipe = \"{recipe}\". Set recipe = \"api-postgres-micro\" if this app keeps its \
         data in Postgres on a VM"
    )]
    NotApiPostgresMicro { recipe: Recipe },
    #[error("{0}")]
    Invalid(String),
    #[error("project {project} does not exist or you cannot see it")]
    ProjectMissing { project: ProjectId },
    #[error(
        "project {project} is not a zcd project (no {LABEL_HOST}={HOST_SHARED}|{HOST_ISOLATED} \
         label): run `zcd init` first"
    )]
    NotZcdProject { project: ProjectId },
    #[error("{app} does not belong in project {project}: {detail}")]
    WrongProject {
        project: ProjectId,
        app: String,
        detail: String,
    },
    /// A resource with zcd's name exists but is not zcd's (or not what zcd makes).
    #[error(
        "{what} {name} exists in {project} but is not zcd's: {detail}. zcd does not use or \
         change it. Rename or delete it if nothing needs it, then run `zcd postgres init` \
         again. Nothing was changed"
    )]
    Foreign {
        project: ProjectId,
        what: &'static str,
        name: String,
        detail: String,
    },
    /// zcd's VM of the app differs from what zcd makes.
    #[error(
        "the VM {vm} is zcd's but {detail}; zcd does not repair a database VM in place. To \
         recreate it, run `zcd down {app}` (the data disk stays) and then `zcd postgres init` \
         again: it attaches the kept disk. Nothing was changed"
    )]
    VmDrift {
        vm: String,
        app: String,
        detail: String,
    },
    /// The data disk is attached to another VM.
    #[error(
        "the data disk {disk} is attached to {users}; zcd attaches it only to the VM of {app}. \
         Nothing was changed"
    )]
    DiskInUse {
        disk: String,
        app: String,
        users: String,
    },
    /// The project already has a VM: a second e2-micro is billed.
    #[error(
        "project {project} already has the VM(s) {others}. Only one e2-micro per billing account \
         is free, so a second database VM would be billed; zcd creates one only in a project \
         without VMs. Give the app a project of its own whose billing account runs no other VM \
         (`zcd init --isolated {app} --region us-central1`), or use the api-neon or api-firestore \
         recipe. Nothing was changed"
    )]
    SecondVm {
        project: ProjectId,
        app: String,
        others: String,
    },
    /// Another zcd project on the same billing account runs an e2-micro: it uses the free one.
    #[error(
        "the billing account of {project} already runs the e2-micro VM(s) {others} in other zcd \
         projects. Only one e2-micro per billing account is free, so this database VM would be \
         billed. Stop or delete that VM, move this app to a project on another billing account, \
         or use the api-neon or api-firestore recipe. Nothing was changed"
    )]
    AccountVm { project: ProjectId, others: String },
    /// The disks would exceed the free 30 GB-month of the billing account.
    #[error(
        "the VM's disks ({BOOT_DISK_GB} GB boot + {data} GB data) and the other pd-standard disks \
         on the billing account of {project} ({other} GB: {where_}) make {total} GB, more than \
         the {FREE_DISK_GB} GB of pd-standard the free tier covers per billing account. Choose a \
         smaller --disk-size (at least {MIN_DATA_DISK_GB}) or delete unused disks. Nothing was \
         changed"
    )]
    DiskBudget {
        project: ProjectId,
        data: u64,
        other: u64,
        total: u64,
        /// The projects whose disks count, with their GB.
        where_: String,
    },
    /// The plan creates the VM and `--accept-free-tier-vm` is missing.
    #[error(
        "warning: this creates the e2-micro VM {vm} in {zone} with {disks} GB of pd-standard \
         disks ({BOOT_DISK_GB} GB boot, {data} GB data). Google's free tier covers one e2-micro \
         per billing account and month in us-west1, us-central1 or us-east1 and 30 GB-month of \
         pd-standard; a second e2-micro on the billing account, or more disk, is billed. zcd sees \
         only zcd projects: if another project on the same billing account already runs an \
         e2-micro, this one costs money.{stopped}\nIf this is the billing account's only free VM, \
         run the command again with: --accept-free-tier-vm\nNothing was changed"
    )]
    NeedsConsent {
        vm: String,
        zone: &'static str,
        disks: u64,
        data: u64,
        /// The stopped e2-micros of other zcd projects on the billing account, as a sentence
        /// (empty when there are none).
        stopped: String,
    },
    /// `zcd init` has not made `zcd-system` (it holds the copy of the image).
    #[error(
        "project {project} has no Artifact Registry repository zcd-system in {POSTGRES_REGION} \
         (zcd init makes it): run `zcd init` first. Nothing was changed"
    )]
    NoSystemRepository { project: ProjectId },
    #[error("cannot read {what}: {source}")]
    Read { what: String, source: PortError },
    /// Another zcd project on the billing account could not be read: its VMs and disks count
    /// toward the free tier.
    #[error(
        "cannot read the VMs and disks of {other}, another zcd project on the billing account of \
         {project} ({source}). Its e2-micros and pd-standard disks count toward the free tier of \
         the billing account, so zcd does not plan the VM without them. Get read access to {other} \
         (Compute Engine and its billing info), or move {other} to another billing account or \
         delete it, then run `zcd postgres init` again. Nothing was changed"
    )]
    AccountUnreadable {
        project: ProjectId,
        other: ProjectId,
        source: PortError,
    },
    #[error(
        "plan {id} no longer matches what `zcd postgres init` plans for the live state (edited \
         plan file, a new upstream image, or a change the digest does not cover); run the command \
         again"
    )]
    PlanMismatch { id: PlanId },
    #[error("step `{step}` failed: {source}{}", done_text(.done))]
    StepFailed {
        step: String,
        done: Vec<String>,
        source: PortError,
    },
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

fn done_text(done: &[String]) -> String {
    if done.is_empty() {
        "\nnothing was changed before it".to_owned()
    } else {
        let mut out = "\ndone before it:".to_owned();
        for line in done {
            let _ = write!(out, "\n  - {line}");
        }
        out
    }
}

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> PostgresError {
    let what = what.into();
    move |source| PostgresError::Read { what, source }
}

// ---------------------------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct NetworkObs {
    zcd: bool,
    auto_subnets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SubnetObs {
    zcd: bool,
    network: String,
    range: String,
    private_access: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FirewallObs {
    zcd: bool,
    /// Exactly the rule zcd makes.
    exact: bool,
    /// A patch can make it so: same network, ingress, no `denied` entries.
    patchable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AddressObs {
    zcd: bool,
    internal: bool,
    subnet: String,
    ip: Option<String>,
    users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ImageObs {
    tag: String,
    digest: String,
    uploaded_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SecretObs {
    zcd: bool,
    /// Version number and state (`enabled`, `disabled`, `destroyed`), by number.
    versions: Vec<(u64, String)>,
    /// The policy is exactly `secretAccessor` for the wanted account.
    exact_access: bool,
    /// zcd's annotations (connection-string secret).
    annotations: BTreeMap<String, String>,
    /// When the newest version was added (seconds since the epoch), if known.
    newest_created_secs: Option<u64>,
}

impl SecretObs {
    /// The number of the newest version when it is the only enabled one.
    fn only_newest_enabled(&self) -> Option<u64> {
        let enabled: Vec<u64> = self
            .versions
            .iter()
            .filter(|(_, state)| state == "enabled")
            .map(|(number, _)| *number)
            .collect();
        let newest = self.versions.iter().map(|(number, _)| *number).max()?;
        (enabled == [newest]).then_some(newest)
    }

    /// Versions still active (enabled or disabled): the ones a new version replaces.
    fn active(&self) -> Vec<String> {
        self.versions
            .iter()
            .filter(|(_, state)| state != "destroyed")
            .map(|(number, _)| number.to_string())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct VmObs {
    zcd: bool,
    status: String,
    machine_type: String,
    external: bool,
    accounts: Vec<String>,
    network: String,
    subnetwork: String,
    network_ip: Option<String>,
    data_attached: bool,
    /// The data disk is deleted with the VM (`autoDelete`): zcd turns that off again.
    data_auto_delete: bool,
    deletion_protection: bool,
    /// The image zcd recorded at the VM's creation (`zcd-postgres-image`).
    image: Option<String>,
    /// When the VM last started (seconds since the epoch), if known.
    last_start_secs: Option<u64>,
    /// SHA-256 of its start-up configuration (`user-data`), `None` without one.
    user_data_sha256: Option<String>,
    /// That configuration, in the digest through its hash; read only when a decision needs it.
    #[serde(skip)]
    user_data: Option<String>,
    /// [`STARTUP_REVISION`] of that configuration (`zcd-pg-startup-revision`); `None` when the
    /// item is missing or not a number (a VM made by an older zcd).
    startup_revision: Option<u32>,
    /// The VM's `lastStartTimestamp` (seconds since the epoch) when zcd last rewrote that
    /// configuration (`zcd-pg-startup-written`): while it is still the VM's last start, the VM
    /// has not booted with the new configuration.
    startup_written: Option<String>,
    /// The VM's `lastStartTimestamp` when zcd's own restart was about to stop it (label
    /// `zcd-pg-restarting`).
    restart_mark: Option<String>,
    /// The kill-switch guard, read only when the VM is to be restarted or zcd's own restart left
    /// it stopped.
    guard: Option<Guard>,
}

/// What the restart mark (label `zcd-pg-restarting`) of a VM means now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkState {
    /// No mark.
    None,
    /// zcd's own restart stopped the VM and did not start it: it is stopped and has not
    /// started since the mark was set.
    StoppedByRestart,
    /// The restart it marks is over: the VM runs or starts, or started since.
    Stale,
    /// The VM is still on its way down (stopping, suspending) or in another state since the
    /// mark: `zcd postgres init` decides once it is stopped or running.
    Pending,
}

/// The value zcd records of a VM's last start: Google's `lastStartTimestamp` in seconds since
/// the epoch (`none` when not reported). Only compared for equality with a later read.
fn start_stamp(last_start_secs: Option<u64>) -> String {
    last_start_secs.map_or_else(|| "none".to_owned(), |secs| secs.to_string())
}

impl VmObs {
    fn mark_state(&self) -> MarkState {
        let Some(mark) = &self.restart_mark else {
            return MarkState::None;
        };
        let started_since = *mark != start_stamp(self.last_start_secs);
        match self.status.as_str() {
            "TERMINATED" | "STOPPED" if !started_since => MarkState::StoppedByRestart,
            "RUNNING" | "STAGING" | "PROVISIONING" => MarkState::Stale,
            _ if started_since => MarkState::Stale,
            _ => MarkState::Pending,
        }
    }

    /// zcd's own restart stopped the VM and did not start it.
    fn stopped_by_restart(&self) -> bool {
        self.mark_state() == MarkState::StoppedByRestart
    }
}

/// The kill-switch guard of `zcd deploy` ([`check_human`]) as a restart of the VM sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
enum Guard {
    /// Armed, not tripped: zcd may stop and start the VM.
    Clear,
    /// The kill switch tripped (also when only its mirror label shows it): the VM stays stopped
    /// until `zcd revive`.
    Tripped(String),
    /// The state or its mirror could not be read: zcd cannot tell whether it tripped.
    Unreadable(String),
    /// Readable but not to be trusted (missing, corrupt, rebuilt, no kill-switch service or
    /// label): no new restart, but a VM zcd itself stopped may start again.
    Untrusted(String),
}

impl Guard {
    fn of(verdict: Verdict) -> Self {
        let text = verdict.to_string();
        match verdict {
            Verdict::Clear => Self::Clear,
            Verdict::Tripped(_) | Verdict::Invalid(InvalidReason::MirrorAhead { .. }) => {
                Self::Tripped(text)
            }
            Verdict::Invalid(InvalidReason::Unreadable(_)) => Self::Unreadable(text),
            Verdict::Invalid(_) => Self::Untrusted(text),
        }
    }

    /// The guard's own message (empty when clear).
    fn text(&self) -> &str {
        match self {
            Self::Clear => "",
            Self::Tripped(text) | Self::Unreadable(text) | Self::Untrusted(text) => text,
        }
    }
}

async fn read_guard(ports: PostgresPorts<'_>, project: &ProjectId, number: ProjectNumber) -> Guard {
    // A database VM is never in a paid project (it moves to Cloud SQL): the mirror is on the
    // kill-switch service.
    Guard::of(
        check_human(
            ports.objects,
            MirrorSource::Service(ports.run),
            project,
            number,
        )
        .await,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DiskObs {
    zcd: bool,
    disk_type: String,
    size_gb: u64,
    users: Vec<String>,
}

/// Everything a Postgres plan depends on; serialised, it is the plan's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Observed {
    /// The project region (`zcd-region`); the app's images live there.
    region: String,
    host: String,
    compute_api: bool,
    network: Option<NetworkObs>,
    subnet: Option<SubnetObs>,
    firewall: Option<FirewallObs>,
    address: Option<AddressObs>,
    /// The app's own runtime account exists (and is zcd's).
    account: bool,
    /// The kill switch may act as it.
    killswitch: bool,
    /// The VM's account exists (and is zcd's).
    vm_account: bool,
    /// It holds `artifactregistry.reader` on `zcd-system`.
    image_read: bool,
    /// It holds `logging.logWriter` on the project.
    log_write: bool,
    /// `zcd-system` exists.
    repository: bool,
    /// Copies of the image in `zcd-system`, newest first.
    images: Vec<ImageObs>,
    /// The digest the official tag points at, read only when a copy is needed.
    source: Option<String>,
    password: Option<SecretObs>,
    url: Option<SecretObs>,
    vm: Option<VmObs>,
    data_disk: Option<DiskObs>,
    /// What else uses the free allowance; read only while the VM is still to be created.
    budget: Budget,
    /// The hard stop is on (`zcd-hard-stop=on`): at 100 % billing is unlinked.
    hard_stop: bool,
    /// The project number (it names the kill-switch state object).
    number: u64,
}

/// What else uses the free e2-micro and the free 30 GB of pd-standard of the billing account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
struct Budget {
    /// Other VMs of this project, as `name (zone)`.
    other_vms: Vec<String>,
    /// pd-standard GB of this project's disks other than this app's.
    own_disks_gb: u64,
    /// The other zcd projects on the billing account.
    account: AccountCompute,
}

/// The e2-micro VMs and pd-standard disks of the other zcd projects on one billing account:
/// the free e2-micro and the free 30 GB of pd-standard are per billing account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct AccountCompute {
    /// Running (or starting) e2-micros, as `name (project)`, sorted.
    pub running: Vec<String>,
    /// Stopped (or suspended) e2-micros, as `name (project)`, sorted.
    pub stopped: Vec<String>,
    /// pd-standard GB by project, projects without any left out.
    pub disks: Vec<(String, u64)>,
}

impl AccountCompute {
    /// pd-standard GB of all those projects.
    pub fn disks_gb(&self) -> u64 {
        self.disks.iter().map(|(_, size)| *size).sum()
    }
}

/// GB of the pd-standard disks among `disks`.
pub fn pd_standard_gb(disks: &[crate::ports::Disk]) -> u64 {
    disks
        .iter()
        .filter(|disk| disk.disk_type == DISK_TYPE)
        .map(|disk| disk.size_gb)
        .sum()
}

/// [`read_account_compute`] could not read one of the other zcd projects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountReadError {
    /// The zcd project that could not be read.
    pub project: ProjectId,
    pub source: PortError,
}

/// [`AccountCompute`] of those of `others` (zcd projects) whose billing is enabled on `account`.
/// A project whose Compute Engine API is off has no VM and no disk. zcd cannot see projects that
/// are not zcd's.
pub async fn read_account_compute(
    billing: &dyn BillingApi,
    compute: &dyn ComputeApi,
    account: &BillingAccountId,
    others: &[ProjectId],
) -> Result<AccountCompute, AccountReadError> {
    let mut found = AccountCompute::default();
    for other in others {
        let failed = |source| AccountReadError {
            project: other.clone(),
            source,
        };
        let linked = billing.billing_info(other).await.map_err(failed)?;
        if !(linked.enabled && linked.account.as_ref() == Some(account)) {
            continue;
        }
        let instances = match compute.list_instances(other).await {
            Err(PortError::ServiceDisabled { .. }) => continue,
            listed => listed.map_err(failed)?,
        };
        for instance in instances {
            if instance.machine_type != MACHINE_TYPE {
                continue;
            }
            let entry = format!("{} ({other})", instance.name.instance);
            if instance.status.up() {
                found.running.push(entry);
            } else {
                found.stopped.push(entry);
            }
        }
        let size = pd_standard_gb(&compute.list_disks(other).await.map_err(failed)?);
        if size > 0 {
            found.disks.push((other.to_string(), size));
        }
    }
    found.running.sort();
    found.stopped.sort();
    found.disks.sort();
    Ok(found)
}

impl Budget {
    /// pd-standard GB besides the new VM's disks.
    fn other_gb(&self) -> u64 {
        self.own_disks_gb + self.account.disks_gb()
    }

    /// The projects whose disks count, with their GB.
    fn disk_places(&self, project: &ProjectId) -> String {
        let mut places = vec![format!("{project} {} GB", self.own_disks_gb)];
        places.extend(
            self.account
                .disks
                .iter()
                .map(|(other, size)| format!("{other} {size} GB")),
        );
        places.join(", ")
    }

    /// Why the VM may not be created now, if it may not: another VM in this project, a running
    /// e2-micro on the billing account, or too much disk.
    fn refusal(&self, project: &ProjectId, app: &str, data_disk_gb: u64) -> Option<PostgresError> {
        if !self.other_vms.is_empty() {
            return Some(PostgresError::SecondVm {
                project: project.clone(),
                app: app.to_owned(),
                others: self.other_vms.join(", "),
            });
        }
        if !self.account.running.is_empty() {
            return Some(PostgresError::AccountVm {
                project: project.clone(),
                others: self.account.running.join(", "),
            });
        }
        let total = self.other_gb() + BOOT_DISK_GB + data_disk_gb;
        (total > FREE_DISK_GB).then(|| PostgresError::DiskBudget {
            project: project.clone(),
            data: data_disk_gb,
            other: self.other_gb(),
            total,
            where_: self.disk_places(project),
        })
    }

    /// The stopped e2-micros of the billing account, as a sentence for the warning.
    fn stopped_text(&self) -> String {
        if self.account.stopped.is_empty() {
            String::new()
        } else {
            format!(
                " The billing account also has the stopped e2-micro VM(s) {} in other zcd \
                 projects: stopped, they do not use the free VM (check Google's free tier \
                 page), but starting one while this VM runs is billed.",
                self.account.stopped.join(", ")
            )
        }
    }
}

/// Seconds since the epoch, for the plan's digest.
fn epoch_secs(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// [`Budget`] of `project` for a new VM of `app`: this project's VMs and disks, and those of the
/// other zcd projects (label `zcd-host`) on the same billing account. zcd cannot see projects
/// that are not zcd's.
async fn read_budget(
    ports: PostgresPorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Budget, PostgresError> {
    let name = vm_instance(project, app);
    let mut other_vms: Vec<String> = ports
        .compute
        .list_instances(project)
        .await
        .map_err(read(format!("the VMs of {project}")))?
        .into_iter()
        .filter(|instance| instance.name != name)
        .map(|instance| format!("{} ({})", instance.name.instance, instance.name.zone))
        .collect();
    other_vms.sort();
    let disk_name = data_disk_name(app);
    let own: Vec<crate::ports::Disk> = ports
        .compute
        .list_disks(project)
        .await
        .map_err(read(format!("the disks of {project}")))?
        .into_iter()
        .filter(|disk| {
            !(disk.location == POSTGRES_ZONE
                && (disk.name == disk_name || disk.name == name.instance))
        })
        .collect();
    let mut budget = Budget {
        other_vms,
        own_disks_gb: pd_standard_gb(&own),
        ..Budget::default()
    };
    let info = ports
        .billing
        .billing_info(project)
        .await
        .map_err(read(format!("the billing of {project}")))?;
    let Some(account) = info.account.filter(|_| info.enabled) else {
        return Ok(budget);
    };
    let mut others: Vec<ProjectId> = ports
        .projects
        .search_by_label(LABEL_HOST, None)
        .await
        .map_err(read("the zcd projects"))?
        .into_iter()
        .filter(|other| other.state == ProjectState::Active && &other.id != project)
        .map(|other| other.id)
        .collect();
    others.sort();
    budget.account = read_account_compute(ports.billing, ports.compute, &account, &others)
        .await
        .map_err(|err| PostgresError::AccountUnreadable {
            project: project.clone(),
            other: err.project,
            source: err.source,
        })?;
    Ok(budget)
}

fn state_text(state: SecretVersionState) -> &'static str {
    match state {
        SecretVersionState::Enabled => "enabled",
        SecretVersionState::Disabled => "disabled",
        SecretVersionState::Destroyed => "destroyed",
    }
}

/// The exact firewall rule zcd makes for `app`: only the app's own Cloud Run revision (its
/// network tag) reaches only the app's VM.
fn wanted_firewall(app: &str) -> NewFirewall {
    NewFirewall {
        name: firewall_name(app),
        description: firewall_description(app),
        network: NETWORK.to_owned(),
        priority: FIREWALL_PRIORITY,
        source_ranges: vec![SUBNET_RANGE.to_owned()],
        target_tags: vec![network_tag(app)],
        allowed: vec![FirewallAllow {
            protocol: "tcp".to_owned(),
            ports: vec![POSTGRES_PORT.to_string()],
        }],
    }
}

async fn read_secret(
    secrets: &dyn SecretsApi,
    name: &SecretName,
    owned: impl Fn(&crate::ports::Secret) -> bool,
    member: &Principal,
) -> Result<Option<SecretObs>, PostgresError> {
    let Some(found) = secrets
        .get_secret(name)
        .await
        .map_err(read(format!("secret {}", name.secret)))?
    else {
        return Ok(None);
    };
    let zcd = owned(&found);
    let listed = secrets
        .list_versions(name)
        .await
        .map_err(read(format!("the versions of secret {}", name.secret)))?;
    let mut versions: Vec<(u64, String)> = listed
        .iter()
        .map(|version| {
            (
                version.name.version.parse().unwrap_or(0),
                state_text(version.state).to_owned(),
            )
        })
        .collect();
    versions.sort();
    let policy = secrets
        .get_secret_policy(name)
        .await
        .map_err(read(format!("the IAM policy of secret {}", name.secret)))?;
    let newest_created_secs = listed
        .iter()
        .max_by_key(|version| version.name.version.parse::<u64>().unwrap_or(0))
        .and_then(|version| version.create_time)
        .map(epoch_secs);
    let exact_access = policy.bindings
        == [IamBinding {
            role: ROLE_SECRET_ACCESSOR.to_owned(),
            members: vec![member.clone()],
            condition: None,
        }];
    let annotations = found
        .annotations
        .iter()
        .filter(|(key, _)| {
            [
                ANNOTATION_ADDRESS,
                ANNOTATION_PASSWORD_VERSION,
                ANNOTATION_VM,
            ]
            .contains(&key.as_str())
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    Ok(Some(SecretObs {
        zcd,
        versions,
        exact_access,
        annotations,
        newest_created_secs,
    }))
}

async fn observe(
    ports: PostgresPorts<'_>,
    project: &ProjectId,
    app: &str,
    isolated: bool,
    manifest_region: Option<&str>,
) -> Result<Observed, PostgresError> {
    check_app(app).map_err(|err| PostgresError::Invalid(err.to_string()))?;
    if let Some(wanted) = manifest_region
        && wanted != POSTGRES_REGION
    {
        return Err(PostgresError::Invalid(format!(
            "zcd.toml sets region = \"{wanted}\", but the api-postgres-micro recipe runs only in \
             {POSTGRES_REGION} (the free e2-micro exists only in a few US regions, and the service \
             must sit next to the VM). Set region = \"{POSTGRES_REGION}\" or remove the key"
        )));
    }
    let meta = ports
        .projects
        .get_project(project)
        .await
        .map_err(read(format!("project {project}")))?
        .ok_or_else(|| PostgresError::ProjectMissing {
            project: project.clone(),
        })?;
    let label = |key: &str| meta.labels.get(key).map(String::as_str);
    let host = match label(LABEL_HOST) {
        Some(host @ (HOST_SHARED | HOST_ISOLATED)) => host.to_owned(),
        _ => {
            return Err(PostgresError::NotZcdProject {
                project: project.clone(),
            });
        }
    };
    if let Some(detail) = isolation_mismatch(isolated, app, label(LABEL_HOST), label(LABEL_APP)) {
        return Err(PostgresError::WrongProject {
            project: project.clone(),
            app: app.to_owned(),
            detail,
        });
    }
    let region = label(LABEL_REGION).unwrap_or(DEFAULT_REGION).to_owned();
    let hard_stop = label(LABEL_HARD_STOP) == Some(HardStopMode::On.label());
    let compute_api = ports
        .service_usage
        .list_enabled(project)
        .await
        .map_err(read("the enabled APIs"))?
        .contains(COMPUTE_API);

    // Accounts.
    let account = app_runtime_account(project, app);
    let account_exists = match ports
        .iam
        .get_service_account(&account)
        .await
        .map_err(read(format!("service account {}", account.email())))?
    {
        None => false,
        Some(found) if is_apps_account(&found, app) => true,
        Some(found) => {
            return Err(PostgresError::Foreign {
                project: project.clone(),
                what: "service account",
                name: account.email(),
                detail: format!(
                    "its display name is \"{}\", not \"zcd runtime of {app}\"",
                    found.display_name
                ),
            });
        }
    };
    let killswitch = account_exists
        && ports
            .iam
            .get_service_account_policy(&account)
            .await
            .map_err(read(format!(
                "the IAM policy of service account {}",
                account.email()
            )))?
            .has_member(ROLE_SA_USER, &killswitch_member(project));
    let vm_sa = vm_account(project, app);
    let vm_account_exists = match ports
        .iam
        .get_service_account(&vm_sa)
        .await
        .map_err(read(format!("service account {}", vm_sa.email())))?
    {
        None => false,
        Some(found) if vm_account_app(&found) == Some(app) => true,
        Some(found) => {
            return Err(PostgresError::Foreign {
                project: project.clone(),
                what: "service account",
                name: vm_sa.email(),
                detail: format!(
                    "its display name is \"{}\", not \"{}\"",
                    found.display_name,
                    vm_account_spec(app).display_name
                ),
            });
        }
    };
    let vm_member = vm_sa.member();
    let log_write = vm_account_exists
        && ports
            .projects
            .get_iam_policy(project)
            .await
            .map_err(read(format!("the IAM policy of project {project}")))?
            .has_member(ROLE_LOG_WRITER, &vm_member);

    // zcd-system and the copies of the image.
    let system = system_repository(project);
    let repository = ports
        .ar
        .get_repository(&system)
        .await
        .map_err(read("the Artifact Registry repository zcd-system"))?
        .is_some();
    let (image_read, mut images) = if repository {
        let image_read = vm_account_exists
            && ports
                .ar
                .get_repository_policy(&system)
                .await
                .map_err(read("the IAM policy of zcd-system"))?
                .has_member(ROLE_AR_READER, &vm_member);
        let images: Vec<ImageObs> = ports
            .ar
            .list_images(&system)
            .await
            .map_err(read("the images of zcd-system"))?
            .into_iter()
            .filter(|image| image.package == POSTGRES_PACKAGE)
            .filter_map(|image| {
                let tag = image.tags.iter().find(|tag| is_copy_tag(tag))?.clone();
                Some(ImageObs {
                    tag,
                    digest: image.digest,
                    uploaded_secs: image
                        .uploaded_at
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |since| since.as_secs()),
                })
            })
            .collect();
        (image_read, images)
    } else {
        (false, Vec::new())
    };
    images.sort_by(|a, b| {
        (b.uploaded_secs, &b.tag, &b.digest).cmp(&(a.uploaded_secs, &a.tag, &a.digest))
    });

    // Compute Engine.
    let (network, subnet, firewall, address, vm, data_disk) = if compute_api {
        observe_compute(ports.compute, project, app).await?
    } else {
        (None, None, None, None, None, None)
    };
    let budget = if vm.is_none() {
        read_budget(ports, project, app).await?
    } else {
        Budget::default()
    };
    let source = if vm.is_none() && images.is_empty() {
        let digest = ports
            .registry
            .tag_digest(&postgres_source())
            .await
            .map_err(read(format!("the digest of {}", postgres_source())))?;
        if !is_image_digest(&digest) {
            return Err(PostgresError::Read {
                what: format!("the digest of {}", postgres_source()),
                source: PortError::Unsupported {
                    message: format!("`{digest}` is not a sha256 digest"),
                },
            });
        }
        Some(digest)
    } else {
        None
    };

    // Secrets.
    let password = read_secret(
        ports.secrets,
        &password_secret(project, app),
        |secret| secret.labels == password_labels(app),
        &vm_member,
    )
    .await?;
    let url = read_secret(
        ports.secrets,
        &database_secret(project, app),
        |secret| database_secret_app(secret) == Some(app),
        &account.member(),
    )
    .await?;

    let mut obs = Observed {
        region,
        host,
        compute_api,
        network,
        subnet,
        firewall,
        address,
        account: account_exists,
        killswitch,
        vm_account: vm_account_exists,
        image_read,
        log_write,
        repository,
        images,
        source,
        password,
        url,
        vm,
        data_disk,
        budget,
        hard_stop,
        number: meta.number.0,
    };
    // The guard only when zcd would stop or start the VM.
    let needs_guard = obs.vm.as_ref().is_some_and(|vm| {
        vm.stopped_by_restart()
            || (vm.status == "RUNNING" && restart_wanted(project, app, &obs, vm))
    });
    if needs_guard {
        let guard = read_guard(ports, project, meta.number).await;
        if let Some(vm) = obs.vm.as_mut() {
            vm.guard = Some(guard);
        }
    }
    Ok(obs)
}

type ComputeObs = (
    Option<NetworkObs>,
    Option<SubnetObs>,
    Option<FirewallObs>,
    Option<AddressObs>,
    Option<VmObs>,
    Option<DiskObs>,
);

async fn observe_compute(
    compute: &dyn ComputeApi,
    project: &ProjectId,
    app: &str,
) -> Result<ComputeObs, PostgresError> {
    let network = compute
        .get_network(project, NETWORK)
        .await
        .map_err(read(format!("the network {NETWORK}")))?
        .map(|found| NetworkObs {
            zcd: found.description == NETWORK_DESCRIPTION,
            auto_subnets: found.auto_subnets,
        });
    let subnet = compute
        .get_subnetwork(project, POSTGRES_REGION, SUBNET)
        .await
        .map_err(read(format!("the subnet {SUBNET}")))?
        .map(|found| SubnetObs {
            zcd: found.description == SUBNET_DESCRIPTION,
            network: found.network,
            range: found.ip_cidr_range,
            private_access: found.private_google_access,
        });
    let wanted = wanted_firewall(app);
    let firewall = compute
        .list_firewalls(project)
        .await
        .map_err(read("the firewall rules"))?
        .into_iter()
        .find(|found| found.name == wanted.name)
        .map(|found| {
            let patchable =
                found.network == wanted.network && found.direction == "INGRESS" && !found.denies;
            FirewallObs {
                zcd: found.description == wanted.description,
                exact: patchable
                    && found.priority == wanted.priority
                    && found.source_ranges == wanted.source_ranges
                    && found.source_tags.is_empty()
                    && found.source_service_accounts.is_empty()
                    && found.target_tags == wanted.target_tags
                    && found.target_service_accounts.is_empty()
                    && found.destination_ranges.is_empty()
                    && found.allowed == wanted.allowed
                    && !found.disabled,
                patchable,
            }
        });
    let address = compute
        .get_address(project, POSTGRES_REGION, &address_name(app))
        .await
        .map_err(read(format!("the address {}", address_name(app))))?
        .map(|found| AddressObs {
            zcd: found.description == address_description(app),
            internal: found.address_type == "INTERNAL",
            subnet: found.subnetwork,
            ip: found.address,
            users: found.users,
        });
    let name = vm_instance(project, app);
    let disk_name = data_disk_name(app);
    let vm = compute
        .get_instance(&name)
        .await
        .map_err(read(format!("the VM {}", name.instance)))?
        .map(|found| VmObs {
            zcd: vm_app(&found) == Some(app),
            status: found.status.as_api().to_owned(),
            machine_type: found.machine_type.clone(),
            external: found.external_access,
            accounts: found.service_accounts.clone(),
            network: found
                .network_interfaces
                .first()
                .map(|nic| nic.network.clone())
                .unwrap_or_default(),
            subnetwork: found
                .network_interfaces
                .first()
                .map(|nic| nic.subnetwork.clone())
                .unwrap_or_default(),
            network_ip: found
                .network_interfaces
                .first()
                .and_then(|nic| nic.network_ip.clone()),
            data_attached: found
                .disks
                .iter()
                .any(|disk| disk.disk == disk_name && disk.device_name == DATA_DEVICE),
            data_auto_delete: found
                .disks
                .iter()
                .any(|disk| disk.disk == disk_name && disk.auto_delete),
            deletion_protection: found.deletion_protection,
            image: found.metadata.get(METADATA_IMAGE).cloned(),
            last_start_secs: found.last_start.map(epoch_secs),
            user_data_sha256: found
                .metadata
                .get(METADATA_USER_DATA)
                .map(|text| sha256_hex(text.as_bytes())),
            user_data: found.metadata.get(METADATA_USER_DATA).cloned(),
            startup_revision: found
                .metadata
                .get(METADATA_STARTUP_REVISION)
                .and_then(|value| value.parse().ok()),
            startup_written: found.metadata.get(METADATA_STARTUP_WRITTEN).cloned(),
            restart_mark: found.labels.get(LABEL_RESTARTING).cloned(),
            guard: None,
        });
    let data_disk = compute
        .get_disk(project, POSTGRES_ZONE, &disk_name)
        .await
        .map_err(read(format!("the disk {disk_name}")))?
        .map(|found| DiskObs {
            zcd: is_data_disk_of(&found.labels, app),
            disk_type: found.disk_type,
            size_gb: found.size_gb,
            users: found.users,
        });
    Ok((network, subnet, firewall, address, vm, data_disk))
}

// ---------------------------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------------------------

/// The decision's inputs besides the observation.
#[derive(Debug, Clone, Copy)]
struct Asked<'a> {
    project: &'a ProjectId,
    app: &'a str,
    isolated: bool,
    accept: bool,
    disk_size_gb: Option<u64>,
}

fn foreign(project: &ProjectId, what: &'static str, name: &str, detail: &str) -> PostgresError {
    PostgresError::Foreign {
        project: project.clone(),
        what,
        name: name.to_owned(),
        detail: detail.to_owned(),
    }
}

/// Refuses what zcd does not take over or repair.
fn refuse_foreign(asked: Asked<'_>, obs: &Observed) -> Result<(), PostgresError> {
    let (project, app) = (asked.project, asked.app);
    if let Some(network) = &obs.network {
        if !network.zcd {
            return Err(foreign(
                project,
                "the VPC network",
                NETWORK,
                "its description is not zcd's",
            ));
        }
        if network.auto_subnets {
            return Err(foreign(
                project,
                "the VPC network",
                NETWORK,
                "it is an auto-mode (or legacy) network, zcd makes a custom-mode one",
            ));
        }
    }
    if let Some(subnet) = &obs.subnet
        && (!subnet.zcd || subnet.network != NETWORK || subnet.range != SUBNET_RANGE)
    {
        return Err(foreign(
            project,
            "the subnet",
            SUBNET,
            &format!(
                "it is in network {} with range {} and zcd's description {}",
                subnet.network,
                subnet.range,
                if subnet.zcd { "set" } else { "missing" }
            ),
        ));
    }
    if let Some(firewall) = &obs.firewall {
        if !firewall.zcd {
            return Err(foreign(
                project,
                "the firewall rule",
                &firewall_name(app),
                "its description is not zcd's",
            ));
        }
        if !firewall.patchable {
            return Err(foreign(
                project,
                "the firewall rule",
                &firewall_name(app),
                &format!(
                    "it is not an ingress allow rule of {NETWORK}, which a patch cannot change; \
                     delete it and zcd makes it again"
                ),
            ));
        }
    }
    if let Some(address) = &obs.address
        && (!address.zcd || !address.internal || address.subnet != SUBNET)
    {
        return Err(foreign(
            project,
            "the address",
            &address_name(app),
            "it is not zcd's internal address in the zcd subnet",
        ));
    }
    if let Some(disk) = &obs.data_disk {
        if !disk.zcd {
            return Err(foreign(
                project,
                "the disk",
                &data_disk_name(app),
                &format!("it lacks the labels {LABEL_DATA_OF}={app}, zcd-purpose={PURPOSE_DATA}"),
            ));
        }
        if disk.disk_type != DISK_TYPE {
            return Err(foreign(
                project,
                "the disk",
                &data_disk_name(app),
                &format!("its type is {}, not {DISK_TYPE}", disk.disk_type),
            ));
        }
        if disk.users.iter().any(|user| *user != vm_name(app)) {
            return Err(PostgresError::DiskInUse {
                disk: data_disk_name(app),
                app: app.to_owned(),
                users: disk.users.join(", "),
            });
        }
    }
    let Some(vm) = &obs.vm else {
        return Ok(());
    };
    if !vm.zcd {
        return Err(foreign(
            project,
            "the VM",
            &vm_name(app),
            "it lacks the labels zcd-project=<app> and zcd-purpose=postgres-vm",
        ));
    }
    let email = vm_account(project, app).email();
    let drift = if vm.machine_type != MACHINE_TYPE {
        Some(format!(
            "its machine type is {}, not {MACHINE_TYPE}",
            vm.machine_type
        ))
    } else if vm.external {
        Some("it has an external address".to_owned())
    } else if vm.accounts != [email.clone()] {
        Some(format!("it runs as {:?}, not as {email}", vm.accounts))
    } else if vm.network != NETWORK || vm.subnetwork != SUBNET {
        Some(format!(
            "it is in {}/{}, not in {NETWORK}/{SUBNET}",
            vm.network, vm.subnetwork
        ))
    } else if obs.address.as_ref().and_then(|address| address.ip.as_ref()) != vm.network_ip.as_ref()
    {
        Some(format!(
            "its internal IP {} is not the reserved address {}",
            vm.network_ip.as_deref().unwrap_or("(none)"),
            address_name(app)
        ))
    } else if !vm.data_attached {
        Some(format!(
            "the data disk {} is not attached",
            data_disk_name(app)
        ))
    } else {
        None
    };
    match drift {
        Some(detail) => Err(PostgresError::VmDrift {
            vm: vm_name(app),
            app: app.to_owned(),
            detail,
        }),
        None => Ok(()),
    }
}

/// `true` when both secrets hold matching credentials: one newest enabled version each, the
/// connection string built from this password version and this address.
fn credentials_ok(obs: &Observed) -> bool {
    let (Some(password), Some(url)) = (&obs.password, &obs.url) else {
        return false;
    };
    let Some(password_version) = password.only_newest_enabled() else {
        return false;
    };
    let address = obs.address.as_ref().and_then(|address| address.ip.as_ref());
    url.only_newest_enabled().is_some()
        && address.is_some()
        && url.annotations.get(ANNOTATION_ADDRESS) == address
        && url.annotations.get(ANNOTATION_PASSWORD_VERSION) == Some(&password_version.to_string())
}

/// The Postgres major version ([`tag_major`]) of `image`: from its tag, or, for an image pinned
/// only by digest (zcd's copy), from the tag of the copy in `zcd-system` with that digest.
fn image_major(image: &str, copies: &[ImageObs]) -> Option<String> {
    image_tag_major(image).or_else(|| {
        let (_, digest) = image.rsplit_once('@')?;
        copies
            .iter()
            .find(|copy| copy.digest == digest)
            .and_then(|copy| tag_major(&copy.tag))
    })
}

/// What zcd does with the start-up configuration of an existing VM.
#[derive(Debug, Default)]
struct StartupDecision {
    /// [`PostgresChange::UpdateStartup`], when the configuration is to be written.
    change: Option<PostgresChange>,
    /// Why an older configuration is left as it is (the plan's warning).
    warning: Option<String>,
    /// What the plan prints about it otherwise.
    note: Option<String>,
}

/// The start-up configuration this zcd renders for `image` on the VM of `app`: like the one of
/// a new VM (same template, project, app and reserved address).
fn wanted_startup(
    project: &ProjectId,
    app: &str,
    obs: &Observed,
    image: &str,
) -> Result<String, CloudInitError> {
    render_cloud_init(&CloudInit {
        project: project.clone(),
        app: app.to_owned(),
        image: image.to_owned(),
        // `refuse_foreign` made sure the VM's IP is the reserved address.
        address: obs
            .address
            .as_ref()
            .and_then(|address| address.ip.clone())
            .unwrap_or_default(),
        // Only the metadata item `zcd-pg-new-data-disk` depends on it, not the rendered text.
        new_data_disk: false,
    })
}

/// What zcd does with the start-up configuration of the existing VM, by its revision
/// ([`STARTUP_REVISION`]), never by its text: a newer one (made by a newer zcd) and one of this
/// revision (also when edited by hand, or when only comments differ) are left as they are; a
/// missing or older one is rewritten, while the VM is running or stopped (in any other state
/// `zcd postgres init` has to run again later).
///
/// **The image.** The new configuration runs the image the VM was created with: zcd's record
/// `zcd-postgres-image`, or, without it, the image the current configuration runs. Both name the
/// same digest on every VM zcd made, so the update normally keeps the image; zcd never moves an
/// existing VM to a newer copy. Only when the two differ (an edited configuration) does the
/// image change, and only within one Postgres major version: a data directory does not start
/// under another one. When zcd cannot read the current image, or cannot tell a major version,
/// the configuration is left as it is with a warning, and the rest of the plan goes on.
fn startup_decision(project: &ProjectId, app: &str, obs: &Observed, vm: &VmObs) -> StartupDecision {
    let name = vm_name(app);
    let user_data = vm.user_data.as_deref().unwrap_or_default();
    let revision = match vm.startup_revision {
        Some(revision) if revision > STARTUP_REVISION => {
            return StartupDecision {
                note: Some(format!(
                    "the start-up configuration of the VM {name} has revision {revision}, made by \
                     a newer zcd (this one makes revision {STARTUP_REVISION}): zcd leaves it as \
                     it is. Update zcd"
                )),
                ..StartupDecision::default()
            };
        }
        Some(revision) if revision == STARTUP_REVISION => {
            // The record is enough: the text is only compared for the note.
            let same = vm
                .image
                .clone()
                .or_else(|| startup_image(user_data))
                .and_then(|image| wanted_startup(project, app, obs, &image).ok())
                .is_some_and(|wanted| {
                    vm.user_data_sha256.as_deref() == Some(sha256_hex(wanted.as_bytes()).as_str())
                });
            return StartupDecision {
                note: (!same).then(|| {
                    format!(
                        "the start-up configuration of the VM {name} differs from the one this \
                         version of zcd makes, but has its revision {STARTUP_REVISION} (edited by \
                         hand?): zcd leaves it as it is. To have zcd write its own again, remove \
                         the metadata item {METADATA_STARTUP_REVISION} of the VM and run `zcd \
                         postgres init`"
                    )
                }),
                ..StartupDecision::default()
            };
        }
        Some(revision) => format!("revision {revision}"),
        None => "no revision".to_owned(),
    };
    if !matches!(vm.status.as_str(), "RUNNING" | "TERMINATED" | "STOPPED") {
        return StartupDecision {
            note: Some(format!(
                "the start-up configuration of the VM {name} is older than the one this version \
                 of zcd makes ({revision}, this zcd makes revision {STARTUP_REVISION}), but the \
                 VM is {}: zcd does not change it now. Run `zcd postgres init` again once the VM \
                 is RUNNING or TERMINATED",
                vm.status
            )),
            ..StartupDecision::default()
        };
    }
    let skip = |reason: String| StartupDecision {
        warning: Some(format!(
            "does not update the older start-up configuration of the VM {name} ({revision}, \
             this zcd makes revision {STARTUP_REVISION}): {reason}. A Postgres data directory \
             starts only under the major version that created it, so zcd changes the image of a \
             database VM only within one major version"
        )),
        ..StartupDecision::default()
    };
    let current = startup_image(user_data);
    let (image, previous_image) = match (vm.image.as_deref(), current.as_deref()) {
        (_, None) => {
            return skip(
                "zcd cannot tell which Postgres image its current configuration runs (it was \
                 edited or not made by zcd)"
                    .to_owned(),
            );
        }
        (None, Some(current)) => (current, None),
        (Some(recorded), Some(current)) if recorded == current => (recorded, None),
        (Some(recorded), Some(current)) => match (
            image_major(current, &obs.images),
            image_major(recorded, &obs.images),
        ) {
            (Some(old), Some(new)) if old == new => (recorded, Some(current.to_owned())),
            (Some(old), Some(new)) => {
                return skip(format!(
                    "it runs the image {current} (Postgres {old}), and zcd's record \
                     {METADATA_IMAGE} of the VM names {recorded} (Postgres {new})"
                ));
            }
            (old, _) => {
                let unknown = if old.is_none() { current } else { recorded };
                return skip(format!(
                    "it runs the image {current}, zcd's record {METADATA_IMAGE} of the VM names \
                     {recorded}, and zcd cannot tell the Postgres major version of {unknown}"
                ));
            }
        },
    };
    let wanted = match wanted_startup(project, app, obs, image) {
        Ok(wanted) => wanted,
        Err(err) => return skip(format!("its new configuration cannot be rendered: {err}")),
    };
    let same_text = vm.user_data_sha256.as_deref() == Some(sha256_hex(wanted.as_bytes()).as_str());
    StartupDecision {
        change: Some(PostgresChange::UpdateStartup {
            image: image.to_owned(),
            previous_image,
            same_text,
        }),
        ..StartupDecision::default()
    }
}

/// `true` when the running VM has to restart: Postgres reads the password, and the VM its
/// start-up configuration, only at a start. New credentials, a rewritten configuration, a VM
/// that started before the newest password, or one that has not booted since zcd last wrote its
/// configuration (a restart an earlier apply did not finish).
fn restart_wanted(project: &ProjectId, app: &str, obs: &Observed, vm: &VmObs) -> bool {
    let started_before = matches!(
        (
            vm.last_start_secs,
            obs.password.as_ref().and_then(|p| p.newest_created_secs)
        ),
        (Some(started), Some(created)) if started < created
    );
    let not_booted = vm.last_start_secs.is_some()
        && vm.startup_written.as_deref() == Some(start_stamp(vm.last_start_secs).as_str());
    let rewrites = matches!(
        startup_decision(project, app, obs, vm).change,
        Some(PostgresChange::UpdateStartup {
            same_text: false,
            ..
        })
    );
    !credentials_ok(obs) || started_before || not_booted || rewrites
}

fn decide(asked: Asked<'_>, obs: &Observed) -> Result<PostgresSpec, PostgresError> {
    let (project, app) = (asked.project, asked.app);
    refuse_foreign(asked, obs)?;
    if !obs.repository {
        return Err(PostgresError::NoSystemRepository {
            project: project.clone(),
        });
    }
    if let Some(size) = asked.disk_size_gb
        && !(MIN_DATA_DISK_GB..=FREE_DISK_GB - BOOT_DISK_GB).contains(&size)
    {
        return Err(PostgresError::Invalid(format!(
            "--disk-size {size}: the data disk is {MIN_DATA_DISK_GB}-{} GB, so that it and the \
             {BOOT_DISK_GB} GB boot disk stay within the {FREE_DISK_GB} GB of pd-standard the \
             free tier covers",
            FREE_DISK_GB - BOOT_DISK_GB
        )));
    }
    let reuse = obs.data_disk.is_some();
    let data_disk_gb = obs.data_disk.as_ref().map_or_else(
        || asked.disk_size_gb.unwrap_or(DEFAULT_DATA_DISK_GB),
        |disk| disk.size_gb,
    );

    let mut changes = Vec::new();
    if !obs.compute_api {
        changes.push(PostgresChange::EnableCompute);
    }
    if obs.network.is_none() {
        changes.push(PostgresChange::CreateNetwork);
    }
    match &obs.subnet {
        None => changes.push(PostgresChange::CreateSubnet),
        Some(subnet) if !subnet.private_access => {
            changes.push(PostgresChange::EnablePrivateAccess);
        }
        Some(_) => {}
    }
    match &obs.firewall {
        None => changes.push(PostgresChange::CreateFirewall),
        Some(firewall) if !firewall.exact => changes.push(PostgresChange::UpdateFirewall),
        Some(_) => {}
    }
    if obs.address.is_none() {
        changes.push(PostgresChange::ReserveAddress);
    }
    if !obs.account {
        changes.push(PostgresChange::CreateAccount);
    }
    if !obs.killswitch {
        changes.push(PostgresChange::AllowKillSwitch);
    }
    if !obs.vm_account {
        changes.push(PostgresChange::CreateVmAccount);
    }
    if !obs.image_read {
        changes.push(PostgresChange::GrantImageRead);
    }
    if !obs.log_write {
        changes.push(PostgresChange::GrantLogWrite);
    }
    let image_tag = match (&obs.vm, obs.images.first(), &obs.source) {
        (Some(_), _, _) => None,
        (None, Some(image), _) => Some(image.tag.clone()),
        (None, None, Some(source)) => {
            let tag = copy_tag(source);
            changes.push(PostgresChange::CopyImage {
                source: source.clone(),
                tag: tag.clone(),
            });
            Some(tag)
        }
        (None, None, None) => {
            return Err(PostgresError::Read {
                what: format!("the digest of {}", postgres_source()),
                source: PortError::Unavailable {
                    message: "it was not read".to_owned(),
                },
            });
        }
    };
    match &obs.password {
        None => changes.extend([
            PostgresChange::CreatePasswordSecret,
            PostgresChange::RestrictPasswordSecret,
        ]),
        Some(secret) if !secret.zcd => {
            return Err(foreign(
                project,
                "the secret",
                &password_secret_id(app),
                &format!("it lacks the labels zcd-project={app}, zcd-purpose={PURPOSE_PASSWORD}"),
            ));
        }
        Some(secret) if !secret.exact_access => {
            changes.push(PostgresChange::RestrictPasswordSecret);
        }
        Some(_) => {}
    }
    match &obs.url {
        None => changes.extend([
            PostgresChange::CreateUrlSecret,
            PostgresChange::RestrictUrlSecret,
        ]),
        Some(secret) if !secret.zcd => {
            return Err(foreign(
                project,
                "the secret",
                &database_secret(project, app).secret,
                &format!("it lacks the labels zcd-project={app}, zcd-purpose=database-url"),
            ));
        }
        Some(secret) if !secret.exact_access => changes.push(PostgresChange::RestrictUrlSecret),
        Some(_) => {}
    }
    let store = !credentials_ok(obs);
    if store {
        changes.push(PostgresChange::StoreCredentials {
            password_versions: obs
                .password
                .as_ref()
                .map(SecretObs::active)
                .unwrap_or_default(),
            url_versions: obs.url.as_ref().map(SecretObs::active).unwrap_or_default(),
        });
    }
    let mut startup_warning = None;
    match &obs.vm {
        None => {
            if let Some(refusal) = obs.budget.refusal(project, app, data_disk_gb) {
                return Err(refusal);
            }
            if !asked.accept {
                return Err(PostgresError::NeedsConsent {
                    vm: vm_name(app),
                    zone: POSTGRES_ZONE,
                    disks: BOOT_DISK_GB + data_disk_gb,
                    data: data_disk_gb,
                    stopped: obs.budget.stopped_text(),
                });
            }
            changes.push(PostgresChange::CreateVm {
                data_disk_gb,
                reuse,
            });
        }
        Some(vm) => {
            if !vm.deletion_protection {
                changes.push(PostgresChange::ProtectVm);
            }
            if vm.data_auto_delete {
                changes.push(PostgresChange::KeepDataDisk);
            }
            let startup = startup_decision(project, app, obs, vm);
            changes.extend(startup.change);
            startup_warning = startup.warning;
            // zcd never starts a VM that is not running (the kill switch or its owner stopped
            // it), except one its own restart left stopped while the kill switch has not
            // tripped; and it stops one only while the kill-switch guard is clear.
            let restart = vm.status == "RUNNING" && restart_wanted(project, app, obs, vm);
            if restart && vm.guard == Some(Guard::Clear) {
                changes.push(PostgresChange::RestartVm);
            } else if restart {
                // New credentials would wait for a restart that cannot happen now, while new
                // instances of the service already took them: they wait as well.
                changes.retain(|change| !matches!(change, PostgresChange::StoreCredentials { .. }));
            } else {
                match vm.mark_state() {
                    MarkState::StoppedByRestart
                        if matches!(vm.guard, Some(Guard::Clear | Guard::Untrusted(_))) =>
                    {
                        changes.push(PostgresChange::StartVm);
                    }
                    MarkState::Stale => changes.push(PostgresChange::ClearRestartMark),
                    MarkState::StoppedByRestart | MarkState::Pending | MarkState::None => {}
                }
            }
        }
    }
    let creates = obs.vm.is_none();
    Ok(PostgresSpec {
        project: project.clone(),
        app: app.to_owned(),
        isolated: asked.isolated,
        data_disk_gb,
        disk_size_gb: asked.disk_size_gb,
        accepted_free_tier_vm: asked.accept && creates,
        image_tag,
        images_region: (obs.region != POSTGRES_REGION).then(|| obs.region.clone()),
        startup_warning,
        changes,
    })
}

fn notes(spec: &PostgresSpec, obs: &Observed) -> Vec<String> {
    let mut notes = Vec::new();
    if spec.creates_vm() && spec.data_disk_gb != spec.disk_size_gb.unwrap_or(spec.data_disk_gb) {
        notes.push(format!(
            "the kept data disk {} has {} GB; --disk-size does not resize it",
            data_disk_name(&spec.app),
            spec.data_disk_gb
        ));
    }
    if let Some(vm) = &obs.vm
        && vm.status != "RUNNING"
    {
        notes.push(format!(
            "the VM {} is {}: the budget kill switch stops it at 50 % and `zcd revive` starts it \
             again; the service cannot reach its database meanwhile",
            vm_name(&spec.app),
            vm.status
        ));
        if spec.rewrites_startup() && !spec.changes.contains(&PostgresChange::StartVm) {
            notes.push(format!(
                "zcd does not start the VM {vm}: it gets the new start-up configuration at its \
                 next start (`zcd revive` after a budget trip, or `gcloud compute instances start \
                 {vm} --zone {POSTGRES_ZONE}`)",
                vm = vm_name(&spec.app)
            ));
        }
    }
    if let Some(vm) = &obs.vm {
        if let Some(note) = startup_decision(&spec.project, &spec.app, obs, vm).note {
            notes.push(note);
        }
        if spec.changes.is_empty()
            && let Some(warning) = &spec.startup_warning
        {
            notes.push(format!("zcd {warning}"));
        }
        let name = vm_name(&spec.app);
        match &vm.guard {
            Some(guard @ (Guard::Tripped(_) | Guard::Unreadable(_))) if vm.stopped_by_restart() => {
                notes.push(format!(
                    "an earlier restart by zcd stopped the VM {name} and did not start it, and \
                     zcd does not start it now: {}. {}",
                    guard.text(),
                    if matches!(guard, Guard::Tripped(_)) {
                        "Run `zcd revive` first, then `zcd postgres init` again"
                    } else {
                        "Run `zcd postgres init` again once the kill switch can be read"
                    }
                ));
            }
            Some(guard) if *guard != Guard::Clear && !vm.stopped_by_restart() => {
                notes.push(format!(
                    "zcd does not restart the VM {name} although it is due (Postgres takes a new \
                     password, and the VM a new start-up configuration, only at a start): the \
                     kill-switch guard does not allow zcd to stop it: {}.{} Fix that first, \
                     then run `zcd postgres init` again, which restarts it",
                    guard.text(),
                    if credentials_ok(obs) {
                        ""
                    } else {
                        " New credentials wait as well."
                    }
                ));
            }
            _ => {}
        }
        if vm.mark_state() == MarkState::Pending {
            notes.push(if matches!(vm.status.as_str(), "STOPPING" | "SUSPENDING") {
                format!(
                    "the VM {name} is still stopping ({}) after zcd's restart stopped it (label \
                     {LABEL_RESTARTING}): zcd starts it once it has stopped. Run `zcd postgres \
                     init` again in a minute",
                    vm.status
                )
            } else {
                format!(
                    "the VM {name} is {} with the label {LABEL_RESTARTING} of a restart by zcd \
                     that stopped it: zcd leaves both until the VM is stopped or running, then \
                     run `zcd postgres init` again",
                    vm.status
                )
            });
        }
    }
    if obs.host == HOST_SHARED {
        notes.push(format!(
            "the network {NETWORK} and its subnet are shared by every api-postgres-micro app of \
             {}; each app gets its own VM, firewall rule, address, secrets and accounts. A \
             firewall rule cannot tell Cloud Run services apart, and any service of the project \
             can be attached to the subnet, so another app's service could reach port \
             {POSTGRES_PORT} of this VM: the random password is the guard. A project of its own \
             keeps the database apart: `zcd init --isolated {} --region {POSTGRES_REGION}`",
            spec.project, spec.app
        ));
    }
    if spec.creates_vm() && !obs.budget.account.stopped.is_empty() {
        notes.push(obs.budget.stopped_text().trim_start().to_owned());
    }
    let rotates = obs.url.as_ref().is_some_and(|url| !url.versions.is_empty());
    if rotates
        && spec
            .changes
            .iter()
            .any(|change| matches!(change, PostgresChange::StoreCredentials { .. }))
    {
        notes.push(format!(
            "running instances of the service {} keep the old connection string until Cloud \
             Run replaces them: run `zcd deploy` after this apply, so that a new revision starts \
             with the new one",
            spec.app
        ));
    }
    if obs.hard_stop {
        notes.push(format!(
            "the hard stop is on in {}: at 100 % of the budget the kill switch unlinks billing, \
             and Google may then delete resources for good, the VM's data disk included",
            spec.project
        ));
    }
    notes.push(
        "Free tier (Google's free tier page): one e2-micro per billing account and month in \
         us-west1, us-central1 or us-east1, and 30 GB-month of pd-standard. At 50 % of the budget \
         the kill switch closes the service and stops the VM (its disks stay and keep counting \
         toward the 30 GB; what a stopped VM costs: Google's Compute Engine pricing page); `zcd \
         revive` starts it again. The \
         two secrets hold one active version each, which count toward the 6 free active versions \
         per billing account; the image copy counts toward the 0.5 GB of free Artifact Registry \
         storage"
            .to_owned(),
    );
    notes.push(
        "The VM has no external address and there is no Cloud NAT (what those would cost: \
         Google's VPC pricing page): it reaches only Google APIs, through Private Google Access. \
         Container-Optimized OS may not be able to download its automatic updates that way (not \
         verified); `zcd down` keeps the data disk unless you add --delete-data"
            .to_owned(),
    );
    notes
}

// ---------------------------------------------------------------------------------------------
// Plan and apply
// ---------------------------------------------------------------------------------------------

/// `zcd postgres init`: reads, decides and stores the plan. Writes nothing.
pub async fn plan_postgres_init(
    ports: PostgresPorts<'_>,
    request: &PostgresRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<PostgresPlan, PostgresError> {
    let manifest = &request.manifest;
    if manifest.recipe != Recipe::ApiPostgresMicro {
        return Err(PostgresError::NotApiPostgresMicro {
            recipe: manifest.recipe,
        });
    }
    let obs = observe(
        ports,
        &request.project,
        &manifest.name,
        manifest.isolated,
        manifest.region.as_deref(),
    )
    .await?;
    let spec = decide(
        Asked {
            project: &request.project,
            app: &manifest.name,
            isolated: manifest.isolated,
            accept: request.accept_free_tier_vm,
            disk_size_gb: request.disk_size_gb,
        },
        &obs,
    )?;
    let notes = notes(&spec, &obs);
    if spec.changes.is_empty() {
        return Ok(PostgresPlan::UpToDate { spec, notes });
    }
    let snapshot = StateSnapshot::of(&obs).map_err(PlanError::State)?;
    let stored = store_plan(
        &request.project,
        PlanBody::PostgresInit(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(PostgresPlan::Planned {
        spec,
        notes,
        stored,
    })
}

/// Plan-digest observer for `zcd apply`.
pub struct PostgresState<'a> {
    ports: PostgresPorts<'a>,
}

impl<'a> PostgresState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: PostgresPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for PostgresState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::PostgresInit(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "postgres-init",
                found: body.kind(),
            });
        };
        let obs = observe(self.ports, &spec.project, &spec.app, spec.isolated, None)
            .await
            .map_err(|err| match err {
                PostgresError::Read { source, .. } => StateError::Port(source),
                other => StateError::Encode(other.to_string()),
            })?;
        StateSnapshot::of(&obs)
    }
}

/// `zcd apply <plan-id>` for a Postgres plan: re-checks project, lifetime and drift, refuses a
/// plan that is not what the live state plans, then runs the changes in order. The plan file is
/// deleted once execution started, also after a failure.
pub async fn apply_postgres_init(
    ports: PostgresPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<PostgresApplied, PostgresError> {
    let plan = load_plan(store, id)?;
    let PlanBody::PostgresInit(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "postgres-init",
            found: plan.body.kind(),
        }
        .into());
    };
    if spec.project != plan.project {
        return Err(PostgresError::PlanMismatch { id: id.clone() });
    }
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &PostgresState::new(ports),
        now,
    )
    .await?;
    let obs = observe(ports, &spec.project, &spec.app, spec.isolated, None).await?;
    let fresh = decide(
        Asked {
            project: &spec.project,
            app: &spec.app,
            isolated: spec.isolated,
            accept: spec.accepted_free_tier_vm,
            disk_size_gb: spec.disk_size_gb,
        },
        &obs,
    )
    .map_err(|_| PostgresError::PlanMismatch { id: id.clone() })?;
    if fresh != **spec {
        return Err(PostgresError::PlanMismatch { id: id.clone() });
    }
    let result = execute(ports, spec, &obs).await;
    match (store.remove(id), result) {
        (Ok(()), result) => result,
        (Err(err), Ok(mut applied)) => {
            applied.plan_left = Some(err.to_string());
            Ok(applied)
        }
        // The failed step matters more; the plan cannot run twice anyway (its digest no longer
        // matches the changed state).
        (Err(_), Err(err)) => Err(err),
    }
}

/// What earlier steps of one apply learned: the reserved IP and the image digest; and the
/// SHA-256 of the VM's start-up configuration the plan was made against.
#[derive(Debug)]
struct Learned {
    address: Option<String>,
    image_digest: Option<String>,
    startup_sha256: Option<String>,
    startup_revision: Option<u32>,
    /// The project number (the kill-switch guard).
    number: ProjectNumber,
    /// What a step found changed and left alone.
    notes: Vec<String>,
}

async fn execute(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    obs: &Observed,
) -> Result<PostgresApplied, PostgresError> {
    let project = &spec.project;
    let mut created = Vec::new();
    if spec.changes.contains(&PostgresChange::CreateAccount) {
        created.push(app_runtime_account(project, &spec.app).email());
    }
    if spec.changes.contains(&PostgresChange::CreateVmAccount) {
        created.push(vm_account(project, &spec.app).email());
    }
    let enabled = spec.changes.contains(&PostgresChange::EnableCompute);
    let mut learned = Learned {
        address: obs.address.as_ref().and_then(|address| address.ip.clone()),
        image_digest: match &spec.image_tag {
            Some(tag) => obs
                .images
                .iter()
                .find(|image| &image.tag == tag)
                .map(|image| image.digest.clone()),
            None => None,
        },
        startup_sha256: obs.vm.as_ref().and_then(|vm| vm.user_data_sha256.clone()),
        startup_revision: obs.vm.as_ref().and_then(|vm| vm.startup_revision),
        number: ProjectNumber(obs.number),
        notes: Vec::new(),
    };
    let mut out = PostgresApplied {
        project: project.clone(),
        app: spec.app.clone(),
        address: learned.address.clone(),
        done: Vec::new(),
        notes: Vec::new(),
        plan_left: None,
    };
    for (index, change) in spec.changes.iter().enumerate() {
        let step = spec.describe(change);
        let (mut account_waits, mut api_waits) = (1, 1);
        let result = loop {
            match run_step(ports, spec, change, &mut learned).await {
                // Right after their creation, a policy (or an instance) naming a new account is
                // refused, and the account's own policy may answer 404. A password is never
                // drawn twice: StoreCredentials is not repeated.
                Err(err)
                    if !matches!(change, PostgresChange::StoreCredentials { .. })
                        && names_new_account(&err, &created)
                        && account_waits < BILLING_PROPAGATION_ATTEMPTS =>
                {
                    let reason = format!(
                        "a service account was just created and is not visible to step {}/{} \
                         yet: waiting {} s ({account_waits}/{})",
                        index + 1,
                        spec.changes.len(),
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    account_waits += 1;
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                }
                // A just-enabled API answers SERVICE_DISABLED for up to a few minutes.
                Err(PortError::ServiceDisabled { service, .. })
                    if enabled && api_waits < API_ATTEMPTS =>
                {
                    let reason = format!(
                        "{service} was just enabled and still answers SERVICE_DISABLED to step \
                         {}/{}: waiting {} s ({api_waits}/{})",
                        index + 1,
                        spec.changes.len(),
                        API_PAUSE.as_secs(),
                        API_ATTEMPTS - 1
                    );
                    api_waits += 1;
                    ports.pause.pause(API_PAUSE, &reason).await;
                }
                other => break other,
            }
        };
        match result {
            Ok(()) => out.done.push(step),
            Err(source) => {
                return Err(PostgresError::StepFailed {
                    step,
                    done: out.done,
                    source,
                });
            }
        }
    }
    out.address = learned.address;
    out.notes = learned.notes;
    Ok(out)
}

async fn run_step(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    change: &PostgresChange,
    learned: &mut Learned,
) -> Result<(), PortError> {
    let project = &spec.project;
    let app = spec.app.as_str();
    let ignore_existing = |result: Result<(), PortError>| match result {
        Err(PortError::AlreadyExists { .. }) => Ok(()),
        other => other,
    };
    match change {
        PostgresChange::EnableCompute => {
            ports
                .service_usage
                .batch_enable(project, &[COMPUTE_API.to_owned()])
                .await
        }
        PostgresChange::CreateNetwork => ignore_existing(
            ports
                .compute
                .insert_network(project, NETWORK, NETWORK_DESCRIPTION)
                .await,
        ),
        PostgresChange::CreateSubnet => ignore_existing(
            ports
                .compute
                .insert_subnetwork(
                    project,
                    &NewSubnetwork {
                        region: POSTGRES_REGION.to_owned(),
                        name: SUBNET.to_owned(),
                        description: SUBNET_DESCRIPTION.to_owned(),
                        network: NETWORK.to_owned(),
                        ip_cidr_range: SUBNET_RANGE.to_owned(),
                        private_google_access: true,
                    },
                )
                .await,
        ),
        PostgresChange::EnablePrivateAccess => {
            ports
                .compute
                .set_private_google_access(project, POSTGRES_REGION, SUBNET, true)
                .await
        }
        PostgresChange::CreateFirewall => ignore_existing(
            ports
                .compute
                .insert_firewall(project, &wanted_firewall(app))
                .await,
        ),
        PostgresChange::UpdateFirewall => {
            ports
                .compute
                .patch_firewall(project, &wanted_firewall(app))
                .await
        }
        PostgresChange::ReserveAddress => {
            ignore_existing(
                ports
                    .compute
                    .insert_internal_address(
                        project,
                        &NewInternalAddress {
                            region: POSTGRES_REGION.to_owned(),
                            name: address_name(app),
                            description: address_description(app),
                            subnetwork: SUBNET.to_owned(),
                        },
                    )
                    .await,
            )?;
            let reserved = ports
                .compute
                .get_address(project, POSTGRES_REGION, &address_name(app))
                .await?;
            match reserved {
                Some(address) if address.description == address_description(app) => {
                    learned.address = address.address;
                    Ok(())
                }
                _ => Err(PortError::FailedPrecondition {
                    message: format!(
                        "the address {} is not zcd's after its creation",
                        address_name(app)
                    ),
                }),
            }
        }
        PostgresChange::CreateAccount => {
            create_app_account(
                ports.iam,
                &app_runtime_account(project, app),
                app,
                ACCOUNT_PURPOSE,
            )
            .await
        }
        PostgresChange::AllowKillSwitch => {
            super::app_account::allow_kill_switch(
                ports.iam,
                &app_runtime_account(project, app),
                &killswitch_member(project),
            )
            .await
        }
        PostgresChange::CreateVmAccount => create_vm_account(ports.iam, project, app).await,
        PostgresChange::GrantImageRead => grant_repository_reader(ports.ar, project, app).await,
        PostgresChange::GrantLogWrite => {
            grant_project_role(
                ports.projects,
                project,
                ROLE_LOG_WRITER,
                &vm_account(project, app).member(),
            )
            .await
        }
        PostgresChange::CopyImage { source, tag } => {
            let image = DockerImageRef {
                repository: system_repository(project),
                package: POSTGRES_PACKAGE.to_owned(),
                tag: tag.clone(),
            };
            if let Some(digest) = ports
                .ar
                .tag_digest(&image.repository, &image.package, &image.tag)
                .await?
            {
                learned.image_digest = Some(digest);
                return Ok(());
            }
            let context = BuildContext::new(vec![BuildFile {
                path: "Dockerfile".to_owned(),
                bytes: copy_dockerfile(source).into_bytes(),
            }])?;
            let digest = ports.builder.build_and_push(&context, &image).await?;
            if !is_image_digest(&digest) {
                return Err(PortError::Unsupported {
                    message: format!("the push of {image} returned `{digest}`, not a digest"),
                });
            }
            learned.image_digest = Some(digest);
            Ok(())
        }
        PostgresChange::CreatePasswordSecret => {
            create_secret(
                ports.secrets,
                &password_secret(project, app),
                &password_labels(app),
            )
            .await
        }
        PostgresChange::RestrictPasswordSecret => {
            restrict_access(
                ports.secrets,
                &password_secret(project, app),
                &vm_account(project, app).member(),
            )
            .await
        }
        PostgresChange::CreateUrlSecret => {
            create_secret(
                ports.secrets,
                &database_secret(project, app),
                &database_labels(app),
            )
            .await
        }
        PostgresChange::RestrictUrlSecret => {
            restrict_access(
                ports.secrets,
                &database_secret(project, app),
                &app_runtime_account(project, app).member(),
            )
            .await
        }
        PostgresChange::StoreCredentials {
            password_versions,
            url_versions,
        } => store_credentials(ports, spec, learned, password_versions, url_versions).await,
        PostgresChange::CreateVm {
            data_disk_gb,
            reuse,
        } => create_vm(ports, spec, learned, *data_disk_gb, *reuse).await,
        PostgresChange::ProtectVm => {
            ports
                .compute
                .set_deletion_protection(&vm_instance(project, app), true)
                .await
        }
        PostgresChange::KeepDataDisk => {
            ports
                .compute
                .set_disk_auto_delete(&vm_instance(project, app), DATA_DEVICE, false)
                .await
        }
        PostgresChange::UpdateStartup {
            image, same_text, ..
        } => update_startup(ports.compute, spec, learned, image, *same_text).await,
        PostgresChange::RestartVm => restart_vm(ports, spec, learned).await,
        PostgresChange::StartVm => start_again(ports, spec, learned).await,
        PostgresChange::ClearRestartMark => {
            set_restart_mark(ports.compute, &vm_instance(project, app), None).await
        }
    }
}

/// Writes the start-up configuration this zcd renders for `image` into the VM's `user-data`,
/// with its revision and (unless only the revision was missing) the VM's last start as read
/// right before, every other metadata item exactly as read and the fingerprint of that read. A
/// write that meets a newer fingerprint (someone changed the metadata meanwhile) reads again
/// once: it is done if the configuration is the wanted one by then, written again if it is still
/// the one the plan saw, and refused otherwise.
async fn update_startup(
    compute: &dyn ComputeApi,
    spec: &PostgresSpec,
    learned: &Learned,
    image: &str,
    same_text: bool,
) -> Result<(), PortError> {
    let name = vm_instance(&spec.project, &spec.app);
    let address = learned
        .address
        .clone()
        .ok_or_else(|| PortError::FailedPrecondition {
            message: format!(
                "the address {} has no IP yet; run `zcd postgres init` again",
                address_name(&spec.app)
            ),
        })?;
    let wanted = render_cloud_init(&CloudInit {
        project: spec.project.clone(),
        app: spec.app.clone(),
        image: image.to_owned(),
        address,
        new_data_disk: false,
    })
    .map_err(|err| PortError::InvalidArgument {
        message: err.to_string(),
    })?;
    let changed = || PortError::FailedPrecondition {
        message: format!(
            "the metadata of the VM {} changed while zcd updated its start-up configuration; \
             run `zcd postgres init` again",
            name.instance
        ),
    };
    let mut attempt = 1;
    loop {
        let Some(vm) = compute.get_instance(&name).await? else {
            return Err(PortError::NotFound {
                resource: name.to_string(),
            });
        };
        let Some((mut items, fingerprint)) = compute.instance_metadata(&name).await? else {
            return Err(PortError::NotFound {
                resource: name.to_string(),
            });
        };
        let current = items.get(METADATA_USER_DATA);
        let revision = items
            .get(METADATA_STARTUP_REVISION)
            .and_then(|value| value.parse::<u32>().ok());
        if current == Some(&wanted) && revision == Some(STARTUP_REVISION) {
            return Ok(());
        }
        if current.map(|text| sha256_hex(text.as_bytes())) != learned.startup_sha256
            || revision != learned.startup_revision
        {
            return Err(changed());
        }
        items.insert(METADATA_USER_DATA.to_owned(), wanted.clone());
        items.insert(
            METADATA_STARTUP_REVISION.to_owned(),
            STARTUP_REVISION.to_string(),
        );
        if !same_text {
            // Google's own time of the VM's last start: still the same at a later read means
            // the VM has not booted with this configuration yet.
            match vm.last_start.map(epoch_secs) {
                Some(secs) => {
                    items.insert(METADATA_STARTUP_WRITTEN.to_owned(), secs.to_string());
                }
                None => {
                    items.remove(METADATA_STARTUP_WRITTEN);
                }
            }
        }
        match compute
            .set_instance_metadata(&name, &items, &fingerprint)
            .await
        {
            Err(PortError::Conflict { .. }) if attempt < METADATA_ATTEMPTS => attempt += 1,
            Err(PortError::Conflict { .. }) => return Err(changed()),
            other => return other,
        }
    }
}

/// Stops and starts the VM. It is read first: a VM that no longer runs (the kill switch or its
/// owner stopped it meanwhile) is left as it is, and so is one while the kill-switch guard is
/// not clear (zcd stops nothing it may not start again). The label `zcd-pg-restarting` with the
/// VM's last start marks it before the stop, so that a start that does not happen is repaired
/// by the next `zcd postgres init`.
async fn restart_vm(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    learned: &mut Learned,
) -> Result<(), PortError> {
    let name = vm_instance(&spec.project, &spec.app);
    let Some(vm) = ports.compute.get_instance(&name).await? else {
        return Err(PortError::NotFound {
            resource: name.to_string(),
        });
    };
    if vm.status != InstanceStatus::Running {
        learned.notes.push(format!(
            "zcd did not restart the VM {}: it is {} now, so the kill switch or its owner \
             stopped it meanwhile, and zcd does not start it. It takes the newest password and \
             start-up configuration at its next start",
            name.instance,
            vm.status.as_api()
        ));
        return Ok(());
    }
    let guard = read_guard(ports, &spec.project, learned.number).await;
    if guard != Guard::Clear {
        learned.notes.push(format!(
            "zcd did not restart the VM {}: the kill-switch guard does not allow zcd to stop it: \
             {}. Postgres keeps running as it started (with the password and start-up \
             configuration of that start). Fix that first, then run `zcd postgres init` again, \
             which restarts it",
            name.instance,
            guard.text()
        ));
        return Ok(());
    }
    let last_start = vm.last_start.map(epoch_secs);
    set_restart_mark(ports.compute, &name, Some(start_stamp(last_start))).await?;
    ports.compute.stop_instance(&name).await?;
    let lead = format!("zcd stopped the VM {} for its restart", name.instance);
    start_after_stop(ports, spec, learned, &name, &lead).await
}

/// Starts the VM an earlier restart by zcd stopped, if it is still stopped with the mark and
/// has not started since.
async fn start_again(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    learned: &mut Learned,
) -> Result<(), PortError> {
    let name = vm_instance(&spec.project, &spec.app);
    let Some(vm) = ports.compute.get_instance(&name).await? else {
        return Err(PortError::NotFound {
            resource: name.to_string(),
        });
    };
    let marked = vm.labels.get(LABEL_RESTARTING).map(String::as_str)
        == Some(start_stamp(vm.last_start.map(epoch_secs)).as_str());
    if !vm.status.startable() || !marked {
        let why = if !vm.status.startable() {
            format!("it is {} now", vm.status.as_api())
        } else if vm.labels.contains_key(LABEL_RESTARTING) {
            "it started since that restart".to_owned()
        } else {
            format!("it has no label {LABEL_RESTARTING} any more")
        };
        learned.notes.push(format!(
            "zcd did not start the VM {}: {why}, so it is no longer the one an earlier restart \
             by zcd left stopped",
            name.instance
        ));
        return Ok(());
    }
    let lead = format!(
        "an earlier restart by zcd stopped the VM {} and did not start it",
        name.instance
    );
    start_after_stop(ports, spec, learned, &name, &lead).await
}

/// Starts the VM zcd stopped and removes the restart mark. zcd stopped it itself, so only a
/// trip of the kill switch keeps it stopped (with the mark, for `zcd postgres init` after
/// `zcd revive`); a guard that cannot be read is read again a few times, and keeps it stopped
/// only if it stays unreadable. A guard that is readable but not to be trusted does not: the
/// kill switch did not trip.
async fn start_after_stop(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    learned: &Learned,
    name: &InstanceName,
    lead: &str,
) -> Result<(), PortError> {
    let mut attempt = 1;
    let guard = loop {
        match read_guard(ports, &spec.project, learned.number).await {
            Guard::Unreadable(text) if attempt < GUARD_ATTEMPTS => {
                let reason = format!(
                    "the kill-switch guard cannot be read before zcd starts the VM {} again \
                     ({text}): waiting {} s ({attempt}/{})",
                    name.instance,
                    GUARD_PAUSE.as_secs(),
                    GUARD_ATTEMPTS - 1
                );
                ports.pause.pause(GUARD_PAUSE, &reason).await;
                attempt += 1;
            }
            guard => break guard,
        }
    };
    let kept = |why: String| PortError::FailedPrecondition {
        message: format!(
            "{lead}, and {why}. The VM stays stopped with the label {LABEL_RESTARTING}: {}",
            if matches!(guard, Guard::Tripped(_)) {
                "run `zcd revive` first, then `zcd postgres init`, which starts it"
            } else {
                "run `zcd postgres init` again once the kill switch can be read, which starts it"
            }
        ),
    };
    match &guard {
        Guard::Tripped(text) => Err(kept(format!("the kill switch tripped meanwhile: {text}"))),
        Guard::Unreadable(text) => Err(kept(format!(
            "zcd cannot tell whether the kill switch tripped meanwhile: {text}"
        ))),
        Guard::Clear | Guard::Untrusted(_) => {
            ports.compute.start_instance(name).await?;
            set_restart_mark(ports.compute, name, None).await
        }
    }
}

/// Sets (`Some`, the VM's [`start_stamp`]) or removes (`None`) the label `zcd-pg-restarting` of
/// the VM, with the label fingerprint of the read (read again after a concurrent change).
async fn set_restart_mark(
    compute: &dyn ComputeApi,
    name: &InstanceName,
    mark: Option<String>,
) -> Result<(), PortError> {
    let mut attempt = 1;
    loop {
        let Some((mut labels, fingerprint)) = compute.instance_labels(name).await? else {
            return Err(PortError::NotFound {
                resource: name.to_string(),
            });
        };
        let changed = match &mark {
            Some(value) => {
                labels
                    .insert(LABEL_RESTARTING.to_owned(), value.clone())
                    .as_ref()
                    != Some(value)
            }
            None => labels.remove(LABEL_RESTARTING).is_some(),
        };
        if !changed {
            return Ok(());
        }
        match compute
            .set_instance_labels(name, &labels, &fingerprint)
            .await
        {
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            other => return other,
        }
    }
}

async fn create_vm_account(
    iam: &dyn IamApi,
    project: &ProjectId,
    app: &str,
) -> Result<(), PortError> {
    let name = vm_account(project, app);
    match iam
        .create_service_account(&name, &vm_account_spec(app))
        .await
    {
        Ok(_) => Ok(()),
        Err(PortError::AlreadyExists { .. }) => match iam.get_service_account(&name).await? {
            Some(found) if vm_account_app(&found) == Some(app) => Ok(()),
            _ => Err(PortError::FailedPrecondition {
                message: format!(
                    "service account {} was created meanwhile, but not as the VM account of {app}",
                    name.email()
                ),
            }),
        },
        Err(err) => Err(err),
    }
}

async fn grant_repository_reader(
    ar: &dyn ArApi,
    project: &ProjectId,
    app: &str,
) -> Result<(), PortError> {
    let repository = system_repository(project);
    let member = vm_account(project, app).member();
    let mut attempt = 1;
    loop {
        let mut policy = ar.get_repository_policy(&repository).await?;
        if !policy.add_member(ROLE_AR_READER, &member) {
            return Ok(());
        }
        match ar.set_repository_policy(&repository, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

/// Adds `member` to the unconditional binding of `role` on the project policy (read-modify-write
/// with the etag, re-read after a concurrent change).
async fn grant_project_role(
    projects: &dyn ProjectsApi,
    project: &ProjectId,
    role: &str,
    member: &Principal,
) -> Result<(), PortError> {
    let mut attempt = 1;
    loop {
        let mut policy = projects.get_iam_policy(project).await?;
        if !policy.add_member(role, member) {
            return Ok(());
        }
        match projects.set_iam_policy(project, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

/// Creates a secret; one created at the same moment by someone else is used only when it
/// carries exactly these labels.
async fn create_secret(
    secrets: &dyn SecretsApi,
    name: &SecretName,
    labels: &crate::ports::Labels,
) -> Result<(), PortError> {
    match secrets.create_secret(name, labels).await {
        Ok(_) => Ok(()),
        Err(PortError::AlreadyExists { .. }) => match secrets.get_secret(name).await? {
            Some(found) if &found.labels == labels => Ok(()),
            _ => Err(PortError::FailedPrecondition {
                message: format!(
                    "secret {} was created meanwhile without zcd's labels",
                    name.secret
                ),
            }),
        },
        Err(err) => Err(err),
    }
}

/// Sets the secret's policy to one unconditional `secretAccessor` binding for `member`, with the
/// etag of the read (re-read after a concurrent change).
async fn restrict_access(
    secrets: &dyn SecretsApi,
    name: &SecretName,
    member: &Principal,
) -> Result<(), PortError> {
    let wanted = vec![IamBinding {
        role: ROLE_SECRET_ACCESSOR.to_owned(),
        members: vec![member.clone()],
        condition: None,
    }];
    let mut attempt = 1;
    loop {
        let current = secrets.get_secret_policy(name).await?;
        if current.bindings == wanted {
            return Ok(());
        }
        let policy = IamPolicy {
            version: current.version,
            etag: current.etag,
            bindings: wanted.clone(),
        };
        match secrets.set_secret_policy(name, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

async fn destroy_versions(
    secrets: &dyn SecretsApi,
    name: &SecretName,
    versions: &[String],
) -> Result<(), PortError> {
    for version in versions {
        let version = SecretVersionName {
            secret: name.clone(),
            version: version.clone(),
        };
        match secrets.destroy_version(&version).await {
            Ok(()) | Err(PortError::NotFound { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Draws a password, stores it and the connection string (one new version each, the newest),
/// records which password version and address the connection string holds, then destroys the
/// older versions. Neither value leaves this function.
async fn store_credentials(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    learned: &Learned,
    password_versions: &[String],
    url_versions: &[String],
) -> Result<(), PortError> {
    let project = &spec.project;
    let app = spec.app.as_str();
    let address = learned
        .address
        .clone()
        .ok_or_else(|| PortError::FailedPrecondition {
            message: format!(
                "the address {} has no IP yet; run `zcd postgres init` again",
                address_name(app)
            ),
        })?;
    let (password, _) = ports.passwords.fresh()?;
    if !url_safe_password(password.expose()) {
        return Err(PortError::InvalidArgument {
            message: "the drawn password has characters a connection string would have to \
                      encode"
                .to_owned(),
        });
    }
    let text = String::from_utf8_lossy(password.expose()).into_owned();
    let url = SecretValue::new(connection_url(&text, &address));
    // The plaintext copy is wiped, like the buffer of `neon::fingerprint`.
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    // Keeps the compiler from dropping the wipe of a buffer that is freed right after.
    std::hint::black_box(&bytes);
    let password_name = password_secret(project, app);
    let url_name = database_secret(project, app);
    let SecretVersionName {
        version: password_version,
        ..
    } = ports.secrets.add_version(&password_name, &password).await?;
    let SecretVersionName {
        version: url_version,
        ..
    } = ports.secrets.add_version(&url_name, &url).await?;
    let annotations: Annotations = [
        (ANNOTATION_ADDRESS, address.as_str()),
        (ANNOTATION_PASSWORD_VERSION, password_version.as_str()),
        (ANNOTATION_VM, vm_name(app).as_str()),
        (
            ANNOTATION_FINGERPRINT,
            crate::reconcile::neon::fingerprint(&url_name, &url).as_str(),
        ),
        (
            crate::reconcile::neon::ANNOTATION_VERSION,
            url_version.as_str(),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    ports
        .secrets
        .merge_annotations(&url_name, &annotations)
        .await?;
    destroy_versions(ports.secrets, &password_name, password_versions).await?;
    destroy_versions(ports.secrets, &url_name, url_versions).await
}

async fn create_vm(
    ports: PostgresPorts<'_>,
    spec: &PostgresSpec,
    learned: &Learned,
    data_disk_gb: u64,
    reuse: bool,
) -> Result<(), PortError> {
    let project = &spec.project;
    let app = spec.app.as_str();
    let missing = |what: &str| PortError::FailedPrecondition {
        message: format!("{what} is not known yet; run `zcd postgres init` again"),
    };
    let address = learned
        .address
        .clone()
        .ok_or_else(|| missing("the VM's internal address"))?;
    let digest = learned
        .image_digest
        .clone()
        .ok_or_else(|| missing("the digest of the Postgres image copy"))?;
    // The plan may be minutes old: another VM or disk appearing since would make this VM (or
    // its disks) billed. Checked again right before the VM is created.
    let budget = read_budget(ports, project, app)
        .await
        .map_err(|err| match err {
            PostgresError::Read { source, .. } => source,
            other => PortError::FailedPrecondition {
                message: other.to_string(),
            },
        })?;
    if let Some(refusal) = budget.refusal(project, app, data_disk_gb) {
        return Err(PortError::FailedPrecondition {
            message: refusal.to_string(),
        });
    }
    // A kept zcd data disk that was never attached holds no data: it gets a file system like a
    // new one. A disk that was attached before is never formatted.
    let new_data_disk = !reuse
        || ports
            .compute
            .get_disk(project, POSTGRES_ZONE, &data_disk_name(app))
            .await?
            .is_some_and(|disk| !disk.attached_before);
    let init = CloudInit {
        project: project.clone(),
        app: app.to_owned(),
        image: vm_image(project, &digest),
        address: address.clone(),
        new_data_disk,
    };
    let metadata = vm_metadata(&init).map_err(|err| PortError::InvalidArgument {
        message: err.to_string(),
    })?;
    let instance = NewInstance {
        name: vm_instance(project, app),
        description: vm_description(app),
        machine_type: MACHINE_TYPE.to_owned(),
        labels: vm_labels(app),
        tags: vec![network_tag(app)],
        service_account: vm_account(project, app).email(),
        scopes: vec![CLOUD_PLATFORM_SCOPE.to_owned()],
        network: NETWORK.to_owned(),
        subnetwork: SUBNET.to_owned(),
        network_ip: address,
        boot_image: COS_IMAGE.to_owned(),
        boot_disk: NewDiskSpec {
            size_gb: BOOT_DISK_GB,
            disk_type: DISK_TYPE.to_owned(),
            labels: vm_labels(app),
        },
        data_disk: DataDisk {
            name: data_disk_name(app),
            device_name: DATA_DEVICE.to_owned(),
            create: (!reuse).then(|| NewDiskSpec {
                size_gb: data_disk_gb,
                disk_type: DISK_TYPE.to_owned(),
                labels: data_labels(app),
            }),
        },
        metadata,
        deletion_protection: true,
        shielded: true,
    };
    match ports.compute.insert_instance(&instance).await {
        // An earlier create that timed out: used only when it is zcd's VM of the app.
        Err(PortError::AlreadyExists { .. }) => {
            match ports.compute.get_instance(&instance.name).await? {
                Some(found) if vm_app(&found) == Some(app) => Ok(()),
                _ => Err(PortError::FailedPrecondition {
                    message: format!(
                        "a VM named {} was created meanwhile, but not by zcd for {app}",
                        instance.name.instance
                    ),
                }),
            }
        }
        other => other,
    }
}

// ---------------------------------------------------------------------------------------------
// What `zcd down` removes
// ---------------------------------------------------------------------------------------------

/// The data disk of an app as `zcd down` sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DownDisk {
    pub size_gb: u64,
    /// It carries zcd's labels for the app.
    pub zcd: bool,
    /// Short names of the VMs it is attached to.
    pub users: Vec<String>,
}

/// The Postgres setup of an app as `zcd down` sees it. Only zcd's resources (by name and
/// description or labels) are listed; the network, the subnet and the image copy count as the
/// app's only when nothing else uses them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PostgresDown {
    /// zcd.toml in the repository says `recipe = "api-postgres-micro"` for the app: what is
    /// left of the shared network after an earlier down is the app's to remove.
    pub postgres_app: bool,
    /// zcd's VM of the app: `Some(deletion protection)`.
    pub vm: Option<bool>,
    /// The VM has the data disk attached with `autoDelete` on (deleting the VM would take it).
    pub data_auto_delete: bool,
    /// A VM with the app's VM name that is not zcd's.
    pub foreign_vm: bool,
    pub data_disk: Option<DownDisk>,
    /// zcd's reserved address of the app exists.
    pub address: bool,
    /// zcd's firewall rule of the app exists.
    pub firewall: bool,
    /// zcd's VM account of the app exists.
    pub vm_account: bool,
    /// The VM account holds `artifactregistry.reader` on `zcd-system`.
    pub image_read: bool,
    /// The VM account holds `logging.logWriter` on the project.
    pub log_write: bool,
    /// zcd's network and subnet exist.
    pub network: bool,
    pub subnet: bool,
    /// Other VMs and firewall rules of the zcd network: while there are any, it stays.
    pub network_users: Vec<String>,
    /// Other zcd database VMs of the project (their apps keep the image copy).
    pub other_apps: Vec<String>,
    /// Versions of the image copy in `zcd-system`.
    pub image_versions: usize,
}

impl PostgresDown {
    /// `true` when the app has (had) a zcd database VM: then `--delete-data` means its disk.
    pub fn is_app(&self) -> bool {
        self.vm.is_some()
            || self.data_disk.is_some()
            || self.address
            || self.firewall
            || self.vm_account
    }

    /// `true` when the zcd network and subnet may go with this down: the app is (or was) an
    /// api-postgres-micro app and nothing else uses the network.
    pub fn network_goes(&self) -> bool {
        (self.is_app() || self.postgres_app) && self.network_users.is_empty()
    }
}

/// Reads what `zcd down <app>` removes of the app's Postgres setup. `compute` is `None` while
/// the Compute Engine API is off: the project then has none of it.
pub async fn observe_down(
    compute: Option<&dyn ComputeApi>,
    iam: &dyn IamApi,
    ar: &dyn ArApi,
    projects: &dyn ProjectsApi,
    project: &ProjectId,
    app: &str,
    postgres_app: bool,
) -> Result<PostgresDown, PortError> {
    let name = vm_instance(project, app);
    let account = vm_account(project, app);
    let mut out = PostgresDown {
        postgres_app,
        ..PostgresDown::default()
    };
    out.vm_account = iam
        .get_service_account(&account)
        .await?
        .is_some_and(|found| vm_account_app(&found) == Some(app));
    // Without the Compute API there is no VM, disk or network. With it, an app without any
    // sign of a database VM (and not an api-postgres-micro app in zcd.toml) reads nothing more.
    let Some(compute) = compute else {
        return Ok(out);
    };
    let instances = compute.list_instances(project).await?;
    out.data_disk = compute
        .get_disk(project, POSTGRES_ZONE, &data_disk_name(app))
        .await?
        .map(|disk| DownDisk {
            size_gb: disk.size_gb,
            zcd: is_data_disk_of(&disk.labels, app),
            users: disk.users,
        });
    let signs = postgres_app
        || out.vm_account
        || out.data_disk.is_some()
        || instances.iter().any(|instance| instance.name == name);
    if !signs {
        return Ok(out);
    }
    let disk_name = data_disk_name(app);
    for instance in &instances {
        if instance.name == name {
            if vm_app(instance) == Some(app) {
                out.vm = Some(instance.deletion_protection);
                out.data_auto_delete = instance
                    .disks
                    .iter()
                    .any(|disk| disk.disk == disk_name && disk.auto_delete);
            } else {
                out.foreign_vm = true;
            }
        } else {
            if let Some(other) = vm_app(instance) {
                out.other_apps.push(other.to_owned());
            }
            if instance
                .network_interfaces
                .iter()
                .any(|nic| nic.network == NETWORK)
            {
                out.network_users.push(format!(
                    "VM {} ({})",
                    instance.name.instance, instance.name.zone
                ));
            }
        }
    }
    out.address = compute
        .get_address(project, POSTGRES_REGION, &address_name(app))
        .await?
        .is_some_and(|address| address.description == address_description(app));
    for rule in compute.list_firewalls(project).await? {
        if rule.name == firewall_name(app) {
            out.firewall = rule.description == firewall_description(app);
        } else if rule.network == NETWORK {
            out.network_users
                .push(format!("firewall rule {}", rule.name));
        }
    }
    // A Cloud Router keeps the network too (Google refuses to delete a network that has one).
    for router in compute.list_routers(project).await? {
        if router.network == NETWORK {
            out.network_users
                .push(format!("Cloud Router {} ({})", router.name, router.region));
        }
    }
    out.network = compute
        .get_network(project, NETWORK)
        .await?
        .is_some_and(|network| network.description == NETWORK_DESCRIPTION);
    out.subnet = compute
        .get_subnetwork(project, POSTGRES_REGION, SUBNET)
        .await?
        .is_some_and(|subnet| subnet.description == SUBNET_DESCRIPTION);
    let member = account.member();
    let system = system_repository(project);
    let repository = ar.get_repository(&system).await?.is_some();
    if out.vm_account {
        out.log_write = projects
            .get_iam_policy(project)
            .await?
            .has_member(ROLE_LOG_WRITER, &member);
        out.image_read = repository
            && ar
                .get_repository_policy(&system)
                .await?
                .has_member(ROLE_AR_READER, &member);
    }
    if repository
        && out.other_apps.is_empty()
        && (out.vm.is_some() || out.vm_account || postgres_app)
    {
        out.image_versions = ar
            .list_images(&system)
            .await?
            .iter()
            .filter(|image| image.package == POSTGRES_PACKAGE)
            .count();
    }
    out.other_apps.sort();
    out.other_apps.dedup();
    out.network_users.sort();
    Ok(out)
}
