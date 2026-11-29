//! Names, labels and the start-up configuration of the database VM of an `api-postgres-micro`
//! app, and the checks a person's deploy runs before it builds.
//!
//! **Names** follow the app: the VM `zcd-pg-<app>-vm`, its data disk `zcd-pg-<app>-data`, its
//! reserved internal address `zcd-pg-<app>-ip`, the firewall rule `zcd-pg-<app>-5432` and the
//! network tag `zcd-pg-<app>-db` the rule targets. Every app of a project shares one network
//! [`NETWORK`] with one subnet [`SUBNET`] in [`POSTGRES_REGION`].
//!
//! **Identity.** Networks, subnets, firewall rules and addresses carry no labels zcd relies on:
//! zcd's own are recognised by name **and** description. The VM and its boot disk carry
//! `zcd-project=<app>` and `zcd-purpose=postgres-vm`; the data disk carries
//! `zcd-data-of=<app>` and `zcd-purpose=postgres-data` and **not** `zcd-project`, so `zcd down`
//! can keep it without its verification counting a leftover. The VM runs as its own account
//! `zcd-db-<22 hex of sha256(app)>` ("zcd database VM of <app>", identity = display name and
//! hash, like the app's own runtime account), never as the default compute account, which holds
//! the editor role.

use std::collections::BTreeMap;

use crate::killswitch_image::{KILLSWITCH_REGION, SYSTEM_REPOSITORY};
use crate::manifest::{LABEL_PROJECT, Manifest, Recipe};
use crate::plan::sha256_hex;
use crate::ports::{
    ComputeApi, Instance, InstanceName, InstanceStatus, Labels, NewServiceAccount, PortError,
    ProjectId, PublicImage, RepositoryName, SecretName, ServiceAccount, ServiceAccountName,
    VpcEgress,
};
use crate::reconcile::init::LABEL_PURPOSE;

/// The only region of the recipe: the free e2-micro exists only in a few US regions, and Direct
/// VPC egress needs the subnet in the service's region.
pub const POSTGRES_REGION: &str = "us-central1";
/// The zone of every database VM. Any zone of the region is in the free tier, so zcd does not
/// ask for one.
pub const POSTGRES_ZONE: &str = "us-central1-a";
/// Regions whose e2-micro the Compute Engine free tier covers (Google's free tier page).
pub const FREE_VM_REGIONS: [&str; 3] = ["us-central1", "us-west1", "us-east1"];
/// Compute Engine API.
pub const COMPUTE_API: &str = "compute.googleapis.com";
/// The zcd network of a project (custom mode, no automatic subnets).
pub const NETWORK: &str = "zcd-net";
/// Its subnet in [`POSTGRES_REGION`].
pub const SUBNET: &str = "zcd-net-us-central1";
/// The subnet's range. Subnets cost nothing; a /24 leaves Cloud Run room, since Direct VPC
/// egress takes addresses in blocks and holds them for a while after instances go away.
pub const SUBNET_RANGE: &str = "10.80.0.0/24";
/// Description that marks the network as zcd's.
pub const NETWORK_DESCRIPTION: &str =
    "zcd: private network of the api-postgres-micro apps of this project";
/// Description that marks the subnet as zcd's.
pub const SUBNET_DESCRIPTION: &str = "zcd: database VMs and Direct VPC egress of the \
     api-postgres-micro apps of this project (Private Google Access on)";
/// The only machine type of the recipe (free tier: one per billing account).
pub const MACHINE_TYPE: &str = "e2-micro";
/// The only disk type of the recipe (free tier: 30 GB-month).
pub const DISK_TYPE: &str = "pd-standard";
/// Boot disk size.
pub const BOOT_DISK_GB: u64 = 10;
/// Data disk size unless `--disk-size` says otherwise.
pub const DEFAULT_DATA_DISK_GB: u64 = 10;
/// Smallest data disk (the pd-standard minimum zcd assumes).
pub const MIN_DATA_DISK_GB: u64 = 10;
/// pd-standard GB-months the free tier covers per billing account.
pub const FREE_DISK_GB: u64 = 30;
/// Boot image: the stable Container-Optimized OS family.
pub const COS_IMAGE: &str = "projects/cos-cloud/global/images/family/cos-stable";
/// Registry of the official Postgres image.
pub const POSTGRES_REGISTRY: &str = "docker.io";
/// Repository of the official Postgres image.
pub const POSTGRES_REPOSITORY: &str = "library/postgres";
/// The tag zcd copies: Postgres 17 on Alpine. A data directory belongs to one major version, so
/// zcd never moves an existing VM to another tag.
pub const POSTGRES_TAG: &str = "17-alpine";
/// Package of the copied image in `zcd-system`.
pub const POSTGRES_PACKAGE: &str = "postgres";
/// Port Postgres listens on.
pub const POSTGRES_PORT: u16 = 5432;
/// Database role of the app: owns its database, no superuser (the connection string's role).
pub const DB_USER: &str = "app";
/// Superuser of the database VM: reachable only inside the VM (no password for remote logins).
pub const SUPERUSER: &str = "postgres";
/// Database of the app.
pub const DB_NAME: &str = "app";
/// Device name of the data disk (`/dev/disk/by-id/google-<name>`).
pub const DATA_DEVICE: &str = "zcd-pgdata";
/// Where the VM mounts the data disk.
pub const DATA_MOUNT: &str = "/mnt/disks/zcd-pgdata";
/// Label of the data disk with the app's name (not `zcd-project`: see the module docs).
pub const LABEL_DATA_OF: &str = "zcd-data-of";
/// `zcd-purpose` of the VM and its boot disk.
pub const PURPOSE_VM: &str = "postgres-vm";
/// `zcd-purpose` of the data disk.
pub const PURPOSE_DATA: &str = "postgres-data";
/// `zcd-purpose` of the password secret.
pub const PURPOSE_PASSWORD: &str = "db-password";
/// Suffix of the password secret: `zcd-<app>-db-password`.
pub const PASSWORD_SECRET_SUFFIX: &str = "-db-password";
/// The VM pulls the Postgres image from `zcd-system`.
pub const ROLE_AR_READER: &str = "roles/artifactregistry.reader";
/// The VM's logs go to Cloud Logging.
pub const ROLE_LOG_WRITER: &str = "roles/logging.logWriter";
/// Prefix of the VM's account.
pub const VM_ACCOUNT_PREFIX: &str = "zcd-db-";
/// Annotation of the connection-string secret: the IP it points at.
pub const ANNOTATION_ADDRESS: &str = "zcd-pg-address";
/// Annotation of the connection-string secret: the password secret's version it holds.
pub const ANNOTATION_PASSWORD_VERSION: &str = "zcd-pg-password-version";
/// Annotation of the connection-string secret: the VM it points at (`zcd ls`).
pub const ANNOTATION_VM: &str = "zcd-pg-vm";
/// Metadata key with the image the VM runs (no secret, read back by `zcd postgres init`).
pub const METADATA_IMAGE: &str = "zcd-postgres-image";
/// Metadata key of the cloud-init configuration.
pub const METADATA_USER_DATA: &str = "user-data";
/// Metadata key that sends the VM's logs to Cloud Logging.
pub const METADATA_LOGGING: &str = "google-logging-enabled";
/// Metadata key set only on a VM created together with its data disk: the VM may format that
/// disk once. Without it, a disk without a file system stops the VM's Postgres, never `mkfs`.
pub const METADATA_NEW_DATA_DISK: &str = "zcd-pg-new-data-disk";
/// Priority of the firewall rule.
pub const FIREWALL_PRIORITY: u32 = 1000;
/// The start-up configuration of the VM (`templates/postgres-micro/cloud-init.yaml`).
pub const CLOUD_INIT_TEMPLATE: &str =
    include_str!("../../../../../templates/postgres-micro/cloud-init.yaml");
/// Revision of [`CLOUD_INIT_TEMPLATE`], written next to it into the VM's metadata
/// ([`METADATA_STARTUP_REVISION`]). `zcd postgres init` rewrites the start-up configuration of
/// every VM whose revision is missing or lower, and restarts it. **Bump it only for a change
/// that alters what the VM does** (a rule, a mount, a command), never for comments or wording.
///
/// 1: the first template (no revision item on the VM). 2: the packet filter matches the
/// connection's original source; the first one dropped Postgres' replies.
pub const STARTUP_REVISION: u32 = 2;
/// Metadata key with the [`STARTUP_REVISION`] of the VM's start-up configuration.
pub const METADATA_STARTUP_REVISION: &str = "zcd-pg-startup-revision";
/// Metadata key with when zcd last rewrote the start-up configuration of an existing VM, in
/// seconds since the epoch by the clock of the machine that ran the apply. A running VM that
/// started before it still runs the older configuration.
pub const METADATA_STARTUP_WRITTEN: &str = "zcd-pg-startup-written";
/// Label zcd sets on the VM right before the stop of its own restart (seconds since the epoch)
/// and removes after the start: a stopped VM that carries it was stopped by zcd, not by the kill
/// switch or its owner.
pub const LABEL_RESTARTING: &str = "zcd-pg-restarting";
/// Start of the display name of the VM's account; the app name follows.
const VM_ACCOUNT_DISPLAY_PREFIX: &str = "zcd database VM of ";
/// Hex characters of the app name's SHA-256 in the VM's account ID (29 characters in all).
const VM_ACCOUNT_HASH_CHARS: usize = 22;

/// `zcd-pg-<app>-vm`.
pub fn vm_name(app: &str) -> String {
    format!("zcd-pg-{app}-vm")
}

/// The VM of `app` in `project`.
pub fn vm_instance(project: &ProjectId, app: &str) -> InstanceName {
    InstanceName {
        project: project.clone(),
        zone: POSTGRES_ZONE.to_owned(),
        instance: vm_name(app),
    }
}

/// `zcd-pg-<app>-data`.
pub fn data_disk_name(app: &str) -> String {
    format!("zcd-pg-{app}-data")
}

/// `zcd-pg-<app>-ip`.
pub fn address_name(app: &str) -> String {
    format!("zcd-pg-{app}-ip")
}

/// `zcd-pg-<app>-5432`.
pub fn firewall_name(app: &str) -> String {
    format!("zcd-pg-{app}-{POSTGRES_PORT}")
}

/// `zcd-pg-<app>-db`: the network tag the firewall rule targets.
pub fn network_tag(app: &str) -> String {
    format!("zcd-pg-{app}-db")
}

/// Description of the firewall rule (zcd's by name and description).
pub fn firewall_description(app: &str) -> String {
    format!("zcd: Postgres of {app}, reachable only from the zcd subnet")
}

/// Description of the reserved address.
pub fn address_description(app: &str) -> String {
    format!("zcd: internal address of the database VM of {app}")
}

/// Description of the VM.
pub fn vm_description(app: &str) -> String {
    format!("zcd: Postgres of the app {app} (api-postgres-micro)")
}

/// `zcd-<app>-db-password`.
pub fn password_secret_id(app: &str) -> String {
    format!("zcd-{app}{PASSWORD_SECRET_SUFFIX}")
}

/// The password secret of `app`.
pub fn password_secret(project: &ProjectId, app: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: password_secret_id(app),
    }
}

/// Labels of the password secret.
pub fn password_labels(app: &str) -> Labels {
    [
        (LABEL_PROJECT.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_PASSWORD.to_owned()),
    ]
    .into()
}

/// Labels of the VM and its boot disk.
pub fn vm_labels(app: &str) -> Labels {
    [
        (LABEL_PROJECT.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_VM.to_owned()),
    ]
    .into()
}

/// Labels of the data disk.
pub fn data_labels(app: &str) -> Labels {
    [
        (LABEL_DATA_OF.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_DATA.to_owned()),
    ]
    .into()
}

/// The app whose database VM `instance` is (labels `zcd-project=<app>`,
/// `zcd-purpose=postgres-vm` and the name [`vm_name`] of that app).
pub fn vm_app(instance: &Instance) -> Option<&str> {
    let app = instance.labels.get(LABEL_PROJECT)?;
    (instance.labels.get(LABEL_PURPOSE).map(String::as_str) == Some(PURPOSE_VM)
        && instance.name.instance == vm_name(app))
    .then_some(app.as_str())
}

/// `true` if `labels` are those of the data disk of `app`.
pub fn is_data_disk_of(labels: &Labels, app: &str) -> bool {
    labels.get(LABEL_DATA_OF).map(String::as_str) == Some(app)
        && labels.get(LABEL_PURPOSE).map(String::as_str) == Some(PURPOSE_DATA)
}

/// `zcd-db-` and the first 22 hex characters of the SHA-256 of the app name.
pub fn vm_account_id(app: &str) -> String {
    let hash = sha256_hex(app.as_bytes());
    format!("{VM_ACCOUNT_PREFIX}{}", &hash[..VM_ACCOUNT_HASH_CHARS])
}

/// The VM's account of `app` in `project`.
pub fn vm_account(project: &ProjectId, app: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: vm_account_id(app),
    }
}

/// Display name and description of the VM's account.
pub fn vm_account_spec(app: &str) -> NewServiceAccount {
    NewServiceAccount {
        display_name: format!("{VM_ACCOUNT_DISPLAY_PREFIX}{app}"),
        description: format!(
            "Runs the database VM of the zcd app {app}: pulls the Postgres image and reads only \
             the password secret {}",
            password_secret_id(app)
        ),
    }
}

/// The app whose VM account `account` is (display name **and** hash), else `None`.
pub fn vm_account_app(account: &ServiceAccount) -> Option<&str> {
    let app = account
        .display_name
        .strip_prefix(VM_ACCOUNT_DISPLAY_PREFIX)?;
    (vm_account_id(app) == account.name.account_id).then_some(app)
}

/// `true` for the default compute account of a project (`<number>-compute@developer...`).
pub fn is_default_compute_account(email: &str) -> bool {
    email
        .strip_suffix("-compute@developer.gserviceaccount.com")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The official image and tag zcd copies.
pub fn postgres_source() -> PublicImage {
    PublicImage {
        registry: POSTGRES_REGISTRY.to_owned(),
        repository: POSTGRES_REPOSITORY.to_owned(),
        tag: POSTGRES_TAG.to_owned(),
    }
}

/// `zcd-system` in `us-central1`: where the copy lives, next to the kill-switch image.
pub fn system_repository(project: &ProjectId) -> RepositoryName {
    RepositoryName {
        project: project.clone(),
        location: KILLSWITCH_REGION.to_owned(),
        repository: SYSTEM_REPOSITORY.to_owned(),
    }
}

/// Tag of the copy of `source_digest`: `17-alpine-<12 hex>`.
pub fn copy_tag(source_digest: &str) -> String {
    let hex = source_digest.trim_start_matches("sha256:");
    format!("{POSTGRES_TAG}-{}", &hex[..hex.len().min(12)])
}

/// `true` for a tag [`copy_tag`] makes.
pub fn is_copy_tag(tag: &str) -> bool {
    tag.strip_prefix(POSTGRES_TAG)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|hex| {
            hex.len() == 12
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// The Dockerfile of the copy: `FROM` the official image pinned by digest, nothing else.
pub fn copy_dockerfile(source_digest: &str) -> String {
    format!(
        "# Copy of the official Postgres image for a VM without internet access.\n\
         FROM {POSTGRES_REGISTRY}/{POSTGRES_REPOSITORY}:{POSTGRES_TAG}@{source_digest}\n"
    )
}

/// `us-central1-docker.pkg.dev`: the registry host the VM pulls from.
pub fn registry_host() -> String {
    format!("{KILLSWITCH_REGION}-docker.pkg.dev")
}

/// The image reference the VM runs: the copy in `zcd-system` by digest.
pub fn vm_image(project: &ProjectId, digest: &str) -> String {
    format!(
        "{}/{project}/{SYSTEM_REPOSITORY}/{POSTGRES_PACKAGE}@{digest}",
        registry_host()
    )
}

/// Everything the start-up configuration needs. None of it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudInit {
    pub project: ProjectId,
    pub app: String,
    /// [`vm_image`]: pinned by digest.
    pub image: String,
    /// The reserved internal IP; Postgres is published only there.
    pub address: String,
    /// The data disk holds no data: the apply creates it with the VM, or it is a kept zcd disk
    /// that was never attached. Only then may the VM format it (once).
    pub new_data_disk: bool,
}

/// Why the start-up configuration was not rendered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CloudInitError {
    #[error("the image `{0}` is not pinned by a sha256 digest")]
    Unpinned(String),
    #[error("`{0}` is not an IPv4 address")]
    Address(String),
}

/// The VM's cloud-init `user-data`: [`CLOUD_INIT_TEMPLATE`] with its placeholders filled. Refuses
/// an image without a digest and an address that is not plain IPv4 (it goes into a shell line).
pub fn render_cloud_init(input: &CloudInit) -> Result<String, CloudInitError> {
    let pinned = input
        .image
        .rsplit_once('@')
        .is_some_and(|(_, digest)| crate::ports::is_image_digest(digest));
    if !pinned {
        return Err(CloudInitError::Unpinned(input.image.clone()));
    }
    if input.address.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(CloudInitError::Address(input.address.clone()));
    }
    let values: BTreeMap<&str, String> = [
        ("APP", input.app.clone()),
        ("PROJECT", input.project.to_string()),
        ("IMAGE", input.image.clone()),
        ("ADDRESS", input.address.clone()),
        ("PORT", POSTGRES_PORT.to_string()),
        ("SUBNET_RANGE", SUBNET_RANGE.to_owned()),
        ("DATA_DEVICE", DATA_DEVICE.to_owned()),
        ("DATA_MOUNT", DATA_MOUNT.to_owned()),
        ("REGISTRY", registry_host()),
        ("PASSWORD_SECRET", password_secret_id(&input.app)),
        ("DB_USER", DB_USER.to_owned()),
        ("DB_NAME", DB_NAME.to_owned()),
        ("SUPERUSER", SUPERUSER.to_owned()),
        ("FORMAT_FLAG", METADATA_NEW_DATA_DISK.to_owned()),
    ]
    .into();
    let mut out = CLOUD_INIT_TEMPLATE.to_owned();
    for (key, value) in &values {
        out = out.replace(&format!("{{{{{key}}}}}"), value);
    }
    Ok(out)
}

/// The metadata of a new VM: its cloud-init with its revision, the image it runs, Cloud Logging
/// on and, only when the data disk is new, the flag that lets the VM format it.
pub fn vm_metadata(input: &CloudInit) -> Result<BTreeMap<String, String>, CloudInitError> {
    let mut metadata: BTreeMap<String, String> = [
        (METADATA_USER_DATA.to_owned(), render_cloud_init(input)?),
        (
            METADATA_STARTUP_REVISION.to_owned(),
            STARTUP_REVISION.to_string(),
        ),
        (METADATA_IMAGE.to_owned(), input.image.clone()),
        (METADATA_LOGGING.to_owned(), "true".to_owned()),
    ]
    .into();
    if input.new_data_disk {
        metadata.insert(METADATA_NEW_DATA_DISK.to_owned(), "true".to_owned());
    }
    Ok(metadata)
}

/// Start of the command that runs Postgres in the systemd unit of the start-up configuration.
const DOCKER_RUN: &str = "ExecStart=/usr/bin/docker run";

/// The image a start-up configuration runs: the last word of its one `ExecStart=/usr/bin/docker
/// run` command, continuation lines included (every configuration zcd has rendered puts the
/// image there), when it is pinned by digest (`...@sha256:<64 hex>`). `None` when there is no
/// such command or more than one, or when its last word is not a pinned reference: a
/// configuration zcd did not render, or one edited by hand.
pub fn startup_image(user_data: &str) -> Option<String> {
    let mut lines = user_data.lines().map(str::trim);
    let mut found = Vec::new();
    while let Some(line) = lines.next() {
        let Some(mut rest) = line.strip_prefix(DOCKER_RUN) else {
            continue;
        };
        let mut words: Vec<&str> = Vec::new();
        loop {
            match rest.strip_suffix('\\') {
                Some(head) => {
                    words.extend(head.split_whitespace());
                    rest = lines.next()?;
                }
                None => {
                    words.extend(rest.split_whitespace());
                    break;
                }
            }
        }
        found.push(words.last().copied());
    }
    match found.as_slice() {
        [Some(image)] if pinned(image) => Some((*image).to_owned()),
        _ => None,
    }
}

/// `true` for `<name>@sha256:<64 hex>` with a non-empty name that is not an option.
fn pinned(image: &str) -> bool {
    !image.starts_with('-')
        && image
            .rsplit_once('@')
            .is_some_and(|(name, digest)| !name.is_empty() && crate::ports::is_image_digest(digest))
}

/// The Postgres major version a tag names, the one a data directory belongs to: its leading
/// digits from 10 on (`17-alpine-0123456789ab` → `17`), and major and minor below 10, where the
/// first two numbers made the major version (`9.6-alpine` → `9.6`, never equal to `9.5`).
/// `None` when the tag starts with no number, or a version below 10 has no minor number.
pub fn tag_major(tag: &str) -> Option<String> {
    let major: String = tag.chars().take_while(char::is_ascii_digit).collect();
    let number: u32 = major.parse().ok()?;
    if number >= 10 {
        return Some(number.to_string());
    }
    let minor: String = tag[major.len()..]
        .strip_prefix('.')?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let minor: u32 = minor.parse().ok()?;
    Some(format!("{number}.{minor}"))
}

/// The Postgres major version ([`tag_major`]) of an image reference that carries a tag
/// (`docker.io/library/postgres:16-alpine@sha256:...` → `16`); `None` without a tag, like zcd's
/// copy, which the VM runs by digest only.
pub fn image_tag_major(image: &str) -> Option<String> {
    let name = image.split_once('@').map_or(image, |(name, _)| name);
    let (_, tag) = name.rsplit('/').next()?.split_once(':')?;
    tag_major(tag)
}

/// `postgres://app:<password>@<address>:5432/app`. The password has only URL-safe characters
/// (checked by the caller), so nothing is percent-encoded.
pub fn connection_url(password: &str, address: &str) -> String {
    format!("postgres://{DB_USER}:{password}@{address}:{POSTGRES_PORT}/{DB_NAME}")
}

/// `true` for a password zcd puts into a URL unchanged: at least 12 characters, only letters,
/// digits and `-._~`.
pub fn url_safe_password(password: &[u8]) -> bool {
    password.len() >= crate::preview::MIN_PASSWORD_CHARS
        && password
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Direct VPC egress of an `api-postgres-micro` app's production revision; `None` for every
/// other recipe.
pub fn postgres_vpc_egress(manifest: &Manifest) -> Option<VpcEgress> {
    (manifest.recipe == Recipe::ApiPostgresMicro).then(|| VpcEgress {
        network: NETWORK.to_owned(),
        subnetwork: SUBNET.to_owned(),
    })
}

// ---------------------------------------------------------------------------------------------
// Deploy check
// ---------------------------------------------------------------------------------------------

/// Why an `api-postgres-micro` deploy cannot reach its database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostgresProblem {
    /// The zcd subnet is missing (or is not zcd's).
    NoSubnet,
    /// Private Google Access is off on the zcd subnet: the VM cannot pull or read its secret.
    NoPrivateAccess,
    /// The database VM does not exist.
    NoVm { vm: String },
    /// A VM of that name exists but is not zcd's.
    ForeignVm { vm: String },
    /// The VM is not running (the kill switch stops it at 50 % of the budget).
    NotRunning { vm: String, status: String },
    /// A read failed.
    Read(PortError),
}

impl PostgresProblem {
    /// What is missing, as a sentence fragment.
    pub fn text(&self) -> String {
        match self {
            Self::NoSubnet => format!(
                "the zcd subnet {SUBNET} of network {NETWORK} in {POSTGRES_REGION} does not \
                 exist, so the service has no private path to the database"
            ),
            Self::NoPrivateAccess => format!(
                "Private Google Access is off on the subnet {SUBNET}: the database VM can \
                 neither pull its image nor read its password"
            ),
            Self::NoVm { vm } => format!("the database VM {vm} does not exist"),
            Self::ForeignVm { vm } => format!(
                "a VM named {vm} exists but is not zcd's (it lacks the labels \
                 {LABEL_PROJECT}=<app> and {LABEL_PURPOSE}={PURPOSE_VM})"
            ),
            Self::NotRunning { vm, status } => format!(
                "the database VM {vm} is {status}, not RUNNING; the budget kill switch stops it \
                 at 50 % (then `zcd revive` starts it again), otherwise start it with `gcloud \
                 compute instances start {vm} --zone {POSTGRES_ZONE}`"
            ),
            Self::Read(err) => format!("a read failed: {err}"),
        }
    }
}

/// Checks before a person's deploy of `app`: the zcd subnet exists with Private Google Access,
/// the database VM exists, is zcd's and runs. (The connection-string secret and the app's own
/// account are checked like those of `api-neon`.)
pub async fn check_postgres_setup(
    compute: &dyn ComputeApi,
    project: &ProjectId,
    app: &str,
) -> Result<(), PostgresProblem> {
    match compute
        .get_subnetwork(project, POSTGRES_REGION, SUBNET)
        .await
        .map_err(PostgresProblem::Read)?
    {
        Some(subnet) if subnet.description == SUBNET_DESCRIPTION && subnet.network == NETWORK => {
            if !subnet.private_google_access {
                return Err(PostgresProblem::NoPrivateAccess);
            }
        }
        _ => return Err(PostgresProblem::NoSubnet),
    }
    let name = vm_instance(project, app);
    let vm = name.instance.clone();
    match compute
        .get_instance(&name)
        .await
        .map_err(PostgresProblem::Read)?
    {
        None => Err(PostgresProblem::NoVm { vm }),
        Some(found) if vm_app(&found) != Some(app) => Err(PostgresProblem::ForeignVm { vm }),
        Some(found) if found.status != InstanceStatus::Running => {
            Err(PostgresProblem::NotRunning {
                vm,
                status: found.status.as_api().to_owned(),
            })
        }
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    fn digest() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    fn input() -> CloudInit {
        CloudInit {
            project: project(),
            app: "todo".into(),
            image: vm_image(&project(), &digest()),
            address: "10.80.0.2".into(),
            new_data_disk: true,
        }
    }

    #[test]
    fn names_fit_compute_engine_and_iam_rules() {
        let longest = "a".repeat(38) + "-";
        for name in [
            vm_name(&longest),
            data_disk_name(&longest),
            address_name(&longest),
            firewall_name(&longest),
            network_tag(&longest),
        ] {
            assert!(name.len() <= 63, "{name}");
            assert!(name.starts_with("zcd-pg-"), "{name}");
            assert!(!name.ends_with('-'), "{name}");
        }
        let id = vm_account_id("todo");
        assert_eq!(id.len(), 29);
        assert!(id.starts_with(VM_ACCOUNT_PREFIX));
        assert_ne!(
            id,
            crate::reconcile::app_account::app_runtime_account_id("todo")
        );
        assert_eq!(password_secret_id("todo"), "zcd-todo-db-password");
    }

    #[test]
    fn the_vm_account_is_recognised_by_name_and_hash() {
        let spec = vm_account_spec("todo");
        let account = |id: String, display: &str| ServiceAccount {
            name: ServiceAccountName {
                project: project(),
                account_id: id,
            },
            display_name: display.into(),
            email: String::new(),
            unique_id: "1".into(),
            disabled: false,
        };
        assert_eq!(
            vm_account_app(&account(vm_account_id("todo"), &spec.display_name)),
            Some("todo")
        );
        assert_eq!(
            vm_account_app(&account(vm_account_id("other"), &spec.display_name)),
            None
        );
        assert!(is_default_compute_account(
            "123456789-compute@developer.gserviceaccount.com"
        ));
        assert!(!is_default_compute_account(
            "zcd-db-1@zcd-home-4f2a1c.iam.gserviceaccount.com"
        ));
    }

    #[test]
    fn copy_tags_follow_the_source_digest() {
        let tag = copy_tag(&digest());
        assert_eq!(tag, "17-alpine-abababababab");
        assert!(is_copy_tag(&tag));
        assert!(!is_copy_tag("17-alpine"));
        assert!(!is_copy_tag("16-alpine-abababababab"));
        assert!(copy_dockerfile(&digest()).contains(&format!(
            "FROM docker.io/library/postgres:17-alpine@{}",
            digest()
        )));
    }

    #[test]
    fn the_start_up_configuration_pins_the_image_and_holds_no_secret() {
        let text = render_cloud_init(&input()).expect("rendered");
        assert!(text.starts_with("#cloud-config\n"));
        assert!(!text.contains("{{"), "every placeholder is filled");
        assert!(text.contains(&format!(
            "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/postgres@{}",
            digest()
        )));
        assert!(text.contains("--publish 10.80.0.2:5432:5432"));
        assert!(
            !text.contains("0.0.0.0"),
            "published on the VM's own address only"
        );
        assert!(text.contains("--volume /mnt/disks/zcd-pgdata:/var/lib/postgresql/data"));
        assert!(text.contains("/dev/disk/by-id/google-zcd-pgdata"));
        // Docker-published traffic is filtered in DOCKER-USER, not INPUT, by the connection's
        // original source: Postgres' replies pass DOCKER-USER with the container's address as
        // packet source, so a `-s` match would drop them.
        assert!(text.contains(
            "-I DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 ! --ctorigsrc 10.80.0.0/24 \
             -j DROP"
        ));
        assert!(
            !text.contains("! -s 10.80.0.0/24"),
            "no packet source match"
        );
        assert!(!text.contains("-A INPUT"));
        // Formatting needs the flag of a disk created with this VM, and happens once.
        assert!(text.contains("instance/attributes/zcd-pg-new-data-disk"));
        assert!(text.contains("[ \"$flag\" != \"true\" ] || [ -e \"$marker\" ]"));
        // The connection string's role owns the database; the superuser loses its password.
        assert!(text.contains("--env POSTGRES_USER=postgres"));
        assert!(text.contains(
            "ALTER ROLE app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION \
             NOBYPASSRLS PASSWORD :'pw';"
        ));
        assert!(text.contains("ALTER DATABASE app OWNER TO app;"));
        assert!(text.contains("ALTER ROLE postgres WITH PASSWORD NULL;"));
        let logging_off = text.find("SET log_statement = none;").expect("logging off");
        assert!(logging_off < text.find("\\set pw").expect("password read"));
        assert!(text.contains(
            "secretmanager.googleapis.com/v1/projects/zcd-home-4f2a1c/secrets/\
             zcd-todo-db-password/versions/latest:access"
        ));
        assert!(text.contains("POSTGRES_PASSWORD_FILE="));
        assert!(
            !text.contains("POSTGRES_PASSWORD="),
            "never the password itself"
        );
        assert!(text.contains(
            "docker-credential-gcr configure-docker --registries us-central1-docker.pkg.dev"
        ));
        // The token goes through a header file, never a command line.
        assert!(text.contains("curl -sf -H @\"$header\""));
        assert!(!text.contains("Bearer $token"));
    }

    #[test]
    fn rendering_refuses_a_moving_tag_or_an_odd_address() {
        let mut moving = input();
        moving.image = "us-central1-docker.pkg.dev/p/zcd-system/postgres:17-alpine".into();
        assert!(matches!(
            render_cloud_init(&moving),
            Err(CloudInitError::Unpinned(_))
        ));
        let mut odd = input();
        odd.address = "10.80.0.2; rm -rf /".into();
        assert!(matches!(
            render_cloud_init(&odd),
            Err(CloudInitError::Address(_))
        ));
        let metadata = vm_metadata(&input()).expect("metadata");
        assert_eq!(metadata[METADATA_LOGGING], "true");
        assert_eq!(metadata[METADATA_STARTUP_REVISION], "2");
        assert!(
            !metadata.contains_key(METADATA_STARTUP_WRITTEN),
            "a new VM boots with its configuration: no restart marker"
        );
        assert_eq!(metadata[METADATA_IMAGE], input().image);
        assert_eq!(metadata[METADATA_NEW_DATA_DISK], "true");
        let mut kept = input();
        kept.new_data_disk = false;
        assert!(
            !vm_metadata(&kept)
                .expect("metadata")
                .contains_key(METADATA_NEW_DATA_DISK),
            "a kept data disk is never formatted"
        );
    }

    #[test]
    fn the_image_is_read_back_from_a_rendered_configuration_only() {
        let text = render_cloud_init(&input()).expect("rendered");
        assert_eq!(startup_image(&text), Some(input().image));
        // The first template put the image in the same place; only the packet filter differed.
        let older = text.replace("! --ctorigsrc", "! -s");
        assert_eq!(startup_image(&older), Some(input().image));
        let without = text.replace("ExecStart=/usr/bin/docker run", "ExecStart=/bin/true");
        assert_eq!(startup_image(&without), None, "no docker run");
        let twice = format!("{text}\nExecStart=/usr/bin/docker run other@sha256:00\n");
        assert_eq!(startup_image(&twice), None, "two commands are ambiguous");
        let option = text.replace(&format!("        {}\n", input().image), "        --rm\n");
        assert_eq!(
            startup_image(&option),
            None,
            "a command that ends in an option"
        );
        let unfinished = "ExecStart=/usr/bin/docker run --rm \\\n";
        assert_eq!(startup_image(unfinished), None);
        assert_eq!(startup_image(""), None);
        // Only a reference pinned by a full sha256 digest counts.
        for word in [
            "docker.io/library/postgres:17-alpine".to_owned(),
            "postgres@sha256:00".to_owned(),
            format!("@{}", digest()),
            format!("postgres@{}", digest().to_uppercase()),
        ] {
            let other = text.replace(&input().image, &word);
            assert_eq!(startup_image(&other), None, "{word}");
        }
    }

    #[test]
    fn major_versions_come_from_tags() {
        let major = |text: &str| Some(text.to_owned());
        assert_eq!(tag_major("17-alpine-abababababab"), major("17"));
        assert_eq!(tag_major(POSTGRES_TAG), major("17"));
        assert_eq!(tag_major("16"), major("16"));
        assert_eq!(
            tag_major("10.23-alpine"),
            major("10"),
            "minor releases of 10"
        );
        assert_eq!(tag_major("alpine"), None);
        // Below 10, major and minor make the major version: 9.5 and 9.6 differ.
        assert_eq!(tag_major("9.6-alpine"), major("9.6"));
        assert_eq!(tag_major("9.6.24"), major("9.6"));
        assert_ne!(tag_major("9.5"), tag_major("9.6"));
        assert_eq!(tag_major("9-alpine"), None, "no minor: cannot tell");
        assert_eq!(
            image_tag_major(&format!(
                "docker.io/library/postgres:16-alpine@{}",
                digest()
            )),
            major("16")
        );
        assert_eq!(image_tag_major("localhost:5000/postgres:15"), major("15"));
        assert_eq!(
            image_tag_major("localhost:5000/postgres"),
            None,
            "a port, no tag"
        );
        assert_eq!(
            image_tag_major(&vm_image(&project(), &digest())),
            None,
            "zcd's copy runs by digest only"
        );
    }

    #[test]
    fn connection_urls_need_url_safe_passwords() {
        assert_eq!(
            connection_url("pw-123456789012", "10.80.0.2"),
            "postgres://app:pw-123456789012@10.80.0.2:5432/app"
        );
        assert!(url_safe_password(b"fixed-password-1"));
        assert!(!url_safe_password(b"short"));
        assert!(!url_safe_password(b"has/slash-and-more"));
        assert!(!url_safe_password(b"has@at-and-more-x"));
    }
}
