//! Ports: the narrow traits through which reconcilers talk to the outside world, plus the domain
//! types in their signatures.
//!
//! * Adapters live elsewhere: `zcd-gcp` (REST over reqwest), `zcd-ext` (Cloudflare, Neon), and
//!   in-memory fakes in `zcd-testkit`. zcd-core itself does no I/O.
//! * Signatures use domain types only: no HTTP client types and no `serde_json::Value`.
//! * Every method is `async` via the `async_trait` attribute: futures are boxed and `Send`, so ports are
//!   dyn-compatible (`Arc<dyn RunApi>`) and the CLI can pick an adapter at runtime (real,
//!   `ZCD_OFFLINE`, fake).
//! * Long-running operations (LRO) are awaited inside the adapter: a mutating method returns
//!   after the operation is done, with the resulting resource.
//! * Methods cover what the reconcilers need. New operations are
//!   added together with the reconciler that uses them.
//! * Ports `zcd init` needs live in submodules and are re-exported here: [`IamApi`] and
//!   the shared [`IamPolicy`] (`iam`), [`ServiceUsageApi`], [`ProjectsApi`], [`LoggingApi`],
//!   [`FirebaseApi`] (`platform`), [`PubSubApi`] (`pubsub`), [`BucketsApi`] (`storage`),
//!   [`ImageBuilder`] (`build`); [`WorkloadIdentityApi`] (`wif`, CI identity),
//!   [`AppImageBuilder`] and [`LocalSmoke`] (`build`, deploy) and [`HttpProbe`] (`probe`);
//!   [`SchedulerApi`] (`scheduler`) and [`GitHubApi`] (`github`) for scheduled rebuilds;
//!   [`FirestoreApi`] (`firestore`: `zcd firestore init`, `zcd down`, `zcd ls`, `zcd audit`);
//!   [`ComputeApi`] (`compute`: VMs, disks and the zcd network) and [`ImageRegistry`]
//!   (`registry`: public image tags) for `zcd postgres init`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

mod alerting;
mod build;
mod catalog;
mod cloudsql;
mod compute;
mod firestore;
mod firestore_data;
mod git_remote;
mod github;
mod iam;
mod neon_plan;
mod oci;
mod platform;
mod probe;
mod pubsub;
mod quota;
mod registry;
mod run_jobs;
mod scheduler;
mod spend_cap;
mod storage;
mod wif;

pub use alerting::*;
pub use build::*;
pub use catalog::*;
pub use cloudsql::*;
pub use compute::*;
pub use firestore::*;
pub use firestore_data::*;
pub use git_remote::*;
pub use github::*;
pub use iam::*;
pub use neon_plan::*;
pub use oci::*;
pub use platform::*;
pub use probe::*;
pub use pubsub::*;
pub use quota::*;
pub use registry::*;
pub use run_jobs::*;
pub use scheduler::*;
pub use spend_cap::*;
pub use storage::*;
pub use wif::*;

// ---------------------------------------------------------------------------------------------
// Shared identifiers and errors
// ---------------------------------------------------------------------------------------------

/// GCP project ID: 6–30 characters of `[a-z0-9-]`, starting with a letter, not ending with `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProjectId(String);

/// The string is not a valid GCP project ID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a GCP project ID")]
pub struct InvalidProjectId(pub String);

impl ProjectId {
    /// Validates `id` against the GCP project ID rules.
    pub fn parse(id: &str) -> Result<Self, InvalidProjectId> {
        let bytes = id.as_bytes();
        let valid = (6..=30).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase()
            && bytes[bytes.len() - 1] != b'-'
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if valid {
            Ok(Self(id.to_owned()))
        } else {
            Err(InvalidProjectId(id.to_owned()))
        }
    }

    /// The project ID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProjectId {
    type Error = InvalidProjectId;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<ProjectId> for String {
    fn from(value: ProjectId) -> Self {
        value.0
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// GCP project number (budget filters use `projects/<number>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectNumber(pub u64);

/// Resource labels. zcd always merges labels read-modify-write: Cloud Run's `updateMask=labels`
/// replaces the whole map. The label codec (≤ 63 chars, `a-z0-9_-`) is in `zcd-gcp`.
pub type Labels = BTreeMap<String, String>;

/// IAM member string, for example `serviceAccount:zcd-run@<p>.iam.gserviceaccount.com`,
/// `allUsers` or a WIF `principalSet://...`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Principal(pub String);

/// Secret bytes (preview password, connection strings). `Debug` never prints the value.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Vec<u8>);

impl SecretValue {
    /// Wraps secret bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The secret bytes. Callers must not log them.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretValue(<{} bytes redacted>)", self.0.len())
    }
}

/// Error shared by all ports. Adapters map HTTP/API statuses onto these variants; reconcilers
/// branch on them (retry on [`PortError::Conflict`], fail closed on the rest).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    /// The resource does not exist (404) where the operation requires it.
    #[error("not found: {resource}")]
    NotFound { resource: String },
    /// The resource already exists (409 ALREADY_EXISTS).
    #[error("already exists: {resource}")]
    AlreadyExists { resource: String },
    /// Optimistic-concurrency check failed (412, `ifGenerationMatch`, etag): re-read and retry.
    #[error("concurrent modification of {resource}, re-read and retry")]
    Conflict { resource: String },
    /// The API refused the operation in the current resource state (400 FAILED_PRECONDITION).
    #[error("failed precondition: {message}")]
    FailedPrecondition { message: String },
    /// The caller lacks a permission (403).
    #[error("permission denied: {message}")]
    PermissionDenied { message: String },
    /// The API is not enabled in the project (403 SERVICE_DISABLED), possibly just enabled.
    #[error("{service} is not enabled in project {project}")]
    ServiceDisabled { service: String, project: String },
    /// The project's billing is off, or it was linked moments ago and the link has not reached
    /// this API yet (403 "The billing account for the owning project is disabled", ErrorInfo
    /// `BILLING_DISABLED`). The HTTP request that got this answer had no effect, so repeating
    /// that request is safe. A port method that sends several requests may have done the earlier
    /// ones: Hosting `create_version` creates the version, then finalizes it.
    #[error(
        "the project's billing is disabled, or it was just linked and Google has not propagated \
         the link to this API yet (wait a minute, then run the command again): {message}"
    )]
    BillingDisabled { message: String },
    /// A quota was exhausted (429 or QuotaFailure, e.g. billing project links).
    #[error("quota exceeded: {message}")]
    QuotaExceeded { message: String },
    /// The request was rejected as invalid (400 INVALID_ARGUMENT).
    #[error("invalid request: {message}")]
    InvalidArgument { message: String },
    /// Credentials are missing or rejected (401).
    #[error("authentication failed: {message}")]
    Unauthenticated { message: String },
    /// Transient failure (429/5xx, timeout) that persisted after the adapter's retries.
    #[error("service unavailable: {message}")]
    Unavailable { message: String },
    /// zcd's own safety policy forbids the operation; nothing was sent (e.g. enabling Container
    /// Scanning).
    #[error("refused by zcd policy: {message}")]
    Forbidden { message: String },
    /// `ZCD_OFFLINE=1` blocked a request to a non-local host.
    #[error("network access to {host} blocked by ZCD_OFFLINE=1")]
    Offline { host: String },
    /// The API returned data the domain model cannot represent; the operation fails closed
    /// instead of silently dropping fields.
    #[error("unsupported API response: {message}")]
    Unsupported { message: String },
}

// ---------------------------------------------------------------------------------------------
// TokenSource
// ---------------------------------------------------------------------------------------------

/// OAuth access token. `Debug` never prints the value.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken {
    value: String,
    /// When the token stops working, if known.
    pub expires_at: Option<SystemTime>,
}

impl AccessToken {
    /// Wraps a bearer token.
    pub fn new(value: impl Into<String>, expires_at: Option<SystemTime>) -> Self {
        Self {
            value: value.into(),
            expires_at,
        }
    }

    /// The bearer token. Callers must not log it.
    pub fn secret(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("value", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Where credentials came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// ADC `authorized_user` (gcloud auth application-default login).
    AuthorizedUser,
    /// ADC `external_account` (Workload Identity Federation in CI).
    ExternalAccount,
    /// Service-account key file.
    ServiceAccountKey,
    /// ADC `impersonated_service_account`
    /// (`gcloud auth application-default login --impersonate-service-account`).
    ImpersonatedServiceAccount,
    /// GCE/Cloud Run metadata server.
    MetadataServer,
    /// Fallback `gcloud auth print-access-token`.
    GcloudCli,
    /// ADC from the file named by `GOOGLE_APPLICATION_CREDENTIALS`, used because the credentials policy
    /// allows it (CI with WIF, or an explicit opt-in). zcd does not open that file, so the type
    /// and account inside it are not known.
    CredentialsEnvFile,
}

/// Identity behind a [`TokenSource`], printed by `zcd debug whoami`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSourceInfo {
    /// Credential type.
    pub kind: CredentialKind,
    /// Account e-mail, if the source can tell.
    pub account: Option<String>,
    /// The credential was selected through `GOOGLE_APPLICATION_CREDENTIALS` (warn).
    pub from_credentials_env: bool,
}

/// Source of Google access tokens. Tests never get a token from a real one: `google-cloud-auth`
/// makes its own HTTP calls past `ZCD_OFFLINE`.
#[async_trait]
pub trait TokenSource: Send + Sync {
    /// A valid token, refreshed by the implementation when needed (cached).
    async fn access_token(&self) -> Result<AccessToken, PortError>;
    /// Which credential this source uses.
    async fn describe(&self) -> Result<TokenSourceInfo, PortError>;
}

// ---------------------------------------------------------------------------------------------
// RunApi (Cloud Run v2)
// ---------------------------------------------------------------------------------------------

/// `projects/{project}/locations/{region}/services/{service}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceName {
    pub project: ProjectId,
    pub region: String,
    pub service: String,
}

/// Service ingress setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ingress {
    /// `INGRESS_TRAFFIC_ALL`.
    All,
    /// `INGRESS_TRAFFIC_INTERNAL_ONLY`: what the kill switch sets at level ≥ 50.
    Internal,
    /// `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`.
    InternalAndCloudLoadBalancing,
}

/// Which revision a traffic entry points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrafficRevision {
    /// The latest ready revision.
    Latest,
    /// A named revision.
    Named(String),
}

/// Desired traffic split entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficTarget {
    pub revision: TrafficRevision,
    pub percent: u8,
    /// Tag such as `zcd-cand`; tagged revisions get their own URL for smoke tests.
    pub tag: Option<String>,
}

/// Observed traffic entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficStatus {
    pub target: TrafficTarget,
    /// Tag URL, present for tagged entries.
    pub uri: Option<String>,
}

/// Value of a container environment variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvValue {
    Literal(String),
    /// Secret Manager reference, resolved at instance start.
    Secret {
        secret: SecretName,
        version: String,
    },
    /// A Secret Manager reference by project number (`projects/<number>/secrets/<id>`, as
    /// `gcloud` may write it): zcd cannot tell which project it is in, so it never destroys a
    /// version of a secret named like it.
    SecretByProjectNumber {
        project_number: String,
        secret: String,
        version: String,
    },
}

/// Container environment variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    pub value: EnvValue,
}

/// Revision template: what `zcd deploy` changes (`updateMask=template`, never `ingress`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionTemplate {
    /// Explicit revision name, so traffic can target the candidate before it serves.
    pub revision: Option<String>,
    pub image: String,
    pub port: u16,
    pub memory: String,
    pub cpu: u8,
    pub min_instances: u32,
    pub max_instances: u32,
    /// Requests one instance serves at a time (`maxInstanceRequestConcurrency`); `None` keeps
    /// Cloud Run's default (80). The kill switch uses 1.
    pub concurrency: Option<u32>,
    /// Request timeout; `None` keeps Cloud Run's default (300 s). The kill switch uses 600 s.
    pub request_timeout: Option<Duration>,
    /// Runtime service account e-mail (`zcd-run@`, `zcd-run-preview@` for a preview).
    pub service_account: String,
    pub env: Vec<EnvVar>,
    /// Revision labels: `zcd-image-mb`, `zcd-build-s`, `zcd-cold-ms`, `zcd-peak-mib` and others.
    pub labels: Labels,
    /// Direct VPC egress (`api-postgres-micro`: the database VM's private address); `None`
    /// sends everything to the internet as usual.
    pub vpc_egress: Option<VpcEgress>,
    /// Containers next to the app's (the maintenance filter). Empty: the app is the only
    /// container and the ingress one, written exactly as before. Not empty: the app is
    /// `containers[0]`, named [`APP_CONTAINER`], without ports, with an explicit `PORT=port`
    /// and a TCP startup probe on `port`; the sidecar with a port takes the requests.
    pub sidecars: Vec<Sidecar>,
    /// Connection names (`<project>:<region>:<instance>`) of the Cloud SQL connector: the app's
    /// container gets their sockets under `/cloudsql` (a graduated app on Cloud SQL). Empty:
    /// no connector.
    pub cloudsql_instances: Vec<String>,
}

/// Name of the app's container when the revision has sidecars (they depend on it by name).
pub const APP_CONTAINER: &str = "app";
/// Name of the maintenance filter's container.
pub const FILTER_CONTAINER: &str = "zcd-maintenance";
/// CPU limit of the maintenance filter (accepted next to a 1 vCPU app, verified live).
pub const FILTER_CPU: &str = "0.1";
/// Memory limit of the maintenance filter (accepted next to the app, verified live).
pub const FILTER_MEMORY: &str = "128Mi";

/// A container of a revision besides the app's. It is always request-billed (`cpuIdle: true`):
/// a container without it makes the kill switch count the service as always on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sidecar {
    /// Container name: [`FILTER_CONTAINER`], the only sidecar readers know
    /// ([`RevisionTemplate::check_sidecars`]).
    pub name: String,
    pub image: String,
    /// The port it takes requests on (`ports` of the ingress container; Cloud Run sets `PORT` to
    /// it). Exactly one sidecar of a revision has one, and never the app's port.
    pub port: Option<u16>,
    /// CPU limit, e.g. [`FILTER_CPU`].
    pub cpu: String,
    /// Memory limit, e.g. [`FILTER_MEMORY`].
    pub memory: String,
    pub env: Vec<EnvVar>,
    /// Starts after the app passed its startup probe (`dependsOn: [app]`).
    pub depends_on_app: bool,
    /// A Secret Manager version mounted as a file of this container only.
    pub secret_volume: Option<SecretVolume>,
}

/// A secret version mounted as `mount_dir/file` (a volume of the revision, mounted only in the
/// container that names it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretVolume {
    pub secret: SecretName,
    /// A version number; never `latest` (it may point at a destroyed version).
    pub version: String,
    /// Absolute directory the volume is mounted at, e.g. `/zcd/page`.
    pub mount_dir: String,
    /// File name inside `mount_dir`, e.g. `page.html`.
    pub file: String,
}

impl RevisionTemplate {
    /// Checks the sidecars before any request, the same in the REST adapter and the fake:
    /// each one is the maintenance filter (readers know no other sidecar), exactly one takes the
    /// requests, on a port other than the app's, no `PORT` of their own (Cloud Run reserves it)
    /// nor of the app's (zcd writes it), and a mounted secret names a version.
    pub fn check_sidecars(&self) -> Result<(), PortError> {
        let invalid = |message: String| Err(PortError::InvalidArgument { message });
        if self.sidecars.is_empty() {
            return Ok(());
        }
        let mut names = std::collections::BTreeSet::new();
        for sidecar in &self.sidecars {
            if sidecar.name != FILTER_CONTAINER || !names.insert(&sidecar.name) {
                return invalid(format!(
                    "sidecar name `{}` is not `{FILTER_CONTAINER}` or is used twice",
                    sidecar.name
                ));
            }
            if sidecar.env.iter().any(|var| var.name == "PORT") {
                return invalid(format!(
                    "sidecar `{}` sets PORT, which Cloud Run reserves",
                    sidecar.name
                ));
            }
            if let Some(volume) = &sidecar.secret_volume
                && (!volume.mount_dir.starts_with('/')
                    || volume.file.is_empty()
                    || volume.file.contains('/')
                    || volume.version.is_empty()
                    || volume.version == "latest")
            {
                return invalid(format!(
                    "secret volume of sidecar `{}` needs an absolute directory, a plain file \
                     name and a version number",
                    sidecar.name
                ));
            }
        }
        let ports: Vec<u16> = self.sidecars.iter().filter_map(|s| s.port).collect();
        match ports.as_slice() {
            [port] if *port != self.port => {}
            _ => {
                return invalid(format!(
                    "exactly one sidecar must take the requests, on a port other than the app's {}",
                    self.port
                ));
            }
        }
        if self.env.iter().any(|var| var.name == "PORT") {
            return invalid("the app's PORT is set by zcd when sidecars take the requests".into());
        }
        Ok(())
    }

    /// The instances `scaling` keeps at the service level; more than the template's
    /// `max_instances` is refused before any request.
    pub fn kept_instances(&self, scaling: ServiceScalingWrite) -> Result<u32, PortError> {
        let min = match scaling {
            ServiceScalingWrite::Reset => 0,
            ServiceScalingWrite::Keep { min } => min,
        };
        if min > self.max_instances {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "{min} kept instances exceed the revision maximum {}",
                    self.max_instances
                ),
            });
        }
        Ok(min)
    }

    /// The app container's environment as written: `env`, plus `PORT=port` when sidecars take
    /// the requests (Cloud Run sets `PORT` only for the ingress container, verified live).
    pub fn app_env(&self) -> Vec<EnvVar> {
        let mut env = self.env.clone();
        if !self.sidecars.is_empty() {
            env.push(EnvVar {
                name: "PORT".into(),
                value: EnvValue::Literal(self.port.to_string()),
            });
        }
        env
    }
}

/// Which container of a template or revision is which, read by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerRoles {
    /// Index of the app container: the only one not named [`FILTER_CONTAINER`]; among several,
    /// the one named [`APP_CONTAINER`], else the first. `None` when there is none.
    pub app: Option<usize>,
    /// Names of the [`FILTER_CONTAINER`] containers, in order.
    pub sidecars: Vec<String>,
    /// Every other container, by name (`#<index>` when unnamed), in order.
    pub unexpected: Vec<String>,
}

impl ContainerRoles {
    /// Roles of containers given by their names in API order (`None`: no name, as old
    /// single-container revisions have).
    pub fn of<'a>(names: impl IntoIterator<Item = Option<&'a str>>) -> Self {
        let names: Vec<Option<&str>> = names.into_iter().collect();
        let mut roles = Self::default();
        let others: Vec<usize> = (0..names.len())
            .filter(|index| names[*index] != Some(FILTER_CONTAINER))
            .collect();
        roles.app = others
            .iter()
            .copied()
            .find(|index| names[*index] == Some(APP_CONTAINER))
            .or_else(|| others.first().copied());
        for (index, name) in names.iter().enumerate() {
            if *name == Some(FILTER_CONTAINER) {
                roles.sidecars.push(FILTER_CONTAINER.to_owned());
            } else if Some(index) != roles.app {
                roles.unexpected.push(match name {
                    Some(name) if !name.is_empty() => (*name).to_owned(),
                    _ => format!("#{index}"),
                });
            }
        }
        roles
    }
}

/// What a template write does with the service-level scaling (`Service.scaling`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceScalingWrite {
    /// Back to automatic with no instance kept (every ordinary deploy): instances kept at the
    /// service level are billed around the clock.
    Reset,
    /// Automatic with `min` instances kept (a paid app's chosen minimum).
    Keep { min: u32 },
}

/// Direct VPC egress of a revision: one network interface in a subnet of the project, only
/// traffic to private ranges goes through it (`PRIVATE_RANGES_ONLY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpcEgress {
    /// Short network name.
    pub network: String,
    /// Short subnetwork name (same region as the service).
    pub subnetwork: String,
}

/// A service to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewService {
    pub template: RevisionTemplate,
    pub ingress: Ingress,
    /// Service labels (`zcd-project`, ...).
    pub labels: Labels,
}

/// Service-level scaling (`Service.scaling` of Cloud Run v2), next to the revision template's
/// own `scaling`. The instances it keeps run, and are billed, whatever the traffic; changing it
/// creates no revision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ServiceScaling {
    /// `scalingMode = MANUAL`: Cloud Run runs a fixed number of instances. `false` = automatic
    /// (also when the API leaves the mode out).
    pub manual: bool,
    /// `minInstanceCount` (proto3 JSON leaves out 0).
    pub min_instances: u32,
    /// `maxInstanceCount`, `None` when not set.
    pub max_instances: Option<u32>,
    /// `manualInstanceCount`, `None` when not set.
    pub manual_instances: Option<u32>,
}

impl ServiceScaling {
    /// Instances this setting keeps running without any request: the manual count in manual
    /// mode (the larger of both counts, in case the API reports the older `minInstanceCount`
    /// form), else `minInstanceCount`. 0 for the default, which `zcd deploy` writes.
    pub fn always_on(&self) -> u32 {
        if self.manual {
            self.manual_instances.unwrap_or(0).max(self.min_instances)
        } else {
            self.min_instances
        }
    }

    /// The setting that keeps no instance, in the same mode, the way the kill switch sets it:
    /// manual stays manual with 0 instances (automatic could start the instances the revision
    /// template asks for, which manual mode ignores); automatic keeps its maximum.
    pub fn without_kept_instances(&self) -> Self {
        if self.manual {
            Self {
                manual: true,
                min_instances: 0,
                max_instances: None,
                manual_instances: Some(0),
            }
        } else {
            Self {
                max_instances: self.max_instances,
                ..Self::default()
            }
        }
    }
}

/// Observed Cloud Run service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub name: ServiceName,
    pub ingress: Ingress,
    pub labels: Labels,
    /// Main `run.app` URL once the service is ready.
    pub uri: Option<String>,
    pub latest_ready_revision: Option<String>,
    /// Service-level scaling (the default when the API leaves it out).
    pub scaling: ServiceScaling,
    pub traffic: Vec<TrafficStatus>,
    /// Image of the template's app container, as written (tag or digest form). `zcd init`
    /// compares it with the kill switch's `src-<hash>` image. The app container is the only one
    /// not named [`FILTER_CONTAINER`] (old revisions name no container).
    pub image: Option<String>,
    /// Names of the template's [`FILTER_CONTAINER`] containers.
    pub sidecars: Vec<String>,
    /// Containers that are neither the app nor a sidecar zcd knows (by name, `#<index>` when
    /// unnamed). A deploy refuses: replacing the template would drop them.
    pub unexpected_containers: Vec<String>,
}

/// `projects/{project}/locations/{region}/services/{service}/revisions/{revision}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevisionName {
    pub service: ServiceName,
    /// Short revision name, the form traffic entries use (e.g. `blog-00002-abc`).
    pub revision: String,
}

/// Readiness of a revision (its `Ready` condition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionReadiness {
    /// `Ready` is `CONDITION_SUCCEEDED`: the revision can serve.
    Ready,
    /// `Ready` is `CONDITION_FAILED` (image pull, crash on start, failed startup probe, ...),
    /// with the condition's message. A deploy never moves traffic to such a revision.
    Failed { message: String },
    /// Still being created or reconciled, or the API did not report the condition.
    Pending,
}

/// Observed Cloud Run revision (immutable once created).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    pub name: RevisionName,
    pub readiness: RevisionReadiness,
    /// Revision labels as set by the template (`zcd-image-mb`, `zcd-build-s`, `zcd-cold-ms`,
    /// `zcd-peak-mib`, `zcd-commit`, `zcd-trigger`) plus Cloud Run's own.
    pub labels: Labels,
    /// Image of the app container as written in the template (tag or digest form).
    pub image: Option<String>,
    /// When the revision was created.
    pub created_at: Option<SystemTime>,
    /// Environment of the app container, in API order (app secrets: the versions a serving
    /// revision reads when an instance starts).
    pub env: Vec<EnvVar>,
    /// Names of the revision's [`FILTER_CONTAINER`] containers.
    pub sidecars: Vec<String>,
    /// Containers that are neither the app nor a known sidecar (see [`Service`]).
    pub unexpected_containers: Vec<String>,
}

/// Cloud Run Admin API v2.
#[async_trait]
pub trait RunApi: Send + Sync {
    /// All services of the project in every region (`ls`, `down`, `revive`, `audit`).
    async fn list_services(&self, project: &ProjectId) -> Result<Vec<Service>, PortError>;
    /// One service, `None` if it does not exist.
    async fn get_service(&self, name: &ServiceName) -> Result<Option<Service>, PortError>;
    /// Creates a service (first deploy, kill switch service in `init`).
    async fn create_service(
        &self,
        name: &ServiceName,
        spec: &NewService,
    ) -> Result<Service, PortError>;
    /// Replaces template and traffic (`updateMask=template,scaling[,traffic]`) and sets the
    /// service-level scaling to automatic with the instances `scaling` keeps (none for
    /// [`ServiceScalingWrite::Reset`]), keeping the service-level maximum the service has;
    /// ingress is never sent, so a concurrent kill-switch ingress patch survives.
    async fn update_template(
        &self,
        name: &ServiceName,
        template: &RevisionTemplate,
        traffic: &[TrafficTarget],
        scaling: ServiceScalingWrite,
    ) -> Result<Service, PortError>;
    /// Replaces the traffic split (move traffic to the candidate, drop the `zcd-cand` tag).
    async fn set_traffic(
        &self,
        name: &ServiceName,
        traffic: &[TrafficTarget],
    ) -> Result<Service, PortError>;
    /// Replaces the whole label map; callers merge first.
    async fn set_labels(&self, name: &ServiceName, labels: &Labels) -> Result<Service, PortError>;
    /// Sets ingress (`updateMask=ingress`); used only by `zcd revive` to restore access.
    async fn set_ingress(&self, name: &ServiceName, ingress: Ingress)
    -> Result<Service, PortError>;
    /// Sets the service-level scaling (`updateMask=scaling`, no new revision); used only by
    /// `zcd revive` to restore what the kill switch changed.
    async fn set_scaling(
        &self,
        name: &ServiceName,
        scaling: &ServiceScaling,
    ) -> Result<Service, PortError>;
    /// Deletes a service (`zcd down`).
    async fn delete_service(&self, name: &ServiceName) -> Result<(), PortError>;
    /// Adds a service-level IAM binding (`run.invoker`, `run.developer` for WIF).
    async fn add_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError>;
    /// Removes a service-level IAM binding (`zcd down` removes WIF bindings).
    async fn remove_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError>;
    /// Members of the unconditional binding of `role` on the service, read from the service
    /// IAM policy (`zcd init` idempotency: `run.invoker` of the push SA and no `allUsers` on the
    /// kill switch). Conditional bindings are not reported.
    async fn iam_members(
        &self,
        name: &ServiceName,
        role: &str,
    ) -> Result<Vec<Principal>, PortError>;
    /// The parts of the live template `zcd init` checks on the kill switch (drift beyond the
    /// image: env, min and max instances, concurrency, timeout, memory, CPU, service account),
    /// `None` if the service
    /// does not exist. Implementations that cannot read it answer [`PortError::Unsupported`]
    /// (the default), which makes `zcd init` fail instead of guessing.
    async fn template_summary(
        &self,
        name: &ServiceName,
    ) -> Result<Option<TemplateSummary>, PortError> {
        Err(PortError::Unsupported {
            message: format!("reading the template of {} is not supported", name.service),
        })
    }
    /// One revision, `None` if it does not exist (deploy: readiness and labels of the
    /// `zcd-cand` candidate before traffic moves).
    async fn get_revision(&self, name: &RevisionName) -> Result<Option<Revision>, PortError>;
    /// Every revision of a service, newest first (deploy: free revision names, failed
    /// candidates; dashboard: revision labels). [`PortError::NotFound`] if the service is gone.
    async fn list_revisions(&self, service: &ServiceName) -> Result<Vec<Revision>, PortError>;
}

/// The live template fields `zcd init` compares on the kill-switch service. Fields the
/// API left out are `None` (Cloud Run fills in its defaults, so a field zcd set is present).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateSummary {
    /// Image of the app container (see [`Service::image`]).
    pub image: Option<String>,
    /// `scaling.minInstanceCount` of the template; the API leaves out 0, so a template that
    /// exists reports `Some(0)` then. Anything above 0 keeps instances running (money).
    pub min_instances: Option<u32>,
    /// `scaling.maxInstanceCount` of the template.
    pub max_instances: Option<u32>,
    /// `maxInstanceRequestConcurrency`.
    pub concurrency: Option<u32>,
    pub request_timeout: Option<Duration>,
    /// `resources.limits.memory` of the app container, e.g. `512Mi`.
    pub memory: Option<String>,
    /// `resources.limits.cpu` of the app container, e.g. `1`.
    pub cpu: Option<String>,
    /// `resources.cpuIdle` over **every** container: `Some(false)` = CPU always allocated
    /// (`audit`) in at least one container, also when one sets `resources` without `cpuIdle`
    /// (Cloud Run then no longer defaults to `true`); `Some(true)` = CPU only during requests
    /// (request-based billing) wherever it is set; `None` when no container has `resources`
    /// (the default: request-based).
    pub cpu_idle: Option<bool>,
    /// Runtime service account e-mail.
    pub service_account: Option<String>,
    /// Environment of the app container, in API order.
    pub env: Vec<EnvVar>,
    /// `vpcAccess` of the template (Direct VPC egress; `None` without).
    pub vpc_egress: Option<VpcEgress>,
    /// Connection names of the Cloud SQL connector volume the app container mounts.
    pub cloudsql_instances: Vec<String>,
    /// Names of the template's [`FILTER_CONTAINER`] containers.
    pub sidecars: Vec<String>,
    /// Containers that are neither the app nor a known sidecar (see [`Service`]).
    pub unexpected_containers: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// HostingApi (Firebase Hosting REST)
// ---------------------------------------------------------------------------------------------

/// Hosting site ID (globally unique, `<id>.web.app`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SiteId(pub String);

/// Hosting site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub id: SiteId,
    pub project: ProjectId,
    /// `https://<id>.web.app`.
    pub default_url: String,
}

/// `sites/{site}/versions/{version}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionName(pub String);

/// URL matcher of a Hosting rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlPattern {
    Glob(String),
    Regex(String),
}

/// Target of a Hosting rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteTarget {
    /// Cloud Run service of the same project; region always explicit.
    Run { service_id: String, region: String },
    /// Static path inside the version.
    Path(String),
    /// Cloud Function.
    Function {
        function: String,
        region: Option<String>,
    },
    /// Firebase Dynamic Links.
    DynamicLinks,
}

/// Hosting rewrite rule; order is first-match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    pub pattern: UrlPattern,
    pub target: RewriteTarget,
}

/// Hosting redirect rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub pattern: UrlPattern,
    pub location: String,
    pub status_code: u16,
}

/// Hosting response-header rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRule {
    pub pattern: UrlPattern,
    pub headers: BTreeMap<String, String>,
}

/// Hosting trailing-slash behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrailingSlash {
    Add,
    Remove,
}

/// Hosting serving config. Rules of other apps on the site must survive a route merge, so
/// adapters return [`PortError::Unsupported`] for live configs that use fields not modelled
/// here instead of dropping them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostingConfig {
    pub rewrites: Vec<Rewrite>,
    pub redirects: Vec<Redirect>,
    pub headers: Vec<HeaderRule>,
    pub clean_urls: Option<bool>,
    pub trailing_slash: Option<TrailingSlash>,
}

/// Version lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionStatus {
    Created,
    Finalized,
    Deleted,
    Abandoned,
    Expired,
    Cloning,
}

/// Hosting version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostingVersion {
    pub name: VersionName,
    pub status: VersionStatus,
    pub config: HostingConfig,
    /// Files of the version as Hosting reports them (`fileCount`), including the ones Firebase
    /// reserves under `/__/` and adds to every version, config-only ones included. 0 means no
    /// files at all; above 0, [`HostingApi::site_file_count`] tells whether any is a site file.
    pub file_count: u64,
}

/// A version as a listing reports it, without its config: listings also contain versions of
/// other tools whose configs zcd does not model, and pruning needs only name, state and age.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostingVersionInfo {
    pub name: VersionName,
    pub status: VersionStatus,
    pub created_at: Option<SystemTime>,
}

/// Release type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseKind {
    Deploy,
    Rollback,
    /// Site disabled (set by the kill switch); `zcd route` refuses to merge on top of it.
    SiteDisable,
}

/// Hosting release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub name: String,
    pub kind: ReleaseKind,
    /// Released version; `None` for [`ReleaseKind::SiteDisable`].
    pub version: Option<VersionName>,
    /// The release's `message` (its description), if any. A `SITE_DISABLE` the kill switch
    /// made while its state refused writes names that episode here
    /// ([`crate::ks_state::degraded_release_message`]).
    pub message: Option<String>,
}

/// DNS record Firebase asks for while binding a custom domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredDnsRecord {
    pub name: String,
    pub kind: DnsRecordKind,
    pub content: String,
}

/// Custom domain of a Hosting site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDomain {
    pub domain: String,
    /// API host state, e.g. `HOST_UNHOSTED`, `HOST_ACTIVE`.
    pub host_state: String,
    /// API ownership state, e.g. `OWNERSHIP_MISSING`, `OWNERSHIP_ACTIVE`.
    pub ownership_state: String,
    /// API certificate state, e.g. `CERT_VALIDATING`, `CERT_PROPAGATING`, `CERT_ACTIVE`.
    pub cert_state: String,
    /// Records Firebase asks to add that DNS does not show yet (TXT `_acme-challenge`, A or
    /// CNAME). Records Firebase asks to remove are never listed here.
    pub required_records: Vec<RequiredDnsRecord>,
    /// Records Firebase asks to add that DNS already shows, with the value asked for (Firebase
    /// lists them as asked for and as found). Empty while Firebase asks for nothing yet: a
    /// record in DNS that Firebase has not asked for is not here, so this tells "asked for and
    /// in place" apart from "not asked for yet".
    pub present_records: Vec<RequiredDnsRecord>,
    /// `updateTime` of the custom domain, as Firebase writes it. Live it stayed at the create
    /// time while the domain became `HOST_ACTIVE` and its certificate active; a domain created
    /// anew has a new one.
    pub updated_at: Option<String>,
    /// When the custom domain was deleted (`deleteTime`, as Firebase writes it); `None` while it
    /// is live. Firebase keeps a deleted custom domain readable, with its old states and
    /// records, until it purges it, and serves nothing for it meanwhile; a create of the same
    /// name replaces it with a fresh custom domain (both seen live). zcd treats it as absent.
    pub deleted_at: Option<String>,
    /// When Firebase purges the deleted custom domain (`expireTime`, as Firebase writes it).
    pub purge_at: Option<String>,
}

impl CustomDomain {
    /// `true` while the custom domain is deleted but not purged yet.
    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// Firebase Hosting REST API.
#[async_trait]
pub trait HostingApi: Send + Sync {
    /// Sites of the project (`route` find-or-create, `revive`, `audit`).
    async fn list_sites(&self, project: &ProjectId) -> Result<Vec<Site>, PortError>;
    /// Creates a site.
    async fn create_site(&self, project: &ProjectId, site: &SiteId) -> Result<Site, PortError>;
    /// Current release, `None` if the site was never released.
    async fn current_release(&self, site: &SiteId) -> Result<Option<Release>, PortError>;
    /// One version, `None` if it no longer exists (`revive` falls back to `route --rebuild`).
    /// One request: [`HostingVersion::file_count`] is the raw `fileCount`.
    async fn get_version(&self, version: &VersionName)
    -> Result<Option<HostingVersion>, PortError>;
    /// Files of `version` outside the `/__/` paths Firebase reserves: what a config-only copy of
    /// it would drop. Lists the version's files, so only the guards that refuse to drop files
    /// call it, and only when [`HostingVersion::file_count`] is above 0 (0 is answered without a
    /// request). A listing that accounts for fewer files than `file_count` is an error, never a
    /// smaller count.
    async fn site_file_count(&self, version: &HostingVersion) -> Result<u64, PortError>;
    /// Creates and finalizes a config-only version (no files).
    async fn create_version(
        &self,
        site: &SiteId,
        config: &HostingConfig,
    ) -> Result<VersionName, PortError>;
    /// Releases a finalized version.
    async fn release(&self, site: &SiteId, version: &VersionName) -> Result<Release, PortError>;
    /// Releases a finalized version with `message` as the release's description
    /// ([`Release::message`]), so a later run can recognise the release by it. Implementations
    /// that cannot set it release the version without it (the default, [`HostingApi::release`]):
    /// the release still clears the CDN, and a later `zcd domain` run, which finds no release
    /// with that message, only refreshes once more.
    async fn release_with_message(
        &self,
        site: &SiteId,
        version: &VersionName,
        message: &str,
    ) -> Result<Release, PortError> {
        let _ = message;
        self.release(site, version).await
    }
    /// Disables the site (`SITE_DISABLE` release without a version): `zcd revive` closes a
    /// site it had just re-enabled when the kill switch trips again meanwhile.
    async fn disable_site(&self, site: &SiteId) -> Result<Release, PortError>;
    /// Creates the custom domain on `site` (`zcd apply` of a domain plan) and returns it as
    /// Hosting reads it once it exists. Firebase lists the DNS records it asks for only once the
    /// custom domain exists, so this is the first moment they are known (seen live). A deleted
    /// custom domain of that name ([`CustomDomain::deleted_at`]) is replaced by a fresh one, and
    /// the domain returned is never the deleted one.
    async fn create_custom_domain(
        &self,
        site: &SiteId,
        domain: &str,
    ) -> Result<CustomDomain, PortError>;
    /// Custom domain state, `None` if not bound. A deleted custom domain is still returned, with
    /// [`CustomDomain::deleted_at`] set, until Firebase purges it.
    async fn get_custom_domain(
        &self,
        site: &SiteId,
        domain: &str,
    ) -> Result<Option<CustomDomain>, PortError>;
    /// Versions of a site, newest first (all states; live channel and preview channels).
    async fn list_versions(&self, site: &SiteId) -> Result<Vec<HostingVersionInfo>, PortError>;
    /// Releases of the site's live channel, newest first (`route` history, `--rebuild` source,
    /// prune keeps every version still referenced here).
    async fn list_releases(&self, site: &SiteId) -> Result<Vec<Release>, PortError>;
    /// Deletes a version that is not live (prune). The API refuses the live version.
    async fn delete_version(&self, version: &VersionName) -> Result<(), PortError>;
    /// Custom domains bound to a site of `project`, deleted ones left out (`zcd ls`). The
    /// project is named here, not taken from the adapter, so one adapter lists every project.
    /// Implementations that cannot list them answer [`PortError::Unsupported`] (the default).
    async fn list_custom_domains(
        &self,
        project: &ProjectId,
        site: &SiteId,
    ) -> Result<Vec<CustomDomain>, PortError> {
        Err(PortError::Unsupported {
            message: format!(
                "listing the custom domains of site {} in {project} is not supported",
                site.0
            ),
        })
    }
    /// Deletes the custom domain `domain` of `site` in `project` (the move of an app's domain to
    /// its new site, `zcd graduate`): Firebase then serves nothing for it there, and keeps it
    /// readable as deleted until it purges it. The project is named here, like
    /// [`HostingApi::list_custom_domains`], because the site belongs to another project than the
    /// adapter's. A domain that is not bound is not an error. Implementations that cannot delete
    /// one answer [`PortError::Unsupported`] (the default).
    async fn delete_custom_domain(
        &self,
        project: &ProjectId,
        site: &SiteId,
        domain: &str,
    ) -> Result<(), PortError> {
        Err(PortError::Unsupported {
            message: format!(
                "deleting custom domain {domain} of site {} in {project} is not supported",
                site.0
            ),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// BillingApi (Cloud Billing)
// ---------------------------------------------------------------------------------------------

/// Billing account ID such as `012345-6789AB-CDEF01` (without the `billingAccounts/` prefix).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BillingAccountId(pub String);

/// Billing link of a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingInfo {
    pub project: ProjectId,
    pub account: Option<BillingAccountId>,
    pub enabled: bool,
}

/// Billing account visible to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingAccount {
    pub id: BillingAccountId,
    pub display_name: String,
    pub open: bool,
    /// ISO 4217 code, e.g. `EUR`.
    pub currency_code: String,
}

/// Cloud Billing API. Unlinking is done only by the Python kill switch, so it is not here.
#[async_trait]
pub trait BillingApi: Send + Sync {
    /// `getBillingInfo` (init, revive cross-check with `intent.billing_account`, status).
    async fn billing_info(&self, project: &ProjectId) -> Result<BillingInfo, PortError>;
    /// Links the project to an account (init, revive step 1).
    async fn link_billing(
        &self,
        project: &ProjectId,
        account: &BillingAccountId,
    ) -> Result<BillingInfo, PortError>;
    /// Accounts the user can see (revive picks the only open one; doctor shows currency).
    async fn list_billing_accounts(&self) -> Result<Vec<BillingAccount>, PortError>;
    /// Number of projects linked to `account` (`doctor`: the default link quota is 5 and a new
    /// link fails with "Cloud billing quota exceeded" once it is used up).
    async fn count_linked_projects(&self, account: &BillingAccountId) -> Result<usize, PortError>;
    /// The subset of `permissions` the caller holds on `account` (`testIamPermissions`): a
    /// paid app's own project needs the right to link projects and to create budgets with a
    /// spend cap. Implementations that cannot test them answer [`PortError::Unsupported`] (the
    /// default).
    async fn test_account_permissions(
        &self,
        account: &BillingAccountId,
        permissions: &[&str],
    ) -> Result<BTreeSet<String>, PortError> {
        let _ = permissions;
        Err(PortError::Unsupported {
            message: format!(
                "testing permissions on billing account {} is not supported",
                account.0
            ),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// BudgetsApi (Cloud Billing Budgets)
// ---------------------------------------------------------------------------------------------

/// `billingAccounts/{account}/budgets/{budget}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BudgetName(pub String);

/// Amount of money in Google's `units` + `nanos` form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Money {
    pub currency_code: String,
    pub units: i64,
    /// Nano units, same sign as `units`, |nanos| < 1e9.
    pub nanos: i32,
}

/// Which credits reduce the budgeted cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreditTypesTreatment {
    IncludeAll,
    ExcludeAll,
    /// zcd uses this with free tier and discounts, without promotions.
    IncludeSpecified(Vec<String>),
}

/// Credit types a zcd budget counts: free tier and discounts reduce
/// the cost, promotions (free-trial credit) do not, so trial credit cannot hide real spend.
/// Used with [`CreditTypesTreatment::IncludeSpecified`].
pub const ZCD_BUDGET_CREDIT_TYPES: [&str; 6] = [
    "FREE_TIER",
    "SUSTAINED_USAGE_DISCOUNT",
    "COMMITTED_USAGE_DISCOUNT",
    "COMMITTED_USAGE_DISCOUNT_DOLLAR_BASE",
    "DISCOUNT",
    "SUBSCRIPTION_BENEFIT",
];

/// Budget as zcd creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetSpec {
    pub display_name: String,
    pub amount: Money,
    pub projects: Vec<ProjectNumber>,
    /// Alert thresholds in percent of the amount (50, 100).
    pub threshold_percents: Vec<u16>,
    pub credit_types: CreditTypesTreatment,
    /// `projects/{p}/topics/{t}` for kill-switch notifications.
    pub pubsub_topic: Option<String>,
}

/// Existing budget. Accounts may hold foreign budgets (e.g. Firebase ones); zcd filters by
/// display name and never touches them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    pub name: BudgetName,
    pub display_name: String,
    /// `None` when the budget tracks the last period's spend instead of a fixed amount.
    pub amount: Option<Money>,
    pub projects: Vec<ProjectNumber>,
    pub threshold_percents: Vec<u16>,
    pub credit_types: CreditTypesTreatment,
    pub pubsub_topic: Option<String>,
}

/// Budgets API (called with the zcd project as quota project).
#[async_trait]
pub trait BudgetsApi: Send + Sync {
    /// All budgets of the account.
    async fn list_budgets(&self, account: &BillingAccountId) -> Result<Vec<Budget>, PortError>;
    /// Creates a budget (`zcd init`).
    async fn create_budget(
        &self,
        account: &BillingAccountId,
        spec: &BudgetSpec,
    ) -> Result<Budget, PortError>;
    /// Changes only the amount (`revive --raise-budget`, reset by a repeated `zcd init`).
    async fn set_budget_amount(
        &self,
        budget: &BudgetName,
        amount: &Money,
    ) -> Result<Budget, PortError>;
    /// Brings every field zcd manages (name, amount, project filter, credit types, thresholds,
    /// topic) back to `spec`: a repeated `zcd init` repairs a drifted zcd budget. Never called on
    /// foreign budgets.
    async fn update_budget(
        &self,
        budget: &BudgetName,
        spec: &BudgetSpec,
    ) -> Result<Budget, PortError>;
    /// Creates a budget with a Cloud Run spend cap (see [`SpendCapBudgetSpec`]).
    /// Implementations without spend caps answer [`PortError::Unsupported`] (the default).
    async fn create_spend_cap_budget(
        &self,
        account: &BillingAccountId,
        spec: &SpendCapBudgetSpec,
    ) -> Result<Budget, PortError> {
        Err(PortError::Unsupported {
            message: format!(
                "creating the spend-cap budget {} is not supported on account {}",
                spec.display_name, account.0
            ),
        })
    }
    /// The spend cap of a budget, `None` if it has none (the default answers
    /// [`PortError::Unsupported`]).
    async fn spend_cap(&self, budget: &BudgetName) -> Result<Option<SpendCap>, PortError> {
        Err(PortError::Unsupported {
            message: format!("reading the spend cap of {} is not supported", budget.0),
        })
    }
    /// Sets the requested spend cap state (`zcd revive` lifts an enforced cap until the next
    /// period). The default answers [`PortError::Unsupported`].
    async fn set_spend_cap_input(
        &self,
        budget: &BudgetName,
        input: SpendCapInput,
    ) -> Result<SpendCap, PortError> {
        let _ = input;
        Err(PortError::Unsupported {
            message: format!("changing the spend cap of {} is not supported", budget.0),
        })
    }
    /// Deletes a zcd budget (never a foreign one). The default answers
    /// [`PortError::Unsupported`].
    async fn delete_budget(&self, budget: &BudgetName) -> Result<(), PortError> {
        Err(PortError::Unsupported {
            message: format!("deleting the budget {} is not supported", budget.0),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// ArApi (Artifact Registry)
// ---------------------------------------------------------------------------------------------

/// `projects/{project}/locations/{location}/repositories/{repository}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepositoryName {
    pub project: ProjectId,
    pub location: String,
    pub repository: String,
}

/// Cleanup of a Docker repository: keep the `keep_count` most recent versions of every
/// package and delete the rest. On the wire this is a KEEP `mostRecentVersions` rule plus a
/// DELETE rule for any tag state; keep wins over delete, so only older versions go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupPolicy {
    pub keep_count: u32,
    /// Dry-run first, then enforce once.
    pub dry_run: bool,
}

/// Docker repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub name: RepositoryName,
    /// Total stored bytes (`audit`: AR across all zcd projects > 0.4 GB).
    pub size_bytes: u64,
    pub cleanup: Option<CleanupPolicy>,
}

/// Image in a Docker repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerImage {
    pub package: String,
    /// `sha256:...`.
    pub digest: String,
    pub tags: Vec<String>,
    pub size_bytes: u64,
    pub uploaded_at: SystemTime,
}

/// Artifact Registry API.
#[async_trait]
pub trait ArApi: Send + Sync {
    /// Repository, `None` if missing (init idempotency, audit size).
    async fn get_repository(&self, name: &RepositoryName) -> Result<Option<Repository>, PortError>;
    /// Creates a Docker repository with a cleanup policy.
    async fn create_repository(
        &self,
        name: &RepositoryName,
        cleanup: &CleanupPolicy,
    ) -> Result<Repository, PortError>;
    /// Replaces the cleanup policy (dry-run → enforce).
    async fn set_cleanup_policy(
        &self,
        name: &RepositoryName,
        cleanup: &CleanupPolicy,
    ) -> Result<Repository, PortError>;
    /// Images of the repository (keep-2 pruning, `src-<hash>` tag lookup).
    async fn list_images(&self, name: &RepositoryName) -> Result<Vec<DockerImage>, PortError>;
    /// Digest (`sha256:...`) the tag of `package` points at, `None` if the tag does not exist
    /// (the `src-<hash>` image is built only when this is `None`).
    async fn tag_digest(
        &self,
        name: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<Option<String>, PortError>;
    /// Deletes one image version by digest (pruning after deploy).
    async fn delete_image(
        &self,
        name: &RepositoryName,
        package: &str,
        digest: &str,
    ) -> Result<(), PortError>;
    /// Deletes a package with all versions (`zcd down`).
    async fn delete_package(&self, name: &RepositoryName, package: &str) -> Result<(), PortError>;
    /// Every repository of the project in `location` (`audit`: total AR size across zcd
    /// projects; foreign repositories are listed too, with `cleanup: None` when their rules are
    /// not zcd's).
    async fn list_repositories(
        &self,
        project: &ProjectId,
        location: &str,
    ) -> Result<Vec<Repository>, PortError>;
    /// Repository IAM policy, read at version 3 (CI gets `artifactregistry.writer` on the
    /// app repository through WIF).
    async fn get_repository_policy(&self, name: &RepositoryName) -> Result<IamPolicy, PortError>;
    /// Writes an edited repository policy with its etag; a concurrent change is
    /// [`PortError::Conflict`].
    async fn set_repository_policy(
        &self,
        name: &RepositoryName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError>;
}

// ---------------------------------------------------------------------------------------------
// StateStore (GCS objects with CAS)
// ---------------------------------------------------------------------------------------------

/// `gs://{bucket}/{object}`, e.g. `zcd-state-<projnum>` / `killswitch/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectName {
    pub bucket: String,
    pub object: String,
}

/// GCS object generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(pub i64);

/// Object bytes with the generation they were read at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    /// Raw bytes: the caller parses them, so a corrupt state object stays detectable.
    pub bytes: Vec<u8>,
    pub generation: Generation,
}

/// Write precondition; every write is conditional (only `ifGenerationMatch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePrecondition {
    /// `ifGenerationMatch=0`: create only.
    DoesNotExist,
    /// `ifGenerationMatch=<g>`: replace exactly what was read.
    GenerationMatch(Generation),
}

/// Authoritative kill-switch state and its history/archive objects, and the DNS backups of
/// `zcd domain` (`dns-backups/<domain>/`).
#[async_trait]
pub trait StateStore: Send + Sync {
    /// Reads an object, `None` if missing.
    async fn read(&self, object: &ObjectName) -> Result<Option<StoredObject>, PortError>;
    /// Writes an object; a failed precondition (412) is [`PortError::Conflict`].
    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: WritePrecondition,
    ) -> Result<Generation, PortError>;
    /// Every object of `bucket` whose name starts with `prefix`, sorted by name.
    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError>;
}

// ---------------------------------------------------------------------------------------------
// MonitoringApi
// ---------------------------------------------------------------------------------------------

/// One of the three meters of Cloud Run's monthly free tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RunMeter {
    /// Requests served.
    Requests,
    /// vCPU-seconds allocated to the containers.
    VcpuSeconds,
    /// GiB-seconds of memory allocated to the containers.
    GibSeconds,
}

impl RunMeter {
    /// Every meter, in display order.
    pub const ALL: [Self; 3] = [Self::Requests, Self::VcpuSeconds, Self::GibSeconds];
}

/// One kind of Firestore document operation (the reads, writes and deletes Google bills).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirestoreMeter {
    Reads,
    Writes,
    Deletes,
}

impl FirestoreMeter {
    /// Every meter, in display order.
    pub const ALL: [Self; 3] = [Self::Reads, Self::Writes, Self::Deletes];
}

/// Cloud Monitoring.
#[async_trait]
pub trait MonitoringApi: Send + Sync {
    /// `run.googleapis.com/request_count` of a service over the trailing `window`; the kill
    /// switch heartbeat uses 26 h.
    async fn run_request_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError>;
    /// The requests of [`Self::run_request_count`] that the service answered with a 2xx
    /// status (metric label `response_code_class = "2xx"`): the kill-switch heartbeat. A kill
    /// switch that answers every message with an error is not a live one.
    async fn run_success_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError>;
    /// Bytes Firebase Hosting sent for every site of the project over the trailing `window`
    /// (`audit`: the free Hosting egress is 360 MiB per day and project). Proxied Cloud Run
    /// responses count too.
    async fn hosting_sent_bytes(
        &self,
        project: &ProjectId,
        window: Duration,
    ) -> Result<u64, PortError>;
    /// One free-tier meter of every Cloud Run service of the project over the trailing
    /// `window`, rounded up to whole units (the dashboard's free-tier panel).
    async fn run_usage(
        &self,
        project: &ProjectId,
        meter: RunMeter,
        window: Duration,
    ) -> Result<u64, PortError>;
    /// Firestore document operations of one kind in every database of the project over the
    /// trailing `window` (the graduate ceiling prices them). The default answers
    /// [`PortError::Unsupported`].
    async fn firestore_ops(
        &self,
        project: &ProjectId,
        meter: FirestoreMeter,
        window: Duration,
    ) -> Result<u64, PortError> {
        let _ = (meter, window);
        Err(PortError::Unsupported {
            message: format!("reading the Firestore operations of {project} is not supported"),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// AssetApi (Cloud Asset Inventory)
// ---------------------------------------------------------------------------------------------

/// Resource found by an asset search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRef {
    /// Full resource name, e.g. `//run.googleapis.com/projects/p/locations/r/services/s`.
    pub name: String,
    /// Asset type, e.g. `run.googleapis.com/Service`.
    pub asset_type: String,
    pub location: Option<String>,
    pub labels: Labels,
}

/// Cloud Asset Inventory `searchAllResources`. The index lags ~45 s, so callers poll.
#[async_trait]
pub trait AssetApi: Send + Sync {
    /// Resources of the project carrying label `key` (any value when `value` is `None`).
    async fn search_by_label(
        &self,
        project: &ProjectId,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<AssetRef>, PortError>;
}

// ---------------------------------------------------------------------------------------------
// SecretsApi (Secret Manager)
// ---------------------------------------------------------------------------------------------

/// `projects/{project}/secrets/{secret}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretName {
    pub project: ProjectId,
    pub secret: String,
}

/// `projects/{project}/secrets/{secret}/versions/{version}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretVersionName {
    pub secret: SecretName,
    pub version: String,
}

/// Secret version state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretVersionState {
    Enabled,
    Disabled,
    Destroyed,
}

/// Secret version metadata (never the payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretVersion {
    pub name: SecretVersionName,
    pub state: SecretVersionState,
    /// When the version was added (`createTime`); `None` if not reported.
    pub create_time: Option<std::time::SystemTime>,
}

/// Secret annotations: free-form metadata (values may hold `/` and upper case, unlike labels).
/// Keys are 1–63 characters, alphanumeric at both ends, `-`, `_`, `.` inside; keys and values
/// together stay below 16 KiB.
pub type Annotations = BTreeMap<String, String>;

/// Secret metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    pub name: SecretName,
    pub labels: Labels,
    pub annotations: Annotations,
}

/// Secret Manager. zcd writes secrets (preview password, `DATABASE_URL`) but never reads
/// payloads back: the runtime resolves them as env at instance start.
#[async_trait]
pub trait SecretsApi: Send + Sync {
    /// Secret metadata, `None` if missing.
    async fn get_secret(&self, name: &SecretName) -> Result<Option<Secret>, PortError>;
    /// Creates a secret (automatic replication) with labels.
    async fn create_secret(&self, name: &SecretName, labels: &Labels) -> Result<Secret, PortError>;
    /// Adds a version with `value`.
    async fn add_version(
        &self,
        name: &SecretName,
        value: &SecretValue,
    ) -> Result<SecretVersionName, PortError>;
    /// Versions of a secret (≤ 6 active versions are free).
    async fn list_versions(&self, name: &SecretName) -> Result<Vec<SecretVersion>, PortError>;
    /// The payload of one enabled version (`:access`). zcd reads only the Neon API key this
    /// way, for the user's own Neon calls from this machine; never print or log it.
    async fn access_version(&self, version: &SecretVersionName) -> Result<SecretValue, PortError>;
    /// Destroys an old version; one that is destroyed already counts as done.
    async fn destroy_version(&self, version: &SecretVersionName) -> Result<(), PortError>;
    /// Deletes a secret with all versions (`zcd down`).
    async fn delete_secret(&self, name: &SecretName) -> Result<(), PortError>;
    /// Grants `roles/secretmanager.secretAccessor` on this secret only (runtime SA).
    async fn grant_accessor(&self, name: &SecretName, member: &Principal) -> Result<(), PortError>;
    /// Every secret of the project with its labels (`down` finds an app's secrets by
    /// `zcd-project`; `audit`).
    async fn list_secrets(&self, project: &ProjectId) -> Result<Vec<Secret>, PortError>;
    /// IAM policy of one secret, read at version 3 (`audit`: who may read it besides the
    /// runtime SA).
    async fn get_secret_policy(&self, name: &SecretName) -> Result<IamPolicy, PortError>;
    /// Writes an edited secret policy with its etag; a concurrent change is
    /// [`PortError::Conflict`] (`zcd ci`: the dispatch service reads one secret).
    async fn set_secret_policy(
        &self,
        name: &SecretName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError>;
    /// Replaces the whole annotation map (`updateMask=annotations`); callers merge first.
    async fn set_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError>;
    /// Sets `annotations` on the secret and keeps its other keys: reads the secret with its
    /// etag, patches `updateMask=annotations` with that etag, and reads again after a
    /// concurrent change ([`PortError::Conflict`]), a few times.
    async fn merge_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError>;
}

// ---------------------------------------------------------------------------------------------
// DnsApi (Cloudflare)
// ---------------------------------------------------------------------------------------------

/// Cloudflare zone ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZoneId(pub String);

/// DNS record type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DnsRecordKind {
    A,
    Aaaa,
    Cname,
    Txt,
    Caa,
    /// Any other type (MX, NS, ...): listed for backups, never written by zcd.
    Other(String),
}

/// DNS record to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecordSpec {
    pub name: String,
    pub kind: DnsRecordKind,
    pub content: String,
    pub ttl: u32,
    /// Always `false` for Firebase records ("grey cloud").
    pub proxied: bool,
}

/// Existing DNS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub id: String,
    pub spec: DnsRecordSpec,
}

/// Cloudflare DNS (`zcd domain`). Called only behind the gate and never from CI.
#[async_trait]
pub trait DnsApi: Send + Sync {
    /// Zone serving `domain`, `None` if the token cannot see one.
    async fn find_zone(&self, domain: &str) -> Result<Option<ZoneId>, PortError>;
    /// Records with exactly this name (backup, conflict check, CAA presence).
    async fn list_records(&self, zone: &ZoneId, name: &str) -> Result<Vec<DnsRecord>, PortError>;
    /// Creates a record.
    async fn create_record(
        &self,
        zone: &ZoneId,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError>;
    /// Replaces a record (`--cutover`).
    async fn update_record(
        &self,
        zone: &ZoneId,
        record_id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError>;
    /// Deletes a record (AAAA removal, `--rollback`).
    async fn delete_record(&self, zone: &ZoneId, record_id: &str) -> Result<(), PortError>;
}

// ---------------------------------------------------------------------------------------------
// NeonApi
// ---------------------------------------------------------------------------------------------

/// Neon project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeonProject {
    pub id: String,
    pub name: String,
    /// e.g. `aws-us-east-2`.
    pub region_id: String,
}

/// Neon branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeonBranch {
    pub id: String,
    pub name: String,
    pub is_default: bool,
}

/// Neon API v2 (`zcd ls`, `zcd neon login|link`). Outside the kill switch's reach.
#[async_trait]
pub trait NeonApi: Send + Sync {
    /// Projects visible to the token (`zcd neon login` validates the token with this call).
    async fn list_projects(&self) -> Result<Vec<NeonProject>, PortError>;
    /// Branches of a project (`zcd ls` shows the branch).
    async fn list_branches(&self, project_id: &str) -> Result<Vec<NeonBranch>, PortError>;
    /// Connection URI for the branch (default branch when `None`), stored as `DATABASE_URL`.
    async fn connection_uri(
        &self,
        project_id: &str,
        branch_id: Option<&str>,
    ) -> Result<SecretValue, PortError>;
    /// Whether the project is on a paid Neon plan (its spending limit; Neon answers 422 on the
    /// free plan). The default answers [`PortError::Unsupported`].
    async fn spending_limit(&self, project_id: &str) -> Result<NeonPlan, PortError> {
        Err(PortError::Unsupported {
            message: format!("reading the Neon plan of project {project_id} is not supported"),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::test_support::block_on;

    /// Every list of up to four containers named from {none, app, filter, other}: each container
    /// has exactly one role, the app is never the filter, and a template with one non-filter
    /// container has no unexpected one.
    #[test]
    fn container_roles_cover_every_container_once() {
        let pool = [
            None,
            Some(APP_CONTAINER),
            Some(FILTER_CONTAINER),
            Some("proxy"),
        ];
        let mut lists: Vec<Vec<Option<&str>>> = vec![Vec::new()];
        for _ in 0..4 {
            let longer: Vec<_> = lists
                .iter()
                .filter(|list| list.len() == lists.last().map_or(0, Vec::len))
                .flat_map(|list| {
                    pool.iter().map(move |name| {
                        let mut next = list.clone();
                        next.push(*name);
                        next
                    })
                })
                .collect();
            lists.extend(longer);
        }
        assert_eq!(lists.len(), 1 + 4 + 16 + 64 + 256);
        for names in lists {
            let roles = ContainerRoles::of(names.iter().copied());
            let filters = names
                .iter()
                .filter(|n| **n == Some(FILTER_CONTAINER))
                .count();
            let others = names.len() - filters;
            assert_eq!(roles.sidecars.len(), filters, "{names:?}");
            assert_eq!(roles.app.is_some(), others > 0, "{names:?}");
            assert_eq!(
                roles.unexpected.len(),
                others.saturating_sub(1),
                "{names:?}"
            );
            if let Some(app) = roles.app {
                assert_ne!(names[app], Some(FILTER_CONTAINER), "{names:?}");
                if names.contains(&Some(APP_CONTAINER)) {
                    assert_eq!(names[app], Some(APP_CONTAINER), "{names:?}");
                }
            }
        }
        let roles = ContainerRoles::of([Some("proxy"), None, Some(APP_CONTAINER)]);
        assert_eq!(roles.app, Some(2));
        assert_eq!(roles.unexpected, ["proxy", "#1"]);
    }

    #[test]
    fn the_app_gets_its_port_only_when_sidecars_take_the_requests() {
        let mut template = RevisionTemplate {
            revision: None,
            image: "i".into(),
            port: 3000,
            memory: "256Mi".into(),
            cpu: 1,
            min_instances: 0,
            max_instances: 1,
            concurrency: None,
            request_timeout: None,
            service_account: "a".into(),
            env: Vec::new(),
            labels: Labels::new(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        };
        assert!(template.app_env().is_empty());
        template.sidecars.push(Sidecar {
            name: FILTER_CONTAINER.into(),
            image: "f".into(),
            port: Some(8080),
            cpu: FILTER_CPU.into(),
            memory: FILTER_MEMORY.into(),
            env: Vec::new(),
            depends_on_app: true,
            secret_volume: None,
        });
        assert_eq!(
            template.app_env(),
            [EnvVar {
                name: "PORT".into(),
                value: EnvValue::Literal("3000".into()),
            }]
        );
    }

    #[test]
    fn project_id_rules() {
        for ok in [
            "zcd-home-4f2a1c",
            "abcdef",
            "a23456789012345678901234567890",
        ] {
            assert!(ProjectId::parse(ok).is_ok(), "{ok} should be valid");
        }
        for bad in [
            "abcde",
            "a234567890123456789012345678901",
            "Zcd-home",
            "1zcd-home",
            "zcd-home-",
            "zcd_home",
        ] {
            assert_eq!(
                ProjectId::parse(bad),
                Err(InvalidProjectId(bad.to_owned())),
                "{bad} should be invalid"
            );
        }
    }

    #[test]
    fn secrets_are_redacted_in_debug_output() {
        let token = AccessToken::new("ya29.secret-token", None);
        assert!(!format!("{token:?}").contains("ya29"));
        let value = SecretValue::new("postgres://user:pw@host/db");
        assert_eq!(format!("{value:?}"), "SecretValue(<26 bytes redacted>)");
    }

    /// Minimal fake: a plain struct, no runtime needed.
    struct FixedToken;

    #[async_trait]
    impl TokenSource for FixedToken {
        async fn access_token(&self) -> Result<AccessToken, PortError> {
            Ok(AccessToken::new("ya29.test", None))
        }

        async fn describe(&self) -> Result<TokenSourceInfo, PortError> {
            Ok(TokenSourceInfo {
                kind: CredentialKind::AuthorizedUser,
                account: Some("dev@example.com".into()),
                from_credentials_env: false,
            })
        }
    }

    fn assert_send<T: Send>(_: &T) {}

    #[test]
    fn ports_are_dyn_compatible_with_send_futures() {
        // The CLI chooses adapters at runtime, so ports must work as trait objects shared
        // across tasks, and their futures must be `Send` for a multi-threaded runtime.
        let source: Arc<dyn TokenSource> = Arc::new(FixedToken);
        let future = source.access_token();
        assert_send(&future);
        assert_eq!(
            block_on(future).map(|t| t.secret().to_owned()),
            Ok("ya29.test".into())
        );
        let info = block_on(source.describe()).expect("describe");
        assert_eq!(info.account.as_deref(), Some("dev@example.com"));
    }

    /// Compile-time check: every port can be used as `dyn Trait`.
    #[allow(dead_code, clippy::too_many_arguments)]
    fn all_ports_are_object_safe(
        _: &dyn RunApi,
        _: &dyn HostingApi,
        _: &dyn BillingApi,
        _: &dyn BudgetsApi,
        _: &dyn ArApi,
        _: &dyn StateStore,
        _: &dyn MonitoringApi,
        _: &dyn AssetApi,
        _: &dyn SecretsApi,
        _: &dyn DnsApi,
        _: &dyn NeonApi,
        _: &dyn TokenSource,
        _: &dyn ServiceUsageApi,
        _: &dyn ProjectsApi,
        _: &dyn IamApi,
        _: &dyn PubSubApi,
        _: &dyn BucketsApi,
        _: &dyn LoggingApi,
        _: &dyn FirebaseApi,
        _: &dyn ImageBuilder,
        _: &dyn ComputeApi,
        _: &dyn WorkloadIdentityApi,
        _: &dyn AppImageBuilder,
        _: &dyn LocalSmoke,
        _: &dyn HttpProbe,
        _: &dyn SchedulerApi,
        _: &dyn GitHubApi,
        _: &dyn FirestoreApi,
        _: &dyn CloudSqlApi,
        _: &dyn RunJobsApi,
        _: &dyn OciRegistryApi,
        _: &dyn ImageCopyFallback,
        _: &dyn FirestoreDataApi,
        _: &dyn CatalogApi,
        _: &dyn RemoteBranchFile,
        _: &dyn IdTokenSource,
        _: &dyn QuotaRouting,
    ) {
    }
}
