//! `zcd audit`: rules that find what costs money, what keeps
//! the kill switch from working and the security gaps.
//!
//! The audit runs in two steps:
//! 1. [`observe`] reads everything the rules need through the ports into a [`Snapshot`]. It
//!    only reads. A read refused with 403 becomes [`Observed::Denied`]. In the CI profile zcd
//!    does not even send the reads CI has no role for; they are `Denied` as well.
//! 2. [`evaluate`] runs every rule of [`RuleId::ALL`] over the snapshot. Rules are pure
//!    functions, so each one is tested with a "bad" and a "good" snapshot.
//!
//! Every rule ends with one [`Outcome`]: pass, findings, skipped or unknown. A rule whose data
//! is missing because of permissions is `skipped (perm)`, never an error. A rule whose read
//! failed for another reason is `unknown`.
//!
//! Exit policy ([`AuditReport::fails`]):
//! * the standalone `zcd audit` fails on any finding. With the default
//!   `--fail-on warning` it also fails when a rule could not run;
//! * the audit inside `zcd deploy` fails only on error findings: [`deploy_errors`]. There a
//!   finding about another service than the deployed one ([`Finding::about_other_service`]) is
//!   shown, never fatal.

use std::fmt;
use std::time::SystemTime;

use serde::Serialize;

use crate::manifest::Manifest;
use crate::ports::{
    ArApi, BillingApi, BucketsApi, BudgetsApi, CloudSqlApi, ComputeApi, FirestoreApi, HostingApi,
    HttpProbe, IamApi, LoggingApi, MonitoringApi, ProjectId, ProjectsApi, RunApi, SchedulerApi,
    SecretsApi, ServiceUsageApi, StateStore, WorkloadIdentityApi, WorkloadIdentityPoolName,
    WorkloadIdentityProviderName,
};
use crate::reconcile::ci::{POOL_ID, provider_id};

mod costs;
mod firestore;
mod graduate;
mod killswitch;
mod local;
mod observe;
mod postgres;
mod schedule;
mod security;
mod services;
mod snapshot;

#[cfg(test)]
mod fixtures;

pub use graduate::{
    CeilingCheck, PaidSizing, ceiling_alert_note, check_ceiling, guard_topic_id,
    is_paid_app_service, paid_sizing_of,
};
pub use local::{
    WORKFLOW_SHA_KEY, WORKFLOW_VERSION_KEY, WorkflowPin, astro_base, prefix_rewrite, workflow_pins,
};
pub use observe::{
    DISPATCH_APPS_MAX, DISPATCH_LOG_WINDOW, HEARTBEAT_WINDOW, HOSTING_WINDOW, observe,
    secret_versions_in_zcd_projects,
};
pub(crate) use services::is_system;
pub use services::planned_service_findings;
pub use snapshot::{
    AccountKeys, AppAccount, AppSecretView, BucketPolicy, CacheProbe, DataAccess, DataGrant,
    DatabaseSecret, DispatchView, DistObjects, ExternalGuard, FirestoreView, FreeTierUse,
    GraduateView, GuardView, Observed, OwnAccount, PaidView, PostgresView, RefusedApp,
    RepositoryView, RoutedService, RulesView, ServiceView, Snapshot, StateObject,
};

/// Total Artifact Registry bytes across zcd projects above which `ar-total` warns: 0.4 GB, below
/// the 0.5 GB of free storage per billing account.
pub const AR_TOTAL_WARN_BYTES: u64 = 400_000_000;
/// Active Secret Manager versions free per billing account and month (enabled and disabled
/// versions, per location; Google's Secret Manager pricing page).
pub const FREE_SECRET_VERSIONS: usize = 6;
/// Free Firebase Hosting egress per project and day: 360 MiB.
pub const HOSTING_FREE_BYTES_PER_DAY: u64 = 360 * 1024 * 1024;
/// `hosting-egress` warns from this share of [`HOSTING_FREE_BYTES_PER_DAY`] on.
pub const HOSTING_WARN_PERCENT: u64 = 80;
/// Image versions per AR package the AR cleanup and `zcd deploy` keep.
pub const MAX_IMAGES_PER_PACKAGE: usize = 2;
/// Highest `max-instances` without a finding.
pub const MAX_INSTANCES: u32 = 2;
/// Highest free `_Default` log retention.
pub const MAX_LOG_RETENTION_DAYS: u32 = 30;

// ---------------------------------------------------------------------------------------------
// Rules, findings, outcomes
// ---------------------------------------------------------------------------------------------

/// How bad a finding is. Ordered: `Info < Warning < Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Shown by the standalone audit, never fails it; a deploy does not print it.
    Info,
    /// Shown, fails the standalone audit, never a deploy.
    Warning,
    /// Fails the standalone audit and the deploy.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        })
    }
}

/// Which reads the audit may send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// A human's local `zcd audit`: every rule.
    Full,
    /// `zcd audit --profile ci` in GitHub Actions: only what the CI identity may read; the other
    /// rules are `skipped (perm)` without a request.
    Ci,
}

/// Every audit rule. The `kebab-case` name is the rule ID in output and JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleId {
    MinInstances,
    MaxInstances,
    CpuAlwaysAllocated,
    Region,
    Images,
    LogRetention,
    Budget,
    KillSwitch,
    StateBucket,
    PrefixMismatch,
    ScanningApis,
    VmDiskType,
    VmExternalIp,
    RuntimeSa,
    UnlinkingBillingOn,
    SaKeys,
    PublicBucket,
    WifCondition,
    PublicSecret,
    NeonKeySecret,
    PublicDispatch,
    Cost,
    ArTotal,
    Heartbeat,
    EgressBilledRegion,
    CacheHeaders,
    BudgetRaised,
    DistMismatch,
    InvalidBudget,
    KsLevelMirror,
    HardStopMirror,
    Tripwire,
    HostingEgress,
    CredentialsEnv,
    OrphanWifProvider,
    DispatchToken,
    SchedulerJobs,
    DispatchImage,
    SchedulerPaused,
    DispatchRefused,
    SecretVersions,
    DatabaseSecret,
    AppSecret,
    FirestoreDatabase,
    FirestoreRules,
    DatastoreAccess,
    VmServiceAccount,
    VmFirewall,
    VmPrivateAccess,
    VmFreeTier,
    VmNat,
    EarlierEpisodeItems,
    GraduateCeiling,
    SpendCapState,
    GraduateInvariant,
    GraduatePrices,
    GraduateTemplateAlwaysOn,
    GraduateUnlinkDb,
    GraduateSharedBilling,
    GuardDown,
    GuardAtRisk,
    GraduateMirror,
    GraduateMaintenance,
    CloudSqlDisk,
    ReadyToGraduate,
}

impl RuleId {
    /// Every rule in report order: by [`Self::severity`], errors first.
    pub const ALL: [RuleId; 65] = [
        Self::MinInstances,
        Self::MaxInstances,
        Self::CpuAlwaysAllocated,
        Self::Region,
        Self::Images,
        Self::LogRetention,
        Self::Budget,
        Self::KillSwitch,
        Self::StateBucket,
        Self::PrefixMismatch,
        Self::ScanningApis,
        Self::VmDiskType,
        Self::VmExternalIp,
        Self::VmServiceAccount,
        Self::VmFirewall,
        Self::VmPrivateAccess,
        Self::RuntimeSa,
        Self::UnlinkingBillingOn,
        Self::SaKeys,
        Self::PublicBucket,
        Self::WifCondition,
        Self::PublicSecret,
        Self::NeonKeySecret,
        Self::PublicDispatch,
        Self::DatabaseSecret,
        Self::AppSecret,
        Self::GraduateCeiling,
        Self::SpendCapState,
        Self::GraduateInvariant,
        Self::GraduatePrices,
        Self::GraduateTemplateAlwaysOn,
        Self::GraduateUnlinkDb,
        Self::GuardDown,
        Self::GuardAtRisk,
        Self::GraduateMirror,
        Self::GraduateMaintenance,
        Self::Cost,
        Self::ArTotal,
        Self::Heartbeat,
        Self::EgressBilledRegion,
        Self::CacheHeaders,
        Self::BudgetRaised,
        Self::DistMismatch,
        Self::InvalidBudget,
        Self::KsLevelMirror,
        Self::HardStopMirror,
        Self::Tripwire,
        Self::HostingEgress,
        Self::CredentialsEnv,
        Self::OrphanWifProvider,
        Self::DispatchToken,
        Self::SchedulerJobs,
        Self::DispatchImage,
        Self::SchedulerPaused,
        Self::DispatchRefused,
        Self::SecretVersions,
        Self::FirestoreDatabase,
        Self::FirestoreRules,
        Self::DatastoreAccess,
        Self::VmFreeTier,
        Self::VmNat,
        Self::EarlierEpisodeItems,
        Self::GraduateSharedBilling,
        Self::CloudSqlDisk,
        Self::ReadyToGraduate,
    ];

    /// The rule ID, e.g. `min-instances`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MinInstances => "min-instances",
            Self::MaxInstances => "max-instances",
            Self::CpuAlwaysAllocated => "cpu-always-allocated",
            Self::Region => "region",
            Self::Images => "images",
            Self::LogRetention => "log-retention",
            Self::Budget => "budget",
            Self::KillSwitch => "kill-switch",
            Self::StateBucket => "state-bucket",
            Self::PrefixMismatch => "prefix-mismatch",
            Self::ScanningApis => "scanning-apis",
            Self::VmDiskType => "vm-disk-type",
            Self::VmExternalIp => "vm-external-ip",
            Self::RuntimeSa => "runtime-sa",
            Self::UnlinkingBillingOn => "unlinking-billing-on",
            Self::SaKeys => "sa-keys",
            Self::PublicBucket => "public-bucket",
            Self::WifCondition => "wif-condition",
            Self::PublicSecret => "public-secret",
            Self::NeonKeySecret => "neon-key-secret",
            Self::PublicDispatch => "public-dispatch",
            Self::Cost => "cost",
            Self::ArTotal => "ar-total",
            Self::Heartbeat => "heartbeat",
            Self::EgressBilledRegion => "egress-billed-region",
            Self::CacheHeaders => "cache-headers",
            Self::BudgetRaised => "budget-raised",
            Self::DistMismatch => "dist-mismatch",
            Self::InvalidBudget => "invalid-budget",
            Self::KsLevelMirror => "ks-level-mirror",
            Self::HardStopMirror => "hard-stop-mirror",
            Self::Tripwire => "tripwire",
            Self::HostingEgress => "hosting-egress",
            Self::CredentialsEnv => "credentials-env",
            Self::OrphanWifProvider => "orphan-wif-provider",
            Self::DispatchToken => "dispatch-token",
            Self::SchedulerJobs => "scheduler-jobs",
            Self::DispatchImage => "dispatch-image",
            Self::SchedulerPaused => "scheduler-paused",
            Self::DispatchRefused => "dispatch-refused",
            Self::SecretVersions => "secret-versions",
            Self::DatabaseSecret => "database-secret",
            Self::AppSecret => "app-secret",
            Self::FirestoreDatabase => "firestore-database",
            Self::FirestoreRules => "firestore-rules",
            Self::DatastoreAccess => "datastore-access",
            Self::VmServiceAccount => "vm-service-account",
            Self::VmFirewall => "vm-firewall",
            Self::VmPrivateAccess => "vm-private-access",
            Self::VmFreeTier => "vm-free-tier",
            Self::VmNat => "vm-nat",
            Self::EarlierEpisodeItems => "earlier-episode-items",
            Self::GraduateCeiling => "graduate-ceiling",
            Self::SpendCapState => "spend-cap-state",
            Self::GraduateInvariant => "graduate-invariant",
            Self::GraduatePrices => "graduate-prices",
            Self::GraduateTemplateAlwaysOn => "graduate-template-always-on",
            Self::GraduateUnlinkDb => "graduate-unlink-db",
            Self::GraduateSharedBilling => "graduate-shared-billing",
            Self::GuardDown => "guard-down",
            Self::GuardAtRisk => "guard-at-risk",
            Self::GraduateMirror => "graduate-mirror",
            Self::GraduateMaintenance => "graduate-maintenance",
            Self::CloudSqlDisk => "cloud-sql-disk",
            Self::ReadyToGraduate => "ready-to-graduate",
        }
    }

    /// Severity of the rule's findings; a rule with findings of several levels has its highest
    /// here, and each finding carries its own.
    pub fn severity(self) -> Severity {
        match self {
            Self::MinInstances
            | Self::MaxInstances
            | Self::CpuAlwaysAllocated
            | Self::Region
            | Self::Images
            | Self::LogRetention
            | Self::Budget
            | Self::KillSwitch
            | Self::StateBucket
            | Self::PrefixMismatch
            | Self::ScanningApis
            | Self::VmDiskType
            | Self::VmExternalIp
            | Self::VmServiceAccount
            | Self::VmFirewall
            | Self::VmPrivateAccess
            | Self::RuntimeSa
            | Self::UnlinkingBillingOn
            | Self::SaKeys
            | Self::PublicBucket
            | Self::WifCondition
            | Self::PublicSecret
            | Self::NeonKeySecret
            | Self::PublicDispatch
            | Self::DatabaseSecret
            | Self::AppSecret
            | Self::GraduateCeiling
            | Self::SpendCapState
            | Self::GraduateInvariant
            | Self::GraduatePrices
            | Self::GraduateTemplateAlwaysOn
            | Self::GraduateUnlinkDb
            | Self::GuardDown
            | Self::GuardAtRisk
            | Self::GraduateMirror
            | Self::GraduateMaintenance => Severity::Error,
            Self::Cost
            | Self::ArTotal
            | Self::Heartbeat
            | Self::EgressBilledRegion
            | Self::CacheHeaders
            | Self::BudgetRaised
            | Self::DistMismatch
            | Self::InvalidBudget
            | Self::KsLevelMirror
            | Self::HardStopMirror
            | Self::Tripwire
            | Self::HostingEgress
            | Self::CredentialsEnv
            | Self::OrphanWifProvider
            | Self::DispatchToken
            | Self::SchedulerJobs
            | Self::DispatchImage
            | Self::SchedulerPaused
            | Self::DispatchRefused
            | Self::SecretVersions
            | Self::FirestoreDatabase
            | Self::FirestoreRules
            | Self::DatastoreAccess
            | Self::VmFreeTier
            | Self::VmNat
            | Self::EarlierEpisodeItems
            | Self::GraduateSharedBilling
            | Self::CloudSqlDisk => Severity::Warning,
            Self::ReadyToGraduate => Severity::Info,
        }
    }

    /// What a passing rule means, one line.
    pub fn summary(self) -> &'static str {
        match self {
            Self::MinInstances => "Cloud Run min-instances is 0",
            Self::MaxInstances => "Cloud Run max-instances is at most 2",
            Self::CpuAlwaysAllocated => "CPU is allocated only during requests",
            Self::Region => {
                "services run in the project region unless their recipe requires another"
            }
            Self::Images => "at most 2 image versions per Artifact Registry package",
            Self::LogRetention => "_Default log retention is at most 30 days",
            Self::Budget => "a zcd budget notifies the kill switch",
            Self::KillSwitch => "the kill switch exists, is internal and has its state",
            Self::StateBucket => {
                "the state bucket exists, the kill switch may write it, and no retention policy \
                 or hold keeps it from replacing its state"
            }
            Self::PrefixMismatch => "route.path, the nginx rewrite and the Astro base agree",
            Self::ScanningApis => "Container Scanning and On-Demand Scanning are off",
            Self::VmDiskType => "VM disks are pd-standard (free tier)",
            Self::VmExternalIp => "VMs have no external IP address",
            Self::RuntimeSa => {
                "services run as zcd-run (previews as zcd-run-preview), so the kill switch can \
                 close them"
            }
            Self::UnlinkingBillingOn => "no unfinished hard stop while billing is linked again",
            Self::SaKeys => "no user-managed service-account keys",
            Self::PublicBucket => "the state and dist buckets are not public",
            Self::WifCondition => "WIF providers check repository owner and repository",
            Self::PublicSecret => "no secret is open to allUsers or allAuthenticatedUsers",
            Self::NeonKeySecret => {
                "the Neon API key secret (zcd-neon-api-key), if there is one, has no IAM binding"
            }
            Self::PublicDispatch => {
                "zcd-dispatch is internal and no one but its scheduler identity may call it"
            }
            Self::Cost => "no spend in the current billing month",
            Self::ArTotal => "Artifact Registry across zcd projects stays below 0.4 GB",
            Self::Heartbeat => "the kill switch served a request in the last 26 h",
            Self::EgressBilledRegion => {
                "public services are reached through Firebase Hosting, not run.app"
            }
            Self::CacheHeaders => "static pages send Cache-Control with public",
            Self::BudgetRaised => "the budget is 1 unit, not raised",
            Self::DistMismatch => "zcd-dist matches the workflow pin and the local zcd",
            Self::InvalidBudget => "no budget message with budgetAmount 0 or less this month",
            Self::KsLevelMirror => "zcd-ks-level mirrors the state's trip level",
            Self::HardStopMirror => "zcd-hard-stop mirrors the state's hard-stop mode",
            Self::Tripwire => {
                "the traffic tripwire is on without paid alerts, its mirrors agree and it has not \
                 tripped"
            }
            Self::HostingEgress => "Hosting egress stays below 80% of 360 MiB per day",
            Self::CredentialsEnv => "GOOGLE_APPLICATION_CREDENTIALS is not set",
            Self::OrphanWifProvider => {
                "every WIF provider of zcd's pool belongs to an app with a Cloud Run service"
            }
            Self::DispatchToken => {
                "apps with Cloud Scheduler rebuilds have a GitHub token valid for 14+ days"
            }
            Self::SchedulerJobs => {
                "at most 3 Cloud Scheduler jobs across the zcd projects (the free ones)"
            }
            Self::DispatchImage => "zcd-dispatch runs the kill switch's image",
            Self::SchedulerPaused => "the Cloud Scheduler jobs of zcd apps are enabled",
            Self::DispatchRefused => {
                "zcd-dispatch refused no scheduled rebuild of an app after its last accepted one \
                 or its newest token (last 7 days)"
            }
            Self::SecretVersions => {
                "at most 6 active Secret Manager versions across the zcd projects (the free ones)"
            }
            Self::DatabaseSecret => {
                "each database secret has one active version that only its app's own account may \
                 read, and the kill switch may act as that account"
            }
            Self::AppSecret => {
                "only each app's own account may read its app secrets, each has one active \
                 version, every name in [secrets] of zcd.toml has a secret, and none of the mode \
                 zcd.toml does not use is left over"
            }
            Self::FirestoreDatabase => {
                "Firestore has only the (default) database, in the project region, with delete \
                 protection on"
            }
            Self::FirestoreRules => {
                "the security rules of the Firestore (default) database deny every client"
            }
            Self::DatastoreAccess => {
                "only zcd's own accounts of apps hold a Firestore data role on the project"
            }
            Self::VmServiceAccount => "no VM runs as the default compute account (editor)",
            Self::VmFirewall => {
                "the zcd network opens Postgres only to its subnet and never opens SSH"
            }
            Self::VmPrivateAccess => "Private Google Access is on in the zcd subnet",
            Self::VmFreeTier => {
                "VMs are e2-micro in a free US region, disks stay within 30 GB, and the zcd \
                 projects run at most one e2-micro"
            }
            Self::VmNat => "no Cloud Router or Cloud NAT in the zcd network",
            Self::EarlierEpisodeItems => {
                "no service or VM carries the labels of an earlier time when the kill switch \
                 could not write its state"
            }
            Self::GraduateCeiling => {
                "a paid project's spend this month, and where it is heading, stays below 80% of \
                 its ceiling"
            }
            Self::SpendCapState => {
                "Google's spend cap of a paid project is configured and not enforced"
            }
            Self::GraduateInvariant => {
                "a paid project's cap, fixed costs, reserve and cap tail fit under its ceiling at \
                 the current prices and sizing"
            }
            Self::GraduatePrices => {
                "a paid project's prices object exists, is at most 35 days old and matches its \
                 state and labels"
            }
            Self::GraduateTemplateAlwaysOn => {
                "a paid app keeps its minimum instances at the service level only, as planned, \
                 with request-based CPU"
            }
            Self::GraduateUnlinkDb => {
                "no paid project that unlinks billing at its ceiling holds a database"
            }
            Self::GraduateSharedBilling => {
                "a paid project does not share the billing account (and its free tier) of the \
                 zero-cost projects"
            }
            Self::GuardDown => {
                "the kill switch guarding a paid project exists and answered budget messages in \
                 the last 26 h"
            }
            Self::GuardAtRisk => {
                "the project of a paid project's guard never unlinks its own billing (hard stop \
                 off)"
            }
            Self::GraduateMirror => {
                "the zcd-grad-* labels of a paid project mirror its kill-switch state"
            }
            Self::GraduateMaintenance => {
                "maintenance mode, its filter, page and read-only databases exist only while a \
                 move needs them"
            }
            Self::CloudSqlDisk => "the Cloud SQL disk of a paid project is at most 80% full",
            Self::ReadyToGraduate => {
                "an app stays well within the free tier (else a paid project may suit it)"
            }
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One problem a rule found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: RuleId,
    pub severity: Severity,
    /// What the finding is about, e.g. `service blog (europe-west1)`.
    pub resource: String,
    pub message: String,
    /// Exact command or edit that fixes it.
    pub fix: String,
    /// The Cloud Run service the finding is about, or whose Artifact Registry package (named
    /// like the service) it counts. `None` for project-wide findings, the kill switch's
    /// included. Not part of the output: only the audit inside `zcd deploy` uses it
    /// ([`Finding::about_other_service`]).
    #[serde(skip)]
    pub service: Option<String>,
}

impl Finding {
    /// A finding of `rule` with the rule's severity.
    pub fn new(
        rule: RuleId,
        resource: impl Into<String>,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            rule,
            severity: rule.severity(),
            resource: resource.into(),
            message: message.into(),
            fix: fix.into(),
            service: None,
        }
    }

    /// The same finding at another severity (rules whose findings differ in level).
    pub(crate) fn at(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// The same finding, about service (or image package) `service`.
    fn about(mut self, service: &str) -> Self {
        self.service = Some(service.to_owned());
        self
    }

    /// Whether the finding is about another service (or its image package) than `service`.
    /// The deploy of `service` shows such findings without stopping: another deploy may be
    /// changing that service right now, e.g. the preview's package holds one more image until
    /// its deploy prunes it.
    pub fn about_other_service(&self, service: &str) -> bool {
        self.service.as_deref().is_some_and(|own| own != service)
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{}] {}: {} (fix: {})",
            self.severity, self.rule, self.resource, self.message, self.fix
        )
    }
}

/// Why a rule did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// The caller (or the CI identity) lacks a permission the rule needs.
    Perm,
    /// The rule does not apply (no zcd.toml, billing not linked, ...).
    NotApplicable,
}

/// Result of one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum Outcome {
    /// Nothing found.
    Pass,
    /// At least one finding.
    Findings { findings: Vec<Finding> },
    /// The rule did not run.
    Skipped { reason: SkipReason, message: String },
    /// A read the rule needs failed (not a permission problem); nothing is known.
    Unknown { message: String },
}

/// One rule's line in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleResult {
    pub rule: RuleId,
    pub severity: Severity,
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// The whole audit of one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    pub project: ProjectId,
    pub profile: Profile,
    pub results: Vec<RuleResult>,
}

impl AuditReport {
    /// Every finding, in rule order.
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.results
            .iter()
            .flat_map(|result| match &result.outcome {
                Outcome::Findings { findings } => findings.as_slice(),
                _ => &[],
            })
    }

    /// Error-level findings: what fails a deploy.
    pub fn errors(&self) -> Vec<&Finding> {
        self.findings()
            .filter(|finding| finding.severity == Severity::Error)
            .collect()
    }

    /// Rules that could not run because a read failed.
    pub fn unknown(&self) -> usize {
        self.results
            .iter()
            .filter(|result| matches!(result.outcome, Outcome::Unknown { .. }))
            .count()
    }

    /// Whether the audit fails at `fail_on`: any finding of that severity or worse. At
    /// `Warning` (the standalone default) a rule that could not run fails it too, so a
    /// broken read never passes as clean; at `Error` (deploy) it does not.
    pub fn fails(&self, fail_on: Severity) -> bool {
        self.findings().any(|finding| finding.severity >= fail_on)
            || (fail_on == Severity::Warning && self.unknown() > 0)
    }
}

// ---------------------------------------------------------------------------------------------
// Inputs and ports
// ---------------------------------------------------------------------------------------------

/// A text file of the app repository (read by the CLI; zcd-core does no I/O).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Path relative to the repository root, for messages.
    pub path: String,
    pub content: String,
}

/// What the audit knows from the machine it runs on: the app repository in the working
/// directory (if any), the zcd binary and the credentials environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalFacts {
    /// `zcd.toml` of the working directory.
    pub manifest: Option<Manifest>,
    /// nginx configuration files of the build context (`*.conf`), for `prefix-mismatch`.
    pub nginx_configs: Vec<SourceFile>,
    /// `astro.config.*` files, for `prefix-mismatch`.
    pub astro_configs: Vec<SourceFile>,
    /// `.github/workflows/*.yml`, for the pinned zcd version and sha256 (`dist-mismatch`).
    pub workflows: Vec<SourceFile>,
    /// Version of the running zcd.
    pub zcd_version: String,
    /// sha256 of the musl build CI downloads: the running zcd when it is that build, else the
    /// file `ZCD_DIST_BINARY` names; `None` when there is neither.
    pub zcd_sha256: Option<String>,
    /// Why the file `ZCD_DIST_BINARY` names was refused (a zcd that is not the musl build, with
    /// the variable set); `dist-mismatch` reports it.
    pub zcd_dist_error: Option<String>,
    /// Value of `GOOGLE_APPLICATION_CREDENTIALS` when set, even if empty (never opened).
    pub credentials_env: Option<String>,
    /// `GITHUB_ACTIONS=true`: the variable then names the WIF credential file of the auth
    /// action, not a key.
    pub github_actions: bool,
}

/// What to audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditInput {
    pub project: ProjectId,
    pub profile: Profile,
    /// Current time: the billing month of `cost` and `invalid-budget`.
    pub now: SystemTime,
    pub local: LocalFacts,
    /// Read Firestore and the project's IAM policy for the Firestore rules. A standalone audit
    /// always does; the audit inside a deploy only for an api-firestore app, so other deploys
    /// send no new reads.
    pub firestore: bool,
    /// Read the zcd network (subnet, firewall rules, routers) and the e2-micros of the zcd
    /// projects. A standalone audit always does; the audit inside a deploy only for an
    /// api-postgres-micro app.
    pub postgres: bool,
    /// Read the Cloud Run free-tier meters over 30 days and the Hosting egress over 7 days for
    /// `ready-to-graduate`. A standalone audit does; a deploy (which prints no hints) and the
    /// dashboard (whose free-tier panel reads the same meters) do not.
    pub free_tier: bool,
}

impl AuditInput {
    /// Input with no local facts besides the zcd version.
    pub fn new(project: ProjectId, profile: Profile, now: SystemTime) -> Self {
        Self {
            project,
            profile,
            now,
            local: LocalFacts {
                zcd_version: env!("CARGO_PKG_VERSION").to_owned(),
                ..LocalFacts::default()
            },
            firestore: true,
            postgres: true,
            free_tier: true,
        }
    }
}

/// The OIDC provider `zcd ci` creates for `app` (one per app, `gh-<app>` in the pool
/// `zcd-github`): what `wif-condition` checks for every app the audit knows (the `name` of
/// zcd.toml and every `zcd-project` label of a Cloud Run service).
pub fn app_wif_provider(project: &ProjectId, app: &str) -> WorkloadIdentityProviderName {
    WorkloadIdentityProviderName {
        pool: zcd_pool(project),
        provider_id: provider_id(app),
    }
}

/// The Workload Identity pool `zcd ci` creates in `project` (`orphan-wif-provider` lists it).
pub fn zcd_pool(project: &ProjectId) -> WorkloadIdentityPoolName {
    WorkloadIdentityPoolName {
        project: project.clone(),
        pool_id: POOL_ID.to_owned(),
    }
}

/// The ports the audit reads through. It never calls a mutating method.
#[derive(Clone, Copy)]
pub struct AuditPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub run: &'a dyn RunApi,
    pub hosting: &'a dyn HostingApi,
    pub billing: &'a dyn BillingApi,
    pub budgets: &'a dyn BudgetsApi,
    pub ar: &'a dyn ArApi,
    /// The state bucket (state object, spend history) and the dist bucket (`.sha256` objects).
    pub objects: &'a dyn StateStore,
    pub buckets: &'a dyn BucketsApi,
    pub monitoring: &'a dyn MonitoringApi,
    pub service_usage: &'a dyn ServiceUsageApi,
    /// The `_Default` retention and the log of `zcd-dispatch` (`dispatch-refused`).
    pub logging: &'a dyn LoggingApi,
    pub compute: &'a dyn ComputeApi,
    pub iam: &'a dyn IamApi,
    pub wif: &'a dyn WorkloadIdentityApi,
    pub secrets: &'a dyn SecretsApi,
    /// Cloud Scheduler jobs (`dispatch-token`, `scheduler-jobs`).
    pub scheduler: &'a dyn SchedulerApi,
    /// Firestore databases and rules; `None` where zcd cannot read Firestore (its rules are then
    /// skipped).
    pub firestore: Option<&'a dyn FirestoreApi>,
    /// Plain GET for `cache-headers`.
    pub http: &'a dyn HttpProbe,
    /// Cloud SQL of a paid project (`cloud-sql-disk`, `graduate-unlink-db`); `None` where zcd
    /// does not read it (those checks then skip it).
    pub cloudsql: Option<&'a dyn CloudSqlApi>,
}

// ---------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------

/// What a rule function returns: findings, or the outcome it stopped with (skipped, unknown).
pub(crate) type Checked = Result<Vec<Finding>, Outcome>;

fn check(rule: RuleId, snapshot: &Snapshot) -> Checked {
    match rule {
        RuleId::MinInstances => services::min_instances(snapshot),
        RuleId::MaxInstances => services::max_instances(snapshot),
        RuleId::CpuAlwaysAllocated => services::cpu_always_allocated(snapshot),
        RuleId::Region => services::region(snapshot),
        RuleId::RuntimeSa => services::runtime_sa(snapshot),
        RuleId::KillSwitch => services::kill_switch(snapshot),
        RuleId::EgressBilledRegion => services::egress_billed_region(snapshot),
        RuleId::CacheHeaders => services::cache_headers(snapshot),
        RuleId::Images => costs::images(snapshot),
        RuleId::ArTotal => costs::ar_total(snapshot),
        RuleId::SecretVersions => costs::secret_versions(snapshot),
        RuleId::DatabaseSecret => security::database_secret(snapshot),
        RuleId::AppSecret => security::app_secret(snapshot),
        RuleId::FirestoreDatabase => firestore::firestore_database(snapshot),
        RuleId::FirestoreRules => firestore::firestore_rules(snapshot),
        RuleId::DatastoreAccess => firestore::datastore_access(snapshot),
        RuleId::LogRetention => costs::log_retention(snapshot),
        RuleId::ScanningApis => costs::scanning_apis(snapshot),
        RuleId::VmDiskType => costs::vm_disk_type(snapshot),
        RuleId::VmExternalIp => costs::vm_external_ip(snapshot),
        RuleId::VmServiceAccount => postgres::vm_service_account(snapshot),
        RuleId::VmFirewall => postgres::vm_firewall(snapshot),
        RuleId::VmPrivateAccess => postgres::vm_private_access(snapshot),
        RuleId::VmFreeTier => postgres::vm_free_tier(snapshot),
        RuleId::VmNat => postgres::vm_nat(snapshot),
        RuleId::HostingEgress => costs::hosting_egress(snapshot),
        RuleId::Budget => killswitch::budget(snapshot),
        RuleId::BudgetRaised => killswitch::budget_raised(snapshot),
        RuleId::Cost => killswitch::cost(snapshot),
        RuleId::InvalidBudget => killswitch::invalid_budget(snapshot),
        RuleId::Heartbeat => killswitch::heartbeat(snapshot),
        RuleId::KsLevelMirror => killswitch::ks_level_mirror(snapshot),
        RuleId::StateBucket => killswitch::state_bucket(snapshot),
        RuleId::HardStopMirror => killswitch::hard_stop_mirror(snapshot),
        RuleId::Tripwire => killswitch::tripwire(snapshot),
        RuleId::UnlinkingBillingOn => killswitch::unlinking_billing_on(snapshot),
        RuleId::EarlierEpisodeItems => killswitch::earlier_episode_items(snapshot),
        RuleId::SaKeys => security::sa_keys(snapshot),
        RuleId::PublicBucket => security::public_bucket(snapshot),
        RuleId::WifCondition => security::wif_condition(snapshot),
        RuleId::PublicSecret => security::public_secret(snapshot),
        RuleId::NeonKeySecret => security::neon_key_secret(snapshot),
        RuleId::CredentialsEnv => security::credentials_env(snapshot),
        RuleId::OrphanWifProvider => security::orphan_wif_provider(snapshot),
        RuleId::PublicDispatch => schedule::public_dispatch(snapshot),
        RuleId::DispatchToken => schedule::dispatch_token(snapshot),
        RuleId::SchedulerJobs => schedule::scheduler_jobs(snapshot),
        RuleId::DispatchImage => schedule::dispatch_image(snapshot),
        RuleId::SchedulerPaused => schedule::scheduler_paused(snapshot),
        RuleId::DispatchRefused => schedule::dispatch_refused(snapshot),
        RuleId::PrefixMismatch => local::prefix_mismatch(snapshot),
        RuleId::DistMismatch => local::dist_mismatch(snapshot),
        RuleId::GraduateCeiling => graduate::graduate_ceiling(snapshot),
        RuleId::SpendCapState => graduate::spend_cap_state(snapshot),
        RuleId::GraduateInvariant => graduate::graduate_invariant(snapshot),
        RuleId::GraduatePrices => graduate::graduate_prices(snapshot),
        RuleId::GraduateTemplateAlwaysOn => graduate::template_always_on(snapshot),
        RuleId::GraduateUnlinkDb => graduate::unlink_db(snapshot),
        RuleId::GraduateSharedBilling => graduate::shared_billing(snapshot),
        RuleId::GuardDown => graduate::guard_down(snapshot),
        RuleId::GuardAtRisk => graduate::guard_at_risk(snapshot),
        RuleId::GraduateMirror => graduate::graduate_mirror(snapshot),
        RuleId::GraduateMaintenance => graduate::maintenance(snapshot),
        RuleId::CloudSqlDisk => graduate::cloud_sql_disk(snapshot),
        RuleId::ReadyToGraduate => graduate::ready_to_graduate(snapshot),
    }
}

/// Runs one rule over a snapshot.
pub fn evaluate_rule(rule: RuleId, snapshot: &Snapshot) -> RuleResult {
    let outcome = match check(rule, snapshot) {
        Ok(findings) if findings.is_empty() => Outcome::Pass,
        Ok(findings) => Outcome::Findings { findings },
        Err(outcome) => outcome,
    };
    RuleResult {
        rule,
        severity: rule.severity(),
        outcome,
    }
}

/// Runs every rule over a snapshot (pure).
pub fn evaluate(snapshot: &Snapshot) -> AuditReport {
    AuditReport {
        project: snapshot.project.clone(),
        profile: snapshot.profile,
        results: RuleId::ALL
            .into_iter()
            .map(|rule| evaluate_rule(rule, snapshot))
            .collect(),
    }
}

/// Reads and evaluates: the whole audit of `input.project`.
pub async fn run(ports: AuditPorts<'_>, input: &AuditInput) -> AuditReport {
    evaluate(&observe(ports, input).await)
}

/// The audit as `zcd deploy` runs it before changing anything: the error-level
/// findings only. An empty result lets the deploy go on; warnings, skipped and unknown rules
/// never stop it. Pass `Profile::Ci` in GitHub Actions. Callers that also print warnings
/// use [`run`] and [`AuditReport::errors`] instead.
pub async fn deploy_errors(ports: AuditPorts<'_>, input: &AuditInput) -> Vec<Finding> {
    run(ports, input)
        .await
        .errors()
        .into_iter()
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_unique_and_errors_come_first() {
        let names: std::collections::BTreeSet<&str> =
            RuleId::ALL.iter().map(|rule| rule.as_str()).collect();
        assert_eq!(names.len(), RuleId::ALL.len());
        assert!(
            RuleId::ALL
                .windows(2)
                .all(|pair| pair[0].severity() >= pair[1].severity()),
            "errors, then warnings, then info"
        );
        for rule in RuleId::ALL {
            assert_eq!(
                serde_json::to_value(rule).expect("json"),
                serde_json::Value::String(rule.as_str().to_owned())
            );
        }
    }

    fn report(results: Vec<RuleResult>) -> AuditReport {
        AuditReport {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            profile: Profile::Full,
            results,
        }
    }

    fn with_findings(rule: RuleId) -> RuleResult {
        RuleResult {
            rule,
            severity: rule.severity(),
            outcome: Outcome::Findings {
                findings: vec![Finding::new(rule, "r", "m", "f")],
            },
        }
    }

    #[test]
    fn standalone_fails_on_any_finding_deploy_only_on_errors() {
        let warning = report(vec![with_findings(RuleId::Heartbeat)]);
        assert!(warning.fails(Severity::Warning));
        assert!(!warning.fails(Severity::Error));
        assert!(warning.errors().is_empty());

        let error = report(vec![with_findings(RuleId::MinInstances)]);
        assert!(error.fails(Severity::Warning));
        assert!(error.fails(Severity::Error));
        assert_eq!(error.errors().len(), 1);

        let unknown = report(vec![RuleResult {
            rule: RuleId::Images,
            severity: Severity::Error,
            outcome: Outcome::Unknown {
                message: "AR unavailable".into(),
            },
        }]);
        assert!(unknown.fails(Severity::Warning));
        assert!(!unknown.fails(Severity::Error));

        let skipped = report(vec![RuleResult {
            rule: RuleId::LogRetention,
            severity: Severity::Error,
            outcome: Outcome::Skipped {
                reason: SkipReason::Perm,
                message: "CI".into(),
            },
        }]);
        assert!(!skipped.fails(Severity::Warning));
    }

    #[test]
    fn reports_serialise_with_rule_ids_and_status_tags() {
        let value = serde_json::to_value(report(vec![
            with_findings(RuleId::MinInstances),
            RuleResult {
                rule: RuleId::Cost,
                severity: Severity::Warning,
                outcome: Outcome::Pass,
            },
        ]))
        .expect("json");
        assert_eq!(value["project"], "zcd-home-4f2a1c");
        assert_eq!(value["profile"], "full");
        assert_eq!(value["results"][0]["rule"], "min-instances");
        assert_eq!(value["results"][0]["status"], "findings");
        assert_eq!(value["results"][0]["findings"][0]["severity"], "error");
        assert_eq!(value["results"][1]["status"], "pass");
    }
}
