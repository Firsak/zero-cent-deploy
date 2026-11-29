//! Project plumbing that `zcd init` sets up before any app exists:
//! API enablement, the project itself, the `_Default` log bucket (and the log of the dispatch
//! service, which the audit reads) and Firebase.

use std::collections::BTreeSet;
use std::time::SystemTime;

use async_trait::async_trait;

use super::{IamPolicy, Labels, PortError, ProjectId, ProjectNumber, ServiceName, SiteId};

// ---------------------------------------------------------------------------------------------
// ServiceUsageApi
// ---------------------------------------------------------------------------------------------

/// APIs zcd never enables: Container Scanning and On-Demand Scanning bill per scanned
/// image as soon as they are on. Every [`ServiceUsageApi`] implementation refuses them.
pub const NEVER_ENABLE: [&str; 2] = [
    "containerscanning.googleapis.com",
    "ondemandscanning.googleapis.com",
];

/// Fails with [`PortError::Forbidden`] for a service in [`NEVER_ENABLE`]. Lives here, not in one
/// command, so every adapter and fake applies the same rule.
pub fn check_enable_allowed(service: &str) -> Result<(), PortError> {
    if NEVER_ENABLE.contains(&service) {
        return Err(PortError::Forbidden {
            message: format!("{service} costs money per scanned image and is never enabled"),
        });
    }
    Ok(())
}

/// Whether an API is on in a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Enabled,
    Disabled,
}

/// Service Usage API v1.
///
/// A freshly enabled API may still answer 403 `SERVICE_DISABLED` for about a minute;
/// callers that use it right away retry.
#[async_trait]
pub trait ServiceUsageApi: Send + Sync {
    /// State of one API, e.g. `run.googleapis.com`.
    async fn service_state(
        &self,
        project: &ProjectId,
        service: &str,
    ) -> Result<ServiceState, PortError>;
    /// Every enabled API of the project (init diff, `audit` rule).
    async fn list_enabled(&self, project: &ProjectId) -> Result<BTreeSet<String>, PortError>;
    /// Enables APIs and waits for the operation. Refuses [`NEVER_ENABLE`] members with
    /// [`PortError::Forbidden`] before sending anything.
    async fn batch_enable(&self, project: &ProjectId, services: &[String])
    -> Result<(), PortError>;
}

// ---------------------------------------------------------------------------------------------
// ProjectsApi (Resource Manager v3)
// ---------------------------------------------------------------------------------------------

/// Project lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectState {
    Active,
    /// Shut down, deleted for good after 30 days; zcd must not reuse it.
    DeleteRequested,
}

/// Observed project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub id: ProjectId,
    pub number: ProjectNumber,
    pub display_name: String,
    pub labels: Labels,
    pub state: ProjectState,
    /// `organizations/<n>` or `folders/<n>`, `None` for a project without an organisation.
    pub parent: Option<String>,
    /// Concurrency token for [`ProjectsApi::set_labels`].
    pub etag: Option<String>,
}

/// A project to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProject {
    pub id: ProjectId,
    pub display_name: String,
    pub labels: Labels,
    /// `organizations/<n>` or `folders/<n>`; `None` for an account without an organisation.
    pub parent: Option<String>,
}

/// Cloud Resource Manager API v3.
#[async_trait]
pub trait ProjectsApi: Send + Sync {
    /// Projects the caller can see that carry label `key` (any value when `value` is `None`),
    /// e.g. `zcd-host=shared`. Projects pending deletion are included; check [`Project::state`].
    async fn search_by_label(
        &self,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<Project>, PortError>;
    /// One project, `None` if it does not exist. Google answers 403 rather than 404 for a project
    /// the caller cannot see, so that comes back as [`PortError::PermissionDenied`].
    async fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, PortError>;
    /// Creates a project and waits for it; [`PortError::AlreadyExists`] if the ID is taken
    /// (globally, also by other people's projects).
    async fn create_project(&self, spec: &NewProject) -> Result<Project, PortError>;
    /// Replaces the whole label map (`updateMask=labels`); callers merge first. With `etag`
    /// (from the read) a concurrent change is [`PortError::Conflict`].
    async fn set_labels(
        &self,
        id: &ProjectId,
        labels: &Labels,
        etag: Option<&str>,
    ) -> Result<Project, PortError>;
    /// Project IAM policy, read at version 3.
    async fn get_iam_policy(&self, id: &ProjectId) -> Result<IamPolicy, PortError>;
    /// Writes an edited policy with its etag; a concurrent change is [`PortError::Conflict`].
    async fn set_iam_policy(
        &self,
        id: &ProjectId,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError>;
}

// ---------------------------------------------------------------------------------------------
// LoggingApi
// ---------------------------------------------------------------------------------------------

/// The `_Default` log bucket of a project (`projects/<p>/locations/global/buckets/_Default`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogBucket {
    /// Retention ≤ 30 days costs nothing.
    pub retention_days: u32,
    /// A locked bucket's retention can no longer be changed.
    pub locked: bool,
}

/// Entries per page of a read of the dispatch service's log.
pub const DISPATCH_LOG_PAGE_SIZE: usize = 100;
/// Pages one read of the dispatch service's log follows at most. Cloud Logging may answer a page
/// with no entry and a next-page token (it stopped searching for now): that counts as a page too.
pub const DISPATCH_LOG_PAGES: usize = 3;
/// Most refusals [`LoggingApi::dispatch_refusals`] returns: the newest ones.
pub const DISPATCH_EVENTS_MAX: usize = DISPATCH_LOG_PAGE_SIZE * DISPATCH_LOG_PAGES;

/// One scheduled rebuild the dispatch service refused for good (`jsonPayload.result =
/// "refused"`): it answered Cloud Scheduler 200 so that the job is not retried, which therefore
/// shows the run as a success. Read from its log entry; the text fields are as logged: anyone
/// who may write log entries in the project could have written them, so callers compare or
/// check them and never print them as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRefusal {
    /// `timestamp` of the log entry.
    pub at: SystemTime,
    /// The app the job posted (`jsonPayload.app`); missing when the request named none (a body
    /// that is not zcd's).
    pub app: Option<String>,
    /// The repository the dispatch went to (`jsonPayload.repo`, `owner/name`); missing when it
    /// was refused before the token secret was read.
    pub repo: Option<String>,
    /// Why it was refused (`jsonPayload.reason`: `github-refused`, `no-token-secret`, ...).
    pub reason: Option<String>,
    /// `jsonPayload.http_status`: GitHub's answer for `github-refused` and `repository-moved`,
    /// Secret Manager's for the reasons about the token secret.
    pub http_status: Option<u16>,
}

/// What [`LoggingApi::dispatch_refusals`] read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DispatchLog {
    /// Newest first.
    pub refusals: Vec<DispatchRefusal>,
    /// The read stopped after [`DISPATCH_LOG_PAGES`] pages with a next-page token left: older
    /// refusals may be missing.
    pub truncated: bool,
}

/// What [`LoggingApi::dispatched_after`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchedAfter {
    /// GitHub accepted a rebuild of the app at this time (the newest one).
    At(SystemTime),
    /// The log holds none.
    None,
    /// Cloud Logging answered [`DISPATCH_LOG_PAGES`] pages with no entry and a next-page token:
    /// it stopped searching before it found one.
    Unknown,
}

/// Cloud Logging API v2: the `_Default` retention and the log of the dispatch service.
#[async_trait]
pub trait LoggingApi: Send + Sync {
    /// The `_Default` bucket.
    async fn default_bucket(&self, project: &ProjectId) -> Result<LogBucket, PortError>;
    /// Sets the `_Default` retention (`updateMask=retentionDays`).
    async fn set_default_retention(
        &self,
        project: &ProjectId,
        days: u32,
    ) -> Result<LogBucket, PortError>;
    /// The refusals the Cloud Run service `service` logged at or after `since`, newest first, at
    /// most [`DISPATCH_EVENTS_MAX`] in [`DISPATCH_LOG_PAGES`] requests. Only reads.
    async fn dispatch_refusals(
        &self,
        service: &ServiceName,
        since: SystemTime,
    ) -> Result<DispatchLog, PortError>;
    /// The newest rebuild of `app` that `service` logged as accepted (`dispatched`) strictly
    /// after `after`: one entry per page, at most [`DISPATCH_LOG_PAGES`] requests (more than one
    /// only while Cloud Logging answers pages with no entry and a next-page token). Only reads.
    async fn dispatched_after(
        &self,
        service: &ServiceName,
        app: &str,
        after: SystemTime,
    ) -> Result<DispatchedAfter, PortError>;
}

// ---------------------------------------------------------------------------------------------
// FirebaseApi (Firebase Management)
// ---------------------------------------------------------------------------------------------

/// A GCP project with Firebase added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirebaseProject {
    pub project: ProjectId,
    pub number: ProjectNumber,
    pub display_name: String,
    /// The default Hosting site Firebase creates (`<project>`), once it exists.
    pub default_site: Option<SiteId>,
}

/// Firebase Management API v1beta1.
#[async_trait]
pub trait FirebaseApi: Send + Sync {
    /// The Firebase view of a project, `None` if Firebase was never added.
    async fn get_firebase_project(
        &self,
        project: &ProjectId,
    ) -> Result<Option<FirebaseProject>, PortError>;
    /// `projects:addFirebase` (no console, no terms to accept), waiting for the operation.
    async fn add_firebase(&self, project: &ProjectId) -> Result<FirebaseProject, PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanning_apis_are_never_enabled() {
        for service in NEVER_ENABLE {
            assert!(matches!(
                check_enable_allowed(service),
                Err(PortError::Forbidden { .. })
            ));
        }
        assert_eq!(check_enable_allowed("run.googleapis.com"), Ok(()));
        assert_eq!(
            check_enable_allowed("artifactregistry.googleapis.com"),
            Ok(())
        );
    }
}
