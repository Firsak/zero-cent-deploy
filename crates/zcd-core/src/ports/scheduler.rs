//! Cloud Scheduler (`zcd ci`): one job per `[deploy].schedule` entry calls the internal
//! dispatch service, which starts the app's workflow through GitHub's `workflow_dispatch` API.
//!
//! Jobs carry no labels (the API has none), so zcd finds an app's jobs by their name
//! (`zcd-<app>-<n>`). Only HTTP targets are modelled; a job of another tool with a Pub/Sub or
//! App Engine target is listed with [`SchedulerJob::http`] `None`, never refused.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;

use super::{PortError, ProjectId};

/// `projects/{project}/locations/{location}/jobs/{job}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobName {
    pub project: ProjectId,
    pub location: String,
    /// Letters, digits, `-` and `_`, at most 500 characters.
    pub job: String,
}

impl JobName {
    /// The REST resource name.
    pub fn path(&self) -> String {
        format!(
            "projects/{}/locations/{}/jobs/{}",
            self.project, self.location, self.job
        )
    }
}

/// The HTTP request a job sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpJobTarget {
    pub uri: String,
    /// `POST`, `GET`, ...
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// Service account whose OIDC token Cloud Scheduler sends.
    pub oidc_service_account: Option<String>,
    /// Audience of that token (Cloud Run: the service URL).
    pub oidc_audience: Option<String>,
}

/// How Cloud Scheduler retries a failed attempt (any answer outside 200–299, or none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobRetry {
    /// Retries after the first attempt, 0–5.
    pub retry_count: u32,
    /// 0 = no time limit besides `retry_count`.
    pub max_retry_duration: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
    pub max_doublings: u32,
}

/// A job as zcd writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerJobSpec {
    pub description: String,
    /// unix-cron, five fields.
    pub schedule: String,
    /// tz database name, e.g. `Etc/UTC`.
    pub time_zone: String,
    pub http: HttpJobTarget,
    pub retry: JobRetry,
    /// How long Cloud Scheduler waits for one answer (HTTP targets: 15 s to 30 min).
    pub attempt_deadline: Duration,
}

/// Job state (output only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Enabled,
    /// Paused by a person (`gcloud scheduler jobs pause`): it does not run.
    Paused,
    /// Disabled by Google (e.g. the API was off).
    Disabled,
    /// The last update did not finish; the job may not run until an update succeeds.
    UpdateFailed,
    Unspecified,
}

/// An observed job. Fields the API left out are `None` (or empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerJob {
    pub name: JobName,
    pub description: String,
    pub schedule: String,
    pub time_zone: String,
    /// `None` for a Pub/Sub or App Engine target.
    pub http: Option<HttpJobTarget>,
    pub retry: Option<JobRetry>,
    pub attempt_deadline: Option<Duration>,
    pub state: JobState,
}

/// Cloud Scheduler API v1 (`projects.locations.jobs`).
#[async_trait]
pub trait SchedulerApi: Send + Sync {
    /// Every job of the project in `location` (one region per call).
    async fn list_jobs(
        &self,
        project: &ProjectId,
        location: &str,
    ) -> Result<Vec<SchedulerJob>, PortError>;
    /// Every job of the project in every Cloud Scheduler location (`projects.locations.list`,
    /// then each location's jobs): Google bills jobs per billing account wherever they are.
    async fn list_all_jobs(&self, project: &ProjectId) -> Result<Vec<SchedulerJob>, PortError>;
    /// One job, `None` if it does not exist.
    async fn get_job(&self, name: &JobName) -> Result<Option<SchedulerJob>, PortError>;
    /// Creates a job; [`PortError::AlreadyExists`] if the name is taken.
    async fn create_job(
        &self,
        name: &JobName,
        spec: &SchedulerJobSpec,
    ) -> Result<SchedulerJob, PortError>;
    /// Replaces every field zcd writes (`updateMask` lists them); the state stays as it is.
    async fn update_job(
        &self,
        name: &JobName,
        spec: &SchedulerJobSpec,
    ) -> Result<SchedulerJob, PortError>;
    /// Deletes a job.
    async fn delete_job(&self, name: &JobName) -> Result<(), PortError>;
    /// Pauses a job (`:pause`): it keeps its settings and does not run until resumed.
    async fn pause_job(&self, name: &JobName) -> Result<SchedulerJob, PortError> {
        Err(PortError::Unsupported {
            message: format!(
                "pausing the Cloud Scheduler job {} is not supported",
                name.job
            ),
        })
    }
    /// Resumes a paused job (`:resume`).
    async fn resume_job(&self, name: &JobName) -> Result<SchedulerJob, PortError> {
        Err(PortError::Unsupported {
            message: format!(
                "resuming the Cloud Scheduler job {} is not supported",
                name.job
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_paths() {
        let name = JobName {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            location: "us-central1".into(),
            job: "zcd-blog-1".into(),
        };
        assert_eq!(
            name.path(),
            "projects/zcd-home-4f2a1c/locations/us-central1/jobs/zcd-blog-1"
        );
    }
}
