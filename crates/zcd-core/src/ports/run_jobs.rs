//! Cloud Run jobs: one-off containers that move and check data (`pg_dump`/`pg_restore`, SQL
//! scripts, Firestore probes) next to the database, through the Cloud SQL connector or the
//! app's VPC egress.
//!
//! A script travels base64-encoded in an environment variable: job arguments are split at
//! commas, which breaks SQL (verified live). Scripts and literal variables never hold a secret:
//! passwords and connection strings reach the job only as Secret Manager references
//! ([`EnvValue::Secret`](super::EnvValue::Secret) in [`JobSpec::env`]), so neither the job's
//! template nor its log shows them.

use std::time::Duration;

use async_trait::async_trait;

use super::{EnvVar, Labels, PortError, ProjectId, VpcEgress};

/// `projects/{project}/locations/{region}/jobs/{job}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunJobName {
    pub project: ProjectId,
    pub region: String,
    pub job: String,
}

/// Full resource name of one execution of a job.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExecutionName(pub String);

/// What a job runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    pub image: String,
    pub args: Vec<String>,
    /// Secrets only as [`EnvValue::Secret`](super::EnvValue::Secret) references.
    pub env: Vec<EnvVar>,
    /// The script, base64-encoded in a plain variable; it holds no secret.
    pub script: Option<JobScript>,
    /// Email of the service account the job runs as.
    pub service_account: String,
    /// Connection names (`<project>:<region>:<instance>`) of the Cloud SQL connector.
    pub cloudsql_instances: Vec<String>,
    pub vpc_egress: Option<VpcEgress>,
    /// Task timeout.
    pub timeout: Duration,
    pub labels: Labels,
    /// CPU and memory of the task; `None`: Cloud Run's default (1 vCPU, 512 MiB).
    pub resources: Option<JobResources>,
}

/// CPU and memory limits of a job's container, as Cloud Run takes them (`"2"`, `"4Gi"`). Its
/// `/tmp` is in memory, so a job that writes files there needs room for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobResources {
    pub cpu: String,
    pub memory: String,
}

/// A script passed to the job in an environment variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobScript {
    /// Name of the variable.
    pub env: String,
    /// The script, base64.
    pub base64: String,
}

/// How an execution ended, or that it still runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionOutcome {
    Running,
    Succeeded,
    Failed { message: String },
    Cancelled,
}

/// Cloud Run Admin API v2, jobs and executions.
#[async_trait]
pub trait RunJobsApi: Send + Sync {
    /// Creates the job or replaces its template.
    async fn upsert_job(&self, name: &RunJobName, spec: &JobSpec) -> Result<(), PortError>;
    /// Starts an execution with these variables overriding the template's (literals or
    /// Secret Manager references, like [`JobSpec::env`]).
    async fn run_job(
        &self,
        name: &RunJobName,
        env_overrides: &[EnvVar],
    ) -> Result<ExecutionName, PortError>;
    /// The state of an execution.
    async fn get_execution(&self, name: &ExecutionName) -> Result<ExecutionOutcome, PortError>;
    /// The log lines of an execution, oldest first. Implementations that cannot read them
    /// answer [`PortError::Unsupported`] (the default).
    async fn execution_log(&self, name: &ExecutionName) -> Result<Vec<String>, PortError> {
        Err(PortError::Unsupported {
            message: format!("reading the log of {} is not supported", name.0),
        })
    }
    /// Asks Cloud Run to stop an execution that still runs (`:cancel`); one that has ended
    /// counts as done. The execution reads as cancelled once it stopped.
    async fn cancel_execution(&self, name: &ExecutionName) -> Result<(), PortError>;
    /// Deletes the job and its executions.
    async fn delete_job(&self, name: &RunJobName) -> Result<(), PortError>;
}
