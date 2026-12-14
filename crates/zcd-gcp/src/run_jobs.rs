//! [`RunJobsApi`] over the Cloud Run Admin API v2 jobs and executions (REST), and the
//! executions' log over Cloud Logging v2.
//!
//! * `PATCH .../jobs/{j}?allowMissing=true` creates the job or replaces it (one call either
//!   way), then waits for the operation. The one container is named [`JOB_CONTAINER`]; it gets
//!   the arguments as a JSON array (never a comma-joined string: that split SQL apart when it
//!   was tried live with gcloud), the script in its own variable, and secrets only as Secret
//!   Manager references. Cloud SQL instances are a `cloudSqlInstance` volume mounted at
//!   `/cloudsql` (sockets `/cloudsql/<connection name>`). A task is not retried by Cloud Run
//!   (`maxRetries: 0`): a half-done restore must not run again on its own, the caller decides;
//! * `POST .../jobs/{j}:run` starts an execution. It is a POST and so never repeated on 5xx or a
//!   timeout (that could start a second execution). The answer is an operation whose
//!   `metadata` is the Execution; it finishes only with the execution, so zcd takes the
//!   execution's name from it and does not wait. Variables to override go in
//!   `overrides.containerOverrides` (this needs `run.jobs.runWithOverrides`);
//! * `GET .../executions/{e}`: running until `completionTime` is set; then cancelled, succeeded
//!   (the `Completed` condition succeeded and every task did) or failed;
//! * `POST .../executions/{e}:cancel` stops an execution that still runs (one that ended
//!   answers 400 `FAILED_PRECONDITION`, which counts as done);
//! * the log: `POST v2/entries:list` for the execution's `cloud_run_job` entries on stdout and
//!   stderr, oldest first, at most [`LOG_PAGES`] pages of [`LOG_PAGE_SIZE`]. Lines past that
//!   are not returned (a caller looking for a final line then does not find it). Cloud Logging
//!   shows entries a few seconds after they were written.
//!
//! The field names follow Google's REST reference (Job, TaskTemplate, Volume, Execution,
//! Condition) and Cloud Run's log labels; none of these calls has run live from this adapter
//! yet. That the run operation's `metadata` is the Execution follows the client libraries' type
//! of that operation.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    EnvVar, ExecutionName, ExecutionOutcome, JobSpec, PortError, RunJobName, RunJobsApi,
};

use crate::errors::{self, ApiStatus};
use crate::http::{GcpClient, api_url, path_segment};
use crate::labels;
use crate::lro::{self, Operation};
use crate::run::env_to_wire;
use crate::wire::{duration_to_wire, unsupported};

/// Name of the job's one container (overrides address it by name).
pub const JOB_CONTAINER: &str = "job";
/// Volume of the Cloud SQL connector.
const CLOUDSQL_VOLUME: &str = "cloudsql";
/// Where the connector's sockets appear.
const CLOUDSQL_MOUNT: &str = "/cloudsql";
/// Log entries per `entries:list` page.
pub const LOG_PAGE_SIZE: usize = 1000;
/// Pages one log read follows at most.
pub const LOG_PAGES: usize = 10;

/// Cloud Run Admin API v2 jobs adapter.
pub struct RunJobsRest {
    client: Arc<GcpClient>,
}

impl RunJobsRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().run, "v2/")
    }

    fn job_url(&self, name: &RunJobName, suffix: &str) -> Result<Url, PortError> {
        api_url(&self.root()?, &format!("{}{suffix}", job_path(name)?))
    }
}

#[async_trait]
impl RunJobsApi for RunJobsRest {
    async fn upsert_job(&self, name: &RunJobName, spec: &JobSpec) -> Result<(), PortError> {
        let body = job_to_wire(spec)?;
        let mut url = self.job_url(name, "")?;
        url.query_pairs_mut().append_pair("allowMissing", "true");
        let operation: Operation = self.client.patch(url, &body).await?;
        lro::wait(&self.client, &self.root()?, operation).await?;
        Ok(())
    }

    async fn run_job(
        &self,
        name: &RunJobName,
        env_overrides: &[EnvVar],
    ) -> Result<ExecutionName, PortError> {
        check_env_names(env_overrides.iter().map(|var| var.name.as_str()))?;
        let body = if env_overrides.is_empty() {
            json!({})
        } else {
            json!({ "overrides": { "containerOverrides": [{
                "name": JOB_CONTAINER,
                "env": env_to_wire(env_overrides),
            }]}})
        };
        let path = job_path(name)?;
        let operation: RunOperation = self.client.post(self.job_url(name, ":run")?, &body).await?;
        execution_of(&path, operation)
    }

    async fn get_execution(&self, name: &ExecutionName) -> Result<ExecutionOutcome, PortError> {
        execution_path(name)?;
        let wire: WireExecution = self.client.get(api_url(&self.root()?, &name.0)?).await?;
        Ok(outcome_from_wire(wire))
    }

    async fn execution_log(&self, name: &ExecutionName) -> Result<Vec<String>, PortError> {
        let parts = execution_path(name)?;
        let url = api_url(&self.client.endpoints().logging, "v2/entries:list")?;
        let mut body = Map::new();
        body.insert(
            "resourceNames".into(),
            json!([format!("projects/{}", parts.project)]),
        );
        body.insert("filter".into(), Value::String(log_filter(&parts)));
        body.insert("orderBy".into(), json!("timestamp asc"));
        body.insert("pageSize".into(), json!(LOG_PAGE_SIZE));
        let mut lines = Vec::new();
        for _ in 0..LOG_PAGES {
            let page: EntriesPage = self.client.post_read(url.clone(), &body).await?;
            lines.extend(page.entries.iter().filter_map(log_line));
            let Some(token) = page.next_page_token.filter(|token| !token.is_empty()) else {
                break;
            };
            body.insert("pageToken".into(), Value::String(token));
        }
        Ok(lines)
    }

    async fn cancel_execution(&self, name: &ExecutionName) -> Result<(), PortError> {
        execution_path(name)?;
        let url = api_url(&self.root()?, &format!("{}:cancel", name.0))?;
        match self.client.post::<_, Value>(url, &json!({})).await {
            // An execution that ended already cannot be cancelled: nothing to stop.
            Ok(_) | Err(PortError::FailedPrecondition { .. }) => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn delete_job(&self, name: &RunJobName) -> Result<(), PortError> {
        let operation: Operation = self.client.delete(self.job_url(name, "")?).await?;
        lro::wait(&self.client, &self.root()?, operation).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Domain → wire
// ---------------------------------------------------------------------------------------------

/// Environment variable names: letters, digits and `_`, not starting with a digit, each once.
fn check_env_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<(), PortError> {
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        let valid = name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid {
            return Err(PortError::InvalidArgument {
                message: format!("`{name}` is not an environment variable name"),
            });
        }
        if !seen.insert(name) {
            return Err(PortError::InvalidArgument {
                message: format!("the environment variable {name} is set twice"),
            });
        }
    }
    Ok(())
}

fn job_to_wire(spec: &JobSpec) -> Result<Value, PortError> {
    labels::validate(&spec.labels)?;
    if spec.image.is_empty() || spec.service_account.is_empty() {
        return Err(PortError::InvalidArgument {
            message: "a job needs an image and a service account".into(),
        });
    }
    if spec.timeout.is_zero() {
        return Err(PortError::InvalidArgument {
            message: "a job task needs a timeout above zero".into(),
        });
    }
    check_env_names(
        spec.env
            .iter()
            .map(|var| var.name.as_str())
            .chain(spec.script.iter().map(|script| script.env.as_str())),
    )?;
    let mut env = env_to_wire(&spec.env);
    if let Some(script) = &spec.script {
        env.push(json!({ "name": script.env, "value": script.base64 }));
    }
    let mut container = Map::new();
    container.insert("name".into(), json!(JOB_CONTAINER));
    container.insert("image".into(), json!(spec.image));
    if !spec.args.is_empty() {
        container.insert("args".into(), json!(spec.args));
    }
    container.insert("env".into(), Value::Array(env));
    if let Some(resources) = &spec.resources {
        if resources.cpu.is_empty() || resources.memory.is_empty() {
            return Err(PortError::InvalidArgument {
                message: "job resources need both a CPU and a memory limit".into(),
            });
        }
        container.insert(
            "resources".into(),
            json!({ "limits": { "cpu": resources.cpu, "memory": resources.memory } }),
        );
    }
    let mut task = Map::new();
    if !spec.cloudsql_instances.is_empty() {
        for connection in &spec.cloudsql_instances {
            let parts: Vec<&str> = connection.split(':').collect();
            let valid = parts.len() == 3 && parts.iter().all(|part| !part.is_empty());
            if !valid {
                return Err(PortError::InvalidArgument {
                    message: format!(
                        "`{connection}` is not a Cloud SQL connection name \
                         (<project>:<region>:<instance>)"
                    ),
                });
            }
        }
        container.insert(
            "volumeMounts".into(),
            json!([{ "name": CLOUDSQL_VOLUME, "mountPath": CLOUDSQL_MOUNT }]),
        );
        task.insert(
            "volumes".into(),
            json!([{
                "name": CLOUDSQL_VOLUME,
                "cloudSqlInstance": { "instances": spec.cloudsql_instances },
            }]),
        );
    }
    task.insert("containers".into(), json!([container]));
    task.insert("timeout".into(), json!(duration_to_wire(spec.timeout)));
    task.insert("serviceAccount".into(), json!(spec.service_account));
    task.insert("maxRetries".into(), json!(0));
    if let Some(vpc) = &spec.vpc_egress {
        // Like the services: only private ranges through the subnet, no network tags.
        task.insert(
            "vpcAccess".into(),
            json!({
                "networkInterfaces": [{ "network": vpc.network, "subnetwork": vpc.subnetwork }],
                "egress": "PRIVATE_RANGES_ONLY",
            }),
        );
    }
    Ok(json!({
        "labels": spec.labels,
        "template": {
            "labels": spec.labels,
            "taskCount": 1,
            "template": task,
        },
    }))
}

/// `projects/{p}/locations/{r}/jobs/{j}` with the IDs checked.
fn job_path(name: &RunJobName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/locations/{}/jobs/{}",
        name.project,
        path_segment("region", &name.region)?,
        path_segment("Cloud Run job name", &name.job)?
    ))
}

/// The parts of an execution name.
struct ExecutionParts<'a> {
    project: &'a str,
    region: &'a str,
    job: &'a str,
    execution: &'a str,
}

/// Checks `projects/{p}/locations/{r}/jobs/{j}/executions/{e}`.
fn execution_path(name: &ExecutionName) -> Result<ExecutionParts<'_>, PortError> {
    let invalid = || PortError::InvalidArgument {
        message: format!("`{}` is not a Cloud Run execution name", name.0),
    };
    match name.0.split('/').collect::<Vec<_>>().as_slice() {
        [
            "projects",
            project,
            "locations",
            region,
            "jobs",
            job,
            "executions",
            execution,
        ] => {
            for (kind, value) in [
                ("project", project),
                ("region", region),
                ("job", job),
                ("execution", execution),
            ] {
                path_segment(kind, value).map_err(|_| invalid())?;
            }
            Ok(ExecutionParts {
                project,
                region,
                job,
                execution,
            })
        }
        _ => Err(invalid()),
    }
}

/// The entries one execution wrote to stdout and stderr. The values are checked path segments,
/// so they cannot break out of the quoted filter terms.
fn log_filter(parts: &ExecutionParts<'_>) -> String {
    let log = |stream: &str| {
        format!(
            "logName = \"projects/{}/logs/run.googleapis.com%2F{stream}\"",
            parts.project
        )
    };
    format!(
        "resource.type = \"cloud_run_job\" AND resource.labels.project_id = \"{}\" AND \
         resource.labels.location = \"{}\" AND resource.labels.job_name = \"{}\" AND \
         labels.\"run.googleapis.com/execution_name\" = \"{}\" AND ({} OR {})",
        parts.project,
        parts.region,
        parts.job,
        parts.execution,
        log("stdout"),
        log("stderr"),
    )
}

// ---------------------------------------------------------------------------------------------
// Wire → domain
// ---------------------------------------------------------------------------------------------

/// The operation of `jobs.run`: its metadata (and, once done, its response) is the Execution.
#[derive(Deserialize)]
struct RunOperation {
    #[serde(default)]
    name: String,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    metadata: Option<Value>,
    #[serde(default)]
    response: Option<Value>,
    #[serde(default)]
    error: Option<ApiStatus>,
}

fn execution_of(job_path: &str, operation: RunOperation) -> Result<ExecutionName, PortError> {
    if operation.done
        && let Some(status) = &operation.error
    {
        return Err(errors::from_rpc_status(status, job_path));
    }
    let name = [&operation.metadata, &operation.response]
        .into_iter()
        .flatten()
        .find_map(|execution| execution.get("name").and_then(Value::as_str))
        .ok_or_else(|| {
            unsupported(format!(
                "the run operation {} of {job_path} names no execution",
                operation.name
            ))
        })?;
    let execution = ExecutionName(name.to_owned());
    let belongs =
        execution_path(&execution).is_ok() && name.starts_with(&format!("{job_path}/executions/"));
    if belongs {
        Ok(execution)
    } else {
        Err(unsupported(format!(
            "the run of {job_path} answered execution `{name}`"
        )))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireExecution {
    #[serde(default)]
    completion_time: Option<String>,
    #[serde(default)]
    conditions: Vec<WireCondition>,
    #[serde(default)]
    task_count: u32,
    #[serde(default)]
    succeeded_count: u32,
    #[serde(default)]
    failed_count: u32,
    #[serde(default)]
    cancelled_count: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCondition {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    execution_reason: Option<String>,
}

/// Succeeded only when everything says so; anything unclear after completion is a failure.
fn outcome_from_wire(wire: WireExecution) -> ExecutionOutcome {
    if wire.completion_time.as_deref().is_none_or(str::is_empty) {
        return ExecutionOutcome::Running;
    }
    let completed = wire
        .conditions
        .iter()
        .find(|condition| condition.kind == "Completed");
    let reason = completed.and_then(|condition| condition.execution_reason.as_deref());
    if wire.cancelled_count > 0 || matches!(reason, Some("CANCELLED" | "CANCELLING")) {
        return ExecutionOutcome::Cancelled;
    }
    let succeeded = completed.is_some_and(|condition| condition.state == "CONDITION_SUCCEEDED")
        && wire.failed_count == 0
        && wire.succeeded_count >= wire.task_count.max(1);
    if succeeded {
        return ExecutionOutcome::Succeeded;
    }
    let message = completed
        .map(|condition| condition.message.trim())
        .filter(|message| !message.is_empty())
        .map_or_else(
            || {
                format!(
                    "{} of {} task(s) failed",
                    wire.failed_count,
                    wire.task_count.max(1)
                )
            },
            str::to_owned,
        );
    ExecutionOutcome::Failed { message }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntriesPage {
    #[serde(default)]
    entries: Vec<WireEntry>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireEntry {
    #[serde(default)]
    text_payload: Option<String>,
    #[serde(default)]
    json_payload: Option<Map<String, Value>>,
}

/// The text of an entry: `textPayload`, else the `message` of a JSON line, else the JSON itself.
fn log_line(entry: &WireEntry) -> Option<String> {
    if let Some(text) = &entry.text_payload {
        return Some(text.clone());
    }
    let payload = entry.json_payload.as_ref()?;
    Some(match payload.get("message").and_then(Value::as_str) {
        Some(message) => message.to_owned(),
        None => Value::Object(payload.clone()).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execution(value: Value) -> ExecutionOutcome {
        outcome_from_wire(serde_json::from_value(value).expect("execution"))
    }

    #[test]
    fn executions_run_until_they_complete() {
        assert_eq!(
            execution(json!({"taskCount": 1, "runningCount": 1})),
            ExecutionOutcome::Running
        );
        // A condition alone does not end it: only `completionTime` does.
        assert_eq!(
            execution(json!({"taskCount": 1, "conditions": [
                {"type": "Completed", "state": "CONDITION_FAILED", "message": "x"}
            ]})),
            ExecutionOutcome::Running
        );
    }

    #[test]
    fn completed_executions_succeed_only_when_every_signal_agrees() {
        let done = |state: &str, succeeded: u32, failed: u32| {
            execution(json!({
                "completionTime": "2026-12-13T10:00:00Z",
                "taskCount": 1,
                "succeededCount": succeeded,
                "failedCount": failed,
                "conditions": [{"type": "Completed", "state": state, "message": "Task failed"}],
            }))
        };
        assert_eq!(
            done("CONDITION_SUCCEEDED", 1, 0),
            ExecutionOutcome::Succeeded
        );
        let failed = ExecutionOutcome::Failed {
            message: "Task failed".into(),
        };
        assert_eq!(done("CONDITION_FAILED", 0, 1), failed);
        assert_eq!(done("CONDITION_SUCCEEDED", 0, 1), failed);
        assert_eq!(done("CONDITION_SUCCEEDED", 0, 0), failed);
        assert_eq!(
            execution(json!({"completionTime": "2026-12-13T10:00:00Z", "failedCount": 1})),
            ExecutionOutcome::Failed {
                message: "1 of 1 task(s) failed".into()
            }
        );
    }

    #[test]
    fn cancelled_executions_are_told_apart() {
        assert_eq!(
            execution(json!({
                "completionTime": "2026-12-13T10:00:00Z",
                "taskCount": 1,
                "conditions": [{"type": "Completed", "state": "CONDITION_FAILED",
                    "executionReason": "CANCELLED"}],
            })),
            ExecutionOutcome::Cancelled
        );
        assert_eq!(
            execution(json!({"completionTime": "2026-12-13T10:00:00Z", "cancelledCount": 1})),
            ExecutionOutcome::Cancelled
        );
    }

    #[test]
    fn execution_names_are_checked() {
        let ok =
            ExecutionName("projects/p-1/locations/europe-west1/jobs/j/executions/j-abc".into());
        assert!(execution_path(&ok).is_ok());
        for bad in [
            "projects/p/locations/r/jobs/j",
            "projects/p/locations/r/jobs/j/executions/../x",
            "projects/p/locations/r/jobs/J/executions/e",
            "https://evil/projects/p/locations/r/jobs/j/executions/e",
        ] {
            assert!(execution_path(&ExecutionName(bad.into())).is_err(), "{bad}");
        }
    }

    #[test]
    fn env_names_are_checked() {
        assert!(check_env_names(["A", "_B1"].into_iter()).is_ok());
        for bad in [vec!["1A"], vec![""], vec!["A-B"], vec!["A", "A"]] {
            assert!(check_env_names(bad.into_iter()).is_err());
        }
    }

    #[test]
    fn log_lines_prefer_text_then_message() {
        let entry = |value: Value| -> WireEntry { serde_json::from_value(value).expect("entry") };
        assert_eq!(
            log_line(&entry(json!({"textPayload": "ok"}))),
            Some("ok".into())
        );
        assert_eq!(
            log_line(&entry(json!({"jsonPayload": {"message": "m", "x": 1}}))),
            Some("m".into())
        );
        assert_eq!(
            log_line(&entry(json!({"jsonPayload": {"x": 1}}))),
            Some("{\"x\":1}".into())
        );
        assert_eq!(log_line(&entry(json!({"protoPayload": {}}))), None);
    }
}
