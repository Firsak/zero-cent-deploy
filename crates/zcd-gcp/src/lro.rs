//! Long-running operations (`google.longrunning.Operation`) and bounded polling.
//!
//! Ports promise that a mutating method returns once its operation is done (ports.rs), so the
//! adapters wait here. Every wait has a deadline: a stuck operation becomes
//! [`PortError::Unavailable`] instead of hanging `zcd` forever.

use std::future::Future;
use std::time::Duration;

use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use zcd_core::ports::PortError;

use crate::errors::{self, ApiStatus};
use crate::http::{GcpClient, api_url};

/// A long-running operation as Google REST APIs return it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Operation {
    /// Operation resource name, e.g. `projects/p/locations/r/operations/<uuid>`. Resource
    /// Manager v3 omits it for an operation that is already done (seen on `projects.patch`).
    #[serde(default)]
    pub name: String,
    /// `false` while running; proto3 omits it until it becomes `true`.
    #[serde(default)]
    pub done: bool,
    /// Failure status of a finished operation (numeric gRPC code).
    #[serde(default)]
    pub error: Option<ApiStatus>,
    /// Result of a finished, successful operation (the resource, with an `@type`).
    #[serde(default)]
    pub response: Option<Value>,
}

impl Operation {
    /// Result of a finished operation: `Some(response)` (or `Value::Null` when the operation
    /// carries none), the mapped error, or `None` while it is still running.
    pub fn outcome(&self) -> Option<Result<Value, PortError>> {
        if !self.done {
            return None;
        }
        Some(match &self.error {
            Some(status) => Err(errors::from_rpc_status(status, &self.name)),
            None => Ok(self.response.clone().unwrap_or(Value::Null)),
        })
    }
}

/// How long and how often to poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LroPolicy {
    /// Delay before the first poll; doubled after every poll.
    pub initial_interval: Duration,
    /// Upper bound for one delay.
    pub max_interval: Duration,
    /// Give up after this much time in total.
    pub timeout: Duration,
}

impl Default for LroPolicy {
    fn default() -> Self {
        // Ingress patches finish in 3–5 s; a new revision with a cold image pull can take
        // a few minutes. Ten minutes covers both with a wide margin.
        Self {
            initial_interval: Duration::from_secs(1),
            max_interval: Duration::from_secs(5),
            timeout: Duration::from_secs(600),
        }
    }
}

/// Polls `probe` until it yields `Some`, sleeping with doubling intervals, and fails with
/// [`PortError::Unavailable`] once `policy.timeout` has passed. `what` names the awaited thing in
/// the timeout message. The first probe runs immediately.
pub async fn poll_until<T, F, Fut>(
    policy: &LroPolicy,
    what: &str,
    mut probe: F,
) -> Result<T, PortError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>, PortError>>,
{
    let deadline = tokio::time::Instant::now() + policy.timeout;
    let mut interval = policy.initial_interval;
    loop {
        if let Some(value) = probe().await? {
            return Ok(value);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(PortError::Unavailable {
                message: format!("{what} did not finish within {:?}", policy.timeout),
            });
        }
        tokio::time::sleep(interval.min(deadline - now)).await;
        interval = interval.saturating_mul(2).min(policy.max_interval);
    }
}

/// Waits for `operation` to finish by polling `GET {api_root}{name}` and returns its response.
/// `api_root` is the versioned API root, e.g. `https://run.googleapis.com/v2/`.
pub async fn wait(
    client: &GcpClient,
    api_root: &Url,
    operation: Operation,
) -> Result<Value, PortError> {
    if let Some(outcome) = operation.outcome() {
        return outcome;
    }
    if operation.name.is_empty() {
        return Err(PortError::Unsupported {
            message: "a running operation without a name cannot be polled".into(),
        });
    }
    let url = api_url(api_root, &operation.name)?;
    let what = format!("operation {}", operation.name);
    poll_until(client.lro_policy(), &what, || {
        let url = url.clone();
        async move {
            let current: Operation = client.get(url).await?;
            current.outcome().transpose()
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn op(value: Value) -> Operation {
        serde_json::from_value(value).expect("operation JSON")
    }

    #[test]
    fn running_operations_have_no_outcome() {
        assert_eq!(op(json!({"name": "operations/1"})).outcome(), None);
        assert_eq!(
            op(json!({"name": "operations/1", "done": false})).outcome(),
            None
        );
    }

    #[test]
    fn finished_operations_yield_response_or_error() {
        let done = op(json!({"name": "operations/1", "done": true, "response": {"x": 1}}));
        assert_eq!(done.outcome(), Some(Ok(json!({"x": 1}))));
        let empty = op(json!({"name": "operations/1", "done": true}));
        assert_eq!(empty.outcome(), Some(Ok(Value::Null)));
        let failed = op(json!({"name": "operations/1", "done": true,
            "error": {"code": 7, "message": "missing iam.serviceaccounts.actAs"}}));
        assert_eq!(
            failed.outcome(),
            Some(Err(PortError::PermissionDenied {
                message: "missing iam.serviceaccounts.actAs".into()
            }))
        );
    }

    #[tokio::test]
    async fn poll_until_times_out() {
        let policy = LroPolicy {
            initial_interval: Duration::from_millis(5),
            max_interval: Duration::from_millis(10),
            timeout: Duration::from_millis(60),
        };
        let mut probes = 0u32;
        let result: Result<(), PortError> = poll_until(&policy, "thing", || {
            probes += 1;
            async { Ok(None) }
        })
        .await;
        assert!(
            matches!(&result, Err(PortError::Unavailable { message }) if message.contains("thing did not finish")),
            "{result:?}"
        );
        assert!(probes >= 3, "polled {probes} times");
    }

    #[tokio::test]
    async fn poll_until_returns_the_first_value_and_propagates_errors() {
        let policy = LroPolicy {
            initial_interval: Duration::from_millis(1),
            max_interval: Duration::from_millis(1),
            timeout: Duration::from_secs(5),
        };
        let mut probes = 0u32;
        let value = poll_until(&policy, "thing", || {
            probes += 1;
            let ready = probes >= 3;
            async move { Ok(ready.then_some(probes)) }
        })
        .await;
        assert_eq!(value, Ok(3));
        let failed: Result<u32, PortError> = poll_until(&policy, "thing", || async {
            Err(PortError::NotFound {
                resource: "r".into(),
            })
        })
        .await;
        assert_eq!(
            failed,
            Err(PortError::NotFound {
                resource: "r".into()
            })
        );
    }

    #[test]
    fn a_done_operation_without_a_name_is_accepted() {
        // Resource Manager v3 `projects.patch` answered like this when checked live.
        let finished = op(json!({"done": true, "response": {"projectId": "p"}}));
        assert_eq!(finished.name, "");
        let outcome = finished.outcome().expect("done").expect("ok");
        assert_eq!(outcome["projectId"], "p");
    }
}
