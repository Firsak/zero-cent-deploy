//! Shared harness for the zcd-gcp contract tests.
//!
//! * wiremock listens on 127.0.0.1 and serves the recorded responses in
//!   `tests/fixtures/recorded/` (real read-only GETs, scrubbed);
//! * the client runs with `NetworkPolicy::Offline`, so anything that is not the local mock
//!   server is refused before a socket is opened;
//! * tokens come from `zcd_testkit::StaticTokenSource` — the real ADC/gcloud sources are never
//!   constructed in tests.
//!
//! Each test binary uses a different subset of these helpers.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use wiremock::{MockServer, Request, ResponseTemplate};
use zcd_core::ports::{ProjectId, ServiceName, SiteId};
use zcd_gcp::http::QUOTA_PROJECT_HEADER;
use zcd_gcp::{Endpoints, GcpClient, LroPolicy, NetworkPolicy, RetryPolicy, RunRest};
use zcd_testkit::{FAKE_TOKEN, RecordedResponse, StaticTokenSource};

/// Project of the recorded fixtures; used as the zcd quota project in the tests.
pub const PROJECT: &str = "zcd-spike-1a2b3c";

pub fn project() -> ProjectId {
    ProjectId::parse(PROJECT).expect("valid project id")
}

pub fn site() -> SiteId {
    SiteId(PROJECT.into())
}

/// `zcd-s4-us` in `us-central1`, the service of `run_services_get.json`.
pub fn service_name() -> ServiceName {
    ServiceName {
        project: project(),
        region: "us-central1".into(),
        service: "zcd-s4-us".into(),
    }
}

/// REST path of [`service_name`].
pub const SERVICE_PATH: &str =
    "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services/zcd-s4-us";

/// A response file of `tests/fixtures/<kind>/`.
fn fixture(kind: &str, name: &str) -> RecordedResponse {
    let relative = format!("tests/fixtures/{kind}/{name}");
    zcd_testkit::recorded!(&relative).unwrap_or_else(|err| panic!("fixture {name}: {err}"))
}

/// A recorded response by file name.
pub fn recorded(name: &str) -> RecordedResponse {
    fixture("recorded", name)
}

/// Body of a recorded response.
pub fn recorded_body(name: &str) -> Value {
    recorded(name).body
}

/// Replays a recorded response (status and body).
pub fn replay(name: &str) -> ResponseTemplate {
    let response = recorded(name);
    json(response.status, response.body)
}

/// Project of the synthetic fixtures (`tests/fixtures/synthetic/`): a made-up host project,
/// deliberately not the quota project, so tests show the two are independent.
pub const HOME: &str = "zcd-home-4f2a1c";

pub fn home() -> ProjectId {
    ProjectId::parse(HOME).expect("valid project id")
}

/// A synthetic response (hand-built from the REST reference) by file name.
pub fn synthetic(name: &str) -> RecordedResponse {
    fixture("synthetic", name)
}

/// Body of a synthetic response.
pub fn synthetic_body(name: &str) -> Value {
    synthetic(name).body
}

/// Replays a synthetic response (status and body).
pub fn replay_synthetic(name: &str) -> ResponseTemplate {
    let response = synthetic(name);
    json(response.status, response.body)
}

/// JSON response with `status`.
pub fn json(status: u16, body: Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(body)
}

/// First operation of `run_operations_list.json`: done, with the `zcd-s4-us` Service as response.
pub fn done_run_operation() -> Value {
    recorded_body("run_operations_list.json")["operations"][0].clone()
}

/// The same operation while it is still running (no `done`, no `response`).
pub fn pending_run_operation() -> Value {
    let mut operation = done_run_operation();
    let object = operation.as_object_mut().expect("operation object");
    object.remove("done");
    object.remove("response");
    operation
}

/// REST path of the recorded operation.
pub fn operation_path() -> String {
    format!(
        "/v2/{}",
        done_run_operation()["name"]
            .as_str()
            .expect("operation name")
    )
}

/// Retries without real waiting.
pub fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 5,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
    }
}

/// LRO polling without real waiting.
pub fn fast_lro() -> LroPolicy {
    LroPolicy {
        initial_interval: Duration::from_millis(2),
        max_interval: Duration::from_millis(5),
        timeout: Duration::from_secs(5),
    }
}

/// Mock server plus a client pointed at it.
pub struct Harness {
    pub server: MockServer,
    pub tokens: Arc<StaticTokenSource>,
    pub client: Arc<GcpClient>,
}

impl Harness {
    pub async fn start() -> Self {
        Self::start_with(|builder| builder).await
    }

    /// Like [`Harness::start`], with a chance to adjust the client builder.
    pub async fn start_with(
        adjust: impl FnOnce(zcd_gcp::http::GcpClientBuilder) -> zcd_gcp::http::GcpClientBuilder,
    ) -> Self {
        let server = MockServer::start().await;
        let tokens = Arc::new(StaticTokenSource::default());
        let builder = GcpClient::builder(tokens.clone(), project())
            // Independent of the environment the tests run in (GitHub Actions included).
            .github_actions_wif(false)
            .network(NetworkPolicy::Offline)
            .endpoints(Endpoints::all(&server.uri()).expect("mock server URI"))
            .retry(fast_retry())
            .lro(fast_lro());
        let client = Arc::new(adjust(builder).build().expect("client"));
        Self {
            server,
            tokens,
            client,
        }
    }

    pub async fn requests(&self) -> Vec<Request> {
        self.server
            .received_requests()
            .await
            .expect("request recording is on")
    }
}

/// `RunRest` over the harness client.
pub fn run(h: &Harness) -> RunRest {
    RunRest::new(h.client.clone())
}

/// Asserts the quota-project contract on every request: exactly one `x-goog-user-project`, equal to the
/// zcd project, and the fake bearer token.
pub fn assert_auth_headers(requests: &[Request]) {
    assert!(!requests.is_empty(), "no request reached the mock server");
    for request in requests {
        let quota: Vec<_> = request
            .headers
            .get_all(QUOTA_PROJECT_HEADER)
            .iter()
            .collect();
        assert_eq!(
            quota.len(),
            1,
            "{} {}: x-goog-user-project values {quota:?}",
            request.method,
            request.url
        );
        assert_eq!(quota[0], PROJECT, "{} {}", request.method, request.url);
        let authorization = request
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok());
        assert_eq!(authorization, Some(format!("Bearer {FAKE_TOKEN}").as_str()));
    }
}

/// `true` if `key` occurs anywhere in `value` (object keys, at any depth).
pub fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => map.contains_key(key) || map.values().any(|v| contains_key(v, key)),
        Value::Array(items) => items.iter().any(|v| contains_key(v, key)),
        _ => false,
    }
}

/// Query parameter of a received request.
pub fn query(request: &Request, key: &str) -> Option<String> {
    request
        .url
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}
