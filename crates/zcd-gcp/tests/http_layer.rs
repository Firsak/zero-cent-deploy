//! Contract tests of the shared HTTP layer: quota-project header, retries, offline
//! refusal, error mapping. wiremock on 127.0.0.1 only; static fake token.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{Ingress, PortError, RunApi};
use zcd_gcp::http::QUOTA_PROJECT_HEADER;
use zcd_gcp::{Endpoints, GcpClient, NetworkPolicy, RunRest};
use zcd_testkit::{StaticTokenSource, TokenCall};

use common::*;

#[tokio::test]
async fn every_request_carries_exactly_one_zcd_quota_project() {
    // Simulate what google-cloud-auth does with an ADC: a foreign quota project
    // already sits in the client's headers before zcd adds its own.
    let mut foreign = HeaderMap::new();
    foreign.insert(
        QUOTA_PROJECT_HEADER,
        HeaderValue::from_static("authors-foreign-project"),
    );
    let http = reqwest::Client::builder()
        .default_headers(foreign)
        .build()
        .expect("reqwest client");
    let h = Harness::start_with(|builder| builder.http_client(http)).await;

    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("run_services_get.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, pending_run_operation()))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(json(200, done_run_operation()))
        .mount(&h.server)
        .await;

    let run = run(&h);
    let found = run
        .get_service(&service_name())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(found.ingress, Ingress::All);
    run.set_ingress(&service_name(), Ingress::All)
        .await
        .expect("patch");

    let requests = h.requests().await;
    // retried GET (2) + PATCH + LRO poll
    assert_eq!(requests.len(), 4);
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn transient_errors_are_retried_with_backoff() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(json(
            503,
            json!({"error": {"code": 503, "status": "UNAVAILABLE", "message": "try again"}}),
        ))
        .up_to_n_times(2)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .with_priority(2)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("run_services_get.json"))
        .with_priority(3)
        .mount(&h.server)
        .await;

    let found = run(&h)
        .get_service(&service_name())
        .await
        .expect("4th attempt succeeds");
    assert!(found.is_some());
    assert_eq!(h.requests().await.len(), 4);
    // A token is requested per attempt, so a refresh between retries is picked up.
    assert_eq!(h.tokens.token_requests(), 4);
}

#[tokio::test]
async fn persistent_5xx_gives_up_after_five_attempts() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(json(
            500,
            json!({"error": {"code": 500, "status": "INTERNAL", "message": "boom"}}),
        ))
        .expect(5)
        .mount(&h.server)
        .await;
    let err = run(&h)
        .get_service(&service_name())
        .await
        .expect_err("never succeeds");
    assert_eq!(
        err,
        PortError::Unavailable {
            message: "boom (after 5 attempts)".into()
        }
    );
    h.server.verify().await;
}

#[tokio::test]
async fn persistent_429_is_quota_exceeded() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(json(
            429,
            json!({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "Quota exceeded for quota metric 'Read requests'"}}),
        ))
        .expect(5)
        .mount(&h.server)
        .await;
    let err = run(&h)
        .get_service(&service_name())
        .await
        .expect_err("quota");
    assert!(
        matches!(&err, PortError::QuotaExceeded { message } if message.ends_with("(after 5 attempts)")),
        "{err:?}"
    );
    h.server.verify().await;
}

#[tokio::test]
async fn post_is_not_repeated_after_a_5xx_but_is_after_a_429() {
    // A 5xx may arrive after the POST took effect (Hosting versions.create has no client ID).
    let create_path = "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services";
    let spec = zcd_core::ports::NewService {
        template: sample_template(),
        ingress: Ingress::All,
        labels: Default::default(),
    };
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(create_path))
        .respond_with(json(
            503,
            json!({"error": {"code": 503, "status": "UNAVAILABLE", "message": "backend error"}}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let err = run(&h)
        .create_service(&service_name(), &spec)
        .await
        .expect_err("503 on POST is final");
    assert_eq!(
        err,
        PortError::Unavailable {
            message: "backend error".into()
        }
    );
    h.server.verify().await;

    // 429: Google rejected the request before acting on it, so repeating it is safe.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(create_path))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(create_path))
        .respond_with(json(200, done_run_operation()))
        .with_priority(2)
        .mount(&h.server)
        .await;
    let created = run(&h)
        .create_service(&service_name(), &spec)
        .await
        .expect("second attempt succeeds");
    assert_eq!(created.name, service_name());
    assert_eq!(h.requests().await.len(), 2);
}

#[tokio::test]
async fn post_is_repeated_after_a_connect_error() {
    // A refused connection means the request was never sent. A port that was just free stands
    // in for a server that is not up yet.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("free port")
        .port();
    let client = GcpClient::builder(Arc::new(StaticTokenSource::default()), project())
        .network(NetworkPolicy::Offline)
        .endpoints(Endpoints::all(&format!("http://127.0.0.1:{port}")).expect("root"))
        .retry(fast_retry())
        .build()
        .expect("client");
    let spec = zcd_core::ports::NewService {
        template: sample_template(),
        ingress: Ingress::All,
        labels: Default::default(),
    };
    let err = RunRest::new(Arc::new(client))
        .create_service(&service_name(), &spec)
        .await
        .expect_err("nothing listens");
    assert!(
        matches!(&err, PortError::Unavailable { message } if message.contains("failed after 5 attempt(s)")),
        "{err:?}"
    );
}

#[tokio::test]
async fn client_errors_are_not_retried() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("error_404_service.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": "bad mask"}}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let run = run(&h);
    assert_eq!(run.get_service(&service_name()).await, Ok(None));
    assert_eq!(
        run.set_ingress(&service_name(), Ingress::Internal).await,
        Err(PortError::InvalidArgument {
            message: "bad mask".into()
        })
    );
    h.server.verify().await;
}

#[tokio::test]
async fn recorded_errors_map_to_typed_port_errors() {
    let h = Harness::start().await;
    let list_path = "/v2/projects/zcd-spike-1a2b3c/locations/-/services";
    let create_path = "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services";
    Mock::given(method("GET"))
        .and(path(list_path))
        .respond_with(replay("error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("error_404_service.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(create_path))
        .respond_with(json(
            409,
            json!({"error": {"code": 409, "status": "ALREADY_EXISTS", "message": "exists"}}),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(SERVICE_PATH))
        .respond_with(json(403, json!({"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Permission 'run.services.delete' denied"}})))
        .mount(&h.server)
        .await;

    let run = run(&h);
    // 403 SERVICE_DISABLED (recorded against Cloud Billing) is not a plain permission error.
    assert_eq!(
        run.list_services(&project()).await,
        Err(PortError::ServiceDisabled {
            service: "cloudbilling.googleapis.com".into(),
            project: "zcd-ks-test-5e6f70".into()
        })
    );
    // 404 where the operation needs the resource.
    assert_eq!(
        run.set_labels(&service_name(), &Default::default()).await,
        Err(PortError::NotFound {
            resource: "projects/zcd-spike-1a2b3c/locations/us-central1/services/zcd-s4-us".into()
        })
    );
    assert_eq!(
        run.delete_service(&service_name()).await,
        Err(PortError::PermissionDenied {
            message: "Permission 'run.services.delete' denied".into()
        })
    );
    let spec = zcd_core::ports::NewService {
        template: sample_template(),
        ingress: Ingress::All,
        labels: Default::default(),
    };
    assert!(matches!(
        run.create_service(&service_name(), &spec).await,
        Err(PortError::AlreadyExists { .. })
    ));
}

#[tokio::test]
async fn token_failures_stop_before_any_request() {
    let h = Harness::start().await;
    h.tokens.fail_next(
        |call| *call == TokenCall::AccessToken,
        PortError::Unauthenticated {
            message: "Reauthentication required".into(),
        },
    );
    let err = run(&h)
        .get_service(&service_name())
        .await
        .expect_err("no token");
    assert!(matches!(err, PortError::Unauthenticated { .. }));
    assert!(h.requests().await.is_empty());
}

/// Resolver that counts lookups and sends every name to the local mock server.
struct CountingResolver {
    lookups: Arc<AtomicUsize>,
}

impl Resolve for CountingResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let local: SocketAddr = ([127, 0, 0, 1], 0).into();
        Box::pin(async move {
            Ok::<Addrs, Box<dyn std::error::Error + Send + Sync>>(Box::new(std::iter::once(local)))
        })
    }
}

async fn client_via_resolver(
    h: &Harness,
    host: &str,
    network: NetworkPolicy,
    tokens: Arc<StaticTokenSource>,
) -> (GcpClient, Arc<AtomicUsize>) {
    let lookups = Arc::new(AtomicUsize::new(0));
    let http = reqwest::Client::builder()
        .dns_resolver(Arc::new(CountingResolver {
            lookups: lookups.clone(),
        }))
        .build()
        .expect("reqwest client");
    let port = h.server.address().port();
    let client = GcpClient::builder(tokens, project())
        .network(network)
        .endpoints(Endpoints::all(&format!("http://{host}:{port}")).expect("root"))
        .retry(fast_retry())
        .http_client(http)
        .build()
        .expect("client");
    (client, lookups)
}

#[tokio::test]
async fn zcd_offline_refuses_remote_hosts_before_dns_or_sockets() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .respond_with(replay("run_services_get.json"))
        .mount(&h.server)
        .await;

    // Control: online, a name that can only reach the mock through the counting resolver. This
    // proves the harness would observe a lookup and a connection if one happened.
    let tokens = Arc::new(StaticTokenSource::default());
    let (online, lookups) = client_via_resolver(
        &h,
        "zcd-offline-probe.invalid",
        NetworkPolicy::Online,
        tokens.clone(),
    )
    .await;
    let found = RunRest::new(Arc::new(online))
        .get_service(&service_name())
        .await
        .expect("online control reaches the mock");
    assert!(found.is_some());
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    assert_eq!(h.requests().await.len(), 1);

    // Offline, real Google host name: refused with no lookup, no connection, no token.
    let tokens = Arc::new(StaticTokenSource::default());
    let (offline, lookups) = client_via_resolver(
        &h,
        "run.googleapis.com",
        NetworkPolicy::Offline,
        tokens.clone(),
    )
    .await;
    let err = RunRest::new(Arc::new(offline))
        .get_service(&service_name())
        .await
        .expect_err("offline");
    assert_eq!(
        err,
        PortError::Offline {
            host: "run.googleapis.com".into()
        }
    );
    assert_eq!(lookups.load(Ordering::SeqCst), 0, "no DNS lookup");
    assert_eq!(
        h.requests().await.len(),
        1,
        "no new request reached any server"
    );
    assert_eq!(tokens.token_requests(), 0, "no token was fetched");
}

#[tokio::test]
async fn zcd_offline_still_allows_the_loopback_mock() {
    // Harness clients are offline: every contract test relies on 127.0.0.1 passing the guard.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("run_services_get_internal.json"))
        .mount(&h.server)
        .await;
    let found = run(&h)
        .get_service(&service_name())
        .await
        .expect("loopback is local");
    assert_eq!(found.map(|s| s.ingress), Some(Ingress::Internal));
}

#[tokio::test]
async fn non_json_error_bodies_keep_a_snippet() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .expect(1)
        .mount(&h.server)
        .await;
    assert_eq!(
        run(&h).get_service(&service_name()).await,
        Err(PortError::Unauthenticated {
            message: "HTTP 401: Unauthorized".into()
        })
    );
    h.server.verify().await;
}

#[tokio::test]
async fn redirects_are_never_followed() {
    // Following a redirect would let a local server send zcd to a remote host past the
    // ZCD_OFFLINE check, which only sees the first URL.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "http://zcd-redirect-target.invalid/"),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    let err = run(&h)
        .get_service(&service_name())
        .await
        .expect_err("302 is an error");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
    h.server.verify().await;
}

fn sample_template() -> zcd_core::ports::RevisionTemplate {
    zcd_core::ports::RevisionTemplate {
        revision: None,
        image: "us-central1-docker.pkg.dev/zcd-spike-1a2b3c/zcd-spike/probe:v1".into(),
        port: 8080,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 2,
        concurrency: None,
        request_timeout: None,
        service_account: "zcd-run@zcd-spike-1a2b3c.iam.gserviceaccount.com".into(),
        env: Vec::new(),
        labels: Default::default(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

/// Fails the first `failures` token requests with `error`, then hands out the fake token.
struct FlakyTokens {
    failures: usize,
    error: PortError,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl zcd_core::ports::TokenSource for FlakyTokens {
    async fn access_token(&self) -> Result<zcd_core::ports::AccessToken, PortError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) < self.failures {
            return Err(self.error.clone());
        }
        Ok(zcd_core::ports::AccessToken::new(
            zcd_testkit::FAKE_TOKEN,
            None,
        ))
    }
    async fn describe(&self) -> Result<zcd_core::ports::TokenSourceInfo, PortError> {
        StaticTokenSource::default().describe().await
    }
}

async fn client_with_tokens(h: &Harness, tokens: Arc<FlakyTokens>) -> RunRest {
    let client = GcpClient::builder(tokens, project())
        .github_actions_wif(false)
        .network(NetworkPolicy::Offline)
        .endpoints(Endpoints::all(&h.server.uri()).expect("root"))
        .retry(fast_retry())
        .build()
        .expect("client");
    RunRest::new(Arc::new(client))
}

#[tokio::test]
async fn a_transient_token_failure_is_retried_before_anything_is_sent() {
    // Seen live: "Fetching the token resulted in transient errors" failed a whole `zcd apply`.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .respond_with(replay("run_services_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let tokens = Arc::new(FlakyTokens {
        failures: 2,
        error: PortError::Unavailable {
            message: "cannot obtain an ADC access token: transient".into(),
        },
        calls: AtomicUsize::new(0),
    });
    let found = client_with_tokens(&h, tokens.clone())
        .await
        .get_service(&service_name())
        .await
        .expect("third token works");
    assert!(found.is_some());
    assert_eq!(tokens.calls.load(Ordering::SeqCst), 3);
    h.server.verify().await;
}

#[tokio::test]
async fn a_refused_credential_is_not_retried_and_a_lasting_outage_gives_up() {
    let h = Harness::start().await;
    let refused = Arc::new(FlakyTokens {
        failures: usize::MAX,
        error: PortError::Unauthenticated {
            message: "cannot obtain an ADC access token: invalid_grant".into(),
        },
        calls: AtomicUsize::new(0),
    });
    let err = client_with_tokens(&h, refused.clone())
        .await
        .get_service(&service_name())
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::Unauthenticated { .. }), "{err:?}");
    assert_eq!(refused.calls.load(Ordering::SeqCst), 1);

    let down = Arc::new(FlakyTokens {
        failures: usize::MAX,
        error: PortError::Unavailable {
            message: "cannot obtain an ADC access token: transient".into(),
        },
        calls: AtomicUsize::new(0),
    });
    let err = client_with_tokens(&h, down.clone())
        .await
        .get_service(&service_name())
        .await
        .expect_err("still down");
    assert!(matches!(err, PortError::Unavailable { .. }), "{err:?}");
    assert_eq!(
        down.calls.load(Ordering::SeqCst),
        zcd_gcp::http::TOKEN_ATTEMPTS as usize,
        "a lasting token outage is tried TOKEN_ATTEMPTS times"
    );
    assert!(
        h.requests().await.is_empty(),
        "nothing was sent without a token"
    );
}
