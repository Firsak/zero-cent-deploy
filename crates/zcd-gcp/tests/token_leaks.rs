//! The bearer token never reaches an error message: every answer below echoes the request's
//! `Authorization` header back (as a proxy page or a misbehaving server could), and neither the
//! `Display` nor the `Debug` form of the resulting error contains the token. wiremock on
//! 127.0.0.1 only; static fake token.

mod common;

use serde_json::json;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, Request, ResponseTemplate};
use zcd_core::ports::{Ingress, NewService, PortError, RunApi};
use zcd_gcp::{Endpoints, GcpClient, NetworkPolicy, RunRest};
use zcd_testkit::{FAKE_TOKEN, StaticTokenSource};

use common::*;

const REDACTED: &str = "<redacted>";

/// The `Authorization` header the mock server received.
fn authorization(request: &Request) -> String {
    request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Google's error JSON whose message quotes the request's `Authorization` header.
fn echo_json(status: u16, canonical: &'static str) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        json(
            status,
            json!({"error": {
                "code": status,
                "status": canonical,
                "message": format!("request had `{}`", authorization(request)),
            }}),
        )
    }
}

/// A non-JSON page that lists the request headers, as some proxies do.
fn echo_page(status: u16) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        ResponseTemplate::new(status).set_body_string(format!(
            "<html><body><h1>Bad gateway</h1><pre>Authorization: {}</pre></body></html>",
            authorization(request)
        ))
    }
}

/// `text` with JSON escapes decoded leniently, twice (an echo may be double-encoded): `\uXXXX`
/// with surrogate pairs joined and anything invalid as U+FFFD, any other `\X` as `X`. Written
/// apart from the redaction it checks.
fn unescaped(text: &str) -> String {
    let once = |text: &str| {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::new();
        let mut units: Vec<u16> = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let unit = (chars[i] == '\\' && chars.get(i + 1) == Some(&'u'))
                .then(|| chars.get(i + 2..i + 6))
                .flatten()
                .filter(|digits| digits.iter().all(char::is_ascii_hexdigit))
                .and_then(|digits| {
                    u16::from_str_radix(&digits.iter().collect::<String>(), 16).ok()
                });
            if let Some(unit) = unit {
                units.push(unit);
                i += 6;
                continue;
            }
            out.push_str(&String::from_utf16_lossy(&units));
            units.clear();
            let escaped = chars[i] == '\\' && i + 1 < chars.len();
            out.push(chars[if escaped { i + 1 } else { i }]);
            i += if escaped { 2 } else { 1 };
        }
        out.push_str(&String::from_utf16_lossy(&units));
        out
    };
    once(&once(text))
}

/// Neither form of `err`, as it is or unescaped, holds the token or half of it.
fn assert_no_token(err: &PortError) {
    for shown in [err.to_string(), format!("{err:?}")] {
        for text in [unescaped(&shown), shown] {
            assert!(!text.contains(FAKE_TOKEN), "token in an error: {text}");
            assert!(
                !text.contains(&FAKE_TOKEN[..FAKE_TOKEN.len() / 2]),
                "part of the token in an error: {text}"
            );
        }
    }
}

/// The token was sent: without it the assertions above would pass vacuously.
async fn assert_token_was_sent(h: &Harness) {
    let requests = h.requests().await;
    assert!(!requests.is_empty(), "no request reached the mock server");
    for request in &requests {
        assert_eq!(authorization(request), format!("Bearer {FAKE_TOKEN}"));
    }
}

#[tokio::test]
async fn echoed_tokens_are_redacted_from_json_errors() {
    let cases = [
        (400, "INVALID_ARGUMENT"),
        (401, "UNAUTHENTICATED"),
        (403, "PERMISSION_DENIED"),
        (404, "NOT_FOUND"),
        (409, "ABORTED"),
        (412, "FAILED_PRECONDITION"),
        (429, "RESOURCE_EXHAUSTED"),
        (500, "INTERNAL"),
        (503, "UNAVAILABLE"),
    ];
    for (status, canonical) in cases {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(echo_json(status, canonical))
            .mount(&h.server)
            .await;
        let answer = run(&h).get_service(&service_name()).await;
        assert_token_was_sent(&h).await;
        let Err(err) = answer else {
            // 404 on a read means "no such service": no error, so no message at all.
            assert_eq!((status, answer), (404, Ok(None)));
            continue;
        };
        assert_no_token(&err);
        // A conflict (409 ABORTED, 412) keeps only the resource name, no message.
        if !matches!(err, PortError::Conflict { .. }) {
            assert!(err.to_string().contains(REDACTED), "{status}: {err}");
        }
    }
}

#[tokio::test]
async fn echoed_tokens_are_redacted_from_non_json_pages() {
    for status in [401, 403, 429, 502] {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(echo_page(status))
            .mount(&h.server)
            .await;
        let err = run(&h)
            .get_service(&service_name())
            .await
            .expect_err("error answer");
        assert_no_token(&err);
        assert!(err.to_string().contains(REDACTED), "{status}: {err}");
        assert_token_was_sent(&h).await;
    }
}

#[tokio::test]
async fn a_post_error_is_redacted_too() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services",
        ))
        .respond_with(echo_page(500))
        .expect(1)
        .mount(&h.server)
        .await;
    let spec = NewService {
        template: zcd_core::ports::RevisionTemplate {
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
        },
        ingress: Ingress::All,
        labels: Default::default(),
    };
    let err = run(&h)
        .create_service(&service_name(), &spec)
        .await
        .expect_err("500");
    assert_no_token(&err);
    assert!(err.to_string().contains(REDACTED), "{err}");
    assert_token_was_sent(&h).await;
    h.server.verify().await;
}

#[tokio::test]
async fn redirects_and_undecodable_answers_carry_no_token() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(|request: &Request| {
            ResponseTemplate::new(302).insert_header(
                "location",
                format!("http://127.0.0.1:9/?t={}", authorization(request)).as_str(),
            )
        })
        .mount(&h.server)
        .await;
    let err = run(&h).get_service(&service_name()).await.expect_err("302");
    assert_no_token(&err);

    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(|request: &Request| {
            ResponseTemplate::new(200)
                .set_body_string(format!("{{\"name\": \"{}\", ", authorization(request)))
        })
        .mount(&h.server)
        .await;
    let err = run(&h)
        .get_service(&service_name())
        .await
        .expect_err("not JSON");
    assert_no_token(&err);
    assert_token_was_sent(&h).await;
}

#[tokio::test]
async fn connection_failures_carry_no_token() {
    // Nothing listens on the discard port: every attempt fails to connect.
    let tokens = std::sync::Arc::new(StaticTokenSource::default());
    let client = GcpClient::builder(tokens, project())
        .github_actions_wif(false)
        .network(NetworkPolicy::Offline)
        .endpoints(Endpoints::all("http://127.0.0.1:9").expect("endpoints"))
        .retry(fast_retry())
        .lro(fast_lro())
        .build()
        .expect("client");
    let err = RunRest::new(std::sync::Arc::new(client))
        .get_service(&service_name())
        .await
        .expect_err("connection refused");
    assert!(matches!(err, PortError::Unavailable { .. }), "{err:?}");
    assert_no_token(&err);
}

/// A finished operation whose `error.message` quotes the request's `Authorization` header.
fn echo_failed_operation(code: i32) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        let mut operation = pending_run_operation();
        operation["done"] = json!(true);
        operation["error"] = json!({
            "code": code,
            "message": format!("operation failed for `{}`", authorization(request)),
            "details": [{
                "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                "reason": format!("X{}", authorization(request)),
                "metadata": {"service": authorization(request)}
            }]
        });
        json(200, operation)
    }
}

#[tokio::test]
async fn a_failed_operation_in_the_first_answer_is_redacted() {
    // 3 INVALID_ARGUMENT, 7 PERMISSION_DENIED, 9 FAILED_PRECONDITION, 13 INTERNAL,
    // 14 UNAVAILABLE: every variant that carries the operation's message.
    for code in [3, 7, 9, 13, 14] {
        let h = Harness::start().await;
        Mock::given(method("PATCH"))
            .and(path(SERVICE_PATH))
            .respond_with(echo_failed_operation(code))
            .expect(1)
            .mount(&h.server)
            .await;
        let err = run(&h)
            .set_ingress(&service_name(), Ingress::Internal)
            .await
            .expect_err("operation failed");
        assert_no_token(&err);
        assert!(err.to_string().contains(REDACTED), "{code}: {err}");
        assert_token_was_sent(&h).await;
        h.server.verify().await;
    }
}

#[tokio::test]
async fn a_failed_operation_found_by_polling_is_redacted() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, pending_run_operation()))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(echo_failed_operation(7))
        .mount(&h.server)
        .await;
    let err = run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect_err("operation failed");
    assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
    assert_no_token(&err);
    assert!(err.to_string().contains(REDACTED), "{err}");
    assert_token_was_sent(&h).await;
}

#[tokio::test]
async fn an_operation_name_that_echoes_the_token_is_redacted() {
    // NOT_FOUND names the operation as the resource.
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(|request: &Request| {
            json(
                200,
                json!({
                    "name": format!("projects/{PROJECT}/operations/{}", authorization(request)),
                    "done": true,
                    "error": {"code": 5, "message": "gone"}
                }),
            )
        })
        .mount(&h.server)
        .await;
    let err = run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect_err("operation failed");
    assert!(matches!(err, PortError::NotFound { .. }), "{err:?}");
    assert_no_token(&err);
    assert!(err.to_string().contains(REDACTED), "{err}");

    // A running operation with such a name is polled under the redacted name and times out
    // (or is not found) without the token.
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(|request: &Request| {
            json(
                200,
                json!({"name": format!("projects/{PROJECT}/operations/{}", authorization(request))}),
            )
        })
        .mount(&h.server)
        .await;
    let err = run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect_err("no such operation");
    assert_no_token(&err);
    for request in h.requests().await {
        assert!(
            !request.url.as_str().contains(FAKE_TOKEN),
            "{}",
            request.url
        );
    }
}

#[tokio::test]
async fn a_2xx_answer_that_cannot_be_decoded_carries_no_token() {
    // serde quotes a string it did not expect: a JSON string instead of the Service object.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(|request: &Request| {
            json(
                200,
                json!(format!("request had {}", authorization(request))),
            )
        })
        .mount(&h.server)
        .await;
    let err = run(&h)
        .get_service(&service_name())
        .await
        .expect_err("not a Service");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
    assert_no_token(&err);
    assert!(err.to_string().contains(REDACTED), "{err}");
    assert_token_was_sent(&h).await;
}

/// `text` with every character written as a JSON `\uXXXX` escape. Any JSON encoder may escape
/// more than it must; serde decodes the escapes back before a message quotes the value, so a
/// redaction of the raw bytes alone would miss the echo.
fn json_escaped(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| format!("\\u{unit:04x}"))
        .collect()
}

/// A raw JSON answer (not re-encoded by serde, so the escapes reach the client as written).
fn raw_json(status: u16, body: String) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_raw(body.into_bytes(), "application/json")
}

#[tokio::test]
async fn json_escaped_echoes_of_the_token_are_redacted() {
    // Every character escaped, and only the first one: both decode to the header.
    let escapes: [fn(&str) -> String; 2] = [json_escaped, |auth| {
        let mut chars = auth.chars();
        let first = chars.next().map(|c| json_escaped(&c.to_string()));
        format!("{}{}", first.unwrap_or_default(), chars.as_str())
    }];
    for escape in escapes {
        for (status, canonical) in [
            (400, "INVALID_ARGUMENT"),
            (403, "PERMISSION_DENIED"),
            (503, "UNAVAILABLE"),
        ] {
            let h = Harness::start().await;
            Mock::given(method("GET"))
                .and(path(SERVICE_PATH))
                .respond_with(move |request: &Request| {
                    raw_json(
                        status,
                        format!(
                            r#"{{"error": {{"code": {status}, "status": "{canonical}", "message": "request had {}"}}}}"#,
                            escape(&authorization(request))
                        ),
                    )
                })
                .mount(&h.server)
                .await;
            let err = run(&h)
                .get_service(&service_name())
                .await
                .expect_err("error answer");
            assert_no_token(&err);
            assert!(err.to_string().contains(REDACTED), "{status}: {err}");
            assert_token_was_sent(&h).await;
        }

        // A 2xx answer serde cannot decode: it quotes the decoded string.
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(move |request: &Request| {
                raw_json(200, format!(r#""{}""#, escape(&authorization(request))))
            })
            .mount(&h.server)
            .await;
        let err = run(&h)
            .get_service(&service_name())
            .await
            .expect_err("not a Service");
        assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
        assert_no_token(&err);
        assert!(err.to_string().contains(REDACTED), "{err}");

        // A failed operation whose message holds the escaped header.
        let h = Harness::start().await;
        Mock::given(method("PATCH"))
            .and(path(SERVICE_PATH))
            .respond_with(move |request: &Request| {
                raw_json(
                    200,
                    format!(
                        r#"{{"name": "projects/{PROJECT}/locations/us-central1/operations/op-1", "done": true, "error": {{"code": 7, "message": "denied for {}"}}}}"#,
                        escape(&authorization(request))
                    ),
                )
            })
            .mount(&h.server)
            .await;
        let err = run(&h)
            .set_ingress(&service_name(), Ingress::Internal)
            .await
            .expect_err("operation failed");
        assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
        assert_no_token(&err);
        assert!(err.to_string().contains(REDACTED), "{err}");
        assert_token_was_sent(&h).await;
    }
}

#[tokio::test]
async fn escaped_echoes_in_pages_and_broken_json_are_redacted() {
    // The header with its first character escaped (`\u0042` is `B`), so the echo fits the
    // 200-character snippet of a non-JSON answer.
    let escape = |auth: &str| format!("\\u0042{}", &auth[1..]);
    type Page = fn(&str) -> String;
    let pages: [(&str, Page); 5] = [
        ("unbalanced quote", |echo| {
            format!(r#"<p>He said "hi</p><pre>{{"h":"{echo}"}}</pre>"#)
        }),
        ("truncated", |echo| {
            format!(r#"{{"error": {{"message": "{echo}"#)
        }),
        ("lone surrogate", |echo| {
            format!(r#"{{"error": {{"code": 502, "message": "\ud800{echo}"}}}}"#)
        }),
        ("raw tab", |echo| {
            format!("{{\"error\": {{\"code\": 502, \"message\": \"{echo}\t\"}}}}")
        }),
        ("double-encoded", |echo| {
            format!(
                r#""{{\"error\": {{\"message\": \"{}\"}}}}""#,
                echo.replace('\\', "\\\\")
            )
        }),
    ];
    for (case, page) in pages {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(move |request: &Request| {
                ResponseTemplate::new(502).set_body_string(page(&escape(&authorization(request))))
            })
            .mount(&h.server)
            .await;
        let err = run(&h).get_service(&service_name()).await.expect_err("502");
        assert_no_token(&err);
        assert!(err.to_string().contains(REDACTED), "{case}: {err}");
        assert_token_was_sent(&h).await;
    }
}

#[tokio::test]
async fn error_details_that_echo_the_token_are_redacted() {
    // ErrorInfo metadata becomes the service and project of `ServiceDisabled`.
    let service_disabled = |request: &Request| {
        let auth = authorization(request);
        json!({"code": 403, "status": "PERMISSION_DENIED", "message": "disabled",
        "details": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "SERVICE_DISABLED",
            "metadata": {"service": auth, "consumer": format!("projects/{auth}")}
        }]})
    };
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(move |request: &Request| {
            json(403, json!({"error": service_disabled(request)}))
        })
        .mount(&h.server)
        .await;
    let err = run(&h).get_service(&service_name()).await.expect_err("403");
    assert!(matches!(err, PortError::ServiceDisabled { .. }), "{err:?}");
    assert_no_token(&err);
    assert!(err.to_string().contains(REDACTED), "{err}");
    assert_token_was_sent(&h).await;

    // The same detail in a failed operation (numeric gRPC code).
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(move |request: &Request| {
            let mut error = service_disabled(request);
            error["code"] = json!(7);
            json(
                200,
                json!({"name": "operations/op-1", "done": true, "error": error}),
            )
        })
        .mount(&h.server)
        .await;
    let err = run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect_err("operation failed");
    assert!(matches!(err, PortError::ServiceDisabled { .. }), "{err:?}");
    assert_no_token(&err);
    assert!(err.to_string().contains(REDACTED), "{err}");

    // BillingDisabled and QuotaExceeded carry the message too.
    let details = [
        json!({"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "BILLING_DISABLED"}),
        json!({"@type": "type.googleapis.com/google.rpc.QuotaFailure", "violations": []}),
    ];
    for detail in details {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(move |request: &Request| {
                json(
                    403,
                    json!({"error": {"code": 403, "status": "PERMISSION_DENIED",
                        "message": format!("for {}", authorization(request)),
                        "details": [detail.clone()]}}),
                )
            })
            .mount(&h.server)
            .await;
        let err = run(&h).get_service(&service_name()).await.expect_err("403");
        assert!(
            matches!(
                err,
                PortError::BillingDisabled { .. } | PortError::QuotaExceeded { .. }
            ),
            "{err:?}"
        );
        assert_no_token(&err);
        assert!(err.to_string().contains(REDACTED), "{err}");
    }
}

#[tokio::test]
async fn a_page_token_that_echoes_the_token_stays_out_of_urls_and_transport_errors() {
    // A short request timeout, so the second page fails in the transport layer, whose error
    // message names the URL (with its query).
    let h = Harness::start_with(|builder| {
        builder.http_client(
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_millis(200))
                .build()
                .expect("reqwest client"),
        )
    })
    .await;
    let list = "/v2/projects/zcd-spike-1a2b3c/locations/-/services";
    Mock::given(method("GET"))
        .and(path(list))
        .and(query_param_is_missing("pageToken"))
        .respond_with(|request: &Request| {
            json(
                200,
                json!({"services": [], "nextPageToken": authorization(request)}),
            )
        })
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(list))
        .and(query_param("pageToken", format!("Bearer {REDACTED}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"services": []}))
                .set_delay(std::time::Duration::from_secs(2)),
        )
        .mount(&h.server)
        .await;
    let err = run(&h)
        .list_services(&project())
        .await
        .expect_err("second page timed out");
    assert!(
        matches!(&err, PortError::Unavailable { message } if message.contains("pageToken=")),
        "the transport error names the URL: {err:?}"
    );
    assert_no_token(&err);
    let requests = h.requests().await;
    assert!(requests.len() >= 2, "{requests:?}");
    for request in &requests {
        assert!(
            !request.url.as_str().contains(FAKE_TOKEN),
            "{}",
            request.url
        );
    }
    assert_token_was_sent(&h).await;
}

/// The secret payload of the Secret Manager tests, and what `addVersion` sends of it: standard
/// base64 with `+`, `/` and padding, the characters an encoder may escape or replace.
const PAYLOAD: &str = "user:$apr1$LEAKMARKER-secret~~~???>";
const PAYLOAD_BASE64: &str = "dXNlcjokYXByMSRMRUFLTUFSS0VSLXNlY3JldH5+fj8/Pz4=";
/// The URL-safe alphabet, without padding.
const PAYLOAD_BASE64_URL: &str = "dXNlcjokYXByMSRMRUFLTUFSS0VSLXNlY3JldH5-fj8_Pz4";
/// The base64 of the payload at the start of a longer value: its first 33 bytes encode the same.
const EMBEDDED_BASE64: &str =
    "dXNlcjokYXByMSRMRUFLTUFSS0VSLXNlY3JldH5+fj8/Pz58YW5kLXRoZS1yZXN0LW9mLWEtbG9uZ2VyLXJlY29yZA==";

/// Neither form of `err`, as it is or unescaped, holds the payload, a base64 form of it or half
/// of one, nor the token.
fn assert_no_payload(err: &PortError, case: &str) {
    let encoded = PAYLOAD_BASE64.trim_end_matches('=');
    for shown in [err.to_string(), format!("{err:?}")] {
        for text in [unescaped(&shown), shown] {
            for secret in [PAYLOAD, encoded, PAYLOAD_BASE64_URL] {
                assert!(!text.contains(secret), "{case}: payload in {text}");
                assert!(
                    !text.contains(&secret[..secret.len() / 2]),
                    "{case}: part of the payload in {text}"
                );
            }
            assert!(!text.contains(FAKE_TOKEN), "{case}: token in {text}");
        }
    }
}

fn preview_secret() -> zcd_core::ports::SecretName {
    zcd_core::ports::SecretName {
        project: project(),
        secret: "blog-preview-htpasswd".into(),
    }
}

const ADD_VERSION: &str = "/v1/projects/zcd-spike-1a2b3c/secrets/blog-preview-htpasswd:addVersion";

fn body_of(request: &Request) -> String {
    String::from_utf8_lossy(&request.body).into_owned()
}

#[tokio::test]
async fn a_secret_payload_echoed_back_is_redacted() {
    use zcd_core::ports::{SecretValue, SecretsApi};
    // The request body as sent (base64), decoded (the payload itself), JSON-escaped, without
    // padding, in the URL-safe alphabet, and the payload re-encoded at the start of a record.
    type Echo = fn(&str) -> String;
    let echoes: [(&str, Echo); 6] = [
        ("request body", |body| body.to_owned()),
        ("decoded payload", |_| PAYLOAD.to_owned()),
        ("escaped body", |body| {
            body.replace('/', "\\/").replace('=', "\\u003d")
        }),
        ("no padding", |body| body.replace('=', "")),
        ("url-safe", |body| body.replace('+', "-").replace('/', "_")),
        ("embedded", |_| format!("record {EMBEDDED_BASE64}")),
    ];
    for (what, echo) in echoes {
        for status in [400, 403, 409, 429, 500] {
            let h = Harness::start().await;
            Mock::given(method("POST"))
                .and(path(ADD_VERSION))
                .respond_with(move |request: &Request| {
                    let echoed = echo(&body_of(request));
                    // Built by hand: serde would undo the escapes of the third echo.
                    raw_json(
                        status,
                        format!(
                            r#"{{"error": {{"code": {status}, "message": "Invalid value: {}"}}}}"#,
                            echoed.replace('"', "\\\"")
                        ),
                    )
                })
                .mount(&h.server)
                .await;
            let err = zcd_gcp::SecretsRest::new(h.client.clone())
                .add_version(&preview_secret(), &SecretValue::new(PAYLOAD))
                .await
                .expect_err("error answer");
            let case = format!("{what} {status}");
            assert_no_payload(&err, &case);
            // A 409 names only the resource.
            if status != 409 {
                assert!(err.to_string().contains(REDACTED), "{case}: {err}");
            }
            // Without padding the whole value goes, not all but its last characters.
            if what == "no padding" && status != 409 {
                assert!(
                    err.to_string().contains(r#""data":"<redacted>"}"#),
                    "{case}: {err}"
                );
            }
            let requests = h.requests().await;
            assert!(
                requests.iter().any(|r| body_of(r).contains(PAYLOAD_BASE64)),
                "the payload was never sent"
            );
        }
    }

    // A proxy page quotes the request body as well.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ADD_VERSION))
        .respond_with(|request: &Request| {
            ResponseTemplate::new(502).set_body_string(format!("<pre>{}</pre>", body_of(request)))
        })
        .mount(&h.server)
        .await;
    let err = zcd_gcp::SecretsRest::new(h.client.clone())
        .add_version(&preview_secret(), &SecretValue::new(PAYLOAD))
        .await
        .expect_err("proxy page");
    assert_no_payload(&err, "proxy page");
    assert!(err.to_string().contains(REDACTED), "{err}");
}

#[tokio::test]
async fn a_2xx_answer_is_used_for_its_version_and_never_quoted() {
    use zcd_core::ports::{SecretValue, SecretsApi};
    // A short value turns up in an ordinary answer by chance: `1` as the version, `123` in the
    // secret's name. Such an answer is used as it is, never rewritten: rewritten, `versions/1`
    // of a value `1` would read as version `<redacted>`.
    for (secret_id, value, answered) in [
        ("blog-preview-htpasswd", "1", "1"),
        ("zcd-app-TEST_MAC_123", "123", "1"),
        ("blog-preview-htpasswd", "htpasswd", "7"),
    ] {
        let secret = zcd_core::ports::SecretName {
            secret: secret_id.into(),
            ..preview_secret()
        };
        let h = Harness::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/projects/zcd-spike-1a2b3c/secrets/{secret_id}:addVersion"
            )))
            .respond_with(json(
                200,
                json!({"name": format!("projects/123456789012/secrets/{secret_id}/versions/{answered}"),
                       "createTime": "2026-12-03T14:55:01.123456Z",
                       "state": "ENABLED"}),
            ))
            .expect(1)
            .mount(&h.server)
            .await;
        let version = zcd_gcp::SecretsRest::new(h.client.clone())
            .add_version(&secret, &SecretValue::new(value))
            .await
            .unwrap_or_else(|err| panic!("{value}: {err:?}"));
        assert_eq!(version.version, answered, "{value}");
        assert_eq!(version.secret, secret, "{value}");
        h.server.verify().await;
    }

    // An answer that also echoes the request body: only the version is taken from it.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ADD_VERSION))
        .respond_with(|request: &Request| {
            json(
                200,
                json!({"name": "projects/1/secrets/blog-preview-htpasswd/versions/2",
                       "echo": body_of(request)}),
            )
        })
        .mount(&h.server)
        .await;
    let version = zcd_gcp::SecretsRest::new(h.client.clone())
        .add_version(&preview_secret(), &SecretValue::new(PAYLOAD))
        .await
        .expect("the version is taken, the echo is not read");
    assert_eq!(version.version, "2");

    // Answers zcd cannot use are refused without a quote: one serde cannot decode, a name that
    // is not a version of this secret (or holds the secret), a version that is not a number.
    for answer in [
        |body: &str| json!(format!("request was {body}")),
        |body: &str| json!({"name": format!("projects/1/secrets/s/versions/{body}")}),
        |body: &str| json!({"name": format!("projects/1/secrets/blog-preview-htpasswd/versions/{body}")}),
        |body: &str| json!({"name": body}),
        |_: &str| json!({"name": "projects//secrets/blog-preview-htpasswd/versions/2"}),
        |_: &str| json!({"name": "projects/1/secrets/blog-preview-htpasswd/versions/2/extra"}),
        |_: &str| json!({"name": "projects/1/secrets/blog-preview-htpasswd/versions/123456789012345678901234"}),
        |body: &str| json!({"state": "ENABLED", "echo": body}),
    ] {
        let h = Harness::start().await;
        Mock::given(method("POST"))
            .and(path(ADD_VERSION))
            .respond_with(move |request: &Request| json(200, answer(&body_of(request))))
            .mount(&h.server)
            .await;
        let err = zcd_gcp::SecretsRest::new(h.client.clone())
            .add_version(&preview_secret(), &SecretValue::new(PAYLOAD))
            .await
            .expect_err("unusable answer");
        let PortError::Unsupported { message } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(message.contains("not quoted"), "{message}");
        assert!(
            !message.contains("projects/1"),
            "quotes the answer: {message}"
        );
        assert_no_payload(&err, "unusable 2xx");
    }

    // An ordinary answer is used as before.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ADD_VERSION))
        .respond_with(json(
            200,
            json!({"name": "projects/123456789012/secrets/blog-preview-htpasswd/versions/4",
                   "state": "ENABLED"}),
        ))
        .mount(&h.server)
        .await;
    let version = zcd_gcp::SecretsRest::new(h.client.clone())
        .add_version(&preview_secret(), &SecretValue::new(PAYLOAD))
        .await
        .expect("added");
    assert_eq!(version.version, "4");
}
