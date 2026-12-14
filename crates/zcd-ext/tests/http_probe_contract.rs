//! `ReqwestProbe` against a local mock server: status and headers come back as they
//! are, redirects are not followed, basic auth is sent, and `ZCD_OFFLINE` refuses remote hosts
//! before any connection.

use std::time::Duration;

use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zcd_core::ports::{HttpProbe, HttpProbeRequest, PortError, SecretValue};
use zcd_ext::ReqwestProbe;
use zcd_gcp::NetworkPolicy;

fn probe() -> ReqwestProbe {
    ReqwestProbe::new(NetworkPolicy::Offline, Duration::from_secs(5)).expect("probe")
}

fn get(url: String) -> HttpProbeRequest {
    HttpProbeRequest {
        url,
        basic_auth: None,
    }
}

#[tokio::test]
async fn status_and_lower_case_headers_are_reported_without_following_redirects() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/blog/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "public, max-age=300")
                .insert_header("X-Robots-Tag", "noindex"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/blog"))
        .respond_with(ResponseTemplate::new(301).insert_header("Location", "/blog/"))
        .expect(1)
        .mount(&server)
        .await;
    let api = probe();
    let ok = api
        .get(&get(format!("{}/blog/", server.uri())))
        .await
        .expect("probe");
    assert_eq!(ok.status, 200);
    assert_eq!(ok.headers["cache-control"], "public, max-age=300");
    assert_eq!(ok.headers["x-robots-tag"], "noindex");
    let moved = api
        .get(&get(format!("{}/blog", server.uri())))
        .await
        .expect("probe");
    assert_eq!(moved.status, 301);
    assert_eq!(moved.headers["location"], "/blog/");
    server.verify().await;
}

#[tokio::test]
async fn basic_auth_is_sent_only_when_given() {
    let server = MockServer::start().await;
    // "preview:s3cret" in base64.
    Mock::given(method("GET"))
        .and(header("authorization", "Basic cHJldmlldzpzM2NyZXQ="))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let api = probe();
    let anonymous = api.get(&get(server.uri())).await.expect("probe");
    assert_eq!(anonymous.status, 401);
    let request = HttpProbeRequest {
        url: server.uri(),
        basic_auth: Some(("preview".into(), SecretValue::new("s3cret"))),
    };
    assert!(!format!("{request:?}").contains("s3cret"));
    assert_eq!(api.get(&request).await.expect("probe").status, 200);
    server.verify().await;
}

#[tokio::test]
async fn offline_mode_and_bad_urls_are_refused_before_any_connection() {
    let api = probe();
    assert_eq!(
        api.get(&get("https://zcd-home-4f2a1c.web.app/blog/".into()))
            .await,
        Err(PortError::Offline {
            host: "zcd-home-4f2a1c.web.app".into()
        })
    );
    for bad in ["not a url", "file:///etc/passwd"] {
        assert!(
            matches!(
                api.get(&get(bad.into())).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn a_bearer_token_is_sent_and_never_echoed_back() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .and(header("authorization", "Bearer id-token-123"))
        .respond_with(ResponseTemplate::new(200).insert_header("x-echo", "seen id-token-123"))
        .expect(1)
        .mount(&server)
        .await;
    let token = SecretValue::new(b"id-token-123".to_vec());
    let answer = probe()
        .get_with_bearer(&format!("{}/health", server.uri()), &token)
        .await
        .expect("probe");
    assert_eq!(answer.status, 200);
    assert!(!answer.headers["x-echo"].contains("id-token-123"));
    server.verify().await;
}

#[tokio::test]
async fn a_bearer_token_never_goes_over_plain_http_to_another_host() {
    let token = SecretValue::new(b"id-token-123".to_vec());
    let err = ReqwestProbe::new(NetworkPolicy::Online, Duration::from_secs(5))
        .expect("probe")
        .get_with_bearer("http://example.com/health", &token)
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::InvalidArgument { .. }), "{err:?}");
}
