//! `DockerHubRegistry` against synthetic Docker Hub answers (the image copy of
//! `zcd postgres init`).
//!
//! wiremock on 127.0.0.1 with `NetworkPolicy::Offline`. The answers follow Docker's registry
//! token and manifest documentation (assumed shapes, not recorded live): an anonymous pull token,
//! then a HEAD of the manifest whose `Docker-Content-Digest` header is the digest.

use std::time::Duration;

use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zcd_core::ports::{ImageRegistry, PortError, PublicImage};
use zcd_ext::DockerHubRegistry;
use zcd_gcp::{NetworkPolicy, RetryPolicy};

const TOKEN: &str = "FAKE-anonymous-pull-token";
const MANIFEST: &str = "/v2/library/postgres/manifests/17-alpine";

fn digest() -> String {
    format!("sha256:{}", "1a".repeat(32))
}

fn postgres() -> PublicImage {
    PublicImage {
        registry: "docker.io".into(),
        repository: "library/postgres".into(),
        tag: "17-alpine".into(),
    }
}

fn hub(server: &MockServer) -> DockerHubRegistry {
    DockerHubRegistry::new(
        &format!("{}/auth", server.uri()),
        &format!("{}/registry", server.uri()),
        NetworkPolicy::Offline,
        RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
        },
    )
    .expect("adapter")
}

async fn mount_token(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .and(query_param("service", "registry.docker.io"))
        .and(query_param("scope", "repository:library/postgres:pull"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": TOKEN,
            "access_token": TOKEN,
            "expires_in": 300,
            "issued_at": "2026-11-13T10:00:00Z",
        })))
        .expect(1)
        .mount(server)
        .await;
}

async fn requests(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.expect("recording on")
}

#[tokio::test]
async fn the_digest_is_the_content_digest_header_of_a_head_with_the_pull_token() {
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("HEAD"))
        .and(path(format!("/registry{MANIFEST}")))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("docker-content-digest", digest().as_str())
                .insert_header("content-type", "application/vnd.oci.image.index.v1+json"),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(hub(&server).tag_digest(&postgres()).await, Ok(digest()));
    let sent = requests(&server).await;
    let head = sent
        .iter()
        .find(|request| request.method.as_str() == "HEAD")
        .expect("a HEAD");
    let accept = head
        .headers
        .get("accept")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        accept.contains("application/vnd.oci.image.index.v1+json")
            && accept.contains("application/vnd.docker.distribution.manifest.list.v2+json"),
        "the multi-platform digest, not one platform's: {accept}"
    );
    for request in &sent {
        assert!(!request.url.as_str().contains(TOKEN), "{}", request.url);
    }
    server.verify().await;
}

#[tokio::test]
async fn a_missing_tag_a_rate_limit_and_an_answer_without_digest_are_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token": TOKEN})))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/registry{MANIFEST}")))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let missing = hub(&server).tag_digest(&postgres()).await;
    assert!(
        matches!(missing, Err(PortError::NotFound { .. })),
        "{missing:?}"
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token": TOKEN})))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/registry{MANIFEST}")))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;
    let limited = hub(&server).tag_digest(&postgres()).await;
    assert!(
        matches!(limited, Err(PortError::QuotaExceeded { .. })),
        "{limited:?}"
    );
    let heads = requests(&server)
        .await
        .iter()
        .filter(|request| request.method.as_str() == "HEAD")
        .count();
    assert_eq!(heads, 3, "429 is retried up to the policy's attempts");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token": TOKEN})))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/registry{MANIFEST}")))
        .respond_with(
            ResponseTemplate::new(200).insert_header("docker-content-digest", "sha256:short"),
        )
        .mount(&server)
        .await;
    let unpinned = hub(&server).tag_digest(&postgres()).await;
    assert!(
        matches!(&unpinned, Err(PortError::Unsupported { message }) if message.contains("no sha256 digest")),
        "{unpinned:?}"
    );
}

#[tokio::test]
async fn a_refused_token_stops_before_the_manifest() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let refused = hub(&server).tag_digest(&postgres()).await;
    assert!(
        matches!(refused, Err(PortError::PermissionDenied { .. })),
        "{refused:?}"
    );
    assert!(
        requests(&server)
            .await
            .iter()
            .all(|request| request.method.as_str() != "HEAD")
    );
}

#[tokio::test]
async fn offline_other_registries_and_odd_names_are_refused_before_any_request() {
    let offline = DockerHubRegistry::new(
        zcd_ext::docker_hub::DOCKER_HUB_AUTH,
        zcd_ext::docker_hub::DOCKER_HUB_REGISTRY,
        NetworkPolicy::Offline,
        RetryPolicy::default(),
    )
    .expect("adapter");
    let result = offline.tag_digest(&postgres()).await;
    assert!(
        matches!(result, Err(PortError::Offline { .. })),
        "{result:?}"
    );

    let server = MockServer::start().await;
    let ghcr = PublicImage {
        registry: "ghcr.io".into(),
        ..postgres()
    };
    assert!(matches!(
        hub(&server).tag_digest(&ghcr).await,
        Err(PortError::InvalidArgument { .. })
    ));
    for (repository, tag) in [
        ("library/../secret", "17-alpine"),
        ("library/postgres", "17/../../x"),
        ("Library/Postgres", "17-alpine"),
        ("library/postgres", ""),
    ] {
        let odd = PublicImage {
            registry: "docker.io".into(),
            repository: repository.into(),
            tag: tag.into(),
        };
        let result = hub(&server).tag_digest(&odd).await;
        assert!(
            matches!(result, Err(PortError::InvalidArgument { .. })),
            "{repository}:{tag} {result:?}"
        );
    }
    assert!(requests(&server).await.is_empty());
}
