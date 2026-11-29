//! `GitHubRest` against synthetic GitHub REST answers (`zcd ci --set-github-token`).
//!
//! wiremock on 127.0.0.1 with `NetworkPolicy::Offline`; the token is a fake and must never
//! appear anywhere but in its `Authorization` header.

use std::time::Duration;

use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zcd_core::ports::{GitHubApi, PortError, SecretValue, WorkflowPresence};
use zcd_ext::GitHubRest;
use zcd_gcp::{NetworkPolicy, RetryPolicy};

const TOKEN: &str = "github_pat_11FAKE0123456789";
const REPO: &str = "/repos/Firsak/blog";
const WORKFLOW: &str = "/repos/Firsak/blog/actions/workflows/zcd-deploy.yml";

fn github(server: &MockServer) -> GitHubRest {
    GitHubRest::new(
        &server.uri(),
        NetworkPolicy::Offline,
        RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
        },
    )
    .expect("adapter")
}

fn token() -> SecretValue {
    SecretValue::new(TOKEN)
}

fn repository() -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({"id": 2002, "full_name": "Firsak/blog", "private": true}))
        .insert_header(
            "github-authentication-token-expiration",
            "2027-02-10 00:00:00 UTC",
        )
}

async fn requests(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.expect("recording on")
}

#[tokio::test]
async fn a_good_token_reports_the_repository_expiry_and_workflow() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(REPO))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(header("accept", "application/vnd.github+json"))
        .and(header("x-github-api-version", "2022-11-28"))
        .respond_with(repository())
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(WORKFLOW))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 7, "state": "active"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/repos"))
        .and(query_param("visibility", "private"))
        .and(query_param("per_page", "2"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([{"full_name": "Firsak/blog"}])),
        )
        .expect(1)
        .mount(&server)
        .await;
    let check = github(&server)
        .check_dispatch_token(&token(), "Firsak/blog", "zcd-deploy.yml")
        .await
        .expect("checked");
    assert_eq!(check.full_name, "Firsak/blog");
    assert_eq!(check.expires.as_deref(), Some("2027-02-10"));
    assert_eq!(check.workflow, WorkflowPresence::Found);
    assert_eq!(check.oauth_scopes, None);
    assert_eq!(check.other_private_repositories, Some(0));
    server.verify().await;
    for request in requests(&server).await {
        assert!(!request.url.as_str().contains(TOKEN));
        assert!(request.body.is_empty());
    }
}

#[tokio::test]
async fn a_missing_workflow_is_reported_not_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(REPO))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"full_name": "Firsak/blog"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(WORKFLOW))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"message": "Not Found"})))
        .expect(1)
        .mount(&server)
        .await;
    let check = github(&server)
        .check_dispatch_token(&token(), "Firsak/blog", "zcd-deploy.yml")
        .await
        .expect("checked");
    assert_eq!(check.workflow, WorkflowPresence::Missing);
    assert_eq!(check.expires, None);
    server.verify().await;
}

#[tokio::test]
async fn refusals_map_to_typed_errors_without_the_token() {
    for (status, repo_ok, expect) in [
        (401, false, "unauthenticated"),
        (404, false, "not-found"),
        (403, true, "denied"),
        (503, false, "unavailable"),
    ] {
        let server = MockServer::start().await;
        let refusal =
            ResponseTemplate::new(status).set_body_json(json!({"message": format!("bad {TOKEN}")}));
        if repo_ok {
            Mock::given(method("GET"))
                .and(path(REPO))
                .respond_with(repository())
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(WORKFLOW))
                .respond_with(refusal)
                .mount(&server)
                .await;
        } else {
            Mock::given(method("GET"))
                .and(path(REPO))
                .respond_with(refusal)
                .mount(&server)
                .await;
        }
        let result = github(&server)
            .check_dispatch_token(&token(), "Firsak/blog", "zcd-deploy.yml")
            .await;
        let got = match &result {
            Err(PortError::Unauthenticated { .. }) => "unauthenticated",
            Err(PortError::NotFound { .. }) => "not-found",
            Err(PortError::PermissionDenied { .. }) => "denied",
            Err(PortError::Unavailable { .. }) => "unavailable",
            _ => "other",
        };
        assert_eq!(got, expect, "{status}: {result:?}");
        assert!(!format!("{result:?}").contains(TOKEN), "{status}");
        if status == 503 {
            // GETs are retried.
            assert_eq!(requests(&server).await.len(), 3);
        }
    }
}

#[tokio::test]
async fn offline_and_bad_names_send_nothing() {
    let adapter = GitHubRest::new(
        "https://api.github.com/",
        NetworkPolicy::Offline,
        RetryPolicy::default(),
    )
    .expect("adapter");
    assert!(matches!(
        adapter
            .check_dispatch_token(&token(), "Firsak/blog", "zcd-deploy.yml")
            .await,
        Err(PortError::Offline { .. })
    ));
    let server = MockServer::start().await;
    for (slug, workflow) in [
        ("Firsak/../x", "zcd-deploy.yml"),
        ("Firsak/blog", "../x.yml"),
    ] {
        assert!(matches!(
            github(&server)
                .check_dispatch_token(&token(), slug, workflow)
                .await,
            Err(PortError::InvalidArgument { .. })
        ));
    }
    assert!(requests(&server).await.is_empty());
}

#[tokio::test]
async fn oauth_scopes_and_the_repository_count_are_passed_on() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(REPO))
        .respond_with(repository().insert_header("x-oauth-scopes", "repo, workflow"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(WORKFLOW))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 7})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/repos"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"full_name": "firsak/BLOG"}, {"full_name": "Firsak/x"}])),
        )
        .mount(&server)
        .await;
    let check = github(&server)
        .check_dispatch_token(&token(), "Firsak/blog", "zcd-deploy.yml")
        .await
        .expect("checked");
    assert_eq!(check.oauth_scopes.as_deref(), Some("repo, workflow"));
    assert_eq!(check.other_private_repositories, Some(1));

    // The repository count is only a hint: its failure is no answer, not an error.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(REPO))
        .respond_with(repository())
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(WORKFLOW))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 7})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/repos"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"message": "no"})))
        .mount(&server)
        .await;
    let check = github(&server)
        .check_dispatch_token(&token(), "Firsak/blog", "zcd-deploy.yml")
        .await
        .expect("checked");
    assert_eq!(check.other_private_repositories, None);
    assert_eq!(check.oauth_scopes, None);
}
