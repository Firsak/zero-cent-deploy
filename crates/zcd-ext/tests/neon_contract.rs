//! `NeonRest` against synthetic Neon API v2 answers (`zcd ls`, `zcd neon login|link`).
//!
//! wiremock on 127.0.0.1 with `NetworkPolicy::Offline`; the key is a fake and must never appear
//! anywhere but in its `Authorization` header. The answers are built from the Neon API reference
//! (assumed shapes, not recorded live).

use std::time::Duration;

use serde_json::json;
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zcd_core::ports::{NeonApi, NeonBranch, NeonPlan, NeonProject, PortError};
use zcd_ext::{NeonKey, NeonRest};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

const KEY: &str = "napi_FAKE0123456789abcdef";

fn retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
    }
}

fn neon(server: &MockServer) -> NeonRest {
    NeonRest::new(
        NeonKey::new(KEY),
        &format!("{}/api/v2", server.uri()),
        NetworkPolicy::Offline,
        retry(),
    )
    .expect("adapter")
}

fn project(id: &str, name: &str) -> serde_json::Value {
    json!({
        "id": id,
        "name": name,
        "region_id": "aws-eu-central-1",
        "platform_id": "aws",
        "pg_version": 17,
        "created_at": "2026-10-01T10:00:00Z"
    })
}

async fn requests(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.expect("recording on")
}

fn assert_key_only_in_auth_header(requests: &[Request]) {
    for request in requests {
        assert!(!request.url.as_str().contains(KEY), "{}", request.url);
        assert!(request.body.is_empty());
        assert_eq!(
            request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some(format!("Bearer {KEY}").as_str())
        );
    }
}

#[tokio::test]
async fn projects_are_listed_with_the_bearer_key() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects"))
        .and(query_param("limit", "400"))
        .and(query_param_is_missing("cursor"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [project("quiet-river-12345678", "shop-db")],
            "pagination": {"cursor": "quiet-river-12345678"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let projects = neon(&server).list_projects().await.expect("listed");
    assert_eq!(
        projects,
        [NeonProject {
            id: "quiet-river-12345678".into(),
            name: "shop-db".into(),
            region_id: "aws-eu-central-1".into(),
        }]
    );
    server.verify().await;
    assert_key_only_in_auth_header(&requests(&server).await);
}

#[tokio::test]
async fn a_full_page_follows_the_cursor() {
    let server = MockServer::start().await;
    let first: Vec<serde_json::Value> = (0..400)
        .map(|n| project(&format!("p-{n:03}"), &format!("db-{n:03}")))
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/v2/projects"))
        .and(query_param_is_missing("cursor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": first,
            "pagination": {"cursor": "p-399"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects"))
        .and(query_param("cursor", "p-399"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [project("p-400", "db-400")],
            "pagination": {"cursor": "p-400"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let projects = neon(&server).list_projects().await.expect("listed");
    assert_eq!(projects.len(), 401);
    assert_eq!(projects[400].id, "p-400");
    server.verify().await;
}

#[tokio::test]
async fn branches_report_the_default_one() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects/quiet-river-12345678/branches"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "branches": [
                {"id": "br-main-1", "name": "main", "default": true, "primary": true},
                {"id": "br-dev-2", "name": "dev", "default": false},
                {"id": "br-old-3", "name": "legacy", "primary": false}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects/old-style-1/branches"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "branches": [{"id": "br-a", "name": "main", "primary": true}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let adapter = neon(&server);
    let branches = adapter
        .list_branches("quiet-river-12345678")
        .await
        .expect("listed");
    assert_eq!(
        branches,
        [
            NeonBranch {
                id: "br-main-1".into(),
                name: "main".into(),
                is_default: true,
            },
            NeonBranch {
                id: "br-dev-2".into(),
                name: "dev".into(),
                is_default: false,
            },
            NeonBranch {
                id: "br-old-3".into(),
                name: "legacy".into(),
                is_default: false,
            },
        ]
    );
    let old = adapter.list_branches("old-style-1").await.expect("listed");
    assert!(old[0].is_default, "older answers flag it as primary");
    assert!(matches!(
        adapter.list_branches("../projects").await,
        Err(PortError::InvalidArgument { .. })
    ));
    server.verify().await;
    assert_key_only_in_auth_header(&requests(&server).await);
}

#[tokio::test]
async fn refusals_map_to_typed_errors_without_the_key() {
    for (status, expect) in [
        (401, "unauthenticated"),
        (403, "denied"),
        (404, "not-found"),
        (429, "quota"),
        (503, "unavailable"),
        (418, "unsupported"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/projects"))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(json!({"code": "x", "message": format!("echo {KEY}")})),
            )
            .mount(&server)
            .await;
        let err = neon(&server).list_projects().await.expect_err("refused");
        let kind = match &err {
            PortError::Unauthenticated { .. } => "unauthenticated",
            PortError::PermissionDenied { .. } => "denied",
            PortError::NotFound { .. } => "not-found",
            PortError::QuotaExceeded { .. } => "quota",
            PortError::Unavailable { .. } => "unavailable",
            PortError::Unsupported { .. } => "unsupported",
            other => panic!("{status}: unexpected {other:?}"),
        };
        assert_eq!(kind, expect, "{status}");
        assert!(!err.to_string().contains(KEY), "{status}: {err}");
        assert!(!format!("{err:?}").contains(KEY), "{status}");
        // Transient answers were retried, the others sent once.
        let sent = requests(&server).await.len();
        let retried = matches!(status, 429 | 503);
        assert_eq!(sent, if retried { 3 } else { 1 }, "{status}");
    }
}

#[tokio::test]
async fn an_undecodable_answer_is_unsupported() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": [{"id": 7}]})))
        .mount(&server)
        .await;
    assert!(matches!(
        neon(&server).list_projects().await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn offline_refuses_the_real_api_before_any_request() {
    let adapter = NeonRest::production(NeonKey::new(KEY), NetworkPolicy::Offline).expect("adapter");
    assert_eq!(
        adapter.list_projects().await,
        Err(PortError::Offline {
            host: "console.neon.tech".into()
        })
    );
    assert!(matches!(
        adapter.list_branches("quiet-river-12345678").await,
        Err(PortError::Offline { .. })
    ));
}

/// A connection string Neon hands out in these tests (made up; never printed by zcd).
const URI: &str = "postgresql://neondb_owner:npg_FAKEPASS42@ep-fake-1.eu-central-1.aws.neon.tech/neondb?sslmode=require";

async fn mount_databases(server: &MockServer, branch: &str, databases: serde_json::Value) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v2/projects/quiet-river-12345678/branches/{branch}/databases"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "databases": databases })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_connection_string_names_the_only_database_and_its_owner() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects/quiet-river-12345678/branches"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "branches": [
                {"id": "br-dev-2", "name": "dev", "default": false},
                {"id": "br-main-1", "name": "main", "default": true}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_databases(
        &server,
        "br-main-1",
        json!([{"id": 1, "branch_id": "br-main-1", "name": "neondb", "owner_name": "neondb_owner"}]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects/quiet-river-12345678/connection_uri"))
        .and(query_param("branch_id", "br-main-1"))
        .and(query_param("database_name", "neondb"))
        .and(query_param("role_name", "neondb_owner"))
        .and(query_param("pooled", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "uri": URI })))
        .expect(2)
        .mount(&server)
        .await;
    let adapter = neon(&server);
    // Without a branch: the default one.
    let uri = adapter
        .connection_uri("quiet-river-12345678", None)
        .await
        .expect("default branch");
    assert_eq!(uri.expose(), URI.as_bytes());
    assert!(!format!("{uri:?}").contains("FAKEPASS"));
    let uri = adapter
        .connection_uri("quiet-river-12345678", Some("br-main-1"))
        .await
        .expect("named branch");
    assert_eq!(uri.expose(), URI.as_bytes());
    assert!(matches!(
        adapter
            .connection_uri("quiet-river-12345678", Some("../x"))
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    server.verify().await;
    assert_key_only_in_auth_header(&requests(&server).await);
}

#[tokio::test]
async fn a_branch_without_exactly_one_database_is_refused() {
    let server = MockServer::start().await;
    mount_databases(&server, "br-empty", json!([])).await;
    mount_databases(
        &server,
        "br-two",
        json!([
            {"name": "shop", "owner_name": "a"},
            {"name": "neondb", "owner_name": "neondb_owner"}
        ]),
    )
    .await;
    let adapter = neon(&server);
    let err = adapter
        .connection_uri("quiet-river-12345678", Some("br-empty"))
        .await
        .expect_err("no database");
    assert!(err.to_string().contains("has no database"), "{err}");
    let err = adapter
        .connection_uri("quiet-river-12345678", Some("br-two"))
        .await
        .expect_err("two databases");
    assert!(
        err.to_string().contains("has 2 databases (neondb, shop)"),
        "{err}"
    );
    // No connection string was asked for.
    assert!(
        requests(&server)
            .await
            .iter()
            .all(|request| !request.url.path().ends_with("/connection_uri"))
    );
}

#[tokio::test]
async fn an_unusable_connection_answer_reports_nothing_of_it() {
    let server = MockServer::start().await;
    mount_databases(
        &server,
        "br-main-1",
        json!([{"name": "neondb", "owner_name": "neondb_owner"}]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/projects/quiet-river-12345678/connection_uri"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "uri": ["npg_FAKEPASS42"] })),
        )
        .mount(&server)
        .await;
    let err = neon(&server)
        .connection_uri("quiet-river-12345678", Some("br-main-1"))
        .await
        .expect_err("unusable");
    assert!(matches!(err, PortError::Unsupported { .. }));
    assert!(!err.to_string().contains("FAKEPASS"), "{err}");
    assert!(!format!("{err:?}").contains("FAKEPASS"));
}

#[tokio::test]
async fn offline_refuses_the_connection_string_before_any_request() {
    let adapter = NeonRest::production(NeonKey::new(KEY), NetworkPolicy::Offline).expect("adapter");
    assert!(matches!(
        adapter
            .connection_uri("quiet-river-12345678", Some("br-main-1"))
            .await,
        Err(PortError::Offline { .. })
    ));
}

/// `GET projects/{id}` answering the project of `org_id`.
async fn mount_project_org(server: &MockServer, org_id: Option<&str>) {
    let mut body = project("quiet-river-12345678", "shop-db");
    if let Some(org_id) = org_id {
        body["org_id"] = json!(org_id);
    }
    Mock::given(method("GET"))
        .and(path("/api/v2/projects/quiet-river-12345678"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"project": body})))
        .mount(server)
        .await;
}

const SPENDING_LIMIT: &str =
    "/api/v2/organizations/org-cool-darkness-12345678/billing/spending_limit";

#[tokio::test]
async fn a_spending_limit_answer_means_a_paid_plan() {
    let server = MockServer::start().await;
    mount_project_org(&server, Some("org-cool-darkness-12345678")).await;
    Mock::given(method("GET"))
        .and(path(SPENDING_LIMIT))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"spending_limit_cents": null})),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        neon(&server).spending_limit("quiet-river-12345678").await,
        Ok(NeonPlan::Paid)
    );
    assert_key_only_in_auth_header(&requests(&server).await);
}

#[tokio::test]
async fn a_422_for_the_spending_limit_means_the_free_plan() {
    let server = MockServer::start().await;
    mount_project_org(&server, Some("org-cool-darkness-12345678")).await;
    Mock::given(method("GET"))
        .and(path(SPENDING_LIMIT))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "code": "",
            "message": "spending limits are available on Launch and Scale plans only"
        })))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        neon(&server).spending_limit("quiet-river-12345678").await,
        Ok(NeonPlan::Free)
    );
}

#[tokio::test]
async fn the_plan_is_not_guessed_without_an_organization_or_a_readable_answer() {
    let server = MockServer::start().await;
    mount_project_org(&server, None).await;
    let err = neon(&server)
        .spending_limit("quiet-river-12345678")
        .await
        .expect_err("no organization");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");

    let server = MockServer::start().await;
    mount_project_org(&server, Some("org-cool-darkness-12345678")).await;
    Mock::given(method("GET"))
        .and(path(SPENDING_LIMIT))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>proxy</html>"))
        .mount(&server)
        .await;
    assert!(matches!(
        neon(&server).spending_limit("quiet-river-12345678").await,
        Err(PortError::Unsupported { .. })
    ));

    let server = MockServer::start().await;
    mount_project_org(&server, Some("org-cool-darkness-12345678")).await;
    Mock::given(method("GET"))
        .and(path(SPENDING_LIMIT))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    assert!(matches!(
        neon(&server).spending_limit("quiet-river-12345678").await,
        Err(PortError::PermissionDenied { .. })
    ));
    assert!(
        neon(&server)
            .spending_limit("../x")
            .await
            .is_err_and(|err| matches!(err, PortError::InvalidArgument { .. }))
    );
}
