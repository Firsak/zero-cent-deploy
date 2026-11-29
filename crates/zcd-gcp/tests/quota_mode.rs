//! Contract tests of the quota-project modes of the HTTP layer: the calls of the
//! bootstrap of a fresh account (Resource Manager v3 projects search/get/create, Cloud Billing
//! getBillingInfo/updateBillingInfo and billingAccounts.list, Service Usage list/batchEnable)
//! carry **no** `x-goog-user-project` in `QuotaProject::None` mode and exactly the zcd project
//! in `QuotaProject::Project` mode; a switch on the shared client applies to every later call.
//! wiremock on 127.0.0.1 only; static fake token.

mod common;

use std::sync::Arc;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, Request};
use zcd_core::ports::{
    BillingAccountId, BillingApi, NewProject, ProjectId, ProjectsApi, ServiceUsageApi,
};
use zcd_gcp::http::QUOTA_PROJECT_HEADER;
use zcd_gcp::{BillingRest, GcpClient, ProjectsRest, QuotaProject, ServiceUsageRest};
use zcd_testkit::FAKE_TOKEN;

use common::*;

const ACCOUNT: &str = "000000-000000-000000";
const BILLING_INFO: &str = "/v1/projects/zcd-home-4f2a1c/billingInfo";

fn billing_info() -> Value {
    json!({
        "name": "projects/zcd-home-4f2a1c/billingInfo",
        "projectId": HOME,
        "billingAccountName": format!("billingAccounts/{ACCOUNT}"),
        "billingEnabled": true
    })
}

fn created() -> Value {
    synthetic_body("resourcemanager_create_done.json")
}

/// Answers for every bootstrap call.
async fn mount_bootstrap_api(h: &Harness) {
    let project = created()["response"].clone();
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .respond_with(replay_synthetic("resourcemanager_projects_search.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects/zcd-home-4f2a1c"))
        .respond_with(json(200, project))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects"))
        .respond_with(json(200, created()))
        .mount(&h.server)
        .await;
    for verb in ["GET", "PUT"] {
        Mock::given(method(verb))
            .and(path(BILLING_INFO))
            .respond_with(json(200, billing_info()))
            .mount(&h.server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts"))
        .respond_with(json(
            200,
            json!({"billingAccounts": [{
                "name": format!("billingAccounts/{ACCOUNT}"),
                "open": true,
                "displayName": "My Billing Account",
                "currencyCode": "EUR"
            }]}),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/zcd-home-4f2a1c/services"))
        .respond_with(replay_synthetic("serviceusage_services_list.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/zcd-home-4f2a1c/services:batchEnable"))
        .respond_with(replay_synthetic("serviceusage_batch_enable_done.json"))
        .mount(&h.server)
        .await;
}

/// The Resource Manager and Billing calls of `zcd init` on a fresh account, in order.
async fn search_create_link(client: &Arc<GcpClient>) {
    let projects = ProjectsRest::new(client.clone());
    let billing = BillingRest::new(client.clone());
    assert_eq!(
        billing
            .list_billing_accounts()
            .await
            .expect("accounts")
            .len(),
        1
    );
    projects
        .search_by_label("zcd-host", Some("shared"))
        .await
        .expect("search");
    projects.get_project(&home()).await.expect("get");
    projects
        .create_project(&NewProject {
            id: home(),
            display_name: "zcd home".into(),
            labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
            parent: None,
        })
        .await
        .expect("create");
    billing.billing_info(&home()).await.expect("billing info");
    billing
        .link_billing(&home(), &BillingAccountId(ACCOUNT.into()))
        .await
        .expect("link");
}

/// The Service Usage calls that enable the bootstrap APIs.
async fn enable(client: &Arc<GcpClient>) {
    let usage = ServiceUsageRest::new(client.clone());
    usage.list_enabled(&home()).await.expect("list");
    usage
        .batch_enable(&home(), &["cloudbilling.googleapis.com".to_owned()])
        .await
        .expect("enable");
}

fn quota_values(request: &Request) -> Vec<String> {
    request
        .headers
        .get_all(QUOTA_PROJECT_HEADER)
        .iter()
        .map(|value| value.to_str().expect("ascii").to_owned())
        .collect()
}

fn assert_bearer(request: &Request) {
    let authorization = request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    assert_eq!(authorization, Some(format!("Bearer {FAKE_TOKEN}").as_str()));
}

fn call(request: &Request) -> String {
    format!("{} {}", request.method, request.url.path())
}

#[tokio::test]
async fn bootstrap_calls_carry_no_quota_project() {
    let h = Harness::start_with(|builder| builder.quota_project(QuotaProject::None)).await;
    mount_bootstrap_api(&h).await;
    assert_eq!(h.client.quota_project(), QuotaProject::None);
    search_create_link(&h.client).await;
    enable(&h.client).await;
    let requests = h.requests().await;
    let calls: Vec<String> = requests.iter().map(call).collect();
    assert_eq!(
        calls,
        [
            "GET /v1/billingAccounts",
            "GET /v3/projects:search",
            "GET /v3/projects/zcd-home-4f2a1c",
            "POST /v3/projects",
            "GET /v1/projects/zcd-home-4f2a1c/billingInfo",
            "PUT /v1/projects/zcd-home-4f2a1c/billingInfo",
            "GET /v1/projects/zcd-home-4f2a1c/services",
            "POST /v1/projects/zcd-home-4f2a1c/services:batchEnable",
        ]
    );
    for request in &requests {
        assert_eq!(
            quota_values(request),
            Vec::<String>::new(),
            "{}",
            call(request)
        );
        assert_bearer(request);
    }
}

#[tokio::test]
async fn github_actions_wif_credentials_send_no_quota_project_in_any_mode() {
    let h = Harness::start_with(|builder| builder.github_actions_wif(true)).await;
    mount_bootstrap_api(&h).await;
    // The mode still says the project; only what is sent changes.
    assert_eq!(h.client.quota_project(), QuotaProject::Project(project()));
    assert_eq!(h.client.sent_quota_project(), QuotaProject::None);
    search_create_link(&h.client).await;
    h.client.set_quota_project(QuotaProject::Project(home()));
    enable(&h.client).await;
    let requests = h.requests().await;
    assert_eq!(requests.len(), 8);
    for request in &requests {
        assert_eq!(
            quota_values(request),
            Vec::<String>::new(),
            "{}",
            call(request)
        );
        assert_bearer(request);
    }
}

#[tokio::test]
async fn the_same_calls_carry_exactly_the_zcd_project_in_project_mode() {
    let h = Harness::start().await;
    mount_bootstrap_api(&h).await;
    assert_eq!(h.client.quota_project(), QuotaProject::Project(project()));
    search_create_link(&h.client).await;
    enable(&h.client).await;
    let requests = h.requests().await;
    assert_eq!(requests.len(), 8);
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn a_switch_applies_to_every_later_call_of_every_adapter() {
    let h = Harness::start_with(|builder| builder.quota_project(QuotaProject::None)).await;
    mount_bootstrap_api(&h).await;
    search_create_link(&h.client).await;
    let before = h.requests().await.len();
    // The project exists and billing is linked: bill quota to it from now on.
    h.client.set_quota_project(QuotaProject::Project(home()));
    enable(&h.client).await;
    ProjectsRest::new(h.client.clone())
        .get_project(&home())
        .await
        .expect("get");
    let requests = h.requests().await;
    assert_eq!(requests.len(), before + 3);
    for (index, request) in requests.iter().enumerate() {
        let want: Vec<String> = if index < before {
            Vec::new()
        } else {
            vec![HOME.to_owned()]
        };
        assert_eq!(quota_values(request), want, "{}", call(request));
    }
    // Back to bootstrap (a new `zcd init` run starts there).
    h.client.set_quota_project(QuotaProject::None);
    BillingRest::new(h.client.clone())
        .billing_info(&ProjectId::parse(HOME).expect("id"))
        .await
        .expect("billing info");
    let last = h.requests().await.pop().expect("request");
    assert_eq!(quota_values(&last), Vec::<String>::new());
}

#[tokio::test]
async fn a_bootstrap_builder_starts_without_a_quota_project() {
    let h = Harness::start().await;
    let client = GcpClient::bootstrap_builder(h.tokens.clone())
        .network(zcd_gcp::NetworkPolicy::Offline)
        .endpoints(zcd_gcp::Endpoints::all(&h.server.uri()).expect("uri"))
        .retry(fast_retry())
        .lro(fast_lro())
        .build()
        .expect("client");
    assert_eq!(client.quota_project(), QuotaProject::None);
    mount_bootstrap_api(&h).await;
    BillingRest::new(Arc::new(client))
        .list_billing_accounts()
        .await
        .expect("accounts");
    let requests = h.requests().await;
    assert_eq!(quota_values(&requests[0]), Vec::<String>::new());
}
