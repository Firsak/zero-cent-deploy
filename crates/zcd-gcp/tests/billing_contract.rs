//! `BillingRest` against Cloud Billing v1 responses.
//!
//! * `projects/{p}/billingInfo` replays the recorded `billing_project_info_get.json`.
//! * The list shapes (`billingAccounts`, `billingAccounts/{a}/projects`) and the unlinked
//!   `billingInfo` are **hand-built from the REST reference**
//!   (cloud.google.com/billing/docs/reference/rest/v1), not recorded: a recording would contain
//!   the user's real billing accounts and project list. Field names follow the reference
//!   (`billingAccounts[].{name,open,displayName,currencyCode}`, `projectBillingInfo[]`,
//!   `nextPageToken`).

mod common;

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BillingApi, BillingInfo, PortError, ProjectId,
};
use zcd_gcp::BillingRest;

use common::*;

const ACCOUNT: &str = "000000-000000-000000";

fn billing(h: &Harness) -> BillingRest {
    BillingRest::new(h.client.clone())
}

fn ks_test() -> ProjectId {
    ProjectId::parse("zcd-ks-test-5e6f70").expect("valid project id")
}

fn account() -> BillingAccountId {
    BillingAccountId(ACCOUNT.into())
}

/// `ProjectBillingInfo` entry as `billingAccounts.projects.list` returns it.
fn linked(project: &str) -> serde_json::Value {
    json!({
        "name": format!("projects/{project}/billingInfo"),
        "projectId": project,
        "billingAccountName": format!("billingAccounts/{ACCOUNT}"),
        "billingEnabled": true
    })
}

#[tokio::test]
async fn recorded_billing_info_is_parsed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/zcd-ks-test-5e6f70/billingInfo"))
        .respond_with(replay("billing_project_info_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let info = billing(&h).billing_info(&ks_test()).await.expect("info");
    assert_eq!(
        info,
        BillingInfo {
            project: ks_test(),
            account: Some(account()),
            enabled: true,
        }
    );
    h.server.verify().await;
    // The zcd project is the quota project, whatever project the call is about.
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn unlinked_project_has_no_account() {
    let h = Harness::start().await;
    // Shape from the reference: an unlinked project answers with an empty account name.
    Mock::given(method("GET"))
        .and(path("/v1/projects/zcd-spike-1a2b3c/billingInfo"))
        .respond_with(json(
            200,
            json!({
                "name": "projects/zcd-spike-1a2b3c/billingInfo",
                "projectId": "zcd-spike-1a2b3c",
                "billingAccountName": "",
                "billingEnabled": false
            }),
        ))
        .mount(&h.server)
        .await;
    assert_eq!(
        billing(&h).billing_info(&project()).await,
        Ok(BillingInfo {
            project: project(),
            account: None,
            enabled: false,
        })
    );
}

#[tokio::test]
async fn billing_info_for_another_project_is_refused() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/zcd-spike-1a2b3c/billingInfo"))
        .respond_with(replay("billing_project_info_get.json"))
        .mount(&h.server)
        .await;
    assert!(matches!(
        billing(&h).billing_info(&project()).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn link_puts_the_account_name() {
    let h = Harness::start().await;
    Mock::given(method("PUT"))
        .and(path("/v1/projects/zcd-ks-test-5e6f70/billingInfo"))
        .and(body_json(
            json!({"billingAccountName": format!("billingAccounts/{ACCOUNT}")}),
        ))
        .respond_with(replay("billing_project_info_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let info = billing(&h)
        .link_billing(&ks_test(), &account())
        .await
        .expect("linked");
    assert!(info.enabled);
    assert_eq!(info.account, Some(account()));
    h.server.verify().await;
}

#[tokio::test]
async fn billing_accounts_are_listed_across_pages() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(
            200,
            json!({
                "billingAccounts": [{
                    "name": format!("billingAccounts/{ACCOUNT}"),
                    "open": true,
                    "displayName": "Main",
                    "masterBillingAccount": "",
                    "currencyCode": "EUR",
                    "parent": "organizations/1"
                }],
                "nextPageToken": "page-2"
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    // A closed account; `open` and `currencyCode` are omitted (proto3 defaults / optional).
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts"))
        .and(query_param("pageToken", "page-2"))
        .respond_with(json(
            200,
            json!({
                "billingAccounts": [{
                    "name": "billingAccounts/111111-222222-333333",
                    "displayName": "Old trial"
                }]
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let accounts = billing(&h).list_billing_accounts().await.expect("list");
    assert_eq!(
        accounts,
        [
            BillingAccount {
                id: account(),
                display_name: "Main".into(),
                open: true,
                currency_code: "EUR".into(),
            },
            BillingAccount {
                id: BillingAccountId("111111-222222-333333".into()),
                display_name: "Old trial".into(),
                open: false,
                currency_code: String::new(),
            },
        ]
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn no_accounts_is_an_empty_list() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts"))
        .respond_with(json(200, json!({})))
        .mount(&h.server)
        .await;
    assert_eq!(billing(&h).list_billing_accounts().await, Ok(Vec::new()));
}

#[tokio::test]
async fn linked_projects_are_counted_across_pages() {
    let h = Harness::start().await;
    let projects = format!("/v1/billingAccounts/{ACCOUNT}/projects");
    Mock::given(method("GET"))
        .and(path(projects.as_str()))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(
            200,
            json!({
                "projectBillingInfo": [linked("blog-one-111111"), linked("blog-two-222222"), linked("zcd-spike-1a2b3c")],
                "nextPageToken": "page-2"
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(projects.as_str()))
        .and(query_param("pageToken", "page-2"))
        .respond_with(json(
            200,
            json!({"projectBillingInfo": [linked("other-333333"), linked("zcd-ks-test-5e6f70")]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    assert_eq!(billing(&h).count_linked_projects(&account()).await, Ok(5));
    h.server.verify().await;
}

#[tokio::test]
async fn counting_without_permission_is_permission_denied() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/billingAccounts/{ACCOUNT}/projects")))
        .respond_with(json(
            403,
            json!({"error": {
                "code": 403,
                "status": "PERMISSION_DENIED",
                "message": "The caller does not have permission"
            }}),
        ))
        .mount(&h.server)
        .await;
    assert_eq!(
        billing(&h).count_linked_projects(&account()).await,
        Err(PortError::PermissionDenied {
            message: "The caller does not have permission".into()
        })
    );
}

#[tokio::test]
async fn disabled_billing_api_in_the_quota_project_is_reported() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts"))
        .respond_with(replay("error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    assert_eq!(
        billing(&h).list_billing_accounts().await,
        Err(PortError::ServiceDisabled {
            service: "cloudbilling.googleapis.com".into(),
            project: "zcd-ks-test-5e6f70".into()
        })
    );
}

#[tokio::test]
async fn malformed_ids_are_refused() {
    let h = Harness::start().await;
    let bad = BillingAccountId("../projects".into());
    assert!(matches!(
        billing(&h).count_linked_projects(&bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(matches!(
        billing(&h).link_billing(&project(), &bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(h.requests().await.is_empty(), "nothing was sent");

    // An account name the domain cannot represent fails closed.
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts"))
        .respond_with(json(
            200,
            json!({"billingAccounts": [{"name": "organizations/1", "open": true}]}),
        ))
        .mount(&h.server)
        .await;
    assert!(matches!(
        billing(&h).list_billing_accounts().await,
        Err(PortError::Unsupported { .. })
    ));
}
