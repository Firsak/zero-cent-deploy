//! `ServiceUsageRest` against synthetic Service Usage v1 responses: state reads, the
//! enabled listing, `batchEnable` as a long-running operation in batches of 20, and the
//! refusal of the scanning APIs before any request.

mod common;

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use zcd_core::ports::{PortError, ServiceState, ServiceUsageApi};
use zcd_gcp::ServiceUsageRest;

use common::*;

const SERVICES: &str = "/v1/projects/zcd-home-4f2a1c/services";
const BATCH_ENABLE: &str = "/v1/projects/zcd-home-4f2a1c/services:batchEnable";

fn usage(h: &Harness) -> ServiceUsageRest {
    ServiceUsageRest::new(h.client.clone())
}

fn names(services: &[&str]) -> Vec<String> {
    services.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test]
async fn service_state_is_read_per_api() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SERVICES}/run.googleapis.com")))
        .respond_with(replay_synthetic("serviceusage_service_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let mut disabled = synthetic_body("serviceusage_service_get.json");
    disabled["state"] = json!("DISABLED");
    Mock::given(method("GET"))
        .and(path(format!("{SERVICES}/pubsub.googleapis.com")))
        .respond_with(json(200, disabled))
        .mount(&h.server)
        .await;
    let api = usage(&h);
    assert_eq!(
        api.service_state(&home(), "run.googleapis.com").await,
        Ok(ServiceState::Enabled)
    );
    assert_eq!(
        api.service_state(&home(), "pubsub.googleapis.com").await,
        Ok(ServiceState::Disabled)
    );
    h.server.verify().await;
    // The quota project is the zcd project, not the project the call is about.
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn enabled_apis_are_listed_across_pages() {
    let h = Harness::start().await;
    let mut first = synthetic_body("serviceusage_services_list.json");
    first["nextPageToken"] = json!("page-2");
    Mock::given(method("GET"))
        .and(path(SERVICES))
        .and(query_param("filter", "state:ENABLED"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(200, first))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SERVICES))
        .and(query_param("pageToken", "page-2"))
        .respond_with(json(
            200,
            json!({"services": [{
                "name": "projects/100000000042/services/artifactregistry.googleapis.com",
                "state": "ENABLED"
            }]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let enabled = usage(&h).list_enabled(&home()).await.expect("list");
    assert_eq!(
        enabled.into_iter().collect::<Vec<_>>(),
        [
            "artifactregistry.googleapis.com",
            "run.googleapis.com",
            "storage.googleapis.com"
        ]
    );
    h.server.verify().await;
}

#[tokio::test]
async fn batch_enable_posts_service_ids_and_waits_for_the_operation() {
    let h = Harness::start().await;
    let done = synthetic_body("serviceusage_batch_enable_done.json");
    let op_name = done["name"].as_str().expect("name").to_owned();
    Mock::given(method("POST"))
        .and(path(BATCH_ENABLE))
        .and(body_json(
            json!({"serviceIds": ["pubsub.googleapis.com", "logging.googleapis.com"]}),
        ))
        .respond_with(json(200, json!({ "name": op_name })))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/{op_name}")))
        .respond_with(json(200, done))
        .expect(1)
        .mount(&h.server)
        .await;
    usage(&h)
        .batch_enable(
            &home(),
            &names(&["pubsub.googleapis.com", "logging.googleapis.com"]),
        )
        .await
        .expect("enabled");
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn batch_enable_sends_at_most_20_services_per_call() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(BATCH_ENABLE))
        .respond_with(replay_synthetic("serviceusage_batch_enable_done.json"))
        .expect(2)
        .mount(&h.server)
        .await;
    let many: Vec<String> = (0..25).map(|i| format!("api{i}.googleapis.com")).collect();
    usage(&h)
        .batch_enable(&home(), &many)
        .await
        .expect("enabled");
    h.server.verify().await;
    let sizes: Vec<usize> = h
        .requests()
        .await
        .iter()
        .map(|r| {
            r.body_json::<serde_json::Value>().expect("body")["serviceIds"]
                .as_array()
                .expect("ids")
                .len()
        })
        .collect();
    assert_eq!(sizes, [20, 5]);
}

#[tokio::test]
async fn scanning_apis_are_refused_before_any_request() {
    let h = Harness::start().await;
    for forbidden in [
        "containerscanning.googleapis.com",
        "ondemandscanning.googleapis.com",
    ] {
        // Even as the last of many: no earlier batch may be sent either.
        let mut services: Vec<String> = (0..21).map(|i| format!("api{i}.googleapis.com")).collect();
        services.push(forbidden.into());
        let result = usage(&h).batch_enable(&home(), &services).await;
        assert!(
            matches!(&result, Err(PortError::Forbidden { message }) if message.contains(forbidden)),
            "{result:?}"
        );
    }
    assert!(h.requests().await.is_empty(), "nothing was sent");
}

#[tokio::test]
async fn per_service_failures_fail_the_call() {
    let h = Harness::start().await;
    let mut done = synthetic_body("serviceusage_batch_enable_done.json");
    done["response"]["failures"] = json!([{
        "serviceId": "firebase.googleapis.com",
        "errorMessage": "Billing must be enabled"
    }]);
    Mock::given(method("POST"))
        .and(path(BATCH_ENABLE))
        .respond_with(json(200, done))
        .mount(&h.server)
        .await;
    let result = usage(&h)
        .batch_enable(&home(), &names(&["firebase.googleapis.com"]))
        .await;
    assert!(
        matches!(&result, Err(PortError::FailedPrecondition { message })
            if message.contains("firebase.googleapis.com: Billing must be enabled")),
        "{result:?}"
    );
}

#[tokio::test]
async fn rate_limits_are_retried_and_a_disabled_api_is_typed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SERVICES}/run.googleapis.com")))
        .respond_with(replay_synthetic("error_429.json"))
        .up_to_n_times(2)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SERVICES}/run.googleapis.com")))
        .respond_with(replay_synthetic("serviceusage_service_get.json"))
        .mount(&h.server)
        .await;
    assert_eq!(
        usage(&h).service_state(&home(), "run.googleapis.com").await,
        Ok(ServiceState::Enabled)
    );
    assert_eq!(h.requests().await.len(), 3);

    let mut disabled = synthetic_body("budgets_error_403_service_disabled.json");
    disabled["error"]["details"][0]["metadata"]["service"] = json!("serviceusage.googleapis.com");
    Mock::given(method("GET"))
        .and(path(SERVICES))
        .respond_with(json(403, disabled))
        .mount(&h.server)
        .await;
    assert_eq!(
        usage(&h).list_enabled(&home()).await,
        Err(PortError::ServiceDisabled {
            service: "serviceusage.googleapis.com".into(),
            project: PROJECT.into(),
        })
    );
}
