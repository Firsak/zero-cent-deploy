//! Long-running operations against the recorded Cloud Run operation JSON.

mod common;

use std::time::{Duration, Instant};

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param};
use zcd_core::ports::{Ingress, PortError, RunApi};
use zcd_gcp::LroPolicy;

use common::*;

#[tokio::test]
async fn mutation_waits_for_the_recorded_operation_and_returns_its_service() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .and(query_param("updateMask", "ingress"))
        .respond_with(json(200, pending_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
    // Two polls still running, then the recorded finished operation.
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(json(200, pending_run_operation()))
        .up_to_n_times(2)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(json(200, done_run_operation()))
        .with_priority(2)
        .mount(&h.server)
        .await;

    let service = run(&h)
        .set_ingress(&service_name(), Ingress::All)
        .await
        .expect("operation finishes");
    assert_eq!(service.name, service_name());
    assert_eq!(
        service.latest_ready_revision.as_deref(),
        Some("zcd-s4-us-00003-4ps")
    );
    let requests = h.requests().await;
    assert_eq!(requests.len(), 4, "PATCH + 3 polls");
    assert_auth_headers(&requests);
    h.server.verify().await;
}

#[tokio::test]
async fn a_stuck_operation_times_out() {
    let timeout = Duration::from_millis(150);
    let h = Harness::start_with(|builder| {
        builder.lro(LroPolicy {
            initial_interval: Duration::from_millis(5),
            max_interval: Duration::from_millis(20),
            timeout,
        })
    })
    .await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, pending_run_operation()))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(json(200, pending_run_operation()))
        .mount(&h.server)
        .await;

    let started = Instant::now();
    let err = run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect_err("never finishes");
    let elapsed = started.elapsed();
    assert!(
        matches!(&err, PortError::Unavailable { message } if message.contains("did not finish within")),
        "{err:?}"
    );
    assert!(elapsed >= timeout, "gave up after {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
    assert!(h.requests().await.len() >= 3, "polled more than once");
}

#[tokio::test]
async fn a_failed_operation_maps_its_grpc_status() {
    let h = Harness::start().await;
    let mut failed = pending_run_operation();
    failed["done"] = json!(true);
    failed["error"] = json!({
        "code": 7,
        "message": "Permission 'iam.serviceaccounts.actAs' denied on service account zcd-run@zcd-spike-1a2b3c.iam.gserviceaccount.com"
    });
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, pending_run_operation()))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(json(200, failed))
        .mount(&h.server)
        .await;
    let err = run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect_err("operation failed");
    assert!(
        matches!(&err, PortError::PermissionDenied { message } if message.contains("actAs")),
        "{err:?}"
    );
}

#[tokio::test]
async fn an_already_finished_operation_is_not_polled() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, done_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
    run(&h)
        .delete_service(&service_name())
        .await
        .expect("deleted");
    assert_eq!(h.requests().await.len(), 1);
    h.server.verify().await;
}

#[tokio::test]
async fn an_operation_name_that_leaves_the_api_root_is_never_polled() {
    // The operation name comes from the server; joined naively, these would send the bearer
    // token to another host (or another API on the same host).
    for name in [
        "//attacker.example/x",
        "https://attacker.example/x",
        "/v1/projects/p/operations/o",
    ] {
        let h = Harness::start().await;
        let mut operation = pending_run_operation();
        operation["name"] = json!(name);
        Mock::given(method("PATCH"))
            .and(path(SERVICE_PATH))
            .respond_with(json(200, operation))
            .expect(1)
            .mount(&h.server)
            .await;
        let err = run(&h)
            .set_ingress(&service_name(), Ingress::All)
            .await
            .expect_err(name);
        assert!(
            matches!(&err, PortError::InvalidArgument { message } if message.contains("leaves the API root")),
            "{name}: {err:?}"
        );
        assert_eq!(
            h.requests().await.len(),
            1,
            "{name}: only the PATCH was sent"
        );
        h.server.verify().await;
    }
}
