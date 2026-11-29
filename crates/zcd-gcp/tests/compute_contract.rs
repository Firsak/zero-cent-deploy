//! `ComputeRest` against Compute Engine v1 responses (`zcd revive` starts VMs).
//!
//! The fixtures are **synthetic**, hand-built from the REST reference
//! (cloud.google.com/compute/docs/reference/rest/v1): `instances.aggregatedList` (two pages, a
//! zone with only a `warning`), the zonal `compute#operation` of `instances.start` (running,
//! done, failed), 403 `SERVICE_DISABLED`, and `instances.get` / `instances.setLabels` with the
//! `labelFingerprint` (a stale one answers 412). No zcd project has VMs to record from yet.

mod common;

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use zcd_core::ports::{ComputeApi, Instance, InstanceName, InstanceStatus, PortError};
use zcd_gcp::ComputeRest;

use common::*;

const AGGREGATED: &str = "/compute/v1/projects/zcd-home-4f2a1c/aggregated/instances";
const START: &str =
    "/compute/v1/projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro/start";
const OPERATION: &str = "/compute/v1/projects/zcd-home-4f2a1c/zones/us-central1-a/operations/\
                         operation-1794830400000-5f1a2b3c4d5e6-7f8a9b0c-1d2e3f4a";

fn compute(h: &Harness) -> ComputeRest {
    ComputeRest::with_root(h.client.clone(), &h.server.uri()).expect("mock root")
}

fn instance(zone: &str, name: &str) -> InstanceName {
    InstanceName {
        project: home(),
        zone: zone.into(),
        instance: name.into(),
    }
}

#[tokio::test]
async fn aggregated_list_reads_every_page_and_zone() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(AGGREGATED))
        .and(query_param("returnPartialSuccess", "true"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("compute_instances_aggregated.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(AGGREGATED))
        .and(query_param("pageToken", "page-2"))
        .respond_with(replay_synthetic("compute_instances_aggregated_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let mut listed = compute(&h).list_instances(&home()).await.expect("listed");
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        listed,
        vec![
            Instance {
                name: instance("europe-west1-b", "batch"),
                status: InstanceStatus::Stopping,
                external_access: false,
                external_ips: Vec::new(),
                machine_type: String::new(),
                labels: Default::default(),
                tags: Vec::new(),
                service_accounts: Vec::new(),
                network_interfaces: Vec::new(),
                disks: Vec::new(),
                deletion_protection: false,
                metadata: Default::default(),
                last_start: None,
            },
            Instance {
                name: instance("us-central1-a", "pg-micro"),
                status: InstanceStatus::Terminated,
                external_access: false,
                external_ips: Vec::new(),
                machine_type: "e2-micro".into(),
                labels: [("zcd-app".to_owned(), "notes-api".to_owned())].into(),
                tags: Vec::new(),
                service_accounts: Vec::new(),
                network_interfaces: Vec::new(),
                disks: Vec::new(),
                deletion_protection: false,
                metadata: Default::default(),
                last_start: None,
            },
            Instance {
                name: instance("us-central1-a", "web-1"),
                status: InstanceStatus::Running,
                external_access: false,
                external_ips: Vec::new(),
                machine_type: "e2-micro".into(),
                labels: Default::default(),
                tags: Vec::new(),
                service_accounts: Vec::new(),
                network_interfaces: Vec::new(),
                disks: Vec::new(),
                deletion_protection: false,
                metadata: Default::default(),
                // 2026-11-14T09:00:00.123Z: the offset is applied.
                last_start: Some(
                    std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_794_646_800_123)
                ),
            },
        ]
    );
    assert_eq!(
        listed[1].name.to_string(),
        "projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro",
        "the key the kill-switch state uses for VMs"
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn compute_api_disabled_means_no_vms() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(AGGREGATED))
        .respond_with(replay_synthetic("compute_error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    assert_eq!(compute(&h).list_instances(&home()).await, Ok(Vec::new()));
}

#[tokio::test]
async fn unreachable_zones_fail_the_listing() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(AGGREGATED))
        .respond_with(json(
            200,
            json!({"items": {}, "unreachables": ["zones/us-central1-a"]}),
        ))
        .mount(&h.server)
        .await;
    let result = compute(&h).list_instances(&home()).await;
    assert!(
        matches!(&result, Err(PortError::Unavailable { message }) if message.contains("zones/us-central1-a")),
        "{result:?}"
    );
}

#[tokio::test]
async fn start_posts_and_waits_for_the_zonal_operation() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(START))
        .and(body_json(json!({})))
        .respond_with(replay_synthetic("compute_operation_start_running.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(OPERATION))
        .respond_with(replay_synthetic("compute_operation_start_running.json"))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(OPERATION))
        .respond_with(replay_synthetic("compute_operation_start_done.json"))
        .mount(&h.server)
        .await;
    compute(&h)
        .start_instance(&instance("us-central1-a", "pg-micro"))
        .await
        .expect("started");
    h.server.verify().await;
    let requests = h.requests().await;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == OPERATION)
            .count(),
        2,
        "polled until DONE"
    );
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn a_failed_start_operation_maps_its_http_status() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(START))
        .respond_with(replay_synthetic("compute_operation_start_failed.json"))
        .mount(&h.server)
        .await;
    let result = compute(&h)
        .start_instance(&instance("us-central1-a", "pg-micro"))
        .await;
    assert!(
        matches!(&result, Err(PortError::Unavailable { message })
            if message.contains("ZONE_RESOURCE_POOL_EXHAUSTED")),
        "{result:?}"
    );
}

#[tokio::test]
async fn names_that_would_leave_the_path_are_refused_before_any_request() {
    let h = Harness::start().await;
    let result = compute(&h)
        .start_instance(&instance("us-central1-a", "../../x"))
        .await;
    assert!(
        matches!(result, Err(PortError::InvalidArgument { .. })),
        "{result:?}"
    );
    assert!(h.requests().await.is_empty());
}

const INSTANCE: &str =
    "/compute/v1/projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro";

#[tokio::test]
async fn labels_are_read_with_their_fingerprint_and_written_back_with_it() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(INSTANCE))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#instance",
                "name": "pg-micro",
                "status": "RUNNING",
                "labels": {"zcd-recipe": "api-postgres-micro"},
                "labelFingerprint": "42WmSpB8rSM="
            }),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE}/setLabels")))
        .and(body_json(json!({
            "labels": {"zcd-recipe": "api-postgres-micro", "zcd-ks-degraded": "20261120t100000z"},
            "labelFingerprint": "42WmSpB8rSM="
        })))
        .respond_with(replay_synthetic("compute_operation_start_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = compute(&h);
    let name = instance("us-central1-a", "pg-micro");
    let (mut labels, fingerprint) = api
        .instance_labels(&name)
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(fingerprint, "42WmSpB8rSM=");
    labels.insert("zcd-ks-degraded".into(), "20261120t100000z".into());
    api.set_instance_labels(&name, &labels, &fingerprint)
        .await
        .expect("labelled");
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_stale_label_fingerprint_is_a_conflict_and_a_missing_vm_is_none() {
    let h = Harness::start().await;
    // Compute's error body names only the HTTP code and a reason, no canonical status.
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE}/setLabels")))
        .respond_with(json(
            412,
            json!({"error": {
                "code": 412,
                "message": "Labels fingerprint either invalid or resource labels have changed",
                "errors": [{"domain": "global", "reason": "conditionNotMet",
                    "message": "Labels fingerprint either invalid or resource labels have changed",
                    "locationType": "header", "location": "If-Match"}]
            }}),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(INSTANCE))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "message": "The resource was not found",
                "errors": [{"domain": "global", "reason": "notFound"}]}}),
        ))
        .mount(&h.server)
        .await;
    let api = compute(&h);
    let name = instance("us-central1-a", "pg-micro");
    let result = api
        .set_instance_labels(&name, &Default::default(), "stale")
        .await;
    assert!(
        matches!(result, Err(PortError::Conflict { .. })),
        "{result:?}"
    );
    assert_eq!(api.instance_labels(&name).await.expect("read"), None);
}

#[tokio::test]
async fn a_400_that_names_the_fingerprint_is_a_conflict_too() {
    let h = Harness::start().await;
    // The reference names no error for a stale label fingerprint; for other fingerprints it
    // documents 400 as well as 412.
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE}/setLabels")))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "message": "Invalid fingerprint.",
                "errors": [{"domain": "global", "reason": "invalid",
                    "message": "Invalid fingerprint."}]}}),
        ))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE}/setLabels")))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "message": "Invalid value for field 'labels'.",
                "errors": [{"domain": "global", "reason": "invalid"}]}}),
        ))
        .mount(&h.server)
        .await;
    let api = compute(&h);
    let name = instance("us-central1-a", "pg-micro");
    let stale = api
        .set_instance_labels(&name, &Default::default(), "stale")
        .await;
    assert!(
        matches!(stale, Err(PortError::Conflict { .. })),
        "{stale:?}"
    );
    let other = api
        .set_instance_labels(&name, &Default::default(), "fresh")
        .await;
    assert!(
        matches!(other, Err(PortError::InvalidArgument { .. })),
        "{other:?}"
    );
}
