//! Read-only adapter calls the `zcd audit` rules need: service accounts and their
//! user-managed keys (IAM v1), external IPs and disk types (Compute Engine v1), Hosting egress
//! (Cloud Monitoring v3) and public members in a bucket policy (Cloud Storage JSON API).
//!
//! Fixtures are synthetic, built from the REST references (assumed shapes, see each adapter's
//! module docs); the bucket policy test reuses the existing synthetic GCS policy.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use zcd_core::ports::{BucketsApi, ComputeApi, Disk, IamApi, MonitoringApi, PortError, Principal};
use zcd_gcp::{ComputeRest, IamRest, MonitoringRest, StorageRest};

use common::*;

/// 2026-11-10T09:00:00Z.
const NOW: u64 = 1_794_301_200;

#[tokio::test]
async fn service_accounts_are_listed_with_foreign_e_mails() {
    let h = Harness::start().await;
    let accounts = "/v1/projects/zcd-home-4f2a1c/serviceAccounts";
    Mock::given(method("GET"))
        .and(path(accounts))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("iam_service_accounts_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(accounts))
        .and(query_param("pageToken", "accounts-page-2"))
        .respond_with(replay_synthetic("iam_service_accounts_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let listed = IamRest::new(h.client.clone())
        .list_service_accounts(&home())
        .await
        .expect("listed");
    assert_eq!(listed.len(), 2);
    assert_eq!(
        listed[0].email,
        "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    assert_eq!(listed[0].name.account_id, "zcd-run");
    assert_eq!(listed[0].name.email(), listed[0].email);
    // The Compute default account keeps its real e-mail; `name.email()` cannot rebuild it.
    assert_eq!(
        listed[1].email,
        "100000000042-compute@developer.gserviceaccount.com"
    );
    assert!(listed[1].disabled);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn only_user_managed_keys_are_listed() {
    let h = Harness::start().await;
    let email = "100000000042-compute@developer.gserviceaccount.com";
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1/projects/zcd-home-4f2a1c/serviceAccounts/{email}/keys"
        )))
        .and(query_param("keyTypes", "USER_MANAGED"))
        .respond_with(replay_synthetic("iam_keys_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = IamRest::new(h.client.clone());
    let keys = api
        .list_user_managed_keys(&home(), email)
        .await
        .expect("listed");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_id, "0123456789abcdef0123456789abcdef01234567");
    assert!(!keys[0].disabled);
    assert!(keys[0].valid_after.is_some());
    for bad in [
        "no-at-sign",
        "a@b@c",
        "x/../y@p.iam.gserviceaccount.com",
        "",
    ] {
        assert!(
            matches!(
                api.list_user_managed_keys(&home(), bad).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{bad}"
        );
    }
    h.server.verify().await;
}

#[tokio::test]
async fn instances_report_external_access_and_disks_their_types() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/compute/v1/projects/zcd-home-4f2a1c/aggregated/instances",
        ))
        .respond_with(replay_synthetic(
            "compute_instances_aggregated_external.json",
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/compute/v1/projects/zcd-home-4f2a1c/aggregated/disks",
        ))
        .and(query_param("returnPartialSuccess", "true"))
        .respond_with(replay_synthetic("compute_disks_aggregated.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = ComputeRest::with_root(h.client.clone(), &h.server.uri()).expect("mock root");
    let mut instances = api.list_instances(&home()).await.expect("instances");
    instances.sort_by(|a, b| a.name.cmp(&b.name));
    let summary: Vec<(&str, bool, Vec<String>)> = instances
        .iter()
        .map(|vm| {
            (
                vm.name.instance.as_str(),
                vm.external_access,
                vm.external_ips.clone(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("internal-only", false, vec![]),
            ("pg-micro", true, vec!["34.122.1.2".to_owned()]),
            // Stopped: the access config stays, the ephemeral address is gone.
            ("stopped-with-ephemeral", true, vec![]),
        ]
    );
    let mut disks = api.list_disks(&home()).await.expect("disks");
    disks.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        disks,
        [
            Disk {
                project: home(),
                location: "us-central1-a".into(),
                name: "fast".into(),
                disk_type: "pd-balanced".into(),
                size_gb: 20,
                users: vec![],
                labels: Default::default(),
                attached_before: false,
            },
            Disk {
                project: home(),
                location: "us-central1-a".into(),
                name: "pg-micro".into(),
                disk_type: "pd-standard".into(),
                size_gb: 10,
                users: vec!["pg-micro".into()],
                labels: Default::default(),
                attached_before: false,
            },
            Disk {
                project: home(),
                location: "us-central1".into(),
                name: "replicated".into(),
                disk_type: "pd-ssd".into(),
                size_gb: 200,
                users: vec![],
                labels: Default::default(),
                attached_before: false,
            },
        ]
    );
    h.server.verify().await;
}

#[tokio::test]
async fn a_project_without_the_compute_api_has_no_disks() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/compute/v1/projects/zcd-home-4f2a1c/aggregated/disks",
        ))
        .respond_with(replay_synthetic("compute_error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    let api = ComputeRest::with_root(h.client.clone(), &h.server.uri()).expect("mock root");
    assert_eq!(api.list_disks(&home()).await, Ok(Vec::new()));
}

#[tokio::test]
async fn hosting_egress_sums_sent_bytes_over_the_window() {
    let h = Harness::start().await;
    let point = |bytes: &str| {
        json!({
            "metric": {"type": "firebasehosting.googleapis.com/network/sent_bytes_count"},
            "resource": {"type": "firebase_domain", "labels": {"project_id": HOME}},
            "metricKind": "DELTA",
            "valueType": "INT64",
            "points": [{
                "interval": {"startTime": "2026-11-09T09:00:00Z", "endTime": "2026-11-10T09:00:00Z"},
                "value": {"int64Value": bytes}
            }]
        })
    };
    Mock::given(method("GET"))
        .and(path("/v3/projects/zcd-home-4f2a1c/timeSeries"))
        .and(query_param(
            "filter",
            "metric.type = \"firebasehosting.googleapis.com/network/sent_bytes_count\"",
        ))
        .and(query_param("interval.startTime", "2026-11-09T09:00:00Z"))
        .and(query_param("interval.endTime", "2026-11-10T09:00:00Z"))
        .and(query_param("aggregation.alignmentPeriod", "86400s"))
        .and(query_param("aggregation.crossSeriesReducer", "REDUCE_SUM"))
        .respond_with(json(
            200,
            json!({"timeSeries": [point("300000000"), point("77487362")]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = MonitoringRest::new(h.client.clone()).at(UNIX_EPOCH + Duration::from_secs(NOW));
    let sent = api
        .hosting_sent_bytes(&home(), Duration::from_secs(86_400))
        .await
        .expect("sum");
    // 360 MiB + 2 B: just over the free daily Hosting egress.
    assert_eq!(sent, 377_487_362);
    assert!(matches!(
        api.hosting_sent_bytes(&home(), Duration::from_secs(30))
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn bucket_policy_reports_public_members() {
    let h = Harness::start().await;
    let dist = "zcd-dist-100000000042";
    let mut public = synthetic_body("storage_bucket_policy.json");
    public["bindings"]
        .as_array_mut()
        .expect("bindings")
        .push(json!({"role": "roles/storage.objectViewer",
                     "members": ["allUsers", "allAuthenticatedUsers"]}));
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{dist}/iam")))
        .respond_with(json(200, public))
        .expect(1)
        .mount(&h.server)
        .await;
    let policy = StorageRest::new(h.client.clone())
        .get_bucket_policy(dist)
        .await
        .expect("policy");
    for member in ["allUsers", "allAuthenticatedUsers"] {
        assert!(
            policy.has_member("roles/storage.objectViewer", &Principal(member.into())),
            "{member}"
        );
    }
    h.server.verify().await;
}
