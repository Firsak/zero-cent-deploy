//! Contract tests of the reads behind `zcd killswitch status` and the kill-switch drift check
//! of `zcd init`: Cloud Monitoring `projects.timeSeries.list` (heartbeat, the dashboard's
//! free-tier meters) and the Cloud Run template summary. wiremock on 127.0.0.1 only; static fake
//! token.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use serde_json::json;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{
    EnvValue, EnvVar, FirestoreMeter, MonitoringApi, PortError, RunApi, RunMeter, SecretName,
    ServiceName,
};
use zcd_gcp::MonitoringRest;

use common::*;

/// 2026-11-10T09:00:00Z.
const NOW: u64 = 1_794_301_200;
const TIME_SERIES: &str = "/v3/projects/zcd-home-4f2a1c/timeSeries";

fn killswitch() -> ServiceName {
    ServiceName {
        project: home(),
        region: "us-central1".into(),
        service: "zcd-killswitch".into(),
    }
}

fn monitoring(h: &Harness) -> MonitoringRest {
    MonitoringRest::new(h.client.clone()).at(UNIX_EPOCH + Duration::from_secs(NOW))
}

fn series(count: &str) -> serde_json::Value {
    json!({
        "metric": {"type": "run.googleapis.com/request_count"},
        "resource": {
            "type": "cloud_run_revision",
            "labels": {"service_name": "zcd-killswitch", "location": "us-central1"}
        },
        "metricKind": "DELTA",
        "valueType": "INT64",
        "points": [{
            "interval": {"startTime": "2026-11-09T07:00:00Z", "endTime": "2026-11-10T09:00:00Z"},
            "value": {"int64Value": count}
        }]
    })
}

#[tokio::test]
async fn heartbeat_sums_request_counts_over_26_hours_across_pages() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(TIME_SERIES))
        .and(query_param(
            "filter",
            "metric.type = \"run.googleapis.com/request_count\" AND resource.type = \
             \"cloud_run_revision\" AND resource.labels.service_name = \"zcd-killswitch\" AND \
             resource.labels.location = \"us-central1\"",
        ))
        .and(query_param("interval.startTime", "2026-11-09T07:00:00Z"))
        .and(query_param("interval.endTime", "2026-11-10T09:00:00Z"))
        .and(query_param("aggregation.alignmentPeriod", "93600s"))
        .and(query_param("aggregation.perSeriesAligner", "ALIGN_SUM"))
        .and(query_param("aggregation.crossSeriesReducer", "REDUCE_SUM"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(
            200,
            json!({"timeSeries": [series("5"), series("2")], "nextPageToken": "p2"}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(TIME_SERIES))
        .and(query_param("pageToken", "p2"))
        .respond_with(json(200, json!({"timeSeries": [series("3")]})))
        .expect(1)
        .mount(&h.server)
        .await;
    let count = monitoring(&h)
        .run_request_count(&killswitch(), Duration::from_secs(26 * 3600))
        .await
        .expect("count");
    assert_eq!(count, 10);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn the_heartbeat_counts_only_answers_with_a_2xx_status() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(TIME_SERIES))
        .and(query_param(
            "filter",
            "metric.type = \"run.googleapis.com/request_count\" AND resource.type = \
             \"cloud_run_revision\" AND resource.labels.service_name = \"zcd-killswitch\" AND \
             resource.labels.location = \"us-central1\" AND metric.labels.response_code_class = \
             \"2xx\"",
        ))
        .and(query_param("aggregation.crossSeriesReducer", "REDUCE_SUM"))
        .respond_with(json(200, json!({"timeSeries": [series("4")]})))
        .expect(1)
        .mount(&h.server)
        .await;
    let count = monitoring(&h)
        .run_success_count(&killswitch(), Duration::from_secs(26 * 3600))
        .await
        .expect("count");
    assert_eq!(count, 4);
    h.server.verify().await;
}

#[tokio::test]
async fn a_silent_kill_switch_has_no_series_and_counts_zero() {
    let h = Harness::start().await;
    // Monitoring omits series without points: the answer is an empty object.
    Mock::given(method("GET"))
        .and(path(TIME_SERIES))
        .respond_with(json(200, json!({"unit": "1"})))
        .expect(1)
        .mount(&h.server)
        .await;
    let count = monitoring(&h)
        .run_request_count(&killswitch(), Duration::from_secs(26 * 3600))
        .await
        .expect("count");
    assert_eq!(count, 0);
    h.server.verify().await;
}

#[tokio::test]
async fn bad_windows_and_api_errors() {
    let h = Harness::start().await;
    let err = monitoring(&h)
        .run_request_count(&killswitch(), Duration::from_secs(30))
        .await
        .expect_err("too short");
    assert!(matches!(err, PortError::InvalidArgument { .. }), "{err:?}");
    assert!(h.requests().await.is_empty(), "refused before any request");

    Mock::given(method("GET"))
        .and(path(TIME_SERIES))
        .respond_with(replay("error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    let err = monitoring(&h)
        .run_request_count(&killswitch(), Duration::from_secs(26 * 3600))
        .await
        .expect_err("disabled");
    assert!(matches!(err, PortError::ServiceDisabled { .. }), "{err:?}");
}

/// One aligned series of a project-wide meter, with a double value.
fn double_series(metric: &str, value: f64) -> serde_json::Value {
    json!({
        "metric": {"type": metric},
        "resource": {"type": "cloud_run_revision", "labels": {"project_id": "zcd-home-4f2a1c"}},
        "metricKind": "DELTA",
        "valueType": "DOUBLE",
        "points": [{
            "interval": {"startTime": "2026-11-01T07:00:00Z", "endTime": "2026-11-10T09:00:00Z"},
            "value": {"doubleValue": value}
        }]
    })
}

#[tokio::test]
async fn free_tier_meters_query_every_revision_of_the_project_since_the_month_start() {
    let h = Harness::start().await;
    // 2026-11-01T07:00:00Z (the billing month start) to NOW: 9 days and 2 hours.
    let window = Duration::from_secs(9 * 86_400 + 2 * 3600);
    let cases = [
        (RunMeter::Requests, "run.googleapis.com/request_count"),
        (
            RunMeter::VcpuSeconds,
            "run.googleapis.com/container/cpu/allocation_time",
        ),
        (
            RunMeter::GibSeconds,
            "run.googleapis.com/container/memory/allocation_time",
        ),
    ];
    for (meter, metric) in cases {
        h.server.reset().await;
        let series = match meter {
            RunMeter::Requests => series("1234"),
            _ => double_series(metric, 40.2),
        };
        Mock::given(method("GET"))
            .and(path(TIME_SERIES))
            .and(query_param(
                "filter",
                format!("metric.type = \"{metric}\" AND resource.type = \"cloud_run_revision\""),
            ))
            .and(query_param("interval.startTime", "2026-11-01T07:00:00Z"))
            .and(query_param("interval.endTime", "2026-11-10T09:00:00Z"))
            .and(query_param("aggregation.alignmentPeriod", "784800s"))
            .and(query_param("aggregation.perSeriesAligner", "ALIGN_SUM"))
            .and(query_param("aggregation.crossSeriesReducer", "REDUCE_SUM"))
            .respond_with(json(200, json!({"timeSeries": [series]})))
            .expect(1)
            .mount(&h.server)
            .await;
        let value = monitoring(&h)
            .run_usage(&home(), meter, window)
            .await
            .expect("usage");
        let expected = match meter {
            RunMeter::Requests => 1234,
            // Doubles are rounded up.
            _ => 41,
        };
        assert_eq!(value, expected, "{meter:?}");
        h.server.verify().await;
        assert_auth_headers(&h.requests().await);
    }
}

#[tokio::test]
async fn firestore_operations_are_summed_per_kind_over_every_database() {
    let h = Harness::start().await;
    for (metric, count) in [("read_count", "1200"), ("write_count", "30")] {
        Mock::given(method("GET"))
            .and(path(TIME_SERIES))
            .and(query_param(
                "filter",
                format!("metric.type = \"firestore.googleapis.com/document/{metric}\"").as_str(),
            ))
            .and(query_param("aggregation.crossSeriesReducer", "REDUCE_SUM"))
            .respond_with(json(
                200,
                json!({"timeSeries": [{"points": [{"value": {"int64Value": count}}]}]}),
            ))
            .expect(1)
            .mount(&h.server)
            .await;
    }
    let api = monitoring(&h);
    let window = Duration::from_secs(30 * 86_400);
    let reads = api
        .firestore_ops(&home(), FirestoreMeter::Reads, window)
        .await
        .expect("reads");
    let writes = api
        .firestore_ops(&home(), FirestoreMeter::Writes, window)
        .await
        .expect("writes");
    assert_eq!((reads, writes), (1200, 30));
    h.server.verify().await;
}

#[tokio::test]
async fn a_project_without_cloud_run_traffic_uses_nothing() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(TIME_SERIES))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let value = monitoring(&h)
        .run_usage(&home(), RunMeter::GibSeconds, Duration::from_secs(3600))
        .await
        .expect("usage");
    assert_eq!(value, 0);
    h.server.verify().await;
}

#[tokio::test]
async fn template_summary_reads_the_fields_init_compares() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("run_services_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let summary = run(&h)
        .template_summary(&service_name())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(
        summary.image.as_deref(),
        Some("us-central1-docker.pkg.dev/zcd-spike-1a2b3c/zcd-spike/probe:v1")
    );
    assert_eq!(summary.max_instances, Some(2));
    // The recorded template leaves out `minInstanceCount`: proto3 JSON drops 0.
    assert_eq!(summary.min_instances, Some(0));
    assert_eq!(summary.concurrency, Some(80));
    assert_eq!(summary.request_timeout, Some(Duration::from_secs(300)));
    assert_eq!(summary.memory.as_deref(), Some("256Mi"));
    assert_eq!(summary.cpu.as_deref(), Some("1"));
    assert_eq!(
        summary.service_account.as_deref(),
        Some("100000000876-compute@developer.gserviceaccount.com")
    );
    assert_eq!(summary.env.len(), 2);
    assert_eq!(
        summary.env[0],
        EnvVar {
            name: "ZCD_SPIKE".into(),
            value: EnvValue::Literal("1".into()),
        }
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn template_summary_of_secrets_and_missing_services() {
    let h = Harness::start().await;
    let mut body = recorded_body("run_services_get.json");
    body["template"]["containers"][0]["env"] = json!([
        {"name": "DATABASE_URL", "valueSource": {"secretKeyRef": {
            "secret": "projects/zcd-spike-1a2b3c/secrets/db-url", "version": "3"}}},
        {"name": "SHORT", "valueSource": {"secretKeyRef": {"secret": "preview-pw"}}}
    ]);
    // A warm instance set by hand and a larger container: both are drift on the kill switch.
    body["template"]["scaling"]["minInstanceCount"] = json!(1);
    body["template"]["containers"][0]["resources"]["limits"] = json!({"cpu": "2", "memory": "1Gi"});
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&h.server)
        .await;
    let summary = run(&h)
        .template_summary(&service_name())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(summary.min_instances, Some(1));
    assert_eq!(summary.cpu.as_deref(), Some("2"));
    assert_eq!(summary.memory.as_deref(), Some("1Gi"));
    assert_eq!(
        summary.env,
        [
            EnvVar {
                name: "DATABASE_URL".into(),
                value: EnvValue::Secret {
                    secret: SecretName {
                        project: project(),
                        secret: "db-url".into(),
                    },
                    version: "3".into(),
                },
            },
            EnvVar {
                name: "SHORT".into(),
                value: EnvValue::Secret {
                    secret: SecretName {
                        project: project(),
                        secret: "preview-pw".into(),
                    },
                    version: "latest".into(),
                },
            },
        ]
    );

    let missing = ServiceName {
        service: "gone".into(),
        ..service_name()
    };
    Mock::given(method("GET"))
        .and(path(
            "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services/gone",
        ))
        .respond_with(replay("error_404_service.json"))
        .mount(&h.server)
        .await;
    assert_eq!(
        run(&h).template_summary(&missing).await.expect("read"),
        None
    );
}
