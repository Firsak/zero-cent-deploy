//! `AlertingRest` against synthetic Cloud Monitoring v3 responses: the alert policy and the
//! `pubsub` notification channel of `zcd init --fast-alerts` (paged lists, the create bodies,
//! deletes with `force` for channels, POSTs never repeated on 5xx). wiremock on 127.0.0.1 only;
//! static fake token.

mod common;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{AlertingApi, PortError};
use zcd_core::reconcile::init::tripwire::{channel_spec, policy_spec};
use zcd_gcp::AlertingRest;

use common::*;

const POLICIES: &str = "/v3/projects/zcd-home-4f2a1c/alertPolicies";
const CHANNELS: &str = "/v3/projects/zcd-home-4f2a1c/notificationChannels";
const CHANNEL: &str = "projects/zcd-home-4f2a1c/notificationChannels/1234567890";
const POLICY: &str = "projects/zcd-home-4f2a1c/alertPolicies/9876543210";
const TOPIC: &str = "projects/zcd-home-4f2a1c/topics/zcd-ks-budget";

fn alerting(h: &Harness) -> AlertingRest {
    AlertingRest::new(h.client.clone())
}

fn zcd_labels() -> Value {
    json!({"zcd-purpose": "tripwire"})
}

fn wire_channel() -> Value {
    json!({
        "name": CHANNEL,
        "type": "pubsub",
        "displayName": "zcd kill switch (budget topic)",
        "labels": {"topic": TOPIC},
        "userLabels": zcd_labels(),
        "enabled": true,
        "verificationStatus": "VERIFICATION_STATUS_UNSPECIFIED"
    })
}

fn wire_policy(name: &str, conditions: usize) -> Value {
    json!({
        "name": name,
        "displayName": "zcd traffic tripwire",
        "userLabels": {"zcd-purpose": "tripwire", "zcd-spec": "0123456789ab"},
        "conditions": (0..conditions)
            .map(|i| json!({"name": format!("{name}/conditions/{i}"), "displayName": "c"}))
            .collect::<Vec<_>>(),
        "combiner": "OR",
        "enabled": true,
        "notificationChannels": [CHANNEL],
        "creationRecord": {"mutateTime": "2026-11-13T10:00:00Z"}
    })
}

#[tokio::test]
async fn lists_page_through_policies_and_channels() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(POLICIES))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(
            200,
            json!({"alertPolicies": [wire_policy(POLICY, 2)], "nextPageToken": "p2", "totalSize": 2}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(POLICIES))
        .and(query_param("pageToken", "p2"))
        .respond_with(json(
            200,
            json!({"alertPolicies": [{
                "name": "projects/zcd-home-4f2a1c/alertPolicies/5",
                "displayName": "someone else's"
            }]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(CHANNELS))
        .respond_with(json(200, json!({"notificationChannels": [wire_channel()]})))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = alerting(&h);
    let policies = api.list_alert_policies(&home()).await.expect("policies");
    assert_eq!(policies.len(), 2);
    assert_eq!(policies[0].name, POLICY);
    assert_eq!(policies[0].conditions, 2);
    assert_eq!(policies[0].notification_channels, [CHANNEL.to_owned()]);
    assert_eq!(
        policies[0].user_labels.get("zcd-spec").map(String::as_str),
        Some("0123456789ab")
    );
    assert!(policies[1].user_labels.is_empty());
    assert_eq!(policies[1].conditions, 0);
    let channels = api
        .list_notification_channels(&home())
        .await
        .expect("channels");
    assert_eq!(channels.len(), 1);
    assert_eq!(channels[0].name, CHANNEL);
    assert_eq!(channels[0].channel_type, "pubsub");
    assert_eq!(channels[0].topic.as_deref(), Some(TOPIC));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn empty_lists_have_no_field() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(POLICIES))
        .respond_with(json(200, json!({})))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(CHANNELS))
        .respond_with(json(200, json!({})))
        .mount(&h.server)
        .await;
    let api = alerting(&h);
    assert!(
        api.list_alert_policies(&home())
            .await
            .expect("list")
            .is_empty()
    );
    assert!(
        api.list_notification_channels(&home())
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn the_channel_is_a_pubsub_channel_on_the_budget_topic() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(CHANNELS))
        .and(body_json(json!({
            "type": "pubsub",
            "displayName": "zcd kill switch (budget topic)",
            "labels": {"topic": TOPIC},
            "userLabels": zcd_labels(),
            "enabled": true
        })))
        .respond_with(json(200, wire_channel()))
        .expect(1)
        .mount(&h.server)
        .await;
    let channel = alerting(&h)
        .create_notification_channel(&home(), &channel_spec(TOPIC))
        .await
        .expect("created");
    assert_eq!(channel.name, CHANNEL);
    assert_eq!(channel.topic.as_deref(), Some(TOPIC));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);

    // A topic that is not a plain topic name is refused before any request.
    let before = h.requests().await.len();
    let err = alerting(&h)
        .create_notification_channel(&home(), &channel_spec("projects/x/topics/a/b"))
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::InvalidArgument { .. }), "{err:?}");
    assert_eq!(h.requests().await.len(), before);
}

#[tokio::test]
async fn the_policy_has_two_rate_thresholds_combined_with_or() {
    let h = Harness::start().await;
    let spec = policy_spec(&home(), 10, CHANNEL).expect("tripwire on");
    let threshold = |filter: &str, bytes: u64| {
        json!({
            "filter": filter,
            "aggregations": [{
                "alignmentPeriod": "300s",
                "perSeriesAligner": "ALIGN_RATE",
                "crossSeriesReducer": "REDUCE_SUM"
            }],
            "comparison": "COMPARISON_GT",
            "thresholdValue": bytes,
            "duration": "0s",
            "trigger": {"count": 1}
        })
    };
    let expected = json!({
        "displayName": "zcd traffic tripwire",
        "userLabels": {
            "zcd-purpose": "tripwire",
            "zcd-spec": spec.user_labels["zcd-spec"]
        },
        "documentation": {"content": spec.documentation, "mimeType": "text/markdown"},
        "conditions": [
            {
                "displayName": "Firebase Hosting egress",
                "conditionThreshold": threshold(
                    "metric.type = \"firebasehosting.googleapis.com/network/sent_bytes_count\" \
                     AND resource.type = \"firebase_domain\"",
                    225_796
                )
            },
            {
                "displayName": "Cloud Run egress to the internet",
                "conditionThreshold": threshold(
                    "metric.type = \"run.googleapis.com/container/network/sent_bytes_count\" AND \
                     resource.type = \"cloud_run_revision\" AND metric.labels.kind = \
                     \"internet\"",
                    276_169
                )
            }
        ],
        "combiner": "OR",
        "enabled": true,
        "notificationChannels": [CHANNEL],
        "alertStrategy": {"autoClose": "1800s"}
    });
    Mock::given(method("POST"))
        .and(path(POLICIES))
        .and(body_json(expected))
        .respond_with(json(200, wire_policy(POLICY, 2)))
        .expect(1)
        .mount(&h.server)
        .await;
    let policy = alerting(&h)
        .create_alert_policy(&home(), &spec)
        .await
        .expect("created");
    assert_eq!(policy.name, POLICY);
    assert_eq!(policy.conditions, 2);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn creates_are_not_repeated_on_5xx() {
    let h = Harness::start().await;
    let unavailable = json!({"error": {"code": 503, "status": "UNAVAILABLE", "message": "later"}});
    Mock::given(method("POST"))
        .and(path(POLICIES))
        .respond_with(json(503, unavailable.clone()))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(CHANNELS))
        .respond_with(json(503, unavailable))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = alerting(&h);
    let spec = policy_spec(&home(), 10, CHANNEL).expect("on");
    assert!(api.create_alert_policy(&home(), &spec).await.is_err());
    assert!(
        api.create_notification_channel(&home(), &channel_spec(TOPIC))
            .await
            .is_err()
    );
    h.server.verify().await;
}

#[tokio::test]
async fn deletes_name_the_resource_and_force_the_channel() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v3/{POLICY}")))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v3/{CHANNEL}")))
        .and(query_param("force", "true"))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v3/projects/zcd-home-4f2a1c/alertPolicies/404"))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "gone"}}),
        ))
        .mount(&h.server)
        .await;
    let api = alerting(&h);
    api.delete_alert_policy(POLICY).await.expect("deleted");
    api.delete_notification_channel(CHANNEL)
        .await
        .expect("deleted");
    let gone = api
        .delete_alert_policy("projects/zcd-home-4f2a1c/alertPolicies/404")
        .await
        .expect_err("gone");
    assert!(matches!(gone, PortError::NotFound { .. }), "{gone:?}");
    h.server.verify().await;

    // Names that would reach another path are refused before any request.
    let before = h.requests().await.len();
    for bad in [
        "projects/zcd-home-4f2a1c/alertPolicies/1/../../x",
        "projects/zcd-home-4f2a1c/notificationChannels/1",
        "alertPolicies/1",
    ] {
        assert!(api.delete_alert_policy(bad).await.is_err(), "{bad}");
    }
    assert!(api.delete_notification_channel(POLICY).await.is_err());
    assert_eq!(h.requests().await.len(), before);
}

#[tokio::test]
async fn an_answer_without_a_name_is_unsupported() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(CHANNELS))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "notificationChannels": [{"type": "pubsub"}]
        })))
        .mount(&h.server)
        .await;
    let err = alerting(&h)
        .list_notification_channels(&home())
        .await
        .expect_err("no name");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
}
