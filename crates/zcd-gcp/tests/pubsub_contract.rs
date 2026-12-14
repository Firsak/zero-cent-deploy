//! `PubSubRest` against synthetic Pub/Sub v1 responses: topic and push subscription
//! creation with `PUT`, the never-expiring OIDC push subscription of the kill switch with its
//! redelivery backoff (`retryPolicy` 10–600 s), topic IAM, and `publish` (base64 data, retried
//! only when it provably did not take effect).

mod common;

use std::time::Duration;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param};
use zcd_core::ports::{
    NewPushSubscription, PortError, PubSubApi, PubSubMessage, PushConfig, RetryPolicy,
    SubscriptionName, SubscriptionPatch, TopicName,
};
use zcd_gcp::PubSubRest;

use common::*;

const TOPIC_PATH: &str = "/v1/projects/zcd-home-4f2a1c/topics/zcd-ks-budget";
const SUB_PATH: &str = "/v1/projects/zcd-home-4f2a1c/subscriptions/zcd-ks-budget-push";
const KS_URL: &str = "https://zcd-killswitch-abcdefghij-uc.a.run.app/";

fn pubsub(h: &Harness) -> PubSubRest {
    PubSubRest::new(h.client.clone())
}

fn topic() -> TopicName {
    TopicName {
        project: home(),
        topic: "zcd-ks-budget".into(),
    }
}

fn subscription() -> SubscriptionName {
    SubscriptionName {
        project: home(),
        subscription: "zcd-ks-budget-push".into(),
    }
}

fn labels() -> zcd_core::ports::Labels {
    [("zcd-purpose".to_owned(), "killswitch".to_owned())].into()
}

fn push_spec() -> NewPushSubscription {
    NewPushSubscription {
        topic: topic(),
        push: PushConfig {
            endpoint: KS_URL.into(),
            oidc_service_account: Some(
                "zcd-ks-push@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
            ),
            oidc_audience: Some(KS_URL.into()),
        },
        ack_deadline_seconds: 600,
        message_retention: Duration::from_secs(7 * 24 * 3600),
        retry_policy: Some(retry()),
        labels: labels(),
    }
}

fn retry() -> RetryPolicy {
    RetryPolicy {
        minimum_backoff: Duration::from_secs(10),
        maximum_backoff: Duration::from_secs(600),
    }
}

#[tokio::test]
async fn topics_are_read_and_created_with_put() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(TOPIC_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(TOPIC_PATH))
        .and(body_json(json!({"labels": {"zcd-purpose": "killswitch"}})))
        .respond_with(replay_synthetic("pubsub_topic_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = pubsub(&h);
    assert_eq!(api.get_topic(&topic()).await, Ok(None));
    let created = api.create_topic(&topic(), &labels()).await.expect("create");
    assert_eq!(created.name, topic());
    assert_eq!(created.labels, labels());
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn existing_topic_is_already_exists() {
    let h = Harness::start().await;
    Mock::given(method("PUT"))
        .and(path(TOPIC_PATH))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .mount(&h.server)
        .await;
    assert!(matches!(
        pubsub(&h).create_topic(&topic(), &labels()).await,
        Err(PortError::AlreadyExists { .. })
    ));
}

#[tokio::test]
async fn kill_switch_push_subscription_never_expires() {
    let h = Harness::start().await;
    Mock::given(method("PUT"))
        .and(path(SUB_PATH))
        .and(body_json(json!({
            "topic": "projects/zcd-home-4f2a1c/topics/zcd-ks-budget",
            "pushConfig": {
                "pushEndpoint": KS_URL,
                "oidcToken": {
                    "serviceAccountEmail": "zcd-ks-push@zcd-home-4f2a1c.iam.gserviceaccount.com",
                    "audience": KS_URL,
                },
            },
            "ackDeadlineSeconds": 600,
            "messageRetentionDuration": "604800s",
            "expirationPolicy": {},
            "retryPolicy": {"minimumBackoff": "10s", "maximumBackoff": "600s"},
            "labels": {"zcd-purpose": "killswitch"},
        })))
        .respond_with(replay_synthetic("pubsub_subscription_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let created = pubsub(&h)
        .create_push_subscription(&subscription(), &push_spec())
        .await
        .expect("create");
    assert_eq!(created.topic, Some(topic()));
    assert_eq!(created.push, Some(push_spec().push));
    assert_eq!(created.ack_deadline_seconds, 600);
    assert_eq!(
        created.message_retention,
        Some(Duration::from_secs(604_800))
    );
    assert_eq!(created.expiration_ttl, None);
    assert_eq!(created.retry_policy, Some(retry()));
    h.server.verify().await;
}

#[tokio::test]
async fn a_subscription_is_patched_in_place_with_the_mask_of_the_set_fields() {
    // `subscriptions.patch` with an UpdateSubscriptionRequest body; queued messages stay.
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SUB_PATH))
        .and(body_json(json!({
            "subscription": {"retryPolicy": {"minimumBackoff": "10s", "maximumBackoff": "600s"}},
            "updateMask": "retryPolicy",
        })))
        .respond_with(replay_synthetic("pubsub_subscription_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(SUB_PATH))
        .and(body_json(json!({
            "subscription": {
                "pushConfig": {
                    "pushEndpoint": KS_URL,
                    "oidcToken": {
                        "serviceAccountEmail": "zcd-ks-push@zcd-home-4f2a1c.iam.gserviceaccount.com",
                        "audience": KS_URL,
                    },
                },
                "ackDeadlineSeconds": 600,
                "retryPolicy": {"minimumBackoff": "10s", "maximumBackoff": "600s"},
                "expirationPolicy": {},
            },
            "updateMask": "pushConfig,ackDeadlineSeconds,retryPolicy,expirationPolicy",
        })))
        .respond_with(replay_synthetic("pubsub_subscription_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = pubsub(&h);
    let patched = api
        .patch_subscription(
            &subscription(),
            &SubscriptionPatch {
                retry_policy: Some(retry()),
                ..SubscriptionPatch::default()
            },
        )
        .await
        .expect("patch");
    assert_eq!(patched.retry_policy, Some(retry()));
    assert_eq!(patched.name, subscription());
    api.patch_subscription(
        &subscription(),
        &SubscriptionPatch {
            push: Some(push_spec().push),
            ack_deadline_seconds: Some(600),
            retry_policy: Some(retry()),
            never_expire: true,
        },
    )
    .await
    .expect("patch");
    h.server.verify().await;
    let requests = h.requests().await;
    assert_auth_headers(&requests);
    assert!(
        requests.iter().all(|r| r.url.query().is_none()),
        "the mask is in the body, not the query"
    );
}

#[tokio::test]
async fn a_bad_or_empty_subscription_patch_never_reaches_the_api() {
    let h = Harness::start().await;
    let api = pubsub(&h);
    for patch in [
        SubscriptionPatch::default(),
        SubscriptionPatch {
            ack_deadline_seconds: Some(601),
            ..SubscriptionPatch::default()
        },
        SubscriptionPatch {
            retry_policy: Some(RetryPolicy {
                minimum_backoff: Duration::from_secs(700),
                maximum_backoff: Duration::from_secs(600),
            }),
            ..SubscriptionPatch::default()
        },
    ] {
        assert!(
            matches!(
                api.patch_subscription(&subscription(), &patch).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{patch:?}"
        );
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn patching_a_deleted_subscription_is_not_found() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(SUB_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    assert!(matches!(
        pubsub(&h)
            .patch_subscription(
                &subscription(),
                &SubscriptionPatch {
                    never_expire: true,
                    ..SubscriptionPatch::default()
                },
            )
            .await,
        Err(PortError::NotFound { .. })
    ));
}

#[tokio::test]
async fn subscriptions_with_default_expiry_or_deleted_topic_are_visible() {
    let h = Harness::start().await;
    let mut sub = synthetic_body("pubsub_subscription_get.json");
    sub["topic"] = json!("_deleted-topic_");
    sub["expirationPolicy"] = json!({"ttl": "2678400s"});
    sub["pushConfig"] = json!({});
    Mock::given(method("GET"))
        .and(path(SUB_PATH))
        .respond_with(json(200, sub))
        .mount(&h.server)
        .await;
    let found = pubsub(&h)
        .get_subscription(&subscription())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(found.topic, None);
    assert_eq!(found.push, None);
    assert_eq!(found.expiration_ttl, Some(Duration::from_secs(2_678_400)));
    assert_eq!(found.retry_policy, Some(retry()));
}

#[tokio::test]
async fn retry_policy_defaults_and_absence_are_visible() {
    let h = Harness::start().await;
    // Without `retryPolicy` Pub/Sub redelivers at once; a policy with left-out fields uses the
    // API defaults (10 s, 600 s).
    let mut none = synthetic_body("pubsub_subscription_get.json");
    none.as_object_mut().expect("object").remove("retryPolicy");
    let mut partial = synthetic_body("pubsub_subscription_get.json");
    partial["retryPolicy"] = json!({"maximumBackoff": "60s"});
    Mock::given(method("GET"))
        .and(path(SUB_PATH))
        .respond_with(json(200, none))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SUB_PATH))
        .respond_with(json(200, partial))
        .mount(&h.server)
        .await;
    let api = pubsub(&h);
    let first = api.get_subscription(&subscription()).await.expect("get");
    assert_eq!(first.expect("exists").retry_policy, None);
    let second = api.get_subscription(&subscription()).await.expect("get");
    assert_eq!(
        second.expect("exists").retry_policy,
        Some(RetryPolicy {
            minimum_backoff: Duration::from_secs(10),
            maximum_backoff: Duration::from_secs(60),
        })
    );
}

#[tokio::test]
async fn invalid_subscription_specs_are_refused_locally() {
    let h = Harness::start().await;
    let mut spec = push_spec();
    spec.ack_deadline_seconds = 601;
    assert!(matches!(
        pubsub(&h)
            .create_push_subscription(&subscription(), &spec)
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    let mut spec = push_spec();
    spec.message_retention = Duration::from_secs(8 * 24 * 3600);
    assert!(matches!(
        pubsub(&h)
            .create_push_subscription(&subscription(), &spec)
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    for (minimum, maximum) in [(10, 601), (60, 10)] {
        let mut spec = push_spec();
        spec.retry_policy = Some(RetryPolicy {
            minimum_backoff: Duration::from_secs(minimum),
            maximum_backoff: Duration::from_secs(maximum),
        });
        assert!(matches!(
            pubsub(&h)
                .create_push_subscription(&subscription(), &spec)
                .await,
            Err(PortError::InvalidArgument { .. })
        ));
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn topic_policy_round_trip() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{TOPIC_PATH}:getIamPolicy")))
        .and(query_param("options.requestedPolicyVersion", "3"))
        .respond_with(replay_synthetic("iam_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TOPIC_PATH}:setIamPolicy")))
        .respond_with(replay_synthetic("error_409_aborted.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = pubsub(&h);
    let policy = api.get_topic_policy(&topic()).await.expect("policy");
    assert_eq!(policy.bindings.len(), 2);
    assert!(matches!(
        api.set_topic_policy(&topic(), &policy).await,
        Err(PortError::Conflict { .. })
    ));
    h.server.verify().await;
    let sent: Value = h.requests().await[1].body_json().expect("body");
    assert_eq!(sent["policy"]["etag"], "BwYb3pKqfXA=");
}

#[tokio::test]
async fn publish_sends_base64_data_and_attributes() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{TOPIC_PATH}:publish")))
        .and(body_json(json!({"messages": [{
            "data": "eyJjb3N0QW1vdW50IjowLjV9",
            "attributes": {"billingAccountId": "000000-000000-000000", "schemaVersion": "1.0"},
        }]})))
        .respond_with(replay_synthetic("pubsub_publish.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let message = PubSubMessage {
        data: br#"{"costAmount":0.5}"#.to_vec(),
        attributes: [
            ("schemaVersion".to_owned(), "1.0".to_owned()),
            (
                "billingAccountId".to_owned(),
                "000000-000000-000000".to_owned(),
            ),
        ]
        .into(),
    };
    assert_eq!(
        pubsub(&h).publish(&topic(), &message).await,
        Ok("17171717171717".into())
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn publish_is_retried_on_429_but_never_on_5xx() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{TOPIC_PATH}:publish")))
        .respond_with(replay_synthetic("error_429.json"))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TOPIC_PATH}:publish")))
        .respond_with(replay_synthetic("pubsub_publish.json"))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TOPIC_PATH}:publish")))
        .respond_with(json(
            503,
            json!({"error": {"code": 503, "status": "UNAVAILABLE", "message": "try later"}}),
        ))
        .mount(&h.server)
        .await;
    let api = pubsub(&h);
    let message = PubSubMessage::default();
    assert_eq!(
        api.publish(&topic(), &message).await,
        Ok("17171717171717".into())
    );
    assert_eq!(h.requests().await.len(), 2, "429 retried once");
    // A 503 may come after the message was accepted: a repeat could deliver a second fake
    // budget alert, so the error surfaces after one attempt.
    assert!(matches!(
        api.publish(&topic(), &message).await,
        Err(PortError::Unavailable { .. })
    ));
    assert_eq!(h.requests().await.len(), 3);
}

#[tokio::test]
async fn a_topic_is_deleted_and_a_missing_one_is_not_found() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(TOPIC_PATH))
        .respond_with(json(200, json!({})))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(TOPIC_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    pubsub(&h).delete_topic(&topic()).await.expect("deleted");
    let err = pubsub(&h).delete_topic(&topic()).await.expect_err("gone");
    assert!(matches!(err, PortError::NotFound { .. }), "{err:?}");
}

#[tokio::test]
async fn a_subscription_is_deleted_and_a_missing_one_is_not_found() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(SUB_PATH))
        .respond_with(json(200, json!({})))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(SUB_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    pubsub(&h)
        .delete_subscription(&subscription())
        .await
        .expect("deleted");
    let err = pubsub(&h)
        .delete_subscription(&subscription())
        .await
        .expect_err("gone");
    assert!(matches!(err, PortError::NotFound { .. }), "{err:?}");
}
