//! [`PubSubApi`] over the Pub/Sub API `v1` (REST).
//!
//! * topics and subscriptions are created with `PUT` on their full name (client-chosen IDs);
//!   an existing one answers 409 ALREADY_EXISTS → `AlreadyExists`;
//! * push subscriptions carry an OIDC token config (`zcd-ks-push@`), `ackDeadlineSeconds`
//!   (600 for the kill switch), a message retention, an optional `retryPolicy` (redelivery
//!   backoff) and `expirationPolicy: {}` so they never expire;
//! * an existing subscription is changed in place with `PATCH` on its name and an
//!   `UpdateSubscriptionRequest` body (`{"subscription": {...}, "updateMask": "a,b"}`, the mask in
//!   the body as Pub/Sub v1 wants it), so the messages in its queue stay;
//! * topic IAM: `GET ...:getIamPolicy?options.requestedPolicyVersion=3`, `POST ...:setIamPolicy`;
//! * `publish` sends base64 data and attributes; as a POST it is not repeated on 5xx/timeouts.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    IAM_POLICY_VERSION, IamPolicy, Labels, NewPushSubscription, PortError, ProjectId, PubSubApi,
    PubSubMessage, PushConfig, RetryPolicy, Subscription, SubscriptionName, SubscriptionPatch,
    Topic, TopicName,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::labels;
use crate::wire::{
    WirePolicy, base64_encode, duration_from_wire, duration_to_wire, policy_to_wire, unsupported,
};

/// Smallest and largest acknowledgement deadline Pub/Sub accepts.
const ACK_DEADLINE_SECONDS: std::ops::RangeInclusive<u32> = 10..=600;
/// Smallest and largest subscription message retention Pub/Sub accepts (10 min – 7 days).
const RETENTION: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(600)..=Duration::from_secs(7 * 24 * 3600);
/// Range of both `retryPolicy` backoffs Pub/Sub accepts.
const BACKOFF: std::ops::RangeInclusive<Duration> = Duration::ZERO..=Duration::from_secs(600);
/// Topic name Pub/Sub puts into a subscription whose topic was deleted.
const DELETED_TOPIC: &str = "_deleted-topic_";

/// Pub/Sub API v1 adapter.
pub struct PubSubRest {
    client: Arc<GcpClient>,
}

impl PubSubRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&api_url(&self.client.endpoints().pubsub, "v1/")?, relative)
    }
}

#[async_trait]
impl PubSubApi for PubSubRest {
    async fn get_topic(&self, name: &TopicName) -> Result<Option<Topic>, PortError> {
        let wire: Option<WireTopic> = self
            .client
            .get_optional(self.url(&topic_path(name)?)?)
            .await?;
        wire.map(|wire| topic_from_wire(name, wire)).transpose()
    }

    async fn create_topic(&self, name: &TopicName, labels: &Labels) -> Result<Topic, PortError> {
        labels::validate(labels)?;
        let wire: WireTopic = self
            .client
            .put(self.url(&topic_path(name)?)?, &json!({ "labels": labels }))
            .await?;
        topic_from_wire(name, wire)
    }

    async fn get_topic_policy(&self, name: &TopicName) -> Result<IamPolicy, PortError> {
        let mut url = self.url(&format!("{}:getIamPolicy", topic_path(name)?))?;
        url.query_pairs_mut().append_pair(
            "options.requestedPolicyVersion",
            &IAM_POLICY_VERSION.to_string(),
        );
        let wire: WirePolicy = self.client.get(url).await?;
        Ok(wire.into())
    }

    async fn set_topic_policy(
        &self,
        name: &TopicName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        let url = self.url(&format!("{}:setIamPolicy", topic_path(name)?))?;
        let wire: WirePolicy = self
            .client
            .post(url, &json!({ "policy": policy_to_wire(policy) }))
            .await?;
        Ok(wire.into())
    }

    async fn get_subscription(
        &self,
        name: &SubscriptionName,
    ) -> Result<Option<Subscription>, PortError> {
        let raw: Option<WireSubscription> = self
            .client
            .get_optional(self.url(&subscription_path(name)?)?)
            .await?;
        raw.map(|wire| subscription_from_wire(name, wire))
            .transpose()
    }

    async fn create_push_subscription(
        &self,
        name: &SubscriptionName,
        spec: &NewPushSubscription,
    ) -> Result<Subscription, PortError> {
        check_ack_deadline(spec.ack_deadline_seconds)?;
        if !RETENTION.contains(&spec.message_retention) {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "message retention {:?} is outside 10 min – 7 days",
                    spec.message_retention
                ),
            });
        }
        let push = push_to_wire(&spec.push)?;
        if let Some(retry) = &spec.retry_policy {
            check_retry(retry)?;
        }
        labels::validate(&spec.labels)?;
        let mut body = json!({
            "topic": topic_path(&spec.topic)?,
            "pushConfig": push,
            "ackDeadlineSeconds": spec.ack_deadline_seconds,
            "messageRetentionDuration": duration_to_wire(spec.message_retention),
            // Empty policy = never expires; without it Pub/Sub deletes the subscription after
            // 31 days without deliveries, which would silently disconnect the kill switch.
            "expirationPolicy": {},
            "labels": spec.labels,
        });
        if let Some(retry) = &spec.retry_policy {
            body["retryPolicy"] = retry_to_wire(retry);
        }
        let wire: WireSubscription = self
            .client
            .put(self.url(&subscription_path(name)?)?, &body)
            .await?;
        subscription_from_wire(name, wire)
    }

    async fn patch_subscription(
        &self,
        name: &SubscriptionName,
        patch: &SubscriptionPatch,
    ) -> Result<Subscription, PortError> {
        let mut fields = Map::new();
        let mut mask = Vec::new();
        if let Some(push) = &patch.push {
            fields.insert("pushConfig".into(), Value::Object(push_to_wire(push)?));
            mask.push("pushConfig");
        }
        if let Some(seconds) = patch.ack_deadline_seconds {
            check_ack_deadline(seconds)?;
            fields.insert("ackDeadlineSeconds".into(), json!(seconds));
            mask.push("ackDeadlineSeconds");
        }
        if let Some(retry) = &patch.retry_policy {
            check_retry(retry)?;
            fields.insert("retryPolicy".into(), retry_to_wire(retry));
            mask.push("retryPolicy");
        }
        if patch.never_expire {
            // Empty policy = never expires.
            fields.insert("expirationPolicy".into(), json!({}));
            mask.push("expirationPolicy");
        }
        if mask.is_empty() {
            return Err(PortError::InvalidArgument {
                message: "a subscription patch needs at least one field".into(),
            });
        }
        let body = json!({ "subscription": fields, "updateMask": mask.join(",") });
        let wire: WireSubscription = self
            .client
            .patch(self.url(&subscription_path(name)?)?, &body)
            .await?;
        subscription_from_wire(name, wire)
    }

    async fn publish(
        &self,
        topic: &TopicName,
        message: &PubSubMessage,
    ) -> Result<String, PortError> {
        let url = self.url(&format!("{}:publish", topic_path(topic)?))?;
        let body = json!({ "messages": [{
            "data": base64_encode(&message.data),
            "attributes": message.attributes,
        }]});
        let answer: PublishResponse = self.client.post(url, &body).await?;
        match answer.message_ids.as_slice() {
            [id] if !id.is_empty() => Ok(id.clone()),
            other => Err(PortError::Unsupported {
                message: format!("publish to {} returned message IDs {other:?}", topic.topic),
            }),
        }
    }

    async fn delete_topic(&self, name: &TopicName) -> Result<(), PortError> {
        let _: Value = self.client.delete(self.url(&topic_path(name)?)?).await?;
        Ok(())
    }

    async fn delete_subscription(&self, name: &SubscriptionName) -> Result<(), PortError> {
        let _: Value = self
            .client
            .delete(self.url(&subscription_path(name)?)?)
            .await?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct WireTopic {
    name: String,
    #[serde(default)]
    labels: Labels,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSubscription {
    name: String,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    push_config: Option<WirePushConfig>,
    #[serde(default)]
    ack_deadline_seconds: u32,
    #[serde(default)]
    message_retention_duration: Option<String>,
    #[serde(default)]
    expiration_policy: Option<WireExpiration>,
    #[serde(default)]
    retry_policy: Option<WireRetryPolicy>,
    #[serde(default)]
    labels: Labels,
}

/// `retryPolicy`; a field the API leaves out is its default (10 s minimum, 600 s maximum).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRetryPolicy {
    #[serde(default)]
    minimum_backoff: Option<String>,
    #[serde(default)]
    maximum_backoff: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePushConfig {
    #[serde(default)]
    push_endpoint: String,
    #[serde(default)]
    oidc_token: Option<WireOidc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireOidc {
    #[serde(default)]
    service_account_email: String,
    #[serde(default)]
    audience: String,
}

#[derive(Deserialize)]
struct WireExpiration {
    #[serde(default)]
    ttl: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishResponse {
    #[serde(default)]
    message_ids: Vec<String>,
}

/// `pushConfig` of a push subscription: endpoint and the OIDC token.
fn push_to_wire(push: &PushConfig) -> Result<Map<String, Value>, PortError> {
    if push.endpoint.is_empty() {
        return Err(PortError::InvalidArgument {
            message: "a push subscription needs an endpoint".into(),
        });
    }
    let mut wire = Map::new();
    wire.insert("pushEndpoint".into(), json!(push.endpoint));
    if let Some(account) = &push.oidc_service_account {
        let mut oidc = Map::new();
        oidc.insert("serviceAccountEmail".into(), json!(account));
        if let Some(audience) = &push.oidc_audience {
            oidc.insert("audience".into(), json!(audience));
        }
        wire.insert("oidcToken".into(), Value::Object(oidc));
    }
    Ok(wire)
}

fn check_ack_deadline(seconds: u32) -> Result<(), PortError> {
    if ACK_DEADLINE_SECONDS.contains(&seconds) {
        Ok(())
    } else {
        Err(PortError::InvalidArgument {
            message: format!("ack deadline {seconds} s is outside 10–600 s"),
        })
    }
}

/// Both backoffs within 0–600 s, minimum ≤ maximum.
fn check_retry(retry: &RetryPolicy) -> Result<(), PortError> {
    if !BACKOFF.contains(&retry.minimum_backoff)
        || !BACKOFF.contains(&retry.maximum_backoff)
        || retry.minimum_backoff > retry.maximum_backoff
    {
        return Err(PortError::InvalidArgument {
            message: format!(
                "retry backoff {:?}–{:?} is not within 0–600 s with minimum ≤ maximum",
                retry.minimum_backoff, retry.maximum_backoff
            ),
        });
    }
    Ok(())
}

fn retry_to_wire(retry: &RetryPolicy) -> Value {
    json!({
        "minimumBackoff": duration_to_wire(retry.minimum_backoff),
        "maximumBackoff": duration_to_wire(retry.maximum_backoff),
    })
}

fn topic_path(name: &TopicName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/topics/{}",
        name.project,
        path_segment("topic", &name.topic)?
    ))
}

fn subscription_path(name: &SubscriptionName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/subscriptions/{}",
        name.project,
        path_segment("subscription", &name.subscription)?
    ))
}

fn topic_from_wire(name: &TopicName, wire: WireTopic) -> Result<Topic, PortError> {
    if wire.name != topic_path(name)? {
        return Err(unsupported(format!(
            "topic {} answered as `{}`",
            name.resource(),
            wire.name
        )));
    }
    Ok(Topic {
        name: name.clone(),
        labels: wire.labels,
    })
}

/// `projects/<p>/topics/<t>` → [`TopicName`].
fn parse_topic(resource: &str) -> Result<TopicName, PortError> {
    match resource.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", project, "topics", topic] if !topic.is_empty() => Ok(TopicName {
            project: ProjectId::parse(project).map_err(|err| unsupported(err.to_string()))?,
            topic: (*topic).to_owned(),
        }),
        _ => Err(unsupported(format!("`{resource}` is not a topic name"))),
    }
}

fn subscription_from_wire(
    name: &SubscriptionName,
    wire: WireSubscription,
) -> Result<Subscription, PortError> {
    if wire.name != subscription_path(name)? {
        return Err(unsupported(format!(
            "subscription {} answered as `{}`",
            name.subscription, wire.name
        )));
    }
    let topic = if wire.topic == DELETED_TOPIC {
        None
    } else {
        Some(parse_topic(&wire.topic)?)
    };
    let push = wire
        .push_config
        .filter(|config| !config.push_endpoint.is_empty())
        .map(|config| {
            let oidc = config
                .oidc_token
                .filter(|oidc| !oidc.service_account_email.is_empty());
            PushConfig {
                endpoint: config.push_endpoint,
                oidc_service_account: oidc.as_ref().map(|o| o.service_account_email.clone()),
                oidc_audience: oidc
                    .map(|o| o.audience)
                    .filter(|audience| !audience.is_empty()),
            }
        });
    let message_retention = wire
        .message_retention_duration
        .as_deref()
        .map(duration_from_wire)
        .transpose()?;
    // `{}` = never expires. A missing policy is read as the API's default of 31 days, so a
    // subscription whose expiry cannot be seen is never reported as safe.
    let expiration_ttl = match wire.expiration_policy {
        Some(WireExpiration { ttl: None }) => None,
        Some(WireExpiration { ttl: Some(ttl) }) => Some(duration_from_wire(&ttl)?),
        None => Some(Duration::from_secs(31 * 24 * 3600)),
    };
    let backoff = |value: Option<String>, default: u64| -> Result<Duration, PortError> {
        value
            .as_deref()
            .map_or(Ok(Duration::from_secs(default)), duration_from_wire)
    };
    let retry_policy = wire
        .retry_policy
        .map(|retry| -> Result<RetryPolicy, PortError> {
            Ok(RetryPolicy {
                minimum_backoff: backoff(retry.minimum_backoff, 10)?,
                maximum_backoff: backoff(retry.maximum_backoff, 600)?,
            })
        })
        .transpose()?;
    Ok(Subscription {
        name: name.clone(),
        topic,
        push,
        ack_deadline_seconds: wire.ack_deadline_seconds,
        message_retention,
        expiration_ttl,
        retry_policy,
        labels: wire.labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_resources_are_parsed_strictly() {
        let topic = parse_topic("projects/zcd-home-4f2a1c/topics/zcd-ks-budget").expect("topic");
        assert_eq!(topic.topic, "zcd-ks-budget");
        for bad in [
            "zcd-ks-budget",
            "projects/zcd-home-4f2a1c/topics/",
            "projects/X/topics/t",
            "projects/zcd-home-4f2a1c/subscriptions/s",
        ] {
            assert!(parse_topic(bad).is_err(), "{bad}");
        }
    }
}
