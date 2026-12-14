//! Pub/Sub: the budget topic, the kill switch's push subscription and test messages
//! (`zcd killswitch test`).

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;

use super::{IamPolicy, Labels, PortError, ProjectId};

/// `projects/{project}/topics/{topic}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TopicName {
    pub project: ProjectId,
    pub topic: String,
}

impl TopicName {
    /// Full resource name, as budgets reference it (`notificationsRule.pubsubTopic`).
    pub fn resource(&self) -> String {
        format!("projects/{}/topics/{}", self.project, self.topic)
    }
}

/// Observed topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topic {
    pub name: TopicName,
    pub labels: Labels,
}

/// `projects/{project}/subscriptions/{subscription}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubscriptionName {
    pub project: ProjectId,
    pub subscription: String,
}

/// Push delivery settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushConfig {
    /// HTTPS URL of the receiver (the kill switch's `run.app` URL).
    pub endpoint: String,
    /// Service account that signs the OIDC token (`zcd-ks-push@`); `None` = no token.
    pub oidc_service_account: Option<String>,
    /// OIDC audience; `None` lets Pub/Sub use the endpoint URL.
    pub oidc_audience: Option<String>,
}

/// Redelivery backoff of a subscription (`retryPolicy`): Pub/Sub waits between `minimum` and
/// `maximum` (each 0–600 s) before redelivering a message the receiver did not acknowledge.
/// Without it a failing receiver is retried at once, again and again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub minimum_backoff: Duration,
    pub maximum_backoff: Duration,
}

/// A push subscription to create. zcd's subscriptions never expire: the default 31-day
/// inactivity expiry would silently disconnect the kill switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPushSubscription {
    pub topic: TopicName,
    pub push: PushConfig,
    /// 10–600; the kill switch uses 600 (its request timeout).
    pub ack_deadline_seconds: u32,
    /// How long unacknowledged messages are kept (10 min – 7 days).
    pub message_retention: Duration,
    /// `None` = Pub/Sub's immediate redelivery.
    pub retry_policy: Option<RetryPolicy>,
    pub labels: Labels,
}

/// In-place changes to an existing subscription (`subscriptions.patch`): only the fields
/// set here change, with an `updateMask` of exactly those fields, and the messages in its queue
/// stay. `None` (or `false`) leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionPatch {
    /// The whole push config (endpoint and OIDC token).
    pub push: Option<PushConfig>,
    pub ack_deadline_seconds: Option<u32>,
    pub retry_policy: Option<RetryPolicy>,
    /// `true`: never expire (`expirationPolicy: {}`).
    pub never_expire: bool,
}

impl SubscriptionPatch {
    /// `true` when the patch changes nothing.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Observed subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub name: SubscriptionName,
    /// `None` once the topic was deleted (`_deleted-topic_`).
    pub topic: Option<TopicName>,
    /// `None` for a pull subscription.
    pub push: Option<PushConfig>,
    pub ack_deadline_seconds: u32,
    pub message_retention: Option<Duration>,
    /// Inactivity expiry; `None` = never expires.
    pub expiration_ttl: Option<Duration>,
    /// `None` = no `retryPolicy` (immediate redelivery).
    pub retry_policy: Option<RetryPolicy>,
    pub labels: Labels,
}

/// One message to publish. `data` is sent base64-encoded by the adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PubSubMessage {
    pub data: Vec<u8>,
    pub attributes: BTreeMap<String, String>,
}

/// Pub/Sub API v1.
#[async_trait]
pub trait PubSubApi: Send + Sync {
    /// A topic, `None` if missing.
    async fn get_topic(&self, name: &TopicName) -> Result<Option<Topic>, PortError>;
    /// Creates a topic; [`PortError::AlreadyExists`] if it exists (re-read).
    async fn create_topic(&self, name: &TopicName, labels: &Labels) -> Result<Topic, PortError>;
    /// Topic IAM policy (the billing service publishes into the budget topic).
    async fn get_topic_policy(&self, name: &TopicName) -> Result<IamPolicy, PortError>;
    /// Writes an edited topic policy with its etag.
    async fn set_topic_policy(
        &self,
        name: &TopicName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError>;
    /// A subscription, `None` if missing.
    async fn get_subscription(
        &self,
        name: &SubscriptionName,
    ) -> Result<Option<Subscription>, PortError>;
    /// Creates a push subscription; [`PortError::AlreadyExists`] if it exists (re-read).
    async fn create_push_subscription(
        &self,
        name: &SubscriptionName,
        spec: &NewPushSubscription,
    ) -> Result<Subscription, PortError>;
    /// Changes the fields `patch` sets on an existing subscription (`subscriptions.patch`);
    /// queued messages stay. [`PortError::NotFound`] if it is gone, [`PortError::InvalidArgument`]
    /// for an empty patch.
    async fn patch_subscription(
        &self,
        name: &SubscriptionName,
        patch: &SubscriptionPatch,
    ) -> Result<Subscription, PortError>;
    /// Publishes one message and returns its message ID (`zcd killswitch test`, behind the
    /// gate). Not retried on 5xx or timeouts: a repeat could deliver a second fake budget alert.
    async fn publish(
        &self,
        topic: &TopicName,
        message: &PubSubMessage,
    ) -> Result<String, PortError>;
    /// Deletes a topic (its subscriptions stay, detached). [`PortError::NotFound`] when there is
    /// no such topic.
    async fn delete_topic(&self, name: &TopicName) -> Result<(), PortError> {
        Err(PortError::Unsupported {
            message: format!("deleting the Pub/Sub topic {} is not supported", name.topic),
        })
    }
    /// Deletes a subscription. [`PortError::NotFound`] when there is no such subscription.
    async fn delete_subscription(&self, name: &SubscriptionName) -> Result<(), PortError> {
        Err(PortError::Unsupported {
            message: format!(
                "deleting the Pub/Sub subscription {} is not supported",
                name.subscription
            ),
        })
    }
}
