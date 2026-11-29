//! Cloud Monitoring alerting: the alert policy and the Pub/Sub notification channel of the
//! opt-in fast tripwire (`zcd init --fast-alerts`). Monitoring publishes incident notifications
//! to the budget topic, so the kill switch hears of them on its push endpoint within minutes.

use std::time::Duration;

use async_trait::async_trait;

use super::{Labels, PortError, ProjectId};

/// An alert policy as zcd reads it (`projects.alertPolicies`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPolicy {
    /// `projects/<p>/alertPolicies/<id>`.
    pub name: String,
    pub display_name: String,
    pub user_labels: Labels,
    /// Full names of the notification channels it notifies.
    pub notification_channels: Vec<String>,
    /// Number of conditions (each is one metric reference Google bills for).
    pub conditions: usize,
}

/// One metric-threshold condition: the rate of `filter` (bytes per second after `ALIGN_RATE`
/// over `alignment`, summed across series) above `threshold`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertCondition {
    pub display_name: String,
    pub filter: String,
    /// Bytes per second.
    pub threshold: u64,
    pub alignment: Duration,
}

/// An alert policy zcd creates: conditions combined with OR, one notification channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPolicySpec {
    pub display_name: String,
    pub user_labels: Labels,
    pub conditions: Vec<AlertCondition>,
    pub notification_channels: Vec<String>,
    /// Markdown included in notifications.
    pub documentation: String,
    /// An open incident without new data closes after this long.
    pub auto_close: Duration,
}

/// A notification channel as zcd reads it (`projects.notificationChannels`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationChannel {
    /// `projects/<p>/notificationChannels/<id>`.
    pub name: String,
    /// `pubsub`, `email`, ...
    pub channel_type: String,
    /// The `topic` label of a `pubsub` channel (`projects/<p>/topics/<t>`).
    pub topic: Option<String>,
    pub user_labels: Labels,
}

/// A `pubsub` notification channel zcd creates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationChannelSpec {
    pub display_name: String,
    /// `projects/<p>/topics/<t>`.
    pub topic: String,
    pub user_labels: Labels,
}

/// Cloud Monitoring v3 alert policies and notification channels of one project.
#[async_trait]
pub trait AlertingApi: Send + Sync {
    /// Every alert policy of the project.
    async fn list_alert_policies(&self, project: &ProjectId)
    -> Result<Vec<AlertPolicy>, PortError>;
    /// Creates a policy (a POST: never repeated on 5xx or a timeout).
    async fn create_alert_policy(
        &self,
        project: &ProjectId,
        spec: &AlertPolicySpec,
    ) -> Result<AlertPolicy, PortError>;
    /// Deletes a policy by full name; [`PortError::NotFound`] when it is gone.
    async fn delete_alert_policy(&self, name: &str) -> Result<(), PortError>;
    /// Every notification channel of the project.
    async fn list_notification_channels(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<NotificationChannel>, PortError>;
    /// Creates a channel (a POST: never repeated on 5xx or a timeout).
    async fn create_notification_channel(
        &self,
        project: &ProjectId,
        spec: &NotificationChannelSpec,
    ) -> Result<NotificationChannel, PortError>;
    /// Deletes a channel by full name (`force`: also from policies that still name it);
    /// [`PortError::NotFound`] when it is gone.
    async fn delete_notification_channel(&self, name: &str) -> Result<(), PortError>;
}
