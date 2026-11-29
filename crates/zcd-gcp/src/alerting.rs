//! [`AlertingApi`] over the Cloud Monitoring API `v3` (REST): `projects.alertPolicies` and
//! `projects.notificationChannels`, for the opt-in fast tripwire of `zcd init --fast-alerts`.
//!
//! * lists page through `GET v3/projects/<p>/alertPolicies` and `.../notificationChannels`;
//! * a policy is created with `POST v3/projects/<p>/alertPolicies`: every condition is a
//!   `conditionThreshold` on the rate (`ALIGN_RATE` over the alignment, `REDUCE_SUM` across
//!   series) `COMPARISON_GT` the threshold in bytes per second, `duration: 0s` and a trigger
//!   count of 1; conditions are combined with `OR`, the documentation is Markdown and
//!   `alertStrategy.autoClose` closes an incident without new data;
//! * a channel is created with `POST v3/projects/<p>/notificationChannels`, type `pubsub` and the
//!   label `topic` (`projects/<p>/topics/<t>`);
//! * deletes are `DELETE v3/<name>`; a channel is deleted with `force=true` so that a policy
//!   still naming it does not block the delete;
//! * creates are POSTs: never repeated on 5xx or a timeout.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{
    AlertPolicy, AlertPolicySpec, AlertingApi, Labels, NotificationChannel,
    NotificationChannelSpec, PortError, ProjectId,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::labels;
use crate::wire::{duration_to_wire, unsupported};

/// Shortest alignment period Monitoring accepts.
const MIN_ALIGNMENT: Duration = Duration::from_secs(60);
/// Range of `alertStrategy.autoClose` Monitoring accepts (30 min – 7 days).
const AUTO_CLOSE: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(1800)..=Duration::from_secs(7 * 24 * 3600);

/// Cloud Monitoring API v3 alerting adapter.
pub struct AlertingRest {
    client: Arc<GcpClient>,
}

impl AlertingRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().monitoring, "v3/")?,
            relative,
        )
    }

    fn collection(&self, project: &ProjectId, kind: &str) -> Result<Url, PortError> {
        self.url(&format!("projects/{project}/{kind}"))
    }
}

/// Checks that `name` is `projects/<p>/<kind>/<id>` with plain segments, so it cannot reach
/// another path of the API.
fn resource_path<'a>(name: &'a str, kind: &str) -> Result<&'a str, PortError> {
    let parts: Vec<&str> = name.split('/').collect();
    match parts.as_slice() {
        ["projects", project, found, id] if *found == kind => {
            path_segment("project", project)?;
            path_segment(kind, id)?;
            Ok(name)
        }
        _ => Err(PortError::InvalidArgument {
            message: format!("`{name}` is not a projects/<project>/{kind}/<id> name"),
        }),
    }
}

/// The request body of a new policy.
pub fn policy_to_wire(spec: &AlertPolicySpec) -> Result<Value, PortError> {
    labels::validate(&spec.user_labels)?;
    if spec.conditions.is_empty() {
        return Err(PortError::InvalidArgument {
            message: "an alert policy needs at least one condition".to_owned(),
        });
    }
    if !AUTO_CLOSE.contains(&spec.auto_close) {
        return Err(PortError::InvalidArgument {
            message: format!(
                "auto-close must be between 30 minutes and 7 days, not {:?}",
                spec.auto_close
            ),
        });
    }
    let mut conditions = Vec::with_capacity(spec.conditions.len());
    for condition in &spec.conditions {
        if condition.alignment < MIN_ALIGNMENT || condition.alignment.subsec_nanos() != 0 {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "an alignment must be whole seconds and at least 60 s, not {:?}",
                    condition.alignment
                ),
            });
        }
        conditions.push(json!({
            "displayName": condition.display_name,
            "conditionThreshold": {
                "filter": condition.filter,
                "aggregations": [{
                    "alignmentPeriod": duration_to_wire(condition.alignment),
                    "perSeriesAligner": "ALIGN_RATE",
                    "crossSeriesReducer": "REDUCE_SUM",
                }],
                "comparison": "COMPARISON_GT",
                "thresholdValue": condition.threshold,
                "duration": "0s",
                "trigger": {"count": 1},
            },
        }));
    }
    Ok(json!({
        "displayName": spec.display_name,
        "userLabels": spec.user_labels,
        "documentation": {"content": spec.documentation, "mimeType": "text/markdown"},
        "conditions": conditions,
        "combiner": "OR",
        "enabled": true,
        "notificationChannels": spec.notification_channels,
        "alertStrategy": {"autoClose": duration_to_wire(spec.auto_close)},
    }))
}

/// The request body of a new `pubsub` channel.
pub fn channel_to_wire(spec: &NotificationChannelSpec) -> Result<Value, PortError> {
    labels::validate(&spec.user_labels)?;
    resource_path(&spec.topic, "topics")?;
    Ok(json!({
        "type": "pubsub",
        "displayName": spec.display_name,
        "labels": {"topic": spec.topic},
        "userLabels": spec.user_labels,
        "enabled": true,
    }))
}

#[async_trait]
impl AlertingApi for AlertingRest {
    async fn list_alert_policies(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<AlertPolicy>, PortError> {
        let mut out = Vec::new();
        self.client
            .get_all_pages(
                self.collection(project, "alertPolicies")?,
                |page: PolicyPage| {
                    for wire in page.alert_policies {
                        out.push(wire.into_policy()?);
                    }
                    Ok(page.next_page_token)
                },
            )
            .await?;
        Ok(out)
    }

    async fn create_alert_policy(
        &self,
        project: &ProjectId,
        spec: &AlertPolicySpec,
    ) -> Result<AlertPolicy, PortError> {
        let body = policy_to_wire(spec)?;
        let wire: WirePolicy = self
            .client
            .post(self.collection(project, "alertPolicies")?, &body)
            .await?;
        wire.into_policy()
    }

    async fn delete_alert_policy(&self, name: &str) -> Result<(), PortError> {
        let url = self.url(resource_path(name, "alertPolicies")?)?;
        let _: Value = self.client.delete(url).await?;
        Ok(())
    }

    async fn list_notification_channels(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<NotificationChannel>, PortError> {
        let mut out = Vec::new();
        self.client
            .get_all_pages(
                self.collection(project, "notificationChannels")?,
                |page: ChannelPage| {
                    for wire in page.notification_channels {
                        out.push(wire.into_channel()?);
                    }
                    Ok(page.next_page_token)
                },
            )
            .await?;
        Ok(out)
    }

    async fn create_notification_channel(
        &self,
        project: &ProjectId,
        spec: &NotificationChannelSpec,
    ) -> Result<NotificationChannel, PortError> {
        let body = channel_to_wire(spec)?;
        let wire: WireChannel = self
            .client
            .post(self.collection(project, "notificationChannels")?, &body)
            .await?;
        wire.into_channel()
    }

    async fn delete_notification_channel(&self, name: &str) -> Result<(), PortError> {
        let mut url = self.url(resource_path(name, "notificationChannels")?)?;
        url.query_pairs_mut().append_pair("force", "true");
        let _: Value = self.client.delete(url).await?;
        Ok(())
    }
}

/// One page of `projects.alertPolicies.list`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyPage {
    #[serde(default)]
    alert_policies: Vec<WirePolicy>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// One page of `projects.notificationChannels.list`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChannelPage {
    #[serde(default)]
    notification_channels: Vec<WireChannel>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePolicy {
    #[serde(default)]
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    user_labels: Labels,
    #[serde(default)]
    notification_channels: Vec<String>,
    #[serde(default)]
    conditions: Vec<Value>,
}

impl WirePolicy {
    fn into_policy(self) -> Result<AlertPolicy, PortError> {
        if self.name.is_empty() {
            return Err(unsupported("an alert policy without a name".to_owned()));
        }
        Ok(AlertPolicy {
            name: self.name,
            display_name: self.display_name,
            user_labels: self.user_labels,
            notification_channels: self.notification_channels,
            conditions: self.conditions.len(),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireChannel {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    channel_type: String,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    user_labels: Labels,
}

impl WireChannel {
    fn into_channel(mut self) -> Result<NotificationChannel, PortError> {
        if self.name.is_empty() {
            return Err(unsupported(
                "a notification channel without a name".to_owned(),
            ));
        }
        Ok(NotificationChannel {
            name: self.name,
            channel_type: self.channel_type,
            topic: self.labels.remove("topic"),
            user_labels: self.user_labels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_must_be_plain_resource_names_of_the_kind() {
        assert!(resource_path("projects/p-1/alertPolicies/123", "alertPolicies").is_ok());
        for bad in [
            "projects/p-1/alertPolicies/123/../x",
            "projects/p-1/notificationChannels/1",
            "alertPolicies/1",
            "projects/p 1/alertPolicies/1",
            "projects/p-1/alertPolicies/",
        ] {
            assert!(resource_path(bad, "alertPolicies").is_err(), "{bad}");
        }
    }
}
