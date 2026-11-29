//! In-memory [`AlertingApi`]: Cloud Monitoring alert policies and notification channels.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    AlertPolicy, AlertPolicySpec, AlertingApi, NotificationChannel, NotificationChannelSpec,
    PortError, ProjectId,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeAlerting`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertingCall {
    ListPolicies(ProjectId),
    CreatePolicy {
        project: ProjectId,
        spec: AlertPolicySpec,
    },
    DeletePolicy(String),
    ListChannels(ProjectId),
    CreateChannel {
        project: ProjectId,
        spec: NotificationChannelSpec,
    },
    DeleteChannel(String),
}

/// In-memory alerting of every project: names are `projects/<p>/alertPolicies/<n>` and
/// `projects/<p>/notificationChannels/<n>`, numbered in creation order.
#[derive(Default)]
pub struct FakeAlerting {
    policies: Mutex<BTreeMap<String, (ProjectId, AlertPolicy)>>,
    channels: Mutex<BTreeMap<String, (ProjectId, NotificationChannel)>>,
    next: Mutex<u64>,
    recorder: Recorder<AlertingCall>,
}

recording_api!(FakeAlerting, AlertingCall);

impl FakeAlerting {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    fn id(&self) -> u64 {
        let mut next = lock(&self.next);
        *next += 1;
        *next
    }

    /// Adds a policy made outside zcd (or by an earlier run).
    pub fn insert_policy(&self, project: &ProjectId, policy: AlertPolicy) {
        lock(&self.policies).insert(policy.name.clone(), (project.clone(), policy));
    }

    /// Adds a channel made outside zcd (or by an earlier run).
    pub fn insert_channel(&self, project: &ProjectId, channel: NotificationChannel) {
        lock(&self.channels).insert(channel.name.clone(), (project.clone(), channel));
    }

    /// The policies of `project`.
    pub fn policies(&self, project: &ProjectId) -> Vec<AlertPolicy> {
        lock(&self.policies)
            .values()
            .filter(|(p, _)| p == project)
            .map(|(_, policy)| policy.clone())
            .collect()
    }

    /// The channels of `project`.
    pub fn channels(&self, project: &ProjectId) -> Vec<NotificationChannel> {
        lock(&self.channels)
            .values()
            .filter(|(p, _)| p == project)
            .map(|(_, channel)| channel.clone())
            .collect()
    }
}

#[async_trait]
impl AlertingApi for FakeAlerting {
    async fn list_alert_policies(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<AlertPolicy>, PortError> {
        self.recorder
            .enter(AlertingCall::ListPolicies(project.clone()))?;
        Ok(self.policies(project))
    }

    async fn create_alert_policy(
        &self,
        project: &ProjectId,
        spec: &AlertPolicySpec,
    ) -> Result<AlertPolicy, PortError> {
        self.recorder.enter(AlertingCall::CreatePolicy {
            project: project.clone(),
            spec: spec.clone(),
        })?;
        let policy = AlertPolicy {
            name: format!("projects/{project}/alertPolicies/{}", self.id()),
            display_name: spec.display_name.clone(),
            user_labels: spec.user_labels.clone(),
            notification_channels: spec.notification_channels.clone(),
            conditions: spec.conditions.len(),
        };
        self.insert_policy(project, policy.clone());
        Ok(policy)
    }

    async fn delete_alert_policy(&self, name: &str) -> Result<(), PortError> {
        self.recorder
            .enter(AlertingCall::DeletePolicy(name.to_owned()))?;
        lock(&self.policies)
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| PortError::NotFound {
                resource: name.to_owned(),
            })
    }

    async fn list_notification_channels(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<NotificationChannel>, PortError> {
        self.recorder
            .enter(AlertingCall::ListChannels(project.clone()))?;
        Ok(self.channels(project))
    }

    async fn create_notification_channel(
        &self,
        project: &ProjectId,
        spec: &NotificationChannelSpec,
    ) -> Result<NotificationChannel, PortError> {
        self.recorder.enter(AlertingCall::CreateChannel {
            project: project.clone(),
            spec: spec.clone(),
        })?;
        let channel = NotificationChannel {
            name: format!("projects/{project}/notificationChannels/{}", self.id()),
            channel_type: "pubsub".to_owned(),
            topic: Some(spec.topic.clone()),
            user_labels: spec.user_labels.clone(),
        };
        self.insert_channel(project, channel.clone());
        Ok(channel)
    }

    async fn delete_notification_channel(&self, name: &str) -> Result<(), PortError> {
        self.recorder
            .enter(AlertingCall::DeleteChannel(name.to_owned()))?;
        lock(&self.channels)
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| PortError::NotFound {
                resource: name.to_owned(),
            })
    }
}
