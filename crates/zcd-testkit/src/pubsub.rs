//! In-memory [`PubSubApi`]: topics, push subscriptions, topic IAM and a log of published
//! messages (`zcd killswitch test`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    IamPolicy, Labels, NewPushSubscription, PortError, PubSubApi, PubSubMessage, Subscription,
    SubscriptionName, SubscriptionPatch, Topic, TopicName,
};

use crate::iam::Policies;
use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakePubSub`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PubSubCall {
    GetTopic(TopicName),
    CreateTopic {
        name: TopicName,
        labels: Labels,
    },
    GetTopicPolicy(TopicName),
    SetTopicPolicy {
        name: TopicName,
        policy: IamPolicy,
    },
    GetSubscription(SubscriptionName),
    CreatePushSubscription {
        name: SubscriptionName,
        spec: NewPushSubscription,
    },
    PatchSubscription {
        name: SubscriptionName,
        patch: SubscriptionPatch,
    },
    Publish {
        topic: TopicName,
        message: PubSubMessage,
    },
    DeleteTopic(TopicName),
    DeleteSubscription(SubscriptionName),
}

#[derive(Default)]
struct PubSubState {
    topics: BTreeMap<TopicName, Topic>,
    subscriptions: BTreeMap<SubscriptionName, Subscription>,
    policies: Policies,
    published: Vec<(TopicName, String, PubSubMessage)>,
}

/// In-memory Pub/Sub. Subscriptions created through it never expire, as the adapter asks.
#[derive(Default)]
pub struct FakePubSub {
    state: Mutex<PubSubState>,
    recorder: Recorder<PubSubCall>,
}

recording_api!(FakePubSub, PubSubCall);

fn topic_missing(name: &TopicName) -> PortError {
    PortError::NotFound {
        resource: name.resource(),
    }
}

impl FakePubSub {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Messages published to `topic`, oldest first, with their message IDs.
    pub fn published(&self, topic: &TopicName) -> Vec<(String, PubSubMessage)> {
        lock(&self.state)
            .published
            .iter()
            .filter(|(to, _, _)| to == topic)
            .map(|(_, id, message)| (id.clone(), message.clone()))
            .collect()
    }

    /// Puts `subscription` in place as is (no call recorded): a subscription made outside zcd,
    /// e.g. with gcloud's 31-day expiry.
    pub fn insert_subscription(&self, subscription: Subscription) {
        lock(&self.state)
            .subscriptions
            .insert(subscription.name.clone(), subscription);
    }

    /// The stored subscription, if any (no call recorded).
    pub fn subscription(&self, name: &SubscriptionName) -> Option<Subscription> {
        lock(&self.state).subscriptions.get(name).cloned()
    }

    /// Current topic policy, if one was ever read or written.
    pub fn topic_policy(&self, name: &TopicName) -> Option<IamPolicy> {
        lock(&self.state).policies.peek(&name.resource())
    }
}

#[async_trait]
impl PubSubApi for FakePubSub {
    async fn get_topic(&self, name: &TopicName) -> Result<Option<Topic>, PortError> {
        self.recorder.enter(PubSubCall::GetTopic(name.clone()))?;
        Ok(lock(&self.state).topics.get(name).cloned())
    }

    async fn create_topic(&self, name: &TopicName, labels: &Labels) -> Result<Topic, PortError> {
        self.recorder.enter(PubSubCall::CreateTopic {
            name: name.clone(),
            labels: labels.clone(),
        })?;
        let mut state = lock(&self.state);
        if state.topics.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: name.resource(),
            });
        }
        let topic = Topic {
            name: name.clone(),
            labels: labels.clone(),
        };
        state.topics.insert(name.clone(), topic.clone());
        Ok(topic)
    }

    async fn get_topic_policy(&self, name: &TopicName) -> Result<IamPolicy, PortError> {
        self.recorder
            .enter(PubSubCall::GetTopicPolicy(name.clone()))?;
        let mut state = lock(&self.state);
        if !state.topics.contains_key(name) {
            return Err(topic_missing(name));
        }
        Ok(state.policies.get(&name.resource()))
    }

    async fn set_topic_policy(
        &self,
        name: &TopicName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.recorder.enter(PubSubCall::SetTopicPolicy {
            name: name.clone(),
            policy: policy.clone(),
        })?;
        let mut state = lock(&self.state);
        if !state.topics.contains_key(name) {
            return Err(topic_missing(name));
        }
        state.policies.set(&name.resource(), policy)
    }

    async fn get_subscription(
        &self,
        name: &SubscriptionName,
    ) -> Result<Option<Subscription>, PortError> {
        self.recorder
            .enter(PubSubCall::GetSubscription(name.clone()))?;
        Ok(lock(&self.state).subscriptions.get(name).cloned())
    }

    async fn create_push_subscription(
        &self,
        name: &SubscriptionName,
        spec: &NewPushSubscription,
    ) -> Result<Subscription, PortError> {
        self.recorder.enter(PubSubCall::CreatePushSubscription {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        if !(10..=600).contains(&spec.ack_deadline_seconds) {
            return Err(PortError::InvalidArgument {
                message: format!("ack deadline {} s", spec.ack_deadline_seconds),
            });
        }
        let mut state = lock(&self.state);
        if !state.topics.contains_key(&spec.topic) {
            return Err(topic_missing(&spec.topic));
        }
        if state.subscriptions.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: format!(
                    "projects/{}/subscriptions/{}",
                    name.project, name.subscription
                ),
            });
        }
        let subscription = Subscription {
            name: name.clone(),
            topic: Some(spec.topic.clone()),
            push: Some(spec.push.clone()),
            ack_deadline_seconds: spec.ack_deadline_seconds,
            message_retention: Some(spec.message_retention),
            expiration_ttl: None,
            retry_policy: spec.retry_policy,
            labels: spec.labels.clone(),
        };
        state
            .subscriptions
            .insert(name.clone(), subscription.clone());
        Ok(subscription)
    }

    async fn patch_subscription(
        &self,
        name: &SubscriptionName,
        patch: &SubscriptionPatch,
    ) -> Result<Subscription, PortError> {
        self.recorder.enter(PubSubCall::PatchSubscription {
            name: name.clone(),
            patch: patch.clone(),
        })?;
        if patch.is_empty() {
            return Err(PortError::InvalidArgument {
                message: "empty update mask".into(),
            });
        }
        if let Some(seconds) = patch.ack_deadline_seconds
            && !(10..=600).contains(&seconds)
        {
            return Err(PortError::InvalidArgument {
                message: format!("ack deadline {seconds} s"),
            });
        }
        let mut state = lock(&self.state);
        let Some(subscription) = state.subscriptions.get_mut(name) else {
            return Err(PortError::NotFound {
                resource: format!(
                    "projects/{}/subscriptions/{}",
                    name.project, name.subscription
                ),
            });
        };
        if let Some(push) = &patch.push {
            subscription.push = Some(push.clone());
        }
        if let Some(seconds) = patch.ack_deadline_seconds {
            subscription.ack_deadline_seconds = seconds;
        }
        if let Some(retry) = patch.retry_policy {
            subscription.retry_policy = Some(retry);
        }
        if patch.never_expire {
            subscription.expiration_ttl = None;
        }
        Ok(subscription.clone())
    }

    async fn publish(
        &self,
        topic: &TopicName,
        message: &PubSubMessage,
    ) -> Result<String, PortError> {
        self.recorder.enter(PubSubCall::Publish {
            topic: topic.clone(),
            message: message.clone(),
        })?;
        let mut state = lock(&self.state);
        if !state.topics.contains_key(topic) {
            return Err(topic_missing(topic));
        }
        let id = format!("{}", 1000 + state.published.len());
        state
            .published
            .push((topic.clone(), id.clone(), message.clone()));
        Ok(id)
    }

    async fn delete_topic(&self, name: &TopicName) -> Result<(), PortError> {
        self.recorder.enter(PubSubCall::DeleteTopic(name.clone()))?;
        match lock(&self.state).topics.remove(name) {
            Some(_) => Ok(()),
            None => Err(topic_missing(name)),
        }
    }

    async fn delete_subscription(&self, name: &SubscriptionName) -> Result<(), PortError> {
        self.recorder
            .enter(PubSubCall::DeleteSubscription(name.clone()))?;
        match lock(&self.state).subscriptions.remove(name) {
            Some(_) => Ok(()),
            None => Err(PortError::NotFound {
                resource: format!(
                    "projects/{}/subscriptions/{}",
                    name.project, name.subscription
                ),
            }),
        }
    }
}
