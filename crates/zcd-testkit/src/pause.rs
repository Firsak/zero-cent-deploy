//! [`RecordingPause`]: the core's [`Pause`] port for tests. It returns at once, like
//! `zcd_core::reconcile::NoPause`, and records every requested wait with its reason, so a test
//! can check how often, how long and why a reconciler would have waited.

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use zcd_core::reconcile::Pause;

use crate::record::lock;

/// A [`Pause`] that never waits and records each duration and reason, oldest first.
#[derive(Debug, Default)]
pub struct RecordingPause {
    pauses: Mutex<Vec<(Duration, String)>>,
}

impl RecordingPause {
    /// No pauses recorded yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every requested pause so far, oldest first.
    pub fn pauses(&self) -> Vec<Duration> {
        lock(&self.pauses)
            .iter()
            .map(|(duration, _)| *duration)
            .collect()
    }

    /// The progress note of every pause so far, oldest first.
    pub fn reasons(&self) -> Vec<String> {
        lock(&self.pauses)
            .iter()
            .map(|(_, reason)| reason.clone())
            .collect()
    }
}

#[async_trait]
impl Pause for RecordingPause {
    async fn pause(&self, duration: Duration, reason: &str) {
        lock(&self.pauses).push((duration, reason.to_owned()));
    }

    /// Ends at once and is not recorded: a time limit is no wait.
    async fn time_limit(&self, _duration: Duration) {}
}
