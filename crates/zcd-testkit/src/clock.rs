//! One clock for every fake that stamps a time (a VM's last start, a secret version's creation):
//! each stamp is one second after the previous one, so the order of events in a test is the
//! order of their stamps.
//!
//! [`SteppingClock`] and [`ClockPause`] are the core's `Clock` and `Pause` for steps that wait
//! for a deadline: the clock moves only when the pause waits.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::reconcile::{Clock, Pause};

use crate::record::lock;

/// 2026-11-13T00:00:00Z.
const START_SECS: u64 = 1_794_960_000;

static NEXT: AtomicU64 = AtomicU64::new(START_SECS);

/// The next stamp, strictly later than every earlier one.
pub fn tick() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NEXT.fetch_add(1, Ordering::Relaxed))
}

/// A [`Clock`] for tests of steps that wait for a deadline: it stands still until a
/// [`ClockPause`] made from it waits, and then moves on by exactly the waited duration. A
/// reconciler that loops "pause, then read the clock" sees time pass as it would live, and the
/// test finishes at once.
#[derive(Debug, Clone)]
pub struct SteppingClock {
    now: Arc<Mutex<SystemTime>>,
}

impl SteppingClock {
    /// A clock standing at `start`.
    pub fn at(start: SystemTime) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    /// A clock standing at 2026-11-13T00:00:00Z, like the first [`tick`].
    pub fn new() -> Self {
        Self::at(UNIX_EPOCH + Duration::from_secs(START_SECS))
    }

    /// Moves the clock on by `duration` (a test simulating time that passes outside a pause).
    pub fn advance(&self, duration: Duration) {
        let mut now = lock(&self.now);
        *now += duration;
    }

    /// A [`Pause`] that moves this clock.
    pub fn pause(&self) -> ClockPause {
        ClockPause {
            clock: self.clone(),
            pauses: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Default for SteppingClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SteppingClock {
    fn now(&self) -> SystemTime {
        *lock(&self.now)
    }
}

/// A [`Pause`] that returns at once and moves its [`SteppingClock`] on by the requested
/// duration: a pause is the time passing. Like [`RecordingPause`](crate::RecordingPause), it
/// records each pause with its reason.
#[derive(Debug, Clone)]
pub struct ClockPause {
    clock: SteppingClock,
    pauses: Arc<Mutex<Vec<(Duration, String)>>>,
}

impl ClockPause {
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

    /// The sum of every pause so far.
    pub fn total(&self) -> Duration {
        lock(&self.pauses)
            .iter()
            .map(|(duration, _)| *duration)
            .sum()
    }
}

#[async_trait]
impl Pause for ClockPause {
    async fn pause(&self, duration: Duration, reason: &str) {
        self.clock.advance(duration);
        lock(&self.pauses).push((duration, reason.to_owned()));
    }

    /// Moves the clock to the end of the limit, unrecorded. With these fakes a limited future
    /// is ready on its first poll and wins before the limit is ever polled, so the clock moves
    /// only for a future that never answers.
    async fn time_limit(&self, duration: Duration) {
        self.clock.advance(duration);
    }
}
