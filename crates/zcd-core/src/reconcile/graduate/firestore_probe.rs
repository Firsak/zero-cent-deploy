//! When a change of Firestore access has really arrived.
//!
//! Maintenance mode for Firestore swaps the role of the app's service account (`datastore.user`
//! to `datastore.viewer` and back). Google applies such a change gradually, and it flickers:
//! verified live, the first refused write came 1.3 min after the change and writes still
//! alternated between refused and accepted until about 3.5 min; on the way back the first write
//! worked after 1.5 min and refusals still came 4.5 min after the change. Google's IAM
//! documentation says a change usually arrives within 2 minutes and can take 7 or more.
//!
//! A probe job writes and deletes one document every [`PROBE_INTERVAL`]. The state counts as
//! reached ([`FirestoreConvergence::judge`]) only when both hold:
//! * the last [`STREAK`] probes after the change all saw the expected result (a refusal for
//!   read-only, a write for writable); any other result starts the count again;
//! * the last of them came at least [`SETTLE`] after the change.
//!
//! [`TIMEOUT`] after the change without that, the stage stops (turning the mode on, it takes
//! the mode back off). The judgement is a pure function of the probe results, so it is tested on
//! series like the live ones.

use std::time::{Duration, SystemTime};

/// How often the probe job writes.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// Probes in a row that must agree.
pub const STREAK: usize = 8;
/// The least time from the change to the last of those probes.
pub const SETTLE: Duration = Duration::from_secs(7 * 60);
/// Time from the change after which the stage stops.
pub const TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// The window a plan states for one direction, from fastest to usual.
pub const PLANNED_WINDOW: (Duration, Duration) =
    (Duration::from_secs(7 * 60), Duration::from_secs(10 * 60));

/// The result of one write probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteProbe {
    /// The document was written (and deleted).
    Written,
    /// `PERMISSION_DENIED`.
    Denied,
    /// Anything else (unavailable, a timeout): neither state, it breaks a streak.
    Failed,
}

/// The access the change is meant to give.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// Maintenance mode on: every write refused.
    ReadOnly,
    /// Maintenance mode off: writes work.
    Writable,
}

impl Target {
    /// The probe result this target expects.
    pub fn expected(self) -> WriteProbe {
        match self {
            Self::ReadOnly => WriteProbe::Denied,
            Self::Writable => WriteProbe::Written,
        }
    }
}

/// Where the change stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Convergence {
    /// The target holds: [`STREAK`] probes in a row agree, the last at `at`.
    Reached { at: SystemTime },
    /// Not yet: `streak` probes in a row agree so far.
    Waiting { streak: usize },
    /// [`TIMEOUT`] passed without reaching the target.
    TimedOut { streak: usize },
}

/// The judgement of one IAM change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirestoreConvergence {
    pub target: Target,
    /// When zcd changed the role (the IAM policy write returned).
    pub iam_changed_at: SystemTime,
}

impl FirestoreConvergence {
    pub fn new(target: Target, iam_changed_at: SystemTime) -> Self {
        Self {
            target,
            iam_changed_at,
        }
    }

    /// Judges the probe results so far (`series`, in the order they came) at `now`. Probes
    /// from before the change do not count.
    pub fn judge(&self, series: &[(SystemTime, WriteProbe)], now: SystemTime) -> Convergence {
        let expected = self.target.expected();
        let after: Vec<&(SystemTime, WriteProbe)> = series
            .iter()
            .filter(|(at, _)| *at >= self.iam_changed_at)
            .collect();
        let streak = after
            .iter()
            .rev()
            .take_while(|(_, result)| *result == expected)
            .count();
        if streak >= STREAK
            && let Some((last, _)) = after.last()
            && self.since_change(*last) >= SETTLE
        {
            return Convergence::Reached { at: *last };
        }
        let latest = after.last().map_or(now, |(at, _)| (*at).max(now));
        if self.since_change(latest) >= TIMEOUT {
            Convergence::TimedOut { streak }
        } else {
            Convergence::Waiting { streak }
        }
    }

    fn since_change(&self, at: SystemTime) -> Duration {
        at.duration_since(self.iam_changed_at)
            .unwrap_or(Duration::ZERO)
    }
}
