//! Waiting out a fresh API enablement.
//!
//! Right after `services:batchEnable`, an API keeps answering 403 `SERVICE_DISABLED` for up to
//! about a minute (seen with the Budgets API). [`EnablementWait`] repeats a call
//! that failed that way every 20 s for up to 3 minutes; every other result is returned as is.
//! The sleep is injectable, so tests check the schedule without waiting.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use zcd_core::ports::PortError;

/// Async sleep function: `tokio::time::sleep` in production, a recorder in tests.
pub type Sleeper = Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The production sleeper.
pub fn tokio_sleeper() -> Sleeper {
    Arc::new(|duration| Box::pin(tokio::time::sleep(duration)))
}

/// Retry schedule for [`PortError::ServiceDisabled`].
#[derive(Clone)]
pub struct EnablementWait {
    /// Pause between attempts (20 s).
    pub interval: Duration,
    /// Total waiting budget (3 min): at most `timeout / interval` retries.
    pub timeout: Duration,
    sleeper: Sleeper,
}

impl Default for EnablementWait {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(20),
            timeout: Duration::from_secs(180),
            sleeper: tokio_sleeper(),
        }
    }
}

impl fmt::Debug for EnablementWait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnablementWait")
            .field("interval", &self.interval)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl EnablementWait {
    /// Same schedule with another sleep function (tests).
    pub fn with_sleeper(mut self, sleeper: Sleeper) -> Self {
        self.sleeper = sleeper;
        self
    }

    /// Runs `call`, repeating it after [`EnablementWait::interval`] while it fails with
    /// [`PortError::ServiceDisabled`] and the waiting budget lasts. The last error is returned
    /// when the budget is used up.
    pub async fn run<T, F, Fut>(&self, mut call: F) -> Result<T, PortError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, PortError>>,
    {
        let mut waited = Duration::ZERO;
        loop {
            match call().await {
                Err(PortError::ServiceDisabled { .. })
                    if !self.interval.is_zero() && waited + self.interval <= self.timeout =>
                {
                    (self.sleeper)(self.interval).await;
                    waited += self.interval;
                }
                other => return other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn recording() -> (Sleeper, Arc<Mutex<Vec<Duration>>>) {
        let slept = Arc::new(Mutex::new(Vec::new()));
        let log = slept.clone();
        let sleeper: Sleeper = Arc::new(move |duration| {
            log.lock().expect("sleep log").push(duration);
            Box::pin(async {})
        });
        (sleeper, slept)
    }

    fn disabled() -> PortError {
        PortError::ServiceDisabled {
            service: "billingbudgets.googleapis.com".into(),
            project: "zcd-home-4f2a1c".into(),
        }
    }

    #[tokio::test]
    async fn retries_every_20_seconds_for_3_minutes_then_gives_up() {
        let (sleeper, slept) = recording();
        let wait = EnablementWait::default().with_sleeper(sleeper);
        let mut calls = 0;
        let result: Result<(), PortError> = wait
            .run(|| {
                calls += 1;
                async { Err(disabled()) }
            })
            .await;
        assert_eq!(result, Err(disabled()));
        assert_eq!(calls, 10, "first call + 9 retries");
        assert_eq!(
            *slept.lock().expect("log"),
            vec![Duration::from_secs(20); 9]
        );
    }

    #[tokio::test]
    async fn stops_at_the_first_other_result() {
        let (sleeper, slept) = recording();
        let wait = EnablementWait::default().with_sleeper(sleeper);
        let mut calls = 0;
        let result = wait
            .run(|| {
                calls += 1;
                let outcome = if calls < 3 {
                    Err(disabled())
                } else {
                    Ok(calls)
                };
                async move { outcome }
            })
            .await;
        assert_eq!(result, Ok(3));
        assert_eq!(slept.lock().expect("log").len(), 2);
        let denied = PortError::PermissionDenied {
            message: "no".into(),
        };
        let result: Result<(), PortError> = wait.run(|| async { Err(denied.clone()) }).await;
        assert_eq!(result, Err(denied));
        assert_eq!(
            slept.lock().expect("log").len(),
            2,
            "no wait for other errors"
        );
    }
}
