//! Call recording and one-shot fault injection shared by every fake.

use std::sync::{Mutex, MutexGuard, PoisonError};

use zcd_core::ports::PortError;

/// Locks a mutex, ignoring poisoning: a panicking test thread must not turn every later
/// assertion on the same fake into a second, confusing panic.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Matcher<C> = Box<dyn Fn(&C) -> bool + Send + Sync>;

/// Records every call of a fake in order and hands out injected failures of type `E`
/// ([`PortError`] for the ports, `io::Error` / `RepoError` for the local stores).
pub struct Recorder<C, E = PortError> {
    calls: Mutex<Vec<C>>,
    faults: Mutex<Vec<(Matcher<C>, E)>>,
}

impl<C, E> Default for Recorder<C, E> {
    fn default() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            faults: Mutex::new(Vec::new()),
        }
    }
}

impl<C: Clone, E> Recorder<C, E> {
    /// Records `call`. If an injected fault matches it, the fault is consumed and returned, and
    /// the fake must not change its state (the call "failed at the API").
    pub fn enter(&self, call: C) -> Result<(), E> {
        let fault = {
            let mut faults = lock(&self.faults);
            faults
                .iter()
                .position(|(matches, _)| matches(&call))
                .map(|index| faults.remove(index).1)
        };
        lock(&self.calls).push(call);
        fault.map_or(Ok(()), Err)
    }

    /// All calls so far, oldest first.
    pub fn calls(&self) -> Vec<C> {
        lock(&self.calls).clone()
    }

    /// Forgets the recorded calls (state and pending faults stay).
    pub fn clear(&self) {
        lock(&self.calls).clear();
    }

    /// Makes the next call matching `matches` fail with `error` (one-shot, first match wins).
    pub fn fail_next(&self, matches: impl Fn(&C) -> bool + Send + Sync + 'static, error: E) {
        lock(&self.faults).push((Box::new(matches), error));
    }
}

/// Adds `calls`, `clear_calls` and `fail_next` to a fake that has a `recorder` field.
macro_rules! recording_api {
    ($fake:ty, $call:ty) => {
        $crate::record::recording_api!($fake, $call, zcd_core::ports::PortError);
    };
    ($fake:ty, $call:ty, $error:ty) => {
        impl $fake {
            /// Every call so far, oldest first.
            pub fn calls(&self) -> Vec<$call> {
                self.recorder.calls()
            }

            /// Forgets the recorded calls.
            pub fn clear_calls(&self) {
                self.recorder.clear()
            }

            /// Makes the next call matching `matches` fail with `error`, without changing state.
            pub fn fail_next(
                &self,
                matches: impl Fn(&$call) -> bool + Send + Sync + 'static,
                error: $error,
            ) {
                self.recorder.fail_next(matches, error)
            }
        }
    };
}

pub(crate) use recording_api;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_fire_once_on_the_first_matching_call() {
        let recorder: Recorder<&'static str> = Recorder::default();
        recorder.fail_next(
            |call| *call == "b",
            PortError::Unavailable {
                message: "x".into(),
            },
        );
        assert_eq!(recorder.enter("a"), Ok(()));
        assert!(recorder.enter("b").is_err());
        assert_eq!(recorder.enter("b"), Ok(()));
        assert_eq!(recorder.calls(), ["a", "b", "b"]);
        recorder.clear();
        assert!(recorder.calls().is_empty());
    }
}
