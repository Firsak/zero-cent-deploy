//! Shared reads, served stale while they revalidate.
//!
//! Each key (the project search, the inventory, the audit of a project, …) keeps the last good
//! result and the last result of any kind:
//! * a panel gets the last good result at once (else the last result), with its age;
//! * when the last read is [`REFRESH_AFTER`] old, the request that sees it starts one read in
//!   the background (one in flight per key, whoever asks) and still answers from the old
//!   result, marked as refreshing; the next load shows the new data;
//! * a read that fails, or brings back only part of the data, never replaces a good result: the
//!   good one stays, with a note why the refresh failed;
//! * only the very first read (nothing kept yet) is waited for, and a result [`HARD_CAP`] old:
//!   the panel then waits for the refresh within its deadline and falls back to the old result,
//!   marked stale;
//! * nothing reads on its own: without requests (after the prefetch at start) the dashboard
//!   sends nothing.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use tokio::time::Instant;

/// A result this old is refreshed in the background.
pub const REFRESH_AFTER: Duration = Duration::from_secs(30);
/// A result this old is not served without trying a refresh first.
pub const HARD_CAP: Duration = Duration::from_secs(600);

/// How a caller uses the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A panel: the kept result at once, unless there is none or it is [`HARD_CAP`] old.
    Panel,
    /// A read that builds on this one (the inventory on the project search): waits for the
    /// refresh when the kept result is [`REFRESH_AFTER`] old.
    Fresh,
}

/// How fresh a served result is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Freshness {
    /// When the oldest result behind the panel was read (the machine's clock).
    pub read_at: SystemTime,
    /// How long ago.
    pub age: Duration,
    /// A refresh is running; the next load shows its result.
    pub refreshing: bool,
    /// Older than [`HARD_CAP`]: the refresh did not bring a good result in time.
    pub stale: bool,
    /// Refreshes that failed after the served result: when, and why.
    pub failures: Vec<(SystemTime, String)>,
}

impl Freshness {
    /// The freshness of a panel built from both results.
    pub fn and(mut self, other: &Freshness) -> Self {
        if other.age > self.age {
            self.read_at = other.read_at;
            self.age = other.age;
        }
        self.refreshing |= other.refreshing;
        self.stale |= other.stale;
        for failure in &other.failures {
            if !self.failures.contains(failure) {
                self.failures.push(failure.clone());
            }
        }
        self
    }
}

/// A kept result with its freshness.
#[derive(Debug, Clone)]
pub struct Served<V> {
    pub value: V,
    pub freshness: Freshness,
}

#[derive(Clone)]
struct Stamped<V> {
    value: V,
    at: Instant,
    read_at: SystemTime,
}

struct Slot<V> {
    good: Option<Stamped<V>>,
    latest: Option<Stamped<V>>,
    /// Why the latest read was not good, and when it ended.
    failure: Option<(SystemTime, String)>,
    /// Becomes `true` when the read in flight ends.
    in_flight: Option<watch::Receiver<bool>>,
}

impl<V> Default for Slot<V> {
    fn default() -> Self {
        Self {
            good: None,
            latest: None,
            failure: None,
            in_flight: None,
        }
    }
}

impl<V: Clone> Slot<V> {
    fn kept(&self) -> Option<&Stamped<V>> {
        self.good.as_ref().or(self.latest.as_ref())
    }

    fn serve(&self, now: Instant) -> Option<Served<V>> {
        let kept = self.kept()?;
        let age = now.duration_since(kept.at);
        Some(Served {
            value: kept.value.clone(),
            freshness: Freshness {
                read_at: kept.read_at,
                age,
                refreshing: self.in_flight.is_some(),
                stale: age >= HARD_CAP,
                // Without a good result the served one shows its own failure.
                failures: match (&self.good, &self.failure) {
                    (Some(_), Some(failure)) => vec![failure.clone()],
                    _ => Vec::new(),
                },
            },
        })
    }
}

/// Results by key; `judge` says why a result is not good (`None`: good).
pub(crate) struct Swr<K, V> {
    slots: Mutex<BTreeMap<K, Slot<V>>>,
    judge: fn(&V) -> Option<String>,
}

impl<K, V> Swr<K, V> {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<K, Slot<V>>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Clears the in-flight mark of a read that ends without a result (it panicked).
struct InFlight<K: Ord + Clone, V: Clone> {
    cache: Arc<Swr<K, V>>,
    key: K,
    armed: bool,
}

impl<K: Ord + Clone, V: Clone> Drop for InFlight<K, V> {
    fn drop(&mut self) {
        if self.armed
            && let Some(slot) = self.cache.lock().get_mut(&self.key)
        {
            slot.in_flight = None;
        }
    }
}

impl<K, V> Swr<K, V>
where
    K: Ord + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    pub fn new(judge: fn(&V) -> Option<String>) -> Self {
        Self {
            slots: Mutex::new(BTreeMap::new()),
            judge,
        }
    }

    /// Starts `read` in the background; its result goes into the slot of `key`.
    fn start<F, Fut>(self: &Arc<Self>, key: K, read: F) -> watch::Receiver<bool>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = (V, SystemTime)> + Send + 'static,
    {
        let (done, ended) = watch::channel(false);
        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let mut guard = InFlight {
                cache,
                key,
                armed: true,
            };
            let (value, read_at) = read().await;
            let failure = (guard.cache.judge)(&value);
            {
                let mut slots = guard.cache.lock();
                let slot = slots.entry(guard.key.clone()).or_default();
                let stamped = Stamped {
                    value,
                    at: Instant::now(),
                    read_at,
                };
                match failure {
                    None => {
                        slot.good = Some(stamped.clone());
                        slot.failure = None;
                    }
                    Some(reason) => slot.failure = Some((read_at, reason)),
                }
                slot.latest = Some(stamped);
                slot.in_flight = None;
            }
            guard.armed = false;
            let _ = done.send(true);
        });
        ended
    }

    /// The result of `key` for `mode`, starting `read` when it is due. Waits (until `deadline`)
    /// only when nothing is kept, when the kept result is [`HARD_CAP`] old, or for
    /// [`Mode::Fresh`] when it is [`REFRESH_AFTER`] old. `None`: nothing to serve in time.
    pub async fn get<F, Fut>(
        self: &Arc<Self>,
        key: &K,
        mode: Mode,
        deadline: Instant,
        read: F,
    ) -> Option<Served<V>>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = (V, SystemTime)> + Send + 'static,
    {
        let wait = {
            let mut slots = self.lock();
            let slot = slots.entry(key.clone()).or_default();
            let now = Instant::now();
            // A failed read is not retried at once either: due once the last read is old.
            let due = slot
                .latest
                .as_ref()
                .is_none_or(|latest| now.duration_since(latest.at) >= REFRESH_AFTER);
            if due && slot.in_flight.is_none() {
                slot.in_flight = Some(self.start(key.clone(), read));
            }
            let must_wait = match slot.kept().map(|kept| now.duration_since(kept.at)) {
                None => true,
                Some(age) => age >= HARD_CAP || (mode == Mode::Fresh && age >= REFRESH_AFTER),
            };
            if must_wait {
                slot.in_flight.clone()
            } else {
                None
            }
        };
        if let Some(mut ended) = wait {
            let _ = tokio::time::timeout_at(deadline, ended.wait_for(|ended| *ended)).await;
        }
        self.lock().get(key)?.serve(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const T0: SystemTime = SystemTime::UNIX_EPOCH;

    /// A cache of numbers where odd ones are "failed reads".
    fn numbers() -> Arc<Swr<&'static str, usize>> {
        Arc::new(Swr::new(|value| {
            (value % 2 == 1).then(|| format!("read {value} failed"))
        }))
    }

    /// A read that takes 300 ms and returns the next value of `counter`.
    fn reader(
        counter: &Arc<AtomicUsize>,
        step: usize,
    ) -> impl FnOnce() -> std::pin::Pin<Box<dyn Future<Output = (usize, SystemTime)> + Send>>
    + Send
    + 'static {
        let counter = Arc::clone(counter);
        move || {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                (counter.fetch_add(step, Ordering::SeqCst) + step, T0)
            })
        }
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_read_is_waited_for_then_kept_and_refreshed_in_the_background() {
        let cache = numbers();
        let reads = Arc::new(AtomicUsize::new(0));
        let (a, b) = tokio::join!(
            cache.get(&"k", Mode::Panel, far(), reader(&reads, 2)),
            cache.get(&"k", Mode::Panel, far(), reader(&reads, 2)),
        );
        assert_eq!(a.expect("a").value, 2);
        assert_eq!(b.expect("b").value, 2);
        assert_eq!(reads.load(Ordering::SeqCst), 2, "one read: 0 + 2");

        // Within 30 s: kept, no read.
        tokio::time::advance(Duration::from_secs(29)).await;
        let served = cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("kept");
        assert_eq!((served.value, served.freshness.refreshing), (2, false));
        assert_eq!(served.freshness.age, Duration::from_secs(29));

        // After 30 s: the old value at once, one refresh for every caller.
        tokio::time::advance(Duration::from_secs(2)).await;
        let started = Instant::now();
        let (a, b) = tokio::join!(
            cache.get(&"k", Mode::Panel, far(), reader(&reads, 2)),
            cache.get(&"k", Mode::Panel, far(), reader(&reads, 2)),
        );
        assert_eq!(started.elapsed(), Duration::ZERO);
        for served in [a, b] {
            let served = served.expect("kept");
            assert_eq!(served.value, 2);
            assert!(served.freshness.refreshing);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(reads.load(Ordering::SeqCst), 4, "exactly one refresh");
        let served = cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("new");
        assert_eq!((served.value, served.freshness.refreshing), (4, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_refresh_keeps_the_good_result_with_a_note() {
        let cache = numbers();
        let reads = Arc::new(AtomicUsize::new(0));
        cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("first");
        tokio::time::advance(Duration::from_secs(31)).await;
        // The refresh returns 3: a failure.
        cache.get(&"k", Mode::Panel, far(), reader(&reads, 1)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let served = cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 1))
            .await
            .expect("kept");
        assert_eq!(served.value, 2, "the good one");
        assert_eq!(
            served.freshness.failures,
            [(T0, "read 3 failed".to_owned())]
        );
        assert!(
            !served.freshness.refreshing,
            "a failed read is retried after 30 s only"
        );

        // Without a good result the failure is what is served, without a note.
        let failing = numbers();
        let served = failing
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("served");
        assert_eq!(served.value % 2, 1);
        assert!(served.freshness.failures.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ten_minutes_old_waits_for_the_refresh_and_falls_back_to_stale() {
        let cache = numbers();
        let reads = Arc::new(AtomicUsize::new(0));
        cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("first");
        tokio::time::advance(Duration::from_secs(601)).await;
        let started = Instant::now();
        let served = cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("refreshed");
        assert_eq!(started.elapsed(), Duration::from_millis(300), "waited");
        assert_eq!(served.value, 4);
        assert!(!served.freshness.stale);

        tokio::time::advance(Duration::from_secs(601)).await;
        let served = cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 1))
            .await
            .expect("old");
        assert_eq!(served.value, 4, "the refresh failed: the old good one");
        assert!(served.freshness.stale);
        assert_eq!(served.freshness.failures.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_mode_waits_for_a_refresh_of_an_old_result() {
        let cache = numbers();
        let reads = Arc::new(AtomicUsize::new(0));
        cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("first");
        tokio::time::advance(Duration::from_secs(31)).await;
        let served = cache
            .get(&"k", Mode::Fresh, far(), reader(&reads, 2))
            .await
            .expect("refreshed");
        assert_eq!(served.value, 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_read_past_the_deadline_serves_nothing_and_keeps_running() {
        let cache = numbers();
        let reads = Arc::new(AtomicUsize::new(0));
        let soon = Instant::now() + Duration::from_millis(100);
        assert!(
            cache
                .get(&"k", Mode::Panel, soon, reader(&reads, 2))
                .await
                .is_none()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        let served = cache
            .get(&"k", Mode::Panel, far(), reader(&reads, 2))
            .await
            .expect("arrived");
        assert_eq!(served.value, 2);
    }
}
