//! One clock for every fake that stamps a time (a VM's last start, a secret version's creation):
//! each stamp is one second after the previous one, so the order of events in a test is the
//! order of their stamps.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 2026-11-13T00:00:00Z.
const START_SECS: u64 = 1_794_960_000;

static NEXT: AtomicU64 = AtomicU64::new(START_SECS);

/// The next stamp, strictly later than every earlier one.
pub fn tick() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NEXT.fetch_add(1, Ordering::Relaxed))
}
