//! Reconcilers: read the actual state through the ports, compute an ordered list of changes,
//! and hand them to plan/apply.
//!
//! * [`init`]: `zcd init` of the shared host project;
//! * [`revive`]: `zcd revive` after the kill switch tripped;
//! * [`down`]: `zcd down <name>`;
//! * [`deploy`]: `zcd deploy` of an app with a Dockerfile;
//! * [`route`]: `zcd route` on a shared Hosting site;
//! * [`domain`]: `zcd domain` with Cloudflare DNS.
//! * [`ci`]: `zcd ci`, keyless GitHub Actions for one app: WIF, CI roles, workflow, and the
//!   Cloud Scheduler jobs of scheduled rebuilds ([`schedule`]).
//! * [`neon`]: `zcd neon link`, the Neon connection string of an `api-neon` app in Secret
//!   Manager.
//! * [`firestore`]: `zcd firestore init`, the Firestore `(default)` database of an
//!   `api-firestore` app, its data access and its security rules.
//! * [`postgres`]: `zcd postgres init`, the database VM of an `api-postgres-micro` app, its
//!   network, address, firewall rule, image copy and secrets.
//! * [`app_account`]: the own runtime account of an app that holds data (`api-neon`,
//!   `api-firestore`, `api-postgres-micro`) or has app secrets.
//! * [`app_secrets`]: `zcd secret set|ls|rm`, the app secrets in Secret Manager, and how a
//!   deploy attaches them.
//! * [`graduate`]: `zcd graduate` and `zcd downgrade`, moving one app to a paid project of its
//!   own under a monthly ceiling, and back.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::ports::PortError;

pub mod app_account;
pub mod app_secrets;
pub mod ci;
pub mod deploy;
pub mod domain;
pub mod down;
pub mod firestore;
pub mod graduate;
pub mod init;
pub mod neon;
pub mod neon_key;
pub mod postgres;
pub mod revive;
pub mod route;
pub mod schedule;

/// Attempts while Google answers
/// [`PortError::BillingDisabled`](crate::ports::PortError::BillingDisabled) although the Cloud
/// Billing API shows billing linked: a fresh link took 10–30 s to reach Cloud Storage and Cloud
/// Run in a live test (2026-11-11). `zcd revive` shares them across its whole run, `zcd init`
/// counts them per step.
pub const BILLING_PROPAGATION_ATTEMPTS: u32 = 18;
/// Pause between those attempts: at most 17 pauses, 170 s.
pub const BILLING_PROPAGATION_PAUSE: Duration = Duration::from_secs(10);

/// Read failures of the state bucket that mean "billing is off", not "broken": with
/// billing unlinked, Cloud Storage refuses even the project owner.
pub(crate) fn billing_gated(err: &PortError) -> bool {
    matches!(
        err,
        PortError::PermissionDenied { .. }
            | PortError::BillingDisabled { .. }
            | PortError::FailedPrecondition { .. }
    )
}

/// Waiting between retries, and the clock of time limits. zcd-core has no runtime and does no
/// I/O, so the CLI passes `tokio::time::sleep` (and prints `reason` on stderr) and tests pass
/// [`NoPause`].
#[async_trait]
pub trait Pause: Send + Sync {
    /// Waits for `duration`; `reason` is a one-line progress note on what zcd waits for.
    async fn pause(&self, duration: Duration, reason: &str);
    /// Waits for `duration` without a note: the end of a time limit on other calls
    /// ([`within`]). Test pauses return at once, so a limit cuts only a fake that never
    /// answers (the fakes answer on the first poll).
    async fn time_limit(&self, duration: Duration);
}

/// The current time, for steps that wait for a deadline across several calls (a domain that
/// moves, a data copy). The CLI passes the system clock; tests pass a clock that advances only
/// when a [`Pause`] waits.
pub trait Clock: Send + Sync {
    /// Now.
    fn now(&self) -> SystemTime;
}

/// Returns at once (tests, fakes).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoPause;

#[async_trait]
impl Pause for NoPause {
    async fn pause(&self, _duration: Duration, _reason: &str) {}
    async fn time_limit(&self, _duration: Duration) {}
}

/// The output of `future`, or `None` when [`Pause::time_limit`] of `limit` ends first. A
/// future that is ready on its first poll always wins.
pub async fn within<T>(
    pause: &dyn Pause,
    limit: Duration,
    future: impl Future<Output = T>,
) -> Option<T> {
    let future = std::pin::pin!(future);
    let timer = pause.time_limit(limit);
    match futures_util::future::select(future, timer).await {
        futures_util::future::Either::Left((output, _)) => Some(output),
        futures_util::future::Either::Right(_) => None,
    }
}
