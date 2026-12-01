//! [`TokioPause`]: the core's [`Pause`] port for the real commands (`zcd init`, `zcd revive`).

use std::time::Duration;

use async_trait::async_trait;
use zcd_core::reconcile::Pause;

/// `tokio::time::sleep` behind the core's [`Pause`] port. Before it sleeps, it prints the
/// reason on stderr, so a long wait (a fresh billing link, a just-enabled API) shows progress.
pub struct TokioPause;

#[async_trait]
impl Pause for TokioPause {
    async fn pause(&self, duration: Duration, reason: &str) {
        eprintln!("zcd: {reason}");
        tokio::time::sleep(duration).await;
    }

    async fn time_limit(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}
