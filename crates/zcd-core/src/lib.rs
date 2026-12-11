//! Domain layer: manifest, plan/apply, reconcilers, audit rules and port traits.
//!
//! No network or process I/O. All outside access goes through the traits in [`ports`]; the only
//! file-system access is [`store`] (plan files and the working tree of a user repository, behind
//! the [`plan::PlanStore`] and [`changes::RepoFiles`] traits). `clippy.toml` of this crate
//! forbids `std::fs`, `std::net` and `std::process::Command` everywhere else.
//!
//! Modules:
//! * [`manifest`]: `zcd.toml` schema v1, validation and JSON Schema (`zcd schema`);
//! * [`audit`]: `zcd audit` rules over a read-only snapshot;
//! * [`inventory`]: the read-only inventory of `zcd ls` (services, domains, databases, spend);
//! * [`ports`]: narrow async traits for GCP, Cloudflare, Neon and tokens, with domain types;
//! * [`plan`]: plan/apply with canonical JSON, sha256 plan id, TTL and drift detection;
//! * [`changes`]: change plans for user repositories as unified diffs, Dockerfiles protected;
//! * [`detect`]: stack detection (node, python, go, static) from marker files;
//! * [`dockerize`]: a Dockerfile from the embedded templates when the repository has none;
//! * [`git_remote`]: GitHub remote parsing, including SSH host aliases;
//! * [`host`]: program lookup and the home directory where Windows differs (pure rules);
//! * [`killswitch_image`]: kill-switch sources embedded at build time, `src-<hash>` tag;
//! * [`ks_guard`]: deploy guard (exit 20/21) and `zcd doctor --repair-state`;
//! * [`ks_state`]: the kill-switch state object shared with the Python kill switch;
//! * [`reconcile`]: reconcilers that turn observed state into plans (`zcd init`);
//! * [`redact`]: masking of e-mails and billing account IDs in everything zcd shows;
//! * [`routes`]: route merge for a shared Hosting site;
//! * [`domain`]: DNS records, backups and changes of `zcd domain`.
//! * [`preview`]: preview service behind basic auth, overlay image and password rotation;
//! * [`workflow`]: the GitHub Actions workflow of an app and its zcd-managed blocks.

pub mod audit;
pub mod changes;
pub mod detect;
pub mod dockerize;
pub mod domain;
pub mod git_remote;
pub mod host;
pub mod inventory;
pub mod killswitch_image;
pub mod ks_guard;
pub mod ks_state;
pub mod manifest;
pub mod plan;
pub mod ports;
pub mod preview;
pub mod reconcile;
pub mod redact;
pub mod routes;
pub mod store;
pub mod workflow;

#[cfg(test)]
pub(crate) mod test_support {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    /// Runs a future that completes on its first poll. zcd-core has no async runtime; its tests
    /// use synchronous fakes, so a pending future is a bug in the test.
    pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("test future is pending; zcd-core tests use synchronous fakes"),
        }
    }
}
