//! The Neon plan of a project ([`NeonApi::spending_limit`](super::NeonApi::spending_limit)).

/// Whether a Neon project is on the free plan or a paid one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeonPlan {
    /// Free plan: Neon answers 422 when asked for the project's spending limit.
    Free,
    Paid,
}
