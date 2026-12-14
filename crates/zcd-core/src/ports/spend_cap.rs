//! Types of the Cloud Run spend cap of a budget ([`BudgetsApi`](super::BudgetsApi)).
//!
//! A spend cap stops every Cloud Run service of the project within minutes once the budget is
//! spent (verified live: about 8 minutes from the threshold to 503 on every service). A spend-cap
//! budget covers one project and the Cloud Run service, excludes all credits, has exactly the
//! thresholds 50, 80 and 100 % and no Pub/Sub topic (Google refuses the other forms with 400).
//! The adapter sets the fixed fields.

use super::{Money, ProjectNumber};

/// A spend-cap budget as zcd creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendCapBudgetSpec {
    pub display_name: String,
    pub amount: Money,
    pub project: ProjectNumber,
    /// Billing service ID of the filter; zcd uses
    /// [`CLOUD_RUN_SERVICE_ID`](super::CLOUD_RUN_SERVICE_ID).
    pub service: String,
}

/// The spend cap zcd asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendCapInput {
    /// Enforce the cap.
    Configured,
    /// Lifted until the next billing period starts.
    AwaitingNextPeriod,
}

/// The spend cap state Google reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendCapOutput {
    Configured,
    /// The cap is reached and Cloud Run is stopped.
    Enforced,
    AwaitingNextPeriod,
    /// A state zcd does not model.
    Other(String),
}

/// Spend cap of a budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendCap {
    pub input: SpendCapInput,
    pub output: SpendCapOutput,
}
