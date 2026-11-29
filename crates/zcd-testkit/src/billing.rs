//! In-memory [`BillingApi`] and [`BudgetsApi`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BillingApi, BillingInfo, Budget, BudgetName, BudgetSpec,
    BudgetsApi, Money, PortError, ProjectId,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeBilling`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BillingCall {
    BillingInfo(ProjectId),
    LinkBilling {
        project: ProjectId,
        account: BillingAccountId,
    },
    ListBillingAccounts,
    CountLinkedProjects(BillingAccountId),
}

#[derive(Default)]
struct BillingState {
    links: BTreeMap<ProjectId, BillingInfo>,
    accounts: Vec<BillingAccount>,
}

/// In-memory Cloud Billing. Projects without a recorded link are reported as unlinked, which is
/// what `getBillingInfo` returns for them.
#[derive(Default)]
pub struct FakeBilling {
    state: Mutex<BillingState>,
    recorder: Recorder<BillingCall>,
}

recording_api!(FakeBilling, BillingCall);

impl FakeBilling {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a billing account the user can see (builder style).
    pub fn with_account(self, account: BillingAccount) -> Self {
        lock(&self.state).accounts.push(account);
        self
    }

    /// Seeds the billing link of a project (builder style).
    pub fn with_link(self, info: BillingInfo) -> Self {
        lock(&self.state).links.insert(info.project.clone(), info);
        self
    }

    /// Simulates the kill switch unlinking billing (no call recorded).
    pub fn simulate_unlink(&self, project: &ProjectId) {
        lock(&self.state).links.insert(
            project.clone(),
            BillingInfo {
                project: project.clone(),
                account: None,
                enabled: false,
            },
        );
    }

    fn info(state: &BillingState, project: &ProjectId) -> BillingInfo {
        state.links.get(project).cloned().unwrap_or(BillingInfo {
            project: project.clone(),
            account: None,
            enabled: false,
        })
    }
}

#[async_trait]
impl BillingApi for FakeBilling {
    async fn billing_info(&self, project: &ProjectId) -> Result<BillingInfo, PortError> {
        self.recorder
            .enter(BillingCall::BillingInfo(project.clone()))?;
        Ok(Self::info(&lock(&self.state), project))
    }

    async fn link_billing(
        &self,
        project: &ProjectId,
        account: &BillingAccountId,
    ) -> Result<BillingInfo, PortError> {
        self.recorder.enter(BillingCall::LinkBilling {
            project: project.clone(),
            account: account.clone(),
        })?;
        let mut state = lock(&self.state);
        let known = state
            .accounts
            .iter()
            .find(|candidate| &candidate.id == account)
            .ok_or_else(|| PortError::NotFound {
                resource: format!("billingAccounts/{}", account.0),
            })?;
        if !known.open {
            return Err(PortError::FailedPrecondition {
                message: format!("billing account {} is closed", account.0),
            });
        }
        let info = BillingInfo {
            project: project.clone(),
            account: Some(account.clone()),
            enabled: true,
        };
        state.links.insert(project.clone(), info.clone());
        Ok(info)
    }

    async fn list_billing_accounts(&self) -> Result<Vec<BillingAccount>, PortError> {
        self.recorder.enter(BillingCall::ListBillingAccounts)?;
        Ok(lock(&self.state).accounts.clone())
    }

    async fn count_linked_projects(&self, account: &BillingAccountId) -> Result<usize, PortError> {
        self.recorder
            .enter(BillingCall::CountLinkedProjects(account.clone()))?;
        let state = lock(&self.state);
        if !state.accounts.iter().any(|known| &known.id == account) {
            return Err(PortError::NotFound {
                resource: format!("billingAccounts/{}", account.0),
            });
        }
        // `billingAccounts.projects.list` returns every project associated with the account.
        Ok(state
            .links
            .values()
            .filter(|info| info.account.as_ref() == Some(account))
            .count())
    }
}

/// A call to [`FakeBudgets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetsCall {
    ListBudgets(BillingAccountId),
    CreateBudget {
        account: BillingAccountId,
        spec: BudgetSpec,
    },
    SetBudgetAmount {
        budget: BudgetName,
        amount: Money,
    },
    UpdateBudget {
        budget: BudgetName,
        spec: BudgetSpec,
    },
}

#[derive(Default)]
struct BudgetsState {
    budgets: BTreeMap<BudgetName, (BillingAccountId, Budget)>,
    counter: u64,
}

/// In-memory Budgets API.
#[derive(Default)]
pub struct FakeBudgets {
    state: Mutex<BudgetsState>,
    recorder: Recorder<BudgetsCall>,
}

recording_api!(FakeBudgets, BudgetsCall);

impl FakeBudgets {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a budget of `account`, e.g. a foreign Firebase budget zcd must not touch.
    pub fn with_budget(self, account: BillingAccountId, budget: Budget) -> Self {
        lock(&self.state)
            .budgets
            .insert(budget.name.clone(), (account, budget));
        self
    }

    /// A stored budget.
    pub fn budget(&self, name: &BudgetName) -> Option<Budget> {
        lock(&self.state)
            .budgets
            .get(name)
            .map(|(_, budget)| budget.clone())
    }
}

#[async_trait]
impl BudgetsApi for FakeBudgets {
    async fn list_budgets(&self, account: &BillingAccountId) -> Result<Vec<Budget>, PortError> {
        self.recorder
            .enter(BudgetsCall::ListBudgets(account.clone()))?;
        Ok(lock(&self.state)
            .budgets
            .values()
            .filter(|(owner, _)| owner == account)
            .map(|(_, budget)| budget.clone())
            .collect())
    }

    async fn create_budget(
        &self,
        account: &BillingAccountId,
        spec: &BudgetSpec,
    ) -> Result<Budget, PortError> {
        self.recorder.enter(BudgetsCall::CreateBudget {
            account: account.clone(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        state.counter += 1;
        let budget = Budget {
            name: BudgetName(format!(
                "billingAccounts/{}/budgets/fake-{}",
                account.0, state.counter
            )),
            display_name: spec.display_name.clone(),
            amount: Some(spec.amount.clone()),
            projects: spec.projects.clone(),
            threshold_percents: spec.threshold_percents.clone(),
            credit_types: spec.credit_types.clone(),
            pubsub_topic: spec.pubsub_topic.clone(),
        };
        state
            .budgets
            .insert(budget.name.clone(), (account.clone(), budget.clone()));
        Ok(budget)
    }

    async fn set_budget_amount(
        &self,
        budget: &BudgetName,
        amount: &Money,
    ) -> Result<Budget, PortError> {
        self.recorder.enter(BudgetsCall::SetBudgetAmount {
            budget: budget.clone(),
            amount: amount.clone(),
        })?;
        let mut state = lock(&self.state);
        let (_, stored) = state
            .budgets
            .get_mut(budget)
            .ok_or_else(|| PortError::NotFound {
                resource: budget.0.clone(),
            })?;
        stored.amount = Some(amount.clone());
        Ok(stored.clone())
    }

    async fn update_budget(
        &self,
        budget: &BudgetName,
        spec: &BudgetSpec,
    ) -> Result<Budget, PortError> {
        self.recorder.enter(BudgetsCall::UpdateBudget {
            budget: budget.clone(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        let (_, stored) = state
            .budgets
            .get_mut(budget)
            .ok_or_else(|| PortError::NotFound {
                resource: budget.0.clone(),
            })?;
        *stored = Budget {
            name: budget.clone(),
            display_name: spec.display_name.clone(),
            amount: Some(spec.amount.clone()),
            projects: spec.projects.clone(),
            threshold_percents: spec.threshold_percents.clone(),
            credit_types: spec.credit_types.clone(),
            pubsub_topic: spec.pubsub_topic.clone(),
        };
        Ok(stored.clone())
    }
}
