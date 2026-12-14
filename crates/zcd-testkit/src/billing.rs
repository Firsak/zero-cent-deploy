//! In-memory [`BillingApi`] and [`BudgetsApi`], spend caps included.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BillingApi, BillingInfo, Budget, BudgetName, BudgetSpec,
    BudgetsApi, CLOUD_RUN_SERVICE_ID, CreditTypesTreatment, Money, PortError, ProjectId,
    ProjectNumber, SpendCap, SpendCapBudgetSpec, SpendCapInput, SpendCapOutput,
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
    TestAccountPermissions {
        account: BillingAccountId,
        permissions: Vec<String>,
    },
}

#[derive(Default)]
struct BillingState {
    links: BTreeMap<ProjectId, BillingInfo>,
    accounts: Vec<BillingAccount>,
    /// Permissions the caller holds on each account.
    permissions: BTreeMap<BillingAccountId, BTreeSet<String>>,
    /// How many projects each account may have linked.
    link_quotas: BTreeMap<BillingAccountId, usize>,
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

    /// Grants the caller `permissions` on `account` (builder style); `test_account_permissions`
    /// answers the asked ones among them.
    pub fn with_account_permissions(
        self,
        account: &BillingAccountId,
        permissions: &[&str],
    ) -> Self {
        lock(&self.state)
            .permissions
            .entry(account.clone())
            .or_default()
            .extend(
                permissions
                    .iter()
                    .map(|permission| (*permission).to_owned()),
            );
        self
    }

    /// Limits how many projects `account` may have linked (builder style). A link past the limit
    /// fails with "Cloud billing quota exceeded" (a `QuotaFailure`, seen live with the default of
    /// 5) and leaves the project unlinked.
    pub fn with_link_quota(self, account: &BillingAccountId, max_projects: usize) -> Self {
        lock(&self.state)
            .link_quotas
            .insert(account.clone(), max_projects);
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
        let already_linked = state
            .links
            .get(project)
            .is_some_and(|info| info.account.as_ref() == Some(account));
        if let Some(max) = state.link_quotas.get(account)
            && !already_linked
            && Self::linked_count(&state, account) >= *max
        {
            return Err(PortError::QuotaExceeded {
                message: "Cloud billing quota exceeded".to_owned(),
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
        Ok(Self::linked_count(&state, account))
    }

    async fn test_account_permissions(
        &self,
        account: &BillingAccountId,
        permissions: &[&str],
    ) -> Result<BTreeSet<String>, PortError> {
        self.recorder.enter(BillingCall::TestAccountPermissions {
            account: account.clone(),
            permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
        })?;
        let state = lock(&self.state);
        if !state.accounts.iter().any(|known| &known.id == account) {
            return Err(PortError::NotFound {
                resource: format!("billingAccounts/{}", account.0),
            });
        }
        let held = state.permissions.get(account);
        Ok(permissions
            .iter()
            .filter(|permission| held.is_some_and(|held| held.contains(**permission)))
            .map(|permission| (*permission).to_owned())
            .collect())
    }
}

impl FakeBilling {
    /// `billingAccounts.projects.list` returns every project associated with the account.
    fn linked_count(state: &BillingState, account: &BillingAccountId) -> usize {
        state
            .links
            .values()
            .filter(|info| info.account.as_ref() == Some(account))
            .count()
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
    CreateSpendCapBudget {
        account: BillingAccountId,
        spec: SpendCapBudgetSpec,
    },
    SpendCap(BudgetName),
    SetSpendCapInput {
        budget: BudgetName,
        input: SpendCapInput,
    },
    DeleteBudget(BudgetName),
}

#[derive(Default)]
struct BudgetsState {
    budgets: BTreeMap<BudgetName, (BillingAccountId, Budget)>,
    spend_caps: BTreeMap<BudgetName, SpendCap>,
    /// Projects whose budgets may notify only topics of their own project, by number → ID.
    own_topics_only: BTreeMap<ProjectNumber, ProjectId>,
    counter: u64,
}

/// The thresholds Google accepts on a spend-cap budget (any other set: 400, verified live).
const SPEND_CAP_THRESHOLDS: [u16; 3] = [50, 80, 100];

/// In-memory Budgets API.
///
/// Spend caps follow what was seen live: a spend-cap budget covers one project and the Cloud
/// Run service, excludes all credits, has exactly the thresholds 50/80/100 % and no Pub/Sub
/// topic; changing it to any other form is refused with 400 (`InvalidArgument`). The requested
/// state (`input`) changes at once; the state Google reports (`output`) moves only through
/// [`FakeBudgets::simulate_output`], because live it follows minutes later (about 8 minutes from
/// the threshold to `ENFORCED`, about 11 minutes from lifting to traffic again).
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

    /// The stored spend cap of a budget (no call recorded).
    pub fn stored_spend_cap(&self, name: &BudgetName) -> Option<SpendCap> {
        lock(&self.state).spend_caps.get(name).cloned()
    }

    /// Simulates Google moving the reported spend cap state: `Enforced` once the budget is
    /// spent, `AwaitingNextPeriod` after a lift, `Configured` at the next period (no call
    /// recorded). Panics if the budget has no spend cap: that is a broken test.
    pub fn simulate_output(&self, name: &BudgetName, output: SpendCapOutput) {
        let mut state = lock(&self.state);
        let cap = state
            .spend_caps
            .get_mut(name)
            .unwrap_or_else(|| panic!("budget {} has no spend cap", name.0));
        cap.output = output;
    }

    /// Refuses budgets of `project` that notify a topic of another project than `id`, with
    /// `InvalidArgument`. Whether a budget may notify another project's topic is not verified
    /// live; this mode drives the path where it may not.
    pub fn refuse_cross_project_topic(&self, project: ProjectNumber, id: ProjectId) {
        lock(&self.state).own_topics_only.insert(project, id);
    }

    fn check_topic(state: &BudgetsState, spec: &BudgetSpec) -> Result<(), PortError> {
        let Some(topic) = &spec.pubsub_topic else {
            return Ok(());
        };
        let topic_project = topic
            .strip_prefix("projects/")
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_default();
        for number in &spec.projects {
            if let Some(own) = state.own_topics_only.get(number)
                && own.as_str() != topic_project
            {
                return Err(PortError::InvalidArgument {
                    message: format!(
                        "budget of project {} cannot notify topic {topic} of another project",
                        number.0
                    ),
                });
            }
        }
        Ok(())
    }

    /// The fixed form of a spend-cap budget; anything else is a 400.
    fn check_spend_cap_form(name: &BudgetName, spec: &BudgetSpec) -> Result<(), PortError> {
        let refused = |what: &str| {
            Err(PortError::InvalidArgument {
                message: format!("spend cap of budget {}: {what}", name.0),
            })
        };
        if spec.pubsub_topic.is_some() {
            return refused("a budget with a spend cap cannot have a Pub/Sub topic");
        }
        if spec.threshold_percents != SPEND_CAP_THRESHOLDS {
            return refused("thresholds must be exactly 50, 80 and 100 percent");
        }
        if spec.credit_types != CreditTypesTreatment::ExcludeAll {
            return refused("credits must be excluded");
        }
        if spec.projects.len() != 1 {
            return refused("the budget must cover exactly one project");
        }
        Ok(())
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
        Self::check_topic(&state, spec)?;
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
        if !state.budgets.contains_key(budget) {
            return Err(PortError::NotFound {
                resource: budget.0.clone(),
            });
        }
        Self::check_topic(&state, spec)?;
        if state.spend_caps.contains_key(budget) {
            Self::check_spend_cap_form(budget, spec)?;
        }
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

    async fn create_spend_cap_budget(
        &self,
        account: &BillingAccountId,
        spec: &SpendCapBudgetSpec,
    ) -> Result<Budget, PortError> {
        self.recorder.enter(BudgetsCall::CreateSpendCapBudget {
            account: account.clone(),
            spec: spec.clone(),
        })?;
        if spec.service != CLOUD_RUN_SERVICE_ID {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "a spend cap covers only Cloud Run (services/{CLOUD_RUN_SERVICE_ID}), not \
                     services/{}",
                    spec.service
                ),
            });
        }
        let mut state = lock(&self.state);
        state.counter += 1;
        let budget = Budget {
            name: BudgetName(format!(
                "billingAccounts/{}/budgets/fake-{}",
                account.0, state.counter
            )),
            display_name: spec.display_name.clone(),
            amount: Some(spec.amount.clone()),
            projects: vec![spec.project],
            threshold_percents: SPEND_CAP_THRESHOLDS.to_vec(),
            credit_types: CreditTypesTreatment::ExcludeAll,
            pubsub_topic: None,
        };
        state
            .budgets
            .insert(budget.name.clone(), (account.clone(), budget.clone()));
        state.spend_caps.insert(
            budget.name.clone(),
            SpendCap {
                input: SpendCapInput::Configured,
                output: SpendCapOutput::Configured,
            },
        );
        Ok(budget)
    }

    async fn spend_cap(&self, budget: &BudgetName) -> Result<Option<SpendCap>, PortError> {
        self.recorder.enter(BudgetsCall::SpendCap(budget.clone()))?;
        let state = lock(&self.state);
        if !state.budgets.contains_key(budget) {
            return Err(PortError::NotFound {
                resource: budget.0.clone(),
            });
        }
        Ok(state.spend_caps.get(budget).cloned())
    }

    async fn set_spend_cap_input(
        &self,
        budget: &BudgetName,
        input: SpendCapInput,
    ) -> Result<SpendCap, PortError> {
        self.recorder.enter(BudgetsCall::SetSpendCapInput {
            budget: budget.clone(),
            input,
        })?;
        let mut state = lock(&self.state);
        if !state.budgets.contains_key(budget) {
            return Err(PortError::NotFound {
                resource: budget.0.clone(),
            });
        }
        let cap =
            state
                .spend_caps
                .get_mut(budget)
                .ok_or_else(|| PortError::FailedPrecondition {
                    message: format!("budget {} has no spend cap", budget.0),
                })?;
        cap.input = input;
        Ok(cap.clone())
    }

    async fn delete_budget(&self, budget: &BudgetName) -> Result<(), PortError> {
        self.recorder
            .enter(BudgetsCall::DeleteBudget(budget.clone()))?;
        let mut state = lock(&self.state);
        if state.budgets.remove(budget).is_none() {
            return Err(PortError::NotFound {
                resource: budget.0.clone(),
            });
        }
        state.spend_caps.remove(budget);
        Ok(())
    }
}
