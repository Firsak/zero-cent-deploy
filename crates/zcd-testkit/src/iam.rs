//! In-memory [`IamApi`], plus the IAM policy store every fake with `get/set…Policy` shares.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    CustomRole, CustomRoleName, CustomRoleSpec, IAM_POLICY_VERSION, IamApi, IamPolicy,
    NewServiceAccount, PortError, ProjectId, ROLE_STAGE_GA, ServiceAccount, ServiceAccountKey,
    ServiceAccountName,
};

use crate::record::{Recorder, lock, recording_api};

/// IAM policies by resource name with Google's etag rule: a write carrying an etag that is not
/// the current one fails with [`PortError::Conflict`]; a write without an etag overwrites. Every
/// resource has a policy (empty until written), as on GCP.
#[derive(Default)]
pub(crate) struct Policies {
    policies: BTreeMap<String, IamPolicy>,
    etags: u64,
}

impl Policies {
    fn next_etag(&mut self) -> Option<String> {
        self.etags += 1;
        Some(format!("etag-{}", self.etags))
    }

    /// Current policy of `resource`.
    pub(crate) fn get(&mut self, resource: &str) -> IamPolicy {
        if let Some(policy) = self.policies.get(resource) {
            return policy.clone();
        }
        let policy = IamPolicy {
            version: 1,
            etag: self.next_etag(),
            bindings: Vec::new(),
        };
        self.policies.insert(resource.to_owned(), policy.clone());
        policy
    }

    /// Replaces the policy of `resource` if the etag still matches.
    pub(crate) fn set(
        &mut self,
        resource: &str,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        let current = self.get(resource);
        if policy.etag.is_some() && policy.etag != current.etag {
            return Err(PortError::Conflict {
                resource: resource.to_owned(),
            });
        }
        let stored = IamPolicy {
            version: IAM_POLICY_VERSION,
            etag: self.next_etag(),
            bindings: policy.bindings.clone(),
        };
        self.policies.insert(resource.to_owned(), stored.clone());
        Ok(stored)
    }

    /// The stored policy, without creating one.
    pub(crate) fn peek(&self, resource: &str) -> Option<IamPolicy> {
        self.policies.get(resource).cloned()
    }
}

/// A call to [`FakeIam`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IamCall {
    GetServiceAccount(ServiceAccountName),
    CreateServiceAccount {
        name: ServiceAccountName,
        spec: NewServiceAccount,
    },
    GetCustomRole(CustomRoleName),
    CreateCustomRole {
        name: CustomRoleName,
        spec: CustomRoleSpec,
    },
    UpdateCustomRole {
        name: CustomRoleName,
        spec: CustomRoleSpec,
        etag: Option<String>,
    },
    GetServiceAccountPolicy(ServiceAccountName),
    SetServiceAccountPolicy {
        name: ServiceAccountName,
        policy: IamPolicy,
    },
    DeleteServiceAccount(ServiceAccountName),
    ListServiceAccounts(ProjectId),
    ListUserManagedKeys {
        project: ProjectId,
        email: String,
    },
}

#[derive(Default)]
struct IamState {
    accounts: BTreeMap<ServiceAccountName, ServiceAccount>,
    roles: BTreeMap<CustomRoleName, CustomRole>,
    policies: Policies,
    /// User-managed keys by account e-mail.
    keys: BTreeMap<String, Vec<ServiceAccountKey>>,
    counter: u64,
    /// Reads that still return a just-deleted account (IAM's lag), set per test.
    deletion_lag: u32,
    /// Deleted accounts with the reads that still return them.
    lagging: BTreeMap<ServiceAccountName, (ServiceAccount, u32)>,
}

impl IamState {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }
}

/// In-memory IAM: service accounts, custom roles with etags (a deleted role keeps its ID),
/// service-account policies and user-managed keys (seeded only: zcd never creates keys).
#[derive(Default)]
pub struct FakeIam {
    state: Mutex<IamState>,
    recorder: Recorder<IamCall>,
}

recording_api!(FakeIam, IamCall);

fn account_missing(name: &ServiceAccountName) -> PortError {
    PortError::NotFound {
        resource: format!("projects/{}/serviceAccounts/{}", name.project, name.email()),
    }
}

impl FakeIam {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current policy on a service account, if one was ever read or written.
    pub fn account_policy(&self, name: &ServiceAccountName) -> Option<IamPolicy> {
        lock(&self.state).policies.peek(&name.email())
    }

    /// Seeds a service account as listed by the API, e.g. the Compute default account whose
    /// e-mail is not `<id>@<project>.iam.gserviceaccount.com` (no call recorded).
    pub fn insert_service_account(&self, account: ServiceAccount) {
        lock(&self.state)
            .accounts
            .insert(account.name.clone(), account);
    }

    /// After this call a deleted account is still returned by the next `reads` reads of it, as
    /// IAM does for a few seconds after a deletion (verified live).
    pub fn simulate_deletion_lag(&self, reads: u32) {
        lock(&self.state).deletion_lag = reads;
    }

    /// Seeds a user-managed key on the account with e-mail `email` (no call recorded).
    pub fn add_user_managed_key(&self, email: &str, key: ServiceAccountKey) {
        lock(&self.state)
            .keys
            .entry(email.to_ascii_lowercase())
            .or_default()
            .push(key);
    }

    /// A stored custom role.
    pub fn role(&self, name: &CustomRoleName) -> Option<CustomRole> {
        lock(&self.state).roles.get(name).cloned()
    }

    /// Simulates a launch stage set by hand, e.g. `DISABLED` (no call recorded).
    pub fn simulate_role_stage(&self, name: &CustomRoleName, stage: &str) {
        if let Some(role) = lock(&self.state).roles.get_mut(name) {
            role.stage = stage.to_owned();
        }
    }

    /// Simulates `roles.delete` (no call recorded): the role stays, marked deleted, and its ID
    /// cannot be re-created.
    pub fn simulate_role_deleted(&self, name: &CustomRoleName) {
        if let Some(role) = lock(&self.state).roles.get_mut(name) {
            role.deleted = true;
        }
    }
}

#[async_trait]
impl IamApi for FakeIam {
    async fn get_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Option<ServiceAccount>, PortError> {
        self.recorder
            .enter(IamCall::GetServiceAccount(name.clone()))?;
        let mut state = lock(&self.state);
        if let Some((account, reads)) = state.lagging.get_mut(name) {
            let account = account.clone();
            *reads -= 1;
            if *reads == 0 {
                state.lagging.remove(name);
            }
            return Ok(Some(account));
        }
        Ok(state.accounts.get(name).cloned())
    }

    async fn create_service_account(
        &self,
        name: &ServiceAccountName,
        spec: &NewServiceAccount,
    ) -> Result<ServiceAccount, PortError> {
        self.recorder.enter(IamCall::CreateServiceAccount {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        if state.accounts.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: name.email(),
            });
        }
        let account = ServiceAccount {
            name: name.clone(),
            email: name.email(),
            unique_id: format!("1000000000000000{:05}", state.next()),
            display_name: spec.display_name.clone(),
            disabled: false,
        };
        state.accounts.insert(name.clone(), account.clone());
        Ok(account)
    }

    async fn get_custom_role(
        &self,
        name: &CustomRoleName,
    ) -> Result<Option<CustomRole>, PortError> {
        self.recorder.enter(IamCall::GetCustomRole(name.clone()))?;
        Ok(lock(&self.state).roles.get(name).cloned())
    }

    async fn create_custom_role(
        &self,
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
    ) -> Result<CustomRole, PortError> {
        self.recorder.enter(IamCall::CreateCustomRole {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        if state.roles.contains_key(name) {
            // Also for a deleted role: its ID stays reserved until it is purged.
            return Err(PortError::AlreadyExists {
                resource: name.role(),
            });
        }
        let etag = Some(format!("role-etag-{}", state.next()));
        // zcd always writes its roles at GA.
        let role = CustomRole {
            name: name.clone(),
            spec: spec.clone(),
            etag,
            deleted: false,
            stage: ROLE_STAGE_GA.to_owned(),
        };
        state.roles.insert(name.clone(), role.clone());
        Ok(role)
    }

    async fn update_custom_role(
        &self,
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
        etag: Option<&str>,
    ) -> Result<CustomRole, PortError> {
        self.recorder.enter(IamCall::UpdateCustomRole {
            name: name.clone(),
            spec: spec.clone(),
            etag: etag.map(str::to_owned),
        })?;
        let mut state = lock(&self.state);
        let fresh = Some(format!("role-etag-{}", state.next()));
        let role = state
            .roles
            .get_mut(name)
            .ok_or_else(|| PortError::NotFound {
                resource: name.role(),
            })?;
        if role.deleted {
            return Err(PortError::FailedPrecondition {
                message: format!("role {} is deleted", name.role()),
            });
        }
        if etag.is_some() && etag != role.etag.as_deref() {
            return Err(PortError::Conflict {
                resource: name.role(),
            });
        }
        role.spec = spec.clone();
        role.etag = fresh;
        role.stage = ROLE_STAGE_GA.to_owned();
        Ok(role.clone())
    }

    async fn get_service_account_policy(
        &self,
        name: &ServiceAccountName,
    ) -> Result<IamPolicy, PortError> {
        self.recorder
            .enter(IamCall::GetServiceAccountPolicy(name.clone()))?;
        let mut state = lock(&self.state);
        if !state.accounts.contains_key(name) {
            return Err(account_missing(name));
        }
        Ok(state.policies.get(&name.email()))
    }

    async fn set_service_account_policy(
        &self,
        name: &ServiceAccountName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.recorder.enter(IamCall::SetServiceAccountPolicy {
            name: name.clone(),
            policy: policy.clone(),
        })?;
        let mut state = lock(&self.state);
        if !state.accounts.contains_key(name) {
            return Err(account_missing(name));
        }
        state.policies.set(&name.email(), policy)
    }

    async fn delete_service_account(&self, name: &ServiceAccountName) -> Result<(), PortError> {
        self.recorder
            .enter(IamCall::DeleteServiceAccount(name.clone()))?;
        let mut state = lock(&self.state);
        let account = state
            .accounts
            .remove(name)
            .ok_or_else(|| account_missing(name))?;
        if state.deletion_lag > 0 {
            let reads = state.deletion_lag;
            state.lagging.insert(name.clone(), (account, reads));
        }
        Ok(())
    }

    async fn list_service_accounts(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<ServiceAccount>, PortError> {
        self.recorder
            .enter(IamCall::ListServiceAccounts(project.clone()))?;
        Ok(lock(&self.state)
            .accounts
            .values()
            .filter(|account| &account.name.project == project)
            .cloned()
            .collect())
    }

    async fn list_user_managed_keys(
        &self,
        project: &ProjectId,
        email: &str,
    ) -> Result<Vec<ServiceAccountKey>, PortError> {
        self.recorder.enter(IamCall::ListUserManagedKeys {
            project: project.clone(),
            email: email.to_owned(),
        })?;
        let state = lock(&self.state);
        let email = email.to_ascii_lowercase();
        if !state
            .accounts
            .values()
            .any(|account| account.email.eq_ignore_ascii_case(&email))
        {
            return Err(PortError::NotFound {
                resource: format!("projects/{project}/serviceAccounts/{email}"),
            });
        }
        Ok(state.keys.get(&email).cloned().unwrap_or_default())
    }
}
