//! In-memory [`WorkloadIdentityApi`]: pools and OIDC providers with IAM's lifecycle (a deleted
//! pool or provider keeps its ID until purged: it cannot be created again, only undeleted) and
//! the mandatory attribute condition for GitHub tokens.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    GITHUB_OIDC_ISSUER, OidcProviderSpec, PortError, WifState, WorkloadIdentityApi,
    WorkloadIdentityPool, WorkloadIdentityPoolName, WorkloadIdentityPoolSpec,
    WorkloadIdentityProvider, WorkloadIdentityProviderName, check_wif_id,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeWorkloadIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifCall {
    GetPool(WorkloadIdentityPoolName),
    CreatePool {
        name: WorkloadIdentityPoolName,
        spec: WorkloadIdentityPoolSpec,
    },
    UpdatePool {
        name: WorkloadIdentityPoolName,
        spec: WorkloadIdentityPoolSpec,
    },
    UndeletePool(WorkloadIdentityPoolName),
    GetProvider(WorkloadIdentityProviderName),
    ListProviders(WorkloadIdentityPoolName),
    CreateProvider {
        name: WorkloadIdentityProviderName,
        spec: OidcProviderSpec,
    },
    UpdateProvider {
        name: WorkloadIdentityProviderName,
        spec: OidcProviderSpec,
    },
    UndeleteProvider(WorkloadIdentityProviderName),
    DeleteProvider(WorkloadIdentityProviderName),
}

#[derive(Default)]
struct State {
    pools: BTreeMap<WorkloadIdentityPoolName, WorkloadIdentityPool>,
    providers: BTreeMap<WorkloadIdentityProviderName, WorkloadIdentityProvider>,
}

/// In-memory Workload Identity Federation.
#[derive(Default)]
pub struct FakeWorkloadIdentity {
    state: Mutex<State>,
    recorder: Recorder<WifCall>,
}

recording_api!(FakeWorkloadIdentity, WifCall);

fn pool_missing(name: &WorkloadIdentityPoolName) -> PortError {
    PortError::NotFound {
        resource: name.to_string(),
    }
}

fn provider_missing(name: &WorkloadIdentityProviderName) -> PortError {
    PortError::NotFound {
        resource: name.to_string(),
    }
}

/// Assumed to match IAM: GitHub tokens are accepted only behind an attribute condition.
fn check_provider_spec(spec: &OidcProviderSpec) -> Result<(), PortError> {
    let no_condition = spec
        .attribute_condition
        .as_deref()
        .is_none_or(|condition| condition.trim().is_empty());
    if spec.issuer_uri == GITHUB_OIDC_ISSUER && no_condition {
        return Err(PortError::InvalidArgument {
            message: "a provider for GitHub Actions tokens needs an attribute condition".into(),
        });
    }
    Ok(())
}

impl FakeWorkloadIdentity {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current state of a pool.
    pub fn pool(&self, name: &WorkloadIdentityPoolName) -> Option<WorkloadIdentityPool> {
        lock(&self.state).pools.get(name).cloned()
    }

    /// Current state of a provider.
    pub fn provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Option<WorkloadIdentityProvider> {
        lock(&self.state).providers.get(name).cloned()
    }

    /// Seeds a provider as found on the API, e.g. one without an attribute condition that zcd
    /// would never create (no call recorded, no validation).
    pub fn insert_provider(&self, provider: WorkloadIdentityProvider) {
        lock(&self.state)
            .providers
            .insert(provider.name.clone(), provider);
    }

    /// Simulates `pools.delete` (no call recorded): the pool stays, marked deleted.
    pub fn simulate_pool_deleted(&self, name: &WorkloadIdentityPoolName) {
        if let Some(pool) = lock(&self.state).pools.get_mut(name) {
            pool.state = WifState::Deleted;
        }
    }

    /// Simulates `providers.delete` (no call recorded): the provider stays, marked deleted.
    pub fn simulate_provider_deleted(&self, name: &WorkloadIdentityProviderName) {
        if let Some(provider) = lock(&self.state).providers.get_mut(name) {
            provider.state = WifState::Deleted;
        }
    }
}

#[async_trait]
impl WorkloadIdentityApi for FakeWorkloadIdentity {
    async fn get_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<Option<WorkloadIdentityPool>, PortError> {
        self.recorder.enter(WifCall::GetPool(name.clone()))?;
        Ok(self.pool(name))
    }

    async fn create_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError> {
        self.recorder.enter(WifCall::CreatePool {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        check_wif_id("workload identity pool", &name.pool_id)?;
        let mut state = lock(&self.state);
        if state.pools.contains_key(name) {
            // Also for a deleted pool: its ID stays reserved.
            return Err(PortError::AlreadyExists {
                resource: name.to_string(),
            });
        }
        let pool = WorkloadIdentityPool {
            name: name.clone(),
            spec: spec.clone(),
            state: WifState::Active,
        };
        state.pools.insert(name.clone(), pool.clone());
        Ok(pool)
    }

    async fn update_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError> {
        self.recorder.enter(WifCall::UpdatePool {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        let pool = state
            .pools
            .get_mut(name)
            .ok_or_else(|| pool_missing(name))?;
        if pool.state == WifState::Deleted {
            return Err(PortError::FailedPrecondition {
                message: format!("pool {name} is deleted"),
            });
        }
        pool.spec = spec.clone();
        Ok(pool.clone())
    }

    async fn undelete_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<WorkloadIdentityPool, PortError> {
        self.recorder.enter(WifCall::UndeletePool(name.clone()))?;
        let mut state = lock(&self.state);
        let pool = state
            .pools
            .get_mut(name)
            .ok_or_else(|| pool_missing(name))?;
        if pool.state != WifState::Deleted {
            return Err(PortError::FailedPrecondition {
                message: format!("pool {name} is not deleted"),
            });
        }
        pool.state = WifState::Active;
        Ok(pool.clone())
    }

    async fn get_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<Option<WorkloadIdentityProvider>, PortError> {
        self.recorder.enter(WifCall::GetProvider(name.clone()))?;
        Ok(self.provider(name))
    }

    async fn list_providers(
        &self,
        pool: &WorkloadIdentityPoolName,
    ) -> Result<Vec<WorkloadIdentityProvider>, PortError> {
        self.recorder.enter(WifCall::ListProviders(pool.clone()))?;
        Ok(lock(&self.state)
            .providers
            .values()
            .filter(|provider| &provider.name.pool == pool && provider.state != WifState::Deleted)
            .cloned()
            .collect())
    }

    async fn create_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        self.recorder.enter(WifCall::CreateProvider {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        check_wif_id("workload identity provider", &name.provider_id)?;
        check_provider_spec(spec)?;
        let mut state = lock(&self.state);
        match state.pools.get(&name.pool) {
            Some(pool) if pool.state == WifState::Active => {}
            Some(_) => {
                return Err(PortError::FailedPrecondition {
                    message: format!("pool {} is deleted", name.pool),
                });
            }
            None => return Err(pool_missing(&name.pool)),
        }
        if state.providers.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: name.to_string(),
            });
        }
        let provider = WorkloadIdentityProvider {
            name: name.clone(),
            spec: spec.clone(),
            state: WifState::Active,
        };
        state.providers.insert(name.clone(), provider.clone());
        Ok(provider)
    }

    async fn update_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        self.recorder.enter(WifCall::UpdateProvider {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        check_provider_spec(spec)?;
        let mut state = lock(&self.state);
        let provider = state
            .providers
            .get_mut(name)
            .ok_or_else(|| provider_missing(name))?;
        if provider.state == WifState::Deleted {
            return Err(PortError::FailedPrecondition {
                message: format!("provider {name} is deleted"),
            });
        }
        provider.spec = spec.clone();
        Ok(provider.clone())
    }

    async fn undelete_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        self.recorder
            .enter(WifCall::UndeleteProvider(name.clone()))?;
        let mut state = lock(&self.state);
        let provider = state
            .providers
            .get_mut(name)
            .ok_or_else(|| provider_missing(name))?;
        if provider.state != WifState::Deleted {
            return Err(PortError::FailedPrecondition {
                message: format!("provider {name} is not deleted"),
            });
        }
        provider.state = WifState::Active;
        Ok(provider.clone())
    }

    async fn delete_provider(&self, name: &WorkloadIdentityProviderName) -> Result<(), PortError> {
        self.recorder.enter(WifCall::DeleteProvider(name.clone()))?;
        let mut state = lock(&self.state);
        let provider = state
            .providers
            .get_mut(name)
            .ok_or_else(|| provider_missing(name))?;
        // Assumed to match IAM: a deleted provider cannot be changed, also not deleted again.
        if provider.state == WifState::Deleted {
            return Err(PortError::FailedPrecondition {
                message: format!("provider {name} is deleted"),
            });
        }
        provider.state = WifState::Deleted;
        Ok(())
    }
}
