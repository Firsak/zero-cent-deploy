//! [`WorkloadIdentityApi`] over the IAM API `v1` (REST):
//! `projects/{p}/locations/global/workloadIdentityPools[/{pool}[/providers/{provider}]]`.
//!
//! * list providers: `GET .../providers` with `pageToken` (deleted ones are not listed without
//!   `showDeleted`);
//! * create: `POST ...?workloadIdentityPoolId=` / `?workloadIdentityPoolProviderId=`;
//! * update: `PATCH ...?updateMask=...` (pools: `displayName,description,disabled`; providers
//!   also `attributeMapping,attributeCondition,oidc`);
//! * undelete: `POST ...:undelete`;
//! * delete (providers only): `DELETE .../providers/{provider}`, a soft delete (state `DELETED`,
//!   undeletable for 30 days, the ID stays reserved meanwhile).
//!
//! Every mutation answers a long-running operation; the adapter waits for it and then reads the
//! resource again, so the result never depends on what the operation's `response` holds. Right
//! after the operation is done, a new pool can still answer 404 for a moment (seen live), so the
//! read-back polls until the resource is visible, for at most [`READ_BACK_TIMEOUT`].
//! IAM names pools by project **number** in its answers, so only the trailing IDs are compared.
//!
//! Verified live: the paths accept the project ID and the create operations are polled with
//! `GET v1/{name}`. Assumed from the REST reference: `oidc` is accepted as one update-mask path,
//! and the provider delete answers an operation polled the same way.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    OidcProviderSpec, PortError, WifState, WorkloadIdentityApi, WorkloadIdentityPool,
    WorkloadIdentityPoolName, WorkloadIdentityPoolSpec, WorkloadIdentityProvider,
    WorkloadIdentityProviderName, check_wif_id,
};

use crate::http::{GcpClient, api_url};
use crate::lro::{self, LroPolicy, Operation};
use crate::wire::unsupported;

/// Update mask of [`WorkloadIdentityApi::update_pool`].
const POOL_MASK: &str = "displayName,description,disabled";
/// Update mask of [`WorkloadIdentityApi::update_provider`].
const PROVIDER_MASK: &str =
    "displayName,description,disabled,attributeMapping,attributeCondition,oidc";

/// Longest wait for a resource to become readable after its operation finished. The lag is
/// seconds; the general operation timeout (minutes) would hide a resource that never appears.
const READ_BACK_TIMEOUT: Duration = Duration::from_secs(60);

/// Polling of a read-back: the client's intervals, its timeout capped at [`READ_BACK_TIMEOUT`].
fn read_back_policy(general: &LroPolicy) -> LroPolicy {
    LroPolicy {
        timeout: general.timeout.min(READ_BACK_TIMEOUT),
        ..*general
    }
}

/// IAM Workload Identity Federation adapter.
pub struct WifRest {
    client: Arc<GcpClient>,
}

impl WifRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().iam, "v1/")
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&self.root()?, relative)
    }

    async fn wait(&self, operation: Operation) -> Result<(), PortError> {
        lro::wait(&self.client, &self.root()?, operation).await?;
        Ok(())
    }

    /// Reads back a pool after a finished mutation, polling while IAM still answers 404.
    async fn read_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<WorkloadIdentityPool, PortError> {
        let what = format!("reading back workload identity pool {name}");
        let policy = read_back_policy(self.client.lro_policy());
        lro::poll_until(&policy, &what, || self.get_pool(name)).await
    }

    /// Reads back a provider after a finished mutation, polling while IAM still answers 404.
    async fn read_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        let what = format!("reading back workload identity provider {name}");
        let policy = read_back_policy(self.client.lro_policy());
        lro::poll_until(&policy, &what, || self.get_provider(name)).await
    }
}

fn pool_path(name: &WorkloadIdentityPoolName) -> Result<String, PortError> {
    check_wif_id("workload identity pool", &name.pool_id)?;
    Ok(name.to_string())
}

fn provider_path(name: &WorkloadIdentityProviderName) -> Result<String, PortError> {
    pool_path(&name.pool)?;
    check_wif_id("workload identity provider", &name.provider_id)?;
    Ok(name.to_string())
}

fn pool_to_wire(spec: &WorkloadIdentityPoolSpec) -> Value {
    json!({
        "displayName": spec.display_name,
        "description": spec.description,
        "disabled": spec.disabled,
    })
}

fn provider_to_wire(spec: &OidcProviderSpec) -> Value {
    let mut wire = Map::new();
    wire.insert("displayName".into(), json!(spec.display_name));
    wire.insert("description".into(), json!(spec.description));
    wire.insert("disabled".into(), json!(spec.disabled));
    wire.insert("attributeMapping".into(), json!(spec.attribute_mapping));
    // An empty string clears the condition on update; zcd always sends one it wants.
    wire.insert(
        "attributeCondition".into(),
        json!(spec.attribute_condition.clone().unwrap_or_default()),
    );
    let mut oidc = Map::new();
    oidc.insert("issuerUri".into(), json!(spec.issuer_uri));
    if !spec.allowed_audiences.is_empty() {
        oidc.insert("allowedAudiences".into(), json!(spec.allowed_audiences));
    }
    wire.insert("oidc".into(), Value::Object(oidc));
    Value::Object(wire)
}

#[async_trait]
impl WorkloadIdentityApi for WifRest {
    async fn get_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<Option<WorkloadIdentityPool>, PortError> {
        let wire: Option<WirePool> = self
            .client
            .get_optional(self.url(&pool_path(name)?)?)
            .await?;
        wire.map(|wire| pool_from_wire(name, wire)).transpose()
    }

    async fn create_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError> {
        pool_path(name)?;
        let mut url = self.url(&format!(
            "projects/{}/locations/global/workloadIdentityPools",
            name.project
        ))?;
        url.query_pairs_mut()
            .append_pair("workloadIdentityPoolId", &name.pool_id);
        let operation: Operation = self.client.post(url, &pool_to_wire(spec)).await?;
        self.wait(operation).await?;
        self.read_pool(name).await
    }

    async fn update_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError> {
        let mut url = self.url(&pool_path(name)?)?;
        url.query_pairs_mut().append_pair("updateMask", POOL_MASK);
        let operation: Operation = self.client.patch(url, &pool_to_wire(spec)).await?;
        self.wait(operation).await?;
        self.read_pool(name).await
    }

    async fn undelete_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<WorkloadIdentityPool, PortError> {
        let url = self.url(&format!("{}:undelete", pool_path(name)?))?;
        let operation: Operation = self.client.post(url, &json!({})).await?;
        self.wait(operation).await?;
        self.read_pool(name).await
    }

    async fn get_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<Option<WorkloadIdentityProvider>, PortError> {
        let wire: Option<WireProvider> = self
            .client
            .get_optional(self.url(&provider_path(name)?)?)
            .await?;
        wire.map(|wire| provider_from_wire(name, wire)).transpose()
    }

    async fn list_providers(
        &self,
        pool: &WorkloadIdentityPoolName,
    ) -> Result<Vec<WorkloadIdentityProvider>, PortError> {
        let url = self.url(&format!("{}/providers", pool_path(pool)?))?;
        let mut providers = Vec::new();
        let listed = self
            .client
            .get_all_pages(url, |page: WireProviderPage| {
                for wire in page.workload_identity_pool_providers {
                    let provider_id = wire.name.rsplit('/').next().unwrap_or_default().to_owned();
                    let name = WorkloadIdentityProviderName {
                        pool: pool.clone(),
                        provider_id,
                    };
                    match provider_from_wire(&name, wire) {
                        Ok(provider) => providers.push(provider),
                        // AWS and SAML providers are not modelled.
                        Err(PortError::Unsupported { .. }) => {}
                        Err(err) => return Err(err),
                    }
                }
                Ok(page.next_page_token)
            })
            .await;
        match listed {
            Ok(()) => Ok(providers),
            Err(PortError::NotFound { .. }) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }

    async fn create_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        provider_path(name)?;
        let mut url = self.url(&format!("{}/providers", name.pool))?;
        url.query_pairs_mut()
            .append_pair("workloadIdentityPoolProviderId", &name.provider_id);
        let operation: Operation = self.client.post(url, &provider_to_wire(spec)).await?;
        self.wait(operation).await?;
        self.read_provider(name).await
    }

    async fn update_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        let mut url = self.url(&provider_path(name)?)?;
        url.query_pairs_mut()
            .append_pair("updateMask", PROVIDER_MASK);
        let operation: Operation = self.client.patch(url, &provider_to_wire(spec)).await?;
        self.wait(operation).await?;
        self.read_provider(name).await
    }

    async fn undelete_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<WorkloadIdentityProvider, PortError> {
        let url = self.url(&format!("{}:undelete", provider_path(name)?))?;
        let operation: Operation = self.client.post(url, &json!({})).await?;
        self.wait(operation).await?;
        self.read_provider(name).await
    }

    async fn delete_provider(&self, name: &WorkloadIdentityProviderName) -> Result<(), PortError> {
        let url = self.url(&provider_path(name)?)?;
        let operation: Operation = self.client.delete(url).await?;
        self.wait(operation).await
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePool {
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireProvider {
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    attribute_mapping: BTreeMap<String, String>,
    #[serde(default)]
    attribute_condition: Option<String>,
    #[serde(default)]
    oidc: Option<WireOidc>,
    /// Present for AWS providers, which zcd does not model.
    #[serde(default)]
    aws: Option<Value>,
    /// Present for SAML providers, which zcd does not model.
    #[serde(default)]
    saml: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireProviderPage {
    #[serde(default)]
    workload_identity_pool_providers: Vec<WireProvider>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireOidc {
    #[serde(default)]
    issuer_uri: String,
    #[serde(default)]
    allowed_audiences: Vec<String>,
}

fn state(raw: Option<&str>) -> WifState {
    WifState::from_api(raw.unwrap_or("STATE_UNSPECIFIED"))
}

fn pool_from_wire(
    name: &WorkloadIdentityPoolName,
    wire: WirePool,
) -> Result<WorkloadIdentityPool, PortError> {
    let suffix = format!("/locations/global/workloadIdentityPools/{}", name.pool_id);
    if !(wire.name.starts_with("projects/") && wire.name.ends_with(&suffix)) {
        return Err(unsupported(format!(
            "pool {} answered as `{}`",
            name.pool_id, wire.name
        )));
    }
    Ok(WorkloadIdentityPool {
        name: name.clone(),
        spec: WorkloadIdentityPoolSpec {
            display_name: wire.display_name,
            description: wire.description,
            disabled: wire.disabled,
        },
        state: state(wire.state.as_deref()),
    })
}

fn provider_from_wire(
    name: &WorkloadIdentityProviderName,
    wire: WireProvider,
) -> Result<WorkloadIdentityProvider, PortError> {
    let suffix = format!(
        "/locations/global/workloadIdentityPools/{}/providers/{}",
        name.pool.pool_id, name.provider_id
    );
    if !(wire.name.starts_with("projects/") && wire.name.ends_with(&suffix)) {
        return Err(unsupported(format!(
            "provider {} answered as `{}`",
            name.provider_id, wire.name
        )));
    }
    let oidc = match (wire.oidc, wire.aws.is_some() || wire.saml.is_some()) {
        (Some(oidc), false) => oidc,
        _ => {
            return Err(unsupported(format!(
                "provider {} is not an OIDC provider",
                name.provider_id
            )));
        }
    };
    Ok(WorkloadIdentityProvider {
        name: name.clone(),
        spec: OidcProviderSpec {
            display_name: wire.display_name,
            description: wire.description,
            disabled: wire.disabled,
            issuer_uri: oidc.issuer_uri,
            allowed_audiences: oidc.allowed_audiences,
            attribute_mapping: wire.attribute_mapping,
            attribute_condition: wire
                .attribute_condition
                .filter(|condition| !condition.trim().is_empty()),
        },
        state: state(wire.state.as_deref()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_back_waits_at_most_a_minute_with_the_clients_intervals() {
        let general = LroPolicy::default();
        assert_eq!(
            read_back_policy(&general),
            LroPolicy {
                initial_interval: Duration::from_secs(1),
                max_interval: Duration::from_secs(5),
                timeout: READ_BACK_TIMEOUT,
            }
        );
        let fast = LroPolicy {
            initial_interval: Duration::from_millis(2),
            max_interval: Duration::from_millis(5),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(read_back_policy(&fast), fast, "a shorter timeout is kept");
    }
}
