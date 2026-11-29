//! [`ServiceUsageApi`] over the Service Usage API `v1` (REST).
//!
//! * `GET projects/{p}/services/{service}`: `state` is `ENABLED` or `DISABLED`;
//! * `GET projects/{p}/services?filter=state:ENABLED`: enabled APIs, paginated;
//! * `POST projects/{p}/services:batchEnable` with `serviceIds` (at most 20 per call): a
//!   long-running operation whose response lists per-service `failures`.
//!
//! Container Scanning and On-Demand Scanning are refused before any request ([`check_enable_allowed`]).

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::json;
use zcd_core::ports::{PortError, ProjectId, ServiceState, ServiceUsageApi, check_enable_allowed};

use crate::http::{GcpClient, api_url, path_segment};
use crate::lro::{self, Operation};

/// Most services one `batchEnable` call accepts.
const BATCH_LIMIT: usize = 20;

/// Service Usage API v1 adapter.
pub struct ServiceUsageRest {
    client: Arc<GcpClient>,
}

impl ServiceUsageRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().service_usage, "v1/")
    }
}

#[async_trait]
impl ServiceUsageApi for ServiceUsageRest {
    async fn service_state(
        &self,
        project: &ProjectId,
        service: &str,
    ) -> Result<ServiceState, PortError> {
        let url = api_url(
            &self.root()?,
            &format!(
                "projects/{project}/services/{}",
                path_segment("service", service)?
            ),
        )?;
        let wire: WireService = self.client.get(url).await?;
        state_from_wire(&wire.name, wire.state.as_deref())
    }

    async fn list_enabled(&self, project: &ProjectId) -> Result<BTreeSet<String>, PortError> {
        let mut url = api_url(&self.root()?, &format!("projects/{project}/services"))?;
        url.query_pairs_mut()
            .append_pair("filter", "state:ENABLED")
            .append_pair("pageSize", "200");
        let mut enabled = BTreeSet::new();
        self.client
            .get_all_pages(url, |page: ServicesPage| {
                for wire in page.services {
                    if state_from_wire(&wire.name, wire.state.as_deref())? == ServiceState::Enabled
                    {
                        enabled.insert(service_id(&wire.name)?.to_owned());
                    }
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(enabled)
    }

    async fn batch_enable(
        &self,
        project: &ProjectId,
        services: &[String],
    ) -> Result<(), PortError> {
        // Every name is checked before the first request: a forbidden one in the last batch
        // must not leave the earlier batches enabled.
        for service in services {
            check_enable_allowed(service)?;
            path_segment("service", service)?;
        }
        let url = api_url(
            &self.root()?,
            &format!("projects/{project}/services:batchEnable"),
        )?;
        for batch in services.chunks(BATCH_LIMIT) {
            let operation: Operation = self
                .client
                .post(url.clone(), &json!({ "serviceIds": batch }))
                .await?;
            let response = lro::wait(&self.client, &self.root()?, operation).await?;
            let result: BatchEnableResponse = if response.is_null() {
                BatchEnableResponse::default()
            } else {
                serde_json::from_value(response).map_err(|err| PortError::Unsupported {
                    message: format!("cannot decode the batchEnable response: {err}"),
                })?
            };
            if !result.failures.is_empty() {
                let failures: Vec<String> = result
                    .failures
                    .iter()
                    .map(|failure| format!("{}: {}", failure.service_id, failure.error_message))
                    .collect();
                return Err(PortError::FailedPrecondition {
                    message: format!("could not enable {}", failures.join("; ")),
                });
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct WireService {
    /// `projects/<number>/services/<service>`.
    name: String,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServicesPage {
    #[serde(default)]
    services: Vec<WireService>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Default, Deserialize)]
struct BatchEnableResponse {
    #[serde(default)]
    failures: Vec<WireFailure>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFailure {
    #[serde(default)]
    service_id: String,
    #[serde(default)]
    error_message: String,
}

fn state_from_wire(name: &str, state: Option<&str>) -> Result<ServiceState, PortError> {
    match state {
        Some("ENABLED") => Ok(ServiceState::Enabled),
        Some("DISABLED") => Ok(ServiceState::Disabled),
        other => Err(PortError::Unsupported {
            message: format!("service {name} has state {other:?}"),
        }),
    }
}

/// `projects/<n>/services/run.googleapis.com` → `run.googleapis.com`.
fn service_id(name: &str) -> Result<&str, PortError> {
    name.rsplit_once("/services/")
        .map(|(_, id)| id)
        .filter(|id| !id.is_empty() && !id.contains('/'))
        .ok_or_else(|| PortError::Unsupported {
            message: format!("`{name}` is not a service name"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_ids_come_from_resource_names() {
        assert_eq!(
            service_id("projects/123/services/run.googleapis.com"),
            Ok("run.googleapis.com")
        );
        assert!(service_id("run.googleapis.com").is_err());
        assert!(service_id("projects/123/services/").is_err());
    }
}
