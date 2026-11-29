//! [`ComputeApi`] over the Compute Engine API v1 (REST): VMs for `zcd revive` and `zcd audit`,
//! and the network, firewall rule, internal address and database VM of `zcd postgres init`.
//!
//! * `instances.aggregatedList` covers every zone in one listing (`items` keyed by
//!   `zones/<zone>`), like the Python kill switch's listing. Zones the API reports as
//!   `unreachables` fail the call: a VM there would otherwise look deleted.
//! * Mutations answer with a `compute#operation` (not a `google.longrunning.Operation`): the
//!   adapter polls it in its scope (`global`, `regions/<r>` or `zones/<z>`, by the operation's
//!   `zone` / `region` fields) until its `status` is `DONE`, with the client's LRO deadline
//!   ([`crate::lro::poll_until`]); an operation error is mapped like a REST error.
//! * A project without the Compute API has no VMs, disks, networks, firewall rules, addresses
//!   or routers: 403 `SERVICE_DISABLED` reads as empty (`None` for a single resource).
//! * `audit` reads external addresses from `networkInterfaces[].accessConfigs` /
//!   `ipv6AccessConfigs` and disk types from `disks.aggregatedList` (`items` keyed by
//!   `zones/<zone>` or `regions/<region>`).
//! * [`ComputeApi::insert_instance`] never sends an access config: the VM gets no external
//!   address. Resource references are sent as partial URLs (`projects/<p>/zones/<z>/...`).
//! * [`ComputeApi::set_instance_metadata`] sends every item with the `fingerprint` of the read
//!   they come from (`instances.setMetadata` replaces the whole metadata).
//!
//! Field names and shapes follow the Compute Engine v1 REST reference; zcd has seen them only in
//! synthetic fixtures so far (unverified against the live API).
//!
//! The API root is not part of [`crate::Endpoints`]; [`ComputeRest::with_root`] points the
//! adapter at another host (tests).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{
    Address, AttachedDisk, ComputeApi, Disk, Firewall, FirewallAllow, Instance, InstanceName,
    InstanceStatus, Labels, Network, NetworkInterface, NewFirewall, NewInstance,
    NewInternalAddress, NewSubnetwork, PortError, ProjectId, Router, Subnetwork,
};

use crate::errors;
use crate::http::{GcpClient, api_url, path_segment};
use crate::lro;

/// Production root of the Compute Engine API v1.
pub const COMPUTE_ENDPOINT: &str = "https://compute.googleapis.com/";
/// Versioned path below the root.
const COMPUTE_PATH: &str = "compute/v1/";
/// OAuth scope that leaves every decision to IAM.
pub const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// Compute Engine API v1 adapter.
pub struct ComputeRest {
    client: Arc<GcpClient>,
    root: Url,
}

impl ComputeRest {
    /// Adapter over `client` against the production API.
    pub fn new(client: Arc<GcpClient>) -> Result<Self, PortError> {
        Self::with_root(client, COMPUTE_ENDPOINT)
    }

    /// Adapter against another API host, e.g. a wiremock server (`http://127.0.0.1:PORT`).
    pub fn with_root(client: Arc<GcpClient>, root: &str) -> Result<Self, PortError> {
        let normalized = if root.ends_with('/') {
            root.to_owned()
        } else {
            format!("{root}/")
        };
        let base = Url::parse(&normalized).map_err(|err| PortError::InvalidArgument {
            message: format!("`{root}` is not an API root URL: {err}"),
        })?;
        Ok(Self {
            client,
            root: api_url(&base, COMPUTE_PATH)?,
        })
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&self.root, relative)
    }

    fn zone_path(project: &ProjectId, zone: &str) -> Result<String, PortError> {
        Ok(format!(
            "projects/{project}/zones/{}",
            path_segment("zone", zone)?
        ))
    }

    fn region_path(project: &ProjectId, region: &str) -> Result<String, PortError> {
        Ok(format!(
            "projects/{project}/regions/{}",
            path_segment("region", region)?
        ))
    }

    fn instance_path(name: &InstanceName) -> Result<String, PortError> {
        Ok(format!(
            "{}/instances/{}",
            Self::zone_path(&name.project, &name.zone)?,
            path_segment("instance name", &name.instance)?
        ))
    }

    /// Sends `request` (a mutation answered by an operation) and waits until it is done.
    async fn run_operation(
        &self,
        project: &ProjectId,
        operation: ComputeOperation,
        resource: &str,
    ) -> Result<(), PortError> {
        if let Some(outcome) = operation.outcome(resource) {
            return outcome;
        }
        let scope = match (&operation.zone, &operation.region) {
            (Some(zone), _) if !zone.is_empty() => Self::zone_path(project, last_segment(zone))?,
            (_, Some(region)) if !region.is_empty() => {
                Self::region_path(project, last_segment(region))?
            }
            _ => format!("projects/{project}/global"),
        };
        let poll = self.url(&format!(
            "{scope}/operations/{}",
            path_segment("operation name", &operation.name)?
        ))?;
        let what = format!("the operation on {resource}");
        lro::poll_until(self.client.lro_policy(), &what, || {
            let poll = poll.clone();
            async move {
                let current: ComputeOperation = self.client.get(poll).await?;
                current.outcome(resource).transpose()
            }
        })
        .await
    }

    async fn post_operation(
        &self,
        project: &ProjectId,
        url: Url,
        body: &Value,
        resource: &str,
    ) -> Result<(), PortError> {
        let operation: ComputeOperation = self.client.post(url, body).await?;
        self.run_operation(project, operation, resource).await
    }

    async fn delete_operation(
        &self,
        project: &ProjectId,
        url: Url,
        resource: &str,
    ) -> Result<(), PortError> {
        let operation: ComputeOperation = self.client.delete(url).await?;
        self.run_operation(project, operation, resource).await
    }

    /// A single resource: `None` on 404 and when the Compute API is off.
    async fn get_one<T: serde::de::DeserializeOwned>(
        &self,
        url: Url,
    ) -> Result<Option<T>, PortError> {
        match self.client.get_optional(url).await {
            Err(PortError::ServiceDisabled { .. }) => Ok(None),
            other => other,
        }
    }
}

/// A listing that is empty when the Compute API is off.
fn unless_disabled<T>(listed: Result<(), PortError>, items: Vec<T>) -> Result<Vec<T>, PortError> {
    match listed {
        Ok(()) => Ok(items),
        Err(PortError::ServiceDisabled { .. }) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

fn unreachable_error(what: &str, unreachables: &[String]) -> PortError {
    PortError::Unavailable {
        message: format!(
            "Compute Engine could not list {what} in {}",
            unreachables.join(", ")
        ),
    }
}

#[async_trait]
impl ComputeApi for ComputeRest {
    async fn list_instances(&self, project: &ProjectId) -> Result<Vec<Instance>, PortError> {
        let mut url = self.url(&format!("projects/{project}/aggregated/instances"))?;
        url.query_pairs_mut()
            .append_pair("maxResults", "500")
            .append_pair("returnPartialSuccess", "true");
        let mut instances = Vec::new();
        let listed = self
            .client
            .get_all_pages(url, |page: AggregatedPage<ScopedInstances>| {
                if !page.unreachables.is_empty() {
                    return Err(unreachable_error("instances", &page.unreachables));
                }
                for (scope, list) in page.items {
                    let Some(zone) = scope.strip_prefix("zones/") else {
                        continue;
                    };
                    for wire in list.instances {
                        instances.push(instance_from_wire(project, zone, wire)?);
                    }
                }
                Ok(page.next_page_token)
            })
            .await;
        unless_disabled(listed, instances)
    }

    async fn start_instance(&self, name: &InstanceName) -> Result<(), PortError> {
        let url = self.url(&format!("{}/start", Self::instance_path(name)?))?;
        self.post_operation(&name.project, url, &json!({}), &name.to_string())
            .await
    }

    async fn stop_instance(&self, name: &InstanceName) -> Result<(), PortError> {
        let url = self.url(&format!("{}/stop", Self::instance_path(name)?))?;
        self.post_operation(&name.project, url, &json!({}), &name.to_string())
            .await
    }

    async fn list_disks(&self, project: &ProjectId) -> Result<Vec<Disk>, PortError> {
        let mut url = self.url(&format!("projects/{project}/aggregated/disks"))?;
        url.query_pairs_mut()
            .append_pair("maxResults", "500")
            .append_pair("returnPartialSuccess", "true");
        let mut disks = Vec::new();
        let listed = self
            .client
            .get_all_pages(url, |page: AggregatedPage<ScopedDisks>| {
                if !page.unreachables.is_empty() {
                    return Err(unreachable_error("disks", &page.unreachables));
                }
                for (scope, list) in page.items {
                    let location = scope
                        .strip_prefix("zones/")
                        .or_else(|| scope.strip_prefix("regions/"));
                    let Some(location) = location else {
                        continue;
                    };
                    for wire in list.disks {
                        disks.push(disk_from_wire(project, location, wire)?);
                    }
                }
                Ok(page.next_page_token)
            })
            .await;
        unless_disabled(listed, disks)
    }

    async fn get_instance(&self, name: &InstanceName) -> Result<Option<Instance>, PortError> {
        let url = self.url(&Self::instance_path(name)?)?;
        self.get_one::<WireInstance>(url)
            .await?
            .map(|wire| instance_from_wire(&name.project, &name.zone, wire))
            .transpose()
    }

    async fn instance_labels(
        &self,
        name: &InstanceName,
    ) -> Result<Option<(Labels, String)>, PortError> {
        let url = self.url(&Self::instance_path(name)?)?;
        Ok(self
            .get_one::<WireInstance>(url)
            .await?
            .map(|wire| (wire.labels, wire.label_fingerprint.unwrap_or_default())))
    }

    async fn set_instance_labels(
        &self,
        name: &InstanceName,
        labels: &Labels,
        fingerprint: &str,
    ) -> Result<(), PortError> {
        let url = self.url(&format!("{}/setLabels", Self::instance_path(name)?))?;
        let body = json!({ "labels": labels, "labelFingerprint": fingerprint });
        match self
            .post_operation(&name.project, url, &body, &name.to_string())
            .await
        {
            // The reference names no error for a stale label fingerprint (it documents 400 and
            // 412 for other fingerprints): a 400 that names the fingerprint means "read it again".
            Err(
                PortError::InvalidArgument { message } | PortError::FailedPrecondition { message },
            ) if message.to_ascii_lowercase().contains("fingerprint") => Err(PortError::Conflict {
                resource: name.to_string(),
            }),
            other => other,
        }
    }

    async fn instance_metadata(
        &self,
        name: &InstanceName,
    ) -> Result<Option<(BTreeMap<String, String>, String)>, PortError> {
        let url = self.url(&Self::instance_path(name)?)?;
        Ok(self.get_one::<WireInstance>(url).await?.map(|wire| {
            let metadata = wire.metadata.unwrap_or_default();
            (
                metadata_items(metadata.items),
                metadata.fingerprint.unwrap_or_default(),
            )
        }))
    }

    async fn set_instance_metadata(
        &self,
        name: &InstanceName,
        items: &BTreeMap<String, String>,
        fingerprint: &str,
    ) -> Result<(), PortError> {
        let url = self.url(&format!("{}/setMetadata", Self::instance_path(name)?))?;
        let items: Vec<Value> = items
            .iter()
            .map(|(key, value)| json!({ "key": key, "value": value }))
            .collect();
        // The whole metadata goes out: `setMetadata` replaces every item with the ones sent.
        let body = json!({ "fingerprint": fingerprint, "items": items });
        match self
            .post_operation(&name.project, url, &body, &name.to_string())
            .await
        {
            // The reference answers a stale fingerprint with 412 `conditionNotMet` (a conflict
            // already); a 400 that names the fingerprint means "read it again" as well.
            Err(
                PortError::InvalidArgument { message } | PortError::FailedPrecondition { message },
            ) if message.to_ascii_lowercase().contains("fingerprint") => Err(PortError::Conflict {
                resource: name.to_string(),
            }),
            other => other,
        }
    }

    async fn insert_instance(&self, spec: &NewInstance) -> Result<(), PortError> {
        let name = &spec.name;
        let zone = Self::zone_path(&name.project, &name.zone)?;
        let url = self.url(&format!("{zone}/instances"))?;
        let body = instance_to_wire(spec)?;
        self.post_operation(&name.project, url, &body, &name.to_string())
            .await
    }

    async fn set_deletion_protection(
        &self,
        name: &InstanceName,
        protect: bool,
    ) -> Result<(), PortError> {
        let mut url = self.url(&format!(
            "{}/setDeletionProtection",
            Self::instance_path(name)?
        ))?;
        url.query_pairs_mut()
            .append_pair("deletionProtection", if protect { "true" } else { "false" });
        self.post_operation(&name.project, url, &json!({}), &name.to_string())
            .await
    }

    async fn set_disk_auto_delete(
        &self,
        name: &InstanceName,
        device_name: &str,
        auto_delete: bool,
    ) -> Result<(), PortError> {
        let mut url = self.url(&format!("{}/setDiskAutoDelete", Self::instance_path(name)?))?;
        url.query_pairs_mut()
            .append_pair("autoDelete", if auto_delete { "true" } else { "false" })
            .append_pair("deviceName", device_name);
        self.post_operation(&name.project, url, &json!({}), &name.to_string())
            .await
    }

    async fn delete_instance(&self, name: &InstanceName) -> Result<(), PortError> {
        let url = self.url(&Self::instance_path(name)?)?;
        self.delete_operation(&name.project, url, &name.to_string())
            .await
    }

    async fn get_disk(
        &self,
        project: &ProjectId,
        zone: &str,
        disk: &str,
    ) -> Result<Option<Disk>, PortError> {
        let url = self.url(&format!(
            "{}/disks/{}",
            Self::zone_path(project, zone)?,
            path_segment("disk name", disk)?
        ))?;
        self.get_one::<WireDisk>(url)
            .await?
            .map(|wire| disk_from_wire(project, zone, wire))
            .transpose()
    }

    async fn delete_disk(
        &self,
        project: &ProjectId,
        zone: &str,
        disk: &str,
    ) -> Result<(), PortError> {
        let path = format!(
            "{}/disks/{}",
            Self::zone_path(project, zone)?,
            path_segment("disk name", disk)?
        );
        let url = self.url(&path)?;
        self.delete_operation(project, url, &path).await
    }

    async fn get_network(
        &self,
        project: &ProjectId,
        name: &str,
    ) -> Result<Option<Network>, PortError> {
        let url = self.url(&format!(
            "projects/{project}/global/networks/{}",
            path_segment("network name", name)?
        ))?;
        Ok(self.get_one::<WireNetwork>(url).await?.map(|wire| Network {
            project: project.clone(),
            name: wire.name,
            description: wire.description.unwrap_or_default(),
            // A legacy network (no subnets at all) leaves the field out: not custom mode.
            auto_subnets: wire.auto_create_subnetworks.unwrap_or(true),
        }))
    }

    async fn insert_network(
        &self,
        project: &ProjectId,
        name: &str,
        description: &str,
    ) -> Result<(), PortError> {
        let url = self.url(&format!("projects/{project}/global/networks"))?;
        let body = json!({
            "name": path_segment("network name", name)?,
            "description": description,
            "autoCreateSubnetworks": false,
            "routingConfig": { "routingMode": "REGIONAL" },
        });
        self.post_operation(project, url, &body, &format!("network {name}"))
            .await
    }

    async fn delete_network(&self, project: &ProjectId, name: &str) -> Result<(), PortError> {
        let url = self.url(&format!(
            "projects/{project}/global/networks/{}",
            path_segment("network name", name)?
        ))?;
        self.delete_operation(project, url, &format!("network {name}"))
            .await
    }

    async fn get_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<Option<Subnetwork>, PortError> {
        let url = self.url(&format!(
            "{}/subnetworks/{}",
            Self::region_path(project, region)?,
            path_segment("subnetwork name", name)?
        ))?;
        Ok(self
            .get_one::<WireSubnetwork>(url)
            .await?
            .map(|wire| Subnetwork {
                project: project.clone(),
                region: region.to_owned(),
                name: wire.name,
                description: wire.description.unwrap_or_default(),
                network: last_segment(&wire.network).to_owned(),
                ip_cidr_range: wire.ip_cidr_range,
                private_google_access: wire.private_ip_google_access,
            }))
    }

    async fn insert_subnetwork(
        &self,
        project: &ProjectId,
        spec: &NewSubnetwork,
    ) -> Result<(), PortError> {
        let url = self.url(&format!(
            "{}/subnetworks",
            Self::region_path(project, &spec.region)?
        ))?;
        let body = json!({
            "name": path_segment("subnetwork name", &spec.name)?,
            "description": spec.description,
            "network": format!(
                "projects/{project}/global/networks/{}",
                path_segment("network name", &spec.network)?
            ),
            "ipCidrRange": spec.ip_cidr_range,
            "privateIpGoogleAccess": spec.private_google_access,
        });
        self.post_operation(project, url, &body, &format!("subnetwork {}", spec.name))
            .await
    }

    async fn set_private_google_access(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
        on: bool,
    ) -> Result<(), PortError> {
        let url = self.url(&format!(
            "{}/subnetworks/{}/setPrivateIpGoogleAccess",
            Self::region_path(project, region)?,
            path_segment("subnetwork name", name)?
        ))?;
        let body = json!({ "privateIpGoogleAccess": on });
        self.post_operation(project, url, &body, &format!("subnetwork {name}"))
            .await
    }

    async fn delete_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<(), PortError> {
        let url = self.url(&format!(
            "{}/subnetworks/{}",
            Self::region_path(project, region)?,
            path_segment("subnetwork name", name)?
        ))?;
        self.delete_operation(project, url, &format!("subnetwork {name}"))
            .await
    }

    async fn list_firewalls(&self, project: &ProjectId) -> Result<Vec<Firewall>, PortError> {
        let mut url = self.url(&format!("projects/{project}/global/firewalls"))?;
        url.query_pairs_mut().append_pair("maxResults", "500");
        let mut firewalls = Vec::new();
        let listed = self
            .client
            .get_all_pages(url, |page: FirewallPage| {
                firewalls.extend(
                    page.items
                        .into_iter()
                        .map(|wire| firewall_from_wire(project, wire)),
                );
                Ok(page.next_page_token)
            })
            .await;
        unless_disabled(listed, firewalls)
    }

    async fn insert_firewall(
        &self,
        project: &ProjectId,
        spec: &NewFirewall,
    ) -> Result<(), PortError> {
        let url = self.url(&format!("projects/{project}/global/firewalls"))?;
        let body = firewall_to_wire(project, spec)?;
        self.post_operation(project, url, &body, &format!("firewall rule {}", spec.name))
            .await
    }

    async fn patch_firewall(
        &self,
        project: &ProjectId,
        spec: &NewFirewall,
    ) -> Result<(), PortError> {
        let url = self.url(&format!(
            "projects/{project}/global/firewalls/{}",
            path_segment("firewall name", &spec.name)?
        ))?;
        let mut body = firewall_to_wire(project, spec)?;
        // A patch keeps what it does not name: the fields zcd never sets go out empty, so
        // whatever was added there is cleared.
        if let Some(fields) = body.as_object_mut() {
            for key in [
                "sourceTags",
                "sourceServiceAccounts",
                "targetServiceAccounts",
                "destinationRanges",
            ] {
                fields.insert(key.to_owned(), json!([]));
            }
            fields.insert("disabled".to_owned(), json!(false));
        }
        let operation: ComputeOperation = self.client.patch(url, &body).await?;
        self.run_operation(project, operation, &format!("firewall rule {}", spec.name))
            .await
    }

    async fn delete_firewall(&self, project: &ProjectId, name: &str) -> Result<(), PortError> {
        let url = self.url(&format!(
            "projects/{project}/global/firewalls/{}",
            path_segment("firewall name", name)?
        ))?;
        self.delete_operation(project, url, &format!("firewall rule {name}"))
            .await
    }

    async fn get_address(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<Option<Address>, PortError> {
        let url = self.url(&format!(
            "{}/addresses/{}",
            Self::region_path(project, region)?,
            path_segment("address name", name)?
        ))?;
        Ok(self.get_one::<WireAddress>(url).await?.map(|wire| Address {
            project: project.clone(),
            region: region.to_owned(),
            name: wire.name,
            description: wire.description.unwrap_or_default(),
            address: wire.address.filter(|ip| !ip.is_empty()),
            // The API's default for a regional address.
            address_type: wire.address_type.unwrap_or_else(|| "EXTERNAL".to_owned()),
            subnetwork: wire
                .subnetwork
                .as_deref()
                .map(last_segment)
                .unwrap_or_default()
                .to_owned(),
            users: wire
                .users
                .iter()
                .map(|user| last_segment(user).to_owned())
                .collect(),
        }))
    }

    async fn insert_internal_address(
        &self,
        project: &ProjectId,
        spec: &NewInternalAddress,
    ) -> Result<(), PortError> {
        let region = Self::region_path(project, &spec.region)?;
        let url = self.url(&format!("{region}/addresses"))?;
        let body = json!({
            "name": path_segment("address name", &spec.name)?,
            "description": spec.description,
            "addressType": "INTERNAL",
            "purpose": "GCE_ENDPOINT",
            "subnetwork": format!(
                "{region}/subnetworks/{}",
                path_segment("subnetwork name", &spec.subnetwork)?
            ),
        });
        self.post_operation(project, url, &body, &format!("address {}", spec.name))
            .await
    }

    async fn delete_address(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<(), PortError> {
        let url = self.url(&format!(
            "{}/addresses/{}",
            Self::region_path(project, region)?,
            path_segment("address name", name)?
        ))?;
        self.delete_operation(project, url, &format!("address {name}"))
            .await
    }

    async fn list_routers(&self, project: &ProjectId) -> Result<Vec<Router>, PortError> {
        let mut url = self.url(&format!("projects/{project}/aggregated/routers"))?;
        url.query_pairs_mut()
            .append_pair("maxResults", "500")
            .append_pair("returnPartialSuccess", "true");
        let mut routers = Vec::new();
        let listed = self
            .client
            .get_all_pages(url, |page: AggregatedPage<ScopedRouters>| {
                if !page.unreachables.is_empty() {
                    return Err(unreachable_error("routers", &page.unreachables));
                }
                for (scope, list) in page.items {
                    let Some(region) = scope.strip_prefix("regions/") else {
                        continue;
                    };
                    for wire in list.routers {
                        routers.push(Router {
                            project: project.clone(),
                            region: region.to_owned(),
                            name: wire.name,
                            network: last_segment(&wire.network).to_owned(),
                            nats: wire.nats.into_iter().map(|nat| nat.name).collect(),
                        });
                    }
                }
                Ok(page.next_page_token)
            })
            .await;
        unless_disabled(listed, routers)
    }
}

// ---------------------------------------------------------------------------------------------
// Wire
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AggregatedPage<T> {
    #[serde(default = "BTreeMap::new")]
    items: BTreeMap<String, T>,
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    unreachables: Vec<String>,
}

#[derive(Deserialize)]
struct ScopedInstances {
    /// Absent for zones without instances (they carry a `warning` instead).
    #[serde(default)]
    instances: Vec<WireInstance>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireInstance {
    name: String,
    #[serde(default)]
    status: Option<String>,
    /// URL ending in `/machineTypes/<type>`.
    #[serde(default)]
    machine_type: String,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    label_fingerprint: Option<String>,
    #[serde(default)]
    tags: Option<WireTags>,
    #[serde(default)]
    service_accounts: Vec<WireServiceAccount>,
    #[serde(default)]
    network_interfaces: Vec<WireNetworkInterface>,
    #[serde(default)]
    disks: Vec<WireAttachedDisk>,
    #[serde(default)]
    deletion_protection: bool,
    #[serde(default)]
    metadata: Option<WireMetadata>,
    /// RFC 3339 with an offset.
    #[serde(default)]
    last_start_timestamp: Option<String>,
}

#[derive(Deserialize)]
struct WireTags {
    #[serde(default)]
    items: Vec<String>,
}

#[derive(Deserialize)]
struct WireServiceAccount {
    #[serde(default)]
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireNetworkInterface {
    #[serde(default)]
    network: String,
    #[serde(default)]
    subnetwork: String,
    #[serde(rename = "networkIP", default)]
    network_ip: Option<String>,
    #[serde(default)]
    access_configs: Vec<WireAccessConfig>,
    #[serde(default)]
    ipv6_access_configs: Vec<WireAccessConfig>,
}

#[derive(Deserialize)]
struct WireAccessConfig {
    #[serde(rename = "natIP", default)]
    nat_ip: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAttachedDisk {
    #[serde(default)]
    device_name: String,
    /// URL ending in `/disks/<name>`.
    #[serde(default)]
    source: String,
    #[serde(default, deserialize_with = "crate::wire::opt_int64")]
    disk_size_gb: Option<i64>,
    #[serde(default)]
    boot: bool,
    #[serde(default)]
    auto_delete: bool,
}

#[derive(Deserialize, Default)]
struct WireMetadata {
    #[serde(default)]
    items: Vec<WireMetadataItem>,
    /// Hash of the items for `setMetadata` (optimistic locking).
    #[serde(default)]
    fingerprint: Option<String>,
}

#[derive(Deserialize)]
struct WireMetadataItem {
    key: String,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
struct ScopedDisks {
    /// Absent for scopes without disks (they carry a `warning` instead).
    #[serde(default)]
    disks: Vec<WireDisk>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDisk {
    name: String,
    /// URL ending in `/diskTypes/<type>`.
    #[serde(rename = "type", default)]
    disk_type: String,
    #[serde(default, deserialize_with = "crate::wire::opt_int64")]
    size_gb: Option<i64>,
    /// Instance URLs ending in `/instances/<name>`.
    #[serde(default)]
    users: Vec<String>,
    #[serde(default)]
    labels: Labels,
    /// Empty or absent for a disk that was never attached.
    #[serde(default)]
    last_attach_timestamp: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireNetwork {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    auto_create_subnetworks: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSubnetwork {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    network: String,
    #[serde(default)]
    ip_cidr_range: String,
    #[serde(default)]
    private_ip_google_access: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FirewallPage {
    #[serde(default)]
    items: Vec<WireFirewall>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFirewall {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    network: String,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    priority: Option<u32>,
    #[serde(default)]
    source_ranges: Vec<String>,
    #[serde(default)]
    source_tags: Vec<String>,
    #[serde(default)]
    source_service_accounts: Vec<String>,
    #[serde(default)]
    target_tags: Vec<String>,
    #[serde(default)]
    target_service_accounts: Vec<String>,
    #[serde(default)]
    destination_ranges: Vec<String>,
    #[serde(default)]
    allowed: Vec<WireAllow>,
    #[serde(default)]
    denied: Vec<WireAllow>,
    #[serde(default)]
    disabled: bool,
}

#[derive(Deserialize)]
struct WireAllow {
    #[serde(rename = "IPProtocol", default)]
    protocol: String,
    #[serde(default)]
    ports: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAddress {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    address_type: Option<String>,
    #[serde(default)]
    subnetwork: Option<String>,
    #[serde(default)]
    users: Vec<String>,
}

#[derive(Deserialize)]
struct ScopedRouters {
    #[serde(default)]
    routers: Vec<WireRouter>,
}

#[derive(Deserialize)]
struct WireRouter {
    name: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    nats: Vec<WireNat>,
}

#[derive(Deserialize)]
struct WireNat {
    #[serde(default)]
    name: String,
}

/// Metadata items by key; an item without a value is an empty one.
fn metadata_items(items: Vec<WireMetadataItem>) -> BTreeMap<String, String> {
    items
        .into_iter()
        .map(|item| (item.key, item.value.unwrap_or_default()))
        .collect()
}

/// Last path segment of a Compute Engine resource URL.
fn last_segment(url: &str) -> &str {
    url.rsplit('/').next().unwrap_or(url)
}

fn size_of(what: &str, name: &str, size: Option<i64>) -> Result<u64, PortError> {
    u64::try_from(size.unwrap_or(0)).map_err(|_| PortError::Unsupported {
        message: format!("{what} {name} has a negative size"),
    })
}

fn disk_from_wire(project: &ProjectId, location: &str, wire: WireDisk) -> Result<Disk, PortError> {
    let disk_type = last_segment(&wire.disk_type);
    if disk_type.is_empty() {
        return Err(PortError::Unsupported {
            message: format!("disk {} has no type", wire.name),
        });
    }
    let size_gb = size_of("disk", &wire.name, wire.size_gb)?;
    Ok(Disk {
        project: project.clone(),
        location: location.to_owned(),
        disk_type: disk_type.to_owned(),
        size_gb,
        users: wire
            .users
            .iter()
            .map(|user| last_segment(user).to_owned())
            .collect(),
        labels: wire.labels,
        attached_before: wire.last_attach_timestamp.is_some_and(|at| !at.is_empty()),
        name: wire.name,
    })
}

fn instance_from_wire(
    project: &ProjectId,
    zone: &str,
    wire: WireInstance,
) -> Result<Instance, PortError> {
    let unsupported = |what: &str| PortError::Unsupported {
        message: format!("Compute Engine listed {what}"),
    };
    let zone = path_segment("zone", zone).map_err(|_| unsupported(&format!("zone `{zone}`")))?;
    let instance = path_segment("instance name", &wire.name)
        .map_err(|_| unsupported(&format!("instance `{}`", wire.name)))?;
    let external_access = wire
        .network_interfaces
        .iter()
        .any(|nic| !nic.access_configs.is_empty() || !nic.ipv6_access_configs.is_empty());
    let external_ips = wire
        .network_interfaces
        .iter()
        .flat_map(|nic| &nic.access_configs)
        .filter_map(|config| config.nat_ip.clone())
        .filter(|ip| !ip.is_empty())
        .collect();
    let disks = wire
        .disks
        .iter()
        .map(|disk| {
            Ok(AttachedDisk {
                device_name: disk.device_name.clone(),
                disk: last_segment(&disk.source).to_owned(),
                size_gb: size_of("attached disk", &disk.device_name, disk.disk_size_gb)?,
                boot: disk.boot,
                auto_delete: disk.auto_delete,
            })
        })
        .collect::<Result<_, PortError>>()?;
    Ok(Instance {
        name: InstanceName {
            project: project.clone(),
            zone: zone.to_owned(),
            instance: instance.to_owned(),
        },
        status: InstanceStatus::from_api(wire.status.as_deref().unwrap_or("")),
        external_access,
        external_ips,
        machine_type: last_segment(&wire.machine_type).to_owned(),
        labels: wire.labels,
        tags: wire.tags.map(|tags| tags.items).unwrap_or_default(),
        service_accounts: wire
            .service_accounts
            .into_iter()
            .map(|account| account.email)
            .filter(|email| !email.is_empty())
            .collect(),
        network_interfaces: wire
            .network_interfaces
            .iter()
            .map(|nic| NetworkInterface {
                network: last_segment(&nic.network).to_owned(),
                subnetwork: last_segment(&nic.subnetwork).to_owned(),
                network_ip: nic.network_ip.clone().filter(|ip| !ip.is_empty()),
            })
            .collect(),
        disks,
        deletion_protection: wire.deletion_protection,
        metadata: wire
            .metadata
            .map(|metadata| metadata_items(metadata.items))
            .unwrap_or_default(),
        // An unreadable time only means zcd cannot compare it.
        last_start: wire
            .last_start_timestamp
            .as_deref()
            .and_then(|text| crate::wire::timestamp_from_wire(text).ok()),
    })
}

fn firewall_from_wire(project: &ProjectId, wire: WireFirewall) -> Firewall {
    let allow = |entries: Vec<WireAllow>| -> Vec<FirewallAllow> {
        entries
            .into_iter()
            .map(|entry| FirewallAllow {
                protocol: entry.protocol.to_ascii_lowercase(),
                ports: entry.ports,
            })
            .collect()
    };
    Firewall {
        project: project.clone(),
        name: wire.name,
        description: wire.description.unwrap_or_default(),
        network: last_segment(&wire.network).to_owned(),
        // The API's defaults when a field is left out.
        direction: wire.direction.unwrap_or_else(|| "INGRESS".to_owned()),
        priority: wire.priority.unwrap_or(1000),
        source_ranges: wire.source_ranges,
        source_tags: wire.source_tags,
        source_service_accounts: wire.source_service_accounts,
        target_tags: wire.target_tags,
        target_service_accounts: wire.target_service_accounts,
        destination_ranges: wire.destination_ranges,
        allowed: allow(wire.allowed),
        denies: !wire.denied.is_empty(),
        disabled: wire.disabled,
    }
}

/// The body of `firewalls.insert` and `firewalls.patch`: an ingress `allow` rule.
fn firewall_to_wire(project: &ProjectId, spec: &NewFirewall) -> Result<Value, PortError> {
    let allowed: Vec<Value> = spec
        .allowed
        .iter()
        .map(|allow| {
            if allow.ports.is_empty() {
                json!({ "IPProtocol": allow.protocol })
            } else {
                json!({ "IPProtocol": allow.protocol, "ports": allow.ports })
            }
        })
        .collect();
    Ok(json!({
        "name": path_segment("firewall name", &spec.name)?,
        "description": spec.description,
        "network": format!(
            "projects/{project}/global/networks/{}",
            path_segment("network name", &spec.network)?
        ),
        "direction": "INGRESS",
        "priority": spec.priority,
        "sourceRanges": spec.source_ranges,
        "targetTags": spec.target_tags,
        "allowed": allowed,
    }))
}

fn disk_type_path(name: &InstanceName, disk_type: &str) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/zones/{}/diskTypes/{}",
        name.project,
        path_segment("zone", &name.zone)?,
        path_segment("disk type", disk_type)?
    ))
}

fn instance_to_wire(spec: &NewInstance) -> Result<Value, PortError> {
    let name = &spec.name;
    let project = &name.project;
    let zone = path_segment("zone", &name.zone)?;
    let region = zone
        .rsplit_once('-')
        .map(|(region, _)| region)
        .ok_or_else(|| PortError::InvalidArgument {
            message: format!("`{zone}` is not a zone name"),
        })?;
    let boot = json!({
        "boot": true,
        "autoDelete": true,
        "type": "PERSISTENT",
        "mode": "READ_WRITE",
        "initializeParams": {
            "sourceImage": spec.boot_image,
            "diskSizeGb": spec.boot_disk.size_gb.to_string(),
            "diskType": disk_type_path(name, &spec.boot_disk.disk_type)?,
            "labels": spec.boot_disk.labels,
        },
    });
    let data_name = path_segment("disk name", &spec.data_disk.name)?;
    let data = match &spec.data_disk.create {
        Some(create) => json!({
            "boot": false,
            "autoDelete": false,
            "type": "PERSISTENT",
            "mode": "READ_WRITE",
            "deviceName": spec.data_disk.device_name,
            "initializeParams": {
                "diskName": data_name,
                "diskSizeGb": create.size_gb.to_string(),
                "diskType": disk_type_path(name, &create.disk_type)?,
                "labels": create.labels,
            },
        }),
        None => json!({
            "boot": false,
            "autoDelete": false,
            "type": "PERSISTENT",
            "mode": "READ_WRITE",
            "deviceName": spec.data_disk.device_name,
            "source": format!("projects/{project}/zones/{zone}/disks/{data_name}"),
        }),
    };
    let metadata: Vec<Value> = spec
        .metadata
        .iter()
        .map(|(key, value)| json!({ "key": key, "value": value }))
        .collect();
    Ok(json!({
        "name": path_segment("instance name", &name.instance)?,
        "description": spec.description,
        "machineType": format!(
            "projects/{project}/zones/{zone}/machineTypes/{}",
            path_segment("machine type", &spec.machine_type)?
        ),
        "labels": spec.labels,
        "tags": { "items": spec.tags },
        "deletionProtection": spec.deletion_protection,
        "serviceAccounts": [{ "email": spec.service_account, "scopes": spec.scopes }],
        // No `accessConfigs`: the VM gets no external address.
        "networkInterfaces": [{
            "network": format!(
                "projects/{project}/global/networks/{}",
                path_segment("network name", &spec.network)?
            ),
            "subnetwork": format!(
                "projects/{project}/regions/{region}/subnetworks/{}",
                path_segment("subnetwork name", &spec.subnetwork)?
            ),
            "networkIP": spec.network_ip,
        }],
        "disks": [boot, data],
        "metadata": { "items": metadata },
        "shieldedInstanceConfig": {
            "enableSecureBoot": spec.shielded,
            "enableVtpm": spec.shielded,
            "enableIntegrityMonitoring": spec.shielded,
        },
        "scheduling": {
            "automaticRestart": true,
            "onHostMaintenance": "MIGRATE",
            "preemptible": false,
        },
    }))
}

/// A `compute#operation` (zonal, regional or global).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComputeOperation {
    name: String,
    /// `PENDING`, `RUNNING` or `DONE`.
    #[serde(default)]
    status: Option<String>,
    /// URL of the zone of a zonal operation.
    #[serde(default)]
    zone: Option<String>,
    /// URL of the region of a regional operation.
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    error: Option<OperationErrors>,
    #[serde(default)]
    http_error_status_code: Option<u16>,
}

#[derive(Deserialize)]
struct OperationErrors {
    #[serde(default)]
    errors: Vec<OperationError>,
}

#[derive(Deserialize)]
struct OperationError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

impl ComputeOperation {
    /// `None` while running; the mapped result once `DONE`.
    fn outcome(&self, resource: &str) -> Option<Result<(), PortError>> {
        if self.status.as_deref() != Some("DONE") {
            return None;
        }
        let errors = self
            .error
            .as_ref()
            .map(|e| e.errors.as_slice())
            .unwrap_or(&[]);
        if errors.is_empty() {
            return Some(Ok(()));
        }
        let message = errors
            .iter()
            .map(|e| format!("{}: {}", e.code, e.message))
            .collect::<Vec<_>>()
            .join("; ");
        let status = self.http_error_status_code.unwrap_or(400);
        // Same mapping table as REST errors: wrap the operation error in Google's envelope.
        let body = json!({ "error": { "code": status, "message": message } }).to_string();
        Some(Err(errors::from_http(status, body.as_bytes(), resource)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_root_is_valid() {
        let base = Url::parse(COMPUTE_ENDPOINT).expect("valid root");
        assert_eq!(
            api_url(&base, COMPUTE_PATH).expect("joins").as_str(),
            "https://compute.googleapis.com/compute/v1/"
        );
    }

    #[test]
    fn operations_map_status_and_errors() {
        let op = |value: serde_json::Value| -> ComputeOperation {
            serde_json::from_value(value).expect("operation")
        };
        assert!(
            op(json!({"name": "operation-1", "status": "RUNNING"}))
                .outcome("r")
                .is_none()
        );
        assert_eq!(
            op(json!({"name": "operation-1", "status": "DONE"})).outcome("r"),
            Some(Ok(()))
        );
        let failed = op(json!({
            "name": "operation-1", "status": "DONE", "httpErrorStatusCode": 404,
            "error": {"errors": [{"code": "RESOURCE_NOT_FOUND", "message": "gone"}]}
        }));
        assert_eq!(
            failed.outcome("vm"),
            Some(Err(PortError::NotFound {
                resource: "vm".into()
            }))
        );
    }
}
