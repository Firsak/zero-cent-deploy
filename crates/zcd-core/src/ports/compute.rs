//! Compute Engine: VMs, disks and the VPC network of the `api-postgres-micro` recipe.
//!
//! * The kill switch stops running instances at level ≥ 50 and `zcd revive` starts them again
//!   (revive step 3); `zcd audit` checks external IPs, machine types, disks, firewall rules and
//!   the zcd subnet.
//! * `zcd postgres init` creates the zcd network, its subnet, a firewall rule, a reserved
//!   internal address and the database VM with its data disk, and brings the start-up
//!   configuration of an existing VM up to date; `zcd down` deletes them.
//! * Networks, subnetworks, firewall rules and addresses carry no labels zcd relies on: zcd
//!   recognises its own by name **and** description. Instances and disks carry labels.

use std::collections::BTreeMap;
use std::fmt;
use std::time::SystemTime;

use async_trait::async_trait;

use super::{Labels, PortError, ProjectId};

/// `projects/{project}/zones/{zone}/instances/{instance}`, the key the kill-switch state uses
/// for VMs (`intent.vms`, schema README).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceName {
    pub project: ProjectId,
    pub zone: String,
    pub instance: String,
}

impl InstanceName {
    /// Parses the full name; `None` unless it has exactly the shape above with non-empty,
    /// slash-free zone and instance segments.
    pub fn parse(full: &str) -> Option<Self> {
        let parts: Vec<&str> = full.split('/').collect();
        match parts.as_slice() {
            ["projects", project, "zones", zone, "instances", instance]
                if !zone.is_empty() && !instance.is_empty() =>
            {
                Some(Self {
                    project: ProjectId::parse(project).ok()?,
                    zone: (*zone).to_owned(),
                    instance: (*instance).to_owned(),
                })
            }
            _ => None,
        }
    }

    /// The region of the zone (`us-central1-a` → `us-central1`).
    pub fn region(&self) -> &str {
        zone_region(&self.zone)
    }
}

impl fmt::Display for InstanceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "projects/{}/zones/{}/instances/{}",
            self.project, self.zone, self.instance
        )
    }
}

/// The region of a zone name: everything before the last `-` (`us-central1-a` → `us-central1`).
pub fn zone_region(zone: &str) -> &str {
    zone.rsplit_once('-').map_or(zone, |(region, _)| region)
}

/// Instance lifecycle state as Compute Engine v1 reports it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InstanceStatus {
    Provisioning,
    Staging,
    Running,
    Stopping,
    /// Reported by some API paths for a stopped instance; startable like `Terminated`.
    Stopped,
    Suspending,
    /// Suspended instances are resumed, not started; `zcd revive` reports them.
    Suspended,
    Repairing,
    /// Stopped (what the kill switch's `instances.stop` leads to).
    Terminated,
    /// A status this enum does not know, kept verbatim.
    Other(String),
}

impl InstanceStatus {
    /// Maps the API's `status` string.
    pub fn from_api(value: &str) -> Self {
        match value {
            "PROVISIONING" => Self::Provisioning,
            "STAGING" => Self::Staging,
            "RUNNING" => Self::Running,
            "STOPPING" => Self::Stopping,
            "STOPPED" => Self::Stopped,
            "SUSPENDING" => Self::Suspending,
            "SUSPENDED" => Self::Suspended,
            "REPAIRING" => Self::Repairing,
            "TERMINATED" => Self::Terminated,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The API's `status` string.
    pub fn as_api(&self) -> &str {
        match self {
            Self::Provisioning => "PROVISIONING",
            Self::Staging => "STAGING",
            Self::Running => "RUNNING",
            Self::Stopping => "STOPPING",
            Self::Stopped => "STOPPED",
            Self::Suspending => "SUSPENDING",
            Self::Suspended => "SUSPENDED",
            Self::Repairing => "REPAIRING",
            Self::Terminated => "TERMINATED",
            Self::Other(other) => other,
        }
    }

    /// `true` for the states `instances.start` accepts.
    pub fn startable(&self) -> bool {
        matches!(self, Self::Terminated | Self::Stopped)
    }

    /// `true` while the instance runs or is on its way to running.
    pub fn up(&self) -> bool {
        matches!(self, Self::Provisioning | Self::Staging | Self::Running)
    }
}

/// One network interface of an instance.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkInterface {
    /// Short network name (last segment of the network URL).
    pub network: String,
    /// Short subnetwork name; empty for a legacy network without subnets.
    pub subnetwork: String,
    /// Internal IPv4 address (`networkIP`).
    pub network_ip: Option<String>,
}

/// A disk attached to an instance.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttachedDisk {
    /// The device name the guest sees (`/dev/disk/by-id/google-<device_name>`).
    pub device_name: String,
    /// Short disk name (last segment of `source`).
    pub disk: String,
    pub size_gb: u64,
    pub boot: bool,
    /// The disk is deleted with the instance.
    pub auto_delete: bool,
}

/// Observed VM instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Full name; the zone is part of it.
    pub name: InstanceName,
    pub status: InstanceStatus,
    /// The instance has an external address configured (an IPv4 `accessConfigs` or IPv6
    /// `ipv6AccessConfigs` entry on any interface). A stopped instance keeps the entry but loses
    /// an ephemeral address, so this is the `audit` signal, not [`Instance::external_ips`].
    pub external_access: bool,
    /// External IPv4 addresses (`natIP`) currently assigned.
    pub external_ips: Vec<String>,
    /// Short machine type (`e2-micro`); empty when the API leaves it out.
    pub machine_type: String,
    pub labels: Labels,
    /// Network tags (`tags.items`), which firewall rules target.
    pub tags: Vec<String>,
    /// E-mails of the attached service accounts (at most one in practice).
    pub service_accounts: Vec<String>,
    pub network_interfaces: Vec<NetworkInterface>,
    pub disks: Vec<AttachedDisk>,
    pub deletion_protection: bool,
    /// Metadata items (`user-data`, ...). zcd puts no secret there; other VMs may, so it is
    /// never printed.
    pub metadata: BTreeMap<String, String>,
    /// When the instance last started (`lastStartTimestamp`); `None` if never or not reported.
    pub last_start: Option<SystemTime>,
}

impl Instance {
    /// An instance with only a name and a status (tests, the kill-switch's view): no external
    /// address, no labels, no disks.
    pub fn bare(name: InstanceName, status: InstanceStatus) -> Self {
        Self {
            name,
            status,
            external_access: false,
            external_ips: Vec::new(),
            machine_type: String::new(),
            labels: Labels::new(),
            tags: Vec::new(),
            service_accounts: Vec::new(),
            network_interfaces: Vec::new(),
            disks: Vec::new(),
            deletion_protection: false,
            metadata: BTreeMap::new(),
            last_start: None,
        }
    }

    /// Total size of the attached disks.
    pub fn disk_gb(&self) -> u64 {
        self.disks.iter().map(|disk| disk.size_gb).sum()
    }
}

/// Persistent disk (zonal or regional).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub project: ProjectId,
    /// Zone (`us-central1-a`) or, for a regional disk, region (`us-central1`).
    pub location: String,
    pub name: String,
    /// Short disk type, e.g. `pd-standard`, `pd-balanced`, `pd-ssd` (`audit`: only
    /// `pd-standard` is in the free tier).
    pub disk_type: String,
    pub size_gb: u64,
    /// Instances the disk is attached to, as short instance names.
    pub users: Vec<String>,
    pub labels: Labels,
    /// Compute Engine recorded an attach (`lastAttachTimestamp`): the disk may hold data. A disk
    /// never attached holds none.
    pub attached_before: bool,
}

/// A VPC network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub project: ProjectId,
    pub name: String,
    pub description: String,
    /// `true` for an auto-mode network (a subnet in every region).
    pub auto_subnets: bool,
}

/// A subnetwork of a VPC network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subnetwork {
    pub project: ProjectId,
    pub region: String,
    pub name: String,
    pub description: String,
    /// Short name of its network.
    pub network: String,
    /// Primary IPv4 range, e.g. `10.80.0.0/24`.
    pub ip_cidr_range: String,
    /// Private Google Access: VMs without an external address reach Google APIs.
    pub private_google_access: bool,
}

/// A subnetwork to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSubnetwork {
    pub region: String,
    pub name: String,
    pub description: String,
    pub network: String,
    pub ip_cidr_range: String,
    pub private_google_access: bool,
}

/// One `allowed` entry of a firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FirewallAllow {
    /// `tcp`, `udp`, `icmp`, `all`, or a protocol number.
    pub protocol: String,
    /// Ports or ranges (`5432`, `8000-8100`); empty = every port of the protocol.
    pub ports: Vec<String>,
}

/// A VPC firewall rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firewall {
    pub project: ProjectId,
    pub name: String,
    pub description: String,
    /// Short name of its network.
    pub network: String,
    /// `INGRESS` or `EGRESS`.
    pub direction: String,
    pub priority: u32,
    pub source_ranges: Vec<String>,
    /// Network tags of the senders (zcd sets none: Cloud Run traffic never matches them).
    pub source_tags: Vec<String>,
    /// Service accounts of the senders (zcd sets none).
    pub source_service_accounts: Vec<String>,
    /// Empty = every instance of the network.
    pub target_tags: Vec<String>,
    /// Service accounts of the receivers (zcd sets none).
    pub target_service_accounts: Vec<String>,
    /// Destination ranges of an ingress rule (zcd sets none).
    pub destination_ranges: Vec<String>,
    pub allowed: Vec<FirewallAllow>,
    /// The rule has `denied` entries (zcd makes none).
    pub denies: bool,
    pub disabled: bool,
}

impl Firewall {
    /// `true` for an enabled ingress rule that allows TCP port `port` (an `all` protocol entry,
    /// a `tcp` entry without ports, or a port or range that covers it).
    pub fn allows_tcp(&self, port: u16) -> bool {
        if self.disabled || self.direction != "INGRESS" {
            return false;
        }
        self.allowed
            .iter()
            .any(|allow| match allow.protocol.as_str() {
                "all" => true,
                "tcp" | "6" => {
                    allow.ports.is_empty()
                        || allow.ports.iter().any(|range| port_in_range(range, port))
                }
                _ => false,
            })
    }
}

/// `true` if `range` (`5432` or `5000-6000`) covers `port`; a malformed range covers nothing.
fn port_in_range(range: &str, port: u16) -> bool {
    match range.split_once('-') {
        None => range.parse::<u16>() == Ok(port),
        Some((low, high)) => match (low.parse::<u16>(), high.parse::<u16>()) {
            (Ok(low), Ok(high)) => (low..=high).contains(&port),
            _ => false,
        },
    }
}

impl Firewall {
    /// `true` when the rule names no sender at all: Google then applies it to every source
    /// (`0.0.0.0/0`).
    pub fn any_source(&self) -> bool {
        self.source_ranges.is_empty()
            && self.source_tags.is_empty()
            && self.source_service_accounts.is_empty()
    }
}

/// A firewall rule to create or to patch into shape (always ingress, always `allow`). A patch
/// sends every field, the empty lists included, so whatever else the rule had is cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFirewall {
    pub name: String,
    pub description: String,
    pub network: String,
    pub priority: u32,
    pub source_ranges: Vec<String>,
    pub target_tags: Vec<String>,
    pub allowed: Vec<FirewallAllow>,
}

/// A regional address (static internal or external IP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub project: ProjectId,
    pub region: String,
    pub name: String,
    pub description: String,
    /// The IP, once Google reserved it.
    pub address: Option<String>,
    /// `INTERNAL` or `EXTERNAL`.
    pub address_type: String,
    /// Short subnetwork name of an internal address.
    pub subnetwork: String,
    /// Short names of the resources using it (instances).
    pub users: Vec<String>,
}

/// A static internal address to reserve; Google picks a free IP of the subnetwork.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInternalAddress {
    pub region: String,
    pub name: String,
    pub description: String,
    pub subnetwork: String,
}

/// A Cloud Router (Cloud NAT lives on one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    pub project: ProjectId,
    pub region: String,
    pub name: String,
    /// Short name of its network.
    pub network: String,
    /// Names of its Cloud NAT gateways.
    pub nats: Vec<String>,
}

/// The data disk of a new instance: created with it, or an existing one attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDisk {
    pub name: String,
    pub device_name: String,
    /// `Some` creates the disk with the instance; `None` attaches the existing disk `name`.
    pub create: Option<NewDiskSpec>,
}

/// Size, type and labels of a disk created with an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDiskSpec {
    pub size_gb: u64,
    /// Short disk type (`pd-standard`).
    pub disk_type: String,
    pub labels: Labels,
}

/// A VM to create. The adapter never adds an access config: the instance gets no external
/// address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInstance {
    pub name: InstanceName,
    pub description: String,
    /// Short machine type (`e2-micro`).
    pub machine_type: String,
    pub labels: Labels,
    pub tags: Vec<String>,
    /// E-mail of the VM's service account.
    pub service_account: String,
    /// OAuth scopes of that account (`cloud-platform`: IAM decides).
    pub scopes: Vec<String>,
    /// Short network and subnetwork names.
    pub network: String,
    pub subnetwork: String,
    /// The reserved internal IP the interface uses.
    pub network_ip: String,
    /// Image the boot disk is made from (`projects/cos-cloud/global/images/family/cos-stable`).
    pub boot_image: String,
    pub boot_disk: NewDiskSpec,
    pub data_disk: DataDisk,
    pub metadata: BTreeMap<String, String>,
    pub deletion_protection: bool,
    /// Shielded VM: secure boot, vTPM and integrity monitoring.
    pub shielded: bool,
}

/// Compute Engine API v1.
#[async_trait]
pub trait ComputeApi: Send + Sync {
    /// Every instance of the project in every zone (`instances.aggregatedList`). A project
    /// without the Compute API has no VMs: 403 `SERVICE_DISABLED` is an empty list.
    async fn list_instances(&self, project: &ProjectId) -> Result<Vec<Instance>, PortError>;
    /// Every persistent disk of the project in every zone and region (`disks.aggregatedList`).
    /// Like [`ComputeApi::list_instances`], 403 `SERVICE_DISABLED` is an empty list.
    async fn list_disks(&self, project: &ProjectId) -> Result<Vec<Disk>, PortError>;
    /// Starts a stopped instance and waits for the zonal operation (`zcd revive`).
    async fn start_instance(&self, name: &InstanceName) -> Result<(), PortError>;
    /// Stops a running instance and waits for the zonal operation (`zcd postgres init` after
    /// new credentials, so Postgres takes them on the next start).
    async fn stop_instance(&self, name: &InstanceName) -> Result<(), PortError>;
    /// One instance, `None` if missing (or the Compute API is off).
    async fn get_instance(&self, name: &InstanceName) -> Result<Option<Instance>, PortError>;
    /// An instance's labels with their `labelFingerprint`, from one read; `None` if missing.
    async fn instance_labels(
        &self,
        name: &InstanceName,
    ) -> Result<Option<(Labels, String)>, PortError>;
    /// Replaces an instance's labels (`instances.setLabels`) and waits. `fingerprint` comes from
    /// the read the labels were edited from; a label change since answers HTTP 412
    /// ([`PortError::Conflict`]).
    async fn set_instance_labels(
        &self,
        name: &InstanceName,
        labels: &Labels,
        fingerprint: &str,
    ) -> Result<(), PortError>;
    /// An instance's metadata items with the metadata `fingerprint`, from one read; `None` if
    /// missing. An item without a value reads as an empty one.
    async fn instance_metadata(
        &self,
        name: &InstanceName,
    ) -> Result<Option<(BTreeMap<String, String>, String)>, PortError>;
    /// Replaces all metadata items of an instance with `items` (`instances.setMetadata`) and
    /// waits. `fingerprint` comes from the read the items were edited from; a metadata change
    /// since answers HTTP 412 ([`PortError::Conflict`]).
    async fn set_instance_metadata(
        &self,
        name: &InstanceName,
        items: &BTreeMap<String, String>,
        fingerprint: &str,
    ) -> Result<(), PortError>;
    /// Creates an instance and waits for the zonal operation.
    async fn insert_instance(&self, spec: &NewInstance) -> Result<(), PortError>;
    /// Turns deletion protection on or off and waits.
    async fn set_deletion_protection(
        &self,
        name: &InstanceName,
        protect: bool,
    ) -> Result<(), PortError>;
    /// Deletes an instance (disks with `autoDelete` go with it) and waits.
    async fn delete_instance(&self, name: &InstanceName) -> Result<(), PortError>;
    /// Sets `autoDelete` of the disk attached as `device_name` and waits
    /// (`instances.setDiskAutoDelete`).
    async fn set_disk_auto_delete(
        &self,
        name: &InstanceName,
        device_name: &str,
        auto_delete: bool,
    ) -> Result<(), PortError>;
    /// One zonal disk, `None` if missing (or the Compute API is off).
    async fn get_disk(
        &self,
        project: &ProjectId,
        zone: &str,
        disk: &str,
    ) -> Result<Option<Disk>, PortError>;
    /// Deletes a zonal disk and waits.
    async fn delete_disk(
        &self,
        project: &ProjectId,
        zone: &str,
        disk: &str,
    ) -> Result<(), PortError>;
    /// One network, `None` if missing (or the Compute API is off).
    async fn get_network(
        &self,
        project: &ProjectId,
        name: &str,
    ) -> Result<Option<Network>, PortError>;
    /// Creates a custom-mode network (no automatic subnets) and waits.
    async fn insert_network(
        &self,
        project: &ProjectId,
        name: &str,
        description: &str,
    ) -> Result<(), PortError>;
    /// Deletes a network and waits.
    async fn delete_network(&self, project: &ProjectId, name: &str) -> Result<(), PortError>;
    /// One subnetwork, `None` if missing (or the Compute API is off).
    async fn get_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<Option<Subnetwork>, PortError>;
    /// Creates a subnetwork and waits.
    async fn insert_subnetwork(
        &self,
        project: &ProjectId,
        spec: &NewSubnetwork,
    ) -> Result<(), PortError>;
    /// Turns Private Google Access of a subnetwork on or off and waits.
    async fn set_private_google_access(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
        on: bool,
    ) -> Result<(), PortError>;
    /// Deletes a subnetwork and waits.
    async fn delete_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<(), PortError>;
    /// Every firewall rule of the project (all networks). 403 `SERVICE_DISABLED` is empty.
    async fn list_firewalls(&self, project: &ProjectId) -> Result<Vec<Firewall>, PortError>;
    /// Creates a firewall rule and waits.
    async fn insert_firewall(
        &self,
        project: &ProjectId,
        spec: &NewFirewall,
    ) -> Result<(), PortError>;
    /// Puts an existing firewall rule into the shape of `spec` (`firewalls.patch`, every field
    /// sent) and waits. Network and direction cannot change this way.
    async fn patch_firewall(
        &self,
        project: &ProjectId,
        spec: &NewFirewall,
    ) -> Result<(), PortError>;
    /// Deletes a firewall rule and waits.
    async fn delete_firewall(&self, project: &ProjectId, name: &str) -> Result<(), PortError>;
    /// One regional address, `None` if missing (or the Compute API is off).
    async fn get_address(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<Option<Address>, PortError>;
    /// Reserves a static internal address and waits.
    async fn insert_internal_address(
        &self,
        project: &ProjectId,
        spec: &NewInternalAddress,
    ) -> Result<(), PortError>;
    /// Releases a regional address and waits.
    async fn delete_address(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<(), PortError>;
    /// Every Cloud Router of the project in every region (`routers.aggregatedList`, `audit`:
    /// zcd needs no Cloud NAT). 403 `SERVICE_DISABLED` is empty.
    async fn list_routers(&self, project: &ProjectId) -> Result<Vec<Router>, PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_names_round_trip_and_reject_other_shapes() {
        let full = "projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro";
        let name = InstanceName::parse(full).expect("valid name");
        assert_eq!(name.zone, "us-central1-a");
        assert_eq!(name.region(), "us-central1");
        assert_eq!(name.instance, "pg-micro");
        assert_eq!(name.to_string(), full);
        for bad in [
            "projects/zcd-home-4f2a1c/zones/us-central1-a/instances/",
            "projects/zcd-home-4f2a1c/zones//instances/pg-micro",
            "projects/zcd-home-4f2a1c/locations/us-central1/instances/pg-micro",
            "projects/Bad_Project/zones/us-central1-a/instances/pg-micro",
            "projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro/extra",
        ] {
            assert_eq!(InstanceName::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn statuses_map_both_ways() {
        for text in [
            "PROVISIONING",
            "STAGING",
            "RUNNING",
            "STOPPING",
            "STOPPED",
            "SUSPENDING",
            "SUSPENDED",
            "REPAIRING",
            "TERMINATED",
            "SOMETHING_NEW",
        ] {
            assert_eq!(InstanceStatus::from_api(text).as_api(), text);
        }
        assert!(InstanceStatus::Terminated.startable());
        assert!(!InstanceStatus::Suspended.startable());
        assert!(InstanceStatus::Staging.up());
    }

    #[test]
    fn firewall_rules_match_tcp_ports_like_compute_engine() {
        let rule = |protocol: &str, ports: &[&str]| Firewall {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            name: "r".into(),
            description: String::new(),
            network: "zcd-net".into(),
            direction: "INGRESS".into(),
            priority: 1000,
            source_ranges: vec!["0.0.0.0/0".into()],
            source_tags: Vec::new(),
            source_service_accounts: Vec::new(),
            target_tags: Vec::new(),
            target_service_accounts: Vec::new(),
            destination_ranges: Vec::new(),
            allowed: vec![FirewallAllow {
                protocol: protocol.into(),
                ports: ports.iter().map(|port| (*port).to_owned()).collect(),
            }],
            denies: false,
            disabled: false,
        };
        assert!(rule("tcp", &["5432"]).allows_tcp(5432));
        assert!(rule("tcp", &[]).allows_tcp(22));
        assert!(rule("all", &[]).allows_tcp(5432));
        assert!(rule("tcp", &["5000-6000"]).allows_tcp(5432));
        assert!(!rule("tcp", &["80", "443"]).allows_tcp(5432));
        assert!(!rule("udp", &[]).allows_tcp(5432));
        assert!(!rule("tcp", &["x-y"]).allows_tcp(5432));
        let mut egress = rule("tcp", &[]);
        egress.direction = "EGRESS".into();
        assert!(!egress.allows_tcp(5432));
        let mut off = rule("tcp", &[]);
        off.disabled = true;
        assert!(!off.allows_tcp(22));
        assert_eq!(zone_region("us-central1-a"), "us-central1");
        assert_eq!(zone_region("nozone"), "nozone");
    }
}
