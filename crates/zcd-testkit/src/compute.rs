//! In-memory [`ComputeApi`]: instances keyed by full name; `start_instance` accepts stopped
//! instances (`TERMINATED`, `STOPPED`), is a no-op on running ones and refuses the rest, like
//! Compute Engine does. Disks, networks, subnetworks, firewall rules, addresses and routers live
//! in maps; `insert_instance` creates the boot disk (deleted with the instance) and the data disk
//! when asked, or attaches an existing one, and refuses a disk another instance uses. An internal
//! address gets the next free IP of its subnetwork (from `.2` on). A missing resource reads as
//! `None`, deleting one is [`PortError::NotFound`], creating an existing one
//! [`PortError::AlreadyExists`]. The metadata fingerprint is a hash of the items, so any change
//! of them (also [`FakeCompute::edit_instance`]) makes an older fingerprint stale:
//! `set_instance_metadata` with it is [`PortError::Conflict`], like HTTP 412 at Google. (Google's
//! fingerprint also moves on a write of the same items; the fake's does not.)

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    Address, AttachedDisk, ComputeApi, Disk, Firewall, Instance, InstanceName, InstanceStatus,
    Labels, Network, NetworkInterface, NewFirewall, NewInstance, NewInternalAddress, NewSubnetwork,
    PortError, ProjectId, Router, Subnetwork,
};

use crate::clock::tick;
use crate::record::{Recorder, lock, recording_api};
use crate::vpc::SubnetHolds;

/// A call to [`FakeCompute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputeCall {
    ListInstances(ProjectId),
    StartInstance(InstanceName),
    StopInstance(InstanceName),
    ListDisks(ProjectId),
    GetInstance(InstanceName),
    SetInstanceLabels(InstanceName),
    /// `instances.setMetadata` with the fingerprint and every item sent.
    SetInstanceMetadata {
        name: InstanceName,
        fingerprint: String,
        items: BTreeMap<String, String>,
    },
    InsertInstance(InstanceName),
    SetDeletionProtection(InstanceName, bool),
    DeleteInstance(InstanceName),
    SetDiskAutoDelete(InstanceName, String, bool),
    GetDisk(String),
    DeleteDisk(String),
    GetNetwork(String),
    InsertNetwork(String),
    DeleteNetwork(String),
    GetSubnetwork(String),
    InsertSubnetwork(String),
    SetPrivateGoogleAccess(String, bool),
    DeleteSubnetwork(String),
    ListFirewalls(ProjectId),
    InsertFirewall(String),
    PatchFirewall(String),
    DeleteFirewall(String),
    GetAddress(String),
    InsertAddress(String),
    DeleteAddress(String),
    ListRouters(ProjectId),
}

impl ComputeCall {
    /// `true` for a call that changes something.
    pub fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::StartInstance(_)
                | Self::StopInstance(_)
                | Self::SetInstanceMetadata { .. }
                | Self::SetInstanceLabels(_)
                | Self::InsertInstance(_)
                | Self::SetDeletionProtection(..)
                | Self::DeleteInstance(_)
                | Self::SetDiskAutoDelete(..)
                | Self::DeleteDisk(_)
                | Self::InsertNetwork(_)
                | Self::DeleteNetwork(_)
                | Self::InsertSubnetwork(_)
                | Self::SetPrivateGoogleAccess(..)
                | Self::DeleteSubnetwork(_)
                | Self::InsertFirewall(_)
                | Self::PatchFirewall(_)
                | Self::DeleteFirewall(_)
                | Self::InsertAddress(_)
                | Self::DeleteAddress(_)
        )
    }
}

type Regional = (ProjectId, String, String);

/// Which call a change by someone else lands right before.
type CallMatcher = Box<dyn Fn(&ComputeCall) -> bool + Send + Sync>;
/// A change of an instance by someone else (the kill switch, its owner, another zcd).
type InstanceEdit = Box<dyn FnOnce(&mut Instance) + Send>;

/// In-memory Compute Engine.
#[derive(Default)]
pub struct FakeCompute {
    instances: Mutex<BTreeMap<InstanceName, Instance>>,
    /// `labelFingerprint` per instance: bumped by every label change.
    fingerprints: Mutex<BTreeMap<InstanceName, u64>>,
    /// One-shot changes of an instance that land right before the next matching call (see
    /// [`FakeCompute::change_before_next`]).
    races: Mutex<Vec<(CallMatcher, InstanceName, InstanceEdit)>>,
    disks: Mutex<Vec<Disk>>,
    networks: Mutex<BTreeMap<(ProjectId, String), Network>>,
    subnets: Mutex<BTreeMap<Regional, Subnetwork>>,
    firewalls: Mutex<BTreeMap<(ProjectId, String), Firewall>>,
    addresses: Mutex<BTreeMap<Regional, Address>>,
    routers: Mutex<Vec<Router>>,
    /// Subnets Cloud Run's Direct VPC egress holds (see [`SubnetHolds`]).
    holds: SubnetHolds,
    recorder: Recorder<ComputeCall>,
}

recording_api!(FakeCompute, ComputeCall);

fn regional(project: &ProjectId, region: &str, name: &str) -> Regional {
    (project.clone(), region.to_owned(), name.to_owned())
}

fn not_found(what: String) -> PortError {
    PortError::NotFound { resource: what }
}

/// The fake's metadata fingerprint: a hash of the items, which every change of them moves on.
pub fn metadata_fingerprint(items: &BTreeMap<String, String>) -> String {
    let canonical = serde_json::to_string(items).expect("a map of strings serialises");
    zcd_core::plan::sha256_hex(canonical.as_bytes())[..16].to_owned()
}

impl FakeCompute {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Changes an instance's labels without a call (someone else's change: the fingerprint
    /// moves on).
    pub fn label_by_hand(&self, name: &InstanceName, labels: Labels) {
        if let Some(instance) = lock(&self.instances).get_mut(name) {
            instance.labels = labels;
        }
        *lock(&self.fingerprints).entry(name.clone()).or_default() += 1;
    }

    /// Current labels of an instance.
    pub fn labels(&self, name: &InstanceName) -> Option<Labels> {
        lock(&self.instances).get(name).map(|i| i.labels.clone())
    }

    /// Shares `holds` with a [`crate::FakeRun`]: a subnet a Cloud Run service sends egress into
    /// cannot be deleted while (or shortly after) the service exists.
    pub fn with_subnet_holds(mut self, holds: SubnetHolds) -> Self {
        self.holds = holds;
        self
    }

    /// Seeds an instance without an external address (builder style).
    pub fn with_instance(self, name: InstanceName, status: InstanceStatus) -> Self {
        self.set_status(&name, status);
        self
    }

    /// Seeds an instance with every field given, e.g. an external IP (builder style).
    pub fn with_instance_details(self, instance: Instance) -> Self {
        lock(&self.instances).insert(instance.name.clone(), instance);
        self
    }

    /// Seeds a disk (builder style).
    pub fn with_disk(self, disk: Disk) -> Self {
        lock(&self.disks).push(disk);
        self
    }

    /// Seeds a network (builder style).
    pub fn with_network(self, network: Network) -> Self {
        lock(&self.networks).insert((network.project.clone(), network.name.clone()), network);
        self
    }

    /// Seeds a subnetwork (builder style).
    pub fn with_subnetwork(self, subnet: Subnetwork) -> Self {
        lock(&self.subnets).insert(
            regional(&subnet.project, &subnet.region, &subnet.name),
            subnet,
        );
        self
    }

    /// Seeds a firewall rule (builder style).
    pub fn with_firewall(self, firewall: Firewall) -> Self {
        lock(&self.firewalls).insert((firewall.project.clone(), firewall.name.clone()), firewall);
        self
    }

    /// Seeds an address (builder style).
    pub fn with_address(self, address: Address) -> Self {
        lock(&self.addresses).insert(
            regional(&address.project, &address.region, &address.name),
            address,
        );
        self
    }

    /// Seeds a Cloud Router (builder style).
    pub fn with_router(self, router: Router) -> Self {
        lock(&self.routers).push(router);
        self
    }

    /// Seeds or changes an instance's status without recording a call (e.g. the kill switch
    /// stopping it). A new instance has no external address.
    pub fn set_status(&self, name: &InstanceName, status: InstanceStatus) {
        lock(&self.instances)
            .entry(name.clone())
            .and_modify(|instance| instance.status = status.clone())
            .or_insert_with(|| Instance::bare(name.clone(), status.clone()));
    }

    /// Changes an instance in place without recording a call.
    pub fn edit_instance(&self, name: &InstanceName, edit: impl FnOnce(&mut Instance)) {
        if let Some(instance) = lock(&self.instances).get_mut(name) {
            edit(instance);
        }
    }

    /// Someone else changes the instance `name` right before the next call that `matches`
    /// (one-shot, after the call is recorded): e.g. the kill switch stops the VM between zcd's
    /// read and its stop. Instance reads, label and metadata writes, starts and stops look for
    /// such a change.
    pub fn change_before_next(
        &self,
        name: &InstanceName,
        matches: impl Fn(&ComputeCall) -> bool + Send + Sync + 'static,
        edit: impl FnOnce(&mut Instance) + Send + 'static,
    ) {
        lock(&self.races).push((Box::new(matches), name.clone(), Box::new(edit)));
    }

    /// Someone else changes the metadata of `name` between zcd's read and its next
    /// `set_instance_metadata` (one-shot): that write then carries a stale fingerprint.
    pub fn change_metadata_before_next_write(
        &self,
        name: &InstanceName,
        edit: impl FnOnce(&mut BTreeMap<String, String>) + Send + 'static,
    ) {
        self.change_before_next(
            name,
            |call| matches!(call, ComputeCall::SetInstanceMetadata { .. }),
            move |instance| edit(&mut instance.metadata),
        );
    }

    /// Records `call` like the recorder does, then lets a pending change by someone else that
    /// matches it land.
    fn enter_racing(&self, call: ComputeCall) -> Result<(), PortError> {
        self.recorder.enter(call.clone())?;
        let due = {
            let mut races = lock(&self.races);
            races
                .iter()
                .position(|(matches, _, _)| matches(&call))
                .map(|index| races.remove(index))
        };
        if let Some((_, name, edit)) = due
            && let Some(instance) = lock(&self.instances).get_mut(&name)
        {
            edit(instance);
        }
        Ok(())
    }

    /// Changes a subnetwork in place without recording a call.
    pub fn edit_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
        edit: impl FnOnce(&mut Subnetwork),
    ) {
        if let Some(subnet) = lock(&self.subnets).get_mut(&regional(project, region, name)) {
            edit(subnet);
        }
    }

    /// Current status of an instance.
    pub fn status(&self, name: &InstanceName) -> Option<InstanceStatus> {
        lock(&self.instances)
            .get(name)
            .map(|instance| instance.status.clone())
    }

    /// One instance as stored.
    pub fn instance(&self, name: &InstanceName) -> Option<Instance> {
        lock(&self.instances).get(name).cloned()
    }

    /// One disk as stored.
    pub fn disk(&self, project: &ProjectId, zone: &str, name: &str) -> Option<Disk> {
        lock(&self.disks)
            .iter()
            .find(|disk| &disk.project == project && disk.location == zone && disk.name == name)
            .cloned()
    }

    /// One network as stored.
    pub fn network(&self, project: &ProjectId, name: &str) -> Option<Network> {
        lock(&self.networks)
            .get(&(project.clone(), name.to_owned()))
            .cloned()
    }

    /// One subnetwork as stored.
    pub fn subnetwork(&self, project: &ProjectId, region: &str, name: &str) -> Option<Subnetwork> {
        lock(&self.subnets)
            .get(&regional(project, region, name))
            .cloned()
    }

    /// One firewall rule as stored.
    pub fn firewall(&self, project: &ProjectId, name: &str) -> Option<Firewall> {
        lock(&self.firewalls)
            .get(&(project.clone(), name.to_owned()))
            .cloned()
    }

    /// One address as stored.
    pub fn address(&self, project: &ProjectId, region: &str, name: &str) -> Option<Address> {
        lock(&self.addresses)
            .get(&regional(project, region, name))
            .cloned()
    }

    /// The calls that changed something, in order.
    pub fn mutations(&self) -> Vec<ComputeCall> {
        self.calls()
            .into_iter()
            .filter(ComputeCall::is_mutation)
            .collect()
    }

    fn next_ip(&self, project: &ProjectId, region: &str, subnet: &str) -> Option<String> {
        let range = lock(&self.subnets)
            .get(&regional(project, region, subnet))?
            .ip_cidr_range
            .clone();
        let base: Ipv4Addr = range.split('/').next()?.parse().ok()?;
        let used: Vec<String> = lock(&self.addresses)
            .values()
            .filter_map(|address| address.address.clone())
            .collect();
        (2u32..62)
            .map(|offset| Ipv4Addr::from(u32::from(base) + offset).to_string())
            .find(|ip| !used.contains(ip))
    }
}

#[async_trait]
impl ComputeApi for FakeCompute {
    async fn list_instances(&self, project: &ProjectId) -> Result<Vec<Instance>, PortError> {
        self.recorder
            .enter(ComputeCall::ListInstances(project.clone()))?;
        Ok(lock(&self.instances)
            .values()
            .filter(|instance| &instance.name.project == project)
            .cloned()
            .collect())
    }

    async fn instance_labels(
        &self,
        name: &InstanceName,
    ) -> Result<Option<(Labels, String)>, PortError> {
        self.enter_racing(ComputeCall::GetInstance(name.clone()))?;
        let fingerprint = lock(&self.fingerprints)
            .get(name)
            .copied()
            .unwrap_or_default();
        Ok(lock(&self.instances)
            .get(name)
            .map(|i| (i.labels.clone(), fingerprint.to_string())))
    }

    async fn set_instance_labels(
        &self,
        name: &InstanceName,
        labels: &Labels,
        fingerprint: &str,
    ) -> Result<(), PortError> {
        self.enter_racing(ComputeCall::SetInstanceLabels(name.clone()))?;
        let mut fingerprints = lock(&self.fingerprints);
        let current = fingerprints.entry(name.clone()).or_default();
        if current.to_string() != fingerprint {
            return Err(PortError::Conflict {
                resource: name.to_string(),
            });
        }
        let mut instances = lock(&self.instances);
        let instance = instances
            .get_mut(name)
            .ok_or_else(|| not_found(name.to_string()))?;
        instance.labels = labels.clone();
        *current += 1;
        Ok(())
    }

    async fn start_instance(&self, name: &InstanceName) -> Result<(), PortError> {
        self.enter_racing(ComputeCall::StartInstance(name.clone()))?;
        let mut instances = lock(&self.instances);
        let instance = instances
            .get_mut(name)
            .ok_or_else(|| not_found(name.to_string()))?;
        if instance.status.startable() {
            instance.status = InstanceStatus::Running;
            instance.last_start = Some(tick());
            Ok(())
        } else if instance.status == InstanceStatus::Running {
            Ok(())
        } else {
            Err(PortError::FailedPrecondition {
                message: format!(
                    "instance {name} is {} and cannot be started",
                    instance.status.as_api()
                ),
            })
        }
    }

    async fn stop_instance(&self, name: &InstanceName) -> Result<(), PortError> {
        self.enter_racing(ComputeCall::StopInstance(name.clone()))?;
        let mut instances = lock(&self.instances);
        let instance = instances
            .get_mut(name)
            .ok_or_else(|| not_found(name.to_string()))?;
        instance.status = InstanceStatus::Terminated;
        Ok(())
    }

    async fn list_disks(&self, project: &ProjectId) -> Result<Vec<Disk>, PortError> {
        self.recorder
            .enter(ComputeCall::ListDisks(project.clone()))?;
        Ok(lock(&self.disks)
            .iter()
            .filter(|disk| &disk.project == project)
            .cloned()
            .collect())
    }

    async fn get_instance(&self, name: &InstanceName) -> Result<Option<Instance>, PortError> {
        self.enter_racing(ComputeCall::GetInstance(name.clone()))?;
        Ok(lock(&self.instances).get(name).cloned())
    }

    async fn instance_metadata(
        &self,
        name: &InstanceName,
    ) -> Result<Option<(BTreeMap<String, String>, String)>, PortError> {
        self.enter_racing(ComputeCall::GetInstance(name.clone()))?;
        Ok(lock(&self.instances).get(name).map(|instance| {
            (
                instance.metadata.clone(),
                metadata_fingerprint(&instance.metadata),
            )
        }))
    }

    async fn set_instance_metadata(
        &self,
        name: &InstanceName,
        items: &BTreeMap<String, String>,
        fingerprint: &str,
    ) -> Result<(), PortError> {
        self.enter_racing(ComputeCall::SetInstanceMetadata {
            name: name.clone(),
            fingerprint: fingerprint.to_owned(),
            items: items.clone(),
        })?;
        let mut instances = lock(&self.instances);
        let instance = instances
            .get_mut(name)
            .ok_or_else(|| not_found(name.to_string()))?;
        if metadata_fingerprint(&instance.metadata) != fingerprint {
            return Err(PortError::Conflict {
                resource: name.to_string(),
            });
        }
        instance.metadata = items.clone();
        Ok(())
    }

    async fn insert_instance(&self, spec: &NewInstance) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::InsertInstance(spec.name.clone()))?;
        let name = &spec.name;
        if lock(&self.instances).contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: name.to_string(),
            });
        }
        let project = &name.project;
        let mut disks = lock(&self.disks);
        let data = &spec.data_disk;
        let existing = disks.iter().position(|disk| {
            &disk.project == project && disk.location == name.zone && disk.name == data.name
        });
        match (&data.create, existing) {
            (Some(_), Some(_)) => {
                return Err(PortError::AlreadyExists {
                    resource: format!("disk {}", data.name),
                });
            }
            (None, None) => return Err(not_found(format!("disk {}", data.name))),
            (None, Some(index)) if !disks[index].users.is_empty() => {
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "disk {} is already used by {:?}",
                        data.name, disks[index].users
                    ),
                });
            }
            _ => {}
        }
        let boot_name = name.instance.clone();
        let boot = Disk {
            project: project.clone(),
            location: name.zone.clone(),
            name: boot_name.clone(),
            disk_type: spec.boot_disk.disk_type.clone(),
            size_gb: spec.boot_disk.size_gb,
            users: vec![name.instance.clone()],
            labels: spec.boot_disk.labels.clone(),
            attached_before: true,
        };
        let data_size = match (&data.create, existing) {
            (Some(create), _) => {
                disks.push(Disk {
                    project: project.clone(),
                    location: name.zone.clone(),
                    name: data.name.clone(),
                    disk_type: create.disk_type.clone(),
                    size_gb: create.size_gb,
                    users: vec![name.instance.clone()],
                    labels: create.labels.clone(),
                    attached_before: true,
                });
                create.size_gb
            }
            (None, Some(index)) => {
                disks[index].users.push(name.instance.clone());
                disks[index].attached_before = true;
                disks[index].size_gb
            }
            (None, None) => 0,
        };
        disks.push(boot);
        drop(disks);
        if let Some(address) = lock(&self.addresses).values_mut().find(|address| {
            &address.project == project && address.address.as_deref() == Some(&spec.network_ip)
        }) {
            address.users.push(name.instance.clone());
        }
        let instance = Instance {
            name: name.clone(),
            status: InstanceStatus::Running,
            external_access: false,
            external_ips: Vec::new(),
            machine_type: spec.machine_type.clone(),
            labels: spec.labels.clone(),
            tags: spec.tags.clone(),
            service_accounts: vec![spec.service_account.clone()],
            network_interfaces: vec![NetworkInterface {
                network: spec.network.clone(),
                subnetwork: spec.subnetwork.clone(),
                network_ip: Some(spec.network_ip.clone()),
            }],
            disks: vec![
                AttachedDisk {
                    device_name: "persistent-disk-0".into(),
                    disk: boot_name,
                    size_gb: spec.boot_disk.size_gb,
                    boot: true,
                    auto_delete: true,
                },
                AttachedDisk {
                    device_name: data.device_name.clone(),
                    disk: data.name.clone(),
                    size_gb: data_size,
                    boot: false,
                    auto_delete: false,
                },
            ],
            deletion_protection: spec.deletion_protection,
            metadata: spec.metadata.clone(),
            last_start: Some(tick()),
        };
        lock(&self.instances).insert(name.clone(), instance);
        Ok(())
    }

    async fn set_deletion_protection(
        &self,
        name: &InstanceName,
        protect: bool,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::SetDeletionProtection(name.clone(), protect))?;
        let mut instances = lock(&self.instances);
        let instance = instances
            .get_mut(name)
            .ok_or_else(|| not_found(name.to_string()))?;
        instance.deletion_protection = protect;
        Ok(())
    }

    async fn set_disk_auto_delete(
        &self,
        name: &InstanceName,
        device_name: &str,
        auto_delete: bool,
    ) -> Result<(), PortError> {
        self.recorder.enter(ComputeCall::SetDiskAutoDelete(
            name.clone(),
            device_name.to_owned(),
            auto_delete,
        ))?;
        let mut instances = lock(&self.instances);
        let instance = instances
            .get_mut(name)
            .ok_or_else(|| not_found(name.to_string()))?;
        let disk = instance
            .disks
            .iter_mut()
            .find(|disk| disk.device_name == device_name)
            .ok_or_else(|| PortError::InvalidArgument {
                message: format!("instance {name} has no disk with device name {device_name}"),
            })?;
        disk.auto_delete = auto_delete;
        Ok(())
    }

    async fn delete_instance(&self, name: &InstanceName) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::DeleteInstance(name.clone()))?;
        let removed = {
            let mut instances = lock(&self.instances);
            match instances.get(name) {
                None => return Err(not_found(name.to_string())),
                Some(instance) if instance.deletion_protection => {
                    return Err(PortError::FailedPrecondition {
                        message: format!("instance {name} has deletion protection on"),
                    });
                }
                Some(_) => instances.remove(name).expect("present"),
            }
        };
        let mut disks = lock(&self.disks);
        for attached in &removed.disks {
            if attached.auto_delete {
                disks.retain(|disk| {
                    !(disk.project == name.project
                        && disk.location == name.zone
                        && disk.name == attached.disk)
                });
            }
        }
        for disk in disks.iter_mut() {
            disk.users.retain(|user| *user != name.instance);
        }
        drop(disks);
        for address in lock(&self.addresses).values_mut() {
            address.users.retain(|user| *user != name.instance);
        }
        Ok(())
    }

    async fn get_disk(
        &self,
        project: &ProjectId,
        zone: &str,
        disk: &str,
    ) -> Result<Option<Disk>, PortError> {
        self.recorder
            .enter(ComputeCall::GetDisk(format!("{zone}/{disk}")))?;
        Ok(self.disk(project, zone, disk))
    }

    async fn delete_disk(
        &self,
        project: &ProjectId,
        zone: &str,
        disk: &str,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::DeleteDisk(format!("{zone}/{disk}")))?;
        let mut disks = lock(&self.disks);
        let index = disks
            .iter()
            .position(|found| {
                &found.project == project && found.location == zone && found.name == disk
            })
            .ok_or_else(|| not_found(format!("disk {disk}")))?;
        if !disks[index].users.is_empty() {
            return Err(PortError::FailedPrecondition {
                message: format!("disk {disk} is in use"),
            });
        }
        disks.remove(index);
        Ok(())
    }

    async fn get_network(
        &self,
        project: &ProjectId,
        name: &str,
    ) -> Result<Option<Network>, PortError> {
        self.recorder
            .enter(ComputeCall::GetNetwork(name.to_owned()))?;
        Ok(self.network(project, name))
    }

    async fn insert_network(
        &self,
        project: &ProjectId,
        name: &str,
        description: &str,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::InsertNetwork(name.to_owned()))?;
        let mut networks = lock(&self.networks);
        let key = (project.clone(), name.to_owned());
        if networks.contains_key(&key) {
            return Err(PortError::AlreadyExists {
                resource: format!("network {name}"),
            });
        }
        networks.insert(
            key,
            Network {
                project: project.clone(),
                name: name.to_owned(),
                description: description.to_owned(),
                auto_subnets: false,
            },
        );
        Ok(())
    }

    async fn delete_network(&self, project: &ProjectId, name: &str) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::DeleteNetwork(name.to_owned()))?;
        // Like Compute Engine: the error names one resource that still uses the network.
        let user = lock(&self.subnets)
            .values()
            .find(|subnet| &subnet.project == project && subnet.network == name)
            .map(|subnet| format!("regions/{}/subnetworks/{}", subnet.region, subnet.name))
            .or_else(|| {
                lock(&self.firewalls)
                    .values()
                    .find(|firewall| &firewall.project == project && firewall.network == name)
                    .map(|firewall| format!("global/firewalls/{}", firewall.name))
            })
            .or_else(|| {
                lock(&self.routers)
                    .iter()
                    .find(|router| &router.project == project && router.network == name)
                    .map(|router| format!("regions/{}/routers/{}", router.region, router.name))
            });
        if let Some(user) = user {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "The network resource 'projects/{project}/global/networks/{name}' is already \
                     being used by 'projects/{project}/{user}'"
                ),
            });
        }
        lock(&self.networks)
            .remove(&(project.clone(), name.to_owned()))
            .map(drop)
            .ok_or_else(|| not_found(format!("network {name}")))
    }

    async fn get_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<Option<Subnetwork>, PortError> {
        self.recorder
            .enter(ComputeCall::GetSubnetwork(format!("{region}/{name}")))?;
        Ok(self.subnetwork(project, region, name))
    }

    async fn insert_subnetwork(
        &self,
        project: &ProjectId,
        spec: &NewSubnetwork,
    ) -> Result<(), PortError> {
        self.recorder.enter(ComputeCall::InsertSubnetwork(format!(
            "{}/{}",
            spec.region, spec.name
        )))?;
        if self.network(project, &spec.network).is_none() {
            return Err(not_found(format!("network {}", spec.network)));
        }
        let mut subnets = lock(&self.subnets);
        let key = regional(project, &spec.region, &spec.name);
        if subnets.contains_key(&key) {
            return Err(PortError::AlreadyExists {
                resource: format!("subnetwork {}", spec.name),
            });
        }
        subnets.insert(
            key,
            Subnetwork {
                project: project.clone(),
                region: spec.region.clone(),
                name: spec.name.clone(),
                description: spec.description.clone(),
                network: spec.network.clone(),
                ip_cidr_range: spec.ip_cidr_range.clone(),
                private_google_access: spec.private_google_access,
            },
        );
        Ok(())
    }

    async fn set_private_google_access(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
        on: bool,
    ) -> Result<(), PortError> {
        self.recorder.enter(ComputeCall::SetPrivateGoogleAccess(
            format!("{region}/{name}"),
            on,
        ))?;
        let mut subnets = lock(&self.subnets);
        let subnet = subnets
            .get_mut(&regional(project, region, name))
            .ok_or_else(|| not_found(format!("subnetwork {name}")))?;
        subnet.private_google_access = on;
        Ok(())
    }

    async fn delete_subnetwork(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::DeleteSubnetwork(format!("{region}/{name}")))?;
        let in_use = lock(&self.addresses)
            .values()
            .any(|address| &address.project == project && address.subnetwork == name)
            || lock(&self.instances).values().any(|instance| {
                &instance.name.project == project
                    && instance
                        .network_interfaces
                        .iter()
                        .any(|nic| nic.subnetwork == name)
            });
        let subnet = format!("projects/{project}/regions/{region}/subnetworks/{name}");
        if in_use {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "The subnetwork resource '{subnet}' is already being used by an address or VM"
                ),
            });
        }
        // Direct VPC egress addresses (`serverless-ipv4-…`); the fake names them by service.
        if let Some(service) = self.holds.holders(project, region, name).into_iter().next() {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "The subnetwork resource '{subnet}' is already being used by \
                     'projects/{project}/regions/{region}/addresses/serverless-ipv4-{service}'"
                ),
            });
        }
        lock(&self.subnets)
            .remove(&regional(project, region, name))
            .map(drop)
            .ok_or_else(|| not_found(format!("subnetwork {name}")))
    }

    async fn list_firewalls(&self, project: &ProjectId) -> Result<Vec<Firewall>, PortError> {
        self.recorder
            .enter(ComputeCall::ListFirewalls(project.clone()))?;
        Ok(lock(&self.firewalls)
            .values()
            .filter(|firewall| &firewall.project == project)
            .cloned()
            .collect())
    }

    async fn insert_firewall(
        &self,
        project: &ProjectId,
        spec: &NewFirewall,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::InsertFirewall(spec.name.clone()))?;
        if self.network(project, &spec.network).is_none() {
            return Err(not_found(format!("network {}", spec.network)));
        }
        let mut firewalls = lock(&self.firewalls);
        let key = (project.clone(), spec.name.clone());
        if firewalls.contains_key(&key) {
            return Err(PortError::AlreadyExists {
                resource: format!("firewall {}", spec.name),
            });
        }
        firewalls.insert(
            key,
            Firewall {
                project: project.clone(),
                name: spec.name.clone(),
                description: spec.description.clone(),
                network: spec.network.clone(),
                direction: "INGRESS".into(),
                priority: spec.priority,
                source_ranges: spec.source_ranges.clone(),
                source_tags: Vec::new(),
                source_service_accounts: Vec::new(),
                target_tags: spec.target_tags.clone(),
                target_service_accounts: Vec::new(),
                destination_ranges: Vec::new(),
                allowed: spec.allowed.clone(),
                denies: false,
                disabled: false,
            },
        );
        Ok(())
    }

    async fn patch_firewall(
        &self,
        project: &ProjectId,
        spec: &NewFirewall,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::PatchFirewall(spec.name.clone()))?;
        let mut firewalls = lock(&self.firewalls);
        let rule = firewalls
            .get_mut(&(project.clone(), spec.name.clone()))
            .ok_or_else(|| not_found(format!("firewall {}", spec.name)))?;
        if rule.network != spec.network {
            return Err(PortError::InvalidArgument {
                message: format!("the network of firewall {} cannot change", spec.name),
            });
        }
        rule.description = spec.description.clone();
        rule.priority = spec.priority;
        rule.source_ranges = spec.source_ranges.clone();
        rule.source_tags.clear();
        rule.source_service_accounts.clear();
        rule.target_tags = spec.target_tags.clone();
        rule.target_service_accounts.clear();
        rule.destination_ranges.clear();
        rule.allowed = spec.allowed.clone();
        rule.disabled = false;
        Ok(())
    }

    async fn delete_firewall(&self, project: &ProjectId, name: &str) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::DeleteFirewall(name.to_owned()))?;
        lock(&self.firewalls)
            .remove(&(project.clone(), name.to_owned()))
            .map(drop)
            .ok_or_else(|| not_found(format!("firewall {name}")))
    }

    async fn get_address(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<Option<Address>, PortError> {
        self.recorder
            .enter(ComputeCall::GetAddress(format!("{region}/{name}")))?;
        Ok(self.address(project, region, name))
    }

    async fn insert_internal_address(
        &self,
        project: &ProjectId,
        spec: &NewInternalAddress,
    ) -> Result<(), PortError> {
        self.recorder.enter(ComputeCall::InsertAddress(format!(
            "{}/{}",
            spec.region, spec.name
        )))?;
        let ip = self
            .next_ip(project, &spec.region, &spec.subnetwork)
            .ok_or_else(|| not_found(format!("subnetwork {}", spec.subnetwork)))?;
        let mut addresses = lock(&self.addresses);
        let key = regional(project, &spec.region, &spec.name);
        if addresses.contains_key(&key) {
            return Err(PortError::AlreadyExists {
                resource: format!("address {}", spec.name),
            });
        }
        addresses.insert(
            key,
            Address {
                project: project.clone(),
                region: spec.region.clone(),
                name: spec.name.clone(),
                description: spec.description.clone(),
                address: Some(ip),
                address_type: "INTERNAL".into(),
                subnetwork: spec.subnetwork.clone(),
                users: Vec::new(),
            },
        );
        Ok(())
    }

    async fn delete_address(
        &self,
        project: &ProjectId,
        region: &str,
        name: &str,
    ) -> Result<(), PortError> {
        self.recorder
            .enter(ComputeCall::DeleteAddress(format!("{region}/{name}")))?;
        lock(&self.addresses)
            .remove(&regional(project, region, name))
            .map(drop)
            .ok_or_else(|| not_found(format!("address {name}")))
    }

    async fn list_routers(&self, project: &ProjectId) -> Result<Vec<Router>, PortError> {
        self.recorder
            .enter(ComputeCall::ListRouters(project.clone()))?;
        Ok(lock(&self.routers)
            .iter()
            .filter(|router| &router.project == project)
            .cloned()
            .collect())
    }
}

/// Labels as a map, for tests.
pub fn labels_of(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}
