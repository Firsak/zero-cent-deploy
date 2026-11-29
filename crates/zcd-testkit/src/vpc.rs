//! Subnets that Cloud Run's Direct VPC egress holds, shared by [`crate::FakeRun`] and
//! [`crate::FakeCompute`].
//!
//! A service whose revision sends egress into a subnet holds addresses there while it exists and,
//! by Google's Direct VPC egress page, for 1–2 hours after it is deleted; the subnet cannot be
//! deleted meanwhile. [`FakeRun`](crate::FakeRun) takes a hold when a template with
//! `vpc_egress` is created or deployed and marks it released-later when the service is deleted;
//! [`FakeCompute`](crate::FakeCompute) refuses to delete a held subnet.
//! [`SubnetHolds::time_passes`] stands for those hours.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use zcd_core::ports::{ProjectId, ServiceName};

use crate::record::lock;

/// `(project, region, subnet)`.
type SubnetKey = (ProjectId, String, String);

#[derive(Default)]
struct Holds {
    /// Services that hold each subnet, with `true` while they exist.
    by_subnet: BTreeMap<SubnetKey, BTreeMap<ServiceName, bool>>,
}

/// Shared hold table (cheap to clone; clones share the table).
#[derive(Clone, Default)]
pub struct SubnetHolds(Arc<Mutex<Holds>>);

impl SubnetHolds {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// `service` sends egress into `subnet` of its region.
    pub fn hold(&self, service: &ServiceName, subnet: &str) {
        lock(&self.0)
            .by_subnet
            .entry((
                service.project.clone(),
                service.region.clone(),
                subnet.to_owned(),
            ))
            .or_default()
            .insert(service.clone(), true);
    }

    /// `service` was deleted: its holds stay until [`SubnetHolds::time_passes`].
    pub fn service_deleted(&self, service: &ServiceName) {
        for holders in lock(&self.0).by_subnet.values_mut() {
            if let Some(alive) = holders.get_mut(service) {
                *alive = false;
            }
        }
    }

    /// The hours after a deletion pass: holds of deleted services are released.
    pub fn time_passes(&self) {
        let mut holds = lock(&self.0);
        for holders in holds.by_subnet.values_mut() {
            holders.retain(|_, alive| *alive);
        }
        holds.by_subnet.retain(|_, holders| !holders.is_empty());
    }

    /// The services (existing or deleted, not yet released) that hold `subnet`.
    pub fn holders(&self, project: &ProjectId, region: &str, subnet: &str) -> BTreeSet<String> {
        lock(&self.0)
            .by_subnet
            .get(&(project.clone(), region.to_owned(), subnet.to_owned()))
            .map(|holders| holders.keys().map(|name| name.service.clone()).collect())
            .unwrap_or_default()
    }
}
