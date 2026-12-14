//! In-memory [`MonitoringApi`] and [`AssetApi`] (read-only observation ports).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use zcd_core::ports::{
    AssetApi, AssetRef, FirestoreMeter, MonitoringApi, PortError, ProjectId, RunMeter, ServiceName,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeMonitoring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitoringCall {
    RunRequestCount {
        service: ServiceName,
        window: Duration,
    },
    RunSuccessCount {
        service: ServiceName,
        window: Duration,
    },
    HostingSentBytes {
        project: ProjectId,
        window: Duration,
    },
    RunUsage {
        project: ProjectId,
        meter: RunMeter,
        window: Duration,
    },
    FirestoreOps {
        project: ProjectId,
        meter: FirestoreMeter,
        window: Duration,
    },
}

/// In-memory Cloud Monitoring: request counts and Hosting egress set by the test, 0 for anything
/// unknown (what Monitoring reports without traffic).
#[derive(Default)]
pub struct FakeMonitoring {
    counts: Mutex<BTreeMap<ServiceName, u64>>,
    /// Requests answered 2xx, where a test set them; otherwise every request counted.
    successes: Mutex<BTreeMap<ServiceName, u64>>,
    hosting_bytes: Mutex<BTreeMap<ProjectId, u64>>,
    usage: Mutex<BTreeMap<(ProjectId, RunMeter), u64>>,
    firestore: Mutex<BTreeMap<(ProjectId, FirestoreMeter), u64>>,
    recorder: Recorder<MonitoringCall>,
}

recording_api!(FakeMonitoring, MonitoringCall);

impl FakeMonitoring {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the request count a service reports for any window.
    pub fn set_request_count(&self, service: &ServiceName, count: u64) {
        lock(&self.counts).insert(service.clone(), count);
    }

    /// Sets how many of the service's requests were answered 2xx (default: all of them).
    pub fn set_success_count(&self, service: &ServiceName, count: u64) {
        lock(&self.successes).insert(service.clone(), count);
    }

    /// Sets the bytes Hosting reports as sent for the project for any window.
    pub fn set_hosting_sent_bytes(&self, project: &ProjectId, bytes: u64) {
        lock(&self.hosting_bytes).insert(project.clone(), bytes);
    }

    /// Sets a free-tier meter of the project's Cloud Run services for any window.
    pub fn set_run_usage(&self, project: &ProjectId, meter: RunMeter, value: u64) {
        lock(&self.usage).insert((project.clone(), meter), value);
    }

    /// Sets the Firestore operations of one kind in the project for any window.
    pub fn set_firestore_ops(&self, project: &ProjectId, meter: FirestoreMeter, value: u64) {
        lock(&self.firestore).insert((project.clone(), meter), value);
    }
}

#[async_trait]
impl MonitoringApi for FakeMonitoring {
    async fn run_request_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.recorder.enter(MonitoringCall::RunRequestCount {
            service: service.clone(),
            window,
        })?;
        Ok(lock(&self.counts).get(service).copied().unwrap_or(0))
    }

    async fn run_success_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.recorder.enter(MonitoringCall::RunSuccessCount {
            service: service.clone(),
            window,
        })?;
        let all = lock(&self.counts).get(service).copied().unwrap_or(0);
        Ok(lock(&self.successes).get(service).copied().unwrap_or(all))
    }

    async fn hosting_sent_bytes(
        &self,
        project: &ProjectId,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.recorder.enter(MonitoringCall::HostingSentBytes {
            project: project.clone(),
            window,
        })?;
        Ok(lock(&self.hosting_bytes).get(project).copied().unwrap_or(0))
    }

    async fn run_usage(
        &self,
        project: &ProjectId,
        meter: RunMeter,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.recorder.enter(MonitoringCall::RunUsage {
            project: project.clone(),
            meter,
            window,
        })?;
        Ok(lock(&self.usage)
            .get(&(project.clone(), meter))
            .copied()
            .unwrap_or(0))
    }

    async fn firestore_ops(
        &self,
        project: &ProjectId,
        meter: FirestoreMeter,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.recorder.enter(MonitoringCall::FirestoreOps {
            project: project.clone(),
            meter,
            window,
        })?;
        Ok(lock(&self.firestore)
            .get(&(project.clone(), meter))
            .copied()
            .unwrap_or(0))
    }
}

/// A call to [`FakeAsset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetCall {
    SearchByLabel {
        project: ProjectId,
        key: String,
        value: Option<String>,
    },
}

/// In-memory Cloud Asset Inventory. The real index lags ~45 s; the fake is consistent at
/// once, so tests that need lag model it by adding assets later.
#[derive(Default)]
pub struct FakeAsset {
    assets: Mutex<Vec<(ProjectId, AssetRef)>>,
    recorder: Recorder<AssetCall>,
}

recording_api!(FakeAsset, AssetCall);

impl FakeAsset {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an indexed resource of `project`.
    pub fn add_asset(&self, project: &ProjectId, asset: AssetRef) {
        lock(&self.assets).push((project.clone(), asset));
    }
}

#[async_trait]
impl AssetApi for FakeAsset {
    async fn search_by_label(
        &self,
        project: &ProjectId,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<AssetRef>, PortError> {
        self.recorder.enter(AssetCall::SearchByLabel {
            project: project.clone(),
            key: key.to_owned(),
            value: value.map(str::to_owned),
        })?;
        Ok(lock(&self.assets)
            .iter()
            .filter(|(owner, asset)| {
                owner == project
                    && match (asset.labels.get(key), value) {
                        (Some(_), None) => true,
                        (Some(found), Some(wanted)) => found == wanted,
                        (None, _) => false,
                    }
            })
            .map(|(_, asset)| asset.clone())
            .collect())
    }
}
