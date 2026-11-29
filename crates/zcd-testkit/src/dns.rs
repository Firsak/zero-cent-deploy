//! In-memory [`DnsApi`] (Cloudflare zones and records).

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{DnsApi, DnsRecord, DnsRecordSpec, PortError, ZoneId};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeDns`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsCall {
    FindZone(String),
    ListRecords {
        zone: ZoneId,
        name: String,
    },
    CreateRecord {
        zone: ZoneId,
        spec: DnsRecordSpec,
    },
    UpdateRecord {
        zone: ZoneId,
        record_id: String,
        spec: DnsRecordSpec,
    },
    DeleteRecord {
        zone: ZoneId,
        record_id: String,
    },
}

#[derive(Default)]
struct Zones {
    /// Apex → zone.
    zones: BTreeMap<String, ZoneId>,
    records: BTreeMap<ZoneId, Vec<DnsRecord>>,
    counter: u64,
}

/// In-memory Cloudflare DNS.
#[derive(Default)]
pub struct FakeDns {
    zones: Mutex<Zones>,
    recorder: Recorder<DnsCall>,
}

recording_api!(FakeDns, DnsCall);

fn record_not_found(zone: &ZoneId, record_id: &str) -> PortError {
    PortError::NotFound {
        resource: format!("zones/{}/dns_records/{record_id}", zone.0),
    }
}

impl FakeDns {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a zone for `apex` (builder style).
    pub fn with_zone(self, apex: &str, zone: ZoneId) -> Self {
        lock(&self.zones)
            .zones
            .insert(apex.to_ascii_lowercase(), zone);
        self
    }

    /// Seeds an existing record (e.g. the blog's current A record) without recording a call.
    pub fn insert_record(&self, zone: &ZoneId, spec: DnsRecordSpec) -> DnsRecord {
        let mut zones = lock(&self.zones);
        zones.counter += 1;
        let record = DnsRecord {
            id: format!("rec-{}", zones.counter),
            spec,
        };
        zones
            .records
            .entry(zone.clone())
            .or_default()
            .push(record.clone());
        record
    }

    /// Every record of a zone.
    pub fn records(&self, zone: &ZoneId) -> Vec<DnsRecord> {
        lock(&self.zones)
            .records
            .get(zone)
            .cloned()
            .unwrap_or_default()
    }
}

#[async_trait]
impl DnsApi for FakeDns {
    async fn find_zone(&self, domain: &str) -> Result<Option<ZoneId>, PortError> {
        self.recorder.enter(DnsCall::FindZone(domain.to_owned()))?;
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        // The most specific apex that `domain` is equal to or a subdomain of.
        Ok(lock(&self.zones)
            .zones
            .iter()
            .filter(|(apex, _)| domain == **apex || domain.ends_with(&format!(".{apex}")))
            .max_by_key(|(apex, _)| apex.len())
            .map(|(_, zone)| zone.clone()))
    }

    async fn list_records(&self, zone: &ZoneId, name: &str) -> Result<Vec<DnsRecord>, PortError> {
        self.recorder.enter(DnsCall::ListRecords {
            zone: zone.clone(),
            name: name.to_owned(),
        })?;
        Ok(self
            .records(zone)
            .into_iter()
            .filter(|record| record.spec.name.eq_ignore_ascii_case(name))
            .collect())
    }

    async fn create_record(
        &self,
        zone: &ZoneId,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError> {
        self.recorder.enter(DnsCall::CreateRecord {
            zone: zone.clone(),
            spec: spec.clone(),
        })?;
        Ok(self.insert_record(zone, spec.clone()))
    }

    async fn update_record(
        &self,
        zone: &ZoneId,
        record_id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError> {
        self.recorder.enter(DnsCall::UpdateRecord {
            zone: zone.clone(),
            record_id: record_id.to_owned(),
            spec: spec.clone(),
        })?;
        let mut zones = lock(&self.zones);
        let record = zones
            .records
            .get_mut(zone)
            .and_then(|records| records.iter_mut().find(|record| record.id == record_id))
            .ok_or_else(|| record_not_found(zone, record_id))?;
        record.spec = spec.clone();
        Ok(record.clone())
    }

    async fn delete_record(&self, zone: &ZoneId, record_id: &str) -> Result<(), PortError> {
        self.recorder.enter(DnsCall::DeleteRecord {
            zone: zone.clone(),
            record_id: record_id.to_owned(),
        })?;
        let mut zones = lock(&self.zones);
        let records = zones
            .records
            .get_mut(zone)
            .ok_or_else(|| record_not_found(zone, record_id))?;
        let before = records.len();
        records.retain(|record| record.id != record_id);
        if records.len() == before {
            return Err(record_not_found(zone, record_id));
        }
        Ok(())
    }
}
