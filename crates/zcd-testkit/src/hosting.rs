//! In-memory [`HostingApi`] with the live API's semantics: versions are config-only and finalized
//! on creation, re-releasing the live version is rejected, a kill-switch `SITE_DISABLE` can be
//! simulated, the live version cannot be deleted. A version can be seeded with file paths,
//! Firebase's reserved `/__/` files among them ([`FakeHosting::insert_version_with_files`]).
//!
//! Custom domains as seen live: the records exist only once the domain was created. The real
//! `customDomains.create` answers an operation that is never done in time and has no result, and
//! the adapter then reads the domain back with GET; so here create stores the domain and returns
//! exactly what a later [`HostingApi::get_custom_domain`] reads. A new domain is
//! `HOST_UNHOSTED`, `OWNERSHIP_MISSING`, `CERT_VALIDATING`. A subdomain asks for a CNAME to
//! `<site>.web.app` and the `_acme-challenge` TXT; a two-label apex for the A record, the
//! ownership TXT `hosting-site=<site>` and the `_acme-challenge` TXT, all as seen live
//! ([`FakeHosting::set_custom_domain`] moves it on, e.g. to `HOST_ACTIVE`). Like the adapter,
//! a read reports a record the domain asks for that Firebase finds in DNS
//! ([`FakeHosting::set_records_in_dns`]) under `present_records`, not `required_records`; a
//! record of the same name and type with another value does not count. Each create gives the
//! domain a new `updated_at`, and a delete sets it to the delete time, as seen live.
//!
//! Deleting a custom domain only marks it deleted, as seen live
//! ([`FakeHosting::simulate_custom_domain_delete`]): get still returns it, with `deleted_at` and
//! `purge_at` next to its old states and records; list leaves it out; a create of the same name
//! replaces it with a fresh domain, as seen live (a create over a live domain is refused).
//! [`HostingApi::delete_custom_domain`] deletes one the same way (the delete time is the next
//! custom-domain sequence number); deleting one that is not bound is no error.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::ports::{
    CustomDomain, DnsRecordKind, HostingApi, HostingConfig, HostingVersion, HostingVersionInfo,
    PortError, ProjectId, Release, ReleaseKind, RequiredDnsRecord, Site, SiteId, VersionName,
    VersionStatus,
};

use crate::record::{Recorder, lock, recording_api};

/// Paths Firebase reserves and fills itself in every version.
const RESERVED_PATH_PREFIX: &str = "/__/";

/// A call to [`FakeHosting`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostingCall {
    ListSites(ProjectId),
    CreateSite {
        project: ProjectId,
        site: SiteId,
    },
    CurrentRelease(SiteId),
    GetVersion(VersionName),
    SiteFileCount(VersionName),
    CreateVersion {
        site: SiteId,
        config: HostingConfig,
    },
    /// `message` is set by [`HostingApi::release_with_message`].
    Release {
        site: SiteId,
        version: VersionName,
        message: Option<String>,
    },
    DisableSite(SiteId),
    CreateCustomDomain {
        site: SiteId,
        domain: String,
    },
    GetCustomDomain {
        site: SiteId,
        domain: String,
    },
    ListVersions(SiteId),
    ListReleases(SiteId),
    DeleteVersion(VersionName),
    ListCustomDomains {
        project: ProjectId,
        site: SiteId,
    },
    DeleteCustomDomain {
        project: ProjectId,
        site: SiteId,
        domain: String,
    },
}

#[derive(Default)]
struct State {
    sites: BTreeMap<SiteId, Site>,
    versions: BTreeMap<VersionName, HostingVersion>,
    /// File paths of versions seeded with [`FakeHosting::insert_version_with_files`]. A version
    /// without an entry counts all its `file_count` files as site files.
    files: BTreeMap<VersionName, Vec<String>>,
    /// Creation sequence number of each version (listing order and `created_at`).
    created: BTreeMap<VersionName, u64>,
    /// Last creation sequence number; separate from `counter`, which names versions and
    /// releases (snapshot tests pin those names).
    version_sequence: u64,
    /// Oldest first; the last one is live.
    releases: BTreeMap<SiteId, Vec<Release>>,
    domains: BTreeMap<(SiteId, String), CustomDomain>,
    /// Records Firebase finds in DNS ([`FakeHosting::set_records_in_dns`]), names normalized.
    in_dns: Vec<RequiredDnsRecord>,
    /// Last custom-domain create; separate from `counter` (snapshot tests pin version names).
    domain_sequence: u64,
    counter: u64,
}

impl State {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn add_version(&mut self, version: HostingVersion) {
        self.version_sequence += 1;
        let sequence = self.version_sequence;
        self.created.insert(version.name.clone(), sequence);
        self.versions.insert(version.name.clone(), version);
    }

    /// The version the live release serves, if any.
    fn live_version(&self, site: &SiteId) -> Option<VersionName> {
        self.releases
            .get(site)
            .and_then(|releases| releases.last())
            .and_then(|release| release.version.clone())
    }

    fn require_site(&self, site: &SiteId) -> Result<(), PortError> {
        if self.sites.contains_key(site) {
            Ok(())
        } else {
            Err(PortError::NotFound {
                resource: format!("sites/{}", site.0),
            })
        }
    }

    /// `domain` as a read returns it: the records it asks for that Firebase finds in DNS move
    /// from `required_records` to `present_records`.
    fn shown(&self, mut domain: CustomDomain) -> CustomDomain {
        let in_dns = |record: &RequiredDnsRecord| {
            let name = normalize(&record.name);
            self.in_dns.iter().any(|found| {
                found.name == name && found.kind == record.kind && found.content == record.content
            })
        };
        let (present, missing): (Vec<_>, Vec<_>) =
            domain.required_records.into_iter().partition(in_dns);
        domain.required_records = missing;
        for record in present {
            if !domain.present_records.contains(&record) {
                domain.present_records.push(record);
            }
        }
        domain
    }

    fn push_release(
        &mut self,
        site: &SiteId,
        kind: ReleaseKind,
        version: Option<VersionName>,
    ) -> Release {
        let release = Release {
            name: format!("sites/{}/releases/{}", site.0, self.next()),
            kind,
            version,
            message: None,
        };
        self.releases
            .entry(site.clone())
            .or_default()
            .push(release.clone());
        release
    }
}

/// In-memory Firebase Hosting.
#[derive(Default)]
pub struct FakeHosting {
    state: Mutex<State>,
    recorder: Recorder<HostingCall>,
}

recording_api!(FakeHosting, HostingCall);

impl FakeHosting {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a site (builder style).
    pub fn with_site(self, site: Site) -> Self {
        lock(&self.state).sites.insert(site.id.clone(), site);
        self
    }

    /// Seeds a finalized version with `config` and releases it, without recording calls.
    pub fn with_live_config(self, site: &SiteId, config: HostingConfig) -> Self {
        {
            let mut state = lock(&self.state);
            let name = VersionName(format!("sites/{}/versions/{:016x}", site.0, state.next()));
            state.add_version(HostingVersion {
                name: name.clone(),
                status: VersionStatus::Finalized,
                config,
                file_count: 0,
            });
            state.push_release(site, ReleaseKind::Deploy, Some(name));
        }
        self
    }

    /// Seeds a version under its own name, e.g. `sites/<site>/versions/v1` (no call recorded).
    /// All its `file_count` files are site files.
    pub fn insert_version(&self, version: HostingVersion) {
        let mut state = lock(&self.state);
        state.files.remove(&version.name);
        state.add_version(version);
    }

    /// Seeds a version that holds `paths` (its `file_count` becomes their number), e.g. the
    /// `/__/firebase/init.js` and `init.json` Firebase adds to every live version (no call
    /// recorded). Paths under `/__/` are not site files.
    pub fn insert_version_with_files(&self, mut version: HostingVersion, paths: &[&str]) {
        version.file_count = paths.len() as u64;
        let mut state = lock(&self.state);
        state.files.insert(
            version.name.clone(),
            paths.iter().map(|path| (*path).to_owned()).collect(),
        );
        state.add_version(version);
    }

    /// Deletes a version (Hosting's retention removed it), without recording a call.
    pub fn remove_version(&self, name: &VersionName) {
        lock(&self.state).versions.remove(name);
    }

    /// Simulates the kill switch's `SITE_DISABLE` release (no call recorded).
    pub fn simulate_site_disable(&self, site: &SiteId) -> Release {
        lock(&self.state).push_release(site, ReleaseKind::SiteDisable, None)
    }

    /// Simulates a `SITE_DISABLE` release with `message`, as the kill switch makes one while
    /// its state refuses writes (no call recorded).
    pub fn simulate_site_disable_with(&self, site: &SiteId, message: &str) -> Release {
        let mut state = lock(&self.state);
        let mut release = state.push_release(site, ReleaseKind::SiteDisable, None);
        release.message = Some(message.to_owned());
        if let Some(stored) = state.releases.get_mut(site).and_then(|all| all.last_mut()) {
            stored.message = release.message.clone();
        }
        release
    }

    /// Release history of a site, oldest first.
    pub fn releases(&self, site: &SiteId) -> Vec<Release> {
        lock(&self.state)
            .releases
            .get(site)
            .cloned()
            .unwrap_or_default()
    }

    /// A stored version.
    pub fn version(&self, name: &VersionName) -> Option<HostingVersion> {
        lock(&self.state).versions.get(name).cloned()
    }

    /// Seeds or replaces a custom domain's state (e.g. a certificate becoming active).
    pub fn set_custom_domain(&self, site: &SiteId, domain: CustomDomain) {
        lock(&self.state)
            .domains
            .insert((site.clone(), domain.domain.clone()), domain);
    }

    /// Deletes a custom domain the way the Firebase console does (no call recorded): it stays
    /// readable with `deleted_at` and `purge_at` set and its states and records unchanged. A
    /// domain that is not bound is left alone.
    pub fn simulate_custom_domain_delete(
        &self,
        site: &SiteId,
        domain: &str,
        deleted_at: &str,
        purge_at: &str,
    ) {
        if let Some(stored) = lock(&self.state)
            .domains
            .get_mut(&(site.clone(), domain.to_owned()))
        {
            stored.deleted_at = Some(deleted_at.to_owned());
            stored.purge_at = Some(purge_at.to_owned());
            // Seen live: `updateTime` of a deleted domain is its `deleteTime`.
            stored.updated_at = Some(deleted_at.to_owned());
        }
    }

    /// A release of `version`, with `message` as its description when given.
    fn release_as(
        &self,
        site: &SiteId,
        version: &VersionName,
        message: Option<&str>,
    ) -> Result<Release, PortError> {
        self.recorder.enter(HostingCall::Release {
            site: site.clone(),
            version: version.clone(),
            message: message.map(str::to_owned),
        })?;
        let mut state = lock(&self.state);
        state.require_site(site)?;
        let stored = state
            .versions
            .get(version)
            .ok_or_else(|| PortError::NotFound {
                resource: version.0.clone(),
            })?;
        if !version
            .0
            .starts_with(&format!("sites/{}/versions/", site.0))
            || stored.status != VersionStatus::Finalized
        {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "version {} cannot be released on site {}",
                    version.0, site.0
                ),
            });
        }
        let history = state.releases.get(site).cloned().unwrap_or_default();
        if let Some(live) = history.last()
            && live.kind != ReleaseKind::SiteDisable
            && live.version.as_ref() == Some(version)
        {
            // Real API: 400 FAILED_PRECONDITION. A CDN purge needs a new version.
            return Err(PortError::FailedPrecondition {
                message: format!("version {} is already live on {}", version.0, site.0),
            });
        }
        let seen_before = history
            .iter()
            .any(|release| release.version.as_ref() == Some(version));
        let kind = if seen_before {
            ReleaseKind::Rollback
        } else {
            ReleaseKind::Deploy
        };
        let mut release = state.push_release(site, kind, Some(version.clone()));
        if let Some(message) = message {
            release.message = Some(message.to_owned());
            if let Some(stored) = state.releases.get_mut(site).and_then(|all| all.last_mut()) {
                stored.message = release.message.clone();
            }
        }
        Ok(release)
    }

    /// What Firebase finds in DNS from now on (no call recorded): a record a custom domain asks
    /// for that is among `records` (same name, type and value) is read under `present_records`.
    pub fn set_records_in_dns(&self, records: &[RequiredDnsRecord]) {
        lock(&self.state).in_dns = records
            .iter()
            .map(|record| RequiredDnsRecord {
                name: normalize(&record.name),
                ..record.clone()
            })
            .collect();
    }
}

/// Lower case without a trailing dot.
fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[async_trait]
impl HostingApi for FakeHosting {
    async fn list_sites(&self, project: &ProjectId) -> Result<Vec<Site>, PortError> {
        self.recorder
            .enter(HostingCall::ListSites(project.clone()))?;
        Ok(lock(&self.state)
            .sites
            .values()
            .filter(|site| &site.project == project)
            .cloned()
            .collect())
    }

    async fn create_site(&self, project: &ProjectId, site: &SiteId) -> Result<Site, PortError> {
        self.recorder.enter(HostingCall::CreateSite {
            project: project.clone(),
            site: site.clone(),
        })?;
        let mut state = lock(&self.state);
        if state.sites.contains_key(site) {
            return Err(PortError::AlreadyExists {
                resource: format!("sites/{}", site.0),
            });
        }
        let created = Site {
            id: site.clone(),
            project: project.clone(),
            default_url: format!("https://{}.web.app", site.0),
        };
        state.sites.insert(site.clone(), created.clone());
        Ok(created)
    }

    async fn current_release(&self, site: &SiteId) -> Result<Option<Release>, PortError> {
        self.recorder
            .enter(HostingCall::CurrentRelease(site.clone()))?;
        let state = lock(&self.state);
        state.require_site(site)?;
        Ok(state
            .releases
            .get(site)
            .and_then(|releases| releases.last().cloned()))
    }

    async fn get_version(
        &self,
        version: &VersionName,
    ) -> Result<Option<HostingVersion>, PortError> {
        self.recorder
            .enter(HostingCall::GetVersion(version.clone()))?;
        Ok(self.version(version))
    }

    async fn site_file_count(&self, version: &HostingVersion) -> Result<u64, PortError> {
        self.recorder
            .enter(HostingCall::SiteFileCount(version.name.clone()))?;
        let state = lock(&self.state);
        let Some(paths) = state.files.get(&version.name) else {
            return Ok(version.file_count);
        };
        if paths.len() as u64 != version.file_count {
            return Err(PortError::Unsupported {
                message: format!(
                    "version {} reports {} file(s) but lists {}",
                    version.name.0,
                    version.file_count,
                    paths.len()
                ),
            });
        }
        Ok(paths
            .iter()
            .filter(|path| !path.starts_with(RESERVED_PATH_PREFIX))
            .count() as u64)
    }

    async fn create_version(
        &self,
        site: &SiteId,
        config: &HostingConfig,
    ) -> Result<VersionName, PortError> {
        self.recorder.enter(HostingCall::CreateVersion {
            site: site.clone(),
            config: config.clone(),
        })?;
        let mut state = lock(&self.state);
        state.require_site(site)?;
        let name = VersionName(format!("sites/{}/versions/{:016x}", site.0, state.next()));
        state.add_version(HostingVersion {
            name: name.clone(),
            status: VersionStatus::Finalized,
            config: config.clone(),
            file_count: 0,
        });
        Ok(name)
    }

    async fn disable_site(&self, site: &SiteId) -> Result<Release, PortError> {
        self.recorder
            .enter(HostingCall::DisableSite(site.clone()))?;
        let mut state = lock(&self.state);
        state.require_site(site)?;
        Ok(state.push_release(site, ReleaseKind::SiteDisable, None))
    }

    async fn release(&self, site: &SiteId, version: &VersionName) -> Result<Release, PortError> {
        self.release_as(site, version, None)
    }

    async fn release_with_message(
        &self,
        site: &SiteId,
        version: &VersionName,
        message: &str,
    ) -> Result<Release, PortError> {
        self.release_as(site, version, Some(message))
    }

    async fn create_custom_domain(
        &self,
        site: &SiteId,
        domain: &str,
    ) -> Result<CustomDomain, PortError> {
        self.recorder.enter(HostingCall::CreateCustomDomain {
            site: site.clone(),
            domain: domain.to_owned(),
        })?;
        let mut state = lock(&self.state);
        state.require_site(site)?;
        let key = (site.clone(), domain.to_owned());
        // A deleted domain is replaced by a fresh one (seen live); a live one is not.
        if state.domains.get(&key).is_some_and(|d| !d.is_deleted()) {
            return Err(PortError::AlreadyExists {
                resource: format!("sites/{}/customDomains/{domain}", site.0),
            });
        }
        state.domain_sequence += 1;
        let mut stored = fresh_domain(site, domain);
        stored.updated_at = Some(format!("2026-11-29T00:00:00.{:09}Z", state.domain_sequence));
        state.domains.insert(key, stored.clone());
        // Seen live: the first read after the create still has the certificate in
        // CERT_PREPARING, without its `_acme-challenge` record; the next read seconds later has it.
        let mut created = stored;
        created.cert_state = "CERT_PREPARING".into();
        created
            .required_records
            .retain(|record| !record.name.starts_with("_acme-challenge."));
        Ok(state.shown(created))
    }

    async fn get_custom_domain(
        &self,
        site: &SiteId,
        domain: &str,
    ) -> Result<Option<CustomDomain>, PortError> {
        self.recorder.enter(HostingCall::GetCustomDomain {
            site: site.clone(),
            domain: domain.to_owned(),
        })?;
        let state = lock(&self.state);
        Ok(state
            .domains
            .get(&(site.clone(), domain.to_owned()))
            .cloned()
            .map(|found| state.shown(found)))
    }

    async fn list_versions(&self, site: &SiteId) -> Result<Vec<HostingVersionInfo>, PortError> {
        self.recorder
            .enter(HostingCall::ListVersions(site.clone()))?;
        let state = lock(&self.state);
        state.require_site(site)?;
        let prefix = format!("sites/{}/versions/", site.0);
        let mut versions: Vec<(u64, HostingVersionInfo)> = state
            .versions
            .values()
            .filter(|version| version.name.0.starts_with(&prefix))
            .map(|version| {
                let sequence = state.created.get(&version.name).copied().unwrap_or(0);
                (
                    sequence,
                    HostingVersionInfo {
                        name: version.name.clone(),
                        status: version.status,
                        created_at: Some(UNIX_EPOCH + Duration::from_secs(sequence)),
                    },
                )
            })
            .collect();
        versions.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        Ok(versions.into_iter().map(|(_, info)| info).collect())
    }

    async fn list_releases(&self, site: &SiteId) -> Result<Vec<Release>, PortError> {
        self.recorder
            .enter(HostingCall::ListReleases(site.clone()))?;
        let state = lock(&self.state);
        state.require_site(site)?;
        Ok(state
            .releases
            .get(site)
            .map(|releases| releases.iter().rev().cloned().collect())
            .unwrap_or_default())
    }

    async fn delete_version(&self, version: &VersionName) -> Result<(), PortError> {
        self.recorder
            .enter(HostingCall::DeleteVersion(version.clone()))?;
        let mut state = lock(&self.state);
        if !state.versions.contains_key(version) {
            return Err(PortError::NotFound {
                resource: version.0.clone(),
            });
        }
        let site = version
            .0
            .strip_prefix("sites/")
            .and_then(|rest| rest.split('/').next())
            .map(|site| SiteId(site.to_owned()));
        if let Some(site) = site
            && state.live_version(&site).as_ref() == Some(version)
        {
            // Assumed to match the real API: the live version cannot be deleted.
            return Err(PortError::FailedPrecondition {
                message: format!("version {} is live on {}", version.0, site.0),
            });
        }
        state.versions.remove(version);
        state.created.remove(version);
        state.files.remove(version);
        Ok(())
    }

    async fn list_custom_domains(
        &self,
        project: &ProjectId,
        site: &SiteId,
    ) -> Result<Vec<CustomDomain>, PortError> {
        self.recorder.enter(HostingCall::ListCustomDomains {
            project: project.clone(),
            site: site.clone(),
        })?;
        let state = lock(&self.state);
        // Like the API's parent `projects/<p>/sites/<s>`: a site of another project is not found.
        if state.sites.get(site).map(|known| &known.project) != Some(project) {
            return Err(PortError::NotFound {
                resource: format!("projects/{project}/sites/{}", site.0),
            });
        }
        // Like the live list without `showDeleted`: deleted domains are left out.
        Ok(state
            .domains
            .iter()
            .filter(|((owner, _), domain)| owner == site && !domain.is_deleted())
            .map(|(_, domain)| state.shown(domain.clone()))
            .collect())
    }

    async fn delete_custom_domain(
        &self,
        project: &ProjectId,
        site: &SiteId,
        domain: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(HostingCall::DeleteCustomDomain {
            project: project.clone(),
            site: site.clone(),
            domain: domain.to_owned(),
        })?;
        let mut state = lock(&self.state);
        if state.sites.get(site).map(|known| &known.project) != Some(project) {
            return Err(PortError::NotFound {
                resource: format!("projects/{project}/sites/{}", site.0),
            });
        }
        state.domain_sequence += 1;
        let at = format!("2026-11-29T00:00:00.{:09}Z", state.domain_sequence);
        if let Some(stored) = state
            .domains
            .get_mut(&(site.clone(), domain.to_owned()))
            .filter(|stored| !stored.is_deleted())
        {
            stored.deleted_at = Some(at.clone());
            stored.purge_at = Some("2026-12-29T00:00:00Z".to_owned());
            stored.updated_at = Some(at);
        }
        Ok(())
    }
}

/// What Firebase asks for right after the create, in the order the live GET lists it: the
/// records of `requiredDnsUpdates`, then the ACME TXT of `cert.verification.dns`. Seen live: a
/// subdomain gets a CNAME to the site; an apex (here: two labels) the A record and the ownership
/// TXT, since a CNAME cannot sit at a zone apex.
fn fresh_domain(site: &SiteId, domain: &str) -> CustomDomain {
    let record = |name: &str, kind, content: String| RequiredDnsRecord {
        name: name.to_owned(),
        kind,
        content,
    };
    let mut required_records = if domain.split('.').count() == 2 {
        vec![
            record(domain, DnsRecordKind::A, "199.36.158.100".into()),
            record(
                domain,
                DnsRecordKind::Txt,
                format!("hosting-site={}", site.0),
            ),
        ]
    } else {
        vec![record(
            domain,
            DnsRecordKind::Cname,
            format!("{}.web.app", site.0),
        )]
    };
    required_records.push(record(
        &format!("_acme-challenge.{domain}"),
        DnsRecordKind::Txt,
        "fake-acme-challenge".into(),
    ));
    CustomDomain {
        domain: domain.to_owned(),
        host_state: "HOST_UNHOSTED".into(),
        ownership_state: "OWNERSHIP_MISSING".into(),
        cert_state: "CERT_VALIDATING".into(),
        required_records,
        present_records: Vec::new(),
        updated_at: None,
        deleted_at: None,
        purge_at: None,
    }
}
