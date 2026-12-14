//! `zcd domain` on in-memory fakes.
//!
//! Cloudflare, Hosting and the backup store write into one shared log, so the tests can check
//! the order of steps across all three: `customDomains.create` alone in the first plan (Firebase
//! lists the records only once the domain exists), then backup first, TXT before the address
//! records, the new Hosting version only after `HOST_ACTIVE`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::domain::{
    BACKUP_SCHEMA, BackupFile, BackupOrigin, DnsBackup, DnsBackups, DnsChange, FIREBASE_A,
    RecordData, backup_file_name,
};
use zcd_core::ks_guard::{EXIT_TRIPPED, killswitch_service};
use zcd_core::ks_state::state_object;
use zcd_core::plan::{ApplyError, PlanId};
use zcd_core::ports::{
    CustomDomain, DnsApi, DnsRecord, DnsRecordKind, DnsRecordSpec, Generation, HostingApi,
    HostingConfig, HostingVersion, HostingVersionInfo, Ingress, Labels, ObjectName, PortError,
    Project, ProjectId, ProjectNumber, ProjectState, Release, RequiredDnsRecord, Rewrite,
    RewriteTarget, Service, Site, SiteId, StateStore, StoredObject, UrlPattern, VersionName,
    WritePrecondition, ZoneId,
};
use zcd_core::reconcile::domain::{
    CERT_DELAY, CERT_PREPARING_PAUSE, CERT_PREPARING_POLLS, DomainAction, DomainApplied,
    DomainError, DomainPlan, DomainPorts, DomainRequest, DomainShown, DomainStep, HOST_ACTIVE,
    HOST_ACTIVE_PAUSE, HOST_ACTIVE_POLLS, LocalBackups, apply_domain, certificate_record_listed,
    plan_domain, refresh_message, show_domain,
};
use zcd_core::reconcile::route::republish;
use zcd_testkit::{
    FakeDns, FakeHosting, FakeProjects, FakeRun, FakeStateStore, HostingCall, MemoryPlanStore,
    RecordingPause, block_on,
};

const PROJECT: &str = "zcd-home-4f2a1c";
const NUMBER: u64 = 123_456_789_012;
const T0: u64 = 1_795_199_400;
const COOLIFY: &str = "72.62.181.90";

const FRESH: &[u8] = include_bytes!("../../../killswitch/tests/fixtures/state/fresh.json");
const TRIPPED50: &[u8] = include_bytes!("../../../killswitch/tests/fixtures/state/tripped50.json");

type Log = Arc<Mutex<Vec<String>>>;

fn push(log: &Log, entry: String) {
    log.lock().expect("log").push(entry);
}

/// [`FakeDns`] that logs every write.
struct Dns {
    inner: FakeDns,
    log: Log,
}

#[async_trait]
impl DnsApi for Dns {
    async fn find_zone(&self, domain: &str) -> Result<Option<ZoneId>, PortError> {
        self.inner.find_zone(domain).await
    }
    async fn list_records(&self, zone: &ZoneId, name: &str) -> Result<Vec<DnsRecord>, PortError> {
        self.inner.list_records(zone, name).await
    }
    async fn create_record(
        &self,
        zone: &ZoneId,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError> {
        push(&self.log, format!("dns create {}", line(spec)));
        self.inner.create_record(zone, spec).await
    }
    async fn update_record(
        &self,
        zone: &ZoneId,
        id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError> {
        push(&self.log, format!("dns update {}", line(spec)));
        self.inner.update_record(zone, id, spec).await
    }
    async fn delete_record(&self, zone: &ZoneId, id: &str) -> Result<(), PortError> {
        let kind = self
            .inner
            .records(zone)
            .into_iter()
            .find(|r| r.id == id)
            .map(|r| RecordData::from_spec(&r.spec).kind)
            .unwrap_or_default();
        push(&self.log, format!("dns delete {kind}"));
        self.inner.delete_record(zone, id).await
    }
}

fn line(spec: &DnsRecordSpec) -> String {
    let record = RecordData::from_spec(spec);
    format!("{} {} {}", record.kind, record.name, record.content)
}

/// [`FakeHosting`] that logs the custom-domain and release calls, and reports `HOST_ACTIVE` once
/// an address record pointing at Firebase (its A, or a CNAME to the site) was written (or never,
/// with `never_active`). With `no_certificate`, every read of a custom domain comes without a
/// certificate and without its `_acme-challenge` record.
struct Hosting {
    inner: FakeHosting,
    log: Log,
    never_active: bool,
    no_certificate: bool,
}

impl Hosting {
    fn shown(&self, mut domain: CustomDomain) -> CustomDomain {
        if self.no_certificate {
            domain.cert_state = "CERT_STATE_UNSPECIFIED".into();
            for records in [&mut domain.required_records, &mut domain.present_records] {
                records.retain(|r| !r.name.starts_with("_acme-challenge."));
            }
        }
        domain
    }
}

#[async_trait]
impl HostingApi for Hosting {
    async fn list_sites(&self, project: &ProjectId) -> Result<Vec<Site>, PortError> {
        self.inner.list_sites(project).await
    }
    async fn create_site(&self, project: &ProjectId, site: &SiteId) -> Result<Site, PortError> {
        self.inner.create_site(project, site).await
    }
    async fn current_release(&self, site: &SiteId) -> Result<Option<Release>, PortError> {
        self.inner.current_release(site).await
    }
    async fn get_version(&self, v: &VersionName) -> Result<Option<HostingVersion>, PortError> {
        self.inner.get_version(v).await
    }
    async fn site_file_count(&self, v: &HostingVersion) -> Result<u64, PortError> {
        self.inner.site_file_count(v).await
    }
    async fn create_version(
        &self,
        site: &SiteId,
        config: &HostingConfig,
    ) -> Result<VersionName, PortError> {
        push(&self.log, "hosting create version".into());
        self.inner.create_version(site, config).await
    }
    async fn release(&self, site: &SiteId, version: &VersionName) -> Result<Release, PortError> {
        push(&self.log, "hosting release".into());
        self.inner.release(site, version).await
    }
    async fn release_with_message(
        &self,
        site: &SiteId,
        version: &VersionName,
        message: &str,
    ) -> Result<Release, PortError> {
        push(&self.log, "hosting release".into());
        self.inner
            .release_with_message(site, version, message)
            .await
    }
    async fn disable_site(&self, site: &SiteId) -> Result<Release, PortError> {
        self.inner.disable_site(site).await
    }
    async fn create_custom_domain(&self, s: &SiteId, d: &str) -> Result<CustomDomain, PortError> {
        push(&self.log, format!("hosting create custom domain {d}"));
        Ok(self.shown(self.inner.create_custom_domain(s, d).await?))
    }
    async fn get_custom_domain(
        &self,
        s: &SiteId,
        d: &str,
    ) -> Result<Option<CustomDomain>, PortError> {
        let found = self.inner.get_custom_domain(s, d).await?;
        let cname = format!("{}.web.app", s.0);
        let pointed = self.log.lock().expect("log").iter().any(|entry| {
            ((entry.starts_with("dns create A ") || entry.starts_with("dns update A "))
                && entry.ends_with(FIREBASE_A))
                || (entry.starts_with("dns create CNAME ") && entry.ends_with(&cname))
        });
        let found = match found {
            Some(mut domain) if pointed && !self.never_active => {
                domain.host_state = HOST_ACTIVE.into();
                self.inner.set_custom_domain(s, domain.clone());
                Some(domain)
            }
            other => other,
        };
        let found = found.map(|domain| self.shown(domain));
        // Only the activation is an event; the reads before it are observation.
        if let Some(domain) = found.as_ref().filter(|d| d.host_state == HOST_ACTIVE) {
            push(
                &self.log,
                format!("hosting get custom domain {}", domain.host_state),
            );
        }
        Ok(found)
    }
    async fn list_versions(&self, s: &SiteId) -> Result<Vec<HostingVersionInfo>, PortError> {
        self.inner.list_versions(s).await
    }
    async fn list_releases(&self, s: &SiteId) -> Result<Vec<Release>, PortError> {
        self.inner.list_releases(s).await
    }
    async fn delete_version(&self, v: &VersionName) -> Result<(), PortError> {
        self.inner.delete_version(v).await
    }
}

/// In-memory backups on "this machine" that log each save (`domain`, file, origin).
struct Backups {
    saved: Mutex<Vec<(String, BackupFile, BackupOrigin)>>,
    log: Log,
}

/// Where [`Backups`] keeps a file: copies of the bucket's apart, as the CLI does.
fn local_location(domain: &str, name: &str, origin: BackupOrigin) -> String {
    match origin {
        BackupOrigin::ThisMachine => format!("memory/{domain}/{name}"),
        BackupOrigin::StateBucket => format!("memory/{domain}/from-bucket/{name}"),
    }
}

impl DnsBackups for Backups {
    fn save(
        &self,
        domain: &str,
        file: &BackupFile,
        origin: BackupOrigin,
    ) -> std::io::Result<String> {
        let mut saved = self.saved.lock().expect("backups");
        if saved
            .iter()
            .any(|(d, f, o)| d == domain && f.name == file.name && *o == origin)
        {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }
        push(&self.log, "backup".into());
        saved.push((domain.to_owned(), file.clone(), origin));
        Ok(local_location(domain, &file.name, origin))
    }
    fn list(&self, domain: &str) -> std::io::Result<Vec<(BackupFile, String, BackupOrigin)>> {
        Ok(self
            .saved
            .lock()
            .expect("backups")
            .iter()
            .filter(|(d, _, _)| d == domain)
            .map(|(d, f, o)| (f.clone(), local_location(d, &f.name, *o), *o))
            .collect())
    }
}

impl Backups {
    /// The local backups of `domain`, parsed, oldest first.
    fn parsed(&self, domain: &str) -> Vec<DnsBackup> {
        let mut backups: Vec<DnsBackup> = self
            .list(domain)
            .expect("backups")
            .iter()
            .map(|(file, at, _)| DnsBackup::parse(&file.bytes, at).expect("backup"))
            .collect();
        backups.sort_by_key(|backup| backup.taken_at);
        backups
    }

    /// Where each local backup of `domain` comes from, by name.
    fn origins(&self, domain: &str) -> Vec<(String, BackupOrigin)> {
        let mut origins: Vec<(String, BackupOrigin)> = self
            .list(domain)
            .expect("backups")
            .into_iter()
            .map(|(file, _, origin)| (file.name, origin))
            .collect();
        origins.sort_by(|a, b| a.0.cmp(&b.0));
        origins
    }
}

fn project() -> ProjectId {
    ProjectId::parse(PROJECT).expect("project")
}

fn site() -> SiteId {
    SiteId(PROJECT.into())
}

fn zone() -> ZoneId {
    ZoneId("z1".into())
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn live_config() -> HostingConfig {
    HostingConfig {
        rewrites: vec![Rewrite {
            pattern: UrlPattern::Glob("/blog{,/**}".into()),
            target: RewriteTarget::Run {
                service_id: "blog".into(),
                region: "europe-west1".into(),
            },
        }],
        ..HostingConfig::default()
    }
}

/// The state bucket: [`FakeStateStore`], or every call refused as while billing is unlinked, or
/// calls that never answer, or objects the listing does not show yet (written elsewhere after
/// it).
struct Bucket {
    inner: FakeStateStore,
    billing_disabled: AtomicBool,
    /// Every call hangs.
    hang: AtomicBool,
    /// Writes hang once this many more have gone through (`None`: never).
    writes_until_hang: Mutex<Option<u32>>,
    /// Objects left out of listings.
    unlisted: Mutex<Vec<String>>,
}

impl std::ops::Deref for Bucket {
    type Target = FakeStateStore;
    fn deref(&self) -> &FakeStateStore {
        &self.inner
    }
}

impl Bucket {
    async fn refused(&self, write: bool) -> Result<(), PortError> {
        let hang_write = write && {
            let mut until = self.writes_until_hang.lock().expect("writes");
            match *until {
                Some(0) => true,
                Some(n) => {
                    *until = Some(n - 1);
                    false
                }
                None => false,
            }
        };
        if self.hang.load(Ordering::SeqCst) || hang_write {
            std::future::pending::<()>().await;
        }
        if self.billing_disabled.load(Ordering::SeqCst) {
            return Err(PortError::BillingDisabled {
                message: "The billing account for the owning project is disabled".into(),
            });
        }
        Ok(())
    }

    /// Every DNS backup object, with its bytes.
    fn dns_backups(&self) -> Vec<(String, Vec<u8>)> {
        self.inner
            .object_names()
            .into_iter()
            .filter(|name| name.object.starts_with("dns-backups/"))
            .map(|name| {
                let bytes = self.inner.object(&name).expect("object").bytes;
                (name.object, bytes)
            })
            .collect()
    }
}

#[async_trait]
impl StateStore for Bucket {
    async fn read(&self, object: &ObjectName) -> Result<Option<StoredObject>, PortError> {
        self.refused(false).await?;
        self.inner.read(object).await
    }
    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: WritePrecondition,
    ) -> Result<Generation, PortError> {
        self.refused(true).await?;
        self.inner.write(object, bytes, precondition).await
    }
    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.refused(false).await?;
        let unlisted = self.unlisted.lock().expect("unlisted").clone();
        let mut listed = self.inner.list(bucket, prefix).await?;
        listed.retain(|name| !unlisted.contains(&name.object));
        Ok(listed)
    }
}

struct World {
    projects: FakeProjects,
    objects: Bucket,
    run: FakeRun,
    hosting: Hosting,
    dns: Dns,
    backups: Backups,
    pause: RecordingPause,
    store: MemoryPlanStore,
    log: Log,
}

impl World {
    fn new() -> Self {
        let log: Log = Arc::default();
        let objects = FakeStateStore::new();
        objects.put(&state_object(ProjectNumber(NUMBER)), FRESH);
        Self {
            projects: FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd shared host".into(),
                labels: Labels::new(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            }),
            objects: Bucket {
                inner: objects,
                billing_disabled: AtomicBool::new(false),
                hang: AtomicBool::new(false),
                writes_until_hang: Mutex::default(),
                unlisted: Mutex::default(),
            },
            run: FakeRun::new(),
            hosting: Hosting {
                inner: FakeHosting::new()
                    .with_site(Site {
                        id: site(),
                        project: project(),
                        default_url: format!("https://{PROJECT}.web.app"),
                    })
                    .with_live_config(&site(), live_config()),
                log: log.clone(),
                never_active: false,
                no_certificate: false,
            },
            dns: Dns {
                inner: FakeDns::new().with_zone("example.com", zone()),
                log: log.clone(),
            },
            backups: Backups {
                saved: Mutex::default(),
                log: log.clone(),
            },
            pause: RecordingPause::new(),
            store: MemoryPlanStore::new(),
            log,
        }
    }

    fn ports(&self) -> DomainPorts<'_> {
        DomainPorts {
            projects: &self.projects,
            objects: &self.objects,
            run: &self.run,
            hosting: &self.hosting,
            dns: Some(&self.dns),
            backups: &self.backups,
            pause: &self.pause,
        }
    }

    fn seed(&self, name: &str, kind: DnsRecordKind, content: &str, ttl: u32, proxied: bool) {
        self.dns.inner.insert_record(
            &zone(),
            DnsRecordSpec {
                name: name.into(),
                kind,
                content: content.into(),
                ttl,
                proxied,
            },
        );
    }

    fn records(&self, name: &str) -> Vec<RecordData> {
        let mut records: Vec<RecordData> = self
            .dns
            .inner
            .records(&zone())
            .iter()
            .map(|r| RecordData::from_spec(&r.spec))
            .filter(|r| r.name == name)
            .collect();
        records.sort();
        records
    }

    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().expect("log"))
    }

    fn plan(&self, domain: &str, action: DomainAction, at_s: u64) -> DomainPlan {
        block_on(plan_domain(
            self.ports(),
            &request(domain, action),
            &self.store,
            at(at_s),
        ))
        .expect("plan")
    }

    fn apply(&self, id: &PlanId, at_s: u64) -> Result<DomainApplied, DomainError> {
        block_on(apply_domain(self.ports(), &self.store, id, None, at(at_s)))
    }

    /// Plans and applies; returns the planned steps and the apply report.
    fn run(
        &self,
        domain: &str,
        action: DomainAction,
        at_s: u64,
    ) -> (Vec<DomainStep>, Vec<String>, DomainApplied) {
        let DomainPlan::Planned { spec, stored, .. } = self.plan(domain, action, at_s) else {
            panic!("expected a plan");
        };
        self.take_log();
        let applied = self.apply(&stored.id, at_s + 30).expect("applied");
        (spec.steps, spec.held_back, applied)
    }
}

fn request(domain: &str, action: DomainAction) -> DomainRequest {
    DomainRequest {
        project: project(),
        domain: domain.into(),
        site: None,
        preview: false,
        action,
    }
}

fn rec(name: &str, kind: &str, content: &str, ttl: u32, proxied: bool) -> RecordData {
    RecordData {
        name: name.into(),
        kind: kind.into(),
        content: content.into(),
        ttl,
        proxied,
    }
}

impl World {
    /// The default mode: `zcd domain <domain>`.
    fn show(&self, domain: &str, at_s: u64) -> DomainShown {
        block_on(show_domain(
            self.ports(),
            &request(domain, DomainAction::Print),
            &self.store,
            at(at_s),
        ))
        .expect("shown")
    }

    /// `--apply-dns` on a domain that does not exist yet: the first plan only creates it.
    fn create(&self, domain: &str, at_s: u64) {
        let (steps, _, applied) = self.run(domain, DomainAction::ApplyDns, at_s);
        assert_eq!(steps, [DomainStep::CreateCustomDomain]);
        assert!(applied.created.is_some(), "{applied:?}");
        self.take_log();
    }
}

#[test]
fn the_default_mode_plans_creating_a_new_domain_and_never_calls_cloudflare() {
    let world = World::new();
    let name = "blog.example.com";
    let DomainShown::Create {
        site,
        plan: DomainPlan::Planned { spec, stored, .. },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain");
    };
    assert_eq!(site.id, self::site());
    assert_eq!(spec.steps, [DomainStep::CreateCustomDomain]);
    assert_eq!(
        spec.zone, None,
        "no Cloudflare zone: nothing for Cloudflare"
    );
    let created = |world: &World| {
        world
            .hosting
            .inner
            .calls()
            .iter()
            .filter(|c| matches!(c, HostingCall::CreateCustomDomain { .. }))
            .count()
    };
    assert_eq!(created(&world), 0, "the default mode only plans");

    // `zcd apply` builds no Cloudflare adapter for a plan without a zone.
    let ports = DomainPorts {
        dns: None,
        ..world.ports()
    };
    let applied = block_on(apply_domain(
        ports,
        &world.store,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("ok");
    assert_eq!(created(&world), 1);
    // The first read had no certificate record yet (as live): one short wait, then a re-read.
    assert_eq!(world.pause.pauses(), [CERT_PREPARING_PAUSE]);
    let domain = applied.created.expect("the created domain is reported");
    let records: Vec<(DnsRecordKind, &str, &str)> = domain
        .required_records
        .iter()
        .map(|r| (r.kind.clone(), r.name.as_str(), r.content.as_str()))
        .collect();
    let cname = format!("{PROJECT}.web.app");
    assert_eq!(
        records,
        [
            (DnsRecordKind::Cname, name, cname.as_str()),
            (
                DnsRecordKind::Txt,
                "_acme-challenge.blog.example.com",
                "fake-acme-challenge"
            ),
        ]
    );
    assert_eq!(applied.warnings, [CERT_DELAY.to_owned()]);
    assert_eq!(applied.pending.len(), 1, "{:?}", applied.pending);
    assert!(
        applied.pending[0].contains("Do not open https://blog.example.com/ until")
            && applied.pending[0].contains("\"Site Not Found\""),
        "{:?}",
        applied.pending
    );
    assert_eq!(applied.backup, None);
    assert!(world.dns.inner.calls().is_empty(), "zero Cloudflare calls");

    // Once it exists, the default mode only prints its records and states.
    let DomainShown::Records(records) = world.show(name, T0 + 60) else {
        panic!("expected the records");
    };
    assert_eq!(records.existing.ownership_state, "OWNERSHIP_MISSING");
    assert_eq!(records.existing.required_records, domain.required_records);
    assert!(world.store.is_empty(), "nothing stored for a bound domain");
    assert!(world.dns.inner.calls().is_empty(), "zero Cloudflare calls");
}

#[test]
fn apply_dns_on_a_new_subdomain_creates_the_domain_first_then_txt_before_the_cname() {
    let world = World::new();
    let name = "blog.example.com";
    // First run: only the create; nothing is written to Cloudflare, no backup is needed.
    let (steps, held_back, applied) = world.run(name, DomainAction::ApplyDns, T0);
    assert_eq!(steps, [DomainStep::CreateCustomDomain]);
    assert!(held_back.is_empty(), "{held_back:?}");
    assert_eq!(
        world.take_log(),
        [format!("hosting create custom domain {name}")]
    );
    assert!(
        applied.pending[0].contains("run `zcd domain blog.example.com --apply-dns` again"),
        "{:?}",
        applied.pending
    );
    assert_eq!(applied.warnings, [CERT_DELAY.to_owned()]);
    assert!(world.dns.inner.records(&zone()).is_empty());

    // Second run: the records the custom domain asks for, in order.
    let (steps, held_back, applied) = world.run(name, DomainAction::ApplyDns, T0 + 60);
    assert!(held_back.is_empty(), "{held_back:?}");
    assert!(
        matches!(steps[0], DomainStep::Backup { .. }),
        "backup first: {steps:?}"
    );
    let cname = format!("{PROJECT}.web.app");
    assert_eq!(
        world.take_log(),
        [
            "backup".to_owned(),
            format!("dns create TXT _acme-challenge.{name} fake-acme-challenge"),
            format!("dns create CNAME {name} {cname}"),
            format!("hosting get custom domain {HOST_ACTIVE}"),
            "hosting create version".to_owned(),
            "hosting release".to_owned(),
        ]
    );
    // DNS only ("grey cloud"), automatic TTL.
    assert_eq!(world.records(name), [rec(name, "CNAME", &cname, 1, false)]);
    assert!(applied.pending.is_empty(), "{:?}", applied.pending);
    assert_eq!(applied.created, None);
    assert_eq!(world.backups.saved.lock().expect("b").len(), 1);
    // The new version serves the live config (a CDN purge, not a config change).
    let release = world
        .hosting
        .inner
        .releases(&site())
        .last()
        .cloned()
        .expect("r");
    let version = release.version.expect("version");
    assert_eq!(
        world.hosting.inner.version(&version).expect("v").config,
        live_config()
    );
}

#[test]
fn waiting_for_host_active_is_bounded_and_says_how_to_finish() {
    let mut world = World::new();
    world.hosting.never_active = true;
    world.create("blog.example.com", T0);
    let (_, _, applied) = world.run("blog.example.com", DomainAction::ApplyDns, T0 + 60);
    // The create waited once for the certificate record; the rest waited for HOST_ACTIVE.
    let host_waits = world
        .pause
        .pauses()
        .iter()
        .filter(|pause| **pause == HOST_ACTIVE_PAUSE)
        .count();
    assert_eq!(host_waits as u32, HOST_ACTIVE_POLLS - 1);
    assert_eq!(applied.pending.len(), 1);
    assert!(
        applied.pending[0].contains("--apply-dns` again"),
        "{:?}",
        applied.pending
    );
    assert!(
        !world
            .take_log()
            .iter()
            .any(|e| e == "hosting create version"),
        "no new version before HOST_ACTIVE"
    );
}

#[test]
fn a_foreign_apex_is_held_back_cut_over_and_rolled_back() {
    let world = World::new();
    let apex = "example.com";
    world.seed(apex, DnsRecordKind::A, COOLIFY, 120, true);
    world.seed(apex, DnsRecordKind::Aaaa, "2001:db8::1", 120, true);
    world.seed(
        apex,
        DnsRecordKind::Caa,
        "0 issue \"letsencrypt.org\"",
        300,
        false,
    );
    // Mail routing of the apex stays as it is through every step.
    let mx = rec(apex, "MX", "10 mx1.example.net", 1, false);
    world.seed(
        apex,
        DnsRecordKind::Other("MX".into()),
        &mx.content,
        mx.ttl,
        mx.proxied,
    );
    let before = world.records(apex);

    // T-25 h: the first --apply-dns only creates the custom domain.
    world.create(apex, T0 - 3600);
    assert_eq!(world.records(apex), before, "nothing written to Cloudflare");

    // T-24 h: --apply-dns writes TXT and CAA, refuses the A and the AAAA.
    let (steps, held_back, _) = world.run(apex, DomainAction::ApplyDns, T0);
    assert_eq!(held_back.len(), 1, "{held_back:?}");
    assert!(held_back[0].contains(COOLIFY) && held_back[0].contains("--cutover"));
    assert!(
        !steps
            .iter()
            .any(|s| matches!(s, DomainStep::RefreshAfterHostActive)),
        "{steps:?}"
    );
    let log = world.take_log();
    assert_eq!(log[0], "backup");
    // The apex asks for the ownership TXT too; it goes next to the MX record.
    assert!(
        log.contains(&format!("dns create TXT {apex} hosting-site={PROJECT}")),
        "{log:?}"
    );
    assert!(
        log.contains(&format!("dns create CAA {apex} 0 issue \"pki.goog\"")),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|e| e.starts_with("dns update") || e.starts_with("dns delete"))
    );
    let address: Vec<RecordData> = world
        .records(apex)
        .into_iter()
        .filter(|r| r.kind != "CAA" && r.kind != "TXT")
        .collect();
    assert_eq!(
        address,
        before
            .iter()
            .filter(|r| r.kind != "CAA")
            .cloned()
            .collect::<Vec<_>>(),
        "the old A and AAAA stay, and so does the MX"
    );

    // T: --cutover replaces the A in place (TTL kept, proxy off) and removes the AAAA.
    let (steps, held_back, _) = world.run(apex, DomainAction::Cutover, T0 + 3600);
    assert!(held_back.is_empty(), "{held_back:?}");
    assert!(matches!(
        steps.last(),
        Some(DomainStep::RefreshAfterHostActive)
    ));
    assert_eq!(
        world.take_log(),
        [
            "backup".to_owned(),
            format!("dns update A {apex} {FIREBASE_A}"),
            "dns delete AAAA".to_owned(),
            format!("hosting get custom domain {HOST_ACTIVE}"),
            "hosting create version".to_owned(),
            "hosting release".to_owned(),
        ]
    );
    let a: Vec<RecordData> = world
        .records(apex)
        .into_iter()
        .filter(|r| r.kind == "A")
        .collect();
    assert_eq!(a, [rec(apex, "A", FIREBASE_A, 120, false)]);
    assert!(!world.records(apex).iter().any(|r| r.kind == "AAAA"));
    assert!(world.records(apex).contains(&mx), "the MX record stays");

    // Rollback while the kill switch is tripped: no Hosting call, the old records return.
    world
        .objects
        .put(&state_object(ProjectNumber(NUMBER)), TRIPPED50);
    world.hosting.inner.clear_calls();
    let (steps, _, applied) = world.run(apex, DomainAction::Rollback, T0 + 7200);
    assert!(matches!(steps[0], DomainStep::Backup { .. }));
    assert!(
        applied.done[0].starts_with("backed up"),
        "{:?}",
        applied.done
    );
    assert!(
        world.hosting.inner.calls().is_empty(),
        "rollback reads no Hosting"
    );
    let restored: Vec<RecordData> = world
        .records(apex)
        .into_iter()
        .filter(|r| r.kind == "A" || r.kind == "AAAA")
        .collect();
    assert_eq!(
        restored,
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ]
    );
    assert!(world.records(apex).contains(&mx), "the MX record stays");
    // Nothing more to roll back.
    assert!(matches!(
        world.plan(apex, DomainAction::Rollback, T0 + 7300),
        DomainPlan::Nothing { .. }
    ));
}

#[test]
fn apply_dns_never_writes_while_the_kill_switch_is_tripped() {
    let world = World::new();
    world
        .objects
        .put(&state_object(ProjectNumber(NUMBER)), TRIPPED50);
    for action in [
        DomainAction::Print,
        DomainAction::ApplyDns,
        DomainAction::Cutover,
    ] {
        let err = match action {
            DomainAction::Print => block_on(show_domain(
                world.ports(),
                &request("example.com", action),
                &world.store,
                at(T0),
            ))
            .map(|_| ())
            .expect_err("refused"),
            _ => block_on(plan_domain(
                world.ports(),
                &request("example.com", action),
                &world.store,
                at(T0),
            ))
            .map(|_| ())
            .expect_err("refused"),
        };
        assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    }
    assert!(world.dns.inner.calls().is_empty());
    assert!(world.store.is_empty());

    // The state says 0 but the mirror shows a trip (closed while the state refused writes).
    let world = World::new();
    world.run.insert_service(Service {
        name: killswitch_service(&project()),
        ingress: Ingress::Internal,
        labels: [("zcd-ks-level".to_owned(), "50".to_owned())].into(),
        uri: None,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    });
    let err = block_on(plan_domain(
        world.ports(),
        &request("example.com", DomainAction::ApplyDns),
        &world.store,
        at(T0),
    ))
    .map(|_| ())
    .expect_err("refused");
    assert_eq!(err.exit_code(), EXIT_TRIPPED, "{err}");
    assert!(world.dns.inner.calls().is_empty());
}

#[test]
fn dns_writes_need_a_cloudflare_token_and_a_fresh_plan() {
    let world = World::new();
    let ports = DomainPorts {
        dns: None,
        ..world.ports()
    };
    let err = block_on(plan_domain(
        ports,
        &request("example.com", DomainAction::ApplyDns),
        &world.store,
        at(T0),
    ))
    .expect_err("no token");
    assert!(
        matches!(err, DomainError::NeedsCloudflare("--apply-dns")),
        "{err:?}"
    );

    // A record that changes between plan and apply makes the plan stale.
    world.create("example.com", T0);
    let DomainPlan::Planned { stored, .. } =
        world.plan("example.com", DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    world.seed("example.com", DnsRecordKind::Txt, "late", 1, false);
    world.take_log();
    let err = world.apply(&stored.id, T0 + 90).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.take_log().is_empty(), "nothing written");

    // So does a custom domain created by someone else between plan and apply.
    let world = World::new();
    let DomainShown::Create {
        plan: DomainPlan::Planned { stored, .. },
        ..
    } = world.show("blog.example.com", T0)
    else {
        panic!("expected a plan");
    };
    block_on(
        world
            .hosting
            .inner
            .create_custom_domain(&site(), "blog.example.com"),
    )
    .expect("created elsewhere");
    world.take_log();
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
}

#[test]
fn plan_steps_are_explicit_record_changes() {
    let world = World::new();
    world.create("blog.example.com", T0);
    let DomainPlan::Planned { spec, .. } =
        world.plan("blog.example.com", DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    let creates: Vec<&DnsChange> = spec
        .steps
        .iter()
        .filter_map(|s| match s {
            DomainStep::Dns { change } => Some(change),
            _ => None,
        })
        .collect();
    assert!(!creates.is_empty());
    assert!(creates.iter().all(|c| matches!(
        c,
        DnsChange::Create { record } if !record.proxied
    )));
    assert!(
        !spec
            .steps
            .iter()
            .any(|s| matches!(s, DomainStep::CreateCustomDomain)),
        "{:?}",
        spec.steps
    );
}

// ---------------------------------------------------------------------------------------------
// --preview
// ---------------------------------------------------------------------------------------------

/// `<project>-preview`, created by `zcd route --preview`.
fn preview_site() -> SiteId {
    SiteId(format!("{PROJECT}-preview"))
}

fn preview_request(domain: &str, action: DomainAction) -> DomainRequest {
    DomainRequest {
        preview: true,
        ..request(domain, action)
    }
}

/// What `zcd route --preview` leaves: the preview site serving the preview's rule.
fn with_preview_site(world: &World) {
    let site = preview_site();
    block_on(world.hosting.inner.create_site(&project(), &site)).expect("site");
    let config = HostingConfig {
        rewrites: vec![Rewrite {
            pattern: UrlPattern::Glob("/blog{,/**}".into()),
            target: RewriteTarget::Run {
                service_id: "blog-preview".into(),
                region: "europe-west1".into(),
            },
        }],
        ..HostingConfig::default()
    };
    let version = block_on(world.hosting.inner.create_version(&site, &config)).expect("version");
    block_on(world.hosting.inner.release(&site, &version)).expect("release");
    world.hosting.inner.clear_calls();
}

#[test]
fn a_preview_domain_is_bound_to_the_preview_site_never_to_the_default_site() {
    let world = World::new();
    let name = "preview.example.com";
    let show = |world: &World, at_s: u64| {
        block_on(show_domain(
            world.ports(),
            &preview_request(name, DomainAction::Print),
            &world.store,
            at(at_s),
        ))
    };
    // Before `zcd route --preview` there is no preview site to bind to.
    let err = show(&world, T0).expect_err("no preview site");
    assert!(err.to_string().contains("`zcd route --preview`"), "{err}");
    assert!(world.dns.inner.calls().is_empty());
    assert!(world.store.is_empty());

    with_preview_site(&world);
    let DomainShown::Create {
        site: chosen,
        preview,
        plan: DomainPlan::Planned { spec, .. },
        ..
    } = show(&world, T0).expect("plan")
    else {
        panic!("expected the plan that creates the custom domain");
    };
    assert_eq!(chosen.id, preview_site());
    assert!(preview);
    assert!(chosen.how.contains("preview site"), "{}", chosen.how);
    assert_eq!(spec.site.as_deref(), Some(preview_site().0.as_str()));
    assert!(
        world.dns.inner.calls().is_empty(),
        "the default mode never calls DNS"
    );

    // --apply-dns: the first plan creates the custom domain on the preview site, the second one
    // writes the records and refreshes the preview site's CDN.
    let before = world.hosting.inner.releases(&site()).len();
    for (at_s, first) in [(T0, true), (T0 + 60, false)] {
        let DomainPlan::Planned { spec, stored, .. } = block_on(plan_domain(
            world.ports(),
            &preview_request(name, DomainAction::ApplyDns),
            &world.store,
            at(at_s),
        ))
        .expect("plan") else {
            panic!("expected a plan");
        };
        assert_eq!(spec.site.as_deref(), Some(preview_site().0.as_str()));
        assert_eq!(
            spec.steps == [DomainStep::CreateCustomDomain],
            first,
            "{:?}",
            spec.steps
        );
        world.take_log();
        let applied = world.apply(&stored.id, at_s + 30).expect("applied");
        assert_eq!(applied.created.is_some(), first, "{applied:?}");
    }
    let created: Vec<SiteId> = world
        .hosting
        .inner
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            HostingCall::CreateCustomDomain { site, .. } => Some(site),
            _ => None,
        })
        .collect();
    assert_eq!(created, [preview_site()]);
    // The CDN refresh went to the preview site; production saw no release.
    assert_eq!(world.hosting.inner.releases(&site()).len(), before);
    assert_eq!(world.hosting.inner.releases(&preview_site()).len(), 2);

    // Once bound, the domain finds its site without the flag too.
    let DomainShown::Records(records) = world.show(name, T0 + 120) else {
        panic!("expected the records");
    };
    assert_eq!(records.site.id, preview_site());
    assert!(
        records.site.how.contains("is bound to it"),
        "{}",
        records.site.how
    );
}

#[test]
fn a_preview_domain_bound_to_the_default_site_is_refused() {
    let world = World::new();
    with_preview_site(&world);
    world.hosting.inner.set_custom_domain(
        &site(),
        CustomDomain {
            domain: "preview.example.com".into(),
            host_state: HOST_ACTIVE.into(),
            ownership_state: "OWNERSHIP_ACTIVE".into(),
            cert_state: "CERT_ACTIVE".into(),
            required_records: Vec::new(),
            present_records: Vec::new(),
            updated_at: None,
            deleted_at: None,
            purge_at: None,
        },
    );
    let err = block_on(show_domain(
        world.ports(),
        &preview_request("preview.example.com", DomainAction::Print),
        &world.store,
        at(T0),
    ))
    .expect_err("production site");
    assert!(
        matches!(
            err,
            DomainError::Site(
                zcd_core::reconcile::route::RouteError::PreviewOnProductionSite { .. }
            )
        ),
        "{err:?}"
    );
    assert!(world.store.is_empty());
}

// ---------------------------------------------------------------------------------------------
// The certificate record, default domains, bindings elsewhere
// ---------------------------------------------------------------------------------------------

#[test]
fn a_domain_without_a_listed_certificate_record_waits_bounded_and_holds_the_address_back() {
    let mut world = World::new();
    world.hosting.no_certificate = true;
    let name = "example.com";

    // Default mode: no certificate at all is not "done"; the wait is bounded, and a partial
    // list is never reported as the records to add.
    let DomainShown::Create {
        plan: DomainPlan::Planned { stored, .. },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain");
    };
    let ports = DomainPorts {
        dns: None,
        ..world.ports()
    };
    let applied = block_on(apply_domain(
        ports,
        &world.store,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("applied");
    assert_eq!(
        world.pause.pauses(),
        vec![CERT_PREPARING_PAUSE; CERT_PREPARING_POLLS as usize]
    );
    assert_eq!(applied.created, None, "{applied:?}");
    assert_eq!(applied.pending.len(), 1, "{:?}", applied.pending);
    let pending = &applied.pending[0];
    assert!(
        pending.contains("run `zcd domain example.com` in a minute")
            && pending.contains("Do not open https://example.com/ until")
            && !pending.contains("add the records below"),
        "{pending}"
    );

    // --apply-dns: the ownership TXT goes ahead, the A record waits for the certificate record.
    let (steps, held_back, _) = world.run(name, DomainAction::ApplyDns, T0 + 60);
    let changes: Vec<&DnsChange> = steps
        .iter()
        .filter_map(|s| match s {
            DomainStep::Dns { change } => Some(change),
            _ => None,
        })
        .collect();
    assert!(!changes.is_empty(), "{steps:?}");
    assert!(
        changes
            .iter()
            .all(|c| matches!(c, DnsChange::Create { record } if record.kind == "TXT")),
        "{steps:?}"
    );
    assert!(
        !steps
            .iter()
            .any(|s| matches!(s, DomainStep::RefreshAfterHostActive)),
        "{steps:?}"
    );
    assert!(
        held_back
            .iter()
            .any(|h| h.contains("_acme-challenge.example.com") && h.contains("TLS errors")),
        "{held_back:?}"
    );
    assert!(
        world.records(name).iter().all(|r| r.kind == "TXT"),
        "{:?}",
        world.records(name)
    );

    // A TXT record at the challenge name that Firebase has not asked for is not enough: it may
    // be an old value (a deleted domain of the same name), and the certificate could not be
    // issued through it.
    world.seed(
        "_acme-challenge.example.com",
        DnsRecordKind::Txt,
        "added-by-hand",
        1,
        false,
    );
    let DomainPlan::Nothing {
        reason, held_back, ..
    } = world.plan(name, DomainAction::ApplyDns, T0 + 120)
    else {
        panic!("expected 0 changes: the A record still waits");
    };
    assert!(
        held_back
            .iter()
            .any(|h| h.contains("_acme-challenge.example.com") && h.contains("TLS errors")),
        "{held_back:?}"
    );
    // Not every record is in place: the reason says what waits.
    assert!(
        !reason.contains("is in place") && reason.contains("held back below wait"),
        "{reason}"
    );
    assert!(world.records(name).iter().all(|r| r.kind == "TXT"));

    // Once Firebase lists the record, with the value it asks for, the A record goes ahead,
    // after that TXT record.
    world.hosting.no_certificate = false;
    let (steps, held_back, _) = world.run(name, DomainAction::ApplyDns, T0 + 180);
    assert!(held_back.is_empty(), "{held_back:?}");
    let created: Vec<(String, String)> = steps
        .iter()
        .filter_map(|s| match s {
            DomainStep::Dns {
                change: DnsChange::Create { record },
            } => Some((record.kind.clone(), record.content.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        created,
        [
            ("TXT".to_owned(), "fake-acme-challenge".to_owned()),
            ("A".to_owned(), FIREBASE_A.to_owned()),
        ]
    );
}

#[test]
fn a_sites_own_default_domain_is_refused_with_nothing_to_bind() {
    let world = World::new();
    for domain in [
        format!("{PROJECT}.web.app"),
        format!("{PROJECT}-preview.firebaseapp.com"),
    ] {
        let err = block_on(show_domain(
            world.ports(),
            &request(&domain, DomainAction::Print),
            &world.store,
            at(T0),
        ))
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(err, DomainError::DefaultDomain { .. }), "{err:?}");
        assert!(err.to_string().contains("nothing to bind"), "{err}");
        let err = block_on(plan_domain(
            world.ports(),
            &request(&domain, DomainAction::ApplyDns),
            &world.store,
            at(T0),
        ))
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(err, DomainError::DefaultDomain { .. }), "{err:?}");
    }
    assert!(world.store.is_empty());
    assert!(world.hosting.inner.calls().is_empty(), "no Hosting call");
    assert!(world.dns.inner.calls().is_empty(), "no Cloudflare call");
}

#[test]
fn a_binding_made_on_another_site_between_plan_and_apply_makes_the_plan_stale() {
    let world = World::new();
    with_preview_site(&world);
    let name = "blog.example.com";
    let DomainShown::Create {
        plan: DomainPlan::Planned { spec, stored, .. },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain");
    };
    assert_eq!(spec.site.as_deref(), Some(PROJECT));
    block_on(
        world
            .hosting
            .inner
            .create_custom_domain(&preview_site(), name),
    )
    .expect("bound elsewhere");
    world.hosting.inner.clear_calls();
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(
        !world
            .hosting
            .inner
            .calls()
            .iter()
            .any(|c| matches!(c, HostingCall::CreateCustomDomain { .. })),
        "nothing created"
    );
}

#[test]
fn a_new_domain_with_cutover_is_sent_to_apply_dns_first() {
    let world = World::new();
    let name = "example.com";
    let DomainPlan::Planned { spec, notes, .. } = world.plan(name, DomainAction::Cutover, T0)
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.steps, [DomainStep::CreateCustomDomain]);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("run `zcd domain example.com --apply-dns`")
                && n.contains("Run `--cutover` once")),
        "{notes:?}"
    );
    let (_, _, applied) = world.run(name, DomainAction::Cutover, T0 + 10);
    assert!(
        applied.pending[0].starts_with("run `zcd domain example.com --apply-dns` next")
            && applied.pending[0].contains("`zcd domain example.com --cutover` once"),
        "{:?}",
        applied.pending
    );
}

// ---------------------------------------------------------------------------------------------
// A custom domain deleted in the Firebase console
// ---------------------------------------------------------------------------------------------

/// `deleteTime` and `expireTime` of a deleted custom domain (the live format).
const DELETED_AT: &str = "2026-11-28T20:15:18.877738403Z";
const PURGE_AT: &str = "2026-12-28T20:15:18.877738403Z";

impl World {
    /// A custom domain created on `site`, then deleted the way the Firebase console does it.
    fn deleted_on(&self, site: &SiteId, domain: &str) {
        block_on(self.hosting.inner.create_custom_domain(site, domain)).expect("created");
        self.delete_on(site, domain, DELETED_AT);
    }

    /// Deletes the custom domain the way the Firebase console does it: Firebase still returns
    /// it, with its old states and records. No call is left in the fakes' records or the log.
    fn delete_on(&self, site: &SiteId, domain: &str, deleted_at: &str) {
        self.hosting
            .inner
            .simulate_custom_domain_delete(site, domain, deleted_at, PURGE_AT);
        self.hosting.inner.clear_calls();
        self.take_log();
    }

    /// How often `customDomains.create` was called.
    fn creates(&self) -> usize {
        self.hosting
            .inner
            .calls()
            .iter()
            .filter(|c| matches!(c, HostingCall::CreateCustomDomain { .. }))
            .count()
    }
}

#[test]
fn the_default_mode_creates_a_deleted_domain_anew_and_never_calls_cloudflare() {
    let world = World::new();
    let name = "blog.example.com";
    world.deleted_on(&site(), name);
    let DomainShown::Create {
        site,
        deleted: Some(deleted),
        plan:
            DomainPlan::Planned {
                spec,
                notes,
                stored,
            },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain anew");
    };
    // The deleted domain binds nothing: the site is chosen as for a new domain.
    assert_eq!(site.id, self::site());
    assert!(
        site.how.contains("is not bound to any site yet"),
        "{}",
        site.how
    );
    assert_eq!(deleted.deleted_at.as_deref(), Some(DELETED_AT));
    assert_eq!(spec.steps, [DomainStep::CreateCustomDomain]);
    assert_eq!(spec.zone, None, "nothing for Cloudflare");
    assert!(
        notes.iter().any(|n| n.contains(&format!(
            "The earlier custom domain {name} was deleted at {DELETED_AT} and serves nothing \
             (Firebase keeps it until it purges it at {PURGE_AT}), so this plan creates it anew; \
             it writes no DNS record"
        ))),
        "{notes:?}"
    );
    assert_eq!(world.creates(), 0, "the default mode only plans");

    // `zcd apply` builds no Cloudflare adapter for it.
    let ports = DomainPorts {
        dns: None,
        ..world.ports()
    };
    let applied = block_on(apply_domain(
        ports,
        &world.store,
        &stored.id,
        None,
        at(T0 + 30),
    ))
    .expect("created");
    assert_eq!(world.creates(), 1);
    // A fresh domain, as for a new name: one short wait for its certificate record.
    assert_eq!(world.pause.pauses(), [CERT_PREPARING_PAUSE]);
    let created = applied.created.expect("the created domain is reported");
    assert_eq!(created.deleted_at, None);
    assert_eq!(created.required_records.len(), 2, "{created:?}");
    assert_eq!(applied.warnings, [CERT_DELAY.to_owned()]);
    assert!(world.dns.inner.calls().is_empty(), "zero Cloudflare calls");

    // Live now: the default mode prints its records.
    let DomainShown::Records(records) = world.show(name, T0 + 60) else {
        panic!("expected the records");
    };
    assert_eq!(records.existing.deleted_at, None);
    assert!(world.store.is_empty());
}

#[test]
fn apply_dns_and_cutover_on_a_deleted_domain_only_create_it_anew_then_plan_the_records() {
    let world = World::new();
    let name = "blog.example.com";
    world.deleted_on(&site(), name);

    // --cutover: only the create, and the next step is --apply-dns.
    let DomainPlan::Planned { spec, notes, .. } = world.plan(name, DomainAction::Cutover, T0)
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.steps, [DomainStep::CreateCustomDomain]);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("so this plan only creates it anew")
                && n.contains(&format!("run `zcd domain {name} --apply-dns`"))),
        "{notes:?}"
    );

    // --apply-dns: only the create. The deleted domain's old records plan no DNS write and no
    // refresh after HOST_ACTIVE.
    let DomainPlan::Planned {
        spec,
        notes,
        stored,
    } = world.plan(name, DomainAction::ApplyDns, T0)
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.steps, [DomainStep::CreateCustomDomain]);
    assert!(spec.held_back.is_empty(), "{:?}", spec.held_back);
    assert!(
        notes.iter().any(
            |n| n.contains("only creates it anew and writes nothing to Cloudflare")
                && n.contains(&format!("Run `zcd domain {name} --apply-dns` again"))
        ),
        "{notes:?}"
    );
    world.take_log();
    let applied = world.apply(&stored.id, T0 + 30).expect("created");
    assert_eq!(
        world.take_log(),
        [format!("hosting create custom domain {name}")]
    );
    assert!(
        world.dns.inner.records(&zone()).is_empty(),
        "nothing in DNS"
    );
    assert!(
        applied.pending[0].contains(&format!("run `zcd domain {name} --apply-dns` again")),
        "{:?}",
        applied.pending
    );

    // Created anew: the next --apply-dns plans the records, as for any live domain.
    let (steps, held_back, _) = world.run(name, DomainAction::ApplyDns, T0 + 60);
    assert!(held_back.is_empty(), "{held_back:?}");
    assert!(matches!(steps[0], DomainStep::Backup { .. }), "{steps:?}");
    let cname = format!("{PROJECT}.web.app");
    assert_eq!(
        world.take_log(),
        [
            "backup".to_owned(),
            format!("dns create TXT _acme-challenge.{name} fake-acme-challenge"),
            format!("dns create CNAME {name} {cname}"),
            format!("hosting get custom domain {HOST_ACTIVE}"),
            "hosting create version".to_owned(),
            "hosting release".to_owned(),
        ]
    );
}

#[test]
fn a_domain_deleted_on_another_site_binds_nothing() {
    let world = World::new();
    with_preview_site(&world);
    let name = "blog.example.com";
    world.deleted_on(&preview_site(), name);
    let DomainShown::Create {
        site: chosen,
        deleted,
        plan: DomainPlan::Planned { spec, .. },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain");
    };
    assert_eq!(chosen.id, site(), "{}", chosen.how);
    assert_eq!(spec.site.as_deref(), Some(PROJECT));
    assert_eq!(deleted, None, "no deleted domain on the chosen site");
    assert_eq!(spec.steps, [DomainStep::CreateCustomDomain]);
}

#[test]
fn a_domain_deleted_or_created_anew_between_plan_and_apply_makes_the_plan_stale() {
    // Deleted after the plan that writes its records.
    let world = World::new();
    let name = "blog.example.com";
    world.create(name, T0);
    let DomainPlan::Planned { spec, stored, .. } =
        world.plan(name, DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    assert!(
        spec.steps
            .iter()
            .any(|s| matches!(s, DomainStep::Dns { .. })),
        "{:?}",
        spec.steps
    );
    world.delete_on(&site(), name, DELETED_AT);
    let err = world.apply(&stored.id, T0 + 90).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.take_log().is_empty(), "nothing written");
    assert!(world.dns.inner.records(&zone()).is_empty());

    // Created anew by someone else after the plan that creates it anew.
    let world = World::new();
    world.deleted_on(&site(), name);
    let DomainShown::Create {
        plan: DomainPlan::Planned { stored, .. },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain anew");
    };
    block_on(world.hosting.inner.create_custom_domain(&site(), name)).expect("created elsewhere");
    world.hosting.inner.clear_calls();
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert_eq!(world.creates(), 0, "nothing created");

    // Created anew and deleted again after the plan: only the delete time differs, and that
    // alone makes the plan stale.
    let world = World::new();
    world.deleted_on(&site(), name);
    let DomainShown::Create {
        plan: DomainPlan::Planned { stored, .. },
        ..
    } = world.show(name, T0)
    else {
        panic!("expected the plan that creates the custom domain anew");
    };
    world.deleted_on(&site(), name);
    world.delete_on(&site(), name, "2026-11-29T08:00:00Z");
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert_eq!(world.creates(), 0, "nothing created");
}

// ---------------------------------------------------------------------------------------------
// Records Firebase finds in DNS already; re-runs on a complete domain
// ---------------------------------------------------------------------------------------------

/// `_acme-challenge.<name>`.
fn acme(name: &str) -> String {
    format!("_acme-challenge.{name}")
}

impl World {
    /// The custom domain on the default site, as Hosting reads it now (no call left recorded).
    fn custom_domain(&self, name: &str) -> CustomDomain {
        let found = block_on(self.hosting.inner.get_custom_domain(&site(), name))
            .expect("read")
            .expect("bound");
        self.hosting.inner.clear_calls();
        found
    }

    /// Firebase finds in DNS what the Cloudflare fake holds now.
    fn firebase_sees_dns(&self) {
        let records: Vec<RequiredDnsRecord> = self
            .dns
            .inner
            .records(&zone())
            .iter()
            .map(|r| RequiredDnsRecord {
                name: r.spec.name.clone(),
                kind: r.spec.kind.clone(),
                content: r.spec.content.clone(),
            })
            .collect();
        self.hosting.inner.set_records_in_dns(&records);
    }

    /// Firebase reports these states of the custom domain from now on.
    fn set_states(&self, name: &str, host: &str, cert: &str) {
        let mut domain = self.custom_domain(name);
        domain.host_state = host.into();
        domain.cert_state = cert.into();
        self.hosting.inner.set_custom_domain(&site(), domain);
    }

    /// A subdomain whose records were added by hand: Firebase finds the CNAME and the challenge
    /// TXT in DNS, and reports it `HOST_ACTIVE` and `CERT_ACTIVE`. zcd never refreshed its CDN.
    fn completed_by_hand(&self, name: &str) {
        self.create(name, T0);
        self.seed(
            name,
            DnsRecordKind::Cname,
            &format!("{PROJECT}.web.app"),
            1,
            false,
        );
        self.seed(
            &acme(name),
            DnsRecordKind::Txt,
            "fake-acme-challenge",
            1,
            false,
        );
        self.firebase_sees_dns();
        self.set_states(name, HOST_ACTIVE, "CERT_ACTIVE");
        self.take_log();
    }

    /// A new Hosting version released on the default site with `message`, as another command
    /// or another run makes it (no call left recorded).
    fn republish(&self, message: Option<&str>) {
        block_on(republish(&self.hosting.inner, &site(), message))
            .expect("republished")
            .expect("a live version");
        self.hosting.inner.clear_calls();
    }

    /// How many backups were taken.
    fn backups_taken(&self) -> usize {
        self.backups.saved.lock().expect("backups").len()
    }

    /// The local DNS backups of `name`, as the refresh release names them.
    fn local_backups(&self, name: &str) -> Option<LocalBackups> {
        LocalBackups::of(&self.backups.parsed(name))
    }

    /// The log without the reads of a `HOST_ACTIVE` domain (every plan reads it when it already
    /// is): only what was written.
    fn writes(&self) -> Vec<String> {
        self.take_log()
            .into_iter()
            .filter(|entry| !entry.starts_with("hosting get"))
            .collect()
    }

    /// `true` when `--apply-dns` plans exactly the refresh (no backup, no DNS write); `false`
    /// for 0 changes.
    fn plans_only_the_refresh(&self, name: &str, at_s: u64) -> bool {
        match self.plan(name, DomainAction::ApplyDns, at_s) {
            DomainPlan::Planned { spec, .. } => {
                assert_eq!(spec.steps, [DomainStep::RefreshAfterHostActive]);
                true
            }
            DomainPlan::Nothing { .. } => false,
        }
    }
}

#[test]
fn a_challenge_record_counts_as_listed_once_firebase_asks_for_it_missing_or_in_dns() {
    let challenge = RequiredDnsRecord {
        name: acme("example.com"),
        kind: DnsRecordKind::Txt,
        content: "tok".into(),
    };
    let domain = |required: Vec<RequiredDnsRecord>, present: Vec<RequiredDnsRecord>| CustomDomain {
        domain: "example.com".into(),
        host_state: "HOST_UNHOSTED".into(),
        ownership_state: "OWNERSHIP_MISSING".into(),
        cert_state: "CERT_VALIDATING".into(),
        required_records: required,
        present_records: present,
        updated_at: None,
        deleted_at: None,
        purge_at: None,
    };
    assert!(certificate_record_listed(
        "example.com",
        &domain(vec![challenge.clone()], Vec::new())
    ));
    assert!(certificate_record_listed(
        "example.com",
        &domain(Vec::new(), vec![challenge])
    ));
    // Not asked for yet: nothing to go on.
    assert!(!certificate_record_listed(
        "example.com",
        &domain(Vec::new(), Vec::new())
    ));
}

#[test]
fn a_domain_created_anew_while_its_records_are_in_dns_does_not_wait_for_them() {
    let world = World::new();
    let name = "blog.example.com";
    let cname = format!("{PROJECT}.web.app");
    // Left in DNS by the deleted domain, with the values the fresh one asks for.
    world.deleted_on(&site(), name);
    world.seed(name, DnsRecordKind::Cname, &cname, 1, false);
    world.seed(
        &acme(name),
        DnsRecordKind::Txt,
        "fake-acme-challenge",
        1,
        false,
    );
    world.firebase_sees_dns();

    let (steps, _, applied) = world.run(name, DomainAction::ApplyDns, T0);
    assert_eq!(steps, [DomainStep::CreateCustomDomain]);
    // The first read after the create comes before the certificate record, as live; the next
    // one has it, in DNS already. No 30 s wait, no "missing" message.
    assert_eq!(world.pause.pauses(), [CERT_PREPARING_PAUSE]);
    let created = applied.created.expect("the created domain is reported");
    assert!(
        created.required_records.is_empty(),
        "{:?}",
        created.required_records
    );
    let mut present: Vec<(String, DnsRecordKind)> = created
        .present_records
        .iter()
        .map(|r| (r.name.clone(), r.kind.clone()))
        .collect();
    present.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        present,
        [
            (acme(name), DnsRecordKind::Txt),
            (name.to_owned(), DnsRecordKind::Cname)
        ]
    );
    assert_eq!(applied.pending.len(), 1, "{:?}", applied.pending);
    assert!(
        applied.pending[0].starts_with(&format!("run `zcd domain {name} --apply-dns` again"))
            && !applied.pending[0].contains("is missing"),
        "{:?}",
        applied.pending
    );

    // Nothing to write: the next run plans only the refresh, without a backup.
    assert!(world.plans_only_the_refresh(name, T0 + 60));
    assert_eq!(world.backups_taken(), 0);
}

#[test]
fn an_old_challenge_record_of_a_deleted_domain_gets_the_new_value_next_to_it() {
    let world = World::new();
    let name = "blog.example.com";
    let cname = format!("{PROJECT}.web.app");
    // The deleted domain's challenge value is still in DNS; the fresh domain asks for another.
    world.deleted_on(&site(), name);
    world.seed(name, DnsRecordKind::Cname, &cname, 1, false);
    world.seed(&acme(name), DnsRecordKind::Txt, "old-challenge", 1, false);
    world.firebase_sees_dns();

    let (_, _, applied) = world.run(name, DomainAction::ApplyDns, T0);
    let created = applied.created.expect("Firebase asks for the new value");
    assert_eq!(
        created.required_records,
        [RequiredDnsRecord {
            name: acme(name),
            kind: DnsRecordKind::Txt,
            content: "fake-acme-challenge".into(),
        }]
    );

    // TXT records are only ever added: the new value goes next to the old one, the CNAME stays.
    // The plan says that the old value stays and may be removed by hand.
    let old_value_note = |notes: &[String]| {
        notes
            .iter()
            .filter(|n| {
                n.starts_with(&format!("TXT {} old-challenge stays", acme(name)))
                    && n.contains("harmless")
                    && n.contains("remove it by hand")
            })
            .count()
    };
    let DomainPlan::Planned {
        spec,
        notes,
        stored,
    } = world.plan(name, DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    assert_eq!(old_value_note(&notes), 1, "{notes:?}");
    assert!(spec.held_back.is_empty(), "{:?}", spec.held_back);
    assert!(
        matches!(spec.steps[0], DomainStep::Backup { .. }),
        "{:?}",
        spec.steps
    );
    assert!(
        matches!(spec.steps.last(), Some(DomainStep::RefreshAfterHostActive)),
        "{:?}",
        spec.steps
    );
    world.take_log();
    world.apply(&stored.id, T0 + 90).expect("applied");
    assert_eq!(
        world.writes(),
        [
            "backup".to_owned(),
            format!("dns create TXT {} fake-acme-challenge", acme(name)),
        ]
    );
    assert_eq!(
        world.records(&acme(name)),
        [
            rec(&acme(name), "TXT", "fake-acme-challenge", 1, false),
            rec(&acme(name), "TXT", "old-challenge", 1, false),
        ]
    );
    assert_eq!(world.records(name), [rec(name, "CNAME", &cname, 1, false)]);

    // Firebase finds the new value in DNS and reports HOST_ACTIVE (the CNAME was in DNS before,
    // so the fake did not report it during that apply): once the CDN is refreshed, 0 changes,
    // and the note stays, once, for the old value only.
    world.firebase_sees_dns();
    world.set_states(name, HOST_ACTIVE, "CERT_ACTIVE");
    let (steps, _, _) = world.run(name, DomainAction::ApplyDns, T0 + 120);
    assert_eq!(steps, [DomainStep::RefreshAfterHostActive]);
    let DomainPlan::Nothing { notes, .. } = world.plan(name, DomainAction::ApplyDns, T0 + 200)
    else {
        panic!("expected 0 changes");
    };
    assert_eq!(old_value_note(&notes), 1, "{notes:?}");
    assert!(
        !notes
            .iter()
            .any(|n| n.contains("fake-acme-challenge stays")),
        "{notes:?}"
    );
}

#[test]
fn a_complete_domain_plans_zero_changes_once_its_cdn_was_refreshed() {
    let world = World::new();
    let name = "blog.example.com";
    world.create(name, T0);
    let (steps, _, applied) = world.run(name, DomainAction::ApplyDns, T0 + 60);
    assert!(
        matches!(steps.last(), Some(DomainStep::RefreshAfterHostActive)),
        "{steps:?}"
    );
    assert!(applied.pending.is_empty(), "{:?}", applied.pending);
    // The new version's release names the custom domain it refreshed, and the local DNS
    // backups including the one this run took before its writes (taken at the apply).
    let updated_at = world
        .custom_domain(name)
        .updated_at
        .expect("Firebase gives updateTime");
    let release = world
        .hosting
        .inner
        .releases(&site())
        .last()
        .cloned()
        .expect("release");
    assert_eq!(
        world.local_backups(name),
        Some(LocalBackups {
            count: 1,
            newest: T0 + 90
        })
    );
    assert_eq!(
        release.message.as_deref(),
        Some(refresh_message(name, &updated_at, world.local_backups(name)).as_str())
    );

    // Firebase finds every record in DNS now, and the certificate is active.
    world.firebase_sees_dns();
    world.set_states(name, HOST_ACTIVE, "CERT_ACTIVE");
    world.take_log();
    for action in [DomainAction::ApplyDns, DomainAction::Cutover] {
        let DomainPlan::Nothing {
            reason, held_back, ..
        } = world.plan(name, action, T0 + 120)
        else {
            panic!("expected 0 changes for {action:?}");
        };
        assert!(
            reason.contains(&format!("{name} points at Firebase and is {HOST_ACTIVE}"))
                && reason.contains(&release.name),
            "{reason}"
        );
        assert!(held_back.is_empty(), "{held_back:?}");
    }
    assert!(world.store.is_empty(), "no plan stored");
    assert!(world.writes().is_empty(), "nothing written");
    assert_eq!(world.backups_taken(), 1, "no backup without a DNS change");
}

#[test]
fn a_refresh_cut_short_before_host_active_is_planned_again_alone() {
    let mut world = World::new();
    world.hosting.never_active = true;
    let name = "blog.example.com";
    world.create(name, T0);
    let (_, _, applied) = world.run(name, DomainAction::ApplyDns, T0 + 60);
    assert!(
        applied.pending[0].contains(&format!("run `zcd domain {name} --apply-dns` again")),
        "{:?}",
        applied.pending
    );
    let releases = world.hosting.inner.releases(&site()).len();
    world.firebase_sees_dns();

    // Still not HOST_ACTIVE: the refresh is planned again, alone.
    assert!(world.plans_only_the_refresh(name, T0 + 300));

    // HOST_ACTIVE now: the re-run publishes the new version, with no backup and no DNS write.
    world.set_states(name, HOST_ACTIVE, "CERT_VALIDATING");
    world.take_log();
    let (steps, _, applied) = world.run(name, DomainAction::ApplyDns, T0 + 600);
    assert_eq!(steps, [DomainStep::RefreshAfterHostActive]);
    assert_eq!(
        world.writes(),
        ["hosting create version", "hosting release"]
    );
    assert!(applied.pending.is_empty(), "{:?}", applied.pending);
    assert_eq!(world.hosting.inner.releases(&site()).len(), releases + 1);
    assert_eq!(world.backups_taken(), 1);

    // From then on: 0 changes.
    assert!(!world.plans_only_the_refresh(name, T0 + 700));
}

#[test]
fn only_the_refresh_release_of_this_custom_domain_leaves_the_refresh_out() {
    let world = World::new();
    let name = "blog.example.com";
    world.completed_by_hand(name);
    let updated_at = world.custom_domain(name).updated_at.expect("updateTime");
    assert!(world.plans_only_the_refresh(name, T0 + 60));

    // A new version released after the create by another command (`zcd route`, `zcd revive`)
    // may still come before HOST_ACTIVE: it does not count.
    world.republish(None);
    assert!(world.plans_only_the_refresh(name, T0 + 60));
    // Nor does the refresh of an earlier custom domain of this name, or of another domain.
    for message in [
        refresh_message(name, "2026-11-01T00:00:00.000000001Z", None),
        refresh_message("shop.example.com", &updated_at, None),
    ] {
        world.republish(Some(&message));
        assert!(world.plans_only_the_refresh(name, T0 + 60), "{message}");
    }

    // Not HOST_ACTIVE: the refresh is planned (it waits), whatever the releases say.
    world.republish(Some(&refresh_message(name, &updated_at, None)));
    world.set_states(name, "HOST_UNHOSTED", "CERT_ACTIVE");
    assert!(world.plans_only_the_refresh(name, T0 + 60));
    // HOST_ACTIVE with the refresh of this domain: 0 changes.
    world.set_states(name, HOST_ACTIVE, "CERT_ACTIVE");
    assert!(!world.plans_only_the_refresh(name, T0 + 60));

    // Created anew: a new updateTime, so the earlier refresh no longer counts.
    world.delete_on(&site(), name, DELETED_AT);
    block_on(world.hosting.inner.create_custom_domain(&site(), name)).expect("created anew");
    world.set_states(name, HOST_ACTIVE, "CERT_ACTIVE");
    assert_ne!(
        world.custom_domain(name).updated_at.as_deref(),
        Some(updated_at.as_str())
    );
    assert!(world.plans_only_the_refresh(name, T0 + 60));
}

#[test]
fn a_refresh_made_between_plan_and_apply_makes_the_plan_stale() {
    let world = World::new();
    let name = "blog.example.com";
    world.completed_by_hand(name);
    let updated_at = world.custom_domain(name).updated_at.expect("updateTime");
    let DomainPlan::Planned { spec, stored, .. } = world.plan(name, DomainAction::ApplyDns, T0)
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.steps, [DomainStep::RefreshAfterHostActive]);
    // Another run published the refresh meanwhile.
    world.republish(Some(&refresh_message(name, &updated_at, None)));
    world.take_log();
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.writes().is_empty(), "nothing written");
}

#[test]
fn a_dns_change_keeps_the_refresh_after_an_earlier_one() {
    let world = World::new();
    let name = "blog.example.com";
    world.completed_by_hand(name);
    let updated_at = world.custom_domain(name).updated_at.expect("updateTime");
    world.republish(Some(&refresh_message(name, &updated_at, None)));
    assert!(!world.plans_only_the_refresh(name, T0 + 60), "0 changes");

    // Someone turned the Cloudflare proxy on for the CNAME: zcd turns it off again, and since
    // the domain may leave HOST_ACTIVE meanwhile, it refreshes once more.
    let cname = world
        .dns
        .inner
        .records(&zone())
        .into_iter()
        .find(|r| r.spec.kind == DnsRecordKind::Cname)
        .expect("CNAME");
    block_on(world.dns.inner.update_record(
        &zone(),
        &cname.id,
        &DnsRecordSpec {
            proxied: true,
            ..cname.spec.clone()
        },
    ))
    .expect("proxied");
    let DomainPlan::Planned { spec, .. } = world.plan(name, DomainAction::ApplyDns, T0 + 120)
    else {
        panic!("expected a plan");
    };
    assert!(
        matches!(spec.steps[0], DomainStep::Backup { .. }),
        "{:?}",
        spec.steps
    );
    assert!(
        matches!(
            &spec.steps[1],
            DomainStep::Dns { change: DnsChange::Update { to, .. } } if !to.proxied
        ),
        "{:?}",
        spec.steps
    );
    assert_eq!(spec.steps.last(), Some(&DomainStep::RefreshAfterHostActive));
}

#[test]
fn a_refresh_made_before_a_rollback_and_a_new_cutover_no_longer_counts() {
    let mut world = World::new();
    let apex = "example.com";
    world.seed(apex, DnsRecordKind::A, COOLIFY, 120, true);
    world.create(apex, T0 - 3600);
    // --apply-dns writes the TXT records and holds the foreign A back.
    world.run(apex, DomainAction::ApplyDns, T0);

    // --cutover: HOST_ACTIVE, and the refresh release names the backups after this run's own.
    let (steps, _, applied) = world.run(apex, DomainAction::Cutover, T0 + 3600);
    assert_eq!(steps.last(), Some(&DomainStep::RefreshAfterHostActive));
    assert!(applied.pending.is_empty(), "{:?}", applied.pending);
    let updated_at = world.custom_domain(apex).updated_at.expect("updateTime");
    let first = world
        .hosting
        .inner
        .releases(&site())
        .last()
        .cloned()
        .expect("release");
    assert_eq!(
        first.message.as_deref(),
        Some(refresh_message(apex, &updated_at, world.local_backups(apex)).as_str())
    );

    // --rollback: the old A is back, and Firebase leaves HOST_ACTIVE (from here on the fake
    // reports only the states the test sets).
    world.run(apex, DomainAction::Rollback, T0 + 7200);
    assert_eq!(
        world
            .records(apex)
            .into_iter()
            .filter(|r| r.kind == "A")
            .collect::<Vec<_>>(),
        [rec(apex, "A", COOLIFY, 120, true)]
    );
    world.hosting.never_active = true;
    world.set_states(apex, "HOST_UNHOSTED", "CERT_ACTIVE");

    // --cutover again: its wait ends before HOST_ACTIVE, so it releases nothing and says to
    // run --apply-dns again.
    let releases = world.hosting.inner.releases(&site()).len();
    let (steps, _, applied) = world.run(apex, DomainAction::Cutover, T0 + 10_800);
    assert_eq!(steps.last(), Some(&DomainStep::RefreshAfterHostActive));
    assert!(
        applied
            .pending
            .iter()
            .any(|p| p.contains(&format!("run `zcd domain {apex} --apply-dns` again"))),
        "{:?}",
        applied.pending
    );
    assert_eq!(world.hosting.inner.releases(&site()).len(), releases);

    // HOST_ACTIVE now, with the same updateTime (it does not move live), and nothing to write.
    // The first refresh came before the rollback and the second cutover: pages requested since
    // may be cached, so --apply-dns plans the refresh, alone.
    world.firebase_sees_dns();
    world.set_states(apex, HOST_ACTIVE, "CERT_ACTIVE");
    assert_eq!(
        world.custom_domain(apex).updated_at.as_deref(),
        Some(updated_at.as_str())
    );
    assert!(world.plans_only_the_refresh(apex, T0 + 11_000));
    let backups = world.backups_taken();
    let (_, _, applied) = world.run(apex, DomainAction::ApplyDns, T0 + 11_050);
    assert!(applied.pending.is_empty(), "{:?}", applied.pending);
    assert_eq!(
        world.backups_taken(),
        backups,
        "no backup without a DNS write"
    );
    let second = world
        .hosting
        .inner
        .releases(&site())
        .last()
        .cloned()
        .expect("release");
    assert_ne!(second.name, first.name);
    assert_eq!(
        second.message.as_deref(),
        Some(refresh_message(apex, &updated_at, world.local_backups(apex)).as_str())
    );

    // From then on: 0 changes, for --apply-dns and --cutover alike.
    world.take_log();
    for action in [DomainAction::ApplyDns, DomainAction::Cutover] {
        let DomainPlan::Nothing { reason, .. } = world.plan(apex, action, T0 + 11_100) else {
            panic!("expected 0 changes for {action:?}");
        };
        assert!(reason.contains(&second.name), "{reason}");
    }
    assert!(world.writes().is_empty(), "nothing written");
}

#[test]
fn a_dns_backup_taken_between_plan_and_apply_makes_the_plan_stale() {
    let world = World::new();
    let name = "blog.example.com";
    world.completed_by_hand(name);
    let DomainPlan::Planned { spec, stored, .. } = world.plan(name, DomainAction::ApplyDns, T0)
    else {
        panic!("expected a plan");
    };
    assert_eq!(spec.steps, [DomainStep::RefreshAfterHostActive]);
    // Another run on this machine backed up the records meanwhile, before writing them.
    let backup = DnsBackup {
        schema: BACKUP_SCHEMA,
        domain: name.into(),
        zone: zone().0,
        taken_at: T0 + 10,
        names: vec![name.into()],
        records: Vec::new(),
    };
    world
        .backups
        .save(
            name,
            &BackupFile {
                name: backup_file_name(T0 + 10, 0),
                bytes: backup.to_bytes().expect("bytes"),
            },
            BackupOrigin::ThisMachine,
        )
        .expect("saved");
    world.take_log();
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.writes().is_empty(), "nothing written");
}

// ---------------------------------------------------------------------------------------------
// DNS backups in the state bucket and on this machine
// ---------------------------------------------------------------------------------------------

/// The state bucket of the test project.
fn bucket() -> String {
    format!("zcd-state-{NUMBER}")
}

/// A backup of `name` taken at `taken_at`, as a file of the given name.
fn backup_file(
    name: &str,
    taken_at: u64,
    records: Vec<zcd_core::domain::ExistingRecord>,
) -> BackupFile {
    let backup = DnsBackup {
        schema: BACKUP_SCHEMA,
        domain: name.into(),
        zone: zone().0,
        taken_at,
        names: vec![name.into()],
        records,
    };
    BackupFile {
        name: backup_file_name(taken_at, 0),
        bytes: backup.to_bytes().expect("bytes"),
    }
}

impl World {
    /// The apex of [`a_foreign_apex_is_held_back_cut_over_and_rolled_back`] after its cutover:
    /// the old A and AAAA records are backed up, in the bucket and on this machine.
    fn cut_over_apex(&self) -> &'static str {
        let apex = "example.com";
        self.seed(apex, DnsRecordKind::A, COOLIFY, 120, true);
        self.seed(apex, DnsRecordKind::Aaaa, "2001:db8::1", 120, true);
        self.create(apex, T0 - 3600);
        self.run(apex, DomainAction::ApplyDns, T0);
        self.run(apex, DomainAction::Cutover, T0 + 3600);
        self.take_log();
        assert_eq!(self.backups_taken(), 2);
        assert_eq!(
            self.objects.dns_backups().len(),
            2,
            "both in the bucket too"
        );
        apex
    }

    /// The A and AAAA records of `name`.
    fn address(&self, name: &str) -> Vec<RecordData> {
        self.records(name)
            .into_iter()
            .filter(|r| r.kind == "A" || r.kind == "AAAA")
            .collect()
    }
}

#[test]
fn every_backup_goes_to_the_bucket_and_this_machine_with_the_same_name_and_bytes() {
    let world = World::new();
    let apex = world.cut_over_apex();
    let local: Vec<(String, Vec<u8>)> = world
        .backups
        .list(apex)
        .expect("local")
        .into_iter()
        .map(|(file, _, _)| (format!("dns-backups/{apex}/{}", file.name), file.bytes))
        .collect();
    let mut local = local;
    local.sort();
    assert_eq!(world.objects.dns_backups(), local);
    // Create only: every write of a backup object asks for an object that does not exist.
    assert!(
        world.objects.calls().iter().all(|call| match call {
            zcd_testkit::StateCall::Write {
                object,
                precondition,
                ..
            } => {
                !object.object.starts_with("dns-backups/")
                    || *precondition == WritePrecondition::DoesNotExist
            }
            _ => true,
        }),
        "{:?}",
        world.objects.calls()
    );
}

#[test]
fn a_backup_name_taken_in_the_bucket_moves_on_to_the_next_suffix() {
    let name = "blog.example.com";
    let first = backup_file_name(T0 + 90, 0);
    let second = backup_file_name(T0 + 90, 1);
    let local_names = |world: &World| -> Vec<String> {
        world
            .backups
            .list(name)
            .expect("local")
            .into_iter()
            .map(|(file, _, _)| file.name)
            .collect()
    };

    // Another machine writes a backup under the first name after this apply listed the bucket:
    // the create-only write gets a real 412 and moves on, the other backup stays as it was.
    let world = World::new();
    world.create(name, T0);
    let DomainPlan::Planned { stored, .. } = world.plan(name, DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    let taken = zcd_core::domain::backup_object(&bucket(), name, &first);
    let elsewhere = backup_file(name, T0 + 90, Vec::new());
    world.objects.put(&taken, &elsewhere.bytes);
    world
        .objects
        .unlisted
        .lock()
        .expect("unlisted")
        .push(taken.object.clone());
    let applied = world.apply(&stored.id, T0 + 90).expect("applied");
    assert!(
        applied.done[0].contains(&format!("dns-backups/{name}/{second}")),
        "{:?}",
        applied.done
    );
    assert!(
        world.objects.calls().iter().any(|call| matches!(
            call,
            zcd_testkit::StateCall::Write { object, .. } if object == &taken
        )),
        "the first name was tried: {:?}",
        world.objects.calls()
    );
    assert_eq!(
        world.objects.object(&taken).expect("kept").bytes,
        elsewhere.bytes,
        "the other machine's backup is not replaced"
    );
    assert_eq!(
        local_names(&world),
        std::slice::from_ref(&second),
        "the same name here"
    );

    // The same when the 412 comes from a write that raced this one.
    let world = World::new();
    world.create(name, T0);
    let DomainPlan::Planned { stored, .. } = world.plan(name, DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    world.objects.fail_next(
        |call| {
            matches!(call, zcd_testkit::StateCall::Write { object, .. }
                if object.object.starts_with("dns-backups/"))
        },
        PortError::Conflict {
            resource: "taken".into(),
        },
    );
    let applied = world.apply(&stored.id, T0 + 90).expect("applied");
    assert!(
        applied.done[0].contains(&format!("dns-backups/{name}/{second}")),
        "{:?}",
        applied.done
    );
    assert_eq!(
        local_names(&world),
        [second],
        "the same name on this machine"
    );
}

#[test]
fn a_failed_bucket_write_of_the_backup_writes_no_dns_record() {
    let world = World::new();
    let name = "blog.example.com";
    world.create(name, T0);
    let DomainPlan::Planned { stored, .. } = world.plan(name, DomainAction::ApplyDns, T0 + 60)
    else {
        panic!("expected a plan");
    };
    world.objects.fail_next(
        |call| {
            matches!(call, zcd_testkit::StateCall::Write { object, .. }
                if object.object.starts_with("dns-backups/"))
        },
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    world.take_log();
    let err = world.apply(&stored.id, T0 + 90).expect_err("failed");
    let DomainError::StepFailed { step, source, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(step.starts_with("back up every DNS record"), "{step}");
    assert!(
        matches!(**source, DomainError::BackupWrite { .. }),
        "{source:?}"
    );
    assert!(world.writes().is_empty(), "no DNS write, no local backup");
    assert_eq!(world.backups_taken(), 0);
    assert!(world.objects.dns_backups().is_empty());
}

#[test]
fn a_rollback_while_billing_is_unlinked_uses_the_backups_on_this_machine() {
    let world = World::new();
    let apex = world.cut_over_apex();
    world.objects.billing_disabled.store(true, Ordering::SeqCst);
    let DomainPlan::Planned {
        spec,
        notes,
        stored,
    } = world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert!(
        notes
            .iter()
            .any(|note| note.contains("the state bucket could not be read")
                && note.contains("billing account for the owning project is disabled")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|note| note.contains(&format!(
            "backup memory/{apex}/{}; the state bucket was not read",
            backup_file_name(T0 + 3630, 0)
        ))),
        "the plan says where the backup comes from: {notes:?}"
    );
    assert!(
        spec.describe(&spec.steps[0])
            .contains("local file, and the state bucket when it can be read"),
        "{}",
        spec.describe(&spec.steps[0])
    );
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    assert!(
        applied.done[0].contains("kept locally only"),
        "{:?}",
        applied.done
    );
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("is kept locally only")),
        "{:?}",
        applied.warnings
    );
    assert_eq!(
        world.address(apex),
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ]
    );
    assert_eq!(
        world.backups_taken(),
        3,
        "the rollback's own backup, on this machine"
    );
    assert_eq!(
        world.objects.dns_backups().len(),
        2,
        "nothing reached the bucket"
    );

    // Billing is back: the next --apply-dns copies that backup to the bucket first.
    world
        .objects
        .billing_disabled
        .store(false, Ordering::SeqCst);
    let DomainPlan::Planned { spec, .. } = world.plan(apex, DomainAction::ApplyDns, T0 + 7300)
    else {
        panic!("expected a plan");
    };
    assert_eq!(
        spec.steps[0],
        DomainStep::UploadBackups {
            names: vec![backup_file_name(T0 + 7230, 0)]
        }
    );
}

#[test]
fn a_rollback_without_backups_on_this_machine_or_a_readable_bucket_says_to_wait() {
    let world = World::new();
    let apex = world.cut_over_apex();
    world.backups.saved.lock().expect("backups").clear();
    world.objects.billing_disabled.store(true, Ordering::SeqCst);
    let err = block_on(plan_domain(
        world.ports(),
        &request(apex, DomainAction::Rollback),
        &world.store,
        at(T0 + 7200),
    ))
    .map(|_| ())
    .expect_err("no backup");
    let text = err.to_string();
    assert!(
        matches!(
            err,
            DomainError::NoBackup {
                unread: Some(_),
                ..
            }
        ),
        "{err:?}"
    );
    assert!(text.contains("zcd revive"), "{text}");
}

#[test]
fn a_rollback_on_another_machine_takes_the_backup_from_the_bucket_and_keeps_a_copy() {
    let world = World::new();
    let apex = world.cut_over_apex();
    // Another machine: none of the backups is here.
    world.backups.saved.lock().expect("backups").clear();
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    let chosen = backup_file_name(T0 + 3630, 0);
    // The plan already keeps copies here, apart from the backups taken here, and says so.
    assert_eq!(
        world.backups.origins(apex),
        [
            (backup_file_name(T0 + 30, 0), BackupOrigin::StateBucket),
            (chosen.clone(), BackupOrigin::StateBucket),
        ]
    );
    assert!(
        notes.iter().any(|note| note.starts_with(&format!(
            "copied 2 DNS backup(s) of {apex} that only the state bucket had to this machine"
        ))),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|note| note.contains(&format!(
            "backup memory/{apex}/from-bucket/{chosen}, copied from the state bucket, which \
             still has it"
        ))),
        "the plan says where the backup comes from: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.starts_with("the backup restored comes from the state bucket")),
        "the plan warns that the bucket's backup is restored: {notes:?}"
    );
    // Billing goes before the apply: the copies are enough.
    world.objects.billing_disabled.store(true, Ordering::SeqCst);
    world.take_log();
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    assert!(
        applied.done[0].starts_with("backed up") && applied.done[0].contains("kept locally only"),
        "{:?}",
        applied.done
    );
    assert!(
        applied.rolled_back,
        "the report says how to go forward again"
    );
    assert_eq!(
        world.address(apex),
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ]
    );
    // Both copies and the rollback's own backup are here.
    assert_eq!(world.backups_taken(), 3);
    assert_eq!(
        world.backups.origins(apex)[2],
        (backup_file_name(T0 + 7230, 0), BackupOrigin::ThisMachine)
    );

    // Later plans still say that the copy came from the bucket.
    let DomainPlan::Nothing { notes, .. } = world.plan(apex, DomainAction::Rollback, T0 + 7300)
    else {
        panic!("expected 0 changes");
    };
    assert!(
        notes.iter().any(|note| note.contains(&format!(
            "backup memory/{apex}/from-bucket/{chosen}, copied from the state bucket; the state \
             bucket was not read"
        ))),
        "{notes:?}"
    );
    // With billing back, only the backup taken here goes to the bucket; the copies are there.
    world
        .objects
        .billing_disabled
        .store(false, Ordering::SeqCst);
    let DomainPlan::Planned { spec, .. } = world.plan(apex, DomainAction::ApplyDns, T0 + 7400)
    else {
        panic!("expected a plan");
    };
    assert_eq!(
        spec.steps[0],
        DomainStep::UploadBackups {
            names: vec![backup_file_name(T0 + 7230, 0)]
        }
    );
}

#[test]
fn backups_only_this_machine_has_are_uploaded_then_the_domain_plans_0_changes() {
    let world = World::new();
    let name = "blog.example.com";
    world.completed_by_hand(name);
    // A backup an earlier version of zcd kept on this machine only, and the refresh release it
    // published, which names that one backup.
    let file = backup_file(name, T0 - 600, Vec::new());
    world
        .backups
        .save(name, &file, BackupOrigin::ThisMachine)
        .expect("saved");
    let updated_at = world.custom_domain(name).updated_at.expect("updateTime");
    let message = refresh_message(name, &updated_at, world.local_backups(name));
    assert!(
        message.ends_with("; 1 local DNS backup(s), the newest taken at 1795198800)"),
        "{message}"
    );
    world.republish(Some(&message));
    world.take_log();

    // The plan only copies it to the bucket: the release still counts (the same backups).
    let DomainPlan::Planned { spec, stored, .. } = world.plan(name, DomainAction::ApplyDns, T0)
    else {
        panic!("expected a plan");
    };
    assert_eq!(
        spec.steps,
        [DomainStep::UploadBackups {
            names: vec![file.name.clone()]
        }]
    );
    let applied = world.apply(&stored.id, T0 + 30).expect("applied");
    assert_eq!(applied.done.len(), 1, "{:?}", applied.done);
    assert!(
        applied.done[0].contains("that only this machine had"),
        "{:?}",
        applied.done
    );
    assert_eq!(
        world.objects.dns_backups(),
        [(
            format!("dns-backups/{name}/{}", file.name),
            file.bytes.clone()
        )]
    );
    assert_eq!(world.backups_taken(), 1, "no second local copy");
    assert!(world.writes().is_empty(), "no DNS or Hosting write");

    // Now 0 changes, with the same marker: one backup, not two.
    assert_eq!(
        refresh_message(name, &updated_at, world.local_backups(name)),
        message
    );
    for action in [DomainAction::ApplyDns, DomainAction::Cutover] {
        let DomainPlan::Nothing { reason, .. } = world.plan(name, action, T0 + 60) else {
            panic!("expected 0 changes for {action:?}");
        };
        assert!(reason.contains("cleared pages cached before"), "{reason}");
    }
    assert!(world.store.is_empty());
}

#[test]
fn a_backup_whose_copies_differ_is_an_error_except_for_a_rollback() {
    let world = World::new();
    let apex = world.cut_over_apex();
    // The bucket copy of the older backup was replaced by other bytes.
    let (object, _) = world.objects.dns_backups()[0].clone();
    let planted = backup_file(apex, T0 + 30, Vec::new());
    world.objects.put(
        &ObjectName {
            bucket: bucket(),
            object: object.clone(),
        },
        &planted.bytes,
    );
    let err = block_on(plan_domain(
        world.ports(),
        &request(apex, DomainAction::ApplyDns),
        &world.store,
        at(T0 + 7200),
    ))
    .map(|_| ())
    .expect_err("conflict");
    let DomainError::BackupConflict {
        local,
        bucket: copy,
    } = &err
    else {
        panic!("{err:?}");
    };
    assert!(local.starts_with(&format!("memory/{apex}/")), "{local}");
    assert_eq!(copy, &format!("gs://{}/{object}", bucket()));
    assert!(err.to_string().contains("zcd does not pick one"), "{err}");

    // A rollback does not even read the bucket's objects of names it has here: the local
    // files count, and the plan says so.
    world.objects.clear_calls();
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert!(
        notes.iter().any(|note| note.contains(&format!(
            "backup memory/{apex}/{}; the state bucket has an object of that name too (not \
             read: the local file counts)",
            backup_file_name(T0 + 3630, 0)
        ))),
        "{notes:?}"
    );
    assert!(
        !world
            .objects
            .calls()
            .iter()
            .any(|call| matches!(call, zcd_testkit::StateCall::Read(name)
                if name.object.starts_with("dns-backups/"))),
        "{:?}",
        world.objects.calls()
    );
    world.apply(&stored.id, T0 + 7230).expect("applied");
    assert_eq!(
        world.address(apex),
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ]
    );
}

/// A backup of `apex` in which it pointed at `address`, taken at `taken_at`, stored as `name`.
fn pointing_at(apex: &str, address: &str, taken_at: u64, name: &str) -> BackupFile {
    let file = backup_file(
        apex,
        taken_at,
        vec![zcd_core::domain::ExistingRecord {
            id: "rec-planted".into(),
            record: rec(apex, "A", address, 120, false),
        }],
    );
    BackupFile {
        name: name.into(),
        bytes: file.bytes,
    }
}

#[test]
fn a_rollback_gives_a_bucket_that_does_not_answer_a_short_time() {
    let world = World::new();
    let apex = world.cut_over_apex();
    let paused = world.pause.pauses().len();
    world.objects.hang.store(true, Ordering::SeqCst);
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert!(
        notes.iter().any(|note| note.contains(
            "the state bucket could not be read (the project and the state bucket did not \
             answer within 10 s)"
        )),
        "{notes:?}"
    );
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    assert!(
        applied.done[0].contains("kept locally only: the project and the state bucket did not"),
        "{:?}",
        applied.done
    );
    assert_eq!(
        world.address(apex),
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ]
    );
    assert_eq!(
        world.pause.pauses().len(),
        paused,
        "a time limit is no pause"
    );

    // Readable at plan time, but the write of the rollback's own backup never answers.
    let world = World::new();
    let apex = world.cut_over_apex();
    let DomainPlan::Planned { stored, .. } = world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    *world.objects.writes_until_hang.lock().expect("writes") = Some(0);
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    assert!(
        applied.done[0].contains(&format!(
            "kept locally only: the state bucket did not answer within {} s",
            zcd_core::reconcile::domain::ROLLBACK_BUCKET_LIMIT.as_secs()
        )),
        "{:?}",
        applied.done
    );
    assert_eq!(world.address(apex)[0], rec(apex, "A", COOLIFY, 120, true));
}

#[test]
fn a_rollback_whose_bucket_write_fails_keeps_its_backup_locally_only() {
    let world = World::new();
    let apex = world.cut_over_apex();
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert!(
        !notes.iter().any(|note| note.contains("could not be read")),
        "the bucket was read: {notes:?}"
    );
    world.objects.fail_next(
        |call| {
            matches!(call, zcd_testkit::StateCall::Write { object, .. }
                if object.object.starts_with("dns-backups/"))
        },
        PortError::Unavailable {
            message: "503 backend error".into(),
        },
    );
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    assert!(
        applied.done[0].contains("kept locally only") && applied.done[0].contains("503"),
        "{:?}",
        applied.done
    );
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("is kept locally only")),
        "{:?}",
        applied.warnings
    );
    assert_eq!(world.address(apex)[0], rec(apex, "A", COOLIFY, 120, true));
    assert_eq!(world.backups_taken(), 3, "the backup is on this machine");
    assert_eq!(world.objects.dns_backups().len(), 2, "not in the bucket");
}

#[test]
fn a_rollback_that_cannot_read_the_project_uses_this_machine() {
    let world = World::new();
    let apex = world.cut_over_apex();
    // The plan, the apply's check of the plan and the apply each read the project once.
    for _ in 0..3 {
        world.projects.fail_next(
            |call| matches!(call, zcd_testkit::ProjectsCall::GetProject(_)),
            PortError::Unavailable {
                message: "502 bad gateway".into(),
            },
        );
    }
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert!(
        notes.iter().any(|note| note.contains(&format!(
            "the state bucket could not be read (cannot read project {PROJECT}"
        ))),
        "{notes:?}"
    );
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    assert!(
        applied.done[0].contains("kept locally only"),
        "{:?}",
        applied.done
    );
    assert_eq!(world.address(apex)[0], rec(apex, "A", COOLIFY, 120, true));
    assert_eq!(
        world.objects.dns_backups().len(),
        2,
        "the bucket was not touched"
    );
}

#[test]
fn backups_from_the_bucket_that_do_not_check_out_are_left_out_with_a_note() {
    let world = World::new();
    let apex = world.cut_over_apex();
    let now = T0 + 7200;
    let attacker = "203.0.113.9";
    // Past the allowed clock skew at plan time and at apply time.
    let future = now + zcd_core::domain::BACKUP_CLOCK_SKEW + 3600;
    let planted = [
        // Not a backup at all.
        BackupFile {
            name: backup_file_name(T0 + 4000, 0),
            bytes: b"{\"not\": \"a backup\"}".to_vec(),
        },
        // A name that does not match the time inside.
        pointing_at(apex, attacker, T0 + 5000, &backup_file_name(T0 + 4500, 0)),
        // From the future: it would be the newest backup.
        pointing_at(apex, attacker, future, &backup_file_name(future, 0)),
        // A backup of another domain.
        BackupFile {
            name: backup_file_name(T0 + 4600, 0),
            bytes: pointing_at("other.example.com", attacker, T0 + 4600, "x").bytes,
        },
    ];
    for file in &planted {
        world.objects.put(
            &zcd_core::domain::backup_object(&bucket(), apex, &file.name),
            &file.bytes,
        );
    }
    // A local copy of the bucket's from the future is left out too.
    let copied_future = pointing_at(apex, attacker, future + 1, &backup_file_name(future + 1, 0));
    world
        .backups
        .save(apex, &copied_future, BackupOrigin::StateBucket)
        .expect("saved");

    let DomainPlan::Planned { notes, stored, .. } = world.plan(apex, DomainAction::Rollback, now)
    else {
        panic!("expected a plan");
    };
    let left_out: Vec<&String> = notes
        .iter()
        .filter(|note| note.contains("from the state bucket is left out"))
        .collect();
    assert_eq!(left_out.len(), 5, "{notes:?}");
    for (file, why) in [
        (&planted[0], "is not a zcd DNS backup"),
        (&planted[1], "which its name does not match"),
        (&planted[2], "after now"),
        (&planted[3], "is a DNS backup of other.example.com"),
        (&copied_future, "after now"),
    ] {
        assert!(
            left_out
                .iter()
                .any(|note| note.contains(&format!("backup {} ", file.name)) && note.contains(why)),
            "{} ({why}): {left_out:?}",
            file.name
        );
    }
    assert!(
        !notes.iter().any(|note| note.contains("could not be read")),
        "the rest of the bucket counts: {notes:?}"
    );
    assert!(
        !notes
            .iter()
            .any(|note| note.starts_with("the backup restored comes from the state bucket")),
        "{notes:?}"
    );
    // Nothing left out was copied here.
    assert_eq!(
        world.backups_taken(),
        3,
        "two own backups and the planted copy"
    );
    world.apply(&stored.id, now + 30).expect("applied");
    assert_eq!(
        world.address(apex),
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ],
        "the backup taken here is restored, not the planted ones"
    );

    // --apply-dns goes on with the same notes instead of failing (the foreign address stays
    // held back, so nothing else to do).
    let DomainPlan::Nothing { notes, .. } = world.plan(apex, DomainAction::ApplyDns, now + 60)
    else {
        panic!("expected 0 changes");
    };
    assert_eq!(
        notes
            .iter()
            .filter(|note| note.contains("from the state bucket is left out"))
            .count(),
        5,
        "{notes:?}"
    );
}

/// The backup objects of `apex` read from the bucket so far.
fn bucket_reads(world: &World) -> usize {
    world
        .objects
        .calls()
        .iter()
        .filter(|call| {
            matches!(call, zcd_testkit::StateCall::Read(name)
                if name.object.starts_with("dns-backups/"))
        })
        .count()
}

#[test]
fn a_rollback_reads_only_the_bucket_backups_this_machine_lacks() {
    let world = World::new();
    let apex = world.cut_over_apex();
    // Many more backups (taken while the domain pointed at Firebase), here and in the bucket.
    for n in 0..40 {
        let taken_at = T0 + 3700 + n;
        let file = pointing_at(apex, FIREBASE_A, taken_at, &backup_file_name(taken_at, 0));
        world
            .backups
            .save(apex, &file, BackupOrigin::ThisMachine)
            .expect("saved");
        world.objects.put(
            &zcd_core::domain::backup_object(&bucket(), apex, &file.name),
            &file.bytes,
        );
    }
    world.objects.clear_calls();
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert_eq!(bucket_reads(&world), 0, "every name is here");
    assert!(
        !notes.iter().any(|note| note.contains("could not be read")),
        "{notes:?}"
    );
    world.apply(&stored.id, T0 + 7230).expect("applied");
    assert_eq!(world.address(apex)[0], rec(apex, "A", COOLIFY, 120, true));

    // Another machine reads them all, a few at a time.
    let other = World::new();
    for (object, bytes) in world.objects.dns_backups() {
        other.objects.put(
            &ObjectName {
                bucket: bucket(),
                object,
            },
            &bytes,
        );
    }
    other.objects.clear_calls();
    let DomainPlan::Planned { notes, .. } = other.plan(apex, DomainAction::Rollback, T0 + 7300)
    else {
        panic!("expected a plan");
    };
    assert_eq!(bucket_reads(&other), world.objects.dns_backups().len());
    assert!(
        notes.iter().any(|note| note.starts_with(&format!(
            "copied {} DNS backup(s) of {apex}",
            world.objects.dns_backups().len()
        ))),
        "{notes:?}"
    );
}

#[test]
fn a_rollback_whose_backup_write_is_cut_off_keeps_the_name_it_tried_last() {
    let world = World::new();
    let apex = world.cut_over_apex();
    let DomainPlan::Planned { stored, .. } = world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    // Another machine took the first name after the listing: a real 412, then the write
    // under the next name never answers (it may have landed).
    let first = zcd_core::domain::backup_object(&bucket(), apex, &backup_file_name(T0 + 7230, 0));
    world
        .objects
        .put(&first, &backup_file(apex, T0 + 7230, Vec::new()).bytes);
    world
        .objects
        .unlisted
        .lock()
        .expect("unlisted")
        .push(first.object.clone());
    *world.objects.writes_until_hang.lock().expect("writes") = Some(1);
    let applied = world.apply(&stored.id, T0 + 7230).expect("applied");
    let second = backup_file_name(T0 + 7230, 1);
    assert!(
        applied.done[0].contains(&format!("memory/{apex}/{second} (kept locally only")),
        "{:?}",
        applied.done
    );
    assert!(
        world
            .backups
            .origins(apex)
            .contains(&(second, BackupOrigin::ThisMachine)),
        "{:?}",
        world.backups.origins(apex)
    );
}

#[test]
fn a_rollback_uses_the_backup_taken_here_over_a_differing_copy_of_the_same_name() {
    let world = World::new();
    let apex = world.cut_over_apex();
    let name = backup_file_name(T0 + 3630, 0);
    let copy = pointing_at(apex, "203.0.113.9", T0 + 3630, &name);
    world
        .backups
        .save(apex, &copy, BackupOrigin::StateBucket)
        .expect("saved");

    // --apply-dns does not pick one.
    let err = block_on(plan_domain(
        world.ports(),
        &request(apex, DomainAction::ApplyDns),
        &world.store,
        at(T0 + 7200),
    ))
    .map(|_| ())
    .expect_err("two local files of one name");
    assert!(
        err.to_string().contains("have the same name but differ"),
        "{err}"
    );

    // A rollback uses the one taken here and says so.
    let DomainPlan::Planned { notes, stored, .. } =
        world.plan(apex, DomainAction::Rollback, T0 + 7200)
    else {
        panic!("expected a plan");
    };
    assert!(
        notes.iter().any(|note| note.contains(&format!(
            "memory/{apex}/from-bucket/{name} differs from memory/{apex}/{name}, taken on this \
             machine, which counts"
        ))),
        "{notes:?}"
    );
    world.apply(&stored.id, T0 + 7230).expect("applied");
    assert_eq!(
        world.address(apex),
        [
            rec(apex, "A", COOLIFY, 120, true),
            rec(apex, "AAAA", "2001:db8::1", 120, true),
        ]
    );
}
