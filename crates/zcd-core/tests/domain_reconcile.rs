//! `zcd domain` on in-memory fakes.
//!
//! Cloudflare, Hosting and the backup store write into one shared log, so the tests can check
//! the order of steps across all three: `customDomains.create` alone in the first plan (Firebase
//! lists the records only once the domain exists), then backup first, TXT before the address
//! records, the new Hosting version only after `HOST_ACTIVE`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::domain::{BACKUP_SCHEMA, DnsBackup, DnsBackups, DnsChange, FIREBASE_A, RecordData};
use zcd_core::ks_guard::{EXIT_TRIPPED, killswitch_service};
use zcd_core::ks_state::state_object;
use zcd_core::plan::{ApplyError, PlanId};
use zcd_core::ports::{
    CustomDomain, DnsApi, DnsRecord, DnsRecordKind, DnsRecordSpec, HostingApi, HostingConfig,
    HostingVersion, HostingVersionInfo, Ingress, Labels, PortError, Project, ProjectId,
    ProjectNumber, ProjectState, Release, RequiredDnsRecord, Rewrite, RewriteTarget, Service, Site,
    SiteId, UrlPattern, VersionName, ZoneId,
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

/// In-memory backups that log each save.
struct Backups {
    saved: Mutex<Vec<DnsBackup>>,
    log: Log,
}

impl DnsBackups for Backups {
    fn save(&self, backup: &DnsBackup) -> std::io::Result<String> {
        push(&self.log, "backup".into());
        let mut saved = self.saved.lock().expect("backups");
        saved.push(backup.clone());
        Ok(format!("memory/{}/{}.json", backup.domain, saved.len()))
    }
    fn list(&self, domain: &str) -> std::io::Result<Vec<DnsBackup>> {
        Ok(self
            .saved
            .lock()
            .expect("backups")
            .iter()
            .filter(|b| b.domain == domain)
            .cloned()
            .collect())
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

struct World {
    projects: FakeProjects,
    objects: FakeStateStore,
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
            objects,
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

    // Rollback while the kill switch is tripped: no Google Cloud call, the old records return.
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
        "rollback reads no Google Cloud"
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
        LocalBackups::of(&self.backups.list(name).expect("backups"))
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
    world
        .backups
        .save(&DnsBackup {
            schema: BACKUP_SCHEMA,
            domain: name.into(),
            zone: zone().0,
            taken_at: T0 + 10,
            names: vec![name.into()],
            records: Vec::new(),
        })
        .expect("saved");
    world.take_log();
    let err = world.apply(&stored.id, T0 + 30).expect_err("stale");
    assert!(
        matches!(err, DomainError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.writes().is_empty(), "nothing written");
}
