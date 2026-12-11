//! `zcd domain` and the domain branch
//! of `zcd apply`.
//!
//! * `zcd domain <domain>` never builds the Cloudflare adapter, so no token is needed and no
//!   Cloudflare request can happen. For a bound domain it prints the records Firebase asks for,
//!   for any registrar. For a new one it prints a plan that only creates the custom domain
//!   (Firebase lists the records only once it exists); its apply prints the records. A deleted
//!   custom domain that Firebase still returns counts as absent: the plan creates it anew.
//! * `--apply-dns`, `--cutover`, `--rollback` print a plan with its id;
//!   `zcd apply <plan-id>` (with the plugin, Claude Code asks first) executes it. They need `CLOUDFLARE_API_TOKEN` in the terminal
//!   (never in CI); the token is never printed.
//! * DNS backups are JSON files in the state bucket (`dns-backups/<domain>/`) and in
//!   `$XDG_STATE_HOME/zcd/dns-backups/<domain>/`, with the same names and bytes. The local copy
//!   stays, so a rollback works while billing is unlinked and the bucket cannot be read. Copies
//!   of backups that only the bucket had go to `<domain>/from-bucket/`, apart from the backups
//!   taken on this machine.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::domain::{
    BackupFile, BackupOrigin, DnsBackups, check_backup_domain, is_backup_file_name, parse_domain,
    purpose,
};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore, StoredPlan, default_plan_dir};
use zcd_core::ports::{
    CustomDomain, DnsApi, DnsRecordKind, HostingApi, PortError, ProjectId, ProjectsApi,
    RequiredDnsRecord, RunApi, StateStore,
};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::domain::{
    DomainAction, DomainApplied, DomainError, DomainPlan, DomainPorts, DomainRecords,
    DomainRequest, DomainShown, DomainSpec, apply_domain, plan_domain, purge_time, show_domain,
};
use zcd_core::reconcile::route::SiteChoice;
use zcd_ext::CloudflareDns;
use zcd_gcp::{HostingRest, NetworkPolicy, ProjectsRest, RunRest, StorageRest};

use crate::commands::route::project_client;
use crate::pause::TokioPause;

/// Every adapter `zcd domain` needs, owned.
pub struct DomainApis {
    pub projects: Arc<dyn ProjectsApi>,
    pub objects: Arc<dyn StateStore>,
    pub run: Arc<dyn RunApi>,
    pub hosting: Arc<dyn HostingApi>,
    /// `None` when printing: no Cloudflare adapter exists then.
    pub dns: Option<Arc<dyn DnsApi>>,
    pub backups: Arc<dyn DnsBackups>,
    pub pause: Arc<dyn Pause>,
}

impl DomainApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> DomainPorts<'_> {
        DomainPorts {
            projects: &*self.projects,
            objects: &*self.objects,
            run: &*self.run,
            hosting: &*self.hosting,
            dns: self.dns.as_deref(),
            backups: &*self.backups,
            pause: &*self.pause,
        }
    }
}

/// Real adapters for `project`. The Cloudflare adapter (and with it the token) only when
/// `with_dns`.
pub fn google_apis(
    network: NetworkPolicy,
    project: &ProjectId,
    with_dns: bool,
) -> Result<DomainApis, String> {
    let client = project_client(network, project).map_err(|err| err.to_string())?;
    let dns: Option<Arc<dyn DnsApi>> = if with_dns {
        Some(Arc::new(
            CloudflareDns::from_env().map_err(|err: PortError| err.to_string())?,
        ))
    } else {
        None
    };
    let backups = DirDnsBackups::from_env().ok_or_else(|| {
        "cannot find a directory for DNS backups: set HOME or an absolute XDG_STATE_HOME".to_owned()
    })?;
    Ok(DomainApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        objects: Arc::new(StorageRest::new(client.clone())),
        run: Arc::new(RunRest::new(client.clone())),
        hosting: Arc::new(HostingRest::new(client, project.clone())),
        dns,
        backups: Arc::new(backups),
        pause: Arc::new(TokioPause),
    })
}

/// The domain of `zcd domain`: the argument, else, with `--preview`, `[preview].domain` of
/// `zcd.toml`.
pub fn domain_of(
    explicit: Option<String>,
    preview: bool,
    manifest: &Result<Manifest, String>,
) -> Result<String, String> {
    if let Some(domain) = explicit {
        return Ok(domain);
    }
    if !preview {
        return Err("no domain: pass it, e.g. `zcd domain example.com`".to_owned());
    }
    let manifest = manifest
        .as_ref()
        .map_err(|err| format!("no domain given, and {err}"))?;
    let domain = manifest
        .preview
        .as_ref()
        .and_then(|preview| preview.domain.as_deref())
        .ok_or_else(|| {
            "no domain given, and zcd.toml has no [preview].domain: pass the domain \
             (`zcd domain preview.example.com --preview`) or set [preview].domain"
                .to_owned()
        })?;
    parse_domain(domain)
}

// ---------------------------------------------------------------------------------------------
// Backups on disk
// ---------------------------------------------------------------------------------------------

/// DNS backups as `<root>/<domain>/<taken_at>[-n].json`, the same names and bytes as in the
/// state bucket; copies of the bucket's in `<root>/<domain>/from-bucket/`.
pub struct DirDnsBackups {
    root: PathBuf,
}

impl DirDnsBackups {
    /// Backups under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `$XDG_STATE_HOME/zcd/dns-backups` (or `~/.local/state/zcd/dns-backups`), next to the
    /// plans.
    pub fn from_env() -> Option<Self> {
        let plans = default_plan_dir(
            std::env::var_os("XDG_STATE_HOME").as_deref(),
            zcd_core::store::home_var().as_deref(),
        )?;
        Some(Self::new(plans.parent()?.join("dns-backups")))
    }

    /// The directory of one domain's backups from `origin`. Domains are checked host names;
    /// anything that could leave the root is refused.
    fn dir(&self, domain: &str, origin: BackupOrigin) -> io::Result<PathBuf> {
        check_backup_domain(domain)?;
        let dir = self.root.join(domain);
        Ok(match origin {
            BackupOrigin::ThisMachine => dir,
            BackupOrigin::StateBucket => dir.join(FROM_BUCKET),
        })
    }
}

/// The subdirectory of a domain's backups that holds copies of the state bucket's.
const FROM_BUCKET: &str = "from-bucket";

impl DnsBackups for DirDnsBackups {
    fn save(&self, domain: &str, file: &BackupFile, origin: BackupOrigin) -> io::Result<String> {
        if !is_backup_file_name(&file.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{}` is not the name of a DNS backup", file.name),
            ));
        }
        let dir = self.dir(domain, origin)?;
        fs::create_dir_all(&dir)?;
        let path = dir.join(&file.name);
        // Create only: a backup is never replaced.
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        out.write_all(&file.bytes)?;
        out.sync_all()?;
        Ok(path.display().to_string())
    }

    fn list(&self, domain: &str) -> io::Result<Vec<(BackupFile, String, BackupOrigin)>> {
        let mut files = Vec::new();
        for origin in [BackupOrigin::ThisMachine, BackupOrigin::StateBucket] {
            let dir = self.dir(domain, origin)?;
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            for entry in entries {
                let path = entry?.path();
                let Some(name) = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| is_backup_file_name(name))
                else {
                    continue;
                };
                let name = name.to_owned();
                let bytes = fs::read(&path)?;
                files.push((
                    BackupFile { name, bytes },
                    path.display().to_string(),
                    origin,
                ));
            }
        }
        files.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        Ok(files)
    }
}

// ---------------------------------------------------------------------------------------------
// Texts
// ---------------------------------------------------------------------------------------------

fn kind_label(kind: &DnsRecordKind) -> String {
    zcd_core::domain::kind_text(kind)
}

/// Firebase's records in the order to create them: ownership TXT, ACME TXT, address records.
/// Each comes with `true` when Firebase already finds it in DNS.
fn ordered(found: &CustomDomain) -> Vec<(&RequiredDnsRecord, bool)> {
    let rank = |r: &RequiredDnsRecord| match r.kind {
        DnsRecordKind::Txt if r.name.starts_with("_acme-challenge.") => 1,
        DnsRecordKind::Txt => 0,
        DnsRecordKind::A | DnsRecordKind::Cname => 2,
        _ => 3,
    };
    let mut records: Vec<(&RequiredDnsRecord, bool)> = found
        .required_records
        .iter()
        .map(|r| (r, false))
        .chain(found.present_records.iter().map(|r| (r, true)))
        .collect();
    records.sort_by_key(|(r, _)| rank(r));
    records
}

/// The records Firebase asks for, as a table for any registrar, with the AAAA and CAA rules.
/// Those it already finds in DNS are listed as well, marked as such.
fn render_dns_table(out: &mut String, domain: &str, found: &CustomDomain) {
    let _ = writeln!(
        out,
        "DNS records for any registrar or DNS provider (DNS only, no proxy):"
    );
    let rows: Vec<(String, String, String, String)> = ordered(found)
        .into_iter()
        .map(|(r, in_dns)| {
            (
                kind_label(&r.kind),
                r.name.clone(),
                r.content.clone(),
                if in_dns {
                    format!("already in DNS; {}", purpose(r))
                } else {
                    purpose(r).to_owned()
                },
            )
        })
        .collect();
    if rows.is_empty() {
        let _ = writeln!(out, "  (Firebase asks for no further record)");
    }
    let name_width = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
    let content_width = rows.iter().map(|r| r.2.len()).max().unwrap_or(0);
    for (kind, name, content, why) in &rows {
        let _ = writeln!(
            out,
            "  {kind:<6} {name:<name_width$}  {content:<content_width$}  {why}"
        );
    }
    let _ = writeln!(
        out,
        "  AAAA   {domain}: remove every AAAA record of this name\n  CAA    only if \
         {domain} or a parent already has CAA records: they must allow both letsencrypt.org and \
         pki.goog, e.g. 0 issue \"pki.goog\"\n  Leave every other record of the zone (MX and \
         the like) as it is: Firebase's TXT records go next to them.\n"
    );
}

/// The first lines of the default mode: the domain, its site and project.
fn render_site(out: &mut String, domain: &str, project: &ProjectId, site: &SiteChoice) {
    let _ = writeln!(
        out,
        "zcd domain {domain}: Hosting site {} ({}), project {project}\nsite: {}",
        site.id.0, site.default_url, site.how
    );
}

/// The steps, held-back items and notes of a stored plan, then its id.
fn render_planned(out: &mut String, spec: &DomainSpec, notes: &[String], stored: &StoredPlan) {
    let count = spec.steps.len();
    let _ = writeln!(out, "{count} step{}:", if count == 1 { "" } else { "s" });
    for (index, step) in spec.steps.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(step));
    }
    render_lists(out, &spec.held_back, notes);
    let _ = write!(
        out,
        "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
        stored.id,
        PLAN_TTL_SECS / 60,
        stored.id
    );
}

/// Text of the default mode: the records of a bound domain, or the plan that creates it.
pub fn render_shown(shown: &DomainShown) -> String {
    match shown {
        DomainShown::Records(records) => render_records(records),
        DomainShown::Create {
            project,
            site,
            deleted,
            plan,
            ..
        } => {
            let mut out = String::new();
            match plan {
                DomainPlan::Planned {
                    spec,
                    notes,
                    stored,
                } => {
                    render_site(&mut out, &spec.domain, project, site);
                    let status = match deleted {
                        Some(deleted) => format!(
                            "the earlier one was deleted at {} and serves nothing (Firebase \
                             purges it {}); this plan creates it anew",
                            deleted.deleted_at.as_deref().unwrap_or_default(),
                            purge_time(deleted.purge_at.as_deref())
                        ),
                        None => "not created yet".to_owned(),
                    };
                    let _ = writeln!(out, "Firebase custom domain: {status}.\n");
                    render_planned(&mut out, spec, notes, stored);
                }
                DomainPlan::Nothing { domain, reason, .. } => {
                    let _ = writeln!(out, "zcd domain {domain}: 0 changes: {reason}.");
                }
            }
            out
        }
    }
}

/// Text of the default mode for a bound domain: the records for any registrar.
pub fn render_records(records: &DomainRecords) -> String {
    let domain = &records.domain;
    // The command to run next; a preview domain keeps --preview.
    let command = if records.preview {
        format!("zcd domain {domain} --preview")
    } else {
        format!("zcd domain {domain}")
    };
    let existing = &records.existing;
    let mut out = String::new();
    render_site(&mut out, domain, &records.project, &records.site);
    let still = if existing.required_records.is_empty() {
        "every record it asks for is in DNS"
    } else {
        "records still missing below"
    };
    let _ = writeln!(
        out,
        "Firebase custom domain: bound, host {}, ownership {}, certificate {}; {still}.\n",
        existing.host_state, existing.ownership_state, existing.cert_state
    );
    render_dns_table(&mut out, domain, existing);
    let _ = writeln!(
        out,
        "Order:\n  1. the TXT records; wait until public resolvers return them;\n  2. the A or \
         CNAME record and the AAAA removal. If {domain} serves another host today, switch it \
         only at the planned cutover (`--cutover`);\n  3. do not open https://{domain}/ until \
         `{command}` shows HOST_ACTIVE: a page requested earlier can stay cached as \"Site Not \
         Found\" for over an hour. `--apply-dns` waits for HOST_ACTIVE and then publishes a new \
         Hosting version, which clears such pages; with records added by hand, zcd does not \
         publish it.\n"
    );
    let _ = writeln!(
        out,
        "Cloudflare: keep these records DNS only (grey cloud) for good, not only while the \
         certificate is issued: Firebase renews it through them, and a proxied record breaks \
         issuance and renewal.\n"
    );
    let _ = writeln!(
        out,
        "Nothing was written. `{command} --apply-dns` writes these records \
         through Cloudflare after a backup (CLOUDFLARE_API_TOKEN in this terminal, never in CI); \
         it never overwrites an A, AAAA or CNAME that is not Firebase's without `--cutover`."
    );
    out
}

/// Text of a domain plan, or of "0 changes".
pub fn render_plan(plan: &DomainPlan, action: DomainAction) -> String {
    let mut out = String::new();
    let flag = action.flag();
    match plan {
        DomainPlan::Nothing {
            domain,
            reason,
            held_back,
            notes,
        } => {
            let _ = writeln!(out, "zcd domain {domain} {flag}: 0 changes: {reason}.");
            render_lists(&mut out, held_back, notes);
        }
        DomainPlan::Planned {
            spec,
            notes,
            stored,
        } => {
            let _ = writeln!(
                out,
                "zcd domain {} {flag}: project {}, site {}, Cloudflare zone {}\n",
                spec.domain,
                spec.project,
                spec.site.as_deref().unwrap_or("(not read)"),
                spec.zone.as_deref().unwrap_or("(not read)")
            );
            render_planned(&mut out, spec, notes, stored);
        }
    }
    out
}

fn render_lists(out: &mut String, held_back: &[String], notes: &[String]) {
    if !held_back.is_empty() {
        let _ = writeln!(out, "\nheld back:");
        for line in held_back {
            let _ = writeln!(out, "  - {line}");
        }
    }
    for note in notes {
        let _ = writeln!(out, "\nnote: {note}");
    }
}

/// Text after a successful apply. When it created the custom domain, the records Firebase now
/// asks for follow, for any registrar.
pub fn render_applied(applied: &DomainApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    for line in &applied.warnings {
        let _ = writeln!(out, "      warning: {line}");
    }
    for line in &applied.pending {
        let _ = writeln!(out, "      pending: {line}");
    }
    out.push('\n');
    if let Some(created) = &applied.created {
        // Ends with an empty line.
        render_dns_table(&mut out, &applied.domain, created);
    }
    let _ = write!(out, "zcd domain applied to {}.", applied.domain);
    match &applied.backup {
        // After a rollback, the way back to Firebase is a cutover, not another rollback.
        Some(backup) if applied.rolled_back => {
            let _ = write!(
                out,
                " Records before the rollback: {backup}; `zcd domain {} --cutover` points it at \
                 Firebase again.",
                applied.domain
            );
        }
        Some(backup) => {
            let _ = write!(
                out,
                " Records before the change: {backup}; `zcd domain {} --rollback` restores \
                 its address records.",
                applied.domain
            );
        }
        None => {}
    }
    out.push('\n');
    out
}

/// `zcd domain` without a write flag: the records of a bound domain, or the plan that creates a
/// new one. Never calls Cloudflare.
pub async fn show(
    apis: &DomainApis,
    request: &DomainRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, DomainError> {
    let shown = show_domain(apis.ports(), request, store, now).await?;
    Ok(render_shown(&shown))
}

/// `zcd domain --apply-dns|--cutover|--rollback`: plans and prints.
pub async fn plan(
    apis: &DomainApis,
    request: &DomainRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, DomainError> {
    let plan = plan_domain(apis.ports(), request, store, now).await?;
    Ok(render_plan(&plan, request.action))
}

/// The domain branch of `zcd apply <plan-id>`.
pub async fn apply(
    apis: &DomainApis,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, DomainError> {
    let applied = apply_domain(apis.ports(), store, id, target, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::domain::{DnsBackup, ExistingRecord, FIREBASE_A, RecordData};
    use zcd_core::ks_state::state_object;
    use zcd_core::ports::{
        CustomDomain, DnsRecordSpec, HostingConfig, Labels, Project, ProjectNumber, ProjectState,
        Site, SiteId, ZoneId,
    };
    use zcd_core::reconcile::NoPause;
    use zcd_testkit::{
        DnsCall, FakeDns, FakeHosting, FakeProjects, FakeRun, FakeStateStore, HostingCall,
        MemoryPlanStore, block_on,
    };

    use super::*;

    const PROJECT: &str = "zcd-home-4f2a1c";
    const NUMBER: u64 = 123_456_789_012;
    const T0: u64 = 1_795_199_400;
    const FRESH: &[u8] = include_bytes!("../../../../killswitch/tests/fixtures/state/fresh.json");

    fn project() -> ProjectId {
        ProjectId::parse(PROJECT).expect("project")
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    /// The shared host with its default site; `dns` is the recording Cloudflare fake.
    fn fakes(dns: Arc<FakeDns>, backups: PathBuf) -> (DomainApis, Arc<FakeHosting>) {
        let objects = FakeStateStore::new();
        objects.put(&state_object(ProjectNumber(NUMBER)), FRESH);
        let site = SiteId(PROJECT.into());
        let hosting = Arc::new(
            FakeHosting::new()
                .with_site(Site {
                    id: site.clone(),
                    project: project(),
                    default_url: format!("https://{PROJECT}.web.app"),
                })
                .with_live_config(&site, HostingConfig::default()),
        );
        let apis = DomainApis {
            projects: Arc::new(FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd shared host".into(),
                labels: Labels::new(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            })),
            objects: Arc::new(objects),
            run: Arc::new(FakeRun::new()),
            hosting: hosting.clone(),
            dns: Some(dns as Arc<dyn DnsApi>),
            backups: Arc::new(DirDnsBackups::new(backups)),
            pause: Arc::new(NoPause),
        };
        (apis, hosting)
    }

    fn request(action: DomainAction) -> DomainRequest {
        DomainRequest {
            project: project(),
            domain: "example.com".into(),
            site: None,
            preview: false,
            action,
        }
    }

    /// The plan id a planning command printed.
    fn printed_id(out: &str) -> PlanId {
        let id = out
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        PlanId::parse(id).expect("plan id")
    }

    /// The adapters `zcd apply` builds for a plan of the default mode: no Cloudflare.
    fn without_cloudflare(apis: &DomainApis) -> DomainApis {
        DomainApis {
            projects: apis.projects.clone(),
            objects: apis.objects.clone(),
            run: apis.run.clone(),
            hosting: apis.hosting.clone(),
            dns: None,
            backups: apis.backups.clone(),
            pause: apis.pause.clone(),
        }
    }

    #[test]
    fn printing_the_records_makes_zero_cloudflare_calls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dns = Arc::new(FakeDns::new().with_zone("example.com", ZoneId("z1".into())));
        let (apis, hosting) = fakes(dns.clone(), dir.path().to_path_buf());
        // The domain was bound earlier; Firebase still asks for all three records of an apex.
        hosting.set_custom_domain(
            &SiteId(PROJECT.into()),
            CustomDomain {
                domain: "example.com".into(),
                host_state: "HOST_UNHOSTED".into(),
                ownership_state: "OWNERSHIP_MISSING".into(),
                cert_state: "CERT_VALIDATING".into(),
                required_records: vec![
                    RequiredDnsRecord {
                        name: "example.com".into(),
                        kind: DnsRecordKind::A,
                        content: FIREBASE_A.into(),
                    },
                    RequiredDnsRecord {
                        name: "_acme-challenge.example.com".into(),
                        kind: DnsRecordKind::Txt,
                        content: "acme-token-1234".into(),
                    },
                    RequiredDnsRecord {
                        name: "example.com".into(),
                        kind: DnsRecordKind::Txt,
                        content: "hosting-site=zcd-home-4f2a1c".into(),
                    },
                ],
                present_records: Vec::new(),
                updated_at: None,
                deleted_at: None,
                purge_at: None,
            },
        );
        let store = MemoryPlanStore::new();
        let out =
            block_on(show(&apis, &request(DomainAction::Print), &store, at(T0))).expect("records");
        insta::assert_snapshot!("domain_records", out);
        assert!(dns.calls().is_empty(), "zero Cloudflare calls");
        assert!(store.is_empty(), "a bound domain is only printed");
    }

    #[test]
    fn a_new_domain_is_created_by_a_plan_whose_apply_prints_the_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dns = Arc::new(FakeDns::new().with_zone("example.com", ZoneId("z1".into())));
        let (apis, hosting) = fakes(dns.clone(), dir.path().to_path_buf());
        let store = MemoryPlanStore::new();
        let name = "blog.example.com";
        let request = DomainRequest {
            domain: name.into(),
            ..request(DomainAction::Print)
        };
        // Firebase lists the records only once the custom domain exists: the default mode plans
        // creating it and changes nothing.
        let out = block_on(show(&apis, &request, &store, at(T0))).expect("plan");
        insta::assert_snapshot!("domain_create_plan", out);
        let created = |hosting: &FakeHosting| {
            hosting
                .calls()
                .iter()
                .filter(|call| matches!(call, HostingCall::CreateCustomDomain { .. }))
                .count()
        };
        assert_eq!(created(&hosting), 0, "nothing created before the apply");

        // `zcd apply` builds no Cloudflare adapter for it (no zone in the plan).
        let applied = block_on(apply(
            &without_cloudflare(&apis),
            &store,
            &printed_id(&out),
            None,
            at(T0 + 30),
        ))
        .expect("applied");
        insta::assert_snapshot!("domain_create_applied", applied);
        assert_eq!(created(&hosting), 1);
        assert!(dns.calls().is_empty(), "zero Cloudflare calls");
        assert!(store.is_empty());

        // From now on the default mode only prints the records and states.
        let out = block_on(show(&apis, &request, &store, at(T0 + 60))).expect("records");
        assert!(
            out.contains("Firebase custom domain: bound, host HOST_UNHOSTED"),
            "{out}"
        );
        assert!(store.is_empty(), "{out}");
    }

    #[test]
    fn a_deleted_domain_is_created_anew_by_a_plan_whose_apply_prints_the_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dns = Arc::new(FakeDns::new().with_zone("example.com", ZoneId("z1".into())));
        let (apis, hosting) = fakes(dns.clone(), dir.path().to_path_buf());
        let store = MemoryPlanStore::new();
        let name = "blog.example.com";
        let site = SiteId(PROJECT.into());
        // Created earlier, then deleted in the Firebase console: Firebase still returns it.
        block_on(hosting.create_custom_domain(&site, name)).expect("created");
        hosting.simulate_custom_domain_delete(
            &site,
            name,
            "2026-11-28T20:15:18Z",
            "2026-12-28T20:15:18Z",
        );
        hosting.clear_calls();
        let request = DomainRequest {
            domain: name.into(),
            ..request(DomainAction::Print)
        };
        let out = block_on(show(&apis, &request, &store, at(T0))).expect("plan");
        for line in [
            "Firebase custom domain: the earlier one was deleted at 2026-11-28T20:15:18Z and \
             serves nothing (Firebase purges it at 2026-12-28T20:15:18Z); this plan creates it \
             anew.",
            "1. create the custom domain blog.example.com on Hosting site zcd-home-4f2a1c \
             (customDomains.create;",
            "note: The earlier custom domain blog.example.com was deleted at \
             2026-11-28T20:15:18Z and serves nothing (Firebase keeps it until it purges it at \
             2026-12-28T20:15:18Z), so this plan creates it anew; it writes no DNS record.",
        ] {
            assert!(out.contains(line), "{line}\n{out}");
        }
        let created = |hosting: &FakeHosting| {
            hosting
                .calls()
                .iter()
                .filter(|call| matches!(call, HostingCall::CreateCustomDomain { .. }))
                .count()
        };
        assert_eq!(created(&hosting), 0, "nothing created before the apply");

        let applied = block_on(apply(
            &without_cloudflare(&apis),
            &store,
            &printed_id(&out),
            None,
            at(T0 + 30),
        ))
        .expect("applied");
        assert_eq!(created(&hosting), 1);
        assert!(
            applied.contains("done: created the custom domain blog.example.com"),
            "{applied}"
        );
        assert!(
            applied.contains("DNS records for any registrar or DNS provider"),
            "{applied}"
        );
        assert!(dns.calls().is_empty(), "zero Cloudflare calls");
        assert!(store.is_empty());

        // The fresh domain is live: from now on its records are printed.
        let out = block_on(show(&apis, &request, &store, at(T0 + 60))).expect("records");
        assert!(
            out.contains("Firebase custom domain: bound, host HOST_UNHOSTED"),
            "{out}"
        );
    }

    /// The table row of the record named `name` in `out`.
    fn row<'a>(out: &'a str, kind: &str, name: &str) -> &'a str {
        out.lines()
            .find(|line| {
                let mut words = line.split_whitespace();
                words.next() == Some(kind) && words.next() == Some(name)
            })
            .unwrap_or_else(|| panic!("no {kind} row for {name}:\n{out}"))
    }

    #[test]
    fn a_record_firebase_finds_in_dns_already_is_listed_as_such() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dns = Arc::new(FakeDns::new().with_zone("example.com", ZoneId("z1".into())));
        let (apis, hosting) = fakes(dns.clone(), dir.path().to_path_buf());
        let store = MemoryPlanStore::new();
        let name = "blog.example.com";
        let acme = format!("_acme-challenge.{name}");
        let site = SiteId(PROJECT.into());
        // Deleted earlier; its challenge TXT is still in DNS, with the value the new domain asks
        // for.
        block_on(hosting.create_custom_domain(&site, name)).expect("created");
        hosting.simulate_custom_domain_delete(
            &site,
            name,
            "2026-11-28T20:15:18Z",
            "2026-12-28T20:15:18Z",
        );
        hosting.set_records_in_dns(&[RequiredDnsRecord {
            name: acme.clone(),
            kind: DnsRecordKind::Txt,
            content: "fake-acme-challenge".into(),
        }]);
        let request = DomainRequest {
            domain: name.into(),
            ..request(DomainAction::Print)
        };
        let out = block_on(show(&apis, &request, &store, at(T0))).expect("plan");
        let applied = block_on(apply(
            &without_cloudflare(&apis),
            &store,
            &printed_id(&out),
            None,
            at(T0 + 30),
        ))
        .expect("applied");
        assert!(!applied.contains("is missing"), "{applied}");
        assert!(
            row(&applied, "TXT", &acme)
                .ends_with("already in DNS; certificate (ACME challenge); keep it for renewals"),
            "{applied}"
        );
        assert!(
            row(&applied, "CNAME", name).ends_with("  sends visitors to Firebase Hosting"),
            "{applied}"
        );

        // The default mode lists it the same way, next to the record still missing.
        let out = block_on(show(&apis, &request, &store, at(T0 + 60))).expect("records");
        assert!(out.contains("; records still missing below."), "{out}");
        assert!(
            row(&out, "TXT", &acme).contains("already in DNS; certificate"),
            "{out}"
        );
        assert!(
            !row(&out, "CNAME", name).contains("already in DNS"),
            "{out}"
        );
    }

    #[test]
    fn apply_dns_creates_the_domain_first_then_holds_back_the_old_a_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dns = Arc::new(FakeDns::new().with_zone("example.com", ZoneId("z1".into())));
        let zone = ZoneId("z1".into());
        dns.insert_record(
            &zone,
            DnsRecordSpec {
                name: "example.com".into(),
                kind: DnsRecordKind::A,
                content: "72.62.181.90".into(),
                ttl: 120,
                proxied: true,
            },
        );
        // Mail routing of the apex: never Firebase's business.
        dns.insert_record(
            &zone,
            DnsRecordSpec {
                name: "example.com".into(),
                kind: DnsRecordKind::Other("MX".into()),
                content: "10 mx1.example.net".into(),
                ttl: 1,
                proxied: false,
            },
        );
        let records_now = || -> Vec<RecordData> {
            dns.records(&zone)
                .iter()
                .map(|r| RecordData::from_spec(&r.spec))
                .collect()
        };
        let before = records_now();
        let (apis, _) = fakes(dns.clone(), dir.path().to_path_buf());
        let store = MemoryPlanStore::new();

        // First run: the custom domain does not exist, so the plan only creates it.
        let out = block_on(plan(
            &apis,
            &request(DomainAction::ApplyDns),
            &store,
            at(T0),
        ))
        .expect("plan");
        insta::assert_snapshot!("domain_apply_dns_create_plan", out);
        let applied =
            block_on(apply(&apis, &store, &printed_id(&out), None, at(T0 + 30))).expect("applied");
        assert!(
            applied.contains("run `zcd domain example.com --apply-dns` again"),
            "{applied}"
        );
        assert!(!applied.contains("backed up"), "{applied}");
        assert_eq!(records_now(), before, "nothing written to Cloudflare");
        assert!(
            dns.calls()
                .iter()
                .all(|call| matches!(call, DnsCall::FindZone(_))),
            "{:?}",
            dns.calls()
        );

        // Second run: the exact records, before anything is written.
        let out = block_on(plan(
            &apis,
            &request(DomainAction::ApplyDns),
            &store,
            at(T0 + 60),
        ))
        .expect("plan");
        insta::assert_snapshot!("domain_apply_dns_plan", out);
        let applied =
            block_on(apply(&apis, &store, &printed_id(&out), None, at(T0 + 90))).expect("applied");
        assert!(applied.contains("done: backed up 2 record(s)"), "{applied}");
        // The old A record and the MX record are untouched; only TXT records were added.
        let after = records_now();
        for record in &before {
            assert!(after.contains(record), "{record:?} stays: {after:?}");
        }
        assert!(
            after
                .iter()
                .filter(|r| !before.contains(r))
                .all(|r| r.kind == "TXT"),
            "{after:?}"
        );
        // The backup is on disk and lists back.
        let backups = DirDnsBackups::new(dir.path());
        let listed = backups.list("example.com").expect("list");
        assert_eq!(listed.len(), 1);
        let (file, location, origin) = &listed[0];
        assert_eq!(*origin, BackupOrigin::ThisMachine);
        // A local path: compared by its parts, whatever separator the host uses.
        assert!(
            Path::new(location.as_str()).ends_with(format!("example.com/{}", file.name)),
            "{location}"
        );
        let backup = DnsBackup::parse(&file.bytes, location).expect("backup");
        assert_eq!(
            backup.records,
            [
                ExistingRecord {
                    id: "rec-1".into(),
                    record: RecordData {
                        name: "example.com".into(),
                        kind: "A".into(),
                        content: "72.62.181.90".into(),
                        ttl: 120,
                        proxied: true,
                    },
                },
                ExistingRecord {
                    id: "rec-2".into(),
                    record: RecordData {
                        name: "example.com".into(),
                        kind: "MX".into(),
                        content: "10 mx1.example.net".into(),
                        ttl: 1,
                        proxied: false,
                    },
                },
            ]
        );
    }

    #[test]
    fn preview_takes_its_domain_from_the_manifest_and_repeats_the_flag() {
        let manifest = |preview: &str| {
            Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n{preview}"
            ))
            .map_err(|err| err.to_string())
        };
        let with_domain =
            manifest("[preview]\nbranch = \"main\"\ndomain = \"preview.example.com\"\n");
        assert_eq!(
            domain_of(None, true, &with_domain).as_deref(),
            Ok("preview.example.com")
        );
        // An explicit domain wins; without --preview it is required.
        assert_eq!(
            domain_of(Some("staging.example.com".into()), true, &with_domain).as_deref(),
            Ok("staging.example.com")
        );
        assert!(domain_of(None, false, &with_domain).is_err());
        let without = manifest("[preview]\nbranch = \"main\"\n");
        let err = domain_of(None, true, &without).expect_err("no [preview].domain");
        assert!(err.contains("[preview].domain"), "{err}");
        let err = domain_of(None, true, &Err("cannot read zcd.toml".into())).expect_err("none");
        assert!(err.contains("cannot read zcd.toml"), "{err}");

        // An unbound preview domain is created on the preview site, never on production.
        let dir = tempfile::tempdir().expect("tempdir");
        let dns = Arc::new(FakeDns::new());
        let (apis, hosting) = fakes(dns.clone(), dir.path().to_path_buf());
        let preview_site = SiteId(format!("{PROJECT}-preview"));
        block_on(hosting.create_site(&project(), &preview_site)).expect("site");
        let store = MemoryPlanStore::new();
        let request = DomainRequest {
            domain: "preview.example.com".into(),
            preview: true,
            ..request(DomainAction::Print)
        };
        let out = block_on(show(&apis, &request, &store, at(T0))).expect("plan");
        assert!(
            out.starts_with(&format!(
                "zcd domain preview.example.com: Hosting site {PROJECT}-preview"
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "create the custom domain preview.example.com on Hosting site {PROJECT}-preview"
            )),
            "{out}"
        );
        block_on(apply(
            &without_cloudflare(&apis),
            &store,
            &printed_id(&out),
            None,
            at(T0 + 30),
        ))
        .expect("applied");
        // The printed next steps of the bound domain keep --preview.
        let out = block_on(show(&apis, &request, &store, at(T0 + 60))).expect("records");
        assert!(
            out.contains(
                "Nothing was written. `zcd domain preview.example.com --preview --apply-dns`"
            ),
            "{out}"
        );
        assert!(dns.calls().is_empty(), "zero Cloudflare calls");
    }

    #[test]
    fn after_a_rollback_the_closing_line_names_the_cutover_not_another_rollback() {
        let mut applied = DomainApplied {
            domain: "blog.example.com".into(),
            backup: Some("/backups/blog.example.com/1.json".into()),
            ..DomainApplied::default()
        };
        let out = render_applied(&applied);
        assert!(
            out.contains("`zcd domain blog.example.com --rollback` restores its address records"),
            "{out}"
        );
        applied.rolled_back = true;
        let out = render_applied(&applied);
        assert!(
            out.contains(
                "Records before the rollback: /backups/blog.example.com/1.json; `zcd domain \
                 blog.example.com --cutover` points it at Firebase again."
            ),
            "{out}"
        );
        assert!(!out.contains("--rollback"), "{out}");
    }

    #[test]
    fn a_create_without_the_full_record_list_prints_no_table() {
        // What the apply reports when Firebase had not listed the certificate record in time.
        let applied = DomainApplied {
            domain: "blog.example.com".into(),
            done: vec!["created the custom domain blog.example.com on site s".into()],
            pending: vec![
                "Firebase has not listed every DNS record of blog.example.com yet; run `zcd \
                 domain blog.example.com` in a minute to see them"
                    .into(),
            ],
            created: None,
            ..DomainApplied::default()
        };
        let out = render_applied(&applied);
        assert!(out.contains("in a minute"), "{out}");
        for absent in [
            "DNS records for any registrar",
            "Firebase asks for no further record",
        ] {
            assert!(!out.contains(absent), "{out}");
        }
    }

    #[test]
    fn backups_never_leave_their_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backups = DirDnsBackups::new(dir.path());
        for bad in ["../etc", ".hidden", "a/b", ""] {
            assert!(backups.list(bad).is_err(), "{bad}");
        }
        assert!(
            backups
                .list("never-saved.example.com")
                .expect("empty")
                .is_empty()
        );
    }

    #[test]
    fn copies_of_the_buckets_backups_are_kept_apart_and_listed_as_such() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backups = DirDnsBackups::new(dir.path());
        let file = |name: &str| BackupFile {
            name: name.into(),
            bytes: b"{}".to_vec(),
        };
        let own = backups
            .save("example.com", &file("1.json"), BackupOrigin::ThisMachine)
            .expect("own");
        let copy = backups
            .save("example.com", &file("2.json"), BackupOrigin::StateBucket)
            .expect("copy");
        // Local paths: compared by their parts, whatever separator the host uses.
        assert!(
            Path::new(own.as_str()).ends_with("example.com/1.json"),
            "{own}"
        );
        assert!(
            Path::new(copy.as_str()).ends_with("example.com/from-bucket/2.json"),
            "{copy}"
        );
        // Create only, in both places.
        for origin in [BackupOrigin::ThisMachine, BackupOrigin::StateBucket] {
            let name = if origin == BackupOrigin::ThisMachine {
                "1.json"
            } else {
                "2.json"
            };
            let err = backups
                .save("example.com", &file(name), origin)
                .expect_err("taken");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        }
        let listed: Vec<(String, BackupOrigin)> = backups
            .list("example.com")
            .expect("list")
            .into_iter()
            .map(|(file, _, origin)| (file.name, origin))
            .collect();
        assert_eq!(
            listed,
            [
                ("1.json".to_owned(), BackupOrigin::ThisMachine),
                ("2.json".to_owned(), BackupOrigin::StateBucket),
            ]
        );
    }
}
