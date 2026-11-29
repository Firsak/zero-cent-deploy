//! `zcd domain`.
//!
//! Firebase lists the DNS records a custom domain needs only once that custom domain exists:
//! `customDomains.create?validateOnly=true` answers an operation without the records, and polling
//! it answers 404 (seen live). So binding a new domain takes two runs: the first plan only creates
//! the custom domain, and the records are known from then on.
//!
//! A deleted custom domain (removed in the Firebase console, for example) stays readable until
//! Firebase purges it, with its old states and records, but Firebase serves nothing for it, and
//! a create of the same name replaces it with a fresh custom domain (both seen live). So every
//! mode but `--rollback` treats it as absent: the plan creates the domain anew, and never plans a
//! DNS write or the refresh after `HOST_ACTIVE` from the deleted domain's old records. Restoring
//! it instead (`customDomains.undelete`) is not used: a restored domain stayed `HOST_UNHOSTED`
//! for over 20 minutes with its records in place (seen live). The plan digest still tells a
//! deleted domain from an absent or a live one.
//!
//! Modes:
//! * **default** ([`show_domain`]): never calls Cloudflare ([`DomainPorts::dns`] is not used,
//!   and the CLI does not even build the Cloudflare adapter). Reads the kill-switch state and
//!   Hosting. When the custom domain exists, it returns the records Firebase still asks for, for
//!   any registrar, and stores nothing. When it does not, it stores a plan with one Google-only
//!   step, [`DomainStep::CreateCustomDomain`]; its apply prints the records the new domain asks
//!   for.
//! * **`--apply-dns`**: plan/apply that writes the records through Cloudflare and refreshes the
//!   CDN. A foreign A, AAAA or CNAME is never overwritten: that part is held back and the plan
//!   says so ([`crate::domain`]). When the custom domain does not exist yet, the plan only
//!   creates it (no Cloudflare write), and the same command run again plans the records, so they
//!   are shown before anything is written to Cloudflare.
//! * **`--cutover`**: `--apply-dns` that may replace the foreign address records.
//! * **`--rollback`**: puts the domain's address records back as the newest backup
//!   taken before the domain pointed at Firebase. It reads neither the kill-switch state nor
//!   Google Cloud: it is the way back when the kill switch tripped and billing may be gone.
//!
//! Step order of `--apply-dns` and `--cutover`:
//! 1. first run, only when the custom domain does not exist (or is deleted):
//!    `customDomains.create`, nothing else. Firebase then looks up the `_acme-challenge` TXT
//!    record before it exists, and a negative DNS cache (1800 s for a zone on Cloudflare, its
//!    SOA minimum; possibly longer elsewhere) can delay the certificate by as much
//!    ([`CERT_DELAY`]; seen live). The apply re-reads the new domain for a short while until
//!    Firebase lists that record, as missing or as already in DNS;
//! 2. every later run with a DNS change: backup of every record of the names the plan touches
//!    (local file, before any write);
//! 3. TXT records (ownership, `_acme-challenge` for the certificate) and CAA completions, before
//!    any address record;
//! 4. address records (A or CNAME; AAAA removed), DNS only; held back while the certificate is
//!    not issued and Firebase has not listed its `_acme-challenge` record (as missing, or as in
//!    DNS with the value it asks for), so the domain never points at Firebase before the
//!    certificate can be issued. A TXT record of that name that Firebase has not asked for (an
//!    old value, say) does not count;
//! 5. once the domain points at Firebase: wait for `HOST_ACTIVE`, then publish a **new** Hosting
//!    version with the live config (a URL requested before `HOST_ACTIVE` stayed cached as
//!    "Site Not Found" for over an hour; a new version clears it). Waiting is bounded
//!    ([`HOST_ACTIVE_POLLS`] × [`HOST_ACTIVE_PAUSE`]); after that the report says how to finish:
//!    run `--apply-dns` again once `zcd domain` shows `HOST_ACTIVE`. A run without DNS changes
//!    leaves this step out once such a version was published after the last DNS change zcd
//!    made from this machine ([`refreshed_after_host_active`]), so a run on a complete domain
//!    plans 0 changes.
//!
//! Like `zcd route`, the modes that read Google Cloud refuse while the kill switch is tripped
//! (exit 20) or its state is missing, corrupt or rebuilt (exit 21).
//!
//! **`--preview`** binds the domain (by default `[preview].domain`) to the preview site that
//! `zcd route --preview` created, with the same modes and steps; it never falls back to the
//! project's default site ([`SiteRole::Preview`]). Once bound, the domain finds its site by
//! itself, so later runs work with or without the flag.
//!
//! A site's own default domain (`<site>.web.app`, `<site>.firebaseapp.com`) is refused: it
//! serves the site already, and there is no custom domain to bind.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::domain::{
    BACKUP_SCHEMA, DnsBackup, DnsBackups, DnsChange, DnsPlan, ExistingRecord, RecordData,
    address_changes, address_records_after, caa_candidates, caa_changes, is_address, kind_text,
    normalize_name, points_to_firebase, pre_firebase_backup, rollback_changes, txt_changes,
};
use crate::ks_guard::Verdict;
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, store_plan, verify_for_apply,
};
use crate::ports::{
    CustomDomain, DnsApi, DnsRecordKind, HostingApi, PortError, ProjectId, ProjectsApi,
    RequiredDnsRecord, RunApi, SiteId, StateStore, ZoneId,
};
use crate::reconcile::Pause;
use crate::reconcile::route::{
    RouteError, SiteChoice, SiteRole, default_domain_site, guarded_state, read_project, republish,
    resolve_site,
};

/// Polls of the custom domain while waiting for `HOST_ACTIVE` (6.5 min were measured after
/// the CNAME; the wait is cut short so the command fits a tool call, the report says how to
/// finish).
pub const HOST_ACTIVE_POLLS: u32 = 12;
/// Pause between those polls: at most 11 pauses, 165 s.
pub const HOST_ACTIVE_PAUSE: Duration = Duration::from_secs(15);
/// The host state that ends the wait.
pub const HOST_ACTIVE: &str = "HOST_ACTIVE";
/// Re-reads of a new custom domain until Firebase lists its certificate record
/// ([`certificate_record_listed`]): right after the create it was still `CERT_PREPARING`
/// without the `_acme-challenge` TXT, which showed up seconds later (seen live).
pub const CERT_PREPARING_POLLS: u32 = 6;
/// Pause before each of those reads: at most 30 s in all.
pub const CERT_PREPARING_PAUSE: Duration = Duration::from_secs(5);
/// Certificate states in which Firebase no longer waits for the `_acme-challenge` record.
pub const CERT_ISSUED: [&str; 2] = ["CERT_ACTIVE", "CERT_PROPAGATING"];

/// Printed after a custom domain was created: it exists before its `_acme-challenge` record.
pub const CERT_DELAY: &str = "Firebase looked up the certificate's _acme-challenge TXT record \
                              as soon as the custom domain was created, before that record \
                              existed. DNS resolvers may remember that the name did not exist: \
                              for a zone on Cloudflare for 1800 s, at other DNS providers \
                              possibly longer. The certificate can take that much longer than \
                              usual once the record is added";

/// `_acme-challenge.<domain>`, the name of the certificate's TXT record.
fn acme_name(domain: &str) -> String {
    format!("_acme-challenge.{}", normalize_name(domain))
}

/// `true` once Firebase lists the certificate's `_acme-challenge` TXT record of `domain` among
/// the records it asks for, still missing or already in DNS with the value asked for (a domain
/// created anew while that record is in DNS), or no longer needs it (the certificate is
/// issued). A domain read without any certificate (`CERT_STATE_UNSPECIFIED`) is not done, and
/// neither is a record in DNS that Firebase has not asked for yet.
pub fn certificate_record_listed(domain: &str, found: &CustomDomain) -> bool {
    let acme = acme_name(domain);
    CERT_ISSUED.contains(&found.cert_state.as_str())
        || found
            .required_records
            .iter()
            .chain(&found.present_records)
            .any(|r| r.kind == DnsRecordKind::Txt && normalize_name(&r.name) == acme)
}

/// The local DNS backups of a domain ([`DnsBackups::list`]), as far as the refresh after
/// `HOST_ACTIVE` needs them. Every run that writes DNS takes a backup first, `--rollback` too,
/// so these change with every DNS write zcd makes for the domain from this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LocalBackups {
    /// How many there are.
    pub count: u64,
    /// `taken_at` of the newest.
    pub newest: u64,
}

impl LocalBackups {
    /// `None` when there is none.
    pub fn of(backups: &[DnsBackup]) -> Option<Self> {
        let newest = backups.iter().map(|backup| backup.taken_at).max()?;
        Some(Self {
            count: backups.len() as u64,
            newest,
        })
    }

    /// `seen` and one more backup, taken at `taken_at`: what [`LocalBackups::of`] gives once
    /// it is stored.
    fn after(seen: Option<Self>, taken_at: u64) -> Self {
        match seen {
            Some(seen) => Self {
                count: seen.count + 1,
                newest: seen.newest.max(taken_at),
            },
            None => Self {
                count: 1,
                newest: taken_at,
            },
        }
    }
}

/// The message of the release that [`DomainStep::RefreshAfterHostActive`] makes once the custom
/// domain `domain`, whose `updateTime` is `updated_at`, is `HOST_ACTIVE`, with `local_backups`
/// the local DNS backups of the domain after that run's own backup, if it took one
/// ([`refreshed_after_host_active`] looks for it).
pub fn refresh_message(
    domain: &str,
    updated_at: &str,
    local_backups: Option<LocalBackups>,
) -> String {
    let backups = local_backups.map_or_else(String::new, |seen| {
        format!(
            "; {} local DNS backup(s), the newest taken at {}",
            seen.count, seen.newest
        )
    });
    format!(
        "zcd domain {domain}: CDN refresh after {HOST_ACTIVE} (custom domain updated at \
         {updated_at}{backups})"
    )
}

/// The name of the release that refreshed the CDN of `domain` after it became `HOST_ACTIVE`,
/// if zcd can tell that it did: a run without DNS changes then leaves the refresh out.
///
/// A page requested before `HOST_ACTIVE` stays cached as "Site Not Found" until a new Hosting
/// version is released after `HOST_ACTIVE` (seen live). [`DomainStep::RefreshAfterHostActive`]
/// releases its version only once it read the custom domain `HOST_ACTIVE`, with
/// [`refresh_message`] made from that domain's `updateTime` and the local DNS backups as that
/// run left them. So the refresh is left out only when all of these hold:
/// * the custom domain is `HOST_ACTIVE` now and Firebase gives its `updateTime`;
/// * a release of the site's live channel carries the message for this domain, this
///   `updateTime` and the local DNS backups as they are now (`local_backups`).
///
/// Any other case plans the refresh. Release times are not compared with `updateTime`: it
/// stayed at the create time while the domain became `HOST_ACTIVE` (seen live), so a release
/// made after the create by `zcd route` or `zcd revive` may still come before `HOST_ACTIVE`. A
/// domain created anew has a new `updateTime`, so its predecessor's release does not count.
/// Every run that writes DNS backs it up first, so a release made before the latest DNS write
/// from this machine (a `--rollback` and a new `--cutover` whose wait ended before
/// `HOST_ACTIVE`, say) names fewer or older backups and does not count either: the domain may
/// have left `HOST_ACTIVE` since, and pages requested meanwhile may be cached. The messages are
/// compared, never clocks. A site with no release to republish never gets the message, and
/// every run plans the refresh.
///
/// Assumed: DNS changes not made by zcd from this machine (by hand, or by zcd on another
/// machine, whose backups are not here) are not seen; without any local backup the message
/// names the domain and its `updateTime` only. Local backups are not deleted by hand.
async fn refreshed_after_host_active(
    hosting: &dyn HostingApi,
    site: &SiteId,
    domain: &str,
    live: &CustomDomain,
    local_backups: Option<LocalBackups>,
) -> Result<Option<String>, PortError> {
    let Some(updated_at) = live.updated_at.as_deref() else {
        return Ok(None);
    };
    if live.host_state != HOST_ACTIVE {
        return Ok(None);
    }
    let message = refresh_message(domain, updated_at, local_backups);
    Ok(hosting
        .list_releases(site)
        .await?
        .into_iter()
        .find(|release| release.message.as_deref() == Some(message.as_str()))
        .map(|release| release.name))
}

/// The ports `zcd domain` uses.
#[derive(Clone, Copy)]
pub struct DomainPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    /// The state bucket (`killswitch/state.json`).
    pub objects: &'a dyn StateStore,
    /// The kill switch's `zcd-ks-level` mirror.
    pub run: &'a dyn RunApi,
    pub hosting: &'a dyn HostingApi,
    /// Cloudflare. Used only by `--apply-dns`, `--cutover` and `--rollback`.
    pub dns: Option<&'a dyn DnsApi>,
    pub backups: &'a dyn DnsBackups,
    pub pause: &'a dyn Pause,
}

/// The forms of `zcd domain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DomainAction {
    /// The default: print the records of an existing custom domain, or plan creating a new
    /// one (no DNS change).
    Print,
    /// `--apply-dns`.
    ApplyDns,
    /// `--cutover`.
    Cutover,
    /// `--rollback`.
    Rollback,
}

impl DomainAction {
    /// The flag, for texts.
    pub fn flag(self) -> &'static str {
        match self {
            Self::Print => "",
            Self::ApplyDns => "--apply-dns",
            Self::Cutover => "--cutover",
            Self::Rollback => "--rollback",
        }
    }
}

/// What `zcd domain` was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRequest {
    pub project: ProjectId,
    /// Lower case (see [`crate::domain::parse_domain`]).
    pub domain: String,
    /// `--site`: bind to exactly this site.
    pub site: Option<SiteId>,
    /// `--preview`: without `--site`, the domain goes to the preview site (`<project>-preview`
    /// unless the domain is bound elsewhere already), never to the project's default site.
    pub preview: bool,
    pub action: DomainAction,
}

/// One step of an apply, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum DomainStep {
    /// Store every record of `names` locally before the first write.
    Backup { names: Vec<String> },
    /// One record operation through Cloudflare.
    Dns { change: DnsChange },
    /// `customDomains.create`. Never in the same plan as a DNS write: the records are known only
    /// once the custom domain exists.
    CreateCustomDomain,
    /// Wait for `HOST_ACTIVE`, then a new Hosting version with the live config.
    RefreshAfterHostActive,
}

/// Body of a domain plan (`PlanBody::Domain`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainSpec {
    pub project: ProjectId,
    pub domain: String,
    /// The Hosting site; `None` for a rollback (it reads no Google Cloud).
    pub site: Option<String>,
    /// Cloudflare zone ID; `None` for the default mode, which never calls Cloudflare.
    pub zone: Option<String>,
    pub action: DomainAction,
    /// Rollback: `taken_at` of the backup it restores.
    pub restores: Option<u64>,
    pub steps: Vec<DomainStep>,
    /// What this run refuses to change, and why.
    pub held_back: Vec<String>,
}

impl DomainSpec {
    fn request(&self) -> DomainRequest {
        DomainRequest {
            project: self.project.clone(),
            domain: self.domain.clone(),
            site: self.site.clone().map(SiteId),
            // The site is explicit from here on.
            preview: false,
            action: self.action,
        }
    }

    /// One line per step, for plans and errors.
    pub fn describe(&self, step: &DomainStep) -> String {
        let site = self.site.as_deref().unwrap_or("<none>");
        match step {
            DomainStep::Backup { names } => format!(
                "back up every DNS record of {} (local file, before any write)",
                names.join(", ")
            ),
            DomainStep::Dns { change } => change.describe(),
            DomainStep::CreateCustomDomain => format!(
                "create the custom domain {} on Hosting site {site} (customDomains.create; no \
                 DNS record is written)",
                self.domain
            ),
            DomainStep::RefreshAfterHostActive => format!(
                "wait for {HOST_ACTIVE} of {}, then publish a new version of site {site} with \
                 its live config (clears CDN-cached \"Site Not Found\" pages)",
                self.domain
            ),
        }
    }
}

/// When Firebase purges a deleted custom domain ([`CustomDomain::purge_at`]), for texts:
/// `at <time>`, or `later` when Firebase did not say.
pub fn purge_time(purge_at: Option<&str>) -> String {
    purge_at.map_or_else(|| "later".to_owned(), |at| format!("at {at}"))
}

/// What the default mode prints for a custom domain that exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRecords {
    pub project: ProjectId,
    pub domain: String,
    pub site: SiteChoice,
    /// `--preview` (the printed commands repeat it).
    pub preview: bool,
    /// The custom domain: its states and the records Firebase still asks for.
    pub existing: CustomDomain,
}

/// Result of [`show_domain`] (the default mode).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // built once per command
pub enum DomainShown {
    /// The custom domain exists: its records and states. Nothing was stored.
    Records(DomainRecords),
    /// It does not exist yet, or only deleted: a stored plan with one step,
    /// [`DomainStep::CreateCustomDomain`].
    Create {
        project: ProjectId,
        site: SiteChoice,
        /// `--preview`.
        preview: bool,
        /// The earlier custom domain of this name, deleted but not purged yet, that the create
        /// replaces.
        deleted: Option<CustomDomain>,
        plan: DomainPlan,
    },
}

/// Result of [`plan_domain`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // built once per command
pub enum DomainPlan {
    /// Nothing to write: no plan stored.
    Nothing {
        domain: String,
        reason: String,
        held_back: Vec<String>,
        notes: Vec<String>,
    },
    /// A stored plan.
    Planned {
        spec: DomainSpec,
        /// Warnings printed with the plan (not part of the plan id).
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// Result of a successful [`apply_domain`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainApplied {
    pub domain: String,
    /// Executed steps, in order.
    pub done: Vec<String>,
    pub warnings: Vec<String>,
    /// What is left to do by hand or by a later run.
    pub pending: Vec<String>,
    /// Where the backup went.
    pub backup: Option<String>,
    /// The custom domain this apply created, as Hosting read it right after: the records it
    /// asks for, for the report. `None` as well when Firebase had not listed the certificate's
    /// TXT record within the short wait: the report then says to look again in a minute.
    pub created: Option<CustomDomain>,
}

/// Why `zcd domain` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    /// The kill switch is tripped (exit 20) or its state is not trustworthy (exit 21).
    #[error("{0}")]
    Guard(Verdict),
    /// Project or site lookup (shared with `zcd route`).
    #[error(transparent)]
    Site(#[from] RouteError),
    #[error(
        "{0} writes DNS through Cloudflare: export CLOUDFLARE_API_TOKEN (a custom token with Zone: \
         Read and DNS: Edit on the domain's zone) in this terminal, never in CI"
    )]
    NeedsCloudflare(&'static str),
    #[error(
        "the Cloudflare token sees no zone for {domain}: check that the token's zone resources \
         include the zone of {domain}, or set the records printed by `zcd domain {domain}` at \
         your DNS provider by hand"
    )]
    NoZone { domain: String },
    #[error(
        "{domain} is the default domain of Hosting site {site}: it serves that site already, so \
         there is nothing to bind. Pass a domain of your own, e.g. `zcd domain blog.example.com`, \
         or drop the default domain from [preview].domain"
    )]
    DefaultDomain { domain: String, site: String },
    #[error(
        "no backup of {domain} from before it pointed at Firebase (zone {zone}); restore its \
         address records by hand"
    )]
    NoBackup { domain: String, zone: String },
    #[error("DNS backups: {0}")]
    Backups(#[source] std::io::Error),
    #[error(
        "step `{step}` failed: {source}{}{}",
        done_text(.done),
        .backup.as_deref().map(|b| format!("\nrecords before the change: {b}")).unwrap_or_default()
    )]
    StepFailed {
        step: String,
        done: Vec<String>,
        backup: Option<String>,
        source: Box<DomainError>,
    },
    #[error(
        "plan {id} no longer matches what `zcd domain` plans for the live state (edited plan \
         file, or a change the digest does not cover); run the command again"
    )]
    PlanMismatch { id: PlanId },
    #[error("cannot read {what}: {source}")]
    Read { what: String, source: PortError },
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

fn done_text(done: &[String]) -> String {
    if done.is_empty() {
        "\nnothing was changed before it".to_owned()
    } else {
        let mut out = "\ndone before it:".to_owned();
        for line in done {
            let _ = write!(out, "\n  - {line}");
        }
        out
    }
}

impl DomainError {
    /// Process exit code: 20/21 for the kill-switch guard, 1 otherwise.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Guard(verdict) => verdict.exit_code().unwrap_or(1),
            Self::Site(err) => err.exit_code(),
            Self::StepFailed { source, .. } => source.exit_code(),
            _ => 1,
        }
    }
}

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> DomainError {
    let what = what.into();
    move |source| DomainError::Read { what, source }
}

// ---------------------------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------------------------

/// Hosting side: the site and the custom domain.
struct FirebaseSide {
    site: SiteChoice,
    /// `None` until the custom domain exists; a deleted one that Firebase still returns is here
    /// too ([`FirebaseSide::live`] leaves it out).
    existing: Option<CustomDomain>,
    /// Every site of the project the domain is bound to, sorted (the plan digest: a binding
    /// made elsewhere between plan and apply makes the plan stale).
    bound_on: Vec<String>,
}

impl FirebaseSide {
    /// The custom domain while it is live: `None` before it exists and while it is deleted.
    fn live(&self) -> Option<&CustomDomain> {
        self.existing.as_ref().filter(|domain| !domain.is_deleted())
    }

    /// The custom domain while it is deleted but not purged yet.
    fn deleted(&self) -> Option<&CustomDomain> {
        self.existing.as_ref().filter(|domain| domain.is_deleted())
    }

    /// Records Firebase asks for; none before the custom domain exists (it lists them only then)
    /// and none while it is deleted (Firebase still lists the old ones, but serves nothing).
    fn required(&self) -> &[RequiredDnsRecord] {
        self.live()
            .map_or(&[], |domain| domain.required_records.as_slice())
    }

    /// Records Firebase asks for and already finds in DNS; none before the custom domain exists
    /// and none while it is deleted, like [`FirebaseSide::required`].
    fn present(&self) -> &[RequiredDnsRecord] {
        self.live()
            .map_or(&[], |domain| domain.present_records.as_slice())
    }
}

/// Refuses on the kill switch, then reads the site and the custom domain.
async fn observe_firebase(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
) -> Result<FirebaseSide, DomainError> {
    if let Some(site) = default_domain_site(&request.domain) {
        return Err(DomainError::DefaultDomain {
            domain: request.domain.clone(),
            site: site.0,
        });
    }
    let project = read_project(ports.projects, &request.project).await?;
    let verdict = guarded_state(ports.objects, ports.run, &request.project, project.number)
        .await
        .0;
    if verdict != Verdict::Clear {
        return Err(DomainError::Guard(verdict));
    }
    let site = resolve_site(
        ports.hosting,
        &request.project,
        request.site.as_ref(),
        Some(&request.domain),
        SiteRole::of(request.preview),
        false,
        "bind the domain to",
    )
    .await?;
    let existing = ports
        .hosting
        .get_custom_domain(&site.id, &request.domain)
        .await
        .map_err(read(format!("custom domain {}", request.domain)))?;
    // A deleted custom domain that Firebase still returns binds nothing.
    let live = |found: &Option<CustomDomain>| found.as_ref().is_some_and(|d| !d.is_deleted());
    let mut bound_on = Vec::new();
    let sites = ports
        .hosting
        .list_sites(&request.project)
        .await
        .map_err(read(format!("the Hosting sites of {}", request.project)))?;
    for other in &sites {
        let bound = if other.id == site.id {
            live(&existing)
        } else {
            live(
                &ports
                    .hosting
                    .get_custom_domain(&other.id, &request.domain)
                    .await
                    .map_err(read(format!("the custom domains of site {}", other.id.0)))?,
            )
        };
        if bound {
            bound_on.push(other.id.0.clone());
        }
    }
    if live(&existing) && !bound_on.contains(&site.id.0) {
        // The chosen site is not listed (yet): its binding still counts.
        bound_on.push(site.id.0.clone());
    }
    bound_on.sort();
    Ok(FirebaseSide {
        site,
        existing,
        bound_on,
    })
}

/// Every record of `names`, sorted.
async fn read_records(
    dns: &dyn DnsApi,
    zone: &ZoneId,
    names: &[String],
) -> Result<Vec<ExistingRecord>, PortError> {
    let mut records = Vec::new();
    for name in names {
        records.extend(
            dns.list_records(zone, name)
                .await?
                .iter()
                .map(ExistingRecord::from),
        );
    }
    records.sort();
    records.dedup();
    Ok(records)
}

/// Everything a domain plan depends on.
struct Observed {
    firebase: Option<FirebaseSide>,
    /// `None` in the default mode, which never calls Cloudflare.
    zone: Option<ZoneId>,
    names: Vec<String>,
    records: Vec<ExistingRecord>,
    /// Rollback: the backup to restore.
    backup: Option<DnsBackup>,
    /// `--apply-dns` and `--cutover`: the release that refreshed the CDN after `HOST_ACTIVE`
    /// ([`refreshed_after_host_active`]).
    refreshed: Option<String>,
    /// `--apply-dns` and `--cutover` on a live custom domain: its local DNS backups, which the
    /// refresh release must name.
    local_backups: Option<LocalBackups>,
}

#[derive(Serialize)]
struct Digest<'a> {
    site: Option<(&'a str, bool)>,
    custom_domain: bool,
    /// `deleteTime` and `expireTime` of a deleted custom domain, which tell it from a live one
    /// (`custom_domain` is true for both) and from an absent one. Left out otherwise, so the
    /// digest of a live or absent domain is the same as before deleted ones were told apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted: Option<(&'a str, Option<&'a str>)>,
    bound_on: Vec<&'a str>,
    required: Vec<(String, String, &'a str)>,
    /// Records Firebase asks for and finds in DNS; left out while there are none, like
    /// `refreshed` and `local_backups` while they are `None`, so such a digest is the same as
    /// before they were read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    present: Vec<(String, String, &'a str)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refreshed: Option<&'a str>,
    /// A DNS write from this machine between plan and apply makes the plan stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    local_backups: Option<LocalBackups>,
    zone: Option<&'a str>,
    records: &'a [ExistingRecord],
    restores: Option<u64>,
}

/// `(name, type, value)` of `records`, sorted, for the digest.
fn digest_records(records: &[RequiredDnsRecord]) -> Vec<(String, String, &str)> {
    let mut out: Vec<(String, String, &str)> = records
        .iter()
        .map(|r| {
            (
                normalize_name(&r.name),
                kind_text(&r.kind),
                r.content.as_str(),
            )
        })
        .collect();
    out.sort();
    out
}

impl Observed {
    fn snapshot(&self) -> Result<StateSnapshot, StateError> {
        let side = self.firebase.as_ref();
        StateSnapshot::of(&Digest {
            site: self
                .firebase
                .as_ref()
                .map(|f| (f.site.id.0.as_str(), f.site.exists)),
            custom_domain: self.firebase.as_ref().is_some_and(|f| f.existing.is_some()),
            deleted: self
                .firebase
                .as_ref()
                .and_then(|f| f.existing.as_ref())
                .and_then(|d| {
                    d.deleted_at
                        .as_deref()
                        .map(|at| (at, d.purge_at.as_deref()))
                }),
            bound_on: self
                .firebase
                .iter()
                .flat_map(|f| f.bound_on.iter().map(String::as_str))
                .collect(),
            required: digest_records(side.map_or(&[], FirebaseSide::required)),
            present: digest_records(side.map_or(&[], FirebaseSide::present)),
            refreshed: self.refreshed.as_deref(),
            local_backups: self.local_backups,
            zone: self.zone.as_ref().map(|zone| zone.0.as_str()),
            records: &self.records,
            restores: self.backup.as_ref().map(|b| b.taken_at),
        })
    }
}

fn dns_port<'a>(
    ports: DomainPorts<'a>,
    action: DomainAction,
) -> Result<&'a dyn DnsApi, DomainError> {
    ports.dns.ok_or(DomainError::NeedsCloudflare(action.flag()))
}

async fn observe(ports: DomainPorts<'_>, request: &DomainRequest) -> Result<Observed, DomainError> {
    if request.action == DomainAction::Print {
        // The default mode reads Google Cloud only.
        return Ok(Observed {
            firebase: Some(observe_firebase(ports, request).await?),
            zone: None,
            names: Vec::new(),
            records: Vec::new(),
            backup: None,
            refreshed: None,
            local_backups: None,
        });
    }
    let dns = dns_port(ports, request.action)?;
    let domain = &request.domain;
    let firebase = match request.action {
        DomainAction::Rollback => None,
        _ => Some(observe_firebase(ports, request).await?),
    };
    let zone = dns
        .find_zone(domain)
        .await
        .map_err(read(format!("the Cloudflare zone of {domain}")))?
        .ok_or_else(|| DomainError::NoZone {
            domain: domain.clone(),
        })?;
    let (names, backup) = match &firebase {
        None => {
            let backups = ports.backups.list(domain).map_err(DomainError::Backups)?;
            let backup = pre_firebase_backup(&backups, &zone.0)
                .cloned()
                .ok_or_else(|| DomainError::NoBackup {
                    domain: domain.clone(),
                    zone: zone.0.clone(),
                })?;
            (vec![domain.clone()], Some(backup))
        }
        // First run: the plan only creates the custom domain (anew over a deleted one), and no
        // record is known yet.
        Some(side) if side.live().is_none() => (Vec::new(), None),
        Some(side) => {
            let mut names = vec![domain.clone()];
            names.extend(side.required().iter().map(|r| normalize_name(&r.name)));
            // Read even when Firebase does not list it as missing: it is backed up with the rest,
            // and an old value there gets a note (see `decide`).
            names.push(acme_name(domain));
            names.extend(caa_candidates(domain));
            let mut seen = Vec::new();
            names.retain(|name| {
                let fresh = !seen.contains(name);
                seen.push(name.clone());
                fresh
            });
            (names, None)
        }
    };
    let records = read_records(dns, &zone, &names)
        .await
        .map_err(read(format!("the DNS records of {}", names.join(", "))))?;
    let (refreshed, local_backups) = match firebase
        .as_ref()
        .and_then(|side| side.live().map(|live| (side, live)))
    {
        Some((side, live)) => {
            let local_backups =
                LocalBackups::of(&ports.backups.list(domain).map_err(DomainError::Backups)?);
            let refreshed = refreshed_after_host_active(
                ports.hosting,
                &side.site.id,
                domain,
                live,
                local_backups,
            )
            .await
            .map_err(read(format!(
                "the Hosting releases of site {}",
                side.site.id.0
            )))?;
            (refreshed, local_backups)
        }
        None => (None, None),
    };
    Ok(Observed {
        firebase,
        zone: Some(zone),
        names,
        records,
        backup,
        refreshed,
        local_backups,
    })
}

// ---------------------------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------------------------

const GREY_CLOUD: &str = "Cloudflare: keep every record zcd writes for Firebase DNS only (grey \
                          cloud) for good, not only while the certificate is issued: Firebase \
                          renews it through these records, and a proxied record breaks issuance \
                          and renewal";

struct Decision {
    spec: DomainSpec,
    notes: Vec<String>,
    /// The release whose CDN refresh made [`DomainStep::RefreshAfterHostActive`] unneeded, when
    /// the domain points at Firebase and nothing changes in DNS.
    refreshed: Option<String>,
}

/// The note of a plan whose one step creates the custom domain: why (`reason`), and what it
/// does (`creates`: "creates it", or "creates it anew" over a deleted one).
fn create_note(action: DomainAction, domain: &str, reason: &str, creates: &str) -> String {
    match action {
        DomainAction::Print => format!(
            "{reason}, so this plan {creates}; it writes no DNS record. The apply prints the \
             records to add at your registrar or DNS provider"
        ),
        DomainAction::Cutover => format!(
            "{reason}, so this plan only {creates} and writes nothing to Cloudflare. After the \
             apply, run `zcd domain {domain} --apply-dns`: it shows the exact records first, \
             writes the TXT records, and never replaces an address record that points elsewhere \
             today. Run `--cutover` once `zcd domain {domain}` shows the certificate CERT_ACTIVE"
        ),
        action => format!(
            "{reason}, so this plan only {creates} and writes nothing to Cloudflare. Run `zcd \
             domain {domain} {}` again after the apply: that plan shows the exact records before \
             any of them is written",
            action.flag()
        ),
    }
}

fn decide(request: &DomainRequest, obs: &Observed) -> Decision {
    let domain = &request.domain;
    let mut steps = Vec::new();
    let mut held_back = Vec::new();
    let mut notes = Vec::new();
    let mut refreshed = None;
    let dns_steps = |changes: Vec<DnsChange>| {
        changes
            .into_iter()
            .map(|change| DomainStep::Dns { change })
            .collect::<Vec<_>>()
    };
    let (site, restores) = match (&obs.firebase, &obs.backup) {
        (Some(side), _) if side.live().is_none() => {
            // Firebase lists the records only once the custom domain exists: create it, alone. A
            // deleted one serves nothing, and the create replaces it (seen live).
            let (reason, creates) = match side.deleted() {
                Some(deleted) => (
                    format!(
                        "The earlier custom domain {domain} was deleted at {} and serves \
                         nothing (Firebase keeps it until it purges it {})",
                        deleted.deleted_at.as_deref().unwrap_or_default(),
                        purge_time(deleted.purge_at.as_deref())
                    ),
                    "creates it anew",
                ),
                None => (
                    format!(
                        "Firebase lists the DNS records of {domain} only once the custom domain \
                         exists"
                    ),
                    "creates it",
                ),
            };
            steps.push(DomainStep::CreateCustomDomain);
            notes.push(create_note(request.action, domain, &reason, creates));
            (Some(side.site.id.0.clone()), None)
        }
        // The default mode never writes DNS: an existing domain is only printed.
        (Some(side), _) if request.action == DomainAction::Print => {
            (Some(side.site.id.0.clone()), None)
        }
        (Some(side), _) => {
            let cutover = request.action == DomainAction::Cutover;
            let wanted: Vec<RecordData> = side.required().iter().map(RecordData::wanted).collect();
            let txt = txt_changes(&obs.records, &wanted);
            let caa = caa_candidates(domain)
                .into_iter()
                .find(|name| {
                    obs.records
                        .iter()
                        .any(|r| &r.record.name == name && r.record.kind == "CAA")
                })
                .map(|holder| {
                    let at_holder: Vec<ExistingRecord> = obs
                        .records
                        .iter()
                        .filter(|r| r.record.name == holder)
                        .cloned()
                        .collect();
                    caa_changes(&holder, &at_holder)
                })
                .unwrap_or_default();
            let mut address_names = vec![domain.clone()];
            for want in wanted.iter().filter(|w| is_address(&w.kind)) {
                if !address_names.contains(&want.name) {
                    address_names.push(want.name.clone());
                }
            }
            let mut address = DnsPlan::default();
            for name in &address_names {
                let plan = address_changes(name, &side.site.id.0, &obs.records, &wanted, cutover);
                address.changes.extend(plan.changes);
                address.held_back.extend(plan.held_back);
            }
            // The address records wait until Firebase names the certificate's TXT record (as
            // missing, or as in DNS with the value it asks for): pointed at Firebase before it,
            // visitors would get TLS errors until the certificate is issued. A TXT record of
            // that name that Firebase has not asked for does not count: it may be an old value,
            // left by a deleted domain of the same name.
            let cert_state = side.existing.as_ref().map_or("", |d| d.cert_state.as_str());
            let acme = acme_name(domain);
            let acme_known = side
                .live()
                .is_some_and(|live| certificate_record_listed(domain, live));
            if !acme_known && !address.changes.is_empty() {
                address.held_back.push(format!(
                    "{domain}: the A, AAAA and CNAME changes wait, because Firebase has not \
                     listed the certificate's TXT record {acme} yet (certificate {cert_state}); \
                     pointed at Firebase before it, visitors would get TLS errors. Run `zcd \
                     domain {domain}` until it lists that record, then this command again"
                ));
                address.changes.clear();
            }
            // TXT records are only ever added: a challenge value Firebase does not ask for
            // stays next to the one it asks for. Said only once Firebase names a value.
            let asked: Vec<RecordData> = side
                .required()
                .iter()
                .chain(side.present())
                .filter(|r| r.kind == DnsRecordKind::Txt && normalize_name(&r.name) == acme)
                .map(RecordData::wanted)
                .collect();
            if !asked.is_empty() {
                for old in obs.records.iter().map(|r| &r.record).filter(|r| {
                    r.kind == "TXT" && r.name == acme && !asked.iter().any(|a| a.same_record(r))
                }) {
                    notes.push(format!(
                        "TXT {acme} {} stays: Firebase does not ask for this value (an old one, \
                         e.g. of a deleted domain of the same name). It is harmless next to the \
                         value Firebase asks for; you may remove it by hand",
                        old.content
                    ));
                }
            }
            let mut writes = dns_steps(txt.changes);
            writes.extend(dns_steps(caa));
            let after = address_records_after(domain, &obs.records, &address.changes);
            writes.extend(dns_steps(address.changes));
            // A backup only when there is something to back up.
            if !writes.is_empty() {
                steps.push(DomainStep::Backup {
                    names: obs.names.clone(),
                });
            }
            steps.extend(writes);
            if points_to_firebase(&after, &side.site.id.0) {
                // A DNS change may take the domain out of HOST_ACTIVE again: it always keeps
                // the refresh. Without one, a refresh made already is enough.
                match &obs.refreshed {
                    Some(release) if steps.is_empty() => refreshed = Some(release.clone()),
                    _ => steps.push(DomainStep::RefreshAfterHostActive),
                }
            }
            held_back.extend(txt.held_back);
            held_back.extend(address.held_back);
            notes.push(GREY_CLOUD.to_owned());
            let cert = side.existing.as_ref().map(|d| d.cert_state.as_str());
            if cutover && points_to_firebase(&after, &side.site.id.0) && cert != Some("CERT_ACTIVE")
            {
                notes.push(format!(
                    "the certificate of {domain} is {}, not CERT_ACTIVE: visitors may get TLS \
                     errors until it is issued. Run --apply-dns first and \
                     cut over once the certificate is active",
                    cert.unwrap_or("not requested yet")
                ));
            }
            (Some(side.site.id.0.clone()), None)
        }
        (None, Some(backup)) => {
            steps.push(DomainStep::Backup {
                names: obs.names.clone(),
            });
            let current: Vec<ExistingRecord> = obs
                .records
                .iter()
                .filter(|r| &r.record.name == domain)
                .cloned()
                .collect();
            steps.extend(dns_steps(rollback_changes(&current, backup)));
            notes.push(format!(
                "restores the A, AAAA and CNAME records of {domain} as backed up at {} (unix \
                 seconds). TXT and CAA records zcd added stay: they do not move visitors, and a \
                 later --apply-dns reuses them. The Firebase custom domain stays bound.",
                backup.taken_at
            ));
            (None, Some(backup.taken_at))
        }
        (None, None) => (None, None),
    };
    Decision {
        spec: DomainSpec {
            project: request.project.clone(),
            domain: domain.clone(),
            site,
            zone: obs.zone.as_ref().map(|zone| zone.0.clone()),
            action: request.action,
            restores,
            steps,
            held_back,
        },
        notes,
        refreshed,
    }
}

// ---------------------------------------------------------------------------------------------
// Print and plan
// ---------------------------------------------------------------------------------------------

/// `zcd domain <domain>` (the default mode). Reads Google Cloud only, never Cloudflare. An
/// existing custom domain is returned with what Firebase asks for, and nothing is stored; for a
/// new one, the plan that creates it is stored (Firebase lists the records only once the domain
/// exists), also for a deleted one that Firebase still returns: the create replaces it. Writes
/// nothing to Google Cloud.
pub async fn show_domain(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<DomainShown, DomainError> {
    let request = DomainRequest {
        action: DomainAction::Print,
        ..request.clone()
    };
    let obs = observe(ports, &request).await?;
    let Some(side) = &obs.firebase else {
        unreachable!("the default mode reads Firebase");
    };
    if let Some(existing) = side.live() {
        return Ok(DomainShown::Records(DomainRecords {
            project: request.project.clone(),
            domain: request.domain.clone(),
            site: side.site.clone(),
            preview: request.preview,
            existing: existing.clone(),
        }));
    }
    let site = side.site.clone();
    let deleted = side.deleted().cloned();
    let plan = store_decided(&request, &obs, store, now)?;
    Ok(DomainShown::Create {
        project: request.project.clone(),
        site,
        preview: request.preview,
        deleted,
        plan,
    })
}

/// `zcd domain <domain> --apply-dns|--cutover|--rollback`: reads, decides and stores the plan.
/// Writes nothing.
pub async fn plan_domain(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<DomainPlan, DomainError> {
    let obs = observe(ports, request).await?;
    store_decided(request, &obs, store, now)
}

/// Decides on `obs` and stores the plan, unless it would at most take a backup.
fn store_decided(
    request: &DomainRequest,
    obs: &Observed,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<DomainPlan, DomainError> {
    let Decision {
        spec,
        notes,
        refreshed,
    } = decide(request, obs);
    if spec
        .steps
        .iter()
        .all(|step| matches!(step, DomainStep::Backup { .. }))
    {
        // At most the backup: nothing to write. "Every record is in place" only when nothing
        // is held back either.
        let held = !spec.held_back.is_empty();
        return Ok(DomainPlan::Nothing {
            domain: request.domain.clone(),
            reason: match (request.action, refreshed) {
                (DomainAction::Rollback, _) => format!(
                    "the address records of {} already are as in the backup",
                    request.domain
                ),
                (DomainAction::Print, _) => format!(
                    "the custom domain {} exists; `zcd domain {}` prints its records",
                    request.domain, request.domain
                ),
                (_, Some(release)) if !held => format!(
                    "every record Firebase asks for is in place, {} points at Firebase and is \
                     {HOST_ACTIVE}, and the new Hosting version published after that ({release}) \
                     cleared pages cached before",
                    request.domain
                ),
                (_, Some(release)) => format!(
                    "{} points at Firebase and is {HOST_ACTIVE}, and the new Hosting version \
                     published after that ({release}) cleared pages cached before; the changes \
                     held back below wait",
                    request.domain
                ),
                _ if !held => format!(
                    "every record Firebase asks for is in place and {} does not point at \
                     Firebase yet",
                    request.domain
                ),
                _ => format!(
                    "nothing is written now: the changes held back below wait, and {} does not \
                     point at Firebase yet",
                    request.domain
                ),
            },
            held_back: spec.held_back,
            notes,
        });
    }
    let snapshot = obs.snapshot().map_err(PlanError::State)?;
    let stored = store_plan(
        &request.project,
        PlanBody::Domain(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(DomainPlan::Planned {
        spec,
        notes,
        stored,
    })
}

/// Plan-digest observer for `zcd apply`.
pub struct DomainState<'a> {
    ports: DomainPorts<'a>,
}

impl<'a> DomainState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: DomainPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for DomainState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Domain(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "domain",
                found: body.kind(),
            });
        };
        let obs = observe(self.ports, &spec.request())
            .await
            .map_err(|err| match err {
                DomainError::Read { source, .. } | DomainError::Port(source) => {
                    StateError::Port(source)
                }
                other => StateError::Encode(other.to_string()),
            })?;
        obs.snapshot()
    }
}

// ---------------------------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------------------------

/// `zcd apply <plan-id>` for a domain plan: checks, then the steps in order (module docs).
pub async fn apply_domain(
    ports: DomainPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<DomainApplied, DomainError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Domain(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "domain",
            found: plan.body.kind(),
        }
        .into());
    };
    let request = spec.request();
    if request.action != DomainAction::Rollback {
        // The kill switch first: a trip since the plan is exit 20, not "drift".
        let project = read_project(ports.projects, &request.project).await?;
        let verdict = guarded_state(ports.objects, ports.run, &request.project, project.number)
            .await
            .0;
        if verdict != Verdict::Clear {
            return Err(DomainError::Guard(verdict));
        }
    }
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &DomainState::new(ports),
        now,
    )
    .await?;
    let obs = observe(ports, &request).await?;
    if decide(&request, &obs).spec != **spec {
        return Err(DomainError::PlanMismatch { id: id.clone() });
    }
    let result = Executor::new(ports, spec, now, obs.local_backups)?
        .run()
        .await;
    store.remove(id).map_err(ApplyError::Store)?;
    result
}

struct Executor<'a> {
    ports: DomainPorts<'a>,
    /// Cloudflare and the zone; `None` for a plan of the default mode (Google only).
    cloudflare: Option<(&'a dyn DnsApi, ZoneId)>,
    spec: &'a DomainSpec,
    now: SystemTime,
    /// The local DNS backups of the domain: as observed before the steps, then with this run's
    /// own backup. The refresh release names them ([`refresh_message`]).
    local_backups: Option<LocalBackups>,
    out: DomainApplied,
}

impl<'a> Executor<'a> {
    fn new(
        ports: DomainPorts<'a>,
        spec: &'a DomainSpec,
        now: SystemTime,
        local_backups: Option<LocalBackups>,
    ) -> Result<Self, DomainError> {
        let cloudflare = match &spec.zone {
            Some(zone) => Some((dns_port(ports, spec.action)?, ZoneId(zone.clone()))),
            None => None,
        };
        Ok(Self {
            cloudflare,
            ports,
            spec,
            now,
            local_backups,
            out: DomainApplied {
                domain: spec.domain.clone(),
                ..DomainApplied::default()
            },
        })
    }

    async fn run(mut self) -> Result<DomainApplied, DomainError> {
        for step in &self.spec.steps {
            if let Err(err) = self.step(step).await {
                return Err(DomainError::StepFailed {
                    step: self.spec.describe(step),
                    done: self.out.done,
                    backup: self.out.backup,
                    source: Box::new(err),
                });
            }
        }
        Ok(self.out)
    }

    fn site(&self) -> SiteId {
        SiteId(self.spec.site.clone().unwrap_or_default())
    }

    /// Cloudflare and the zone, for the steps that read or write DNS.
    fn cloudflare(&self) -> Result<(&'a dyn DnsApi, &ZoneId), DomainError> {
        self.cloudflare
            .as_ref()
            .map(|(dns, zone)| (*dns, zone))
            .ok_or(DomainError::NeedsCloudflare(self.spec.action.flag()))
    }

    async fn step(&mut self, step: &DomainStep) -> Result<(), DomainError> {
        match step {
            DomainStep::Backup { names } => self.backup(names).await,
            DomainStep::Dns { change } => {
                self.change(change).await?;
                self.out.done.push(change.describe());
                Ok(())
            }
            DomainStep::CreateCustomDomain => self.create_custom_domain().await,
            DomainStep::RefreshAfterHostActive => self.refresh().await,
        }
    }

    async fn backup(&mut self, names: &[String]) -> Result<(), DomainError> {
        let (dns, zone) = self.cloudflare()?;
        let records = read_records(dns, zone, names).await?;
        let backup = DnsBackup {
            schema: BACKUP_SCHEMA,
            domain: self.spec.domain.clone(),
            zone: zone.0.clone(),
            taken_at: self
                .now
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            names: names.to_vec(),
            records,
        };
        let location = self
            .ports
            .backups
            .save(&backup)
            .map_err(DomainError::Backups)?;
        // The writes after it make any earlier refresh release stale.
        self.local_backups = Some(LocalBackups::after(self.local_backups, backup.taken_at));
        self.out.done.push(format!(
            "backed up {} record(s) of {} to {location}",
            backup.records.len(),
            names.join(", ")
        ));
        self.out.backup = Some(location);
        Ok(())
    }

    async fn change(&self, change: &DnsChange) -> Result<(), DomainError> {
        let (dns, zone) = self.cloudflare()?;
        match change {
            DnsChange::Create { record } => {
                dns.create_record(zone, &record.to_spec()).await?;
            }
            DnsChange::Update { id, to, .. } => {
                dns.update_record(zone, id, &to.to_spec()).await?;
            }
            DnsChange::Delete { id, .. } => dns.delete_record(zone, id).await?,
        }
        Ok(())
    }

    /// Creates the custom domain and reports what Firebase now asks for. Writes no DNS record:
    /// the records are shown first (default mode: for the registrar; `--apply-dns`: in the next
    /// plan).
    async fn create_custom_domain(&mut self) -> Result<(), DomainError> {
        let site = self.site();
        let domain = self.spec.domain.clone();
        let mut created = self
            .ports
            .hosting
            .create_custom_domain(&site, &domain)
            .await?;
        // Right after the create the certificate was still being prepared and its
        // `_acme-challenge` TXT record was not listed yet; it showed up seconds later (seen live).
        for attempt in 1..=CERT_PREPARING_POLLS {
            if certificate_record_listed(&domain, &created) {
                break;
            }
            self.ports
                .pause
                .pause(
                    CERT_PREPARING_PAUSE,
                    &format!(
                        "waiting for Firebase to list the certificate record of {domain} (check \
                         {attempt}/{CERT_PREPARING_POLLS})"
                    ),
                )
                .await;
            match self.ports.hosting.get_custom_domain(&site, &domain).await? {
                Some(current) => created = current,
                None => break,
            }
        }
        self.out.done.push(format!(
            "created the custom domain {domain} on site {} (host {}, ownership {}, certificate \
             {})",
            site.0, created.host_state, created.ownership_state, created.cert_state
        ));
        let dont_open = format!(
            "Do not open https://{domain}/ until `zcd domain {domain}` shows {HOST_ACTIVE}: a \
             page requested earlier can stay cached as \"Site Not Found\" for over an hour, and \
             without Cloudflare zcd does not publish the new Hosting version that clears it"
        );
        let listed = certificate_record_listed(&domain, &created);
        self.out.pending.push(match (listed, self.spec.action) {
            (false, action) => format!(
                "Firebase has not listed every DNS record of {domain} yet (the certificate's TXT \
                 record {} is missing); run `zcd domain {domain}` in a minute to see them{}",
                acme_name(&domain),
                match action {
                    DomainAction::Print => format!(". {dont_open}"),
                    DomainAction::Cutover => format!(
                        ", then `zcd domain {domain} --apply-dns` for the TXT records, and \
                         `--cutover` once the certificate is CERT_ACTIVE"
                    ),
                    _ => format!(", then `zcd domain {domain} --apply-dns`"),
                }
            ),
            (true, DomainAction::Print) => format!(
                "add the records below at your registrar or DNS provider, DNS only (no proxy): \
                 the TXT records first, then the address record. If {domain} serves another \
                 host today, switch it only at the planned cutover. Then run `zcd domain \
                 {domain}` to see the state. {dont_open}. With the records added right away, \
                 {HOST_ACTIVE} came about 7 minutes after the create (seen live); the \
                 certificate stays CERT_VALIDATING for a while after that"
            ),
            (true, DomainAction::Cutover) => format!(
                "run `zcd domain {domain} --apply-dns` next: it plans the records below through \
                 Cloudflare, shows them before anything is written, writes the TXT records, and \
                 never replaces an address record that points elsewhere today. Run `zcd domain \
                 {domain} --cutover` once `zcd domain {domain}` shows the certificate CERT_ACTIVE"
            ),
            (true, action) => format!(
                "run `zcd domain {domain} {}` again: it plans the records below through \
                 Cloudflare and shows them before anything is written",
                action.flag()
            ),
        });
        self.out.warnings.push(CERT_DELAY.to_owned());
        // A partial list is never reported as the records to add.
        self.out.created = listed.then_some(created);
        Ok(())
    }

    async fn refresh(&mut self) -> Result<(), DomainError> {
        let site = self.site();
        let domain = &self.spec.domain;
        let mut host = String::from("unknown");
        // The `updateTime` of the domain read HOST_ACTIVE: it names the release below.
        let mut updated_at = None;
        for attempt in 1..=HOST_ACTIVE_POLLS {
            let current = self.ports.hosting.get_custom_domain(&site, domain).await?;
            // A deleted domain keeps its old host state (seen live), but serves nothing.
            let live = current.filter(|d| !d.is_deleted());
            host = live
                .as_ref()
                .map_or_else(|| "not bound".to_owned(), |d| d.host_state.clone());
            if host == HOST_ACTIVE {
                updated_at = live.and_then(|d| d.updated_at);
                break;
            }
            if attempt < HOST_ACTIVE_POLLS {
                self.ports
                    .pause
                    .pause(
                        HOST_ACTIVE_PAUSE,
                        &format!(
                            "waiting for Firebase to report {HOST_ACTIVE} for {domain} (now \
                             {host}, check {attempt}/{HOST_ACTIVE_POLLS})"
                        ),
                    )
                    .await;
            }
        }
        if host != HOST_ACTIVE {
            self.out.pending.push(format!(
                "Firebase reports {host} for {domain}, not {HOST_ACTIVE} yet. Do not open \
                 https://{domain}/ until it does: an earlier request stays cached as \"Site Not \
                 Found\" for over an hour. `zcd domain {domain}` shows the state; once it \
                 is {HOST_ACTIVE}, run `zcd domain {domain} --apply-dns` again, which then \
                 publishes the new Hosting version."
            ));
            return Ok(());
        }
        self.out
            .done
            .push(format!("Firebase reports {HOST_ACTIVE} for {domain}"));
        // The message lets a later run without DNS changes leave the refresh out, until the next
        // DNS write from this machine.
        let message = updated_at.map(|at| refresh_message(domain, &at, self.local_backups));
        match republish(self.ports.hosting, &site, message.as_deref()).await? {
            Some(version) => self.out.done.push(format!(
                "published {} on site {} with the live config (the CDN drops pages cached \
                 before {HOST_ACTIVE})",
                version.0, site.0
            )),
            None => self.out.warnings.push(format!(
                "site {} serves no release (never released or disabled); nothing to republish",
                site.0
            )),
        }
        Ok(())
    }
}
