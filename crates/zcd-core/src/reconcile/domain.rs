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
//!   Hosting, and the state bucket only when it can: it is the way back when the kill switch
//!   tripped and billing may be gone, so the backups on this machine are enough.
//!
//! Step order of `--apply-dns` and `--cutover`:
//! 1. first run, only when the custom domain does not exist (or is deleted):
//!    `customDomains.create`, nothing else. Firebase then looks up the `_acme-challenge` TXT
//!    record before it exists, and a negative DNS cache (1800 s for a zone on Cloudflare, its
//!    SOA minimum; possibly longer elsewhere) can delay the certificate by as much
//!    ([`CERT_DELAY`]; seen live). The apply re-reads the new domain for a short while until
//!    Firebase lists that record, as missing or as already in DNS;
//! 2. every later run with a DNS change: backup of every record of the names the plan touches,
//!    before any write ([`DomainStep::Backup`]): to the state bucket first, then to this
//!    machine, both required. Backups only this machine has go to the bucket first
//!    ([`DomainStep::UploadBackups`]);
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
//! **DNS backups** are kept twice, with the same file names and bytes: in the project's state
//! bucket (`gs://zcd-state-<projnum>/dns-backups/<domain>/<taken_at>[-n].json`, written create
//! only, a taken name moves on to the next suffix) and on this machine ([`DnsBackups`]). The
//! local copy is what a rollback needs while billing is unlinked: the bucket then answers 403.
//! * Every mode but the default reads both and merges them by name ([`BackupSet`]). One name
//!   with different bytes in both places is an error that names both (`--rollback` uses the
//!   local one instead, and says so): zcd never picks one silently.
//! * `--apply-dns` and `--cutover` write each new backup to the bucket, then to this machine, and
//!   write no DNS record unless both worked. `--rollback` needs the local copy; the bucket copy
//!   is best effort ("kept locally only").
//! * `--rollback` gives the project and the bucket [`ROLLBACK_BUCKET_LIMIT`] for its reads, and
//!   again for the write of its own backup: past it, the bucket counts as unread. It reads only
//!   the objects whose names this machine lacks (its local files count anyway), several at once
//!   ([`BACKUP_READS_AT_ONCE`]). A backup taken here and a copy of the bucket's under one name
//!   with other bytes are an error, except for `--rollback`, which uses the one taken here and
//!   says so.
//! * The backups only the bucket has are copied to this machine, kept apart as copies
//!   ([`BackupOrigin::StateBucket`]): by every apply of these modes, and already by the rollback
//!   plan, so its apply works without the bucket. A write to disk, no plan step.
//! * The plans of `--apply-dns` and `--cutover` upload the backups only this machine has and
//!   made itself ([`DomainStep::UploadBackups`], not a backup step: a plan of it alone is still a
//!   plan).
//! * The bucket is shared with the kill switch, whose account may write it. A backup from the
//!   bucket counts only when it is a backup of the domain, its name matches its time, and that
//!   time is not in the future (beyond [`crate::domain::BACKUP_CLOCK_SKEW`]); any other is left
//!   out with a note, its name still taken. A rollback plan says which backup it restores, from
//!   where, warns when it came from the bucket, and lists the record changes.
//!
//! **`--preview`** binds the domain (by default `[preview].domain`) to the preview site that
//! `zcd route --preview` created, with the same modes and steps; it never falls back to the
//! project's default site ([`SiteRole::Preview`]). Once bound, the domain finds its site by
//! itself, so later runs work with or without the flag.
//!
//! A site's own default domain (`<site>.web.app`, `<site>.firebaseapp.com`) is refused: it
//! serves the site already, and there is no custom domain to bind.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

use crate::domain::{
    BACKUP_CLOCK_SKEW, BACKUP_SCHEMA, BackupFile, BackupOrigin, DnsBackup, DnsBackups, DnsChange,
    DnsPlan, ExistingRecord, RecordData, address_changes_moving, address_records_after,
    backup_file_name, backup_name_matches, backup_object, backup_prefix, caa_candidates,
    caa_changes, check_backup_domain, is_address, is_backup_file_name, kind_text,
    moved_away_records, normalize_name, points_to_any_site, points_to_firebase,
    pre_firebase_backup, rollback_changes, txt_changes,
};
use crate::ks_guard::{MirrorSource, Verdict};
use crate::ks_state::state_bucket;
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, store_plan, verify_for_apply,
};
use crate::ports::{
    CustomDomain, DnsApi, DnsRecordKind, HostingApi, PortError, ProjectId, ProjectNumber,
    ProjectsApi, RequiredDnsRecord, RunApi, SiteId, StateStore, WritePrecondition, ZoneId,
};
use crate::reconcile::graduate::Direction;
use crate::reconcile::graduate::labels::LABEL_GRADUATE;
use crate::reconcile::graduate::progress::{Pointer, parse_progress, progress_location};
use crate::reconcile::route::{
    RouteError, SiteChoice, SiteRole, default_domain_site, guarded_state, read_project, republish,
    resolve_site,
};
use crate::reconcile::{Pause, within};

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
/// Names taken in the state bucket (412) that a new backup moves past before it gives up.
pub const BACKUP_NAME_CONFLICTS: u32 = 100;
/// How long a rollback waits for the project and the state bucket, for its reads and again for
/// the write of its own backup: past it, the bucket counts as unread and the backups on this
/// machine are enough (billing may be gone, and every call would be retried for minutes).
pub const ROLLBACK_BUCKET_LIMIT: Duration = Duration::from_secs(10);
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

/// The DNS backups of a domain, on this machine and in the state bucket merged by name
/// ([`BackupSet`]), as far as the refresh after `HOST_ACTIVE` needs them. Every run that writes
/// DNS takes a backup first, `--rollback` too, so these change with every DNS write zcd makes
/// for the domain. Copying a backup from one place to the other does not change them.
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
/// Assumed: DNS changes not made by zcd (by hand) are not seen, and neither are those zcd made
/// from another machine while its backups could not reach the state bucket; without any backup
/// the message names the domain and its `updateTime` only. Backups are not deleted by hand. The
/// message says "local DNS backup(s)" since before the backups went to the bucket too; its text
/// is kept, so a release made then still counts.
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
    /// Store every record of `names` before the first write: in the state bucket and on this
    /// machine (`--rollback`: on this machine, and in the bucket when it can).
    Backup { names: Vec<String> },
    /// Copy the backups of the domain that only this machine has (file `names`) to the state
    /// bucket. Not a [`DomainStep::Backup`]: a plan of it alone still has something to do.
    UploadBackups { names: Vec<String> },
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
            DomainStep::Backup { names } if self.action == DomainAction::Rollback => format!(
                "back up every DNS record of {} (local file, and the state bucket when it can \
                 be read, before any write)",
                names.join(", ")
            ),
            DomainStep::Backup { names } => format!(
                "back up every DNS record of {} (state bucket and local file, before any write)",
                names.join(", ")
            ),
            DomainStep::UploadBackups { names } => format!(
                "copy {} DNS backup(s) of {} that only this machine has to the state bucket \
                 ({}: {}; nothing else changes)",
                names.len(),
                self.domain,
                backup_prefix(&self.domain),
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
    /// The apply was a `--rollback`: the report then says how to go forward again.
    pub rolled_back: bool,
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
        "no backup of {domain} from before it pointed at Firebase (zone {zone}){}",
        match .unread {
            Some(why) => format!(
                " on this machine, and the state bucket could not be read ({why}). Once billing \
                 is linked again (`zcd revive`), run this command again: it then uses the \
                 backups kept in the bucket. Or restore the address records by hand"
            ),
            None => "; restore its address records by hand".to_owned(),
        }
    )]
    NoBackup {
        domain: String,
        zone: String,
        /// Why the state bucket was not read, when it was not.
        unread: Option<String>,
    },
    #[error("DNS backups: {0}")]
    Backups(#[source] std::io::Error),
    #[error(
        "the DNS backup {local} and its copy {bucket} have the same name but differ: zcd does not \
         pick one. Compare them, keep the right one and delete the other, then run the command \
         again"
    )]
    BackupConflict { local: String, bucket: String },
    #[error("cannot write the DNS backup {object}: {source}")]
    BackupWrite { object: String, source: PortError },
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

/// One DNS backup of the domain and where it is kept: on this machine, in the state bucket, or
/// both (the same name and bytes).
#[derive(Debug, Clone)]
struct KeptBackup {
    file: BackupFile,
    backup: DnsBackup,
    /// The local file.
    local: Option<String>,
    /// The local file is a copy of the state bucket's ([`BackupOrigin::StateBucket`]).
    copied: bool,
    /// `gs://<bucket>/dns-backups/<domain>/<name>`.
    bucket: Option<String>,
    /// A rollback: the bucket's object of that name was listed, not read (the local file counts
    /// anyway), so it is not known to hold the same bytes.
    bucket_unread: bool,
}

impl KeptBackup {
    /// Where it comes from, for the rollback plan; `bucket_read` tells whether the state bucket
    /// was read at all.
    fn source(&self, bucket_read: bool) -> String {
        match (&self.local, &self.bucket) {
            (Some(local), Some(_)) if self.copied && self.bucket_unread => format!(
                "{local}, copied from the state bucket, which still has an object of that name"
            ),
            (Some(local), Some(_)) if self.copied => {
                format!("{local}, copied from the state bucket, which still has it")
            }
            (Some(local), Some(_)) if self.bucket_unread => format!(
                "{local}; the state bucket has an object of that name too (not read: the local \
                 file counts)"
            ),
            (Some(local), Some(_)) => format!("{local}, also in the state bucket"),
            (Some(local), None) if self.copied && bucket_read => {
                format!("{local}, copied from the state bucket, which no longer has it")
            }
            (Some(local), None) if self.copied => {
                format!("{local}, copied from the state bucket; the state bucket was not read")
            }
            (Some(local), None) if bucket_read => {
                format!("{local}, not in the state bucket yet")
            }
            (Some(local), None) => format!("{local}; the state bucket was not read"),
            (None, Some(bucket)) => format!("{bucket}, from the state bucket; no local copy"),
            (None, None) => "nowhere".to_owned(),
        }
    }

    /// zcd took it from the state bucket, not from a run on this machine.
    fn taken_from_bucket(&self) -> bool {
        self.copied || self.local.is_none()
    }
}

/// The DNS backups of the domain: this machine's and the state bucket's, merged by name.
#[derive(Debug, Clone, Default)]
struct BackupSet {
    /// Oldest first (`taken_at`, then name).
    kept: Vec<KeptBackup>,
    /// The state bucket, when it was read.
    bucket: Option<String>,
    /// Why it was not read (only `--rollback` goes on without it).
    unread: Option<String>,
    /// `--rollback` only: backups whose local copy and bucket copy differ; the local one counts.
    conflicts: Vec<(String, String)>,
    /// Backups from the state bucket (objects there, or local copies of them) left out, with
    /// why: not a backup of the domain, a name that does not match its time, or a time in the
    /// future ([`checked_backup`]). Their names stay taken.
    skipped: Vec<(String, String)>,
    /// `--rollback`: the line on the backups this plan copied from the state bucket to this
    /// machine ([`copy_bucket_backups`]).
    copied: Option<String>,
}

impl BackupSet {
    fn backups(&self) -> Vec<DnsBackup> {
        self.kept.iter().map(|kept| kept.backup.clone()).collect()
    }

    /// Every name in use, here or in the bucket, including those left out.
    fn names(&self) -> BTreeSet<&str> {
        self.kept
            .iter()
            .map(|kept| kept.file.name.as_str())
            .chain(self.skipped.iter().map(|(name, _)| name.as_str()))
            .collect()
    }

    /// Names of the backups only this machine has and made itself, while the bucket was read.
    /// A copy of the bucket's that the bucket no longer has is not sent back.
    fn local_only(&self) -> Vec<String> {
        if self.bucket.is_none() {
            return Vec::new();
        }
        self.kept
            .iter()
            .filter(|kept| kept.bucket.is_none() && !kept.copied)
            .map(|kept| kept.file.name.clone())
            .collect()
    }
}

/// One backup object of the domain in the state bucket.
struct BucketObject {
    /// The file name ([`is_backup_file_name`]).
    name: String,
    /// `gs://<bucket>/dns-backups/<domain>/<name>`.
    location: String,
    /// `None`: listed, not read (a rollback has a local file of that name and uses it anyway).
    bytes: Option<Vec<u8>>,
}

/// The state bucket and its backups of a domain as read, or why they were not (only a rollback
/// goes on without them).
type BucketBackups = Result<(String, Vec<BucketObject>), String>;

/// Backup objects read from the state bucket at once.
pub const BACKUP_READS_AT_ONCE: usize = 8;

/// The state bucket for a rollback, which goes on without it: `Err` says why there is none.
async fn rollback_bucket(
    projects: &dyn ProjectsApi,
    project: &ProjectId,
) -> Result<String, String> {
    match projects.get_project(project).await {
        Ok(Some(found)) => Ok(state_bucket(found.number)),
        Ok(None) => Err(format!("project {project} was not found")),
        Err(err) => Err(format!("cannot read project {project}: {err}")),
    }
}

/// A rollback's read of the project and the state bucket, cut off after
/// [`ROLLBACK_BUCKET_LIMIT`]: a bucket that does not answer counts as unread.
/// Only the objects whose names `local` lacks are read: the local file counts anyway.
async fn rollback_bucket_backups(
    ports: DomainPorts<'_>,
    project: &ProjectId,
    domain: &str,
    local: &BTreeSet<String>,
) -> BucketBackups {
    let read = async {
        let bucket = rollback_bucket(ports.projects, project).await?;
        let files = bucket_backups(ports.objects, &bucket, domain, local)
            .await
            .map_err(|err| err.to_string())?;
        Ok((bucket, files))
    };
    within(ports.pause, ROLLBACK_BUCKET_LIMIT, read)
        .await
        .unwrap_or_else(|| {
            Err(format!(
                "the project and the state bucket did not answer within {} s",
                ROLLBACK_BUCKET_LIMIT.as_secs()
            ))
        })
}

/// Every backup object of `domain` in `bucket`, read [`BACKUP_READS_AT_ONCE`] at a time, except
/// those named in `unread` (listed only). Objects whose names are not backup file names are left
/// out, as on this machine.
async fn bucket_backups(
    objects: &dyn StateStore,
    bucket: &str,
    domain: &str,
    unread: &BTreeSet<String>,
) -> Result<Vec<BucketObject>, DomainError> {
    let prefix = backup_prefix(domain);
    let listed = objects
        .list(bucket, &prefix)
        .await
        .map_err(read(format!("the DNS backups in gs://{bucket}/{prefix}")))?;
    let mut found = Vec::new();
    let mut to_read = Vec::new();
    for object in listed {
        let Some(name) = object
            .object
            .strip_prefix(&prefix)
            .filter(|name| is_backup_file_name(name))
        else {
            continue;
        };
        let found_object = BucketObject {
            name: name.to_owned(),
            location: format!("gs://{bucket}/{}", object.object),
            bytes: None,
        };
        if unread.contains(&found_object.name) {
            found.push(found_object);
        } else {
            to_read.push((object, found_object));
        }
    }
    for chunk in to_read.chunks(BACKUP_READS_AT_ONCE) {
        let reads = join_all(chunk.iter().map(|(object, found_object)| async move {
            objects
                .read(object)
                .await
                .map_err(read(found_object.location.clone()))
        }))
        .await;
        for ((_, found_object), stored) in chunk.iter().zip(reads) {
            // Deleted since the listing: not a backup any more.
            if let Some(stored) = stored? {
                found.push(BucketObject {
                    name: found_object.name.clone(),
                    location: found_object.location.clone(),
                    bytes: Some(stored.bytes),
                });
            }
        }
    }
    Ok(found)
}

/// `file` as a backup of `domain`: it must parse, be about `domain` and carry the time its name
/// says. With `now` (a backup from the state bucket, which others can write), it must not be
/// taken later than `now` plus [`BACKUP_CLOCK_SKEW`]: a backup "from the future" would be the
/// newest one a rollback restores.
fn checked_backup(
    domain: &str,
    file: &BackupFile,
    location: &str,
    now: Option<u64>,
) -> Result<DnsBackup, std::io::Error> {
    let invalid = |message: String| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let backup = DnsBackup::parse(&file.bytes, location)?;
    if backup.domain != domain {
        return Err(invalid(format!(
            "{location} is a DNS backup of {}, not of {domain}",
            backup.domain
        )));
    }
    if !backup_name_matches(&file.name, backup.taken_at) {
        return Err(invalid(format!(
            "{location} says it was taken at {}, which its name does not match",
            backup.taken_at
        )));
    }
    if let Some(now) = now
        && backup.taken_at > now.saturating_add(BACKUP_CLOCK_SKEW)
    {
        return Err(invalid(format!(
            "{location} says it was taken at {}, after now ({now}, unix seconds)",
            backup.taken_at
        )));
    }
    Ok(backup)
}

/// The backups of `domain` on this machine, by name, before the bucket is read.
struct LocalSide {
    by_name: BTreeMap<String, KeptBackup>,
    /// Local copies of the bucket's that fail the checks: (bytes, location, why).
    rejected: BTreeMap<String, (Vec<u8>, String, String)>,
    /// Left out here already (see [`BackupSet::skipped`]).
    skipped: Vec<(String, String)>,
}

/// The backups of `domain` on this machine: one taken here must pass [`checked_backup`] (an
/// error otherwise), a copy of the bucket's is checked as the bucket's objects are and left out
/// otherwise. A copy and a backup taken here under one name with other bytes are an error, but
/// `rollback` uses the one taken here and says so.
fn read_local(
    backups: &dyn DnsBackups,
    domain: &str,
    rollback: bool,
    now: u64,
) -> Result<LocalSide, DomainError> {
    let mut side = LocalSide {
        by_name: BTreeMap::new(),
        rejected: BTreeMap::new(),
        skipped: Vec::new(),
    };
    for (file, location, origin) in backups.list(domain).map_err(DomainError::Backups)? {
        let copied = origin == BackupOrigin::StateBucket;
        let backup = match checked_backup(domain, &file, &location, copied.then_some(now)) {
            Ok(backup) => backup,
            Err(err) if copied => {
                side.rejected
                    .insert(file.name, (file.bytes, location, err.to_string()));
                continue;
            }
            Err(err) => return Err(DomainError::Backups(err)),
        };
        if let Some(earlier) = side.by_name.get(&file.name) {
            let earlier_location = earlier.local.clone().unwrap_or_default();
            if earlier.file.bytes != file.bytes {
                if !rollback {
                    return Err(DomainError::Backups(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "the DNS backups {earlier_location} and {location} have the same \
                             name but differ: zcd does not pick one. Compare them and move the \
                             wrong one away"
                        ),
                    )));
                }
                let (copy, own) = if copied {
                    (&location, &earlier_location)
                } else {
                    (&earlier_location, &location)
                };
                side.skipped.push((
                    file.name.clone(),
                    format!("{copy} differs from {own}, taken on this machine, which counts"),
                ));
            }
            // The same name twice: the one taken here counts.
            if copied {
                continue;
            }
        }
        side.by_name.insert(
            file.name.clone(),
            KeptBackup {
                file,
                backup,
                local: Some(location),
                copied,
                bucket: None,
                bucket_unread: false,
            },
        );
    }
    Ok(side)
}

/// The backups of `domain` on this machine (`local`) and in the state bucket (`bucket`, already
/// read), merged by name (module docs). `rollback` goes on without the bucket, and on a name
/// whose copies differ it takes the local one; every other mode fails then. A backup from the
/// bucket that fails [`checked_backup`] is left out with a note.
fn merge_backups(
    domain: &str,
    local: LocalSide,
    bucket: BucketBackups,
    rollback: bool,
    now: u64,
) -> Result<BackupSet, DomainError> {
    let LocalSide {
        mut by_name,
        rejected,
        skipped,
    } = local;
    let mut set = BackupSet {
        skipped,
        ..BackupSet::default()
    };
    match bucket {
        // Only a rollback has no bucket (the project or the bucket could not be read in time).
        Err(why) => set.unread = Some(why),
        Ok((bucket, objects)) => {
            set.bucket = Some(bucket);
            for object in objects {
                let BucketObject {
                    name,
                    location,
                    bytes,
                } = object;
                let Some(bytes) = bytes else {
                    // Listed only: a rollback uses the local file of that name.
                    if let Some(kept) = by_name.get_mut(&name) {
                        kept.bucket = Some(location);
                        kept.bucket_unread = true;
                    }
                    continue;
                };
                let file = BackupFile { name, bytes };
                let local = match (by_name.get_mut(&file.name), rejected.get(&file.name)) {
                    (Some(kept), _) if kept.file.bytes == file.bytes => {
                        kept.bucket = Some(location);
                        continue;
                    }
                    (Some(kept), _) => kept.local.clone().unwrap_or_default(),
                    // Left out here already, with the same bytes.
                    (None, Some((bytes, _, _))) if *bytes == file.bytes => continue,
                    // Neither counts in a rollback: the local copy failed the checks.
                    (None, Some((_, local, _))) if rollback => {
                        set.skipped.push((
                            file.name,
                            format!("{location} differs from {local}, an earlier copy of it"),
                        ));
                        continue;
                    }
                    (None, Some((_, local, _))) => local.clone(),
                    (None, None) => {
                        match checked_backup(domain, &file, &location, Some(now)) {
                            Ok(backup) => {
                                by_name.insert(
                                    file.name.clone(),
                                    KeptBackup {
                                        file,
                                        backup,
                                        local: None,
                                        copied: false,
                                        bucket: Some(location),
                                        bucket_unread: false,
                                    },
                                );
                            }
                            Err(err) => set.skipped.push((file.name, err.to_string())),
                        }
                        continue;
                    }
                };
                // One name, other bytes here and there.
                if !rollback {
                    return Err(DomainError::BackupConflict {
                        local,
                        bucket: location,
                    });
                }
                set.conflicts.push((local, location));
            }
        }
    }
    set.skipped
        .extend(rejected.into_iter().map(|(name, (_, _, why))| (name, why)));
    set.kept = by_name.into_values().collect();
    set.kept
        .sort_by(|a, b| (a.backup.taken_at, &a.file.name).cmp(&(b.backup.taken_at, &b.file.name)));
    Ok(set)
}

/// Hosting side: the site and the custom domain.
struct FirebaseSide {
    /// The project's number: its state bucket holds the DNS backups.
    number: ProjectNumber,
    site: SiteChoice,
    /// `None` until the custom domain exists; a deleted one that Firebase still returns is here
    /// too ([`FirebaseSide::live`] leaves it out).
    existing: Option<CustomDomain>,
    /// Every site of the project the domain is bound to, sorted (the plan digest: a binding
    /// made elsewhere between plan and apply makes the plan stale).
    bound_on: Vec<String>,
    /// The warning of a paid project whose spend reached its ceiling this month (alert mode).
    ceiling_alert: Option<String>,
    /// `--apply-dns` and `--cutover` in a paid project an app is moving into
    /// ([`observe_move`]): the project it leaves and where the domain is still bound there.
    moving: Option<Moving>,
}

/// The project an app is leaving for this (paid) project, as its move records it: a CNAME to one
/// of its sites is the app's own old record ([`address_changes_moving`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Moving {
    from_project: ProjectId,
    /// Every Hosting site of `from_project`, sorted.
    sites: Vec<String>,
    /// The sites of `from_project` the domain is still bound to, sorted.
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
    now: SystemTime,
    read_move: bool,
) -> Result<FirebaseSide, DomainError> {
    if let Some(site) = default_domain_site(&request.domain) {
        return Err(DomainError::DefaultDomain {
            domain: request.domain.clone(),
            site: site.0,
        });
    }
    let project = read_project(ports.projects, &request.project).await?;
    let mirror = MirrorSource::of(&project.labels, ports.run, ports.projects);
    let (verdict, state) =
        guarded_state(ports.objects, mirror, &request.project, project.number).await;
    if verdict != Verdict::Clear {
        return Err(DomainError::Guard(verdict));
    }
    let ceiling_alert = state
        .as_ref()
        .and_then(|state| crate::audit::ceiling_alert_note(state, now));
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
    let moving = if !read_move {
        None
    } else if project.labels.contains_key(LABEL_GRADUATE) {
        observe_move(ports, request, project.number).await?
    } else {
        observe_abort(ports, request, project.number).await?
    };
    Ok(FirebaseSide {
        number: project.number,
        site,
        existing,
        bound_on,
        ceiling_alert,
        moving,
    })
}

/// The move of the app into `request.project`, when its progress object (in the project's state
/// bucket) records one: the zero-cost project it leaves, that project's sites, and those the
/// domain is still bound to. A progress object zcd cannot read fails closed.
async fn observe_move(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
    number: ProjectNumber,
) -> Result<Option<Moving>, DomainError> {
    let at = progress_location(number);
    let Some(stored) = ports
        .objects
        .read(&at)
        .await
        .map_err(read(format!("gs://{}/{}", at.bucket, at.object)))?
    else {
        return Ok(None);
    };
    let progress = parse_progress(&at, &stored.bytes)?;
    if progress.to_project != request.project || progress.direction != Direction::Up {
        return Ok(None);
    }
    moving_from(ports, request, progress.from_project)
        .await
        .map(Some)
}

/// The move out of `request.project` (a zero-cost project) that an abort is taking back, when a
/// pointer in its state bucket names a paid project whose progress object records that abort:
/// the domain comes back here from that project, and a CNAME to one of its sites is the app's own
/// record. A pointer or progress object zcd cannot read counts as no abort (a CNAME elsewhere
/// then stays foreign).
async fn observe_abort(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
    number: ProjectNumber,
) -> Result<Option<Moving>, DomainError> {
    let bucket = state_bucket(number);
    let pointers = ports
        .objects
        .list(&bucket, "graduate/")
        .await
        .map_err(read(format!("gs://{bucket}/graduate/")))?;
    for at in pointers {
        let Some(stored) = ports
            .objects
            .read(&at)
            .await
            .map_err(read(format!("gs://{}/{}", at.bucket, at.object)))?
        else {
            continue;
        };
        let Ok(pointer) = serde_json::from_slice::<Pointer>(&stored.bytes) else {
            continue;
        };
        let Some(paid) = ports
            .projects
            .get_project(&pointer.to_project)
            .await
            .map_err(read(format!("project {}", pointer.to_project)))?
        else {
            continue;
        };
        let progress_at = progress_location(paid.number);
        let Some(stored) = ports
            .objects
            .read(&progress_at)
            .await
            .map_err(read(format!(
                "gs://{}/{}",
                progress_at.bucket, progress_at.object
            )))?
        else {
            continue;
        };
        let Ok(progress) = parse_progress(&progress_at, &stored.bytes) else {
            continue;
        };
        if progress.from_project == request.project
            && progress.direction == Direction::Up
            && progress.aborting()
        {
            return moving_from(ports, request, pointer.to_project)
                .await
                .map(Some);
        }
    }
    Ok(None)
}

/// The sites of `from` (the project the domain leaves) and those it is still bound to there.
async fn moving_from(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
    from: ProjectId,
) -> Result<Moving, DomainError> {
    let mut sites = Vec::new();
    let mut bound_on = Vec::new();
    for site in ports
        .hosting
        .list_sites(&from)
        .await
        .map_err(read(format!("the Hosting sites of {from}")))?
    {
        let bound = ports
            .hosting
            .list_custom_domains(&from, &site.id)
            .await
            .map_err(read(format!("the custom domains of site {}", site.id.0)))?
            .iter()
            .any(|found| !found.is_deleted() && normalize_name(&found.domain) == request.domain);
        if bound {
            bound_on.push(site.id.0.clone());
        }
        sites.push(site.id.0);
    }
    sites.sort();
    bound_on.sort();
    Ok(Moving {
        from_project: from,
        sites,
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
    /// Rollback: where that backup comes from ([`KeptBackup::source`]).
    restore_from: Option<String>,
    /// Rollback: that backup came from the state bucket ([`KeptBackup::taken_from_bucket`]).
    restore_from_bucket: bool,
    /// `--apply-dns` and `--cutover`: the release that refreshed the CDN after `HOST_ACTIVE`
    /// ([`refreshed_after_host_active`]).
    refreshed: Option<String>,
    /// `--apply-dns` and `--cutover` on a live custom domain: its DNS backups (merged), which the
    /// refresh release must name.
    local_backups: Option<LocalBackups>,
    /// Every mode but the default: the DNS backups of the domain, here and in the bucket.
    backups: Option<BackupSet>,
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
    /// The move into this project; left out when there is none, so other digests stay as they
    /// were.
    #[serde(skip_serializing_if = "Option::is_none")]
    moving: Option<&'a Moving>,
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
            moving: side.and_then(|f| f.moving.as_ref()),
        })
    }
}

fn dns_port<'a>(
    ports: DomainPorts<'a>,
    action: DomainAction,
) -> Result<&'a dyn DnsApi, DomainError> {
    ports.dns.ok_or(DomainError::NeedsCloudflare(action.flag()))
}

async fn observe(
    ports: DomainPorts<'_>,
    request: &DomainRequest,
    now: SystemTime,
) -> Result<Observed, DomainError> {
    if request.action == DomainAction::Print {
        // The default mode reads Google Cloud only.
        return Ok(Observed {
            firebase: Some(observe_firebase(ports, request, now, false).await?),
            zone: None,
            names: Vec::new(),
            records: Vec::new(),
            backup: None,
            restore_from: None,
            restore_from_bucket: false,
            refreshed: None,
            local_backups: None,
            backups: None,
        });
    }
    let dns = dns_port(ports, request.action)?;
    let domain = &request.domain;
    let rollback = request.action == DomainAction::Rollback;
    let firebase = if rollback {
        None
    } else {
        Some(observe_firebase(ports, request, now, true).await?)
    };
    let zone = dns
        .find_zone(domain)
        .await
        .map_err(read(format!("the Cloudflare zone of {domain}")))?
        .ok_or_else(|| DomainError::NoZone {
            domain: domain.clone(),
        })?;
    check_backup_domain(domain).map_err(DomainError::Backups)?;
    let now_s = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let local = read_local(ports.backups, domain, rollback, now_s)?;
    // The state bucket of the project read above; a rollback reads the project for it only if
    // it can, only for a short while, and only the backups this machine lacks.
    let bucket = match &firebase {
        Some(side) => {
            let bucket = state_bucket(side.number);
            let files = bucket_backups(ports.objects, &bucket, domain, &BTreeSet::new()).await?;
            Ok((bucket, files))
        }
        None => {
            let names: BTreeSet<String> = local.by_name.keys().cloned().collect();
            rollback_bucket_backups(ports, &request.project, domain, &names).await
        }
    };
    let mut backups = merge_backups(domain, local, bucket, rollback, now_s)?;
    if rollback {
        // Kept here before the apply, so it works from this machine even if the bucket stops
        // answering in between (billing unlinked meanwhile).
        backups.copied = copy_bucket_backups(ports.backups, domain, &mut backups)?;
    }
    let (names, backup, restore_from, restore_from_bucket) = match &firebase {
        None => {
            let all = backups.backups();
            let chosen = pre_firebase_backup(&all, &zone.0)
                .and_then(|chosen| all.iter().position(|b| std::ptr::eq(b, chosen)))
                .map(|index| &backups.kept[index])
                .ok_or_else(|| DomainError::NoBackup {
                    domain: domain.clone(),
                    zone: zone.0.clone(),
                    unread: backups.unread.clone(),
                })?;
            (
                vec![domain.clone()],
                Some(chosen.backup.clone()),
                Some(chosen.source(backups.bucket.is_some())),
                chosen.taken_from_bucket(),
            )
        }
        // First run: the plan only creates the custom domain (anew over a deleted one), and no
        // record is known yet.
        Some(side) if side.live().is_none() => (Vec::new(), None, None, false),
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
            (names, None, None, false)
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
            let local_backups = LocalBackups::of(&backups.backups());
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
        restore_from,
        restore_from_bucket,
        refreshed,
        local_backups,
        backups: Some(backups),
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
            // While the app moves here, a CNAME to a site of the project it leaves is its own old
            // record: replaced like Firebase's, without `--cutover`.
            let moved_from: Vec<String> = side
                .moving
                .as_ref()
                .map(|moving| moving.sites.clone())
                .unwrap_or_default();
            let current: Vec<RecordData> = obs
                .records
                .iter()
                .map(|r| r.record.clone())
                .filter(|r| &r.name == domain)
                .collect();
            // The domain serves from the old site with its certificate: the new site takes the
            // traffic only once Firebase has checked the records it asked for, and asks for a
            // certificate TXT record only when it needs one (verified live, with and without).
            let moving_live = points_to_any_site(&current, &moved_from);
            let mut address = DnsPlan::default();
            for name in &address_names {
                let plan = address_changes_moving(
                    name,
                    &side.site.id.0,
                    &moved_from,
                    &obs.records,
                    &wanted,
                    cutover,
                );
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
            if !acme_known && !address.changes.is_empty() && !moving_live {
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
            if let Some(moving) = &side.moving {
                if moving_live {
                    notes.push(format!(
                        "{domain} moves here from project {}: zcd writes only the records \
                         Firebase asks for, and the old site serves the domain until the new one \
                         takes over",
                        moving.from_project
                    ));
                }
                // The address records are the new site's: Firebase's own, or exactly the ones
                // the new custom domain asks for.
                let asked: Vec<RecordData> = side
                    .required()
                    .iter()
                    .chain(side.present())
                    .map(RecordData::wanted)
                    .collect();
                let asked_address: Vec<&RecordData> = asked
                    .iter()
                    .filter(|w| &w.name == domain && is_address(&w.kind))
                    .collect();
                let after_address: Vec<&RecordData> =
                    after.iter().filter(|r| is_address(&r.kind)).collect();
                let as_asked = !asked_address.is_empty()
                    && after_address
                        .iter()
                        .all(|r| asked_address.iter().any(|w| w.same_record(r)))
                    && asked_address
                        .iter()
                        .all(|w| after_address.iter().any(|r| r.same_record(w)));
                let serves_new = points_to_firebase(&after, &side.site.id.0) || as_asked;
                if moving.bound_on.is_empty() && serves_new {
                    // The old site no longer has the domain: its TXT records zcd wrote go.
                    let all = obs
                        .backups
                        .as_ref()
                        .map(BackupSet::backups)
                        .unwrap_or_default();
                    let zone = obs.zone.as_ref().map_or("", |zone| zone.0.as_str());
                    let before = pre_firebase_backup(&all, zone);
                    let gone =
                        moved_away_records(domain, &moving.sites, &obs.records, &asked, &all, zone);
                    if before.is_none() {
                        notes.push(format!(
                            "no DNS backup of {domain} from before it pointed at Firebase: zcd \
                             cannot tell which TXT records of the old site it wrote, so it removes \
                             none; remove an old `hosting-site=` or `_acme-challenge` value by hand"
                        ));
                    }
                    writes.extend(dns_steps(gone));
                }
            }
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
            // Backups only this machine has go to the bucket first. Copying them changes no
            // backup count, so the refresh decision above stays as it is.
            let upload = obs
                .backups
                .as_ref()
                .map(BackupSet::local_only)
                .unwrap_or_default();
            if !upload.is_empty() {
                steps.insert(0, DomainStep::UploadBackups { names: upload });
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
                 seconds; backup {}). TXT and CAA records zcd added stay: they do not move \
                 visitors, and a later --apply-dns reuses them. The Firebase custom domain stays \
                 bound.",
                backup.taken_at,
                obs.restore_from.as_deref().unwrap_or("unknown")
            ));
            if obs.restore_from_bucket {
                notes.push(format!(
                    "the backup restored comes from the state bucket, not from a zcd run on \
                     this machine: other machines and the kill switch's account can write the \
                     bucket. Check that the records below are the ones {domain} had before it \
                     pointed at Firebase before you apply"
                ));
            }
            if let Some(set) = &obs.backups {
                if let Some(why) = &set.unread {
                    notes.push(format!(
                        "the state bucket could not be read ({why}): only the DNS backups on \
                         this machine count, and the new backup is kept locally only"
                    ));
                }
                if let Some(copied) = &set.copied {
                    notes.push(format!("{copied}, so the apply needs no bucket for them"));
                }
                for (local, bucket) in &set.conflicts {
                    notes.push(format!(
                        "the DNS backup {local} and its copy {bucket} differ: the local one \
                         counts. Compare them; the account of the kill switch may write the \
                         state bucket"
                    ));
                }
            }
            (None, Some(backup.taken_at))
        }
        (None, None) => (None, None),
    };
    for (name, why) in obs.backups.iter().flat_map(|set| &set.skipped) {
        notes.push(format!(
            "the DNS backup {name} from the state bucket is left out: {why}"
        ));
    }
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
    let obs = observe(ports, &request, now).await?;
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
    let obs = observe(ports, request, now).await?;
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
        mut notes,
        refreshed,
    } = decide(request, obs);
    notes.extend(
        obs.firebase
            .as_ref()
            .and_then(|firebase| firebase.ceiling_alert.clone()),
    );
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
    /// When the apply runs: backups from the state bucket taken later are left out.
    now: SystemTime,
}

impl<'a> DomainState<'a> {
    /// Observer over `ports` at `now`.
    pub fn new(ports: DomainPorts<'a>, now: SystemTime) -> Self {
        Self { ports, now }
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
        let obs = observe(self.ports, &spec.request(), self.now)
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
        let mirror = MirrorSource::of(&project.labels, ports.run, ports.projects);
        let verdict = guarded_state(ports.objects, mirror, &request.project, project.number)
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
        &DomainState::new(ports, now),
        now,
    )
    .await?;
    let mut obs = observe(ports, &request, now).await?;
    if decide(&request, &obs).spec != **spec {
        return Err(DomainError::PlanMismatch { id: id.clone() });
    }
    let copied = match &mut obs.backups {
        Some(set) => copy_bucket_backups(ports.backups, &spec.domain, set)?,
        None => None,
    };
    let ceiling_alert = obs
        .firebase
        .as_ref()
        .and_then(|firebase| firebase.ceiling_alert.clone());
    let mut executor = Executor::new(ports, spec, now, obs.local_backups, obs.backups)?;
    executor.out.done.extend(copied);
    let result = executor.run().await.map(|mut applied| {
        applied.warnings.extend(ceiling_alert);
        applied
    });
    store.remove(id).map_err(ApplyError::Store)?;
    result
}

/// Copies the backups of `set` that only the state bucket has to this machine, kept apart as
/// copies ([`BackupOrigin::StateBucket`]), so that a later rollback works here while the bucket
/// cannot be read. A write to disk, not a plan step; `set` then lists the copies as local. The
/// line for the report, if it copied any.
fn copy_bucket_backups(
    backups: &dyn DnsBackups,
    domain: &str,
    set: &mut BackupSet,
) -> Result<Option<String>, DomainError> {
    let mut copied = Vec::new();
    for kept in set.kept.iter_mut().filter(|kept| kept.local.is_none()) {
        let location = backups
            .save(domain, &kept.file, BackupOrigin::StateBucket)
            .map_err(DomainError::Backups)?;
        kept.local = Some(location.clone());
        kept.copied = true;
        copied.push(location);
    }
    Ok((!copied.is_empty()).then(|| {
        format!(
            "copied {} DNS backup(s) of {domain} that only the state bucket had to this machine: \
             {}",
            copied.len(),
            copied.join(", ")
        )
    }))
}

struct Executor<'a> {
    ports: DomainPorts<'a>,
    /// Cloudflare and the zone; `None` for a plan of the default mode (Google only).
    cloudflare: Option<(&'a dyn DnsApi, ZoneId)>,
    spec: &'a DomainSpec,
    now: SystemTime,
    /// The DNS backups of the domain: as observed before the steps, then with this run's own
    /// backup. The refresh release names them ([`refresh_message`]).
    local_backups: Option<LocalBackups>,
    /// The backups as observed (every mode but the default).
    backups: Option<BackupSet>,
    out: DomainApplied,
}

impl<'a> Executor<'a> {
    fn new(
        ports: DomainPorts<'a>,
        spec: &'a DomainSpec,
        now: SystemTime,
        local_backups: Option<LocalBackups>,
        backups: Option<BackupSet>,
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
            backups,
            out: DomainApplied {
                domain: spec.domain.clone(),
                rolled_back: spec.action == DomainAction::Rollback,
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
            DomainStep::UploadBackups { names } => self.upload(names).await,
            DomainStep::Dns { change } => {
                self.change(change).await?;
                self.out.done.push(change.describe());
                Ok(())
            }
            DomainStep::CreateCustomDomain => self.create_custom_domain().await,
            DomainStep::RefreshAfterHostActive => self.refresh().await,
        }
    }

    /// The observed backups; every plan with a backup or upload step has them.
    fn backup_set(&self) -> Result<&BackupSet, DomainError> {
        self.backups.as_ref().ok_or_else(|| {
            DomainError::Backups(std::io::Error::other("the DNS backups were not read"))
        })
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
        let bytes = backup.to_bytes().map_err(DomainError::Backups)?;
        let rollback = self.spec.action == DomainAction::Rollback;
        let set = self.backup_set()?;
        let taken: BTreeSet<String> = set.names().into_iter().map(str::to_owned).collect();
        // The state bucket first, under a name free here and there; a rollback goes on without
        // it. The last name the write tried: a write cut off by the time limit (or failed with
        // an unclear outcome) may have landed under it, so this machine keeps the same name.
        let attempted = std::sync::Mutex::new(None);
        let (stored, kept_locally_only) = match &set.bucket {
            Some(bucket) if rollback => {
                let write = self.write_new_backup(bucket, &backup, &bytes, &taken, &attempted);
                match within(self.ports.pause, ROLLBACK_BUCKET_LIMIT, write).await {
                    Some(Ok(stored)) => (Some(stored), None),
                    Some(Err(err)) => (None, Some(err.to_string())),
                    None => (
                        None,
                        Some(format!(
                            "the state bucket did not answer within {} s",
                            ROLLBACK_BUCKET_LIMIT.as_secs()
                        )),
                    ),
                }
            }
            Some(bucket) => (
                Some(
                    self.write_new_backup(bucket, &backup, &bytes, &taken, &attempted)
                        .await?,
                ),
                None,
            ),
            None if rollback => (
                None,
                Some(
                    set.unread
                        .clone()
                        .unwrap_or_else(|| "the state bucket was not read".to_owned()),
                ),
            ),
            None => {
                return Err(DomainError::Backups(std::io::Error::other(
                    "the state bucket was not read, so the backup cannot go there",
                )));
            }
        };
        let tried = attempted
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let name = match (&stored, tried) {
            (Some((name, _)), _) => name.clone(),
            (None, Some(tried)) => tried,
            (None, None) => (0u32..)
                .map(|attempt| backup_file_name(backup.taken_at, attempt))
                .find(|name| !taken.contains(name))
                .unwrap_or_else(|| backup_file_name(backup.taken_at, 0)),
        };
        let location = self
            .ports
            .backups
            .save(
                &self.spec.domain,
                &BackupFile { name, bytes },
                BackupOrigin::ThisMachine,
            )
            .map_err(DomainError::Backups)?;
        // The writes after it make any earlier refresh release stale.
        self.local_backups = Some(LocalBackups::after(self.local_backups, backup.taken_at));
        let also = match (&stored, &kept_locally_only) {
            (Some((_, object)), _) => format!(" and {object}"),
            (None, Some(why)) => format!(" (kept locally only: {why})"),
            (None, None) => String::new(),
        };
        self.out.done.push(format!(
            "backed up {} record(s) of {} to {location}{also}",
            backup.records.len(),
            names.join(", ")
        ));
        if let Some(why) = kept_locally_only {
            self.out.warnings.push(format!(
                "the DNS backup {location} is kept locally only, not in the state bucket \
                 ({why}); the next `zcd domain {} --apply-dns` copies it there",
                self.spec.domain
            ));
        }
        self.out.backup = Some(location);
        Ok(())
    }

    /// Writes `bytes` to the bucket under the first name `<taken_at>[-n].json` that neither
    /// `taken` nor the bucket has (create only; a 412 moves on to the next suffix). Returns the
    /// name and the object; `attempted` holds the name of the latest write sent, also when this
    /// future is dropped or fails.
    async fn write_new_backup(
        &self,
        bucket: &str,
        backup: &DnsBackup,
        bytes: &[u8],
        taken: &BTreeSet<String>,
        attempted: &std::sync::Mutex<Option<String>>,
    ) -> Result<(String, String), DomainError> {
        let domain = &self.spec.domain;
        let mut attempt = 0u32;
        let mut conflicts = 0u32;
        loop {
            let name = backup_file_name(backup.taken_at, attempt);
            attempt += 1;
            if taken.contains(&name) {
                continue;
            }
            let object = backup_object(bucket, domain, &name);
            let location = format!("gs://{}/{}", object.bucket, object.object);
            *attempted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(name.clone());
            match self
                .ports
                .objects
                .write(&object, bytes, WritePrecondition::DoesNotExist)
                .await
            {
                Ok(_) => return Ok((name, location)),
                Err(PortError::Conflict { .. }) if conflicts < BACKUP_NAME_CONFLICTS => {
                    conflicts += 1;
                }
                Err(source) => {
                    return Err(DomainError::BackupWrite {
                        object: location,
                        source,
                    });
                }
            }
        }
    }

    /// Copies the backups `names` that only this machine has to the state bucket (create only;
    /// an object of that name with the same bytes is already done, other bytes are an error).
    async fn upload(&mut self, names: &[String]) -> Result<(), DomainError> {
        let set = self.backup_set()?;
        let Some(bucket) = set.bucket.as_deref() else {
            return Err(DomainError::Backups(std::io::Error::other(
                "the state bucket was not read, so no backup can go there",
            )));
        };
        let domain = &self.spec.domain;
        for name in names {
            let kept = set
                .kept
                .iter()
                .find(|kept| &kept.file.name == name && kept.local.is_some())
                .ok_or_else(|| {
                    DomainError::Backups(std::io::Error::other(format!(
                        "the DNS backup {name} of {domain} is no longer on this machine"
                    )))
                })?;
            let object = backup_object(bucket, domain, name);
            let location = format!("gs://{}/{}", object.bucket, object.object);
            match self
                .ports
                .objects
                .write(&object, &kept.file.bytes, WritePrecondition::DoesNotExist)
                .await
            {
                Ok(_) => {}
                // Written meanwhile (another run): the same bytes are this copy.
                Err(PortError::Conflict { .. }) => {
                    let there = self
                        .ports
                        .objects
                        .read(&object)
                        .await
                        .map_err(read(location.clone()))?;
                    if there.is_none_or(|there| there.bytes != kept.file.bytes) {
                        return Err(DomainError::BackupConflict {
                            local: kept.local.clone().unwrap_or_default(),
                            bucket: location,
                        });
                    }
                }
                Err(source) => {
                    return Err(DomainError::BackupWrite {
                        object: location,
                        source,
                    });
                }
            }
        }
        let line = format!(
            "copied {} DNS backup(s) of {domain} that only this machine had to gs://{bucket}/{}: \
             {}",
            names.len(),
            backup_prefix(domain),
            names.join(", ")
        );
        self.out.done.push(line);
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
