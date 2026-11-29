//! DNS side of `zcd domain`. Pure: which records to write, keep, refuse or restore. The reconciler
//! that reads and writes them is [`crate::reconcile::domain`].
//!
//! * Firebase asks for TXT records (ownership; `_acme-challenge.<name>` for the certificate) and
//!   address records (A `199.36.158.100` for an apex, often a CNAME to `<site>.web.app` for a
//!   subdomain), and every AAAA of the name must go.
//! * TXT records are only ever added: several TXT records may share a name.
//! * Address records (A, AAAA, CNAME) that are not Firebase's are **never** overwritten or
//!   deleted without `--cutover`: the whole address change of that name is held back
//!   instead, so Firebase's A never ends up next to the old one (round-robin between two hosts).
//! * Every record zcd writes for Firebase is DNS only (`proxied=false`, "grey cloud"), for good:
//!   Firebase issues and renews the certificate through these records.
//! * CAA: added only when the name or a parent already has CAA records, and then so that both
//!   `letsencrypt.org` and `pki.goog` may issue.
//! * Backups: every DNS-writing run first stores the records it may touch ([`DnsBackup`]);
//!   `--rollback` restores the address records of the domain from the newest backup taken
//!   before the domain pointed at Firebase ([`pre_firebase_backup`], [`rollback_changes`]).

use std::io;

use serde::{Deserialize, Serialize};

use crate::ports::{DnsRecord, DnsRecordKind, DnsRecordSpec, RequiredDnsRecord};

/// Firebase Hosting's A record.
pub const FIREBASE_A: &str = "199.36.158.100";
/// Certificate authorities a CAA set must allow for Firebase.
pub const CAA_ISSUERS: [&str; 2] = ["letsencrypt.org", "pki.goog"];
/// Version of the backup file format.
pub const BACKUP_SCHEMA: u32 = 1;
/// TTL of new records: 1 is Cloudflare's "automatic".
pub const AUTO_TTL: u32 = 1;

/// A DNS record in the form plans and backups store it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordData {
    /// Lower case, no trailing dot.
    pub name: String,
    /// `A`, `AAAA`, `CNAME`, `TXT`, `CAA` or another type as Cloudflare names it.
    pub kind: String,
    pub content: String,
    pub ttl: u32,
    pub proxied: bool,
}

impl RecordData {
    /// From a port record.
    pub fn from_spec(spec: &DnsRecordSpec) -> Self {
        Self {
            name: normalize_name(&spec.name),
            kind: kind_text(&spec.kind),
            content: spec.content.clone(),
            ttl: spec.ttl,
            proxied: spec.proxied,
        }
    }

    /// A record Firebase asks for, as zcd writes it: automatic TTL, DNS only.
    pub fn wanted(required: &RequiredDnsRecord) -> Self {
        Self {
            name: normalize_name(&required.name),
            kind: kind_text(&required.kind),
            content: required.content.clone(),
            ttl: AUTO_TTL,
            proxied: false,
        }
    }

    /// The port form.
    pub fn to_spec(&self) -> DnsRecordSpec {
        DnsRecordSpec {
            name: self.name.clone(),
            kind: kind_of(&self.kind),
            content: self.content.clone(),
            ttl: self.ttl,
            proxied: self.proxied,
        }
    }

    /// `A blog.example.com 199.36.158.100 (DNS only)`.
    pub fn line(&self) -> String {
        let cloud = if is_address(&self.kind) {
            if self.proxied {
                " (proxied)"
            } else {
                " (DNS only)"
            }
        } else {
            ""
        };
        format!("{} {} {}{cloud}", self.kind, self.name, self.content)
    }

    pub(crate) fn same_record(&self, other: &Self) -> bool {
        self.name == other.name && self.kind == other.kind && same_content(self, other)
    }
}

/// A record that exists, with its Cloudflare ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExistingRecord {
    pub id: String,
    pub record: RecordData,
}

impl From<&DnsRecord> for ExistingRecord {
    fn from(record: &DnsRecord) -> Self {
        Self {
            id: record.id.clone(),
            record: RecordData::from_spec(&record.spec),
        }
    }
}

/// `A`, `AAAA`, ... for a port kind.
pub fn kind_text(kind: &DnsRecordKind) -> String {
    match kind {
        DnsRecordKind::A => "A".to_owned(),
        DnsRecordKind::Aaaa => "AAAA".to_owned(),
        DnsRecordKind::Cname => "CNAME".to_owned(),
        DnsRecordKind::Txt => "TXT".to_owned(),
        DnsRecordKind::Caa => "CAA".to_owned(),
        DnsRecordKind::Other(other) => other.to_ascii_uppercase(),
    }
}

/// The port kind of `A`, `AAAA`, ...
pub fn kind_of(text: &str) -> DnsRecordKind {
    match text {
        "A" => DnsRecordKind::A,
        "AAAA" => DnsRecordKind::Aaaa,
        "CNAME" => DnsRecordKind::Cname,
        "TXT" => DnsRecordKind::Txt,
        "CAA" => DnsRecordKind::Caa,
        other => DnsRecordKind::Other(other.to_owned()),
    }
}

/// Lower case without a trailing dot.
pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A, AAAA or CNAME: the records that decide where visitors go.
pub fn is_address(kind: &str) -> bool {
    matches!(kind, "A" | "AAAA" | "CNAME")
}

/// An address record that sends visitors to the Firebase Hosting site `site`: Firebase's A
/// record, or a CNAME to `<site>.web.app` / `<site>.firebaseapp.com`. A CNAME to another site
/// (another project's, or someone else's) is not this site's and is treated as foreign.
pub fn is_firebase_record(record: &RecordData, site: &str) -> bool {
    match record.kind.as_str() {
        "A" => record.content.trim() == FIREBASE_A,
        "CNAME" => {
            let target = normalize_name(&record.content);
            let site = site.to_ascii_lowercase();
            target == format!("{site}.web.app") || target == format!("{site}.firebaseapp.com")
        }
        _ => false,
    }
}

/// An address record that sends visitors to any Firebase Hosting site.
fn is_any_firebase_record(record: &RecordData) -> bool {
    match record.kind.as_str() {
        "A" => record.content.trim() == FIREBASE_A,
        "CNAME" => {
            let target = normalize_name(&record.content);
            target.ends_with(".web.app") || target.ends_with(".firebaseapp.com")
        }
        _ => false,
    }
}

fn same_content(a: &RecordData, b: &RecordData) -> bool {
    match a.kind.as_str() {
        "CNAME" => normalize_name(&a.content) == normalize_name(&b.content),
        "TXT" => unquote(&a.content) == unquote(&b.content),
        _ => a.content.trim() == b.content.trim(),
    }
}

/// TXT content without surrounding quotes (Cloudflare may return either form).
fn unquote(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(text)
}

/// One record operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum DnsChange {
    Create {
        record: RecordData,
    },
    Update {
        id: String,
        from: RecordData,
        to: RecordData,
    },
    Delete {
        id: String,
        record: RecordData,
    },
}

impl DnsChange {
    /// One line for plans and reports.
    pub fn describe(&self) -> String {
        match self {
            Self::Create { record } => format!("create {}", record.line()),
            Self::Update { from, to, .. } => format!("replace {} with {}", from.line(), to.line()),
            Self::Delete { record, .. } => format!("delete {}", record.line()),
        }
    }
}

/// Changes of one kind of record, plus what was held back and why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsPlan {
    pub changes: Vec<DnsChange>,
    pub held_back: Vec<String>,
}

/// TXT records Firebase asks for: added when missing, never replacing anything.
pub fn txt_changes(existing: &[ExistingRecord], wanted: &[RecordData]) -> DnsPlan {
    let mut plan = DnsPlan::default();
    for want in wanted.iter().filter(|w| w.kind == "TXT") {
        let at_name = || existing.iter().filter(|e| e.record.name == want.name);
        if at_name().any(|e| e.record.same_record(want)) {
            continue;
        }
        if at_name().any(|e| e.record.kind == "CNAME") {
            plan.held_back.push(format!(
                "TXT {} {}: {} is a CNAME, which cannot share its name with other records; set \
                 this TXT by hand once the CNAME is gone",
                want.name, want.content, want.name
            ));
            continue;
        }
        let create = DnsChange::Create {
            record: want.clone(),
        };
        if !plan.changes.contains(&create) {
            plan.changes.push(create);
        }
    }
    plan
}

/// Names whose CAA records apply to `domain`, most specific first: the domain and its parents
/// down to two labels (CAA lookups climb the tree, RFC 8659).
pub fn caa_candidates(domain: &str) -> Vec<String> {
    let domain = normalize_name(domain);
    let labels: Vec<&str> = domain.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|start| labels[start..].join("."))
        .collect()
}

/// The issuer of a CAA `issue` record, e.g. `pki.goog` for `0 issue "pki.goog; x=y"`.
fn caa_issuer(content: &str) -> Option<String> {
    let mut parts = content.trim().splitn(3, ' ');
    let _flags = parts.next()?;
    let tag = parts.next()?;
    let value = parts.next()?.trim().trim_matches('"');
    let issuer = value.split(';').next().unwrap_or("").trim();
    (tag.eq_ignore_ascii_case("issue") && !issuer.is_empty()).then(|| issuer.to_ascii_lowercase())
}

/// CAA records to add at `holder`, the closest name that already has CAA records (`records`
/// are all records at that name). Nothing when no CAA exists: CAA is never introduced.
pub fn caa_changes(holder: &str, records: &[ExistingRecord]) -> Vec<DnsChange> {
    let caa: Vec<&ExistingRecord> = records.iter().filter(|r| r.record.kind == "CAA").collect();
    if caa.is_empty() {
        return Vec::new();
    }
    let present: Vec<String> = caa
        .iter()
        .filter_map(|r| caa_issuer(&r.record.content))
        .collect();
    CAA_ISSUERS
        .iter()
        .filter(|issuer| !present.iter().any(|p| p == *issuer))
        .map(|issuer| DnsChange::Create {
            record: RecordData {
                name: normalize_name(holder),
                kind: "CAA".to_owned(),
                content: format!("0 issue \"{issuer}\""),
                ttl: AUTO_TTL,
                proxied: false,
            },
        })
        .collect()
}

/// Address records of `name`: what Firebase asks for (`wanted`) for `site` against what exists.
///
/// * The site's Firebase records that exist stay; proxied ones become DNS only. A CNAME to
///   another Firebase site counts as foreign ([`is_firebase_record`]).
/// * Other address records (a foreign A, any AAAA, a foreign CNAME) are replaced or deleted
///   only with `cutover`; without it nothing of this name changes and the reason is returned in
///   [`DnsPlan::held_back`].
/// * Order: replacements first (no gap), then deletions, then creations (a CNAME cannot be
///   created next to an A and the other way round).
/// * When Firebase asks for no address record and none of Firebase's exists, nothing changes:
///   zcd does not delete records without knowing what replaces them.
pub fn address_changes(
    name: &str,
    site: &str,
    existing: &[ExistingRecord],
    wanted: &[RecordData],
    cutover: bool,
) -> DnsPlan {
    let name = normalize_name(name);
    let present: Vec<&ExistingRecord> = existing
        .iter()
        .filter(|e| e.record.name == name && is_address(&e.record.kind))
        .collect();
    let wanted: Vec<&RecordData> = wanted
        .iter()
        .filter(|w| w.name == name && is_address(&w.kind))
        .collect();
    let keeps = |record: &RecordData| {
        if wanted.is_empty() {
            is_firebase_record(record, site)
        } else {
            wanted.iter().any(|w| w.same_record(record))
        }
    };
    let (kept, extra): (Vec<&ExistingRecord>, Vec<&ExistingRecord>) =
        present.iter().partition(|e| keeps(&e.record));
    if wanted.is_empty() && kept.is_empty() {
        return DnsPlan::default();
    }
    let mut missing: Vec<&RecordData> = wanted
        .iter()
        .copied()
        .filter(|w| !kept.iter().any(|k| k.record.same_record(w)))
        .collect();
    let foreign: Vec<&ExistingRecord> = extra
        .iter()
        .copied()
        .filter(|e| !is_firebase_record(&e.record, site))
        .collect();
    let mut plan = DnsPlan::default();
    if !foreign.is_empty() && !cutover {
        let records: Vec<String> = foreign.iter().map(|e| e.record.line()).collect();
        let replacement: Vec<String> = missing.iter().map(|w| w.line()).collect();
        plan.held_back.push(format!(
            "{name}: {} {} not Firebase's; zcd does not overwrite or delete it without \
             `--cutover`{}",
            records.join(", "),
            if records.len() == 1 { "is" } else { "are" },
            if replacement.is_empty() {
                String::new()
            } else {
                format!(", which would put {} in its place", replacement.join(", "))
            }
        ));
        return plan;
    }
    let mut updates = Vec::new();
    let mut deletes = Vec::new();
    for kept in &kept {
        if kept.record.proxied {
            updates.push(DnsChange::Update {
                id: kept.id.clone(),
                from: kept.record.clone(),
                to: RecordData {
                    proxied: false,
                    ..kept.record.clone()
                },
            });
        }
    }
    for old in &extra {
        if let Some(index) = missing.iter().position(|w| w.kind == old.record.kind) {
            let want = missing.remove(index);
            updates.push(DnsChange::Update {
                id: old.id.clone(),
                from: old.record.clone(),
                to: RecordData {
                    ttl: old.record.ttl,
                    ..want.clone()
                },
            });
        } else {
            deletes.push(DnsChange::Delete {
                id: old.id.clone(),
                record: old.record.clone(),
            });
        }
    }
    plan.changes.extend(updates);
    plan.changes.extend(deletes);
    plan.changes.extend(
        missing
            .into_iter()
            .map(|w| DnsChange::Create { record: w.clone() }),
    );
    plan
}

/// Address records of `name` once `changes` are applied to `existing`.
pub fn address_records_after(
    name: &str,
    existing: &[ExistingRecord],
    changes: &[DnsChange],
) -> Vec<RecordData> {
    let name = normalize_name(name);
    let mut records: Vec<(Option<String>, RecordData)> = existing
        .iter()
        .filter(|e| e.record.name == name && is_address(&e.record.kind))
        .map(|e| (Some(e.id.clone()), e.record.clone()))
        .collect();
    for change in changes {
        match change {
            DnsChange::Create { record } if record.name == name && is_address(&record.kind) => {
                records.push((None, record.clone()));
            }
            DnsChange::Update { id, to, .. } => {
                for (record_id, record) in &mut records {
                    if record_id.as_deref() == Some(id) {
                        *record = to.clone();
                    }
                }
            }
            DnsChange::Delete { id, .. } => {
                records.retain(|(record_id, _)| record_id.as_deref() != Some(id));
            }
            DnsChange::Create { .. } => {}
        }
    }
    records.into_iter().map(|(_, record)| record).collect()
}

/// `true` when visitors of `name` reach only the Firebase site `site`: at least one of its
/// address records and no other.
pub fn points_to_firebase(records: &[RecordData], site: &str) -> bool {
    let address: Vec<&RecordData> = records.iter().filter(|r| is_address(&r.kind)).collect();
    !address.is_empty() && address.iter().all(|r| is_firebase_record(r, site))
}

// ---------------------------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------------------------

/// Records of the names a `zcd domain` run may touch, stored before its first write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsBackup {
    /// [`BACKUP_SCHEMA`].
    pub schema: u32,
    pub domain: String,
    /// Cloudflare zone ID.
    pub zone: String,
    /// Unix seconds.
    pub taken_at: u64,
    /// The names the backup covers (all records of each).
    pub names: Vec<String>,
    pub records: Vec<ExistingRecord>,
}

/// Local storage of DNS backups (`$XDG_STATE_HOME/zcd/dns-backups/<domain>/` in the CLI). Local
/// on purpose: `--rollback` must work while the kill switch has unlinked billing and the state
/// bucket is unreadable.
pub trait DnsBackups: Send + Sync {
    /// Stores a backup; returns where (shown to the user).
    fn save(&self, backup: &DnsBackup) -> io::Result<String>;
    /// Every backup of `domain`, oldest first.
    fn list(&self, domain: &str) -> io::Result<Vec<DnsBackup>>;
}

/// The newest backup of `zone` in which `domain` did not point at Firebase: the state a
/// rollback returns to (the old host, or no address record at all).
pub fn pre_firebase_backup<'a>(backups: &'a [DnsBackup], zone: &str) -> Option<&'a DnsBackup> {
    backups.iter().rev().find(|backup| {
        backup.zone == zone
            && !backup
                .records
                .iter()
                .any(|r| r.record.name == backup.domain && is_any_firebase_record(&r.record))
    })
}

/// Changes that make the address records of `backup.domain` equal to the backup again
/// (content, TTL and proxied flag as they were). TXT and CAA records are not touched.
pub fn rollback_changes(current: &[ExistingRecord], backup: &DnsBackup) -> Vec<DnsChange> {
    let name = &backup.domain;
    let target: Vec<&RecordData> = backup
        .records
        .iter()
        .map(|r| &r.record)
        .filter(|r| &r.name == name && is_address(&r.kind))
        .collect();
    let present: Vec<&ExistingRecord> = current
        .iter()
        .filter(|e| &e.record.name == name && is_address(&e.record.kind))
        .collect();
    let mut updates = Vec::new();
    let mut extra = Vec::new();
    let mut missing: Vec<&RecordData> = target.clone();
    for record in &present {
        match missing.iter().position(|t| t.same_record(&record.record)) {
            Some(index) => {
                let want = missing.remove(index);
                if want != &record.record {
                    updates.push(DnsChange::Update {
                        id: record.id.clone(),
                        from: record.record.clone(),
                        to: want.clone(),
                    });
                }
            }
            None => extra.push(*record),
        }
    }
    let mut deletes = Vec::new();
    for old in extra {
        if let Some(index) = missing.iter().position(|t| t.kind == old.record.kind) {
            let want = missing.remove(index);
            updates.push(DnsChange::Update {
                id: old.id.clone(),
                from: old.record.clone(),
                to: want.clone(),
            });
        } else {
            deletes.push(DnsChange::Delete {
                id: old.id.clone(),
                record: old.record.clone(),
            });
        }
    }
    let mut changes = updates;
    changes.extend(deletes);
    changes.extend(
        missing
            .into_iter()
            .map(|t| DnsChange::Create { record: t.clone() }),
    );
    changes
}

/// Checks a domain typed by the user: a lowercase DNS host name such as `blog.example.com`.
pub fn parse_domain(text: &str) -> Result<String, String> {
    let domain = normalize_name(text);
    if crate::manifest::is_valid_domain(&domain) {
        Ok(domain)
    } else {
        Err(format!(
            "`{text}` is not a DNS host name such as `example.com` or `blog.example.com`"
        ))
    }
}

/// What a record Firebase asks for is for, for the printed list.
pub fn purpose(record: &RequiredDnsRecord) -> &'static str {
    let name = normalize_name(&record.name);
    match record.kind {
        DnsRecordKind::Txt if name.starts_with("_acme-challenge.") => {
            "certificate (ACME challenge); keep it for renewals"
        }
        DnsRecordKind::Txt => "domain ownership; keep it",
        DnsRecordKind::A | DnsRecordKind::Cname => "sends visitors to Firebase Hosting",
        _ => "asked for by Firebase",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, kind: &str, content: &str) -> RecordData {
        RecordData {
            name: name.into(),
            kind: kind.into(),
            content: content.into(),
            ttl: AUTO_TTL,
            proxied: false,
        }
    }

    fn existing(id: &str, record: RecordData) -> ExistingRecord {
        ExistingRecord {
            id: id.into(),
            record,
        }
    }

    const NAME: &str = "example.com";
    const SITE: &str = "zcd-home";

    #[test]
    fn txt_records_are_added_never_replaced() {
        let present = [
            existing("t1", rec(NAME, "TXT", "\"v=spf1 -all\"")),
            existing("t2", rec("_acme-challenge.example.com", "TXT", "\"tok\"")),
        ];
        let wanted = [
            rec(NAME, "TXT", "hosting-site=zcd-home"),
            rec("_acme-challenge.example.com", "TXT", "tok"),
        ];
        let plan = txt_changes(&present, &wanted);
        assert_eq!(
            plan.changes,
            [DnsChange::Create {
                record: wanted[0].clone()
            }]
        );
        assert!(plan.held_back.is_empty());
    }

    #[test]
    fn a_fresh_name_gets_firebases_a_record_dns_only() {
        let plan = address_changes(NAME, SITE, &[], &[rec(NAME, "A", FIREBASE_A)], false);
        assert_eq!(
            plan.changes,
            [DnsChange::Create {
                record: rec(NAME, "A", FIREBASE_A)
            }]
        );
        assert!(matches!(&plan.changes[0], DnsChange::Create { record } if !record.proxied));
    }

    #[test]
    fn a_foreign_a_record_is_held_back_without_cutover() {
        let coolify = existing(
            "a1",
            RecordData {
                ttl: 120,
                proxied: true,
                ..rec(NAME, "A", "72.62.181.90")
            },
        );
        let aaaa = existing("a2", rec(NAME, "AAAA", "2001:db8::1"));
        let present = [coolify.clone(), aaaa.clone()];
        let wanted = [rec(NAME, "A", FIREBASE_A)];

        let held = address_changes(NAME, SITE, &present, &wanted, false);
        assert!(held.changes.is_empty(), "{:?}", held.changes);
        assert_eq!(held.held_back.len(), 1);
        assert!(
            held.held_back[0].contains("72.62.181.90"),
            "{:?}",
            held.held_back
        );
        assert!(
            held.held_back[0].contains("--cutover"),
            "{:?}",
            held.held_back
        );

        let cutover = address_changes(NAME, SITE, &present, &wanted, true);
        assert_eq!(
            cutover.changes,
            [
                DnsChange::Update {
                    id: "a1".into(),
                    from: coolify.record,
                    // TTL kept (lowered before the cutover), proxy off.
                    to: RecordData {
                        ttl: 120,
                        ..rec(NAME, "A", FIREBASE_A)
                    },
                },
                DnsChange::Delete {
                    id: "a2".into(),
                    record: aaaa.record
                },
            ]
        );
        assert!(cutover.held_back.is_empty());
        let after = address_records_after(NAME, &present, &cutover.changes);
        assert!(points_to_firebase(&after, SITE), "{after:?}");
    }

    #[test]
    fn firebase_records_that_exist_stay_and_lose_the_proxy() {
        let proxied = existing(
            "a1",
            RecordData {
                proxied: true,
                ..rec(NAME, "A", FIREBASE_A)
            },
        );
        let plan = address_changes(NAME, SITE, std::slice::from_ref(&proxied), &[], false);
        assert_eq!(
            plan.changes,
            [DnsChange::Update {
                id: "a1".into(),
                from: proxied.record,
                to: rec(NAME, "A", FIREBASE_A),
            }]
        );
        // Nothing asked for and nothing of Firebase's there: hands off.
        let foreign = [existing("a1", rec(NAME, "A", "72.62.181.90"))];
        assert_eq!(
            address_changes(NAME, SITE, &foreign, &[], true),
            DnsPlan::default()
        );
    }

    #[test]
    fn a_cname_replaces_an_a_record_in_a_safe_order() {
        let name = "blog.example.com";
        let present = [existing("a1", rec(name, "A", FIREBASE_A))];
        let wanted = [rec(name, "CNAME", "zcd-home.web.app")];
        // The old record is Firebase's: no --cutover needed.
        let plan = address_changes(name, SITE, &present, &wanted, false);
        assert_eq!(
            plan.changes,
            [
                DnsChange::Delete {
                    id: "a1".into(),
                    record: present[0].record.clone()
                },
                DnsChange::Create {
                    record: wanted[0].clone()
                },
            ]
        );
    }

    #[test]
    fn only_a_cname_to_this_site_is_firebases() {
        let name = "blog.example.com";
        // A CNAME to another Firebase site (another project's or someone else's) is foreign:
        // held back without --cutover, never silently repointed.
        let other = existing("c1", rec(name, "CNAME", "someone-else.web.app"));
        let wanted = [rec(name, "CNAME", "zcd-home.web.app")];
        let held = address_changes(name, SITE, std::slice::from_ref(&other), &wanted, false);
        assert!(held.changes.is_empty(), "{:?}", held.changes);
        assert!(
            held.held_back[0].contains("someone-else.web.app"),
            "{:?}",
            held.held_back
        );
        assert!(!points_to_firebase(
            std::slice::from_ref(&other.record),
            SITE
        ));
        assert!(!is_firebase_record(
            &rec(name, "CNAME", "zcd-home.web.app.evil.com"),
            SITE
        ));
        assert!(!is_firebase_record(
            &rec(name, "CNAME", "xzcd-home.web.app"),
            SITE
        ));
        // This site's own CNAME, in either domain and any case, is kept as it is.
        for target in [
            "zcd-home.web.app",
            "ZCD-Home.firebaseapp.com.",
            "zcd-home.web.app.",
        ] {
            let ours = existing("c1", rec(name, "CNAME", target));
            assert!(is_firebase_record(&ours.record, SITE), "{target}");
            let plan = address_changes(name, SITE, std::slice::from_ref(&ours), &[], false);
            assert_eq!(plan, DnsPlan::default(), "{target}");
        }
        // With --cutover the foreign CNAME is replaced.
        let cutover = address_changes(name, SITE, std::slice::from_ref(&other), &wanted, true);
        assert!(matches!(
            cutover.changes.as_slice(),
            [DnsChange::Update { to, .. }] if to.content == "zcd-home.web.app"
        ));
    }

    #[test]
    fn caa_is_only_completed_never_introduced() {
        assert!(caa_changes(NAME, &[]).is_empty());
        let present = [
            existing("c1", rec(NAME, "CAA", "0 issue \"letsencrypt.org\"")),
            existing("c2", rec(NAME, "CAA", "0 iodef \"mailto:x@example.com\"")),
        ];
        assert_eq!(
            caa_changes(NAME, &present),
            [DnsChange::Create {
                record: rec(NAME, "CAA", "0 issue \"pki.goog\"")
            }]
        );
        let both = [
            existing("c1", rec(NAME, "CAA", "0 issue \"letsencrypt.org\"")),
            existing(
                "c2",
                rec(
                    NAME,
                    "CAA",
                    "0 issue \"pki.goog; cansignhttpexchanges=yes\"",
                ),
            ),
        ];
        assert!(caa_changes(NAME, &both).is_empty());
        assert_eq!(
            caa_candidates("preview.Example.com."),
            ["preview.example.com", "example.com"]
        );
    }

    fn backup(taken_at: u64, records: Vec<ExistingRecord>) -> DnsBackup {
        DnsBackup {
            schema: BACKUP_SCHEMA,
            domain: NAME.into(),
            zone: "z1".into(),
            taken_at,
            names: vec![NAME.into()],
            records,
        }
    }

    #[test]
    fn rollback_returns_to_the_newest_backup_before_firebase() {
        let coolify = RecordData {
            ttl: 120,
            proxied: true,
            ..rec(NAME, "A", "72.62.181.90")
        };
        let aaaa = rec(NAME, "AAAA", "2001:db8::1");
        let backups = [
            backup(1, vec![existing("a1", coolify.clone())]),
            backup(
                2,
                vec![
                    existing("a1", coolify.clone()),
                    existing("a2", aaaa.clone()),
                ],
            ),
            backup(3, vec![existing("a1", rec(NAME, "A", FIREBASE_A))]),
        ];
        let chosen = pre_firebase_backup(&backups, "z1").expect("backup");
        assert_eq!(chosen.taken_at, 2);
        assert!(pre_firebase_backup(&backups, "other-zone").is_none());

        let current = [
            existing("a1", rec(NAME, "A", FIREBASE_A)),
            existing("t1", rec(NAME, "TXT", "hosting-site=zcd-home")),
        ];
        let changes = rollback_changes(&current, chosen);
        assert_eq!(
            changes,
            [
                DnsChange::Update {
                    id: "a1".into(),
                    from: rec(NAME, "A", FIREBASE_A),
                    to: coolify,
                },
                DnsChange::Create { record: aaaa },
            ]
        );
    }

    #[test]
    fn domains_are_checked() {
        assert_eq!(
            parse_domain("Blog.Example.com."),
            Ok("blog.example.com".into())
        );
        for bad in ["localhost", "a_b.example.com", "-a.example.com", ""] {
            assert!(parse_domain(bad).is_err(), "{bad}");
        }
    }
}
