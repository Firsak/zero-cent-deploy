//! Deploy guard against a tripped or untrustworthy kill switch.
//!
//! `zcd deploy`, `zcd route` and `zcd domain` call one of the two checks first and refuse with:
//! * [`EXIT_TRIPPED`] (20) while `trip_level > 0`;
//! * [`EXIT_STATE_INVALID`] (21) while the state is missing, corrupt or rebuilt (`rebuilt=true`),
//!   until a human runs `zcd doctor --repair-state` (with the plugin, Claude Code asks first). An unreadable state or
//!   mirror label is refused with 21 as well: the guard fails closed.
//!
//! * Human path ([`check_state`]): reads the authoritative GCS object.
//! * CI path ([`check_level_label`]): CI has no access to the state bucket, so it reads
//!   the `zcd-ks-level` mirror on the kill-switch service and fails closed when the label is
//!   absent or unreadable.
//!
//! [`repair_state`] implements `zcd doctor --repair-state`: it clears `rebuilt` with a CAS write
//! after describing what the kill switch reconstructed. [`repair_from_labels`] is its second
//! half: when the kill switch closed services or sites while its state object refused every
//! write (`zcd-ks-degraded` on its service), only the labels and release messages of that episode
//! record them. It writes the trip they show (or adds them to the recorded trip), so that
//! `zcd revive` restores from it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::time::SystemTime;

use crate::killswitch_image::KILLSWITCH_REGION;
use crate::ks_state::{
    Intent, IntentStatus, KsState, KsStateError, LABEL_KS_DEGRADED, LABEL_KS_LEVEL,
    LABEL_PREV_STATUS, PREV_STATUS_RUNNING, PriorIngress, PriorScaling, ScalingMode, SiteIntent,
    Timestamp, TripLevel, degraded_release_message, degraded_since, state_object,
};
use crate::ports::{
    ComputeApi, HostingApi, Ingress, PortError, ProjectId, ProjectNumber, ReleaseKind, RunApi,
    ServiceName, StateStore, WritePrecondition,
};
use crate::reconcile::init::{decode_scaling_label, scaling_text};
use crate::reconcile::revive::{LABEL_PREV_INGRESS, LABEL_PREV_SCALING, service_key};

/// Exit code while the kill switch is tripped (`trip_level > 0`).
pub const EXIT_TRIPPED: u8 = 20;
/// Exit code while the state is missing, corrupt, rebuilt or unreadable.
pub const EXIT_STATE_INVALID: u8 = 21;
/// Cloud Run service name of the kill switch.
pub const KILLSWITCH_SERVICE: &str = "zcd-killswitch";
/// CAS attempts of [`repair_state`] before giving up on concurrent writers.
const REPAIR_ATTEMPTS: u32 = 3;

/// `projects/<p>/locations/us-central1/services/zcd-killswitch`.
pub fn killswitch_service(project: &ProjectId) -> ServiceName {
    ServiceName {
        project: project.clone(),
        region: KILLSWITCH_REGION.to_owned(),
        service: KILLSWITCH_SERVICE.to_owned(),
    }
}

/// Why the state cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidReason {
    /// `killswitch/state.json` does not exist.
    Missing,
    /// The object does not parse as schema 1.
    Corrupt(String),
    /// The kill switch rebuilt the object from mirror labels.
    Rebuilt,
    /// The object or label could not be read (fail closed).
    Unreadable(String),
    /// CI path: the kill-switch service does not exist.
    ServiceMissing,
    /// CI path: the `zcd-ks-level` label is absent or not `0`/`50`/`100`.
    LabelMissing(Option<String>),
    /// Human path: the state says 0 but the `zcd-ks-level` mirror shows a trip and
    /// `zcd-ks-degraded` (its value in `since`) is set: the kill switch closed the project while
    /// its state object refused every write.
    MirrorAhead { mirror: TripLevel, since: String },
}

/// Outcome of a guard check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Deploys may proceed.
    Clear,
    /// The kill switch tripped at this level.
    Tripped(TripLevel),
    /// The state is not trustworthy.
    Invalid(InvalidReason),
}

impl Verdict {
    /// Process exit code for a refusal, `None` when clear.
    pub fn exit_code(&self) -> Option<u8> {
        match self {
            Self::Clear => None,
            Self::Tripped(_) => Some(EXIT_TRIPPED),
            Self::Invalid(_) => Some(EXIT_STATE_INVALID),
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clear => f.write_str("kill switch armed, not tripped"),
            Self::Tripped(level) => write!(
                f,
                "the kill switch tripped at {}%: services are closed; run `zcd revive` \
                 before deploying",
                level.as_u8()
            ),
            Self::Invalid(InvalidReason::Missing) => f.write_str(
                "the kill-switch state object is missing; run `zcd init` (or wait for the kill \
                 switch to rebuild it), then `zcd doctor --repair-state`",
            ),
            Self::Invalid(InvalidReason::Corrupt(reason)) => write!(
                f,
                "the kill-switch state is corrupt ({reason}); the kill switch moves it aside and \
                 rebuilds it on its next message, then run `zcd doctor --repair-state`"
            ),
            Self::Invalid(InvalidReason::Rebuilt) => f.write_str(
                "the kill-switch state was rebuilt from mirror labels; check it with \
                 `zcd doctor --repair-state` (with the plugin, Claude Code asks first) before deploying",
            ),
            Self::Invalid(InvalidReason::Unreadable(reason)) => write!(
                f,
                "cannot read the kill-switch state ({reason}); refusing (fail closed)"
            ),
            Self::Invalid(InvalidReason::ServiceMissing) => f.write_str(
                "the kill-switch service zcd-killswitch does not exist; run `zcd init` \
                 (refusing, fail closed)",
            ),
            Self::Invalid(InvalidReason::MirrorAhead { mirror, since }) => write!(
                f,
                "the kill switch closed the project at {}% (since {}) but could not record it: \
                 its state object refuses writes. Fix the state bucket (`zcd audit`, rule \
                 state-bucket), run `zcd init`, then `zcd doctor --repair-state` and `zcd revive` \
                 (refusing, fail closed)",
                mirror.as_u8(),
                degraded_since(since).map_or_else(|| since.clone(), |at| at.to_string())
            ),
            Self::Invalid(InvalidReason::LabelMissing(value)) => write!(
                f,
                "the {LABEL_KS_LEVEL} label of zcd-killswitch is {}; refusing (fail closed)",
                match value {
                    Some(value) => format!("`{value}`, not 0, 50 or 100"),
                    None => "missing".to_owned(),
                }
            ),
        }
    }
}

/// Judges a parsed state: rebuilt first (the state must be confirmed before anything else),
/// then the trip level.
pub fn judge(state: &KsState) -> Verdict {
    if state.rebuilt {
        Verdict::Invalid(InvalidReason::Rebuilt)
    } else if state.trip_level > TripLevel::L0 {
        Verdict::Tripped(state.trip_level)
    } else {
        Verdict::Clear
    }
}

/// Human path: reads `gs://zcd-state-<projnum>/killswitch/state.json`.
pub async fn check_state(store: &dyn StateStore, number: ProjectNumber) -> Verdict {
    match store.read(&state_object(number)).await {
        Ok(None) => Verdict::Invalid(InvalidReason::Missing),
        Ok(Some(object)) => match KsState::parse(&object.bytes) {
            Ok(state) => judge(&state),
            Err(err) => Verdict::Invalid(InvalidReason::Corrupt(err.to_string())),
        },
        Err(err) => Verdict::Invalid(InvalidReason::Unreadable(err.to_string())),
    }
}

/// CI path: reads the `zcd-ks-level` mirror on the kill-switch service.
pub async fn check_level_label(run: &dyn RunApi, project: &ProjectId) -> Verdict {
    match run.get_service(&killswitch_service(project)).await {
        Ok(None) => Verdict::Invalid(InvalidReason::ServiceMissing),
        Ok(Some(service)) => {
            let value = service.labels.get(LABEL_KS_LEVEL);
            match value.and_then(|value| TripLevel::from_label(value)) {
                Some(TripLevel::L0) => Verdict::Clear,
                Some(level) => Verdict::Tripped(level),
                None => Verdict::Invalid(InvalidReason::LabelMissing(value.cloned())),
            }
        }
        Err(err) => Verdict::Invalid(InvalidReason::Unreadable(err.to_string())),
    }
}

/// Human path of `zcd deploy`: the state object, then the `zcd-ks-level` mirror. A tripped
/// mirror is refused as a trip; with `zcd-ks-degraded` the state does not know of the closed
/// services (the kill switch could not write it), refused like an untrustworthy state
/// ([`EXIT_STATE_INVALID`]).
pub async fn check_human(
    store: &dyn StateStore,
    run: &dyn RunApi,
    project: &ProjectId,
    number: ProjectNumber,
) -> Verdict {
    let state = check_state(store, number).await;
    if state != Verdict::Clear {
        return state;
    }
    match run.get_service(&killswitch_service(project)).await {
        Ok(None) => Verdict::Invalid(InvalidReason::ServiceMissing),
        Ok(Some(service)) => mirror_verdict(&service),
        Err(err) => Verdict::Invalid(InvalidReason::Unreadable(err.to_string())),
    }
}

/// `zcd route` and `zcd domain`, once the state says 0: the same refusal of a mirror above the
/// state as [`check_human`]. A missing kill-switch service or label does not stop them (`zcd
/// deploy` and `zcd audit` report it); a mirror that cannot be read does (fail closed).
pub async fn check_mirror_ahead(run: &dyn RunApi, project: &ProjectId) -> Verdict {
    match run.get_service(&killswitch_service(project)).await {
        Ok(None) => Verdict::Clear,
        Ok(Some(service)) => match mirror_verdict(&service) {
            Verdict::Invalid(InvalidReason::LabelMissing(_)) => Verdict::Clear,
            verdict => verdict,
        },
        Err(err) => Verdict::Invalid(InvalidReason::Unreadable(err.to_string())),
    }
}

fn mirror_verdict(service: &crate::ports::Service) -> Verdict {
    let value = service.labels.get(LABEL_KS_LEVEL);
    match value.and_then(|value| TripLevel::from_label(value)) {
        Some(TripLevel::L0) => Verdict::Clear,
        Some(mirror) => match service.labels.get(LABEL_KS_DEGRADED) {
            Some(since) => Verdict::Invalid(InvalidReason::MirrorAhead {
                mirror,
                since: since.clone(),
            }),
            None => Verdict::Tripped(mirror),
        },
        None => Verdict::Invalid(InvalidReason::LabelMissing(value.cloned())),
    }
}

/// What `zcd doctor --repair-state` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    /// `rebuilt` was already `false`; nothing written.
    NothingToRepair,
    /// `rebuilt` was cleared; `summary` describes the reconstructed state that is now accepted.
    Repaired { summary: String },
    /// The kill switch closed services or sites without recording them (`zcd-ks-degraded`);
    /// the trip the labels show is written now (`merged`: added to the trip the state already
    /// recorded). `summary` describes the state, `unknown` what is left as it is or recorded
    /// nowhere.
    FromLabels {
        summary: String,
        unknown: String,
        merged: bool,
    },
}

/// Why `zcd doctor --repair-state` failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepairError {
    #[error(
        "there is no kill-switch state object; run `zcd init`. If the state bucket was deleted, \
         `zcd init` makes it again and the kill switch rebuilds the object from its labels on its \
         next budget message (about every 20 minutes): run this command again after that"
    )]
    Missing,
    #[error(
        "{0}; it cannot be repaired in place: the kill switch moves a corrupt object aside and rebuilds it on its next message"
    )]
    Corrupt(KsStateError),
    #[error("the state kept changing during {REPAIR_ATTEMPTS} attempts; run the command again")]
    Contended,
    #[error(
        "cannot write gs://{}/{} ({source}). {}",
        .object.bucket, .object.object, unwritable_hint(.object)
    )]
    Unwritable {
        object: crate::ports::ObjectName,
        source: PortError,
    },
    #[error(transparent)]
    Port(#[from] PortError),
}

/// What blocks a write of the state object when even its owner cannot write it, and how to
/// lift it (the commands of Google's Cloud Storage documentation).
pub fn unwritable_hint(object: &crate::ports::ObjectName) -> String {
    format!(
        "Either the bucket is gone (`zcd init` creates it again), or it keeps the object from \
         being replaced: remove a retention policy with `gcloud storage buckets update gs://{0} \
         --clear-retention-period` (a locked one cannot be removed: then the bucket has to be \
         replaced, see docs/kill-switch.md in the zcd repository), turn off a default event-based hold with `gcloud storage \
         buckets update gs://{0} --no-default-event-based-hold`, and release holds on the \
         object with `gcloud storage objects update gs://{0}/{1} --no-event-based-hold \
         --no-temporary-hold`",
        object.bucket, object.object
    )
}

/// A state write error: [`RepairError::Unwritable`] for a refusal that is not a lost race.
fn write_error(object: &crate::ports::ObjectName, err: PortError) -> RepairError {
    match err {
        PortError::PermissionDenied { .. }
        | PortError::NotFound { .. }
        | PortError::FailedPrecondition { .. } => RepairError::Unwritable {
            object: object.clone(),
            source: err,
        },
        other => RepairError::Port(other),
    }
}

/// Human-readable description of a rebuilt state: what the kill switch reconstructed from the
/// mirror labels, printed before the flag is cleared.
pub fn describe_rebuilt(state: &KsState) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(out, "trip level: {}", state.trip_level.as_u8());
    match &state.intent {
        None => out.push_str("intent: none (nothing was closed)\n"),
        Some(intent) => {
            let _ = writeln!(
                out,
                "intent: {} service(s), {} site(s), {} VM(s); billing account {}",
                intent.services.len(),
                intent.sites.len(),
                intent.vms.len(),
                intent.billing_account.as_deref().map_or_else(
                    || "unknown (no unlink before a fresh intent record)".to_owned(),
                    crate::redact::billing_account
                )
            );
            for (service, ingress) in &intent.services {
                let prior = match ingress {
                    PriorIngress::All => "all",
                    PriorIngress::InternalLoadBalancer => "internal-and-cloud-load-balancing",
                };
                let _ = writeln!(out, "  service {service}: restore ingress to {prior}");
            }
            for (service, scaling) in &intent.scaling {
                let _ = writeln!(
                    out,
                    "  service {service}: restore service-level scaling to {}",
                    scaling_text(&(*scaling).into())
                );
            }
            for (site, body) in &intent.sites {
                let _ = writeln!(
                    out,
                    "  site {site}: prior version {}",
                    body.prior_version
                        .as_deref()
                        .unwrap_or("unknown (`zcd route --rebuild` needed)")
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "hard stop: {} (consent {})",
        state.hard_stop.mode.label(),
        match (&state.hard_stop.consented_by, &state.hard_stop.consented_at) {
            (Some(by), Some(at)) => format!("by {} at {at}", crate::redact::email(by)),
            _ => "unknown: rebuilt from the zcd-hard-stop label".to_owned(),
        }
    );
    out
}

/// `zcd doctor --repair-state`: clears `rebuilt=true` with a CAS write (`ifGenerationMatch`),
/// re-reading on a concurrent change.
pub async fn repair_state(
    store: &dyn StateStore,
    number: ProjectNumber,
) -> Result<RepairOutcome, RepairError> {
    let object = state_object(number);
    for _ in 0..REPAIR_ATTEMPTS {
        let stored = store.read(&object).await?.ok_or(RepairError::Missing)?;
        let mut state = KsState::parse(&stored.bytes).map_err(RepairError::Corrupt)?;
        if !state.rebuilt {
            return Ok(RepairOutcome::NothingToRepair);
        }
        let summary = describe_rebuilt(&state);
        state.rebuilt = false;
        let bytes = state.to_canonical_bytes().map_err(RepairError::Corrupt)?;
        match store
            .write(
                &object,
                &bytes,
                WritePrecondition::GenerationMatch(stored.generation),
            )
            .await
        {
            Ok(_) => return Ok(RepairOutcome::Repaired { summary }),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(write_error(&object, err)),
        }
    }
    Err(RepairError::Contended)
}

/// The ports [`repair_from_labels`] reads through.
#[derive(Clone, Copy)]
pub struct LabelRepairPorts<'a> {
    pub store: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
    pub hosting: &'a dyn HostingApi,
    pub compute: &'a dyn ComputeApi,
}

/// The `zcd-prev-ingress` value the kill switch writes (never `internal`).
pub(crate) fn prior_ingress_label(value: &str) -> Option<PriorIngress> {
    match value {
        "all" => Some(PriorIngress::All),
        "internal-and-cloud-load-balancing" => Some(PriorIngress::InternalLoadBalancer),
        _ => None,
    }
}

/// The `zcd-prev-scaling` value the kill switch writes.
fn prior_scaling_label(value: &str) -> Option<PriorScaling> {
    decode_scaling_label(value).map(|scaling| PriorScaling {
        scaling_mode: if scaling.manual {
            ScalingMode::Manual
        } else {
            ScalingMode::Automatic
        },
        min_instance_count: scaling.min_instances,
        max_instance_count: scaling.max_instances,
        manual_instance_count: scaling.manual_instances,
    })
}

/// What the current degraded episode (`episode`, the kill switch's `zcd-ks-degraded` value)
/// closed on labels only: each service tagged `zcd-ks-degraded=<episode>` that is still closed,
/// with its restore labels, and each site whose `SITE_DISABLE` release names the episode, with
/// the newest version of that site its release history names. Nothing else is part of it: a
/// stale label, a service a person made private or a site a person disabled stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpisodeItems {
    pub services: BTreeMap<String, PriorIngress>,
    pub scaling: BTreeMap<String, PriorScaling>,
    pub sites: BTreeMap<String, SiteIntent>,
    /// VMs it stopped and labelled (`zcd-prev-status=running`), full names.
    pub vms: BTreeSet<String>,
    /// What is left as it is or recorded nowhere, one line each.
    pub notes: Vec<String>,
}

impl EpisodeItems {
    /// Service, site and VM keys of the episode.
    pub fn keys(&self) -> BTreeSet<String> {
        self.services
            .keys()
            .chain(self.scaling.keys())
            .chain(self.sites.keys())
            .chain(self.vms.iter())
            .cloned()
            .collect()
    }
}

/// Reads [`EpisodeItems`] through Cloud Run, Hosting and Compute Engine.
pub async fn episode_items(
    run: &dyn RunApi,
    hosting: &dyn HostingApi,
    compute: &dyn ComputeApi,
    project: &ProjectId,
    episode: &str,
) -> Result<EpisodeItems, PortError> {
    let mut items = EpisodeItems::default();
    let own = killswitch_service(project);
    for service in run.list_services(project).await? {
        let tag = service.labels.get(LABEL_KS_DEGRADED).map(String::as_str);
        if service.name == own || tag.is_none() {
            continue;
        }
        let key = service_key(&service.name);
        if tag != Some(episode) {
            // Never taken in: a stale tag must not open anything. Its prior value is named.
            items.notes.push(format!(
                "service {key} carries {LABEL_KS_DEGRADED}={} of another episode (prior ingress \
                 {}): left as it is and its labels are kept; if the kill switch closed it, set \
                 it back by hand",
                tag.unwrap_or_default(),
                service
                    .labels
                    .get(LABEL_PREV_INGRESS)
                    .map_or("unknown", String::as_str)
            ));
            continue;
        }
        if service.ingress == Ingress::Internal
            && let Some(prior) = service
                .labels
                .get(LABEL_PREV_INGRESS)
                .and_then(|value| prior_ingress_label(value))
        {
            items.services.insert(key.clone(), prior);
        }
        if service.scaling.always_on() == 0
            && let Some(prior) = service
                .labels
                .get(LABEL_PREV_SCALING)
                .and_then(|value| prior_scaling_label(value))
        {
            items.scaling.insert(key, prior);
        }
    }
    let listed = match hosting.list_sites(project).await {
        Ok(sites) => sites,
        Err(PortError::ServiceDisabled { .. } | PortError::NotFound { .. }) => Vec::new(),
        Err(err) => return Err(err),
    };
    let message = degraded_release_message(episode);
    for site in listed {
        let Some(current) = hosting
            .current_release(&site.id)
            .await?
            .filter(|release| release.kind == ReleaseKind::SiteDisable)
        else {
            continue;
        };
        if current.message.as_deref() != Some(message.as_str()) {
            items.notes.push(format!(
                "site {} is disabled, but not by the kill switch in this episode: left as it is",
                site.id.0
            ));
            continue;
        }
        // The newest release naming a version of this site (`sites/<site>/versions/<id>`).
        let prefix = format!("sites/{}/versions/", site.id.0);
        let prior = hosting
            .list_releases(&site.id)
            .await?
            .into_iter()
            .filter(|release| release.kind != ReleaseKind::SiteDisable)
            .filter_map(|release| release.version)
            .find(|version| {
                version
                    .0
                    .strip_prefix(&prefix)
                    .is_some_and(|id| !id.is_empty() && !id.contains('/'))
            })
            .map(|version| version.0);
        if prior.is_none() {
            items.notes.push(format!(
                "site {} is disabled and its release history names no earlier version of it",
                site.id.0
            ));
        }
        items.sites.insert(
            site.id.0.clone(),
            SiteIntent {
                prior_version: prior,
                config_json: None,
            },
        );
    }
    for instance in compute.list_instances(project).await? {
        let Some(tag) = instance.labels.get(LABEL_KS_DEGRADED) else {
            continue;
        };
        let name = instance.name.to_string();
        if tag != episode {
            items.notes.push(format!(
                "VM {name} carries {LABEL_KS_DEGRADED}={tag} of another episode (status {}): left \
                 as it is and its labels are kept; if the kill switch stopped it, start it by hand",
                instance.status.as_api()
            ));
        } else if instance.labels.get(LABEL_PREV_STATUS).map(String::as_str)
            == Some(PREV_STATUS_RUNNING)
        {
            items.vms.insert(name);
        }
    }
    items.notes.push(
        "a VM the kill switch stopped while it could not label it is recorded nowhere (its logs \
         name it: ALERT stop-vm-unrecorded); start it by hand after `zcd revive`"
            .to_owned(),
    );
    Ok(items)
}

/// The trip the episode's labels show, on top of `state` (which says 0): the level of the
/// mirror (at least 50), the episode's services, sites and labelled VMs, and no
/// billing account (no unlink without a fresh record).
fn trip_from_labels(
    state: &KsState,
    items: &EpisodeItems,
    mirror: TripLevel,
    since: Option<Timestamp>,
    now: SystemTime,
) -> KsState {
    let level = mirror.max(TripLevel::L50);
    let mut tripped = state.clone();
    tripped.rebuilt = false;
    tripped.trip_level = level;
    tripped.tripped_at = Some(since.unwrap_or_else(|| Timestamp::from_system_time(now)));
    tripped.trip_interval = state.last_interval_seen.clone();
    tripped.trip_key = state
        .last_interval_seen
        .as_ref()
        .map(|interval| format!("{interval}/{}", level.as_u8()));
    tripped.intent = Some(Intent {
        billing_account: None,
        services: items.services.clone(),
        sites: items.sites.clone(),
        vms: items.vms.clone(),
        status: IntentStatus::Acting,
        unlink_requested_at: None,
        scaling: items.scaling.clone(),
        alerted: BTreeSet::new(),
    });
    tripped
}

/// `state` (an interrupted revive: `restore_pending`, level 0) with the episode's items it
/// lacks, so that `zcd revive --resume` restores them too; an item it marked restored and the
/// kill switch closed again is pending again, with the episode's value. `None` when nothing
/// changes.
fn merge_into_pending(state: &KsState, items: &EpisodeItems) -> Option<KsState> {
    let mut merged = state.clone();
    let pending = merged.restore_pending.as_mut()?;
    let mut added = false;
    for (key, prior) in &items.services {
        if pending.restored.services.remove(key) || !pending.services.contains_key(key) {
            pending.services.insert(key.clone(), *prior);
            added = true;
        }
    }
    for (key, prior) in &items.scaling {
        if pending.restored.services.remove(key) || !pending.scaling.contains_key(key) {
            pending.scaling.insert(key.clone(), *prior);
            added = true;
        }
    }
    for (site, body) in &items.sites {
        if pending.restored.sites.remove(site) || !pending.sites.contains_key(site) {
            pending.sites.insert(site.clone(), body.clone());
            added = true;
        }
    }
    for vm in &items.vms {
        if pending.restored.vms.remove(vm) | pending.vms.insert(vm.clone()) {
            added = true;
        }
    }
    added.then_some(merged)
}

/// `state` (a recorded trip) with the episode's items it lacks; `None` when it has them all.
/// Recorded values win.
fn merge_labels(state: &KsState, items: &EpisodeItems) -> Option<KsState> {
    let mut merged = state.clone();
    let intent = merged.intent.as_mut()?;
    let mut added = false;
    for (key, prior) in &items.services {
        if !intent.services.contains_key(key) {
            intent.services.insert(key.clone(), *prior);
            added = true;
        }
    }
    for (key, prior) in &items.scaling {
        if !intent.scaling.contains_key(key) {
            intent.scaling.insert(key.clone(), *prior);
            added = true;
        }
    }
    for (site, body) in &items.sites {
        if !intent.sites.contains_key(site) {
            intent.sites.insert(site.clone(), body.clone());
            added = true;
        }
    }
    for vm in &items.vms {
        added |= intent.vms.insert(vm.clone());
    }
    added.then_some(merged)
}

/// `zcd doctor --repair-state` after a time without state writes: while the kill-switch
/// service carries `zcd-ks-degraded`, records what that episode closed on labels only (CAS on the
/// state read). A state at 0 gets the trip the labels show; a recorded trip, or an interrupted
/// revive, gets the episode's services and sites it lacks. Nothing to do without the label or
/// when the state has them all.
/// A state that refuses this write too is [`RepairError::Unwritable`], which names what to
/// remove.
pub async fn repair_from_labels(
    ports: LabelRepairPorts<'_>,
    project: &ProjectId,
    number: ProjectNumber,
    now: SystemTime,
) -> Result<RepairOutcome, RepairError> {
    let object = state_object(number);
    let Some(service) = ports.run.get_service(&killswitch_service(project)).await? else {
        return Ok(RepairOutcome::NothingToRepair);
    };
    let Some(degraded) = service.labels.get(LABEL_KS_DEGRADED) else {
        return Ok(RepairOutcome::NothingToRepair);
    };
    let mirror = service
        .labels
        .get(LABEL_KS_LEVEL)
        .and_then(|value| TripLevel::from_label(value))
        .unwrap_or(TripLevel::L50);
    let since = degraded_since(degraded);
    let items = episode_items(ports.run, ports.hosting, ports.compute, project, degraded).await?;
    for _ in 0..REPAIR_ATTEMPTS {
        let stored = ports
            .store
            .read(&object)
            .await?
            .ok_or(RepairError::Missing)?;
        let state = KsState::parse(&stored.bytes).map_err(RepairError::Corrupt)?;
        if state.rebuilt {
            return Ok(RepairOutcome::NothingToRepair);
        }
        let (repaired, merged) = if state.trip_level > TripLevel::L0 {
            match merge_labels(&state, &items) {
                Some(merged) => (merged, true),
                None => return Ok(RepairOutcome::NothingToRepair),
            }
        } else if state.restore_pending.is_some() {
            match merge_into_pending(&state, &items) {
                Some(merged) => (merged, true),
                None => return Ok(RepairOutcome::NothingToRepair),
            }
        } else {
            (
                trip_from_labels(&state, &items, mirror, since.clone(), now),
                false,
            )
        };
        let bytes = repaired
            .to_canonical_bytes()
            .map_err(RepairError::Corrupt)?;
        match ports
            .store
            .write(
                &object,
                &bytes,
                WritePrecondition::GenerationMatch(stored.generation),
            )
            .await
        {
            Ok(_) => {
                let mut lines = String::new();
                for line in &items.notes {
                    let _ = writeln!(lines, "  {line}");
                }
                return Ok(RepairOutcome::FromLabels {
                    summary: describe_rebuilt(&repaired),
                    unknown: lines,
                    merged,
                });
            }
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(write_error(&object, err)),
        }
    }
    Err(RepairError::Contended)
}
