//! `zcd revive`.
//!
//! Shape, like `zcd init`:
//! 1. [`plan_revive`] reads the project, its billing link, `killswitch/state.json`, the spend
//!    history, the services, sites and VMs through [`RevivePorts`], and stores the ordered steps
//!    as a plan (`PlanBody::Revive`). Nothing is written to Google Cloud. With nothing tripped and
//!    no unfinished restore it stores no plan: "nothing to revive".
//! 2. [`apply_revive`] (`zcd apply <plan-id>`, with the plugin, Claude Code asks first) re-observes; any difference is drift and
//!    the plan is refused. Then it runs the steps in order:
//!    1. billing unlinked → link it (`--billing-account` or the single open account), then compare
//!       with the account the kill switch recorded and warn on a mismatch;
//!    2. `--raise-budget` only: the Budgets API amount first; then the **first CAS write**: `ack`
//!       (re-arm or raise-budget), `trip_level=0`, `restore_pending=intent` with empty restored
//!       marks, `intent=null`; then the mirror `zcd-ks-level=0` on the kill-switch service;
//!    3. restore from `restore_pending`, idempotently, one CAS mark per item: a service gets its
//!       prior service-level scaling back only while it keeps no instance now, then its ingress
//!       only if it is internal now; a site re-releases its prior version only while it is
//!       `SITE_DISABLE`, or is rebuilt from `config_json` when that version is gone; stopped
//!       VMs start;
//!    4. missing resources go to the report with a `zcd deploy` hint;
//!    5. archive the state to `killswitch/trips/<ts>.json` (create-only), clear `restore_pending`
//!       (CAS), remove the `zcd-prev-ingress` and `zcd-prev-scaling` mirrors;
//!    6. last: every serving site gets a **new** version with its current config, released
//!       (Hosting cached the 404s of internal services for 600 s; re-releasing the live version is
//!       refused by the API).
//!
//! `--resume` continues an interrupted step 3 from `restore_pending` without writing a new ack.
//! The state written in step 2 is byte-identical to the Python reference model
//! (`killswitch/tests/fakes.py`, `Cli.revive_begin`), pinned by the golden files.
//!
//! **Spend at ack.** `cost_at_ack` of the tripping interval is never below the spend that
//! tripped: when the history lost that record, the trip-level floor of
//! [`history::ack_costs`] is used, and the plan says which value came from where. The same
//! value is the "current spend" the `--raise-budget` refusal checks.
//!
//! **Known limitation of the floor.** The budget B of the floor is the zcd budget's
//! amount as the Budgets API reports it at revive time; only without it the history's own
//! `budget` values are used. A budget raised by hand in the console between the trip and the
//! revive (say 1 → 10) therefore changes B: the floor comes out too high, and after a re-arm the
//! kill switch of that interval closes and unlinks later than it should (100 % at about 20
//! instead of about 2.05). It needs both a lost history record and a hand edit of the budget.
//!
//! **A second revive in the same interval.** When the state's ack already covers the
//! current interval, the new ack never weakens it ([`acknowledge`]): the tripped level is the
//! higher one, the spend of each interval the higher one, and a `--raise-budget` lower than an
//! earlier raise of the interval is refused ([`check_raise_over_prior`]). One exception: a rearm
//! after a raise records the trip level now. The kill switch computes a raised
//! ack's thresholds from scratch against the raised budget and never reads its tripped level, so
//! inheriting it would keep the hard 100 % relative to the acked spend instead of absolute at
//! 1.0 × budget after a 50 % trip.
//!
//! **Billing linked, then a failure.** When apply linked billing and a later
//! step fails before the ack is written (the Budgets API read for the floor, the raise, the
//! state write), the error says that billing is now linked and that running `zcd revive` again
//! continues from there ([`ReviveError::LinkedThenFailed`]).
//!
//! **Billing link propagation.** For 10–30 s after a successful link, Cloud Storage and Cloud
//! Run still answer 403 "The billing account for the owning project is disabled"
//! ([`PortError::BillingDisabled`], live test 2026-11-11). Once step 1 has billing linked, by
//! this run or an earlier one, apply asks the Cloud Billing API again on every such answer:
//! * billing unlinked or disabled there: the kill switch unlinked it again (hard stop after new
//!   spend). Revive stops at once with [`ReviveError::BillingUnlinkedAgain`], which is not
//!   resumable, so `--resume` never links a project that just tripped;
//! * billing still linked: the link has not propagated yet. Apply prints a progress line,
//!   pauses (`reconcile::BILLING_PROPAGATION_PAUSE`) and repeats the call, or the whole
//!   read-modify-write of a label map. The run has one budget of
//!   `reconcile::BILLING_PROPAGATION_ATTEMPTS` − 1 pauses (170 s). Repeating is safe: the 403
//!   means that HTTP request had no effect, and state writes keep their `ifGenerationMatch`.
//!   Once the budget is spent, the error says Google may still be propagating the link
//!   ([`ReviveError::BillingNotPropagated`]), inside the usual resumable error.
//!
//! **New trip during the restore.** Every restore mark is a CAS write that only succeeds
//! while `trip_level` is 0. When the kill switch trips again between opening an item and marking
//! it, revive closes that item again (service back to internal, site disabled again), stops and
//! fails with [`ReviveError::TrippedAgainWhileOpening`]. The `zcd-ks-level=0` mirror and the
//! removal of the `zcd-prev-ingress` mirrors re-read the state first and are skipped while it
//! is tripped.
//!
//! **Known limitation: sites disabled by hand are re-enabled too.** A site of the restore list is re-released
//! whenever its live release is `SITE_DISABLE`, not only when the kill switch made that release: the intent
//! does not record the name of the kill switch's release, so a site a person disabled after the
//! trip is enabled again too. The plan prints a warning for every site it will re-enable.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::ks_guard::{KILLSWITCH_SERVICE, episode_items, killswitch_service};
use crate::ks_state::{
    Ack, AckMode, Amount, KsState, KsStateError, LABEL_KS_DEGRADED, LABEL_KS_LEVEL,
    LABEL_PREV_STATUS, PREV_STATUS_RUNNING, PriorIngress, PriorScaling, RestorePending, Restored,
    SiteIntent, Timestamp, TripLevel, Tripwire, degraded_since, state_bucket, state_object,
};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanStore, StateError, StateSnapshot,
    StoredPlan, sha256_hex, store_plan,
};
use crate::ports::{
    BillingAccountId, BillingApi, BillingInfo, Budget, BudgetsApi, ComputeApi, HostingApi, Ingress,
    InstanceName, ObjectName, PortError, ProjectId, ProjectNumber, ProjectsApi, ReleaseKind,
    RunApi, ServiceName, ServiceScaling, SiteId, StateStore, VersionName, VersionStatus,
};
use crate::reconcile::init::{QUOTA_INCREASE_URL, QuotaScope, budget_display_name, scaling_text};
use crate::reconcile::{Pause, billing_gated};
use crate::redact;

mod apply;
pub mod history;
mod site_config;

pub use apply::{ReviveApplied, apply_revive};
pub use site_config::hosting_config_from_json;

/// Soft mirror of a service's ingress before the kill switch closed it; `zcd revive`
/// removes it once the service is restored.
pub const LABEL_PREV_INGRESS: &str = "zcd-prev-ingress";
/// Soft mirror of a service's service-level scaling before the kill switch set it to keep no
/// instance; removed together with [`LABEL_PREV_INGRESS`].
pub const LABEL_PREV_SCALING: &str = "zcd-prev-scaling";
/// Both mirrors `zcd revive` removes once the restore is done.
pub const PREV_MIRRORS: [&str; 2] = [LABEL_PREV_INGRESS, LABEL_PREV_SCALING];
/// Prefix of the archived states, `killswitch/trips/<YYYYMMDDTHHMMSSZ>.json` (schema README).
pub const TRIPS_PREFIX: &str = "killswitch/trips/";
/// CAS attempts on the state object before giving up on concurrent writers.
const STATE_ATTEMPTS: u32 = 5;

// ---------------------------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------------------------

/// The ports `zcd revive` uses.
#[derive(Clone, Copy)]
pub struct RevivePorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub billing: &'a dyn BillingApi,
    pub budgets: &'a dyn BudgetsApi,
    /// The state bucket: `killswitch/state.json`, `history/*.jsonl`, `killswitch/trips/*`.
    pub objects: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
    pub hosting: &'a dyn HostingApi,
    pub compute: &'a dyn ComputeApi,
    /// Quota-project switch: none while billing is unlinked, the project once linked.
    pub quota: &'a dyn QuotaScope,
    /// Waits between the retries of a call while a billing link propagates.
    pub pause: &'a dyn Pause,
}

/// What the user asked for (`zcd revive` flags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviveRequest {
    /// `--project`.
    pub project: ProjectId,
    /// `--billing-account` for step 1 (with or without the `billingAccounts/` prefix).
    pub billing_account: Option<BillingAccountId>,
    /// `--raise-budget <amount>`.
    pub raise_budget: Option<Amount>,
    /// `--resume`.
    pub resume: bool,
    /// `--restore-earlier-episodes`: also restore the services and VMs an earlier degraded
    /// episode closed that the state does not record (by default they stay closed).
    pub restore_earlier: bool,
    /// `--lift-spend-cap`: an app's paid project only. While Google enforces its Cloud Run
    /// spend cap, set it to wait for the next billing month.
    pub lift_spend_cap: bool,
}

/// Parses a money amount typed by a user (`3`, `2.5`, `2.50`) into the canonical form.
pub fn parse_amount_input(text: &str) -> Result<Amount, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("an amount is required, such as 3 or 2.5".to_owned());
    }
    let normalized = match trimmed.split_once('.') {
        Some((integer, fraction)) => {
            let fraction = fraction.trim_end_matches('0');
            let integer = if integer.is_empty() { "0" } else { integer };
            if fraction.is_empty() {
                integer.to_owned()
            } else {
                format!("{integer}.{fraction}")
            }
        }
        None => trimmed.to_owned(),
    };
    let normalized = normalized.trim_start_matches('0');
    let normalized = if normalized.is_empty() || normalized.starts_with('.') {
        format!("0{normalized}")
    } else {
        normalized.to_owned()
    };
    normalized
        .parse::<Amount>()
        .map_err(|_| format!("`{text}` is not an amount such as 3 or 2.5"))
}

fn account_id(text: &str) -> String {
    text.strip_prefix("billingAccounts/")
        .unwrap_or(text)
        .to_owned()
}

/// `projects/<p>/locations/<r>/services/<s>` (the state's service keys) → [`ServiceName`].
pub fn parse_service_name(full: &str) -> Option<ServiceName> {
    let parts: Vec<&str> = full.split('/').collect();
    match parts.as_slice() {
        [
            "projects",
            project,
            "locations",
            region,
            "services",
            service,
        ] if !region.is_empty() && !service.is_empty() => Some(ServiceName {
            project: ProjectId::parse(project).ok()?,
            region: (*region).to_owned(),
            service: (*service).to_owned(),
        }),
        _ => None,
    }
}

/// The state's key of a service.
pub fn service_key(name: &ServiceName) -> String {
    format!(
        "projects/{}/locations/{}/services/{}",
        name.project, name.region, name.service
    )
}

fn ingress_of(prior: PriorIngress) -> Ingress {
    match prior {
        PriorIngress::All => Ingress::All,
        PriorIngress::InternalLoadBalancer => Ingress::InternalAndCloudLoadBalancing,
    }
}

fn ingress_text(ingress: Ingress) -> &'static str {
    match ingress {
        Ingress::All => "INGRESS_TRAFFIC_ALL",
        Ingress::Internal => "INGRESS_TRAFFIC_INTERNAL_ONLY",
        Ingress::InternalAndCloudLoadBalancing => "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
    }
}

/// What every place that shows a raised budget says about it (`zcd audit` and the audit inside
/// `zcd deploy`, `zcd killswitch status`, `zcd ls`, the dashboard): zcd never lowers it by
/// itself.
pub fn raised_budget_stays(project: &str) -> String {
    format!(
        "it stays raised until you run `zcd init --project {project}`, which returns it to 1; zcd \
         never lowers it by itself"
    )
}

/// Money for people: at least two decimals (`2.10`, `3.00`, `0.125`).
pub fn money_text(amount: Amount) -> String {
    let text = amount.to_string();
    match text.split_once('.') {
        Some((integer, fraction)) if fraction.len() < 2 => format!("{integer}.{fraction:0<2}"),
        Some(_) => text,
        None => format!("{text}.00"),
    }
}

// ---------------------------------------------------------------------------------------------
// Pure state transition
// ---------------------------------------------------------------------------------------------

/// The first CAS write of a revive, exactly like the Python reference (`Cli.revive_begin`):
/// `ack` from the current state, `trip_level=0`, `restore_pending` = the intent with empty
/// restored marks, `intent=null`; `tripped_at`, `trip_key`, `trip_interval` stay.
///
/// When the state's ack already covers the current interval ([`history::prior_ack`]),
/// the new ack never weakens it: `tripped_level` is the higher of the two, each interval keeps
/// the higher spend and the intervals only the earlier ack has ([`history::keep_prior_costs`]),
/// and a raise keeps the larger `budget_amount` ([`check_raise_over_prior`] refuses a lower one
/// before anything is written). Without such an ack the result is unchanged.
///
/// A rearm after a raise of the same interval records the trip level now, not the
/// raised ack's level. The kill switch computes a raised ack's thresholds from scratch against
/// the raised budget and never reads its `tripped_level`; inheriting it (100 from the trip before
/// the raise) would keep the hard 100 % relative to the acked spend after a 50 % trip, instead
/// of absolute at 1.0 × budget. Accepted cost: a late budget message that still
/// carries the amount from before the raise can then unlink again without new spend (the kill
/// switch cannot tell it from a message after a budget reset, which must unlink).
pub fn acknowledge(
    state: &mut KsState,
    raise: Option<(Amount, Timestamp)>,
    mut cost_at_ack: BTreeMap<Timestamp, Amount>,
) {
    if let Some(prior) = history::prior_ack(state) {
        history::keep_prior_costs(prior, &mut cost_at_ack);
    }
    let tripped_level = acked_level(state, raise.is_none());
    let earlier = earlier_raise(state);
    let (mode, budget_amount, raised_at) = match raise {
        Some((amount, at)) => (
            AckMode::RaiseBudget,
            Some(earlier.map_or(amount, |earlier| earlier.max(amount))),
            Some(at),
        ),
        None => (AckMode::Rearm, None, None),
    };
    state.ack = Some(Ack {
        mode,
        acked_through_interval: state.last_interval_seen.clone(),
        tripped_level,
        cost_at_ack,
        budget_amount,
        raised_at,
    });
    state.trip_level = TripLevel::L0;
    if let Some(intent) = state.intent.take() {
        state.restore_pending = Some(RestorePending {
            billing_account: intent.billing_account,
            services: intent.services,
            sites: intent.sites,
            vms: intent.vms,
            status: intent.status,
            unlink_requested_at: intent.unlink_requested_at,
            scaling: intent.scaling,
            restored: Restored::default(),
        });
    }
}

/// The tripwire part of the ack: `tripwire.acked_at = now`, so the traffic tripwire counts only
/// traffic after this revive and does not trip again on what tripped it. `tripped` stays, like
/// `trip_key`.
pub fn acknowledge_tripwire(state: &mut KsState, now: Timestamp) {
    state
        .tripwire
        .get_or_insert_with(Tripwire::default)
        .acked_at = Some(now);
}

/// The `tripped_level` a new ack records: the trip level now, or the level of the earlier ack of
/// the same interval when that is higher. A rearm (`rearm`) after a raise of the same
/// interval records the trip level now (see [`acknowledge`]).
fn acked_level(state: &KsState, rearm: bool) -> TripLevel {
    match history::prior_ack(state) {
        Some(prior) if rearm && prior.mode == AckMode::RaiseBudget => state.trip_level,
        Some(prior) => prior.tripped_level.max(state.trip_level),
        None => state.trip_level,
    }
}

/// The amount an earlier `--raise-budget` of the same interval raised the budget to.
fn earlier_raise(state: &KsState) -> Option<Amount> {
    history::prior_ack(state)
        .filter(|prior| prior.mode == AckMode::RaiseBudget)
        .and_then(|prior| prior.budget_amount)
}

/// Refuses a raise below an earlier raise of the same interval, which would lower the
/// thresholds that raise set.
pub fn check_raise_over_prior(state: &KsState, amount: Amount) -> Result<(), ReviveError> {
    match earlier_raise(state) {
        Some(earlier) if amount < earlier => {
            Err(ReviveError::RaiseBelowEarlierRaise { amount, earlier })
        }
        _ => Ok(()),
    }
}

/// One thing to restore, in the order the Python model restores them:
/// services, then sites, then VMs, each sorted by name. A service has a prior ingress, a prior
/// service-level scaling, or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Service {
        name: String,
        prior: Option<PriorIngress>,
        scaling: Option<PriorScaling>,
    },
    Site {
        site: String,
        body: SiteIntent,
    },
    Vm {
        name: String,
    },
}

impl Item {
    fn kind(&self) -> ItemKind {
        match self {
            Self::Service { .. } => ItemKind::Service,
            Self::Site { .. } => ItemKind::Site,
            Self::Vm { .. } => ItemKind::Vm,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Service { name, .. } | Self::Vm { name } => name,
            Self::Site { site, .. } => site,
        }
    }
}

/// Items of `restore_pending` not yet marked restored.
pub fn pending_items(pending: &RestorePending) -> Vec<Item> {
    restore_items(
        &pending.services,
        &pending.scaling,
        &pending.sites,
        &pending.vms,
        &pending.restored,
    )
}

/// Items a fresh revive restores: the whole intent.
fn intent_items(state: &KsState) -> Vec<Item> {
    state.intent.as_ref().map_or_else(Vec::new, |intent| {
        restore_items(
            &intent.services,
            &intent.scaling,
            &intent.sites,
            &intent.vms,
            &Restored::default(),
        )
    })
}

/// The items of an intent body, in restore order, without those marked in `restored`.
fn restore_items(
    services: &BTreeMap<String, PriorIngress>,
    scaling: &BTreeMap<String, PriorScaling>,
    sites: &BTreeMap<String, SiteIntent>,
    vms: &BTreeSet<String>,
    restored: &Restored,
) -> Vec<Item> {
    let names: BTreeSet<&String> = services.keys().chain(scaling.keys()).collect();
    let services = names
        .into_iter()
        .filter(|name| !restored.services.contains(*name))
        .map(|name| Item::Service {
            name: name.clone(),
            prior: services.get(name).copied(),
            scaling: scaling.get(name).copied(),
        });
    let sites = sites
        .iter()
        .filter(|(site, _)| !restored.sites.contains(*site))
        .map(|(site, body)| Item::Site {
            site: site.clone(),
            body: body.clone(),
        });
    let vms = vms
        .iter()
        .filter(|name| !restored.vms.contains(*name))
        .map(|name| Item::Vm { name: name.clone() });
    services.chain(sites).chain(vms).collect()
}

// ---------------------------------------------------------------------------------------------
// Plan body
// ---------------------------------------------------------------------------------------------

/// What a restore item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    Service,
    Site,
    Vm,
}

impl ItemKind {
    fn label(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Site => "site",
            Self::Vm => "VM",
        }
    }
}

/// One step of a revive plan, in execution order. `zcd apply` re-derives every restore action
/// from the live state (idempotent); drift detection guarantees it sees what the plan saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ReviveChange {
    LinkBilling {
        account: String,
    },
    /// Billing is unlinked and the state object cannot be read before it is linked: the other
    /// steps are worked out from it right after linking.
    ReadStateAfterLink,
    /// `budget`, `from` and `currency` are `None` while billing is unlinked: the Budgets API
    /// needs a billed quota project, so the budget is looked up right after linking.
    RaiseBudget {
        budget: Option<String>,
        from: Option<Amount>,
        to: Amount,
        currency: Option<String>,
    },
    WriteAck {
        mode: AckMode,
        acked_through_interval: Option<Timestamp>,
        tripped_level: TripLevel,
        cost_at_ack: BTreeMap<Timestamp, Amount>,
        /// Set when the current interval's cost is the trip-level floor, not the history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        floor: Option<history::CostFloor>,
        /// Intervals whose cost is kept from the earlier ack of the same interval.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        kept: BTreeSet<Timestamp>,
    },
    MirrorLevel {
        from: Option<String>,
        /// `zcd-ks-degraded` is removed in the same label patch (its value now).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        degraded: Option<String>,
    },
    /// The same on the labels of an app's paid project, where a guard in the old project
    /// mirrors the level.
    MirrorProjectLevel {
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        degraded: Option<String>,
    },
    /// `--lift-spend-cap`: Google enforces the Cloud Run spend cap of the paid project
    /// (`budget`); set it to wait for the next billing month.
    LiftSpendCap {
        budget: String,
    },
    OpenService {
        service: String,
        ingress: PriorIngress,
    },
    /// Give a service its service-level scaling back (the kill switch set it to keep no
    /// instance).
    RestoreScaling {
        service: String,
        scaling: PriorScaling,
    },
    ReleaseSite {
        site: String,
        version: String,
    },
    RebuildSite {
        site: String,
        prior_version: Option<String>,
    },
    StartVm {
        vm: String,
    },
    /// Billing is unlinked: these items are checked live and restored right after linking
    /// (reading Cloud Run, Hosting and Compute needs a billed quota project).
    RestoreAfterLink {
        services: Vec<String>,
        sites: Vec<String>,
        vms: Vec<String>,
    },
    /// Nothing to do for this item (already open, serving, running, or not zcd's to touch).
    Unchanged {
        kind: ItemKind,
        name: String,
        detail: String,
    },
    /// The resource is gone; reported with a `zcd deploy` hint.
    Missing {
        kind: ItemKind,
        name: String,
        detail: String,
    },
    ArchiveTrip,
    RemovePrevIngress {
        services: Vec<String>,
    },
    /// A service or VM a degraded episode other than the current one closed and labelled, that
    /// the state does not record: `prior` is its `zcd-prev-ingress` (services only). Restored
    /// only with `restore` (`--restore-earlier-episodes`), else left closed with its labels.
    EarlierEpisode {
        kind: ItemKind,
        name: String,
        tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior: Option<PriorIngress>,
        restore: bool,
    },
    RepublishSites {
        sites: Vec<String>,
    },
}

impl ReviveChange {
    /// `true` for steps that change something (counted in the plan header).
    pub fn is_change(&self) -> bool {
        !matches!(
            self,
            Self::Unchanged { .. }
                | Self::Missing { .. }
                | Self::ReadStateAfterLink
                | Self::EarlierEpisode { restore: false, .. }
        )
    }
}

/// The `zcd revive` plan body (`PlanBody::Revive`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviveSpec {
    pub project: ProjectId,
    pub project_number: u64,
    /// `--resume`: no new ack, continue from `restore_pending`.
    pub resume: bool,
    /// `--raise-budget <amount>`.
    pub raise_budget: Option<Amount>,
    /// Account step 1 links; `None` when billing is linked.
    pub link_billing: Option<String>,
    /// Trip level when the plan was made; `None` while the state could not be read.
    pub trip_level: Option<TripLevel>,
    pub changes: Vec<ReviveChange>,
    /// `--lift-spend-cap`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub lift_spend_cap: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl ReviveSpec {
    /// One line describing `change`.
    pub fn describe(&self, change: &ReviveChange) -> String {
        let bucket = state_bucket(ProjectNumber(self.project_number));
        match change {
            ReviveChange::LinkBilling { account } => format!(
                "link billing account {} to project {} (step 1)",
                redact::billing_account(account),
                self.project
            ),
            ReviveChange::ReadStateAfterLink => format!(
                "read gs://{bucket}/killswitch/state.json once billing is linked and run the \
                 remaining revive steps from it"
            ),
            ReviveChange::RaiseBudget {
                budget,
                from,
                to,
                currency,
            } => {
                let currency = currency
                    .as_deref()
                    .map_or_else(String::new, |c| format!(" {c}"));
                format!(
                    "raise budget {} ({}): {} → {}{currency}; thresholds 50 % / 100 % = {} / \
                     {}{currency}",
                    budget_display_name(&self.project),
                    budget
                        .as_deref()
                        .unwrap_or("looked up once billing is linked"),
                    from.map_or_else(|| "?".to_owned(), money_text),
                    money_text(*to),
                    money_text(to.half()),
                    money_text(*to),
                )
            }
            ReviveChange::WriteAck {
                mode,
                acked_through_interval,
                tripped_level,
                cost_at_ack,
                floor,
                kept,
            } => {
                let source = |interval: &Timestamp| match floor {
                    _ if kept.contains(interval) => {
                        "kept from the earlier ack of this interval".to_owned()
                    }
                    Some(floor) if acked_through_interval.as_ref() == Some(interval) => format!(
                        "floor from trip level {} % = {} of budget {}; history {}: the record of \
                         the tripping message is missing",
                        floor.level.as_u8(),
                        floor.threshold,
                        floor.budget,
                        floor
                            .history
                            .map_or_else(|| "has none".to_owned(), |h| format!("max {h}"))
                    ),
                    _ => "history".to_owned(),
                };
                let costs = if cost_at_ack.is_empty() {
                    "none".to_owned()
                } else {
                    cost_at_ack
                        .iter()
                        .map(|(interval, cost)| {
                            format!("{interval} = {cost} ({})", source(interval))
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                format!(
                    "write killswitch/state.json first (CAS): ack {} through {}, tripped level \
                     {}, cost at ack {costs}; trip_level → 0, restore_pending ← intent, intent → \
                     null",
                    match mode {
                        AckMode::Rearm => "rearm",
                        AckMode::RaiseBudget => "raise_budget",
                    },
                    acked_through_interval
                        .as_ref()
                        .map_or("<no interval seen>", Timestamp::as_str),
                    tripped_level.as_u8()
                )
            }
            ReviveChange::MirrorLevel { from, degraded } => format!(
                "set label {LABEL_KS_LEVEL}=0 on {KILLSWITCH_SERVICE} (now {}): CI reads it{}",
                from.as_deref().unwrap_or("missing"),
                degraded
                    .as_deref()
                    .map_or_else(String::new, |since| format!(
                        "; remove {LABEL_KS_DEGRADED} (now {since})"
                    ))
            ),
            ReviveChange::MirrorProjectLevel { from, degraded } => format!(
                "set label {LABEL_KS_LEVEL}=0 on project {} (now {}): CI reads it{}",
                self.project,
                from.as_deref().unwrap_or("missing"),
                degraded
                    .as_deref()
                    .map_or_else(String::new, |since| format!(
                        "; remove {LABEL_KS_DEGRADED} (now {since})"
                    ))
            ),
            ReviveChange::LiftSpendCap { budget } => format!(
                "lift Google's spend cap of {project} (budget {budget}, now ENFORCED): set it to \
                 AWAITING_NEXT_PERIOD. Until the 1st of next month Cloud Run in {project} runs \
                 without Google's ceiling; zcd's kill switch stays and still closes the project \
                 at the ceiling. Google took about 12 minutes to serve again when this was tried \
                 live",
                project = self.project
            ),
            ReviveChange::OpenService { service, ingress } => format!(
                "open service {service}: ingress INGRESS_TRAFFIC_INTERNAL_ONLY → {}",
                ingress_text(ingress_of(*ingress))
            ),
            ReviveChange::RestoreScaling { service, scaling } => {
                let prior: ServiceScaling = (*scaling).into();
                // What the kill switch left: a manual service stays manual with no instance, an
                // automatic one keeps no minimum.
                let closed = if prior.manual {
                    "manual, 0 instance(s)"
                } else {
                    "automatic, min 0"
                };
                format!(
                    "restore the service-level scaling of {service}: {closed} → {} (these \
                     instances run and are billed whatever the traffic)",
                    scaling_text(&prior)
                )
            }
            ReviveChange::ReleaseSite { site, version } => {
                format!("release site {site}: SITE_DISABLE → {version}")
            }
            ReviveChange::RebuildSite {
                site,
                prior_version,
            } => format!(
                "rebuild site {site} from the recorded config (prior version {} is gone): new \
                 version, then release it",
                prior_version.as_deref().unwrap_or("<unknown>")
            ),
            ReviveChange::StartVm { vm } => format!("start VM {vm}"),
            ReviveChange::RestoreAfterLink {
                services,
                sites,
                vms,
            } => format!(
                "once billing is linked: set {LABEL_KS_LEVEL}=0, then check live and restore \
                 {} service(s), {} site(s), {} VM(s): {}; archive the trip, remove the \
                 {LABEL_PREV_INGRESS} and {LABEL_PREV_SCALING} mirrors, republish serving sites",
                services.len(),
                sites.len(),
                vms.len(),
                services
                    .iter()
                    .chain(sites)
                    .chain(vms)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ReviveChange::Unchanged { kind, name, detail } => {
                format!("unchanged: {} {name}: {detail}", kind.label())
            }
            ReviveChange::Missing { kind, name, detail } => {
                format!("missing: {} {name}: {detail}", kind.label())
            }
            ReviveChange::ArchiveTrip => format!(
                "archive the state to gs://{bucket}/{TRIPS_PREFIX}<timestamp>.json (create-only), \
                 then clear restore_pending (CAS)"
            ),
            ReviveChange::EarlierEpisode {
                kind,
                name,
                tag,
                prior,
                restore,
            } => {
                let what = match (kind, prior) {
                    (ItemKind::Service, Some(prior)) => {
                        format!(
                            "service {name} (prior ingress {})",
                            ingress_text(ingress_of(*prior))
                        )
                    }
                    _ => format!("{} {name}", kind.label()),
                };
                let why =
                    format!("closed by an earlier degraded episode, {LABEL_KS_DEGRADED}={tag}");
                match (restore, kind) {
                    (false, _) => format!("left closed: {what}: {why}"),
                    (true, ItemKind::Vm) => format!("start VM {name} ({why})"),
                    (true, _) => format!("restore {what} ({why})"),
                }
            }
            ReviveChange::RemovePrevIngress { services } => format!(
                "remove the {LABEL_PREV_INGRESS} and {LABEL_PREV_SCALING} mirrors from {} \
                 service(s): {}",
                services.len(),
                services.join(", ")
            ),
            ReviveChange::RepublishSites { sites } => format!(
                "publish a new Hosting version with the same config on {} and release it \
                 (purges 404s the CDN cached while services were internal)",
                sites.join(", ")
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// Why `zcd revive` refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum ReviveError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("project {0} does not exist or is not visible to you")]
    ProjectMissing(ProjectId),
    #[error(
        "killswitch/state.json of {0} is missing; run `zcd init` (or wait for the kill switch to \
         rebuild it), then `zcd doctor --repair-state`"
    )]
    StateMissing(ProjectId),
    #[error(
        "{0}; the kill switch moves it aside and rebuilds it on its next message, then run \
         `zcd doctor --repair-state`"
    )]
    StateCorrupt(KsStateError),
    #[error(
        "the kill-switch state of {0} was rebuilt from mirror labels; confirm it with \
         `zcd doctor --repair-state` (with the plugin, Claude Code asks first) first, then run `zcd revive`"
    )]
    StateRebuilt(ProjectId),
    #[error(
        "the kill switch of {project} closed services or sites{} without recording them: its \
         state object refused every write, so only their labels show them{}. Fix the state \
         bucket first (`zcd audit --project {project}`, rule state-bucket; `zcd init` restores \
         the bucket and the kill switch's role), then run `zcd doctor --repair-state` (asks for \
         confirmation): it records them from the labels. Then run `zcd revive`",
        .since.as_ref().map_or_else(String::new, |at| format!(" since {at}")),
        if .unrecorded.is_empty() {
            String::new()
        } else {
            format!(" ({})", .unrecorded.join(", "))
        }
    )]
    StateDegraded {
        project: ProjectId,
        since: Option<Timestamp>,
        /// Services and sites the episode closed that the state does not record.
        unrecorded: Vec<String>,
    },
    #[error(
        "refusing --raise-budget: {0} is an app's paid project; its kill switch closes it at the \
         ceiling of `[graduate]` in zcd.toml, not at the budget. Raise `ceiling` there, run `zcd \
         graduate --stage create` to apply it, then `zcd revive`"
    )]
    RaiseBudgetGraduated(ProjectId),
    #[error(
        "refusing to revive {project}: this billing month's spend still reaches its ceiling \
         ({spend}), so the kill switch would close it again on its next budget message. \
         Raise `ceiling` in `[graduate]` of zcd.toml, run `zcd graduate --stage create` to apply \
         it, then `zcd revive`; or wait for the next billing month, when `zcd revive` re-arms as \
         usual"
    )]
    CeilingReached {
        project: ProjectId,
        /// `<cost> spent + <fixed cost left> … = <projected>, ceiling <P>`.
        spend: String,
    },
    #[error(
        "refusing to revive {project}: it is an app's paid project (label zcd-graduate), but its \
         kill-switch state has no ceiling settings (they were lost, for example with a state \
         rebuilt without them), so after a revive nothing would stop it at its ceiling. Run \
         `zcd graduate --stage create` first: it writes the ceiling settings again; then \
         `zcd revive`"
    )]
    CeilingSettingsLost { project: ProjectId },
    #[error(
        "refusing to revive {project}: the kill switch tripped in billing month {month}, but its \
         spend history has no record of that month, so the spend it saw is unknown and the \
         ceiling cannot be checked. The kill switch records the spend on its next budget \
         message (about every 20 minutes) once it can write its state bucket again; then run \
         `zcd revive` again"
    )]
    CeilingSpendUnknown { project: ProjectId, month: String },
    #[error("refusing --lift-spend-cap: {0}")]
    SpendCapRefused(String),
    #[error(
        "an earlier `zcd revive` stopped before restoring everything (restore_pending is set); run \
         `zcd revive --resume` to finish it"
    )]
    ResumeNeeded,
    #[error(
        "the kill switch tripped again (level {0} %) while restore_pending was set; nothing more \
         is opened. Fix the cause, then run `zcd revive` without --resume"
    )]
    TrippedAgain(u8),
    #[error(
        "the kill switch tripped again (level {level} %) right after revive opened {item}; {undo}. \
         Nothing more is opened. Fix the cause, then run `zcd revive`"
    )]
    TrippedAgainWhileOpening {
        level: u8,
        /// What was opened, e.g. `service projects/…/services/blog`.
        item: String,
        /// What revive did about it (closed again, or why it could not).
        undo: String,
    },
    #[error(
        "the plan does not match what zcd revive plans ({0}); it was edited or is corrupt. Run \
         `zcd revive` again"
    )]
    PlanRejected(String),
    #[error("no open billing account is visible to you; pass --billing-account")]
    NoBillingAccount,
    #[error(
        "several open billing accounts: {}; pass --billing-account <the last 4 characters>{}",
        redact::billing_accounts(.accounts),
        .recorded.as_ref().map_or_else(String::new, |a| format!(
            " (the kill switch recorded {} before unlinking)",
            redact::billing_account(a)
        ))
    )]
    SeveralBillingAccounts {
        accounts: Vec<String>,
        recorded: Option<String>,
    },
    #[error(
        "billing account {} is not an open account visible to you",
        redact::billing_account(.0)
    )]
    UnknownBillingAccount(String),
    #[error("{0}")]
    BillingAccountPick(#[from] redact::AccountPickError),
    #[error(
        "billing account {} has no free project link left ({message}). Ask Google to raise \
         the limit: {QUOTA_INCREASE_URL}",
        redact::billing_account(.account)
    )]
    BillingQuota { account: String, message: String },
    #[error(
        "refusing --raise-budget {}: its 50 % threshold ({}) is at or below the current spend {} \
         of this interval, so the next budget message would close the project again without new \
         spend. Use an amount > {} (2 × {})",
        money_text(*.amount),
        money_text(.amount.half()),
        money_text(*.cost),
        money_text(*.minimum),
        money_text(*.cost)
    )]
    BudgetTooLow {
        amount: Amount,
        cost: Amount,
        minimum: Amount,
    },
    #[error(
        "refusing --raise-budget {}: an earlier `zcd revive --raise-budget` already raised the \
         budget to {} in this interval. A lower amount would lower the thresholds that raise set, \
         so the next budget message could close the project again without new spend. \
         Use --raise-budget {} or more, or `zcd revive` without --raise-budget to \
         re-arm at the budget as it is",
        money_text(*.amount),
        money_text(*.earlier),
        money_text(*.earlier)
    )]
    RaiseBelowEarlierRaise { amount: Amount, earlier: Amount },
    #[error(
        "no budget named `{name}` on billing account {}; run `zcd init` first",
        redact::billing_account(.account)
    )]
    BudgetMissing { name: String, account: String },
    #[error("several budgets are named `{name}`: {}; delete the extra ones", .budgets.join(", "))]
    SeveralBudgets { name: String, budgets: Vec<String> },
    #[error("budget {0} has no fixed amount; run `zcd init` to repair it first")]
    BudgetWithoutAmount(String),
    #[error("cannot read {what}: {source}")]
    Read {
        what: String,
        #[source]
        source: PortError,
    },
    #[error("other writers kept changing {0}; run the command again")]
    Contended(String),
    #[error(
        "Google still answers that the billing of {project} is disabled ({message}) after \
         {waited_secs} s of waiting in this run, although the Cloud Billing API shows it linked: \
         Google may still be propagating the billing link; {}",
        if *.rerun {
            "wait a few minutes, then run `zcd revive` again: it continues from here"
        } else {
            "wait a few minutes before you continue"
        }
    )]
    BillingNotPropagated {
        project: ProjectId,
        message: String,
        waited_secs: u64,
        /// No resumable error wraps it (no ack yet, billing linked by an earlier run): the text
        /// says how to continue.
        rerun: bool,
    },
    #[error(
        "billing of {project} was unlinked again while zcd revive ran (the kill switch's hard \
         stop after new spend?). Revive stopped at once: it neither waits for billing nor links \
         it again by itself.\n{}Check `zcd killswitch status --project {project}`, fix the \
         cause, then run `zcd revive` without --resume",
        done_lines(.done)
    )]
    BillingUnlinkedAgain {
        project: ProjectId,
        done: Vec<String>,
    },
    #[error(
        "revive stopped at \"{step}\": {source}\n{}The ack is written: the kill switch closes \
         again only on new spend. Run `zcd revive --resume` to finish restoring.",
        done_lines(.done)
    )]
    Interrupted {
        step: String,
        done: Vec<String>,
        #[source]
        source: Box<ReviveError>,
    },
    #[error(
        "{source}\n{}Billing account {} is now linked to {project}, but the kill switch is \
         not re-armed yet: no ack was written and nothing was restored. Fix the cause above, then \
         run `zcd revive` again: it continues from here, with billing linked.",
        done_lines(.done),
        redact::billing_account(.account)
    )]
    LinkedThenFailed {
        account: String,
        project: ProjectId,
        done: Vec<String>,
        #[source]
        source: Box<ReviveError>,
    },
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

fn done_lines(done: &[String]) -> String {
    let mut out = String::new();
    for line in done {
        let _ = writeln!(out, "  done: {line}");
    }
    out
}

fn read(what: impl Into<String>) -> impl FnOnce(PortError) -> ReviveError {
    let what = what.into();
    move |source| ReviveError::Read { what, source }
}

fn check_request(request: &ReviveRequest) -> Result<(), ReviveError> {
    if let Some(amount) = request.raise_budget {
        if !amount.is_positive() {
            return Err(ReviveError::Invalid(format!(
                "--raise-budget {amount} must be greater than 0"
            )));
        }
        if amount.to_units_nanos().is_none() {
            return Err(ReviveError::Invalid(format!(
                "--raise-budget {amount} has more than 9 decimals"
            )));
        }
    }
    Ok(())
}

/// Refuses an amount whose 50 % threshold is at or below the current spend.
pub fn check_raise(amount: Amount, current_cost: Amount) -> Result<(), ReviveError> {
    let minimum = current_cost
        .checked_mul(2)
        .ok_or_else(|| ReviveError::Invalid("the current spend is out of range".to_owned()))?;
    if amount <= minimum {
        return Err(ReviveError::BudgetTooLow {
            amount,
            cost: current_cost,
            minimum,
        });
    }
    Ok(())
}

/// An app's paid project (`graduate` in the state), revived in the billing month of its state:
/// refused while the ceiling threshold is still reached by the spend of the month (the highest
/// real record of the history or the spend an earlier ack of the month recorded, whichever is
/// higher; records of `zcd killswitch test` messages do not count), the fixed monthly cost still
/// to come and 14 hours of the spend rate the kill switch last recorded for the month. Without a
/// recorded rate it counts 0 and returns a warning. Also refused: a paid project (`paid`, label
/// `zcd-graduate`) whose state lost `graduate`, and a trip of this month whose spend the history
/// does not tell ([`history::trip_spend_unrecorded`]). In a new billing month the revive re-arms
/// as usual. Later in the same month the fixed cost still to come only shrinks, so a revive
/// allowed when planned stays allowed when applied with the same history.
pub(crate) fn check_ceiling(
    project: &ProjectId,
    state: &KsState,
    current_history: Option<&[u8]>,
    paid: bool,
    now: SystemTime,
) -> Result<Option<String>, ReviveError> {
    use crate::reconcile::graduate::ceiling::{ceiling_level, format_money, projected_spend};
    if paid && state.graduate.is_none() {
        return Err(ReviveError::CeilingSettingsLost {
            project: project.clone(),
        });
    }
    let (Some(graduate), Some(interval)) = (&state.graduate, &state.last_interval_seen) else {
        return Ok(None);
    };
    if history::instant(interval) != history::instant(&history::interval_start(now)) {
        return Ok(None);
    }
    if history::trip_spend_unrecorded(state, current_history) {
        return Err(ReviveError::CeilingSpendUnknown {
            project: project.clone(),
            month: history::billing_month(interval),
        });
    }
    let recorded = current_history.and_then(|bytes| history::max_cost(bytes, interval));
    let acked = history::prior_ack(state).and_then(|ack| {
        ack.cost_at_ack
            .iter()
            .find(|(at, _)| history::instant(at) == history::instant(interval))
            .map(|(_, cost)| *cost)
    });
    let cost = recorded
        .into_iter()
        .chain(acked)
        .max()
        .unwrap_or(Amount::ZERO);
    let money = |amount: Amount| format_money(amount, &graduate.currency);
    let recorded_rate = current_history.and_then(|bytes| history::latest_rate(bytes, interval));
    let rate = recorded_rate.unwrap_or(Amount::ZERO);
    let at = Timestamp::from_system_time(now);
    let fixed = graduate.fixed_monthly;
    let level = ceiling_level(cost, fixed, interval, &at, rate, graduate.ceiling);
    if level == TripLevel::L0 {
        return Ok(recorded_rate.is_none().then(|| {
            format!(
                "the kill switch recorded no spend rate for {project} this billing month: the \
                 ceiling check counts none ({} spent + {} of the fixed monthly cost still to \
                 come, ceiling {}); fast traffic may close it again on its next budget message",
                money(cost),
                projected_spend(Amount::ZERO, fixed, interval, &at, Amount::ZERO)
                    .map_or_else(|| "out of range".to_owned(), money),
                money(graduate.ceiling)
            )
        }));
    }
    let projected = projected_spend(cost, fixed, interval, &at, rate);
    let out_of_range = || "out of range".to_owned();
    let rate_text = match recorded_rate {
        Some(rate) => format!(" + 14 h of the recorded spend rate {} an hour", money(rate)),
        None => String::new(),
    };
    Err(ReviveError::CeilingReached {
        project: project.clone(),
        spend: format!(
            "{} spent + {} of the fixed monthly cost still to come{rate_text} = {}, ceiling {}",
            money(cost),
            projected_spend(Amount::ZERO, fixed, interval, &at, Amount::ZERO)
                .map_or_else(out_of_range, money),
            projected.map_or_else(out_of_range, money),
            money(graduate.ceiling)
        ),
    })
}

/// The spend-cap budget of a paid project on `account` (by its display name) and its spend cap;
/// `None` when there is no such budget (`on_ceiling = "alert"` sets none).
pub(crate) async fn spend_cap_of(
    budgets: &dyn BudgetsApi,
    project: &ProjectId,
    account: &str,
) -> Result<Option<(Budget, Option<crate::ports::SpendCap>)>, PortError> {
    let wanted = crate::reconcile::graduate::create::spend_cap_display_name(project);
    let Some(budget) = budgets
        .list_budgets(&BillingAccountId(account.to_owned()))
        .await?
        .into_iter()
        .find(|budget| budget.display_name == wanted)
    else {
        return Ok(None);
    };
    let cap = budgets.spend_cap(&budget.name).await?;
    Ok(Some((budget, cap)))
}

/// The text of a spend-cap state Google reports.
fn spend_cap_text(cap: Option<&crate::ports::SpendCap>) -> String {
    use crate::ports::SpendCapOutput;
    match cap.map(|cap| &cap.output) {
        None => "no spend cap".to_owned(),
        Some(SpendCapOutput::Configured) => "CONFIGURED".to_owned(),
        Some(SpendCapOutput::Enforced) => "ENFORCED".to_owned(),
        Some(SpendCapOutput::AwaitingNextPeriod) => "AWAITING_NEXT_PERIOD".to_owned(),
        Some(SpendCapOutput::Other(state)) => state.clone(),
    }
}

/// `--lift-spend-cap` observation: the spend-cap budget and its state, or why it cannot be
/// lifted.
async fn observe_spend_cap(
    ports: RevivePorts<'_>,
    obs: &mut Observed,
    project: &ProjectId,
) -> Result<(), ReviveError> {
    if !obs.paid {
        return Err(ReviveError::SpendCapRefused(format!(
            "{project} is not an app's paid project (no label zcd-graduate): zcd sets no spend \
             cap there"
        )));
    }
    let Some(account) = obs.billing.clone() else {
        return Err(ReviveError::SpendCapRefused(format!(
            "billing of {project} is unlinked, and the Budget API needs it linked. Run `zcd \
             revive --project {project}` first, then `zcd revive --project {project} \
             --lift-spend-cap`"
        )));
    };
    let found = spend_cap_of(ports.budgets, project, &account)
        .await
        .map_err(read("the spend cap"))?;
    obs.spend_cap = found
        .as_ref()
        .map(|(budget, cap)| (budget.name.0.clone(), spend_cap_text(cap.as_ref())));
    Ok(())
}

/// The plan note about Google's spend cap of a paid project when `--lift-spend-cap` is not given:
/// a warning while it is enforced, a note when it cannot be read.
async fn spend_cap_note(
    ports: RevivePorts<'_>,
    obs: &Observed,
    project: &ProjectId,
) -> Option<String> {
    let account = obs.billing.as_deref().filter(|_| obs.paid)?;
    match spend_cap_of(ports.budgets, project, account).await {
        Ok(Some((_, Some(cap)))) if cap.output == crate::ports::SpendCapOutput::Enforced => {
            Some(format!(
                "warning: Google enforces the spend cap of {project}: every Cloud Run service \
                 there answers 503 until the next billing month, also after this revive. `zcd \
                 revive --project {project} --lift-spend-cap` lifts it until then (zcd's kill \
                 switch stays)"
            ))
        }
        Ok(_) => None,
        Err(err) => Some(format!(
            "could not read Google's spend cap of {project} ({err}); `zcd audit` shows whether \
             it is enforced"
        )),
    }
}

/// The step of `--lift-spend-cap`, or why it is refused: Google must enforce the cap now.
fn lift_change(obs: &Observed, project: &ProjectId) -> Result<ReviveChange, ReviveError> {
    match &obs.spend_cap {
        None => Err(ReviveError::SpendCapRefused(format!(
            "there is no budget named `{}` on the billing account of {project} (`on_ceiling = \
             \"alert\"` sets no spend cap)",
            crate::reconcile::graduate::create::spend_cap_display_name(project)
        ))),
        Some((budget, state)) if state == "ENFORCED" => Ok(ReviveChange::LiftSpendCap {
            budget: budget.clone(),
        }),
        Some((budget, state)) => Err(ReviveError::SpendCapRefused(format!(
            "Google does not enforce the spend cap of {project} now (budget {budget}: {state}); \
             there is nothing to lift"
        ))),
    }
}

// ---------------------------------------------------------------------------------------------
// Observation (what the plan digest covers)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum StateObs {
    #[default]
    Missing,
    /// Unreadable while billing is unlinked (step 1 comes first).
    Deferred,
    Present {
        generation: i64,
        sha256: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SiteObs {
    release: Option<String>,
    version: Option<String>,
    /// For a disabled site of the restore list: does its prior version still exist (finalized)?
    prior_exists: Option<bool>,
}

/// Everything `zcd revive` reads. Its canonical JSON digest is the plan's `state_sha256`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct Observed {
    number: u64,
    /// Account the project is linked to with billing enabled.
    billing: Option<String>,
    /// Accounts as (ID, open) (only read while billing is unlinked).
    accounts: Vec<(String, bool)>,
    /// The account list was read (without the right to list it, `accounts` is empty). Only
    /// how a short `--billing-account` is matched; not part of the digest.
    #[serde(skip)]
    accounts_listed: bool,
    state: StateObs,
    /// History object → generation (`None` = missing).
    history: BTreeMap<String, Option<i64>>,
    /// zcd budgets of the account (`Debug` form), raise-budget only.
    budgets: Vec<String>,
    /// Service key → (ingress, has a `zcd-prev-ingress` or `zcd-prev-scaling` mirror,
    /// instances its service-level scaling keeps).
    services: BTreeMap<String, (String, bool, u32)>,
    /// `zcd-ks-level` on the kill-switch service; `None` when the service or label is absent.
    ks_level: Option<String>,
    /// `zcd-ks-degraded` on the kill-switch service (left out of the digest when absent, so
    /// plans made before it existed keep their id).
    #[serde(skip_serializing_if = "Option::is_none")]
    ks_degraded: Option<String>,
    ks_exists: bool,
    /// An app's paid project (label `zcd-graduate`): its guard may mirror the level on the
    /// project's own labels (below). Left out of the digest when false.
    #[serde(skip_serializing_if = "is_false")]
    paid: bool,
    /// `zcd-ks-level` on the labels of a paid project.
    #[serde(skip_serializing_if = "Option::is_none")]
    project_level: Option<String>,
    /// `zcd-ks-degraded` on the labels of a paid project.
    #[serde(skip_serializing_if = "Option::is_none")]
    project_degraded: Option<String>,
    /// `--lift-spend-cap` only: the spend-cap budget of the paid project and the state Google
    /// reports for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    spend_cap: Option<(String, String)>,
    sites: BTreeMap<String, SiteObs>,
    /// VM key → status (only read when the restore list has VMs).
    vms: BTreeMap<String, String>,
    #[serde(skip)]
    parsed: Option<KsState>,
    #[serde(skip)]
    history_bytes: BTreeMap<String, Vec<u8>>,
    #[serde(skip)]
    budget_values: Vec<Budget>,
}

impl Observed {
    fn snapshot(&self) -> Result<StateSnapshot, StateError> {
        StateSnapshot::of(self)
    }

    /// The current degraded episode: `zcd-ks-degraded` of a paid project's own labels, else of
    /// the kill-switch service.
    fn episode(&self) -> Option<&String> {
        self.project_degraded.as_ref().or(self.ks_degraded.as_ref())
    }

    /// The labels of a paid project need `zcd-ks-level=0` (and `zcd-ks-degraded` removed): it
    /// carries a trip or a degraded mark, or neither place carries a level at all (a guard in
    /// the old project mirrors there). On a fresh revive also a `0` is written again.
    fn project_mirror_needed(&self, fresh: bool) -> bool {
        self.paid
            && (self.project_degraded.is_some()
                || match self.project_level.as_deref() {
                    Some(level) => fresh || level != "0",
                    None => !self.ks_exists || self.ks_level.is_none(),
                })
    }

    fn history(&self, interval: &Timestamp) -> Option<&[u8]> {
        self.history_bytes
            .get(&history::history_object_name(interval))
            .map(Vec::as_slice)
    }

    /// `ack.cost_at_ack` for the observed state, with the trip-level floor computed from
    /// the observed zcd budget when there is exactly one with an amount.
    fn cost_at_ack(&self, state: &KsState) -> history::AckCosts {
        let current = state.last_interval_seen.as_ref();
        let budget = match self.budget_values.as_slice() {
            [only] => only.amount.as_ref().map(Amount::from_money),
            _ => None,
        };
        history::ack_costs(
            state,
            current.and_then(|c| self.history(c)),
            current.and_then(|c| self.history(&history::previous_interval_start(c))),
            budget,
        )
    }

    /// The floor of `cost_at_ack` may apply to the observed state (its budget is then read).
    fn floor_candidate(&self, state: &KsState) -> bool {
        let current = state.last_interval_seen.as_ref();
        history::floor_candidate(state, current.and_then(|c| self.history(c)))
    }
}

/// History objects of the current and the previous interval of a state.
fn history_objects(state: &KsState) -> Vec<String> {
    match &state.last_interval_seen {
        Some(current) => vec![
            history::history_object_name(current),
            history::history_object_name(&history::previous_interval_start(current)),
        ],
        None => Vec::new(),
    }
}

/// The restore items the plan shows: the intent of a tripped state, else what is left in
/// `restore_pending`.
fn planned_items(state: &KsState) -> Vec<Item> {
    if state.trip_level > TripLevel::L0 {
        intent_items(state)
    } else {
        state
            .restore_pending
            .as_ref()
            .map(pending_items)
            .unwrap_or_default()
    }
}

/// `getBillingInfo` of `project`, sent with the project itself as the quota project first, then
/// without one if the project cannot pay for the call (refused, billing or the Cloud Billing API
/// disabled, its quota spent); any other error (outage, credentials, offline) comes back as it
/// is. Without a quota project Google bills the read to the OAuth client's project,
/// which every user of that client (gcloud's) shares: seen live, its per-minute quota ran out and
/// a revive failed with 429. Leaves the client on the project when billing is linked and enabled,
/// else on no quota project.
pub async fn billing_info_own_quota(
    billing: &dyn BillingApi,
    quota: &dyn QuotaScope,
    project: &ProjectId,
) -> Result<BillingInfo, PortError> {
    quota.use_project(project);
    let info = match billing.billing_info(project).await {
        Ok(info) => info,
        Err(
            PortError::PermissionDenied { .. }
            | PortError::Forbidden { .. }
            | PortError::BillingDisabled { .. }
            | PortError::ServiceDisabled { .. }
            | PortError::QuotaExceeded { .. },
        ) => {
            quota.bootstrap();
            billing.billing_info(project).await?
        }
        Err(err) => return Err(err),
    };
    if info.account.is_some() && info.enabled {
        quota.use_project(project);
    } else {
        quota.bootstrap();
    }
    Ok(info)
}

/// Reads everything except budgets.
async fn observe(ports: RevivePorts<'_>, project: &ProjectId) -> Result<Observed, ReviveError> {
    // Project and billing reads work without a quota project; an unlinked project cannot be one.
    ports.quota.bootstrap();
    let found = ports
        .projects
        .get_project(project)
        .await
        .map_err(|err| match err {
            PortError::PermissionDenied { .. } => ReviveError::ProjectMissing(project.clone()),
            other => read(format!("project {project}"))(other),
        })?
        .ok_or_else(|| ReviveError::ProjectMissing(project.clone()))?;
    let number = found.number;
    let paid = crate::ks_guard::is_paid_project(&found.labels);
    // Leaves the quota project on `project` when billing is linked, else unset.
    let info = billing_info_own_quota(ports.billing, ports.quota, project)
        .await
        .map_err(read("billing info"))?;
    let mut obs = Observed {
        number: number.0,
        billing: info.account.filter(|_| info.enabled).map(|a| a.0),
        paid,
        project_level: paid
            .then(|| found.labels.get(LABEL_KS_LEVEL).cloned())
            .flatten(),
        project_degraded: paid
            .then(|| found.labels.get(LABEL_KS_DEGRADED).cloned())
            .flatten(),
        ..Observed::default()
    };
    if obs.billing.is_none() {
        match ports.billing.list_billing_accounts().await {
            Ok(accounts) => {
                obs.accounts_listed = true;
                obs.accounts = accounts.into_iter().map(|a| (a.id.0, a.open)).collect();
            }
            // Without the right to list accounts, --billing-account still works.
            Err(PortError::PermissionDenied { .. }) => {}
            Err(err) => return Err(read("billing accounts")(err)),
        }
    }
    let object = state_object(number);
    match ports.objects.read(&object).await {
        Ok(Some(stored)) => {
            obs.state = StateObs::Present {
                generation: stored.generation.0,
                sha256: sha256_hex(&stored.bytes),
            };
            let state = KsState::parse(&stored.bytes).map_err(ReviveError::StateCorrupt)?;
            obs.parsed = Some(state);
        }
        Ok(None) => obs.state = StateObs::Missing,
        Err(err) if obs.billing.is_none() && billing_gated(&err) => obs.state = StateObs::Deferred,
        Err(err) => return Err(read("killswitch/state.json")(err)),
    }
    let Some(state) = obs.parsed.clone() else {
        return Ok(obs);
    };
    for name in history_objects(&state) {
        let object = ObjectName {
            bucket: object.bucket.clone(),
            object: name.clone(),
        };
        let stored = ports
            .objects
            .read(&object)
            .await
            .map_err(read(format!("spend history {name}")))?;
        obs.history
            .insert(name.clone(), stored.as_ref().map(|s| s.generation.0));
        if let Some(stored) = stored {
            obs.history_bytes.insert(name, stored.bytes);
        }
    }
    if obs.billing.is_none() {
        // Cloud Run, Hosting and Compute want a billed quota project: read after linking.
        return Ok(obs);
    }
    let services = match ports.run.list_services(project).await {
        Ok(services) => services,
        Err(PortError::ServiceDisabled { .. }) => Vec::new(),
        Err(err) => return Err(read("Cloud Run services")(err)),
    };
    let own = killswitch_service(project);
    for service in services {
        if service.name == own {
            obs.ks_exists = true;
            obs.ks_level = service.labels.get(LABEL_KS_LEVEL).cloned();
            obs.ks_degraded = service.labels.get(LABEL_KS_DEGRADED).cloned();
        }
        obs.services.insert(
            service_key(&service.name),
            (
                ingress_text(service.ingress).to_owned(),
                PREV_MIRRORS
                    .iter()
                    .any(|label| service.labels.contains_key(*label)),
                service.scaling.always_on(),
            ),
        );
    }
    observe_sites(ports, project, &state, &mut obs).await?;
    let items = planned_items(&state);
    if items.iter().any(|item| matches!(item, Item::Vm { .. })) {
        let instances = ports
            .compute
            .list_instances(project)
            .await
            .map_err(read("Compute Engine instances"))?;
        for instance in instances {
            obs.vms.insert(
                instance.name.to_string(),
                instance.status.as_api().to_owned(),
            );
        }
    }
    Ok(obs)
}

async fn observe_sites(
    ports: RevivePorts<'_>,
    project: &ProjectId,
    state: &KsState,
    obs: &mut Observed,
) -> Result<(), ReviveError> {
    let sites = match ports.hosting.list_sites(project).await {
        Ok(sites) => sites,
        // No Hosting API or no Firebase: there is no site (as the kill switch sees it).
        Err(PortError::ServiceDisabled { .. } | PortError::NotFound { .. }) => Vec::new(),
        Err(err) => return Err(read("Hosting sites")(err)),
    };
    let restore_sites: BTreeMap<String, SiteIntent> = planned_items(state)
        .into_iter()
        .filter_map(|item| match item {
            Item::Site { site, body } => Some((site, body)),
            _ => None,
        })
        .collect();
    for site in sites {
        let release = match ports.hosting.current_release(&site.id).await {
            Ok(release) => release,
            Err(PortError::NotFound { .. }) => continue,
            Err(err) => return Err(read(format!("release of site {}", site.id.0))(err)),
        };
        let disabled = release
            .as_ref()
            .is_some_and(|r| r.kind == ReleaseKind::SiteDisable);
        let prior_exists = match restore_sites.get(&site.id.0) {
            Some(body) if disabled => match body.prior_version.as_deref() {
                Some(prior) => Some(version_usable(ports, &site.id, prior).await?),
                None => Some(false),
            },
            _ => None,
        };
        obs.sites.insert(
            site.id.0.clone(),
            SiteObs {
                release: release.as_ref().map(|r| release_text(r.kind).to_owned()),
                version: release.and_then(|r| r.version).map(|v| v.0),
                prior_exists,
            },
        );
    }
    Ok(())
}

fn release_text(kind: ReleaseKind) -> &'static str {
    match kind {
        ReleaseKind::Deploy => "DEPLOY",
        ReleaseKind::Rollback => "ROLLBACK",
        ReleaseKind::SiteDisable => "SITE_DISABLE",
    }
}

/// `true` if `version` belongs to `site` and still exists, finalized (releasable).
async fn version_usable(
    ports: RevivePorts<'_>,
    site: &SiteId,
    version: &str,
) -> Result<bool, ReviveError> {
    if !version.starts_with(&format!("sites/{}/versions/", site.0)) {
        return Ok(false);
    }
    let found = ports
        .hosting
        .get_version(&VersionName(version.to_owned()))
        .await
        .map_err(read(format!("Hosting version {version}")))?;
    Ok(found.is_some_and(|v| v.status == VersionStatus::Finalized))
}

/// The zcd budget(s) of the project on `account` (raise-budget only).
async fn observe_budgets(
    ports: RevivePorts<'_>,
    obs: &mut Observed,
    project: &ProjectId,
    account: &str,
) -> Result<(), ReviveError> {
    let name = budget_display_name(project);
    obs.budget_values = ports
        .budgets
        .list_budgets(&BillingAccountId(account.to_owned()))
        .await
        .map_err(read("budgets"))?
        .into_iter()
        .filter(|budget| budget.display_name == name)
        .collect();
    obs.budgets = obs
        .budget_values
        .iter()
        .map(|budget| format!("{budget:?}"))
        .collect();
    Ok(())
}

/// Whether budgets are part of the observation: a fresh revive of a tripped readable state that
/// raises the budget, or whose `cost_at_ack` may need the trip-level floor.
fn needs_budgets(raise: bool, resume: bool, obs: &Observed) -> bool {
    !resume
        && obs.billing.is_some()
        && obs.parsed.as_ref().is_some_and(|s| {
            s.trip_level > TripLevel::L0 && !s.rebuilt && (raise || obs.floor_candidate(s))
        })
}

/// Plan-digest observer for `zcd apply`.
pub struct ReviveState<'a> {
    ports: RevivePorts<'a>,
}

impl<'a> ReviveState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: RevivePorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for ReviveState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Revive(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "revive",
                found: body.kind(),
            });
        };
        let to_state = |err: ReviveError| match err {
            ReviveError::Read { source, .. } | ReviveError::Port(source) => {
                StateError::Port(source)
            }
            other => StateError::Encode(other.to_string()),
        };
        let mut obs = observe(self.ports, &spec.project).await.map_err(to_state)?;
        if spec.lift_spend_cap {
            observe_spend_cap(self.ports, &mut obs, &spec.project)
                .await
                .map_err(to_state)?;
        }
        if let Some(account) = obs.billing.clone()
            && needs_budgets(spec.raise_budget.is_some(), spec.resume, &obs)
        {
            observe_budgets(self.ports, &mut obs, &spec.project, &account)
                .await
                .map_err(to_state)?;
        }
        obs.snapshot()
    }
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

/// Result of [`plan_revive`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // built once per command
pub enum RevivePlan {
    /// Not tripped and no unfinished restore: no plan is stored (exit 0). `left_closed`
    /// describes what earlier degraded episodes closed and left labelled, for
    /// `--restore-earlier-episodes`; read only.
    Nothing {
        project: ProjectId,
        left_closed: Vec<String>,
    },
    /// A stored plan.
    Planned {
        spec: ReviveSpec,
        /// Explanations printed with the plan (warnings, thresholds). Not part of the plan id.
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// Account step 1 links: `None` when billing is linked.
fn resolve_link(
    request: &ReviveRequest,
    obs: &Observed,
    recorded: Option<&str>,
) -> Result<Option<String>, ReviveError> {
    if obs.billing.is_some() {
        return Ok(None);
    }
    let open: Vec<&String> = obs
        .accounts
        .iter()
        .filter(|(_, open)| *open)
        .map(|(id, _)| id)
        .collect();
    if let Some(requested) = &request.billing_account {
        // The full ID, or the end of it as zcd prints it (`…-3C4D`): of an open account, or,
        // when the list cannot be read, of the account the kill switch recorded.
        let recorded = recorded.map(account_id);
        let requested = if obs.accounts_listed {
            redact::pick_billing_account(&requested.0, open.iter().map(|id| id.as_str()), true)?
        } else {
            redact::pick_billing_account(&requested.0, recorded.as_deref(), false)?
        };
        // Not allowed to list, or an empty list: trust a full ID, the link call decides.
        if !obs.accounts.is_empty() && !open.contains(&&requested) {
            return Err(ReviveError::UnknownBillingAccount(requested));
        }
        return Ok(Some(requested));
    }
    match open.as_slice() {
        [] => Err(ReviveError::NoBillingAccount),
        [only] => Ok(Some((*only).clone())),
        many => Err(ReviveError::SeveralBillingAccounts {
            accounts: many.iter().map(|a| (*a).clone()).collect(),
            recorded: recorded.map(account_id),
        }),
    }
}

/// The account the kill switch recorded before unlinking (`intent` or `restore_pending`).
fn recorded_account(state: &KsState) -> Option<&str> {
    state
        .intent
        .as_ref()
        .and_then(|i| i.billing_account.as_deref())
        .or_else(|| {
            state
                .restore_pending
                .as_ref()
                .and_then(|p| p.billing_account.as_deref())
        })
}

/// Warning when the linked account differs from the recorded one.
pub(crate) fn account_mismatch(recorded: Option<&str>, linked: &str) -> Option<String> {
    let recorded = recorded.map(account_id)?;
    (recorded != linked).then(|| {
        format!(
            "warning: billing account {} is not the one the kill switch recorded before \
             unlinking ({}); check that this is the account you mean to pay with",
            redact::billing_account(linked),
            redact::billing_account(&recorded)
        )
    })
}

/// What the state allows: `None` = nothing to revive, `Some(true)` = fresh revive,
/// `Some(false)` = resume.
fn decide_mode(state: &KsState, resume: bool) -> Result<Option<bool>, ReviveError> {
    match (state.trip_level, state.restore_pending.is_some(), resume) {
        (TripLevel::L0, false, _) => Ok(None),
        (TripLevel::L0, true, false) => Err(ReviveError::ResumeNeeded),
        (TripLevel::L0, true, true) => Ok(Some(false)),
        (level, _, true) => Err(ReviveError::TrippedAgain(level.as_u8())),
        (_, _, false) => Ok(Some(true)),
    }
}

/// Checks the state can be revived at all.
fn usable_state(project: &ProjectId, state: Option<&KsState>) -> Result<(), ReviveError> {
    match state {
        None => Err(ReviveError::StateMissing(project.clone())),
        Some(state) if state.rebuilt => Err(ReviveError::StateRebuilt(project.clone())),
        Some(_) => Ok(()),
    }
}

/// The note of a revive after a trip of the traffic tripwire.
fn tripwire_note(trip: &crate::ks_state::TripwireTrip, percent: u8) -> String {
    format!(
        "this trip came from the {} at {}: {}. The budget was not reached, so no cost floor is \
         kept. The tripwire counts only traffic after this revive and trips again if the traffic \
         goes on at that rate; `zcd init --tripwire <percent>` changes the threshold (now {} % \
         of the budget per hour, `off` turns it off).",
        trip.source.describe(),
        trip.at,
        trip.detail,
        percent
    )
}

/// Reads the actual state, decides the steps and stores them as a plan.
pub async fn plan_revive(
    ports: RevivePorts<'_>,
    request: &ReviveRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<RevivePlan, ReviveError> {
    check_request(request)?;
    let project = &request.project;
    let mut obs = observe(ports, project).await?;
    if request.raise_budget.is_some()
        && (obs.paid || obs.parsed.as_ref().is_some_and(|s| s.graduate.is_some()))
    {
        return Err(ReviveError::RaiseBudgetGraduated(project.clone()));
    }
    if request.lift_spend_cap {
        observe_spend_cap(ports, &mut obs, project).await?;
    }
    let episode = obs.episode().cloned();
    let recorded = obs.parsed.as_ref().and_then(recorded_account);
    let link = resolve_link(request, &obs, recorded)?;
    let mut notes = Vec::new();
    let mut changes = Vec::new();
    if let Some(account) = &link {
        changes.push(ReviveChange::LinkBilling {
            account: account.clone(),
        });
    }
    let mut spec = ReviveSpec {
        project: project.clone(),
        project_number: obs.number,
        resume: request.resume,
        raise_budget: request.raise_budget,
        link_billing: link.clone(),
        trip_level: None,
        changes: Vec::new(),
        lift_spend_cap: request.lift_spend_cap,
    };
    if obs.state == StateObs::Deferred {
        changes.push(ReviveChange::ReadStateAfterLink);
        notes.push(format!(
            "billing of {project} is unlinked and killswitch/state.json cannot be read until it is \
             linked. `zcd apply` links billing first, then reads the state \
             and runs the remaining steps from it{}.",
            if request.raise_budget.is_some() {
                "; the budget is raised only if the amount passes the check against the current \
                 spend"
            } else {
                ""
            }
        ));
    } else {
        usable_state(project, obs.parsed.as_ref())?;
        let Some(state) = obs.parsed.clone() else {
            return Err(ReviveError::StateMissing(project.clone()));
        };
        // Closed on labels only: the state must record all of it before anything is restored
        // (the restore-label removal at the end would delete the only record).
        if let Some(episode) = &episode {
            let recorded: BTreeSet<String> = planned_items(&state)
                .into_iter()
                .map(|item| match item {
                    Item::Service { name, .. } | Item::Vm { name } => name,
                    Item::Site { site, .. } => site,
                })
                .collect();
            let unrecorded: Vec<String> =
                episode_items(ports.run, ports.hosting, ports.compute, project, episode)
                    .await
                    .map_err(read("what the kill switch closed on labels"))?
                    .keys()
                    .difference(&recorded)
                    .cloned()
                    .collect();
            if !unrecorded.is_empty()
                || (state.trip_level == TripLevel::L0 && state.restore_pending.is_none())
            {
                return Err(ReviveError::StateDegraded {
                    project: project.clone(),
                    since: degraded_since(episode),
                    unrecorded,
                });
            }
        }
        let Some(fresh) = decide_mode(&state, request.resume)? else {
            // Nothing tripped: only what earlier degraded episodes closed, restored when asked
            // for and listed otherwise.
            let earlier = if obs.billing.is_some() {
                earlier_episode_items(
                    ports,
                    project,
                    episode.as_deref(),
                    &BTreeSet::new(),
                    request.restore_earlier,
                )
                .await?
            } else {
                Vec::new()
            };
            if (earlier.is_empty() || !request.restore_earlier) && !request.lift_spend_cap {
                return Ok(RevivePlan::Nothing {
                    project: project.clone(),
                    left_closed: earlier.iter().map(|item| spec.describe(item)).collect(),
                });
            }
            spec.trip_level = Some(state.trip_level);
            changes.extend(earlier);
            if request.lift_spend_cap {
                changes.push(lift_change(&obs, project)?);
            }
            spec.changes = changes;
            let snapshot = obs.snapshot().map_err(PlanError::State)?;
            let stored = store_plan(
                project,
                PlanBody::Revive(Box::new(spec.clone())),
                snapshot,
                store,
                now,
            )?;
            return Ok(RevivePlan::Planned {
                spec,
                notes,
                stored,
            });
        };
        spec.trip_level = Some(state.trip_level);
        if let Some(linked) = obs.billing.clone().or_else(|| link.clone())
            && let Some(warning) = account_mismatch(recorded, &linked)
        {
            notes.push(warning);
        }
        if fresh {
            // A paid project closed at its ceiling stays closed while the month's spend reaches it.
            if let Some(warning) = check_ceiling(
                project,
                &state,
                state
                    .last_interval_seen
                    .as_ref()
                    .and_then(|interval| obs.history(interval)),
                obs.paid,
                now,
            )? {
                notes.push(warning);
            }
            // The zcd budget before any raise: the floor of cost_at_ack is computed from it.
            if let Some(account) = obs.billing.clone()
                && needs_budgets(request.raise_budget.is_some(), request.resume, &obs)
            {
                observe_budgets(ports, &mut obs, project, &account).await?;
            }
            let costs = obs.cost_at_ack(&state);
            if let Some(floor) = &costs.floor {
                notes.push(floor_note(&state, floor));
            }
            if let Some(trip) = state.tripwire_trip() {
                notes.push(tripwire_note(trip, state.tripwire_percent()));
            }
            if let Some(prior) = history::prior_ack(&state) {
                notes.push(prior_note(&state, prior, request.raise_budget.is_none()));
            }
            if let Some(amount) = request.raise_budget {
                check_raise(amount, costs.current(&state))?;
                check_raise_over_prior(&state, amount)?;
                match obs.billing.clone() {
                    Some(account) => {
                        let budget = single_budget(&obs.budget_values, project, &account)?;
                        let amount_now = budget.amount.as_ref().ok_or_else(|| {
                            ReviveError::BudgetWithoutAmount(budget.name.0.clone())
                        })?;
                        changes.push(ReviveChange::RaiseBudget {
                            budget: Some(budget.name.0.clone()),
                            from: Some(Amount::from_money(amount_now)),
                            to: amount,
                            currency: Some(amount_now.currency_code.clone()),
                        });
                    }
                    None => changes.push(ReviveChange::RaiseBudget {
                        budget: None,
                        from: None,
                        to: amount,
                        currency: None,
                    }),
                }
                notes.push(format!(
                    "raise_budget: thresholds are computed from scratch against the new amount; \
                     {}. `zcd audit`, `zcd killswitch status`, `zcd ls`, the dashboard and `zcd \
                     deploy` remind you of it meanwhile.",
                    raised_budget_stays(request.project.as_str())
                ));
            } else {
                notes.push(rearm_note(&state, &costs.costs));
            }
            changes.push(ReviveChange::WriteAck {
                mode: if request.raise_budget.is_some() {
                    AckMode::RaiseBudget
                } else {
                    AckMode::Rearm
                },
                acked_through_interval: state.last_interval_seen.clone(),
                tripped_level: acked_level(&state, request.raise_budget.is_none()),
                cost_at_ack: costs.costs,
                floor: costs.floor,
                kept: costs.kept,
            });
        }
        if obs.billing.is_none() {
            let items = planned_items(&state);
            let names = |kind: ItemKind| -> Vec<String> {
                items
                    .iter()
                    .filter(|item| item.kind() == kind)
                    .map(|item| item.name().to_owned())
                    .collect()
            };
            changes.push(ReviveChange::RestoreAfterLink {
                services: names(ItemKind::Service),
                sites: names(ItemKind::Site),
                vms: names(ItemKind::Vm),
            });
            notes.push(format!(
                "billing of {project} is unlinked: Cloud Run, Hosting, Compute and the Budgets \
                 API are read only after `zcd apply` links it (they need a billed quota project); \
                 the restore list below is what the kill switch recorded."
            ));
        } else if !obs.ks_exists {
            // A paid project whose guard runs in the old project has no kill-switch service.
            if !obs.paid {
                notes.push(format!(
                    "warning: the kill-switch service {KILLSWITCH_SERVICE} does not exist, so \
                     the {LABEL_KS_LEVEL} mirror cannot be reset; CI keeps refusing deploys until \
                     `zcd init` recreates it"
                ));
            }
        } else if fresh || obs.ks_level.as_deref() != Some("0") || obs.ks_degraded.is_some() {
            changes.push(ReviveChange::MirrorLevel {
                from: obs.ks_level.clone(),
                degraded: obs.ks_degraded.clone(),
            });
        }
        if obs.project_mirror_needed(fresh) {
            changes.push(ReviveChange::MirrorProjectLevel {
                from: obs.project_level.clone(),
                degraded: obs.project_degraded.clone(),
            });
        }
        if request.lift_spend_cap {
            changes.push(lift_change(&obs, project)?);
        }
        if obs.billing.is_some() {
            for item in &planned_items(&state) {
                changes.extend(classify(project, item, &obs));
            }
        }
        for change in &changes {
            if let ReviveChange::ReleaseSite { site, .. } | ReviveChange::RebuildSite { site, .. } =
                change
            {
                notes.push(site_reenable_warning(site));
            }
        }
        if changes
            .iter()
            .any(|c| matches!(c, ReviveChange::Missing { .. }))
        {
            notes.push(
                "missing resources are reported, not recreated: run `zcd deploy` from the \
                 repository of each missing app."
                    .to_owned(),
            );
        }
        if obs.billing.is_some() {
            let recorded: BTreeSet<String> = planned_items(&state)
                .into_iter()
                .map(|item| match item {
                    Item::Service { name, .. } | Item::Vm { name } => name,
                    Item::Site { site, .. } => site,
                })
                .collect();
            changes.extend(
                earlier_episode_items(
                    ports,
                    project,
                    episode.as_deref(),
                    &recorded,
                    request.restore_earlier,
                )
                .await?,
            );
            changes.push(ReviveChange::ArchiveTrip);
        }
        // What an earlier episode closed and this revive leaves closed keeps its labels.
        let left_closed: BTreeSet<&str> = changes
            .iter()
            .filter_map(|change| match change {
                ReviveChange::EarlierEpisode {
                    name,
                    restore: false,
                    ..
                } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        let labelled: Vec<String> = obs
            .services
            .iter()
            .filter(|(name, (_, labelled, _))| *labelled && !left_closed.contains(name.as_str()))
            .map(|(name, _)| name.clone())
            .collect();
        if !labelled.is_empty() {
            changes.push(ReviveChange::RemovePrevIngress { services: labelled });
        }
        let serving = serving_after_restore(&obs, &changes);
        if !serving.is_empty() {
            changes.push(ReviveChange::RepublishSites { sites: serving });
        }
    }
    if !request.lift_spend_cap {
        notes.extend(spend_cap_note(ports, &obs, project).await);
    }
    spec.changes = changes;
    let snapshot = obs.snapshot().map_err(PlanError::State)?;
    let stored = store_plan(
        project,
        PlanBody::Revive(Box::new(spec.clone())),
        snapshot,
        store,
        now,
    )?;
    Ok(RevivePlan::Planned {
        spec,
        notes,
        stored,
    })
}

/// The kill switch's release is not recorded, so any `SITE_DISABLE` of a listed site is
/// undone, also one a person made after the trip.
fn site_reenable_warning(site: &str) -> String {
    format!(
        "warning: site {site} is disabled (SITE_DISABLE) and gets its prior version back. zcd \
         cannot tell whether the kill switch or a person disabled it (the intent records no \
         release name); if you disabled it on purpose after the trip, disable it again after the \
         revive"
    )
}

/// Why `cost_at_ack` of the tripping interval is not the history.
fn floor_note(state: &KsState, floor: &history::CostFloor) -> String {
    format!(
        "cost at ack: the spend history has no record of the message that tripped level {} % \
         (the kill switch writes it after acting, and the bucket may refuse it once billing is \
         unlinked); the spend of interval {} is taken as at least the trip threshold {} (budget \
         {}), not {}, so the next message with the same spend does not trip again",
        floor.level.as_u8(),
        state
            .last_interval_seen
            .as_ref()
            .map_or("<none>", Timestamp::as_str),
        floor.threshold,
        floor.budget,
        floor
            .history
            .map_or_else(|| "0 (no record)".to_owned(), |h| h.to_string())
    )
}

/// An earlier revive acknowledged this interval; the new ack keeps what is stricter
/// (except the level of a rearm after a raise).
fn prior_note(state: &KsState, prior: &Ack, rearm: bool) -> String {
    let spend = state
        .last_interval_seen
        .as_ref()
        .and_then(|interval| {
            let target = history::instant(interval);
            prior
                .cost_at_ack
                .iter()
                .find(|(at, _)| history::instant(at) == target)
        })
        .map_or_else(|| "none".to_owned(), |(_, cost)| cost.to_string());
    if rearm && prior.mode == AckMode::RaiseBudget {
        return format!(
            "an earlier `zcd revive --raise-budget` already acknowledged this interval (spend \
             {spend}): the new ack keeps the higher spend of each interval and records the \
             trip level now ({} %), not the raised ack's level, which only applied to the raise; \
             after a 50 % trip the hard 100 % is absolute again (1.0 × budget)",
            acked_level(state, rearm).as_u8()
        );
    }
    format!(
        "an earlier `zcd revive` already acknowledged this interval (tripped level {} %, spend \
         {spend}): the new ack keeps the higher tripped level ({} %) and the higher spend of each \
         interval, so the next message with the same spend closes nothing and the hard 100 % \
         does not turn absolute again",
        prior.tripped_level.as_u8(),
        acked_level(state, rearm).as_u8()
    )
}

fn rearm_note(state: &KsState, costs: &BTreeMap<Timestamp, Amount>) -> String {
    let current = state
        .last_interval_seen
        .as_ref()
        .and_then(|interval| costs.get(interval).map(|cost| (interval, *cost)));
    match (current, acked_level(state, true)) {
        (Some((interval, cost)), TripLevel::L50) => format!(
            "rearm: in interval {interval} the kill switch closes again at {cost} + 0.5 × budget \
             (relative to the spend now); the hard 100 % threshold stays absolute (1.0 × budget). \
             Later intervals use the plain thresholds."
        ),
        (Some((interval, cost)), _) => format!(
            "rearm: in interval {interval} the kill switch closes again at {cost} + 0.5 × budget \
             and unlinks at {cost} + 1.0 × budget (relative to the spend now). Later \
             intervals use the plain thresholds."
        ),
        (None, _) => {
            "rearm: no budget message was seen yet, so the plain thresholds apply.".to_owned()
        }
    }
}

/// Exactly one zcd budget on the account.
fn single_budget<'a>(
    budgets: &'a [Budget],
    project: &ProjectId,
    account: &str,
) -> Result<&'a Budget, ReviveError> {
    match budgets {
        [only] => Ok(only),
        [] => Err(ReviveError::BudgetMissing {
            name: budget_display_name(project),
            account: account.to_owned(),
        }),
        many => Err(ReviveError::SeveralBudgets {
            name: budget_display_name(project),
            budgets: many.iter().map(|b| b.name.0.clone()).collect(),
        }),
    }
}

/// What step 3 will do with `item`, from the observation.
fn classify(project: &ProjectId, item: &Item, obs: &Observed) -> Vec<ReviveChange> {
    let kind = item.kind();
    let name = item.name().to_owned();
    let unchanged = |detail: String| ReviveChange::Unchanged {
        kind,
        name: name.clone(),
        detail,
    };
    let missing = |detail: String| ReviveChange::Missing {
        kind,
        name: name.clone(),
        detail,
    };
    let change = match item {
        Item::Service { prior, scaling, .. } => {
            match parse_service_name(&name) {
                Some(parsed) if &parsed.project == project => {}
                _ => return vec![unchanged(format!("not a service of {project}; left alone"))],
            }
            let Some((ingress, _, kept)) = obs.services.get(&name) else {
                return vec![missing("the service no longer exists".to_owned())];
            };
            let mut changes = Vec::new();
            // Only while it keeps no instance: someone may have set it again meanwhile.
            if let Some(scaling) = scaling
                && *kept == 0
            {
                changes.push(ReviveChange::RestoreScaling {
                    service: name.clone(),
                    scaling: *scaling,
                });
            }
            if let Some(prior) = prior
                && ingress == ingress_text(Ingress::Internal)
            {
                changes.push(ReviveChange::OpenService {
                    service: name.clone(),
                    ingress: *prior,
                });
            }
            if changes.is_empty() {
                let restored = scaling
                    .is_some_and(|scaling| ServiceScaling::from(scaling).always_on() == *kept);
                changes.push(unchanged(match prior {
                    Some(_) => format!("already open ({ingress})"),
                    None if restored => "its service-level scaling is already restored".to_owned(),
                    None => "its service-level scaling was set again".to_owned(),
                }));
            }
            return changes;
        }
        Item::Site { site, body } => match obs.sites.get(site) {
            None => missing("the site no longer exists".to_owned()),
            Some(seen) if seen.release.as_deref() == Some("SITE_DISABLE") => {
                match (&body.prior_version, seen.prior_exists, &body.config_json) {
                    (Some(version), Some(true), _) => ReviveChange::ReleaseSite {
                        site: site.clone(),
                        version: version.clone(),
                    },
                    (_, _, Some(config)) => match hosting_config_from_json(config) {
                        Ok(_) => ReviveChange::RebuildSite {
                            site: site.clone(),
                            prior_version: body.prior_version.clone(),
                        },
                        Err(reason) => missing(format!(
                            "the prior version is gone and the recorded config cannot be \
                             rebuilt: {reason}"
                        )),
                    },
                    _ => missing("the prior version is gone and no config was recorded".into()),
                }
            }
            Some(seen) => unchanged(match &seen.version {
                Some(version) => format!("already serving {version}"),
                None => "no release".to_owned(),
            }),
        },
        Item::Vm { .. } => {
            match InstanceName::parse(&name) {
                Some(parsed) if &parsed.project == project => {}
                _ => return vec![unchanged(format!("not a VM of {project}; left alone"))],
            }
            match obs.vms.get(&name).map(String::as_str) {
                None => missing("the VM no longer exists".to_owned()),
                Some("TERMINATED" | "STOPPED") => ReviveChange::StartVm { vm: name.clone() },
                Some(status @ ("RUNNING" | "PROVISIONING" | "STAGING")) => {
                    unchanged(format!("already {status}"))
                }
                Some(status) => unchanged(format!(
                    "status {status}: not started; start it once it is TERMINATED"
                )),
            }
        }
    };
    vec![change]
}

/// Services and VMs a degraded episode other than `current` closed and labelled, that the
/// restore set (`recorded`) does not hold, as [`ReviveChange::EarlierEpisode`]. A service needs
/// to be internal with a `zcd-prev-ingress` it can be restored to; a VM `zcd-prev-status=running`.
/// They are restored only with `restore`; their labels are the only record either way.
async fn earlier_episode_items(
    ports: RevivePorts<'_>,
    project: &ProjectId,
    current: Option<&str>,
    recorded: &BTreeSet<String>,
    restore: bool,
) -> Result<Vec<ReviveChange>, ReviveError> {
    let mut items = Vec::new();
    let earlier = |labels: &crate::ports::Labels| {
        labels
            .get(LABEL_KS_DEGRADED)
            .filter(|tag| Some(tag.as_str()) != current)
            .cloned()
    };
    let own = killswitch_service(project);
    let services = match ports.run.list_services(project).await {
        Ok(services) => services,
        Err(PortError::ServiceDisabled { .. }) => Vec::new(),
        Err(err) => return Err(read("Cloud Run services")(err)),
    };
    for service in services {
        let name = service_key(&service.name);
        let Some(tag) = earlier(&service.labels) else {
            continue;
        };
        let prior = service
            .labels
            .get(LABEL_PREV_INGRESS)
            .and_then(|value| crate::ks_guard::prior_ingress_label(value));
        if service.name == own
            || recorded.contains(&name)
            || service.ingress != Ingress::Internal
            || prior.is_none()
        {
            continue;
        }
        items.push(ReviveChange::EarlierEpisode {
            kind: ItemKind::Service,
            name,
            tag,
            prior,
            restore,
        });
    }
    let instances = match ports.compute.list_instances(project).await {
        Ok(instances) => instances,
        Err(PortError::ServiceDisabled { .. }) => Vec::new(),
        Err(err) => return Err(read("Compute Engine instances")(err)),
    };
    for instance in instances {
        let name = instance.name.to_string();
        let Some(tag) = earlier(&instance.labels) else {
            continue;
        };
        if recorded.contains(&name)
            || !instance.status.startable()
            || instance.labels.get(LABEL_PREV_STATUS).map(String::as_str)
                != Some(PREV_STATUS_RUNNING)
        {
            continue;
        }
        items.push(ReviveChange::EarlierEpisode {
            kind: ItemKind::Vm,
            name,
            tag,
            prior: None,
            restore,
        });
    }
    Ok(items)
}

/// Sites that serve once step 3 is done (for the step-6 preview).
fn serving_after_restore(obs: &Observed, changes: &[ReviveChange]) -> Vec<String> {
    let mut sites: BTreeSet<String> = obs
        .sites
        .iter()
        .filter(|(_, seen)| {
            seen.release.as_deref().is_some_and(|r| r != "SITE_DISABLE") && seen.version.is_some()
        })
        .map(|(site, _)| site.clone())
        .collect();
    for change in changes {
        if let ReviveChange::ReleaseSite { site, .. } | ReviveChange::RebuildSite { site, .. } =
            change
        {
            sites.insert(site.clone());
        }
    }
    sites.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    mod own_quota {
        use std::sync::Mutex;

        use super::*;
        use crate::ports::BillingAccount;
        use crate::test_support::block_on;

        /// Records the quota mode of every billing read: `Some(project)` or `None`.
        #[derive(Default)]
        struct Recorder {
            mode: Mutex<Option<ProjectId>>,
            reads: Mutex<Vec<Option<ProjectId>>>,
        }

        impl QuotaScope for Recorder {
            fn bootstrap(&self) {
                *self.mode.lock().expect("mode") = None;
            }
            fn use_project(&self, project: &ProjectId) {
                *self.mode.lock().expect("mode") = Some(project.clone());
            }
        }

        /// Answers `info`, or refuses reads sent with the project as quota project.
        struct Billing<'a> {
            quota: &'a Recorder,
            info: BillingInfo,
            refuse_with_project: bool,
        }

        #[async_trait]
        impl BillingApi for Billing<'_> {
            async fn billing_info(&self, _project: &ProjectId) -> Result<BillingInfo, PortError> {
                let mode = self.quota.mode.lock().expect("mode").clone();
                self.quota.reads.lock().expect("reads").push(mode.clone());
                if self.refuse_with_project && mode.is_some() {
                    return Err(PortError::BillingDisabled {
                        message: "The billing account for the owning project is disabled".into(),
                    });
                }
                Ok(self.info.clone())
            }
            async fn link_billing(
                &self,
                _project: &ProjectId,
                _account: &BillingAccountId,
            ) -> Result<BillingInfo, PortError> {
                unreachable!("not used")
            }
            async fn list_billing_accounts(&self) -> Result<Vec<BillingAccount>, PortError> {
                unreachable!("not used")
            }
            async fn count_linked_projects(
                &self,
                _account: &BillingAccountId,
            ) -> Result<usize, PortError> {
                unreachable!("not used")
            }
        }

        fn info(linked: bool) -> BillingInfo {
            BillingInfo {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                account: linked.then(|| BillingAccountId("111111-111111-111111".into())),
                enabled: linked,
            }
        }

        fn run(
            linked: bool,
            refuse_with_project: bool,
        ) -> (Vec<Option<ProjectId>>, Option<ProjectId>) {
            let quota = Recorder::default();
            let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
            let billing = Billing {
                quota: &quota,
                info: info(linked),
                refuse_with_project,
            };
            let got = block_on(billing_info_own_quota(&billing, &quota, &project)).expect("read");
            assert_eq!(got, info(linked));
            let reads = quota.reads.lock().expect("reads").clone();
            let left = quota.mode.lock().expect("mode").clone();
            (reads, left)
        }

        #[test]
        fn a_linked_project_pays_for_its_own_billing_read() {
            let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
            assert_eq!(
                run(true, false),
                (vec![Some(project.clone())], Some(project))
            );
        }

        #[test]
        fn a_project_that_cannot_pay_falls_back_to_no_quota_project() {
            // Unlinked after a hard stop: the read with the project fails, the one without works,
            // and the client stays without a quota project for the link that follows.
            let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
            assert_eq!(run(false, true), (vec![Some(project), None], None));
        }

        #[test]
        fn an_outage_is_not_sent_again_without_a_quota_project() {
            struct Down;
            #[async_trait]
            impl BillingApi for Down {
                async fn billing_info(&self, _: &ProjectId) -> Result<BillingInfo, PortError> {
                    Err(PortError::Unavailable {
                        message: "backend error".into(),
                    })
                }
                async fn link_billing(
                    &self,
                    _: &ProjectId,
                    _: &BillingAccountId,
                ) -> Result<BillingInfo, PortError> {
                    unreachable!("not used")
                }
                async fn list_billing_accounts(&self) -> Result<Vec<BillingAccount>, PortError> {
                    unreachable!("not used")
                }
                async fn count_linked_projects(
                    &self,
                    _: &BillingAccountId,
                ) -> Result<usize, PortError> {
                    unreachable!("not used")
                }
            }
            let quota = Recorder::default();
            let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
            let err = block_on(billing_info_own_quota(&Down, &quota, &project)).expect_err("down");
            assert!(matches!(err, PortError::Unavailable { .. }), "{err:?}");
        }

        #[test]
        fn an_unlinked_answer_leaves_no_quota_project() {
            let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
            assert_eq!(run(false, false), (vec![Some(project)], None));
        }
    }

    #[test]
    fn amounts_typed_by_users_are_normalised() {
        for (input, canonical) in [
            ("3", "3"),
            ("2.50", "2.5"),
            ("2.0", "2"),
            ("2.", "2"),
            ("0.10", "0.1"),
            (".5", "0.5"),
            ("007", "7"),
            (" 3 ", "3"),
        ] {
            assert_eq!(
                parse_amount_input(input).map(|a| a.to_string()),
                Ok(canonical.to_owned()),
                "{input}"
            );
        }
        for bad in ["", "abc", "1e3", "-", "1,5"] {
            assert!(parse_amount_input(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn money_text_has_two_decimals() {
        let amount = |text: &str| text.parse::<Amount>().expect("amount");
        assert_eq!(money_text(amount("2.1")), "2.10");
        assert_eq!(money_text(amount("3")), "3.00");
        assert_eq!(money_text(amount("0.125")), "0.125");
        assert_eq!(money_text(amount("3").half()), "1.50");
        assert_eq!(money_text(amount("2.1").half()), "1.05");
        assert_eq!(money_text(amount("0.01").half()), "0.005");
        assert_eq!(money_text(amount("25").half()), "12.50");
    }

    #[test]
    fn raise_is_refused_at_or_below_twice_the_spend() {
        let amount = |text: &str| text.parse::<Amount>().expect("amount");
        let err = check_raise(amount("2"), amount("1.05")).expect_err("refused");
        let text = err.to_string();
        assert!(text.contains("Use an amount > 2.10 (2 × 1.05)"), "{text}");
        assert!(text.contains("threshold (1.00)"), "{text}");
        assert!(check_raise(amount("2.1"), amount("1.05")).is_err());
        assert!(check_raise(amount("2.11"), amount("1.05")).is_ok());
        assert!(check_raise(amount("3"), amount("1.05")).is_ok());
        assert!(check_raise(amount("0.01"), Amount::ZERO).is_ok());
    }

    #[test]
    fn service_names_parse() {
        let name =
            parse_service_name("projects/zcd-home-4f2a1c/locations/europe-west1/services/my-blog")
                .expect("valid");
        assert_eq!(name.region, "europe-west1");
        assert_eq!(
            service_key(&name),
            "projects/zcd-home-4f2a1c/locations/europe-west1/services/my-blog"
        );
        assert!(parse_service_name("projects/p/locations/r/services/").is_none());
        assert!(parse_service_name("sites/zcd-home").is_none());
    }

    #[test]
    fn account_mismatch_ignores_the_prefix() {
        assert_eq!(
            account_mismatch(
                Some("billingAccounts/000000-000000-000000"),
                "000000-000000-000000"
            ),
            None
        );
        assert!(
            account_mismatch(
                Some("billingAccounts/AAAAAA-000000-000000"),
                "000000-000000-000000"
            )
            .is_some()
        );
        assert_eq!(account_mismatch(None, "000000-000000-000000"), None);
    }
}
