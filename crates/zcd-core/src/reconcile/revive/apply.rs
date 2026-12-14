//! `zcd apply <plan-id>` for a revive plan: checks, then the steps in order.
//! Every restore action is re-derived from the live state, so a repeated or resumed run
//! does nothing twice; every state write is a CAS (`ifGenerationMatch`, re-read on 412). The plan
//! itself is checked first ([`check_spec`]): its steps must be what `zcd revive` would plan for
//! its own fields, so an edited plan cannot raise the budget to another amount or link another
//! account than the one it names.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::SystemTime;

use super::{
    Item, ItemKind, LABEL_PREV_INGRESS, PREV_MIRRORS, ReviveChange, ReviveError, RevivePorts,
    ReviveSpec, ReviveState, STATE_ATTEMPTS, TRIPS_PREFIX, account_id, account_mismatch,
    acked_level, acknowledge, acknowledge_tripwire, billing_info_own_quota, check_ceiling,
    check_raise, check_raise_over_prior, check_request, decide_mode, history,
    hosting_config_from_json, ingress_of, ingress_text, money_text, parse_service_name,
    pending_items, recorded_account, single_budget, spend_cap_of, usable_state,
};
use crate::ks_guard::{KILLSWITCH_SERVICE, is_paid_project, killswitch_service};
use crate::ks_state::{
    AckMode, Amount, KsState, LABEL_KS_DEGRADED, LABEL_KS_LEVEL, LABEL_PREV_STATUS, PriorIngress,
    PriorScaling, SiteIntent, Timestamp, TripLevel, state_object,
};
use crate::plan::{ApplyError, PlanBody, PlanId, PlanStore, load_plan, verify_for_apply};
use crate::ports::{
    BillingAccountId, Budget, Ingress, InstanceName, InstanceStatus, Money, ObjectName, PortError,
    ProjectId, ProjectNumber, ReleaseKind, ServiceName, ServiceScaling, SiteId, SpendCapInput,
    SpendCapOutput, StoredObject, VersionName, VersionStatus, WritePrecondition,
};
use crate::reconcile::init::{budget_display_name, scaling_flags, scaling_text};
use crate::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE};

/// Result of a successful [`apply_revive`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReviveApplied {
    pub project: Option<ProjectId>,
    /// `true` when the state showed nothing to revive at apply time (plans made while billing
    /// was unlinked and the state unreadable).
    pub nothing: bool,
    /// Executed steps, in order.
    pub done: Vec<String>,
    /// Restore items that needed nothing.
    pub unchanged: Vec<String>,
    /// Resources that are gone.
    pub missing: Vec<String>,
    /// Problems that did not stop the revive (mirror labels, CDN purge, account mismatch).
    pub warnings: Vec<String>,
}

/// `zcd apply <plan-id>` for a revive plan: refuses another kind, another project, an expired
/// plan and drift, then runs the steps. The plan file is deleted once execution starts, also
/// after a failure: the live state has moved, so the next step is `zcd revive [--resume]`.
pub async fn apply_revive(
    ports: RevivePorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<ReviveApplied, ReviveError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Revive(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "revive",
            found: plan.body.kind(),
        }
        .into());
    };
    check_spec(spec, &plan.project)?;
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &ReviveState::new(ports),
        now,
    )
    .await?;
    let result = Executor::new(ports, spec, now).run().await;
    store.remove(id).map_err(ApplyError::Store)?;
    result
}

/// The steps of a revive plan must follow from its own fields. The executor re-derives
/// every restore action from the live state; what it takes from the plan is the project, the
/// account to link and the amount to raise to, so those must agree with the steps the plan shows
/// and be what `zcd revive` accepts (`check_request`).
fn check_spec(spec: &ReviveSpec, project: &ProjectId) -> Result<(), ReviveError> {
    let reject = |why: String| Err(ReviveError::PlanRejected(why));
    if &spec.project != project {
        return reject(format!(
            "it is for project {}, stored for {project}",
            spec.project
        ));
    }
    check_request(&super::ReviveRequest {
        project: spec.project.clone(),
        billing_account: None,
        raise_budget: spec.raise_budget,
        resume: spec.resume,
        restore_earlier: false,
        lift_spend_cap: spec.lift_spend_cap,
    })
    .or_else(|err| reject(err.to_string()))?;
    let mut links = Vec::new();
    let mut raises = Vec::new();
    let mut lifts = 0;
    for change in &spec.changes {
        match change {
            ReviveChange::LinkBilling { account } => links.push(account_id(account)),
            ReviveChange::LiftSpendCap { .. } => lifts += 1,
            ReviveChange::RaiseBudget { to, .. } => raises.push(*to),
            ReviveChange::WriteAck { .. } if spec.resume => {
                return reject("--resume never writes a new ack".to_owned());
            }
            ReviveChange::OpenService { service, .. }
            | ReviveChange::RestoreScaling { service, .. }
                if !parse_service_name(service).is_some_and(|name| &name.project == project) =>
            {
                return reject(format!("service {service} is not a service of {project}"));
            }
            ReviveChange::StartVm { vm }
            | ReviveChange::EarlierEpisode {
                kind: ItemKind::Vm,
                name: vm,
                ..
            } if !InstanceName::parse(vm).is_some_and(|name| &name.project == project) => {
                return reject(format!("VM {vm} is not a VM of {project}"));
            }
            ReviveChange::EarlierEpisode {
                kind: ItemKind::Service,
                name: service,
                ..
            } if !parse_service_name(service).is_some_and(|name| &name.project == project) => {
                return reject(format!("service {service} is not a service of {project}"));
            }
            _ => {}
        }
    }
    let link = spec.link_billing.as_deref().map(account_id);
    if links.as_slice() != link.as_slice() {
        return reject(format!(
            "it links {links:?} but names {:?} as the account to link",
            spec.link_billing
        ));
    }
    if lifts != usize::from(spec.lift_spend_cap) {
        return reject(format!(
            "it lifts the spend cap {lifts} time(s) but asks for --lift-spend-cap {}",
            spec.lift_spend_cap
        ));
    }
    let tripped = spec.trip_level.is_some_and(|level| level > TripLevel::L0);
    match raises.as_slice() {
        // Raised only on a fresh revive of a state read at plan time.
        [] if spec.raise_budget.is_some() && tripped && !spec.resume => {
            reject("--raise-budget without a budget step".to_owned())
        }
        [] => Ok(()),
        [to] if Some(*to) == spec.raise_budget && !spec.resume => Ok(()),
        _ => reject(format!(
            "it raises the budget to {raises:?} but asks for {:?}",
            spec.raise_budget
        )),
    }
}

struct Executor<'a> {
    ports: RevivePorts<'a>,
    spec: &'a ReviveSpec,
    object: ObjectName,
    now: SystemTime,
    out: ReviveApplied,
    /// VM statuses, listed once on the first VM item.
    vms: Option<BTreeMap<String, InstanceStatus>>,
    /// The zcd budget amount before any raise (the floor of `cost_at_ack`).
    budget: Option<Amount>,
    /// Waits out a billing link that has not reached every API yet (after step 1).
    link: LinkWait<'a>,
    /// Services and VMs of earlier degraded episodes this run restored
    /// (`--restore-earlier-episodes`): their labels go too.
    earlier_restored: BTreeSet<String>,
}

/// API names of the progress lines while a billing link propagates.
const STORAGE: &str = "Cloud Storage";
const RUN: &str = "Cloud Run";
const HOSTING: &str = "Firebase Hosting";
const COMPUTE: &str = "Compute Engine";
const BUDGETS: &str = "the Budget API";

/// What a restore step opened, so it can be closed again when the kill switch trips meanwhile.
enum Opened {
    Service(ServiceName),
    Site(SiteId),
    Vm(String),
}

/// The current step, for [`ReviveError::Interrupted`].
fn interrupted(step: &str, done: &[String], source: ReviveError) -> ReviveError {
    ReviveError::Interrupted {
        step: step.to_owned(),
        done: done.to_vec(),
        source: Box::new(source),
    }
}

/// Waits out a billing link that has not reached every API yet, once step 1 has billing linked.
/// One budget of pauses serves the whole run, and every [`PortError::BillingDisabled`] first
/// asks the Cloud Billing API whether billing is still linked at all.
struct LinkWait<'a> {
    ports: RevivePorts<'a>,
    project: &'a ProjectId,
    /// Pauses spent in this run.
    pauses: AtomicU32,
    /// The Cloud Billing API showed billing unlinked or disabled again.
    unlinked: AtomicBool,
}

impl LinkWait<'_> {
    /// After `refused`, a [`PortError::BillingDisabled`] from `api`: `Ok` once the pause is over
    /// and the request may be sent again. `refused` comes back when billing is unlinked again
    /// (recorded, see [`LinkWait::unlinked`]) or the run's pauses are spent; a failed Cloud
    /// Billing API read comes back as its own error.
    async fn wait(&self, api: &str, refused: PortError) -> Result<(), PortError> {
        // A kill-switch hard stop may have unlinked billing again: never wait for that. The read
        // falls back to no quota project when the project cannot pay for it (as in step 1); the
        // retried request goes out with the project as the quota project again.
        let info = billing_info_own_quota(self.ports.billing, self.ports.quota, self.project).await;
        self.ports.quota.use_project(self.project);
        let info = info?;
        if info.account.is_none() || !info.enabled {
            self.unlinked.store(true, Ordering::Relaxed);
            return Err(refused);
        }
        let spent = self.pauses.load(Ordering::Relaxed);
        if spent + 1 >= BILLING_PROPAGATION_ATTEMPTS {
            return Err(refused);
        }
        self.pauses.store(spent + 1, Ordering::Relaxed);
        let reason = format!(
            "billing of {} is linked, but {api} does not see it yet: waiting {} s ({}/{})",
            self.project,
            BILLING_PROPAGATION_PAUSE.as_secs(),
            spent + 1,
            BILLING_PROPAGATION_ATTEMPTS - 1
        );
        self.ports
            .pause
            .pause(BILLING_PROPAGATION_PAUSE, &reason)
            .await;
        Ok(())
    }

    /// Runs one port call of `api`, repeating it while [`LinkWait::wait`] allows. The 403 means
    /// the HTTP request that got it had no effect; state writes keep their `ifGenerationMatch`.
    /// A port method that sends several requests is repeated as a whole: a Hosting
    /// `create_version` refused at its finalize request leaves an unfinalized, unreleased
    /// version behind, which serves nothing.
    async fn settled<T, F, Fut>(&self, api: &str, mut call: F) -> Result<T, PortError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, PortError>>,
    {
        loop {
            match call().await {
                Err(refused @ PortError::BillingDisabled { .. }) => {
                    self.wait(api, refused).await?;
                }
                other => return other,
            }
        }
    }

    /// Billing was found unlinked or disabled after step 1.
    fn unlinked(&self) -> bool {
        self.unlinked.load(Ordering::Relaxed)
    }

    /// Seconds paused in this run.
    fn waited_secs(&self) -> u64 {
        BILLING_PROPAGATION_PAUSE.as_secs() * u64::from(self.pauses.load(Ordering::Relaxed))
    }
}

/// A [`PortError::BillingDisabled`] that outlasted the run's pauses although billing is linked:
/// says that Google may still be propagating the link, inside the resumable error around it, or
/// with its own advice when nothing wraps it (`wrapped` false).
fn not_propagated(
    err: ReviveError,
    project: &ProjectId,
    waited_secs: u64,
    wrapped: bool,
) -> ReviveError {
    match err {
        ReviveError::Port(PortError::BillingDisabled { message }) => {
            ReviveError::BillingNotPropagated {
                project: project.clone(),
                message,
                waited_secs,
                rerun: !wrapped,
            }
        }
        ReviveError::Interrupted { step, done, source } => ReviveError::Interrupted {
            step,
            done,
            source: Box::new(not_propagated(*source, project, waited_secs, true)),
        },
        ReviveError::LinkedThenFailed {
            account,
            project: linked_project,
            done,
            source,
        } => ReviveError::LinkedThenFailed {
            account,
            project: linked_project,
            done,
            source: Box::new(not_propagated(*source, project, waited_secs, true)),
        },
        other => other,
    }
}

impl<'a> Executor<'a> {
    fn new(ports: RevivePorts<'a>, spec: &'a ReviveSpec, now: SystemTime) -> Self {
        Self {
            ports,
            spec,
            object: state_object(ProjectNumber(spec.project_number)),
            now,
            out: ReviveApplied {
                project: Some(spec.project.clone()),
                ..ReviveApplied::default()
            },
            vms: None,
            budget: None,
            earlier_restored: BTreeSet::new(),
            link: LinkWait {
                ports,
                project: &spec.project,
                pauses: AtomicU32::new(0),
                unlinked: AtomicBool::new(false),
            },
        }
    }

    fn project(&self) -> &'a ProjectId {
        &self.spec.project
    }

    async fn run(mut self) -> Result<ReviveApplied, ReviveError> {
        // Step 1: billing.
        let (linked, linked_now) = self.ensure_billing().await?;
        // Billing is linked from here on: every later request waits out a link that has not
        // propagated yet, unless billing turns out unlinked again (`LinkWait`).
        let result = self.after_billing(linked, linked_now).await;
        let project = self.project();
        if self.link.unlinked() {
            return match result {
                // Already not resumable, and more precise: the kill switch tripped again.
                Err(
                    err @ (ReviveError::TrippedAgain(_)
                    | ReviveError::TrippedAgainWhileOpening { .. }),
                ) => Err(err),
                _ => Err(ReviveError::BillingUnlinkedAgain {
                    project: project.clone(),
                    done: self.out.done,
                }),
            };
        }
        match result {
            Ok(()) => Ok(self.out),
            Err(err) => Err(not_propagated(err, project, self.link.waited_secs(), false)),
        }
    }

    /// Steps 2–6, once billing is linked.
    async fn after_billing(&mut self, linked: String, linked_now: bool) -> Result<(), ReviveError> {
        // A failure after this run linked billing and before the ack leaves billing linked
        // and the kill switch tripped; the error says so, and a new `zcd revive` continues.
        let go = match self.acknowledge_step(&linked).await {
            Ok(go) => go,
            Err(source) if linked_now => {
                return Err(ReviveError::LinkedThenFailed {
                    account: linked,
                    project: self.project().clone(),
                    done: self.out.done.clone(),
                    source: Box::new(source),
                });
            }
            Err(err) => return Err(err),
        };
        if self.spec.lift_spend_cap {
            let lifted = self.lift_spend_cap(&linked).await;
            match lifted {
                Err(err) if go => {
                    return Err(interrupted("lift the spend cap", &self.out.done, err));
                }
                other => other?,
            }
        }
        if !go {
            // Nothing tripped: what earlier degraded episodes closed, if the plan restores it.
            self.restore_earlier().await;
            if self.earlier_restored.is_empty() && !self.spec.lift_spend_cap {
                self.out.nothing = true;
            } else if !self.keep_mirrors().await {
                let restored = self.earlier_restored.clone();
                self.remove_prev_ingress(&restored).await;
                self.remove_vm_tags(&restored).await;
            }
            return Ok(());
        }
        // From here on the ack is written: a failure leaves a resumable restore.
        let step = format!("set {LABEL_KS_LEVEL}=0");
        if let Err(err) = self.mirror_level().await {
            return Err(interrupted(&step, &self.out.done, err));
        }
        self.restore().await?;
        self.restore_earlier().await;
        if let Err(err) = self.finish().await {
            return Err(interrupted(
                "archive and clear restore_pending",
                &self.out.done,
                err,
            ));
        }
        self.republish().await;
        Ok(())
    }

    // -- step 1

    /// The linked account, and whether this run linked it.
    async fn ensure_billing(&mut self) -> Result<(String, bool), ReviveError> {
        let project = self.project();
        // Leaves the quota project on `project` when billing is linked, else unset for the link.
        let info = billing_info_own_quota(self.ports.billing, self.ports.quota, project).await?;
        if let Some(account) = info.account.filter(|_| info.enabled) {
            return Ok((account.0, false));
        }
        let Some(account) = self.spec.link_billing.clone() else {
            return Err(ReviveError::Invalid(format!(
                "billing of {project} was unlinked after the plan was made; run `zcd revive` again"
            )));
        };
        match self
            .ports
            .billing
            .link_billing(project, &BillingAccountId(account.clone()))
            .await
        {
            Ok(_) => {}
            Err(PortError::QuotaExceeded { message }) => {
                return Err(ReviveError::BillingQuota { account, message });
            }
            Err(err) => return Err(err.into()),
        }
        // The project pays again: from here on it is the quota project.
        self.ports.quota.use_project(project);
        self.out.done.push(format!(
            "linked billing account {} to {project}",
            crate::redact::billing_account(&account)
        ));
        Ok((account, true))
    }

    // -- step 2

    /// Reads the state and, on a fresh revive, raises the budget (raise only) and writes the
    /// ack: the first CAS write. `false` when there is nothing to revive.
    async fn acknowledge_step(&mut self, linked: &str) -> Result<bool, ReviveError> {
        let (_, state) = self.read_state().await?;
        usable_state(self.project(), Some(&state))?;
        if let Some(warning) = account_mismatch(recorded_account(&state), linked) {
            self.out.warnings.push(warning);
        }
        let Some(fresh) = decide_mode(&state, self.spec.resume)? else {
            return Ok(false);
        };
        if fresh {
            // A paid project: no budget raise, and no re-arm while the month's spend still
            // reaches the ceiling (also for a plan made while the state could not be read).
            if self.spec.raise_budget.is_some() && state.graduate.is_some() {
                return Err(ReviveError::RaiseBudgetGraduated(self.project().clone()));
            }
            // A paid project whose state lost `graduate` is refused too (the label decides).
            let paid = state.graduate.is_none()
                && self
                    .ports
                    .projects
                    .get_project(self.project())
                    .await?
                    .is_some_and(|found| is_paid_project(&found.labels));
            if state.graduate.is_some() || paid {
                let current = match state.last_interval_seen.as_ref() {
                    Some(interval) => {
                        self.read_object(&history::history_object_name(interval))
                            .await?
                    }
                    None => None,
                };
                if let Some(warning) =
                    check_ceiling(self.project(), &state, current.as_deref(), paid, self.now)?
                {
                    self.out.warnings.push(warning);
                }
            }
            // The budget before it is raised: the floor of cost_at_ack is computed from it.
            if self.spec.raise_budget.is_some() || self.floor_candidate(&state).await? {
                self.budget = self.read_budget(linked).await?;
            }
            // The budget first (raise only), then the ack.
            let raise = match self.spec.raise_budget {
                Some(amount) => {
                    self.raise_budget(linked, amount).await?;
                    Some((amount, Timestamp::from_system_time(self.now)))
                }
                None => None,
            };
            self.write_ack(raise).await?;
        }
        Ok(true)
    }

    // -- state helpers

    async fn read_state(&self) -> Result<(StoredObject, KsState), ReviveError> {
        let stored = self
            .link
            .settled(STORAGE, || self.ports.objects.read(&self.object))
            .await?
            .ok_or_else(|| ReviveError::StateMissing(self.project().clone()))?;
        let state = KsState::parse(&stored.bytes).map_err(ReviveError::StateCorrupt)?;
        Ok((stored, state))
    }

    async fn read_object(&self, name: &str) -> Result<Option<Vec<u8>>, ReviveError> {
        let object = ObjectName {
            bucket: self.object.bucket.clone(),
            object: name.to_owned(),
        };
        Ok(self
            .link
            .settled(STORAGE, || self.ports.objects.read(&object))
            .await?
            .map(|s| s.bytes))
    }

    /// `ack.cost_at_ack` from the history as it is now, with the trip-level floor.
    async fn cost_at_ack(&self, state: &KsState) -> Result<history::AckCosts, ReviveError> {
        let Some(current) = state.last_interval_seen.as_ref() else {
            return Ok(history::ack_costs(state, None, None, self.budget));
        };
        let previous = history::previous_interval_start(current);
        let current_bytes = self
            .read_object(&history::history_object_name(current))
            .await?;
        let previous_bytes = self
            .read_object(&history::history_object_name(&previous))
            .await?;
        Ok(history::ack_costs(
            state,
            current_bytes.as_deref(),
            previous_bytes.as_deref(),
            self.budget,
        ))
    }

    /// The floor of `cost_at_ack` may apply to `state`.
    async fn floor_candidate(&self, state: &KsState) -> Result<bool, ReviveError> {
        let current = match state.last_interval_seen.as_ref() {
            Some(current) => {
                self.read_object(&history::history_object_name(current))
                    .await?
            }
            None => None,
        };
        Ok(history::floor_candidate(state, current.as_deref()))
    }

    /// The zcd budgets of the project on `account` (by display name).
    async fn budgets(&self, account: &str) -> Result<Vec<Budget>, ReviveError> {
        let name = budget_display_name(self.project());
        let account = BillingAccountId(account.to_owned());
        Ok(self
            .link
            .settled(BUDGETS, || self.ports.budgets.list_budgets(&account))
            .await?
            .into_iter()
            .filter(|budget| budget.display_name == name)
            .collect())
    }

    /// The amount of the single zcd budget, `None` when it cannot be told (several, none, no
    /// fixed amount): the floor then falls back to the history's own budget values.
    async fn read_budget(&mut self, account: &str) -> Result<Option<Amount>, ReviveError> {
        let budgets = self.budgets(account).await?;
        Ok(match budgets.as_slice() {
            [only] => only.amount.as_ref().map(Amount::from_money),
            _ => None,
        })
    }

    /// Read-modify-write of the state with `ifGenerationMatch`. `edit` returns `false` when
    /// there is nothing to write. Returns whether a write happened.
    async fn update_state(
        &self,
        mut edit: impl FnMut(&mut KsState) -> Result<bool, ReviveError>,
    ) -> Result<bool, ReviveError> {
        for _ in 0..STATE_ATTEMPTS {
            let (stored, mut state) = self.read_state().await?;
            if !edit(&mut state)? {
                return Ok(false);
            }
            state.validate().map_err(ReviveError::StateCorrupt)?;
            let bytes = state
                .to_canonical_bytes()
                .map_err(ReviveError::StateCorrupt)?;
            let precondition = WritePrecondition::GenerationMatch(stored.generation);
            match self
                .link
                .settled(STORAGE, || {
                    self.ports.objects.write(&self.object, &bytes, precondition)
                })
                .await
            {
                Ok(_) => return Ok(true),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(ReviveError::Contended(format!(
            "gs://{}/{}",
            self.object.bucket, self.object.object
        )))
    }

    async fn raise_budget(&mut self, account: &str, amount: Amount) -> Result<(), ReviveError> {
        let (_, state) = self.read_state().await?;
        let costs = self.cost_at_ack(&state).await?;
        check_raise(amount, costs.current(&state))?;
        check_raise_over_prior(&state, amount)?;
        let project = self.project();
        let name = budget_display_name(project);
        let budgets = self.budgets(account).await?;
        let budget = single_budget(&budgets, project, account)?;
        let money_now = budget
            .amount
            .as_ref()
            .ok_or_else(|| ReviveError::BudgetWithoutAmount(budget.name.0.clone()))?;
        let (units, nanos) = amount
            .to_units_nanos()
            .ok_or_else(|| ReviveError::Invalid(format!("{amount} has more than 9 decimals")))?;
        let money = Money {
            currency_code: money_now.currency_code.clone(),
            units,
            nanos,
        };
        self.link
            .settled(BUDGETS, || {
                self.ports.budgets.set_budget_amount(&budget.name, &money)
            })
            .await?;
        self.out.done.push(format!(
            "raised budget {name} ({}) {} → {} {}",
            budget.name.0,
            money_text(Amount::from_money(money_now)),
            money_text(amount),
            money.currency_code
        ));
        Ok(())
    }

    async fn write_ack(&mut self, raise: Option<(Amount, Timestamp)>) -> Result<(), ReviveError> {
        for _ in 0..STATE_ATTEMPTS {
            let (stored, mut state) = self.read_state().await?;
            if state.trip_level == TripLevel::L0 {
                // Revived by someone else since the plan: restore what is left.
                self.out.warnings.push(
                    "the kill switch was already re-armed by another revive; only the restore \
                     runs"
                        .to_owned(),
                );
                return Ok(());
            }
            let level = state.trip_level;
            let costs = self.cost_at_ack(&state).await?;
            if let Some(floor) = &costs.floor {
                self.out.warnings.push(format!(
                    "cost at ack: no history record of the {} % trip; the spend of the tripping \
                     interval is taken as at least {} (trip threshold of budget {})",
                    floor.level.as_u8(),
                    floor.threshold,
                    floor.budget
                ));
            }
            if let Some(prior) = history::prior_ack(&state) {
                let rearm = raise.is_none();
                self.out.warnings.push(if rearm && prior.mode == AckMode::RaiseBudget {
                    format!(
                        "an earlier revive --raise-budget acknowledged this interval: the new ack \
                         keeps the higher spend and records the trip level now, {} %",
                        acked_level(&state, rearm).as_u8()
                    )
                } else {
                    format!(
                        "an earlier revive acknowledged this interval (tripped level {} %): the \
                         new ack keeps the higher tripped level and spend",
                        prior.tripped_level.as_u8()
                    )
                });
            }
            acknowledge(&mut state, raise.clone(), costs.costs);
            acknowledge_tripwire(&mut state, Timestamp::from_system_time(self.now));
            state.validate().map_err(ReviveError::StateCorrupt)?;
            let bytes = state
                .to_canonical_bytes()
                .map_err(ReviveError::StateCorrupt)?;
            let precondition = WritePrecondition::GenerationMatch(stored.generation);
            match self
                .link
                .settled(STORAGE, || {
                    self.ports.objects.write(&self.object, &bytes, precondition)
                })
                .await
            {
                Ok(_) => {
                    self.out.done.push(format!(
                        "wrote the ack ({}) and trip_level 0 (was {} %) to killswitch/state.json",
                        if raise.is_some() {
                            "raise_budget"
                        } else {
                            "rearm"
                        },
                        level.as_u8()
                    ));
                    return Ok(());
                }
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(ReviveError::Contended(format!(
            "gs://{}/{}",
            self.object.bucket, self.object.object
        )))
    }

    /// Sets the mirror `zcd-ks-level=0`. After a wait for the billing link, the whole
    /// read-modify-write runs again: the label map is replaced as a whole, and the kill
    /// switch may have tripped and set its level meanwhile.
    async fn mirror_level(&mut self) -> Result<(), ReviveError> {
        loop {
            match self.mirror_level_once().await {
                Err(ReviveError::Port(refused @ PortError::BillingDisabled { .. })) => {
                    self.link.wait(RUN, refused).await?;
                }
                other => return other,
            }
        }
    }

    async fn mirror_level_once(&mut self) -> Result<(), ReviveError> {
        // Never write 0 over a new trip; the restore below stops on it.
        let (_, state) = self.read_state().await?;
        if state.trip_level > TripLevel::L0 {
            self.out.warnings.push(format!(
                "the kill switch tripped again (level {} %): {LABEL_KS_LEVEL} is left as it is",
                state.trip_level.as_u8()
            ));
            return Ok(());
        }
        let name = killswitch_service(self.project());
        let paid = match self.ports.projects.get_project(self.project()).await? {
            Some(found) => is_paid_project(&found.labels),
            None => false,
        };
        let service = self.ports.run.get_service(&name).await?;
        if paid {
            self.mirror_project_level(
                service
                    .as_ref()
                    .is_some_and(|service| service.labels.contains_key(LABEL_KS_LEVEL)),
            )
            .await?;
        }
        let Some(service) = service else {
            // A paid project whose guard runs in the old project has no kill-switch service.
            if !paid {
                self.out.warnings.push(format!(
                    "the kill-switch service {} does not exist: {LABEL_KS_LEVEL} cannot be reset \
                     and CI keeps refusing deploys until `zcd init` recreates it",
                    name.service
                ));
            }
            return Ok(());
        };
        let degraded = service.labels.contains_key(LABEL_KS_DEGRADED);
        if service.labels.get(LABEL_KS_LEVEL).map(String::as_str) == Some("0") && !degraded {
            return Ok(());
        }
        // Labels are replaced as a whole map: merge into what was just read. The trip is in the
        // state now, so the mark of a time without state writes goes in the same patch.
        let mut labels = service.labels;
        labels.insert(LABEL_KS_LEVEL.to_owned(), "0".to_owned());
        labels.remove(LABEL_KS_DEGRADED);
        self.ports.run.set_labels(&name, &labels).await?;
        self.out.done.push(format!(
            "set {LABEL_KS_LEVEL}=0 on {KILLSWITCH_SERVICE}{}",
            if degraded {
                format!(", removed {LABEL_KS_DEGRADED}")
            } else {
                String::new()
            }
        ));
        Ok(())
    }

    /// `zcd-ks-level=0` on the labels of a paid project, `zcd-ks-degraded` removed, when they
    /// carry a trip or a degraded mark, or when no place carries a level at all
    /// (`service_level`: its kill-switch service carries one). Read-modify-write with the
    /// project's etag: the guard in the old project writes these labels too.
    async fn mirror_project_level(&mut self, service_level: bool) -> Result<(), ReviveError> {
        let project = self.project();
        for _ in 0..STATE_ATTEMPTS {
            let Some(found) = self.ports.projects.get_project(project).await? else {
                return Err(ReviveError::ProjectMissing(project.clone()));
            };
            let level = found.labels.get(LABEL_KS_LEVEL).map(String::as_str);
            let degraded = found.labels.contains_key(LABEL_KS_DEGRADED);
            let needed = degraded
                || match level {
                    Some(level) => level != "0",
                    None => !service_level,
                };
            if !needed {
                return Ok(());
            }
            let mut labels = found.labels;
            labels.insert(LABEL_KS_LEVEL.to_owned(), "0".to_owned());
            labels.remove(LABEL_KS_DEGRADED);
            match self
                .ports
                .projects
                .set_labels(project, &labels, found.etag.as_deref())
                .await
            {
                Ok(_) => {
                    self.out.done.push(format!(
                        "set {LABEL_KS_LEVEL}=0 on project {project}{}",
                        if degraded {
                            format!(", removed {LABEL_KS_DEGRADED}")
                        } else {
                            String::new()
                        }
                    ));
                    return Ok(());
                }
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(ReviveError::Contended(format!(
            "the labels of project {project}"
        )))
    }

    /// `--lift-spend-cap`: while Google enforces the spend cap of the paid project, set it to
    /// wait for the next billing month. A cap no longer enforced is left as it is (warning).
    async fn lift_spend_cap(&mut self, account: &str) -> Result<(), ReviveError> {
        let project = self.project();
        let found = self
            .link
            .settled(BUDGETS, || {
                spend_cap_of(self.ports.budgets, project, account)
            })
            .await?;
        let Some((budget, cap)) = found else {
            return Err(ReviveError::SpendCapRefused(format!(
                "the spend-cap budget of {project} is gone since the plan was made"
            )));
        };
        if cap.is_none_or(|cap| cap.output != SpendCapOutput::Enforced) {
            self.out.warnings.push(format!(
                "Google no longer enforces the spend cap of {project} (budget {}): left as it is",
                budget.name.0
            ));
            return Ok(());
        }
        self.link
            .settled(BUDGETS, || {
                self.ports
                    .budgets
                    .set_spend_cap_input(&budget.name, SpendCapInput::AwaitingNextPeriod)
            })
            .await?;
        self.out.done.push(format!(
            "lifted Google's spend cap of {project} (budget {}) until the next billing month: \
             AWAITING_NEXT_PERIOD; Cloud Run may answer 503 for a few more minutes",
            budget.name.0
        ));
        Ok(())
    }

    // -- step 3

    async fn restore(&mut self) -> Result<(), ReviveError> {
        let (_, state) = self
            .read_state()
            .await
            .map_err(|err| interrupted("restore", &self.out.done, err))?;
        let Some(pending) = state.restore_pending.as_ref() else {
            return Ok(());
        };
        for item in pending_items(pending) {
            let step = format!("restore {} {}", item.kind().label(), item.name());
            // Never open anything while the kill switch is tripped again (new spend).
            let (_, now) = self
                .read_state()
                .await
                .map_err(|err| interrupted(&step, &self.out.done, err))?;
            if now.trip_level > TripLevel::L0 {
                // Not resumable: the next step is a fresh `zcd revive` once the cause is fixed.
                return Err(ReviveError::TrippedAgain(now.trip_level.as_u8()));
            }
            let opened = match self.restore_item(&item).await {
                Ok(opened) => opened,
                Err(err) => return Err(interrupted(&step, &self.out.done, err)),
            };
            match self.mark(&item).await {
                Ok(()) => {}
                // The kill switch tripped between the check above and the mark. Its inventory
                // may have seen the item closed: close it again, leave it unmarked (the kill
                // switch carries unrestored items into its new intent) and stop.
                Err(ReviveError::TrippedAgain(level)) => {
                    let undo = self.close_again(opened).await;
                    return Err(ReviveError::TrippedAgainWhileOpening {
                        level,
                        item: format!("{} {}", item.kind().label(), item.name()),
                        undo,
                    });
                }
                Err(err) => return Err(interrupted(&step, &self.out.done, err)),
            }
        }
        Ok(())
    }

    /// Closes again what a restore step just opened; the text says what happened.
    async fn close_again(&mut self, opened: Option<Opened>) -> String {
        let project = self.project();
        let ports = self.ports;
        match opened {
            None => "it needed no change, so nothing was opened".to_owned(),
            Some(Opened::Service(name)) => {
                // Instances the restored scaling keeps go too, the way the kill switch sets it.
                // A failure is said, not dropped: the kill switch resets it with its next budget
                // message, or the command below does.
                let by_hand = format!(
                    "gcloud run services update {} --scaling auto --min 0 --region {} --project \
                     {project}",
                    name.service, name.region
                );
                let scaling_note = match self
                    .link
                    .settled(RUN, || ports.run.get_service(&name))
                    .await
                {
                    Ok(Some(live)) if live.scaling.always_on() > 0 => {
                        let none = live.scaling.without_kept_instances();
                        match self
                            .link
                            .settled(RUN, || ports.run.set_scaling(&name, &none))
                            .await
                        {
                            Ok(_) => {
                                "; its service-level scaling keeps no instance again".to_owned()
                            }
                            Err(err) => format!(
                                "; resetting its service-level scaling failed ({err}), so its \
                                 instances run until the kill switch's next budget message resets \
                                 it, or: {by_hand}"
                            ),
                        }
                    }
                    Ok(_) => String::new(),
                    Err(err) => format!(
                        "; reading its service-level scaling failed ({err}): if it keeps \
                         instances, the kill switch's next budget message resets it, or: {by_hand}"
                    ),
                };
                match self
                    .link
                    .settled(RUN, || ports.run.set_ingress(&name, Ingress::Internal))
                    .await
                {
                    Ok(_) => format!(
                        "it was closed again (ingress INGRESS_TRAFFIC_INTERNAL_ONLY){scaling_note}"
                    ),
                    Err(err) => format!(
                        "closing it again failed ({err}); close it by hand: gcloud run services \
                         update {} --ingress internal --region {} --project {project}{scaling_note}",
                        name.service, name.region
                    ),
                }
            }
            Some(Opened::Site(site)) => {
                match self
                    .link
                    .settled(HOSTING, || ports.hosting.disable_site(&site))
                    .await
                {
                    Ok(_) => "it was disabled again (SITE_DISABLE)".to_owned(),
                    Err(err) => format!(
                        "disabling it again failed ({err}); the kill switch disables it with its \
                     next budget message"
                    ),
                }
            }
            Some(Opened::Vm(name)) => {
                let (instance, zone) = InstanceName::parse(&name)
                    .map(|vm| (vm.instance, vm.zone))
                    .unwrap_or_else(|| (name.clone(), "<zone>".to_owned()));
                format!(
                    "revive does not stop a VM again, so it keeps running until the kill switch \
                     stops it with its next budget message, or: gcloud compute instances stop \
                     {instance} --zone {zone} --project {project}"
                )
            }
        }
    }

    /// Marks `item` restored, only while nothing tripped (CAS on a state with trip level 0).
    async fn mark(&self, item: &Item) -> Result<(), ReviveError> {
        self.update_state(|state| {
            if state.trip_level > TripLevel::L0 {
                return Err(ReviveError::TrippedAgain(state.trip_level.as_u8()));
            }
            let Some(pending) = state.restore_pending.as_mut() else {
                return Ok(false);
            };
            let set = match item {
                Item::Service { .. } => &mut pending.restored.services,
                Item::Site { .. } => &mut pending.restored.sites,
                Item::Vm { .. } => &mut pending.restored.vms,
            };
            Ok(set.insert(item.name().to_owned()))
        })
        .await
        .map(|_| ())
    }

    /// Restores one item; returns what it opened.
    async fn restore_item(&mut self, item: &Item) -> Result<Option<Opened>, ReviveError> {
        match item {
            Item::Service {
                name,
                prior,
                scaling,
            } => self.restore_service(name, *prior, *scaling).await,
            Item::Site { site, body } => self.restore_site(site, body).await,
            Item::Vm { name } => self.restore_vm(name).await,
        }
    }

    /// The prior service-level scaling first (only while the service keeps no instance: a
    /// setting made since wins), then the prior ingress (only while it is internal). A scaling
    /// restore refused for good is a warning with the command to do it by hand: it must not
    /// keep ingress, sites and VMs closed. Transient errors stop the run for `--resume`.
    async fn restore_service(
        &mut self,
        name: &str,
        prior: Option<PriorIngress>,
        scaling: Option<PriorScaling>,
    ) -> Result<Option<Opened>, ReviveError> {
        let project = self.project();
        let Some(service) = parse_service_name(name).filter(|s| &s.project == project) else {
            self.out.warnings.push(format!(
                "service {name} is not a service of {project}; left alone"
            ));
            return Ok(None);
        };
        let ports = self.ports;
        let Some(live) = self
            .link
            .settled(RUN, || ports.run.get_service(&service))
            .await?
        else {
            self.out.missing.push(format!(
                "service {name} no longer exists: run `zcd deploy` from its repository"
            ));
            return Ok(None);
        };
        let mut opened = false;
        if let Some(scaling) = scaling {
            let wanted: ServiceScaling = scaling.into();
            if live.scaling.manual == wanted.manual
                && live.scaling.always_on() == wanted.always_on()
            {
                // A run resumed after this step, or set to the same by hand.
                self.out.unchanged.push(format!(
                    "service {name}: its service-level scaling is already restored ({})",
                    scaling_text(&live.scaling)
                ));
            } else if live.scaling.always_on() == 0 {
                match self
                    .link
                    .settled(RUN, || ports.run.set_scaling(&service, &wanted))
                    .await
                {
                    Ok(_) => {
                        self.out.done.push(format!(
                            "restored the service-level scaling of service {name} ({})",
                            scaling_text(&wanted)
                        ));
                        opened = true;
                    }
                    Err(
                        err @ (PortError::PermissionDenied { .. }
                        | PortError::InvalidArgument { .. }
                        | PortError::FailedPrecondition { .. }),
                    ) => self.out.warnings.push(format!(
                        "service {name}: restoring its service-level scaling ({}) was refused \
                         ({err}); the revive goes on without it. To keep those instances (billed \
                         whatever the traffic), set it by hand: gcloud run services update {} \
                         --region {} --project {project} {}",
                        scaling_text(&wanted),
                        service.service,
                        service.region,
                        scaling_flags(&wanted)
                    )),
                    Err(err) => return Err(err.into()),
                }
            } else {
                self.out.unchanged.push(format!(
                    "service {name}: its service-level scaling was set again meanwhile; left as \
                     it is"
                ));
            }
        }
        match prior {
            Some(prior) if live.ingress == Ingress::Internal => {
                self.link
                    .settled(RUN, || ports.run.set_ingress(&service, ingress_of(prior)))
                    .await?;
                self.out.done.push(format!(
                    "opened service {name} (ingress {})",
                    ingress_text(ingress_of(prior))
                ));
                opened = true;
            }
            Some(_) => self
                .out
                .unchanged
                .push(format!("service {name} was already open")),
            None => {}
        }
        Ok(opened.then_some(Opened::Service(service)))
    }

    async fn restore_site(
        &mut self,
        site: &str,
        body: &SiteIntent,
    ) -> Result<Option<Opened>, ReviveError> {
        let id = SiteId(site.to_owned());
        let ports = self.ports;
        let release = match self
            .link
            .settled(HOSTING, || ports.hosting.current_release(&id))
            .await
        {
            Ok(release) => release,
            Err(PortError::NotFound { .. }) => {
                self.out.missing.push(format!(
                    "site {site} no longer exists: run `zcd deploy` from the repositories routed \
                     through it"
                ));
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        let disabled = release
            .as_ref()
            .is_some_and(|r| r.kind == ReleaseKind::SiteDisable);
        if !disabled {
            self.out
                .unchanged
                .push(format!("site {site} was not disabled"));
            return Ok(None);
        }
        if let Some(prior) = &body.prior_version
            && prior.starts_with(&format!("sites/{site}/versions/"))
        {
            let version = VersionName(prior.clone());
            let usable = self
                .link
                .settled(HOSTING, || ports.hosting.get_version(&version))
                .await?
                .is_some_and(|v| v.status == VersionStatus::Finalized);
            if usable {
                self.link
                    .settled(HOSTING, || ports.hosting.release(&id, &version))
                    .await?;
                self.out
                    .done
                    .push(format!("released site {site} version {prior}"));
                return Ok(Some(Opened::Site(id)));
            }
        }
        let Some(config_json) = &body.config_json else {
            self.out.missing.push(format!(
                "site {site}: its prior version is gone and no config was recorded; run `zcd \
                 deploy` from the repositories routed through it"
            ));
            return Ok(None);
        };
        let config = match hosting_config_from_json(config_json) {
            Ok(config) => config,
            Err(reason) => {
                self.out.missing.push(format!(
                    "site {site}: its prior version is gone and the recorded config cannot be \
                     rebuilt ({reason}); run `zcd deploy` from the repositories routed through it"
                ));
                return Ok(None);
            }
        };
        let fresh = self
            .link
            .settled(HOSTING, || ports.hosting.create_version(&id, &config))
            .await?;
        self.link
            .settled(HOSTING, || ports.hosting.release(&id, &fresh))
            .await?;
        self.out.done.push(format!(
            "rebuilt site {site} from the recorded config as {} (prior version {} is gone)",
            fresh.0,
            body.prior_version.as_deref().unwrap_or("<unknown>")
        ));
        Ok(Some(Opened::Site(id)))
    }

    async fn restore_vm(&mut self, name: &str) -> Result<Option<Opened>, ReviveError> {
        let project = self.project();
        let Some(instance) = InstanceName::parse(name).filter(|i| &i.project == project) else {
            self.out
                .warnings
                .push(format!("VM {name} is not a VM of {project}; left alone"));
            return Ok(None);
        };
        let ports = self.ports;
        if self.vms.is_none() {
            let listed = self
                .link
                .settled(COMPUTE, || ports.compute.list_instances(project))
                .await?;
            self.vms = Some(
                listed
                    .into_iter()
                    .map(|i| (i.name.to_string(), i.status))
                    .collect(),
            );
        }
        let status = self.vms.as_ref().and_then(|vms| vms.get(name)).cloned();
        match status {
            None => self.out.missing.push(format!(
                "VM {name} no longer exists: run `zcd postgres init` in the app's repository to \
                 recreate a zcd database VM (its kept data disk is attached again); recreate any \
                 other VM yourself"
            )),
            Some(status) if status.startable() => {
                self.link
                    .settled(COMPUTE, || ports.compute.start_instance(&instance))
                    .await?;
                self.out.done.push(format!("started VM {name}"));
                return Ok(Some(Opened::Vm(name.to_owned())));
            }
            Some(status) if status.up() => self
                .out
                .unchanged
                .push(format!("VM {name} was already {}", status.as_api())),
            Some(status) => self.out.warnings.push(format!(
                "VM {name} is {}: not started; start it once it is TERMINATED: gcloud compute \
                 instances start {} --zone {} --project {project}",
                status.as_api(),
                instance.instance,
                instance.zone
            )),
        }
        Ok(None)
    }

    /// `--restore-earlier-episodes`: the services and VMs the plan names as closed by an earlier
    /// degraded episode, each only if it is still closed with the same tag: a service gets the
    /// ingress its label recorded, a VM is started. Nothing when the kill switch tripped again.
    /// Failures are warnings: the labels stay, so a later revive can still restore them.
    async fn restore_earlier(&mut self) {
        let items: Vec<(ItemKind, String, String, Option<PriorIngress>)> = self
            .spec
            .changes
            .iter()
            .filter_map(|change| match change {
                ReviveChange::EarlierEpisode {
                    kind,
                    name,
                    tag,
                    prior,
                    restore: true,
                } => Some((*kind, name.clone(), tag.clone(), *prior)),
                _ => None,
            })
            .collect();
        if items.is_empty() {
            return;
        }
        match self.read_state().await {
            Ok((_, state)) if state.trip_level == TripLevel::L0 => {}
            Ok(_) => {
                self.out.warnings.push(
                    "the kill switch tripped again: what earlier degraded episodes closed stays \
                     closed"
                        .to_owned(),
                );
                return;
            }
            Err(err) => {
                self.out.warnings.push(format!(
                    "cannot re-read the state, what earlier degraded episodes closed stays \
                     closed: {err}"
                ));
                return;
            }
        }
        let ports = self.ports;
        for (kind, name, tag, prior) in items {
            let result = match (kind, prior) {
                (ItemKind::Service, Some(prior)) => {
                    let Some(service) = parse_service_name(&name) else {
                        continue;
                    };
                    match ports.run.get_service(&service).await {
                        Ok(Some(live))
                            if live.ingress == Ingress::Internal
                                && live.labels.get(LABEL_KS_DEGRADED) == Some(&tag) =>
                        {
                            ports
                                .run
                                .set_ingress(&service, ingress_of(prior))
                                .await
                                .map(|_| true)
                        }
                        Ok(_) => Ok(false),
                        Err(err) => Err(err),
                    }
                }
                (ItemKind::Vm, _) => {
                    let Some(instance) = InstanceName::parse(&name) else {
                        continue;
                    };
                    match ports.compute.get_instance(&instance).await {
                        Ok(Some(live))
                            if live.status.startable()
                                && live.labels.get(LABEL_KS_DEGRADED) == Some(&tag) =>
                        {
                            ports.compute.start_instance(&instance).await.map(|()| true)
                        }
                        Ok(_) => Ok(false),
                        Err(err) => Err(err),
                    }
                }
                _ => continue,
            };
            match result {
                Ok(true) => {
                    self.out.done.push(format!(
                        "restored {} {name}, closed by an earlier degraded episode",
                        kind.label()
                    ));
                    self.earlier_restored.insert(name);
                }
                Ok(false) => self.out.unchanged.push(format!(
                    "{} {name} changed since the plan (not closed with {LABEL_KS_DEGRADED}={tag} \
                     any more): left as it is",
                    kind.label()
                )),
                Err(err) => self.out.warnings.push(format!(
                    "cannot restore {} {name} (closed by an earlier degraded episode): {err}",
                    kind.label()
                )),
            }
        }
    }

    // -- step 5

    async fn finish(&mut self) -> Result<(), ReviveError> {
        let (_, state) = self.read_state().await?;
        // The services this revive restored from: only their restore labels may go.
        let restored: BTreeSet<String> = state
            .restore_pending
            .as_ref()
            .map(|rp| {
                rp.services
                    .keys()
                    .chain(rp.scaling.keys())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // The VMs it restored (started, or found running): their episode labels may go.
        let mut started: BTreeSet<String> = state
            .restore_pending
            .as_ref()
            .map(|rp| rp.vms.clone())
            .unwrap_or_default();
        let mut restored = restored;
        restored.extend(self.earlier_restored.iter().cloned());
        started.extend(self.earlier_restored.iter().cloned());
        if state.restore_pending.is_some() {
            let stamp: String = Timestamp::from_system_time(self.now)
                .as_str()
                .chars()
                .filter(|c| *c != '-' && *c != ':')
                .collect();
            let archive = ObjectName {
                bucket: self.object.bucket.clone(),
                object: format!("{TRIPS_PREFIX}{stamp}.json"),
            };
            let bytes = state
                .to_canonical_bytes()
                .map_err(ReviveError::StateCorrupt)?;
            match self
                .link
                .settled(STORAGE, || {
                    self.ports
                        .objects
                        .write(&archive, &bytes, WritePrecondition::DoesNotExist)
                })
                .await
            {
                Ok(_) => {}
                // Create-only: the same archive from a run within the same second is fine.
                Err(PortError::Conflict { .. })
                    if self.read_object(&archive.object).await?.as_deref() == Some(&bytes) => {}
                Err(err) => return Err(err.into()),
            }
            let cleared = self
                .update_state(|state| Ok(state.restore_pending.take().is_some()))
                .await?;
            if cleared {
                self.out.done.push(format!(
                    "archived the trip to gs://{}/{} and cleared restore_pending",
                    archive.bucket, archive.object
                ));
            }
        }
        if !self.keep_mirrors().await {
            self.remove_prev_ingress(&restored).await;
            self.remove_vm_tags(&started).await;
        }
        Ok(())
    }

    /// A new trip needs the `zcd-prev-ingress` mirrors (rebuild evidence), and so does
    /// a state that cannot be read: `true` (with a warning) when they stay.
    async fn keep_mirrors(&mut self) -> bool {
        match self.read_state().await {
            Ok((_, state)) if state.trip_level > TripLevel::L0 => {
                self.out.warnings.push(format!(
                    "the kill switch tripped again (level {} %): the {LABEL_PREV_INGRESS} mirrors \
                     stay",
                    state.trip_level.as_u8()
                ));
                true
            }
            Ok(_) => false,
            Err(err) => {
                self.out.warnings.push(format!(
                    "cannot re-read the state, the {LABEL_PREV_INGRESS} mirrors stay: {err}"
                ));
                true
            }
        }
    }

    /// Mirrors only: a failure is a warning (the kill switch re-adds them when it closes). A
    /// service tagged by any degraded episode (`zcd-ks-degraded`) keeps them unless this revive
    /// restored it: there they may be the only record of its prior settings.
    async fn remove_prev_ingress(&mut self, restored: &BTreeSet<String>) {
        let own = killswitch_service(self.project());
        let project = self.project();
        let ports = self.ports;
        let services = match self
            .link
            .settled(RUN, || ports.run.list_services(project))
            .await
        {
            Ok(services) => services,
            Err(PortError::ServiceDisabled { .. }) => return,
            Err(err) => {
                self.out.warnings.push(format!(
                    "cannot list services to remove the {LABEL_PREV_INGRESS} mirrors: {err}"
                ));
                return;
            }
        };
        for service in services {
            if service.name == own
                || !PREV_MIRRORS
                    .iter()
                    .chain([&LABEL_KS_DEGRADED])
                    .any(|label| service.labels.contains_key(*label))
            {
                continue;
            }
            let key = super::service_key(&service.name);
            if let Some(tag) = service.labels.get(LABEL_KS_DEGRADED)
                && !restored.contains(&key)
            {
                self.out.warnings.push(format!(
                    "kept the restore labels of {key} ({LABEL_KS_DEGRADED}={tag}, prior ingress \
                     {}): the kill switch closed it while its state refused writes and this \
                     revive did not restore it; set it back by hand, then remove the labels",
                    service
                        .labels
                        .get(LABEL_PREV_INGRESS)
                        .map_or("unknown", String::as_str)
                ));
                continue;
            }
            // After a wait for the billing link the whole read-modify-write runs again: the label
            // map is replaced as a whole.
            let result = loop {
                let attempt = async {
                    let Some(fresh) = ports.run.get_service(&service.name).await? else {
                        return Ok(false);
                    };
                    let mut labels = fresh.labels;
                    let before = labels.len();
                    labels.retain(|key, _| {
                        !PREV_MIRRORS.contains(&key.as_str()) && key != LABEL_KS_DEGRADED
                    });
                    if labels.len() == before {
                        return Ok(false);
                    }
                    ports.run.set_labels(&service.name, &labels).await?;
                    Ok::<bool, PortError>(true)
                }
                .await;
                match attempt {
                    Err(refused @ PortError::BillingDisabled { .. }) => {
                        if let Err(err) = self.link.wait(RUN, refused).await {
                            break Err(err);
                        }
                        // A trip during the wait needs the mirrors again.
                        if self.keep_mirrors().await {
                            return;
                        }
                    }
                    other => break other,
                }
            };
            match result {
                Ok(true) => self
                    .out
                    .done
                    .push(format!("removed the restore mirrors from {key}")),
                Ok(false) => {}
                Err(err) => self.out.warnings.push(format!(
                    "cannot remove the restore labels from {key}: {err}. Remove them by hand: \
                     gcloud run services update {} --region {} --project {project} \
                     --remove-labels={}; a {LABEL_KS_DEGRADED} label left on it lets \
                     `zcd revive --restore-earlier-episodes` reopen it later, even if someone \
                     closed it since",
                    service.name.service,
                    service.name.region,
                    PREV_MIRRORS
                        .iter()
                        .chain([&LABEL_KS_DEGRADED])
                        .copied()
                        .collect::<Vec<_>>()
                        .join(","),
                )),
            }
        }
    }

    /// The degraded-episode labels (`zcd-ks-degraded`, `zcd-prev-status`) of the VMs this
    /// revive restored go; a tagged VM it did not restore keeps them, and a warning names it.
    /// `instances.setLabels` takes the fingerprint of the read the labels came from: a label
    /// change in between is read once more. Failures are warnings.
    async fn remove_vm_tags(&mut self, started: &BTreeSet<String>) {
        let project = self.project();
        let ports = self.ports;
        let instances = match self
            .link
            .settled(COMPUTE, || ports.compute.list_instances(project))
            .await
        {
            Ok(instances) => instances,
            Err(PortError::ServiceDisabled { .. }) => return,
            Err(err) => {
                self.out.warnings.push(format!(
                    "cannot list VMs to remove their {LABEL_KS_DEGRADED} labels: {err}"
                ));
                return;
            }
        };
        for instance in instances {
            let Some(tag) = instance.labels.get(LABEL_KS_DEGRADED).cloned() else {
                continue;
            };
            let name = instance.name.to_string();
            if !started.contains(&name) {
                self.out.warnings.push(format!(
                    "kept the labels of VM {name} ({LABEL_KS_DEGRADED}={tag}, status {}): the \
                     kill switch stopped it while its state refused writes and this revive did \
                     not start it; start it by hand, then remove the labels",
                    instance.status.as_api()
                ));
                continue;
            }
            let mut result = Ok(());
            for attempt in 0..2 {
                result = async {
                    let Some((mut labels, fingerprint)) =
                        ports.compute.instance_labels(&instance.name).await?
                    else {
                        return Ok(());
                    };
                    labels.remove(LABEL_KS_DEGRADED);
                    labels.remove(LABEL_PREV_STATUS);
                    ports
                        .compute
                        .set_instance_labels(&instance.name, &labels, &fingerprint)
                        .await
                }
                .await;
                if attempt == 1 || !matches!(result, Err(PortError::Conflict { .. })) {
                    break;
                }
            }
            match result {
                Ok(()) => self.out.done.push(format!(
                    "removed the {LABEL_KS_DEGRADED} labels from VM {name}"
                )),
                Err(err) => self.out.warnings.push(format!(
                    "cannot remove the {LABEL_KS_DEGRADED} labels from VM {name}: {err}. Remove \
                     them by hand: gcloud compute instances remove-labels {} --zone {} \
                     --project {project} --labels={LABEL_KS_DEGRADED},{LABEL_PREV_STATUS}; left \
                     on it, they let `zcd revive --restore-earlier-episodes` start it later, even \
                     if someone stopped it since",
                    instance.name.instance, instance.name.zone,
                )),
            }
        }
    }

    // -- step 6

    /// A new version with the live config of every serving site, released. Failures are
    /// warnings: the restore is complete and cached 404s expire within 10 minutes anyway.
    async fn republish(&mut self) {
        let project = self.project();
        let ports = self.ports;
        let sites = match self
            .link
            .settled(HOSTING, || ports.hosting.list_sites(project))
            .await
        {
            Ok(sites) => sites,
            Err(PortError::ServiceDisabled { .. } | PortError::NotFound { .. }) => return,
            Err(err) => {
                self.out.warnings.push(cdn_warning("the sites", &err));
                return;
            }
        };
        for site in sites {
            let result = async {
                let Some(release) = self
                    .link
                    .settled(HOSTING, || ports.hosting.current_release(&site.id))
                    .await?
                else {
                    return Ok(None);
                };
                if release.kind == ReleaseKind::SiteDisable {
                    return Ok(None);
                }
                let Some(version) = release.version else {
                    return Ok(None);
                };
                let Some(live) = self
                    .link
                    .settled(HOSTING, || ports.hosting.get_version(&version))
                    .await?
                else {
                    return Ok(None);
                };
                // A config-only copy of a version with files would drop them.
                self.link
                    .settled(HOSTING, || {
                        crate::reconcile::route::refuse_files(ports.hosting, &live)
                    })
                    .await?;
                let fresh = self
                    .link
                    .settled(HOSTING, || {
                        ports.hosting.create_version(&site.id, &live.config)
                    })
                    .await?;
                self.link
                    .settled(HOSTING, || ports.hosting.release(&site.id, &fresh))
                    .await?;
                Ok::<Option<VersionName>, PortError>(Some(fresh))
            }
            .await;
            match result {
                Ok(Some(fresh)) => self.out.done.push(format!(
                    "published {} on site {} with the same config (CDN purge)",
                    fresh.0, site.id.0
                )),
                Ok(None) => {}
                Err(err) => self
                    .out
                    .warnings
                    .push(cdn_warning(&format!("site {}", site.id.0), &err)),
            }
        }
    }
}

fn cdn_warning(what: &str, err: &PortError) -> String {
    format!(
        "cannot publish a fresh Hosting version for {what} ({err}); 404s cached while services \
         were internal expire within 10 minutes"
    )
}
