//! Budget and kill-switch rules: the budget itself, `budget-raised`,
//! spend and invalid-budget records of the history, the heartbeat, the mirror
//! labels (and the mark of a time without state writes), what an earlier such time left
//! labelled, the state bucket, and a hard stop left half-done while billing is linked again.

use crate::ks_guard::KILLSWITCH_SERVICE;
use crate::ks_state::{
    AckMode, Amount, IntentStatus, KsState, LABEL_HARD_STOP, LABEL_KS_DEGRADED, LABEL_KS_LEVEL,
    LABEL_PREV_STATUS, STATE_OBJECT, TripLevel, degraded_since,
};
use crate::ports::{Ingress, Labels};
use crate::reconcile::app_account::killswitch_member;
use crate::reconcile::init::{BUDGET_TOPIC, ROLE_OBJECT_ADMIN, tripwire};
use crate::reconcile::revive::history;
use crate::reconcile::revive::{LABEL_PREV_INGRESS, LABEL_PREV_SCALING, raised_budget_stays};

use super::graduate::{
    guard_elsewhere, guard_topic_id, mirror_resource, paid_app, paid_mirror_labels,
};
use super::services::{is_killswitch, killswitch};

/// Member prefix of the service account of a paid project's guard in the project the app came
/// from (`zcd-ksg-<hash>@<that project>`).
const GUARD_ACCOUNT_PREFIX: &str = "serviceAccount:zcd-ksg-";
use super::snapshot::{Snapshot, StateObject};
use super::{Checked, Finding, Outcome, RuleId, SkipReason};

/// The parsed state, or `NotApplicable` when it is missing or corrupt (rule `kill-switch`
/// reports those).
fn state(snapshot: &Snapshot) -> Result<&KsState, Outcome> {
    match snapshot.state.get()? {
        StateObject::Present(state) => Ok(state),
        StateObject::Missing | StateObject::Corrupt(_) => Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "no readable kill-switch state (see kill-switch)".to_owned(),
        }),
    }
}

pub(super) fn budget(snapshot: &Snapshot) -> Checked {
    let project = &snapshot.project;
    let init = format!("run `zcd init --project {project}`");
    let Some(budget) = snapshot.budget.get()? else {
        return Ok(vec![Finding::new(
            RuleId::Budget,
            format!("budget of {project}"),
            "no zcd budget: no alert reaches the kill switch and nobody is e-mailed",
            init,
        )]);
    };
    let topic = format!("projects/{project}/topics/{BUDGET_TOPIC}");
    if budget.pubsub_topic.as_deref() == Some(topic.as_str()) {
        return Ok(Vec::new());
    }
    // A paid project's budget notifies its guard in the project the app came from.
    if let Some(app) = paid_app(snapshot) {
        let guard = format!("/topics/{}", guard_topic_id(app));
        if budget
            .pubsub_topic
            .as_deref()
            .is_some_and(|topic| topic.starts_with("projects/") && topic.ends_with(&guard))
        {
            return Ok(Vec::new());
        }
    }
    Ok(vec![Finding::new(
        RuleId::Budget,
        budget.display_name.clone(),
        format!(
            "the budget publishes to {}, not {topic}: the kill switch never hears of it",
            budget.pubsub_topic.as_deref().unwrap_or("no topic")
        ),
        init,
    )])
}

pub(super) fn budget_raised(snapshot: &Snapshot) -> Checked {
    if paid_app(snapshot).is_some() {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "a paid project's budget is its ceiling (see graduate-ceiling)".to_owned(),
        });
    }
    let budget = snapshot.budget.get()?;
    let ack = snapshot
        .state
        .ok()
        .and_then(StateObject::state)
        .and_then(|state| state.ack.as_ref());
    let raised_amount = budget
        .as_ref()
        .and_then(|budget| budget.amount.as_ref())
        .filter(|money| Amount::from_money(money) > Amount::ONE);
    let raised_mode = ack.is_some_and(|ack| ack.mode == AckMode::RaiseBudget);
    if raised_amount.is_none() && !raised_mode {
        return Ok(Vec::new());
    }
    let amount = match raised_amount {
        Some(money) => format!("{} {}", Amount::from_money(money), money.currency_code),
        None => ack
            .and_then(|ack| ack.budget_amount)
            .map_or_else(|| "above 1".to_owned(), |amount| amount.to_string()),
    };
    let raised_at = ack
        .and_then(|ack| ack.raised_at.as_ref())
        .map_or("unknown", |at| at.as_str());
    Ok(vec![Finding::new(
        RuleId::BudgetRaised,
        format!("budget of {}", snapshot.project),
        format!(
            "the budget is {amount} instead of 1 (raised at {raised_at}): the kill switch acts \
             only at the higher thresholds, and {}",
            raised_budget_stays(snapshot.project.as_str())
        ),
        format!(
            "run `zcd init --project {}` to bring it back to 1",
            snapshot.project
        ),
    )])
}

pub(super) fn cost(snapshot: &Snapshot) -> Checked {
    if paid_app(snapshot).is_some() {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "a paid project spends on purpose (see graduate-ceiling)".to_owned(),
        });
    }
    let Some(bytes) = snapshot.history.get()? else {
        return Ok(Vec::new());
    };
    let interval = history::interval_start(snapshot.now);
    match history::max_cost(bytes, &interval) {
        Some(cost) if cost.is_positive() => Ok(vec![Finding::new(
            RuleId::Cost,
            format!("billing month from {interval}"),
            format!(
                "the budget reports a spend of {cost} this month (costAmount > 0); Google's data \
                 lags hours behind"
            ),
            "find the SKU in the billing report of the console (Billing > Reports, grouped by \
             SKU) and remove what causes it",
        )]),
        _ => Ok(Vec::new()),
    }
}

pub(super) fn invalid_budget(snapshot: &Snapshot) -> Checked {
    let Some(bytes) = snapshot.history.get()? else {
        return Ok(Vec::new());
    };
    let interval = history::interval_start(snapshot.now);
    let count = history::invalid_budget_records(bytes, &interval);
    if count == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::InvalidBudget,
        format!("spend history {}", history::history_object_name(&interval)),
        format!(
            "{count} budget message(s) this month carried budgetAmount 0 or less: the kill \
             switch cannot compute thresholds from them and closes nothing"
        ),
        format!(
            "check the budget amount; `zcd init --project {}` sets it to 1",
            snapshot.project
        ),
    )])
}

pub(super) fn heartbeat(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    if killswitch(services).is_none() {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "no kill-switch service (see kill-switch)".to_owned(),
        });
    }
    if *snapshot.heartbeat.get()? > 0 {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::Heartbeat,
        format!("service {KILLSWITCH_SERVICE}"),
        "silent: no request in the last 26 h, although budget alerts arrive several times a \
         day. The push subscription or the service may be broken; the budget e-mail is \
         the only fallback",
        format!(
            "run `zcd init --project {}` and check the logs of {KILLSWITCH_SERVICE}",
            snapshot.project
        ),
    )])
}

pub(super) fn ks_level_mirror(snapshot: &Snapshot) -> Checked {
    let state = state(snapshot)?;
    let services = snapshot.services.get()?;
    // A paid project: the project's own labels and its kill-switch service, the higher wins.
    let mirror = match paid_mirror_labels(snapshot, services) {
        Some(labels) => labels,
        None => match killswitch(services) {
            Some(view) => view.service.labels.clone(),
            None => {
                return Err(Outcome::Skipped {
                    reason: SkipReason::NotApplicable,
                    message: "no kill-switch service (see kill-switch)".to_owned(),
                });
            }
        },
    };
    let where_ = mirror_resource(snapshot);
    let id = &snapshot.project;
    let label = mirror.get(LABEL_KS_LEVEL).map(String::as_str);
    let expected = state.trip_level.label();
    if let Some(since) = mirror.get(LABEL_KS_DEGRADED) {
        let since = degraded_since(since).map_or_else(|| since.clone(), |at| at.to_string());
        let (message, fix) = if state.trip_level == TripLevel::L0 {
            (
                format!(
                    "degraded: the kill switch closed the project at {}% at {since} without \
                     recording it, because its state object refused every write; the state \
                     says 0 and only the labels show the trip. Billing was not unlinked",
                    label.unwrap_or("?")
                ),
                format!(
                    "fix the state bucket (rule state-bucket), run `zcd init --project {id}`, \
                     then `zcd doctor --repair-state --project {id}` and `zcd revive --project \
                     {id}`"
                ),
            )
        } else {
            (
                format!(
                    "degraded since {since}: the kill switch could not write its state for a \
                     while; the state records the trip at {}% now",
                    state.trip_level.as_u8()
                ),
                format!("`zcd revive --project {id}` reopens everything and removes the label"),
            )
        };
        return Ok(vec![Finding::new(
            RuleId::KsLevelMirror,
            format!("label {LABEL_KS_DEGRADED} of {where_}"),
            message,
            fix,
        )]);
    }
    if label == Some(expected) {
        return Ok(Vec::new());
    }
    let above = label
        .and_then(TripLevel::from_label)
        .is_some_and(|mirror| mirror > state.trip_level);
    Ok(vec![Finding::new(
        RuleId::KsLevelMirror,
        format!("label {LABEL_KS_LEVEL} of {where_}"),
        format!(
            "the mirror says {} but the state says {expected}; CI reads the mirror",
            label.unwrap_or("nothing")
        ),
        if above {
            format!(
                "the kill switch lowers it with its next message, and an unfinished `zcd revive \
                 --resume --project {id}` resets it; if it stays, check rule state-bucket: a \
                 kill switch that cannot write its state keeps the mirror raised"
            )
        } else {
            format!(
                "the kill switch rewrites it with its next message; `zcd init --project {id}` \
                 restores a missing one"
            )
        },
    )])
}

/// Services and VMs that carry `zcd-ks-degraded` of an episode other than the current one (the
/// value on the kill switch's own service, if any): what a time without state writes closed and
/// no revive restored. `zcd revive --restore-earlier-episodes` reopens them from the labels.
pub(super) fn earlier_episode_items(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    let instances = snapshot.instances.get()?;
    let id = &snapshot.project;
    let current = killswitch(services).and_then(|view| view.service.labels.get(LABEL_KS_DEGRADED));
    let earlier = |labels: &Labels| {
        labels
            .get(LABEL_KS_DEGRADED)
            .filter(|tag| Some(*tag) != current)
            .cloned()
    };
    let flag = format!(
        "`zcd revive --project {id}` lists it; `zcd revive --project {id} \
         --restore-earlier-episodes` restores it from the labels (check the plan's list: \
         someone may have closed it on purpose since)"
    );
    let mut findings = Vec::new();
    for view in services {
        let service = &view.service;
        let Some(tag) = earlier(&service.labels) else {
            continue;
        };
        if is_killswitch(&service.name) {
            continue;
        }
        let prior = service
            .labels
            .get(LABEL_PREV_INGRESS)
            .map_or("no ingress", String::as_str);
        findings.push(Finding::new(
            RuleId::EarlierEpisodeItems,
            format!("service {} ({})", service.name.service, service.name.region),
            format!(
                "{LABEL_KS_DEGRADED}={tag}: the kill switch closed it while its state refused \
                 writes and no revive restored it; it is {} now and its label records {prior}",
                if service.ingress == Ingress::Internal {
                    "internal"
                } else {
                    "open"
                }
            ),
            format!(
                "{flag}, or set it as you want it and run: gcloud run services update {} \
                 --region {} --project {id} \
                 --remove-labels={LABEL_PREV_INGRESS},{LABEL_PREV_SCALING},{LABEL_KS_DEGRADED}",
                service.name.service, service.name.region
            ),
        ));
    }
    for instance in instances {
        let Some(tag) = earlier(&instance.labels) else {
            continue;
        };
        let name = &instance.name;
        findings.push(Finding::new(
            RuleId::EarlierEpisodeItems,
            format!("VM {} ({})", name.instance, name.zone),
            format!(
                "{LABEL_KS_DEGRADED}={tag}: the kill switch stopped it while its state refused \
                 writes and no revive started it; it is {} now",
                instance.status.as_api()
            ),
            format!(
                "{flag}, or start it as you want and run: gcloud compute instances \
                 remove-labels {} --zone {} --project {id} \
                 --labels={LABEL_KS_DEGRADED},{LABEL_PREV_STATUS}",
                name.instance, name.zone
            ),
        ));
    }
    Ok(findings)
}

/// A retention period as people say it: whole days, else seconds.
fn period_text(seconds: u64) -> String {
    if seconds > 0 && seconds.is_multiple_of(86_400) {
        format!("{} day(s)", seconds / 86_400)
    } else {
        format!("{seconds} s")
    }
}

pub(super) fn state_bucket(snapshot: &Snapshot) -> Checked {
    let view = snapshot.state_bucket.get()?;
    let id = &snapshot.project;
    let name = &view.name;
    let resource = format!("bucket gs://{name}");
    let after = format!(
        "then, if the kill switch closed anything meanwhile, `zcd doctor --repair-state --project \
         {id}` and `zcd revive --project {id}`"
    );
    let unrecorded = "the kill switch cannot record a trip there: it closes services only on \
                      labels and does not unlink billing";
    let Some(bucket) = &view.bucket else {
        return Ok(vec![Finding::new(
            RuleId::StateBucket,
            resource,
            format!("the kill-switch state bucket does not exist: {unrecorded}"),
            format!("run `zcd init --project {id}`, {after}"),
        )]);
    };
    let mut findings = Vec::new();
    let ks = killswitch_member(id);
    let policy = snapshot
        .buckets
        .get()?
        .iter()
        .find(|policy| &policy.bucket == name)
        .and_then(|policy| policy.policy.as_ref());
    // A paid project's guard in another project writes the state as its own account there.
    let guard_writes = |policy: &crate::ports::IamPolicy| {
        guard_elsewhere(snapshot)
            && policy.bindings.iter().any(|binding| {
                binding.role == ROLE_OBJECT_ADMIN
                    && binding.is_unconditional()
                    && binding
                        .members
                        .iter()
                        .any(|member| member.0.starts_with(GUARD_ACCOUNT_PREFIX))
            })
    };
    if policy
        .is_some_and(|policy| !policy.has_member(ROLE_OBJECT_ADMIN, &ks) && !guard_writes(policy))
    {
        findings.push(Finding::new(
            RuleId::StateBucket,
            resource.clone(),
            format!(
                "{} has no {ROLE_OBJECT_ADMIN} on the bucket: {unrecorded}",
                ks.0
            ),
            format!("run `zcd init --project {id}` (it grants the role again), {after}"),
        ));
    }
    if let Some(retention) = &bucket.retention {
        findings.push(Finding::new(
            RuleId::StateBucket,
            resource.clone(),
            format!(
                "the bucket has a{} retention policy of {}: Google refuses to replace \
                 {STATE_OBJECT} until it is that old, so {unrecorded}",
                if retention.locked { " locked" } else { "" },
                period_text(retention.period_secs)
            ),
            if retention.locked {
                "a locked retention policy can never be removed or shortened: the kill switch \
                 can replace its state only once the object is older than the period. Never lock \
                 a retention policy on the state bucket"
                    .to_owned()
            } else {
                format!("run `gcloud storage buckets update gs://{name} --clear-retention-period`")
            },
        ));
    }
    if bucket.default_event_based_hold {
        findings.push(Finding::new(
            RuleId::StateBucket,
            resource.clone(),
            format!(
                "the bucket puts an event-based hold on every new object, so the kill switch's \
                 next write of {STATE_OBJECT} is refused and {unrecorded}"
            ),
            format!(
                "run `gcloud storage buckets update gs://{name} --no-default-event-based-hold` \
                 and `gcloud storage objects update gs://{name}/{STATE_OBJECT} \
                 --no-event-based-hold`"
            ),
        ));
    }
    if let Some(object) = &view.object {
        if object.event_based_hold || object.temporary_hold {
            findings.push(Finding::new(
                RuleId::StateBucket,
                format!("object gs://{name}/{STATE_OBJECT}"),
                format!(
                    "the state object is under {} hold: it cannot be replaced, so {unrecorded}",
                    match (object.event_based_hold, object.temporary_hold) {
                        (true, true) => "an event-based and a temporary",
                        (true, false) => "an event-based",
                        _ => "a temporary",
                    }
                ),
                format!(
                    "run `gcloud storage objects update gs://{name}/{STATE_OBJECT} \
                     --no-event-based-hold --no-temporary-hold`"
                ),
            ));
        }
        if let Some(until) = &object.retain_until {
            findings.push(Finding::new(
                RuleId::StateBucket,
                format!("object gs://{name}/{STATE_OBJECT}"),
                format!(
                    "the state object has a retention configuration until {until}: it cannot be \
                     replaced before then, so {unrecorded}"
                ),
                format!(
                    "if its mode is Unlocked, run `gcloud storage objects update \
                     gs://{name}/{STATE_OBJECT} --clear-retention --override-unlocked-retention`; \
                     a Locked one cannot be removed"
                ),
            ));
        }
    }
    Ok(findings)
}

pub(super) fn hard_stop_mirror(snapshot: &Snapshot) -> Checked {
    let state = state(snapshot)?;
    let project = snapshot.project_meta.get()?;
    let label = project.labels.get(LABEL_HARD_STOP).map(String::as_str);
    let expected = state.hard_stop.mode.label();
    if label == Some(expected) {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::HardStopMirror,
        format!("label {LABEL_HARD_STOP} of project {}", snapshot.project),
        format!(
            "the mirror says {} but the state says {expected}; the state is the authority",
            label.unwrap_or("nothing")
        ),
        format!("run `zcd init --project {}`", snapshot.project),
    )])
}

pub(super) fn tripwire(snapshot: &Snapshot) -> Checked {
    let state = state(snapshot)?;
    let project = snapshot.project_meta.get()?;
    let id = &snapshot.project;
    let mut findings = Vec::new();
    let percent = state.tripwire_percent();
    if let Some(trip) = state.tripwire_trip() {
        findings.push(Finding::new(
            RuleId::Tripwire,
            format!("kill-switch state of {id}"),
            format!(
                "level {} was raised by the {} at {}: {}",
                state.trip_level.as_u8(),
                trip.source.describe(),
                trip.at,
                trip.detail
            ),
            format!(
                "find the traffic in the Hosting and Cloud Run metrics; `zcd revive --project \
                 {id}` opens everything again"
            ),
        ));
    }
    if percent == 0 {
        findings.push(Finding::new(
            RuleId::Tripwire,
            format!("kill-switch state of {id}"),
            "the traffic tripwire is off: only the budget, whose data lags 10-12 hours behind \
             the spend, can trip the kill switch",
            format!("run `zcd init --project {id} --tripwire 10`"),
        ));
    }
    if state.fast_alerts() {
        findings.push(Finding::new(
            RuleId::Tripwire,
            format!("alert policy \"{}\" of {id}", tripwire::ALERT_POLICY_NAME),
            format!(
                "fast alerts are on: Google charges for alerting from {} at the earliest \
                 (${} a month per metric reference, one per condition, plus ${} per million points), so the project is \
                 no longer free once it does",
                tripwire::ALERTING_CHARGED_FROM,
                tripwire::PRICE_PER_CONDITION_USD,
                tripwire::PRICE_PER_MILLION_POINTS_USD
            ),
            format!("run `zcd init --project {id}` without --fast-alerts to remove it"),
        ));
    }
    for (key, wanted) in tripwire::mirror_labels(percent, state.fast_alerts()) {
        let label = project.labels.get(key).map(String::as_str);
        if label != Some(wanted.as_str()) {
            findings.push(Finding::new(
                RuleId::Tripwire,
                format!("label {key} of project {id}"),
                format!(
                    "the mirror says {} but the state says {wanted}; the state is the authority",
                    label.unwrap_or("nothing")
                ),
                format!("run `zcd init --project {id}`"),
            ));
        }
    }
    Ok(findings)
}

pub(super) fn unlinking_billing_on(snapshot: &Snapshot) -> Checked {
    let state = state(snapshot)?;
    let billing = snapshot.billing.get()?;
    let unlinking = state
        .intent
        .as_ref()
        .is_some_and(|intent| intent.status == IntentStatus::Unlinking);
    if !unlinking || !billing.enabled {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::UnlinkingBillingOn,
        format!("kill-switch state of {}", snapshot.project),
        "the kill switch started a hard stop (intent.status=unlinking), but billing is linked \
         again, probably by hand: the trip was never acknowledged, so services stay closed and \
         the next alert may unlink billing again",
        format!("run `zcd revive --project {}`", snapshot.project),
    )])
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::fixtures::*;
    use super::*;
    use crate::audit::Observed;
    use crate::ks_state::{Ack, HardStopMode, Intent, Timestamp, TripLevel};
    use crate::ports::Money;

    const NOV: &str = "2026-11-01T07:00:00Z";

    fn line(cost: &str, budget: &str) -> String {
        format!(
            "{{\"budget\":\"{budget}\",\"cost\":\"{cost}\",\"interval\":\"{NOV}\",\
             \"key\":\"{NOV}|{cost}\",\"level\":0}}\n"
        )
    }

    fn state_mut(snapshot: &mut Snapshot) -> &mut KsState {
        match &mut snapshot.state {
            Observed::Ok(StateObject::Present(state)) => state,
            _ => panic!("fixture has a state"),
        }
    }

    #[test]
    fn budget_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::Budget, &snapshot);
        if let Observed::Ok(Some(budget)) = &mut snapshot.budget {
            budget.pubsub_topic = None;
        }
        assert_findings(RuleId::Budget, &snapshot, 1);
        snapshot.budget = Observed::Ok(None);
        let findings = assert_findings(RuleId::Budget, &snapshot, 1);
        assert!(findings[0].message.starts_with("no zcd budget"));
        snapshot.budget = Observed::NotApplicable("billing is not linked".into());
        assert_skipped(RuleId::Budget, &snapshot);
    }

    #[test]
    fn budget_raised_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::BudgetRaised, &snapshot);
        if let Observed::Ok(Some(budget)) = &mut snapshot.budget {
            budget.amount = Some(Money {
                currency_code: "EUR".into(),
                units: 3,
                nanos: 0,
            });
        }
        let findings = assert_findings(RuleId::BudgetRaised, &snapshot, 1);
        assert!(findings[0].message.contains("3 EUR"));
        assert!(
            findings[0].message.ends_with(&format!(
                "it stays raised until you run `zcd init --project {}`, which returns it to 1; \
                 zcd never lowers it by itself",
                project_id()
            )),
            "{}",
            findings[0].message
        );

        // The ack alone (budget already reset by hand) still shows it.
        let mut snapshot = clean();
        state_mut(&mut snapshot).ack = Some(Ack {
            mode: AckMode::RaiseBudget,
            acked_through_interval: Some(Timestamp::parse(NOV).expect("ts")),
            tripped_level: TripLevel::L50,
            cost_at_ack: BTreeMap::new(),
            budget_amount: Some("3".parse().expect("amount")),
            raised_at: Some(Timestamp::parse("2026-11-10T10:00:00Z").expect("ts")),
        });
        let findings = assert_findings(RuleId::BudgetRaised, &snapshot, 1);
        assert!(findings[0].message.contains("2026-11-10T10:00:00Z"));
    }

    #[test]
    fn cost_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::Cost, &snapshot);
        snapshot.history = Observed::Ok(Some(line("0", "1").into_bytes()));
        assert_pass(RuleId::Cost, &snapshot);
        snapshot.history = Observed::Ok(Some(
            format!("{}{}", line("0", "1"), line("0.02", "1")).into_bytes(),
        ));
        let findings = assert_findings(RuleId::Cost, &snapshot, 1);
        assert!(findings[0].message.contains("0.02"));
    }

    #[test]
    fn invalid_budget_bad_and_good() {
        let mut snapshot = clean();
        snapshot.history = Observed::Ok(Some(line("0", "1").into_bytes()));
        assert_pass(RuleId::InvalidBudget, &snapshot);
        snapshot.history = Observed::Ok(Some(
            format!("{}{}", line("0", "0"), line("0.01", "0")).into_bytes(),
        ));
        let findings = assert_findings(RuleId::InvalidBudget, &snapshot, 1);
        assert!(findings[0].message.starts_with("2 budget message(s)"));
    }

    #[test]
    fn heartbeat_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::Heartbeat, &snapshot);
        snapshot.heartbeat = Observed::Ok(0);
        assert_findings(RuleId::Heartbeat, &snapshot, 1);
        snapshot.heartbeat = Observed::Denied("monitoring.timeSeries.list".into());
        assert_skipped_perm(RuleId::Heartbeat, &snapshot);
    }

    #[test]
    fn ks_level_mirror_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::KsLevelMirror, &snapshot);
        state_mut(&mut snapshot).trip_level = TripLevel::L50;
        let findings = assert_findings(RuleId::KsLevelMirror, &snapshot, 1);
        assert!(findings[0].message.contains("mirror says 0"));
        killswitch_view(&mut snapshot)
            .service
            .labels
            .insert(LABEL_KS_LEVEL.into(), "50".into());
        assert_pass(RuleId::KsLevelMirror, &snapshot);
        killswitch_view(&mut snapshot)
            .service
            .labels
            .remove(LABEL_KS_LEVEL);
        assert_findings(RuleId::KsLevelMirror, &snapshot, 1);
    }

    #[test]
    fn earlier_episode_items_lists_what_another_episode_left_labelled() {
        use crate::ports::{Instance, InstanceName, InstanceStatus};
        let mut snapshot = clean();
        assert_pass(RuleId::EarlierEpisodeItems, &snapshot);
        let earlier = "20261001t000000z";
        {
            let blog = &mut app_view(&mut snapshot).service;
            blog.ingress = Ingress::Internal;
            blog.labels.insert(LABEL_PREV_INGRESS.into(), "all".into());
            blog.labels.insert(LABEL_KS_DEGRADED.into(), earlier.into());
        }
        let mut vm = Instance::bare(
            InstanceName {
                project: project_id(),
                zone: "us-central1-a".into(),
                instance: "pg-micro".into(),
            },
            InstanceStatus::Terminated,
        );
        vm.labels.insert(LABEL_KS_DEGRADED.into(), earlier.into());
        vm.labels.insert(LABEL_PREV_STATUS.into(), "running".into());
        snapshot.instances = Observed::Ok(vec![vm]);
        let findings = assert_findings(RuleId::EarlierEpisodeItems, &snapshot, 2);
        assert_eq!(findings[0].resource, "service blog (europe-west1)");
        assert!(
            findings[0]
                .message
                .contains("it is internal now and its label records all"),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0]
                .fix
                .contains("--restore-earlier-episodes` restores it from the labels"),
            "{}",
            findings[0].fix
        );
        assert_eq!(findings[1].resource, "VM pg-micro (us-central1-a)");
        assert!(
            findings[1]
                .fix
                .contains("remove-labels pg-micro --zone us-central1-a"),
            "{}",
            findings[1].fix
        );
        // The current episode's labels are not "earlier": `zcd revive` restores those.
        killswitch_view(&mut snapshot)
            .service
            .labels
            .insert(LABEL_KS_DEGRADED.into(), earlier.into());
        assert_pass(RuleId::EarlierEpisodeItems, &snapshot);
        // Without the VM listing (CI), the rule is skipped.
        snapshot.instances = Observed::Denied("compute.instances.list".into());
        assert_skipped_perm(RuleId::EarlierEpisodeItems, &snapshot);
    }

    #[test]
    fn ks_level_mirror_reports_a_degraded_kill_switch() {
        let mut snapshot = clean();
        let labels = &mut killswitch_view(&mut snapshot).service.labels;
        labels.insert(LABEL_KS_LEVEL.into(), "50".into());
        labels.insert(LABEL_KS_DEGRADED.into(), "20261114t161500z".into());
        let findings = assert_findings(RuleId::KsLevelMirror, &snapshot, 1);
        assert!(
            findings[0].message.starts_with(
                "degraded: the kill switch closed the project at 50% at 2026-11-14T16:15:00Z"
            ),
            "{}",
            findings[0].message
        );
        assert!(findings[0].fix.contains("zcd doctor --repair-state"));
        // The state records the trip again: only the revive is left.
        state_mut(&mut snapshot).trip_level = TripLevel::L50;
        let findings = assert_findings(RuleId::KsLevelMirror, &snapshot, 1);
        assert!(findings[0].message.starts_with("degraded since"));
        assert!(findings[0].fix.contains("zcd revive"));
        // A mirror above the state without the label: the fix names the state bucket.
        let mut snapshot = clean();
        killswitch_view(&mut snapshot)
            .service
            .labels
            .insert(LABEL_KS_LEVEL.into(), "50".into());
        let findings = assert_findings(RuleId::KsLevelMirror, &snapshot, 1);
        assert!(
            findings[0].fix.contains("state-bucket"),
            "{}",
            findings[0].fix
        );
    }

    #[test]
    fn state_bucket_bad_and_good() {
        use crate::ports::RetentionPolicy;
        let mut snapshot = clean();
        assert_pass(RuleId::StateBucket, &snapshot);
        let view = |snapshot: &mut Snapshot| match &mut snapshot.state_bucket {
            Observed::Ok(view) => view.clone(),
            _ => panic!("fixture has a state bucket"),
        };
        // Gone.
        let mut gone = view(&mut snapshot);
        gone.bucket = None;
        gone.object = None;
        snapshot.state_bucket = Observed::Ok(gone);
        let findings = assert_findings(RuleId::StateBucket, &snapshot, 1);
        assert!(findings[0].message.contains("does not exist"));
        assert!(findings[0].fix.starts_with("run `zcd init"));
        // Retention (unlocked, then locked), default hold, object holds and retention.
        let mut snapshot = clean();
        let mut bad = view(&mut snapshot);
        if let Some(bucket) = &mut bad.bucket {
            bucket.retention = Some(RetentionPolicy {
                period_secs: 86_400,
                locked: false,
            });
            bucket.default_event_based_hold = true;
        }
        if let Some(object) = &mut bad.object {
            object.temporary_hold = true;
            object.retain_until = Some("2027-01-01T00:00:00Z".into());
        }
        snapshot.state_bucket = Observed::Ok(bad.clone());
        let findings = assert_findings(RuleId::StateBucket, &snapshot, 4);
        assert!(findings[0].message.contains("retention policy of 1 day(s)"));
        assert!(findings[0].fix.contains("--clear-retention-period"));
        assert!(findings[1].fix.contains("--no-default-event-based-hold"));
        assert!(findings[2].message.contains("a temporary hold"));
        assert!(
            findings[3]
                .fix
                .contains("--clear-retention --override-unlocked-retention")
        );
        if let Some(bucket) = &mut bad.bucket {
            bucket.retention = Some(RetentionPolicy {
                period_secs: 90,
                locked: true,
            });
        }
        snapshot.state_bucket = Observed::Ok(bad);
        let findings = assert_findings(RuleId::StateBucket, &snapshot, 4);
        assert!(
            findings[0]
                .message
                .contains("locked retention policy of 90 s")
        );
        assert!(findings[0].fix.contains("can never be removed"));
        // The kill switch lost its role.
        let mut snapshot = clean();
        snapshot.buckets = Observed::Ok(vec![super::super::snapshot::BucketPolicy {
            bucket: format!("zcd-state-{NUMBER}"),
            policy: Some(crate::ports::IamPolicy::default()),
        }]);
        let findings = assert_findings(RuleId::StateBucket, &snapshot, 1);
        assert!(
            findings[0]
                .message
                .contains("has no roles/storage.objectAdmin")
        );
        // CI may not read the bucket.
        snapshot.state_bucket = Observed::Denied("storage.buckets.get".into());
        assert_skipped_perm(RuleId::StateBucket, &snapshot);
    }

    #[test]
    fn hard_stop_mirror_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::HardStopMirror, &snapshot);
        state_mut(&mut snapshot).hard_stop.mode = HardStopMode::On;
        let findings = assert_findings(RuleId::HardStopMirror, &snapshot, 1);
        assert!(findings[0].message.contains("mirror says off"));
    }

    #[test]
    fn tripwire_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::Tripwire, &snapshot);
        // Off, with paid alerts recorded and mirrors that no longer agree.
        state_mut(&mut snapshot).tripwire = Some(crate::ks_state::Tripwire {
            percent_per_hour: Some(0),
            fast_alerts: true,
            ..Default::default()
        });
        let findings = assert_findings(RuleId::Tripwire, &snapshot, 4);
        assert!(findings[0].message.contains("tripwire is off"));
        assert!(findings[1].message.contains("2027-09-01"));
        assert!(
            findings[2]
                .message
                .contains("mirror says 10 but the state says off")
        );
        assert!(
            findings[3]
                .message
                .contains("mirror says off but the state says on")
        );

        // A trip of the tripwire names its source.
        let mut snapshot = clean();
        let state = state_mut(&mut snapshot);
        state.trip_level = TripLevel::L50;
        state.tripwire = Some(crate::ks_state::Tripwire {
            tripped: Some(crate::ks_state::TripwireTrip {
                source: crate::ks_state::TripwireSource::Alert,
                at: Timestamp::parse("2026-11-12T09:31:00Z").expect("ts"),
                rate: None,
                threshold: None,
                detail: "incident of zcd traffic tripwire: Cloud Run egress to the internet".into(),
            }),
            ..Default::default()
        });
        let findings = assert_findings(RuleId::Tripwire, &snapshot, 1);
        assert!(
            findings[0]
                .message
                .starts_with("level 50 was raised by the traffic tripwire (alert policy incident)"),
            "{}",
            findings[0].message
        );
        // Not tripped any more: the old trip record is history, not a finding.
        state_mut(&mut snapshot).trip_level = TripLevel::L0;
        assert_pass(RuleId::Tripwire, &snapshot);
    }

    #[test]
    fn unlinking_billing_on_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::UnlinkingBillingOn, &snapshot);
        state_mut(&mut snapshot).intent = Some(Intent {
            billing_account: Some("000000-000000-000000".into()),
            services: BTreeMap::new(),
            sites: BTreeMap::new(),
            vms: BTreeSet::new(),
            status: IntentStatus::Unlinking,
            unlink_requested_at: None,
            scaling: Default::default(),
            alerted: Default::default(),
        });
        let findings = assert_findings(RuleId::UnlinkingBillingOn, &snapshot, 1);
        assert!(findings[0].fix.contains("zcd revive"));
        // Billing really off: the hard stop did its job, nothing to report.
        if let Observed::Ok(billing) = &mut snapshot.billing {
            billing.enabled = false;
        }
        assert_pass(RuleId::UnlinkingBillingOn, &snapshot);
    }

    #[test]
    fn state_rules_skip_without_a_state() {
        let mut snapshot = clean();
        snapshot.state = Observed::Ok(StateObject::Missing);
        assert_skipped(RuleId::KsLevelMirror, &snapshot);
        snapshot.state = Observed::Denied("CI has no access to the state bucket".into());
        assert_skipped_perm(RuleId::HardStopMirror, &snapshot);
    }
}
