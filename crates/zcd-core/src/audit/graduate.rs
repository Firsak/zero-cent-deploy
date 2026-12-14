//! Rules of an app's paid project (`zcd graduate`) and of the zero-cost project it came from:
//! the ceiling and where the month is heading, Google's spend cap, the ceiling plan at the
//! current prices and sizing, the prices object, the paid app's scaling, a hard stop with a
//! database, a shared billing account, the guard, the mirror labels, maintenance mode, the Cloud
//! SQL disk, and the hint that an app outgrows the free tier.
//!
//! A rule about a paid project passes in any other project: there is nothing to check.
//!
//! Prices in a paid project are list prices without the free tier, in the billing account's
//! currency. The traffic of the current month is estimated from the month's own spend, not from
//! Cloud Monitoring: what the spend holds beyond the share of the fixed costs already passed,
//! spread over the time passed.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ks_guard::{KILLSWITCH_SERVICE, merge_mirrors};
use crate::ks_state::{
    Amount, GraduateState, HardStopMode, KsState, LABEL_HARD_STOP, OnCeiling, Timestamp,
};
use crate::manifest::{LABEL_PROJECT, memory_mib};
use crate::ports::{
    FILTER_CONTAINER, Labels, Service, SpendCapInput, SpendCapOutput, TemplateSummary,
};
use crate::reconcile::graduate::BillingMode;
use crate::reconcile::graduate::Stage;
use crate::reconcile::graduate::ceiling::{
    CeilingError, CeilingInputs, FixedCost, RunPrices, format_money, month_forecast, plan_ceiling,
    round_up_minor,
};
use crate::reconcile::graduate::filter::page_secret;
use crate::reconcile::graduate::labels::{
    LABEL_GRAD_PRICES, LABEL_GRADUATE, LABEL_MAINTENANCE, MAINTENANCE_ON,
};
use crate::reconcile::graduate::mirrors::{Mirrors, PRICES_PREFIX_LEN};
use crate::reconcile::graduate::prices::GraduatePrices;
use crate::reconcile::graduate::progress::{DbWhich, Progress, ReadOnlyState};
use crate::reconcile::init::BUDGET_TOPIC;
use crate::reconcile::revive::history;

use super::services::killswitch;
use super::snapshot::{ServiceView, Snapshot, StateObject};
use super::{Checked, Finding, HOSTING_FREE_BYTES_PER_DAY, Outcome, RuleId, Severity, SkipReason};

/// A prices object older than this many days is stale (`graduate-prices` warns).
pub const PRICES_MAX_AGE_DAYS: u64 = 35;
/// Cloud Run's monthly free tier per billing account (Google's free-tier page): requests,
/// vCPU-seconds, GiB-seconds.
pub const FREE_RUN_REQUESTS: u64 = 2_000_000;
pub const FREE_RUN_VCPU_SECONDS: u64 = 180_000;
pub const FREE_RUN_GIB_SECONDS: u64 = 360_000;
/// `ready-to-graduate` hints from this share of a free-tier meter over 30 days on.
pub const READY_FREE_TIER_PERCENT: u64 = 50;

/// The Pub/Sub topic of the guard of `app`'s paid project, in the project the app came from.
pub fn guard_topic_id(app: &str) -> String {
    format!("{BUDGET_TOPIC}-{app}")
}

/// The app of a paid project (project label `zcd-graduate`).
pub(super) fn paid_app(snapshot: &Snapshot) -> Option<&str> {
    snapshot
        .project_meta
        .ok()?
        .labels
        .get(LABEL_GRADUATE)
        .map(String::as_str)
}

/// `true` for the production service of the app of a paid project (labels of that project):
/// named like the app and labelled for it. It keeps `[graduate].min_instances` at the service
/// level and runs up to `[graduate].max_instances`; `graduate-template-always-on` checks it
/// instead of the zero-cost rules.
pub fn is_paid_app_service(project_labels: &Labels, service: &Service) -> bool {
    project_labels.get(LABEL_GRADUATE).is_some_and(|app| {
        service.name.service == *app && service.labels.get(LABEL_PROJECT) == Some(app)
    })
}

/// [`is_paid_app_service`] in the snapshot.
pub(super) fn is_paid_app(snapshot: &Snapshot, view: &ServiceView) -> bool {
    snapshot
        .project_meta
        .ok()
        .is_some_and(|meta| is_paid_app_service(&meta.labels, &view.service))
}

/// `true` when the snapshot is of a paid project whose guard runs elsewhere: it has no
/// kill-switch service of its own.
pub(super) fn guard_elsewhere(snapshot: &Snapshot) -> bool {
    paid_app(snapshot).is_some()
        && snapshot
            .services
            .ok()
            .is_some_and(|services| killswitch(services).is_none())
}

/// The app of a paid project; `None` for another project, the outcome of an unread project
/// (whether it is a paid one is not known then).
fn paid_of(snapshot: &Snapshot) -> Result<Option<&str>, Outcome> {
    Ok(snapshot
        .project_meta
        .get()?
        .labels
        .get(LABEL_GRADUATE)
        .map(String::as_str))
}

fn not_paid() -> Outcome {
    Outcome::Skipped {
        reason: SkipReason::NotApplicable,
        message: "not an app's paid project".to_owned(),
    }
}

/// The graduate settings of the state, or why a rule cannot use them (`graduate-mirror` reports
/// a paid project without them).
fn graduate_state(snapshot: &Snapshot) -> Result<(&KsState, &GraduateState), Outcome> {
    let not = |message: &str| Outcome::Skipped {
        reason: SkipReason::NotApplicable,
        message: message.to_owned(),
    };
    match snapshot.state.get()? {
        StateObject::Present(state) => match &state.graduate {
            Some(graduate) => Ok((state, graduate)),
            None => Err(not(
                "the state has no graduate settings (see graduate-mirror)",
            )),
        },
        _ => Err(not("no readable kill-switch state (see kill-switch)")),
    }
}

fn now_timestamp(snapshot: &Snapshot) -> Timestamp {
    Timestamp::from_system_time(snapshot.now)
}

fn project_resource(snapshot: &Snapshot) -> String {
    format!("project {}", snapshot.project)
}

fn create_fix(app: &str) -> String {
    format!(
        "set [graduate] in the zcd.toml of {app}, then run `zcd graduate --stage create` (its \
         plan prices the ceiling again)"
    )
}

// ---------------------------------------------------------------------------------------------
// The ceiling check shared with `zcd deploy`
// ---------------------------------------------------------------------------------------------

/// The size of a paid app's production service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaidSizing {
    /// Instances kept at the service level.
    pub min_instances: u32,
    pub max_instances: u32,
    /// vCPUs per instance.
    pub cpu: u32,
    pub memory_mib: u32,
}

/// What [`check_ceiling`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeilingCheck {
    /// The ceiling plan holds.
    Fits,
    /// `on_ceiling = alert`: nothing is stopped, but a month at this sizing costs more than the
    /// ceiling (the text says how much).
    AlertOver(String),
    /// The ceiling plan does not hold (or cannot be made): the text says why.
    Breaks(String),
}

/// The ceiling plan of a paid app at `sizing` with the prices object `prices`: `C + F + R + T ≤
/// P` and `C ≥ M`, P, F and `on_ceiling` from the state (what the guard enforces), C the spend
/// cap (`cloud_run_cap`, `None`: `P − F − R − T`). The current traffic is not known here and
/// counts as 0, so R is its minimum `reserve_min` of the prices object: a plan that breaks here breaks with any
/// traffic. With `on_ceiling = alert` nothing is refused; above the ceiling it is
/// [`CeilingCheck::AlertOver`].
pub fn check_ceiling(
    graduate: &GraduateState,
    prices: &GraduatePrices,
    sizing: PaidSizing,
    cloud_run_cap: Option<Amount>,
) -> CeilingCheck {
    if prices.currency != graduate.currency {
        return CeilingCheck::Breaks(format!(
            "the prices object is in {}, the ceiling in {}",
            prices.currency, graduate.currency
        ));
    }
    let Some(run_prices) = RunPrices::from_prices(prices) else {
        return CeilingCheck::Breaks(
            "the prices object lacks a Cloud Run CPU or memory price".to_owned(),
        );
    };
    let inputs = CeilingInputs {
        currency: graduate.currency.clone(),
        ceiling: graduate.ceiling,
        on_ceiling: graduate.on_ceiling,
        cloud_run_cap,
        fixed: vec![FixedCost {
            what: "fixed monthly costs".to_owned(),
            monthly: graduate.fixed_monthly,
        }],
        min_instances: sizing.min_instances,
        max_instances: sizing.max_instances,
        cpu: sizing.cpu,
        memory_mib: sizing.memory_mib,
        run_prices,
        variable_run: Amount::ZERO,
        variable_other: Amount::ZERO,
        reserve_min: Some(prices.reserve_min),
    };
    match plan_ceiling(&inputs) {
        Ok(plan) if plan.alert_over() => CeilingCheck::AlertOver(plan.summary()),
        Ok(_) => CeilingCheck::Fits,
        Err(CeilingError::Refused(refusal)) => CeilingCheck::Breaks(format!(
            "{refusal} (with no traffic counted; minimum {}, maximum {}, {} vCPU, {} MiB)",
            sizing.min_instances, sizing.max_instances, sizing.cpu, sizing.memory_mib
        )),
        Err(CeilingError::Invalid(why)) => CeilingCheck::Breaks(why),
    }
}

/// The warning while the kill switch of a paid project with `on_ceiling = alert` recorded that
/// the spend reached the ceiling in the current billing month (Pacific time) at `now`.
pub fn ceiling_alert_note(state: &KsState, now: SystemTime) -> Option<String> {
    let graduate = state.graduate.as_ref()?;
    let alert = graduate.ceiling_alert.as_ref()?;
    let current = history::interval_start(now);
    if history::billing_month(&alert.interval) != history::billing_month(&current) {
        return None;
    }
    Some(format!(
        "warning: the spend of {}'s paid project reached its ceiling this month: {} of {} at {} \
         (on_ceiling = \"alert\": nothing is stopped, the month goes on costing)",
        graduate.app,
        format_money(alert.cost, &graduate.currency),
        format_money(graduate.ceiling, &graduate.currency),
        alert.at.as_str()
    ))
}

/// vCPUs of a template (`"1"`, `"2"`, `"1000m"`), rounded up.
fn template_cpu(template: &TemplateSummary) -> Option<u32> {
    let cpu = template.cpu.as_deref()?;
    match cpu.strip_suffix('m') {
        Some(milli) => milli.parse::<u32>().ok().map(|m| m.div_ceil(1000)),
        None => cpu.parse::<u32>().ok(),
    }
}

/// The sizing a paid app's service runs: the service-level minimum and the template's maximum,
/// CPU and memory; `None` when a part is unknown.
pub fn paid_sizing_of(service: &Service, template: &TemplateSummary) -> Option<PaidSizing> {
    Some(PaidSizing {
        min_instances: service.scaling.always_on(),
        max_instances: template.max_instances.or(service.scaling.max_instances)?,
        cpu: template_cpu(template)?,
        memory_mib: memory_mib(template.memory.as_deref()?)?,
    })
}

/// [`paid_sizing_of`] of a service of the snapshot.
fn live_sizing(view: &ServiceView) -> Option<PaidSizing> {
    paid_sizing_of(&view.service, view.template.as_ref()?)
}

fn paid_app_view<'a>(
    snapshot: &'a Snapshot,
    services: &'a [ServiceView],
) -> Option<&'a ServiceView> {
    services.iter().find(|view| is_paid_app(snapshot, view))
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

pub(super) fn graduate_ceiling(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let (_, graduate) = graduate_state(snapshot)?;
    let interval = history::interval_start(snapshot.now);
    let cost = snapshot
        .history
        .get()?
        .as_ref()
        .and_then(|bytes| history::max_cost(bytes, &interval))
        .unwrap_or(Amount::ZERO);
    let forecast = month_forecast(
        cost,
        graduate.fixed_monthly,
        &interval,
        &now_timestamp(snapshot),
    )
    .and_then(|forecast| round_up_minor(forecast, &graduate.currency));
    let p = graduate.ceiling;
    let money = |amount| format_money(amount, &graduate.currency);
    let at_or_above =
        |amount: Amount, num: i64, den: i64| match (amount.checked_mul(den), p.checked_mul(num)) {
            (Some(left), Some(right)) => left >= right,
            _ => true,
        };
    let heading = forecast.unwrap_or(cost);
    let severity = if forecast.is_none() || at_or_above(heading, 1, 1) || cost >= p {
        Severity::Error
    } else if at_or_above(heading, 4, 5) {
        Severity::Warning
    } else {
        return Ok(Vec::new());
    };
    let action = match graduate.on_ceiling {
        OnCeiling::Alert => "on_ceiling = \"alert\": nothing is stopped",
        OnCeiling::Stop => "the guard stops the app before the ceiling",
        OnCeiling::Unlink => "the guard stops the app before the ceiling and unlinks billing at it",
    };
    Ok(vec![
        Finding::new(
            RuleId::GraduateCeiling,
            project_resource(snapshot),
            format!(
                "{} of the ceiling {} spent this billing month; at this pace it ends near {} \
                 (fixed costs {} a month included; Google's data lags hours behind). {action}",
                money(cost),
                money(p),
                forecast.map_or_else(|| "an amount too large to compute".to_owned(), money),
                money(graduate.fixed_monthly)
            ),
            format!(
                "find the SKU in the billing report (Billing > Reports, grouped by SKU), or raise \
                 the ceiling: {}",
                create_fix(app)
            ),
        )
        .at(severity),
    ])
}

pub(super) fn spend_cap_state(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let (state, graduate) = graduate_state(snapshot)?;
    if graduate.on_ceiling == OnCeiling::Alert {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "on_ceiling = \"alert\" sets no spend cap".to_owned(),
        });
    }
    let view = snapshot.graduate.get()?;
    let Some(paid) = &view.paid else {
        return Err(not_paid());
    };
    let resource = format!("spend cap of {}", snapshot.project);
    let id = &snapshot.project;
    let finding = |message: String, fix: String, severity: Severity| {
        Finding::new(RuleId::SpendCapState, resource.clone(), message, fix).at(severity)
    };
    let cap = match paid.spend_cap.get()? {
        None => {
            return Ok(vec![finding(
                "no spend-cap budget: nothing but the guard limits Cloud Run's spend".to_owned(),
                create_fix(app),
                Severity::Error,
            )]);
        }
        Some((_, None)) => {
            return Ok(vec![finding(
                "the spend-cap budget has no spend cap".to_owned(),
                create_fix(app),
                Severity::Error,
            )]);
        }
        Some((_, Some(cap))) => cap,
    };
    let current = history::interval_start(snapshot.now);
    // `zcd revive --lift-spend-cap` writes an ack for the month it lifts the cap in.
    let lifted_earlier = state
        .ack
        .as_ref()
        .and_then(|ack| ack.acked_through_interval.as_ref())
        .is_some_and(|interval| {
            history::billing_month(interval) != history::billing_month(&current)
        });
    Ok(match &cap.output {
        SpendCapOutput::Configured => Vec::new(),
        SpendCapOutput::Enforced => vec![finding(
            "Google enforces the spend cap: every Cloud Run service and job of the project \
             answers 503 until the next billing month"
                .to_owned(),
            format!(
                "`zcd revive --project {id} --lift-spend-cap` lifts it until the next month (the \
                 guard still stops the app at the ceiling)"
            ),
            Severity::Error,
        )],
        SpendCapOutput::AwaitingNextPeriod if lifted_earlier => vec![finding(
            "the spend cap waits for the next billing period, but that period has begun: \
             Google did not put it back to configured on the 1st, and Cloud Run has no cap"
                .to_owned(),
            create_fix(app),
            Severity::Error,
        )],
        SpendCapOutput::AwaitingNextPeriod => vec![finding(
            format!(
                "the spend cap is lifted until the next billing month (input {}): Cloud Run has \
                 no cap from Google until then, only the guard",
                match cap.input {
                    SpendCapInput::Configured => "configured",
                    SpendCapInput::AwaitingNextPeriod => "awaiting the next period",
                }
            ),
            "nothing to do: Google configures it again on the 1st; `zcd audit` reports it if it \
             does not"
                .to_owned(),
            Severity::Warning,
        )],
        SpendCapOutput::Other(other) => vec![finding(
            format!("the spend cap is in state {other}, which zcd does not know"),
            create_fix(app),
            Severity::Error,
        )],
    })
}

pub(super) fn graduate_invariant(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let (_, graduate) = graduate_state(snapshot)?;
    let view = snapshot.graduate.get()?;
    let Some(paid) = &view.paid else {
        return Err(not_paid());
    };
    let prices = match paid.prices.get()? {
        Some(Ok(prices)) => prices,
        _ => {
            return Err(Outcome::Skipped {
                reason: SkipReason::NotApplicable,
                message: "no readable prices object (see graduate-prices)".to_owned(),
            });
        }
    };
    let services = snapshot.services.get()?;
    let Some(sizing) = paid_app_view(snapshot, services).and_then(live_sizing) else {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: format!("no service {app} with a known size yet"),
        });
    };
    let cap = match paid.spend_cap.get() {
        Ok(Some((budget, _))) => budget.amount.as_ref().map(Amount::from_money),
        _ => None,
    };
    let resource = project_resource(snapshot);
    Ok(match check_ceiling(graduate, prices, sizing, cap) {
        CeilingCheck::Fits => Vec::new(),
        CeilingCheck::AlertOver(summary) => vec![
            Finding::new(
                RuleId::GraduateInvariant,
                resource,
                format!("{summary}: nothing is stopped, the alert comes every month"),
                create_fix(app),
            )
            .at(Severity::Warning),
        ],
        CeilingCheck::Breaks(why) => vec![Finding::new(
            RuleId::GraduateInvariant,
            resource,
            format!("the ceiling no longer holds at the current prices and sizing: {why}"),
            format!(
                "lower min_instances, max_instances, cpu or memory in [graduate] and run `zcd \
                 deploy`, or {}",
                create_fix(app)
            ),
        )],
    })
}

pub(super) fn graduate_prices(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let view = snapshot.graduate.get()?;
    let Some(paid) = &view.paid else {
        return Err(not_paid());
    };
    let resource = format!("prices object of {}", snapshot.project);
    let error = |message: String| {
        Finding::new(
            RuleId::GraduatePrices,
            resource.clone(),
            message,
            create_fix(app),
        )
    };
    let unused = "the guard's traffic tripwire does not count and the stop falls back to the base \
                  levels";
    let prices = match paid.prices.get()? {
        None => return Ok(vec![error(format!("missing: {unused}"))]),
        Some(Err(why)) => return Ok(vec![error(format!("does not parse ({why}): {unused}"))]),
        Some(Ok(prices)) => prices,
    };
    let mut findings = Vec::new();
    let sha = match prices.prices_sha256() {
        Ok(sha) => sha,
        Err(err) => return Ok(vec![error(format!("cannot be hashed ({err}): {unused}"))]),
    };
    if let Ok((_, graduate)) = graduate_state(snapshot) {
        if graduate.prices_sha256 != sha {
            findings.push(error(format!(
                "its sha256 {} is not the one the state records ({}): {unused}",
                &sha[..PRICES_PREFIX_LEN],
                graduate
                    .prices_sha256
                    .get(..PRICES_PREFIX_LEN)
                    .unwrap_or("?")
            )));
        }
        if graduate.currency != prices.currency {
            findings.push(error(format!(
                "it is in {}, the ceiling in {}: {unused}",
                prices.currency, graduate.currency
            )));
        }
    }
    let label = snapshot
        .project_meta
        .ok()
        .and_then(|meta| meta.labels.get(LABEL_GRAD_PRICES));
    if label.map(String::as_str) != sha.get(..PRICES_PREFIX_LEN) {
        findings.push(error(format!(
            "label {LABEL_GRAD_PRICES} says {}, the object hashes to {}: {unused}",
            label.map_or("nothing", String::as_str),
            &sha[..PRICES_PREFIX_LEN]
        )));
    }
    let age = snapshot
        .now
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|now| now.as_secs() as i64 - history::instant(&prices.fetched_at).0);
    if age.is_some_and(|age| age > (PRICES_MAX_AGE_DAYS * 86_400) as i64) {
        findings.push(
            error(format!(
                "fetched {}, more than {PRICES_MAX_AGE_DAYS} days ago: Google may have changed \
                 its prices since",
                prices.fetched_at.as_str()
            ))
            .at(Severity::Warning),
        );
    }
    Ok(findings)
}

pub(super) fn template_always_on(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let services = snapshot.services.get()?;
    let Some(view) = paid_app_view(snapshot, services) else {
        return Ok(Vec::new());
    };
    let name = &view.service.name;
    let resource = super::services::resource(name);
    let deploy = "run `zcd deploy`: it keeps [graduate].min_instances at the service level, none \
                  in the template, with request-based CPU";
    let finding = |message: String| {
        Finding::new(
            RuleId::GraduateTemplateAlwaysOn,
            resource.clone(),
            message,
            deploy,
        )
        .about(&name.service)
    };
    let mut findings = Vec::new();
    if let Some(template) = &view.template {
        if let Some(min) = template.min_instances.filter(|min| *min > 0) {
            findings.push(finding(format!(
                "the revision template keeps {min} instance(s): the guard's stop sets the \
                 service-level scaling to 0, not the template's, so they stay billed"
            )));
        }
        if template.cpu_idle == Some(false) {
            findings.push(finding(
                "CPU is always allocated: every instance is billed for CPU while idle, outside \
                 the plan of the ceiling"
                    .to_owned(),
            ));
        }
    }
    if view.service.scaling.manual {
        findings.push(finding(format!(
            "service-level manual scaling runs {} instance(s) whatever the traffic",
            view.service.scaling.always_on()
        )));
    }
    let planned = snapshot
        .local
        .manifest
        .as_ref()
        .filter(|manifest| manifest.name == app)
        .and_then(|manifest| manifest.graduate.as_ref())
        .map(|graduate| graduate.min_instances);
    let kept = view.service.scaling.always_on();
    if let Some(planned) = planned
        && kept > planned
    {
        findings.push(finding(format!(
            "the service keeps {kept} instance(s), [graduate] plans {planned}: the ceiling plan \
             counted only {planned}"
        )));
    }
    Ok(findings)
}

pub(super) fn unlink_db(snapshot: &Snapshot) -> Checked {
    if paid_of(snapshot)?.is_none() {
        return Ok(Vec::new());
    }
    let (state, graduate) = graduate_state(snapshot)?;
    if graduate.on_ceiling != OnCeiling::Unlink && state.hard_stop.mode != HardStopMode::On {
        return Ok(Vec::new());
    }
    let view = snapshot.graduate.get()?;
    let Some(paid) = &view.paid else {
        return Err(not_paid());
    };
    let mut databases = Vec::new();
    if let Some(Some(instance)) = paid.cloud_sql.ok() {
        databases.push(format!("Cloud SQL instance {}", instance.name.instance));
    }
    if let Some(firestore) = snapshot.firestore.ok() {
        databases.extend(
            firestore
                .databases
                .iter()
                .map(|db| format!("Firestore database {}", db.id)),
        );
    }
    if databases.is_empty() {
        // Nothing found; a read that could not run says so.
        paid.cloud_sql.get()?;
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::GraduateUnlinkDb,
        project_resource(snapshot),
        format!(
            "on_ceiling = \"unlink\" unlinks billing at the ceiling, and the project holds {}: \
             without billing Google may delete its data",
            databases.join(", ")
        ),
        "set `on_ceiling = \"stop\"` in [graduate] and run `zcd graduate --stage create`",
    )])
}

pub(super) fn shared_billing(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let view = snapshot.graduate.get()?;
    let Some(Ok(Some(progress))) = view.moves.get(app) else {
        return Ok(Vec::new());
    };
    if progress.billing != BillingMode::Shared {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::GraduateSharedBilling,
        project_resource(snapshot),
        format!(
            "{app} shares the billing account of {} and its Cloud Run free tier: its minimum \
             instances use it up, so the zero-cost projects may start paying and their kill \
             switch may close them",
            progress.from_project
        ),
        "use a billing account of its own: `zcd downgrade`, then `zcd graduate \
         --billing-account <id>`",
    )])
}

fn silent(app: &str, service: &str, project: &str) -> String {
    format!(
        "the guard {service} in {project} of {app}'s paid project answered no budget message in \
         the last 26 h, although they arrive several times a day: the push subscription or the \
         service may be broken, and nothing but Google's spend cap (Cloud Run only) stops the \
         spend"
    )
}

pub(super) fn guard_down(snapshot: &Snapshot) -> Checked {
    let view = snapshot.graduate.get()?;
    let mut findings = Vec::new();
    for guard in &view.guards {
        if guard.heartbeat.ok() == Some(&0) {
            findings.push(Finding::new(
                RuleId::GuardDown,
                super::services::resource(&guard.service),
                silent(
                    &guard.app,
                    &guard.service.service,
                    snapshot.project.as_str(),
                ),
                format!(
                    "check the logs of {} and run `zcd graduate --stage create` in the \
                     repository of {}",
                    guard.service.service, guard.app
                ),
            ));
        }
    }
    let Some(app) = paid_app(snapshot) else {
        return Ok(findings);
    };
    // A guard inside the paid project is its own kill switch: rules kill-switch and heartbeat.
    if !guard_elsewhere(snapshot) {
        return Ok(findings);
    }
    let Some(paid) = &view.paid else {
        return Ok(findings);
    };
    let guard = paid.guard.get()?;
    match &guard.service {
        None => findings.push(Finding::new(
            RuleId::GuardDown,
            format!("guard of {}", snapshot.project),
            format!(
                "no guard: neither a kill switch here nor {}{app} in {}; nothing but Google's \
                 spend cap (Cloud Run only) stops the spend at the ceiling",
                crate::ks_guard::GUARD_SERVICE_PREFIX,
                guard.project
            ),
            create_fix(app),
        )),
        Some(service) if guard.heartbeat.ok() == Some(&0) => findings.push(Finding::new(
            RuleId::GuardDown,
            super::services::resource(&service.name),
            silent(app, &service.name.service, guard.project.as_str()),
            create_fix(app),
        )),
        Some(_) => {}
    }
    Ok(findings)
}

pub(super) fn guard_at_risk(snapshot: &Snapshot) -> Checked {
    let view = snapshot.graduate.get()?;
    let mut findings = Vec::new();
    let risk = |project: &str, paid: &str| {
        format!(
            "the hard stop of {project} is on: at that project's own 100 % zcd unlinks its \
             billing, which also stops the guard of {paid}"
        )
    };
    let fix = |project: &str| {
        format!(
            "zcd cannot turn a hard stop off again: keep the spend of {project} well below its \
             budget, or move the app back with `zcd downgrade`"
        )
    };
    if !view.guards.is_empty() {
        let state_on = snapshot
            .state
            .ok()
            .and_then(StateObject::state)
            .is_some_and(|state| state.hard_stop.mode == HardStopMode::On);
        let label_on = snapshot
            .project_meta
            .ok()
            .is_some_and(|meta| meta.labels.get(LABEL_HARD_STOP).map(String::as_str) == Some("on"));
        if state_on || label_on {
            let apps: Vec<&str> = view.guards.iter().map(|guard| guard.app.as_str()).collect();
            findings.push(Finding::new(
                RuleId::GuardAtRisk,
                project_resource(snapshot),
                risk(
                    snapshot.project.as_str(),
                    &format!("the paid project(s) of {}", apps.join(", ")),
                ),
                fix(snapshot.project.as_str()),
            ));
        }
    }
    if let Some(app) = paid_app(snapshot)
        && let Some(paid) = &view.paid
        && let Ok(guard) = paid.guard.get()
        && let Some(labels) = guard.project_labels.ok()
        && labels.get(LABEL_HARD_STOP).map(String::as_str) == Some("on")
    {
        findings.push(Finding::new(
            RuleId::GuardAtRisk,
            format!("project {}", guard.project),
            risk(
                guard.project.as_str(),
                &format!("{app} ({})", snapshot.project),
            ),
            fix(guard.project.as_str()),
        ));
    }
    Ok(findings)
}

pub(super) fn graduate_mirror(snapshot: &Snapshot) -> Checked {
    let Some(app) = paid_of(snapshot)? else {
        return Ok(Vec::new());
    };
    let state = match snapshot.state.get()? {
        StateObject::Present(state) => state,
        _ => {
            return Err(Outcome::Skipped {
                reason: SkipReason::NotApplicable,
                message: "no readable kill-switch state (see kill-switch)".to_owned(),
            });
        }
    };
    let labels = &snapshot.project_meta.get()?.labels;
    let resource = format!("labels zcd-grad-* of project {}", snapshot.project);
    let Some(graduate) = &state.graduate else {
        return Ok(vec![Finding::new(
            RuleId::GraduateMirror,
            format!("kill-switch state of {}", snapshot.project),
            "the project is the paid project of an app, but its state has no graduate settings: \
             the guard stops it at the zero-cost levels"
                .to_owned(),
            create_fix(app),
        )]);
    };
    match Mirrors::from_state(graduate) {
        None => Ok(vec![Finding::new(
            RuleId::GraduateMirror,
            resource,
            "the state's graduate settings cannot be mirrored in labels".to_owned(),
            create_fix(app),
        )]),
        Some(mirrors) if mirrors.matches(labels) => Ok(Vec::new()),
        Some(mirrors) => {
            let want = mirrors.to_labels();
            let differ: Vec<String> = want
                .iter()
                .filter(|(key, value)| labels.get(*key) != Some(*value))
                .map(|(key, value)| {
                    format!(
                        "{key} is {} (state: {value})",
                        labels.get(key).map_or("missing", String::as_str)
                    )
                })
                .collect();
            Ok(vec![Finding::new(
                RuleId::GraduateMirror,
                resource,
                format!(
                    "the labels do not mirror the state: {}; a guard rebuilding its state from \
                     them would use other settings",
                    differ.join(", ")
                ),
                create_fix(app),
            )])
        }
    }
}

/// `true` while maintenance mode of the move is on.
fn window_open(progress: Option<&Progress>) -> bool {
    progress.is_some_and(|progress| progress.maintenance.on)
}

pub(super) fn maintenance(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    let view = snapshot.graduate.get()?;
    let now = snapshot
        .now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    let mut findings = Vec::new();
    let resume = "run `zcd graduate --resume` (or `zcd downgrade --resume`) in the app's \
                  repository: it finishes or undoes maintenance mode";
    for service in services.iter().map(|view| &view.service) {
        let label =
            service.labels.get(LABEL_MAINTENANCE).map(String::as_str) == Some(MAINTENANCE_ON);
        let filter = service.sidecars.iter().any(|name| name == FILTER_CONTAINER);
        if !label && !filter {
            continue;
        }
        let Some(app) = service.labels.get(LABEL_PROJECT) else {
            continue;
        };
        let what = match (label, filter) {
            (true, true) => "label zcd-maintenance=on and the maintenance filter",
            (true, false) => "label zcd-maintenance=on",
            _ => "the maintenance filter",
        };
        match view.moves.get(app) {
            Some(Ok(progress)) if window_open(progress.as_ref()) => {}
            Some(Err(why)) => findings.push(
                Finding::new(
                    RuleId::GraduateMaintenance,
                    super::services::resource(&service.name),
                    format!(
                        "it carries {what}, and the progress of {app}'s move cannot be read \
                         ({why})"
                    ),
                    resume,
                )
                .about(&service.name.service),
            ),
            _ => findings.push(
                Finding::new(
                    RuleId::GraduateMaintenance,
                    super::services::resource(&service.name),
                    format!(
                        "it carries {what} outside a maintenance window: writes are refused \
                         and deploys exit with 23"
                    ),
                    resume,
                )
                .about(&service.name.service),
            ),
        }
    }
    for (app, progress) in &view.moves {
        let Ok(Some(progress)) = progress else {
            continue;
        };
        let resource = format!(
            "move of {app} ({} to {})",
            progress.from_project, progress.to_project
        );
        let maintenance = &progress.maintenance;
        if maintenance.on
            && let (Some(since), Some(planned)) = (&maintenance.since, maintenance.planned_secs)
        {
            let lasted = now - history::instant(since).0;
            if lasted > 2 * i64::try_from(planned).unwrap_or(i64::MAX / 2) {
                findings.push(Finding::new(
                    RuleId::GraduateMaintenance,
                    resource.clone(),
                    format!(
                        "maintenance mode is on since {} ({} min), more than twice the {} min the \
                         plan said: the app is read-only",
                        since.as_str(),
                        lasted / 60,
                        planned.div_ceil(60)
                    ),
                    resume,
                ));
            }
        }
        let between =
            progress.stage_finished(Stage::Switch) && !progress.stage_finished(Stage::Cleanup);
        let cleaned = progress.stage_finished(Stage::Cleanup);
        for db in &maintenance.db {
            let which = match db.which {
                DbWhich::Old => "old",
                DbWhich::New => "new",
            };
            let probe = db.last_probe.as_ref().map_or_else(
                || "no probe yet".to_owned(),
                |probe| {
                    format!(
                        "last probe {} {}: {}",
                        probe.at.as_str(),
                        if probe.ok {
                            "as expected"
                        } else {
                            "NOT as expected"
                        },
                        probe.detail
                    )
                },
            );
            let (severity, message) = match db.state {
                ReadOnlyState::On if maintenance.on => continue,
                ReadOnlyState::On if db.which == DbWhich::Old && between => (
                    Severity::Info,
                    format!("the old database stays read-only until cleanup, as planned ({probe})"),
                ),
                ReadOnlyState::On => (
                    Severity::Error,
                    format!(
                        "the {which} database is read-only outside a maintenance window: the \
                         app cannot write ({probe})"
                    ),
                ),
                ReadOnlyState::OffPendingDrop if cleaned => (
                    Severity::Warning,
                    format!(
                        "the read-only machinery of the {which} database was not removed after \
                         cleanup ({probe})"
                    ),
                ),
                ReadOnlyState::OffPendingDrop => (
                    Severity::Info,
                    format!(
                        "the {which} database is writable; its read-only machinery goes at \
                         cleanup ({probe})"
                    ),
                ),
                ReadOnlyState::Dropped => continue,
            };
            findings.push(
                Finding::new(
                    RuleId::GraduateMaintenance,
                    resource.clone(),
                    message,
                    resume,
                )
                .at(severity),
            );
        }
    }
    // The page secret of maintenance mode outlives a move only by mistake.
    let page = page_secret(&snapshot.project);
    let in_move = view.moves.values().any(|progress| {
        matches!(progress, Ok(Some(progress)) if !progress.stage_finished(Stage::Cleanup))
    });
    if !in_move
        && let Some(secrets) = snapshot.secrets.ok()
        && secrets.iter().any(|(name, _)| *name == page)
    {
        findings.push(
            Finding::new(
                RuleId::GraduateMaintenance,
                format!("secret {}", page.secret),
                "the page of maintenance mode is still stored though no move needs it (its \
                 versions count against the free ones)"
                    .to_owned(),
                format!(
                    "run `gcloud secrets delete {} --project {}`",
                    page.secret, snapshot.project
                ),
            )
            .at(Severity::Warning),
        );
    }
    Ok(findings)
}

pub(super) fn cloud_sql_disk(snapshot: &Snapshot) -> Checked {
    if paid_of(snapshot)?.is_none() {
        return Ok(Vec::new());
    }
    let view = snapshot.graduate.get()?;
    let Some(paid) = &view.paid else {
        return Err(not_paid());
    };
    let Some(instance) = paid.cloud_sql.get()? else {
        return Ok(Vec::new());
    };
    let Some(used) = instance.disk_used_bytes else {
        return Ok(Vec::new());
    };
    let size = u64::from(instance.disk_gb) * 1024 * 1024 * 1024;
    if used.saturating_mul(100) <= size.saturating_mul(80) {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::CloudSqlDisk,
        format!("Cloud SQL instance {}", instance.name.instance),
        format!(
            "the disk is {}% full ({} of {} GB): zcd turns automatic growth off, so a full disk \
             stops writes",
            used.saturating_mul(100) / size.max(1),
            used / 1_000_000_000,
            instance.disk_gb
        ),
        "raise `disk_gb` in [graduate.cloud_sql] and run `zcd graduate --stage create` (a \
         bigger disk raises the fixed costs), or delete data",
    )])
}

pub(super) fn ready_to_graduate(snapshot: &Snapshot) -> Checked {
    if paid_app(snapshot).is_some() {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "the project is already a paid project".to_owned(),
        });
    }
    let usage = snapshot.free_tier_use.get()?;
    let mut over = Vec::new();
    for (name, used, free) in [
        ("requests", usage.requests, FREE_RUN_REQUESTS),
        ("vCPU-seconds", usage.vcpu_seconds, FREE_RUN_VCPU_SECONDS),
        ("GiB-seconds", usage.gib_seconds, FREE_RUN_GIB_SECONDS),
    ] {
        if used.saturating_mul(100) > free.saturating_mul(READY_FREE_TIER_PERCENT) {
            over.push(format!(
                "{} % of the monthly free {name}",
                used.saturating_mul(100) / free
            ));
        }
    }
    // Three days at 80 % of the free Hosting day hold at least this much in a week.
    let hosting_floor = 3 * HOSTING_FREE_BYTES_PER_DAY * super::HOSTING_WARN_PERCENT / 100;
    if usage.hosting_bytes_week >= hosting_floor {
        over.push(format!(
            "{} MiB of Hosting egress in 7 days (the free day is 360 MiB)",
            usage.hosting_bytes_week / (1024 * 1024)
        ));
    }
    if over.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![
        Finding::new(
            RuleId::ReadyToGraduate,
            project_resource(snapshot),
            format!(
                "over the last 30 days the project used {}: its apps are close to what the free \
                 tier covers (it is per billing account, so other projects share it). A paid \
                 project of its own keeps one warm instance (1 vCPU, 512 MiB) for about 9 EUR a \
                 month at Google's list price in europe-west1, under a ceiling you choose",
                over.join(", ")
            ),
            "if an app should grow past 0 €: add [graduate] to its zcd.toml and run `zcd \
             graduate --billing-account <id>`",
        )
        .at(Severity::Info),
    ])
}

/// The labels the kill-switch mirror of a paid project is read from: its own labels merged with
/// those of its kill-switch service, if it has one.
pub(super) fn paid_mirror_labels(snapshot: &Snapshot, services: &[ServiceView]) -> Option<Labels> {
    let meta = snapshot.project_meta.ok()?;
    paid_app(snapshot)?;
    Some(merge_mirrors(
        &meta.labels,
        killswitch(services).map(|view| &view.service.labels),
    ))
}

/// The resource name of the mirror in messages.
pub(super) fn mirror_resource(snapshot: &Snapshot) -> String {
    if paid_app(snapshot).is_some() {
        format!(
            "project {} and service {KILLSWITCH_SERVICE}",
            snapshot.project
        )
    } else {
        KILLSWITCH_SERVICE.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::audit::fixtures::{
        NUMBER, app_view, assert_findings, assert_pass, assert_skipped, assert_skipped_perm, clean,
        project_id,
    };
    use crate::audit::snapshot::{
        ExternalGuard, FreeTierUse, GraduateView, GuardView, Observed, PaidView,
    };
    use crate::audit::{Profile, evaluate};
    use crate::ks_state::{CeilingAlert, HardStop};
    use crate::ports::{
        BudgetName, CreditTypesTreatment, IamPolicy, Money, ProjectId, ProjectNumber, ServiceName,
        ServiceScaling, SpendCap, SqlDiskKind, SqlInstance, SqlInstanceName, SqlInstanceState,
    };
    use crate::reconcile::graduate::Direction;
    use crate::reconcile::graduate::prices::{PriceItem, PriceKind};
    use crate::reconcile::graduate::progress::{DbReadOnly, ProbeRecord, stage_done_id};

    const OLD: &str = "zcd-old-1a2b3c";

    fn ts(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn amount(text: &str) -> Amount {
        text.parse().expect("amount")
    }

    fn prices() -> GraduatePrices {
        let items = [
            (PriceKind::RunCpuActive, "s", "0.000021853"),
            (PriceKind::RunMemoryActive, "GiBy.s", "0.000002276"),
            (PriceKind::RunCpuIdle, "s", "0.0000023"),
            (PriceKind::RunMemoryIdle, "GiBy.s", "0.00000025"),
        ];
        GraduatePrices::new(
            "EUR",
            ts("2026-11-01T09:00:00Z"),
            Amount::ONE,
            items
                .iter()
                .enumerate()
                .map(|(index, (kind, unit, price))| {
                    (
                        format!("0000-0000-{index:04}"),
                        PriceItem {
                            kind: *kind,
                            unit: (*unit).to_owned(),
                            price: amount(price),
                        },
                    )
                })
                .collect(),
        )
    }

    fn settings() -> GraduateState {
        GraduateState {
            app: "blog".into(),
            ceiling: amount("20"),
            currency: "EUR".into(),
            fixed_monthly: amount("0"),
            on_ceiling: OnCeiling::Stop,
            budget_id: "b2".into(),
            prices_sha256: prices().prices_sha256().expect("sha"),
            ceiling_alert: None,
        }
    }

    fn progress() -> Progress {
        Progress::start(
            "blog",
            Direction::Up,
            ProjectId::parse(OLD).expect("old"),
            project_id(),
            BillingMode::Own,
            ts("2026-11-02T09:00:00Z"),
        )
    }

    fn state_mut(snapshot: &mut Snapshot) -> &mut KsState {
        match &mut snapshot.state {
            Observed::Ok(StateObject::Present(state)) => state,
            _ => panic!("state"),
        }
    }

    fn paid_view(snapshot: &mut Snapshot) -> &mut PaidView {
        match &mut snapshot.graduate {
            Observed::Ok(GraduateView {
                paid: Some(paid), ..
            }) => paid,
            _ => panic!("paid view"),
        }
    }

    fn moves(snapshot: &mut Snapshot) -> &mut BTreeMap<String, Result<Option<Progress>, String>> {
        match &mut snapshot.graduate {
            Observed::Ok(view) => &mut view.moves,
            _ => panic!("graduate view"),
        }
    }

    fn guard_service_of(project: &str) -> Service {
        let mut service = app_view(&mut clean()).service.clone();
        service.name = ServiceName {
            project: ProjectId::parse(project).expect("project"),
            region: "us-central1".into(),
            service: "zcd-ks-blog".into(),
        };
        service.labels = Labels::new();
        service
    }

    fn cap(output: SpendCapOutput) -> (crate::ports::Budget, Option<SpendCap>) {
        (
            crate::ports::Budget {
                name: BudgetName("billingAccounts/111111-111111-111111/budgets/c1".into()),
                display_name: format!("zcd spend cap {}", project_id()),
                amount: Some(Money {
                    currency_code: "EUR".into(),
                    units: 15,
                    nanos: 0,
                }),
                projects: vec![ProjectNumber(NUMBER)],
                threshold_percents: vec![50, 80, 100],
                credit_types: CreditTypesTreatment::ExcludeAll,
                pubsub_topic: None,
            },
            Some(SpendCap {
                input: SpendCapInput::Configured,
                output,
            }),
        )
    }

    /// `blog` in its paid project, converged: ceiling 20 EUR, guard in the old project, spend
    /// cap 15 EUR, one warm instance at the service level, no kill-switch service here.
    fn paid() -> Snapshot {
        let mut snapshot = clean();
        let graduate = settings();
        if let Observed::Ok(meta) = &mut snapshot.project_meta {
            meta.labels.insert(LABEL_GRADUATE.into(), "blog".into());
            meta.labels
                .extend(Mirrors::from_state(&graduate).expect("mirrors").to_labels());
            meta.labels
                .insert(crate::ks_state::LABEL_KS_LEVEL.into(), "0".into());
        }
        *state_mut(&mut snapshot) = KsState::fresh_graduate(
            HardStop {
                mode: HardStopMode::Off,
                consented_by: None,
                consented_at: None,
                project_id: project_id().to_string(),
            },
            graduate,
        );
        if let Observed::Ok(services) = &mut snapshot.services {
            services.retain(|view| view.service.name.service != KILLSWITCH_SERVICE);
        }
        let app = app_view(&mut snapshot);
        app.service.scaling = ServiceScaling {
            min_instances: 1,
            ..ServiceScaling::default()
        };
        let template = app.template.as_mut().expect("template");
        template.max_instances = Some(10);
        template.memory = Some("512Mi".into());
        if let Observed::Ok(Some(budget)) = &mut snapshot.budget {
            budget.pubsub_topic = Some(format!("projects/{OLD}/topics/zcd-ks-budget-blog"));
            budget.amount = Some(Money {
                currency_code: "EUR".into(),
                units: 20,
                nanos: 0,
            });
        }
        if let Observed::Ok(buckets) = &mut snapshot.buckets {
            for bucket in buckets.iter_mut() {
                if let Some(policy) = &mut bucket.policy {
                    for binding in &mut policy.bindings {
                        binding.members = vec![crate::ports::Principal(format!(
                            "serviceAccount:zcd-ksg-0a1b2c@{OLD}.iam.gserviceaccount.com"
                        ))];
                    }
                }
            }
        }
        snapshot.graduate = Observed::Ok(GraduateView {
            moves: [("blog".to_owned(), Ok(Some(progress())))]
                .into_iter()
                .collect(),
            guards: Vec::new(),
            paid: Some(PaidView {
                app: "blog".into(),
                prices: Observed::Ok(Some(Ok(prices()))),
                spend_cap: Observed::Ok(Some(cap(SpendCapOutput::Configured))),
                guard: Observed::Ok(ExternalGuard {
                    project: ProjectId::parse(OLD).expect("old"),
                    project_labels: Observed::Ok(Labels::new()),
                    service: Some(guard_service_of(OLD)),
                    heartbeat: Observed::Ok(9),
                }),
                cloud_sql: Observed::Ok(None),
            }),
        });
        snapshot
    }

    #[test]
    fn a_converged_paid_project_passes_every_rule() {
        let snapshot = paid();
        for result in evaluate(&snapshot).results {
            match result.rule {
                // Rules of zero-cost projects only, and the heartbeat of a kill switch the
                // project does not run (`guard-down` checks the guard's).
                RuleId::ReadyToGraduate
                | RuleId::BudgetRaised
                | RuleId::Cost
                | RuleId::Heartbeat => {
                    assert_skipped(result.rule, &snapshot);
                }
                rule => assert_eq!(
                    result.outcome,
                    Outcome::Pass,
                    "{rule}: {:?}",
                    result.outcome
                ),
            }
        }
    }

    #[test]
    fn the_paid_apps_scaling_is_not_a_zero_cost_finding() {
        let snapshot = paid();
        for rule in [
            RuleId::MinInstances,
            RuleId::MaxInstances,
            RuleId::KillSwitch,
            RuleId::CpuAlwaysAllocated,
        ] {
            assert_pass(rule, &snapshot);
        }
        // The same service in a zero-cost project: both are errors.
        let mut zero = clean();
        let app = app_view(&mut zero);
        app.service.scaling.min_instances = 1;
        app.template.as_mut().expect("template").max_instances = Some(10);
        assert_findings(RuleId::MinInstances, &zero, 1);
        assert_findings(RuleId::MaxInstances, &zero, 1);
        // A paid project without its graduate label for the service (another service) is not
        // exempt.
        let mut other = paid();
        app_view(&mut other).service.labels = Labels::new();
        assert_findings(RuleId::MinInstances, &other, 1);
    }

    #[test]
    fn graduate_rules_skip_with_perm_in_the_ci_profile() {
        let mut snapshot = paid();
        snapshot.profile = Profile::Ci;
        snapshot.graduate = Observed::Denied("the CI identity has no access".into());
        snapshot.state = Observed::Denied("the CI identity has no access".into());
        snapshot.history = Observed::Denied("the CI identity has no access".into());
        for rule in [
            RuleId::GraduateCeiling,
            RuleId::SpendCapState,
            RuleId::GraduateInvariant,
            RuleId::GraduatePrices,
            RuleId::GraduateSharedBilling,
            RuleId::GuardDown,
            RuleId::GuardAtRisk,
            RuleId::GraduateMirror,
            RuleId::GraduateMaintenance,
            RuleId::CloudSqlDisk,
        ] {
            assert_skipped_perm(rule, &snapshot);
        }
        // What CI can read still runs.
        assert_pass(RuleId::GraduateTemplateAlwaysOn, &snapshot);
    }

    #[test]
    fn graduate_ceiling_warns_at_80_percent_and_errs_at_the_ceiling() {
        let record = |cost: &str| {
            format!(
                "{{\"key\":\"2026-11-01T07:00:00Z/{cost}\",\"interval\":\"2026-11-01T07:00:00Z\",\
                 \"cost\":\"{cost}\",\"budget\":\"20\"}}\n"
            )
            .into_bytes()
        };
        let mut snapshot = paid();
        // About 9 of the month's 30 days passed: 7 EUR spent heads for about 23.
        snapshot.history = Observed::Ok(Some(record("7")));
        let found = assert_findings(RuleId::GraduateCeiling, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Error, "{}", found[0]);
        assert!(
            found[0]
                .message
                .contains("7.00 EUR of the ceiling 20.00 EUR")
        );
        // 5 EUR heads for about 16.5: above 80 %.
        snapshot.history = Observed::Ok(Some(record("5")));
        let found = assert_findings(RuleId::GraduateCeiling, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Warning, "{}", found[0]);
        snapshot.history = Observed::Ok(Some(record("1")));
        assert_pass(RuleId::GraduateCeiling, &snapshot);
        // Fixed costs count for the rest of the month even without traffic.
        state_mut(&mut snapshot)
            .graduate
            .as_mut()
            .expect("graduate")
            .fixed_monthly = amount("25");
        assert_findings(RuleId::GraduateCeiling, &snapshot, 1);
    }

    #[test]
    fn spend_cap_state_by_googles_answer() {
        let mut snapshot = paid();
        assert_pass(RuleId::SpendCapState, &snapshot);
        paid_view(&mut snapshot).spend_cap = Observed::Ok(Some(cap(SpendCapOutput::Enforced)));
        let found = assert_findings(RuleId::SpendCapState, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Error);
        assert!(found[0].fix.contains("--lift-spend-cap"));
        paid_view(&mut snapshot).spend_cap =
            Observed::Ok(Some(cap(SpendCapOutput::AwaitingNextPeriod)));
        let found = assert_findings(RuleId::SpendCapState, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Warning, "lifted this month");
        // The lift was in October (its ack): the cap did not come back on November 1st.
        state_mut(&mut snapshot).ack = Some(crate::ks_state::Ack {
            mode: crate::ks_state::AckMode::Rearm,
            acked_through_interval: Some(ts("2026-10-01T07:00:00Z")),
            tripped_level: crate::ks_state::TripLevel::L50,
            cost_at_ack: BTreeMap::new(),
            budget_amount: None,
            raised_at: None,
        });
        let found = assert_findings(RuleId::SpendCapState, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Error);
        assert!(found[0].message.contains("did not put it back"));
        paid_view(&mut snapshot).spend_cap = Observed::Ok(None);
        assert_findings(RuleId::SpendCapState, &snapshot, 1);
        // `alert` sets no cap.
        let mut alert = paid();
        state_mut(&mut alert)
            .graduate
            .as_mut()
            .expect("graduate")
            .on_ceiling = OnCeiling::Alert;
        paid_view(&mut alert).spend_cap = Observed::Ok(None);
        assert_skipped(RuleId::SpendCapState, &alert);
    }

    #[test]
    fn graduate_invariant_breaks_with_a_bigger_size_and_warns_in_alert_mode() {
        let mut snapshot = paid();
        assert_pass(RuleId::GraduateInvariant, &snapshot);
        // Ten warm 2-vCPU instances: about 127 EUR of idle a month, over the 15 EUR cap.
        let app = app_view(&mut snapshot);
        app.service.scaling.min_instances = 10;
        app.template.as_mut().expect("template").cpu = Some("2".into());
        let found = assert_findings(RuleId::GraduateInvariant, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Error);
        assert!(found[0].message.contains("no longer holds"), "{}", found[0]);
        state_mut(&mut snapshot)
            .graduate
            .as_mut()
            .expect("graduate")
            .on_ceiling = OnCeiling::Alert;
        let found = assert_findings(RuleId::GraduateInvariant, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Warning);
        assert!(found[0].message.contains("alert only"), "{}", found[0]);
    }

    #[test]
    fn graduate_prices_missing_mismatched_or_stale() {
        let mut snapshot = paid();
        assert_pass(RuleId::GraduatePrices, &snapshot);
        paid_view(&mut snapshot).prices = Observed::Ok(None);
        assert_findings(RuleId::GraduatePrices, &snapshot, 1);
        paid_view(&mut snapshot).prices = Observed::Ok(Some(Err("not json".into())));
        assert_findings(RuleId::GraduatePrices, &snapshot, 1);
        let mut other = prices();
        other.fetched_at = ts("2026-09-01T00:00:00Z");
        paid_view(&mut snapshot).prices = Observed::Ok(Some(Ok(other)));
        // Another hash than state and label, and stale.
        let found = assert_findings(RuleId::GraduatePrices, &snapshot, 3);
        assert_eq!(found[2].severity, Severity::Warning);
        assert!(found[2].message.contains("more than 35 days"));
    }

    #[test]
    fn template_always_on_in_the_paid_project() {
        let mut snapshot = paid();
        let app = app_view(&mut snapshot);
        let template = app.template.as_mut().expect("template");
        template.min_instances = Some(1);
        template.cpu_idle = Some(false);
        assert_findings(RuleId::GraduateTemplateAlwaysOn, &snapshot, 2);
        // More kept than [graduate] plans.
        let mut snapshot = paid();
        snapshot.local.manifest = Some(
            crate::manifest::Manifest::from_toml_str(
                "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n\
                 isolated = true\n[run]\nport = 80\n[graduate]\nceiling = 20\nmin_instances = 0\n",
            )
            .expect("manifest"),
        );
        let found = assert_findings(RuleId::GraduateTemplateAlwaysOn, &snapshot, 1);
        assert!(found[0].message.contains("[graduate] plans 0"));
    }

    #[test]
    fn unlink_with_a_database_is_an_error() {
        let mut snapshot = paid();
        state_mut(&mut snapshot)
            .graduate
            .as_mut()
            .expect("graduate")
            .on_ceiling = OnCeiling::Unlink;
        assert_pass(RuleId::GraduateUnlinkDb, &snapshot);
        paid_view(&mut snapshot).cloud_sql = Observed::Ok(Some(sql(Some(1))));
        let found = assert_findings(RuleId::GraduateUnlinkDb, &snapshot, 1);
        assert!(found[0].message.contains("Cloud SQL instance zcd-blog"));
    }

    fn sql(used_gib: Option<u64>) -> SqlInstance {
        SqlInstance {
            name: SqlInstanceName {
                project: project_id(),
                instance: "zcd-blog".into(),
            },
            state: SqlInstanceState::Runnable,
            connection_name: "p:r:zcd-blog".into(),
            database_version: "POSTGRES_17".into(),
            tier: "db-f1-micro".into(),
            disk_kind: SqlDiskKind::Hdd,
            disk_gb: 10,
            disk_used_bytes: used_gib.map(|gib| gib * 1024 * 1024 * 1024),
            service_account_email: "sql@example.iam.gserviceaccount.com".into(),
            deletion_protection: true,
            backups: true,
            storage_auto_resize: false,
        }
    }

    #[test]
    fn cloud_sql_disk_warns_above_80_percent() {
        let mut snapshot = paid();
        paid_view(&mut snapshot).cloud_sql = Observed::Ok(Some(sql(Some(8))));
        assert_pass(RuleId::CloudSqlDisk, &snapshot);
        paid_view(&mut snapshot).cloud_sql = Observed::Ok(Some(sql(Some(9))));
        let found = assert_findings(RuleId::CloudSqlDisk, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Warning);
    }

    #[test]
    fn shared_billing_warns() {
        let mut snapshot = paid();
        let mut shared = progress();
        shared.billing = BillingMode::Shared;
        moves(&mut snapshot).insert("blog".into(), Ok(Some(shared)));
        let found = assert_findings(RuleId::GraduateSharedBilling, &snapshot, 1);
        assert!(found[0].message.contains(OLD));
    }

    #[test]
    fn guard_down_and_at_risk_from_both_sides() {
        // The paid side: no guard, a silent one, a hard stop in its project.
        let mut snapshot = paid();
        if let Observed::Ok(guard) = &mut paid_view(&mut snapshot).guard {
            guard.service = None;
        }
        assert!(
            assert_findings(RuleId::GuardDown, &snapshot, 1)[0]
                .message
                .contains("no guard")
        );
        let mut snapshot = paid();
        if let Observed::Ok(guard) = &mut paid_view(&mut snapshot).guard {
            guard.heartbeat = Observed::Ok(0);
            guard.project_labels =
                Observed::Ok([(LABEL_HARD_STOP.to_owned(), "on".to_owned())].into());
        }
        assert_findings(RuleId::GuardDown, &snapshot, 1);
        assert_findings(RuleId::GuardAtRisk, &snapshot, 1);
        // A guard inside the paid project (its own kill switch): the zero-cost rules cover it.
        let mut inside = paid();
        if let (Observed::Ok(services), Observed::Ok(clean_services)) =
            (&mut inside.services, clean().services)
        {
            services.extend(
                clean_services
                    .into_iter()
                    .filter(|view| view.service.name.service == KILLSWITCH_SERVICE),
            );
        }
        if let Observed::Ok(guard) = &mut paid_view(&mut inside).guard {
            guard.service = None;
        }
        assert_pass(RuleId::GuardDown, &inside);

        // The old project's side: a silent guard; a hard stop that would stop it.
        let mut old = clean();
        let guard = GuardView {
            app: "blog".into(),
            service: guard_service_of(project_id().as_str()).name,
            heartbeat: Observed::Ok(0),
        };
        old.graduate = Observed::Ok(GraduateView {
            guards: vec![guard],
            ..GraduateView::default()
        });
        assert_findings(RuleId::GuardDown, &old, 1);
        assert_pass(RuleId::GuardAtRisk, &old);
        state_mut(&mut old).hard_stop.mode = HardStopMode::On;
        assert_findings(RuleId::GuardAtRisk, &old, 1);
    }

    #[test]
    fn graduate_mirror_against_the_state() {
        let mut snapshot = paid();
        if let Observed::Ok(meta) = &mut snapshot.project_meta {
            meta.labels.insert("zcd-grad-ceiling".into(), "999".into());
        }
        let found = assert_findings(RuleId::GraduateMirror, &snapshot, 1);
        assert!(
            found[0].message.contains("zcd-grad-ceiling is 999"),
            "{}",
            found[0]
        );
        let mut snapshot = paid();
        state_mut(&mut snapshot).graduate = None;
        assert_findings(RuleId::GraduateMirror, &snapshot, 1);
    }

    #[test]
    fn maintenance_outside_its_window_and_the_read_only_databases() {
        // A filter or label without an open window: error.
        let mut snapshot = paid();
        app_view(&mut snapshot)
            .service
            .labels
            .insert(LABEL_MAINTENANCE.into(), MAINTENANCE_ON.into());
        let found = assert_findings(RuleId::GraduateMaintenance, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Error);
        // The same while the window is open: expected.
        let mut open = progress();
        open.maintenance.on = true;
        open.maintenance.since = Some(ts("2026-11-10T08:50:00Z"));
        open.maintenance.planned_secs = Some(600);
        moves(&mut snapshot).insert("blog".into(), Ok(Some(open.clone())));
        assert_pass(RuleId::GraduateMaintenance, &snapshot);
        // On for more than twice the plan.
        open.maintenance.since = Some(ts("2026-11-10T08:30:00Z"));
        moves(&mut snapshot).insert("blog".into(), Ok(Some(open)));
        assert!(
            assert_findings(RuleId::GraduateMaintenance, &snapshot, 1)[0]
                .message
                .contains("more than twice")
        );

        // Read-only databases from the progress object only.
        let db = |which, state| DbReadOnly {
            which,
            state,
            last_probe: Some(ProbeRecord {
                at: ts("2026-11-09T10:00:00Z"),
                ok: true,
                detail: "write refused".into(),
            }),
        };
        let mut moved = progress();
        moved.mark_done(stage_done_id(Stage::Switch));
        moved.maintenance.db = vec![
            db(DbWhich::Old, ReadOnlyState::On),
            db(DbWhich::New, ReadOnlyState::OffPendingDrop),
        ];
        let mut snapshot = paid();
        moves(&mut snapshot).insert("blog".into(), Ok(Some(moved.clone())));
        let found = assert_findings(RuleId::GraduateMaintenance, &snapshot, 2);
        assert!(
            found
                .iter()
                .all(|finding| finding.severity == Severity::Info)
        );
        assert!(
            found[0]
                .message
                .contains("last probe 2026-11-09T10:00:00Z as expected")
        );
        // The new database read-only outside the window: error; after cleanup the pending
        // drop is a warning.
        moved.maintenance.db = vec![
            db(DbWhich::New, ReadOnlyState::On),
            db(DbWhich::Old, ReadOnlyState::OffPendingDrop),
        ];
        moved.mark_done(stage_done_id(Stage::Cleanup));
        moves(&mut snapshot).insert("blog".into(), Ok(Some(moved)));
        let found = assert_findings(RuleId::GraduateMaintenance, &snapshot, 2);
        assert_eq!(found[0].severity, Severity::Error);
        assert_eq!(found[1].severity, Severity::Warning);

        // The page secret without a move under way.
        let mut snapshot = clean();
        if let Observed::Ok(secrets) = &mut snapshot.secrets {
            secrets.push((page_secret(&project_id()), IamPolicy::default()));
        }
        let found = assert_findings(RuleId::GraduateMaintenance, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Warning);
    }

    #[test]
    fn ready_to_graduate_hints_past_half_the_free_tier() {
        let mut snapshot = clean();
        assert_pass(RuleId::ReadyToGraduate, &snapshot);
        snapshot.free_tier_use = Observed::Ok(FreeTierUse {
            vcpu_seconds: 100_000,
            ..FreeTierUse::default()
        });
        let found = assert_findings(RuleId::ReadyToGraduate, &snapshot, 1);
        assert_eq!(found[0].severity, Severity::Info);
        assert!(
            found[0]
                .message
                .contains("55 % of the monthly free vCPU-seconds")
        );
        snapshot.free_tier_use = Observed::Ok(FreeTierUse {
            hosting_bytes_week: 900 * 1024 * 1024,
            ..FreeTierUse::default()
        });
        assert_findings(RuleId::ReadyToGraduate, &snapshot, 1);
        // An info never fails the audit.
        assert!(!evaluate(&snapshot).fails(Severity::Warning));
        assert_skipped(RuleId::ReadyToGraduate, &paid());
    }

    #[test]
    fn the_ceiling_alert_note_is_for_the_current_billing_month_only() {
        let mut state = KsState::fresh_graduate(
            HardStop {
                mode: HardStopMode::Off,
                consented_by: None,
                consented_at: None,
                project_id: project_id().to_string(),
            },
            GraduateState {
                on_ceiling: OnCeiling::Alert,
                ..settings()
            },
        );
        let now = UNIX_EPOCH + Duration::from_secs(crate::audit::fixtures::NOW);
        assert_eq!(ceiling_alert_note(&state, now), None);
        state.graduate.as_mut().expect("graduate").ceiling_alert = Some(CeilingAlert {
            interval: ts("2026-11-01T07:00:00Z"),
            cost: amount("20.5"),
            at: ts("2026-11-09T10:00:00Z"),
        });
        let note = ceiling_alert_note(&state, now).expect("note");
        assert!(note.contains("20.50 EUR of 20.00 EUR"), "{note}");
        state
            .graduate
            .as_mut()
            .expect("graduate")
            .ceiling_alert
            .as_mut()
            .expect("alert")
            .interval = ts("2026-10-01T07:00:00Z");
        assert_eq!(ceiling_alert_note(&state, now), None);
    }
}
