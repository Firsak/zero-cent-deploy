//! `zcd killswitch test|status`.
//!
//! * `test --level 50|100` publishes one synthetic budget message to the project's topic
//!   `zcd-ks-budget`. It is refused at **any** level unless the project carries
//!   `zcd-purpose=test`: even 50 % closes every service, and only a human can open them
//!   again with `zcd revive`. The PreToolUse hook asks before this command runs.
//!   The message looks like the real ones (`killswitch/tests/fixtures/budget_messages/`): data with
//!   `budgetDisplayName`, `alertThresholdExceeded`, `costAmount`, `costIntervalStart` (start of
//!   the current Pacific billing month), `budgetAmount` (the real budget amount),
//!   `budgetAmountType`, `currencyCode`; attributes `billingAccountId`, `budgetId`,
//!   `schemaVersion=1.0` and `zcd_test=1`. `costAmount` = level/100 · budget, on top of the
//!   spend `zcd revive` acknowledged for this interval when a re-arm ack applies; before
//!   publishing, the level the kill switch will compute (mirrored from
//!   `killswitch/zcd_killswitch/reconcile.py`) must equal the requested level, otherwise the
//!   command refuses (a "50 %" test must never be read as 100 % and unlink billing).
//! * `status` only reads: the trip level from the state object (the authority) and its
//!   `zcd-ks-level` mirror (desync → warning), the heartbeat (Cloud Monitoring
//!   `run.googleapis.com/request_count` of `zcd-killswitch` over 26 h; 0 → warning), the
//!   billing link, the hard-stop mode, the budget and `budget-raised`, `rebuilt=true`, an
//!   unfinished revive, and budget messages of the current interval whose `budgetAmount` was
//!   0 or less (the kill switch trips on nothing then).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::killswitch_image::KILLSWITCH_REGION;
use zcd_core::ks_guard::{KILLSWITCH_SERVICE, killswitch_service};
use zcd_core::ks_state::{
    Ack, AckMode, Amount, HardStopMode, KsState, LABEL_FAST_ALERTS, LABEL_KS_DEGRADED,
    LABEL_KS_LEVEL, LABEL_TRIPWIRE, Timestamp, TripLevel, Tripwire, degraded_since, state_object,
};
use zcd_core::ports::{
    BillingAccountId, BillingApi, Budget, BudgetsApi, MonitoringApi, ObjectName, PortError,
    Project, ProjectId, ProjectState, ProjectsApi, PubSubApi, PubSubMessage, RunApi, StateStore,
    TopicName,
};
use zcd_core::reconcile::init::{
    BUDGET_TOPIC, HOST_SHARED, LABEL_HOST, LABEL_PURPOSE, QuotaScope, budget_display_name,
};
use zcd_core::reconcile::revive::{billing_info_own_quota, history};
use zcd_core::redact;
use zcd_gcp::{
    BillingRest, BudgetsRest, MonitoringRest, NetworkPolicy, ProjectsRest, PubSubRest, RunRest,
    StorageRest,
};

use crate::commands::init::{ClientQuota, bootstrap_client};

/// Heartbeat window: budget messages arrive several times a day, so 26 h without a
/// request means the kill switch is not being reached.
pub const HEARTBEAT_WINDOW: Duration = Duration::from_secs(26 * 3600);
/// Within this time after `raised_at` a message may still carry the old budget.
const RAISE_BUDGET_GRACE: i64 = 3600;

/// The ports both subcommands use.
#[derive(Clone, Copy)]
pub struct KsPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub billing: &'a dyn BillingApi,
    pub budgets: &'a dyn BudgetsApi,
    pub objects: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
    pub monitoring: &'a dyn MonitoringApi,
    pub pubsub: &'a dyn PubSubApi,
    pub quota: &'a dyn QuotaScope,
}

/// Owned real adapters.
pub struct KsApis {
    projects: ProjectsRest,
    billing: BillingRest,
    budgets: BudgetsRest,
    storage: StorageRest,
    run: RunRest,
    monitoring: MonitoringRest,
    pubsub: PubSubRest,
    quota: ClientQuota,
}

impl KsApis {
    /// Borrowed view.
    pub fn ports(&self) -> KsPorts<'_> {
        KsPorts {
            projects: &self.projects,
            billing: &self.billing,
            budgets: &self.budgets,
            objects: &self.storage,
            run: &self.run,
            monitoring: &self.monitoring,
            pubsub: &self.pubsub,
            quota: &self.quota,
        }
    }
}

/// Real adapters. The client starts without a quota project (finding the shared host needs
/// none) and bills the zcd project once it is known.
pub fn google_apis(network: NetworkPolicy) -> Result<KsApis, PortError> {
    let (_, client) = bootstrap_client(network)?;
    Ok(KsApis {
        projects: ProjectsRest::new(client.clone()),
        billing: BillingRest::new(client.clone()),
        budgets: BudgetsRest::new(client.clone()),
        storage: StorageRest::new(client.clone()),
        run: RunRest::new(client.clone()),
        monitoring: MonitoringRest::new(client.clone()),
        pubsub: PubSubRest::new(client.clone()),
        quota: ClientQuota(Arc::clone(&client)),
    })
}

// ---------------------------------------------------------------------------------------------
// Project, budget and state
// ---------------------------------------------------------------------------------------------

/// `--project`, else the single shared host (`zcd-host=shared`). Switches the quota project to it.
async fn resolve_project(
    ports: KsPorts<'_>,
    requested: Option<&ProjectId>,
) -> Result<Project, String> {
    ports.quota.bootstrap();
    let project = match requested {
        Some(id) => ports
            .projects
            .get_project(id)
            .await
            .map_err(|err| format!("cannot read project {id}: {err}"))?
            .ok_or_else(|| format!("project {id} does not exist or is not visible to you"))?,
        None => {
            let mut hosts: Vec<Project> = ports
                .projects
                .search_by_label(LABEL_HOST, Some(HOST_SHARED))
                .await
                .map_err(|err| format!("cannot search for the shared host project: {err}"))?
                .into_iter()
                .filter(|p| p.state == ProjectState::Active)
                .collect();
            match hosts.len() {
                0 => {
                    return Err(
                        "no shared zcd host project (zcd-host=shared); pass --project".into(),
                    );
                }
                1 => hosts.remove(0),
                _ => {
                    let ids: Vec<String> = hosts.iter().map(|p| p.id.to_string()).collect();
                    return Err(format!(
                        "several shared zcd host projects: {}; pass --project",
                        ids.join(", ")
                    ));
                }
            }
        }
    };
    ports.quota.use_project(&project.id);
    Ok(project)
}

/// The project's zcd budget on its billing account, if billing is linked.
async fn read_budget(
    ports: KsPorts<'_>,
    project: &ProjectId,
    account: &BillingAccountId,
) -> Result<Option<Budget>, String> {
    let name = budget_display_name(project);
    let mut found: Vec<Budget> = ports
        .budgets
        .list_budgets(account)
        .await
        .map_err(|err| format!("cannot read the budgets of {}: {err}", account.0))?
        .into_iter()
        .filter(|budget| budget.display_name == name)
        .collect();
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found.remove(0))),
        _ => Err(format!("several budgets are named `{name}`; run zcd init")),
    }
}

/// The state object: `Ok(None)` if missing, `Err` text if unreadable or corrupt.
async fn read_state(ports: KsPorts<'_>, project: &Project) -> Result<Option<KsState>, String> {
    let object = state_object(project.number);
    match ports.objects.read(&object).await {
        Ok(None) => Ok(None),
        Ok(Some(stored)) => KsState::parse(&stored.bytes)
            .map(Some)
            .map_err(|err| format!("gs://{}/{} is corrupt: {err}", object.bucket, object.object)),
        Err(err) => Err(format!(
            "cannot read gs://{}/{}: {err}",
            object.bucket, object.object
        )),
    }
}

/// Records of `interval` in the spend history whose budget was 0 or less.
async fn invalid_budget_messages(
    ports: KsPorts<'_>,
    project: &Project,
    interval: &Timestamp,
) -> Result<usize, String> {
    let object = ObjectName {
        bucket: state_object(project.number).bucket,
        object: history::history_object_name(interval),
    };
    match ports.objects.read(&object).await {
        Ok(Some(stored)) => Ok(history::invalid_budget_records(&stored.bytes, interval)),
        Ok(None) => Ok(0),
        Err(err) => Err(format!(
            "cannot read the spend history gs://{}/{}: {err}",
            object.bucket, object.object
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// Money and time helpers
// ---------------------------------------------------------------------------------------------

/// 10¹⁸: [`Amount`] keeps 18 fractional digits.
const SCALE: i128 = 1_000_000_000_000_000_000;

/// Money as an integer number of 10⁻¹⁸ units, converted through `Amount`'s canonical text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Fixed(i128);

impl Fixed {
    fn of(amount: Amount) -> Self {
        let text = amount.to_string();
        let (negative, body) = match text.strip_prefix('-') {
            Some(rest) => (true, rest.to_owned()),
            None => (false, text),
        };
        let (integer, fraction) = body.split_once('.').unwrap_or((&body, ""));
        let integer: i128 = integer.parse().unwrap_or(0);
        let fraction: i128 = if fraction.is_empty() {
            0
        } else {
            format!("{fraction:0<18}").parse().unwrap_or(0)
        };
        let value = integer * SCALE + fraction;
        Self(if negative { -value } else { value })
    }

    /// `self · percent / 100`, rounded up so the threshold is reached.
    fn percent(self, percent: u8) -> Self {
        let product = self.0 * i128::from(percent);
        Self(product.div_euclid(100) + i128::from(product.rem_euclid(100) != 0))
    }

    fn plus(self, other: Self) -> Self {
        Self(self.0 + other.0)
    }

    fn amount(self) -> Amount {
        let sign = if self.0 < 0 { "-" } else { "" };
        let magnitude = self.0.unsigned_abs();
        let one = SCALE.unsigned_abs();
        let (integer, fraction) = (magnitude / one, magnitude % one);
        let text = if fraction == 0 {
            format!("{sign}{integer}")
        } else {
            let digits = format!("{fraction:018}");
            format!("{sign}{integer}.{}", digits.trim_end_matches('0'))
        };
        // The text is canonical by construction; "-0" cannot occur (zero has no sign).
        text.parse().unwrap_or(Amount::ZERO)
    }
}

/// `costIntervalStart` of the billing month that contains `now` (Pacific calendar months), the
/// one function zcd-core and the CLI share (checked against Python's tzdata for 2007–2100).
pub use zcd_core::reconcile::revive::history::interval_start;

/// UTC seconds of a schema timestamp. Every [`Timestamp`] is validated when it is built, so
/// this always answers; the `Option` keeps the callers' `?` style.
fn instant(timestamp: &Timestamp) -> Option<i64> {
    Some(history::instant(timestamp).0)
}

// ---------------------------------------------------------------------------------------------
// `zcd killswitch test`
// ---------------------------------------------------------------------------------------------

/// What a synthetic message says.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Synthetic {
    cost: Fixed,
    budget: Fixed,
    threshold: Fixed,
    interval: Timestamp,
}

/// The level the kill switch computes for a message (a port of
/// `level()` in `killswitch/zcd_killswitch/reconcile.py`). `None` when a timestamp cannot be
/// compared (the command then refuses).
fn predicted_level(msg: &Synthetic, ack: Option<&Ack>, publish: i64) -> Option<u8> {
    let ratio = |spend: Fixed, budget: Fixed| -> u8 {
        if spend >= budget {
            100
        } else if Fixed(spend.0 * 2) >= budget {
            50
        } else {
            0
        }
    };
    // `max(c, threshold·B)` with threshold as a fraction (`self.threshold` is threshold·B).
    let spend = msg.cost.max(msg.threshold);
    if msg.budget.0 <= 0 {
        return Some(0);
    }
    let Some(ack) = ack else {
        return Some(ratio(spend, msg.budget));
    };
    let interval = instant(&msg.interval)?;
    let costs: Vec<(i64, Fixed)> = ack
        .cost_at_ack
        .iter()
        .map(|(key, cost)| Some((instant(key)?, Fixed::of(*cost))))
        .collect::<Option<_>>()?;
    let earliest = costs.iter().map(|(at, _)| *at).min();
    let acked_cost = costs
        .iter()
        .find(|(at, _)| *at == interval)
        .map(|(_, c)| *c);
    let acked = match &ack.acked_through_interval {
        Some(through) => interval <= instant(through)?,
        None => false,
    };
    match ack.mode {
        AckMode::RaiseBudget => {
            if acked {
                if earliest.is_some_and(|first| interval < first) {
                    return Some(0);
                }
                if acked_cost.is_some_and(|cost| msg.cost <= cost) {
                    return Some(0);
                }
            }
            let mut budget = msg.budget;
            if let (Some(raised_at), Some(amount)) = (&ack.raised_at, ack.budget_amount)
                && publish <= instant(raised_at)? + RAISE_BUDGET_GRACE
            {
                budget = budget.max(Fixed::of(amount));
            }
            Some(ratio(spend, budget))
        }
        AckMode::Rearm => {
            if !acked {
                return Some(ratio(spend, msg.budget));
            }
            if let Some(acked_cost) = acked_cost {
                let half = acked_cost.plus(msg.budget.percent(50));
                let full = acked_cost.plus(msg.budget);
                return Some(match ack.tripped_level {
                    TripLevel::L100 if msg.cost >= full => 100,
                    TripLevel::L100 if msg.cost >= half => 50,
                    TripLevel::L100 => 0,
                    TripLevel::L50 if spend >= msg.budget => 100,
                    TripLevel::L50 if msg.cost >= half => 50,
                    TripLevel::L50 => 0,
                    TripLevel::L0 => ratio(spend, msg.budget),
                });
            }
            if earliest.is_some_and(|first| interval < first) {
                return Some(0);
            }
            Some(ratio(spend, msg.budget))
        }
    }
}

/// The message for `level`: `costAmount` = level/100 · B, on top of the acknowledged spend of
/// this interval when a re-arm ack applies to it.
fn synthetic(level: TripLevel, budget: Fixed, ack: Option<&Ack>, interval: Timestamp) -> Synthetic {
    let share = budget.percent(level.as_u8());
    let base = ack
        .filter(|ack| ack.mode == AckMode::Rearm)
        .and_then(|ack| {
            let through = instant(ack.acked_through_interval.as_ref()?)?;
            let at = instant(&interval)?;
            if at > through {
                return None;
            }
            ack.cost_at_ack
                .iter()
                .find(|(key, _)| instant(key) == Some(at))
                .map(|(_, cost)| Fixed::of(*cost))
        })
        .unwrap_or(Fixed(0));
    Synthetic {
        cost: base.plus(share),
        budget,
        threshold: share,
        interval,
    }
}

/// Data of the message, keys in the order of the real ones.
fn message_data(msg: &Synthetic, display_name: &str, currency: &str, level: TripLevel) -> String {
    let quote = |text: &str| serde_json::Value::String(text.to_owned()).to_string();
    let threshold = match level {
        TripLevel::L100 => "1",
        _ => "0.5",
    };
    format!(
        "{{\"budgetDisplayName\":{},\"alertThresholdExceeded\":{threshold},\"costAmount\":{},\
         \"costIntervalStart\":{},\"budgetAmount\":{},\"budgetAmountType\":\"SPECIFIED_AMOUNT\",\
         \"currencyCode\":{}}}",
        quote(display_name),
        msg.cost.amount(),
        quote(msg.interval.as_str()),
        msg.budget.amount(),
        quote(currency)
    )
}

/// Why `killswitch test` refuses a project.
fn not_a_test_project(project: &ProjectId) -> String {
    format!(
        "refusing: project {project} has no label {LABEL_PURPOSE}=test. `zcd killswitch test` \
         publishes a fake budget alert, and the kill switch acts on it like on a real one: at \
         50 % it closes every service of the project (live sites go dark), at 100 % it may also \
         unlink billing. Only a human can open them again (`zcd revive`). So any level is \
         allowed only in test projects."
    )
}

/// `zcd killswitch test --level <level> [--project]`.
pub async fn test(
    ports: KsPorts<'_>,
    requested: Option<&ProjectId>,
    level: TripLevel,
    now: SystemTime,
) -> Result<String, String> {
    if level == TripLevel::L0 {
        return Err("--level must be 50 or 100".into());
    }
    let project = resolve_project(ports, requested).await?;
    let id = &project.id;
    if project.labels.get(LABEL_PURPOSE).map(String::as_str) != Some("test") {
        return Err(not_a_test_project(id));
    }
    let info = ports
        .billing
        .billing_info(id)
        .await
        .map_err(|err| format!("cannot read the billing of {id}: {err}"))?;
    let account = match (&info.account, info.enabled) {
        (Some(account), true) => account.clone(),
        _ => {
            return Err(format!(
                "billing of {id} is not linked: the budget cannot be read. Run `zcd revive \
                 --project {id}` (it links billing again) or `zcd init`."
            ));
        }
    };
    let budget = read_budget(ports, id, &account)
        .await?
        .ok_or_else(|| format!("{id} has no zcd budget; run `zcd init --project {id}`"))?;
    let money = budget
        .amount
        .clone()
        .ok_or_else(|| format!("budget {} has no fixed amount; run zcd init", budget.name.0))?;
    let state = match read_state(ports, &project).await? {
        Some(state) => state,
        None => {
            return Err(format!(
                "{id} has no kill-switch state object; run `zcd init --project {id}`"
            ));
        }
    };
    let interval = interval_start(now);
    let ack = state.ack.as_ref();
    let msg = synthetic(level, Fixed::of(Amount::from_money(&money)), ack, interval);
    let publish = now.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
    });
    let predicted = predicted_level(&msg, ack, publish);
    if predicted != Some(level.as_u8()) {
        return Err(format!(
            "refusing: the kill switch would read a message with costAmount {} of budgetAmount \
             {} as level {}, not {} ({}). Wait for the next billing month or test the other \
             level.",
            msg.cost.amount(),
            msg.budget.amount(),
            predicted.map_or_else(|| "unknown".to_owned(), |l| l.to_string()),
            level.as_u8(),
            ack.map_or_else(
                || "no revive ack".to_owned(),
                |a| format!(
                    "revive ack: mode {}, tripped level {}, acknowledged spend {}",
                    match a.mode {
                        AckMode::Rearm => "rearm",
                        AckMode::RaiseBudget => "raise_budget",
                    },
                    a.tripped_level.as_u8(),
                    a.cost_at_ack
                        .iter()
                        .map(|(at, cost)| format!("{cost} at {at}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            )
        ));
    }
    let data = message_data(&msg, &budget.display_name, &money.currency_code, level);
    let budget_id = budget
        .name
        .0
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    let message = PubSubMessage {
        data: data.into_bytes(),
        attributes: [
            ("billingAccountId".to_owned(), account.0.clone()),
            ("budgetId".to_owned(), budget_id),
            ("schemaVersion".to_owned(), "1.0".to_owned()),
            ("zcd_test".to_owned(), "1".to_owned()),
        ]
        .into(),
    };
    let topic = TopicName {
        project: id.clone(),
        topic: BUDGET_TOPIC.to_owned(),
    };
    let message_id = ports
        .pubsub
        .publish(&topic, &message)
        .await
        .map_err(|err| format!("cannot publish to {}: {err}", topic.resource()))?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "published fake budget alert {message_id} to {}:",
        topic.resource()
    );
    let _ = writeln!(
        out,
        "  level {} %: costAmount {} of budgetAmount {} {} (alertThresholdExceeded {}), interval \
         {}, attribute zcd_test=1",
        level.as_u8(),
        msg.cost.amount(),
        msg.budget.amount(),
        money.currency_code,
        if level == TripLevel::L100 { "1" } else { "0.5" },
        msg.interval
    );
    if state.trip_level >= level {
        let _ = writeln!(
            out,
            "  the kill switch is already at level {}: this message only repeats the enforcement",
            state.trip_level.as_u8()
        );
    }
    if level == TripLevel::L100 {
        let _ = writeln!(
            out,
            "  hard stop is {}: {}",
            state.hard_stop.mode.label(),
            match state.hard_stop.mode {
                HardStopMode::On => "after closing services the kill switch unlinks billing",
                HardStopMode::Off => "the kill switch closes services but keeps billing linked",
            }
        );
    }
    let _ = writeln!(
        out,
        "watch it: zcd killswitch status --project {id}\nopen everything again: zcd revive \
         --project {id}"
    );
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// `zcd killswitch status`
// ---------------------------------------------------------------------------------------------

/// `zcd killswitch status [--project]`: read-only.
pub async fn status(ports: KsPorts<'_>, requested: Option<&ProjectId>) -> Result<String, String> {
    let project = resolve_project(ports, requested).await?;
    let id = &project.id;
    let mut out = String::new();
    let mut warnings: Vec<String> = Vec::new();
    let kind = if project.labels.get(LABEL_PURPOSE).map(String::as_str) == Some("test") {
        "test project"
    } else {
        project
            .labels
            .get(LABEL_HOST)
            .map_or("zcd project", |host| match host.as_str() {
                HOST_SHARED => "shared host",
                _ => "isolated app project",
            })
    };
    let _ = writeln!(out, "zcd killswitch status: project {id} ({kind})");

    // Level: the state object is the authority, the label only mirrors it.
    let state = match read_state(ports, &project).await {
        Ok(state) => state,
        Err(err) => {
            warnings.push(err);
            None
        }
    };
    let service = ports
        .run
        .get_service(&killswitch_service(id))
        .await
        .map_err(|err| format!("cannot read the kill-switch service: {err}"))?;
    let mirror = service
        .as_ref()
        .map(|service| service.labels.get(LABEL_KS_LEVEL).cloned());
    let degraded = service
        .as_ref()
        .and_then(|service| service.labels.get(LABEL_KS_DEGRADED).cloned());
    match &state {
        Some(state) => {
            // At level 0 the time is of an earlier trip, already revived.
            let when = if state.trip_level.as_u8() == 0 {
                "not tripped now; last tripped"
            } else {
                "tripped"
            };
            let tripped = match (&state.tripped_at, &state.trip_interval) {
                (Some(at), Some(interval)) => format!(" ({when} {at}, interval {interval})"),
                (Some(at), None) => format!(" ({when} {at})"),
                _ => String::new(),
            };
            let object = state_object(project.number);
            let _ = writeln!(
                out,
                "level: {}{tripped}  [gs://{}/{}]",
                state.trip_level.as_u8(),
                object.bucket,
                object.object
            );
            if let Some(trip) = state.tripwire_trip() {
                let estimate = match (&trip.rate, &trip.threshold) {
                    (Some(rate), Some(threshold)) => {
                        format!(" (estimate {rate} per hour, threshold {threshold})")
                    }
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "tripped by: {} at {}: {}{estimate}",
                    trip.source.describe(),
                    trip.at,
                    trip.detail
                );
            }
        }
        None => {
            let _ = writeln!(out, "level: unknown (no readable state object)");
        }
    }
    match &mirror {
        None => {
            let _ = writeln!(
                out,
                "mirror {LABEL_KS_LEVEL}: no service {KILLSWITCH_SERVICE}"
            );
            warnings.push(format!(
                "the kill-switch service {KILLSWITCH_SERVICE} does not exist in \
                 {KILLSWITCH_REGION}; run `zcd init --project {id}`"
            ));
        }
        Some(label) => {
            let shown = label.as_deref().unwrap_or("<missing>");
            let _ = writeln!(out, "mirror {LABEL_KS_LEVEL}: {shown}");
            if let Some(since) = &degraded {
                let at = degraded_since(since).map_or_else(|| since.clone(), |at| at.to_string());
                let _ = writeln!(out, "degraded: since {at}");
                warnings.push(match &state {
                    Some(state) if state.trip_level > TripLevel::L0 => format!(
                        "degraded: the kill switch could not write its state for a while (since \
                         {at}); the state records the trip now. `zcd revive --project {id}` \
                         reopens everything and removes the {LABEL_KS_DEGRADED} label"
                    ),
                    _ => format!(
                        "degraded: the kill switch closed the project at {shown}% at {at} without \
                         recording it: its state object refused writes, so the state may not show \
                         the trip, and billing is not unlinked while it refuses them. `zcd audit \
                         --project {id}` (rule \
                         state-bucket) says why; fix that, run `zcd init --project {id}`, then \
                         `zcd doctor --repair-state --project {id}` and `zcd revive --project {id}`"
                    ),
                });
            } else if let Some(state) = &state
                && label.as_deref() != Some(state.trip_level.label())
            {
                warnings.push(format!(
                    "desync: the {LABEL_KS_LEVEL} mirror says {shown} but the state says {}. CI \
                     reads the mirror; the kill switch rewrites it with its next \
                     message, `zcd init` restores a missing one",
                    state.trip_level.as_u8()
                ));
            }
        }
    }

    // Heartbeat.
    match ports
        .monitoring
        .run_success_count(&killswitch_service(id), HEARTBEAT_WINDOW)
        .await
    {
        Ok(0) => {
            let _ = writeln!(out, "heartbeat: 0 requests answered 2xx in the last 26 h");
            warnings.push(
                "silent: the kill switch answered no request with success in 26 h. Budget alerts \
                 arrive several times a day, so the push subscription or the service may be \
                 broken, or it fails on every message. The budget e-mail is the fallback; check \
                 `zcd init` and the service logs"
                    .to_owned(),
            );
        }
        Ok(count) => {
            let _ = writeln!(
                out,
                "heartbeat: {count} request(s) answered 2xx in the last 26 h"
            );
        }
        Err(err) => {
            let _ = writeln!(out, "heartbeat: unknown");
            warnings.push(format!(
                "cannot read the heartbeat from Cloud Monitoring: {err}"
            ));
        }
    }

    // Billing link: read with the project as quota project, else without one (after a hard stop
    // the project cannot pay for the read); the reads after it go out with the project again.
    let info = billing_info_own_quota(ports.billing, ports.quota, id).await;
    ports.quota.use_project(id);
    let info = info.map_err(|err| format!("cannot read the billing of {id}: {err}"))?;
    let account = match (&info.account, info.enabled) {
        (Some(account), true) => {
            let _ = writeln!(
                out,
                "billing: linked to {} (enabled)",
                redact::billing_account(&account.0)
            );
            Some(account.clone())
        }
        (account, _) => {
            let _ = writeln!(
                out,
                "billing: NOT linked{}",
                account
                    .as_ref()
                    .map(|a| format!(" (account {}, disabled)", redact::billing_account(&a.0)))
                    .unwrap_or_default()
            );
            warnings.push(format!(
                "billing of {id} is not linked: every service is stopped. `zcd revive --project \
                 {id}` links it again"
            ));
            None
        }
    };

    // Hard stop (the state object is the authority).
    if let Some(state) = &state {
        let consent = match (&state.hard_stop.consented_by, &state.hard_stop.consented_at) {
            (Some(by), Some(at)) => format!(" (consent by {} at {at})", redact::email(by)),
            _ => String::new(),
        };
        let _ = writeln!(out, "hard stop: {}{consent}", state.hard_stop.mode.label());
    }

    // Budget and budget-raised.
    let budget = match &account {
        Some(account) => match read_budget(ports, id, account).await {
            Ok(budget) => budget,
            Err(err) => {
                warnings.push(err);
                None
            }
        },
        None => None,
    };
    let amount = budget.as_ref().and_then(|b| b.amount.clone());
    match (&budget, &amount) {
        (Some(budget), Some(money)) => {
            let _ = writeln!(
                out,
                "budget: {} {} ({})",
                Amount::from_money(money),
                money.currency_code,
                budget.display_name
            );
        }
        (Some(budget), None) => {
            let _ = writeln!(out, "budget: last period's spend ({})", budget.display_name);
        }
        (None, _) if account.is_some() => {
            let _ = writeln!(out, "budget: none");
            warnings.push(format!(
                "{id} has no zcd budget, so no alert reaches the kill switch; run `zcd init`"
            ));
        }
        (None, _) => {}
    }

    // Traffic tripwire (the state object is the authority, the labels mirror it).
    if let Some(state) = &state {
        let percent = state.tripwire_percent();
        let budget_amount = amount.as_ref().map_or(Amount::ONE, Amount::from_money);
        let fast = if state.fast_alerts() {
            "on (alert policy; paid once Google charges for alerting)"
        } else {
            "off"
        };
        match Tripwire::threshold(percent, budget_amount) {
            Some(threshold) => {
                let _ = writeln!(
                    out,
                    "traffic tripwire: {percent} % of the budget per hour (trips at {threshold} \
                     or more per hour); fast alerts {fast}"
                );
            }
            None => {
                let _ = writeln!(out, "traffic tripwire: off; fast alerts {fast}");
                warnings.push(format!(
                    "the traffic tripwire is off: only the budget, whose data lags 10-12 hours \
                     behind the spend, can trip the kill switch. `zcd init --project {id} \
                     --tripwire 10` turns it on"
                ));
            }
        }
        let mirrors = [
            (LABEL_TRIPWIRE, Tripwire::label(percent)),
            (
                LABEL_FAST_ALERTS,
                if state.fast_alerts() { "on" } else { "off" }.to_owned(),
            ),
        ];
        for (key, wanted) in mirrors {
            let shown = project.labels.get(key).map_or("<missing>", String::as_str);
            if shown != wanted {
                warnings.push(format!(
                    "desync: the {key} mirror says {shown} but the state says {wanted}; `zcd \
                     init --project {id}` restores it"
                ));
            }
        }
    }
    let ack = state.as_ref().and_then(|s| s.ack.as_ref());
    let raised_mode = ack.is_some_and(|a| a.mode == AckMode::RaiseBudget);
    let raised_amount = amount
        .as_ref()
        .is_some_and(|money| Amount::from_money(money) > Amount::ONE);
    if raised_mode || raised_amount {
        let shown = amount.as_ref().map_or_else(
            || {
                ack.and_then(|a| a.budget_amount)
                    .map_or_else(|| "?".to_owned(), |a| a.to_string())
            },
            |money| format!("{} {}", Amount::from_money(money), money.currency_code),
        );
        let raised_at = ack
            .and_then(|a| a.raised_at.as_ref())
            .map_or("unknown", Timestamp::as_str);
        let _ = writeln!(out, "budget-raised: amount {shown}, raised_at {raised_at}");
        warnings.push(format!(
            "budget-raised: the budget is {shown} instead of 1 (raised_at {raised_at}); {}",
            zcd_core::reconcile::revive::raised_budget_stays(id.as_str())
        ));
    }
    if let Some(state) = &state {
        if state.rebuilt {
            warnings.push(
                "rebuilt: the kill switch rebuilt its state from mirror labels; deploys refuse \
                 with exit 21 until `zcd doctor --repair-state` (with the plugin, Claude Code asks first)"
                    .to_owned(),
            );
        }
        if state.restore_pending.is_some() {
            warnings.push(format!(
                "a revive did not finish; run `zcd revive --resume --project {id}`"
            ));
        }
        if let Some(interval) = &state.last_interval_seen {
            match invalid_budget_messages(ports, &project, interval).await {
                Ok(0) => {}
                Ok(count) => warnings.push(format!(
                    "invalid budget: {count} budget message(s) of interval {interval} carried \
                     budgetAmount 0 or less; the kill switch cannot compute thresholds from them \
                     and closes nothing. Check the budget amount; `zcd init` sets it to 1"
                )),
                Err(err) => warnings.push(err),
            }
        }
    }
    if warnings.is_empty() {
        let _ = writeln!(out, "\nno warnings");
    } else {
        let _ = writeln!(out, "\n{} warning(s):", warnings.len());
        for warning in &warnings {
            let _ = writeln!(out, "  - {warning}");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use zcd_core::ks_state::{HardStop, Intent, IntentStatus, PriorIngress};
    use zcd_core::ports::{
        BillingAccount, BillingInfo, BudgetName, CreditTypesTreatment, Ingress, Labels, Money,
        ProjectNumber, ProjectState, Service,
    };
    use zcd_core::reconcile::init::FixedQuota;
    use zcd_testkit::{
        FakeBilling, FakeBudgets, FakeMonitoring, FakeProjects, FakePubSub, FakeRun,
        FakeStateStore, PubSubCall, block_on,
    };

    use super::*;

    const ACCOUNT: &str = "000000-000000-000000";
    const NUMBER: u64 = 123_456_789_012;
    /// 2026-11-10T09:00:00Z.
    const NOW: u64 = 1_794_301_200;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn project_id() -> ProjectId {
        ProjectId::parse("zcd-ks-test-5e6f70").expect("project")
    }

    struct World {
        projects: FakeProjects,
        billing: FakeBilling,
        budgets: FakeBudgets,
        objects: FakeStateStore,
        run: FakeRun,
        monitoring: FakeMonitoring,
        pubsub: FakePubSub,
    }

    impl World {
        fn ports(&self) -> KsPorts<'_> {
            KsPorts {
                projects: &self.projects,
                billing: &self.billing,
                budgets: &self.budgets,
                objects: &self.objects,
                run: &self.run,
                monitoring: &self.monitoring,
                pubsub: &self.pubsub,
                quota: &FixedQuota,
            }
        }

        fn put_state(&self, state: &KsState) {
            self.objects.put(
                &state_object(ProjectNumber(NUMBER)),
                &state.to_canonical_bytes().expect("encode"),
            );
        }

        fn set_mirror(&self, level: &str) {
            let mut service = self
                .run
                .service(&killswitch_service(&project_id()))
                .expect("service");
            service
                .labels
                .insert(LABEL_KS_LEVEL.to_owned(), level.to_owned());
            self.run.insert_service(service);
        }

        fn published(&self) -> Vec<PubSubMessage> {
            self.pubsub
                .calls()
                .into_iter()
                .filter_map(|call| match call {
                    PubSubCall::Publish { message, .. } => Some(message),
                    _ => None,
                })
                .collect()
        }
    }

    fn hard_stop(mode: HardStopMode) -> HardStop {
        HardStop {
            mode,
            consented_by: (mode == HardStopMode::On).then(|| "owner@example.com".to_owned()),
            consented_at: (mode == HardStopMode::On)
                .then(|| Timestamp::parse("2026-11-07T10:00:00Z").expect("ts")),
            project_id: project_id().to_string(),
        }
    }

    fn fresh_state() -> KsState {
        KsState::fresh(hard_stop(HardStopMode::Off))
    }

    fn tripped_state(level: TripLevel) -> KsState {
        let mut state = fresh_state();
        state.trip_level = level;
        state.tripped_at = Some(Timestamp::parse("2026-11-10T08:40:00Z").expect("ts"));
        state.trip_interval = Some(Timestamp::parse("2026-11-01T07:00:00Z").expect("ts"));
        state.trip_key = Some(format!("2026-11-01T07:00:00Z/{}", level.as_u8()));
        state.last_interval_seen = state.trip_interval.clone();
        state.intent = Some(Intent {
            billing_account: None,
            services: BTreeMap::from([("blog".to_owned(), PriorIngress::All)]),
            sites: BTreeMap::new(),
            vms: BTreeSet::new(),
            status: IntentStatus::Acting,
            unlink_requested_at: None,
            scaling: Default::default(),
            alerted: Default::default(),
        });
        state
    }

    /// A converged test project: billing linked, 1 EUR budget, fresh state, kill switch at 0,
    /// 7 requests in 26 h.
    fn world(labels: &[(&str, &str)], budget_units: i64) -> World {
        let id = project_id();
        let world = World {
            projects: FakeProjects::new().with_project(Project {
                id: id.clone(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd ks test".into(),
                // `zcd init` mirrors the default tripwire settings on every project.
                labels: [("zcd-tripwire", "10"), ("zcd-fast-alerts", "off")]
                    .iter()
                    .chain(labels)
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            }),
            billing: FakeBilling::new()
                .with_account(BillingAccount {
                    id: BillingAccountId(ACCOUNT.into()),
                    display_name: "My Billing Account".into(),
                    open: true,
                    currency_code: "EUR".into(),
                })
                .with_link(BillingInfo {
                    project: id.clone(),
                    account: Some(BillingAccountId(ACCOUNT.into())),
                    enabled: true,
                }),
            budgets: FakeBudgets::new().with_budget(
                BillingAccountId(ACCOUNT.into()),
                Budget {
                    name: BudgetName(format!(
                        "billingAccounts/{ACCOUNT}/budgets/00000000-0000-0000-0000-000000000001"
                    )),
                    display_name: budget_display_name(&id),
                    amount: Some(Money {
                        currency_code: "EUR".into(),
                        units: budget_units,
                        nanos: 0,
                    }),
                    projects: vec![ProjectNumber(NUMBER)],
                    threshold_percents: vec![50, 100],
                    credit_types: CreditTypesTreatment::IncludeAll,
                    pubsub_topic: Some(format!("projects/{id}/topics/zcd-ks-budget")),
                },
            ),
            objects: FakeStateStore::new(),
            run: FakeRun::new().with_service(Service {
                name: killswitch_service(&id),
                ingress: Ingress::Internal,
                labels: Labels::from([(LABEL_KS_LEVEL.to_owned(), "0".to_owned())]),
                uri: Some("https://zcd-killswitch-abc-uc.a.run.app".into()),
                latest_ready_revision: Some("zcd-killswitch-00001".into()),
                scaling: Default::default(),
                traffic: Vec::new(),
                image: Some("us-central1-docker.pkg.dev/p/zcd-system/killswitch:src-1".into()),
                sidecars: Vec::new(),
                unexpected_containers: Vec::new(),
            }),
            monitoring: FakeMonitoring::new(),
            pubsub: FakePubSub::new(),
        };
        world.put_state(&fresh_state());
        world
            .monitoring
            .set_request_count(&killswitch_service(&id), 7);
        block_on(world.pubsub.create_topic(
            &TopicName {
                project: id,
                topic: BUDGET_TOPIC.into(),
            },
            &Labels::new(),
        ))
        .expect("topic");
        world.pubsub.clear_calls();
        world
    }

    fn test_world() -> World {
        world(&[("zcd-purpose", "test"), ("zcd-host", "shared")], 1)
    }

    fn data(message: &PubSubMessage) -> serde_json::Value {
        serde_json::from_slice(&message.data).expect("data is JSON")
    }

    #[test]
    fn interval_start_is_the_pacific_month_start() {
        let cases = [
            ("2026-11-10T09:00:00Z", "2026-11-01T07:00:00Z"),
            // Before 07:00 UTC on the 1st it is still October in California.
            ("2026-11-01T06:59:59Z", "2026-10-01T07:00:00Z"),
            ("2026-12-01T07:59:59Z", "2026-11-01T07:00:00Z"),
            ("2026-12-01T08:00:00Z", "2026-12-01T08:00:00Z"),
            ("2027-01-15T00:00:00Z", "2027-01-01T08:00:00Z"),
            ("2027-01-01T03:00:00Z", "2026-12-01T08:00:00Z"),
            ("2027-04-01T07:00:00Z", "2027-04-01T07:00:00Z"),
            ("2027-03-20T12:00:00Z", "2027-03-01T08:00:00Z"),
        ];
        for (now, want) in cases {
            let now = Timestamp::parse(now).expect("ts");
            let seconds = instant(&now).expect("instant");
            let got = interval_start(at(u64::try_from(seconds).expect("positive")));
            assert_eq!(got.as_str(), want, "{now}");
        }
    }

    #[test]
    fn fixed_point_round_trips_and_rounds_up() {
        for text in ["0", "1", "0.5", "1.05", "0.000000001", "12.345"] {
            let amount: Amount = text.parse().expect("amount");
            assert_eq!(Fixed::of(amount).amount(), amount, "{text}");
        }
        let one: Amount = "1".parse().expect("one");
        assert_eq!(Fixed::of(one).percent(50).amount().to_string(), "0.5");
        let odd: Amount = "0.000000000000000003".parse().expect("odd");
        assert_eq!(
            Fixed::of(odd).percent(50).amount().to_string(),
            "0.000000000000000002",
            "rounded up so the threshold is reached"
        );
    }

    #[test]
    fn test_publishes_an_s8_shaped_message_in_a_test_project() {
        let world = test_world();
        let out = block_on(test(world.ports(), None, TripLevel::L50, at(NOW))).expect("published");
        insta::assert_snapshot!("killswitch_test_published", out);
        let published = world.published();
        assert_eq!(published.len(), 1);
        let message = &published[0];
        assert_eq!(
            data(message),
            serde_json::json!({
                "budgetDisplayName": "zcd budget zcd-ks-test-5e6f70",
                "alertThresholdExceeded": 0.5,
                "costAmount": 0.5,
                "costIntervalStart": "2026-11-01T07:00:00Z",
                "budgetAmount": 1,
                "budgetAmountType": "SPECIFIED_AMOUNT",
                "currencyCode": "EUR",
            })
        );
        assert_eq!(
            message.attributes,
            BTreeMap::from([
                ("billingAccountId".to_owned(), ACCOUNT.to_owned()),
                (
                    "budgetId".to_owned(),
                    "00000000-0000-0000-0000-000000000001".to_owned()
                ),
                ("schemaVersion".to_owned(), "1.0".to_owned()),
                ("zcd_test".to_owned(), "1".to_owned()),
            ])
        );
        // The data keys appear in the order of the real messages.
        let text = String::from_utf8(message.data.clone()).expect("utf-8");
        assert!(
            text.starts_with("{\"budgetDisplayName\":\"zcd budget zcd-ks-test-5e6f70\",\"alertThresholdExceeded\":0.5,\"costAmount\":0.5,"),
            "{text}"
        );

        let full = block_on(test(world.ports(), None, TripLevel::L100, at(NOW))).expect("100");
        assert!(full.contains("hard stop is off"), "{full}");
        let last = world.published().pop().expect("second message");
        assert_eq!(data(&last)["costAmount"], serde_json::json!(1));
        assert_eq!(data(&last)["alertThresholdExceeded"], serde_json::json!(1));
    }

    #[test]
    fn test_is_refused_at_any_level_outside_test_projects() {
        let world = world(&[("zcd-host", "shared")], 1);
        for level in [TripLevel::L50, TripLevel::L100] {
            let err = block_on(test(world.ports(), Some(&project_id()), level, at(NOW)))
                .expect_err("not a test project");
            assert!(err.contains("zcd-purpose=test"), "{err}");
            assert!(err.contains("even") || err.contains("at 50 %"), "{err}");
        }
        assert!(world.published().is_empty(), "nothing published");
        assert_eq!(
            block_on(test(world.ports(), None, TripLevel::L50, at(NOW))).expect_err("shared host"),
            not_a_test_project(&project_id())
        );
    }

    #[test]
    fn test_adds_the_acknowledged_spend_and_never_escalates() {
        let world = test_world();
        let mut state = fresh_state();
        state.last_interval_seen = Some(Timestamp::parse("2026-11-01T07:00:00Z").expect("ts"));
        state.ack = Some(Ack {
            mode: AckMode::Rearm,
            acked_through_interval: state.last_interval_seen.clone(),
            tripped_level: TripLevel::L100,
            cost_at_ack: BTreeMap::from([(
                Timestamp::parse("2026-11-01T07:00:00Z").expect("ts"),
                "0.25".parse().expect("amount"),
            )]),
            budget_amount: None,
            raised_at: None,
        });
        world.put_state(&state);
        block_on(test(world.ports(), None, TripLevel::L50, at(NOW))).expect("relative");
        let message = world.published().pop().expect("published");
        assert_eq!(data(&message)["costAmount"], serde_json::json!(0.75));

        // After a 50 % revive the 100 % threshold stays absolute: a "50 %" message on top of an
        // acknowledged 0.5 would be read as 100 % (and could unlink billing). Refused.
        if let Some(ack) = &mut state.ack {
            ack.tripped_level = TripLevel::L50;
            ack.cost_at_ack = BTreeMap::from([(
                Timestamp::parse("2026-11-01T07:00:00Z").expect("ts"),
                "0.5".parse().expect("amount"),
            )]);
        }
        world.put_state(&state);
        let before = world.published().len();
        let err =
            block_on(test(world.ports(), None, TripLevel::L50, at(NOW))).expect_err("escalation");
        assert!(err.contains("as level 100, not 50"), "{err}");
        assert!(
            err.contains("tripped level 50, acknowledged spend 0.5 at"),
            "{err}"
        );
        assert_eq!(world.published().len(), before);
    }

    #[test]
    fn predicted_levels_follow_the_python_rules() {
        let ts = |text: &str| Timestamp::parse(text).expect("ts");
        let fixed = |text: &str| Fixed::of(text.parse().expect("amount"));
        let msg = |cost: &str, threshold: &str| Synthetic {
            cost: fixed(cost),
            budget: fixed("1"),
            threshold: fixed(threshold),
            interval: ts("2026-11-01T07:00:00Z"),
        };
        let publish = instant(&ts("2026-11-10T09:00:00Z")).expect("instant");
        assert_eq!(predicted_level(&msg("0.5", "0.5"), None, publish), Some(50));
        assert_eq!(predicted_level(&msg("0.2", "1"), None, publish), Some(100));
        assert_eq!(predicted_level(&msg("0.4", "0"), None, publish), Some(0));
        // raise_budget within the grace hour uses the larger budget.
        let raised = Ack {
            mode: AckMode::RaiseBudget,
            acked_through_interval: Some(ts("2026-11-01T07:00:00Z")),
            tripped_level: TripLevel::L50,
            cost_at_ack: BTreeMap::from([(ts("2026-11-01T07:00:00Z"), "0.5".parse().expect("a"))]),
            budget_amount: Some("3".parse().expect("a")),
            raised_at: Some(ts("2026-11-10T08:30:00Z")),
        };
        assert_eq!(
            predicted_level(&msg("1", "0"), Some(&raised), publish),
            Some(0)
        );
        assert_eq!(
            predicted_level(&msg("0.5", "0"), Some(&raised), publish),
            Some(0),
            "no growth over the acknowledged spend"
        );
        // Older interval than any acknowledged cost: log only.
        let rearm = Ack {
            mode: AckMode::Rearm,
            cost_at_ack: BTreeMap::from([(ts("2026-11-01T07:00:00Z"), "0".parse().expect("a"))]),
            ..raised.clone()
        };
        let old = Synthetic {
            interval: ts("2026-10-01T07:00:00Z"),
            ..msg("5", "1")
        };
        assert_eq!(predicted_level(&old, Some(&rearm), publish), Some(0));
    }

    #[test]
    fn status_of_a_healthy_test_project() {
        let world = test_world();
        let out = block_on(status(world.ports(), Some(&project_id()))).expect("status");
        insta::assert_snapshot!("killswitch_status_ok", out);
        assert!(world.published().is_empty(), "status never publishes");
    }

    #[test]
    fn status_warns_when_the_kill_switch_was_silent_for_27_hours() {
        let world = test_world();
        // The last request was 27 h ago: nothing inside the 26 h window.
        world
            .monitoring
            .set_request_count(&killswitch_service(&project_id()), 0);
        let out = block_on(status(world.ports(), None)).expect("status");
        insta::assert_snapshot!("killswitch_status_silent_27h", out);
    }

    #[test]
    fn status_after_a_revive_does_not_read_as_tripped() {
        let world = test_world();
        let mut state = tripped_state(TripLevel::L50);
        state.trip_level = TripLevel::L0;
        state.intent = None;
        world.put_state(&state);
        world.set_mirror("0");
        let out = block_on(status(world.ports(), None)).expect("status");
        assert!(
            out.contains("level: 0 (not tripped now; last tripped 2026-11-10T08:40:00Z"),
            "{out}"
        );
    }

    #[test]
    fn status_warns_about_a_mirror_desync_and_a_rebuilt_state() {
        let world = test_world();
        let mut state = tripped_state(TripLevel::L50);
        state.rebuilt = true;
        world.put_state(&state);
        world.set_mirror("0");
        let out = block_on(status(world.ports(), None)).expect("status");
        insta::assert_snapshot!("killswitch_status_desync", out);
    }

    #[test]
    fn status_shows_a_degraded_kill_switch_and_a_heartbeat_of_errors() {
        let world = test_world();
        world.set_mirror("50");
        let mut service = world
            .run
            .service(&killswitch_service(&project_id()))
            .expect("service");
        service
            .labels
            .insert(LABEL_KS_DEGRADED.to_owned(), "20261114t161500z".to_owned());
        world.run.insert_service(service);
        // Every message answered 503: requests, but none with success.
        world
            .monitoring
            .set_success_count(&killswitch_service(&project_id()), 0);
        let out = block_on(status(world.ports(), None)).expect("status");
        insta::assert_snapshot!("killswitch_status_degraded", out);
    }

    #[test]
    fn status_warns_about_invalid_budget_messages_of_the_current_interval() {
        let world = test_world();
        let mut state = fresh_state();
        state.last_interval_seen = Some(Timestamp::parse("2026-11-01T07:00:00Z").expect("ts"));
        world.put_state(&state);
        let line = |budget: &str, interval: &str, key: &str| {
            format!(
                "{{\"budget\":\"{budget}\",\"cost\":\"0.2\",\"interval\":\"{interval}\",\
                 \"key\":\"{key}\",\"level\":0,\"test\":false}}\n"
            )
        };
        let history = format!(
            "{}{}{}",
            line("0", "2026-11-01T07:00:00Z", "a"),
            line("1", "2026-11-01T07:00:00Z", "b"),
            line("0", "2026-10-01T07:00:00Z", "c"),
        );
        world.objects.put(
            &zcd_core::ports::ObjectName {
                bucket: format!("zcd-state-{NUMBER}"),
                object: "history/2026-11.jsonl".into(),
            },
            history.as_bytes(),
        );
        let out = block_on(status(world.ports(), None)).expect("status");
        assert!(
            out.contains(
                "invalid budget: 1 budget message(s) of interval 2026-11-01T07:00:00Z carried \
                 budgetAmount 0 or less"
            ),
            "{out}"
        );
    }

    #[test]
    fn status_names_a_tripwire_trip_and_its_settings() {
        let world = test_world();
        let mut state = tripped_state(TripLevel::L50);
        state.tripwire = Some(Tripwire {
            percent_per_hour: None,
            fast_alerts: false,
            acked_at: None,
            tripped: Some(zcd_core::ks_state::TripwireTrip {
                source: zcd_core::ks_state::TripwireSource::Metrics,
                at: Timestamp::parse("2026-11-10T08:40:00Z").expect("ts"),
                rate: Some("0.4127".parse().expect("amount")),
                threshold: Some("0.1".parse().expect("amount")),
                detail: "hosting 3.1 GiB, run egress 0.0 GiB, 412 vCPU-s over 60 min".into(),
            }),
        });
        world.put_state(&state);
        world.set_mirror("50");
        let out = block_on(status(world.ports(), None)).expect("status");
        insta::assert_snapshot!("killswitch_status_tripwire", out);
    }

    #[test]
    fn status_warns_when_the_tripwire_is_off_or_its_mirrors_disagree() {
        let world = test_world();
        let mut state = fresh_state();
        state.tripwire = Some(Tripwire {
            percent_per_hour: Some(0),
            fast_alerts: true,
            ..Tripwire::default()
        });
        world.put_state(&state);
        let out = block_on(status(world.ports(), None)).expect("status");
        assert!(
            out.contains("traffic tripwire: off; fast alerts on"),
            "{out}"
        );
        assert!(out.contains("the traffic tripwire is off"), "{out}");
        assert!(
            out.contains("desync: the zcd-tripwire mirror says 10 but the state says off"),
            "{out}"
        );
        assert!(
            out.contains("desync: the zcd-fast-alerts mirror says off but the state says on"),
            "{out}"
        );
    }

    #[test]
    fn status_shows_a_raised_budget_and_an_unlinked_project() {
        let world = world(&[("zcd-host", "shared")], 3);
        let mut state = fresh_state();
        state.hard_stop = hard_stop(HardStopMode::On);
        state.ack = Some(Ack {
            mode: AckMode::RaiseBudget,
            acked_through_interval: Some(Timestamp::parse("2026-11-01T07:00:00Z").expect("ts")),
            tripped_level: TripLevel::L50,
            cost_at_ack: BTreeMap::new(),
            budget_amount: Some("3".parse().expect("amount")),
            raised_at: Some(Timestamp::parse("2026-11-09T18:00:00Z").expect("ts")),
        });
        world.put_state(&state);
        let out = block_on(status(world.ports(), None)).expect("status");
        insta::assert_snapshot!("killswitch_status_raised_budget", out);

        world.billing.simulate_unlink(&project_id());
        let unlinked = block_on(status(world.ports(), None)).expect("status");
        assert!(unlinked.contains("billing: NOT linked"), "{unlinked}");
        assert!(unlinked.contains("zcd revive --project"), "{unlinked}");
    }
}
