//! Billing intervals and the spend history the kill switch keeps, as `zcd revive` needs
//! them for `ack.cost_at_ack`.
//!
//! The Python side (`killswitch/zcd_killswitch/state.py`: `billing_month`,
//! `previous_interval_start`, `history_object_name`, `history_entries`, `max_cost`) is the
//! reference; this module computes the same values:
//! * a billing month is a calendar month in America/Los_Angeles; `costIntervalStart` is its
//!   first midnight there, in UTC (`2026-11-01T07:00:00Z`, `2026-12-01T08:00:00Z`);
//! * `history/<YYYY-MM>.jsonl` holds one compact JSON line per new spend value; lines that do not
//!   parse, or have no string `key`, are skipped;
//! * the highest `cost` of an interval wins; intervals are compared as instants, not strings;
//! * records of synthetic `zcd killswitch test` messages (`"test": true`) are skipped: their cost
//!   is made up, and an ack based on it would make the next message look like a bigger trip.
//!
//! **Spend floor.** The kill switch writes the history record of a message only after it
//! acted on it, best effort; after a billing unlink the bucket refuses the write, so the record
//! of the message that tripped is often missing. An ack built from such a history would read a
//! spend below the one that tripped, and the very next message with the same spend would close
//! the project again (or unlink billing again). So when the trip happened in the current interval
//! and no real record of that interval reaches the trip threshold, [`ack_costs`] uses
//! `max(history, threshold)`: the threshold is the lowest spend at which the kill switch reaches
//! the trip level (`level/100 · budget`, relative to the previous re-arm ack when one applied).
//! A `"test": true` record at the trip level means a `zcd killswitch test` tripped it: its spend
//! is made up, and no floor applies (a second `--level 50` test must not read as 100 %).
//!
//! No floor applies when the traffic tripwire raised the trip (`tripwire.tripped`): no spend
//! threshold was reached, and a floor would move the next 50 % stop of the interval to 1.0 ·
//! budget. Tripwire lines of the history (`"source": "tripwire"`) have no `cost` and are skipped
//! like any line without one; [`tripwire_marks`] reads them for the dashboard.
//!
//! **A second revive in the same interval.** The ack keeps one spend per interval, but
//! the two thresholds can have fired under different acks: 100 % before the first revive, then
//! a relative 50 % after it. A second ack that only recorded the last trip would turn the hard
//! 100 % absolute again, and the next message with the same spend would unlink billing. So when
//! the state's ack already covers the current interval ([`prior_ack`]), the new ack never
//! weakens it: [`ack_costs`] keeps the higher spend of each interval and the intervals only the
//! earlier ack has ([`keep_prior_costs`]); the tripped level is the higher of the two, except
//! that a rearm after a raise records the trip level now (revive's `acknowledge`).
//!
//! zcd-core has no time-zone database. Pacific time follows the US rule in force since 2007
//! (UTC−7 from the second Sunday of March 02:00 local to the first Sunday of November 02:00
//! local, UTC−8 otherwise), which covers every interval a budget message can carry today; the
//! test `pacific_months.rs` compares [`month_start`] with Python's tzdata for 2007–2100.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ks_state::{Ack, AckMode, Amount, KsState, Timestamp, TripLevel, civil_from_days};

/// Prefix of the spend history objects in the state bucket.
pub const HISTORY_PREFIX: &str = "history/";

const DAY: i64 = 86_400;
const HOUR: i64 = 3_600;

/// An instant: Unix seconds plus nanoseconds.
pub type Instant = (i64, u32);

/// The instant a validated [`Timestamp`] names. `Timestamp::parse` already checked the shape
/// and the calendar fields, so every slice below exists.
pub fn instant(timestamp: &Timestamp) -> Instant {
    let text = timestamp.as_str().as_bytes();
    let number = |range: std::ops::Range<usize>| -> i64 {
        text[range]
            .iter()
            .fold(0, |acc, digit| acc * 10 + i64::from(digit - b'0'))
    };
    let days = days_from_civil(number(0..4), number(5..7), number(8..10));
    let mut seconds = days * DAY + number(11..13) * HOUR + number(14..16) * 60 + number(17..19);
    let mut rest = &text[19..];
    let mut nanos: u32 = 0;
    if let Some(fraction) = rest.strip_prefix(b".") {
        let digits = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
        for (index, digit) in fraction[..digits].iter().enumerate() {
            if index < 9 {
                nanos = nanos * 10 + u32::from(digit - b'0');
            }
        }
        for _ in digits..9 {
            nanos *= 10;
        }
        rest = &fraction[digits..];
    }
    if let [sign, h1, h2, b':', m1, m2] = rest {
        let offset = (i64::from(h1 - b'0') * 10 + i64::from(h2 - b'0')) * HOUR
            + (i64::from(m1 - b'0') * 10 + i64::from(m2 - b'0')) * 60;
        // Local = UTC + offset, so UTC = local − offset.
        seconds += if *sign == b'-' { offset } else { -offset };
    }
    (seconds, nanos)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Day count of the first Sunday on or after `days` (1970-01-01 was a Thursday).
fn sunday_on_or_after(days: i64) -> i64 {
    let weekday = (days + 4).rem_euclid(7); // 0 = Sunday
    days + (7 - weekday) % 7
}

/// `true` while Pacific daylight time (UTC−7) is in force at the UTC instant `seconds`.
fn pacific_dst(seconds: i64) -> bool {
    let (year, _, _) = civil_from_days(seconds.div_euclid(DAY));
    // Second Sunday of March, 02:00 PST = 10:00 UTC.
    let start = (sunday_on_or_after(days_from_civil(year, 3, 1)) + 7) * DAY + 10 * HOUR;
    // First Sunday of November, 02:00 PDT = 09:00 UTC.
    let end = sunday_on_or_after(days_from_civil(year, 11, 1)) * DAY + 9 * HOUR;
    (start..end).contains(&seconds)
}

/// Year and month of a UTC instant in America/Los_Angeles.
fn pacific_month(seconds: i64) -> (i64, i64) {
    let offset = if pacific_dst(seconds) {
        -7 * HOUR
    } else {
        -8 * HOUR
    };
    let (year, month, _) = civil_from_days((seconds + offset).div_euclid(DAY));
    (year, i64::from(month))
}

/// `YYYY-MM` of an interval in Pacific time: the history object's name.
pub fn billing_month(interval: &Timestamp) -> String {
    let (year, month) = pacific_month(instant(interval).0);
    format!("{year:04}-{month:02}")
}

/// `history/<YYYY-MM>.jsonl` of an interval.
pub fn history_object_name(interval: &Timestamp) -> String {
    format!("{HISTORY_PREFIX}{}.jsonl", billing_month(interval))
}

/// UTC seconds of midnight America/Los_Angeles on the 1st of `month` of `year`: the
/// `costIntervalStart` of that billing month.
pub fn month_start(year: i64, month: i64) -> i64 {
    let local_midnight = days_from_civil(year, month, 1) * DAY;
    // Midnight of the 1st is never inside a DST switch (they happen on Sundays at 02:00).
    let daylight = local_midnight + 7 * HOUR;
    if pacific_dst(daylight) {
        daylight
    } else {
        local_midnight + 8 * HOUR
    }
}

/// The UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` of Unix seconds (clamped at 1970).
fn timestamp_at(seconds: i64) -> Timestamp {
    let seconds = u64::try_from(seconds).unwrap_or(0);
    Timestamp::from_system_time(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// `costIntervalStart` of the billing month before `interval`, in UTC
/// (`2026-11-01T07:00:00Z` → `2026-10-01T07:00:00Z`).
pub fn previous_interval_start(interval: &Timestamp) -> Timestamp {
    let (year, month) = pacific_month(instant(interval).0);
    let (year, month) = if month > 1 {
        (year, month - 1)
    } else {
        (year - 1, 12)
    };
    timestamp_at(month_start(year, month))
}

/// `costIntervalStart` of the billing month that contains `now`, as Google writes it
/// (`2026-11-01T07:00:00Z`): budget months are Pacific calendar months.
pub fn interval_start(now: SystemTime) -> Timestamp {
    let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
    });
    let (year, month) = pacific_month(seconds);
    timestamp_at(month_start(year, month))
}

/// The fields of one history line zcd reads (state.py `HistoryRecord.to_line`).
struct Entry {
    interval: Instant,
    cost: Amount,
    /// `budgetAmount` of the message; `None` when absent or not canonical.
    budget: Option<Amount>,
    /// Level the kill switch computed for the message.
    level: Option<u8>,
    /// A synthetic `zcd killswitch test` message.
    test: bool,
}

/// Parsed lines of a history object: lines that do not parse, have no string `key`, or lack a
/// valid `interval` or canonical `cost` are skipped, like on the Python side.
fn entries(history: &[u8]) -> Vec<Entry> {
    String::from_utf8_lossy(history)
        .lines()
        .filter_map(|line| {
            let entry: Value = serde_json::from_str(line).ok()?;
            entry.get("key")?.as_str()?;
            let at = Timestamp::parse(entry.get("interval")?.as_str()?).ok()?;
            Some(Entry {
                interval: instant(&at),
                cost: entry.get("cost")?.as_str()?.parse::<Amount>().ok()?,
                budget: entry
                    .get("budget")
                    .and_then(Value::as_str)
                    .and_then(|text| text.parse::<Amount>().ok()),
                level: entry
                    .get("level")
                    .and_then(Value::as_u64)
                    .and_then(|level| u8::try_from(level).ok()),
                test: entry.get("test") == Some(&Value::Bool(true)),
            })
        })
        .collect()
}

/// Highest recorded real spend of `interval` in a history object (test records skipped); `None`
/// without a matching line.
pub fn max_cost(history: &[u8], interval: &Timestamp) -> Option<Amount> {
    let target = instant(interval);
    entries(history)
        .into_iter()
        .filter(|entry| !entry.test && entry.interval == target)
        .map(|entry| entry.cost)
        .max()
}

/// The spend rate per hour the kill switch last recorded for `interval` (a graduated app: the
/// `rate` of a spend line, or of a tripwire line, priced at list prices); the newest by
/// `recorded_at`, a later line on a tie. `None` without a line that has a canonical `rate`.
/// Test lines count: their rate is measured traffic, not a made-up cost.
pub fn latest_rate(history: &[u8], interval: &Timestamp) -> Option<Amount> {
    let target = instant(interval);
    String::from_utf8_lossy(history)
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let entry: Value = serde_json::from_str(line).ok()?;
            entry.get("key")?.as_str()?;
            let at = Timestamp::parse(entry.get("interval")?.as_str()?).ok()?;
            if instant(&at) != target {
                return None;
            }
            let rate = entry.get("rate")?.as_str()?.parse::<Amount>().ok()?;
            let recorded = entry
                .get("recorded_at")
                .and_then(Value::as_str)
                .and_then(|text| Timestamp::parse(text).ok())
                .map(|at| instant(&at));
            (rate >= Amount::ZERO).then_some(((recorded, index), rate))
        })
        .max_by_key(|(order, _)| *order)
        .map(|(_, rate)| rate)
}

/// The trip of `state` happened in its current interval, and the history has no record of that
/// interval that tells its spend: no real record, and no `zcd killswitch test` record at the
/// trip level (a test trip's spend is made up and checks nothing).
pub fn trip_spend_unrecorded(state: &KsState, current_history: Option<&[u8]>) -> bool {
    let (Some(current), Some(tripped)) = (&state.last_interval_seen, &state.trip_interval) else {
        return false;
    };
    let target = instant(current);
    if state.trip_level == TripLevel::L0 || instant(tripped) != target {
        return false;
    }
    let level = state.trip_level.as_u8();
    !current_history
        .map(entries)
        .unwrap_or_default()
        .iter()
        .filter(|entry| entry.interval == target)
        .any(|entry| !entry.test || entry.level.is_some_and(|l| l >= level))
}

/// One real spend record of a billing month, for a chart of the month's spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendPoint {
    /// When Pub/Sub published the budget message (`publish_time`), else when the kill switch
    /// recorded it (`recorded_at`).
    pub at: Timestamp,
    pub cost: Amount,
    /// The billing account's currency as the message named it, e.g. `EUR`.
    pub currency: Option<String>,
}

/// The real records of `interval` (test records skipped) that carry a time, oldest first.
/// Lines without a valid `publish_time` or `recorded_at` are left out: a chart cannot place
/// them, and [`max_cost`] still counts them.
pub fn spend_points(history: &[u8], interval: &Timestamp) -> Vec<SpendPoint> {
    let target = instant(interval);
    let mut points: Vec<SpendPoint> = String::from_utf8_lossy(history)
        .lines()
        .filter_map(|line| {
            let entry: Value = serde_json::from_str(line).ok()?;
            entry.get("key")?.as_str()?;
            let at = Timestamp::parse(entry.get("interval")?.as_str()?).ok()?;
            if instant(&at) != target || entry.get("test") == Some(&Value::Bool(true)) {
                return None;
            }
            let time = |field: &str| {
                entry
                    .get(field)
                    .and_then(Value::as_str)
                    .and_then(|text| Timestamp::parse(text).ok())
            };
            Some(SpendPoint {
                at: time("publish_time").or_else(|| time("recorded_at"))?,
                cost: entry.get("cost")?.as_str()?.parse::<Amount>().ok()?,
                currency: entry
                    .get("currency")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        })
        .collect();
    points.sort_by_key(|point| (instant(&point.at), point.cost));
    points
}

/// A trip of the traffic tripwire in the history (a line with `"source": "tripwire"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TripwireMark {
    /// When the kill switch recorded it (`recorded_at`).
    pub at: Timestamp,
    /// `metrics` or `alert`.
    pub trigger: String,
    /// The line's `detail`, empty without one.
    pub detail: String,
}

/// The tripwire trips of `interval` (test lines included: their traffic was real), oldest
/// first.
pub fn tripwire_marks(history: &[u8], interval: &Timestamp) -> Vec<TripwireMark> {
    let target = instant(interval);
    let mut marks: Vec<TripwireMark> = String::from_utf8_lossy(history)
        .lines()
        .filter_map(|line| {
            let entry: Value = serde_json::from_str(line).ok()?;
            entry.get("key")?.as_str()?;
            if entry.get("source").and_then(Value::as_str) != Some("tripwire") {
                return None;
            }
            let at = Timestamp::parse(entry.get("interval")?.as_str()?).ok()?;
            if instant(&at) != target {
                return None;
            }
            let text = |field: &str| {
                entry
                    .get(field)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            Some(TripwireMark {
                at: Timestamp::parse(entry.get("recorded_at")?.as_str()?).ok()?,
                trigger: text("trigger"),
                detail: text("detail"),
            })
        })
        .collect();
    marks.sort_by_key(|mark| instant(&mark.at));
    marks
}

/// Records of `interval` whose `budgetAmount` was 0 or less: the kill switch cannot compute
/// thresholds from them and trips on nothing. `zcd killswitch status` warns about them.
pub fn invalid_budget_records(history: &[u8], interval: &Timestamp) -> usize {
    let target = instant(interval);
    entries(history)
        .into_iter()
        .filter(|entry| entry.interval == target && entry.budget.is_some_and(|b| !b.is_positive()))
        .count()
}

/// `ack.cost_at_ack` as `zcd revive` writes it: the highest
/// spend of the current interval (`0` without history) and of the previous billing month (only
/// when the history has it). `None` current interval (no message seen yet) gives an empty map.
/// [`ack_costs`] adds the trip-level floor on top.
pub fn cost_at_ack(
    current: Option<&Timestamp>,
    current_history: Option<&[u8]>,
    previous_history: Option<&[u8]>,
) -> BTreeMap<Timestamp, Amount> {
    let mut out = BTreeMap::new();
    let Some(current) = current else {
        return out;
    };
    let current_cost = current_history.and_then(|bytes| max_cost(bytes, current));
    out.insert(current.clone(), current_cost.unwrap_or(Amount::ZERO));
    let previous = previous_interval_start(current);
    if let Some(cost) = previous_history.and_then(|bytes| max_cost(bytes, &previous)) {
        out.insert(previous, cost);
    }
    out
}

/// Where the current interval's `cost_at_ack` came from when it is not the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostFloor {
    /// Trip level the floor comes from.
    pub level: TripLevel,
    /// Budget amount the threshold is computed from.
    pub budget: Amount,
    /// Lowest spend at which the kill switch reaches `level`; the value written.
    pub threshold: Amount,
    /// Highest real spend the history has for the interval; `None` without a record.
    pub history: Option<Amount>,
}

/// `ack.cost_at_ack` plus the floor it contains, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckCosts {
    pub costs: BTreeMap<Timestamp, Amount>,
    /// `Some` when the current interval's cost is the trip-level floor, not the history.
    pub floor: Option<CostFloor>,
    /// Intervals whose cost is kept from the earlier ack of the same interval: it is
    /// higher than the history and the floor, or only that ack has the interval.
    pub kept: BTreeSet<Timestamp>,
}

impl AckCosts {
    /// The cost of the current interval of `state` (`0` before any message): what
    /// `--raise-budget` is checked against.
    pub fn current(&self, state: &KsState) -> Amount {
        state
            .last_interval_seen
            .as_ref()
            .and_then(|interval| self.costs.get(interval).copied())
            .unwrap_or(Amount::ZERO)
    }
}

/// The floor of [`ack_costs`] may apply, so the zcd budget is worth reading: the trip happened
/// in the current interval, no `zcd killswitch test` record of that interval reaches the trip
/// level, and no real record reaches the trip threshold by its own `budget`.
pub fn floor_candidate(state: &KsState, current_history: Option<&[u8]>) -> bool {
    // The traffic tripwire raised the trip, not a spend threshold: a floor would push the next
    // 50 % stop of the interval up to 1.0 · budget.
    if state.trip_level == TripLevel::L0 || state.tripwire_trip().is_some() {
        return false;
    }
    let (Some(current), Some(tripped)) = (&state.last_interval_seen, &state.trip_interval) else {
        return false;
    };
    let target = instant(current);
    if instant(tripped) != target {
        return false;
    }
    let level = state.trip_level;
    let records = current_history.map(entries).unwrap_or_default();
    let in_interval = || records.iter().filter(|entry| entry.interval == target);
    let tested =
        in_interval().any(|entry| entry.test && entry.level.is_some_and(|l| l >= level.as_u8()));
    let recorded = in_interval().filter(|entry| !entry.test).any(|entry| {
        entry
            .budget
            .filter(|budget| budget.is_positive())
            .and_then(|budget| trip_threshold(level, budget, state.ack.as_ref(), current))
            .is_some_and(|threshold| entry.cost >= threshold)
    });
    !tested && !recorded
}

/// Lowest spend of `interval` at which the kill switch reaches `level` with budget `budget`,
/// under `ack` (the ack in effect before this trip; mirrors `level()` in `reconcile.py`).
pub fn trip_threshold(
    level: TripLevel,
    budget: Amount,
    ack: Option<&Ack>,
    interval: &Timestamp,
) -> Option<Amount> {
    let share = budget.percent(level.as_u8())?;
    let Some(ack) = ack else {
        return Some(share);
    };
    let target = instant(interval);
    let acked = ack
        .acked_through_interval
        .as_ref()
        .is_some_and(|through| target <= instant(through));
    let base = ack
        .cost_at_ack
        .iter()
        .find(|(at, _)| instant(at) == target)
        .map(|(_, cost)| *cost);
    match (ack.mode, acked, base) {
        // Re-armed: the thresholds that fired before became relative to the acked spend; after a
        // 50 % trip the hard 100 % stays absolute.
        (AckMode::Rearm, true, Some(base))
            if ack.tripped_level == TripLevel::L100
                || (ack.tripped_level == TripLevel::L50 && level == TripLevel::L50) =>
        {
            base.checked_add(share)
        }
        // Raised: no trip without growth over the acked spend.
        (AckMode::RaiseBudget, true, Some(base)) => Some(share.max(base)),
        _ => Some(share),
    }
}

/// The ack an earlier `zcd revive` wrote for the interval `state` is in now: its
/// `acked_through_interval` is `last_interval_seen`. A new ack must not weaken it.
pub fn prior_ack(state: &KsState) -> Option<&Ack> {
    let current = instant(state.last_interval_seen.as_ref()?);
    state.ack.as_ref().filter(|ack| {
        ack.acked_through_interval
            .as_ref()
            .is_some_and(|through| instant(through) == current)
    })
}

/// Merges the spend `prior` acknowledged into `costs`: the higher value of each interval
/// wins (intervals compared as instants), and an interval only `prior` has is kept. Returns the
/// intervals whose value now comes from `prior`. Idempotent.
pub fn keep_prior_costs(
    prior: &Ack,
    costs: &mut BTreeMap<Timestamp, Amount>,
) -> BTreeSet<Timestamp> {
    let mut kept = BTreeSet::new();
    for (interval, acked) in &prior.cost_at_ack {
        let target = instant(interval);
        let same = costs.keys().find(|key| instant(key) == target).cloned();
        match same {
            Some(key) if costs[&key] >= *acked => {}
            Some(key) => {
                costs.insert(key.clone(), *acked);
                kept.insert(key);
            }
            None => {
                costs.insert(interval.clone(), *acked);
                kept.insert(interval.clone());
            }
        }
    }
    kept
}

/// `ack.cost_at_ack` for `state` with the spend floor: if the trip
/// happened in the current interval ([`floor_candidate`]) and no real record of that interval
/// reaches the trip threshold (each record judged against its own `budget`), the current
/// interval gets `max(history, threshold)`. `budget` is the zcd budget amount as the Budgets API
/// reports it before any raise; without it the newest record's `budget`, then a raised ack's
/// amount, then 1 is used. When the state's ack already covers the current interval
/// ([`prior_ack`]), its spend is kept wherever it is higher ([`keep_prior_costs`]).
pub fn ack_costs(
    state: &KsState,
    current_history: Option<&[u8]>,
    previous_history: Option<&[u8]>,
    budget: Option<Amount>,
) -> AckCosts {
    let mut out = history_costs(state, current_history, previous_history, budget);
    if let Some(prior) = prior_ack(state) {
        out.kept = keep_prior_costs(prior, &mut out.costs);
    }
    out
}

/// [`ack_costs`] from the history and the floor only.
fn history_costs(
    state: &KsState,
    current_history: Option<&[u8]>,
    previous_history: Option<&[u8]>,
    budget: Option<Amount>,
) -> AckCosts {
    let current = state.last_interval_seen.as_ref();
    let mut costs = cost_at_ack(current, current_history, previous_history);
    let none = |costs| AckCosts {
        costs,
        floor: None,
        kept: BTreeSet::new(),
    };
    let Some(current) = current else {
        return none(costs);
    };
    if !floor_candidate(state, current_history) {
        return none(costs);
    }
    // From here no record reached the threshold by its own budget; records without a usable
    // budget are judged by `budget` below.
    let target = instant(current);
    let records: Vec<Entry> = current_history
        .map(entries)
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| entry.interval == target)
        .collect();
    let positive = |amount: Option<Amount>| amount.filter(|a| a.is_positive());
    let raised = state
        .ack
        .as_ref()
        .filter(|ack| ack.mode == AckMode::RaiseBudget)
        .and_then(|ack| ack.budget_amount);
    let budget = positive(budget)
        .or_else(|| {
            records
                .iter()
                .rev()
                .find_map(|entry| positive(entry.budget))
        })
        .or(positive(raised))
        .unwrap_or(Amount::ONE);
    let level = state.trip_level;
    let ack = state.ack.as_ref();
    let reached = records
        .iter()
        .filter(|entry| !entry.test && positive(entry.budget).is_none())
        .any(|entry| {
            trip_threshold(level, budget, ack, current)
                .is_some_and(|threshold| entry.cost >= threshold)
        });
    if reached {
        return none(costs);
    }
    let Some(threshold) = trip_threshold(level, budget, ack, current) else {
        return none(costs);
    };
    let history = current_history.and_then(|bytes| max_cost(bytes, current));
    costs.insert(
        current.clone(),
        history.map_or(threshold, |seen| seen.max(threshold)),
    );
    AckCosts {
        costs,
        floor: Some(CostFloor {
            level,
            budget,
            threshold,
            history,
        }),
        kept: BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    #[test]
    fn instants_honour_offsets_and_fractions() {
        assert_eq!(instant(&ts("1970-01-01T00:00:00Z")), (0, 0));
        assert_eq!(
            instant(&ts("2026-11-01T07:00:00Z")),
            instant(&ts("2026-11-01T00:00:00-07:00"))
        );
        assert_eq!(instant(&ts("2026-11-01T07:00:00.5Z")).1, 500_000_000);
        assert_eq!(
            instant(&ts("2026-11-01T07:00:00.1234567891Z")).1,
            123_456_789
        );
        assert_eq!(
            instant(&ts("2026-11-07T10:00:00Z")).0,
            1_794_045_600,
            "matches ks_state's formatter"
        );
    }

    #[test]
    fn billing_months_are_pacific_calendar_months() {
        assert_eq!(billing_month(&ts("2026-11-01T07:00:00Z")), "2026-11");
        assert_eq!(billing_month(&ts("2026-11-01T06:59:59Z")), "2026-10");
        assert_eq!(billing_month(&ts("2026-12-01T08:00:00Z")), "2026-12");
        assert_eq!(billing_month(&ts("2027-01-01T08:00:00Z")), "2027-01");
        assert_eq!(
            history_object_name(&ts("2026-10-01T07:00:00Z")),
            "history/2026-10.jsonl"
        );
    }

    #[test]
    fn previous_intervals_follow_daylight_saving() {
        for (current, previous) in [
            ("2026-11-01T07:00:00Z", "2026-10-01T07:00:00Z"),
            ("2026-12-01T08:00:00Z", "2026-11-01T07:00:00Z"),
            ("2027-01-01T08:00:00Z", "2026-12-01T08:00:00Z"),
            ("2026-04-01T07:00:00Z", "2026-03-01T08:00:00Z"),
            ("2026-03-01T08:00:00Z", "2026-02-01T08:00:00Z"),
            // Any offset form of the same instant.
            ("2026-11-01T00:00:00-07:00", "2026-10-01T07:00:00Z"),
        ] {
            assert_eq!(
                previous_interval_start(&ts(current)).as_str(),
                previous,
                "{current}"
            );
        }
    }

    #[test]
    fn dst_switches_on_the_right_sundays() {
        // 2026: second Sunday of March = 8 March, first Sunday of November = 1 November.
        let at = |text: &str| instant(&ts(text)).0;
        assert!(!pacific_dst(at("2026-03-08T09:59:59Z")));
        assert!(pacific_dst(at("2026-03-08T10:00:00Z")));
        assert!(pacific_dst(at("2026-11-01T08:59:59Z")));
        assert!(!pacific_dst(at("2026-11-01T09:00:00Z")));
    }

    #[test]
    fn max_cost_takes_the_highest_valid_line_of_the_interval() {
        let history = concat!(
            r#"{"cost":"0.12","interval":"2026-11-01T07:00:00Z","key":"2026-11-01T07:00:00Z|0.12"}"#,
            "\n",
            "not json\n",
            r#"{"cost":"0.55","interval":"2026-11-01T00:00:00-07:00","key":"k"}"#,
            "\n",
            r#"{"cost":"9","interval":"2026-10-01T07:00:00Z","key":"other interval"}"#,
            "\n",
            r#"{"cost":"7","interval":"2026-11-01T07:00:00Z"}"#,
            "\n",
            r#"{"cost":"8.50","interval":"2026-11-01T07:00:00Z","key":"non-canonical cost"}"#,
            "\n",
            r#"{"cost":"6","interval":"2026-11-01T07:00:00Z","key":"t","test":true}"#,
            "\n",
            r#"{"cost":"0.3","interval":"2026-11-01T07:00:00Z","key":"u","test":false}"#,
            "\n",
        );
        let nov = ts("2026-11-01T07:00:00Z");
        assert_eq!(
            max_cost(history.as_bytes(), &nov).map(|a| a.to_string()),
            Some("0.55".into())
        );
        assert_eq!(max_cost(b"", &nov), None);
    }

    #[test]
    fn spend_points_are_the_real_timed_records_of_the_interval_oldest_first() {
        let history = concat!(
            r#"{"cost":"0.05","currency":"EUR","interval":"2026-11-01T07:00:00Z","key":"b","publish_time":"2026-11-09T21:40:00Z"}"#,
            "\n",
            r#"{"cost":"0","interval":"2026-11-01T07:00:00Z","key":"a","recorded_at":"2026-11-01T08:10:05Z"}"#,
            "\n",
            r#"{"cost":"0.5","interval":"2026-11-01T07:00:00Z","key":"t","publish_time":"2026-11-05T10:00:00Z","test":true}"#,
            "\n",
            r#"{"cost":"0.02","interval":"2026-11-01T07:00:00Z","key":"untimed"}"#,
            "\n",
            r#"{"cost":"9","interval":"2026-10-01T07:00:00Z","key":"o","publish_time":"2026-10-20T00:00:00Z"}"#,
            "\n",
        );
        let points = spend_points(history.as_bytes(), &ts("2026-11-01T07:00:00Z"));
        let shown: Vec<(&str, String, Option<&str>)> = points
            .iter()
            .map(|p| (p.at.as_str(), p.cost.to_string(), p.currency.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                ("2026-11-01T08:10:05Z", "0".to_owned(), None),
                ("2026-11-09T21:40:00Z", "0.05".to_owned(), Some("EUR")),
            ]
        );
        assert!(spend_points(b"", &ts("2026-11-01T07:00:00Z")).is_empty());
    }

    #[test]
    fn cost_at_ack_records_current_and_known_previous_interval() {
        let nov = ts("2026-11-01T07:00:00Z");
        let nov_history = br#"{"cost":"0.55","interval":"2026-11-01T07:00:00Z","key":"a"}"#;
        let oct_history = br#"{"cost":"0.12","interval":"2026-10-01T07:00:00Z","key":"b"}"#;
        let text = |map: BTreeMap<Timestamp, Amount>| -> Vec<(String, String)> {
            map.into_iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.to_string()))
                .collect()
        };
        assert_eq!(
            text(cost_at_ack(
                Some(&nov),
                Some(nov_history),
                Some(oct_history)
            )),
            [
                ("2026-10-01T07:00:00Z".to_owned(), "0.12".to_owned()),
                ("2026-11-01T07:00:00Z".to_owned(), "0.55".to_owned()),
            ]
        );
        assert_eq!(
            text(cost_at_ack(Some(&nov), None, None)),
            [("2026-11-01T07:00:00Z".to_owned(), "0".to_owned())]
        );
        assert!(cost_at_ack(None, Some(nov_history), None).is_empty());
    }

    const NOV: &str = "2026-11-01T07:00:00Z";

    fn amount(text: &str) -> Amount {
        text.parse().expect("amount")
    }

    fn line(cost: &str, level: u8, test: bool) -> String {
        format!(
            "{{\"budget\":\"1\",\"cost\":\"{cost}\",\"interval\":\"{NOV}\",\"key\":\"{NOV}|{cost}\",\
             \"level\":{level},\"test\":{test}}}\n"
        )
    }

    /// A state tripped at `level` in November, as the kill switch leaves it.
    fn tripped(level: TripLevel) -> KsState {
        let mut state = KsState::fresh(crate::ks_state::HardStop {
            mode: crate::ks_state::HardStopMode::On,
            consented_by: None,
            consented_at: None,
            project_id: "zcd-home-4f2a1c".into(),
        });
        state.trip_level = level;
        state.trip_interval = Some(ts(NOV));
        state.last_interval_seen = Some(ts(NOV));
        state
    }

    fn current(costs: &AckCosts) -> String {
        costs.costs[&ts(NOV)].to_string()
    }

    #[test]
    fn a_lost_tripping_record_is_replaced_by_the_trip_level_floor() {
        // 0.55 (50 %) recorded, the 1.05 that tripped 100 % lost.
        let history = line("0.55", 50, false);
        let costs = ack_costs(
            &tripped(TripLevel::L100),
            Some(history.as_bytes()),
            None,
            None,
        );
        assert_eq!(current(&costs), "1");
        assert_eq!(
            costs.floor,
            Some(CostFloor {
                level: TripLevel::L100,
                budget: Amount::ONE,
                threshold: Amount::ONE,
                history: Some(amount("0.55")),
            })
        );
        // One jump 0 → 1.05, nothing recorded; the Budgets API amount wins.
        let costs = ack_costs(&tripped(TripLevel::L100), None, None, Some(amount("3")));
        assert_eq!(current(&costs), "3");
        assert_eq!(costs.floor.as_ref().map(|f| f.history), Some(None));
        // A 50 % trip floors at half the budget.
        let costs = ack_costs(&tripped(TripLevel::L50), Some(b""), None, None);
        assert_eq!(current(&costs), "0.5");
    }

    #[test]
    fn a_recorded_trip_keeps_the_history_value() {
        let history = format!("{}{}", line("0.55", 50, false), line("1.05", 100, false));
        // The budget need not be read when the history already has the tripping record.
        assert!(!floor_candidate(
            &tripped(TripLevel::L100),
            Some(history.as_bytes())
        ));
        assert!(floor_candidate(
            &tripped(TripLevel::L100),
            Some(line("0.55", 50, false).as_bytes())
        ));
        let costs = ack_costs(
            &tripped(TripLevel::L100),
            Some(history.as_bytes()),
            None,
            None,
        );
        assert_eq!(current(&costs), "1.05");
        assert_eq!(costs.floor, None);
        let costs = ack_costs(
            &tripped(TripLevel::L50),
            Some(line("0.55", 50, false).as_bytes()),
            None,
            None,
        );
        assert_eq!((current(&costs), costs.floor), ("0.55".to_owned(), None));
    }

    #[test]
    fn a_test_trip_or_an_older_trip_gets_no_floor() {
        // `zcd killswitch test --level 50`: made-up spend, the second test must stay at 50 %.
        let history = line("0.5", 50, true);
        let costs = ack_costs(
            &tripped(TripLevel::L50),
            Some(history.as_bytes()),
            None,
            None,
        );
        assert_eq!((current(&costs), costs.floor), ("0".to_owned(), None));
        assert!(!floor_candidate(
            &tripped(TripLevel::L50),
            Some(history.as_bytes())
        ));
        // A 50 % test does not excuse a real 100 % trip whose record is lost.
        assert!(floor_candidate(
            &tripped(TripLevel::L100),
            Some(history.as_bytes())
        ));
        // Trip in October, revive in November: the floor is for the tripping interval only.
        let mut state = tripped(TripLevel::L50);
        state.trip_interval = Some(ts("2026-10-01T07:00:00Z"));
        assert!(!floor_candidate(&state, None));
        assert_eq!(ack_costs(&state, None, None, None).floor, None);
        // Nothing tripped.
        assert!(!floor_candidate(&tripped(TripLevel::L0), None));
    }

    #[test]
    fn the_floor_is_relative_to_a_previous_rearm_ack() {
        // Revived once at 1.05 (tripped 100 %): the next 50 % trip needs 1.05 + 0.5.
        let mut state = tripped(TripLevel::L50);
        state.ack = Some(Ack {
            mode: AckMode::Rearm,
            acked_through_interval: Some(ts(NOV)),
            tripped_level: TripLevel::L100,
            cost_at_ack: [(ts(NOV), amount("1.05"))].into(),
            budget_amount: None,
            raised_at: None,
        });
        let history = format!("{}{}", line("0.55", 50, false), line("1.05", 100, false));
        let costs = ack_costs(&state, Some(history.as_bytes()), None, None);
        assert_eq!(current(&costs), "1.55");
        assert_eq!(
            costs.floor.as_ref().map(|f| (f.threshold, f.history)),
            Some((amount("1.55"), Some(amount("1.05"))))
        );
        // After a 50 % re-arm the hard 100 % stays absolute.
        let mut state = tripped(TripLevel::L100);
        state.ack = Some(Ack {
            tripped_level: TripLevel::L50,
            cost_at_ack: [(ts(NOV), amount("0.55"))].into(),
            ..state_ack()
        });
        let costs = ack_costs(&state, Some(line("0.55", 50, false).as_bytes()), None, None);
        assert_eq!(current(&costs), "1");
    }

    #[test]
    fn an_earlier_ack_of_the_interval_is_never_weakened() {
        // The higher spend per interval wins, older intervals stay, instants match.
        let prior = Ack {
            cost_at_ack: [
                (ts("2026-10-01T07:00:00Z"), amount("0.12")),
                (ts("2026-11-01T00:00:00-07:00"), amount("1.6")),
            ]
            .into(),
            ..state_ack()
        };
        let mut costs: BTreeMap<Timestamp, Amount> = [(ts(NOV), amount("1.55"))].into();
        let kept = keep_prior_costs(&prior, &mut costs);
        assert_eq!(
            costs
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_string()))
                .collect::<Vec<_>>(),
            [
                ("2026-10-01T07:00:00Z", "0.12".to_owned()),
                (NOV, "1.6".to_owned())
            ]
        );
        assert_eq!(kept.len(), 2);
        assert!(
            keep_prior_costs(&prior, &mut costs).is_empty(),
            "idempotent"
        );
        // A higher new value stays and is not marked kept.
        let mut costs: BTreeMap<Timestamp, Amount> = [(ts(NOV), amount("2"))].into();
        let kept = keep_prior_costs(&prior, &mut costs);
        assert_eq!(costs[&ts(NOV)], amount("2"));
        assert!(!kept.contains(&ts(NOV)));
        // Only an ack of the current interval counts.
        let mut state = tripped(TripLevel::L50);
        state.ack = Some(prior.clone());
        assert!(prior_ack(&state).is_some());
        state.ack = Some(Ack {
            acked_through_interval: Some(ts("2026-10-01T07:00:00Z")),
            ..prior
        });
        assert!(prior_ack(&state).is_none());
        assert!(ack_costs(&state, None, None, None).kept.is_empty());
    }

    fn state_ack() -> Ack {
        Ack {
            mode: AckMode::Rearm,
            acked_through_interval: Some(ts(NOV)),
            tripped_level: TripLevel::L100,
            cost_at_ack: BTreeMap::new(),
            budget_amount: None,
            raised_at: None,
        }
    }

    #[test]
    fn invalid_budget_records_are_counted_per_interval() {
        let history = concat!(
            r#"{"budget":"0","cost":"0.2","interval":"2026-11-01T07:00:00Z","key":"a"}"#,
            "\n",
            r#"{"budget":"-1","cost":"0.3","interval":"2026-11-01T07:00:00Z","key":"b"}"#,
            "\n",
            r#"{"budget":"1","cost":"0.4","interval":"2026-11-01T07:00:00Z","key":"c"}"#,
            "\n",
            r#"{"budget":"0","cost":"0.1","interval":"2026-10-01T07:00:00Z","key":"d"}"#,
            "\n",
        );
        assert_eq!(invalid_budget_records(history.as_bytes(), &ts(NOV)), 2);
        assert_eq!(invalid_budget_records(b"", &ts(NOV)), 0);
    }

    #[test]
    fn interval_start_is_the_pacific_month_start() {
        let at = |seconds: i64| UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap());
        let nov = instant(&ts(NOV)).0;
        assert_eq!(interval_start(at(nov)).as_str(), NOV);
        assert_eq!(interval_start(at(nov + 86_400 * 20)).as_str(), NOV);
        assert_eq!(interval_start(at(nov - 1)).as_str(), "2026-10-01T07:00:00Z");
        assert_eq!(month_start(2027, 1), instant(&ts("2027-01-01T08:00:00Z")).0);
    }

    #[test]
    fn the_latest_recorded_rate_of_the_interval_wins() {
        let with_rate = |cost: &str, rate: &str, at: &str| {
            line(cost, 0, false).replace(
                "\"test\":false",
                &format!("\"test\":false,\"rate\":\"{rate}\",\"recorded_at\":\"{at}\""),
            )
        };
        let nov = ts(NOV);
        assert_eq!(latest_rate(line("0.5", 0, false).as_bytes(), &nov), None);
        let history = format!(
            "{}{}{}{}",
            with_rate("0.2", "0.3", "2026-11-20T11:00:00Z"),
            with_rate("0.1", "0.05", "2026-11-20T10:00:00Z"),
            line("0.6", 0, false),
            with_rate("0.3", "bad", "2026-11-20T12:00:00Z"),
        );
        assert_eq!(latest_rate(history.as_bytes(), &nov), Some(amount("0.3")));
        // A tripwire line with its rate counts; one of another interval does not.
        let tripwire = format!(
            "{{\"interval\":\"{NOV}\",\"key\":\"{NOV}|tripwire|x\",\"rate\":\"0.9\",\
             \"recorded_at\":\"2026-11-20T13:00:00Z\",\"source\":\"tripwire\"}}\n"
        );
        let both = format!("{history}{tripwire}");
        assert_eq!(latest_rate(both.as_bytes(), &nov), Some(amount("0.9")));
        let december = ts("2026-12-01T08:00:00Z");
        assert_eq!(latest_rate(both.as_bytes(), &december), None);
    }

    #[test]
    fn a_trip_without_a_record_of_its_spend_is_noticed() {
        let state = tripped(TripLevel::L50);
        assert!(trip_spend_unrecorded(&state, None));
        assert!(trip_spend_unrecorded(&state, Some(b"")));
        // A real record of the interval tells the spend, whatever its level.
        assert!(!trip_spend_unrecorded(
            &state,
            Some(line("0.2", 0, false).as_bytes())
        ));
        // A test record at the trip level: a test tripped it.
        assert!(!trip_spend_unrecorded(
            &state,
            Some(line("0.5", 50, true).as_bytes())
        ));
        assert!(trip_spend_unrecorded(
            &state,
            Some(line("0.2", 0, true).as_bytes())
        ));
        // Nothing tripped, or the trip was in another interval.
        assert!(!trip_spend_unrecorded(&tripped(TripLevel::L0), None));
        let mut older = tripped(TripLevel::L50);
        older.trip_interval = Some(ts("2026-10-01T07:00:00Z"));
        assert!(!trip_spend_unrecorded(&older, None));
    }
}
