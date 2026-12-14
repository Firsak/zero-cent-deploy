//! Kill-switch state `gs://zcd-state-<projnum>/killswitch/state.json`, the Rust side of the
//! contract owned by the Python kill switch.
//!
//! * The JSON Schema is `killswitch/schema/state.schema.json`; the golden files in
//!   `killswitch/tests/fixtures/state/` pin the exact bytes. Every golden file parses here and
//!   serialises back to identical bytes (test `crates/zcd-core/tests/ks_state_golden.rs`).
//! * Canonical encoding ([`KsState::to_canonical_bytes`]): keys sorted at every level, 2-space
//!   indent, `": "` and `","` separators, UTF-8 without ASCII escaping, trailing newline. This is
//!   Python's `json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"`.
//! * Every field is always present, absent values are `null`; a missing key is an error, as are
//!   unknown keys ([`KsState::parse`] rejects what the Python reader rejects, so both sides agree
//!   on what "corrupt" means). The exceptions: `scaling` of the intent and of `restore_pending`,
//!   and `alerted` of the intent, are written only when they hold an entry and read as empty when
//!   missing, so objects without them stay valid both ways.
//! * Money is a decimal string ([`Amount`], fixed point, never `f64`); interval keys are the raw
//!   `costIntervalStart` strings ([`Timestamp`]).
//! * Schema 1 is the state of a zero-cost project; schema 2 the state of the paid project of a
//!   graduated app: schema 1 plus [`GraduateState`]. Both are read; schema 1 with `graduate` or
//!   schema 2 without it is corrupt. The written `schema` follows `graduate`.
//!
//! zcd writes this object in `zcd init` (create-only, [`KsState::fresh`]), in `zcd revive` and in
//! `zcd doctor --repair-state`, always with `ifGenerationMatch`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::ports::{Money, ObjectName, ProjectNumber, ServiceScaling};

/// Format version of the state object (`schema`) of a zero-cost project.
pub const STATE_SCHEMA: u32 = 1;
/// Format version of the state of a graduated app's paid project: [`STATE_SCHEMA`] plus
/// [`KsState::graduate`]. Any version other than these two is "corrupt".
pub const STATE_SCHEMA_GRADUATE: u32 = 2;
/// Object name of the state inside the state bucket.
pub const STATE_OBJECT: &str = "killswitch/state.json";
/// Mirror label on the kill-switch service: the trip level CI reads.
pub const LABEL_KS_LEVEL: &str = "zcd-ks-level";
/// Label on the kill-switch service, next to [`LABEL_KS_LEVEL`]: the kill switch closed the
/// project while its state object refused every write, at this UTC time
/// (`20261114t161500z`). Its labels are then the only record of the trip; `zcd revive` removes
/// it.
pub const LABEL_KS_DEGRADED: &str = "zcd-ks-degraded";
/// On a VM the kill switch stopped while its state refused writes, next to
/// [`LABEL_KS_DEGRADED`]: the status it had ([`PREV_STATUS_RUNNING`]: only running VMs are
/// stopped).
pub const LABEL_PREV_STATUS: &str = "zcd-prev-status";
/// The one [`LABEL_PREV_STATUS`] value.
pub const PREV_STATUS_RUNNING: &str = "running";

/// `message` of a `SITE_DISABLE` release the kill switch made while its state refused writes:
/// names the episode (the [`LABEL_KS_DEGRADED`] value of the kill switch). Same text as the kill
/// switch writes.
pub fn degraded_release_message(episode: &str) -> String {
    format!("{LABEL_KS_DEGRADED}={episode}")
}

/// The time a [`LABEL_KS_DEGRADED`] value names (`20261114t161500z` → `2026-11-14T16:15:00Z`);
/// `None` for a value of another form.
pub fn degraded_since(value: &str) -> Option<Timestamp> {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);
    if bytes.len() != 16 || bytes[8] != b't' || bytes[15] != b'z' || !digits(0..8) || !digits(9..15)
    {
        return None;
    }
    let text = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &value[0..4],
        &value[4..6],
        &value[6..8],
        &value[9..11],
        &value[11..13],
        &value[13..15]
    );
    Timestamp::parse(&text).ok()
}
/// Mirror label on the project: the hard-stop mode (`on`/`off`); the state object is the
/// authority.
pub const LABEL_HARD_STOP: &str = "zcd-hard-stop";
/// Mirror label on the project: the traffic tripwire's percent of the budget per hour, or
/// `off` ([`Tripwire::label`]); the state object is the authority.
pub const LABEL_TRIPWIRE: &str = "zcd-tripwire";
/// Mirror label on the project: `on` while zcd's alert policies exist (`--fast-alerts`).
pub const LABEL_FAST_ALERTS: &str = "zcd-fast-alerts";
/// Traffic tripwire threshold when `zcd init` set none: 10 % of the budget per hour.
pub const DEFAULT_TRIPWIRE_PERCENT: u8 = 10;
/// Highest tripwire percent `zcd init --tripwire` accepts.
pub const MAX_TRIPWIRE_PERCENT: u8 = 100;
/// The tripwire never trips below this spend per hour, whatever the budget (the kill switch's
/// `tripwire.MIN_THRESHOLD_PER_HOUR`).
pub const MIN_TRIPWIRE_PER_HOUR: &str = "0.05";
/// Longest `tripwire.tripped.detail`.
const MAX_DETAIL_CHARS: usize = 300;

/// State bucket of a project: `zcd-state-<projnum>` (Standard, `us-central1`).
pub fn state_bucket(number: ProjectNumber) -> String {
    format!("zcd-state-{}", number.0)
}

/// `gs://zcd-state-<projnum>/killswitch/state.json`.
pub fn state_object(number: ProjectNumber) -> ObjectName {
    ObjectName {
        bucket: state_bucket(number),
        object: STATE_OBJECT.to_owned(),
    }
}

/// Why a state object was refused. The CLI treats all of them alike: exit
/// [`crate::ks_guard::EXIT_STATE_INVALID`] until `zcd doctor --repair-state`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KsStateError {
    /// Not JSON, or JSON that does not match schema 1 or 2.
    #[error("kill-switch state is corrupt: {0}")]
    Corrupt(String),
    /// Encoding refused: the state breaks a rule [`KsState::validate`] checks (see
    /// [`KsState::to_canonical_bytes`]), or serde failed (cannot happen for this module's types).
    #[error("cannot encode the kill-switch state: {0}")]
    Encode(String),
}

fn corrupt(message: impl Into<String>) -> KsStateError {
    KsStateError::Corrupt(message.into())
}

// ---------------------------------------------------------------------------------------------
// Amount (decimal money)
// ---------------------------------------------------------------------------------------------

/// Number of fractional digits [`Amount`] keeps.
const AMOUNT_SCALE: u32 = 18;
/// 10^18.
const AMOUNT_ONE: i128 = 1_000_000_000_000_000_000;
/// 10^9: one nano unit in [`Amount`] steps.
const NANO_STEP: i128 = 1_000_000_000;
/// Longest integer part accepted: 10^20 · 10^18 < i128::MAX.
const MAX_INTEGER_DIGITS: usize = 20;

/// Money as a decimal string (`"0.55"`, `"1"`, `"0.02"`), stored as fixed point with 18
/// fractional digits. Never a float: budget thresholds must compare exactly.
/// Serialised in the canonical form of the schema: no exponent, no trailing zeros, no
/// `-0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(i128);

impl Amount {
    /// 0.
    pub const ZERO: Self = Self(0);
    /// 1: the zcd budget amount in the billing account's currency.
    pub const ONE: Self = Self(AMOUNT_ONE);

    /// A whole number of currency units.
    pub fn from_units(units: i64) -> Self {
        Self(i128::from(units) * AMOUNT_ONE)
    }

    /// From Google's `units` + `nanos` money form (Budgets API).
    pub fn from_money(money: &Money) -> Self {
        Self(i128::from(money.units) * AMOUNT_ONE + i128::from(money.nanos) * NANO_STEP)
    }

    /// Google's `units` + `nanos` form; `None` if the amount has more than 9 fractional digits
    /// or does not fit `i64` units.
    pub fn to_units_nanos(self) -> Option<(i64, i32)> {
        if self.0 % NANO_STEP != 0 {
            return None;
        }
        let units = i64::try_from(self.0 / AMOUNT_ONE).ok()?;
        let nanos = i32::try_from((self.0 % AMOUNT_ONE) / NANO_STEP).ok()?;
        Some((units, nanos))
    }

    /// `true` for amounts greater than zero.
    pub fn is_positive(self) -> bool {
        self.0 > 0
    }

    /// `self · factor`, exactly; `None` on overflow (`zcd revive --raise-budget` compares the
    /// new amount with 2 · the current spend).
    pub fn checked_mul(self, factor: i64) -> Option<Self> {
        self.0.checked_mul(i128::from(factor)).map(Self)
    }

    /// `self + other`, exactly; `None` on overflow.
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// `self / 2`, exact for every amount with at most 17 fractional digits (display of a 50 %
    /// threshold).
    pub fn half(self) -> Self {
        Self(self.0 / 2)
    }

    /// `self · percent / 100`, rounded up to the last of the 18 fractional digits, so a
    /// threshold computed from it is never below the exact value (a trip level's spend floor,
    /// `revive`). `None` on overflow.
    pub fn percent(self, percent: u8) -> Option<Self> {
        let product = self.0.checked_mul(i128::from(percent))?;
        Some(Self(
            product.div_euclid(100) + i128::from(product.rem_euclid(100) != 0),
        ))
    }
}

impl FromStr for Amount {
    type Err = KsStateError;

    /// Accepts exactly the canonical form of the schema pattern
    /// `^(0|-?(0\.[0-9]*[1-9]|[1-9][0-9]*(\.[0-9]*[1-9])?))$`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || corrupt(format!("`{text}` is not a canonical decimal string"));
        if text == "0" {
            return Ok(Self::ZERO);
        }
        let (negative, body) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (integer, fraction) = match body.split_once('.') {
            Some((integer, fraction)) => (integer, Some(fraction)),
            None => (body, None),
        };
        let all_digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !all_digits(integer) || (integer.len() > 1 && integer.starts_with('0')) {
            return Err(invalid());
        }
        if let Some(fraction) = fraction
            && (!all_digits(fraction) || fraction.ends_with('0'))
        {
            return Err(invalid());
        }
        if integer == "0" && fraction.is_none() {
            // "-0" (bare "0" returned above).
            return Err(invalid());
        }
        let fraction = fraction.unwrap_or("");
        if integer.len() > MAX_INTEGER_DIGITS || fraction.len() > AMOUNT_SCALE as usize {
            return Err(corrupt(format!(
                "`{text}` is outside the supported range (≤ {MAX_INTEGER_DIGITS} integer and \
                 ≤ {AMOUNT_SCALE} fractional digits)"
            )));
        }
        let parse = |digits: &str| digits.parse::<i128>().map_err(|_| invalid());
        let mut value = parse(integer)? * AMOUNT_ONE;
        if !fraction.is_empty() {
            let padding = AMOUNT_SCALE - fraction.len() as u32;
            value += parse(fraction)? * 10_i128.pow(padding);
        }
        Ok(Self(if negative { -value } else { value }))
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return f.write_str("0");
        }
        let sign = if self.0 < 0 { "-" } else { "" };
        let magnitude = self.0.unsigned_abs();
        let one = AMOUNT_ONE.unsigned_abs();
        let integer = magnitude / one;
        let fraction = magnitude % one;
        if fraction == 0 {
            return write!(f, "{sign}{integer}");
        }
        let digits = format!("{fraction:018}");
        write!(f, "{sign}{integer}.{}", digits.trim_end_matches('0'))
    }
}

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------------------------
// Timestamp
// ---------------------------------------------------------------------------------------------

/// RFC 3339 timestamp kept as its original string: interval keys are the raw `costIntervalStart`
/// strings of budget messages and must round-trip byte for byte. zcd writes UTC
/// `YYYY-MM-DDTHH:MM:SSZ` ([`Timestamp::from_system_time`]); readers accept any offset and
/// fractional seconds (schema `$defs/timestamp`). Ordering is by string, as Python's `sorted`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Timestamp(String);

impl Timestamp {
    /// Validates the schema pattern plus calendar ranges (Python's `datetime.fromisoformat`
    /// rejects `2026-13-01T…` too).
    pub fn parse(text: &str) -> Result<Self, KsStateError> {
        if valid_timestamp(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(corrupt(format!("`{text}` is not an RFC 3339 timestamp")))
        }
    }

    /// `YYYY-MM-DDTHH:MM:SSZ` in UTC, whole seconds; times before 1970 clamp to the epoch.
    pub fn from_system_time(time: SystemTime) -> Self {
        let seconds = time
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
        let rest = seconds % 86_400;
        let (year, month, day) = civil_from_days(days);
        Self(format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rest / 3600,
            (rest % 3600) / 60,
            rest % 60
        ))
    }

    /// The timestamp string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$` with valid calendar fields.
fn valid_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = bytes.get(range)?;
        if part.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(part).ok()?.parse().ok()
        } else {
            None
        }
    };
    let separators = bytes.len() >= 19
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':';
    if !separators {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0..4),
        number(5..7),
        number(8..10),
        number(11..13),
        number(14..16),
        number(17..19),
    ) else {
        return false;
    };
    let calendar = (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if !calendar {
        return false;
    }
    let mut rest = &bytes[19..];
    if let Some(fraction) = rest.strip_prefix(b".") {
        let digits = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        rest = &fraction[digits..];
    }
    match rest {
        b"Z" => true,
        [sign, h1, h2, b':', m1, m2] if *sign == b'+' || *sign == b'-' => {
            let digits = [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit());
            let hours = u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0');
            let minutes = u32::from(m1 - b'0') * 10 + u32::from(m2 - b'0');
            digits && hours <= 23 && minutes <= 59
        }
        _ => false,
    }
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Proleptic Gregorian date of a day count since 1970-01-01 (Howard Hinnant's algorithm).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

// ---------------------------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------------------------

/// Trip level: 0, 50 or 100. Serialised as the bare integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TripLevel {
    L0,
    L50,
    L100,
}

impl TripLevel {
    /// 0, 50 or 100.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::L0 => 0,
            Self::L50 => 50,
            Self::L100 => 100,
        }
    }

    /// The level for 0, 50 or 100; `None` otherwise.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::L0),
            50 => Some(Self::L50),
            100 => Some(Self::L100),
            _ => None,
        }
    }

    /// Decodes the `zcd-ks-level` label value (`"0"`, `"50"`, `"100"` exactly).
    pub fn from_label(value: &str) -> Option<Self> {
        match value {
            "0" => Some(Self::L0),
            "50" => Some(Self::L50),
            "100" => Some(Self::L100),
            _ => None,
        }
    }

    /// The `zcd-ks-level` label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::L0 => "0",
            Self::L50 => "50",
            Self::L100 => "100",
        }
    }
}

impl Serialize for TripLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for TripLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u64::deserialize(deserializer)?;
        u8::try_from(value)
            .ok()
            .and_then(Self::from_u8)
            .ok_or_else(|| serde::de::Error::custom(format!("level {value} is not 0, 50 or 100")))
    }
}

/// Cloud Run ingress before the kill switch closed a service; never `INTERNAL_ONLY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PriorIngress {
    #[serde(rename = "INGRESS_TRAFFIC_ALL")]
    All,
    #[serde(rename = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER")]
    InternalLoadBalancer,
}

/// Cloud Run v2 `Service.scaling.scalingMode` of a prior scaling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScalingMode {
    /// Also stored when the API left the mode out.
    #[serde(rename = "AUTOMATIC")]
    Automatic,
    /// Also stored for a mode the kill switch does not know.
    #[serde(rename = "MANUAL")]
    Manual,
}

/// Service-level scaling of a service before the kill switch set it to automatic with no
/// instance kept; `zcd revive` restores it (schema README).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorScaling {
    pub scaling_mode: ScalingMode,
    /// 0 when the API left it out.
    pub min_instance_count: u32,
    /// `None` when the API left it out (never sent back).
    #[serde(deserialize_with = "present")]
    pub max_instance_count: Option<u32>,
    /// `None` when the API left it out (never sent back).
    #[serde(deserialize_with = "present")]
    pub manual_instance_count: Option<u32>,
}

impl From<PriorScaling> for ServiceScaling {
    fn from(prior: PriorScaling) -> Self {
        Self {
            manual: prior.scaling_mode == ScalingMode::Manual,
            min_instances: prior.min_instance_count,
            max_instances: prior.max_instance_count,
            manual_instances: prior.manual_instance_count,
        }
    }
}

/// Highest count Cloud Run's `int32` fields hold.
const MAX_COUNT: u32 = i32::MAX as u32;

/// Progress of the kill switch's actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IntentStatus {
    /// Reversible stops.
    Acting,
    /// Billing unlink started.
    Unlinking,
    /// Billing unlinked.
    Done,
}

/// How message levels are computed after `zcd revive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckMode {
    /// Default: thresholds that tripped become relative to the spend at revive time.
    Rearm,
    /// `zcd revive --raise-budget`: thresholds from the raised budget.
    RaiseBudget,
}

/// Hard-stop (billing unlink at 100%) mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HardStopMode {
    On,
    Off,
}

impl HardStopMode {
    /// The `zcd-hard-stop` mirror label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

/// Deserialises a field that must be present even when its value is `null`. serde treats a
/// missing `Option` field as `None` unless a `deserialize_with` function is set.
fn present<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer)
}

/// Restore data of one Hosting site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteIntent {
    /// `sites/<site>/versions/<id>` released before `SITE_DISABLE`; `None` when rebuilt.
    #[serde(deserialize_with = "present")]
    pub prior_version: Option<String>,
    /// Full Hosting config of `prior_version` for `zcd route --rebuild`, kept verbatim.
    #[serde(deserialize_with = "present")]
    pub config_json: Option<Map<String, Value>>,
}

/// What the kill switch closed and how to restore it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    /// `billingAccounts/<id>`, recorded before any unlink.
    #[serde(deserialize_with = "present")]
    pub billing_account: Option<String>,
    /// Full Cloud Run service name → prior ingress.
    pub services: BTreeMap<String, PriorIngress>,
    /// Hosting site id → restore data.
    pub sites: BTreeMap<String, SiteIntent>,
    /// VMs that were running (`projects/<p>/zones/<z>/instances/<n>`), sorted and unique.
    pub vms: BTreeSet<String>,
    pub status: IntentStatus,
    /// When the kill switch last wrote `status = unlinking` (same CAS write, right before the
    /// unlink call); `null` otherwise (schema README).
    #[serde(deserialize_with = "present")]
    pub unlink_requested_at: Option<Timestamp>,
    /// Full Cloud Run service name → prior service-level scaling, for services whose scaling
    /// kept instances running. Written only when not empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scaling: BTreeMap<String, PriorScaling>,
    /// Full Cloud Run service names the kill switch already reported (ALERT) in this trip as
    /// left running: a revision template that keeps instances or CPU, or a service it may not
    /// change. Once per trip; `zcd revive` drops it (not part of [`RestorePending`]). Written
    /// only when not empty.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub alerted: BTreeSet<String>,
}

/// Items `zcd revive` already restored, each marked with a CAS write.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restored {
    pub services: BTreeSet<String>,
    pub sites: BTreeSet<String>,
    pub vms: BTreeSet<String>,
}

/// Copy of the intent while `zcd revive` restores, plus the restored items. The schema
/// extends the intent body with `restored`; serde cannot combine `flatten` with
/// `deny_unknown_fields`, so the fields are repeated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestorePending {
    #[serde(deserialize_with = "present")]
    pub billing_account: Option<String>,
    pub services: BTreeMap<String, PriorIngress>,
    pub sites: BTreeMap<String, SiteIntent>,
    pub vms: BTreeSet<String>,
    pub status: IntentStatus,
    #[serde(deserialize_with = "present")]
    pub unlink_requested_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scaling: BTreeMap<String, PriorScaling>,
    pub restored: Restored,
}

/// Written by `zcd revive`; changes how message levels are computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub mode: AckMode,
    /// `last_interval_seen` at revive time.
    #[serde(deserialize_with = "present")]
    pub acked_through_interval: Option<Timestamp>,
    /// `trip_level` at revive time.
    pub tripped_level: TripLevel,
    /// Highest recorded spend per interval (current and previous) at revive time.
    pub cost_at_ack: BTreeMap<Timestamp, Amount>,
    /// Raised budget (`raise_budget` only, > 0).
    #[serde(deserialize_with = "present")]
    pub budget_amount: Option<Amount>,
    /// When the budget was raised (`raise_budget` only).
    #[serde(deserialize_with = "present")]
    pub raised_at: Option<Timestamp>,
}

/// Single authority on the hard stop; the `zcd-hard-stop` project label only mirrors it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardStop {
    pub mode: HardStopMode,
    /// Who typed `--accept-hard-stop=<project-id>` (account e-mail), `None` when unknown.
    #[serde(deserialize_with = "present")]
    pub consented_by: Option<String>,
    #[serde(deserialize_with = "present")]
    pub consented_at: Option<Timestamp>,
    /// The project the consent is bound to.
    pub project_id: String,
}

/// What raised a trip of the traffic tripwire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TripwireSource {
    /// The kill switch's Cloud Monitoring reading on a budget message.
    Metrics,
    /// An opened incident of zcd's alert policy (`zcd init --fast-alerts`).
    Alert,
}

impl TripwireSource {
    /// How status, audit and the dashboard name it.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Metrics => "traffic tripwire (Cloud Monitoring metrics)",
            Self::Alert => "traffic tripwire (alert policy incident)",
        }
    }
}

/// The trip the traffic tripwire raised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TripwireTrip {
    pub source: TripwireSource,
    pub at: Timestamp,
    /// Estimated spend per hour (metrics only).
    #[serde(deserialize_with = "present")]
    pub rate: Option<Amount>,
    /// Spend per hour that trips (metrics only).
    #[serde(deserialize_with = "present")]
    pub threshold: Option<Amount>,
    /// One line on what was seen.
    pub detail: String,
}

/// Traffic tripwire settings and its last trip (schema README). Absent from the object while
/// nothing set it: then every field has its default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tripwire {
    /// Percent of the budget per hour that trips; `None` = [`DEFAULT_TRIPWIRE_PERCENT`],
    /// 0 = off. Written by `zcd init`.
    #[serde(deserialize_with = "present")]
    pub percent_per_hour: Option<u8>,
    /// zcd's alert policies exist (`zcd init --fast-alerts`).
    pub fast_alerts: bool,
    /// The last `zcd revive`: the tripwire counts only traffic after it.
    #[serde(deserialize_with = "present")]
    pub acked_at: Option<Timestamp>,
    /// Set when the tripwire raised the current trip, cleared when a budget message raises it.
    #[serde(deserialize_with = "present")]
    pub tripped: Option<TripwireTrip>,
}

impl Tripwire {
    /// The percent in effect.
    pub fn percent(&self) -> u8 {
        self.percent_per_hour.unwrap_or(DEFAULT_TRIPWIRE_PERCENT)
    }

    /// The `zcd-tripwire` mirror value of `percent`: the number, `off` for 0.
    pub fn label(percent: u8) -> String {
        if percent == 0 {
            "off".to_owned()
        } else {
            percent.to_string()
        }
    }

    /// The tripwire threshold per hour for a budget of `budget`: `percent` of it, at least
    /// [`MIN_TRIPWIRE_PER_HOUR`]; `None` when off.
    pub fn threshold(percent: u8, budget: Amount) -> Option<Amount> {
        if percent == 0 {
            return None;
        }
        let floor: Amount = MIN_TRIPWIRE_PER_HOUR.parse().ok()?;
        Some(budget.percent(percent)?.max(floor))
    }
}

/// What the kill switch of a graduated app does when the spend reaches the ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnCeiling {
    /// Closes nothing; records [`GraduateState::ceiling_alert`] and alerts.
    Alert,
    /// Reversible stop (the default).
    Stop,
    /// Reversible stop, billing unlink at 100 %: the hard stop is on.
    Unlink,
}

impl OnCeiling {
    /// The `zcd-grad-on-ceiling` mirror value (also the state value).
    pub fn label(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Stop => "stop",
            Self::Unlink => "unlink",
        }
    }

    /// The value for `alert`, `stop` or `unlink`; `None` otherwise.
    pub fn from_label(value: &str) -> Option<Self> {
        match value {
            "alert" => Some(Self::Alert),
            "stop" => Some(Self::Stop),
            "unlink" => Some(Self::Unlink),
            _ => None,
        }
    }

    /// The hard-stop mode that goes with it: on exactly for [`OnCeiling::Unlink`].
    pub fn hard_stop(self) -> HardStopMode {
        if self == Self::Unlink {
            HardStopMode::On
        } else {
            HardStopMode::Off
        }
    }
}

/// `on_ceiling = alert`: the last budget message that reached the ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeilingAlert {
    /// Its `costIntervalStart`.
    pub interval: Timestamp,
    /// Its `costAmount`.
    pub cost: Amount,
    /// When the kill switch recorded it.
    pub at: Timestamp,
}

/// Ceiling settings of a graduated app (schema 2), written by `zcd graduate` in its paid
/// project. The project labels `zcd-grad-*` mirror them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraduateState {
    /// The app the project was made for.
    pub app: String,
    /// Monthly ceiling in [`Self::currency`], > 0. The kill switch takes the ceiling from here,
    /// not from the budget amount of a message.
    pub ceiling: Amount,
    /// ISO 4217 code of the billing account, upper case.
    pub currency: String,
    /// Fixed monthly cost a stop does not remove (database, stored data), >= 0.
    pub fixed_monthly: Amount,
    /// The hard stop is on exactly with [`OnCeiling::Unlink`]; [`HardStop`] is the authority.
    pub on_ceiling: OnCeiling,
    /// ID of the guard budget (the `budgetId` attribute of its messages).
    pub budget_id: String,
    /// Lower-case hex sha256 of the prices object the ceiling was planned with
    /// ([`crate::reconcile::graduate::prices::GraduatePrices::prices_sha256`]).
    pub prices_sha256: String,
    /// Only with [`OnCeiling::Alert`]: the last message that reached the ceiling.
    #[serde(deserialize_with = "present")]
    pub ceiling_alert: Option<CeilingAlert>,
}

impl GraduateState {
    /// The rules serde types alone do not express.
    fn validate(&self) -> Result<(), KsStateError> {
        if self.app.is_empty() || self.budget_id.is_empty() {
            return Err(corrupt("graduate: app and budget_id must not be empty"));
        }
        if !self.ceiling.is_positive() {
            return Err(corrupt("graduate.ceiling must be positive"));
        }
        if self.fixed_monthly < Amount::ZERO {
            return Err(corrupt("graduate.fixed_monthly must not be negative"));
        }
        if !valid_currency(&self.currency) {
            return Err(corrupt(format!(
                "graduate.currency `{}` is not an upper-case ISO 4217 code",
                self.currency
            )));
        }
        if !valid_sha256_hex(&self.prices_sha256) {
            return Err(corrupt(
                "graduate.prices_sha256: expected 64 lower-case hex digits",
            ));
        }
        Ok(())
    }
}

/// Three ASCII upper-case letters (ISO 4217 form; the code itself is not looked up).
pub(crate) fn valid_currency(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase())
}

/// 64 lower-case hex digits.
pub(crate) fn valid_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The whole state object (schema 1, or 2 with [`KsState::graduate`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KsState {
    /// [`STATE_SCHEMA`], or [`STATE_SCHEMA_GRADUATE`] with [`Self::graduate`]. The written value
    /// always follows `graduate` ([`Self::to_canonical_bytes`]).
    pub schema: u32,
    /// `true` if the kill switch rebuilt the object from mirrors; deploys refuse with exit 21
    /// until `zcd doctor --repair-state`.
    pub rebuilt: bool,
    pub trip_level: TripLevel,
    #[serde(deserialize_with = "present")]
    pub tripped_at: Option<Timestamp>,
    /// `<trip_interval>/<trip_level>`.
    #[serde(deserialize_with = "present")]
    pub trip_key: Option<String>,
    #[serde(deserialize_with = "present")]
    pub trip_interval: Option<Timestamp>,
    /// Required while `trip_level ≥ 50`.
    #[serde(deserialize_with = "present")]
    pub intent: Option<Intent>,
    #[serde(deserialize_with = "present")]
    pub restore_pending: Option<RestorePending>,
    #[serde(deserialize_with = "present")]
    pub ack: Option<Ack>,
    #[serde(deserialize_with = "present")]
    pub last_interval_seen: Option<Timestamp>,
    pub hard_stop: HardStop,
    /// Written only when set; missing (or `null`) means the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripwire: Option<Tripwire>,
    /// Schema 2 only: the paid project of a graduated app. Missing (or `null`) in schema 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graduate: Option<GraduateState>,
}

impl KsState {
    /// The traffic tripwire's percent in effect (the default without settings).
    pub fn tripwire_percent(&self) -> u8 {
        self.tripwire
            .as_ref()
            .map_or(DEFAULT_TRIPWIRE_PERCENT, Tripwire::percent)
    }

    /// `true` while zcd's alert policies are recorded as existing.
    pub fn fast_alerts(&self) -> bool {
        self.tripwire.as_ref().is_some_and(|tw| tw.fast_alerts)
    }

    /// The tripwire trip behind the current `trip_level`, if the traffic tripwire raised it.
    pub fn tripwire_trip(&self) -> Option<&TripwireTrip> {
        if self.trip_level < TripLevel::L50 {
            return None;
        }
        self.tripwire.as_ref().and_then(|tw| tw.tripped.as_ref())
    }

    /// The object `zcd init` creates (create-only, `ifGenerationMatch=0`): nothing tripped, no
    /// ack, hard stop as consented.
    pub fn fresh(hard_stop: HardStop) -> Self {
        Self {
            schema: STATE_SCHEMA,
            rebuilt: false,
            trip_level: TripLevel::L0,
            tripped_at: None,
            trip_key: None,
            trip_interval: None,
            intent: None,
            restore_pending: None,
            ack: None,
            last_interval_seen: None,
            hard_stop,
            tripwire: None,
            graduate: None,
        }
    }

    /// The object `zcd graduate` creates in the paid project (schema 2). The hard-stop mode
    /// must go with `graduate.on_ceiling` ([`OnCeiling::hard_stop`]), or [`Self::validate`]
    /// refuses it.
    pub fn fresh_graduate(hard_stop: HardStop, graduate: GraduateState) -> Self {
        let mut state = Self::fresh(hard_stop);
        state.set_graduate(Some(graduate));
        state
    }

    /// Sets or removes the graduate settings and the schema version that goes with them
    /// (`zcd downgrade` removes them: schema 1 again).
    pub fn set_graduate(&mut self, graduate: Option<GraduateState>) {
        self.schema = Self::schema_for(graduate.is_some());
        self.graduate = graduate;
    }

    /// The schema version of a state with or without graduate settings.
    pub fn schema_for(graduated: bool) -> u32 {
        if graduated {
            STATE_SCHEMA_GRADUATE
        } else {
            STATE_SCHEMA
        }
    }

    /// Parses and validates a state object with the same rules as the Python reader
    /// (`zcd_killswitch.state.loads`): anything unexpected is [`KsStateError::Corrupt`].
    pub fn parse(bytes: &[u8]) -> Result<Self, KsStateError> {
        let state: Self = serde_json::from_slice(bytes)
            .map_err(|err| corrupt(format!("not schema 1 or 2: {err}")))?;
        state.validate()?;
        Ok(state)
    }

    /// Checks the rules serde types alone do not express (schema `minLength`, `const`, the
    /// `if/then` blocks).
    pub fn validate(&self) -> Result<(), KsStateError> {
        self.validate_as(self.schema)
    }

    /// [`Self::validate`] for the state written with `schema`.
    fn validate_as(&self, schema: u32) -> Result<(), KsStateError> {
        if schema != STATE_SCHEMA && schema != STATE_SCHEMA_GRADUATE {
            return Err(corrupt(format!("unsupported schema {schema}")));
        }
        if schema != Self::schema_for(self.graduate.is_some()) {
            return Err(corrupt(format!(
                "schema {schema} {} graduate",
                if self.graduate.is_some() {
                    "with"
                } else {
                    "without"
                }
            )));
        }
        if let Some(graduate) = &self.graduate {
            graduate.validate()?;
            if graduate.on_ceiling.hard_stop() != self.hard_stop.mode {
                return Err(corrupt(format!(
                    "hard_stop.mode {} does not match graduate.on_ceiling {} (on exactly with \
                     unlink)",
                    self.hard_stop.mode.label(),
                    graduate.on_ceiling.label()
                )));
            }
        }
        non_empty_opt(self.trip_key.as_deref(), "trip_key")?;
        if let Some(intent) = &self.intent {
            check_intent_body(
                intent.billing_account.as_deref(),
                &intent.services,
                &intent.sites,
                &intent.vms,
                "intent",
            )?;
            check_scaling(&intent.scaling, "intent")?;
            if intent.alerted.iter().any(String::is_empty) {
                return Err(corrupt("intent.alerted: empty service name"));
            }
        }
        if let Some(pending) = &self.restore_pending {
            check_intent_body(
                pending.billing_account.as_deref(),
                &pending.services,
                &pending.sites,
                &pending.vms,
                "restore_pending",
            )?;
            check_scaling(&pending.scaling, "restore_pending")?;
            let restored = &pending.restored;
            for (what, items) in [
                ("services", &restored.services),
                ("sites", &restored.sites),
                ("vms", &restored.vms),
            ] {
                if items.iter().any(String::is_empty) {
                    return Err(corrupt(format!(
                        "restore_pending.restored.{what}: empty name"
                    )));
                }
            }
        }
        if let Some(ack) = &self.ack {
            if let Some(amount) = ack.budget_amount
                && !amount.is_positive()
            {
                return Err(corrupt("ack.budget_amount must be positive"));
            }
            if ack.mode == AckMode::RaiseBudget
                && (ack.budget_amount.is_none() || ack.raised_at.is_none())
            {
                return Err(corrupt(
                    "ack: raise_budget needs budget_amount and raised_at",
                ));
            }
        }
        non_empty_opt(
            self.hard_stop.consented_by.as_deref(),
            "hard_stop.consented_by",
        )?;
        if self.hard_stop.project_id.is_empty() {
            return Err(corrupt("hard_stop.project_id is empty"));
        }
        if self.trip_level >= TripLevel::L50 && self.intent.is_none() {
            // The intent is always written before trip_level rises.
            return Err(corrupt("trip_level >= 50 without an intent"));
        }
        if let Some(tripwire) = &self.tripwire {
            if tripwire
                .percent_per_hour
                .is_some_and(|percent| percent > MAX_TRIPWIRE_PERCENT)
            {
                return Err(corrupt(format!(
                    "tripwire.percent_per_hour above {MAX_TRIPWIRE_PERCENT}"
                )));
            }
            if let Some(trip) = &tripwire.tripped {
                let chars = trip.detail.chars().count();
                if chars == 0 || chars > MAX_DETAIL_CHARS {
                    return Err(corrupt(format!(
                        "tripwire.tripped.detail: expected 1..{MAX_DETAIL_CHARS} characters"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Canonical bytes, identical to the Python writer's output (see the module docs). The
    /// written `schema` follows [`Self::graduate`], whatever [`Self::schema`] says. A state
    /// that [`Self::parse`] would refuse is not encoded ([`KsStateError::Corrupt`]): no writer
    /// can leave an object both readers reject.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, KsStateError> {
        let schema = Self::schema_for(self.graduate.is_some());
        self.validate_as(schema).map_err(|err| match err {
            KsStateError::Corrupt(reason) => KsStateError::Encode(format!(
                "refusing to write a state that readers reject: {reason}"
            )),
            other => other,
        })?;
        let mut value =
            serde_json::to_value(self).map_err(|err| KsStateError::Encode(err.to_string()))?;
        value["schema"] = schema.into();
        canonical_value_bytes(&value).map_err(|err| KsStateError::Encode(err.to_string()))
    }
}

/// Canonical bytes of a JSON value (module docs): what Python writes with
/// `json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"`. Shared with the prices
/// object of a graduated app.
pub(crate) fn canonical_value_bytes(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = String::new();
    write_pretty_sorted(value, 0, &mut out)?;
    out.push('\n');
    Ok(out.into_bytes())
}

fn non_empty_opt(value: Option<&str>, what: &str) -> Result<(), KsStateError> {
    match value {
        Some("") => Err(corrupt(format!("{what} is an empty string"))),
        _ => Ok(()),
    }
}

/// Service names are not empty and every count fits Cloud Run's `int32`.
fn check_scaling(scaling: &BTreeMap<String, PriorScaling>, what: &str) -> Result<(), KsStateError> {
    if scaling.keys().any(String::is_empty) {
        return Err(corrupt(format!("{what}.scaling: empty service name")));
    }
    for (name, prior) in scaling {
        let counts = [
            Some(prior.min_instance_count),
            prior.max_instance_count,
            prior.manual_instance_count,
        ];
        if counts.into_iter().flatten().any(|count| count > MAX_COUNT) {
            return Err(corrupt(format!(
                "{what}.scaling.{name}: a count above {MAX_COUNT}"
            )));
        }
    }
    Ok(())
}

fn check_intent_body(
    billing_account: Option<&str>,
    services: &BTreeMap<String, PriorIngress>,
    sites: &BTreeMap<String, SiteIntent>,
    vms: &BTreeSet<String>,
    what: &str,
) -> Result<(), KsStateError> {
    non_empty_opt(billing_account, &format!("{what}.billing_account"))?;
    if services.keys().any(String::is_empty) {
        return Err(corrupt(format!("{what}.services: empty service name")));
    }
    for (site, body) in sites {
        non_empty_opt(
            body.prior_version.as_deref(),
            &format!("{what}.sites.{site}.prior_version"),
        )?;
    }
    if vms.iter().any(String::is_empty) {
        return Err(corrupt(format!("{what}.vms: empty instance name")));
    }
    Ok(())
}

/// Pretty JSON with sorted keys, 2-space indent and `": "` separators, like Python's
/// `json.dumps(sort_keys=True, indent=2, ensure_ascii=False)`. Empty containers print as `[]`
/// and `{}` in both. Keys are sorted here, not by relying on serde_json's map type.
fn write_pretty_sorted(
    value: &Value,
    depth: usize,
    out: &mut String,
) -> Result<(), serde_json::Error> {
    let indent = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    match value {
        Value::Object(map) if !map.is_empty() => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                out.push_str(&serde_json::to_string(key)?);
                out.push_str(": ");
                write_pretty_sorted(item, depth + 1, out)?;
            }
            indent(out, depth);
            out.push('}');
        }
        Value::Array(items) if !items.is_empty() => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                write_pretty_sorted(item, depth + 1, out)?;
            }
            indent(out, depth);
            out.push(']');
        }
        Value::Object(_) => out.push_str("{}"),
        Value::Array(_) => out.push_str("[]"),
        scalar => out.push_str(&serde_json::to_string(scalar)?),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn amount(text: &str) -> Amount {
        text.parse().expect("canonical amount")
    }

    #[test]
    fn amounts_round_trip_in_canonical_form() {
        for text in [
            "0",
            "1",
            "0.55",
            "0.02",
            "1.05",
            "-0.5",
            "12345678901234567890",
            "0.000000000000000001",
            "0.30000000000000004",
        ] {
            assert_eq!(amount(text).to_string(), text);
        }
        for bad in [
            "", "-0", "00", "01", "1.", ".5", "1.50", "1e3", "+1", "0.0", "1,5", " 1", "-", "1.2.3",
        ] {
            assert!(bad.parse::<Amount>().is_err(), "{bad:?} must be refused");
        }
        // Outside the fixed-point range: refused, never rounded.
        assert!("0.0000000000000000001".parse::<Amount>().is_err());
        assert!("123456789012345678901".parse::<Amount>().is_err());
    }

    #[test]
    fn percent_rounds_up_and_add_is_exact() {
        assert_eq!(Amount::ONE.percent(50), Some(amount("0.5")));
        assert_eq!(Amount::ONE.percent(100), Some(Amount::ONE));
        assert_eq!(amount("3").percent(50), Some(amount("1.5")));
        assert_eq!(
            amount("0.000000000000000001").percent(50),
            Some(amount("0.000000000000000001")),
            "never below the exact half"
        );
        assert_eq!(
            amount("0.55").checked_add(amount("0.5")),
            Some(amount("1.05"))
        );
    }

    #[test]
    fn amounts_compare_exactly_and_convert_to_units_and_nanos() {
        assert!(amount("0.5") < amount("0.55"));
        assert!(amount("1") > amount("0.999999999"));
        assert_eq!(Amount::ONE, amount("1"));
        assert_eq!(Amount::from_units(3), amount("3"));
        let money = Money {
            currency_code: "EUR".into(),
            units: 0,
            nanos: 10_000_000,
        };
        assert_eq!(Amount::from_money(&money), amount("0.01"));
        assert_eq!(amount("2.5").to_units_nanos(), Some((2, 500_000_000)));
        assert_eq!(amount("-1.25").to_units_nanos(), Some((-1, -250_000_000)));
        assert_eq!(amount("0.0000000001").to_units_nanos(), None);
        assert!(amount("0.01").is_positive());
        assert!(!Amount::ZERO.is_positive());
    }

    #[test]
    fn timestamps_follow_the_schema_pattern_and_calendar() {
        for ok in [
            "2026-11-01T07:00:00Z",
            "2026-11-01T07:00:00.123456Z",
            "2026-11-01T00:00:00-08:00",
            "2024-02-29T23:59:59+05:30",
        ] {
            assert_eq!(Timestamp::parse(ok).expect(ok).as_str(), ok);
        }
        for bad in [
            "2026-11-01",
            "2026-11-01 07:00:00Z",
            "2026-13-01T07:00:00Z",
            "2026-02-29T07:00:00Z",
            "2026-11-01T24:00:00Z",
            "2026-11-01T07:00:60Z",
            "2026-11-01T07:00:00",
            "2026-11-01T07:00:00.Z",
            "2026-11-01T07:00:00+0100",
            "2026-11-01T07:00:00Zjunk",
        ] {
            assert!(Timestamp::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn system_times_format_as_utc_seconds() {
        let at = |secs: u64| Timestamp::from_system_time(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0).as_str(), "1970-01-01T00:00:00Z");
        // 2026-11-07T10:00:00Z.
        assert_eq!(at(1_794_045_600).as_str(), "2026-11-07T10:00:00Z");
        // Leap day.
        assert_eq!(at(1_709_208_000).as_str(), "2024-02-29T12:00:00Z");
    }

    fn hard_stop(mode: HardStopMode) -> HardStop {
        HardStop {
            mode,
            consented_by: None,
            consented_at: None,
            project_id: "zcd-home-4f2a1c".into(),
        }
    }

    #[test]
    fn fresh_state_is_untripped_and_canonical() {
        let state = KsState::fresh(hard_stop(HardStopMode::Off));
        let bytes = state.to_canonical_bytes().expect("encodes");
        let text = String::from_utf8(bytes.clone()).expect("utf-8");
        assert!(text.starts_with("{\n  \"ack\": null,\n  \"hard_stop\": {\n    \"consented_at\""));
        assert!(text.ends_with("\"tripped_at\": null\n}\n"));
        assert_eq!(KsState::parse(&bytes).expect("parses"), state);
    }

    fn fresh_value() -> Value {
        let bytes = KsState::fresh(hard_stop(HardStopMode::On))
            .to_canonical_bytes()
            .expect("encodes");
        serde_json::from_slice(&bytes).expect("json")
    }

    fn refused(value: &Value) -> bool {
        matches!(
            KsState::parse(value.to_string().as_bytes()),
            Err(KsStateError::Corrupt(_))
        )
    }

    #[test]
    fn parse_refuses_what_the_python_reader_refuses() {
        assert!(KsState::parse(b"not json").is_err());
        assert!(KsState::parse(b"{}").is_err());

        let mut missing_null = fresh_value();
        missing_null.as_object_mut().expect("object").remove("ack");
        assert!(
            refused(&missing_null),
            "absent values are null, not missing"
        );

        let mut extra = fresh_value();
        extra["unexpected"] = Value::Bool(true);
        assert!(refused(&extra));

        let mut schema = fresh_value();
        schema["schema"] = 2.into();
        assert!(refused(&schema));

        let mut level = fresh_value();
        level["trip_level"] = 75.into();
        assert!(refused(&level));

        let mut tripped_without_intent = fresh_value();
        tripped_without_intent["trip_level"] = 50.into();
        assert!(refused(&tripped_without_intent));

        let mut empty_project = fresh_value();
        empty_project["hard_stop"]["project_id"] = "".into();
        assert!(refused(&empty_project));

        let mut mode = fresh_value();
        mode["hard_stop"]["mode"] = "maybe".into();
        assert!(refused(&mode));

        let mut float_money = fresh_value();
        float_money["ack"] = serde_json::json!({
            "mode": "rearm",
            "acked_through_interval": null,
            "tripped_level": 50,
            "cost_at_ack": {"2026-11-01T07:00:00Z": 0.55},
            "budget_amount": null,
            "raised_at": null
        });
        assert!(refused(&float_money), "money is a string, never a float");

        let mut raise_without_amount = fresh_value();
        raise_without_amount["ack"] = serde_json::json!({
            "mode": "raise_budget",
            "acked_through_interval": null,
            "tripped_level": 100,
            "cost_at_ack": {},
            "budget_amount": null,
            "raised_at": "2026-11-21T09:00:00Z"
        });
        assert!(refused(&raise_without_amount));

        let mut internal_prior = fresh_value();
        internal_prior["trip_level"] = 50.into();
        internal_prior["intent"] = serde_json::json!({
            "billing_account": null,
            "services": {"projects/p/locations/r/services/s": "INGRESS_TRAFFIC_INTERNAL_ONLY"},
            "sites": {},
            "vms": [],
            "status": "acting"
        });
        assert!(
            refused(&internal_prior),
            "a prior ingress is never internal"
        );
    }

    fn tripped_with_scaling(scaling: Option<Value>) -> Value {
        let mut value = fresh_value();
        value["trip_level"] = 50.into();
        value["intent"] = serde_json::json!({
            "billing_account": null,
            "services": {},
            "sites": {},
            "vms": [],
            "status": "acting",
            "unlink_requested_at": null
        });
        if let Some(scaling) = scaling {
            value["intent"]["scaling"] = scaling;
        }
        value
    }

    #[test]
    fn prior_scaling_is_written_only_when_recorded_and_checked_like_python() {
        // Without the key: valid, and written back without it.
        let state = KsState::parse(tripped_with_scaling(None).to_string().as_bytes())
            .expect("an intent without scaling is valid");
        let intent = state.intent.as_ref().expect("intent");
        assert!(intent.scaling.is_empty());
        let text = String::from_utf8(state.to_canonical_bytes().expect("encodes")).expect("utf-8");
        assert!(!text.contains("\"scaling\""), "{text}");

        let service = "projects/p/locations/r/services/s";
        let entry = serde_json::json!({
            "scaling_mode": "MANUAL",
            "min_instance_count": 0,
            "max_instance_count": null,
            "manual_instance_count": 3
        });
        let state = KsState::parse(
            tripped_with_scaling(Some(serde_json::json!({ service: entry })))
                .to_string()
                .as_bytes(),
        )
        .expect("valid");
        let prior = state.intent.as_ref().expect("intent").scaling[service];
        assert_eq!(prior.scaling_mode, ScalingMode::Manual);
        assert_eq!(ServiceScaling::from(prior).always_on(), 3);
        let text = String::from_utf8(state.to_canonical_bytes().expect("encodes")).expect("utf-8");
        assert!(
            text.contains(
                "    \"scaling\": {\n      \"projects/p/locations/r/services/s\": {\n        \
                 \"manual_instance_count\": 3,\n        \"max_instance_count\": null,\n        \
                 \"min_instance_count\": 0,\n        \"scaling_mode\": \"MANUAL\"\n      }\n    },"
            ),
            "{text}"
        );

        let mut bad = Vec::new();
        for (key, value) in [
            ("scaling_mode", Value::from("FAST")),
            ("min_instance_count", Value::from(-1)),
            ("min_instance_count", Value::from(1.5)),
            ("min_instance_count", Value::from(true)),
            ("min_instance_count", Value::Null),
            ("max_instance_count", Value::from(2_147_483_648_u64)),
            ("extra", Value::from(1)),
        ] {
            let mut entry = entry.clone();
            entry[key] = value;
            bad.push(serde_json::json!({ service: entry }));
        }
        let mut missing = entry.clone();
        missing
            .as_object_mut()
            .expect("object")
            .remove("manual_instance_count");
        bad.push(serde_json::json!({ service: missing }));
        bad.push(serde_json::json!({ "": entry }));
        bad.push(serde_json::json!([]));
        for scaling in bad {
            assert!(
                refused(&tripped_with_scaling(Some(scaling.clone()))),
                "{scaling}"
            );
        }
    }

    #[test]
    fn vms_are_written_sorted_and_unique() {
        let mut value = fresh_value();
        value["trip_level"] = 50.into();
        value["intent"] = serde_json::json!({
            "billing_account": null,
            "services": {},
            "sites": {},
            "vms": ["b", "a", "b"],
            "status": "acting",
            "unlink_requested_at": null
        });
        let state = KsState::parse(value.to_string().as_bytes()).expect("valid");
        let text = String::from_utf8(state.to_canonical_bytes().expect("encodes")).expect("utf-8");
        assert!(
            text.contains("\"vms\": [\n      \"a\",\n      \"b\"\n    ]"),
            "{text}"
        );
    }

    fn graduate(on_ceiling: OnCeiling) -> GraduateState {
        GraduateState {
            app: "my-blog".into(),
            ceiling: amount("10"),
            currency: "EUR".into(),
            fixed_monthly: amount("8"),
            on_ceiling,
            budget_id: "budget-1".into(),
            prices_sha256: "ab".repeat(32),
            ceiling_alert: None,
        }
    }

    #[test]
    fn schema_follows_graduate_and_hard_stop_goes_with_unlink() {
        for on_ceiling in [OnCeiling::Alert, OnCeiling::Stop, OnCeiling::Unlink] {
            let state =
                KsState::fresh_graduate(hard_stop(on_ceiling.hard_stop()), graduate(on_ceiling));
            assert_eq!(state.schema, STATE_SCHEMA_GRADUATE);
            let bytes = state.to_canonical_bytes().expect("encodes");
            assert_eq!(KsState::parse(&bytes).expect("parses"), state);
            assert_eq!(OnCeiling::from_label(on_ceiling.label()), Some(on_ceiling));

            let wrong = if on_ceiling == OnCeiling::Unlink {
                HardStopMode::Off
            } else {
                HardStopMode::On
            };
            let mismatched = KsState::fresh_graduate(hard_stop(wrong), graduate(on_ceiling));
            // The writer refuses it, and so does the reader of such an object.
            let err = mismatched.to_canonical_bytes().expect_err("refused");
            assert!(
                matches!(&err, KsStateError::Encode(m) if m.contains("does not match graduate.on_ceiling")),
                "{on_ceiling:?} with {wrong:?}: {err}"
            );
            let bytes = serde_json::to_vec(&mismatched).expect("json");
            assert!(
                KsState::parse(&bytes).is_err(),
                "{on_ceiling:?} with {wrong:?}"
            );
        }
        assert_eq!(OnCeiling::from_label("pause"), None);

        // Removing graduate writes schema 1 again, whatever the field says.
        let mut state =
            KsState::fresh_graduate(hard_stop(HardStopMode::Off), graduate(OnCeiling::Stop));
        state.graduate = None;
        let bytes = state.to_canonical_bytes().expect("encodes");
        assert_eq!(
            bytes,
            KsState::fresh(hard_stop(HardStopMode::Off))
                .to_canonical_bytes()
                .expect("encodes")
        );
        state.set_graduate(None);
        assert_eq!(state.schema, STATE_SCHEMA);
    }

    #[test]
    fn graduate_fields_are_checked_like_python() {
        let good = KsState::fresh_graduate(hard_stop(HardStopMode::Off), graduate(OnCeiling::Stop));
        let value: Value =
            serde_json::from_slice(&good.to_canonical_bytes().expect("encodes")).expect("json");
        assert!(!refused(&value));
        let mut v1_null = fresh_value();
        v1_null["graduate"] = Value::Null;
        assert!(
            !refused(&v1_null),
            "schema 1 with graduate null reads as without"
        );
        let mutations: Vec<(&str, Value)> = vec![
            ("ceiling", "0".into()),
            ("ceiling", "-1".into()),
            ("ceiling", 10.into()),
            ("fixed_monthly", "-0.5".into()),
            ("currency", "eur".into()),
            ("currency", "EURO".into()),
            ("on_ceiling", "halt".into()),
            ("prices_sha256", "AB".repeat(32).into()),
            ("prices_sha256", "a".repeat(63).into()),
            ("app", "".into()),
            ("budget_id", Value::Null),
            ("extra", 1.into()),
            (
                "ceiling_alert",
                serde_json::json!({"interval": "soon", "cost": "1", "at": "2026-11-20T10:00:00Z"}),
            ),
        ];
        for (key, bad) in mutations {
            let mut value = value.clone();
            value["graduate"][key] = bad.clone();
            assert!(refused(&value), "graduate.{key} = {bad}");
        }
        let mut missing = value.clone();
        missing["graduate"]
            .as_object_mut()
            .expect("object")
            .remove("ceiling_alert");
        assert!(refused(&missing), "every field is present");
        let mut v1_with = value.clone();
        v1_with["schema"] = 1.into();
        assert!(refused(&v1_with));
        let mut v2_null = value.clone();
        v2_null["graduate"] = Value::Null;
        assert!(refused(&v2_null));
        let mut v3 = value;
        v3["schema"] = 3.into();
        assert!(refused(&v3));
    }

    #[test]
    fn labels_and_names() {
        assert_eq!(TripLevel::from_label("50"), Some(TripLevel::L50));
        assert_eq!(TripLevel::from_label("050"), None);
        assert_eq!(TripLevel::L100.label(), "100");
        assert_eq!(HardStopMode::On.label(), "on");
        let object = state_object(ProjectNumber(123_456_789_012));
        assert_eq!(object.bucket, "zcd-state-123456789012");
        assert_eq!(object.object, "killswitch/state.json");
    }
}
