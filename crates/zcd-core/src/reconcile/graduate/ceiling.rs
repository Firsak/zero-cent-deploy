//! The monthly ceiling of a graduated app: how the plan of the create stage splits it, when that
//! plan is refused, and the spend at which the kill switch stops the app.
//!
//! All sums are in the billing account's currency at list prices (Cloud Billing Catalog API,
//! without free tier), for a month of 730 hours (2 628 000 s):
//! - **F**, fixed: monthly costs a stop does not remove (Cloud SQL instance, disk and backups,
//!   stored Firestore data). The create stage prices them and passes them as [`FixedCost`]s.
//! - **M**, idle minimum instances: `min × (cpu · cpu_idle + memory · memory_idle) × 2 628 000`.
//!   They run under the spend cap, and a stop removes them.
//! - **V_run**, **V_other**: variable spend at the current traffic (Monitoring, last 30 days)
//!   in Cloud Run and outside it (Hosting egress over the daily free amount, Firestore
//!   operations).
//! - **R**, reserve: `max(R_min, 1.5 · V_other)`, for spend outside Cloud Run, which the spend cap
//!   does not see. R_min is 1 EUR in the account's currency ([`reserve_min`], kept in the prices
//!   object); a plan without it is refused.
//! - **T**, cap tail: `15 min × max × (cpu · cpu_active + memory · memory_active)`, what Cloud Run
//!   bills until Google enforces the spend cap (about 8 minutes, verified live).
//! - **C**, the Cloud Run spend cap: `cloud_run_cap`, or `P − F − R − T` when it is `auto`.
//!
//! A plan needs `C + F + R + T ≤ P` and `C ≥ M + 1.5 · V_run`, except with
//! `on_ceiling = alert`, which sets no spend cap and stops nothing. F, R, T and the smallest
//! allowed cap are rounded up to the minor unit of the currency (ISO 4217), and a cap is at
//! least one minor unit (Google refuses a zero budget): every rounding errs towards a refusal or
//! an earlier stop. Arithmetic is exact decimal, never floating point.
//!
//! The kill switch stops the app (level 50) when `c + F · L / 730 h + 14 h · r ≥ P`: c is the
//! `costAmount` of a budget message (billing data lags up to about 12 hours, verified live; 14
//! are counted), `[T_start, T_end)` the billing month of its `costIntervalStart` (Pacific time),
//! t its publish time, `L = T_end − t + 14 h` clipped to `[0, T_end − T_start]` (the rest of the
//! month plus the spend c does not show yet) and r the spend rate of the last hour. At `c ≥ P`
//! the level is 100.

use std::fmt;

use crate::ks_state::{Amount, OnCeiling, Timestamp, TripLevel};
use crate::reconcile::graduate::prices::{GraduatePrices, PriceKind};
use crate::reconcile::revive::history::{billing_month, instant, month_start};

/// Seconds in the 730-hour month of the formulas.
pub const MONTH_SECONDS: i64 = 2_628_000;
/// How long Cloud Run keeps billing at full scale after the spend cap is reached: 15 minutes,
/// about twice the enforcement delay verified live.
pub const CAP_TAIL_SECONDS: i64 = 900;
/// Hours of spend the stop threshold adds for the delay of billing data.
pub const BILLING_DELAY_HOURS: i64 = 14;
/// Catalog usage unit of Cloud Run vCPU prices: a vCPU-second.
pub const CPU_UNIT: &str = "s";
/// Catalog usage unit of Cloud Run memory prices: a GiB-second.
pub const MEMORY_UNIT: &str = "GiBy.s";

// ---------------------------------------------------------------------------------------------
// ISO 4217 minor units
// ---------------------------------------------------------------------------------------------

/// ISO 4217 currencies with a minor unit, and the number of its decimal digits; sorted by code.
/// Codes without a minor unit (precious metals, special drawing rights, test codes) are absent.
const MINOR_UNITS: &[(&str, u32)] = &[
    ("AED", 2),
    ("AFN", 2),
    ("ALL", 2),
    ("AMD", 2),
    ("ANG", 2),
    ("AOA", 2),
    ("ARS", 2),
    ("AUD", 2),
    ("AWG", 2),
    ("AZN", 2),
    ("BAM", 2),
    ("BBD", 2),
    ("BDT", 2),
    ("BGN", 2),
    ("BHD", 3),
    ("BIF", 0),
    ("BMD", 2),
    ("BND", 2),
    ("BOB", 2),
    ("BOV", 2),
    ("BRL", 2),
    ("BSD", 2),
    ("BTN", 2),
    ("BWP", 2),
    ("BYN", 2),
    ("BZD", 2),
    ("CAD", 2),
    ("CDF", 2),
    ("CHE", 2),
    ("CHF", 2),
    ("CHW", 2),
    ("CLF", 4),
    ("CLP", 0),
    ("CNY", 2),
    ("COP", 2),
    ("COU", 2),
    ("CRC", 2),
    ("CUP", 2),
    ("CVE", 2),
    ("CZK", 2),
    ("DJF", 0),
    ("DKK", 2),
    ("DOP", 2),
    ("DZD", 2),
    ("EGP", 2),
    ("ERN", 2),
    ("ETB", 2),
    ("EUR", 2),
    ("FJD", 2),
    ("FKP", 2),
    ("GBP", 2),
    ("GEL", 2),
    ("GHS", 2),
    ("GIP", 2),
    ("GMD", 2),
    ("GNF", 0),
    ("GTQ", 2),
    ("GYD", 2),
    ("HKD", 2),
    ("HNL", 2),
    ("HTG", 2),
    ("HUF", 2),
    ("IDR", 2),
    ("ILS", 2),
    ("INR", 2),
    ("IQD", 3),
    ("IRR", 2),
    ("ISK", 0),
    ("JMD", 2),
    ("JOD", 3),
    ("JPY", 0),
    ("KES", 2),
    ("KGS", 2),
    ("KHR", 2),
    ("KMF", 0),
    ("KPW", 2),
    ("KRW", 0),
    ("KWD", 3),
    ("KYD", 2),
    ("KZT", 2),
    ("LAK", 2),
    ("LBP", 2),
    ("LKR", 2),
    ("LRD", 2),
    ("LSL", 2),
    ("LYD", 3),
    ("MAD", 2),
    ("MDL", 2),
    ("MGA", 2),
    ("MKD", 2),
    ("MMK", 2),
    ("MNT", 2),
    ("MOP", 2),
    ("MRU", 2),
    ("MUR", 2),
    ("MVR", 2),
    ("MWK", 2),
    ("MXN", 2),
    ("MXV", 2),
    ("MYR", 2),
    ("MZN", 2),
    ("NAD", 2),
    ("NGN", 2),
    ("NIO", 2),
    ("NOK", 2),
    ("NPR", 2),
    ("NZD", 2),
    ("OMR", 3),
    ("PAB", 2),
    ("PEN", 2),
    ("PGK", 2),
    ("PHP", 2),
    ("PKR", 2),
    ("PLN", 2),
    ("PYG", 0),
    ("QAR", 2),
    ("RON", 2),
    ("RSD", 2),
    ("RUB", 2),
    ("RWF", 0),
    ("SAR", 2),
    ("SBD", 2),
    ("SCR", 2),
    ("SDG", 2),
    ("SEK", 2),
    ("SGD", 2),
    ("SHP", 2),
    ("SLE", 2),
    ("SOS", 2),
    ("SRD", 2),
    ("SSP", 2),
    ("STN", 2),
    ("SVC", 2),
    ("SYP", 2),
    ("SZL", 2),
    ("THB", 2),
    ("TJS", 2),
    ("TMT", 2),
    ("TND", 3),
    ("TOP", 2),
    ("TRY", 2),
    ("TTD", 2),
    ("TWD", 2),
    ("TZS", 2),
    ("UAH", 2),
    ("UGX", 0),
    ("USD", 2),
    ("USN", 2),
    ("UYI", 0),
    ("UYU", 2),
    ("UYW", 4),
    ("UZS", 2),
    ("VED", 2),
    ("VES", 2),
    ("VND", 0),
    ("VUV", 0),
    ("WST", 2),
    ("XAF", 0),
    ("XCD", 2),
    ("XCG", 2),
    ("XOF", 0),
    ("XPF", 0),
    ("YER", 2),
    ("ZAR", 2),
    ("ZMW", 2),
    ("ZWG", 2),
];

/// Decimal digits of the minor unit of an upper-case ISO 4217 code (EUR 2, JPY 0, KWD 3);
/// `None` for an unknown code or one without a minor unit.
pub fn minor_units(currency: &str) -> Option<u32> {
    MINOR_UNITS
        .binary_search_by(|(code, _)| (*code).cmp(currency))
        .ok()
        .map(|index| MINOR_UNITS[index].1)
}

/// `true` when `amount` has no more decimal digits than the minor unit of `currency`; `false`
/// for an unknown currency.
pub fn fits_minor_units(amount: Amount, currency: &str) -> bool {
    minor_units(currency).is_some_and(|digits| Dec::of(amount).is_multiple_of_minor(digits))
}

/// `amount` with the minor-unit digits of `currency` (`20.00 EUR`, `2000 JPY`); an amount with
/// more digits keeps them all.
pub fn format_money(amount: Amount, currency: &str) -> String {
    let text = amount.to_string();
    let Some(digits) = minor_units(currency) else {
        return format!("{text} {currency}");
    };
    let fraction = text
        .split_once('.')
        .map_or(0, |(_, fraction)| fraction.len());
    let padding = usize::try_from(digits)
        .unwrap_or(0)
        .saturating_sub(fraction);
    let text = match (fraction, padding) {
        (_, 0) => text,
        (0, _) => format!("{text}.{}", "0".repeat(padding)),
        _ => format!("{text}{}", "0".repeat(padding)),
    };
    format!("{text} {currency}")
}

// ---------------------------------------------------------------------------------------------
// Exact decimal arithmetic
// ---------------------------------------------------------------------------------------------

/// 10^18: [`Amount`] keeps 18 decimal digits, and so does [`Dec`].
const SCALE: i128 = 1_000_000_000_000_000_000;
/// Decimal digits of [`SCALE`].
const SCALE_DIGITS: u32 = 18;

/// Fixed-point decimal with the scale of [`Amount`], for the sums [`Amount`] has no operation
/// for (subtraction, division, rounding). Every operation is checked; `None` means overflow,
/// which the callers turn into a refusal or a stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Dec(i128);

impl Dec {
    const ZERO: Self = Self(0);

    /// The value of an amount (through its canonical decimal text: [`Amount`] keeps its fixed
    /// point private).
    pub(crate) fn of(amount: Amount) -> Self {
        let text = amount.to_string();
        let (negative, body) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.as_str()),
        };
        let (integer, fraction) = body.split_once('.').unwrap_or((body, ""));
        // The canonical form has at most 20 integer and 18 fractional digits: no overflow.
        let integer: i128 = integer.parse().unwrap_or(0);
        let padding = SCALE_DIGITS.saturating_sub(fraction.len() as u32);
        let fraction: i128 = if fraction.is_empty() {
            0
        } else {
            fraction.parse::<i128>().unwrap_or(0) * 10_i128.pow(padding)
        };
        let value = integer * SCALE + fraction;
        Self(if negative { -value } else { value })
    }

    /// The amount of this value; `None` outside the range of [`Amount`].
    pub(crate) fn amount(self) -> Option<Amount> {
        if self.0 == 0 {
            return Some(Amount::ZERO);
        }
        let sign = if self.0 < 0 { "-" } else { "" };
        let magnitude = self.0.unsigned_abs();
        let scale = SCALE.unsigned_abs();
        let (integer, fraction) = (magnitude / scale, magnitude % scale);
        let text = if fraction == 0 {
            format!("{sign}{integer}")
        } else {
            let digits = format!("{fraction:018}");
            format!("{sign}{integer}.{}", digits.trim_end_matches('0'))
        };
        text.parse().ok()
    }

    /// A whole number of currency units.
    #[cfg(test)]
    pub(crate) fn units(units: i128) -> Option<Self> {
        units.checked_mul(SCALE).map(Self)
    }

    /// `count` minor units of a currency with `digits` decimal digits.
    pub(crate) fn minor(count: i128, digits: u32) -> Option<Self> {
        count.checked_mul(minor_step(digits)?).map(Self)
    }

    /// The value as a whole number of minor units; `None` if it has more digits.
    pub(crate) fn to_minor(self, digits: u32) -> Option<i128> {
        let step = minor_step(digits)?;
        (self.0 % step == 0).then_some(self.0 / step)
    }

    fn add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    fn sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }

    fn mul(self, factor: i128) -> Option<Self> {
        self.0.checked_mul(factor).map(Self)
    }

    /// `self / divisor` rounded up (towards +∞); `divisor` > 0.
    fn div_ceil(self, divisor: i128) -> Option<Self> {
        if divisor <= 0 {
            return None;
        }
        let quotient = self.0.div_euclid(divisor);
        quotient
            .checked_add(i128::from(self.0.rem_euclid(divisor) != 0))
            .map(Self)
    }

    /// Rounded up to a whole minor unit of a currency with `digits` decimal digits.
    pub(crate) fn ceil_minor(self, digits: u32) -> Option<Self> {
        let step = minor_step(digits)?;
        self.div_ceil(step)?.0.checked_mul(step).map(Self)
    }

    fn is_multiple_of_minor(self, digits: u32) -> bool {
        self.to_minor(digits).is_some()
    }
}

/// 10^(18 − digits): one minor unit in [`Dec`] steps.
fn minor_step(digits: u32) -> Option<i128> {
    SCALE_DIGITS
        .checked_sub(digits)
        .and_then(|exponent| 10_i128.checked_pow(exponent))
}

// ---------------------------------------------------------------------------------------------
// The plan of the ceiling
// ---------------------------------------------------------------------------------------------

/// List prices of Cloud Run time per second, from the prices object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunPrices {
    /// One vCPU-second while serving.
    pub cpu_active: Amount,
    /// One GiB-second of memory while serving.
    pub memory_active: Amount,
    /// One vCPU-second of an idle minimum instance.
    pub cpu_idle: Amount,
    /// One GiB-second of memory of an idle minimum instance.
    pub memory_idle: Amount,
}

impl RunPrices {
    /// The four Cloud Run time prices of a prices object; `None` when one is missing or is not
    /// per vCPU-second ([`CPU_UNIT`]) or GiB-second ([`MEMORY_UNIT`]).
    pub fn from_prices(prices: &GraduatePrices) -> Option<Self> {
        let price = |kind, unit: &str| {
            prices
                .price_of(kind)
                .filter(|item| item.unit == unit)
                .map(|item| item.price)
        };
        Some(Self {
            cpu_active: price(PriceKind::RunCpuActive, CPU_UNIT)?,
            memory_active: price(PriceKind::RunMemoryActive, MEMORY_UNIT)?,
            cpu_idle: price(PriceKind::RunCpuIdle, CPU_UNIT)?,
            memory_idle: price(PriceKind::RunMemoryIdle, MEMORY_UNIT)?,
        })
    }
}

/// One fixed monthly cost of F, priced by the create stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedCost {
    /// What it is, for the plan output (`Cloud SQL instance db-f1-micro`).
    pub what: String,
    /// Cost per month, >= 0.
    pub monthly: Amount,
}

/// Everything the ceiling plan is computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeilingInputs {
    /// ISO 4217 code of the billing account, upper case.
    pub currency: String,
    /// P: `[graduate].ceiling`, > 0, with at most the minor-unit digits of the currency.
    pub ceiling: Amount,
    /// `[graduate].on_ceiling`.
    pub on_ceiling: OnCeiling,
    /// `[graduate].cloud_run_cap`; `None` for `auto`.
    pub cloud_run_cap: Option<Amount>,
    /// The parts of F.
    pub fixed: Vec<FixedCost>,
    /// `[graduate].min_instances`.
    pub min_instances: u32,
    /// `[graduate].max_instances`.
    pub max_instances: u32,
    /// `[graduate].cpu`: vCPUs per instance.
    pub cpu: u32,
    /// `[graduate].memory` in MiB.
    pub memory_mib: u32,
    /// Cloud Run time prices.
    pub run_prices: RunPrices,
    /// V_run: monthly Cloud Run spend at the current traffic, >= 0.
    pub variable_run: Amount,
    /// V_other: monthly spend outside Cloud Run at the current traffic, >= 0.
    pub variable_other: Amount,
    /// R_min: 1 EUR in the account's currency, > 0 (`reserve_min` of the prices object, from
    /// [`reserve_min`]); `None` when it could not be priced, and the plan is refused.
    pub reserve_min: Option<Amount>,
}

/// The split of the ceiling. F, R, T, M and [`Self::min_cap`] are rounded up to the minor
/// unit; `fixed_monthly` of the kill switch state is [`Self::f`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeilingPlan {
    /// ISO 4217 code, upper case.
    pub currency: String,
    /// `on_ceiling` the plan is for.
    pub on_ceiling: OnCeiling,
    /// P, the ceiling.
    pub p: Amount,
    /// C, the Cloud Run spend cap; `None` with `on_ceiling = alert` (no spend cap).
    pub c: Option<Amount>,
    /// `true` when C is `auto` (P − F − R − T), `false` for an explicit `cloud_run_cap`.
    pub auto_cap: bool,
    /// F, fixed monthly costs.
    pub f: Amount,
    /// R, the reserve for spend outside Cloud Run.
    pub r: Amount,
    /// T, the cap tail; 0 without a spend cap.
    pub t: Amount,
    /// M, idle minimum instances per month (inside C).
    pub m: Amount,
    /// The smallest C allowed: `M + 1.5 · V_run`, at least one minor unit.
    pub min_cap: Amount,
    /// `1.5 · (V_run + V_other)`: the current traffic with its margin, what the month adds on
    /// top of F and M.
    pub traffic: Amount,
}

impl CeilingPlan {
    /// `ceiling P = cap C + fixed F + reserve R + cap tail T`, plus the headroom a
    /// `cloud_run_cap` below `auto` leaves.
    pub fn summary(&self) -> String {
        let money = |amount| format_money(amount, &self.currency);
        let Some(cap) = self.c else {
            let total = self.alert_total().map_or_else(|| "?".to_owned(), money);
            return format!(
                "ceiling {} (alert only, nothing is stopped): fixed {} + idle minimum instances \
                 {} + 1.5 x current traffic {} = {total} a month{}",
                money(self.p),
                money(self.f),
                money(self.m),
                money(self.traffic),
                if self.alert_over() {
                    ", above the ceiling: expect the alert every month"
                } else {
                    ""
                }
            );
        };
        let mut text = format!(
            "ceiling {} = cap {} + fixed {} + reserve {} + cap tail {}",
            money(self.p),
            money(cap),
            money(self.f),
            money(self.r),
            money(self.t)
        );
        let used = [cap, self.f, self.r, self.t]
            .into_iter()
            .try_fold(Dec::ZERO, |sum, part| sum.add(Dec::of(part)));
        if let Some(headroom) = used
            .and_then(|used| Dec::of(self.p).sub(used))
            .filter(|headroom| *headroom > Dec::ZERO)
            .and_then(Dec::amount)
        {
            text.push_str(&format!(" + headroom {}", money(headroom)));
        }
        text
    }
}

impl CeilingPlan {
    /// With `on_ceiling = alert`: `F + M + 1.5 · V`, what a month costs at the current traffic;
    /// `None` with a spend cap (or on overflow).
    pub fn alert_total(&self) -> Option<Amount> {
        if self.c.is_some() {
            return None;
        }
        Dec::of(self.f)
            .add(Dec::of(self.m))?
            .add(Dec::of(self.traffic))?
            .amount()
    }

    /// With `on_ceiling = alert`: [`Self::alert_total`] is above P (an overflow counts as above).
    /// Nothing is refused then, but the plan and every deploy warn.
    pub fn alert_over(&self) -> bool {
        self.c.is_none() && self.alert_total().is_none_or(|total| total > self.p)
    }
}

/// A ceiling the plan refuses: the cap cannot cover the idle minimum instances and the Cloud
/// Run traffic, or the parts do not fit under the ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeilingRefusal {
    /// The smallest ceiling that passes, with `cloud_run_cap` at least [`CeilingPlan::min_cap`].
    pub min_p: Amount,
    /// The numbers of the refused plan.
    pub plan: CeilingPlan,
}

impl fmt::Display for CeilingRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let plan = &self.plan;
        let money = |amount| format_money(amount, &plan.currency);
        write!(
            f,
            "ceiling {} is too low: the Cloud Run cap must be at least {} (idle minimum \
             instances {} plus 1.5 times the current Cloud Run spend), and with fixed {}, \
             reserve {} and cap tail {} the ceiling must be at least {}",
            money(plan.p),
            money(plan.min_cap),
            money(plan.m),
            money(plan.f),
            money(plan.r),
            money(plan.t),
            money(self.min_p)
        )?;
        if let Some(cap) = plan.c
            && !plan.auto_cap
            && cap < plan.min_cap
        {
            write!(f, "; cloud_run_cap {} is below that minimum", money(cap))?;
        }
        Ok(())
    }
}

/// Why no ceiling plan was made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CeilingError {
    /// The inputs are not a valid ceiling (unknown currency, too many decimal digits, negative
    /// amounts, sums too large).
    #[error("{0}")]
    Invalid(String),
    /// The ceiling is too low for the app.
    #[error("{0}")]
    Refused(Box<CeilingRefusal>),
}

fn invalid(message: impl Into<String>) -> CeilingError {
    CeilingError::Invalid(message.into())
}

fn overflow() -> CeilingError {
    invalid("the ceiling amounts are too large to plan")
}

/// Splits the ceiling and checks it (see the module documentation).
pub fn plan_ceiling(inputs: &CeilingInputs) -> Result<CeilingPlan, CeilingError> {
    let currency = inputs.currency.as_str();
    let digits = minor_units(currency).ok_or_else(|| {
        invalid(format!(
            "currency `{currency}` is not an ISO 4217 code with a minor unit"
        ))
    })?;
    if !inputs.ceiling.is_positive() {
        return Err(invalid("ceiling must be greater than zero"));
    }
    if !fits_minor_units(inputs.ceiling, currency) {
        return Err(invalid(format!(
            "ceiling {} has more decimal digits than {currency} allows ({digits})",
            inputs.ceiling
        )));
    }
    if let Some(cap) = inputs.cloud_run_cap {
        if cap < Amount::ZERO {
            return Err(invalid("cloud_run_cap must not be negative"));
        }
        if !fits_minor_units(cap, currency) {
            return Err(invalid(format!(
                "cloud_run_cap {cap} has more decimal digits than {currency} allows ({digits})"
            )));
        }
    }
    let prices = inputs.run_prices;
    let negative = [
        prices.cpu_active,
        prices.memory_active,
        prices.cpu_idle,
        prices.memory_idle,
        inputs.variable_run,
        inputs.variable_other,
    ]
    .into_iter()
    .chain(inputs.fixed.iter().map(|cost| cost.monthly))
    .any(|amount| amount < Amount::ZERO);
    if negative {
        return Err(invalid("prices and costs must not be negative"));
    }
    let reserve_min = inputs
        .reserve_min
        .filter(|amount| amount.is_positive())
        .ok_or_else(|| {
            invalid(format!(
                "the smallest reserve (1 EUR in {currency}) is unknown: the Catalog API gave no \
                 price of the same Cloud Run SKU in EUR and in {currency}"
            ))
        })?;

    let ceil = |value: Dec| value.ceil_minor(digits).ok_or_else(overflow);
    let p = Dec::of(inputs.ceiling);
    let f = ceil(
        inputs
            .fixed
            .iter()
            .try_fold(Dec::ZERO, |sum, cost| sum.add(Dec::of(cost.monthly)))
            .ok_or_else(overflow)?,
    )?;
    let one_and_half = |amount: Amount| Dec::of(amount).mul(3).and_then(|v| v.div_ceil(2));
    let r = ceil(
        one_and_half(inputs.variable_other)
            .ok_or_else(overflow)?
            .max(Dec::of(reserve_min)),
    )?;
    let m = ceil(
        per_instance_second(inputs, prices.cpu_idle, prices.memory_idle)
            .and_then(|rate| rate.mul(i128::from(inputs.min_instances)))
            .and_then(|rate| rate.mul(i128::from(MONTH_SECONDS)))
            .ok_or_else(overflow)?,
    )?;
    let traffic = ceil(
        Dec::of(inputs.variable_run)
            .add(Dec::of(inputs.variable_other))
            .and_then(|sum| sum.mul(3))
            .and_then(|sum| sum.div_ceil(2))
            .ok_or_else(overflow)?,
    )?;
    let alert = inputs.on_ceiling == OnCeiling::Alert;
    let t = if alert {
        Dec::ZERO
    } else {
        ceil(
            per_instance_second(inputs, prices.cpu_active, prices.memory_active)
                .and_then(|rate| rate.mul(i128::from(inputs.max_instances)))
                .and_then(|rate| rate.mul(i128::from(CAP_TAIL_SECONDS)))
                .ok_or_else(overflow)?,
        )?
    };
    let min_cap = ceil(
        one_and_half(inputs.variable_run)
            .and_then(|v| v.add(m))
            .ok_or_else(overflow)?,
    )?
    .max(Dec::minor(1, digits).ok_or_else(overflow)?);
    let others = f.add(r).and_then(|sum| sum.add(t)).ok_or_else(overflow)?;
    let c = match (alert, inputs.cloud_run_cap) {
        (true, _) => None,
        (false, Some(cap)) => Some(Dec::of(cap)),
        (false, None) => Some(p.sub(others).ok_or_else(overflow)?),
    };
    let amount = |value: Dec| value.amount().ok_or_else(overflow);
    let plan = CeilingPlan {
        currency: inputs.currency.clone(),
        on_ceiling: inputs.on_ceiling,
        p: inputs.ceiling,
        c: c.map(amount).transpose()?,
        auto_cap: inputs.cloud_run_cap.is_none(),
        f: amount(f)?,
        r: amount(r)?,
        t: amount(t)?,
        m: amount(m)?,
        min_cap: amount(min_cap)?,
        traffic: amount(traffic)?,
    };
    let Some(c) = c else {
        return Ok(plan);
    };
    let fits = c.add(others).ok_or_else(overflow)? <= p;
    if fits && c >= min_cap {
        return Ok(plan);
    }
    let min_p = amount(c.max(min_cap).add(others).ok_or_else(overflow)?)?;
    Err(CeilingError::Refused(Box::new(CeilingRefusal {
        min_p,
        plan,
    })))
}

/// R_min, 1 EUR in `currency`: `account_price / eur_price` for the same Cloud Run SKU priced in
/// the account's currency and in EUR, rounded up to the minor unit of `currency`. `None` for a
/// price that is not positive, an unknown currency or an overflow.
pub fn reserve_min(eur_price: Amount, account_price: Amount, currency: &str) -> Option<Amount> {
    if !eur_price.is_positive() || !account_price.is_positive() {
        return None;
    }
    let digits = minor_units(currency)?;
    Dec(Dec::of(account_price).0.checked_mul(SCALE)?)
        .div_ceil(Dec::of(eur_price).0)?
        .ceil_minor(digits)?
        .amount()
}

/// One meter of measured usage at a list price: `quantity / per` units at `price` each (bytes
/// per GiB: `per` = 2^30).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub quantity: u64,
    pub per: u64,
    pub price: Amount,
}

/// What usage measured over `window_secs` costs in a month of 730 hours: `Σ quantity / per ·
/// price · 2 628 000 / window_secs`, rounded up (V_run, V_other of the ceiling). `None` for a
/// window or divisor that is not positive, a negative price, or an overflow.
pub fn monthly_at_list(usage: &[Usage], window_secs: i64) -> Option<Amount> {
    if window_secs <= 0 {
        return None;
    }
    let mut sum = Dec::ZERO;
    for item in usage {
        if item.per == 0 || item.price < Amount::ZERO {
            return None;
        }
        let part = Dec::of(item.price)
            .mul(i128::from(item.quantity))?
            .mul(i128::from(MONTH_SECONDS))?
            .div_ceil(i128::from(item.per).checked_mul(i128::from(window_secs))?)?;
        sum = sum.add(part)?;
    }
    sum.amount()
}

/// `cpu · cpu_price + memory · memory_price` per second of one instance (memory in GiB).
fn per_instance_second(
    inputs: &CeilingInputs,
    cpu_price: Amount,
    memory_price: Amount,
) -> Option<Dec> {
    let cpu = Dec::of(cpu_price).mul(i128::from(inputs.cpu))?;
    let memory = Dec::of(memory_price)
        .mul(i128::from(inputs.memory_mib))?
        .div_ceil(1024)?;
    cpu.add(memory)
}

// ---------------------------------------------------------------------------------------------
// The stop threshold
// ---------------------------------------------------------------------------------------------

/// Spend the month is heading for at the moment of a budget message:
/// `cost + fixed · L / 730 h + 14 h · rate_per_hour`, rounded up. `fixed` is per 730-hour
/// month; `L = T_end − at + 14 h` clipped to `[0, T_end − T_start]`, where `[T_start, T_end)` is
/// the billing month of `interval` (its `costIntervalStart`): `at` before it counts the whole
/// month, from 14 hours after its end nothing. `None` on overflow.
pub fn projected_spend(
    cost: Amount,
    fixed: Amount,
    interval: &Timestamp,
    at: &Timestamp,
    rate_per_hour: Amount,
) -> Option<Amount> {
    let (start, end) = month_bounds(interval)?;
    let total = end.checked_sub(start)?;
    let remaining = end
        .checked_sub(instant(at).0)?
        .checked_add(BILLING_DELAY_HOURS * 3600)?
        .clamp(0, total);
    let fixed_left = Dec::of(fixed)
        .mul(i128::from(remaining))?
        .div_ceil(i128::from(MONTH_SECONDS))?;
    let delay = Dec::of(rate_per_hour).mul(i128::from(BILLING_DELAY_HOURS))?;
    Dec::of(cost).add(fixed_left)?.add(delay)?.amount()
}

/// `true` when the stop threshold of a graduated app is reached (level 50): the
/// [`projected_spend`] is at least the ceiling. An overflow counts as reached (fail closed).
pub fn stop_threshold(
    cost: Amount,
    fixed: Amount,
    interval: &Timestamp,
    at: &Timestamp,
    rate_per_hour: Amount,
    ceiling: Amount,
) -> bool {
    projected_spend(cost, fixed, interval, at, rate_per_hour)
        .is_none_or(|projected| projected >= ceiling)
}

/// The base level of a graduated app for a budget message: 100 when the cost reached the
/// ceiling, 50 at the [`stop_threshold`], else 0.
pub fn ceiling_level(
    cost: Amount,
    fixed: Amount,
    interval: &Timestamp,
    at: &Timestamp,
    rate_per_hour: Amount,
    ceiling: Amount,
) -> TripLevel {
    if cost >= ceiling {
        TripLevel::L100
    } else if stop_threshold(cost, fixed, interval, at, rate_per_hour, ceiling) {
        TripLevel::L50
    } else {
        TripLevel::L0
    }
}

/// `amount` rounded up to the minor unit of `currency` (ISO 4217); unchanged for a currency
/// without one, `None` on overflow.
pub fn round_up_minor(amount: Amount, currency: &str) -> Option<Amount> {
    match minor_units(currency) {
        Some(digits) => Dec::of(amount).ceil_minor(digits)?.amount(),
        None => Some(amount),
    }
}

/// Spend the billing month of `interval` is heading for at `at`, if it goes on as it went so far:
/// `cost + V · (T_end − at) + fixed · (T_end − at) / (T_end − T_start)`, where `V`, the variable
/// spend per second, is what `cost` holds beyond the share of `fixed` already passed, over the
/// time passed (never below 0). Rounded up; `at` outside the month counts it whole (before) or
/// as over (after: the forecast is `cost`). `None` on overflow.
pub fn month_forecast(
    cost: Amount,
    fixed: Amount,
    interval: &Timestamp,
    at: &Timestamp,
) -> Option<Amount> {
    let (start, end) = month_bounds(interval)?;
    let total = end.checked_sub(start)?;
    let now = instant(at).0.clamp(start, end);
    let elapsed = now - start;
    let remaining = end - now;
    let fixed_left = Dec::of(fixed)
        .mul(i128::from(remaining))?
        .div_ceil(i128::from(total))?;
    let variable = if elapsed == 0 {
        Dec::ZERO
    } else {
        let fixed_passed = Dec::of(fixed)
            .mul(i128::from(elapsed))?
            .div_ceil(i128::from(total))?;
        let spent = Dec::of(cost).sub(fixed_passed)?.max(Dec::ZERO);
        spent
            .mul(i128::from(remaining))?
            .div_ceil(i128::from(elapsed))?
    };
    Dec::of(cost).add(variable)?.add(fixed_left)?.amount()
}

/// Unix seconds of the start of the Pacific billing month of `interval` and of the next one.
fn month_bounds(interval: &Timestamp) -> Option<(i64, i64)> {
    let month = billing_month(interval);
    let (year, month) = month.split_once('-')?;
    let (year, month): (i64, i64) = (year.parse().ok()?, month.parse().ok()?);
    let (next_year, next_month) = if month == 12 {
        (year.checked_add(1)?, 1)
    } else {
        (year, month + 1)
    };
    Some((month_start(year, month), month_start(next_year, next_month)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(text: &str) -> Amount {
        text.parse().expect("canonical amount")
    }

    #[test]
    fn the_minor_unit_table_is_sorted_iso_codes() {
        assert!(MINOR_UNITS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(MINOR_UNITS.iter().all(|(code, digits)| {
            code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase()) && *digits <= 4
        }));
        for (code, digits) in MINOR_UNITS {
            assert_eq!(minor_units(code), Some(*digits));
        }
    }

    #[test]
    fn decimals_round_trip_through_amounts() {
        for text in [
            "0",
            "1",
            "-1",
            "0.000000000000000001",
            "-0.5",
            "6.98",
            "99999999999999999999.999999999999999999",
            "-99999999999999999999.999999999999999999",
        ] {
            assert_eq!(Dec::of(amount(text)).amount(), Some(amount(text)), "{text}");
        }
        // Beyond 20 integer digits there is no amount.
        assert_eq!(
            Dec::units(100_000_000_000_000_000_000).and_then(Dec::amount),
            None
        );
    }

    #[test]
    fn rounding_is_towards_more_money() {
        let ceil = |text: &str, digits| {
            Dec::of(amount(text))
                .ceil_minor(digits)
                .and_then(Dec::amount)
                .expect("in range")
        };
        assert_eq!(ceil("6.981", 2), amount("6.99"));
        assert_eq!(ceil("6.98", 2), amount("6.98"));
        assert_eq!(ceil("-6.981", 2), amount("-6.98"));
        assert_eq!(ceil("0.000000000000000001", 0), amount("1"));
        assert_eq!(ceil("1499.2", 0), amount("1500"));
        assert_eq!(
            Dec::of(amount("7")).div_ceil(2),
            Some(Dec::of(amount("3.5")))
        );
        assert_eq!(Dec::of(amount("1")).div_ceil(0), None);
        assert_eq!(Dec::of(amount("6.98")).to_minor(2), Some(698));
        assert_eq!(Dec::of(amount("6.981")).to_minor(2), None);
        assert_eq!(
            Dec::minor(698, 2).and_then(Dec::amount),
            Some(amount("6.98"))
        );
        assert_eq!(minor_step(19), None);
    }

    #[test]
    fn the_smallest_reserve_is_one_euro_in_the_account_currency() {
        let reserve = |eur: &str, account: &str, currency: &str| {
            reserve_min(amount(eur), amount(account), currency)
        };
        assert_eq!(reserve("0.000024", "0.000024", "EUR"), Some(amount("1")));
        // 1 EUR = 1.0833... USD, rounded up to the cent.
        assert_eq!(reserve("0.000024", "0.000026", "USD"), Some(amount("1.09")));
        // Yen have no minor unit, dinars three digits.
        assert_eq!(reserve("0.000024", "0.0043", "JPY"), Some(amount("180")));
        assert_eq!(
            reserve("0.000024", "0.0000078", "KWD"),
            Some(amount("0.325"))
        );
        assert_eq!(reserve("0", "0.0043", "JPY"), None);
        assert_eq!(reserve("0.000024", "0", "JPY"), None);
        assert_eq!(reserve("0.000024", "0.0043", "XAU"), None);
        assert_eq!(
            reserve("0.000000000000000001", "99999999999999999999", "EUR"),
            None
        );
    }

    #[test]
    fn month_bounds_follow_pacific_billing_months() {
        let bounds = |text: &str| month_bounds(&Timestamp::parse(text).expect("timestamp"));
        assert_eq!(
            bounds("2026-12-01T08:00:00Z"),
            Some((1_796_112_000, 1_798_790_400))
        );
        // December → January of the next year; an instant inside the month is the same month.
        assert_eq!(
            bounds("2026-12-01T08:00:00Z"),
            bounds("2026-12-15T12:00:00Z")
        );
    }
}
