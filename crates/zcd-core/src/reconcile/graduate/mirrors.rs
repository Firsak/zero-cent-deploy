//! Mirrors of the ceiling settings on the paid project's labels ([`MIRROR_LABELS`]), written by
//! `zcd graduate`. When the kill switch state object is lost or corrupt, the kill switch
//! rebuilds `graduate` from them and from the prices object, whose hash they pin.
//!
//! Label values allow only lower-case letters, digits, `_` and `-`, so amounts are whole
//! numbers of minor units of the currency (`zcd-grad-ceiling=2000` for 20.00 EUR), the currency
//! is its ISO 4217 code in lower case and the prices are the first 12 hex digits of their sha256.
//! Anything that does not parse reads as no mirrors at all: the kill switch then falls back to
//! its base levels and alerts (fail closed).

use crate::ks_state::{Amount, GraduateState, OnCeiling};
use crate::ports::Labels;
use crate::reconcile::graduate::ceiling::{Dec, minor_units};
use crate::reconcile::graduate::labels::{
    LABEL_GRAD_BUDGET, LABEL_GRAD_CEILING, LABEL_GRAD_CURRENCY, LABEL_GRAD_FIXED,
    LABEL_GRAD_ON_CEILING, LABEL_GRAD_PRICES, MIRROR_LABELS,
};
use crate::reconcile::graduate::prices::GraduatePrices;

/// Hex digits of the prices hash a mirror keeps.
pub const PRICES_PREFIX_LEN: usize = 12;
/// Longest label value Google accepts.
const MAX_LABEL_VALUE: usize = 63;

/// The mirrored ceiling settings. Built only from a valid state or valid labels, so every value
/// can be written as a label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirrors {
    ceiling_minor: u64,
    fixed_minor: u64,
    currency: String,
    on_ceiling: OnCeiling,
    budget_id: String,
    prices_prefix: String,
}

impl Mirrors {
    /// The mirrors of a state. `fixed_monthly` is rounded up to a minor unit (a larger fixed
    /// cost only stops earlier). `None` when the currency has no known minor unit, the ceiling
    /// has more decimal digits than it allows, or the budget ID is not a label value.
    pub fn from_state(state: &GraduateState) -> Option<Self> {
        let digits = minor_units(&state.currency)?;
        let ceiling_minor = u64::try_from(Dec::of(state.ceiling).to_minor(digits)?).ok()?;
        let fixed_minor = Dec::of(state.fixed_monthly)
            .ceil_minor(digits)?
            .to_minor(digits)?;
        let mirrors = Self {
            ceiling_minor,
            fixed_minor: u64::try_from(fixed_minor).ok()?,
            currency: state.currency.clone(),
            on_ceiling: state.on_ceiling,
            budget_id: state.budget_id.clone(),
            prices_prefix: state.prices_sha256.get(..PRICES_PREFIX_LEN)?.to_owned(),
        };
        mirrors.valid().then_some(mirrors)
    }

    /// Reads the mirrors from the project's labels; `None` when one is missing or does not
    /// parse.
    pub fn parse(labels: &Labels) -> Option<Self> {
        let value = |key: &str| labels.get(key).map(String::as_str);
        let currency = value(LABEL_GRAD_CURRENCY)?;
        if !(currency.len() == 3 && currency.bytes().all(|b| b.is_ascii_lowercase())) {
            return None;
        }
        let mirrors = Self {
            ceiling_minor: parse_minor(value(LABEL_GRAD_CEILING)?)?,
            fixed_minor: parse_minor(value(LABEL_GRAD_FIXED)?)?,
            currency: currency.to_ascii_uppercase(),
            on_ceiling: OnCeiling::from_label(value(LABEL_GRAD_ON_CEILING)?)?,
            budget_id: value(LABEL_GRAD_BUDGET)?.to_owned(),
            prices_prefix: value(LABEL_GRAD_PRICES)?.to_owned(),
        };
        mirrors.valid().then_some(mirrors)
    }

    /// The six label values, keyed by [`MIRROR_LABELS`]. Other labels of the project are not
    /// part of it; the caller merges (labels are replaced as a whole on write).
    pub fn to_labels(&self) -> Labels {
        Labels::from([
            (
                LABEL_GRAD_CEILING.to_owned(),
                self.ceiling_minor.to_string(),
            ),
            (LABEL_GRAD_FIXED.to_owned(), self.fixed_minor.to_string()),
            (
                LABEL_GRAD_CURRENCY.to_owned(),
                self.currency.to_ascii_lowercase(),
            ),
            (
                LABEL_GRAD_ON_CEILING.to_owned(),
                self.on_ceiling.label().to_owned(),
            ),
            (LABEL_GRAD_BUDGET.to_owned(), self.budget_id.clone()),
            (LABEL_GRAD_PRICES.to_owned(), self.prices_prefix.clone()),
        ])
    }

    /// `true` when `labels` carry exactly these mirrors.
    pub fn matches(&self, labels: &Labels) -> bool {
        let want = self.to_labels();
        MIRROR_LABELS
            .iter()
            .all(|key| labels.get(*key) == want.get(*key))
    }

    /// The ceiling, P.
    pub fn ceiling(&self) -> Amount {
        self.amount(self.ceiling_minor)
    }

    /// The fixed monthly cost, F.
    pub fn fixed_monthly(&self) -> Amount {
        self.amount(self.fixed_minor)
    }

    /// ISO 4217 code, upper case.
    pub fn currency(&self) -> &str {
        &self.currency
    }

    /// `on_ceiling`.
    pub fn on_ceiling(&self) -> OnCeiling {
        self.on_ceiling
    }

    /// ID of the guard budget.
    pub fn budget_id(&self) -> &str {
        &self.budget_id
    }

    /// The first 12 hex digits of the prices hash.
    pub fn prices_prefix(&self) -> &str {
        &self.prices_prefix
    }

    /// `graduate` of the kill switch state, rebuilt for `app` with the prices object found in
    /// the state bucket. `None` (fail closed) when the prices are invalid, in another currency
    /// or not the ones the mirrors pin. `ceiling_alert` starts empty.
    pub fn rebuild(&self, app: &str, prices: &GraduatePrices) -> Option<GraduateState> {
        if app.is_empty() || prices.validate().is_err() || prices.currency != self.currency {
            return None;
        }
        let sha256 = prices.prices_sha256().ok()?;
        if !sha256.starts_with(&self.prices_prefix) {
            return None;
        }
        Some(GraduateState {
            app: app.to_owned(),
            ceiling: self.ceiling(),
            currency: self.currency.clone(),
            fixed_monthly: self.fixed_monthly(),
            on_ceiling: self.on_ceiling,
            budget_id: self.budget_id.clone(),
            prices_sha256: sha256,
            ceiling_alert: None,
        })
    }

    fn valid(&self) -> bool {
        self.ceiling_minor > 0
            && minor_units(&self.currency).is_some()
            && valid_label_value(&self.budget_id)
            && self.prices_prefix.len() == PRICES_PREFIX_LEN
            && self
                .prices_prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// `minor` minor units as an amount (always in range: at most 20 integer digits).
    fn amount(&self, minor: u64) -> Amount {
        let digits = minor_units(&self.currency).unwrap_or(0);
        Dec::minor(i128::from(minor), digits)
            .and_then(Dec::amount)
            .unwrap_or(Amount::ZERO)
    }
}

/// A whole number of minor units: decimal digits, no sign, no leading zero (except `0`).
fn parse_minor(value: &str) -> Option<u64> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    if !digits || (value.len() > 1 && value.starts_with('0')) {
        return None;
    }
    value.parse().ok()
}

/// A non-empty Google label value: at most 63 lower-case letters, digits, `_` and `-`.
fn valid_label_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LABEL_VALUE
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
