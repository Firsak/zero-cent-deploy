//! Prices object of a graduated app, `gs://zcd-state-<projnum>/killswitch/graduate-prices.json`
//! in the state bucket of its paid project: the Rust side of a contract the Python kill switch
//! owns (`killswitch/schema/graduate-prices.schema.json`, `zcd_killswitch/prices.py`).
//!
//! The create stage of `zcd graduate` writes it on every new plan with list prices from the
//! Cloud Billing Catalog API in the billing account's currency, without free tier; the traffic
//! tripwire reads it. The state object names it by the sha256 of its canonical bytes
//! ([`GraduatePrices::prices_sha256`], `graduate.prices_sha256`), and the project label
//! `zcd-grad-prices` mirrors the first 12 hex digits of that hash. Same canonical JSON as the
//! state ([`crate::ks_state`]); the golden files in `killswitch/tests/fixtures/prices/` pin the
//! bytes and their hashes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ks_state::{Amount, Timestamp, canonical_value_bytes, valid_currency};
use crate::plan::sha256_hex;
use crate::ports::{ObjectName, ProjectNumber};

/// Format version of the prices object (2: [`GraduatePrices::reserve_min`] added). Any other
/// value is invalid.
pub const PRICES_SCHEMA: u32 = 2;
/// Object name of the prices inside the state bucket.
pub const PRICES_OBJECT: &str = "killswitch/graduate-prices.json";

/// `gs://zcd-state-<projnum>/killswitch/graduate-prices.json`.
pub fn prices_object(number: ProjectNumber) -> ObjectName {
    ObjectName {
        bucket: crate::ks_state::state_bucket(number),
        object: PRICES_OBJECT.to_owned(),
    }
}

/// Why a prices object was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PricesError {
    /// Not JSON, or JSON that does not match the prices schema.
    #[error("prices object is invalid: {0}")]
    Invalid(String),
    /// Encoding failed (cannot happen for values built through this module's types).
    #[error("cannot encode the prices object: {0}")]
    Encode(String),
}

fn invalid(message: impl Into<String>) -> PricesError {
    PricesError::Invalid(message.into())
}

/// What a SKU prices. Each kind appears at most once in a prices object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PriceKind {
    /// Cloud Run vCPU time while serving (request-based).
    RunCpuActive,
    /// Cloud Run memory time while serving.
    RunMemoryActive,
    /// Cloud Run vCPU time of idle minimum instances.
    RunCpuIdle,
    /// Cloud Run memory time of idle minimum instances.
    RunMemoryIdle,
    /// Cloud Run requests.
    RunRequests,
    /// Firebase Hosting data sent.
    HostingEgress,
    /// Firestore document reads.
    FirestoreReads,
    /// Firestore document writes.
    FirestoreWrites,
    /// Firestore document deletes.
    FirestoreDeletes,
    /// Firestore stored data.
    FirestoreStorage,
    /// Cloud SQL instance time.
    SqlInstance,
    /// Cloud SQL disk.
    SqlStorage,
    /// Cloud SQL backups.
    SqlBackup,
}

impl PriceKind {
    /// Every kind, in schema order.
    pub const ALL: [Self; 13] = [
        Self::RunCpuActive,
        Self::RunMemoryActive,
        Self::RunCpuIdle,
        Self::RunMemoryIdle,
        Self::RunRequests,
        Self::HostingEgress,
        Self::FirestoreReads,
        Self::FirestoreWrites,
        Self::FirestoreDeletes,
        Self::FirestoreStorage,
        Self::SqlInstance,
        Self::SqlStorage,
        Self::SqlBackup,
    ];
}

/// The list price of one SKU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceItem {
    pub kind: PriceKind,
    /// The Catalog usage unit the price is for (`s`, `GiBy.s`, `GiBy`, `count`, `h`, …).
    pub unit: String,
    /// Price of one unit, >= 0, in [`GraduatePrices::currency`].
    pub price: Amount,
}

/// The prices object (schema [`PRICES_SCHEMA`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraduatePrices {
    /// Always [`PRICES_SCHEMA`].
    pub schema: u32,
    /// ISO 4217 code of the billing account, upper case; equal to `graduate.currency`.
    pub currency: String,
    /// When the prices were read from the Catalog API.
    pub fetched_at: Timestamp,
    /// The smallest reserve of the ceiling for spend outside Cloud Run, > 0: 1 EUR in
    /// [`Self::currency`], from the ratio of one Cloud Run SKU priced in EUR and in that currency
    /// ([`crate::reconcile::graduate::ceiling::reserve_min`]).
    pub reserve_min: Amount,
    /// Catalog SKU ID → price. Never empty.
    pub items: BTreeMap<String, PriceItem>,
}

impl GraduatePrices {
    /// A prices object of the current schema.
    pub fn new(
        currency: impl Into<String>,
        fetched_at: Timestamp,
        reserve_min: Amount,
        items: BTreeMap<String, PriceItem>,
    ) -> Self {
        Self {
            schema: PRICES_SCHEMA,
            currency: currency.into(),
            fetched_at,
            reserve_min,
            items,
        }
    }

    /// Parses and validates a prices object with the same rules as the Python reader
    /// (`zcd_killswitch.prices.loads`).
    pub fn parse(bytes: &[u8]) -> Result<Self, PricesError> {
        let prices: Self =
            serde_json::from_slice(bytes).map_err(|err| invalid(format!("not schema 2: {err}")))?;
        prices.validate()?;
        Ok(prices)
    }

    /// Checks the rules serde types alone do not express.
    pub fn validate(&self) -> Result<(), PricesError> {
        if self.schema != PRICES_SCHEMA {
            return Err(invalid(format!("unsupported schema {}", self.schema)));
        }
        if !valid_currency(&self.currency) {
            return Err(invalid(format!(
                "currency `{}` is not an upper-case ISO 4217 code",
                self.currency
            )));
        }
        if !self.reserve_min.is_positive() {
            return Err(invalid("reserve_min must be greater than 0"));
        }
        if self.items.is_empty() {
            return Err(invalid("items is empty"));
        }
        let mut kinds = BTreeSet::new();
        for (sku, item) in &self.items {
            if !valid_sku_id(sku) {
                return Err(invalid(format!("bad SKU ID `{sku}`")));
            }
            if item.unit.is_empty() {
                return Err(invalid(format!("items.{sku}.unit is empty")));
            }
            if item.price < Amount::ZERO {
                return Err(invalid(format!("items.{sku}.price is negative")));
            }
            if !kinds.insert(item.kind) {
                return Err(invalid("a kind appears more than once"));
            }
        }
        Ok(())
    }

    /// The item of `kind`, `None` if the object has none.
    pub fn price_of(&self, kind: PriceKind) -> Option<&PriceItem> {
        self.items.values().find(|item| item.kind == kind)
    }

    /// Canonical bytes, identical to the Python writer's output.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, PricesError> {
        let value =
            serde_json::to_value(self).map_err(|err| PricesError::Encode(err.to_string()))?;
        canonical_value_bytes(&value).map_err(|err| PricesError::Encode(err.to_string()))
    }

    /// Lower-case hex sha256 of the canonical bytes: `graduate.prices_sha256` of the state.
    pub fn prices_sha256(&self) -> Result<String, PricesError> {
        Ok(sha256_hex(&self.to_canonical_bytes()?))
    }
}

/// `^[0-9A-Za-z][0-9A-Za-z-]*$` (Catalog SKU IDs such as `5DF2-5F92-77F0`).
fn valid_sku_id(sku: &str) -> bool {
    sku.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && sku.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(text: &str) -> Amount {
        text.parse().expect("canonical amount")
    }

    fn sample() -> GraduatePrices {
        let item = |kind, unit: &str, price| PriceItem {
            kind,
            unit: unit.to_owned(),
            price: amount(price),
        };
        GraduatePrices::new(
            "EUR",
            Timestamp::parse("2026-12-11T09:00:00Z").expect("timestamp"),
            amount("1"),
            BTreeMap::from([
                (
                    "0000-0000-0001".to_owned(),
                    item(PriceKind::RunCpuActive, "s", "0.000021853"),
                ),
                (
                    "0000-0000-0006".to_owned(),
                    item(PriceKind::HostingEgress, "GiBy", "0.1347"),
                ),
            ]),
        )
    }

    #[test]
    fn round_trips_canonically_and_hashes_the_bytes() {
        let prices = sample();
        let bytes = prices.to_canonical_bytes().expect("encodes");
        let text = String::from_utf8(bytes.clone()).expect("utf-8");
        assert!(text.starts_with("{\n  \"currency\": \"EUR\",\n  \"fetched_at\""));
        assert!(text.ends_with("  \"schema\": 2\n}\n"), "{text}");
        assert!(text.contains("\"reserve_min\": \"1\""), "{text}");
        assert!(text.contains("\"kind\": \"run-cpu-active\""), "{text}");
        assert_eq!(GraduatePrices::parse(&bytes).expect("parses"), prices);
        assert_eq!(prices.prices_sha256().expect("hash"), sha256_hex(&bytes));
        assert_eq!(
            prices.price_of(PriceKind::HostingEgress).map(|i| i.price),
            Some(amount("0.1347"))
        );
        assert!(prices.price_of(PriceKind::SqlInstance).is_none());
    }

    #[test]
    fn refuses_what_the_python_reader_refuses() {
        let good: serde_json::Value =
            serde_json::from_slice(&sample().to_canonical_bytes().expect("encodes")).expect("json");
        let refused = |value: &serde_json::Value| {
            matches!(
                GraduatePrices::parse(value.to_string().as_bytes()),
                Err(PricesError::Invalid(_))
            )
        };
        assert!(!refused(&good));
        const CPU: &str = "0000-0000-0001";
        let mutations: Vec<fn(&mut serde_json::Value)> = vec![
            |d| d["schema"] = 1.into(),
            |d| d["schema"] = 3.into(),
            |d| d["schema"] = 2.0.into(),
            |d| {
                d.as_object_mut().expect("object").remove("reserve_min");
            },
            |d| d["reserve_min"] = "0".into(),
            |d| d["reserve_min"] = "-1".into(),
            |d| d["reserve_min"] = 1.into(),
            |d| d["extra"] = 1.into(),
            |d| d["currency"] = "eur".into(),
            |d| d["currency"] = "EURO".into(),
            |d| d["fetched_at"] = "today".into(),
            |d| d["items"] = serde_json::json!({}),
            |d| d["items"][CPU]["kind"] = "gpu".into(),
            |d| d["items"][CPU]["unit"] = "".into(),
            |d| d["items"][CPU]["price"] = "-1".into(),
            |d| d["items"][CPU]["price"] = 0.5.into(),
            |d| d["items"][CPU]["price"] = "1.50".into(),
            |d| {
                let copy = d["items"][CPU].clone();
                d["items"]["0000-0000-0099"] = copy;
            },
            |d| {
                let copy = d["items"][CPU].clone();
                d["items"]["bad/sku"] = copy;
            },
            |d| {
                d["items"][CPU]
                    .as_object_mut()
                    .expect("object")
                    .remove("unit");
            },
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut value = good.clone();
            mutate(&mut value);
            assert!(refused(&value), "mutation {index}: {value}");
        }
        assert!(GraduatePrices::parse(b"not json").is_err());
    }

    #[test]
    fn kinds_serialise_in_kebab_case_and_object_lives_in_the_state_bucket() {
        let names: BTreeSet<String> = PriceKind::ALL
            .iter()
            .map(|kind| serde_json::to_value(kind).expect("kind").to_string())
            .collect();
        assert_eq!(names.len(), PriceKind::ALL.len(), "{names:?}");
        assert_eq!(
            serde_json::to_value(PriceKind::FirestoreDeletes).expect("kind"),
            "firestore-deletes"
        );
        let object = prices_object(ProjectNumber(123));
        assert_eq!(object.bucket, "zcd-state-123");
        assert_eq!(object.object, "killswitch/graduate-prices.json");
    }
}
