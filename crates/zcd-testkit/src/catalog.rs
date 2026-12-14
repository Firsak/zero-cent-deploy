//! In-memory [`CatalogApi`] with synthetic prices.
//!
//! [`FakeCatalog::synthetic`] loads `fixtures/catalog_synthetic.json`: Cloud Run SKUs in EUR
//! and USD with made-up IDs and prices of the right order of magnitude. Tests that need other
//! services or currencies add them with [`FakeCatalog::with_skus`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::Deserialize;
use zcd_core::ports::{CatalogApi, Money, PortError, Sku};

use crate::record::{Recorder, lock, recording_api};

const SYNTHETIC: &str = include_str!("../fixtures/catalog_synthetic.json");

/// A call to [`FakeCatalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogCall {
    Skus {
        service_id: String,
        currency: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    /// What the fixture is (read only by people).
    #[serde(rename = "note")]
    _note: String,
    services: Vec<FixtureService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureService {
    service_id: String,
    currency: String,
    skus: Vec<FixtureSku>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureSku {
    sku_id: String,
    description: String,
    usage_unit: String,
    /// Decimal price of one unit, e.g. `0.000021853`.
    price: String,
    regions: Vec<String>,
}

/// `units` + `nanos` of a non-negative decimal string with at most 9 fraction digits.
pub fn money(currency: &str, decimal: &str) -> Money {
    let (units, fraction) = decimal.split_once('.').unwrap_or((decimal, ""));
    assert!(
        fraction.len() <= 9 && fraction.bytes().all(|b| b.is_ascii_digit()),
        "{decimal} is not a decimal with at most 9 fraction digits"
    );
    Money {
        currency_code: currency.to_owned(),
        units: units.parse().expect("integer part"),
        nanos: format!("{fraction:0<9}").parse().expect("fraction"),
    }
}

/// In-memory Catalog API: SKUs per service and currency.
#[derive(Default)]
pub struct FakeCatalog {
    skus: Mutex<BTreeMap<(String, String), Vec<Sku>>>,
    recorder: Recorder<CatalogCall>,
}

recording_api!(FakeCatalog, CatalogCall);

impl FakeCatalog {
    /// No SKUs.
    pub fn new() -> Self {
        Self::default()
    }

    /// The synthetic fixture: Cloud Run in EUR and USD.
    pub fn synthetic() -> Self {
        let fixture: Fixture =
            serde_json::from_str(SYNTHETIC).expect("catalog_synthetic.json parses");
        let catalog = Self::new();
        for service in fixture.services {
            let skus = service
                .skus
                .into_iter()
                .map(|sku| Sku {
                    sku_id: sku.sku_id,
                    description: sku.description,
                    usage_unit: sku.usage_unit,
                    unit_price: money(&service.currency, &sku.price),
                    regions: sku.regions,
                })
                .collect();
            lock(&catalog.skus).insert((service.service_id, service.currency), skus);
        }
        catalog
    }

    /// Sets the SKUs of a service in a currency (builder style).
    pub fn with_skus(self, service_id: &str, currency: &str, skus: Vec<Sku>) -> Self {
        lock(&self.skus).insert((service_id.to_owned(), currency.to_owned()), skus);
        self
    }
}

#[async_trait]
impl CatalogApi for FakeCatalog {
    async fn skus(&self, service_id: &str, currency: &str) -> Result<Vec<Sku>, PortError> {
        self.recorder.enter(CatalogCall::Skus {
            service_id: service_id.to_owned(),
            currency: currency.to_owned(),
        })?;
        let skus = lock(&self.skus);
        if let Some(found) = skus.get(&(service_id.to_owned(), currency.to_owned())) {
            return Ok(found.clone());
        }
        if skus.keys().any(|(service, _)| service == service_id) {
            // The real API converts every price to any currency; the fake knows only its own.
            return Err(PortError::InvalidArgument {
                message: format!("the fake catalog has no {currency} prices for {service_id}"),
            });
        }
        Err(PortError::NotFound {
            resource: format!("services/{service_id}"),
        })
    }
}
