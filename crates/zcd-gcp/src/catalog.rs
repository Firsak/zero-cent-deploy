//! [`CatalogApi`] over the Cloud Billing Catalog API `v1` (REST, `cloudbilling.googleapis.com`).
//!
//! `GET v1/services/{service}/skus?currencyCode=<ISO 4217>` lists every public SKU of a billing
//! service, following `nextPageToken`. Without a time range Google answers the current prices
//! only (`pricingInfo` with one entry); the adapter takes the newest entry anyway. Prices are
//! Google's list prices converted to the requested currency; a free tier shows as a first tier
//! at price 0, which [`Sku::unit_price`] skips: of the paid tiers the highest price is taken, so
//! a ceiling never counts on volume discounts. A SKU without any pricing is left out (a caller
//! that needs it then finds it missing and stops).

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use zcd_core::ports::{CatalogApi, Money, PortError, Sku};

use crate::http::{GcpClient, api_url};
use crate::wire::{opt_int64, unsupported};

/// SKUs per page (Google's default).
const PAGE_SIZE: &str = "5000";

/// Cloud Billing Catalog API v1 adapter.
pub struct CatalogRest {
    client: Arc<GcpClient>,
}

impl CatalogRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl CatalogApi for CatalogRest {
    async fn skus(&self, service_id: &str, currency: &str) -> Result<Vec<Sku>, PortError> {
        // Billing service IDs look like `152E-C115-5142`.
        let valid_service = !service_id.is_empty()
            && service_id
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
        if !valid_service {
            return Err(PortError::InvalidArgument {
                message: format!("`{service_id}` is not a billing service ID"),
            });
        }
        if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(PortError::InvalidArgument {
                message: format!("`{currency}` is not an ISO 4217 currency code"),
            });
        }
        let mut url: Url = api_url(
            &self.client.endpoints().billing,
            &format!("v1/services/{service_id}/skus"),
        )?;
        url.query_pairs_mut()
            .append_pair("currencyCode", currency)
            .append_pair("pageSize", PAGE_SIZE);
        let mut skus = Vec::new();
        self.client
            .get_all_pages(url, |page: SkusPage| {
                for wire in page.skus {
                    if let Some(sku) = sku_from_wire(wire, currency)? {
                        skus.push(sku);
                    }
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(skus)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SkusPage {
    #[serde(default)]
    skus: Vec<WireSku>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSku {
    sku_id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    service_regions: Vec<String>,
    #[serde(default)]
    pricing_info: Vec<WirePricingInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePricingInfo {
    #[serde(default)]
    effective_time: String,
    pricing_expression: WireExpression,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireExpression {
    #[serde(default)]
    usage_unit: String,
    #[serde(default)]
    tiered_rates: Vec<WireRate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRate {
    unit_price: WireMoney,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMoney {
    #[serde(default)]
    currency_code: String,
    #[serde(default, deserialize_with = "opt_int64")]
    units: Option<i64>,
    #[serde(default)]
    nanos: i32,
}

/// Value in nano units, for comparing prices.
fn nanos_of(money: &Money) -> i128 {
    i128::from(money.units) * 1_000_000_000 + i128::from(money.nanos)
}

fn sku_from_wire(wire: WireSku, currency: &str) -> Result<Option<Sku>, PortError> {
    // RFC 3339 times of one format compare as text.
    let Some(pricing) = wire
        .pricing_info
        .iter()
        .max_by(|a, b| a.effective_time.cmp(&b.effective_time))
    else {
        return Ok(None);
    };
    if pricing.pricing_expression.tiered_rates.is_empty() {
        return Ok(None);
    }
    let mut highest = Money {
        currency_code: currency.to_owned(),
        units: 0,
        nanos: 0,
    };
    for rate in &pricing.pricing_expression.tiered_rates {
        let price = &rate.unit_price;
        // proto3 leaves out an empty currency on a zero price; any other code is a mismatch.
        if !price.currency_code.is_empty() && price.currency_code != currency {
            return Err(unsupported(format!(
                "SKU {} is priced in {} instead of {currency}",
                wire.sku_id, price.currency_code
            )));
        }
        let money = Money {
            currency_code: currency.to_owned(),
            units: price.units.unwrap_or(0),
            nanos: price.nanos,
        };
        if nanos_of(&money) < 0 {
            return Err(unsupported(format!(
                "SKU {} has a negative price",
                wire.sku_id
            )));
        }
        if nanos_of(&money) > nanos_of(&highest) {
            highest = money;
        }
    }
    Ok(Some(Sku {
        sku_id: wire.sku_id,
        description: wire.description,
        usage_unit: pricing.pricing_expression.usage_unit.clone(),
        unit_price: highest,
        regions: wire.service_regions,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn sku(value: Value) -> Result<Option<Sku>, PortError> {
        sku_from_wire(serde_json::from_value(value).expect("sku"), "EUR")
    }

    fn rate(units: &str, nanos: i32) -> Value {
        json!({"startUsageAmount": 0, "unitPrice": {"currencyCode": "EUR", "units": units, "nanos": nanos}})
    }

    #[test]
    fn the_free_tier_is_skipped_and_the_highest_paid_tier_taken() {
        let parsed = sku(json!({
            "skuId": "AAAA-BBBB-CCCC",
            "description": "CPU",
            "serviceRegions": ["europe-west1"],
            "pricingInfo": [{"effectiveTime": "2026-12-13T00:00:00Z", "pricingExpression": {
                "usageUnit": "s",
                "tieredRates": [rate("0", 0), rate("0", 23_000), rate("0", 18_000)],
            }}],
        }))
        .expect("sku")
        .expect("priced");
        assert_eq!(parsed.unit_price.nanos, 23_000);
        assert_eq!(parsed.unit_price.units, 0);
        assert_eq!(parsed.usage_unit, "s");
        assert_eq!(parsed.regions, ["europe-west1"]);
    }

    #[test]
    fn a_free_sku_costs_zero_and_an_unpriced_one_is_left_out() {
        let free = sku(json!({"skuId": "F", "pricingInfo": [{"pricingExpression": {
            "usageUnit": "count", "tieredRates": [{"unitPrice": {"nanos": 0}}]}}]}))
        .expect("sku")
        .expect("priced");
        assert_eq!((free.unit_price.units, free.unit_price.nanos), (0, 0));
        assert_eq!(sku(json!({"skuId": "N"})), Ok(None));
        assert_eq!(
            sku(json!({"skuId": "N", "pricingInfo": [{"pricingExpression": {"usageUnit": "s"}}]})),
            Ok(None)
        );
    }

    #[test]
    fn the_newest_pricing_wins_and_a_wrong_currency_fails() {
        let parsed = sku(json!({"skuId": "T", "pricingInfo": [
            {"effectiveTime": "2026-12-12T00:00:00Z", "pricingExpression": {
                "usageUnit": "s", "tieredRates": [rate("2", 0)]}},
            {"effectiveTime": "2026-12-13T00:00:00Z", "pricingExpression": {
                "usageUnit": "s", "tieredRates": [rate("1", 0)]}},
        ]}))
        .expect("sku")
        .expect("priced");
        assert_eq!(parsed.unit_price.units, 1);
        let usd = sku(json!({"skuId": "U", "pricingInfo": [{"pricingExpression": {
            "usageUnit": "s", "tieredRates": [{"unitPrice": {"currencyCode": "USD", "units": "1"}}]}}]}));
        assert!(matches!(usd, Err(PortError::Unsupported { .. })), "{usd:?}");
    }
}
