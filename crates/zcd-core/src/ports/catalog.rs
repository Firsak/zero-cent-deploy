//! Cloud Billing Catalog API: list prices in the billing account's currency, for the ceiling
//! of a paid app and the prices object its kill switch reads.

use async_trait::async_trait;

use super::{Money, PortError};

/// Billing service ID of Cloud Run (`services/152E-C115-5142`): the Catalog service and the
/// service filter of a Cloud Run spend cap.
pub const CLOUD_RUN_SERVICE_ID: &str = "152E-C115-5142";

/// One SKU with its list price.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sku {
    pub sku_id: String,
    pub description: String,
    /// e.g. `s` (vCPU-seconds), `GiBy.s`, `GiBy`, `count`.
    pub usage_unit: String,
    /// Price of one `usage_unit`: the list price without free tier. Google lists a free tier
    /// as a first tier at price 0; the adapter skips it and, for a SKU with several paid tiers,
    /// takes the highest price (a ceiling must not count on volume discounts).
    pub unit_price: Money,
    /// Regions the SKU applies to (`europe-west1`, `global`).
    pub regions: Vec<String>,
}

/// Cloud Billing Catalog API.
#[async_trait]
pub trait CatalogApi: Send + Sync {
    /// Every SKU of `service_id`, priced in `currency` (ISO 4217).
    async fn skus(&self, service_id: &str, currency: &str) -> Result<Vec<Sku>, PortError>;
}
