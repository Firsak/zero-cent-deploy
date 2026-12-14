//! `CatalogRest` against synthetic Cloud Billing Catalog v1 responses (hand-built from the REST
//! reference, made-up SKU IDs and prices): the currency query, paging, and list prices without
//! the free tier.

mod common;

use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use zcd_core::ports::{CLOUD_RUN_SERVICE_ID, CatalogApi, Money, PortError};
use zcd_gcp::CatalogRest;

use common::*;

const SKUS_PATH: &str = "/v1/services/152E-C115-5142/skus";

fn eur(nanos: i32) -> Money {
    Money {
        currency_code: "EUR".into(),
        units: 0,
        nanos,
    }
}

#[tokio::test]
async fn skus_are_listed_in_the_account_currency_across_pages() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SKUS_PATH))
        .and(query_param("currencyCode", "EUR"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("catalog_skus.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SKUS_PATH))
        .and(query_param("currencyCode", "EUR"))
        .and(query_param("pageToken", "page-2"))
        .respond_with(replay_synthetic("catalog_skus_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let skus = CatalogRest::new(h.client.clone())
        .skus(CLOUD_RUN_SERVICE_ID, "EUR")
        .await
        .expect("skus");
    let listed: Vec<(&str, &str, &Money)> = skus
        .iter()
        .map(|sku| {
            (
                sku.sku_id.as_str(),
                sku.usage_unit.as_str(),
                &sku.unit_price,
            )
        })
        .collect();
    // The free first tier of every SKU is skipped: list price only.
    assert_eq!(
        listed,
        [
            ("0000-AAAA-0001", "s", &eur(22_100)),
            ("0000-AAAA-0002", "GiBy.s", &eur(2_300)),
            ("0000-AAAA-0003", "count", &eur(368)),
        ]
    );
    assert_eq!(skus[2].regions, ["global"]);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn bad_service_ids_and_currencies_are_refused_before_sending() {
    let h = Harness::start().await;
    let api = CatalogRest::new(h.client.clone());
    for (service, currency) in [
        ("152E-C115-5142/../x", "EUR"),
        ("", "EUR"),
        (CLOUD_RUN_SERVICE_ID, "eur"),
        (CLOUD_RUN_SERVICE_ID, "EURO"),
    ] {
        assert!(
            matches!(
                api.skus(service, currency).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{service} {currency}"
        );
    }
    assert!(h.requests().await.is_empty());
}
