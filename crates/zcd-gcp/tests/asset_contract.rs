//! `AssetRest` against the recorded `searchAllResources` answer (`labels.zcd-purpose:*`
//! in `zcd-spike-1a2b3c`): the `zcd down` emptiness check polls this search.

mod common;

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use zcd_core::ports::{AssetApi, PortError};
use zcd_gcp::AssetRest;

use common::*;

const SEARCH: &str = "/v1/projects/zcd-spike-1a2b3c:searchAllResources";

#[tokio::test]
async fn label_search_reads_every_page() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SEARCH))
        .and(query_param("query", "labels.zcd-purpose:*"))
        .and(query_param("pageSize", "500"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay("asset_search_labels.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SEARCH))
        .and(query_param(
            "pageToken",
            "Ch4wLDg0NzQ1NDg1OCwxNDIyNDM3Mzc1MDkwMzYwMzI=",
        ))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = AssetRest::new(h.client.clone())
        .search_by_label(&project(), "zcd-purpose", None)
        .await
        .expect("search");
    assert_eq!(found.len(), 5);
    let secret = found
        .iter()
        .find(|asset| asset.asset_type == "secretmanager.googleapis.com/Secret")
        .expect("secret");
    assert_eq!(secret.location.as_deref(), Some("global"));
    assert_eq!(secret.labels["zcd-purpose"], "spike");
    assert!(
        found
            .iter()
            .filter(|asset| asset.asset_type == "run.googleapis.com/Revision")
            .all(|asset| asset
                .name
                .starts_with("//run.googleapis.com/projects/zcd-spike-1a2b3c/"))
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_value_search_keeps_exact_matches_only() {
    let h = Harness::start().await;
    let mut body = recorded_body("asset_search_labels.json");
    body.as_object_mut()
        .expect("object")
        .remove("nextPageToken");
    // A token match could also return `spike-2`; the adapter keeps only `spike`.
    body["results"][0]["labels"]["zcd-purpose"] = "spike-2".into();
    Mock::given(method("GET"))
        .and(path(SEARCH))
        .and(query_param("query", "labels.zcd-purpose:spike"))
        .respond_with(json(200, body))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = AssetRest::new(h.client.clone());
    let found = api
        .search_by_label(&project(), "zcd-purpose", Some("spike"))
        .await
        .expect("search");
    assert_eq!(found.len(), 4);
    assert!(matches!(
        api.search_by_label(&project(), "zcd-purpose", Some("x OR labels.y:*"))
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn an_empty_index_is_an_empty_list() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SEARCH))
        .respond_with(json(200, json!({})))
        .mount(&h.server)
        .await;
    let found = AssetRest::new(h.client.clone())
        .search_by_label(&project(), "zcd-project", Some("blog"))
        .await
        .expect("search");
    assert!(found.is_empty());
}
