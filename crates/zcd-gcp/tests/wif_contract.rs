//! `WifRest` against IAM v1 Workload Identity responses (CI identity).
//! Synthetic fixtures from the REST reference (assumed shapes): IAM answers with the project
//! number in names, mutations are operations polled with `GET v1/{name}`, and the resource is
//! read again once the operation is done.

mod common;

use std::collections::BTreeMap;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param};
use zcd_core::ports::{
    GITHUB_OIDC_ISSUER, OidcProviderSpec, PortError, WifState, WorkloadIdentityApi,
    WorkloadIdentityPoolName, WorkloadIdentityPoolSpec, WorkloadIdentityProviderName,
};
use zcd_gcp::WifRest;

use common::*;

const POOLS: &str = "/v1/projects/zcd-home-4f2a1c/locations/global/workloadIdentityPools";
const POOL: &str = "/v1/projects/zcd-home-4f2a1c/locations/global/workloadIdentityPools/zcd-github";
const OPERATION: &str = "/v1/projects/100000000042/locations/global/workloadIdentityPools/zcd-github/operations/bigar-op-1";

fn wif(h: &Harness) -> WifRest {
    WifRest::new(h.client.clone())
}

fn pool() -> WorkloadIdentityPoolName {
    WorkloadIdentityPoolName {
        project: home(),
        pool_id: "zcd-github".into(),
    }
}

fn provider() -> WorkloadIdentityProviderName {
    WorkloadIdentityProviderName {
        pool: pool(),
        provider_id: "github".into(),
    }
}

fn provider_spec() -> OidcProviderSpec {
    let fixture = synthetic_body("wif_provider_get.json");
    let mapping: BTreeMap<String, String> =
        serde_json::from_value(fixture["attributeMapping"].clone()).expect("mapping");
    OidcProviderSpec {
        display_name: "GitHub".into(),
        description: "token.actions.githubusercontent.com".into(),
        disabled: false,
        issuer_uri: GITHUB_OIDC_ISSUER.into(),
        allowed_audiences: Vec::new(),
        attribute_mapping: mapping,
        attribute_condition: Some(
            "assertion.repository_owner == 'Firsak' && assertion.repository == 'Firsak/blog'"
                .into(),
        ),
    }
}

#[tokio::test]
async fn pools_are_created_through_an_operation_and_read_back() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(POOLS))
        .and(query_param("workloadIdentityPoolId", "zcd-github"))
        .respond_with(replay_synthetic("wif_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(OPERATION))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    // Right after the operation, the new pool may still answer 404 (seen live): zcd polls.
    Mock::given(method("GET"))
        .and(path(POOL))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "not yet"}}),
        ))
        .up_to_n_times(1)
        .with_priority(1)
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(POOL))
        .respond_with(replay_synthetic("wif_pool_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let spec = WorkloadIdentityPoolSpec {
        display_name: "zcd GitHub Actions".into(),
        description: "CI deploys of zcd apps".into(),
        disabled: false,
    };
    let created = wif(&h).create_pool(&pool(), &spec).await.expect("created");
    assert_eq!(created.spec, spec);
    assert_eq!(created.state, WifState::Active);
    h.server.verify().await;
    let sent: Value = h.requests().await[0].body_json().expect("body");
    assert_eq!(
        sent,
        json!({"displayName": "zcd GitHub Actions", "description": "CI deploys of zcd apps",
               "disabled": false})
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn providers_are_read_with_their_attribute_condition() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers/github")))
        .respond_with(replay_synthetic("wif_provider_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers/missing")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = wif(&h);
    let read = api
        .get_provider(&provider())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(read.spec, provider_spec());
    assert_eq!(read.state, WifState::Active);
    let missing = WorkloadIdentityProviderName {
        pool: pool(),
        provider_id: "missing".into(),
    };
    assert_eq!(api.get_provider(&missing).await, Ok(None));
    h.server.verify().await;
}

#[tokio::test]
async fn a_provider_without_condition_reads_as_none_and_saml_is_unsupported() {
    let h = Harness::start().await;
    let mut open = synthetic_body("wif_provider_get.json");
    open["attributeCondition"] = "".into();
    open["state"] = "DELETED".into();
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers/github")))
        .respond_with(json(200, open))
        .mount(&h.server)
        .await;
    let mut saml = synthetic_body("wif_provider_get.json");
    saml["name"] =
        "projects/100000000042/locations/global/workloadIdentityPools/zcd-github/providers/saml"
            .into();
    saml.as_object_mut().expect("object").remove("oidc");
    saml["saml"] = json!({"idpMetadataXml": "<xml/>"});
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers/saml")))
        .respond_with(json(200, saml))
        .mount(&h.server)
        .await;
    let api = wif(&h);
    let read = api
        .get_provider(&provider())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(read.spec.attribute_condition, None);
    assert_eq!(read.state, WifState::Deleted);
    let saml_name = WorkloadIdentityProviderName {
        pool: pool(),
        provider_id: "saml".into(),
    };
    assert!(matches!(
        api.get_provider(&saml_name).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn providers_are_created_and_updated_with_the_full_mask() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{POOL}/providers")))
        .and(query_param("workloadIdentityPoolProviderId", "github"))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("{POOL}/providers/github")))
        .and(query_param(
            "updateMask",
            "displayName,description,disabled,attributeMapping,attributeCondition,oidc",
        ))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers/github")))
        .respond_with(replay_synthetic("wif_provider_get.json"))
        .expect(2)
        .mount(&h.server)
        .await;
    let api = wif(&h);
    api.create_provider(&provider(), &provider_spec())
        .await
        .expect("created");
    api.update_provider(&provider(), &provider_spec())
        .await
        .expect("updated");
    h.server.verify().await;
    let sent: Value = h.requests().await[0].body_json().expect("body");
    assert_eq!(sent["oidc"], json!({"issuerUri": GITHUB_OIDC_ISSUER}));
    assert_eq!(
        sent["attributeCondition"],
        "assertion.repository_owner == 'Firsak' && assertion.repository == 'Firsak/blog'"
    );
    assert_eq!(sent["attributeMapping"]["google.subject"], "assertion.sub");
}

#[tokio::test]
async fn providers_are_listed_over_every_page_without_saml_ones() {
    let h = Harness::start().await;
    let oidc = synthetic_body("wif_provider_get.json");
    let mut second = oidc.clone();
    second["name"] =
        "projects/100000000042/locations/global/workloadIdentityPools/zcd-github/providers/gh-blog"
            .into();
    let mut saml = oidc.clone();
    saml["name"] =
        "projects/100000000042/locations/global/workloadIdentityPools/zcd-github/providers/saml"
            .into();
    saml.as_object_mut().expect("object").remove("oidc");
    saml["saml"] = json!({"idpMetadataXml": "<xml/>"});
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers")))
        .and(query_param("pageToken", "p2"))
        .respond_with(json(
            200,
            json!({"workloadIdentityPoolProviders": [second]}),
        ))
        .with_priority(1)
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers")))
        .respond_with(json(
            200,
            json!({"workloadIdentityPoolProviders": [oidc, saml], "nextPageToken": "p2"}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let other = WorkloadIdentityPoolName {
        project: home(),
        pool_id: "missing".into(),
    };
    Mock::given(method("GET"))
        .and(path(format!("{POOLS}/missing/providers")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = wif(&h);
    let listed = api.list_providers(&pool()).await.expect("listed");
    let ids: Vec<&str> = listed
        .iter()
        .map(|provider| provider.name.provider_id.as_str())
        .collect();
    assert_eq!(ids, ["github", "gh-blog"]);
    assert_eq!(listed[0].spec, provider_spec());
    assert_eq!(api.list_providers(&other).await, Ok(Vec::new()));
    h.server.verify().await;
    let first = &h.requests().await[0];
    assert_eq!(query(first, "showDeleted"), None, "deleted ones stay out");
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn providers_are_deleted_through_an_operation() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("{POOL}/providers/github")))
        .respond_with(replay_synthetic("wif_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(OPERATION))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{POOL}/providers/missing")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = wif(&h);
    api.delete_provider(&provider()).await.expect("deleted");
    let missing = WorkloadIdentityProviderName {
        pool: pool(),
        provider_id: "missing".into(),
    };
    assert!(matches!(
        api.delete_provider(&missing).await,
        Err(PortError::NotFound { .. })
    ));
    let reserved = WorkloadIdentityProviderName {
        pool: pool(),
        provider_id: "gcp-github".into(),
    };
    assert!(matches!(
        api.delete_provider(&reserved).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn pools_are_updated_and_undeleted_and_bad_ids_never_reach_the_api() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(POOL))
        .and(query_param(
            "updateMask",
            "displayName,description,disabled",
        ))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{POOL}:undelete")))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{POOL}/providers/github:undelete")))
        .respond_with(replay_synthetic("wif_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(POOL))
        .respond_with(replay_synthetic("wif_pool_get.json"))
        .expect(2)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{POOL}/providers/github")))
        .respond_with(replay_synthetic("wif_provider_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = wif(&h);
    let spec = WorkloadIdentityPoolSpec {
        display_name: "zcd GitHub Actions".into(),
        description: "CI deploys of zcd apps".into(),
        disabled: false,
    };
    api.update_pool(&pool(), &spec).await.expect("updated");
    api.undelete_pool(&pool()).await.expect("undeleted");
    api.undelete_provider(&provider()).await.expect("undeleted");
    let reserved = WorkloadIdentityPoolName {
        project: home(),
        pool_id: "gcp-reserved".into(),
    };
    assert!(matches!(
        api.create_pool(&reserved, &spec).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}
