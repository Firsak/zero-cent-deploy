//! `HostingRest` reads and writes added for deploys: version listing for prune, live-channel
//! release listing and version deletion; and the custom-domain listing of `zcd ls`.
//!
//! The release listing replays the recorded `hosting_releases_list.json` (live answer). The
//! version listing and `versions.delete` fixtures are synthetic, built from the REST reference
//! (assumed shapes). The `customDomains.list` page wraps the recorded
//! `hosting_custom_domain_get.json`; the page shape itself is assumed.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use serde_json::json;
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use zcd_core::ports::{HostingApi, PortError, ReleaseKind, SiteId, VersionName, VersionStatus};
use zcd_gcp::HostingRest;

use common::*;

fn hosting(h: &Harness) -> HostingRest {
    HostingRest::new(h.client.clone(), home())
}

fn home_site() -> SiteId {
    SiteId(HOME.into())
}

#[tokio::test]
async fn versions_are_listed_newest_first_without_decoding_configs() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/sites/zcd-home-4f2a1c/versions"))
        .and(query_param("pageSize", "100"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("hosting_versions_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/sites/zcd-home-4f2a1c/versions"))
        .and(query_param("pageToken", "versions-page-2"))
        .respond_with(replay_synthetic("hosting_versions_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let versions = hosting(&h)
        .list_versions(&home_site())
        .await
        .expect("listed");
    let summary: Vec<(&str, VersionStatus)> = versions
        .iter()
        .map(|version| {
            (
                version.name.0.rsplit('/').next().expect("id"),
                version.status,
            )
        })
        .collect();
    // The foreign version with an `i18n` config (…03) is listed, not refused.
    assert_eq!(
        summary,
        [
            ("aaaa000000000004", VersionStatus::Created),
            ("aaaa000000000003", VersionStatus::Finalized),
            ("aaaa000000000002", VersionStatus::Deleted),
            ("aaaa000000000001", VersionStatus::Finalized),
        ]
    );
    assert_eq!(
        versions[3].created_at,
        Some(UNIX_EPOCH + Duration::from_secs(1_793_520_000))
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_listed_release_keeps_its_message() {
    // The recorded listing, one page, with a message on the newest release (live, a
    // `SITE_DISABLE` release kept its message; this one adds it to a version release).
    let mut page = recorded_body("hosting_releases_list.json");
    page.as_object_mut().expect("page").remove("nextPageToken");
    let message = "zcd domain blog.example.com: CDN refresh after HOST_ACTIVE";
    page["releases"][0]["message"] = json!(message);
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/v1beta1/sites/zcd-home-4f2a1c/channels/live/releases",
        ))
        .respond_with(json(200, page))
        .expect(1)
        .mount(&h.server)
        .await;
    let releases = hosting(&h)
        .list_releases(&home_site())
        .await
        .expect("listed");
    assert_eq!(releases[0].message.as_deref(), Some(message));
    assert!(
        releases[1..]
            .iter()
            .all(|release| release.message.is_none())
    );
    h.server.verify().await;
}

#[tokio::test]
async fn releases_of_the_live_channel_are_listed_across_pages() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/v1beta1/sites/zcd-home-4f2a1c/channels/live/releases",
        ))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay("hosting_releases_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1beta1/sites/zcd-home-4f2a1c/channels/live/releases",
        ))
        .and(query_param(
            "pageToken",
            "ChB6Y2Qtc3Bpa2UtMWEyYjNjEODZl4ut-JcD",
        ))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let releases = hosting(&h)
        .list_releases(&home_site())
        .await
        .expect("listed");
    let kinds: Vec<ReleaseKind> = releases.iter().map(|release| release.kind).collect();
    assert_eq!(
        kinds,
        [
            ReleaseKind::Deploy,
            ReleaseKind::Deploy,
            ReleaseKind::Rollback,
            ReleaseKind::SiteDisable,
            ReleaseKind::Deploy,
        ]
    );
    assert_eq!(releases[3].version, None);
    assert_eq!(
        releases[0].version,
        Some(VersionName(
            "sites/zcd-spike-1a2b3c/versions/52596026148ec3e4".into()
        ))
    );
    h.server.verify().await;
}

#[tokio::test]
async fn a_version_is_deleted_and_the_live_one_is_refused_by_the_api() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(
            "/v1beta1/sites/zcd-home-4f2a1c/versions/aaaa000000000001",
        ))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(
            "/v1beta1/sites/zcd-home-4f2a1c/versions/aaaa000000000003",
        ))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "status": "FAILED_PRECONDITION",
                "message": "Cannot delete a version that is currently released."}}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = hosting(&h);
    api.delete_version(&VersionName(
        "sites/zcd-home-4f2a1c/versions/aaaa000000000001".into(),
    ))
    .await
    .expect("deleted");
    assert!(matches!(
        api.delete_version(&VersionName(
            "sites/zcd-home-4f2a1c/versions/aaaa000000000003".into()
        ))
        .await,
        Err(PortError::FailedPrecondition { .. })
    ));
    assert!(matches!(
        api.delete_version(&VersionName("sites/zcd-home-4f2a1c/../x".into()))
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn custom_domains_are_listed_across_pages_by_an_unbound_adapter() {
    let h = Harness::start().await;
    let parent = "/v1beta1/projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains";
    // Page 1 holds the recorded live domain; page 2 is synthetic.
    Mock::given(method("GET"))
        .and(path(parent))
        .and(query_param("pageSize", "100"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(
            200,
            json!({
                "customDomains": [recorded_body("hosting_custom_domain_get.json")],
                "nextPageToken": "domains-page-2"
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(parent))
        .and(query_param("pageToken", "domains-page-2"))
        .respond_with(json(
            200,
            json!({"customDomains": [{
                "name": "projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains/a.example.com",
                "hostState": "HOST_UNHOSTED",
                "cert": {"state": "CERT_PREPARING"}
            }]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = HostingRest::unbound(h.client.clone());
    let domains = api
        .list_custom_domains(&project(), &site())
        .await
        .expect("listed");
    let summary: Vec<(&str, &str, &str)> = domains
        .iter()
        .map(|d| {
            (
                d.domain.as_str(),
                d.host_state.as_str(),
                d.cert_state.as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("a.example.com", "HOST_UNHOSTED", "CERT_PREPARING"),
            ("zcd-spike.example.com", "HOST_ACTIVE", "CERT_ACTIVE"),
        ]
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);

    // The calls about one domain need a bound project: refused before any request.
    let sent = h.requests().await.len();
    for result in [
        api.get_custom_domain(&site(), "a.example.com")
            .await
            .map(|_| ()),
        api.create_custom_domain(&site(), "a.example.com")
            .await
            .map(|_| ()),
    ] {
        assert!(matches!(result, Err(PortError::InvalidArgument { .. })));
    }
    assert_eq!(h.requests().await.len(), sent);
}

#[tokio::test]
async fn a_custom_domain_of_another_project_is_deleted_by_its_own_path() {
    // Assumed shape (REST reference): `DELETE …/customDomains/{domain}` answers an operation.
    let h = Harness::start().await;
    let domain =
        "/v1beta1/projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains/a.example.com";
    Mock::given(method("DELETE"))
        .and(path(domain))
        .respond_with(json(200, json!({"name": "projects/p/operations/op-1"})))
        .expect(1)
        .mount(&h.server)
        .await;
    let gone =
        "/v1beta1/projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains/b.example.com";
    Mock::given(method("DELETE"))
        .and(path(gone))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "not found"}}),
        ))
        .mount(&h.server)
        .await;
    // Bound to another project: the call names the site's own project.
    let api = hosting(&h);
    api.delete_custom_domain(&project(), &site(), "a.example.com")
        .await
        .expect("deleted");
    api.delete_custom_domain(&project(), &site(), "b.example.com")
        .await
        .expect("a domain that is not bound is not an error");
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}
