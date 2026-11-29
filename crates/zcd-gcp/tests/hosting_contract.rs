//! `HostingRest` against recorded Firebase Hosting responses: sites, versions (create +
//! finalize), releases incl. SITE_DISABLE, CDN-purge republish, custom domains.

mod common;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use zcd_core::ports::{
    DnsRecordKind, HostingApi, HostingConfig, PortError, ReleaseKind, RequiredDnsRecord, Rewrite,
    RewriteTarget, SiteId, UrlPattern, VersionName, VersionStatus,
};
use zcd_gcp::HostingRest;
use zcd_gcp::hosting::republish_current_version;

use common::*;

const LIVE_RELEASES: &str = "/v1beta1/sites/zcd-spike-1a2b3c/channels/live/releases";
const RELEASES: &str = "/v1beta1/sites/zcd-spike-1a2b3c/releases";
const VERSIONS: &str = "/v1beta1/sites/zcd-spike-1a2b3c/versions";
const LIVE_VERSION: &str = "sites/zcd-spike-1a2b3c/versions/52596026148ec3e4";
const LIVE_VERSION_FILES: &str = "/v1beta1/sites/zcd-spike-1a2b3c/versions/52596026148ec3e4/files";

fn hosting(h: &Harness) -> HostingRest {
    HostingRest::new(h.client.clone(), project())
}

fn recorded_releases() -> Vec<Value> {
    recorded_body("hosting_releases_list.json")["releases"]
        .as_array()
        .expect("releases")
        .clone()
}

/// `{"releases": [release]}`: what `pageSize=1` returns.
fn one_release(release: &Value) -> Value {
    json!({ "releases": [release] })
}

/// A `versions.files.list` page with `paths` (status ACTIVE) and an optional next-page token.
fn files_page(paths: &[&str], next: Option<&str>) -> Value {
    let files: Vec<Value> = paths
        .iter()
        .map(|path| json!({"path": path, "hash": "00", "status": "ACTIVE"}))
        .collect();
    match next {
        Some(token) => json!({"files": files, "nextPageToken": token}),
        None => json!({"files": files}),
    }
}

/// Mounts the recorded file listing of the live version: only Firebase's reserved files.
async fn mount_reserved_live_files(h: &Harness) {
    Mock::given(method("GET"))
        .and(path(LIVE_VERSION_FILES))
        .and(query_param("pageSize", "100"))
        .respond_with(replay("hosting_version_files_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
}

fn rewrite(glob: &str, service: &str, region: &str) -> Rewrite {
    Rewrite {
        pattern: UrlPattern::Glob(glob.into()),
        target: RewriteTarget::Run {
            service_id: service.into(),
            region: region.into(),
        },
    }
}

#[tokio::test]
async fn recorded_sites_are_listed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/projects/zcd-spike-1a2b3c/sites"))
        .respond_with(replay("hosting_sites_list.json"))
        .mount(&h.server)
        .await;
    let sites = hosting(&h).list_sites(&project()).await.expect("list");
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].id, site());
    assert_eq!(sites[0].project, project());
    assert_eq!(sites[0].default_url, "https://zcd-spike-1a2b3c.web.app");
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn current_release_reads_the_live_channel() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(LIVE_RELEASES))
        .and(query_param("pageSize", "1"))
        .respond_with(replay("hosting_releases_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let release = hosting(&h)
        .current_release(&site())
        .await
        .expect("read")
        .expect("released");
    assert_eq!(release.kind, ReleaseKind::Deploy);
    assert_eq!(
        release.name,
        "sites/zcd-spike-1a2b3c/releases/1794151207730000"
    );
    assert_eq!(release.version, Some(VersionName(LIVE_VERSION.into())));
    h.server.verify().await;
}

#[tokio::test]
async fn every_recorded_release_type_is_understood() {
    let h = Harness::start().await;
    let mut kinds = Vec::new();
    for release in recorded_releases() {
        h.server.reset().await;
        Mock::given(method("GET"))
            .and(path(LIVE_RELEASES))
            .respond_with(json(200, one_release(&release)))
            .mount(&h.server)
            .await;
        let parsed = hosting(&h)
            .current_release(&site())
            .await
            .expect("read")
            .expect("released");
        assert_eq!(
            parsed.version.is_none(),
            parsed.kind == ReleaseKind::SiteDisable,
            "{parsed:?}"
        );
        kinds.push(parsed.kind);
    }
    assert_eq!(
        kinds,
        [
            ReleaseKind::Deploy,
            ReleaseKind::Deploy,
            ReleaseKind::Rollback,
            ReleaseKind::SiteDisable,
            ReleaseKind::Deploy
        ]
    );
    // A site that was never released.
    h.server.reset().await;
    Mock::given(method("GET"))
        .and(path(LIVE_RELEASES))
        .respond_with(json(200, json!({})))
        .mount(&h.server)
        .await;
    assert_eq!(hosting(&h).current_release(&site()).await, Ok(None));
}

#[tokio::test]
async fn recorded_version_config_is_parsed() {
    let h = Harness::start().await;
    let version = recorded_releases()[0]["version"].clone();
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{LIVE_VERSION}")))
        .respond_with(json(200, version))
        .mount(&h.server)
        .await;
    mount_reserved_live_files(&h).await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/sites/zcd-spike-1a2b3c/versions/gone"))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "gone"}}),
        ))
        .mount(&h.server)
        .await;
    let hosting = hosting(&h);
    let version = hosting
        .get_version(&VersionName(LIVE_VERSION.into()))
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(version.status, VersionStatus::Finalized);
    // `fileCount` is "2" (an int64 as a JSON string), read without listing the files.
    assert_eq!(version.file_count, 2);
    assert_eq!(h.requests().await.len(), 1, "get_version is one request");
    // Both files are the ones Firebase adds to every version (`/__/firebase/init.js`,
    // `init.json`, recorded live): no site files.
    assert_eq!(hosting.site_file_count(&version).await, Ok(0));
    assert_eq!(
        version.config.rewrites,
        [
            rewrite("/my-blog/**", "zcd-s4-eu", "europe-west1"),
            rewrite("/my-blog", "zcd-s4-eu", "europe-west1"),
            rewrite("/eu/**", "zcd-s4-eu", "europe-west1"),
            rewrite("/us/**", "zcd-s4-us", "us-central1"),
        ]
    );
    assert_eq!(
        hosting
            .get_version(&VersionName("sites/zcd-spike-1a2b3c/versions/gone".into()))
            .await,
        Ok(None)
    );
    assert!(matches!(
        hosting.get_version(&VersionName("../../etc".into())).await,
        Err(PortError::InvalidArgument { .. })
    ));
}

/// Mounts version create (→ CREATED) and finalize (→ FINALIZED) for a new version `id`.
async fn mount_create_and_finalize(h: &Harness, id: &str, config: Value) {
    let name = format!("sites/zcd-spike-1a2b3c/versions/{id}");
    Mock::given(method("POST"))
        .and(path(VERSIONS))
        .and(body_json(json!({ "config": config })))
        .respond_with(json(
            200,
            json!({"name": name, "status": "CREATED", "config": config}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/v1beta1/{name}")))
        .and(query_param("updateMask", "status"))
        .and(body_json(json!({"status": "FINALIZED"})))
        .respond_with(json(
            200,
            json!({"name": name, "status": "FINALIZED", "config": config}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
}

#[tokio::test]
async fn config_only_version_is_created_then_finalized() {
    let h = Harness::start().await;
    let wire = json!({"rewrites": [{"glob": "/blog/**", "run": {"serviceId": "blog", "region": "europe-west1"}}]});
    mount_create_and_finalize(&h, "0000new", wire).await;
    let config = HostingConfig {
        rewrites: vec![rewrite("/blog/**", "blog", "europe-west1")],
        ..HostingConfig::default()
    };
    let name = hosting(&h)
        .create_version(&site(), &config)
        .await
        .expect("version");
    assert_eq!(
        name,
        VersionName("sites/zcd-spike-1a2b3c/versions/0000new".into())
    );
    h.server.verify().await;
}

#[tokio::test]
async fn release_names_the_version_and_maps_the_rerelease_rejection() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .and(query_param("versionName", LIVE_VERSION))
        .respond_with(json(200, recorded_releases()[0].clone()))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    // What the live API did when the live version was released again.
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .respond_with(json(400, json!({"error": {"code": 400, "status": "FAILED_PRECONDITION", "message": "Cannot release the current version."}})))
        .with_priority(2)
        .mount(&h.server)
        .await;
    let hosting = hosting(&h);
    let version = VersionName(LIVE_VERSION.into());
    let release = hosting.release(&site(), &version).await.expect("release");
    assert_eq!(release.kind, ReleaseKind::Deploy);
    assert_eq!(
        hosting.release(&site(), &version).await,
        Err(PortError::FailedPrecondition {
            message: "Cannot release the current version.".into()
        })
    );
    // A version of another site is refused locally.
    let foreign = VersionName("sites/other-site/versions/abc".into());
    assert!(matches!(
        hosting.release(&site(), &foreign).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert_eq!(h.requests().await.len(), 2);
}

#[tokio::test]
async fn a_release_with_a_message_posts_it_next_to_the_version() {
    let h = Harness::start().await;
    let message = "zcd domain blog.example.com: CDN refresh after HOST_ACTIVE";
    let mut released = recorded_releases()[0].clone();
    released["message"] = json!(message);
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .and(query_param("versionName", LIVE_VERSION))
        .and(body_json(json!({ "message": message })))
        .respond_with(json(200, released))
        .expect(1)
        .mount(&h.server)
        .await;
    let hosting = hosting(&h);
    let release = hosting
        .release_with_message(&site(), &VersionName(LIVE_VERSION.into()), message)
        .await
        .expect("release");
    assert_eq!(release.kind, ReleaseKind::Deploy);
    assert_eq!(release.message.as_deref(), Some(message));
    // A version of another site is refused locally, as for a release without a message.
    let foreign = VersionName("sites/other-site/versions/abc".into());
    assert!(matches!(
        hosting
            .release_with_message(&site(), &foreign, message)
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn disable_site_posts_site_disable_without_a_version() {
    let h = Harness::start().await;
    let disabled = recorded_releases()[3].clone();
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .and(query_param_is_missing("versionName"))
        .and(body_json(json!({"type": "SITE_DISABLE"})))
        .respond_with(json(200, disabled))
        .expect(1)
        .mount(&h.server)
        .await;
    let release = hosting(&h).disable_site(&site()).await.expect("disabled");
    assert_eq!(release.kind, ReleaseKind::SiteDisable);
    assert_eq!(release.version, None);
    assert_eq!(release.message, None);
    h.server.verify().await;
}

#[tokio::test]
async fn a_release_message_is_read() {
    let h = Harness::start().await;
    let mut disabled = recorded_releases()[3].clone();
    disabled["message"] = json!("zcd-ks-degraded=20261120t100000z");
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .respond_with(json(200, disabled))
        .mount(&h.server)
        .await;
    let release = hosting(&h).disable_site(&site()).await.expect("disabled");
    assert_eq!(
        release.message.as_deref(),
        Some("zcd-ks-degraded=20261120t100000z")
    );
}

/// The recorded live release with its version made config-only (no `fileCount`), as zcd makes
/// them.
fn config_only_live_release() -> Value {
    let mut live = recorded_releases()[0].clone();
    live["version"]
        .as_object_mut()
        .expect("version")
        .remove("fileCount");
    live
}

#[tokio::test]
async fn versions_report_their_file_count() {
    let h = Harness::start().await;
    let with_files = "sites/zcd-spike-1a2b3c/versions/bbbb000000000007";
    let with_files_listing = format!("/v1beta1/{with_files}/files");
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{with_files}")))
        .respond_with(replay_synthetic("hosting_version_with_files.json"))
        .mount(&h.server)
        .await;
    // fileCount "5" over two pages: 2 reserved files and 3 site files.
    Mock::given(method("GET"))
        .and(path(&with_files_listing))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(
            200,
            files_page(
                &["/__/firebase/init.js", "/index.html", "/about/"],
                Some("p2"),
            ),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(&with_files_listing))
        .and(query_param("pageToken", "p2"))
        .respond_with(json(
            200,
            files_page(&["/__/firebase/init.json", "/app.js"], None),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let config_only = config_only_live_release()["version"].clone();
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{LIVE_VERSION}")))
        .respond_with(json(200, config_only))
        .mount(&h.server)
        .await;
    let rest = hosting(&h);
    let files = rest
        .get_version(&VersionName(with_files.into()))
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        files.file_count, 5,
        "the raw fileCount, reserved files included"
    );
    assert_eq!(
        rest.site_file_count(&files).await,
        Ok(3),
        "reserved `/__/` files are not site files"
    );
    let none = rest
        .get_version(&VersionName(LIVE_VERSION.into()))
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(none.file_count, 0, "an absent fileCount is 0");
    let before = h.requests().await.len();
    assert_eq!(rest.site_file_count(&none).await, Ok(0));
    assert_eq!(h.requests().await.len(), before, "no listing without files");
    h.server.verify().await;

    // A value zcd cannot read is an error, never 0.
    let h = Harness::start().await;
    let mut odd = synthetic_body("hosting_version_with_files.json");
    odd["fileCount"] = json!("many");
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{with_files}")))
        .respond_with(json(200, odd))
        .mount(&h.server)
        .await;
    assert!(matches!(
        hosting(&h)
            .get_version(&VersionName(with_files.into()))
            .await,
        Err(PortError::Unsupported { .. })
    ));

    // A listing that accounts for fewer files than `fileCount` is an error, never a smaller count.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{with_files}")))
        .respond_with(replay_synthetic("hosting_version_with_files.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(&with_files_listing))
        .respond_with(json(
            200,
            files_page(&["/__/firebase/init.js", "/__/firebase/init.json"], None),
        ))
        .mount(&h.server)
        .await;
    let rest = hosting(&h);
    let version = rest
        .get_version(&VersionName(with_files.into()))
        .await
        .expect("get")
        .expect("exists");
    let err = rest
        .site_file_count(&version)
        .await
        .expect_err("2 listed of 5");
    assert!(
        matches!(&err, PortError::Unsupported { message } if message.contains("reports 5 file(s) but lists 2")),
        "{err:?}"
    );
}

#[tokio::test]
async fn cdn_purge_refuses_a_live_version_with_files() {
    let h = Harness::start().await;
    // The live version serves a site file next to a reserved one: a config-only copy would drop it.
    let live = recorded_releases()[0].clone();
    Mock::given(method("GET"))
        .and(path(LIVE_RELEASES))
        .respond_with(json(200, one_release(&live)))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{LIVE_VERSION}")))
        .respond_with(json(200, live["version"].clone()))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(LIVE_VERSION_FILES))
        .respond_with(json(
            200,
            files_page(&["/__/firebase/init.js", "/index.html"], None),
        ))
        .mount(&h.server)
        .await;
    let err = republish_current_version(&hosting(&h), &site())
        .await
        .expect_err("must not drop the files");
    assert!(
        matches!(&err, PortError::FailedPrecondition { message } if message.contains("serves 1 file(s)")),
        "{err:?}"
    );
    let methods: Vec<_> = h
        .requests()
        .await
        .iter()
        .map(|r| r.method.as_str().to_owned())
        .collect();
    assert_eq!(methods, ["GET", "GET", "GET"], "nothing was written");
}

#[tokio::test]
async fn cdn_purge_republishes_an_identical_new_version() {
    let h = Harness::start().await;
    // As recorded live: `fileCount` "2", both files reserved by Firebase.
    let live = recorded_releases()[0].clone();
    let config = live["version"]["config"].clone();
    Mock::given(method("GET"))
        .and(path(LIVE_RELEASES))
        .respond_with(json(200, one_release(&live)))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1beta1/{LIVE_VERSION}")))
        .respond_with(json(200, live["version"].clone()))
        .mount(&h.server)
        .await;
    mount_reserved_live_files(&h).await;
    mount_create_and_finalize(&h, "0000purge", config).await;
    let mut purged = live.clone();
    purged["version"]["name"] = json!("sites/zcd-spike-1a2b3c/versions/0000purge");
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .and(query_param(
            "versionName",
            "sites/zcd-spike-1a2b3c/versions/0000purge",
        ))
        .respond_with(json(200, purged))
        .expect(1)
        .mount(&h.server)
        .await;

    let hosting = hosting(&h);
    let release = republish_current_version(&hosting, &site())
        .await
        .expect("purged");
    assert_eq!(
        release.version,
        Some(VersionName(
            "sites/zcd-spike-1a2b3c/versions/0000purge".into()
        ))
    );
    // `body_json` on the create mock proved the new version carries the live config verbatim.
    h.server.verify().await;
}

#[tokio::test]
async fn cdn_purge_refuses_a_disabled_site() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(LIVE_RELEASES))
        .respond_with(json(200, one_release(&recorded_releases()[3])))
        .mount(&h.server)
        .await;
    let err = republish_current_version(&hosting(&h), &site())
        .await
        .expect_err("must not re-open a disabled site");
    assert!(
        matches!(err, PortError::FailedPrecondition { .. }),
        "{err:?}"
    );
    let methods: Vec<_> = h
        .requests()
        .await
        .iter()
        .map(|r| r.method.as_str().to_owned())
        .collect();
    assert_eq!(methods, ["GET"], "nothing was written");
}

#[tokio::test]
async fn recorded_custom_domain_is_parsed() {
    let h = Harness::start().await;
    let domain_path = "/v1beta1/projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains/zcd-spike.example.com";
    Mock::given(method("GET"))
        .and(path(domain_path))
        .respond_with(replay("hosting_custom_domain_get.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains/other.example.com"))
        .respond_with(json(404, json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "no"}})))
        .mount(&h.server)
        .await;
    let hosting = hosting(&h);
    let domain = hosting
        .get_custom_domain(&site(), "zcd-spike.example.com")
        .await
        .expect("get")
        .expect("bound");
    assert_eq!(domain.domain, "zcd-spike.example.com");
    assert_eq!(domain.host_state, "HOST_ACTIVE");
    assert_eq!(domain.ownership_state, "OWNERSHIP_ACTIVE");
    assert_eq!(domain.cert_state, "CERT_ACTIVE");
    // The ACME TXT record Firebase wants is already in DNS (discovered), so nothing is missing,
    // and it is listed as in place.
    assert!(
        domain.required_records.is_empty(),
        "{:?}",
        domain.required_records
    );
    assert_eq!(
        domain.present_records,
        [RequiredDnsRecord {
            name: "_acme-challenge.zcd-spike.example.com".into(),
            kind: DnsRecordKind::Txt,
            content: "veGvrIC6uMmx45QQIca0OjNOnjNMQwLQ-zg8DZEBp9s".into(),
        }]
    );
    // HOST_ACTIVE and CERT_ACTIVE, and `updateTime` is still the create time.
    assert_eq!(
        domain.updated_at.as_deref(),
        Some("2026-11-08T12:47:54.206636127Z")
    );
    assert_eq!(
        hosting
            .get_custom_domain(&site(), "other.example.com")
            .await,
        Ok(None)
    );
}

#[tokio::test]
async fn custom_domain_creation_waits_for_the_domain_resource() {
    let h = Harness::start().await;
    let parent = "/v1beta1/projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains";
    Mock::given(method("POST"))
        .and(path(parent))
        .and(query_param("customDomainId", "zcd-spike.example.com"))
        .respond_with(json(200, json!({
            "name": "projects/zcd-spike-1a2b3c/sites/zcd-spike-1a2b3c/customDomains/zcd-spike.example.com/operations/op-1",
            "done": false
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    // The resource shows up on the second read.
    Mock::given(method("GET"))
        .and(path(format!("{parent}/zcd-spike.example.com")))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "not yet"}}),
        ))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{parent}/zcd-spike.example.com")))
        .respond_with(replay("hosting_custom_domain_get.json"))
        .with_priority(2)
        .mount(&h.server)
        .await;
    let domain = hosting(&h)
        .create_custom_domain(&site(), "zcd-spike.example.com")
        .await
        .expect("created");
    assert_eq!(domain.host_state, "HOST_ACTIVE");
    assert_eq!(h.requests().await.len(), 3);
    h.server.verify().await;
}

#[tokio::test]
async fn disabled_hosting_api_is_a_typed_error() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .respond_with(replay("error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    assert!(matches!(
        hosting(&h).list_sites(&project()).await,
        Err(PortError::ServiceDisabled { .. })
    ));
    assert!(matches!(
        hosting(&h)
            .current_release(&SiteId("zcd-spike-1a2b3c".into()))
            .await,
        Err(PortError::ServiceDisabled { .. })
    ));
}
