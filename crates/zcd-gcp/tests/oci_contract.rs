//! `OciRest` against registry API answers in the shape of the OCI distribution spec
//! (synthetic: Artifact Registry's registry API was not recorded). Manifests are byte strings
//! here, so every digest is the sha256 of exactly those bytes.

mod common;

use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zcd_core::ports::{MountOutcome, OciRegistryApi, OciRepo, PortError, RawManifest, Reference};
use zcd_gcp::http::QUOTA_PROJECT_HEADER;
use zcd_gcp::oci::{CHUNK_BYTES, DOCKER_MANIFEST, OCI_INDEX, OCI_MANIFEST, OciRest, sha256_digest};

use common::*;

const HOST: &str = "europe-west1-docker.pkg.dev";
const SOURCE: &str = "/v2/zcd-home-4f2a1c/zcd-apps/blog";
const TARGET: &str = "/v2/zcd-blog-9f8e7d/zcd-apps/blog";

const IMAGE: &[u8] = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}"#;

fn source() -> OciRepo {
    OciRepo {
        host: HOST.into(),
        path: "zcd-home-4f2a1c/zcd-apps/blog".into(),
    }
}

fn target() -> OciRepo {
    OciRepo {
        host: HOST.into(),
        path: "zcd-blog-9f8e7d/zcd-apps/blog".into(),
    }
}

fn oci(h: &Harness) -> OciRest {
    OciRest::with_root(h.client.clone(), &h.server.uri()).expect("adapter")
}

fn tag(name: &str) -> Reference {
    Reference::Tag(name.into())
}

fn manifest_answer(bytes: &[u8], media_type: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", media_type)
        .insert_header("docker-content-digest", sha256_digest(bytes).as_str())
        .set_body_bytes(bytes.to_vec())
}

#[tokio::test]
async fn head_reads_the_digest_header_and_404_is_none() {
    let h = Harness::start().await;
    let digest = sha256_digest(IMAGE);
    Mock::given(method("HEAD"))
        .and(path(format!("{SOURCE}/manifests/v1")))
        .respond_with(
            ResponseTemplate::new(200).insert_header("docker-content-digest", digest.as_str()),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("{SOURCE}/manifests/gone")))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = oci(&h);
    assert_eq!(
        api.head_manifest(&source(), &tag("v1")).await,
        Ok(Some(digest))
    );
    assert_eq!(api.head_manifest(&source(), &tag("gone")).await, Ok(None));
    let requests = h.requests().await;
    let accept = requests[0]
        .headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .expect("accept");
    for media_type in [
        OCI_INDEX,
        OCI_MANIFEST,
        DOCKER_MANIFEST,
        "application/vnd.docker.distribution.manifest.list.v2+json",
    ] {
        assert!(accept.contains(media_type), "{accept}");
    }
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn head_without_a_digest_header_hashes_the_manifest() {
    let h = Harness::start().await;
    Mock::given(method("HEAD"))
        .and(path(format!("{SOURCE}/manifests/v1")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/manifests/v1")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", OCI_MANIFEST)
                .set_body_bytes(IMAGE.to_vec()),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    assert_eq!(
        oci(&h).head_manifest(&source(), &tag("v1")).await,
        Ok(Some(sha256_digest(IMAGE)))
    );
}

#[tokio::test]
async fn a_manifest_comes_back_byte_for_byte_with_its_media_type() {
    let h = Harness::start().await;
    let digest = sha256_digest(IMAGE);
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/manifests/{digest}")))
        .respond_with(manifest_answer(IMAGE, OCI_MANIFEST))
        .expect(1)
        .mount(&h.server)
        .await;
    let manifest = oci(&h)
        .get_manifest(&source(), &Reference::Digest(digest))
        .await
        .expect("read");
    assert_eq!(manifest.bytes, IMAGE);
    assert_eq!(manifest.media_type, OCI_MANIFEST);
}

#[tokio::test]
async fn a_manifest_that_does_not_hash_to_its_digest_is_refused() {
    let h = Harness::start().await;
    let other = sha256_digest(b"something else");
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/manifests/{other}")))
        .respond_with(manifest_answer(IMAGE, OCI_MANIFEST))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/manifests/v1")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", OCI_MANIFEST)
                .insert_header("docker-content-digest", other.as_str())
                .set_body_bytes(IMAGE.to_vec()),
        )
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/manifests/old")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "content-type",
                    "application/vnd.docker.distribution.manifest.v1+prettyjws",
                )
                .set_body_bytes(IMAGE.to_vec()),
        )
        .mount(&h.server)
        .await;
    let api = oci(&h);
    let by_digest = api
        .get_manifest(&source(), &Reference::Digest(other))
        .await
        .expect_err("mismatch");
    assert!(
        matches!(by_digest, PortError::Unsupported { .. }),
        "{by_digest:?}"
    );
    assert!(api.get_manifest(&source(), &tag("v1")).await.is_err());
    assert!(api.get_manifest(&source(), &tag("old")).await.is_err());
}

#[tokio::test]
async fn a_missing_manifest_is_not_found() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/manifests/gone")))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}"#,
        ))
        .mount(&h.server)
        .await;
    let err = oci(&h)
        .get_manifest(&source(), &tag("gone"))
        .await
        .expect_err("missing");
    assert!(matches!(err, PortError::NotFound { .. }), "{err:?}");
}

#[tokio::test]
async fn put_sends_the_raw_bytes_with_their_type_and_returns_their_digest() {
    let h = Harness::start().await;
    let digest = sha256_digest(IMAGE);
    Mock::given(method("PUT"))
        .and(path(format!("{TARGET}/manifests/{digest}")))
        .respond_with(
            ResponseTemplate::new(201).insert_header("docker-content-digest", digest.as_str()),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{TARGET}/manifests/graduate")))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&h.server)
        .await;
    let manifest = RawManifest {
        bytes: IMAGE.to_vec(),
        media_type: OCI_MANIFEST.into(),
    };
    let api = oci(&h);
    assert_eq!(
        api.put_manifest(&target(), &Reference::Digest(digest.clone()), &manifest)
            .await,
        Ok(digest.clone())
    );
    assert_eq!(
        api.put_manifest(&target(), &tag("graduate"), &manifest)
            .await,
        Ok(digest)
    );
    let requests = h.requests().await;
    for request in &requests {
        assert_eq!(request.body, IMAGE);
        assert_eq!(
            request
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some(OCI_MANIFEST)
        );
    }
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn put_refuses_a_digest_that_is_not_the_bytes_and_a_registry_that_stores_another() {
    let h = Harness::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("{TARGET}/manifests/graduate")))
        .respond_with(ResponseTemplate::new(201).insert_header(
            "docker-content-digest",
            sha256_digest(b"rewritten").as_str(),
        ))
        .mount(&h.server)
        .await;
    let manifest = RawManifest {
        bytes: IMAGE.to_vec(),
        media_type: OCI_MANIFEST.into(),
    };
    let api = oci(&h);
    let wrong = Reference::Digest(sha256_digest(b"other"));
    let err = api
        .put_manifest(&target(), &wrong, &manifest)
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::InvalidArgument { .. }), "{err:?}");
    assert!(h.requests().await.is_empty(), "refused before sending");
    let err = api
        .put_manifest(&target(), &tag("graduate"), &manifest)
        .await
        .expect_err("rewritten");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
    let schema1 = RawManifest {
        bytes: IMAGE.to_vec(),
        media_type: "application/vnd.docker.distribution.manifest.v1+prettyjws".into(),
    };
    assert!(
        api.put_manifest(&target(), &tag("x"), &schema1)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn blobs_are_present_on_2xx_or_a_redirect_and_absent_on_404() {
    let h = Harness::start().await;
    let here = sha256_digest(b"here");
    let moved = sha256_digest(b"moved");
    let gone = sha256_digest(b"gone");
    Mock::given(method("HEAD"))
        .and(path(format!("{TARGET}/blobs/{here}")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&h.server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("{TARGET}/blobs/{moved}")))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "https://storage.example/x"),
        )
        .mount(&h.server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("{TARGET}/blobs/{gone}")))
        .respond_with(ResponseTemplate::new(404))
        .mount(&h.server)
        .await;
    let api = oci(&h);
    assert_eq!(api.head_blob(&target(), &here).await, Ok(true));
    assert_eq!(api.head_blob(&target(), &moved).await, Ok(true));
    assert_eq!(api.head_blob(&target(), &gone).await, Ok(false));
    assert!(api.head_blob(&target(), "sha256:short").await.is_err());
}

#[tokio::test]
async fn a_mount_is_201_and_an_upload_offer_is_needs_copy() {
    let h = Harness::start().await;
    let mounted = sha256_digest(b"mounted");
    let offered = sha256_digest(b"offered");
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .and(query_param("mount", mounted.as_str()))
        .and(query_param("from", "zcd-home-4f2a1c/zcd-apps/blog"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .and(query_param("mount", offered.as_str()))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header("location", format!("{TARGET}/blobs/uploads/u1")),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    let api = oci(&h);
    assert_eq!(
        api.mount_blob(&source(), &target(), &mounted).await,
        Ok(MountOutcome::Mounted)
    );
    assert_eq!(
        api.mount_blob(&source(), &target(), &offered).await,
        Ok(MountOutcome::NeedsCopy)
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn no_mount_is_asked_across_hosts() {
    let h = Harness::start().await;
    let elsewhere = OciRepo {
        host: "us-docker.pkg.dev".into(),
        path: "zcd-blog-9f8e7d/zcd-apps/blog".into(),
    };
    assert_eq!(
        oci(&h)
            .mount_blob(&source(), &elsewhere, &sha256_digest(b"x"))
            .await,
        Ok(MountOutcome::NeedsCopy)
    );
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn a_host_outside_artifact_registry_never_gets_a_request() {
    let h = Harness::start().await;
    let foreign = OciRepo {
        host: "registry.example.com".into(),
        path: "p/r/a".into(),
    };
    let err = oci(&h)
        .head_manifest(&foreign, &tag("v1"))
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::InvalidArgument { .. }), "{err:?}");
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn a_small_blob_is_copied_in_one_put_after_its_digest_is_checked() {
    let h = Harness::start().await;
    let layer = b"layer bytes".to_vec();
    let digest = sha256_digest(&layer);
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(layer.clone()))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header("location", format!("{TARGET}/blobs/uploads/u1?_state=s1")),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{TARGET}/blobs/uploads/u1")))
        .and(query_param("_state", "s1"))
        .and(query_param("digest", digest.as_str()))
        .respond_with(
            ResponseTemplate::new(201).insert_header("docker-content-digest", digest.as_str()),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    oci(&h)
        .copy_blob(&source(), &target(), &digest)
        .await
        .expect("copied");
    let requests = h.requests().await;
    let put = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT")
        .expect("put");
    assert_eq!(put.body, layer);
    assert_eq!(
        put.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn a_large_blob_goes_in_chunks_with_content_ranges() {
    let h = Harness::start().await;
    let layer: Vec<u8> = (0..CHUNK_BYTES + 10).map(|i| (i % 251) as u8).collect();
    let digest = sha256_digest(&layer);
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(layer.clone()))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header("location", format!("{TARGET}/blobs/uploads/u1")),
        )
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("{TARGET}/blobs/uploads/u1")))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header(
                    "location",
                    format!("{TARGET}/blobs/uploads/u1?_state=after"),
                )
                .insert_header("range", format!("0-{}", CHUNK_BYTES - 1)),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{TARGET}/blobs/uploads/u1")))
        .and(query_param("_state", "after"))
        .and(query_param("digest", digest.as_str()))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&h.server)
        .await;
    oci(&h)
        .copy_blob(&source(), &target(), &digest)
        .await
        .expect("copied");
    let requests = h.requests().await;
    let patch = requests
        .iter()
        .find(|r| r.method.as_str() == "PATCH")
        .expect("patch");
    assert_eq!(
        patch
            .headers
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        Some(format!("0-{}", CHUNK_BYTES - 1).as_str())
    );
    let put = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT")
        .expect("put");
    let mut uploaded = patch.body.clone();
    uploaded.extend_from_slice(&put.body);
    assert_eq!(uploaded.len(), layer.len());
    assert!(uploaded == layer, "the chunks rebuild the blob");
}

#[tokio::test]
async fn a_download_that_does_not_hash_to_its_digest_is_never_committed() {
    let h = Harness::start().await;
    let digest = sha256_digest(b"what the manifest says");
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"corrupt".to_vec()))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header("location", format!("{TARGET}/blobs/uploads/u1")),
        )
        .mount(&h.server)
        .await;
    let err = oci(&h)
        .copy_blob(&source(), &target(), &digest)
        .await
        .expect_err("corrupt");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
    assert!(
        h.requests()
            .await
            .iter()
            .all(|r| r.method.as_str() != "PUT"),
        "no final PUT"
    );
}

#[tokio::test]
async fn a_redirected_download_gets_no_token_and_no_quota_project() {
    let h = Harness::start().await;
    let storage = MockServer::start().await;
    let layer = b"stored elsewhere".to_vec();
    let digest = sha256_digest(&layer);
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/blobs/{digest}")))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/signed/blob?sig=x", storage.uri())),
        )
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/signed/blob"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(layer.clone()))
        .expect(1)
        .mount(&storage)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header("location", format!("{TARGET}/blobs/uploads/u1")),
        )
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{TARGET}/blobs/uploads/u1")))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&h.server)
        .await;
    oci(&h)
        .copy_blob(&source(), &target(), &digest)
        .await
        .expect("copied");
    let signed = storage.received_requests().await.expect("recording");
    assert_eq!(signed.len(), 1);
    assert!(signed[0].headers.get("authorization").is_none());
    assert!(signed[0].headers.get(QUOTA_PROJECT_HEADER).is_none());
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn an_upload_location_on_another_host_gets_nothing() {
    let h = Harness::start().await;
    let layer = b"layer".to_vec();
    let digest = sha256_digest(&layer);
    Mock::given(method("GET"))
        .and(path(format!("{SOURCE}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(layer))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{TARGET}/blobs/uploads/")))
        .respond_with(
            ResponseTemplate::new(202).insert_header("location", "https://upload.example/v2/x"),
        )
        .mount(&h.server)
        .await;
    let err = oci(&h)
        .copy_blob(&source(), &target(), &digest)
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
    assert!(
        h.requests()
            .await
            .iter()
            .all(|r| r.method.as_str() != "PUT")
    );
}

#[tokio::test]
async fn a_refused_registry_api_is_permission_denied() {
    let h = Harness::start().await;
    Mock::given(method("HEAD"))
        .and(path(format!("{SOURCE}/manifests/v1")))
        .respond_with(ResponseTemplate::new(403))
        .mount(&h.server)
        .await;
    let err = oci(&h)
        .head_manifest(&source(), &tag("v1"))
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
}
