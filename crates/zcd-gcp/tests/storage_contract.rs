//! `StorageRest` against synthetic Cloud Storage JSON v1 responses: buckets (Standard,
//! `us-central1`, uniform access), bucket IAM, and the `StateStore` contract — reads with
//! the generation from `x-goog-generation`, writes only with `ifGenerationMatch` (0 = create
//! only), 412 → `Conflict`.

mod common;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{
    BucketSpec, BucketsApi, Generation, ObjectName, PortError, StateStore, WritePrecondition,
};
use zcd_gcp::StorageRest;

use common::*;

const BUCKET: &str = "zcd-state-100000000042";
const OBJECT_PATH: &str = "/storage/v1/b/zcd-state-100000000042/o/killswitch%2Fstate.json";
const UPLOAD_PATH: &str = "/upload/storage/v1/b/zcd-state-100000000042/o";

fn storage(h: &Harness) -> StorageRest {
    StorageRest::new(h.client.clone())
}

fn state_object() -> ObjectName {
    ObjectName {
        bucket: BUCKET.into(),
        object: "killswitch/state.json".into(),
    }
}

#[tokio::test]
async fn buckets_are_created_standard_uniform_and_private() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", HOME))
        .and(body_json(json!({
            "name": BUCKET,
            "location": "us-central1",
            "storageClass": "STANDARD",
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": true},
                "publicAccessPrevention": "enforced",
            },
            "labels": {"zcd-purpose": "state"},
        })))
        .respond_with(replay_synthetic("storage_bucket_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let bucket = storage(&h)
        .create_bucket(
            &home(),
            &BucketSpec {
                name: BUCKET.into(),
                location: "us-central1".into(),
                labels: [("zcd-purpose".to_owned(), "state".to_owned())].into(),
            },
        )
        .await
        .expect("create");
    assert_eq!(bucket.location, "us-central1");
    assert_eq!(bucket.storage_class, "STANDARD");
    assert!(bucket.uniform_access && bucket.public_access_prevented);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn taken_bucket_names_and_missing_buckets() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/b"))
        .respond_with(replay_synthetic("storage_error_409_bucket.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{BUCKET}")))
        .respond_with(replay_synthetic("storage_error_404.json"))
        .mount(&h.server)
        .await;
    let api = storage(&h);
    let spec = BucketSpec {
        name: BUCKET.into(),
        location: "us-central1".into(),
        labels: Default::default(),
    };
    // GCS sends no canonical status with its 409: still a typed AlreadyExists, not Conflict.
    assert!(matches!(
        api.create_bucket(&home(), &spec).await,
        Err(PortError::AlreadyExists { .. })
    ));
    assert_eq!(api.get_bucket(BUCKET).await, Ok(None));
}

#[tokio::test]
async fn bucket_policy_uses_put_and_stale_etags_conflict() {
    let h = Harness::start().await;
    let dist = "zcd-dist-100000000042";
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{dist}/iam")))
        .and(query_param("optionsRequestedPolicyVersion", "3"))
        .respond_with(replay_synthetic("storage_bucket_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/storage/v1/b/{dist}/iam")))
        .respond_with(replay_synthetic("storage_error_412.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = storage(&h);
    let mut policy = api.get_bucket_policy(dist).await.expect("policy");
    let ci = zcd_core::ports::Principal(
        "principalSet://iam.googleapis.com/projects/100000000042/locations/global/workloadIdentityPools/zcd-gh/attribute.repo_target/example/blog:prod".into(),
    );
    assert!(policy.add_member("roles/storage.objectViewer", &ci));
    assert!(matches!(
        api.set_bucket_policy(dist, &policy).await,
        Err(PortError::Conflict { .. })
    ));
    h.server.verify().await;
    let sent: Value = h.requests().await[1].body_json().expect("body");
    // GCS takes the policy itself as the body, not `{"policy": ...}`.
    assert_eq!(sent["etag"], "CAE=");
    assert_eq!(sent["version"], 3);
    assert_eq!(sent["bindings"][1]["role"], "roles/storage.objectViewer");
}

#[tokio::test]
async fn state_reads_take_the_generation_from_the_header() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(OBJECT_PATH))
        .and(query_param("alt", "media"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-goog-generation", "1731229200000001")
                .set_body_bytes(br#"{"trip_level":0}"#.to_vec()),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    let stored = storage(&h)
        .read(&state_object())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(stored.bytes, br#"{"trip_level":0}"#);
    assert_eq!(stored.generation, Generation(1_731_229_200_000_001));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn missing_state_is_none_and_a_download_without_generation_fails_closed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(OBJECT_PATH))
        .respond_with(replay_synthetic("storage_error_404.json"))
        .mount(&h.server)
        .await;
    assert_eq!(storage(&h).read(&state_object()).await, Ok(None));

    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(OBJECT_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"{}".to_vec()))
        .mount(&h.server)
        .await;
    assert!(matches!(
        storage(&h).read(&state_object()).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn state_writes_are_conditional_media_uploads() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(UPLOAD_PATH))
        .and(query_param("uploadType", "media"))
        .and(query_param("name", "killswitch/state.json"))
        .and(query_param("ifGenerationMatch", "0"))
        .and(header("content-type", "application/json"))
        .respond_with(replay_synthetic("storage_object.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(UPLOAD_PATH))
        .and(query_param("ifGenerationMatch", "1731229200000001"))
        .respond_with(replay_synthetic("storage_error_412.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = storage(&h);
    let created = api
        .write(
            &state_object(),
            br#"{"trip_level":0}"#,
            WritePrecondition::DoesNotExist,
        )
        .await
        .expect("create");
    assert_eq!(created, Generation(1_731_229_200_000_001));
    let lost = api
        .write(
            &state_object(),
            br#"{"trip_level":50}"#,
            WritePrecondition::GenerationMatch(created),
        )
        .await;
    assert_eq!(
        lost,
        Err(PortError::Conflict {
            resource: format!("gs://{BUCKET}/killswitch/state.json")
        })
    );
    h.server.verify().await;
    let requests = h.requests().await;
    assert_eq!(requests[0].body, br#"{"trip_level":0}"#);
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn dist_binary_upload_and_metadata() {
    let h = Harness::start().await;
    let dist = "zcd-dist-100000000042";
    let binary = ObjectName {
        bucket: dist.into(),
        object: "zcd/0.1.0/zcd-x86_64-unknown-linux-musl".into(),
    };
    Mock::given(method("POST"))
        .and(path(format!("/upload/storage/v1/b/{dist}/o")))
        .and(query_param(
            "name",
            "zcd/0.1.0/zcd-x86_64-unknown-linux-musl",
        ))
        .and(query_param_is_missing("ifGenerationMatch"))
        .and(header("content-type", "application/octet-stream"))
        .respond_with(replay_synthetic("storage_object.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/storage/v1/b/{dist}/o/zcd%2F0.1.0%2Fzcd-x86_64-unknown-linux-musl"
        )))
        .and(query_param_is_missing("alt"))
        .respond_with(replay_synthetic("storage_object.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = storage(&h);
    let generation = api
        .upload_object(
            &binary,
            &[0x7f, b'E', b'L', b'F'],
            "application/octet-stream",
            None,
        )
        .await
        .expect("upload");
    let info = api
        .object_info(&binary)
        .await
        .expect("info")
        .expect("exists");
    assert_eq!(info.generation, generation);
    assert_eq!(info.size_bytes, 17);
    assert_eq!(info.content_type.as_deref(), Some("application/json"));
    h.server.verify().await;
}

#[tokio::test]
async fn object_names_cannot_escape_their_bucket() {
    let h = Harness::start().await;
    for bad in ["..", ".", ""] {
        let object = ObjectName {
            bucket: BUCKET.into(),
            object: bad.into(),
        };
        assert!(matches!(
            storage(&h).read(&object).await,
            Err(PortError::InvalidArgument { .. })
        ));
        assert!(matches!(
            storage(&h)
                .write(&object, b"{}", WritePrecondition::DoesNotExist)
                .await,
            Err(PortError::InvalidArgument { .. })
        ));
    }
    let foreign = ObjectName {
        bucket: "../b/other".into(),
        object: "x".into(),
    };
    assert!(matches!(
        storage(&h).read(&foreign).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn listings_follow_every_page_and_keep_to_the_prefix() {
    let h = Harness::start().await;
    let prefix = "dns-backups/example.com/";
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{BUCKET}/o")))
        .and(query_param("prefix", prefix))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kind": "storage#objects",
            "items": [
                {"name": "dns-backups/example.com/1795199500.json", "generation": "2"},
            ],
            "nextPageToken": "page-2",
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{BUCKET}/o")))
        .and(query_param("prefix", prefix))
        .and(query_param("pageToken", "page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kind": "storage#objects",
            "items": [
                {"name": "dns-backups/example.com/1795199400.json", "generation": "1"},
            ],
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    let names = storage(&h).list(BUCKET, prefix).await.expect("list");
    assert_eq!(
        names
            .iter()
            .map(|name| name.object.as_str())
            .collect::<Vec<_>>(),
        [
            "dns-backups/example.com/1795199400.json",
            "dns-backups/example.com/1795199500.json"
        ]
    );
    assert!(names.iter().all(|name| name.bucket == BUCKET));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);

    // An empty listing leaves `items` out; a name outside the prefix is not trusted.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{BUCKET}/o")))
        .and(query_param("prefix", "none/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"kind": "storage#objects"})))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{BUCKET}/o")))
        .and(query_param("prefix", prefix))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"name": "killswitch/state.json"}],
        })))
        .mount(&h.server)
        .await;
    assert_eq!(storage(&h).list(BUCKET, "none/").await, Ok(Vec::new()));
    assert!(matches!(
        storage(&h).list(BUCKET, prefix).await,
        Err(PortError::Unsupported { .. })
    ));
    assert!(matches!(
        storage(&h).list("../b/other", prefix).await,
        Err(PortError::InvalidArgument { .. })
    ));
}

#[tokio::test]
async fn a_bucket_is_deleted_after_every_object_in_it() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/storage/v1/b/{BUCKET}/o")))
        .respond_with(json(
            200,
            json!({"items": [{"name": "export/a"}, {"name": "export/b"}]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    for object in ["export%2Fa", "export%2Fb"] {
        Mock::given(method("DELETE"))
            .and(path(format!("/storage/v1/b/{BUCKET}/o/{object}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&h.server)
            .await;
    }
    Mock::given(method("DELETE"))
        .and(path(format!("/storage/v1/b/{BUCKET}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&h.server)
        .await;
    storage(&h).delete_bucket(BUCKET).await.expect("deleted");
}
