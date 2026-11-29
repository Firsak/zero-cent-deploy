//! `ArRest` against synthetic Artifact Registry v1 responses: Docker repositories with
//! the keep-2 + delete-older cleanup rules (dry run, then enforce), image listing, tag lookup for
//! the `src-<hash>` tag, and deletes as long-running operations.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param};
use zcd_core::ports::{ArApi, CleanupPolicy, PortError, RepositoryName};
use zcd_gcp::ArRest;

use common::*;

const REPO_PATH: &str =
    "/v1/projects/zcd-home-4f2a1c/locations/us-central1/repositories/zcd-system";

fn ar(h: &Harness) -> ArRest {
    ArRest::new(h.client.clone())
}

fn repo() -> RepositoryName {
    RepositoryName {
        project: home(),
        location: "us-central1".into(),
        repository: "zcd-system".into(),
    }
}

fn cleanup_wire() -> Value {
    json!({
        "zcd-keep-recent": {
            "id": "zcd-keep-recent", "action": "KEEP", "mostRecentVersions": {"keepCount": 2},
        },
        "zcd-delete-older": {
            "id": "zcd-delete-older", "action": "DELETE", "condition": {"tagState": "ANY"},
        },
    })
}

#[tokio::test]
async fn repository_is_created_with_keep_2_in_dry_run() {
    let h = Harness::start().await;
    let done = synthetic_body("ar_create_done.json");
    let op = done["name"].as_str().expect("name").to_owned();
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/zcd-home-4f2a1c/locations/us-central1/repositories",
        ))
        .and(query_param("repositoryId", "zcd-system"))
        .and(body_json(json!({
            "format": "DOCKER",
            "cleanupPolicies": cleanup_wire(),
            "cleanupPolicyDryRun": true,
        })))
        .respond_with(json(200, json!({ "name": op })))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/{op}")))
        .respond_with(json(200, done))
        .expect(1)
        .mount(&h.server)
        .await;
    let dry_run = CleanupPolicy {
        keep_count: 2,
        dry_run: true,
    };
    let created = ar(&h)
        .create_repository(&repo(), &dry_run)
        .await
        .expect("create");
    assert_eq!(created.cleanup, Some(dry_run));
    assert_eq!(created.size_bytes, 0);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn cleanup_is_enforced_with_an_update_mask() {
    let h = Harness::start().await;
    let mut enforced = synthetic_body("ar_repository_get.json");
    enforced["cleanupPolicyDryRun"] = json!(false);
    Mock::given(method("PATCH"))
        .and(path(REPO_PATH))
        .and(query_param(
            "updateMask",
            "cleanupPolicies,cleanupPolicyDryRun",
        ))
        .and(body_json(json!({
            "cleanupPolicies": cleanup_wire(),
            "cleanupPolicyDryRun": false,
        })))
        .respond_with(json(200, enforced))
        .expect(1)
        .mount(&h.server)
        .await;
    let policy = CleanupPolicy {
        keep_count: 2,
        dry_run: false,
    };
    let repository = ar(&h)
        .set_cleanup_policy(&repo(), &policy)
        .await
        .expect("patched");
    assert_eq!(repository.cleanup, Some(policy));
    assert_eq!(repository.size_bytes, 50_659_328);
    h.server.verify().await;
}

#[tokio::test]
async fn missing_and_taken_repositories() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(REPO_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/zcd-home-4f2a1c/locations/us-central1/repositories",
        ))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .mount(&h.server)
        .await;
    let api = ar(&h);
    assert_eq!(api.get_repository(&repo()).await, Ok(None));
    assert!(matches!(
        api.create_repository(
            &repo(),
            &CleanupPolicy {
                keep_count: 2,
                dry_run: true
            }
        )
        .await,
        Err(PortError::AlreadyExists { .. })
    ));
}

#[tokio::test]
async fn foreign_cleanup_rules_fail_closed() {
    let h = Harness::start().await;
    let mut foreign = synthetic_body("ar_repository_get.json");
    foreign["cleanupPolicies"]["mine"] = json!({
        "id": "mine", "action": "DELETE",
        "condition": {"tagState": "UNTAGGED", "olderThan": "86400s"},
    });
    Mock::given(method("GET"))
        .and(path(REPO_PATH))
        .respond_with(json(200, foreign))
        .mount(&h.server)
        .await;
    assert!(matches!(
        ar(&h).get_repository(&repo()).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn images_are_listed_with_package_digest_and_upload_time() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{REPO_PATH}/dockerImages")))
        .respond_with(replay_synthetic("ar_docker_images_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let images = ar(&h).list_images(&repo()).await.expect("list");
    assert_eq!(images.len(), 2);
    assert_eq!(images[0].package, "killswitch");
    assert_eq!(images[0].digest, format!("sha256:{}", "a".repeat(64)));
    assert_eq!(images[0].tags, ["src-0123456789ab"]);
    assert_eq!(images[0].size_bytes, 50_659_328);
    assert_eq!(
        images[0].uploaded_at,
        UNIX_EPOCH + Duration::new(1_794_301_499, 123_456_000)
    );
    // Nested package names keep their slash.
    assert_eq!(images[1].package, "tools/probe");
    assert!(images[1].tags.is_empty());
    h.server.verify().await;
}

#[tokio::test]
async fn tag_lookup_returns_the_digest_or_none() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{REPO_PATH}/packages/killswitch/tags/src-0123456789ab"
        )))
        .respond_with(replay_synthetic("ar_tag_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{REPO_PATH}/packages/killswitch/tags/src-ffffffffffff"
        )))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = ar(&h);
    assert_eq!(
        api.tag_digest(&repo(), "killswitch", "src-0123456789ab")
            .await,
        Ok(Some(format!("sha256:{}", "a".repeat(64))))
    );
    assert_eq!(
        api.tag_digest(&repo(), "killswitch", "src-ffffffffffff")
            .await,
        Ok(None)
    );
    h.server.verify().await;
}

#[tokio::test]
async fn deletes_encode_the_package_and_wait_for_the_operation() {
    let h = Harness::start().await;
    let digest = format!("sha256:{}", "b".repeat(64));
    Mock::given(method("DELETE"))
        .and(path(format!(
            "{REPO_PATH}/packages/tools%2Fprobe/versions/{digest}"
        )))
        .and(query_param("force", "true"))
        .respond_with(replay_synthetic("ar_delete_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{REPO_PATH}/packages/killswitch")))
        .respond_with(replay_synthetic("ar_delete_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = ar(&h);
    api.delete_image(&repo(), "tools/probe", &digest)
        .await
        .expect("delete image");
    api.delete_package(&repo(), "killswitch")
        .await
        .expect("delete package");
    assert!(matches!(
        api.delete_image(&repo(), "killswitch", "latest").await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
    assert_eq!(h.requests().await.len(), 2);
}
