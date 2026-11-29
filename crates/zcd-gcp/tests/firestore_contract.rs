//! `FirestoreRest` against Firestore Admin API v1 and Firebase Rules API v1 responses
//! (`zcd firestore init`, `zcd down --delete-data`, `zcd ls`, `zcd audit`). Synthetic fixtures
//! from the REST references (assumed shapes).

mod common;

use serde_json::json;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{FirestoreApi, NewDatabase, PortError, RulesFile};
use zcd_gcp::FirestoreRest;

use common::*;

const DATABASES: &str = "/v1/projects/zcd-home-4f2a1c/databases";
const DEFAULT: &str = "/v1/projects/zcd-home-4f2a1c/databases/(default)";
const OPERATION: &str =
    "/v1/projects/zcd-home-4f2a1c/databases/(default)/operations/ASAyNzQ1NjA4NTI3";
const RULESETS: &str = "/v1/projects/zcd-home-4f2a1c/rulesets";
const RULESET: &str = "projects/zcd-home-4f2a1c/rulesets/1f6c4b2e-8a6d-4c1b-9e2f-3a5b7c9d0e1f";
const RELEASES: &str = "/v1/projects/zcd-home-4f2a1c/releases";
const RELEASE: &str = "/v1/projects/zcd-home-4f2a1c/releases/cloud.firestore";

fn firestore(h: &Harness) -> FirestoreRest {
    FirestoreRest::new(h.client.clone())
}

fn deny_all() -> RulesFile {
    RulesFile {
        name: "firestore.rules".into(),
        content: "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if false;\n    }\n  }\n}\n".into(),
    }
}

#[tokio::test]
async fn databases_are_listed_and_read_with_their_location_type_and_protection() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(DATABASES))
        .respond_with(replay_synthetic("firestore_databases_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(DEFAULT))
        .respond_with(replay_synthetic("firestore_database.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{DATABASES}/todo-db")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = firestore(&h);
    let listed = api.list_databases(&home()).await.expect("listed");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "(default)");
    assert_eq!(listed[0].location, "europe-west1");
    assert_eq!(listed[0].database_type, "FIRESTORE_NATIVE");
    assert!(listed[0].delete_protection);
    assert_eq!(listed[1].id, "analytics");
    assert_eq!(listed[1].database_type, "DATASTORE_MODE");
    assert!(!listed[1].delete_protection);
    let read = api
        .get_database(&home(), "(default)")
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(read, listed[0]);
    assert_eq!(
        api.get_database(&home(), "todo-db").await.expect("get"),
        None
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_project_without_the_firestore_api_has_no_database() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(DATABASES))
        .respond_with(replay_synthetic(
            "firestore_error_403_service_disabled.json",
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(DEFAULT))
        .respond_with(replay_synthetic(
            "firestore_error_403_service_disabled.json",
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = firestore(&h);
    assert_eq!(api.list_databases(&home()).await, Ok(Vec::new()));
    // A single read keeps the error: the caller decides what an API that is off means there.
    let err = api
        .get_database(&home(), "(default)")
        .await
        .expect_err("service disabled");
    assert!(
        matches!(&err, PortError::ServiceDisabled { service, .. } if service == "firestore.googleapis.com"),
        "{err:?}"
    );
}

#[tokio::test]
async fn the_default_database_is_created_protected_and_awaited() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(DATABASES))
        .and(query_param("databaseId", "(default)"))
        .and(body_json(json!({
            "locationId": "europe-west1",
            "type": "FIRESTORE_NATIVE",
            "deleteProtectionState": "DELETE_PROTECTION_ENABLED",
        })))
        .respond_with(replay_synthetic("firestore_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(OPERATION))
        .respond_with(replay_synthetic("firestore_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let created = firestore(&h)
        .create_database(
            &home(),
            "(default)",
            &NewDatabase {
                location: "europe-west1".into(),
                database_type: "FIRESTORE_NATIVE".into(),
                delete_protection: true,
            },
        )
        .await
        .expect("created");
    assert_eq!(created.id, "(default)");
    assert_eq!(created.location, "europe-west1");
    assert!(created.delete_protection);
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_taken_database_id_is_already_exists_and_not_repeated() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(DATABASES))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let err = firestore(&h)
        .create_database(
            &home(),
            "(default)",
            &NewDatabase {
                location: "us-central1".into(),
                database_type: "FIRESTORE_NATIVE".into(),
                delete_protection: true,
            },
        )
        .await
        .expect_err("taken");
    assert!(matches!(err, PortError::AlreadyExists { .. }), "{err:?}");
}

#[tokio::test]
async fn delete_protection_is_patched_with_its_mask_and_the_database_deleted() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(DEFAULT))
        .and(query_param("updateMask", "deleteProtectionState"))
        .and(body_json(
            json!({"deleteProtectionState": "DELETE_PROTECTION_DISABLED"}),
        ))
        .respond_with(json(
            200,
            json!({
                "name": "projects/zcd-home-4f2a1c/databases/(default)/operations/ASAyNzQ1NjA4NTI3",
                "done": true,
                "response": {
                    "@type": "type.googleapis.com/google.firestore.admin.v1.Database",
                    "name": "projects/zcd-home-4f2a1c/databases/(default)",
                    "locationId": "europe-west1",
                    "type": "FIRESTORE_NATIVE",
                    "deleteProtectionState": "DELETE_PROTECTION_DISABLED",
                },
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(DEFAULT))
        .respond_with(replay_synthetic("firestore_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(OPERATION))
        .respond_with(replay_synthetic("firestore_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = firestore(&h);
    let patched = api
        .set_delete_protection(&home(), "(default)", false)
        .await
        .expect("patched");
    assert!(!patched.delete_protection);
    api.delete_database(&home(), "(default)")
        .await
        .expect("deleted");
}

#[tokio::test]
async fn a_failed_operation_is_its_error() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(DEFAULT))
        .respond_with(json(
            200,
            json!({
                "name": "projects/zcd-home-4f2a1c/databases/(default)/operations/ASAyNzQ1NjA4NTI3",
                "done": true,
                "error": {"code": 9, "message": "Database has delete protection enabled."},
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let err = firestore(&h)
        .delete_database(&home(), "(default)")
        .await
        .expect_err("protected");
    assert!(
        matches!(&err, PortError::FailedPrecondition { message } if message.contains("delete protection")),
        "{err:?}"
    );
}

#[tokio::test]
async fn rules_are_read_through_the_release_and_its_ruleset() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(RELEASE))
        .respond_with(replay_synthetic("rules_release.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/{RULESET}")))
        .respond_with(replay_synthetic("rules_ruleset.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{RELEASES}/cloud.firestore.other")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = firestore(&h);
    let release = api
        .get_release(&home(), "cloud.firestore")
        .await
        .expect("get")
        .expect("released");
    assert_eq!(release.id, "cloud.firestore");
    assert_eq!(release.ruleset, RULESET);
    let ruleset = api
        .get_ruleset(&home(), &release.ruleset)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(ruleset.files, vec![deny_all()]);
    assert_eq!(
        api.get_release(&home(), "cloud.firestore.other")
            .await
            .expect("get"),
        None
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_ruleset_is_created_then_released_or_the_release_moved() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(RULESETS))
        .and(body_json(json!({
            "source": {"files": [{"name": "firestore.rules", "content": deny_all().content}]},
        })))
        .respond_with(replay_synthetic("rules_ruleset.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(RELEASES))
        .and(body_json(json!({
            "name": "projects/zcd-home-4f2a1c/releases/cloud.firestore",
            "rulesetName": RULESET,
        })))
        .respond_with(replay_synthetic("rules_release.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(RELEASE))
        .and(body_json(json!({
            "release": {
                "name": "projects/zcd-home-4f2a1c/releases/cloud.firestore",
                "rulesetName": RULESET,
            },
        })))
        .respond_with(replay_synthetic("rules_release.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = firestore(&h);
    let ruleset = api
        .create_ruleset(&home(), &[deny_all()])
        .await
        .expect("created");
    assert_eq!(ruleset.name, RULESET);
    let created = api
        .create_release(&home(), "cloud.firestore", &ruleset.name)
        .await
        .expect("released");
    assert_eq!(created.ruleset, RULESET);
    let moved = api
        .update_release(&home(), "cloud.firestore", &ruleset.name)
        .await
        .expect("moved");
    assert_eq!(moved.id, "cloud.firestore");
}

#[tokio::test]
async fn ids_that_could_leave_their_path_segment_are_refused_before_sending() {
    let h = Harness::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&h.server)
        .await;
    let api = firestore(&h);
    for bad in ["../x", "a/b", "(other)", "Upper"] {
        assert!(
            matches!(
                api.get_database(&home(), bad).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{bad}"
        );
    }
    assert!(matches!(
        api.get_ruleset(&home(), "projects/someone-else/rulesets/abc")
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(matches!(
        api.create_release(&home(), "cloud.firestore", "projects/x/rulesets/y")
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(matches!(
        api.get_release(&home(), "cloud.firestore/../x").await,
        Err(PortError::InvalidArgument { .. })
    ));
}
