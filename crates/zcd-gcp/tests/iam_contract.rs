//! `IamRest` against synthetic IAM v1 responses: service accounts with client-chosen
//! IDs, custom roles with etags, and service-account policies at version 3.

mod common;

use std::collections::BTreeSet;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param};
use zcd_core::ports::{
    CustomRoleName, CustomRoleSpec, IamApi, NewServiceAccount, PortError, ServiceAccountName,
};
use zcd_gcp::IamRest;

use common::*;

const KS_SA_PATH: &str = "/v1/projects/zcd-home-4f2a1c/serviceAccounts/zcd-killswitch@zcd-home-4f2a1c.iam.gserviceaccount.com";
const ROLE_PATH: &str = "/v1/projects/zcd-home-4f2a1c/roles/zcdKillswitch";

fn iam(h: &Harness) -> IamRest {
    IamRest::new(h.client.clone())
}

fn ks_account() -> ServiceAccountName {
    ServiceAccountName {
        project: home(),
        account_id: "zcd-killswitch".into(),
    }
}

fn ks_role() -> CustomRoleName {
    CustomRoleName {
        project: home(),
        role_id: "zcdKillswitch".into(),
    }
}

fn role_spec() -> CustomRoleSpec {
    CustomRoleSpec {
        title: "zcd kill switch".into(),
        description: "Closes services when the budget is exceeded".into(),
        permissions: [
            "resourcemanager.projects.get",
            "run.operations.get",
            "run.services.get",
            "run.services.list",
            "run.services.update",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>(),
    }
}

#[tokio::test]
async fn service_accounts_are_read_and_created_with_their_account_id() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(KS_SA_PATH))
        .respond_with(replay_synthetic("iam_service_account_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/zcd-home-4f2a1c/serviceAccounts"))
        .and(body_json(json!({
            "accountId": "zcd-killswitch",
            "serviceAccount": {"displayName": "zcd kill switch", "description": "budget kill switch"},
        })))
        .respond_with(replay_synthetic("iam_service_account_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = iam(&h);
    let found = api
        .get_service_account(&ks_account())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        found.email,
        "zcd-killswitch@zcd-home-4f2a1c.iam.gserviceaccount.com"
    );
    assert_eq!(found.unique_id, "100000000000000000001");
    assert!(!found.disabled);
    let created = api
        .create_service_account(
            &ks_account(),
            &NewServiceAccount {
                display_name: "zcd kill switch".into(),
                description: "budget kill switch".into(),
            },
        )
        .await
        .expect("create");
    assert_eq!(created, found);
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn missing_and_taken_service_accounts() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(KS_SA_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/zcd-home-4f2a1c/serviceAccounts"))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .mount(&h.server)
        .await;
    let api = iam(&h);
    assert_eq!(api.get_service_account(&ks_account()).await, Ok(None));
    assert!(matches!(
        api.create_service_account(
            &ks_account(),
            &NewServiceAccount {
                display_name: String::new(),
                description: String::new()
            }
        )
        .await,
        Err(PortError::AlreadyExists { .. })
    ));
    let bad = ServiceAccountName {
        project: home(),
        account_id: "x/../y".into(),
    };
    assert!(matches!(
        api.get_service_account(&bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert_eq!(h.requests().await.len(), 2, "the bad ID was not sent");
}

#[tokio::test]
async fn custom_roles_are_created_and_updated_with_the_etag() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(ROLE_PATH))
        .respond_with(replay_synthetic("iam_role_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/zcd-home-4f2a1c/roles"))
        .respond_with(replay_synthetic("iam_role_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(ROLE_PATH))
        .and(query_param(
            "updateMask",
            "title,description,includedPermissions,stage",
        ))
        .respond_with(replay_synthetic("iam_role_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = iam(&h);
    let role = api
        .get_custom_role(&ks_role())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(role.spec, role_spec());
    assert_eq!(role.etag.as_deref(), Some("BwYb3pKqfXB="));
    assert!(!role.deleted);
    assert_eq!(role.stage, "GA");
    assert!(role.is_ga());
    api.create_custom_role(&ks_role(), &role_spec())
        .await
        .expect("create");
    api.update_custom_role(&ks_role(), &role_spec(), role.etag.as_deref())
        .await
        .expect("update");
    h.server.verify().await;
    let requests = h.requests().await;
    let created: Value = requests[1].body_json().expect("body");
    assert_eq!(created["roleId"], "zcdKillswitch");
    assert_eq!(created["role"]["stage"], "GA");
    assert_eq!(
        created["role"]["includedPermissions"],
        json!(role_spec().permissions)
    );
    assert!(created["role"].get("etag").is_none());
    let updated: Value = requests[2].body_json().expect("body");
    assert_eq!(updated["etag"], "BwYb3pKqfXB=");
}

#[tokio::test]
async fn deleted_roles_are_reported_and_stale_etags_conflict() {
    let h = Harness::start().await;
    let mut deleted = synthetic_body("iam_role_get.json");
    deleted["deleted"] = json!(true);
    Mock::given(method("GET"))
        .and(path(ROLE_PATH))
        .respond_with(json(200, deleted))
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(ROLE_PATH))
        .respond_with(replay_synthetic("error_409_aborted.json"))
        .mount(&h.server)
        .await;
    let api = iam(&h);
    let role = api
        .get_custom_role(&ks_role())
        .await
        .expect("get")
        .expect("exists");
    assert!(role.deleted);
    assert!(matches!(
        api.update_custom_role(&ks_role(), &role_spec(), Some("stale"))
            .await,
        Err(PortError::Conflict { .. })
    ));
}

#[tokio::test]
async fn a_role_without_stage_is_alpha_and_other_stages_are_read_as_sent() {
    for (stage, expected) in [(None, "ALPHA"), (Some("DISABLED"), "DISABLED")] {
        let h = Harness::start().await;
        let mut body = synthetic_body("iam_role_get.json");
        match stage {
            // IAM leaves `stage` out of an ALPHA role.
            None => {
                body.as_object_mut().expect("object").remove("stage");
            }
            Some(stage) => body["stage"] = json!(stage),
        }
        Mock::given(method("GET"))
            .and(path(ROLE_PATH))
            .respond_with(json(200, body))
            .mount(&h.server)
            .await;
        let role = iam(&h)
            .get_custom_role(&ks_role())
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(role.stage, expected);
        assert!(!role.is_ga());
    }
}

#[tokio::test]
async fn service_account_policy_round_trip() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{KS_SA_PATH}:getIamPolicy")))
        .and(query_param("options.requestedPolicyVersion", "3"))
        .respond_with(replay_synthetic("iam_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{KS_SA_PATH}:setIamPolicy")))
        .respond_with(replay_synthetic("iam_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = iam(&h);
    let mut policy = api
        .get_service_account_policy(&ks_account())
        .await
        .expect("policy");
    let user = zcd_core::ports::Principal("user:owner@example.com".into());
    assert!(policy.add_member("roles/iam.serviceAccountUser", &user));
    api.set_service_account_policy(&ks_account(), &policy)
        .await
        .expect("set");
    h.server.verify().await;
    let sent: Value = h.requests().await[1].body_json().expect("body");
    assert_eq!(sent["policy"]["version"], 3);
    assert_eq!(sent["policy"]["etag"], "BwYb3pKqfXA=");
    assert_eq!(sent["policy"]["bindings"].as_array().map(Vec::len), Some(3));
}

#[tokio::test]
async fn a_service_account_is_deleted_by_its_email() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(KS_SA_PATH))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let missing = ServiceAccountName {
        project: home(),
        account_id: "zcd-dispatch".into(),
    };
    Mock::given(method("DELETE"))
        .and(path(
            "/v1/projects/zcd-home-4f2a1c/serviceAccounts/zcd-dispatch@zcd-home-4f2a1c.iam.gserviceaccount.com",
        ))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = iam(&h);
    api.delete_service_account(&ks_account())
        .await
        .expect("deleted");
    assert!(matches!(
        api.delete_service_account(&missing).await,
        Err(PortError::NotFound { .. })
    ));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}
