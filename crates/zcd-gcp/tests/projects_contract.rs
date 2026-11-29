//! `ProjectsRest` against synthetic Resource Manager v3 responses: label search, create
//! as a long-running operation, label read-modify-write with the etag, and IAM policies at
//! version 3 with etag conflicts.

mod common;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param};
use zcd_core::ports::{
    IamPolicy, NewProject, PortError, Principal, ProjectNumber, ProjectState, ProjectsApi,
};
use zcd_gcp::ProjectsRest;
use zcd_gcp::labels::{LabelPatch, merge_project_labels};

use common::*;

const PROJECT_PATH: &str = "/v3/projects/zcd-home-4f2a1c";

fn projects(h: &Harness) -> ProjectsRest {
    ProjectsRest::new(h.client.clone())
}

fn home_project() -> Value {
    synthetic_body("resourcemanager_projects_search.json")["projects"][0].clone()
}

fn done_with(project: Value) -> Value {
    let mut done = synthetic_body("resourcemanager_create_done.json");
    done["response"] = project;
    done["response"]["@type"] =
        json!("type.googleapis.com/google.cloud.resourcemanager.v3.Project");
    done
}

#[tokio::test]
async fn shared_host_project_is_found_by_label() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .and(query_param("query", "labels.zcd-host:shared"))
        .respond_with(replay_synthetic("resourcemanager_projects_search.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .and(query_param("query", "labels.zcd-purpose:*"))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = projects(&h);
    let found = api
        .search_by_label("zcd-host", Some("shared"))
        .await
        .expect("search");
    assert_eq!(found.len(), 1);
    let project = &found[0];
    assert_eq!(project.id, home());
    assert_eq!(project.number, ProjectNumber(100_000_000_042));
    assert_eq!(project.state, ProjectState::Active);
    assert_eq!(project.parent, None);
    assert_eq!(
        project.labels.get("zcd-host").map(String::as_str),
        Some("shared")
    );
    assert_eq!(project.etag.as_deref(), Some("W/\"5f1e2d3c4b5a6978\""));
    assert_eq!(api.search_by_label("zcd-purpose", None).await, Ok(vec![]));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn label_queries_cannot_be_widened() {
    let h = Harness::start().await;
    for (key, value) in [
        ("zcd-host OR name", None),
        ("zcd-host", Some("shared OR labels.x:*")),
        ("Zcd", None),
    ] {
        assert!(matches!(
            projects(&h).search_by_label(key, value).await,
            Err(PortError::InvalidArgument { .. })
        ));
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn missing_and_hidden_projects() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(PROJECT_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects/someone-else-1"))
        .respond_with(replay_synthetic("error_403_permission.json"))
        .mount(&h.server)
        .await;
    assert_eq!(projects(&h).get_project(&home()).await, Ok(None));
    let other = zcd_core::ports::ProjectId::parse("someone-else-1").expect("id");
    assert!(matches!(
        projects(&h).get_project(&other).await,
        Err(PortError::PermissionDenied { .. })
    ));
}

#[tokio::test]
async fn create_posts_the_client_chosen_id_and_waits() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects"))
        .and(body_json(json!({
            "projectId": "zcd-home-4f2a1c",
            "displayName": "zcd home",
            "labels": {"zcd-host": "shared", "zcd-version": "0-1-0"},
        })))
        .respond_with(replay_synthetic("resourcemanager_create_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/operations/cp.1234567890123456789"))
        .respond_with(replay_synthetic("resourcemanager_create_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let spec = NewProject {
        id: home(),
        display_name: "zcd home".into(),
        labels: [
            ("zcd-host".to_owned(), "shared".to_owned()),
            ("zcd-version".to_owned(), "0-1-0".to_owned()),
        ]
        .into(),
        parent: None,
    };
    let created = projects(&h).create_project(&spec).await.expect("created");
    assert_eq!(created.number, ProjectNumber(100_000_000_042));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn taken_ids_and_bad_parents() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects"))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let mut spec = NewProject {
        id: home(),
        display_name: "zcd home".into(),
        labels: Default::default(),
        parent: Some("organizations/123".into()),
    };
    assert!(matches!(
        projects(&h).create_project(&spec).await,
        Err(PortError::AlreadyExists { .. })
    ));
    let sent: Value = h.requests().await[0].body_json().expect("body");
    assert_eq!(sent["parent"], "organizations/123");
    spec.parent = Some("projects/1".into());
    assert!(matches!(
        projects(&h).create_project(&spec).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn label_merge_sends_the_whole_map_with_the_etag_and_retries_conflicts() {
    let h = Harness::start().await;
    let before = home_project();
    let mut after = before.clone();
    after["labels"]["zcd-hard-stop"] = json!("on");
    Mock::given(method("GET"))
        .and(path(PROJECT_PATH))
        .respond_with(json(200, before))
        .expect(2)
        .mount(&h.server)
        .await;
    // First write loses a race (409 ABORTED), the re-read and second write succeed.
    Mock::given(method("PATCH"))
        .and(path(PROJECT_PATH))
        .respond_with(replay_synthetic("error_409_aborted.json"))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(PROJECT_PATH))
        .and(query_param("updateMask", "labels"))
        .respond_with(json(200, done_with(after)))
        .expect(1)
        .mount(&h.server)
        .await;
    let patch = LabelPatch::default().set("zcd-hard-stop", "on");
    let merged = merge_project_labels(&projects(&h), &home(), &patch)
        .await
        .expect("merged");
    assert_eq!(
        merged.labels.get("zcd-hard-stop").map(String::as_str),
        Some("on")
    );
    h.server.verify().await;
    let patches: Vec<Value> = h
        .requests()
        .await
        .iter()
        .filter(|r| r.method.as_str() == "PATCH")
        .map(|r| r.body_json().expect("body"))
        .collect();
    assert_eq!(patches.len(), 2);
    assert_eq!(
        patches[1],
        json!({
            "labels": {"zcd-host": "shared", "zcd-version": "0-1-0", "zcd-hard-stop": "on"},
            "etag": "W/\"5f1e2d3c4b5a6978\"",
        })
    );
}

#[tokio::test]
async fn iam_policy_is_read_at_version_3_and_written_with_its_etag() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{PROJECT_PATH}:getIamPolicy")))
        .and(body_json(json!({"options": {"requestedPolicyVersion": 3}})))
        .respond_with(replay_synthetic("iam_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{PROJECT_PATH}:setIamPolicy")))
        .respond_with(replay_synthetic("iam_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = projects(&h);
    let mut policy: IamPolicy = api.get_iam_policy(&home()).await.expect("policy");
    assert_eq!(policy.etag.as_deref(), Some("BwYb3pKqfXA="));
    let ks =
        Principal("serviceAccount:zcd-killswitch@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    assert!(policy.add_member("roles/billing.projectManager", &ks));
    api.set_iam_policy(&home(), &policy).await.expect("set");
    h.server.verify().await;
    let requests = h.requests().await;
    let sent: Value = requests[1].body_json().expect("body");
    assert_eq!(sent["policy"]["version"], 3);
    assert_eq!(sent["policy"]["etag"], "BwYb3pKqfXA=");
    // The conditional binding of someone else survives the round trip untouched.
    assert_eq!(
        sent["policy"]["bindings"][1]["condition"]["title"],
        "until-2030"
    );
    assert_eq!(
        sent["policy"]["bindings"][2],
        json!({"role": "roles/billing.projectManager", "members": [ks.0]})
    );
    assert!(sent.get("updateMask").is_none());
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn concurrent_policy_change_is_a_conflict() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{PROJECT_PATH}:setIamPolicy")))
        .respond_with(replay_synthetic("error_409_aborted.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let result = projects(&h)
        .set_iam_policy(&home(), &IamPolicy::default())
        .await;
    assert!(
        matches!(result, Err(PortError::Conflict { .. })),
        "{result:?}"
    );
    h.server.verify().await;
}
