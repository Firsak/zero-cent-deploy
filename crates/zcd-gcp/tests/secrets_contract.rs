//! `SecretsRest` against Secret Manager v1 responses (preview password, `zcd down`,
//! `audit`). Synthetic fixtures from the REST reference (assumed shapes); names carry
//! the project **number**, as Secret Manager answers them.

mod common;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::ResponseTemplate;
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use zcd_core::ports::{
    PortError, Principal, SecretName, SecretValue, SecretVersionName, SecretVersionState,
    SecretsApi,
};
use zcd_gcp::SecretsRest;

use common::*;

const SECRETS: &str = "/v1/projects/zcd-home-4f2a1c/secrets";
const SECRET: &str = "/v1/projects/zcd-home-4f2a1c/secrets/blog-preview-htpasswd";

fn secrets(h: &Harness) -> SecretsRest {
    SecretsRest::new(h.client.clone())
}

fn preview() -> SecretName {
    SecretName {
        project: home(),
        secret: "blog-preview-htpasswd".into(),
    }
}

#[tokio::test]
async fn secrets_are_created_read_and_listed() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(SECRETS))
        .and(query_param("secretId", "blog-preview-htpasswd"))
        .and(body_json(json!({
            "replication": {"automatic": {}},
            "labels": {"zcd-project": "blog"},
        })))
        .respond_with(replay_synthetic("secretmanager_secret.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SECRET))
        .respond_with(replay_synthetic("secretmanager_secret.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRETS}/missing")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SECRETS))
        .and(query_param("pageSize", "100"))
        .respond_with(replay_synthetic("secretmanager_secrets_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let labels = [("zcd-project".to_owned(), "blog".to_owned())].into();
    let created = api
        .create_secret(&preview(), &labels)
        .await
        .expect("create");
    assert_eq!(created.name, preview());
    assert_eq!(created.labels, labels);
    assert_eq!(
        api.get_secret(&preview())
            .await
            .expect("get")
            .map(|s| s.name),
        Some(preview())
    );
    let missing = SecretName {
        project: home(),
        secret: "missing".into(),
    };
    assert_eq!(api.get_secret(&missing).await, Ok(None));
    let listed = api.list_secrets(&home()).await.expect("list");
    let ids: Vec<&str> = listed.iter().map(|s| s.name.secret.as_str()).collect();
    assert_eq!(ids, ["blog-preview-htpasswd", "Foreign_Secret"]);
    assert!(listed[1].labels.is_empty());
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_version_is_added_as_base64_and_never_retried_on_5xx() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}:addVersion")))
        .and(body_json(json!({"payload": {"data": "dXNlcjokYXByMSR4"}})))
        .respond_with(replay_synthetic("secretmanager_version_added.json"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let value = SecretValue::new("user:$apr1$x");
    let version = api.add_version(&preview(), &value).await.expect("added");
    assert_eq!(
        version,
        SecretVersionName {
            secret: preview(),
            version: "3".into(),
        }
    );
    h.server.verify().await;
    h.server.reset().await;
    // A POST that may have taken effect is not repeated (a second version would be added).
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}:addVersion")))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&h.server)
        .await;
    let failed = api.add_version(&preview(), &value).await;
    assert!(
        matches!(failed, Err(PortError::Unavailable { .. })),
        "{failed:?}"
    );
    // The payload never shows up in an error.
    assert!(!format!("{failed:?}").contains("apr1"));
    h.server.verify().await;
}

#[tokio::test]
async fn versions_are_listed_and_old_ones_destroyed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions")))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("secretmanager_versions_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions")))
        .and(query_param("pageToken", "sv-page-2"))
        .respond_with(replay_synthetic("secretmanager_versions_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}/versions/2:destroy")))
        .and(body_json(json!({})))
        .respond_with(replay_synthetic("secretmanager_version_destroyed.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let versions = api.list_versions(&preview()).await.expect("listed");
    let states: Vec<(&str, SecretVersionState)> = versions
        .iter()
        .map(|v| (v.name.version.as_str(), v.state))
        .collect();
    assert_eq!(
        states,
        [
            ("3", SecretVersionState::Enabled),
            ("2", SecretVersionState::Disabled),
            ("1", SecretVersionState::Destroyed),
        ]
    );
    api.destroy_version(&versions[1].name)
        .await
        .expect("destroyed");
    let latest = SecretVersionName {
        secret: preview(),
        version: "latest".into(),
    };
    assert!(matches!(
        api.destroy_version(&latest).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn destroying_a_version_destroyed_meanwhile_is_done_and_another_refusal_stays() {
    // Google answers 400 FAILED_PRECONDITION "SecretVersion.state is already DESTROYED." when
    // another command destroyed the version first (seen live with two concurrent `secret set`).
    let refusal = || {
        ResponseTemplate::new(400).set_body_json(json!({"error": {"code": 400,
            "status": "FAILED_PRECONDITION",
            "message": "SecretVersion.state is already DESTROYED."}}))
    };
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}/versions/2:destroy")))
        .respond_with(refusal())
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions/2")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/zcd-home-4f2a1c/secrets/blog-preview-htpasswd/versions/2",
            "state": "DESTROYED"
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}/versions/3:destroy")))
        .respond_with(refusal())
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions/3")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/zcd-home-4f2a1c/secrets/blog-preview-htpasswd/versions/3",
            "state": "ENABLED"
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let version = |number: &str| SecretVersionName {
        secret: preview(),
        version: number.into(),
    };
    api.destroy_version(&version("2"))
        .await
        .expect("destroyed meanwhile");
    assert!(matches!(
        api.destroy_version(&version("3")).await,
        Err(PortError::FailedPrecondition { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn secrets_are_deleted() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(SECRET))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    secrets(&h)
        .delete_secret(&preview())
        .await
        .expect("deleted");
    h.server.verify().await;
}

#[tokio::test]
async fn policy_is_read_and_accessor_granted_read_modify_write() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}:getIamPolicy")))
        .and(query_param("options.requestedPolicyVersion", "3"))
        .respond_with(replay_synthetic("secretmanager_policy.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}:setIamPolicy")))
        .respond_with(json(200, json!({"version": 3, "etag": "BwYSecret2="})))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let policy = api.get_secret_policy(&preview()).await.expect("policy");
    // `audit` sees a public accessor.
    assert!(policy.has_member(
        "roles/secretmanager.secretAccessor",
        &Principal("allUsers".into())
    ));
    let runtime =
        Principal("serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    api.grant_accessor(&preview(), &runtime)
        .await
        .expect("granted");
    h.server.verify().await;
    let requests = h.requests().await;
    let sent: Value = requests
        .iter()
        .find(|r| r.url.path().ends_with(":setIamPolicy"))
        .expect("set")
        .body_json()
        .expect("body");
    assert_eq!(sent["policy"]["etag"], "BwYSecret1=");
    assert_eq!(
        sent["policy"]["bindings"][0]["members"],
        json!(["allUsers", runtime.0])
    );
}

#[tokio::test]
async fn an_existing_accessor_is_not_written_again() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}:getIamPolicy")))
        .respond_with(replay_synthetic("secretmanager_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}:setIamPolicy")))
        .respond_with(json(200, json!({})))
        .expect(0)
        .mount(&h.server)
        .await;
    secrets(&h)
        .grant_accessor(&preview(), &Principal("allUsers".into()))
        .await
        .expect("no-op");
    h.server.verify().await;
}

#[tokio::test]
async fn annotations_are_read_and_replaced_with_their_mask() {
    let h = Harness::start().await;
    let token = "/v1/projects/zcd-home-4f2a1c/secrets/zcd-blog-github-dispatch";
    let annotations: std::collections::BTreeMap<String, String> = [
        ("zcd-github-repo", "Firsak/blog"),
        ("zcd-workflow", "zcd-deploy.yml"),
        ("zcd-ref", "main"),
        ("zcd-token-expires", "2027-02-10"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    Mock::given(method("GET"))
        .and(path(token))
        .respond_with(replay_synthetic("secretmanager_secret_annotated.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(token))
        .and(query_param("updateMask", "annotations"))
        .and(body_json(json!({ "annotations": annotations })))
        .respond_with(replay_synthetic("secretmanager_secret_annotated.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let name = SecretName {
        project: home(),
        secret: "zcd-blog-github-dispatch".into(),
    };
    let read = api.get_secret(&name).await.expect("get").expect("exists");
    assert_eq!(read.annotations, annotations);
    assert_eq!(read.labels["zcd-purpose"], "github-dispatch");
    let written = api
        .set_annotations(&name, &annotations)
        .await
        .expect("patched");
    assert_eq!(written.annotations, annotations);
    // A key Secret Manager would refuse is refused before anything is sent.
    let bad = [("zcd/repo".to_owned(), "x".to_owned())].into();
    assert!(matches!(
        api.set_annotations(&name, &bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn annotations_are_merged_with_the_etag_and_reread_after_a_conflict() {
    let h = Harness::start().await;
    let db = "/v1/projects/zcd-home-4f2a1c/secrets/zcd-todo-database-url";
    let secret = |etag: &str, annotations: Value| {
        json!({
            "name": "projects/100000000042/secrets/zcd-todo-database-url",
            "labels": { "zcd-project": "todo", "zcd-purpose": "database-url" },
            "annotations": annotations,
            "etag": etag,
        })
    };
    // The first read is stale: the patch with its etag is refused (409 ABORTED), so the
    // adapter reads again and patches with the new etag, keeping the other tool's key.
    Mock::given(method("GET"))
        .and(path(db))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(secret("\"e1\"", json!({ "other": "x" }))),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(db))
        .and(query_param("updateMask", "annotations"))
        .and(body_json(json!({
            "annotations": { "other": "x", "zcd-db-version": "2" },
            "etag": "\"e1\"",
        })))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": { "code": 409, "status": "ABORTED", "message": "etag mismatch" }
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(db))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(secret("\"e2\"", json!({ "other": "y" }))),
        )
        .expect(1)
        .mount(&h.server)
        .await;
    let merged = json!({ "other": "y", "zcd-db-version": "2" });
    Mock::given(method("PATCH"))
        .and(path(db))
        .and(query_param("updateMask", "annotations"))
        .and(body_json(
            json!({ "annotations": merged, "etag": "\"e2\"" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret("\"e3\"", merged.clone())))
        .expect(1)
        .mount(&h.server)
        .await;
    let name = SecretName {
        project: home(),
        secret: "zcd-todo-database-url".into(),
    };
    let wanted = [("zcd-db-version".to_owned(), "2".to_owned())].into();
    let written = secrets(&h)
        .merge_annotations(&name, &wanted)
        .await
        .expect("merged");
    assert_eq!(written.annotations["other"], "y");
    assert_eq!(written.annotations["zcd-db-version"], "2");
    h.server.verify().await;
}

#[tokio::test]
async fn a_policy_is_written_with_its_etag() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}:getIamPolicy")))
        .respond_with(replay_synthetic("secretmanager_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{SECRET}:setIamPolicy")))
        .respond_with(json(200, json!({"version": 3, "etag": "BwYSecret2="})))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let mut policy = api.get_secret_policy(&preview()).await.expect("policy");
    let reader =
        Principal("serviceAccount:zcd-dispatch@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    assert!(policy.add_member("roles/secretmanager.viewer", &reader));
    let written = api
        .set_secret_policy(&preview(), &policy)
        .await
        .expect("written");
    assert_eq!(written.etag.as_deref(), Some("BwYSecret2="));
    h.server.verify().await;
    let requests = h.requests().await;
    let sent: Value = requests
        .iter()
        .find(|r| r.url.path().ends_with(":setIamPolicy"))
        .expect("set")
        .body_json()
        .expect("body");
    assert_eq!(sent["policy"]["etag"], "BwYSecret1=");
    assert!(
        sent["policy"]["bindings"]
            .as_array()
            .expect("bindings")
            .iter()
            .any(|b| b["role"] == "roles/secretmanager.viewer")
    );
}

#[tokio::test]
async fn a_payload_is_read_by_version_number_and_no_error_quotes_it() {
    let h = Harness::start().await;
    const PAYLOAD: &str = "napi_LEAKME_0123456789";
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions/3:access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/100000000042/secrets/blog-preview-htpasswd/versions/3",
            // base64 of the key.
            "payload": {"data": "bmFwaV9MRUFLTUVfMDEyMzQ1Njc4OQ==", "dataCrc32c": "1"},
        })))
        .expect(1)
        .mount(&h.server)
        .await;
    // An answer that is not the documented shape: the error names the version, never the body.
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions/4:access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {"data": 42, "LEAKME": PAYLOAD},
        })))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SECRET}/versions/5:access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {"data": "not base64 LEAKME!"},
        })))
        .mount(&h.server)
        .await;
    let api = secrets(&h);
    let version = |n: &str| SecretVersionName {
        secret: preview(),
        version: n.into(),
    };
    let value = api.access_version(&version("3")).await.expect("payload");
    assert_eq!(value.expose(), PAYLOAD.as_bytes());
    assert!(!format!("{value:?}").contains("LEAKME"));
    for bad in ["4", "5"] {
        let err = api
            .access_version(&version(bad))
            .await
            .expect_err("undecodable");
        assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
        assert!(!err.to_string().contains("LEAKME"), "{err}");
    }
    // `latest` may name a destroyed version: only numbers are read.
    assert!(matches!(
        api.access_version(&version("latest")).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}
