//! `CloudSqlRest` against synthetic Cloud SQL Admin v1 responses (hand-built from the REST
//! reference): the instance body zcd sends, Cloud SQL operations (not `google.longrunning`),
//! the version list from `flags.list`, redacted passwords and the retry rule for POSTs.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{
    CloudSqlApi, NewSqlInstance, PortError, SecretValue, SqlDiskKind, SqlEdition, SqlInstanceName,
    SqlInstanceState, SqlOperation, SqlOperationOutcome,
};
use zcd_gcp::{CloudSqlRest, LroPolicy};

use common::*;

const INSTANCE_PATH: &str = "/v1/projects/zcd-home-4f2a1c/instances/zcd-shop";
const OPERATION: &str = "8a6c2f0e-1b3d-4e5f-9a7b-000000000001";
const OPERATION_PATH: &str =
    "/v1/projects/zcd-home-4f2a1c/operations/8a6c2f0e-1b3d-4e5f-9a7b-000000000001";

fn sql(h: &Harness) -> CloudSqlRest {
    CloudSqlRest::new(h.client.clone())
}

fn instance() -> SqlInstanceName {
    SqlInstanceName {
        project: home(),
        instance: "zcd-shop".into(),
    }
}

fn operation() -> SqlOperation {
    SqlOperation {
        project: home(),
        operation: OPERATION.into(),
    }
}

fn new_instance() -> NewSqlInstance {
    NewSqlInstance {
        name: instance(),
        region: "europe-west1".into(),
        tier: "db-f1-micro".into(),
        edition: SqlEdition::Enterprise,
        zonal: true,
        disk_kind: SqlDiskKind::Hdd,
        disk_gb: 10,
        backups: false,
        deletion_protection: true,
        storage_auto_resize: false,
        pitr: false,
        version: "POSTGRES_17".into(),
        labels: BTreeMap::from([("zcd-app".into(), "shop".into())]),
    }
}

async fn mount_done_operation(h: &Harness) {
    Mock::given(method("GET"))
        .and(path(OPERATION_PATH))
        .respond_with(replay_synthetic("cloudsql_operation_done.json"))
        .mount(&h.server)
        .await;
}

#[tokio::test]
async fn an_instance_is_read_with_every_field_zcd_models() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(INSTANCE_PATH))
        .respond_with(replay_synthetic("cloudsql_instance.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let got = sql(&h)
        .get_instance(&instance())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(got.state, SqlInstanceState::Runnable);
    assert_eq!(got.connection_name, "zcd-home-4f2a1c:europe-west1:zcd-shop");
    assert_eq!(got.database_version, "POSTGRES_17");
    assert_eq!(got.tier, "db-f1-micro");
    assert_eq!(got.disk_kind, SqlDiskKind::Hdd);
    assert_eq!(got.disk_gb, 10);
    assert_eq!(got.disk_used_bytes, Some(1_234_567_890));
    assert!(got.deletion_protection);
    assert!(!got.backups);
    assert!(!got.storage_auto_resize);
    assert!(
        got.service_account_email
            .ends_with("@gcp-sa-cloud-sql.iam.gserviceaccount.com")
    );
    h.server.verify().await;
    // Like every zcd call: exactly one quota project header and the bearer token.
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_missing_instance_is_none_and_unknown_fields_fail_closed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(INSTANCE_PATH))
        .respond_with(replay_synthetic("error_404.json"))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    assert_eq!(sql(&h).get_instance(&instance()).await, Ok(None));
    let mut body = synthetic_body("cloudsql_instance.json");
    body["state"] = json!("PENDING_DELETE");
    body["settings"]
        .as_object_mut()
        .expect("settings")
        .remove("storageAutoResize");
    Mock::given(method("GET"))
        .and(path(INSTANCE_PATH))
        .respond_with(json(200, body.clone()))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    let got = sql(&h)
        .get_instance(&instance())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(got.state, SqlInstanceState::Other("PENDING_DELETE".into()));
    // Google's default when the field is left out: the disk grows by itself.
    assert!(got.storage_auto_resize);
    body["settings"]["dataDiskType"] = json!("HYPERDISK_BALANCED");
    Mock::given(method("GET"))
        .and(path(INSTANCE_PATH))
        .respond_with(json(200, body))
        .mount(&h.server)
        .await;
    assert!(matches!(
        sql(&h).get_instance(&instance()).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn create_sends_the_region_without_a_zone_and_every_cost_field_explicitly() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/zcd-home-4f2a1c/instances"))
        .and(body_json(json!({
            "name": "zcd-shop",
            "region": "europe-west1",
            "databaseVersion": "POSTGRES_17",
            "settings": {
                "tier": "db-f1-micro",
                "edition": "ENTERPRISE",
                "availabilityType": "ZONAL",
                "dataDiskType": "PD_HDD",
                "dataDiskSizeGb": "10",
                "storageAutoResize": false,
                "deletionProtectionEnabled": true,
                "backupConfiguration": {"enabled": false, "pointInTimeRecoveryEnabled": false},
                // Only encrypted connections: zcd's services and jobs come through the connector.
                "ipConfiguration": {"sslMode": "ENCRYPTED_ONLY"},
                "userLabels": {"zcd-app": "shop"},
            },
        })))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let started = sql(&h)
        .create_instance(&new_instance())
        .await
        .expect("create");
    assert_eq!(started, operation());
    let request = &h.requests().await[0];
    let sent: Value = serde_json::from_slice(&request.body).expect("json body");
    assert!(
        !contains_key(&sent, "locationPreference"),
        "no zone: {sent}"
    );
    h.server.verify().await;
}

#[tokio::test]
async fn invalid_instances_are_refused_before_sending() {
    let h = Harness::start().await;
    let api = sql(&h);
    let small = NewSqlInstance {
        disk_gb: 9,
        ..new_instance()
    };
    let pitr = NewSqlInstance {
        pitr: true,
        ..new_instance()
    };
    let mysql = NewSqlInstance {
        version: "MYSQL_8_0".into(),
        ..new_instance()
    };
    for spec in [small, pitr, mysql] {
        assert!(
            matches!(
                api.create_instance(&spec).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{spec:?}"
        );
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn a_failed_create_post_is_not_repeated() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/zcd-home-4f2a1c/instances"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&h.server)
        .await;
    assert!(matches!(
        sql(&h).create_instance(&new_instance()).await,
        Err(PortError::Unavailable { .. })
    ));
    // The POST may have started an instance: one attempt only.
    assert_eq!(h.requests().await.len(), 1);
}

#[tokio::test]
async fn waiting_polls_until_done_and_reports_still_running_at_the_deadline() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(OPERATION_PATH))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .up_to_n_times(2)
        .mount(&h.server)
        .await;
    mount_done_operation(&h).await;
    assert_eq!(
        sql(&h).wait_operation(&operation()).await,
        Ok(SqlOperationOutcome::Done)
    );
    assert_eq!(h.requests().await.len(), 3);

    let slow = Harness::start_with(|builder| {
        builder.lro(LroPolicy {
            initial_interval: Duration::from_millis(2),
            max_interval: Duration::from_millis(5),
            timeout: Duration::from_millis(50),
        })
    })
    .await;
    Mock::given(method("GET"))
        .and(path(OPERATION_PATH))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .mount(&slow.server)
        .await;
    assert_eq!(
        sql(&slow).wait_operation(&operation()).await,
        Ok(SqlOperationOutcome::StillRunning)
    );
}

#[tokio::test]
async fn a_failed_operation_carries_google_s_message() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("{INSTANCE_PATH}/databases/app")))
        .respond_with(replay_synthetic("cloudsql_operation_failed.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/zcd-home-4f2a1c/operations/8a6c2f0e-1b3d-4e5f-9a7b-000000000002",
        ))
        .respond_with(replay_synthetic("cloudsql_operation_failed.json"))
        .mount(&h.server)
        .await;
    let result = sql(&h).delete_database(&instance(), "app").await;
    assert!(
        matches!(&result, Err(PortError::FailedPrecondition { message })
            if message.contains("being accessed by other users")),
        "{result:?}"
    );
    h.server.verify().await;
}

#[tokio::test]
async fn versions_come_from_the_flags_with_extended_support_marked() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/flags"))
        .respond_with(replay_synthetic("cloudsql_flags_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let versions = sql(&h)
        .list_database_versions(&home())
        .await
        .expect("versions");
    let names: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
    assert_eq!(
        names,
        [
            "POSTGRES_9_6",
            "POSTGRES_13",
            "POSTGRES_14",
            "POSTGRES_15",
            "POSTGRES_16",
            "POSTGRES_17",
            "POSTGRES_18",
        ]
    );
    // Past their published extended support start whenever this test runs.
    assert!(versions[0].extended_support && versions[1].extended_support);
    // The newest one has no extended support date at all.
    assert!(!versions[6].extended_support);
    h.server.verify().await;
}

#[tokio::test]
async fn deletion_protection_is_patched_alone_and_the_instance_read_back() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(INSTANCE_PATH))
        .and(body_json(
            json!({"settings": {"deletionProtectionEnabled": false}}),
        ))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    mount_done_operation(&h).await;
    let mut body = synthetic_body("cloudsql_instance.json");
    body["settings"]["deletionProtectionEnabled"] = json!(false);
    Mock::given(method("GET"))
        .and(path(INSTANCE_PATH))
        .respond_with(json(200, body))
        .expect(1)
        .mount(&h.server)
        .await;
    let got = sql(&h)
        .set_deletion_protection(&instance(), false)
        .await
        .expect("patched");
    assert!(!got.deletion_protection);
    h.server.verify().await;
}

#[tokio::test]
async fn delete_database_and_export_use_their_own_calls() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(INSTANCE_PATH))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE_PATH}/databases")))
        .and(body_json(json!({"name": "app"})))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE_PATH}/export")))
        .and(body_json(json!({"exportContext": {
            "kind": "sql#exportContext",
            "fileType": "SQL",
            "uri": "gs://zcd-home-graduate/app.sql",
            "databases": ["app"],
        }})))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    mount_done_operation(&h).await;
    let api = sql(&h);
    api.create_database(&instance(), "app").await.expect("db");
    assert_eq!(
        api.export_database(&instance(), "app", "gs://zcd-home-graduate/app.sql")
            .await,
        Ok(operation())
    );
    api.delete_instance(&instance()).await.expect("deleted");
    for bad in ["zcd-home-graduate/app.sql", "gs://bucket", "gs:///x"] {
        assert!(
            matches!(
                api.export_database(&instance(), "app", bad).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{bad}"
        );
    }
    h.server.verify().await;
}

#[tokio::test]
async fn user_passwords_are_sent_and_never_quoted_back() {
    let h = Harness::start().await;
    let password = SecretValue::new("pw-7f3a9c");
    Mock::given(method("POST"))
        .and(path(format!("{INSTANCE_PATH}/users")))
        .and(body_json(json!({"name": "app", "password": "pw-7f3a9c"})))
        .respond_with(replay_synthetic("cloudsql_operation_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{INSTANCE_PATH}/users")))
        .and(query_param("name", "postgres"))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "status": "INVALID_ARGUMENT",
                "message": "password pw-7f3a9c is too weak"}}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    mount_done_operation(&h).await;
    let api = sql(&h);
    api.create_user(&instance(), "app", &password)
        .await
        .expect("user");
    let refused = api
        .set_user_password(&instance(), "postgres", &password)
        .await;
    let text = format!("{refused:?}");
    assert!(
        matches!(refused, Err(PortError::InvalidArgument { .. })),
        "{text}"
    );
    assert!(!text.contains("pw-7f3a9c"), "{text}");
    h.server.verify().await;
}

#[tokio::test]
async fn a_disabled_admin_api_is_reported_as_such() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(INSTANCE_PATH))
        .respond_with(replay_synthetic("cloudsql_error_403_service_disabled.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    assert_eq!(
        sql(&h).get_instance(&instance()).await,
        Err(PortError::ServiceDisabled {
            service: "sqladmin.googleapis.com".into(),
            project: HOME.into(),
        })
    );
    h.server.verify().await;
}
