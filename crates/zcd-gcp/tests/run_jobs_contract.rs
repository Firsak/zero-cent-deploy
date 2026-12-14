//! `RunJobsRest` against synthetic Cloud Run Admin v2 job and execution responses and Cloud
//! Logging v2 entries (hand-built from the REST references): the job body (arguments as a JSON
//! array, the script in its own variable, secrets as references, the Cloud SQL volume), one
//! attempt per run, execution outcomes and the execution's log.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, body_partial_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{
    EnvValue, EnvVar, ExecutionName, ExecutionOutcome, JobScript, JobSpec, PortError, RunJobName,
    RunJobsApi, SecretName, VpcEgress,
};
use zcd_gcp::RunJobsRest;

use common::*;

const JOB_PATH: &str = "/v2/projects/zcd-home-4f2a1c/locations/europe-west1/jobs/zcd-shop-restore";
const EXECUTION: &str = "projects/zcd-home-4f2a1c/locations/europe-west1/jobs/zcd-shop-restore/executions/zcd-shop-restore-x7k2p";
const JOB_OPERATION_PATH: &str = "/v2/projects/zcd-home-4f2a1c/locations/europe-west1/operations/0b1c2d3e-0000-4000-8000-000000000003";

fn jobs(h: &Harness) -> RunJobsRest {
    RunJobsRest::new(h.client.clone())
}

fn job() -> RunJobName {
    RunJobName {
        project: home(),
        region: "europe-west1".into(),
        job: "zcd-shop-restore".into(),
    }
}

fn secret_env(name: &str, secret: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        value: EnvValue::Secret {
            secret: SecretName {
                project: home(),
                secret: secret.into(),
            },
            version: "3".into(),
        },
    }
}

fn spec() -> JobSpec {
    JobSpec {
        image: "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd/postgres@sha256:abc".into(),
        args: vec!["sh".into(), "-c".into(), "echo a,b && run".into()],
        env: vec![
            EnvVar {
                name: "PGDATABASE".into(),
                value: EnvValue::Literal("app".into()),
            },
            secret_env("DATABASE_URL", "zcd-shop-database-url"),
        ],
        script: Some(JobScript {
            env: "ZCD_SCRIPT".into(),
            base64: "U0VMRUNUIDEsIDI7".into(),
        }),
        service_account: "zcd-run-shop@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
        cloudsql_instances: vec!["zcd-shop-9b8c7d:europe-west1:zcd-shop".into()],
        vpc_egress: None,
        timeout: Duration::from_secs(1800),
        labels: BTreeMap::from([("zcd-app".into(), "shop".into())]),
        resources: None,
    }
}

fn spec_wire() -> Value {
    json!({
        "labels": {"zcd-app": "shop"},
        "template": {
            "labels": {"zcd-app": "shop"},
            "taskCount": 1,
            "template": {
                "containers": [{
                    "name": "job",
                    "image": "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd/postgres@sha256:abc",
                    "args": ["sh", "-c", "echo a,b && run"],
                    "env": [
                        {"name": "PGDATABASE", "value": "app"},
                        {"name": "DATABASE_URL", "valueSource": {"secretKeyRef": {
                            "secret": "projects/zcd-home-4f2a1c/secrets/zcd-shop-database-url",
                            "version": "3",
                        }}},
                        {"name": "ZCD_SCRIPT", "value": "U0VMRUNUIDEsIDI7"},
                    ],
                    "volumeMounts": [{"name": "cloudsql", "mountPath": "/cloudsql"}],
                }],
                "volumes": [{"name": "cloudsql", "cloudSqlInstance": {
                    "instances": ["zcd-shop-9b8c7d:europe-west1:zcd-shop"],
                }}],
                "timeout": "1800s",
                "serviceAccount": "zcd-run-shop@zcd-home-4f2a1c.iam.gserviceaccount.com",
                "maxRetries": 0,
            },
        },
    })
}

#[tokio::test]
async fn upsert_patches_with_allow_missing_and_waits() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(JOB_PATH))
        .and(query_param("allowMissing", "true"))
        .and(body_json(spec_wire()))
        .respond_with(json(
            200,
            json!({"name": JOB_OPERATION_PATH.trim_start_matches("/v2/")}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(JOB_OPERATION_PATH))
        .respond_with(replay_synthetic("run_job_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    jobs(&h).upsert_job(&job(), &spec()).await.expect("upsert");
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn vpc_egress_goes_through_private_ranges_only() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(JOB_PATH))
        .and(body_partial_json(
            json!({"template": {"template": {"vpcAccess": {
                "networkInterfaces": [{"network": "zcd-net", "subnetwork": "zcd-sub"}],
                "egress": "PRIVATE_RANGES_ONLY",
            }}}}),
        ))
        .respond_with(replay_synthetic("run_job_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let spec = JobSpec {
        cloudsql_instances: Vec::new(),
        vpc_egress: Some(VpcEgress {
            network: "zcd-net".into(),
            subnetwork: "zcd-sub".into(),
        }),
        ..spec()
    };
    jobs(&h).upsert_job(&job(), &spec).await.expect("upsert");
    let sent: Value = serde_json::from_slice(&h.requests().await[0].body).expect("json");
    assert!(!contains_key(&sent, "volumes"), "{sent}");
    h.server.verify().await;
}

#[tokio::test]
async fn resources_go_into_the_container_limits() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(JOB_PATH))
        .and(body_partial_json(
            json!({"template": {"template": {"containers": [{
                "resources": {"limits": {"cpu": "2", "memory": "6144Mi"}},
            }]}}}),
        ))
        .respond_with(replay_synthetic("run_job_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let spec = JobSpec {
        resources: Some(zcd_core::ports::JobResources {
            cpu: "2".into(),
            memory: "6144Mi".into(),
        }),
        ..spec()
    };
    jobs(&h).upsert_job(&job(), &spec).await.expect("upsert");
    h.server.verify().await;
}

#[tokio::test]
async fn invalid_jobs_are_refused_before_sending() {
    let h = Harness::start().await;
    let api = jobs(&h);
    let clash = JobSpec {
        script: Some(JobScript {
            env: "PGDATABASE".into(),
            base64: "eA==".into(),
        }),
        ..spec()
    };
    let connection = JobSpec {
        cloudsql_instances: vec!["zcd-shop".into()],
        ..spec()
    };
    let timeout = JobSpec {
        timeout: Duration::ZERO,
        ..spec()
    };
    for bad in [clash, connection, timeout] {
        assert!(
            matches!(
                api.upsert_job(&job(), &bad).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{bad:?}"
        );
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn run_overrides_variables_and_takes_the_execution_from_the_metadata() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{JOB_PATH}:run")))
        .and(body_json(json!({"overrides": {"containerOverrides": [{
            "name": "job",
            "env": [
                {"name": "ZCD_STEP", "value": "probe"},
                {"name": "PGPASSWORD", "valueSource": {"secretKeyRef": {
                    "secret": "projects/zcd-home-4f2a1c/secrets/zcd-shop-pg", "version": "3"}}},
            ],
        }]}})))
        .respond_with(replay_synthetic("run_job_run_operation.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let overrides = [
        EnvVar {
            name: "ZCD_STEP".into(),
            value: EnvValue::Literal("probe".into()),
        },
        secret_env("PGPASSWORD", "zcd-shop-pg"),
    ];
    let execution = jobs(&h).run_job(&job(), &overrides).await.expect("started");
    assert_eq!(execution, ExecutionName(EXECUTION.into()));
    h.server.verify().await;
}

#[tokio::test]
async fn a_run_without_overrides_sends_an_empty_body_and_is_never_repeated() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{JOB_PATH}:run")))
        .and(body_json(json!({})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&h.server)
        .await;
    assert!(matches!(
        jobs(&h).run_job(&job(), &[]).await,
        Err(PortError::Unavailable { .. })
    ));
    // A repeated POST could start a second execution.
    assert_eq!(h.requests().await.len(), 1);
}

#[tokio::test]
async fn a_run_answering_a_foreign_execution_is_refused() {
    let h = Harness::start().await;
    let mut body = synthetic_body("run_job_run_operation.json");
    body["metadata"]["name"] =
        json!("projects/zcd-home-4f2a1c/locations/europe-west1/jobs/other/executions/other-1");
    Mock::given(method("POST"))
        .and(path(format!("{JOB_PATH}:run")))
        .respond_with(json(200, body))
        .mount(&h.server)
        .await;
    assert!(matches!(
        jobs(&h).run_job(&job(), &[]).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn cancel_posts_to_the_execution_and_an_ended_one_counts_as_done() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v2/{EXECUTION}:cancel")))
        .respond_with(json(200, json!({"name": "operations/cancel"})))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v2/{EXECUTION}:cancel")))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "status": "FAILED_PRECONDITION",
                "message": "Execution has already completed"}}),
        ))
        .mount(&h.server)
        .await;
    let api = jobs(&h);
    let name = ExecutionName(EXECUTION.into());
    api.cancel_execution(&name).await.expect("cancelled");
    api.cancel_execution(&name).await.expect("ended already");
    assert!(
        api.cancel_execution(&ExecutionName("projects/x/elsewhere".into()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn executions_report_running_succeeded_and_failed() {
    let h = Harness::start().await;
    for fixture in [
        "run_execution_running.json",
        "run_execution_succeeded.json",
        "run_execution_failed.json",
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{EXECUTION}")))
            .respond_with(replay_synthetic(fixture))
            .up_to_n_times(1)
            .mount(&h.server)
            .await;
    }
    let api = jobs(&h);
    let name = ExecutionName(EXECUTION.into());
    assert_eq!(
        api.get_execution(&name).await,
        Ok(ExecutionOutcome::Running)
    );
    assert_eq!(
        api.get_execution(&name).await,
        Ok(ExecutionOutcome::Succeeded)
    );
    let failed = api.get_execution(&name).await;
    assert!(
        matches!(&failed, Ok(ExecutionOutcome::Failed { message }) if message.contains("exited with an error")),
        "{failed:?}"
    );
    // An execution name from elsewhere never becomes a URL.
    assert!(matches!(
        api.get_execution(&ExecutionName("//evil.example/x".into()))
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
}

#[tokio::test]
async fn the_log_is_read_oldest_first_across_pages() {
    let h = Harness::start().await;
    let filter = "resource.type = \"cloud_run_job\" AND resource.labels.project_id = \
                  \"zcd-home-4f2a1c\" AND resource.labels.location = \"europe-west1\" AND \
                  resource.labels.job_name = \"zcd-shop-restore\" AND \
                  labels.\"run.googleapis.com/execution_name\" = \"zcd-shop-restore-x7k2p\" AND \
                  (logName = \"projects/zcd-home-4f2a1c/logs/run.googleapis.com%2Fstdout\" OR \
                  logName = \"projects/zcd-home-4f2a1c/logs/run.googleapis.com%2Fstderr\")";
    let first = json!({
        "resourceNames": ["projects/zcd-home-4f2a1c"],
        "filter": filter,
        "orderBy": "timestamp asc",
        "pageSize": 1000,
    });
    let mut second = first.clone();
    second["pageToken"] = json!("page-2");
    Mock::given(method("POST"))
        .and(path("/v2/entries:list"))
        .and(body_json(first))
        .respond_with(replay_synthetic("logging_job_entries.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/entries:list"))
        .and(body_json(second))
        .respond_with(replay_synthetic("logging_job_entries_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let lines = jobs(&h)
        .execution_log(&ExecutionName(EXECUTION.into()))
        .await
        .expect("log");
    assert_eq!(
        lines,
        [
            "pg_restore: connecting",
            "restored 12 tables",
            "ZCD_RESULT ok"
        ]
    );
    h.server.verify().await;
}

#[tokio::test]
async fn delete_waits_for_the_operation() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(JOB_PATH))
        .respond_with(replay_synthetic("run_job_operation_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    jobs(&h).delete_job(&job()).await.expect("deleted");
    h.server.verify().await;
}
