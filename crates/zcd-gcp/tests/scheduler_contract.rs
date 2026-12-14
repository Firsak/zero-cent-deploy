//! `SchedulerRest` against Cloud Scheduler v1 responses (scheduled rebuilds through the
//! dispatch service). Synthetic fixtures from the REST reference (assumed shapes).

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{
    HttpJobTarget, JobName, JobRetry, JobState, PortError, SchedulerApi, SchedulerJobSpec,
};
use zcd_gcp::SchedulerRest;
use zcd_gcp::scheduler::UPDATE_MASK;

use common::*;

const JOBS: &str = "/v1/projects/zcd-home-4f2a1c/locations/us-central1/jobs";
const JOB: &str = "/v1/projects/zcd-home-4f2a1c/locations/us-central1/jobs/zcd-blog-1";
const DISPATCH: &str = "https://zcd-dispatch-100000000042.us-central1.run.app";

fn scheduler(h: &Harness) -> SchedulerRest {
    SchedulerRest::new(h.client.clone())
}

fn name() -> JobName {
    JobName {
        project: home(),
        location: "us-central1".into(),
        job: "zcd-blog-1".into(),
    }
}

fn spec() -> SchedulerJobSpec {
    SchedulerJobSpec {
        description: "zcd: scheduled rebuild of blog ([deploy].schedule entry 1)".into(),
        schedule: "17 2 * * 3".into(),
        time_zone: "Etc/UTC".into(),
        http: HttpJobTarget {
            uri: DISPATCH.into(),
            method: "POST".into(),
            headers: BTreeMap::from([("Content-Type".to_owned(), "application/json".to_owned())]),
            body: br#"{"app":"blog"}"#.to_vec(),
            oidc_service_account: Some(
                "zcd-scheduler@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
            ),
            oidc_audience: Some(DISPATCH.into()),
        },
        retry: JobRetry {
            retry_count: 3,
            max_retry_duration: Duration::ZERO,
            min_backoff: Duration::from_secs(60),
            max_backoff: Duration::from_secs(600),
            max_doublings: 2,
        },
        attempt_deadline: Duration::from_secs(60),
    }
}

/// The job body zcd sends: the spec on the wire, body base64.
fn wire_job() -> Value {
    json!({
        "name": "projects/zcd-home-4f2a1c/locations/us-central1/jobs/zcd-blog-1",
        "description": "zcd: scheduled rebuild of blog ([deploy].schedule entry 1)",
        "schedule": "17 2 * * 3",
        "timeZone": "Etc/UTC",
        "httpTarget": {
            "uri": DISPATCH,
            "httpMethod": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": "eyJhcHAiOiJibG9nIn0=",
            "oidcToken": {
                "serviceAccountEmail": "zcd-scheduler@zcd-home-4f2a1c.iam.gserviceaccount.com",
                "audience": DISPATCH,
            },
        },
        "retryConfig": {
            "retryCount": 3,
            "maxRetryDuration": "0s",
            "minBackoffDuration": "60s",
            "maxBackoffDuration": "600s",
            "maxDoublings": 2,
        },
        "attemptDeadline": "60s",
    })
}

#[tokio::test]
async fn a_job_is_created_read_and_round_trips_its_spec() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(JOBS))
        .and(body_json(wire_job()))
        .respond_with(replay_synthetic("scheduler_job.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(JOB))
        .respond_with(replay_synthetic("scheduler_job.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{JOBS}/zcd-blog-9")))
        .respond_with(replay_synthetic("error_404.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = scheduler(&h);
    let created = api.create_job(&name(), &spec()).await.expect("created");
    assert_eq!(created.name, name());
    assert_eq!(created.state, JobState::Enabled);
    let read = api.get_job(&name()).await.expect("get").expect("exists");
    assert_eq!(read.http.as_ref(), Some(&spec().http));
    assert_eq!(read.retry, Some(spec().retry));
    assert_eq!(read.attempt_deadline, Some(spec().attempt_deadline));
    assert_eq!(read.schedule, spec().schedule);
    assert_eq!(read.time_zone, spec().time_zone);
    let missing = JobName {
        job: "zcd-blog-9".into(),
        ..name()
    };
    assert_eq!(api.get_job(&missing).await, Ok(None));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn jobs_are_listed_across_pages_with_foreign_targets() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(JOBS))
        .and(query_param("pageSize", "500"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("scheduler_jobs_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(JOBS))
        .and(query_param("pageToken", "jobs-page-2"))
        .respond_with(replay_synthetic("scheduler_jobs_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let jobs = scheduler(&h)
        .list_jobs(&home(), "us-central1")
        .await
        .expect("listed");
    let names: Vec<(&str, JobState)> = jobs
        .iter()
        .map(|job| (job.name.job.as_str(), job.state))
        .collect();
    assert_eq!(
        names,
        [
            ("zcd-blog-1", JobState::Paused),
            ("nightly-export", JobState::UpdateFailed)
        ]
    );
    // Unpadded base64, no headers, no audience, retry fields left out: read as given.
    let http = jobs[0].http.as_ref().expect("http target");
    assert_eq!(http.body, br#"{"app":"blog"}"#);
    assert!(http.headers.is_empty() && http.oidc_audience.is_none());
    let retry = jobs[0].retry.expect("retry");
    assert_eq!(retry.retry_count, 0);
    assert_eq!(retry.max_retry_duration, Duration::ZERO);
    assert_eq!(retry.max_backoff, Duration::from_secs(3600));
    // A Pub/Sub job of another tool is listed, without an HTTP target.
    assert!(jobs[1].http.is_none() && jobs[1].retry.is_none());
    h.server.verify().await;
}

#[tokio::test]
async fn every_location_is_listed_for_the_free_job_count() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/zcd-home-4f2a1c/locations"))
        .respond_with(replay_synthetic("scheduler_locations_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(JOBS))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("scheduler_jobs_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(JOBS))
        .and(query_param("pageToken", "jobs-page-2"))
        .respond_with(replay_synthetic("scheduler_jobs_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/zcd-home-4f2a1c/locations/europe-west1/jobs",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let jobs = scheduler(&h).list_all_jobs(&home()).await.expect("listed");
    let names: Vec<(&str, &str)> = jobs
        .iter()
        .map(|job| (job.name.location.as_str(), job.name.job.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("us-central1", "nightly-export"),
            ("us-central1", "zcd-blog-1")
        ]
    );
    h.server.verify().await;

    // One failing location fails the whole listing: a partial count would look too low.
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/zcd-home-4f2a1c/locations"))
        .respond_with(replay_synthetic("scheduler_locations_list.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(JOBS))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/zcd-home-4f2a1c/locations/europe-west1/jobs",
        ))
        .respond_with(replay_synthetic("error_403_permission.json"))
        .mount(&h.server)
        .await;
    let err = scheduler(&h)
        .list_all_jobs(&home())
        .await
        .expect_err("denied");
    assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
}

#[tokio::test]
async fn an_update_sends_the_spec_with_its_mask_and_a_delete_removes_the_job() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(JOB))
        .and(query_param("updateMask", UPDATE_MASK))
        .and(body_json(wire_job()))
        .respond_with(replay_synthetic("scheduler_job.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(JOB))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = scheduler(&h);
    let updated = api.update_job(&name(), &spec()).await.expect("updated");
    assert_eq!(updated.schedule, "17 2 * * 3");
    api.delete_job(&name()).await.expect("deleted");
    h.server.verify().await;
    assert!(UPDATE_MASK.split(',').all(|field| !field.contains("state")));
}

#[tokio::test]
async fn a_failed_create_is_not_repeated_and_bad_names_send_nothing() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(JOBS))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{JOBS}/other")))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .expect(0)
        .mount(&h.server)
        .await;
    let api = scheduler(&h);
    let failed = api.create_job(&name(), &spec()).await;
    assert!(
        matches!(failed, Err(PortError::Unavailable { .. })),
        "{failed:?}"
    );
    let bad = JobName {
        job: "a/../b".into(),
        ..name()
    };
    assert!(matches!(
        api.get_job(&bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(matches!(
        api.delete_job(&bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn an_answer_for_another_job_fails_closed() {
    let h = Harness::start().await;
    let mut other = synthetic_body("scheduler_job.json");
    other["name"] = json!("projects/zcd-home-4f2a1c/locations/us-central1/jobs/zcd-blog-2");
    Mock::given(method("GET"))
        .and(path(JOB))
        .respond_with(json(200, other))
        .expect(1)
        .mount(&h.server)
        .await;
    assert!(matches!(
        scheduler(&h).get_job(&name()).await,
        Err(PortError::Unsupported { .. })
    ));
    h.server.verify().await;
}

#[tokio::test]
async fn pause_and_resume_post_their_verb_with_an_empty_body() {
    let h = Harness::start().await;
    for (verb, state) in [("pause", "PAUSED"), ("resume", "ENABLED")] {
        let mut answer = synthetic_body("scheduler_job.json");
        answer["state"] = json!(state);
        Mock::given(method("POST"))
            .and(path(format!("{JOB}:{verb}")))
            .and(body_json(json!({})))
            .respond_with(json(200, answer))
            .expect(1)
            .mount(&h.server)
            .await;
    }
    let api = scheduler(&h);
    let paused = api.pause_job(&name()).await.expect("paused");
    assert_eq!(paused.state, JobState::Paused);
    let resumed = api.resume_job(&name()).await.expect("resumed");
    assert_eq!(resumed.state, JobState::Enabled);
    let bad = JobName {
        job: "a/../b".into(),
        ..name()
    };
    assert!(matches!(
        api.pause_job(&bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
}
