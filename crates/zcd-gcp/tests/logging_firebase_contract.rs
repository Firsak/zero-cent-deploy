//! `LoggingRest` and `FirebaseRest` against Logging v2 / Firebase Management v1beta1 responses.
//! `firebase_project_get.json` is recorded; the rest is synthetic. The `entries:list` pages
//! (`logging_entries_*.json`) are built from Google's `entries.list` and `LogEntry` reference,
//! the JSON lines the dispatch service writes and the fields of its entries seen live through
//! `gcloud logging read`; they are not recorded responses of this adapter's request.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param};
use zcd_core::ports::{
    DispatchRefusal, DispatchedAfter, FirebaseApi, LogBucket, LoggingApi, PortError, ProjectNumber,
    ServiceName, SiteId,
};
use zcd_gcp::logging::{MAX_PAGES, PAGE_SIZE};
use zcd_gcp::{FirebaseRest, LoggingRest};

use common::*;

const DEFAULT_BUCKET: &str = "/v2/projects/zcd-home-4f2a1c/locations/global/buckets/_Default";
const ENTRIES_LIST: &str = "/v2/entries:list";
/// 2026-11-10T09:00:00Z less 7 days.
const SINCE: u64 = 1_794_301_200 - 7 * 86_400;
/// The terms both reads share.
const DISPATCH_TERMS: &str = "logName = \"projects/zcd-home-4f2a1c/logs/run.googleapis.com%2Fstdout\" AND resource.type = \
     \"cloud_run_revision\" AND resource.labels.project_id = \"zcd-home-4f2a1c\" AND \
     resource.labels.service_name = \"zcd-dispatch\" AND resource.labels.location = \
     \"us-central1\" AND jsonPayload.action = \"dispatch\"";

fn dispatch() -> ServiceName {
    ServiceName {
        project: home(),
        region: "us-central1".into(),
        service: "zcd-dispatch".into(),
    }
}

fn since() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(SINCE)
}

/// The latest refusal of `notes` in `logging_entries_list.json`: 2026-11-10T08:00:00.123456789Z.
fn notes_refused_at() -> SystemTime {
    UNIX_EPOCH + Duration::new(1_794_297_600, 123_456_789)
}

/// The request body of the first page of refusals.
fn refusals_request() -> Value {
    json!({
        "resourceNames": ["projects/zcd-home-4f2a1c"],
        "filter": format!(
            "{DISPATCH_TERMS} AND jsonPayload.result = \"refused\" AND timestamp >= \
             \"2026-11-03T09:00:00Z\""
        ),
        "orderBy": "timestamp desc",
        "pageSize": 100,
    })
}

/// The request body of the first page of `notes`'s accepted rebuilds from 08:00:00 on.
fn accepted_request() -> Value {
    json!({
        "resourceNames": ["projects/zcd-home-4f2a1c"],
        "filter": format!(
            "{DISPATCH_TERMS} AND jsonPayload.result = \"dispatched\" AND jsonPayload.app = \
             \"notes\" AND timestamp >= \"2026-11-10T08:00:00Z\""
        ),
        "orderBy": "timestamp desc",
        "pageSize": 1,
    })
}

/// A page of one refusal of `notes` and a next-page token.
fn refusal_page() -> Value {
    json!({
        "entries": [{
            "timestamp": "2026-11-10T08:00:00Z",
            "jsonPayload": {"action": "dispatch", "result": "refused", "app": "notes"},
        }],
        "nextPageToken": "more",
    })
}

#[tokio::test]
async fn dispatch_refusals_are_read_newest_first_over_pages() {
    let h = Harness::start().await;
    let mut second = refusals_request();
    second["pageToken"] = json!("entries-page-2");
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .and(body_json(refusals_request()))
        .respond_with(replay_synthetic("logging_entries_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .and(body_json(second))
        .respond_with(replay_synthetic("logging_entries_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let log = LoggingRest::new(h.client.clone())
        .dispatch_refusals(&dispatch(), since())
        .await
        .expect("entries");
    assert!(!log.truncated);
    assert_eq!(
        log.refusals,
        [
            DispatchRefusal {
                at: notes_refused_at(),
                app: Some("notes".into()),
                repo: Some("Firsak/notes".into()),
                reason: Some("github-refused".into()),
                http_status: Some(401),
            },
            // A request body that is not zcd's: refused before the app is known.
            DispatchRefusal {
                at: UNIX_EPOCH + Duration::new(1_794_211_201, 500_000_000),
                app: None,
                repo: None,
                reason: Some("malformed-request".into()),
                http_status: None,
            },
            // A Struct number may come as a double.
            DispatchRefusal {
                at: UNIX_EPOCH + Duration::from_secs(1_793_845_023),
                app: Some("blog".into()),
                repo: None,
                reason: Some("secret-access-denied".into()),
                http_status: Some(403),
            },
        ]
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn dispatch_refusals_stop_after_the_page_cap_with_what_they_read() {
    // Every page holds a refusal and names a next one: the cap is reached with refusals read.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, refusal_page()))
        .expect(MAX_PAGES as u64)
        .mount(&h.server)
        .await;
    let log = LoggingRest::new(h.client.clone())
        .dispatch_refusals(&dispatch(), since())
        .await
        .expect("entries");
    assert!(log.truncated);
    assert_eq!(log.refusals.len(), MAX_PAGES);
    assert_eq!(MAX_PAGES * PAGE_SIZE, zcd_core::ports::DISPATCH_EVENTS_MAX);
    h.server.verify().await;
}

#[tokio::test]
async fn dispatch_refusals_exactly_at_the_cap_are_complete() {
    // The last page the read follows names no next one: nothing is left.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, refusal_page()))
        .up_to_n_times(MAX_PAGES as u64 - 1)
        .expect(MAX_PAGES as u64 - 1)
        .mount(&h.server)
        .await;
    let mut last = refusal_page();
    last.as_object_mut().expect("page").remove("nextPageToken");
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, last))
        .expect(1)
        .mount(&h.server)
        .await;
    let log = LoggingRest::new(h.client.clone())
        .dispatch_refusals(&dispatch(), since())
        .await
        .expect("entries");
    assert!(!log.truncated);
    assert_eq!(log.refusals.len(), MAX_PAGES);
    h.server.verify().await;
}

#[tokio::test]
async fn dispatch_refusals_count_empty_pages_with_a_token() {
    // Logging stopped searching on every page: nothing read, and the read says so.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, json!({"nextPageToken": "more"})))
        .expect(MAX_PAGES as u64)
        .mount(&h.server)
        .await;
    let log = LoggingRest::new(h.client.clone())
        .dispatch_refusals(&dispatch(), since())
        .await
        .expect("entries");
    assert!(log.truncated);
    assert!(log.refusals.is_empty());
    h.server.verify().await;

    // One empty page with a token, then the refusals: complete.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, json!({"nextPageToken": "more"})))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(replay_synthetic("logging_entries_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let log = LoggingRest::new(h.client.clone())
        .dispatch_refusals(&dispatch(), since())
        .await
        .expect("entries");
    assert!(!log.truncated);
    assert_eq!(log.refusals.len(), 1);
    h.server.verify().await;
}

#[tokio::test]
async fn dispatch_refusals_are_a_read_retried_on_5xx() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(
            503,
            json!({"error": {"code": 503, "message": "unavailable", "status": "UNAVAILABLE"}}),
        ))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let log = LoggingRest::new(h.client.clone())
        .dispatch_refusals(&dispatch(), since())
        .await
        .expect("entries");
    // An answer without `entries`: nothing logged in the window.
    assert_eq!(log, Default::default());
    assert_eq!(h.requests().await.len(), 2);
}

#[tokio::test]
async fn an_accepted_rebuild_after_the_refusal_is_found_with_one_entry_per_page() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .and(body_json(accepted_request()))
        .respond_with(replay_synthetic("logging_entries_dispatched.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = LoggingRest::new(h.client.clone())
        .dispatched_after(&dispatch(), "notes", notes_refused_at())
        .await
        .expect("entries");
    assert_eq!(
        found,
        DispatchedAfter::At(UNIX_EPOCH + Duration::new(1_794_298_800, 500_000_000))
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn an_accepted_rebuild_counts_only_strictly_after_the_refusal() {
    // The filter takes whole seconds: an accepted rebuild earlier in the refusal's second is
    // older, and so is every other one (newest first).
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(
            200,
            json!({
                "entries": [{
                    "timestamp": "2026-11-10T08:00:00.1Z",
                    "jsonPayload": {"action": "dispatch", "result": "dispatched", "app": "notes"},
                }],
                "nextPageToken": "more",
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = LoggingRest::new(h.client.clone())
        .dispatched_after(&dispatch(), "notes", notes_refused_at())
        .await
        .expect("entries");
    assert_eq!(found, DispatchedAfter::None);
    h.server.verify().await;
}

#[tokio::test]
async fn an_accepted_rebuild_is_searched_past_empty_pages_up_to_the_cap() {
    // Two empty pages with a token, then the entry: found with the last page allowed.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, json!({"nextPageToken": "more"})))
        .up_to_n_times(MAX_PAGES as u64 - 1)
        .expect(MAX_PAGES as u64 - 1)
        .mount(&h.server)
        .await;
    let mut last = accepted_request();
    last["pageToken"] = json!("more");
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .and(body_json(last))
        .respond_with(replay_synthetic("logging_entries_dispatched.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = LoggingRest::new(h.client.clone())
        .dispatched_after(&dispatch(), "notes", notes_refused_at())
        .await
        .expect("entries");
    assert!(matches!(found, DispatchedAfter::At(_)), "{found:?}");
    h.server.verify().await;

    // Only empty pages with a token: unknown, after exactly the cap.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, json!({"nextPageToken": "more"})))
        .expect(MAX_PAGES as u64)
        .mount(&h.server)
        .await;
    let found = LoggingRest::new(h.client.clone())
        .dispatched_after(&dispatch(), "notes", notes_refused_at())
        .await
        .expect("entries");
    assert_eq!(found, DispatchedAfter::Unknown);
    h.server.verify().await;

    // No entry and no token: none.
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = LoggingRest::new(h.client.clone())
        .dispatched_after(&dispatch(), "notes", notes_refused_at())
        .await
        .expect("entries");
    assert_eq!(found, DispatchedAfter::None);
    h.server.verify().await;
}

#[tokio::test]
async fn dispatch_log_reads_without_permission_are_permission_denied() {
    // The CI identity holds no Logging role: the audit reports the rule as skipped (perm).
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(ENTRIES_LIST))
        .respond_with(replay_synthetic("error_403_permission.json"))
        .mount(&h.server)
        .await;
    let api = LoggingRest::new(h.client.clone());
    assert!(matches!(
        api.dispatch_refusals(&dispatch(), since()).await,
        Err(PortError::PermissionDenied { .. })
    ));
    assert!(matches!(
        api.dispatched_after(&dispatch(), "notes", since()).await,
        Err(PortError::PermissionDenied { .. })
    ));
}

#[tokio::test]
async fn dispatch_log_reads_refuse_names_that_would_change_the_filter() {
    let h = Harness::start().await;
    let api = LoggingRest::new(h.client.clone());
    let mut service = dispatch();
    service.service = "zcd-dispatch\" OR \"x\"=\"x".into();
    assert!(matches!(
        api.dispatch_refusals(&service, since()).await,
        Err(PortError::InvalidArgument { .. })
    ));
    for app in [
        "notes\" OR jsonPayload.app = \"blog",
        "notes\\",
        "Notes",
        "",
    ] {
        assert!(
            matches!(
                api.dispatched_after(&dispatch(), app, since()).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{app}"
        );
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn default_log_bucket_retention_is_read_and_patched() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(DEFAULT_BUCKET))
        .respond_with(replay_synthetic("logging_default_bucket.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(DEFAULT_BUCKET))
        .and(query_param("updateMask", "retentionDays"))
        .and(body_json(json!({"retentionDays": 30})))
        .respond_with(replay_synthetic("logging_default_bucket.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = LoggingRest::new(h.client.clone());
    let expected = LogBucket {
        retention_days: 30,
        locked: false,
    };
    assert_eq!(api.default_bucket(&home()).await, Ok(expected));
    assert_eq!(api.set_default_retention(&home(), 30).await, Ok(expected));
    assert!(matches!(
        api.set_default_retention(&home(), 0).await,
        Err(PortError::InvalidArgument { .. })
    ));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn log_retention_without_permission_is_permission_denied() {
    // `audit --profile ci` reports this as skipped (perm).
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(DEFAULT_BUCKET))
        .respond_with(replay_synthetic("error_403_permission.json"))
        .mount(&h.server)
        .await;
    assert!(matches!(
        LoggingRest::new(h.client.clone())
            .default_bucket(&home())
            .await,
        Err(PortError::PermissionDenied { .. })
    ));
}

#[tokio::test]
async fn recorded_firebase_project_is_parsed() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/projects/zcd-spike-1a2b3c"))
        .respond_with(replay("firebase_project_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = FirebaseRest::new(h.client.clone())
        .get_firebase_project(&project())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(found.number, ProjectNumber(100_000_000_876));
    assert_eq!(found.default_site, Some(SiteId("zcd-spike-1a2b3c".into())));
    h.server.verify().await;
}

#[tokio::test]
async fn add_firebase_waits_for_the_operation() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path("/v1beta1/projects/zcd-home-4f2a1c:addFirebase"))
        .and(body_json(json!({})))
        .respond_with(replay_synthetic("firebase_add_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1beta1/operations/workflows/ZmFrZS1vcGVyYXRpb24taWQ",
        ))
        .respond_with(json(
            200,
            json!({"name": "operations/workflows/ZmFrZS1vcGVyYXRpb24taWQ"}),
        ))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1beta1/operations/workflows/ZmFrZS1vcGVyYXRpb24taWQ",
        ))
        .respond_with(replay_synthetic("firebase_add_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let added = FirebaseRest::new(h.client.clone())
        .add_firebase(&home())
        .await
        .expect("added");
    assert_eq!(added.project, home());
    assert_eq!(added.number, ProjectNumber(100_000_000_042));
    assert_eq!(added.default_site, Some(SiteId(HOME.into())));
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn firebase_missing_or_already_added() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path("/v1beta1/projects/zcd-home-4f2a1c"))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1beta1/projects/zcd-home-4f2a1c:addFirebase"))
        .respond_with(replay_synthetic("error_409_already_exists.json"))
        .mount(&h.server)
        .await;
    let api = FirebaseRest::new(h.client.clone());
    assert_eq!(api.get_firebase_project(&home()).await, Ok(None));
    assert!(matches!(
        api.add_firebase(&home()).await,
        Err(PortError::AlreadyExists { .. })
    ));
}
