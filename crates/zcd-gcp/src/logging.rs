//! [`LoggingApi`] over the Cloud Logging API `v2` (REST):
//! * retention of the `_Default` bucket (`projects/{p}/locations/global/buckets/_Default`), read
//!   with `GET` and changed with `PATCH ...?updateMask=retentionDays`. Neither call is a
//!   long-running operation;
//! * the log of the dispatch service: `POST v2/entries:list` with `resourceNames:
//!   ["projects/{p}"]`, `orderBy: "timestamp desc"` and the filter of [`refusals_filter`]
//!   (`pageSize` [`PAGE_SIZE`]) or of [`accepted_filter`] (`pageSize` 1), following
//!   `nextPageToken` for at most [`MAX_PAGES`] pages. The field names follow Google's
//!   `entries.list` and `LogEntry` reference and the JSON lines the dispatch service writes to
//!   stdout (Cloud Run turns each into `jsonPayload`; `severity` becomes the entry's). The terms
//!   on the resource type and labels, `jsonPayload.action`, `jsonPayload.result` and `timestamp`
//!   matched the service's entries live through `gcloud logging read`, and this adapter's own
//!   request found live refusals through `zcd audit`. Paging (`pageToken`) has not run live:
//!   the live log fit one page.

use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ks_state::Timestamp;
use zcd_core::ports::{
    DISPATCH_LOG_PAGE_SIZE, DISPATCH_LOG_PAGES, DispatchLog, DispatchRefusal, DispatchedAfter,
    LogBucket, LoggingApi, PortError, ProjectId, ServiceName,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::wire::timestamp_from_wire;

/// Retention range the API accepts, in days.
const RETENTION_DAYS: std::ops::RangeInclusive<u32> = 1..=3650;
/// Entries per `entries:list` page of the refusals.
pub const PAGE_SIZE: usize = DISPATCH_LOG_PAGE_SIZE;
/// Pages one read follows at most. A page may come back empty with a `nextPageToken` (Logging
/// stopped searching for now), and it counts as a page too.
pub const MAX_PAGES: usize = DISPATCH_LOG_PAGES;

/// Cloud Logging API v2 adapter.
pub struct LoggingRest {
    client: Arc<GcpClient>,
}

impl LoggingRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn entries_list_url(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().logging, "v2/entries:list")
    }

    /// The `entries:list` body of the first page.
    fn entries_body(service: &ServiceName, filter: String, page_size: usize) -> Map<String, Value> {
        let mut body = Map::new();
        body.insert(
            "resourceNames".into(),
            json!([format!("projects/{}", service.project)]),
        );
        body.insert("filter".into(), Value::String(filter));
        body.insert("orderBy".into(), json!("timestamp desc"));
        body.insert("pageSize".into(), json!(page_size));
        body
    }

    fn default_bucket_url(&self, project: &ProjectId) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().logging, "v2/")?,
            &format!("projects/{project}/locations/global/buckets/_Default"),
        )
    }
}

#[async_trait]
impl LoggingApi for LoggingRest {
    async fn default_bucket(&self, project: &ProjectId) -> Result<LogBucket, PortError> {
        let wire: WireBucket = self.client.get(self.default_bucket_url(project)?).await?;
        Ok(wire.into())
    }

    async fn set_default_retention(
        &self,
        project: &ProjectId,
        days: u32,
    ) -> Result<LogBucket, PortError> {
        if !RETENTION_DAYS.contains(&days) {
            return Err(PortError::InvalidArgument {
                message: format!("log retention of {days} days is outside 1–3650"),
            });
        }
        let mut url = self.default_bucket_url(project)?;
        url.query_pairs_mut()
            .append_pair("updateMask", "retentionDays");
        let wire: WireBucket = self
            .client
            .patch(url, &json!({ "retentionDays": days }))
            .await?;
        Ok(wire.into())
    }

    async fn dispatch_refusals(
        &self,
        service: &ServiceName,
        since: SystemTime,
    ) -> Result<DispatchLog, PortError> {
        let mut body = Self::entries_body(service, refusals_filter(service, since)?, PAGE_SIZE);
        let url = self.entries_list_url()?;
        let mut log = DispatchLog::default();
        for _ in 0..MAX_PAGES {
            let page: EntriesPage = self.client.post_read(url.clone(), &body).await?;
            log.refusals
                .extend(page.entries.iter().filter_map(dispatch_refusal));
            let Some(token) = page.next_page_token.filter(|token| !token.is_empty()) else {
                return Ok(log);
            };
            // The next page: the same request with the token.
            body.insert("pageToken".into(), Value::String(token));
        }
        log.truncated = true;
        Ok(log)
    }

    async fn dispatched_after(
        &self,
        service: &ServiceName,
        app: &str,
        after: SystemTime,
    ) -> Result<DispatchedAfter, PortError> {
        let mut body = Self::entries_body(service, accepted_filter(service, app, after)?, 1);
        let url = self.entries_list_url()?;
        for _ in 0..MAX_PAGES {
            let page: EntriesPage = self.client.post_read(url.clone(), &body).await?;
            // The newest accepted rebuild from the whole second of `after` on: it counts only when
            // strictly after `after` (newest first, so no other one can).
            if let Some(at) = page
                .entries
                .iter()
                .find_map(|entry| accepted_at(entry, app))
            {
                return Ok(if at > after {
                    DispatchedAfter::At(at)
                } else {
                    DispatchedAfter::None
                });
            }
            let Some(token) = page.next_page_token.filter(|token| !token.is_empty()) else {
                return Ok(DispatchedAfter::None);
            };
            body.insert("pageToken".into(), Value::String(token));
        }
        Ok(DispatchedAfter::Unknown)
    }
}

/// The terms both reads share: the `dispatch` lines the Cloud Run service `service` wrote to
/// stdout. A principal with `roles/logging.logWriter` in the project (the postgres-micro VM's
/// account, for one) can still write entries that match: callers print only zcd's own texts.
fn dispatch_filter(service: &ServiceName) -> Result<String, PortError> {
    // The values are spliced into a filter expression: only plain IDs are allowed (a project ID
    // is checked when it is parsed, and again here).
    let project = path_segment("project", service.project.as_str())?;
    let name = path_segment("Cloud Run service", &service.service)?;
    let region = path_segment("region", &service.region)?;
    Ok(format!(
        "logName = \"projects/{project}/logs/run.googleapis.com%2Fstdout\" AND resource.type = \
         \"cloud_run_revision\" AND resource.labels.project_id = \"{project}\" AND \
         resource.labels.service_name = \"{name}\" AND resource.labels.location = \"{region}\" \
         AND jsonPayload.action = \"dispatch\""
    ))
}

/// The filter of [`LoggingApi::dispatch_refusals`]: the refusals of the Cloud Run service
/// `service` at or after `since`.
pub fn refusals_filter(service: &ServiceName, since: SystemTime) -> Result<String, PortError> {
    Ok(format!(
        "{} AND jsonPayload.result = \"refused\" AND timestamp >= \"{}\"",
        dispatch_filter(service)?,
        Timestamp::from_system_time(since)
    ))
}

/// The filter of [`LoggingApi::dispatched_after`]: the accepted rebuilds of `app` in the second of
/// `after` or later (the adapter keeps only those strictly after it).
pub fn accepted_filter(
    service: &ServiceName,
    app: &str,
    after: SystemTime,
) -> Result<String, PortError> {
    let app = path_segment("app", app)?;
    Ok(format!(
        "{} AND jsonPayload.result = \"dispatched\" AND jsonPayload.app = \"{app}\" AND \
         timestamp >= \"{}\"",
        dispatch_filter(service)?,
        Timestamp::from_system_time(after)
    ))
}

/// One entry as a [`DispatchRefusal`]; `None` for an entry that is none (no `jsonPayload`,
/// another result, no readable timestamp).
fn dispatch_refusal(entry: &WireEntry) -> Option<DispatchRefusal> {
    let payload = entry.json_payload.as_ref()?;
    if payload.get("result")?.as_str()? != "refused" {
        return None;
    }
    let text = |key: &str| payload.get(key)?.as_str().map(str::to_owned);
    // A Struct number is a double on the wire: `401` or `401.0`.
    let http_status = payload.get("http_status").and_then(|value| {
        value
            .as_u64()
            .or_else(|| {
                value
                    .as_f64()
                    .filter(|f| f.fract() == 0.0 && *f >= 0.0)
                    .map(|f| f as u64)
            })
            .and_then(|status| u16::try_from(status).ok())
    });
    Some(DispatchRefusal {
        at: timestamp_from_wire(entry.timestamp.as_deref()?).ok()?,
        app: text("app"),
        repo: text("repo"),
        reason: text("reason"),
        http_status,
    })
}

/// The time of an entry that logs an accepted rebuild of `app`; `None` for any other entry.
fn accepted_at(entry: &WireEntry, app: &str) -> Option<SystemTime> {
    let payload = entry.json_payload.as_ref()?;
    let field = |key: &str| payload.get(key).and_then(Value::as_str);
    if field("result") != Some("dispatched") || field("app") != Some(app) {
        return None;
    }
    timestamp_from_wire(entry.timestamp.as_deref()?).ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntriesPage {
    #[serde(default)]
    entries: Vec<WireEntry>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireEntry {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    json_payload: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBucket {
    /// proto3 omits 0; the API itself never stores less than 1.
    #[serde(default)]
    retention_days: u32,
    #[serde(default)]
    locked: bool,
}

impl From<WireBucket> for LogBucket {
    fn from(wire: WireBucket) -> Self {
        LogBucket {
            retention_days: wire.retention_days,
            locked: wire.locked,
        }
    }
}
