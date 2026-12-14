//! [`MonitoringApi`] over the Cloud Monitoring API `v3` (REST): `projects.timeSeries.list`.
//!
//! The kill-switch heartbeat is the number of
//! requests the service `zcd-killswitch` answered with a 2xx status in the last 26 h. One call:
//! * `filter`: `metric.type = "run.googleapis.com/request_count"`, `resource.type =
//!   "cloud_run_revision"`, the service name and its region, and (heartbeat only)
//!   `metric.labels.response_code_class = "2xx"` (the label and its values are in Google's
//!   published metrics list and SLO examples, checked 2026-11-14);
//! * `interval.startTime` / `interval.endTime`: the trailing window ending now;
//! * `aggregation`: `ALIGN_SUM` over one alignment period as long as the window, then
//!   `REDUCE_SUM` across revisions and response codes, so the answer is (at most) one series.
//!
//! The adapter sums every point of every returned series. An answer without `timeSeries` means
//! no request in the window (Monitoring omits empty series): 0. Alignment buckets are anchored
//! to the end time, so a point may reach a little before the window; for a heartbeat (zero or
//! not) that does not matter.
//!
//! Hosting egress (`audit`: 360 MiB free per day and project) is the same query over
//! [`HOSTING_SENT_BYTES_METRIC`], summed across every site and domain of the project. The metric
//! name is in Google's published metrics list (checked 2026-11-13); not yet queried live.
//!
//! Cloud Run free-tier use (the dashboard) is the same query once per meter over every
//! `cloud_run_revision` of the project: [`REQUEST_COUNT_METRIC`], [`CPU_ALLOCATION_METRIC`]
//! (vCPU-seconds) and [`MEMORY_ALLOCATION_METRIC`] (GiB-seconds). The two allocation metrics are
//! doubles; each point is rounded up. Their names are in Google's published metrics list
//! (checked 2026-11-13); not yet queried live.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use zcd_core::ks_state::Timestamp;
use zcd_core::ports::{FirestoreMeter, MonitoringApi, PortError, ProjectId, RunMeter, ServiceName};

use crate::http::{GcpClient, api_url, path_segment};
use crate::wire::opt_int64;

/// Metric of Cloud Run request counts (DELTA, INT64).
pub const REQUEST_COUNT_METRIC: &str = "run.googleapis.com/request_count";
/// Metric of the vCPU-seconds allocated to Cloud Run containers (DELTA, DOUBLE).
pub const CPU_ALLOCATION_METRIC: &str = "run.googleapis.com/container/cpu/allocation_time";
/// Metric of the GiB-seconds of memory allocated to Cloud Run containers (DELTA, DOUBLE).
pub const MEMORY_ALLOCATION_METRIC: &str = "run.googleapis.com/container/memory/allocation_time";
/// Metric of bytes Firebase Hosting sent (DELTA, INT64).
pub const HOSTING_SENT_BYTES_METRIC: &str =
    "firebasehosting.googleapis.com/network/sent_bytes_count";
/// Metrics of Firestore document reads, writes and deletes (DELTA, INT64).
pub const FIRESTORE_READ_METRIC: &str = "firestore.googleapis.com/document/read_count";
pub const FIRESTORE_WRITE_METRIC: &str = "firestore.googleapis.com/document/write_count";
pub const FIRESTORE_DELETE_METRIC: &str = "firestore.googleapis.com/document/delete_count";
/// Shortest alignment period Monitoring accepts.
const MIN_WINDOW: Duration = Duration::from_secs(60);

/// Cloud Monitoring API v3 adapter.
pub struct MonitoringRest {
    client: Arc<GcpClient>,
    /// Fixed "now" for contract tests; `None` reads the system clock.
    now: Option<SystemTime>,
}

impl MonitoringRest {
    /// Adapter over `client`, using the system clock for the end of the window.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client, now: None }
    }

    /// Uses `now` as the end of every window (contract tests pin the query).
    pub fn at(mut self, now: SystemTime) -> Self {
        self.now = Some(now);
        self
    }

    fn time_series_url(&self, project: &ProjectId) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().monitoring, "v3/")?,
            &format!("projects/{project}/timeSeries"),
        )
    }

    /// Sums every point of the series matching `filter` over the trailing `window`, aligned
    /// and reduced to (at most) one series.
    async fn sum(
        &self,
        project: &ProjectId,
        filter: &str,
        window: Duration,
    ) -> Result<u64, PortError> {
        if window < MIN_WINDOW || window.subsec_nanos() != 0 {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "a metric window must be whole seconds and at least 60 s, not {window:?}"
                ),
            });
        }
        let end = self.now.unwrap_or_else(SystemTime::now);
        let start = end
            .checked_sub(window)
            .ok_or_else(|| PortError::InvalidArgument {
                message: format!("window {window:?} reaches before the epoch"),
            })?;
        let mut url = self.time_series_url(project)?;
        url.query_pairs_mut()
            .append_pair("filter", filter)
            .append_pair(
                "interval.startTime",
                Timestamp::from_system_time(start).as_str(),
            )
            .append_pair(
                "interval.endTime",
                Timestamp::from_system_time(end).as_str(),
            )
            .append_pair(
                "aggregation.alignmentPeriod",
                &format!("{}s", window.as_secs()),
            )
            .append_pair("aggregation.perSeriesAligner", "ALIGN_SUM")
            .append_pair("aggregation.crossSeriesReducer", "REDUCE_SUM")
            .append_pair("view", "FULL");
        let mut total: u64 = 0;
        self.client
            .get_all_pages(url, |page: TimeSeriesPage| {
                for series in page.time_series {
                    for point in series.points {
                        total = total.saturating_add(point.value.count()?);
                    }
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(total)
    }
}

/// The `filter` of the Hosting egress query.
pub fn hosting_sent_bytes_filter() -> String {
    format!("metric.type = \"{HOSTING_SENT_BYTES_METRIC}\"")
}

/// The `filter` of a free-tier query: one meter of every Cloud Run revision of the project.
pub fn run_usage_filter(meter: RunMeter) -> String {
    let metric = match meter {
        RunMeter::Requests => REQUEST_COUNT_METRIC,
        RunMeter::VcpuSeconds => CPU_ALLOCATION_METRIC,
        RunMeter::GibSeconds => MEMORY_ALLOCATION_METRIC,
    };
    format!("metric.type = \"{metric}\" AND resource.type = \"cloud_run_revision\"")
}

/// The `filter` of a Firestore operations query: one kind, every database of the project.
pub fn firestore_ops_filter(meter: FirestoreMeter) -> String {
    let metric = match meter {
        FirestoreMeter::Reads => FIRESTORE_READ_METRIC,
        FirestoreMeter::Writes => FIRESTORE_WRITE_METRIC,
        FirestoreMeter::Deletes => FIRESTORE_DELETE_METRIC,
    };
    format!("metric.type = \"{metric}\"")
}

/// The `filter` of the heartbeat query: the requests of one Cloud Run service answered 2xx.
pub fn success_count_filter(service: &ServiceName) -> Result<String, PortError> {
    Ok(format!(
        "{} AND metric.labels.response_code_class = \"2xx\"",
        request_count_filter(service)?
    ))
}

/// The `filter` of a request-count query for one Cloud Run service.
pub fn request_count_filter(service: &ServiceName) -> Result<String, PortError> {
    // The values are spliced into a filter expression: only plain IDs are allowed.
    let name = path_segment("Cloud Run service", &service.service)?;
    let region = path_segment("region", &service.region)?;
    Ok(format!(
        "metric.type = \"{REQUEST_COUNT_METRIC}\" AND resource.type = \"cloud_run_revision\" \
         AND resource.labels.service_name = \"{name}\" AND resource.labels.location = \
         \"{region}\""
    ))
}

#[async_trait]
impl MonitoringApi for MonitoringRest {
    async fn run_request_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.sum(&service.project, &request_count_filter(service)?, window)
            .await
    }

    async fn run_success_count(
        &self,
        service: &ServiceName,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.sum(&service.project, &success_count_filter(service)?, window)
            .await
    }

    async fn hosting_sent_bytes(
        &self,
        project: &ProjectId,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.sum(project, &hosting_sent_bytes_filter(), window)
            .await
    }

    async fn run_usage(
        &self,
        project: &ProjectId,
        meter: RunMeter,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.sum(project, &run_usage_filter(meter), window).await
    }

    async fn firestore_ops(
        &self,
        project: &ProjectId,
        meter: FirestoreMeter,
        window: Duration,
    ) -> Result<u64, PortError> {
        self.sum(project, &firestore_ops_filter(meter), window)
            .await
    }
}

/// One page of `projects.timeSeries.list`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimeSeriesPage {
    #[serde(default)]
    time_series: Vec<WireSeries>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct WireSeries {
    #[serde(default)]
    points: Vec<WirePoint>,
}

#[derive(Deserialize)]
struct WirePoint {
    value: WireValue,
}

/// `TypedValue`: counts are `int64Value` (a string in proto3 JSON); a `doubleValue` is accepted
/// for safety, rounded up so that any traffic counts as a heartbeat.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireValue {
    #[serde(default, deserialize_with = "opt_int64")]
    int64_value: Option<i64>,
    #[serde(default)]
    double_value: Option<f64>,
}

impl WireValue {
    fn count(&self) -> Result<u64, PortError> {
        match (self.int64_value, self.double_value) {
            (Some(value), _) => u64::try_from(value).map_err(|_| PortError::Unsupported {
                message: format!("negative metric value {value}"),
            }),
            (None, Some(value)) if value.is_finite() && value >= 0.0 => {
                // `as` saturates for values beyond u64::MAX; counts never get there.
                Ok(value.ceil() as u64)
            }
            _ => Err(PortError::Unsupported {
                message: "a metric point has neither int64Value nor a valid doubleValue".to_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use zcd_core::ports::ProjectId;

    use super::*;

    #[test]
    fn filter_names_the_metric_service_and_region_and_refuses_injection() {
        let service = ServiceName {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            region: "us-central1".into(),
            service: "zcd-killswitch".into(),
        };
        assert_eq!(
            request_count_filter(&service).expect("filter"),
            "metric.type = \"run.googleapis.com/request_count\" AND resource.type = \
             \"cloud_run_revision\" AND resource.labels.service_name = \"zcd-killswitch\" AND \
             resource.labels.location = \"us-central1\""
        );
        assert_eq!(
            success_count_filter(&service).expect("filter"),
            "metric.type = \"run.googleapis.com/request_count\" AND resource.type = \
             \"cloud_run_revision\" AND resource.labels.service_name = \"zcd-killswitch\" AND \
             resource.labels.location = \"us-central1\" AND metric.labels.response_code_class = \
             \"2xx\""
        );
        let mut evil = service;
        evil.service = "x\" OR metric.type = \"y".into();
        assert!(request_count_filter(&evil).is_err());
        assert!(success_count_filter(&evil).is_err());
    }

    #[test]
    fn point_values_decode() {
        let int: WireValue =
            serde_json::from_str(r#"{"int64Value": "17"}"#).expect("int64 as string");
        assert_eq!(int.count().expect("count"), 17);
        let double: WireValue = serde_json::from_str(r#"{"doubleValue": 0.2}"#).expect("double");
        assert_eq!(double.count().expect("count"), 1);
        let empty: WireValue = serde_json::from_str("{}").expect("empty");
        assert!(empty.count().is_err());
        let negative: WireValue = serde_json::from_str(r#"{"int64Value": "-1"}"#).expect("neg");
        assert!(negative.count().is_err());
    }
}
