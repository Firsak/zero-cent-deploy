//! [`SchedulerApi`] over the Cloud Scheduler API `v1` (REST, `projects.locations.jobs`).
//!
//! * `GET v1/projects/{p}/locations/{l}/jobs` (paginated, `pageSize` ≤ 500);
//! * every location: `GET v1/projects/{p}/locations` (the standard locations listing,
//!   paginated), then the jobs of each location, at most [`LOCATION_CONCURRENCY`] at a time.
//!   The reference documents no `locations/-` wildcard for jobs, so zcd does not rely on one;
//! * `GET`/`DELETE v1/projects/{p}/locations/{l}/jobs/{j}`;
//! * `POST v1/projects/{p}/locations/{l}/jobs` with the full job (client-chosen name: a repeat
//!   gets ALREADY_EXISTS, so the HTTP client's no-retry rule for POST loses nothing);
//! * `PATCH v1/{name}?updateMask=description,schedule,timeZone,httpTarget,retryConfig,
//!   attemptDeadline`: every field zcd writes, never `state`;
//! * `POST v1/{name}:pause` and `POST v1/{name}:resume` with an empty body (a job paused while
//!   an app moves to another project, resumed when the move's CI is pushed).
//!
//! The request body of an HTTP target is base64 on the wire. Durations are protobuf durations
//! (`"60s"`); fields left out (proto3 JSON drops zero values) read as zero. Only HTTP targets
//! are modelled: a job with a Pub/Sub or App Engine target is listed with `http: None`.
//!
//! Shapes follow the REST reference; none was recorded live yet (assumed).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use zcd_core::ports::{
    HttpJobTarget, JobName, JobRetry, JobState, PortError, ProjectId, SchedulerApi, SchedulerJob,
    SchedulerJobSpec,
};

use crate::http::{GcpClient, api_url, encoded_segment};
use crate::wire::{
    base64_decode, base64_encode, duration_from_wire, duration_to_wire, unsupported,
};

/// Fields [`SchedulerApi::update_job`] replaces.
pub const UPDATE_MASK: &str =
    "description,schedule,timeZone,httpTarget,retryConfig,attemptDeadline";
/// Jobs per listing page (the API's maximum).
const PAGE_SIZE: &str = "500";
/// Locations listed at the same time by [`SchedulerApi::list_all_jobs`].
pub const LOCATION_CONCURRENCY: usize = 8;

/// Cloud Scheduler API v1 adapter.
pub struct SchedulerRest {
    client: Arc<GcpClient>,
}

impl SchedulerRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().scheduler, "v1/")?,
            relative,
        )
    }

    /// Every Cloud Scheduler location of the project (`locationId`s, sorted).
    async fn list_locations(&self, project: &ProjectId) -> Result<Vec<String>, PortError> {
        let url = self.url(&format!("projects/{project}/locations"))?;
        let mut locations = Vec::new();
        self.client
            .get_all_pages(url, |page: LocationsPage| {
                for location in page.locations {
                    locations.push(location_id(&location.location_id)?.to_owned());
                }
                Ok(page.next_page_token)
            })
            .await?;
        locations.sort();
        locations.dedup();
        Ok(locations)
    }

    fn parent_url(&self, project: &ProjectId, location: &str) -> Result<Url, PortError> {
        self.url(&format!(
            "projects/{project}/locations/{}/jobs",
            location_id(location)?
        ))
    }

    fn job_url(&self, name: &JobName) -> Result<Url, PortError> {
        self.url(&format!(
            "projects/{}/locations/{}/jobs/{}",
            name.project,
            location_id(&name.location)?,
            job_id(&name.job)?
        ))
    }
}

#[async_trait]
impl SchedulerApi for SchedulerRest {
    async fn list_jobs(
        &self,
        project: &ProjectId,
        location: &str,
    ) -> Result<Vec<SchedulerJob>, PortError> {
        let mut url = self.parent_url(project, location)?;
        url.query_pairs_mut().append_pair("pageSize", PAGE_SIZE);
        let mut jobs = Vec::new();
        self.client
            .get_all_pages(url, |page: JobsPage| {
                for wire in page.jobs {
                    jobs.push(job_from_wire(project, Some(location), wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(jobs)
    }

    async fn list_all_jobs(&self, project: &ProjectId) -> Result<Vec<SchedulerJob>, PortError> {
        let locations = self.list_locations(project).await?;
        let limit = Arc::new(Semaphore::new(LOCATION_CONCURRENCY));
        let mut tasks = JoinSet::new();
        for location in locations {
            let adapter = Self::new(self.client.clone());
            let project = project.clone();
            let limit = limit.clone();
            tasks.spawn(async move {
                let _permit = limit
                    .acquire_owned()
                    .await
                    .map_err(|_| PortError::Unavailable {
                        message: "the Cloud Scheduler listing was cancelled".to_owned(),
                    })?;
                adapter.list_jobs(&project, &location).await
            });
        }
        let mut jobs = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            let listed = joined.map_err(|err| PortError::Unavailable {
                message: format!("listing Cloud Scheduler jobs failed: {err}"),
            })?;
            // The first failure ends the listing; the other tasks are aborted with the set.
            jobs.extend(listed?);
        }
        jobs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(jobs)
    }

    async fn get_job(&self, name: &JobName) -> Result<Option<SchedulerJob>, PortError> {
        let wire: Option<WireJob> = self.client.get_optional(self.job_url(name)?).await?;
        wire.map(|wire| checked(name, wire)).transpose()
    }

    async fn create_job(
        &self,
        name: &JobName,
        spec: &SchedulerJobSpec,
    ) -> Result<SchedulerJob, PortError> {
        let url = self.parent_url(&name.project, &name.location)?;
        let wire: WireJob = self.client.post(url, &job_to_wire(name, spec)?).await?;
        checked(name, wire)
    }

    async fn update_job(
        &self,
        name: &JobName,
        spec: &SchedulerJobSpec,
    ) -> Result<SchedulerJob, PortError> {
        let mut url = self.job_url(name)?;
        url.query_pairs_mut().append_pair("updateMask", UPDATE_MASK);
        let wire: WireJob = self.client.patch(url, &job_to_wire(name, spec)?).await?;
        checked(name, wire)
    }

    async fn delete_job(&self, name: &JobName) -> Result<(), PortError> {
        let _: Value = self.client.delete(self.job_url(name)?).await?;
        Ok(())
    }

    async fn pause_job(&self, name: &JobName) -> Result<SchedulerJob, PortError> {
        self.state_call(name, "pause").await
    }

    async fn resume_job(&self, name: &JobName) -> Result<SchedulerJob, PortError> {
        self.state_call(name, "resume").await
    }
}

impl SchedulerRest {
    /// `POST v1/{name}:<verb>` with an empty body; the answer is the job.
    async fn state_call(&self, name: &JobName, verb: &str) -> Result<SchedulerJob, PortError> {
        let job = self.job_url(name)?;
        let url =
            Url::parse(&format!("{job}:{verb}")).map_err(|err| PortError::InvalidArgument {
                message: format!("bad Cloud Scheduler URL: {err}"),
            })?;
        let wire: WireJob = self.client.post(url, &serde_json::json!({})).await?;
        checked(name, wire)
    }
}

/// Job IDs: 1–500 letters, digits, `-` and `_`.
fn job_id(id: &str) -> Result<String, PortError> {
    let valid = (1..=500).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a Cloud Scheduler job ID"),
        });
    }
    encoded_segment("job ID", id, b"")
}

/// Locations: region names such as `us-central1`.
fn location_id(location: &str) -> Result<&str, PortError> {
    let valid = !location.is_empty()
        && location
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid {
        Ok(location)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{location}` is not a Cloud Scheduler location"),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocationsPage {
    #[serde(default)]
    locations: Vec<WireLocation>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireLocation {
    location_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobsPage {
    #[serde(default)]
    jobs: Vec<WireJob>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireJob {
    /// `projects/<project>/locations/<location>/jobs/<job>`.
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(default)]
    schedule: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    time_zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http_target: Option<WireHttpTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_config: Option<WireRetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt_deadline: Option<String>,
    /// Output only.
    #[serde(default, skip_serializing)]
    state: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireHttpTarget {
    uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http_method: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oidc_token: Option<WireOidc>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireOidc {
    #[serde(default)]
    service_account_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audience: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRetry {
    #[serde(default)]
    retry_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_retry_duration: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_backoff_duration: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_backoff_duration: Option<String>,
    #[serde(default)]
    max_doublings: u32,
}

fn job_to_wire(name: &JobName, spec: &SchedulerJobSpec) -> Result<WireJob, PortError> {
    job_id(&name.job)?;
    location_id(&name.location)?;
    let http = &spec.http;
    let oidc = http.oidc_service_account.as_ref().map(|email| WireOidc {
        service_account_email: email.clone(),
        audience: http.oidc_audience.clone(),
    });
    let retry = spec.retry;
    Ok(WireJob {
        name: name.path(),
        description: spec.description.clone(),
        schedule: spec.schedule.clone(),
        time_zone: spec.time_zone.clone(),
        http_target: Some(WireHttpTarget {
            uri: http.uri.clone(),
            http_method: Some(http.method.clone()),
            headers: http.headers.clone(),
            body: (!http.body.is_empty()).then(|| base64_encode(&http.body)),
            oidc_token: oidc,
        }),
        retry_config: Some(WireRetry {
            retry_count: retry.retry_count,
            max_retry_duration: Some(duration_to_wire(retry.max_retry_duration)),
            min_backoff_duration: Some(duration_to_wire(retry.min_backoff)),
            max_backoff_duration: Some(duration_to_wire(retry.max_backoff)),
            max_doublings: retry.max_doublings,
        }),
        attempt_deadline: Some(duration_to_wire(spec.attempt_deadline)),
        state: None,
    })
}

/// A job read back for `name`: anything else is refused.
fn checked(name: &JobName, wire: WireJob) -> Result<SchedulerJob, PortError> {
    let job = job_from_wire(&name.project, Some(&name.location), wire)?;
    if job.name.job != name.job {
        return Err(unsupported(format!(
            "asked for job {}, Cloud Scheduler answered {}",
            name.job, job.name.job
        )));
    }
    Ok(job)
}

fn optional_duration(text: Option<&str>) -> Result<Duration, PortError> {
    text.map_or(Ok(Duration::ZERO), duration_from_wire)
}

fn job_from_wire(
    project: &ProjectId,
    location: Option<&str>,
    wire: WireJob,
) -> Result<SchedulerJob, PortError> {
    let (found_location, job) = match wire.name.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", _, "locations", found, "jobs", job] if !job.is_empty() => {
            ((*found).to_owned(), (*job).to_owned())
        }
        _ => return Err(unsupported(format!("`{}` is not a job name", wire.name))),
    };
    if location.is_some_and(|wanted| wanted != found_location) {
        return Err(unsupported(format!(
            "job {} is in {found_location}, not in the listed location",
            wire.name
        )));
    }
    let http = wire
        .http_target
        .map(|target| -> Result<HttpJobTarget, PortError> {
            let body = target
                .body
                .as_deref()
                .map(base64_decode)
                .transpose()?
                .unwrap_or_default();
            let (oidc_service_account, oidc_audience) = match target.oidc_token {
                Some(oidc) => (Some(oidc.service_account_email), oidc.audience),
                None => (None, None),
            };
            Ok(HttpJobTarget {
                uri: target.uri,
                // The API's default method.
                method: target.http_method.unwrap_or_else(|| "POST".to_owned()),
                headers: target.headers,
                body,
                oidc_service_account,
                oidc_audience,
            })
        })
        .transpose()?;
    let retry = wire
        .retry_config
        .map(|retry| -> Result<JobRetry, PortError> {
            Ok(JobRetry {
                retry_count: retry.retry_count,
                max_retry_duration: optional_duration(retry.max_retry_duration.as_deref())?,
                min_backoff: optional_duration(retry.min_backoff_duration.as_deref())?,
                max_backoff: optional_duration(retry.max_backoff_duration.as_deref())?,
                max_doublings: retry.max_doublings,
            })
        })
        .transpose()?;
    let attempt_deadline = wire
        .attempt_deadline
        .as_deref()
        .map(duration_from_wire)
        .transpose()?;
    let state = match wire.state.as_deref() {
        Some("ENABLED") => JobState::Enabled,
        Some("PAUSED") => JobState::Paused,
        Some("DISABLED") => JobState::Disabled,
        Some("UPDATE_FAILED") => JobState::UpdateFailed,
        _ => JobState::Unspecified,
    };
    Ok(SchedulerJob {
        name: JobName {
            project: project.clone(),
            location: found_location,
            job,
        },
        description: wire.description,
        schedule: wire.schedule,
        time_zone: wire.time_zone,
        http,
        retry,
        attempt_deadline,
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_checked_before_they_reach_a_path() {
        assert_eq!(job_id("zcd-blog-1"), Ok("zcd-blog-1".into()));
        assert!(job_id(&"a".repeat(500)).is_ok());
        for bad in ["", "a/b", "a b", "a.b", &"a".repeat(501)] {
            assert!(job_id(bad).is_err(), "{bad:?}");
        }
        assert_eq!(location_id("us-central1"), Ok("us-central1"));
        for bad in ["", "US", "us/central1", "us central1"] {
            assert!(location_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn foreign_names_fail_closed() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let wire = |name: &str| WireJob {
            name: name.into(),
            description: String::new(),
            schedule: "* * * * *".into(),
            time_zone: String::new(),
            http_target: None,
            retry_config: None,
            attempt_deadline: None,
            state: None,
        };
        assert!(job_from_wire(&project, Some("us-central1"), wire("jobs/x")).is_err());
        assert!(
            job_from_wire(
                &project,
                Some("us-central1"),
                wire("projects/p/locations/europe-west1/jobs/x")
            )
            .is_err()
        );
        let job = job_from_wire(
            &project,
            Some("us-central1"),
            wire("projects/123/locations/us-central1/jobs/x"),
        )
        .expect("job");
        assert_eq!(job.name.job, "x");
        assert_eq!(job.state, JobState::Unspecified);
        assert!(job.http.is_none() && job.retry.is_none());
    }
}
