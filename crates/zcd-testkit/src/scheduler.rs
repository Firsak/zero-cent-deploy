//! In-memory [`SchedulerApi`] (Cloud Scheduler) and [`GitHubApi`] fakes.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    DispatchTokenCheck, GitHubApi, JobName, JobState, PortError, ProjectId, SchedulerApi,
    SchedulerJob, SchedulerJobSpec, SecretValue,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerCall {
    ListJobs {
        project: ProjectId,
        location: String,
    },
    ListAllJobs(ProjectId),
    GetJob(JobName),
    CreateJob {
        name: JobName,
        spec: SchedulerJobSpec,
    },
    UpdateJob {
        name: JobName,
        spec: SchedulerJobSpec,
    },
    DeleteJob(JobName),
    PauseJob(JobName),
    ResumeJob(JobName),
}

/// In-memory Cloud Scheduler. Created jobs are `ENABLED`; an update keeps the state.
#[derive(Default)]
pub struct FakeScheduler {
    jobs: Mutex<BTreeMap<JobName, SchedulerJob>>,
    recorder: Recorder<SchedulerCall>,
}

recording_api!(FakeScheduler, SchedulerCall);

fn job_missing(name: &JobName) -> PortError {
    PortError::NotFound {
        resource: name.path(),
    }
}

/// Cloud Scheduler stores a URL without a path with a trailing `/` (`https://host` comes back
/// as `https://host/`, seen live); the OIDC audience is kept as sent.
fn stored_uri(uri: &str) -> String {
    match uri.strip_prefix("https://") {
        Some(rest) if !rest.contains(['/', '?', '#']) => format!("{uri}/"),
        _ => uri.to_owned(),
    }
}

fn job_from_spec(name: &JobName, spec: &SchedulerJobSpec, state: JobState) -> SchedulerJob {
    let mut http = spec.http.clone();
    http.uri = stored_uri(&http.uri);
    SchedulerJob {
        name: name.clone(),
        description: spec.description.clone(),
        schedule: spec.schedule.clone(),
        time_zone: spec.time_zone.clone(),
        http: Some(http),
        retry: Some(spec.retry),
        attempt_deadline: Some(spec.attempt_deadline),
        state,
    }
}

impl FakeScheduler {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds or replaces a job (no call recorded).
    pub fn insert_job(&self, job: SchedulerJob) {
        lock(&self.jobs).insert(job.name.clone(), job);
    }

    /// The job as stored, if any.
    pub fn job(&self, name: &JobName) -> Option<SchedulerJob> {
        lock(&self.jobs).get(name).cloned()
    }

    /// Every stored job, by name.
    pub fn jobs(&self) -> Vec<SchedulerJob> {
        lock(&self.jobs).values().cloned().collect()
    }
}

#[async_trait]
impl SchedulerApi for FakeScheduler {
    async fn list_jobs(
        &self,
        project: &ProjectId,
        location: &str,
    ) -> Result<Vec<SchedulerJob>, PortError> {
        self.recorder.enter(SchedulerCall::ListJobs {
            project: project.clone(),
            location: location.to_owned(),
        })?;
        Ok(lock(&self.jobs)
            .values()
            .filter(|job| &job.name.project == project && job.name.location == location)
            .cloned()
            .collect())
    }

    async fn list_all_jobs(&self, project: &ProjectId) -> Result<Vec<SchedulerJob>, PortError> {
        self.recorder
            .enter(SchedulerCall::ListAllJobs(project.clone()))?;
        Ok(lock(&self.jobs)
            .values()
            .filter(|job| &job.name.project == project)
            .cloned()
            .collect())
    }

    async fn get_job(&self, name: &JobName) -> Result<Option<SchedulerJob>, PortError> {
        self.recorder.enter(SchedulerCall::GetJob(name.clone()))?;
        Ok(self.job(name))
    }

    async fn create_job(
        &self,
        name: &JobName,
        spec: &SchedulerJobSpec,
    ) -> Result<SchedulerJob, PortError> {
        self.recorder.enter(SchedulerCall::CreateJob {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        let mut jobs = lock(&self.jobs);
        if jobs.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: name.path(),
            });
        }
        let job = job_from_spec(name, spec, JobState::Enabled);
        jobs.insert(name.clone(), job.clone());
        Ok(job)
    }

    async fn update_job(
        &self,
        name: &JobName,
        spec: &SchedulerJobSpec,
    ) -> Result<SchedulerJob, PortError> {
        self.recorder.enter(SchedulerCall::UpdateJob {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        let mut jobs = lock(&self.jobs);
        let existing = jobs.get(name).ok_or_else(|| job_missing(name))?;
        // A successful update ends UPDATE_FAILED; a paused job stays paused.
        let state = match existing.state {
            JobState::UpdateFailed => JobState::Enabled,
            other => other,
        };
        let job = job_from_spec(name, spec, state);
        jobs.insert(name.clone(), job.clone());
        Ok(job)
    }

    async fn delete_job(&self, name: &JobName) -> Result<(), PortError> {
        self.recorder
            .enter(SchedulerCall::DeleteJob(name.clone()))?;
        lock(&self.jobs)
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| job_missing(name))
    }

    async fn pause_job(&self, name: &JobName) -> Result<SchedulerJob, PortError> {
        self.recorder.enter(SchedulerCall::PauseJob(name.clone()))?;
        set_state(&self.jobs, name, JobState::Paused)
    }

    async fn resume_job(&self, name: &JobName) -> Result<SchedulerJob, PortError> {
        self.recorder
            .enter(SchedulerCall::ResumeJob(name.clone()))?;
        set_state(&self.jobs, name, JobState::Enabled)
    }
}

/// Pause and resume: the job keeps its settings, only its state changes.
fn set_state(
    jobs: &Mutex<BTreeMap<JobName, SchedulerJob>>,
    name: &JobName,
    state: JobState,
) -> Result<SchedulerJob, PortError> {
    let mut jobs = lock(jobs);
    let job = jobs.get_mut(name).ok_or_else(|| job_missing(name))?;
    job.state = state;
    Ok(job.clone())
}

/// A call to [`FakeGitHub`]. The token is kept as a [`SecretValue`] (redacted `Debug`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubCall {
    CheckDispatchToken {
        token: SecretValue,
        slug: String,
        workflow: String,
    },
}

/// [`GitHubApi`] with one scripted answer for every check (a 200 for the repository and the
/// workflow, no expiry, no OAuth scopes and one visible repository, by default).
pub struct FakeGitHub {
    answer: Mutex<Result<DispatchTokenCheck, PortError>>,
    recorder: Recorder<GitHubCall>,
}

recording_api!(FakeGitHub, GitHubCall);

impl FakeGitHub {
    /// A GitHub that accepts any token for `full_name`.
    pub fn accepting(full_name: &str) -> Self {
        Self {
            answer: Mutex::new(Ok(DispatchTokenCheck {
                full_name: full_name.to_owned(),
                expires: None,
                workflow: zcd_core::ports::WorkflowPresence::Found,
                oauth_scopes: None,
                other_private_repositories: Some(0),
            })),
            recorder: Recorder::default(),
        }
    }

    /// Replaces the answer of every later check.
    pub fn answer(&self, answer: Result<DispatchTokenCheck, PortError>) {
        *lock(&self.answer) = answer;
    }
}

#[async_trait]
impl GitHubApi for FakeGitHub {
    async fn check_dispatch_token(
        &self,
        token: &SecretValue,
        slug: &str,
        workflow: &str,
    ) -> Result<DispatchTokenCheck, PortError> {
        self.recorder.enter(GitHubCall::CheckDispatchToken {
            token: token.clone(),
            slug: slug.to_owned(),
            workflow: workflow.to_owned(),
        })?;
        lock(&self.answer).clone()
    }
}
