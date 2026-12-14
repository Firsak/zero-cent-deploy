//! In-memory [`RunJobsApi`] with scripted executions.
//!
//! A test says how each execution of a job ends with [`FakeRunJobs::script`]: the closure gets
//! the 1-based number of the execution of that job and returns its outcome, or a
//! [`ScriptedExecution`] with log lines and a number of polls it stays `Running`. Without a
//! script every execution succeeds with an empty log at the first poll.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use zcd_core::ports::{
    EnvVar, ExecutionName, ExecutionOutcome, JobSpec, PortError, RunJobName, RunJobsApi,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeRunJobs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunJobsCall {
    UpsertJob {
        name: RunJobName,
        spec: Box<JobSpec>,
    },
    RunJob {
        name: RunJobName,
        env_overrides: Vec<EnvVar>,
    },
    GetExecution(ExecutionName),
    ExecutionLog(ExecutionName),
    CancelExecution(ExecutionName),
    DeleteJob(RunJobName),
}

/// How one scripted execution goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptedExecution {
    /// The outcome once it stops running.
    pub outcome: ExecutionOutcome,
    /// Its log lines, oldest first.
    pub log: Vec<String>,
    /// `get_execution` calls that answer `Running` first.
    pub running_polls: u32,
}

impl ScriptedExecution {
    /// Ends with `outcome` at the first poll, without log lines.
    pub fn ends(outcome: ExecutionOutcome) -> Self {
        Self {
            outcome,
            log: Vec::new(),
            running_polls: 0,
        }
    }

    /// With these log lines.
    pub fn with_log(mut self, lines: &[&str]) -> Self {
        self.log = lines.iter().map(|line| (*line).to_owned()).collect();
        self
    }

    /// Answers `Running` to the first `polls` reads.
    pub fn running_for(mut self, polls: u32) -> Self {
        self.running_polls = polls;
        self
    }
}

impl From<ExecutionOutcome> for ScriptedExecution {
    fn from(outcome: ExecutionOutcome) -> Self {
        Self::ends(outcome)
    }
}

/// One started execution, as the fake keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedExecution {
    pub name: ExecutionName,
    pub job: RunJobName,
    /// 1-based number of this execution of the job.
    pub number: u32,
    /// The job's template when the execution started.
    pub spec: JobSpec,
    pub env_overrides: Vec<EnvVar>,
    scripted: ScriptedExecution,
    polls: u32,
}

type Script = Arc<dyn Fn(u32) -> ScriptedExecution + Send + Sync>;

#[derive(Default)]
struct State {
    jobs: BTreeMap<RunJobName, JobSpec>,
    /// Executions started per job; a deleted job's executions go with it, and a recreated job
    /// counts from 1 again.
    counts: BTreeMap<RunJobName, u32>,
    executions: BTreeMap<ExecutionName, StartedExecution>,
    scripts: BTreeMap<RunJobName, Script>,
    default_script: Option<Script>,
}

/// In-memory Cloud Run jobs of every project.
#[derive(Default)]
pub struct FakeRunJobs {
    state: Mutex<State>,
    recorder: Recorder<RunJobsCall>,
}

recording_api!(FakeRunJobs, RunJobsCall);

fn job_path(name: &RunJobName) -> String {
    format!(
        "projects/{}/locations/{}/jobs/{}",
        name.project, name.region, name.job
    )
}

impl FakeRunJobs {
    /// No jobs.
    pub fn new() -> Self {
        Self::default()
    }

    /// Scripts every execution of every job without a script of its own.
    pub fn script<R: Into<ScriptedExecution>>(
        &self,
        script: impl Fn(u32) -> R + Send + Sync + 'static,
    ) {
        lock(&self.state).default_script = Some(Arc::new(move |n| script(n).into()));
    }

    /// Scripts the executions of one job.
    pub fn script_job<R: Into<ScriptedExecution>>(
        &self,
        job: &RunJobName,
        script: impl Fn(u32) -> R + Send + Sync + 'static,
    ) {
        lock(&self.state)
            .scripts
            .insert(job.clone(), Arc::new(move |n| script(n).into()));
    }

    /// The stored template of a job (no call recorded).
    pub fn job(&self, name: &RunJobName) -> Option<JobSpec> {
        lock(&self.state).jobs.get(name).cloned()
    }

    /// Every execution started and not deleted, in name order.
    pub fn executions(&self) -> Vec<StartedExecution> {
        lock(&self.state).executions.values().cloned().collect()
    }
}

#[async_trait]
impl RunJobsApi for FakeRunJobs {
    async fn upsert_job(&self, name: &RunJobName, spec: &JobSpec) -> Result<(), PortError> {
        self.recorder.enter(RunJobsCall::UpsertJob {
            name: name.clone(),
            spec: Box::new(spec.clone()),
        })?;
        lock(&self.state).jobs.insert(name.clone(), spec.clone());
        Ok(())
    }

    async fn run_job(
        &self,
        name: &RunJobName,
        env_overrides: &[EnvVar],
    ) -> Result<ExecutionName, PortError> {
        self.recorder.enter(RunJobsCall::RunJob {
            name: name.clone(),
            env_overrides: env_overrides.to_vec(),
        })?;
        let mut state = lock(&self.state);
        let spec = state
            .jobs
            .get(name)
            .cloned()
            .ok_or_else(|| PortError::NotFound {
                resource: job_path(name),
            })?;
        let number = {
            let count = state.counts.entry(name.clone()).or_default();
            *count += 1;
            *count
        };
        let script = state
            .scripts
            .get(name)
            .or(state.default_script.as_ref())
            .cloned();
        let scripted = script.map_or_else(
            || ScriptedExecution::ends(ExecutionOutcome::Succeeded),
            |script| script(number),
        );
        let execution = ExecutionName(format!(
            "{}/executions/{}-{number:05}",
            job_path(name),
            name.job
        ));
        state.executions.insert(
            execution.clone(),
            StartedExecution {
                name: execution.clone(),
                job: name.clone(),
                number,
                spec,
                env_overrides: env_overrides.to_vec(),
                scripted,
                polls: 0,
            },
        );
        Ok(execution)
    }

    async fn get_execution(&self, name: &ExecutionName) -> Result<ExecutionOutcome, PortError> {
        self.recorder
            .enter(RunJobsCall::GetExecution(name.clone()))?;
        let mut state = lock(&self.state);
        let execution = state
            .executions
            .get_mut(name)
            .ok_or_else(|| PortError::NotFound {
                resource: name.0.clone(),
            })?;
        execution.polls += 1;
        Ok(if execution.polls <= execution.scripted.running_polls {
            ExecutionOutcome::Running
        } else {
            execution.scripted.outcome.clone()
        })
    }

    async fn execution_log(&self, name: &ExecutionName) -> Result<Vec<String>, PortError> {
        self.recorder
            .enter(RunJobsCall::ExecutionLog(name.clone()))?;
        lock(&self.state)
            .executions
            .get(name)
            .map(|execution| execution.scripted.log.clone())
            .ok_or_else(|| PortError::NotFound {
                resource: name.0.clone(),
            })
    }

    async fn cancel_execution(&self, name: &ExecutionName) -> Result<(), PortError> {
        self.recorder
            .enter(RunJobsCall::CancelExecution(name.clone()))?;
        let mut state = lock(&self.state);
        let execution = state
            .executions
            .get_mut(name)
            .ok_or_else(|| PortError::NotFound {
                resource: name.0.clone(),
            })?;
        // Still running: it stops at once; one that ended stays as it ended.
        if execution.polls < execution.scripted.running_polls {
            execution.scripted.running_polls = execution.polls;
            execution.scripted.outcome = ExecutionOutcome::Cancelled;
        }
        Ok(())
    }

    async fn delete_job(&self, name: &RunJobName) -> Result<(), PortError> {
        self.recorder.enter(RunJobsCall::DeleteJob(name.clone()))?;
        let mut state = lock(&self.state);
        if state.jobs.remove(name).is_none() {
            return Err(PortError::NotFound {
                resource: job_path(name),
            });
        }
        state
            .executions
            .retain(|_, execution| &execution.job != name);
        state.counts.remove(name);
        Ok(())
    }
}
