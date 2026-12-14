//! The step runner every stage of a move applies its plan with.
//!
//! A stage is an ordered list of steps with stable IDs ([`EngineStep`]). [`StepRunner`] runs
//! them in order and records each finished step in the progress object with a conditional
//! write, so an interrupted apply loses at most the step it was in:
//!
//! * a step already in [`Progress::done_steps`] is skipped, so a repeated plan of a finished
//!   stage has nothing to do and `--resume` continues with the first step not done;
//! * before a step that changes the old service, the kill switch of the zero-cost project is
//!   read again, and a tripped or untrustworthy state stops the stage (the step would otherwise
//!   change a service the kill switch closed);
//! * before an irreversible step (the one after which `--abort` is refused) its `-started` marker
//!   is recorded first: an apply interrupted inside the step then counts it as done for the abort
//!   gate ([`super::progress::abort_allowed`]) and still runs it again on `--resume`;
//! * a concurrent write to the progress object (412) re-reads it and records the step again on
//!   top of what the other writer left, without running the step a second time; a progress object
//!   of another move (an abort that finished meanwhile), an abort the other writer started, or a
//!   step after which an abort is refused stops the apply;
//! * before an irreversible step or one that changes the old service the progress object is read
//!   again, and the same changes by another zcd stop the apply before the step runs;
//! * before the paid project's state bucket exists there is nowhere to record steps: the runner
//!   keeps the progress in memory, and the stage's plan finds the steps done so far from the
//!   resources they made. The first write follows the step that creates the bucket.

use async_trait::async_trait;

use super::Stage;
use super::progress::{
    AbortRefusal, Progress, STEP_ABORT_STARTED, StageRefusal, StepId, abort_allowed, check_stage,
    corrupt, parse_progress, stage_done_id, started_id,
};
use crate::ks_guard::{MirrorSource, Verdict, check_human};
use crate::ks_state::Timestamp;
use crate::ports::{
    Generation, ObjectName, PortError, ProjectId, ProjectNumber, RunApi, StateStore,
    WritePrecondition,
};
use crate::reconcile::Clock;

/// How often a write that lost a race (412) is tried again on a fresh read.
const CAS_ATTEMPTS: usize = 5;

/// A step of a stage, as the runner sees it.
pub trait EngineStep: Send + Sync {
    /// The stable ID recorded in [`Progress::done_steps`].
    fn id(&self) -> StepId;
    /// The step changes the old service (a revision, labels, IAM): the kill switch of the
    /// zero-cost project is checked right before it.
    fn touches_old_service(&self) -> bool {
        false
    }
    /// After this step `--abort` is refused: its `-started` marker is recorded before it runs.
    fn irreversible(&self) -> bool {
        false
    }
    /// The step creates the paid project's state bucket: from then on progress is recorded.
    fn creates_state_bucket(&self) -> bool {
        false
    }
}

/// The kill switch of the zero-cost project, read right before a step that changes the old
/// service.
#[async_trait]
pub trait TripCheck: Send + Sync {
    /// [`Verdict::Clear`] when the step may go on.
    async fn verdict(&self) -> Verdict;
}

/// [`TripCheck`] of a zero-cost project: its state object, then the `zcd-ks-level` mirror on its
/// kill-switch service, as `zcd deploy` checks them.
pub struct OldProjectKillSwitch<'a> {
    pub objects: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
    pub project: &'a ProjectId,
    pub number: ProjectNumber,
}

#[async_trait]
impl TripCheck for OldProjectKillSwitch<'_> {
    async fn verdict(&self) -> Verdict {
        check_human(
            self.objects,
            MirrorSource::Service(self.run),
            self.project,
            self.number,
        )
        .await
    }
}

/// [`TripCheck`] of any project of a move, its mirror where the project keeps it
/// ([`MirrorSource::of`]): the paid project's labels or guard service, a zero-cost project's
/// kill-switch service. A downgrade changes the paid project's service as "the old service".
pub struct ProjectKillSwitch<'a> {
    pub objects: &'a dyn StateStore,
    pub mirror: MirrorSource<'a>,
    pub project: &'a ProjectId,
    pub number: ProjectNumber,
}

#[async_trait]
impl TripCheck for ProjectKillSwitch<'_> {
    async fn verdict(&self) -> Verdict {
        check_human(self.objects, self.mirror, self.project, self.number).await
    }
}

/// A change a step makes to the progress object besides being done (maintenance mode, the
/// copied digest). It may be applied again to a progress object read after a lost race, so it
/// must set values rather than add to them.
pub type ProgressUpdate = Box<dyn Fn(&mut Progress) + Send + Sync>;

/// What a step did.
pub struct StepDone {
    /// One line for the apply output.
    pub line: String,
    update: Option<ProgressUpdate>,
}

impl StepDone {
    /// Done, nothing to record besides the step.
    pub fn line(line: impl Into<String>) -> Self {
        Self {
            line: line.into(),
            update: None,
        }
    }

    /// Done, and `update` records what the step changed.
    pub fn with_update(mut self, update: impl Fn(&mut Progress) + Send + Sync + 'static) -> Self {
        self.update = Some(Box::new(update));
        self
    }
}

/// Does the work of one step.
#[async_trait]
pub trait StepExecutor<S: EngineStep>: Send {
    type Error: Send;
    /// Runs `step`. `progress` is what is recorded so far (read-only: changes go through
    /// [`StepDone::with_update`]). A step may run again after an interrupted apply, so it
    /// checks what already exists.
    async fn run(&mut self, step: &S, progress: &Progress) -> Result<StepDone, Self::Error>;
}

/// Why the runner stopped.
#[derive(Debug, thiserror::Error)]
pub enum EngineError<E> {
    /// The zero-cost project's kill switch is tripped or untrustworthy (exit 20/21): the step
    /// that would change the old service did not run.
    #[error("{verdict} (before step {step})")]
    Guard { step: StepId, verdict: Verdict },
    #[error(transparent)]
    Stage(StageRefusal),
    #[error(transparent)]
    Abort(AbortRefusal),
    /// A step failed; the steps before it are recorded.
    #[error("step {step}: {error}")]
    Step { step: StepId, error: E },
    /// Reading or writing the progress object failed.
    #[error(transparent)]
    Port(PortError),
    /// The progress object changed under this apply into one of another move, or kept changing.
    #[error(
        "gs://{}/{} was changed by another zcd while this apply ran; run the command again",
        at.bucket,
        at.object
    )]
    Concurrent { at: ObjectName },
    /// An irreversible step must be recorded before it runs, and the progress object cannot be
    /// written yet.
    #[error(
        "step {step} cannot run before the paid project's state bucket exists: its start must be \
         recorded first"
    )]
    Unrecorded { step: StepId },
}

impl<E> From<PortError> for EngineError<E> {
    fn from(err: PortError) -> Self {
        Self::Port(err)
    }
}

impl<E> EngineError<E> {
    /// Exit code: 20/21 for a kill-switch refusal, else 1.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Guard { verdict, .. } => verdict.exit_code().unwrap_or(1),
            _ => 1,
        }
    }
}

/// The steps of `steps` that are not done in `progress`, in order: what a plan, or the plan of
/// `--resume`, still has to do. Empty: the repeated plan has 0 changes.
pub fn remaining<'s, S: EngineStep>(progress: &Progress, steps: &'s [S]) -> Vec<&'s S> {
    steps
        .iter()
        .filter(|step| !progress.is_done(step.id().as_str()))
        .collect()
}

/// Runs the steps of a stage and records them in the progress object.
pub struct StepRunner<'a> {
    objects: &'a dyn StateStore,
    at: ObjectName,
    old_project: &'a dyn TripCheck,
    clock: &'a dyn Clock,
    progress: Progress,
    /// The generation read or last written; `None` while the object does not exist.
    generation: Option<Generation>,
    /// The progress object can be written: it exists, or the step that creates the bucket ran.
    writable: bool,
    lines: Vec<String>,
}

impl<'a> StepRunner<'a> {
    /// Reads the progress object at `at`. Without one, `observed` is the progress: a new move,
    /// or what the plan found done from the resources (the bucket may not exist yet). A recorded
    /// move in the other direction starts over ([`Progress::begin_move`], redirects kept). A
    /// recorded object about another app or other projects fails closed.
    pub async fn open(
        objects: &'a dyn StateStore,
        at: ObjectName,
        old_project: &'a dyn TripCheck,
        clock: &'a dyn Clock,
        observed: Progress,
    ) -> Result<Self, PortError> {
        let (progress, generation) = match objects.read(&at).await? {
            None => (observed, None),
            Some(stored) => {
                let mut progress = parse_progress(&at, &stored.bytes)?;
                if progress.app != observed.app
                    || progress.from_project != observed.from_project
                    || progress.to_project != observed.to_project
                {
                    return Err(corrupt(
                        &at,
                        &format!(
                            "it records app {} moving from {} to {}, this plan is for app {} \
                             from {} to {}",
                            progress.app,
                            progress.from_project,
                            progress.to_project,
                            observed.app,
                            observed.from_project,
                            observed.to_project
                        ),
                    ));
                }
                progress.begin_move(
                    observed.direction,
                    observed.billing,
                    Timestamp::from_system_time(clock.now()),
                );
                (progress, Some(stored.generation))
            }
        };
        Ok(Self {
            objects,
            at,
            old_project,
            clock,
            writable: generation.is_some(),
            progress,
            generation,
            lines: Vec::new(),
        })
    }

    /// The progress as recorded (or kept in memory before the bucket exists).
    pub fn progress(&self) -> &Progress {
        &self.progress
    }

    /// One line per step this runner did.
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The paid project's state bucket already exists: record progress from the first step
    /// (a stage whose plan has no step that creates the bucket).
    pub fn recordable(&mut self) {
        self.writable = true;
    }

    /// Runs `ids` again even though they are recorded as done: a stage planned from the live
    /// resources (the `create` stage) lists a done step again when its resource changed since
    /// (a new ceiling, a budget edited by hand). Only the copy in memory changes; the steps are
    /// recorded again as they finish.
    pub fn forget<'i>(&mut self, ids: impl IntoIterator<Item = &'i StepId>) {
        let ids: Vec<&StepId> = ids.into_iter().collect();
        self.progress.done_steps.retain(|done| !ids.contains(&done));
    }

    /// Runs the steps of `stage` not done yet, in order, and records the stage as finished with
    /// its last step. Refused while an abort is under way or a stage before it is unfinished.
    pub async fn run_stage<S, X>(
        &mut self,
        stage: Stage,
        steps: &[S],
        executor: &mut X,
    ) -> Result<(), EngineError<X::Error>>
    where
        S: EngineStep,
        X: StepExecutor<S>,
    {
        check_stage(Some(&self.progress), self.progress.direction, stage)
            .map_err(EngineError::Stage)?;
        let finished = stage_done_id(stage);
        if steps
            .iter()
            .any(|step| step.creates_state_bucket() && self.progress.is_done(step.id().as_str()))
        {
            self.writable = true;
        }
        if !self.writable && !steps.iter().any(EngineStep::creates_state_bucket) {
            // Nothing could record the stage: it would run again on every plan.
            return Err(EngineError::Unrecorded { step: finished });
        }
        let last = steps
            .iter()
            .rposition(|step| !self.progress.is_done(step.id().as_str()));
        for (index, step) in steps.iter().enumerate() {
            let marker = (Some(index) == last).then(|| finished.clone());
            self.run_one(
                step,
                executor,
                move |progress| progress.stage = stage,
                marker,
            )
            .await?;
        }
        if !self.progress.stage_finished(stage) {
            // Every step was done before this apply (an older plan listed other steps): only the
            // marker is left.
            let finished = finished.clone();
            self.commit(&move |progress: &mut Progress| {
                progress.stage = stage;
                progress.mark_done(finished.clone());
            })
            .await?;
        }
        Ok(())
    }

    /// Runs an abort: refused once [`abort_allowed`] refuses. Records [`STEP_ABORT_STARTED`]
    /// first (from then on only the abort may go on), runs the steps not done yet, and ends with
    /// [`Progress::finish_abort`]: the next move starts from nothing done.
    pub async fn run_abort<S, X>(
        &mut self,
        steps: &[S],
        executor: &mut X,
    ) -> Result<(), EngineError<X::Error>>
    where
        S: EngineStep,
        X: StepExecutor<S>,
    {
        abort_allowed(&self.progress).map_err(EngineError::Abort)?;
        if !self.progress.aborting() {
            self.commit(&|progress: &mut Progress| {
                progress.mark_done(StepId::known(STEP_ABORT_STARTED));
            })
            .await?;
        }
        for step in steps {
            self.run_one(step, executor, |_| {}, None).await?;
        }
        let at = Timestamp::from_system_time(self.clock.now());
        self.commit(&move |progress: &mut Progress| progress.finish_abort(at.clone()))
            .await?;
        Ok(())
    }

    async fn run_one<S, X>(
        &mut self,
        step: &S,
        executor: &mut X,
        also: impl Fn(&mut Progress) + Send + Sync + 'static,
        marker: Option<StepId>,
    ) -> Result<(), EngineError<X::Error>>
    where
        S: EngineStep,
        X: StepExecutor<S>,
    {
        let id = step.id();
        if self.progress.is_done(id.as_str()) {
            return Ok(());
        }
        if self.writable && (step.irreversible() || step.touches_old_service()) {
            self.check_unchanged().await?;
        }
        if step.touches_old_service() {
            let verdict = self.old_project.verdict().await;
            if verdict != Verdict::Clear {
                return Err(EngineError::Guard { step: id, verdict });
            }
        }
        if step.irreversible() {
            if !self.writable {
                return Err(EngineError::Unrecorded { step: id });
            }
            let started = started_id(&id);
            if !self.progress.is_done(started.as_str()) {
                self.commit(&move |progress: &mut Progress| progress.mark_done(started.clone()))
                    .await?;
            }
        }
        let done = executor
            .run(step, &self.progress)
            .await
            .map_err(|error| EngineError::Step {
                step: id.clone(),
                error,
            })?;
        if step.creates_state_bucket() {
            self.writable = true;
        }
        let StepDone { line, update } = done;
        self.commit(&move |progress: &mut Progress| {
            also(progress);
            if let Some(update) = &update {
                update(progress);
            }
            progress.mark_done(id.clone());
            if let Some(marker) = &marker {
                progress.mark_done(marker.clone());
            }
        })
        .await?;
        self.lines.push(line);
        Ok(())
    }

    /// Reads the progress object again before a step that cannot be taken back or that changes
    /// the old service: another zcd may have started an abort, or a step after which an abort is
    /// refused, since this apply read it. Either one stops this apply.
    async fn check_unchanged<E>(&self) -> Result<(), EngineError<E>> {
        let Some(stored) = self.objects.read(&self.at).await? else {
            return Ok(());
        };
        if Some(stored.generation) == self.generation {
            return Ok(());
        }
        let fresh = parse_progress(&self.at, &stored.bytes)?;
        if diverged(&fresh, &self.progress) {
            return Err(EngineError::Concurrent {
                at: self.at.clone(),
            });
        }
        Ok(())
    }

    /// Applies `change` and writes the progress object (once it can be written). A lost race
    /// re-reads the object and applies `change` to that, as long as it is the same move and the
    /// other writer neither started (or stopped) an abort nor a step after which an abort is
    /// refused: this apply decided on the object it read, and goes no further on another.
    async fn commit<E>(
        &mut self,
        change: &(dyn Fn(&mut Progress) + Send + Sync),
    ) -> Result<(), EngineError<E>> {
        let before = self.progress.clone();
        change(&mut self.progress);
        if !self.writable {
            return Ok(());
        }
        for _ in 0..CAS_ATTEMPTS {
            let bytes = serde_json::to_vec_pretty(&self.progress).map_err(|err| {
                PortError::Unsupported {
                    message: format!("cannot encode the progress object: {err}"),
                }
            })?;
            let precondition = match self.generation {
                Some(generation) => WritePrecondition::GenerationMatch(generation),
                None => WritePrecondition::DoesNotExist,
            };
            match self.objects.write(&self.at, &bytes, precondition).await {
                Ok(generation) => {
                    self.generation = Some(generation);
                    return Ok(());
                }
                Err(PortError::Conflict { .. }) => {
                    let Some(stored) = self.objects.read(&self.at).await? else {
                        return Err(EngineError::Concurrent {
                            at: self.at.clone(),
                        });
                    };
                    let mut fresh = parse_progress(&self.at, &stored.bytes)?;
                    if !same_move(&fresh, &self.progress) || diverged(&fresh, &before) {
                        return Err(EngineError::Concurrent {
                            at: self.at.clone(),
                        });
                    }
                    change(&mut fresh);
                    self.progress = fresh;
                    self.generation = Some(stored.generation);
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(EngineError::Concurrent {
            at: self.at.clone(),
        })
    }
}

/// `fresh` (written by another zcd) is another move than `seen`, or the same move where the
/// other writer started an abort (or finished one) or a step after which an abort is refused
/// (`seen` is what this apply decided on).
fn diverged(fresh: &Progress, seen: &Progress) -> bool {
    !same_move(fresh, seen)
        || fresh.aborting() != seen.aborting()
        || (abort_allowed(fresh).is_err() && abort_allowed(seen).is_ok())
}

/// Both objects describe the same move: a finished abort or a move the other way starts a new
/// one (new `started_at`).
fn same_move(a: &Progress, b: &Progress) -> bool {
    a.app == b.app
        && a.direction == b.direction
        && a.from_project == b.from_project
        && a.to_project == b.to_project
        && a.started_at == b.started_at
}
