//! The step runner of `zcd graduate` and the order of maintenance mode, proved by exhaustive
//! enumeration: an apply interrupted at every point (a step that fails before or after its
//! effect, a progress write that fails), continued with `--resume` or taken back with `--abort`,
//! itself interrupted at every point and continued again.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use zcd_core::ks_guard::Verdict;
use zcd_core::ks_state::{Timestamp, TripLevel};
use zcd_core::ports::{
    Generation, Labels, ObjectName, PortError, Project, ProjectId, ProjectNumber, ProjectState,
    StateStore, StoredObject, WritePrecondition,
};
use zcd_core::reconcile::graduate::engine::{
    EngineError, EngineStep, StepDone, StepExecutor, StepRunner, TripCheck, remaining,
};
use zcd_core::reconcile::graduate::maintenance_model::{
    DataMove, MaintenanceState, MaintenanceStep, Outcome, abort_sequence, apply,
    check_discarded_writes, check_state, check_transition, off_sequence, on_sequence,
};
use zcd_core::reconcile::graduate::progress::{
    self, AbortRefusal, DbWhich, Pointer, PointerStage, Progress, STEP_ABORT_STARTED,
    STEP_NEW_DB_READ_ONLY_LIFTED, STEP_REDIRECT_301, StageRefusal, StepId, abort_allowed,
    next_stage, pointer_location, progress_location, stage_done_id,
};
use zcd_core::reconcile::graduate::{BillingMode, Direction, Stage};
use zcd_testkit::{FakeProjects, FakeStateStore, StateCall, SteppingClock, block_on};

const MOVES: [DataMove; 3] = [DataMove::CloudSql, DataMove::Firestore, DataMove::Shared];
const PAID_NUMBER: u64 = 222;
const HOME_NUMBER: u64 = 111;

fn home() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

fn paid() -> ProjectId {
    ProjectId::parse("zcd-shop-9b8c7d").expect("project")
}

fn at() -> ObjectName {
    progress_location(ProjectNumber(PAID_NUMBER))
}

fn started() -> Timestamp {
    Timestamp::parse("2026-12-13T09:00:00Z").expect("timestamp")
}

/// The move as a plan observes it before anything is recorded.
fn observed() -> Progress {
    Progress::start(
        "shop",
        Direction::Up,
        home(),
        paid(),
        BillingMode::Own,
        started(),
    )
}

/// A move whose create and ci stages are finished.
fn after_ci() -> Progress {
    let mut progress = observed();
    progress.stage = Stage::Ci;
    progress.mark_done(stage_done_id(Stage::Create));
    progress.mark_done(stage_done_id(Stage::Ci));
    progress
}

fn encode(progress: &Progress) -> Vec<u8> {
    serde_json::to_vec(progress).expect("encodes")
}

/// What happens to the next progress write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteFault {
    /// It fails (the apply stops with nothing recorded for the step).
    Fail,
    /// Another zcd writes the same move first (a harmless field), so this write loses the race.
    RaceSameMove,
    /// Another zcd writes a different move first (an abort finished meanwhile).
    RaceOtherMove,
}

/// [`FakeStateStore`] with a fault on the n-th write.
struct Store {
    inner: FakeStateStore,
    writes: AtomicUsize,
    fault: Mutex<Option<(usize, WriteFault)>>,
}

impl Store {
    fn new() -> Self {
        Self {
            inner: FakeStateStore::new(),
            writes: AtomicUsize::new(0),
            fault: Mutex::new(None),
        }
    }

    fn seeded(progress: &Progress) -> Self {
        let store = Self::new();
        store.inner.put(&at(), &encode(progress));
        store
    }

    /// The fault hits the `n`-th write from now (0: the next one).
    fn arm(&self, n: usize, fault: WriteFault) {
        *self.fault.lock().expect("lock") = Some((self.writes.load(Ordering::SeqCst) + n, fault));
    }

    fn disarm(&self) {
        *self.fault.lock().expect("lock") = None;
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    fn progress(&self) -> Option<Progress> {
        self.inner
            .object(&at())
            .map(|stored| serde_json::from_slice(&stored.bytes).expect("progress parses"))
    }
}

#[async_trait]
impl StateStore for Store {
    async fn read(&self, object: &ObjectName) -> Result<Option<StoredObject>, PortError> {
        self.inner.read(object).await
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: WritePrecondition,
    ) -> Result<Generation, PortError> {
        let index = self.writes.fetch_add(1, Ordering::SeqCst);
        let fault = {
            let mut armed = self.fault.lock().expect("lock");
            match *armed {
                Some((n, fault)) if n == index => {
                    *armed = None;
                    Some(fault)
                }
                _ => None,
            }
        };
        match fault {
            Some(WriteFault::Fail) => {
                return Err(PortError::Unavailable {
                    message: "injected".into(),
                });
            }
            Some(race) => {
                let mut theirs = match self.inner.object(object) {
                    Some(stored) => serde_json::from_slice(&stored.bytes).expect("parses"),
                    None => observed(),
                };
                theirs.collections = vec!["orders".into()];
                if race == WriteFault::RaceOtherMove {
                    theirs
                        .finish_abort(Timestamp::parse("2026-12-14T09:00:00Z").expect("timestamp"));
                }
                self.inner.put(object, &encode(&theirs));
            }
            None => {}
        }
        self.inner.write(object, bytes, precondition).await
    }

    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.inner.list(bucket, prefix).await
    }
}

/// The zero-cost project's kill switch.
struct Trip(Mutex<Verdict>);

impl Trip {
    fn clear() -> Self {
        Self(Mutex::new(Verdict::Clear))
    }

    fn set(&self, verdict: Verdict) {
        *self.0.lock().expect("lock") = verdict;
    }
}

#[async_trait]
impl TripCheck for Trip {
    async fn verdict(&self) -> Verdict {
        self.0.lock().expect("lock").clone()
    }
}

/// Where a step fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepFault {
    BeforeEffect,
    AfterEffect,
}

/// One interruption: the n-th step run or the n-th progress write from the start of a phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Step(usize, StepFault),
    Write(usize),
}

fn cuts(steps: usize, writes: usize) -> Vec<Cut> {
    (0..steps)
        .flat_map(|n| {
            [
                Cut::Step(n, StepFault::BeforeEffect),
                Cut::Step(n, StepFault::AfterEffect),
            ]
        })
        .chain((0..writes).map(Cut::Write))
        .collect()
}

/// The world the model executor changes, and every transition it took.
struct World {
    state: MaintenanceState,
    trace: Vec<(MaintenanceState, MaintenanceStep, MaintenanceState)>,
    calls: usize,
    fault: Option<(usize, StepFault)>,
    /// Effects per step.
    effects: BTreeMap<StepId, usize>,
    /// The trip check turns tripped after this many calls.
    trip_after: Option<usize>,
}

struct ModelExecutor<'a> {
    world: &'a Mutex<World>,
    trip: &'a Trip,
}

#[async_trait]
impl StepExecutor<MaintenanceStep> for ModelExecutor<'_> {
    type Error = String;

    async fn run(
        &mut self,
        step: &MaintenanceStep,
        _progress: &Progress,
    ) -> Result<StepDone, String> {
        let mut world = self.world.lock().expect("lock");
        let call = world.calls;
        world.calls += 1;
        if world.trip_after == Some(world.calls) {
            self.trip.set(Verdict::Tripped(TripLevel::L50));
        }
        let fault = match world.fault {
            Some((n, fault)) if n == call => {
                world.fault = None;
                Some(fault)
            }
            _ => None,
        };
        if fault == Some(StepFault::BeforeEffect) {
            return Err("interrupted before the effect".into());
        }
        let before = world.state;
        apply(&mut world.state, *step).map_err(|err| format!("model refused: {err}"))?;
        let after = world.state;
        world.trace.push((before, *step, after));
        *world.effects.entry(step.id()).or_default() += 1;
        if fault == Some(StepFault::AfterEffect) {
            return Err("interrupted after the effect".into());
        }
        Ok(StepDone::line(step.describe()))
    }
}

struct Env {
    data: DataMove,
    store: Store,
    trip: Trip,
    clock: SteppingClock,
    world: Mutex<World>,
}

impl Env {
    fn new(data: DataMove) -> Self {
        Self {
            data,
            store: Store::seeded(&after_ci()),
            trip: Trip::clear(),
            clock: SteppingClock::new(),
            world: Mutex::new(World {
                state: MaintenanceState::before_data(data),
                trace: Vec::new(),
                calls: 0,
                fault: None,
                effects: BTreeMap::new(),
                trip_after: None,
            }),
        }
    }

    fn arm(&self, cut: Cut) {
        match cut {
            Cut::Step(n, fault) => {
                let mut world = self.world.lock().expect("lock");
                world.fault = Some((world.calls + n, fault));
            }
            Cut::Write(n) => self.store.arm(n, WriteFault::Fail),
        }
    }

    fn disarm(&self) {
        self.world.lock().expect("lock").fault = None;
        self.store.disarm();
    }

    fn state(&self) -> MaintenanceState {
        self.world.lock().expect("lock").state
    }

    fn calls(&self) -> usize {
        self.world.lock().expect("lock").calls
    }

    fn runner(&self) -> StepRunner<'_> {
        block_on(StepRunner::open(
            &self.store,
            at(),
            &self.trip,
            &self.clock,
            observed(),
        ))
        .expect("opens")
    }

    fn sequence(&self, stage: Stage) -> Vec<MaintenanceStep> {
        match stage {
            Stage::Data => on_sequence(self.data),
            Stage::Switch => off_sequence(self.data),
            other => panic!("the model covers data and switch, not {other}"),
        }
    }

    /// `zcd graduate` (and `--resume`) until the switch stage is finished.
    fn forward(&self) -> Result<(), EngineError<String>> {
        loop {
            let mut runner = self.runner();
            let stage =
                next_stage(Some(runner.progress()), Direction::Up).map_err(EngineError::Stage)?;
            if stage == Stage::Cleanup {
                return Ok(());
            }
            let steps = self.sequence(stage);
            let mut executor = ModelExecutor {
                world: &self.world,
                trip: &self.trip,
            };
            block_on(runner.run_stage(stage, &steps, &mut executor))?;
        }
    }

    /// `zcd graduate --abort`.
    fn abort(&self) -> Result<(), EngineError<String>> {
        let mut runner = self.runner();
        let mut executor = ModelExecutor {
            world: &self.world,
            trip: &self.trip,
        };
        block_on(runner.run_abort(&abort_sequence(self.data), &mut executor))
    }

    fn recorded(&self) -> Progress {
        self.store.progress().expect("progress recorded")
    }

    /// Every rule over the whole history of a move that ended with `outcome`.
    fn check_rules(&self, outcome: Outcome, label: &str) {
        let world = self.world.lock().expect("lock");
        let mut states = vec![MaintenanceState::before_data(self.data)];
        states.extend(world.trace.iter().map(|(_, _, after)| *after));
        for state in &states {
            check_state(state).unwrap_or_else(|err| panic!("{label}: {err}"));
        }
        for (before, step, after) in &world.trace {
            check_transition(before, *step, after, outcome.stays(self.data))
                .unwrap_or_else(|err| panic!("{label}: {err}"));
        }
        check_discarded_writes(&states, outcome, self.data)
            .unwrap_or_else(|err| panic!("{label}: {err}"));
    }
}

/// The steps not done form a tail of the stage's sequence: `--resume` goes on in the same
/// direction from where it stopped and takes no step of another sequence first.
fn assert_resume_is_a_tail(env: &Env, label: &str) {
    let recorded = env.recorded();
    let Ok(stage) = next_stage(Some(&recorded), Direction::Up) else {
        return;
    };
    if !matches!(stage, Stage::Data | Stage::Switch) {
        return;
    }
    let sequence = env.sequence(stage);
    let left: Vec<MaintenanceStep> = remaining(&recorded, &sequence)
        .into_iter()
        .copied()
        .collect();
    assert_eq!(
        left,
        sequence[sequence.len() - left.len()..],
        "{label}: resume of {stage} is not a tail"
    );
    if stage == Stage::Data {
        assert!(
            !off_sequence(env.data)
                .iter()
                .any(|step| recorded.is_done(step.id().as_str())),
            "{label}: a switch step is recorded while data is unfinished"
        );
    }
}

fn final_state(data: DataMove, outcome: Outcome) -> MaintenanceState {
    let mut state = MaintenanceState::before_data(data);
    let steps = match outcome {
        Outcome::Completed => [on_sequence(data), off_sequence(data)].concat(),
        Outcome::Aborted => abort_sequence(data),
    };
    for step in steps {
        apply(&mut state, step).expect("model step");
    }
    state
}

/// The exhaustive proof: interruption at every point × `--resume`/`--abort` × a second
/// interruption at every point of that, then continued to the end.
#[test]
fn every_interruption_then_resume_or_abort_keeps_the_rules() {
    let mut scenarios = 0;
    for data in MOVES {
        let forward_steps = on_sequence(data).len() + off_sequence(data).len();
        for first in cuts(forward_steps, forward_steps + 3) {
            for want_abort in [false, true] {
                let mut seconds: Vec<Option<Cut>> = vec![None];
                seconds.extend(
                    cuts(forward_steps + 4, forward_steps + 6)
                        .into_iter()
                        .map(Some),
                );
                for second in seconds {
                    scenarios += run_scenario(data, first, want_abort, second);
                }
            }
        }
    }
    assert!(scenarios > 1000, "only {scenarios} scenarios reached");
}

/// Runs one scenario; 0 when the first cut is never reached (the move ran through).
fn run_scenario(data: DataMove, first: Cut, want_abort: bool, second: Option<Cut>) -> usize {
    let label = format!("{data:?}, cut {first:?}, abort {want_abort}, then {second:?}");
    let env = Env::new(data);
    env.arm(first);
    if env.forward().is_ok() {
        return 0;
    }
    env.disarm();
    assert_resume_is_a_tail(&env, &label);

    // The abort gate: once the new database may take writes, abort is refused; it is refused
    // only when the lift was at least started.
    let recorded = env.recorded();
    let gate = abort_allowed(&recorded);
    if env.state().new_lifted {
        assert!(gate.is_err(), "{label}: abort allowed after the lift");
    }
    if gate.is_err() {
        assert!(
            recorded.done_or_started(STEP_NEW_DB_READ_ONLY_LIFTED),
            "{label}: abort refused without the lift"
        );
    }
    let abort = want_abort && gate.is_ok();
    if want_abort && !abort {
        let calls = env.calls();
        let refused = env.abort();
        assert!(
            matches!(
                refused,
                Err(EngineError::Abort(AbortRefusal::NewDatabaseWritable { .. }))
            ),
            "{label}: {refused:?}"
        );
        assert_eq!(env.calls(), calls, "{label}: a refused abort ran a step");
    }

    let run = |env: &Env| if abort { env.abort() } else { env.forward() };
    let mut finished = false;
    if let Some(second) = second {
        env.arm(second);
        finished = run(&env).is_ok();
        env.disarm();
        if !finished && abort && env.recorded().aborting() {
            // Only the abort may go on.
            assert!(
                matches!(
                    env.forward(),
                    Err(EngineError::Stage(StageRefusal::Aborting { .. }))
                ),
                "{label}: a stage ran during an abort"
            );
        }
        if !finished && !abort {
            assert_resume_is_a_tail(&env, &label);
        }
    }
    if !finished {
        run(&env).unwrap_or_else(|err| panic!("{label}: {err}"));
    }

    let outcome = if abort {
        Outcome::Aborted
    } else {
        Outcome::Completed
    };
    env.check_rules(outcome, &label);
    let end = env.state();
    let expected = final_state(data, outcome);
    assert_eq!(end.old_service, expected.old_service, "{label}");
    assert_eq!(end.new_service, expected.new_service, "{label}");
    assert_eq!(end.old_db_read_only, expected.old_db_read_only, "{label}");
    assert!(
        end.writable(outcome.stays(data)),
        "{label}: the database that stays is writable"
    );

    let recorded = env.recorded();
    match outcome {
        Outcome::Completed => {
            assert!(recorded.stage_finished(Stage::Switch), "{label}");
            assert_eq!(
                next_stage(Some(&recorded), Direction::Up),
                Ok(Stage::Cleanup)
            );
            // A repeated apply has nothing left to do.
            let writes = env.store.writes();
            let calls = env.calls();
            env.forward().expect("repeat");
            assert_eq!(
                (env.store.writes(), env.calls()),
                (writes, calls),
                "{label}"
            );
        }
        Outcome::Aborted => {
            assert!(recorded.done_steps.is_empty(), "{label}: {recorded:?}");
            assert_eq!(
                next_stage(Some(&recorded), Direction::Up),
                Ok(Stage::Create)
            );
        }
    }
    1
}

#[test]
fn an_uninterrupted_move_runs_each_step_once_and_resume_has_nothing_to_do() {
    for data in MOVES {
        let env = Env::new(data);
        env.forward().expect("move");
        env.check_rules(Outcome::Completed, &format!("{data:?}"));
        let world = env.world.lock().expect("lock");
        let steps = [on_sequence(data), off_sequence(data)].concat();
        assert_eq!(world.trace.len(), steps.len());
        assert!(world.effects.values().all(|count| *count == 1));
        let recorded = env.recorded();
        for stage in [Stage::Data, Stage::Switch] {
            assert!(remaining(&recorded, &env.sequence(stage)).is_empty());
            assert!(recorded.stage_finished(stage));
        }
    }
}

#[test]
fn a_lost_race_is_read_again_and_no_step_runs_twice() {
    for data in [DataMove::CloudSql, DataMove::Firestore] {
        let steps = on_sequence(data).len() + off_sequence(data).len();
        for n in 0..steps + 1 {
            let env = Env::new(data);
            env.store.arm(n, WriteFault::RaceSameMove);
            env.forward()
                .unwrap_or_else(|err| panic!("{data:?} race at write {n}: {err}"));
            let world = env.world.lock().expect("lock");
            assert!(
                world.effects.values().all(|count| *count == 1),
                "{data:?} race at write {n}: {:?}",
                world.effects
            );
            assert_eq!(world.trace.len(), steps);
            let recorded = env.recorded();
            assert_eq!(recorded.collections, ["orders"], "the other write is kept");
            assert!(recorded.stage_finished(Stage::Switch));
        }
    }
}

#[test]
fn a_race_with_another_move_stops_the_apply() {
    for n in 0..4 {
        let env = Env::new(DataMove::CloudSql);
        env.store.arm(n, WriteFault::RaceOtherMove);
        let err = env.forward().expect_err("another move");
        assert!(matches!(err, EngineError::Concurrent { .. }), "{err}");
        let world = env.world.lock().expect("lock");
        assert!(world.effects.values().all(|count| *count == 1));
    }
}

#[test]
fn a_tripped_kill_switch_stops_before_the_next_step_on_the_old_service() {
    for data in [DataMove::CloudSql, DataMove::Firestore] {
        let steps = [on_sequence(data), off_sequence(data)].concat();
        for trip_after in 0..=steps.len() {
            let env = Env::new(data);
            if trip_after == 0 {
                env.trip.set(Verdict::Tripped(TripLevel::L100));
            } else {
                env.world.lock().expect("lock").trip_after = Some(trip_after);
            }
            let result = env.forward();
            let expected = steps
                .iter()
                .enumerate()
                .find(|(index, step)| *index >= trip_after && step.touches_old_service());
            match (expected, result) {
                (None, Ok(())) => {}
                (Some((index, step)), Err(err @ EngineError::Guard { .. })) => {
                    assert_eq!(err.exit_code(), 20);
                    let EngineError::Guard { step: refused, .. } = &err else {
                        unreachable!()
                    };
                    assert_eq!(refused, &step.id());
                    assert_eq!(env.calls(), index, "the refused step did not run");
                    assert!(!env.recorded().is_done(step.id().as_str()));
                }
                (expected, result) => {
                    panic!("{data:?} trip after {trip_after}: {expected:?} vs {result:?}")
                }
            }
        }
    }
}

#[test]
fn an_abort_from_every_point_before_the_lift_restores_the_old_service() {
    for data in MOVES {
        let forward = [on_sequence(data), off_sequence(data)].concat();
        for stop in 0..=forward.len() {
            let env = Env::new(data);
            if stop < forward.len() {
                env.arm(Cut::Step(stop, StepFault::BeforeEffect));
                let _ = env.forward();
                env.disarm();
            } else {
                env.forward().expect("move");
            }
            let lifted = forward[..stop.min(forward.len())]
                .contains(&MaintenanceStep::LiftNewReadOnly)
                || env.recorded().done_or_started(STEP_NEW_DB_READ_ONLY_LIFTED);
            match env.abort() {
                Ok(()) => {
                    assert!(!lifted, "{data:?} abort after the lift at {stop}");
                    assert_eq!(
                        env.state().old_service,
                        final_state(data, Outcome::Aborted).old_service
                    );
                    env.check_rules(Outcome::Aborted, &format!("{data:?} stop {stop}"));
                }
                Err(EngineError::Abort(_)) => assert!(lifted, "{data:?} refused at {stop}"),
                Err(err) => panic!("{data:?} at {stop}: {err}"),
            }
        }
    }
}

// --- the runner on plain steps -----------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Plain {
    id: &'static str,
    bucket: bool,
    irreversible: bool,
}

impl Plain {
    const fn new(id: &'static str) -> Self {
        Self {
            id,
            bucket: false,
            irreversible: false,
        }
    }
}

impl EngineStep for Plain {
    fn id(&self) -> StepId {
        StepId::parse(self.id).expect("id")
    }
    fn creates_state_bucket(&self) -> bool {
        self.bucket
    }
    fn irreversible(&self) -> bool {
        self.irreversible
    }
}

#[derive(Default)]
struct Counting {
    runs: Vec<&'static str>,
    fail_at: Option<(&'static str, StepFault)>,
}

#[async_trait]
impl StepExecutor<Plain> for Counting {
    type Error = String;
    async fn run(&mut self, step: &Plain, _progress: &Progress) -> Result<StepDone, String> {
        let fault = match self.fail_at {
            Some((id, fault)) if id == step.id => {
                self.fail_at = None;
                Some(fault)
            }
            _ => None,
        };
        if fault == Some(StepFault::BeforeEffect) {
            return Err("before".into());
        }
        self.runs.push(step.id);
        if fault == Some(StepFault::AfterEffect) {
            return Err("after".into());
        }
        let id = step.id;
        Ok(StepDone::line(id).with_update(move |progress| {
            if id == "create-database" {
                progress.digest = Some("sha256:00".into());
            }
        }))
    }
}

fn writes(store: &Store) -> Vec<(WritePrecondition, Progress)> {
    store
        .inner
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            StateCall::Write {
                bytes,
                precondition,
                ..
            } => Some((
                precondition,
                serde_json::from_slice(&bytes).expect("progress"),
            )),
            _ => None,
        })
        .collect()
}

const CREATE: [Plain; 4] = [
    Plain::new("create-project"),
    Plain::new("create-billing"),
    Plain {
        id: "create-state-bucket",
        bucket: true,
        irreversible: false,
    },
    Plain::new("create-database"),
];

#[test]
fn before_the_bucket_progress_stays_in_memory_and_the_plan_finds_it_from_resources() {
    let store = Store::new();
    let trip = Trip::clear();
    let clock = SteppingClock::new();
    let mut executor = Counting {
        fail_at: Some(("create-billing", StepFault::BeforeEffect)),
        ..Counting::default()
    };
    let mut runner =
        block_on(StepRunner::open(&store, at(), &trip, &clock, observed())).expect("opens");
    assert!(block_on(runner.run_stage(Stage::Create, &CREATE, &mut executor)).is_err());
    assert!(
        writes(&store).is_empty(),
        "nowhere to record before the bucket"
    );

    // The next plan sees the project it made and records nothing yet.
    let mut found = observed();
    found.mark_done(StepId::parse("create-project").expect("id"));
    let mut runner = block_on(StepRunner::open(&store, at(), &trip, &clock, found)).expect("opens");
    block_on(runner.run_stage(Stage::Create, &CREATE, &mut executor)).expect("create");
    assert_eq!(
        executor.runs,
        [
            "create-project",
            "create-billing",
            "create-state-bucket",
            "create-database"
        ]
    );
    let written = writes(&store);
    assert_eq!(written.len(), 2);
    assert_eq!(written[0].0, WritePrecondition::DoesNotExist);
    let ids = |progress: &Progress| {
        progress
            .done_steps
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&written[0].1),
        ["create-project", "create-billing", "create-state-bucket"]
    );
    let end = store.progress().expect("recorded");
    assert_eq!(
        end.digest.as_deref(),
        Some("sha256:00"),
        "updates are recorded"
    );
    assert!(end.stage_finished(Stage::Create));
    assert_eq!(end.stage, Stage::Create);
    assert_eq!(next_stage(Some(&end), Direction::Up), Ok(Stage::Ci));
}

#[test]
fn a_stage_that_cannot_be_recorded_is_refused_before_any_step() {
    let store = Store::new();
    let trip = Trip::clear();
    let clock = SteppingClock::new();
    let mut executor = Counting::default();
    let mut runner =
        block_on(StepRunner::open(&store, at(), &trip, &clock, observed())).expect("opens");
    let err = block_on(runner.run_stage(Stage::Create, &CREATE[..2], &mut executor))
        .expect_err("no bucket");
    assert!(matches!(err, EngineError::Unrecorded { .. }), "{err}");
    assert!(executor.runs.is_empty());
}

#[test]
fn a_permanent_redirect_gates_abort_from_the_moment_it_starts() {
    let cleanup = [
        Plain {
            id: "redirect-301",
            bucket: false,
            irreversible: true,
        },
        Plain::new("cleanup-old-service"),
    ];
    let mut done = after_ci();
    for stage in [Stage::Data, Stage::Switch] {
        done.mark_done(stage_done_id(stage));
    }
    for fault in [
        None,
        Some(StepFault::BeforeEffect),
        Some(StepFault::AfterEffect),
    ] {
        let store = Store::seeded(&done);
        let trip = Trip::clear();
        let clock = SteppingClock::new();
        let mut executor = Counting {
            fail_at: fault.map(|fault| ("redirect-301", fault)),
            ..Counting::default()
        };
        let mut runner =
            block_on(StepRunner::open(&store, at(), &trip, &clock, observed())).expect("opens");
        let _ = block_on(runner.run_stage(Stage::Cleanup, &cleanup, &mut executor));
        let recorded = store.progress().expect("recorded");
        assert!(recorded.done_or_started(STEP_REDIRECT_301), "{fault:?}");
        assert!(
            matches!(
                abort_allowed(&recorded),
                Err(AbortRefusal::PermanentRedirect { .. })
            ),
            "{fault:?}"
        );
        // A failed write of the start marker leaves the step not started.
        let store = Store::seeded(&done);
        store.arm(0, WriteFault::Fail);
        let mut executor = Counting::default();
        let mut runner =
            block_on(StepRunner::open(&store, at(), &trip, &clock, observed())).expect("opens");
        assert!(block_on(runner.run_stage(Stage::Cleanup, &cleanup, &mut executor)).is_err());
        assert!(executor.runs.is_empty());
        assert!(abort_allowed(&store.progress().expect("recorded")).is_ok());
    }
    assert_eq!(
        StepId::parse("redirect-301").expect("id").as_str(),
        STEP_REDIRECT_301
    );
}

#[test]
fn stages_run_only_after_the_ones_before_them() {
    let store = Store::seeded(&after_ci());
    let trip = Trip::clear();
    let clock = SteppingClock::new();
    let mut executor = Counting::default();
    let mut runner =
        block_on(StepRunner::open(&store, at(), &trip, &clock, observed())).expect("opens");
    let err = block_on(runner.run_stage(Stage::Switch, &CREATE[..1], &mut executor))
        .expect_err("data unfinished");
    assert!(
        matches!(
            err,
            EngineError::Stage(StageRefusal::Unfinished {
                unfinished: Stage::Data,
                ..
            })
        ),
        "{err}"
    );
    assert!(executor.runs.is_empty());
}

#[test]
fn opening_a_move_the_other_way_starts_it_from_nothing_and_another_app_is_refused() {
    let mut finished = after_ci();
    for stage in [Stage::Data, Stage::Switch, Stage::Cleanup] {
        finished.mark_done(stage_done_id(stage));
    }
    let store = Store::seeded(&finished);
    let trip = Trip::clear();
    let clock = SteppingClock::new();
    let mut down = observed();
    down.direction = Direction::Down;
    let runner = block_on(StepRunner::open(&store, at(), &trip, &clock, down)).expect("opens");
    assert_eq!(runner.progress().direction, Direction::Down);
    assert!(runner.progress().done_steps.is_empty());

    let mut other = observed();
    other.app = "blog".into();
    assert!(block_on(StepRunner::open(&store, at(), &trip, &clock, other)).is_err());
}

#[test]
fn load_follows_the_pointer_and_fails_closed_on_a_dangling_one() {
    let projects = FakeProjects::new()
        .with_project(project(home(), HOME_NUMBER))
        .with_project(project(paid(), PAID_NUMBER));
    let store = FakeStateStore::new();
    let none = block_on(progress::load(&projects, &store, &home(), "shop")).expect("loads");
    assert_eq!(none, None);

    let pointer = Pointer {
        to_project: paid(),
        stage: PointerStage::Ci,
    };
    store.put(
        &pointer_location(ProjectNumber(HOME_NUMBER), "shop"),
        &serde_json::to_vec(&pointer).expect("encodes"),
    );
    assert!(
        block_on(progress::load(&projects, &store, &home(), "shop")).is_err(),
        "a pointer without its progress object"
    );

    store.put(&at(), &encode(&after_ci()));
    let loaded = block_on(progress::load(&projects, &store, &home(), "shop"))
        .expect("loads")
        .expect("a move");
    assert_eq!(loaded, after_ci());
    assert_eq!(next_stage(Some(&loaded), Direction::Up), Ok(Stage::Data));

    let mut other = after_ci();
    other.app = "blog".into();
    store.put(&at(), &encode(&other));
    assert!(block_on(progress::load(&projects, &store, &home(), "shop")).is_err());
    store.put(&at(), b"{not json");
    assert!(block_on(progress::load(&projects, &store, &home(), "shop")).is_err());
}

fn project(id: ProjectId, number: u64) -> Project {
    Project {
        id,
        number: ProjectNumber(number),
        display_name: "zcd".into(),
        labels: Labels::new(),
        state: ProjectState::Active,
        parent: None,
        etag: None,
    }
}

#[test]
fn an_interrupted_abort_is_the_only_way_on() {
    let env = Env::new(DataMove::CloudSql);
    env.arm(Cut::Step(4, StepFault::AfterEffect));
    assert!(env.forward().is_err());
    env.disarm();
    env.arm(Cut::Step(1, StepFault::BeforeEffect));
    assert!(env.abort().is_err());
    env.disarm();
    let recorded = env.recorded();
    assert!(recorded.is_done(STEP_ABORT_STARTED));
    assert!(matches!(
        next_stage(Some(&recorded), Direction::Up),
        Err(StageRefusal::Aborting { .. })
    ));
    env.abort().expect("abort finishes");
    assert!(env.recorded().done_steps.is_empty());
    env.check_rules(Outcome::Aborted, "abort");
}

/// A switch apply and an abort that both read the progress object before the other one wrote
/// (two terminals): whichever writes second finds that the other started an abort or a step
/// after which an abort is refused, and stops before its next step. The two databases never take
/// writes at the same time, wherever the first one stopped.
#[test]
fn a_switch_apply_racing_an_abort_never_leaves_both_databases_writable() {
    for data in [DataMove::CloudSql, DataMove::Firestore] {
        for abort_first in [true, false] {
            let first_steps = if abort_first {
                abort_sequence(data).len()
            } else {
                off_sequence(data).len()
            };
            for done in 0..=first_steps {
                let label = format!("{data:?}, abort first {abort_first}, {done} step(s)");
                let env = Env::new(data);
                let mut executor = ModelExecutor {
                    world: &env.world,
                    trip: &env.trip,
                };
                block_on(env.runner().run_stage(
                    Stage::Data,
                    &env.sequence(Stage::Data),
                    &mut executor,
                ))
                .expect("data stage");
                // Both read the move now.
                let mut switch = env.runner();
                let mut abort = env.runner();
                let switch_steps = off_sequence(data);
                let abort_steps = abort_sequence(data);
                if done < first_steps {
                    env.arm(Cut::Step(done, StepFault::BeforeEffect));
                }
                let first = if abort_first {
                    block_on(abort.run_abort(&abort_steps, &mut executor))
                } else {
                    block_on(switch.run_stage(Stage::Switch, &switch_steps, &mut executor))
                };
                assert_eq!(first.is_ok(), done == first_steps, "{label}: {first:?}");
                env.disarm();
                let calls = env.calls();
                let second = if abort_first {
                    block_on(switch.run_stage(Stage::Switch, &switch_steps, &mut executor))
                } else {
                    block_on(abort.run_abort(&abort_steps, &mut executor))
                };
                assert!(
                    matches!(second, Err(EngineError::Concurrent { .. })),
                    "{label}: {second:?}"
                );
                assert_eq!(env.calls(), calls, "{label}: the second apply ran a step");
                let world = env.world.lock().expect("lock");
                for (_, step, after) in &world.trace {
                    check_state(after).unwrap_or_else(|err| panic!("{label}: {step:?}: {err}"));
                    assert!(
                        !(after.copied
                            && after.writable(DbWhich::Old)
                            && after.writable(DbWhich::New)),
                        "{label}: both databases writable after {step:?}"
                    );
                }
            }
        }
    }
}
