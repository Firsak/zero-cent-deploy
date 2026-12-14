//! The progress object of a move and the pointer to it.
//!
//! * `gs://zcd-state-<number of the paid project>/graduate/progress.json` ([`Progress`]):
//!   written only by the CLI, with CAS. It records the finished steps of every stage, so a
//!   repeated plan skips them and `--resume` continues after an interruption, and the state of
//!   maintenance mode, which `zcd audit` reads.
//! * `gs://zcd-state-<number of the zero-cost project>/graduate/<app>.json` ([`Pointer`]): which
//!   paid project the app moved to and how far the move got (`done` at the end).
//!
//! One progress object serves every move of the app: `zcd graduate`, an `--abort`, a later
//! `zcd downgrade`. [`Progress::done_steps`] belongs to the current move only:
//! [`Progress::begin_move`] clears it when the direction changes, and [`Progress::finish_abort`]
//! clears it once an abort is done, so a step of an earlier move never counts as done in the
//! next one. What stays across moves is what still exists outside zcd's control: the redirects
//! on the old sites (a 301 is cached for good).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{BillingMode, Direction, Stage};
use crate::ks_state::{Timestamp, state_bucket};
use crate::ports::{
    ObjectName, PortError, ProjectId, ProjectNumber, ProjectsApi, StateStore, WritePrecondition,
};

/// Version of [`Progress`].
pub const PROGRESS_SCHEMA: u32 = 1;
/// Object name of [`Progress`] in the state bucket of the paid project.
pub const PROGRESS_OBJECT: &str = "graduate/progress.json";

/// Object name of the [`Pointer`] of `app` in the state bucket of the zero-cost project.
pub fn pointer_object(app: &str) -> String {
    format!("graduate/{app}.json")
}

/// Step that lifts read-only mode of the new database in the switch stage. Once it is done users
/// may have written to the new database, so `--abort` is refused.
pub const STEP_NEW_DB_READ_ONLY_LIFTED: &str = "new-db-read-only-lifted";
/// Step that makes the redirect to the app's own domain permanent (301) in the cleanup stage:
/// browsers keep it for good, so `--abort` is refused.
pub const STEP_REDIRECT_301: &str = "redirect-301";
/// Step that points the old service at the new database in the data stage. Without maintenance
/// mode (`--no-maintenance`) the new database takes writes from then on, so `--abort` is refused
/// once it started.
pub const STEP_OLD_SERVICE_TO_NEW_DB: &str = "data-old-service-to-new-db";
/// Step that restored the copy into the new Cloud SQL database in the data stage. Before it the
/// instance is empty and `--abort` deletes it without `--delete-data`.
pub const STEP_RESTORE_DONE: &str = "restore-done";

/// Stable ID of a step (`create-project`): lowercase letters, digits and single `-`, as recorded
/// in [`Progress::done_steps`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StepId(String);

/// The text is not a step ID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a step ID (lowercase letters, digits and single '-')")]
pub struct InvalidStepId(pub String);

impl StepId {
    /// Validates a step ID read from the progress object.
    pub fn parse(text: &str) -> Result<Self, InvalidStepId> {
        let valid = !text.is_empty()
            && !text.starts_with('-')
            && !text.ends_with('-')
            && !text.contains("--")
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidStepId(text.to_owned()))
        }
    }

    /// The ID of a step zcd defines; the step modules' tests check that each one parses.
    pub(crate) fn known(id: &'static str) -> Self {
        Self(id.to_owned())
    }

    /// The ID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StepId {
    type Error = InvalidStepId;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<StepId> for String {
    fn from(value: StepId) -> Self {
        value.0
    }
}

impl fmt::Display for StepId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `graduate/progress.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    /// [`PROGRESS_SCHEMA`].
    pub schema: u32,
    pub app: String,
    pub direction: Direction,
    /// The zero-cost project.
    pub from_project: ProjectId,
    /// The paid project.
    pub to_project: ProjectId,
    pub billing: BillingMode,
    /// The stage that runs now, or the last one that ran.
    pub stage: Stage,
    /// Steps done, in the order they finished.
    pub done_steps: Vec<StepId>,
    pub maintenance: Maintenance,
    /// A long operation a step started and has not seen finish (a Cloud SQL create or export):
    /// an interrupted apply waits for it instead of starting it again.
    pub pending_operation: Option<PendingOperation>,
    /// Digest (`sha256:...`) of the app image the move copied.
    pub digest: Option<String>,
    /// Firestore collections the move copies (top level and the groups found under them).
    pub collections: Vec<String>,
    /// Schemas and tables a restore into Neon created: an interrupted restore drops only these.
    pub restored_by_zcd: Vec<String>,
    /// Redirects zcd put on Hosting sites the app left (the old site, the preview site, the
    /// paid project's site after a downgrade). They outlive a move.
    pub redirects: Vec<Redirect>,
    pub started_at: Timestamp,
    /// `zcd downgrade`: the `[graduate]` table of zcd.toml as the create stage found it. The ci
    /// stage removes the table from zcd.toml; the later stages read the settings here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graduate: Option<crate::manifest::Graduate>,
}

impl Progress {
    /// A new move with nothing done.
    pub fn start(
        app: &str,
        direction: Direction,
        from_project: ProjectId,
        to_project: ProjectId,
        billing: BillingMode,
        started_at: Timestamp,
    ) -> Self {
        Self {
            schema: PROGRESS_SCHEMA,
            app: app.to_owned(),
            direction,
            from_project,
            to_project,
            billing,
            stage: Stage::Create,
            done_steps: Vec::new(),
            maintenance: Maintenance::default(),
            pending_operation: None,
            digest: None,
            collections: Vec::new(),
            restored_by_zcd: Vec::new(),
            redirects: Vec::new(),
            started_at,
            graduate: None,
        }
    }

    /// Starts a move in `direction` on an existing object. A move the other way starts from
    /// nothing done (the redirects stay); the same direction continues the current move.
    pub fn begin_move(&mut self, direction: Direction, billing: BillingMode, at: Timestamp) {
        if direction == self.direction {
            return;
        }
        let redirects = std::mem::take(&mut self.redirects);
        *self = Self {
            redirects,
            ..Self::start(
                &self.app,
                direction,
                self.from_project.clone(),
                self.to_project.clone(),
                billing,
                at,
            )
        };
    }

    /// An abort finished: the move is undone, and the next one starts from nothing done (the
    /// redirects stay).
    pub fn finish_abort(&mut self, at: Timestamp) {
        let redirects = std::mem::take(&mut self.redirects);
        *self = Self {
            redirects,
            ..Self::start(
                &self.app,
                self.direction,
                self.from_project.clone(),
                self.to_project.clone(),
                self.billing,
                at,
            )
        };
    }

    /// Whether step `id` is done in the current move.
    pub fn is_done(&self, id: &str) -> bool {
        self.done_steps.iter().any(|done| done.as_str() == id)
    }

    /// Records step `id` as done (once).
    pub fn mark_done(&mut self, id: StepId) {
        if !self.is_done(id.as_str()) {
            self.done_steps.push(id);
        }
    }
}

/// A long operation that a step started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOperation {
    pub step: StepId,
    /// Full resource name of the operation.
    pub name: String,
}

/// Maintenance mode: writes fail while both services answer and the data moves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Maintenance {
    pub on: bool,
    /// The maintenance filter runs in front of the app (off with `--no-maintenance-filter`).
    pub filter: bool,
    pub since: Option<Timestamp>,
    /// How long the plan said the window lasts, in seconds (`zcd audit` warns at twice that).
    pub planned_secs: Option<u64>,
    /// Skipped with `--no-maintenance=<app>`.
    pub skipped: bool,
    /// Read-only mode of each database.
    pub db: Vec<DbReadOnly>,
}

/// Read-only mode of one database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbReadOnly {
    pub which: DbWhich,
    pub state: ReadOnlyState,
    pub last_probe: Option<ProbeRecord>,
}

/// The database the move comes from or goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbWhich {
    Old,
    New,
}

/// Where read-only mode of a database stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadOnlyState {
    On,
    /// Writes work again; the read-only machinery is still to be removed.
    OffPendingDrop,
    Dropped,
}

/// The last write probe against a database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRecord {
    pub at: Timestamp,
    /// The probe saw what the mode promises (a refused write while on, a write that works
    /// while off).
    pub ok: bool,
    pub detail: String,
}

/// A redirect from an address the app left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// The Hosting site that carries the rule.
    pub site: String,
    pub status: RedirectStatus,
    /// The Hosting redirect rule (`regex` source and destination).
    pub rule: String,
}

/// HTTP status of the redirect: 302 while the move may still be aborted, 301 after cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub enum RedirectStatus {
    Found,
    MovedPermanently,
}

/// The number is not a redirect status zcd uses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("redirect status {0} is neither 302 nor 301")]
pub struct InvalidRedirectStatus(pub u16);

impl TryFrom<u16> for RedirectStatus {
    type Error = InvalidRedirectStatus;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            302 => Ok(Self::Found),
            301 => Ok(Self::MovedPermanently),
            other => Err(InvalidRedirectStatus(other)),
        }
    }
}

impl From<RedirectStatus> for u16 {
    fn from(value: RedirectStatus) -> Self {
        match value {
            RedirectStatus::Found => 302,
            RedirectStatus::MovedPermanently => 301,
        }
    }
}

/// `graduate/<app>.json` in the state bucket of the zero-cost project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pointer {
    pub to_project: ProjectId,
    pub stage: PointerStage,
}

/// How far the move got: a stage, or `done` after cleanup. Ordered as the move runs. `back`:
/// a later `zcd downgrade` brought the app back and cleaned up; the pointer only still names
/// the paid project, `zcd ls` no longer lists the app as moved, and the next move starts over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PointerStage {
    Create,
    Ci,
    Data,
    Switch,
    Cleanup,
    Done,
    Back,
}

impl From<Stage> for PointerStage {
    fn from(value: Stage) -> Self {
        match value {
            Stage::Create => Self::Create,
            Stage::Ci => Self::Ci,
            Stage::Data => Self::Data,
            Stage::Switch => Self::Switch,
            Stage::Cleanup => Self::Cleanup,
        }
    }
}

/// Attempts of a pointer write that lost a race.
const POINTER_ATTEMPTS: usize = 5;

/// Writes the pointer at `at` (`graduate/<app>.json` of the zero-cost project).
///
/// The one rule for the pointer: it names the furthest stage the move into `to_project` has
/// reached, and it never goes back within that move. Every stage moves it to its own stage once
/// the stage is finished (the data stage already when it starts, so that `zcd ls` shows the
/// window), the cleanup stage to `done`. With `forward` a pointer that already names a later
/// stage of the same paid project is left as it is: a repeated plan of an earlier stage cannot
/// set it back. Only an abort writes without `forward` (back to `create`: the paid project
/// stays, the move starts again from there).
pub async fn write_pointer(
    objects: &dyn StateStore,
    at: &ObjectName,
    to_project: &ProjectId,
    stage: PointerStage,
    forward: bool,
) -> Result<(), PortError> {
    let wanted = Pointer {
        to_project: to_project.clone(),
        stage,
    };
    let bytes = serde_json::to_vec_pretty(&wanted).map_err(|err| PortError::InvalidArgument {
        message: format!("cannot encode the pointer: {err}"),
    })?;
    for _ in 0..POINTER_ATTEMPTS {
        let precondition = match objects.read(at).await? {
            Some(stored) => {
                // A pointer that says the app is back belongs to no move: the next one starts over.
                if let Ok(current) = serde_json::from_slice::<Pointer>(&stored.bytes)
                    && (current == wanted
                        || (forward
                            && current.to_project == *to_project
                            && current.stage != PointerStage::Back
                            && current.stage >= stage))
                {
                    return Ok(());
                }
                WritePrecondition::GenerationMatch(stored.generation)
            }
            None => WritePrecondition::DoesNotExist,
        };
        match objects.write(at, &bytes, precondition).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(PortError::Conflict {
        resource: format!("gs://{}/{}", at.bucket, at.object),
    })
}

/// The pointer stage a finished `stage` leaves: the stage itself, `done` after cleanup.
pub fn finished_pointer_stage(stage: Stage) -> PointerStage {
    match stage {
        Stage::Cleanup => PointerStage::Done,
        other => other.into(),
    }
}

/// Marker of an abort under way: the first thing an abort records. While it is there only
/// `--abort` may continue; a plan of a stage is refused.
pub const STEP_ABORT_STARTED: &str = "abort-started";

/// The marker the step runner records once every step of `stage` is done
/// (`stage-<stage>-done`). Step modules never use the `stage-` prefix.
pub fn stage_done_id(stage: Stage) -> StepId {
    StepId(format!("stage-{}-done", stage.as_str()))
}

/// The marker the step runner records before it starts an irreversible step
/// (`<step>-started`): from then on the step may have taken effect, so it gates `--abort` as if it
/// were done.
pub fn started_id(id: &StepId) -> StepId {
    StepId(format!("{id}-started"))
}

/// `gs://zcd-state-<number>/graduate/progress.json` of the paid project.
pub fn progress_location(paid_project: ProjectNumber) -> ObjectName {
    ObjectName {
        bucket: state_bucket(paid_project),
        object: PROGRESS_OBJECT.to_owned(),
    }
}

/// `gs://zcd-state-<number>/graduate/<app>.json` of the zero-cost project.
pub fn pointer_location(zero_cost_project: ProjectNumber, app: &str) -> ObjectName {
    ObjectName {
        bucket: state_bucket(zero_cost_project),
        object: pointer_object(app),
    }
}

impl Progress {
    /// Every step of `stage` is done in the current move.
    pub fn stage_finished(&self, stage: Stage) -> bool {
        self.is_done(stage_done_id(stage).as_str())
    }

    /// An abort of the current move started and has not finished.
    pub fn aborting(&self) -> bool {
        self.is_done(STEP_ABORT_STARTED)
    }

    /// Step `id` is done or, for an irreversible step, was started: it may have taken effect.
    pub fn done_or_started(&self, id: &str) -> bool {
        self.is_done(id)
            || self.done_steps.iter().any(|done| {
                done.as_str()
                    .strip_suffix("-started")
                    .is_some_and(|base| base == id)
            })
    }
}

/// Why a stage cannot be planned now.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StageRefusal {
    /// `--stage` named a stage whose predecessor is not finished.
    #[error(
        "stage {stage} needs stage {unfinished} finished first: run `zcd {command} --stage \
         {unfinished}` (or `zcd {command}` without --stage)"
    )]
    Unfinished {
        command: &'static str,
        stage: Stage,
        unfinished: Stage,
    },
    /// An abort is half done.
    #[error(
        "an abort of this move is under way: run `zcd {command} --abort` again to finish it \
         before planning a stage"
    )]
    Aborting { command: &'static str },
    /// A later stage is recorded as finished while an earlier one is not: the object was not
    /// written by this zcd.
    #[error(
        "the progress object says stage {finished} is finished but stage {unfinished} is not: \
         it was not written by zcd; refusing (fail closed)"
    )]
    Inconsistent { finished: Stage, unfinished: Stage },
}

impl From<StageRefusal> for super::GraduateError {
    fn from(refusal: StageRefusal) -> Self {
        Self::Refused(refusal.to_string())
    }
}

/// Why `--abort` is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AbortRefusal {
    /// Read-only mode of the new database was lifted (or its lifting started).
    #[error(
        "the new database of {app} is writable: users may have written to it, and an abort \
         would throw that away. Run `zcd {command} --resume` to finish the switch stage, then \
         `zcd {back}` to move the app back"
    )]
    NewDatabaseWritable {
        app: String,
        command: &'static str,
        back: &'static str,
    },
    /// The redirect to the app's own domain became permanent (or that started).
    #[error(
        "the redirect from the old address of {app} is permanent (301): browsers keep it for \
         good, so the move cannot be aborted; run `zcd {back}` to move the app back"
    )]
    PermanentRedirect { app: String, back: &'static str },
}

impl From<AbortRefusal> for super::GraduateError {
    fn from(refusal: AbortRefusal) -> Self {
        Self::Refused(refusal.to_string())
    }
}

/// Whether `--abort` may take the current move back: refused once read-only mode of the new
/// database was lifted (users may have written there), once the old service started pointing at
/// the new database without maintenance mode (the same: it was never read-only), or the redirect
/// became a 301 (browsers keep it), counting a step that was started and may have taken effect as
/// done.
pub fn abort_allowed(progress: &Progress) -> Result<(), AbortRefusal> {
    let back = match progress.direction {
        Direction::Up => Direction::Down,
        Direction::Down => Direction::Up,
    }
    .command();
    let unguarded_rewire =
        progress.maintenance.skipped && progress.done_or_started(STEP_OLD_SERVICE_TO_NEW_DB);
    if progress.done_or_started(STEP_NEW_DB_READ_ONLY_LIFTED) || unguarded_rewire {
        return Err(AbortRefusal::NewDatabaseWritable {
            app: progress.app.clone(),
            command: progress.direction.command(),
            back,
        });
    }
    if progress.done_or_started(STEP_REDIRECT_301) {
        return Err(AbortRefusal::PermanentRedirect {
            app: progress.app.clone(),
            back,
        });
    }
    Ok(())
}

/// Reads the progress object of `app`'s move out of `from_project`, `None` if no move recorded
/// one yet: no pointer in the zero-cost project. Until the `create` stage writes the pointer, it
/// finds its progress from the resources it already made.
///
/// A pointer without its progress object, an object that does not parse, or one about another
/// app or other projects fails closed.
pub async fn load(
    projects: &dyn ProjectsApi,
    objects: &dyn StateStore,
    from_project: &ProjectId,
    app: &str,
) -> Result<Option<Progress>, PortError> {
    let from_number = project_number(projects, from_project).await?;
    let pointer_at = pointer_location(from_number, app);
    let Some(stored) = objects.read(&pointer_at).await? else {
        return Ok(None);
    };
    let pointer: Pointer = serde_json::from_slice(&stored.bytes)
        .map_err(|err| corrupt(&pointer_at, &err.to_string()))?;
    let to_number = project_number(projects, &pointer.to_project).await?;
    let progress_at = progress_location(to_number);
    let Some(stored) = objects.read(&progress_at).await? else {
        return Err(corrupt(
            &progress_at,
            &format!(
                "missing, though gs://{}/{} points to it",
                pointer_at.bucket, pointer_at.object
            ),
        ));
    };
    let progress = parse_progress(&progress_at, &stored.bytes)?;
    if progress.app != app
        || &progress.from_project != from_project
        || progress.to_project != pointer.to_project
    {
        return Err(corrupt(
            &progress_at,
            &format!(
                "it records app {} moving from {} to {}, the pointer says {app} from \
                 {from_project} to {}",
                progress.app, progress.from_project, progress.to_project, pointer.to_project
            ),
        ));
    }
    Ok(Some(progress))
}

/// Parses a progress object of the schema this zcd writes.
pub fn parse_progress(at: &ObjectName, bytes: &[u8]) -> Result<Progress, PortError> {
    let progress: Progress =
        serde_json::from_slice(bytes).map_err(|err| corrupt(at, &err.to_string()))?;
    if progress.schema != PROGRESS_SCHEMA {
        return Err(corrupt(
            at,
            &format!(
                "schema {} (this zcd knows {PROGRESS_SCHEMA}); update zcd",
                progress.schema
            ),
        ));
    }
    Ok(progress)
}

/// A progress or pointer object zcd cannot trust.
pub(crate) fn corrupt(at: &ObjectName, why: &str) -> PortError {
    PortError::Unsupported {
        message: format!(
            "gs://{}/{} cannot be used ({why}); refusing (fail closed)",
            at.bucket, at.object
        ),
    }
}

async fn project_number(
    projects: &dyn ProjectsApi,
    project: &ProjectId,
) -> Result<ProjectNumber, PortError> {
    match projects.get_project(project).await? {
        Some(found) => Ok(found.number),
        None => Err(PortError::NotFound {
            resource: format!("project {project}"),
        }),
    }
}

/// The stage a plan without `--stage` runs: `create` with no move recorded or for a move in
/// the other direction, else the first stage of the current move that is not finished. With
/// every stage finished it is `cleanup` again, whose plan has nothing left to do.
pub fn next_stage(
    progress: Option<&Progress>,
    direction: Direction,
) -> Result<Stage, StageRefusal> {
    let Some(progress) = progress.filter(|progress| progress.direction == direction) else {
        return Ok(Stage::Create);
    };
    if progress.aborting() {
        return Err(StageRefusal::Aborting {
            command: direction.command(),
        });
    }
    let first_open = Stage::ALL
        .into_iter()
        .find(|stage| !progress.stage_finished(*stage));
    let Some(unfinished) = first_open else {
        return Ok(Stage::Cleanup);
    };
    if let Some(finished) = Stage::ALL
        .into_iter()
        .filter(|stage| *stage > unfinished)
        .find(|stage| progress.stage_finished(*stage))
    {
        return Err(StageRefusal::Inconsistent {
            finished,
            unfinished,
        });
    }
    Ok(unfinished)
}

/// Whether `--stage <stage>` may be planned: every stage before it is finished in the current
/// move (a finished stage may run again: its plan has nothing left to do) and no abort is under
/// way.
pub fn check_stage(
    progress: Option<&Progress>,
    direction: Direction,
    stage: Stage,
) -> Result<(), StageRefusal> {
    let next = next_stage(progress, direction)?;
    if stage <= next {
        return Ok(());
    }
    Err(StageRefusal::Unfinished {
        command: direction.command(),
        stage,
        unfinished: next,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timestamp(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn progress() -> Progress {
        Progress {
            schema: PROGRESS_SCHEMA,
            app: "shop".into(),
            direction: Direction::Up,
            from_project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            billing: BillingMode::Own,
            stage: Stage::Data,
            done_steps: vec![
                StepId::parse("create-project").expect("id"),
                StepId::parse("ci-mark-old-service").expect("id"),
            ],
            maintenance: Maintenance {
                on: true,
                filter: true,
                since: Some(timestamp("2026-12-13T10:00:00Z")),
                planned_secs: Some(600),
                skipped: false,
                db: vec![DbReadOnly {
                    which: DbWhich::Old,
                    state: ReadOnlyState::OffPendingDrop,
                    last_probe: Some(ProbeRecord {
                        at: timestamp("2026-12-13T10:01:00Z"),
                        ok: true,
                        detail: "write refused".into(),
                    }),
                }],
            },
            pending_operation: Some(PendingOperation {
                step: StepId::parse("create-database").expect("id"),
                name: "projects/zcd-shop-9b8c7d/operations/op-1".into(),
            }),
            digest: Some(format!("sha256:{}", "ab".repeat(32))),
            collections: vec!["orders".into()],
            restored_by_zcd: Vec::new(),
            redirects: vec![Redirect {
                site: "zcd-home-4f2a1c".into(),
                status: RedirectStatus::Found,
                rule: "^/shop(?:/(?P<rest>.*))?$".into(),
            }],
            started_at: timestamp("2026-12-13T09:00:00Z"),
            graduate: None,
        }
    }

    #[test]
    fn progress_round_trips_with_the_documented_field_names() {
        let progress = progress();
        let json = serde_json::to_value(&progress).expect("encodes");
        assert_eq!(json["direction"], "up");
        assert_eq!(json["billing"], "own");
        assert_eq!(json["stage"], "data");
        assert_eq!(json["done_steps"][1], "ci-mark-old-service");
        assert_eq!(json["maintenance"]["db"][0]["which"], "old");
        assert_eq!(json["maintenance"]["db"][0]["state"], "off-pending-drop");
        assert_eq!(json["redirects"][0]["status"], 302);
        assert_eq!(json["maintenance"]["planned_secs"], 600);
        let back: Progress = serde_json::from_value(json).expect("decodes");
        assert_eq!(back, progress);
    }

    #[test]
    fn progress_with_a_bad_field_is_refused() {
        let good = serde_json::to_value(progress()).expect("encodes");
        let mut unknown = good.clone();
        unknown["billing_account"] = "000000-000000-000000".into();
        let mut step = good.clone();
        step["done_steps"][0] = "Create Project".into();
        let mut status = good;
        status["redirects"][0]["status"] = 307.into();
        for bad in [unknown, step, status] {
            assert!(
                serde_json::from_value::<Progress>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn pointers_round_trip_and_end_with_done() {
        for stage in Stage::ALL
            .into_iter()
            .map(PointerStage::from)
            .chain([PointerStage::Done, PointerStage::Back])
        {
            let pointer = Pointer {
                to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
                stage,
            };
            let json = serde_json::to_string(&pointer).expect("encodes");
            let back: Pointer = serde_json::from_str(&json).expect("decodes");
            assert_eq!(back, pointer);
        }
        let done = serde_json::to_value(Pointer {
            to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            stage: PointerStage::Done,
        })
        .expect("encodes");
        assert_eq!(
            done,
            serde_json::json!({"to_project": "zcd-shop-9b8c7d", "stage": "done"})
        );
        assert_eq!(pointer_object("shop"), "graduate/shop.json");
    }

    #[test]
    fn step_ids_are_strict() {
        for good in ["create-project", "data-copy-2"] {
            assert!(StepId::parse(good).is_ok(), "{good}");
        }
        for bad in ["", "-a", "a-", "a--b", "Create", "a_b", "a b"] {
            assert_eq!(StepId::parse(bad), Err(InvalidStepId(bad.into())), "{bad}");
        }
    }
}

#[cfg(test)]
mod move_tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn graduating() -> Progress {
        let mut progress = Progress::start(
            "shop",
            Direction::Up,
            ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            BillingMode::Own,
            at("2026-12-13T09:00:00Z"),
        );
        progress.mark_done(StepId::known(STEP_RESTORE_DONE));
        progress.mark_done(StepId::known(STEP_NEW_DB_READ_ONLY_LIFTED));
        progress.redirects.push(Redirect {
            site: "zcd-home-4f2a1c".into(),
            status: RedirectStatus::MovedPermanently,
            rule: "^/shop(?:/(?P<rest>.*))?$".into(),
        });
        progress.maintenance.on = true;
        progress
    }

    #[test]
    fn steps_are_recorded_once() {
        let mut progress = graduating();
        progress.mark_done(StepId::known(STEP_RESTORE_DONE));
        assert_eq!(progress.done_steps.len(), 2);
        assert!(progress.is_done(STEP_NEW_DB_READ_ONLY_LIFTED));
        assert!(!progress.is_done(STEP_REDIRECT_301));
    }

    #[test]
    fn a_move_the_other_way_starts_from_nothing_done_and_keeps_the_redirects() {
        let mut progress = graduating();
        progress.begin_move(Direction::Up, BillingMode::Own, at("2026-12-14T09:00:00Z"));
        assert_eq!(
            progress,
            graduating(),
            "the same direction continues the move"
        );

        progress.begin_move(
            Direction::Down,
            BillingMode::Own,
            at("2026-12-20T09:00:00Z"),
        );
        assert_eq!(progress.direction, Direction::Down);
        assert_eq!(progress.stage, Stage::Create);
        assert!(progress.done_steps.is_empty());
        assert!(!progress.is_done(STEP_NEW_DB_READ_ONLY_LIFTED));
        assert_eq!(progress.maintenance, Maintenance::default());
        assert_eq!(progress.redirects, graduating().redirects);
        assert_eq!(progress.started_at, at("2026-12-20T09:00:00Z"));
    }

    #[test]
    fn a_finished_abort_leaves_nothing_done_for_the_next_move() {
        let mut progress = graduating();
        progress.finish_abort(at("2026-12-15T09:00:00Z"));
        assert!(progress.done_steps.is_empty());
        assert_eq!(progress.direction, Direction::Up);
        assert_eq!(progress.redirects, graduating().redirects);
    }

    #[test]
    fn without_a_recorded_move_the_first_stage_is_create() {
        assert_eq!(next_stage(None, Direction::Up), Ok(Stage::Create));
        assert_eq!(
            next_stage(Some(&graduating()), Direction::Down),
            Ok(Stage::Create)
        );
        assert_eq!(
            next_stage(Some(&graduating()), Direction::Up),
            Ok(Stage::Create)
        );
    }

    #[test]
    fn the_next_stage_is_the_first_unfinished_one_and_a_later_one_waits_for_it() {
        let mut progress = graduating();
        progress.done_steps.clear();
        progress.mark_done(stage_done_id(Stage::Create));
        assert_eq!(next_stage(Some(&progress), Direction::Up), Ok(Stage::Ci));
        assert_eq!(
            check_stage(Some(&progress), Direction::Up, Stage::Create),
            Ok(())
        );
        assert_eq!(
            check_stage(Some(&progress), Direction::Up, Stage::Ci),
            Ok(())
        );
        let refused = check_stage(Some(&progress), Direction::Up, Stage::Switch);
        assert_eq!(
            refused,
            Err(StageRefusal::Unfinished {
                command: "graduate",
                stage: Stage::Switch,
                unfinished: Stage::Ci,
            })
        );
        assert!(
            refused
                .expect_err("refused")
                .to_string()
                .contains("--stage ci")
        );
        assert_eq!(
            check_stage(None, Direction::Down, Stage::Data),
            Err(StageRefusal::Unfinished {
                command: "downgrade",
                stage: Stage::Data,
                unfinished: Stage::Create,
            })
        );

        for stage in Stage::ALL {
            progress.mark_done(stage_done_id(stage));
        }
        assert_eq!(
            next_stage(Some(&progress), Direction::Up),
            Ok(Stage::Cleanup)
        );
    }

    #[test]
    fn a_stage_recorded_out_of_order_or_an_abort_under_way_is_refused() {
        let mut progress = graduating();
        progress.mark_done(stage_done_id(Stage::Create));
        progress.mark_done(stage_done_id(Stage::Data));
        assert_eq!(
            next_stage(Some(&progress), Direction::Up),
            Err(StageRefusal::Inconsistent {
                finished: Stage::Data,
                unfinished: Stage::Ci,
            })
        );
        let mut aborting = graduating();
        aborting.mark_done(StepId::known(STEP_ABORT_STARTED));
        assert!(aborting.aborting());
        assert_eq!(
            check_stage(Some(&aborting), Direction::Up, Stage::Create),
            Err(StageRefusal::Aborting {
                command: "graduate"
            })
        );
        assert_eq!(
            next_stage(Some(&aborting), Direction::Down),
            Ok(Stage::Create),
            "a move the other way starts over"
        );
    }

    #[test]
    fn abort_is_refused_once_the_new_database_is_writable_or_the_redirect_is_permanent() {
        let start = || {
            Progress::start(
                "shop",
                Direction::Up,
                ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
                BillingMode::Own,
                at("2026-12-13T09:00:00Z"),
            )
        };
        let mut progress = start();
        progress.mark_done(StepId::known(STEP_RESTORE_DONE));
        assert_eq!(abort_allowed(&progress), Ok(()));

        let lifted = StepId::known(STEP_NEW_DB_READ_ONLY_LIFTED);
        for id in [started_id(&lifted), lifted] {
            let mut progress = start();
            progress.mark_done(id);
            let refused = abort_allowed(&progress).expect_err("refused");
            assert!(matches!(refused, AbortRefusal::NewDatabaseWritable { .. }));
            assert!(refused.to_string().contains("zcd downgrade"), "{refused}");
        }
        let permanent = StepId::known(STEP_REDIRECT_301);
        for id in [started_id(&permanent), permanent] {
            let mut progress = start();
            progress.mark_done(id);
            assert!(matches!(
                abort_allowed(&progress),
                Err(AbortRefusal::PermanentRedirect { .. })
            ));
        }
        let mut down = start();
        down.direction = Direction::Down;
        down.mark_done(StepId::known(STEP_NEW_DB_READ_ONLY_LIFTED));
        assert!(
            abort_allowed(&down)
                .expect_err("refused")
                .to_string()
                .contains("zcd graduate")
        );
        // A step whose name only ends like a marker does not count.
        let mut other = start();
        other.mark_done(StepId::known("redirect-301x-started"));
        assert_eq!(abort_allowed(&other), Ok(()));
    }

    #[test]
    fn markers_are_valid_step_ids_that_no_stage_step_uses() {
        for stage in Stage::ALL {
            let id = stage_done_id(stage);
            assert_eq!(StepId::parse(id.as_str()), Ok(id.clone()));
            assert!(id.as_str().starts_with("stage-"));
        }
        let started = started_id(&StepId::known(STEP_REDIRECT_301));
        assert_eq!(started.as_str(), "redirect-301-started");
        assert_eq!(StepId::parse(started.as_str()), Ok(started));
        assert_eq!(
            progress_location(ProjectNumber(7)),
            ObjectName {
                bucket: "zcd-state-7".into(),
                object: PROGRESS_OBJECT.into(),
            }
        );
        assert_eq!(
            pointer_location(ProjectNumber(7), "shop").object,
            "graduate/shop.json"
        );
    }
}
