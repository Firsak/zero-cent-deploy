//! The order of maintenance mode: which revision of which service points at which database with
//! or without the maintenance filter, and when each database is read-only.
//!
//! The data stage turns maintenance mode on ([`on_sequence`]), the switch stage turns it off
//! ([`off_sequence`]) and `--abort` takes it back ([`abort_sequence`]). The stages run these
//! steps (with their own steps around them) through the step runner; this module also holds the
//! model ([`MaintenanceState`], [`apply`]) and the checks ([`check_state`],
//! [`check_transition`], [`check_discarded_writes`]) the order is proved against: an apply
//! interrupted after any step, then continued with `--resume` or taken back with `--abort`,
//! never lets a write reach a database the move then throws away, and never has two databases
//! taking writes.
//!
//! A "filter" here is the maintenance revision of a service: the `zcd-maintenance=on` label (a
//! deploy is refused), `ZCD_MAINTENANCE=1`, and the filter container in front of the app unless
//! it is turned off (`--no-maintenance-filter`, or a filter that did not start). The guarantee
//! is the database's read-only mode; the filter only shows users a clear page.
//!
//! The rules:
//! * the filter leaves a service only with a revision that, at the same time or before, points
//!   it at the database that stays and already takes writes;
//! * read-only mode of a database is lifted only while every service that points at it has the
//!   filter;
//! * once the copy is taken, the old database never takes writes again unless the move is
//!   aborted; until the move can no longer be aborted, the new database never takes writes.

use serde::{Deserialize, Serialize};

use super::engine::EngineStep;
use super::progress::{
    DbWhich, STEP_NEW_DB_READ_ONLY_LIFTED, STEP_OLD_SERVICE_TO_NEW_DB, STEP_RESTORE_DONE, StepId,
};

/// What the move does with the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataMove {
    /// Postgres (Neon or `api-postgres-micro`) into a new Cloud SQL database. The instance is
    /// empty (and writable, nothing points at it) until the restore; the new service is made
    /// after it.
    CloudSql,
    /// Firestore into the paid project's `(default)`. The new service exists from the create
    /// stage, and its account may only read there.
    Firestore,
    /// Both services use one database (Neon stays Neon) or none (static): no maintenance mode,
    /// no write can be lost.
    Shared,
}

/// Which service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Svc {
    /// The app's service in the zero-cost project (the source of a graduate).
    Old,
    /// The app's service in the target project.
    New,
}

/// A step of maintenance mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum MaintenanceStep {
    /// A revision of the service with the filter (same database); waits until it has 100 % of
    /// the traffic.
    FilterOn { service: Svc },
    /// Read-only mode of the old database.
    OldReadOnly,
    /// A probe sees the old database refuse writes.
    ProbeOldReadOnly,
    /// The copy of the read-only old database is in the new database.
    Copy,
    /// Read-only mode of the new database, before any service is pointed at it.
    NewReadOnly,
    /// The new service is made (Cloud SQL): with the filter, on the new database, closed.
    CreateNewService,
    /// A revision of the old service with the filter on the new database.
    OldServiceToNewDb,
    /// Read-only mode of the new database is lifted. Irreversible: from here on `--abort` is
    /// refused.
    LiftNewReadOnly,
    /// A probe sees a write to the new database work.
    ProbeNewWritable,
    /// A revision of the service without the filter (on the new database).
    FilterOff { service: Svc },
    /// `--abort`: read-only mode of the old database is lifted while the filter is still on.
    LiftOldReadOnly,
    /// `--abort`: a probe sees a write to the old database work.
    ProbeOldWritable,
    /// `--abort`: one revision of the old service, back on the old database and without the
    /// filter.
    OldServiceBack,
    /// `--abort`: the new service goes, with its filter and the read-only new database.
    RemoveNewService,
}

impl MaintenanceStep {
    /// The line the plan prints.
    pub fn describe(&self) -> String {
        match self {
            Self::FilterOn { service } => format!(
                "deploy a revision of the {} service with the maintenance filter and wait for \
                 all of its traffic",
                service_name(*service)
            ),
            Self::OldReadOnly => "make the old database read-only".to_owned(),
            Self::ProbeOldReadOnly => {
                "check with a write probe that the old database refuses writes".to_owned()
            }
            Self::Copy => "copy the read-only old database into the new one".to_owned(),
            Self::NewReadOnly => "make the new database read-only".to_owned(),
            Self::CreateNewService => {
                "deploy the new service on the new database, with the maintenance filter and \
                 closed"
                    .to_owned()
            }
            Self::OldServiceToNewDb => {
                "deploy a revision of the old service on the new database, with the maintenance \
                 filter"
                    .to_owned()
            }
            Self::LiftNewReadOnly => "make the new database writable; after this the move \
                                      cannot be aborted"
                .to_owned(),
            Self::ProbeNewWritable => {
                "check with a write probe that the new database takes writes".to_owned()
            }
            Self::FilterOff { service } => format!(
                "deploy a revision of the {} service without the maintenance filter",
                service_name(*service)
            ),
            Self::LiftOldReadOnly => "make the old database writable again".to_owned(),
            Self::ProbeOldWritable => {
                "check with a write probe that the old database takes writes".to_owned()
            }
            Self::OldServiceBack => {
                "deploy one revision of the old service on the old database without the \
                 maintenance filter"
                    .to_owned()
            }
            Self::RemoveNewService => "delete the new service".to_owned(),
        }
    }
}

fn service_name(service: Svc) -> &'static str {
    match service {
        Svc::Old => "old",
        Svc::New => "new",
    }
}

impl EngineStep for MaintenanceStep {
    fn id(&self) -> StepId {
        let id = match self {
            Self::FilterOn { service: Svc::Old } => "data-filter-on-old",
            Self::FilterOn { service: Svc::New } => "data-filter-on-new",
            Self::OldReadOnly => "data-old-read-only",
            Self::ProbeOldReadOnly => "data-probe-old-read-only",
            Self::Copy => STEP_RESTORE_DONE,
            Self::NewReadOnly => "data-new-read-only",
            Self::CreateNewService => "data-create-new-service",
            Self::OldServiceToNewDb => STEP_OLD_SERVICE_TO_NEW_DB,
            Self::LiftNewReadOnly => STEP_NEW_DB_READ_ONLY_LIFTED,
            Self::ProbeNewWritable => "switch-probe-new-writable",
            Self::FilterOff { service: Svc::Old } => "switch-filter-off-old",
            Self::FilterOff { service: Svc::New } => "switch-filter-off-new",
            Self::LiftOldReadOnly => "abort-lift-old-read-only",
            Self::ProbeOldWritable => "abort-probe-old-writable",
            Self::OldServiceBack => "abort-old-service-back",
            Self::RemoveNewService => "abort-remove-new-service",
        };
        StepId::known(id)
    }

    fn touches_old_service(&self) -> bool {
        matches!(
            self,
            Self::FilterOn { service: Svc::Old }
                | Self::OldServiceToNewDb
                | Self::FilterOff { service: Svc::Old }
                | Self::OldServiceBack
        )
    }

    fn irreversible(&self) -> bool {
        matches!(self, Self::LiftNewReadOnly)
    }
}

/// Maintenance mode on, in the data stage: the filter on every service there is (new revisions,
/// all traffic on them), then the old database read-only and probed; the copy; the new database
/// read-only before any service points at it; for Cloud SQL the new service, made with the
/// filter; the old service on the new database, still with the filter.
pub fn on_sequence(data: DataMove) -> Vec<MaintenanceStep> {
    use MaintenanceStep::*;
    match data {
        DataMove::CloudSql => vec![
            FilterOn { service: Svc::Old },
            OldReadOnly,
            ProbeOldReadOnly,
            Copy,
            NewReadOnly,
            CreateNewService,
            OldServiceToNewDb,
        ],
        DataMove::Firestore => vec![
            FilterOn { service: Svc::Old },
            FilterOn { service: Svc::New },
            OldReadOnly,
            ProbeOldReadOnly,
            Copy,
            NewReadOnly,
            OldServiceToNewDb,
        ],
        DataMove::Shared => Vec::new(),
    }
}

/// Maintenance mode off, in the switch stage, both services on the new database: its read-only
/// mode lifted and probed, then revisions of both services without the filter. The old database
/// stays read-only until cleanup.
pub fn off_sequence(data: DataMove) -> Vec<MaintenanceStep> {
    use MaintenanceStep::*;
    match data {
        DataMove::CloudSql | DataMove::Firestore => vec![
            LiftNewReadOnly,
            ProbeNewWritable,
            FilterOff { service: Svc::Old },
            FilterOff { service: Svc::New },
        ],
        DataMove::Shared => Vec::new(),
    }
}

/// `--abort` from any point before the new database became writable: the old database writable
/// again while the filter stays, one revision of the old service back on it without the filter,
/// then the new service goes with its filter. Every step leaves alone what is already as it
/// should be, so the sequence also covers a step that was interrupted before it was recorded.
pub fn abort_sequence(data: DataMove) -> Vec<MaintenanceStep> {
    use MaintenanceStep::*;
    match data {
        DataMove::CloudSql | DataMove::Firestore => vec![
            LiftOldReadOnly,
            ProbeOldWritable,
            OldServiceBack,
            RemoveNewService,
        ],
        DataMove::Shared => vec![OldServiceBack, RemoveNewService],
    }
}

/// A service in the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceModel {
    /// The database its revision points at.
    pub db: DbWhich,
    /// Its revision is the maintenance revision.
    pub filter: bool,
}

/// What maintenance mode is made of, as the model sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MaintenanceState {
    pub old_service: Option<ServiceModel>,
    pub new_service: Option<ServiceModel>,
    pub old_db_read_only: bool,
    /// `None`: there is no new database ([`DataMove::Shared`]).
    pub new_db_read_only: Option<bool>,
    /// The copy of the old database is in the new one.
    pub copied: bool,
    /// Read-only mode of the new database was lifted.
    pub new_lifted: bool,
}

impl MaintenanceState {
    /// Before the data stage: the old service on the old, writable database.
    pub fn before_data(data: DataMove) -> Self {
        let old = ServiceModel {
            db: DbWhich::Old,
            filter: false,
        };
        let (new_service, new_db_read_only) = match data {
            DataMove::CloudSql => (None, Some(false)),
            DataMove::Firestore => (
                Some(ServiceModel {
                    db: DbWhich::New,
                    filter: false,
                }),
                Some(true),
            ),
            DataMove::Shared => (Some(old), None),
        };
        Self {
            old_service: Some(old),
            new_service,
            old_db_read_only: false,
            new_db_read_only,
            copied: false,
            new_lifted: false,
        }
    }

    fn services(&self) -> impl Iterator<Item = ServiceModel> + '_ {
        self.old_service.into_iter().chain(self.new_service)
    }

    fn service_mut(&mut self, service: Svc) -> &mut Option<ServiceModel> {
        match service {
            Svc::Old => &mut self.old_service,
            Svc::New => &mut self.new_service,
        }
    }

    /// The database exists and is not read-only.
    pub fn writable(&self, db: DbWhich) -> bool {
        match db {
            DbWhich::Old => !self.old_db_read_only,
            DbWhich::New => self.new_db_read_only == Some(false),
        }
    }

    /// Writes reach the database: it is writable and a service points at it. A closed service
    /// counts too: its ID-token checks and a deploy's smoke test reach it.
    pub fn takes_writes(&self, db: DbWhich) -> bool {
        self.writable(db) && self.services().any(|service| service.db == db)
    }
}

/// A step the model cannot take in this state: the sequence is wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    #[error("{0:?}: there is no such service")]
    NoService(MaintenanceStep),
    #[error("{0:?}: there is no new database")]
    NoNewDatabase(MaintenanceStep),
    #[error("{0:?}: the probe saw the opposite")]
    ProbeFailed(MaintenanceStep),
    #[error("copy of a database that still takes writes")]
    CopyOfWritable,
}

/// Takes `step` in `state`. Every step is idempotent: taking it again changes nothing.
pub fn apply(state: &mut MaintenanceState, step: MaintenanceStep) -> Result<(), ModelError> {
    use MaintenanceStep::*;
    match step {
        FilterOn { service } | FilterOff { service } => {
            let filter = matches!(step, FilterOn { .. });
            let found = state
                .service_mut(service)
                .as_mut()
                .ok_or(ModelError::NoService(step))?;
            found.filter = filter;
        }
        OldReadOnly => state.old_db_read_only = true,
        ProbeOldReadOnly => {
            if !state.old_db_read_only {
                return Err(ModelError::ProbeFailed(step));
            }
        }
        Copy => {
            if state.writable(DbWhich::Old) {
                return Err(ModelError::CopyOfWritable);
            }
            new_db(state, step)?;
            state.copied = true;
        }
        NewReadOnly => *new_db(state, step)? = true,
        CreateNewService => {
            new_db(state, step)?;
            state.new_service = Some(ServiceModel {
                db: DbWhich::New,
                filter: true,
            });
        }
        OldServiceToNewDb => {
            new_db(state, step)?;
            state.old_service = Some(ServiceModel {
                db: DbWhich::New,
                filter: true,
            });
        }
        LiftNewReadOnly => {
            *new_db(state, step)? = false;
            state.new_lifted = true;
        }
        ProbeNewWritable => {
            if *new_db(state, step)? {
                return Err(ModelError::ProbeFailed(step));
            }
        }
        LiftOldReadOnly => state.old_db_read_only = false,
        ProbeOldWritable => {
            if state.old_db_read_only {
                return Err(ModelError::ProbeFailed(step));
            }
        }
        OldServiceBack => {
            state.old_service = Some(ServiceModel {
                db: DbWhich::Old,
                filter: false,
            });
        }
        RemoveNewService => state.new_service = None,
    }
    Ok(())
}

fn new_db(state: &mut MaintenanceState, step: MaintenanceStep) -> Result<&mut bool, ModelError> {
    state
        .new_db_read_only
        .as_mut()
        .ok_or(ModelError::NoNewDatabase(step))
}

/// How a move ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// The switch stage finished: the new database stays.
    Completed,
    /// `--abort` finished: the old database stays.
    Aborted,
}

impl Outcome {
    /// The database that stays the app's database.
    pub fn stays(self, data: DataMove) -> DbWhich {
        match (self, data) {
            (Self::Completed, DataMove::CloudSql | DataMove::Firestore) => DbWhich::New,
            _ => DbWhich::Old,
        }
    }
}

/// A rule of maintenance mode that a state or a step breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Violation {
    #[error("both databases take writes")]
    TwoWritableDatabases,
    #[error(
        "{step:?} removed the filter from a service that does not point at the database that \
         stays and takes writes"
    )]
    FilterOffEarly { step: MaintenanceStep },
    #[error(
        "{step:?} lifted read-only mode while a service pointing at the database had no filter"
    )]
    LiftWithoutFilter { step: MaintenanceStep },
    #[error("the {db:?} database took writes the move throws away")]
    DiscardedWrites { db: DbWhich },
}

/// Never two databases taking writes at once.
pub fn check_state(state: &MaintenanceState) -> Result<(), Violation> {
    if state.takes_writes(DbWhich::Old) && state.takes_writes(DbWhich::New) {
        return Err(Violation::TwoWritableDatabases);
    }
    Ok(())
}

/// The rules of one step from `before` to `after` in a move that ends with `stays` as the app's
/// database: the filter leaves a service only on the database that stays and already takes
/// writes (a service that is deleted takes its filter along); read-only mode is lifted only while
/// every service pointing at the database has the filter.
pub fn check_transition(
    before: &MaintenanceState,
    step: MaintenanceStep,
    after: &MaintenanceState,
    stays: DbWhich,
) -> Result<(), Violation> {
    for (was, now) in [
        (before.old_service, after.old_service),
        (before.new_service, after.new_service),
    ] {
        if let (Some(was), Some(now)) = (was, now)
            && was.filter
            && !now.filter
            && (now.db != stays || !after.writable(stays))
        {
            return Err(Violation::FilterOffEarly { step });
        }
    }
    for db in [DbWhich::Old, DbWhich::New] {
        let lifted = !before.writable(db) && after.writable(db);
        if lifted
            && before
                .services()
                .any(|service| service.db == db && !service.filter)
        {
            return Err(Violation::LiftWithoutFilter { step });
        }
    }
    Ok(())
}

/// No state of a move that ends with `outcome` lets a write reach the database it throws away:
/// the old one once the copy is taken (the move completes), the new one at any time (the move is
/// aborted).
pub fn check_discarded_writes(
    states: &[MaintenanceState],
    outcome: Outcome,
    data: DataMove,
) -> Result<(), Violation> {
    let thrown_away = match (outcome, data) {
        (_, DataMove::Shared) => return Ok(()),
        (Outcome::Completed, _) => DbWhich::Old,
        (Outcome::Aborted, _) => DbWhich::New,
    };
    let breaks = states.iter().any(|state| {
        state.takes_writes(thrown_away) && (thrown_away == DbWhich::New || state.copied)
    });
    if breaks {
        return Err(Violation::DiscardedWrites { db: thrown_away });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOVES: [DataMove; 3] = [DataMove::CloudSql, DataMove::Firestore, DataMove::Shared];

    fn run(data: DataMove, steps: &[MaintenanceStep]) -> Vec<MaintenanceState> {
        let mut state = MaintenanceState::before_data(data);
        let mut states = vec![state];
        for step in steps {
            apply(&mut state, *step).expect("model step");
            states.push(state);
        }
        states
    }

    /// Every rule over the states a step list goes through.
    fn check(data: DataMove, steps: &[MaintenanceStep], outcome: Outcome) -> Result<(), Violation> {
        let states = run(data, steps);
        for state in &states {
            check_state(state)?;
        }
        for (pair, step) in states.windows(2).zip(steps) {
            check_transition(&pair[0], *step, &pair[1], outcome.stays(data))?;
        }
        check_discarded_writes(&states, outcome, data)
    }

    #[test]
    fn maintenance_on_puts_the_filter_on_both_services_before_the_old_database_is_read_only() {
        use MaintenanceStep::*;
        let on = on_sequence(DataMove::Firestore);
        assert_eq!(
            on[..4],
            [
                FilterOn { service: Svc::Old },
                FilterOn { service: Svc::New },
                OldReadOnly,
                ProbeOldReadOnly
            ]
        );
        assert_eq!(
            on_sequence(DataMove::CloudSql)[..3],
            [
                FilterOn { service: Svc::Old },
                OldReadOnly,
                ProbeOldReadOnly
            ]
        );
        for data in [DataMove::CloudSql, DataMove::Firestore] {
            assert_eq!(
                off_sequence(data),
                [
                    LiftNewReadOnly,
                    ProbeNewWritable,
                    FilterOff { service: Svc::Old },
                    FilterOff { service: Svc::New }
                ]
            );
        }
        assert!(on_sequence(DataMove::Shared).is_empty());
        assert!(off_sequence(DataMove::Shared).is_empty());
    }

    #[test]
    fn the_planned_order_keeps_every_rule_to_the_end() {
        for data in MOVES {
            let completed = [on_sequence(data), off_sequence(data)].concat();
            check(data, &completed, Outcome::Completed).expect("completed move");
            let end = *run(data, &completed).last().expect("states");
            assert!(end.services().all(|service| !service.filter), "{data:?}");
            assert!(end.writable(Outcome::Completed.stays(data)));
            if data != DataMove::Shared {
                assert!(end.old_db_read_only, "the old database stays read-only");
                assert!(end.services().all(|service| service.db == DbWhich::New));
            }
        }
    }

    #[test]
    fn every_step_can_be_taken_again() {
        for data in MOVES {
            let steps = [on_sequence(data), off_sequence(data)].concat();
            let mut state = MaintenanceState::before_data(data);
            for step in steps {
                apply(&mut state, step).expect("model step");
                let once = state;
                apply(&mut state, step).expect("again");
                assert_eq!(state, once, "{step:?}");
            }
        }
    }

    /// The checks are not vacuous: each wrong order is caught.
    #[test]
    fn a_wrong_order_breaks_a_rule() {
        use MaintenanceStep::*;
        let cloud = DataMove::CloudSql;
        let cases: [(Vec<MaintenanceStep>, Outcome, &str); 6] = [
            (
                // The filter off before the new database takes writes.
                vec![
                    FilterOn { service: Svc::Old },
                    OldReadOnly,
                    Copy,
                    NewReadOnly,
                    CreateNewService,
                    OldServiceToNewDb,
                    FilterOff { service: Svc::Old },
                ],
                Outcome::Completed,
                "filter",
            ),
            (
                // The new service on the new database before it is read-only.
                vec![
                    FilterOn { service: Svc::Old },
                    OldReadOnly,
                    Copy,
                    CreateNewService,
                ],
                Outcome::Aborted,
                "discarded",
            ),
            (
                // The old service on the new database before the copy froze the old one.
                vec![
                    FilterOn { service: Svc::Old },
                    OldServiceToNewDb,
                    OldReadOnly,
                ],
                Outcome::Aborted,
                "discarded",
            ),
            (
                // The filter dropped from the old service while the old database is read-only.
                vec![
                    FilterOn { service: Svc::Old },
                    OldReadOnly,
                    FilterOff { service: Svc::Old },
                    LiftOldReadOnly,
                ],
                Outcome::Aborted,
                "filter",
            ),
            (
                // The new database writable while the old service still writes the old one.
                vec![
                    FilterOn { service: Svc::Old },
                    OldReadOnly,
                    Copy,
                    NewReadOnly,
                    CreateNewService,
                    LiftNewReadOnly,
                    LiftOldReadOnly,
                ],
                Outcome::Completed,
                "two",
            ),
            (
                // Abort lifts the old database after its service lost the filter.
                vec![FilterOn { service: Svc::Old }, OldReadOnly, OldServiceBack],
                Outcome::Aborted,
                "filter",
            ),
        ];
        for (steps, outcome, what) in cases {
            let err = check(cloud, &steps, outcome).expect_err(what);
            let shown = err.to_string();
            let expected = match what {
                "filter" => matches!(
                    err,
                    Violation::FilterOffEarly { .. } | Violation::LiftWithoutFilter { .. }
                ),
                "discarded" => matches!(err, Violation::DiscardedWrites { .. }),
                _ => matches!(err, Violation::TwoWritableDatabases),
            };
            assert!(expected, "{what}: {shown} for {steps:?}");
        }
        let mut lift_unfiltered = MaintenanceState::before_data(DataMove::Firestore);
        lift_unfiltered.old_db_read_only = true;
        let mut after = lift_unfiltered;
        apply(&mut after, LiftOldReadOnly).expect("lift");
        assert_eq!(
            check_transition(&lift_unfiltered, LiftOldReadOnly, &after, DbWhich::Old),
            Err(Violation::LiftWithoutFilter {
                step: LiftOldReadOnly
            })
        );
    }

    #[test]
    fn a_copy_of_a_writable_database_is_refused() {
        let mut state = MaintenanceState::before_data(DataMove::CloudSql);
        assert_eq!(
            apply(&mut state, MaintenanceStep::Copy),
            Err(ModelError::CopyOfWritable)
        );
        assert_eq!(
            apply(&mut state, MaintenanceStep::ProbeOldReadOnly),
            Err(ModelError::ProbeFailed(MaintenanceStep::ProbeOldReadOnly))
        );
        let mut shared = MaintenanceState::before_data(DataMove::Shared);
        assert!(apply(&mut shared, MaintenanceStep::NewReadOnly).is_err());
    }

    #[test]
    fn step_ids_are_stable_unique_and_only_the_lift_is_irreversible() {
        use MaintenanceStep::*;
        let all = [
            FilterOn { service: Svc::Old },
            FilterOn { service: Svc::New },
            OldReadOnly,
            ProbeOldReadOnly,
            Copy,
            NewReadOnly,
            CreateNewService,
            OldServiceToNewDb,
            LiftNewReadOnly,
            ProbeNewWritable,
            FilterOff { service: Svc::Old },
            FilterOff { service: Svc::New },
            LiftOldReadOnly,
            ProbeOldWritable,
            OldServiceBack,
            RemoveNewService,
        ];
        let ids: std::collections::BTreeSet<_> = all.iter().map(EngineStep::id).collect();
        assert_eq!(ids.len(), all.len());
        for step in all {
            assert_eq!(StepId::parse(step.id().as_str()), Ok(step.id()));
            assert!(!step.describe().is_empty());
            assert_eq!(step.irreversible(), step == LiftNewReadOnly, "{step:?}");
        }
        assert_eq!(LiftNewReadOnly.id().as_str(), STEP_NEW_DB_READ_ONLY_LIFTED);
        assert_eq!(Copy.id().as_str(), STEP_RESTORE_DONE);
        assert_eq!(
            abort_sequence(DataMove::CloudSql)[0].id(),
            super::super::abort::Step::Maintenance {
                maintenance: LiftOldReadOnly
            }
            .id()
        );
    }
}
