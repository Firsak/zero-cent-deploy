//! The old database and the old service as they were before maintenance mode, for `--abort`,
//! and the end of the old Postgres database's maintenance schema, for `--abort` and the cleanup
//! stage.
//!
//! The order of an abort keeps the rules of [`super::super::maintenance_model`]: read-only mode
//! of the old database is lifted while the maintenance filter still stands in front of every
//! service ([`Back::lift_old`]), a write probe must see the old database take writes
//! ([`Back::probe_old_writable`]), and only then does one revision of the old service point it at
//! the old database again without the filter ([`Back::old_service_back`]). Its environment is
//! the one of the revision the old service ran before maintenance mode, so the old service is
//! exactly as it was.

use std::time::SystemTime;

use super::{
    Executor, FsSetup, PgSetup, Setup, Transfer, UrlUse, deploy_revision, find_service,
    postgres_image, refused, revision_failed, run_job, set_db, stopped,
};
use crate::killswitch_image::image_ref;
use crate::manifest::Manifest;
use crate::plan::PlanStore;
use crate::ports::{
    EnvValue, EnvVar, ProjectId, ProjectNumber, Revision, ServiceAccountName, ServiceName,
    ServiceScalingWrite,
};
use crate::reconcile::app_account::production_account_id;
use crate::reconcile::firestore::{ENV_PROJECT, ROLE_DATASTORE_USER};
use crate::reconcile::graduate::create::{ROLE_DATASTORE_VIEWER, sql_instance_name};
use crate::reconcile::graduate::engine::StepDone;
use crate::reconcile::graduate::filter::{ENV_MAINTENANCE, ENV_NEW_DATABASE};
use crate::reconcile::graduate::firestore_probe::{Convergence, TIMEOUT as PROBE_TIMEOUT, Target};
use crate::reconcile::graduate::labels::LABEL_MAINTENANCE;
use crate::reconcile::graduate::maintenance_model::{MaintenanceStep, Svc};
use crate::reconcile::graduate::pg_sql::{
    self, DROP_RETRY, Mode, ON_RETRY, ScriptError, probe_record, run_with_retries,
};
use crate::reconcile::graduate::progress::{DbWhich, ReadOnlyState};
use crate::reconcile::graduate::{GraduateError, GraduatePorts};
use crate::reconcile::neon::{database_env_name, database_secret};

use super::Error;
use super::account_member;
use super::swap_role;

/// The Postgres major of the psql image when the move has no Cloud SQL instance yet.
const DEFAULT_MAJOR: u32 = 17;

/// What the jobs and revisions on the old side need, read from the live resources (the data
/// stage's own plan is gone by the time of an abort or a cleanup).
pub(in crate::reconcile::graduate) async fn back_setup(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    from: &ProjectId,
    to: &ProjectId,
    to_number: ProjectNumber,
    collections: &[String],
) -> Result<Setup, GraduateError> {
    let app = manifest.name.as_str();
    let transfer = Transfer::of(manifest).map_err(refused)?;
    let old = find_service(ports, from, app)
        .await?
        .ok_or_else(|| refused(format!("{app} has no Cloud Run service in {from}")))?;
    let old_account = ports
        .run
        .template_summary(&old.name)
        .await?
        .and_then(|summary| summary.service_account)
        .ok_or_else(|| refused(format!("service {app} of {from} names no service account")))?;
    let new_account = ServiceAccountName {
        project: to.clone(),
        account_id: production_account_id(manifest),
    }
    .email();
    let instance = if transfer.postgres() {
        ports
            .cloudsql
            .get_instance(&sql_instance_name(to, app))
            .await?
    } else {
        None
    };
    let new_region = match &instance {
        Some(instance) => super::region_of(&instance.connection_name)
            .unwrap_or(&old.name.region)
            .to_owned(),
        None => find_service(ports, to, app)
            .await?
            .map_or_else(|| old.name.region.clone(), |found| found.name.region),
    };
    let postgres = if transfer.postgres() {
        let major = instance
            .as_ref()
            .and_then(|instance| super::major_of(&instance.database_version))
            .unwrap_or(DEFAULT_MAJOR);
        Some(PgSetup {
            image: postgres_image(ports, major).await?,
            connection: instance
                .as_ref()
                .map(|instance| instance.connection_name.clone())
                .unwrap_or_default(),
            tables: Vec::new(),
            database_bytes: 0,
        })
    } else {
        None
    };
    let firestore = (transfer == Transfer::Firestore).then(|| FsSetup {
        shared: true,
        groups: collections.to_vec(),
        collections: manifest
            .graduate
            .as_ref()
            .map(|graduate| graduate.firestore_collections.clone())
            .unwrap_or_default(),
        location: String::new(),
        probe_image: image_ref(from, &ports.killswitch_sources.tag()).to_string(),
        bucket: super::export_bucket(to_number),
    });
    Ok(Setup {
        transfer,
        manifest: Box::new(manifest.clone()),
        old_region: old.name.region,
        new_region,
        old_account,
        new_account,
        maintenance: true,
        filter: None,
        page: None,
        postgres,
        firestore,
        planned_secs: 0,
        direction: crate::reconcile::graduate::Direction::Up,
    })
}

/// The old side of a move: jobs on the old database, revisions of the old service.
pub(in crate::reconcile::graduate) struct Back<'a, 'p> {
    executor: Executor<'a, 'p>,
}

impl<'a, 'p> Back<'a, 'p> {
    pub(in crate::reconcile::graduate) fn new(
        ports: GraduatePorts<'a>,
        store: &'a dyn PlanStore,
        setup: &'p Setup,
        from: &'p ProjectId,
        to: &'p ProjectId,
        numbers: (ProjectNumber, ProjectNumber),
    ) -> Self {
        Self {
            executor: Executor {
                ports,
                store,
                setup,
                from,
                to,
                from_number: numbers.0,
                to_number: numbers.1,
            },
        }
    }

    /// Lifts read-only mode of the old database while the filter stands: Postgres by the "off"
    /// body of the trigger function, Firestore by giving the old service's account
    /// `datastore.user` again and waiting until its writes work.
    pub(in crate::reconcile::graduate) async fn lift_old(&self) -> Result<StepDone, Error> {
        let x = &self.executor;
        let line = MaintenanceStep::LiftOldReadOnly.describe();
        match x.setup.transfer {
            Transfer::Firestore => {
                let member = account_member(&x.setup.old_account);
                swap_role(
                    x.ports,
                    x.from,
                    &member,
                    ROLE_DATASTORE_VIEWER,
                    ROLE_DATASTORE_USER,
                )
                .await?;
                let changed = x.ports.clock.now();
                match x.converge(Target::Writable, changed).await? {
                    Convergence::Reached { .. } => {}
                    Convergence::Waiting { streak } | Convergence::TimedOut { streak } => {
                        return Err(stopped(format!(
                            "Firestore of {} did not take the app's writes steadily within {} \
                             minutes of the role change (the last {streak} probes agreed); the \
                             maintenance filter stays: run `zcd graduate --abort` again",
                            x.from,
                            PROBE_TIMEOUT.as_secs() / 60
                        )));
                    }
                }
            }
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql | Transfer::CloudSqlToNeon => {
                let pg = x.pg()?;
                let job = x.old_job("pg-off-old");
                let spec = x.old_sql_job(&pg.image, UrlUse::Direct, &pg_sql::off_script());
                let done = run_with_retries(
                    ON_RETRY,
                    x.ports.pause,
                    "making the old database writable",
                    || run_job(x.ports, &job, &spec, "making the old database writable"),
                )
                .await;
                let _ = x.ports.run_jobs.delete_job(&job).await;
                done.map_err(script_error)?;
            }
            Transfer::NoDatabase | Transfer::NeonStays => {}
        }
        Ok(StepDone::line(line).with_update(|progress| {
            set_db(progress, DbWhich::Old, ReadOnlyState::OffPendingDrop, None);
        }))
    }

    /// A write probe that must see the old database take writes.
    pub(in crate::reconcile::graduate) async fn probe_old_writable(
        &self,
    ) -> Result<StepDone, Error> {
        let x = &self.executor;
        let at = x.now();
        let record = match x.setup.transfer {
            Transfer::Firestore => x.firestore_confirm(Target::Writable, at).await?,
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql | Transfer::CloudSqlToNeon => {
                let pg = x.pg()?;
                let job = x.old_job("pg-probe-old");
                let spec = x.old_sql_job(&pg.image, UrlUse::App, &pg_sql::probe_script(Mode::Off));
                let run =
                    run_job(x.ports, &job, &spec, "the write probe of the old database").await;
                let _ = x.ports.run_jobs.delete_job(&job).await;
                probe_record(at, Mode::Off, &run?)
            }
            Transfer::NoDatabase | Transfer::NeonStays => {
                return Ok(StepDone::line(
                    "the old database was never read-only: nothing to probe",
                ));
            }
        };
        if !record.ok {
            return Err(stopped(format!(
                "the old database still refuses writes: {}; the maintenance filter stays, run \
                 `zcd graduate --abort` again",
                record.detail
            )));
        }
        let line = format!(
            "{}: {}",
            MaintenanceStep::ProbeOldWritable.describe(),
            record.detail
        );
        Ok(StepDone::line(line).with_update(move |progress| {
            set_db(
                progress,
                DbWhich::Old,
                ReadOnlyState::OffPendingDrop,
                Some(record.clone()),
            );
        }))
    }

    /// One revision of the old service on the old database without the filter (the environment
    /// of the revision it ran before maintenance mode), then its `zcd-maintenance` label goes.
    pub(in crate::reconcile::graduate) async fn old_service_back(&self) -> Result<StepDone, Error> {
        let x = &self.executor;
        let name = x.old_service();
        let service =
            x.ports.run.get_service(&name).await?.ok_or_else(|| {
                stopped(format!("service {} of {} is gone", name.service, x.from))
            })?;
        let summary =
            x.ports.run.template_summary(&name).await?.ok_or_else(|| {
                stopped(format!("service {} of {} is gone", name.service, x.from))
            })?;
        let mut lines = Vec::new();
        let filtered = !summary.sidecars.is_empty()
            || summary.env.iter().any(|var| var.name == ENV_MAINTENANCE);
        let before = before_maintenance(x.ports, &name).await?;
        let wanted_env = match &before {
            Some(revision) => revision.env.clone(),
            None => self.unrewired(&summary.env),
        };
        let current_env: Vec<EnvVar> = summary
            .env
            .iter()
            .filter(|var| var.name != ENV_MAINTENANCE && var.name != "PORT")
            .cloned()
            .collect();
        if filtered || current_env != wanted_env || !summary.cloudsql_instances.is_empty() {
            let mut template = x.base_template(&name, Svc::Old, false).await?;
            template.env = wanted_env;
            if let Some(image) = before.as_ref().and_then(|revision| revision.image.clone()) {
                template.image = image;
            }
            deploy_revision(x.ports, &name, template, ServiceScalingWrite::Reset)
                .await?
                .map_err(|message| stopped(revision_failed(&name, &message)))?;
            lines.push(format!(
                "a revision of {} in {} serves on the old database without the maintenance \
                 filter",
                name.service, x.from
            ));
        }
        if service.labels.contains_key(LABEL_MAINTENANCE) {
            let mut labels = service.labels.clone();
            labels.remove(LABEL_MAINTENANCE);
            x.ports.run.set_labels(&name, &labels).await?;
            lines.push(format!(
                "removed label {LABEL_MAINTENANCE} of {} in {}",
                name.service, x.from
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "service {} of {} runs on the old database without the maintenance filter \
                 already",
                name.service, x.from
            ));
        }
        Ok(StepDone::line(lines.join("; ")).with_update(|progress| {
            progress.maintenance.on = false;
            progress.maintenance.filter = false;
        }))
    }

    /// `env` pointed back at the old database, when no revision from before maintenance mode is
    /// left to copy it from.
    fn unrewired(&self, env: &[EnvVar]) -> Vec<EnvVar> {
        let x = &self.executor;
        let mut env: Vec<EnvVar> = env
            .iter()
            .filter(|var| {
                var.name != ENV_MAINTENANCE && var.name != ENV_NEW_DATABASE && var.name != "PORT"
            })
            .cloned()
            .collect();
        match x.setup.transfer {
            Transfer::NeonToCloudSql | Transfer::MicroToCloudSql | Transfer::CloudSqlToNeon => {
                let name = database_env_name(&x.setup.manifest).to_owned();
                if let Some(var) = env.iter_mut().find(|var| var.name == name) {
                    var.value = EnvValue::Secret {
                        secret: database_secret(x.from, &x.setup.manifest.name),
                        version: "latest".to_owned(),
                    };
                }
            }
            Transfer::Firestore => {
                if let Some(var) = env.iter_mut().find(|var| var.name == ENV_PROJECT) {
                    var.value = EnvValue::Literal(x.from.to_string());
                }
            }
            Transfer::NoDatabase | Transfer::NeonStays => {}
        }
        env
    }

    /// Drops the maintenance schema of the old Postgres database (its triggers go with it),
    /// after its function got the "off" body (the cleanup stage comes here with read-only mode
    /// still on; the drop refuses an "on" function). A busy database leaves the schema with the
    /// "off" body, which does nothing; the line says so. A refusal is an error.
    pub(in crate::reconcile::graduate) async fn drop_old_schema(&self) -> Result<StepDone, Error> {
        let x = &self.executor;
        let Ok(pg) = x.pg() else {
            return Ok(StepDone::line("the old database has no maintenance schema"));
        };
        let off = x.old_job("pg-off-old");
        let spec = x.old_sql_job(&pg.image, UrlUse::Direct, &pg_sql::off_script());
        let done = run_with_retries(
            ON_RETRY,
            x.ports.pause,
            "making the old database writable",
            || run_job(x.ports, &off, &spec, "making the old database writable"),
        )
        .await;
        let _ = x.ports.run_jobs.delete_job(&off).await;
        done.map_err(script_error)?;
        let job = x.old_job("pg-drop-old");
        let spec = x.old_sql_job(&pg.image, UrlUse::Direct, &pg_sql::drop_script());
        let dropped = run_with_retries(
            DROP_RETRY,
            x.ports.pause,
            "a table of the old database is busy; trying the schema drop again",
            || run_job(x.ports, &job, &spec, "dropping the maintenance schema"),
        )
        .await;
        let _ = x.ports.run_jobs.delete_job(&job).await;
        match dropped {
            Ok(_) => Ok(StepDone::line(
                "dropped the maintenance schema and its triggers in the old database",
            )
            .with_update(|progress| {
                set_db(progress, DbWhich::Old, ReadOnlyState::Dropped, None);
            })),
            Err(err @ ScriptError::Busy { .. }) => Ok(StepDone::line(format!(
                "the maintenance schema of the old database stays ({err}): its triggers do \
                 nothing; drop the schema zcd_maintenance by hand when the database is idle"
            ))
            .with_update(|progress| {
                set_db(progress, DbWhich::Old, ReadOnlyState::OffPendingDrop, None);
            })),
            Err(err) => Err(script_error(err)),
        }
    }
}

/// The newest revision of `service` from before maintenance mode: without the filter, without
/// `ZCD_MAINTENANCE` and without the marker of a revision on the new database (a move without
/// maintenance mode points the old service there without the filter).
async fn before_maintenance(
    ports: GraduatePorts<'_>,
    service: &ServiceName,
) -> Result<Option<Revision>, Error> {
    let mut revisions = ports.run.list_revisions(service).await?;
    revisions.sort_by_key(|revision| {
        std::cmp::Reverse(revision.created_at.unwrap_or(SystemTime::UNIX_EPOCH))
    });
    Ok(revisions.into_iter().find(|revision| {
        revision.sidecars.is_empty()
            && revision.unexpected_containers.is_empty()
            && !revision
                .env
                .iter()
                .any(|var| var.name == ENV_MAINTENANCE || var.name == ENV_NEW_DATABASE)
    }))
}

fn script_error(err: ScriptError) -> Error {
    match err {
        ScriptError::Port(err) => Error::Port(err),
        other => stopped(other.to_string()),
    }
}
