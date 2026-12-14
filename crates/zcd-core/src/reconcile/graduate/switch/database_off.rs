//! Maintenance mode off, in the switch stage: the new database takes writes again, then both
//! services lose the maintenance filter.
//!
//! * **Postgres** (Cloud SQL in the paid project): the "off" body of the maintenance function,
//!   without a table lock ([`pg_sql::off_script`]), then a write probe that must see every table
//!   take writes ([`pg_sql::probe_script`]). The schema with its triggers is dropped later, in the
//!   background ([`pg_sql::drop_script`]): that takes a lock on every table, and a busy database
//!   leaves it to the cleanup stage (the triggers with the "off" body do nothing meanwhile). Each
//!   script runs as a Cloud Run job of `postgres:<major>-alpine` through the connector, as the
//!   app's role.
//! * **Firestore**: the runtime accounts of both services get `datastore.user` on the paid
//!   project instead of `datastore.viewer`. Google applies such a change gradually and it
//!   flickers, so a probe job under each account writes a document every 15 s until
//!   [`FirestoreConvergence`] says writes work for good (8 in a row, at least 7 minutes after the
//!   change); 15 minutes without that stop the stage.
//! * **The filter**: a revision of each service without the filter container and without
//!   `ZCD_MAINTENANCE`, built from its live template, then the `zcd-maintenance` label goes.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{Error, FirestoreProbeJob, NewDatabase, find_service};
use crate::killswitch_image::KILLSWITCH_REGION;
use crate::ks_state::Timestamp;
use crate::manifest::LABEL_PROJECT;
use crate::ports::{
    EnvValue, EnvVar, ExecutionOutcome, IamPolicy, JobScript, JobSpec, Labels, PortError,
    Principal, ProjectId, RevisionName, RevisionReadiness, RevisionTemplate, RunJobName,
    ServiceScalingWrite, TrafficRevision, TrafficTarget,
};
use crate::reconcile::firestore::ROLE_DATASTORE_USER;
use crate::reconcile::graduate::create::{ROLE_DATASTORE_VIEWER, app_password_secret, base64};
use crate::reconcile::graduate::create::{SQL_APP_ROLE, SQL_DATABASE};
use crate::reconcile::graduate::engine::StepDone;
use crate::reconcile::graduate::filter::ENV_MAINTENANCE;
use crate::reconcile::graduate::firestore_probe::{
    Convergence, FirestoreConvergence, PROBE_INTERVAL, Target, WriteProbe,
};
use crate::reconcile::graduate::labels::LABEL_MAINTENANCE;
use crate::reconcile::graduate::pg_sql::{
    self, DROP_RETRY, Mode, ON_RETRY, ScriptError, ScriptRun, probe_record,
};
use crate::reconcile::graduate::progress::{
    DbReadOnly, DbWhich, Maintenance, ProbeRecord, Progress, ReadOnlyState,
};
use crate::reconcile::graduate::{GraduatePorts, GraduateSpec};
use crate::reconcile::revive::history::instant;

/// Variable that carries a job's SQL script (base64).
const ENV_SCRIPT: &str = "ZCD_PG_SCRIPT";
/// Polls of a job execution (at least: a job with a longer time limit gets more) and the pause
/// between them.
const JOB_POLLS: u32 = 120;
const JOB_PAUSE: Duration = Duration::from_secs(5);
/// Time limit of one SQL job.
const SQL_TIMEOUT: Duration = Duration::from_secs(600);
/// Probes per probe job: 15 minutes at one every 15 s, the most the stage waits.
const PROBES_PER_JOB: u32 = 60;
/// Probe jobs run per account before the stage gives up (each is bounded by the 15 minutes of
/// the judgement anyway).
const PROBE_RUNS: u32 = 4;
/// Time limit of one probe job.
const PROBE_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// What the lifting step records as the new database's last probe: the time of the IAM change,
/// from which the Firestore probes are judged.
const IAM_CHANGED: &str = "datastore.user granted, waiting for writes to work";
/// Attempts of a project IAM policy write that lost a race.
const IAM_ATTEMPTS: usize = 5;
/// Polls of a new revision until it is ready, and the pause between them.
const REVISION_POLLS: u32 = 60;
const REVISION_PAUSE: Duration = Duration::from_secs(5);

/// Sets read-only mode of the new database in `maintenance` (and its last probe, when given).
fn set_new(maintenance: &mut Maintenance, state: ReadOnlyState, probe: Option<ProbeRecord>) {
    match maintenance
        .db
        .iter_mut()
        .find(|db| db.which == DbWhich::New)
    {
        Some(db) => {
            db.state = state;
            if probe.is_some() {
                db.last_probe = probe;
            }
        }
        None => maintenance.db.push(DbReadOnly {
            which: DbWhich::New,
            state,
            last_probe: probe,
        }),
    }
}

fn now(ports: GraduatePorts<'_>) -> SystemTime {
    ports.clock.now()
}

/// The job of `script` on the new Cloud SQL database.
fn sql_job(spec: &GraduateSpec, database: &NewDatabase, script: &str) -> Option<JobSpec> {
    if let NewDatabase::Neon { image, account, .. } = database {
        // Neon of a downgrade: straight to the database, not through its pooler.
        return Some(crate::reconcile::graduate::data::sql_job(
            image,
            account,
            crate::reconcile::neon::database_secret(spec.new_project(), &spec.app),
            crate::reconcile::graduate::data::UrlUse::Direct,
            script,
            Vec::new(),
            None,
        ));
    }
    let NewDatabase::CloudSql {
        connection,
        image,
        account,
        ..
    } = database
    else {
        return None;
    };
    let literal = |name: &str, value: String| EnvVar {
        name: name.to_owned(),
        value: EnvValue::Literal(value),
    };
    Some(JobSpec {
        image: image.clone(),
        args: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "printf %s \"${ENV_SCRIPT}\" | base64 -d > /tmp/zcd.sql && psql -X -q -v \
                 ON_ERROR_STOP=1 -f /tmp/zcd.sql"
            ),
        ],
        env: vec![
            literal("PGHOST", format!("/cloudsql/{connection}")),
            literal("PGUSER", SQL_APP_ROLE.to_owned()),
            literal("PGDATABASE", SQL_DATABASE.to_owned()),
            EnvVar {
                name: "PGPASSWORD".to_owned(),
                value: EnvValue::Secret {
                    secret: app_password_secret(&spec.to_project, &spec.app),
                    version: "latest".to_owned(),
                },
            },
        ],
        script: Some(JobScript {
            env: ENV_SCRIPT.to_owned(),
            base64: base64(script.as_bytes()),
        }),
        service_account: account.clone(),
        cloudsql_instances: vec![connection.clone()],
        vpc_egress: None,
        timeout: SQL_TIMEOUT,
        labels: [(LABEL_PROJECT.to_owned(), spec.app.clone())].into(),
        resources: None,
    })
}

fn sql_job_name(spec: &GraduateSpec, database: &NewDatabase) -> RunJobName {
    let region = match database {
        NewDatabase::CloudSql { region, .. } | NewDatabase::Neon { region, .. } => region.clone(),
        NewDatabase::Firestore { .. } => KILLSWITCH_REGION.to_owned(),
    };
    RunJobName {
        project: spec.new_project().clone(),
        region,
        job: format!("zcd-{}-switch-sql", spec.app),
    }
}

/// Runs `job` once and waits for it, as long as its time limit allows (a probe job runs its
/// probes for 15 minutes); its log, and whether it succeeded.
async fn run_job(
    ports: GraduatePorts<'_>,
    name: &RunJobName,
    job: &JobSpec,
    env: &[EnvVar],
) -> Result<ScriptRun, PortError> {
    ports.run_jobs.upsert_job(name, job).await?;
    let execution = ports.run_jobs.run_job(name, env).await?;
    let polls = u32::try_from(job.timeout.as_secs() / JOB_PAUSE.as_secs())
        .unwrap_or(u32::MAX)
        .max(JOB_POLLS);
    for attempt in 1..=polls {
        let succeeded = match ports.run_jobs.get_execution(&execution).await? {
            ExecutionOutcome::Running => None,
            ExecutionOutcome::Succeeded => Some(true),
            ExecutionOutcome::Failed { .. } | ExecutionOutcome::Cancelled => Some(false),
        };
        if let Some(succeeded) = succeeded {
            let log = match ports.run_jobs.execution_log(&execution).await {
                Ok(log) => log,
                Err(PortError::Unsupported { .. }) => Vec::new(),
                Err(err) => return Err(err),
            };
            return Ok(ScriptRun { succeeded, log });
        }
        ports
            .pause
            .pause(
                JOB_PAUSE,
                &format!("waiting for job {} ({attempt}/{polls})", name.job),
            )
            .await;
    }
    Err(PortError::Unavailable {
        message: format!("job {} did not finish", name.job),
    })
}

async fn run_sql(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    database: &NewDatabase,
    script: &str,
) -> Result<ScriptRun, PortError> {
    let job = sql_job(spec, database, script).ok_or_else(|| PortError::InvalidArgument {
        message: "not a Cloud SQL database".to_owned(),
    })?;
    run_job(ports, &sql_job_name(spec, database), &job, &[]).await
}

fn script_error(err: ScriptError) -> Error {
    match err {
        ScriptError::Port(err) => Error::Port(err),
        other => Error::Refused(other.to_string()),
    }
}

/// Lifts read-only mode of the new database.
pub(super) async fn lift(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    database: &NewDatabase,
) -> Result<StepDone, Error> {
    match database {
        NewDatabase::CloudSql { .. } | NewDatabase::Neon { .. } => {
            let script = pg_sql::off_script();
            pg_sql::run_with_retries(
                ON_RETRY,
                ports.pause,
                "the new database is busy; trying again",
                || run_sql(ports, spec, database, &script),
            )
            .await
            .map_err(script_error)?;
            Ok(
                StepDone::line("the new database takes writes again (maintenance function off)")
                    .with_update(|progress: &mut Progress| {
                        set_new(
                            &mut progress.maintenance,
                            ReadOnlyState::OffPendingDrop,
                            None,
                        );
                    }),
            )
        }
        NewDatabase::Firestore { probes } => {
            for probe in probes {
                let member = Principal(format!("serviceAccount:{}", probe.account));
                swap_role(ports, spec.new_project(), &member).await?;
            }
            let record = ProbeRecord {
                at: Timestamp::from_system_time(now(ports)),
                ok: false,
                detail: IAM_CHANGED.to_owned(),
            };
            Ok(StepDone::line(format!(
                "{} may write to Firestore in {} again (datastore.user instead of \
                 datastore.viewer)",
                probes
                    .iter()
                    .map(|probe| probe.account.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                spec.new_project()
            ))
            .with_update(move |progress: &mut Progress| {
                set_new(
                    &mut progress.maintenance,
                    ReadOnlyState::Dropped,
                    Some(record.clone()),
                );
            }))
        }
    }
}

/// `datastore.user` instead of `datastore.viewer` for `member` on `project` (read-modify-write,
/// again after a concurrent change).
async fn swap_role(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    member: &Principal,
) -> Result<(), Error> {
    for _ in 0..IAM_ATTEMPTS {
        let mut policy: IamPolicy = ports.projects.get_iam_policy(project).await?;
        let added = policy.add_member(ROLE_DATASTORE_USER, member);
        let removed = policy.remove_member(ROLE_DATASTORE_VIEWER, member);
        if !added && !removed {
            return Ok(());
        }
        match ports.projects.set_iam_policy(project, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(Error::Refused(format!(
        "the IAM policy of {project} kept changing while zcd wrote it; run the command again"
    )))
}

/// The write probe of the new database.
pub(super) async fn probe(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    database: &NewDatabase,
    progress: &Progress,
) -> Result<StepDone, Error> {
    match database {
        NewDatabase::CloudSql { .. } | NewDatabase::Neon { .. } => {
            let run = run_sql(ports, spec, database, &pg_sql::probe_script(Mode::Off)).await?;
            let record = probe_record(Timestamp::from_system_time(now(ports)), Mode::Off, &run);
            if !record.ok {
                return Err(Error::Refused(format!(
                    "the write probe of the new database did not see writes work: {}",
                    record.detail
                )));
            }
            let line = format!("write probe of the new database: {}", record.detail);
            Ok(
                StepDone::line(line).with_update(move |progress: &mut Progress| {
                    set_new(
                        &mut progress.maintenance,
                        ReadOnlyState::OffPendingDrop,
                        Some(record.clone()),
                    );
                }),
            )
        }
        NewDatabase::Firestore { probes } => {
            let changed = iam_changed_at(progress).unwrap_or_else(|| now(ports));
            let mut lines = Vec::new();
            for job in probes {
                lines.push(firestore_probe(ports, spec, job, changed).await?);
            }
            let record = ProbeRecord {
                at: Timestamp::from_system_time(now(ports)),
                ok: true,
                detail: lines.join("; "),
            };
            Ok(
                StepDone::line(lines.join("; ")).with_update(move |progress: &mut Progress| {
                    set_new(
                        &mut progress.maintenance,
                        ReadOnlyState::Dropped,
                        Some(record.clone()),
                    );
                }),
            )
        }
    }
}

/// When the lifting step changed the roles, as it recorded it.
fn iam_changed_at(progress: &Progress) -> Option<SystemTime> {
    let probe = progress
        .maintenance
        .db
        .iter()
        .find(|db| db.which == DbWhich::New)?
        .last_probe
        .as_ref()
        .filter(|probe| probe.detail == IAM_CHANGED)?;
    let (seconds, _) = instant(&probe.at);
    u64::try_from(seconds)
        .ok()
        .map(|seconds| UNIX_EPOCH + Duration::from_secs(seconds))
}

/// The results of the probe lines of a job log (`{"action": "probe", "result": …}`), in order.
pub fn probe_results(log: &[String]) -> Vec<WriteProbe> {
    log.iter()
        .filter_map(|line| {
            let start = line.find('{')?;
            let value: serde_json::Value = serde_json::from_str(&line[start..]).ok()?;
            if value.get("action")?.as_str()? != "probe" {
                return None;
            }
            Some(match value.get("result")?.as_str()? {
                "written" => WriteProbe::Written,
                "denied" => WriteProbe::Denied,
                _ => WriteProbe::Failed,
            })
        })
        .collect()
}

/// Probe jobs under `job.account` until writes work for good. Each probe is dated by when it
/// ran (one every [`PROBE_INTERVAL`] from the job's start), never before the previous job's last.
async fn firestore_probe(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    job: &FirestoreProbeJob,
    changed: SystemTime,
) -> Result<String, Error> {
    let name = RunJobName {
        project: job.project.clone(),
        region: KILLSWITCH_REGION.to_owned(),
        job: format!("zcd-{}-probe", spec.app),
    };
    let literal = |name: &str, value: String| EnvVar {
        name: name.to_owned(),
        value: EnvValue::Literal(value),
    };
    let template = JobSpec {
        image: job.image.clone(),
        args: vec![
            "python".to_owned(),
            "-m".to_owned(),
            "zcd_killswitch.probe".to_owned(),
        ],
        env: vec![
            literal(
                crate::reconcile::graduate::create::TARGET_PROJECT_ENV,
                spec.new_project().to_string(),
            ),
            literal("ZCD_PROBE_COUNT", PROBES_PER_JOB.to_string()),
            literal("ZCD_PROBE_INTERVAL_S", PROBE_INTERVAL.as_secs().to_string()),
        ],
        script: None,
        service_account: job.account.clone(),
        cloudsql_instances: Vec::new(),
        vpc_egress: None,
        timeout: PROBE_TIMEOUT,
        labels: Labels::from([(LABEL_PROJECT.to_owned(), spec.app.clone())]),
        resources: None,
    };
    let judge = FirestoreConvergence::new(Target::Writable, changed);
    let mut series: Vec<(SystemTime, WriteProbe)> = Vec::new();
    let mut cursor = changed;
    for _ in 0..PROBE_RUNS {
        cursor = cursor.max(now(ports));
        let run = run_job(ports, &name, &template, &[]).await?;
        for result in probe_results(&run.log) {
            series.push((cursor, result));
            cursor += PROBE_INTERVAL;
        }
        match judge.judge(&series, now(ports).max(cursor)) {
            Convergence::Reached { .. } => {
                let _ = ports.run_jobs.delete_job(&name).await;
                return Ok(format!(
                    "{} writes to Firestore in {} ({} probes)",
                    job.account,
                    spec.new_project(),
                    series.len()
                ));
            }
            Convergence::TimedOut { streak } => {
                return Err(Error::Refused(format!(
                    "writes as {} to Firestore in {} did not work for good within 15 minutes of \
                     the IAM change ({streak} in a row at the end); the filter stays on both \
                     services. Run `zcd {} {} --resume` to probe again",
                    job.account,
                    spec.new_project(),
                    spec.direction.command(),
                    spec.app
                )));
            }
            Convergence::Waiting { .. } => {}
        }
    }
    Err(Error::Refused(format!(
        "the probe jobs under {} gave no clear answer; run `zcd {} {} --resume` to probe \
         again",
        job.account,
        spec.direction.command(),
        spec.app
    )))
}

/// Drops the maintenance schema of the new Postgres database, in the background: a busy or
/// refusing database leaves it to the cleanup stage, and the stage goes on.
pub(super) async fn drop_schema(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
    database: &NewDatabase,
) -> Result<StepDone, Error> {
    if matches!(database, NewDatabase::Firestore { .. }) {
        return Ok(StepDone::line("no maintenance schema to drop"));
    }
    let script = pg_sql::drop_script();
    let dropped = pg_sql::run_with_retries(
        DROP_RETRY,
        ports.pause,
        "a table of the new database is busy; trying the schema drop again",
        || run_sql(ports, spec, database, &script),
    )
    .await;
    match dropped {
        Ok(_) => Ok(StepDone::line(
            "dropped the maintenance schema and its triggers in the new database",
        )
        .with_update(|progress: &mut Progress| {
            set_new(&mut progress.maintenance, ReadOnlyState::Dropped, None);
        })),
        Err(ScriptError::Port(err)) => Err(Error::Port(err)),
        Err(err) => Ok(StepDone::line(format!(
            "the maintenance schema of the new database stays for now ({err}); its triggers do \
             nothing, and the cleanup stage drops it"
        ))),
    }
}

/// A revision of the app's service in `project` without the maintenance filter, then its
/// `zcd-maintenance` label removed. Nothing to do for a service without either.
pub(super) async fn filter_off(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
    port: u16,
    min_instances: Option<u32>,
) -> Result<StepDone, Error> {
    let service = find_service(ports, project, app)
        .await?
        .ok_or_else(|| Error::Refused(format!("service {app} of {project} is gone")))?;
    let name = service.name.clone();
    let summary = ports
        .run
        .template_summary(&name)
        .await?
        .ok_or_else(|| Error::Refused(format!("service {app} of {project} is gone")))?;
    if !summary.unexpected_containers.is_empty() {
        return Err(Error::Refused(format!(
            "service {app} of {project} runs containers zcd did not put there ({}): a new \
             revision would drop them",
            summary.unexpected_containers.join(", ")
        )));
    }
    let filtered =
        !summary.sidecars.is_empty() || summary.env.iter().any(|var| var.name == ENV_MAINTENANCE);
    let mut lines = Vec::new();
    if filtered {
        let missing = |what: &str| {
            Error::Refused(format!(
                "cannot read the {what} of service {app} in {project}: deploy it again with `zcd \
                 deploy`"
            ))
        };
        let revision = format!(
            "{app}-off-{}",
            now(ports)
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        );
        let labels: Labels = match &service.latest_ready_revision {
            Some(latest) => ports
                .run
                .get_revision(&RevisionName {
                    service: name.clone(),
                    revision: latest.clone(),
                })
                .await?
                .map(|revision| revision.labels)
                .unwrap_or_default(),
            None => Labels::new(),
        }
        .into_iter()
        .filter(|(key, _)| key.starts_with("zcd-"))
        .collect();
        let template = RevisionTemplate {
            revision: Some(revision.clone()),
            image: summary.image.clone().ok_or_else(|| missing("image"))?,
            port,
            memory: summary.memory.clone().ok_or_else(|| missing("memory"))?,
            cpu: summary
                .cpu
                .as_deref()
                .and_then(|cpu| cpu.parse().ok())
                .ok_or_else(|| missing("CPU"))?,
            min_instances: summary.min_instances.unwrap_or(0),
            max_instances: summary
                .max_instances
                .ok_or_else(|| missing("maximum instances"))?,
            concurrency: summary.concurrency,
            request_timeout: summary.request_timeout,
            service_account: summary
                .service_account
                .clone()
                .ok_or_else(|| missing("account"))?,
            env: summary
                .env
                .iter()
                .filter(|var| var.name != ENV_MAINTENANCE && var.name != "PORT")
                .cloned()
                .collect(),
            labels,
            // The app's way to its database stays as the live template has it.
            vpc_egress: summary.vpc_egress.clone(),
            cloudsql_instances: summary.cloudsql_instances.clone(),
            sidecars: Vec::new(),
        };
        let scaling = match min_instances {
            Some(min) => ServiceScalingWrite::Keep { min },
            None => ServiceScalingWrite::Reset,
        };
        let traffic = [TrafficTarget {
            revision: TrafficRevision::Latest,
            percent: 100,
            tag: None,
        }];
        ports
            .run
            .update_template(&name, &template, &traffic, scaling)
            .await?;
        wait_ready(
            ports,
            &RevisionName {
                service: name.clone(),
                revision: revision.clone(),
            },
        )
        .await?;
        lines.push(format!(
            "revision {revision} of {app} in {project} serves without the maintenance filter"
        ));
    }
    if service.labels.contains_key(LABEL_MAINTENANCE) {
        let mut labels = service.labels.clone();
        labels.remove(LABEL_MAINTENANCE);
        ports.run.set_labels(&name, &labels).await?;
        lines.push(format!(
            "removed label {LABEL_MAINTENANCE} of {app} in {project}"
        ));
    }
    if lines.is_empty() {
        lines.push(format!(
            "service {app} of {project} runs without the maintenance filter already"
        ));
    }
    // The paid service (the one with a minimum) goes last: maintenance mode is over then.
    let last = min_instances.is_some();
    let done = StepDone::line(lines.join("; "));
    Ok(if last {
        done.with_update(|progress: &mut Progress| {
            progress.maintenance.on = false;
            progress.maintenance.filter = false;
        })
    } else {
        done
    })
}

/// Waits until `revision` is ready; a failed one stops (traffic stays on the revision before).
async fn wait_ready(ports: GraduatePorts<'_>, revision: &RevisionName) -> Result<(), Error> {
    for attempt in 1..=REVISION_POLLS {
        if let Some(found) = ports.run.get_revision(revision).await? {
            match found.readiness {
                RevisionReadiness::Ready => return Ok(()),
                RevisionReadiness::Failed { message } => {
                    return Err(Error::Refused(format!(
                        "revision {} did not start: {message}; the service keeps serving the \
                         revision with the maintenance filter",
                        revision.revision
                    )));
                }
                RevisionReadiness::Pending => {}
            }
        }
        ports
            .pause
            .pause(
                REVISION_PAUSE,
                &format!(
                    "waiting for revision {} ({attempt}/{REVISION_POLLS})",
                    revision.revision
                ),
            )
            .await;
    }
    Err(Error::Refused(format!(
        "revision {} was not ready in time; the service keeps serving the revision with the \
         maintenance filter",
        revision.revision
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_lines_are_read_in_order() {
        let log = [
            "2026-12-14T10:00:00Z {\"action\": \"probe\", \"result\": \"denied\", \"probe\": 1}",
            "{\"action\": \"probe\", \"result\": \"written\", \"probe\": 2}",
            "not json",
            "{\"action\": \"probe\", \"result\": \"failed\", \"probe\": 3}",
            "{\"action\": \"probe-done\", \"result\": \"written\"}",
        ]
        .map(str::to_owned);
        assert_eq!(
            probe_results(&log),
            vec![WriteProbe::Denied, WriteProbe::Written, WriteProbe::Failed]
        );
    }
}
