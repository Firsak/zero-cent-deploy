//! The cleanup stage of `zcd downgrade` (`--confirm=<app>`): the paid project stops being one.
//!
//! The order matters for the kill switch: the spend cap goes, then the state loses the ceiling
//! (schema 1) with an ack `rearm` at the month's spend so far, then the labels of the ceiling,
//! then `zcd init` gives the project its own kill switch and turns the budget to its own topic.
//! Only then does the guard in the zero-cost project go. Until the init step the paid project's
//! mirror stays on its own labels, which the guard keeps writing; the level labels go last.
//!
//! The Cloud SQL instance is never deleted without `--delete-data=<app>`: while it lives the
//! stage is refused. With the flag it is exported into a bucket of the paid project first.

use std::time::SystemTime;

use async_trait::async_trait;
use serde::Serialize;

use super::super::abort::{account_members, down_ports, revoke_secret_access};
use super::super::create::{
    GUARD_IN_PROJECT, LABEL_GUARD, MoveQuota, guard_account, guard_subscription, guard_topic,
    init_ports, spend_cap_display_name, sql_instance_name,
};
use super::super::labels::{LABEL_GRADUATE, MIRROR_LABELS};
use super::super::progress::{Progress, StepId, progress_location};
use super::super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StagePlan, StageSteps,
};
use super::{Error, Step, check_guards, recorded_down, refused};
use crate::ks_guard::guard_service;
use crate::ks_state::{
    Ack, AckMode, Amount, KsState, LABEL_KS_DEGRADED, LABEL_KS_LEVEL, Timestamp, TripLevel,
    state_object,
};
use crate::manifest::Manifest;
use crate::plan::{
    CurrentState, Plan, PlanBody, PlanId, StateError, StateSnapshot, verify_for_apply,
};
use crate::ports::{
    BillingAccountId, ObjectName, PortError, Project, ProjectId, WritePrecondition,
};
use crate::reconcile::down::{DownChange, DownSpec, planned_changes, run_changes};
use crate::reconcile::init::{InitRequest, LABEL_REGION, execute_changes, prepare_init};
use crate::reconcile::neon::database_secret;
use crate::reconcile::revive::history::{
    cost_at_ack, history_object_name, instant, interval_start, max_cost, previous_interval_start,
};

/// Attempts of the state write that lost a race.
const STATE_ATTEMPTS: usize = 5;

/// `true` for the changes of `zcd down` the cleanup leaves out in the paid project: its Hosting
/// rules (its site redirects to the app now), the repository's schedule block (the repository
/// deploys to the zero-cost project), and every change to data (Cloud SQL has its own step, a
/// Firestore copy stays).
fn left_out(change: &DownChange) -> bool {
    matches!(
        change,
        DownChange::RemoveRoutes { .. }
            | DownChange::RemoveSchedule { .. }
            | DownChange::UnprotectDatabase { .. }
            | DownChange::DeleteDatabase { .. }
            | DownChange::ExportCloudSql { .. }
            | DownChange::UnprotectCloudSql { .. }
            | DownChange::DeleteCloudSql { .. }
    )
}

fn cloud_sql_change(change: &DownChange) -> bool {
    matches!(
        change,
        DownChange::ExportCloudSql { .. }
            | DownChange::UnprotectCloudSql { .. }
            | DownChange::DeleteCloudSql { .. }
    )
}

/// The labels the ceiling and the guard left on the paid project (the level mirror stays until
/// the guard is gone).
fn paid_labels(project: &Project) -> Vec<String> {
    let mut keys = vec![LABEL_GRADUATE, LABEL_GUARD];
    keys.extend(MIRROR_LABELS);
    keys.into_iter()
        .filter(|key| project.labels.contains_key(*key))
        .map(str::to_owned)
        .collect()
}

fn level_labels(project: &Project) -> Vec<String> {
    [LABEL_KS_LEVEL, LABEL_KS_DEGRADED]
        .into_iter()
        .filter(|key| project.labels.contains_key(*key))
        .map(str::to_owned)
        .collect()
}

/// Plans the stage, or says it has nothing left to do.
pub(in crate::reconcile::graduate) async fn plan(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.clone();
    let found = recorded_down(ports, manifest, Stage::Cleanup).await?;
    let (from, to, progress) = (&found.from, &found.to, &found.progress);
    if progress.stage_finished(Stage::Cleanup) {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Cleanup,
            reason: format!("the downgrade of {app} to {} is cleaned up", from.id),
        });
    }
    if !progress.stage_finished(Stage::Switch) {
        return Err(refused(format!(
            "the switch stage of the downgrade of {app} is not finished: run `zcd downgrade \
             {app} --stage switch` first"
        )));
    }
    match &request.confirm {
        Some(name) if name == &app => {}
        Some(name) => {
            return Err(refused(format!(
                "--confirm={name} does not name this app: repeat its name, --confirm={app}"
            )));
        }
        None => {
            return Err(refused(format!(
                "the cleanup stage removes the spend cap and the ceiling of {}, gives it the \
                 kill switch of a zero-cost project, and deletes the app's services, secrets, \
                 images and accounts there: run `zcd downgrade {app} --stage cleanup \
                 --confirm={app}`",
                to.id
            )));
        }
    }
    let delete_data = match &request.delete_data {
        None => false,
        Some(name) if name == &app => true,
        Some(name) => {
            return Err(refused(format!(
                "--delete-data={name} does not name this app: repeat its name, \
                 --delete-data={app}"
            )));
        }
    };
    check_guards(ports, [from, to]).await?;
    let mut warnings = Vec::new();
    let mut steps = vec![Step::CleanupSetup {
        manifest: Box::new(manifest.clone()),
    }];

    // The Cloud SQL instance: refused while it lives, unless its data may go.
    let instance = match ports
        .cloudsql
        .get_instance(&sql_instance_name(&to.id, &app))
        .await
    {
        Ok(found) => found,
        Err(PortError::ServiceDisabled { .. }) => None,
        Err(err) => return Err(err.into()),
    };
    if instance.is_some() {
        if !delete_data {
            // Where the downgrade put the data back: Cloud SQL goes back only to Neon; a
            // Firestore app's data went back to Firestore, and the downgrade did not copy this.
            let firestore = request.database == Some(super::super::DowngradeDatabase::Firestore)
                || manifest.recipe == crate::manifest::Recipe::ApiFirestore;
            let check = if firestore {
                "The downgrade did not copy it: the app's data went back to Firestore. Check \
                 whether you still need what the instance holds"
            } else {
                "Check the app's data in Neon"
            };
            return Err(refused(format!(
                "the Cloud SQL instance of {app} still lives in {} with its data and its monthly \
                 price: the cleanup stage deletes it only with `--delete-data={app}` (it is \
                 exported into a bucket of that project first). {check}, then run `zcd \
                 downgrade {app} --stage cleanup --confirm={app} --delete-data={app}`",
                to.id
            )));
        }
        let (spec, _) = planned_changes(down_ports(ports), &to.id, &app, true, false)
            .await
            .map_err(|err| refused(err.to_string()))?;
        let changes: Vec<DownChange> = spec.changes.into_iter().filter(cloud_sql_change).collect();
        steps.push(Step::DeleteCloudSql { changes });
    }

    // The spend cap.
    let info = ports.billing.billing_info(&to.id).await?;
    if let Some(account) = info.account.as_ref() {
        let name = spend_cap_display_name(&to.id);
        let caps: Vec<String> = ports
            .budgets
            .list_budgets(account)
            .await?
            .into_iter()
            .filter(|budget| budget.display_name == name)
            .map(|budget| budget.name.0)
            .collect();
        for budget in caps {
            steps.push(Step::RemoveSpendCap { budget });
        }
    }

    // The kill-switch state, the labels, `zcd init`, the guard.
    let state = match ports.objects.read(&state_object(to.number)).await? {
        Some(stored) => {
            Some(KsState::parse(&stored.bytes).map_err(|err| refused(err.to_string()))?)
        }
        None => None,
    };
    if state.as_ref().is_some_and(|state| state.graduate.is_some()) {
        steps.push(Step::ZeroCostState);
    }
    let remove = paid_labels(to);
    if !remove.is_empty() {
        steps.push(Step::ProjectLabels { remove });
    }
    steps.push(Step::Init {
        new_project_suffix: request.new_project_suffix.clone(),
    });
    let guard_left = ports
        .run
        .get_service(&guard_service(&from.id, &app))
        .await?
        .is_some()
        || ports
            .pubsub
            .get_topic(&guard_topic(&from.id, &app))
            .await?
            .is_some()
        || ports
            .iam
            .get_service_account(&guard_account(&from.id, &app))
            .await?
            .is_some();
    if guard_left {
        steps.push(Step::DeleteGuard);
    }
    let levels = level_labels(to);
    if !levels.is_empty() {
        steps.push(Step::LevelLabels { remove: levels });
    }

    // The app's resources in the paid project.
    steps.push(Step::DeleteMoveJobs);
    let paid_service = super::super::switch::find_service(ports, &to.id, &app).await?;
    if let Some(service) = &paid_service {
        let account = super::super::switch::account_of(ports, service).await?;
        let secret = database_secret(&from.id, &app);
        let members = account_members(&account);
        let reads = match ports.secrets.get_secret_policy(&secret).await {
            Ok(policy) => policy
                .has_member_matching(crate::reconcile::schedule::ROLE_SECRET_ACCESSOR, |member| {
                    members.matches(member)
                }),
            Err(PortError::NotFound { .. }) => false,
            Err(err) => return Err(err.into()),
        };
        if reads {
            steps.push(Step::RevokePaidAccount { account });
        }
    }
    let (spec, notes) = planned_changes(down_ports(ports), &to.id, &app, false, true)
        .await
        .map_err(|err| refused(err.to_string()))?;
    let changes: Vec<DownChange> = spec
        .changes
        .into_iter()
        .filter(|change| !left_out(change))
        .collect();
    if !changes.is_empty() {
        steps.push(Step::RemovePaidSide { changes });
    }
    warnings.extend(
        notes
            .into_iter()
            .filter(|note| !note.contains("Asset") && !note.contains("Firestore")),
    );
    steps.push(Step::DeleteFilterParts);
    let bucket = super::super::data::export_bucket(to.number);
    if let Some(found) = ports.buckets.get_bucket(&bucket).await? {
        match super::super::sql_teardown::check_owned(&found, to.number, &app) {
            Ok(()) => steps.push(Step::DeleteExportBucket { bucket }),
            Err(err) => warnings.push(err.to_string()),
        }
    }
    steps.push(Step::PointerBack);
    warnings.push(format!(
        "the project {} stays with its Hosting sites (their redirect to the app's address \
         stays), its Firestore data and the budget at the zero-cost amount; delete the project \
         yourself when you no longer need it",
        to.id
    ));
    if to.labels.get(LABEL_GUARD).map(String::as_str) == Some(GUARD_IN_PROJECT) {
        warnings.push(format!(
            "the guard of {} runs inside that project: `zcd init` keeps it as its kill switch",
            to.id
        ));
    }
    let left: Vec<Step> = steps
        .into_iter()
        .filter(|step| {
            matches!(step, Step::CleanupSetup { .. }) || !progress.is_done(step.id().as_str())
        })
        .collect();
    let spec = GraduateSpec {
        app,
        direction: Direction::Down,
        stage: Stage::Cleanup,
        from_project: from.id.clone(),
        to_project: to.id.clone(),
        steps: StageSteps::Downgrade(left),
        cost_lines: vec![format!(
            "after this stage {} costs nothing while it stays inside the free tier",
            to.id
        )],
        warnings,
    };
    let snapshot = snapshot(ports, &spec)
        .await
        .map_err(|err| refused(err.to_string()))?;
    Ok(StageOutcome::Planned(StagePlan { spec, snapshot }))
}

#[derive(Serialize)]
struct Digest {
    done_steps: Vec<StepId>,
    labels: Vec<(String, String)>,
    services: Vec<String>,
    state: Option<i64>,
}

async fn snapshot(
    ports: GraduatePorts<'_>,
    spec: &GraduateSpec,
) -> Result<StateSnapshot, PortError> {
    let paid = ports
        .projects
        .get_project(&spec.to_project)
        .await?
        .ok_or_else(|| PortError::NotFound {
            resource: format!("projects/{}", spec.to_project),
        })?;
    let done_steps = match ports.objects.read(&progress_location(paid.number)).await? {
        Some(stored) => serde_json::from_slice::<Progress>(&stored.bytes)
            .map(|progress| progress.done_steps)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let mut services: Vec<String> = ports
        .run
        .list_services(&spec.to_project)
        .await?
        .into_iter()
        .map(|service| service.name.service)
        .collect();
    services.sort();
    let state = ports
        .objects
        .read(&state_object(paid.number))
        .await?
        .map(|stored| stored.generation.0);
    StateSnapshot::of(&Digest {
        done_steps,
        labels: paid
            .labels
            .into_iter()
            .filter(|(key, _)| key.starts_with("zcd-"))
            .collect(),
        services,
        state,
    })
    .map_err(|err| PortError::Unsupported {
        message: err.to_string(),
    })
}

struct CleanupState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for CleanupState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Downgrade(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "downgrade",
                found: body.kind(),
            });
        };
        snapshot(self.ports, spec).await.map_err(StateError::Port)
    }
}

/// The drift check of a cleanup plan.
pub(super) async fn verify(
    ports: GraduatePorts<'_>,
    id: &PlanId,
    plan: &Plan,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<(), GraduateError> {
    verify_for_apply(
        id,
        plan,
        target.unwrap_or(&plan.project),
        &CleanupState { ports },
        now,
    )
    .await?;
    Ok(())
}

/// An edited plan cannot do more than a cleanup plan: it starts with the setup, deletes only
/// the app's Cloud SQL instance and only changes of the paid project's app, and only the
/// project's own spend cap.
pub(super) fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    let Some(Step::CleanupSetup { manifest }) = steps.first() else {
        return Err(reject("it does not start with the setup step".to_owned()));
    };
    if manifest.name != spec.app {
        return Err(reject("its setup is for another app".to_owned()));
    }
    let instance = sql_instance_name(&spec.to_project, &spec.app).instance;
    for step in steps {
        match step {
            Step::DeleteCloudSql { changes } => {
                if changes.iter().any(|change| match change {
                    DownChange::ExportCloudSql { instance: found }
                    | DownChange::UnprotectCloudSql { instance: found }
                    | DownChange::DeleteCloudSql { instance: found } => *found != instance,
                    _ => true,
                }) {
                    return Err(reject(
                        "it deletes more than the app's Cloud SQL".to_owned(),
                    ));
                }
            }
            Step::RemovePaidSide { changes } if changes.iter().any(left_out) => {
                return Err(reject(
                    "it deletes the paid project's data or routes".to_owned(),
                ));
            }
            Step::CleanupSetup { .. }
            | Step::RemoveSpendCap { .. }
            | Step::ZeroCostState
            | Step::ProjectLabels { .. }
            | Step::LevelLabels { .. }
            | Step::Init { .. }
            | Step::DeleteGuard
            | Step::DeleteMoveJobs
            | Step::RevokePaidAccount { .. }
            | Step::RemovePaidSide { .. }
            | Step::DeleteFilterParts
            | Step::DeleteExportBucket { .. }
            | Step::PointerBack => {}
            other => {
                return Err(reject(format!(
                    "step {} is not one of the cleanup stage",
                    other.id()
                )));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The steps
// ---------------------------------------------------------------------------------------------

/// Export, protection off, delete: the listed Cloud SQL changes as `zcd down --delete-data`
/// runs them now.
pub(super) async fn delete_cloud_sql(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
    listed: &[DownChange],
    now: SystemTime,
) -> Result<Vec<String>, Error> {
    let (current, _) = planned_changes(down_ports(ports), project, app, true, false)
        .await
        .map_err(|err| Error::Refused(err.to_string()))?;
    let changes: Vec<DownChange> = current
        .changes
        .iter()
        .filter(|change| cloud_sql_change(change) && listed.contains(change))
        .cloned()
        .collect();
    let spec = DownSpec { changes, ..current };
    run_changes(down_ports(ports), &spec, now)
        .await
        .map_err(|err| Error::Refused(err.to_string()))
}

/// The ack of a downgrade: thresholds of the current billing month count from the month's real
/// spend so far, as after a revive of a 100 % trip; the previous month's spend as recorded. The
/// month's spend is the highest of the history and `recorded` (what the state itself holds of
/// this month: the ceiling alert, an earlier ack). Without any record of this month the spend
/// stays unknown and counts as 0: the first budget message at half the budget closes the
/// project until `zcd revive` acknowledges what it reports (never a made-up spend that would
/// let the project run on).
pub fn downgrade_ack(
    interval: &Timestamp,
    current_history: Option<&[u8]>,
    previous_history: Option<&[u8]>,
    recorded: Option<Amount>,
) -> Ack {
    let mut costs = cost_at_ack(Some(interval), current_history, previous_history);
    if let Some(spend) = month_spend(interval, current_history, recorded) {
        costs.insert(interval.clone(), spend);
    }
    Ack {
        mode: AckMode::Rearm,
        acked_through_interval: Some(interval.clone()),
        tripped_level: TripLevel::L100,
        cost_at_ack: costs,
        budget_amount: None,
        raised_at: None,
    }
}

/// The month's highest recorded spend; `None` without any record of this month.
fn month_spend(
    interval: &Timestamp,
    current_history: Option<&[u8]>,
    recorded: Option<Amount>,
) -> Option<Amount> {
    current_history
        .and_then(|bytes| max_cost(bytes, interval))
        .into_iter()
        .chain(recorded)
        .max()
}

/// What the state records of the spend in `interval` besides the history: the ceiling alert of
/// that month, the spend an earlier ack of that month acknowledged.
fn state_spend(state: &KsState, interval: &Timestamp) -> Option<Amount> {
    let at = instant(interval);
    let alert = state
        .graduate
        .as_ref()
        .and_then(|graduate| graduate.ceiling_alert.as_ref())
        .filter(|alert| instant(&alert.interval) == at)
        .map(|alert| alert.cost);
    let acked = state.ack.as_ref().and_then(|ack| {
        ack.cost_at_ack
            .iter()
            .find(|(when, _)| instant(when) == at)
            .map(|(_, cost)| *cost)
    });
    alert.into_iter().chain(acked).max()
}

/// The paid project's state without the ceiling (schema 1), with the ack of [`downgrade_ack`].
pub(super) async fn zero_cost_state(
    ports: GraduatePorts<'_>,
    paid: &Project,
) -> Result<String, Error> {
    let object = state_object(paid.number);
    let interval = interval_start(ports.clock.now());
    let history = |interval: &Timestamp| ObjectName {
        bucket: object.bucket.clone(),
        object: history_object_name(interval),
    };
    let current = ports.objects.read(&history(&interval)).await?;
    let previous = ports
        .objects
        .read(&history(&previous_interval_start(&interval)))
        .await?;
    for _ in 0..STATE_ATTEMPTS {
        let stored = ports.objects.read(&object).await?.ok_or_else(|| {
            Error::Refused(format!(
                "the kill-switch state of {} is missing: run `zcd doctor --repair-state`",
                paid.id
            ))
        })?;
        let mut state =
            KsState::parse(&stored.bytes).map_err(|err| Error::Refused(err.to_string()))?;
        if state.graduate.is_none() {
            return Ok("the state has no ceiling already".to_owned());
        }
        let history = current.as_ref().map(|found| found.bytes.as_slice());
        let recorded = state_spend(&state, &interval);
        let ack = downgrade_ack(
            &interval,
            history,
            previous.as_ref().map(|found| found.bytes.as_slice()),
            recorded,
        );
        let line = match month_spend(&interval, history, recorded) {
            Some(spend) => format!("this month's spend so far ({spend}) counts as acknowledged"),
            None => "no spend of this month is recorded yet: the first budget message at half \
                     the budget closes the project until `zcd revive`"
                .to_owned(),
        };
        state.set_graduate(None);
        state.ack = Some(ack);
        let bytes = state
            .to_canonical_bytes()
            .map_err(|err| Error::Refused(err.to_string()))?;
        match ports
            .objects
            .write(
                &object,
                &bytes,
                WritePrecondition::GenerationMatch(stored.generation),
            )
            .await
        {
            Ok(_) => return Ok(line),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(Error::Refused(format!(
        "the kill-switch state of {} kept changing while zcd wrote it; run the command again",
        paid.id
    )))
}

/// The `zcd init` steps of the paid project, planned now (the labels and the state changed in
/// the steps before) and run at once.
pub(super) async fn init(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    paid: &Project,
    app: &str,
    manifest: Option<&Manifest>,
    new_project_suffix: &str,
) -> Result<Vec<String>, Error> {
    let info = ports.billing.billing_info(&paid.id).await?;
    let account: Option<BillingAccountId> = info.account.filter(|_| info.enabled);
    let quota = MoveQuota::new(ports.quota, from, &paid.id, true);
    let request = InitRequest {
        project: Some(paid.id.clone()),
        billing_account: account,
        region: manifest
            .and_then(|manifest| manifest.region.clone())
            .or_else(|| paid.labels.get(LABEL_REGION).cloned()),
        isolated: Some(app.to_owned()),
        new_project_suffix: new_project_suffix.to_owned(),
        ..InitRequest::default()
    };
    let prepared = prepare_init(
        init_ports(ports, &quota),
        &request,
        ports.killswitch_sources,
        ports.dist,
        ports.clock.now(),
    )
    .await
    .map_err(|err| Error::Refused(err.to_string()))?;
    let applied = execute_changes(
        init_ports(ports, &quota),
        &prepared.spec,
        ports.killswitch_sources,
        ports.dist,
        false,
    )
    .await
    .map_err(|err| Error::Refused(err.to_string()))?;
    Ok(vec![format!("{} init change(s)", applied.done.len())])
}

/// The guard of `app` in the zero-cost project `from`: its service, push subscription, topic and
/// account (the custom role in the paid project stays: it grants nothing once the account is
/// gone).
pub(super) async fn delete_guard(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<Vec<String>, Error> {
    let mut lines = Vec::new();
    let gone = |result: Result<(), PortError>| match result {
        Ok(()) => Ok(true),
        Err(PortError::NotFound { .. }) => Ok(false),
        Err(err) => Err(err),
    };
    if gone(ports.run.delete_service(&guard_service(from, app)).await)? {
        lines.push("its service".to_owned());
    }
    if gone(
        ports
            .pubsub
            .delete_subscription(&guard_subscription(from, app))
            .await,
    )? {
        lines.push("its subscription".to_owned());
    }
    if gone(ports.pubsub.delete_topic(&guard_topic(from, app)).await)? {
        lines.push("its topic".to_owned());
    }
    if gone(
        ports
            .iam
            .delete_service_account(&guard_account(from, app))
            .await,
    )? {
        lines.push("its account".to_owned());
    }
    if lines.is_empty() {
        lines.push("nothing was left".to_owned());
    }
    Ok(lines)
}

/// The paid service's account loses read access to the zero-cost project's database secret (the
/// copy job of a downgrade had it).
pub(super) async fn revoke_paid_account(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
    account: &str,
) -> Result<(), Error> {
    let members = account_members(account);
    revoke_secret_access(ports, &database_secret(from, app), &members).await?;
    Ok(())
}
