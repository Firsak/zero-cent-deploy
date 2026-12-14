//! The create stage of `zcd downgrade`: the app's resources in the zero-cost project, planned
//! from the live resources like the create stage of `zcd graduate`, and applied by the same
//! functions with the projects the other way round (the paid project is the source).
//!
//! The service is closed until the switch stage (label `zcd-graduate-private`, no `allUsers`)
//! and sized by `[run]` with no minimum. With Cloud SQL the zero-cost project needs an empty Neon
//! database linked with `zcd neon link`: the plan runs a read-only job that lists its objects,
//! and anything but what this downgrade restored refuses the plan.

use std::time::SystemTime;

use async_trait::async_trait;
use serde::Serialize;

use super::super::abort::Recorded;
use super::super::create::{
    ANNOTATION_COPIED_FROM, CopiedImage, ROLE_DATASTORE_VIEWER, RouteTarget, SecretCopy,
    admin_secret, app_password_secret, check_path, domain_pending_on, left_out, newest_enabled,
    parse_pinned, repository, route_path, route_pending_on, sql_instance_name,
};
use super::super::data::{Transfer, major_of, neon_objects, postgres_image};
use super::super::filter::{FilterSources, filter_image};
use super::super::image_copy::{copy_needed, oci_repo, pinned};
use super::super::progress::StepId;
use super::super::switch::find_service;
use super::super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StagePlan, StageSteps,
};
use super::{STEP_CHECK, Step, check_guards, objects, own_site, recorded, refused};
use crate::killswitch_image::{KILLSWITCH_REGION, SYSTEM_REPOSITORY};
use crate::manifest::{LABEL_PROJECT, Manifest};
use crate::plan::{
    CurrentState, Plan, PlanBody, PlanId, StateError, StateSnapshot, verify_for_apply,
};
use crate::ports::{PortError, ProjectId, SecretName, ServiceAccountName, SqlInstance};
use crate::preview::{preview_secret_id, preview_service_name};
use crate::reconcile::app_account::{
    app_runtime_account, app_runtime_account_id, killswitch_member, needs_own_account,
    production_account_id,
};
use crate::reconcile::firestore::DEFAULT_DATABASE;
use crate::reconcile::init::{
    APP_REPOSITORY, DEFAULT_REGION, HOST_ISOLATED, LABEL_HOST, LABEL_REGION, PREVIEW_REPOSITORY,
    ROLE_SA_USER, SA_RUN, SA_RUN_PREVIEW,
};
use crate::reconcile::neon::{ANNOTATION_NEON_PROJECT, database_secret};

/// What the app loses when it goes back to the zero-cost project, one line each.
fn losses(
    manifest: &Manifest,
    transfer: Transfer,
    own_billing: bool,
    to: &ProjectId,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(graduate) = &manifest.graduate {
        if graduate.min_instances > 0 {
            lines.push(format!(
                "the app loses its warm start: {} minimum instance(s) become none (the first \
                 request after a quiet spell waits for a cold start)",
                graduate.min_instances
            ));
        }
        let run = &manifest.run;
        if graduate.cpu > run.cpu || graduate.memory != run.memory {
            lines.push(format!(
                "each instance gets [run] again: {} vCPU and {} instead of {} vCPU and {}",
                run.cpu, run.memory, graduate.cpu, graduate.memory
            ));
        }
    }
    if transfer == Transfer::CloudSqlToNeon {
        lines.push(
            "the Cloud SQL database goes: its data moves into Neon, and the cleanup stage \
             deletes the instance (only with --delete-data, after an export)"
                .to_owned(),
        );
    }
    lines.push("Google's spend cap goes with the paid project's ceiling".to_owned());
    if own_billing {
        lines.push(
            "the app leaves the paid project's own billing account and its free tier: the \
             zero-cost project's free tier serves it again"
                .to_owned(),
        );
    }
    lines.push(format!(
        "{to}.web.app redirects to the app's address in the zero-cost project with a temporary \
         redirect (302)"
    ));
    lines
}

/// Plans the stage, or says it has nothing left to do.
pub(in crate::reconcile::graduate) async fn plan(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.as_str();
    let Recorded { from, to, progress } = recorded(ports, manifest).await?;
    let down = progress.direction == Direction::Down;
    if !down && !progress.stage_finished(Stage::Cleanup) {
        return Err(refused(format!(
            "the move of {app} to {} is not cleaned up yet: its old resources in {} would be in \
             the way of the downgrade. Run `zcd graduate {app} --stage cleanup --confirm={app}` \
             first (before the switch stage, `zcd graduate --abort` takes the move back instead)",
            to.id, from.id
        )));
    }
    check_guards(ports, [&from, &to]).await?;
    let restored = if down {
        progress.restored_by_zcd.clone()
    } else {
        Vec::new()
    };

    // The paid service: what moves back.
    let Some(paid) = find_service(ports, &to.id, app).await? else {
        return Err(refused(format!(
            "{app} has no Cloud Run service in {}: there is nothing to move back",
            to.id
        )));
    };
    let Some((source, digest)) = paid.image.as_deref().and_then(parse_pinned) else {
        return Err(refused(format!(
            "service {app} in {} does not run an image by digest: deploy it with zcd first",
            to.id
        )));
    };
    let region = manifest
        .region
        .clone()
        .or_else(|| from.labels.get(LABEL_REGION).cloned())
        .unwrap_or_else(|| DEFAULT_REGION.to_owned());
    let isolated = from.labels.get(LABEL_HOST).map(String::as_str) == Some(HOST_ISOLATED);
    if manifest.isolated != isolated {
        return Err(refused(format!(
            "zcd.toml of {app} says isolated = {}, but {} is {}: set it as the project is",
            manifest.isolated,
            from.id,
            if isolated {
                "the app's own project"
            } else {
                "shared"
            }
        )));
    }
    let instance = match ports
        .cloudsql
        .get_instance(&sql_instance_name(&to.id, app))
        .await
    {
        Ok(found) => found,
        Err(PortError::ServiceDisabled { .. }) => None,
        Err(err) => return Err(err.into()),
    };
    let transfer =
        Transfer::of_downgrade(manifest, instance.is_some(), request.database).map_err(refused)?;
    let domain = manifest.graduate.as_ref().and_then(|g| g.domain.clone());
    let site = own_site(&from, app, domain.as_deref(), &progress.redirects)?;
    let own_billing = progress.billing == super::super::BillingMode::Own;
    let cost_lines = losses(manifest, transfer, own_billing, &to.id);
    let mut warnings = Vec::new();
    let mut steps = Vec::new();

    // The [graduate] settings for the stages after ci.
    match &manifest.graduate {
        Some(graduate) if !down || progress.graduate.as_ref() != Some(graduate) => {
            steps.push(Step::Record {
                graduate: Box::new(graduate.clone()),
            });
        }
        Some(_) => {}
        None => warnings.push(format!(
            "zcd.toml of {app} has no [graduate] table: zcd moves no own domain and keeps no \
             maintenance page settings for this downgrade"
        )),
    }

    // The app's own runtime account and what it reads.
    let runtime = ServiceAccountName {
        project: from.id.clone(),
        account_id: production_account_id(manifest),
    };
    if needs_own_account(manifest) {
        let account = app_runtime_account(&from.id, app);
        let found = ports.iam.get_service_account(&account).await?;
        let policy = match &found {
            Some(_) => ports.iam.get_service_account_policy(&account).await?,
            None => Default::default(),
        };
        let actor = killswitch_member(&from.id);
        let actors: Vec<String> = if policy.has_member(ROLE_SA_USER, &actor) {
            Vec::new()
        } else {
            vec![actor.0]
        };
        if found.is_none() || !actors.is_empty() {
            steps.push(Step::RuntimeAccount {
                create: found.is_none(),
                actors,
            });
        }
    }
    match transfer {
        Transfer::Firestore => {
            plan_firestore(ports, &from.id, &to.id, &runtime, &mut steps).await?;
        }
        Transfer::CloudSqlToNeon => {
            let instance = instance
                .as_ref()
                .ok_or_else(|| refused("no Cloud SQL instance"))?;
            check_neon(ports, &from.id, app, &region, &runtime, instance, &restored).await?;
            warnings.push(format!(
                "to make this plan zcd ran a read-only job (zcd-{app}-pg-survey) in {} that lists \
                 the objects of the linked Neon database; it changed nothing",
                from.id
            ));
        }
        _ => {}
    }

    // The app image, and the filter for maintenance mode.
    let app_target = oci_repo(&repository(&from.id, &region, APP_REPOSITORY), app);
    if copy_needed(ports.oci, &app_target, &digest).await? {
        steps.push(Step::CopyImage {
            which: CopiedImage::App,
            source: pinned(&source, &digest),
            target: format!("{}/{}", app_target.host, app_target.path),
        });
    }
    if transfer.data_move() != super::super::maintenance_model::DataMove::Shared {
        let sources = FilterSources::embedded()?;
        let paid_system = repository(&to.id, KILLSWITCH_REGION, SYSTEM_REPOSITORY);
        let zero_system = repository(&from.id, KILLSWITCH_REGION, SYSTEM_REPOSITORY);
        let filter = filter_image(&paid_system, &sources);
        let built = ports
            .ar
            .tag_digest(&filter.repository, &filter.package, &filter.tag)
            .await?;
        let copied = match &built {
            Some(digest) => {
                !copy_needed(ports.oci, &oci_repo(&zero_system, &filter.package), digest).await?
            }
            None => false,
        };
        if !copied {
            steps.push(Step::FilterImage { tag: sources.tag() });
        }
    }

    // Secrets.
    let copies = plan_secrets(ports, &from.id, &to.id, manifest, transfer, &mut warnings).await?;
    if !copies.is_empty() {
        steps.push(Step::CopySecrets { copies });
    }

    // The service, closed, and the preview.
    let service = find_service(ports, &from.id, app).await?;
    if service.is_none() {
        steps.push(Step::CreateService {
            region: region.clone(),
            manifest: Box::new(manifest.clone()),
        });
    }
    let paid_preview = match &manifest.preview {
        Some(_) => find_service(ports, &to.id, &preview_service_name(app)).await?,
        None => None,
    };
    let mut zero_preview = false;
    if let Some(paid_preview) = &paid_preview {
        let Some((preview_source, preview_digest)) =
            paid_preview.image.as_deref().and_then(parse_pinned)
        else {
            return Err(refused(format!(
                "the preview of {app} in {} does not run an image by digest",
                to.id
            )));
        };
        let target = oci_repo(
            &repository(&from.id, &region, PREVIEW_REPOSITORY),
            &preview_service_name(app),
        );
        if copy_needed(ports.oci, &target, &preview_digest).await? {
            steps.push(Step::CopyImage {
                which: CopiedImage::Preview,
                source: pinned(&preview_source, &preview_digest),
                target: format!("{}/{}", target.host, target.path),
            });
        }
        zero_preview = find_service(ports, &from.id, &preview_service_name(app))
            .await?
            .is_some();
        if !zero_preview {
            steps.push(Step::Preview {
                region: region.clone(),
                manifest: Box::new(manifest.clone()),
            });
        }
    }

    // Routes and the domain.
    for preview in [false, true] {
        if preview && paid_preview.is_none() {
            continue;
        }
        let exists = if preview {
            zero_preview
        } else {
            service.is_some()
        };
        let on = RouteTarget {
            project: &from.id,
            site: site.as_ref(),
            isolated,
        };
        let needed = !exists || route_pending_on(ports, on, manifest, &region, preview).await?;
        if needed {
            steps.push(Step::Route {
                preview,
                region: region.clone(),
                path: route_path(manifest),
                site: if preview {
                    None
                } else {
                    site.as_ref().map(|site| site.0.clone())
                },
                isolated,
            });
        }
    }
    if let Some(domain) = &domain
        && domain_pending_on(ports, &from.id, site.as_ref(), domain).await?
    {
        steps.push(Step::Domain {
            domain: domain.clone(),
            site: site.as_ref().map(|site| site.0.clone()),
        });
    }
    if site.is_some() {
        warnings.push(format!(
            "{app} gets a Hosting site of its own in {}: its domain cannot go back to the shared \
             site, whose redirect of the app's old path stays (a permanent redirect is kept by \
             browsers for good)",
            from.id
        ));
    }

    // The end check.
    if !(down && progress.is_done(STEP_CHECK)) || !steps.is_empty() {
        steps.push(Step::Check {
            path: check_path(manifest),
            region: region.clone(),
        });
    }
    if steps.is_empty() {
        return Ok(StageOutcome::Nothing {
            stage: Stage::Create,
            reason: format!(
                "the app's service in {} exists, closed, with its image, secrets and route",
                from.id
            ),
        });
    }
    let spec = GraduateSpec {
        app: app.to_owned(),
        direction: Direction::Down,
        stage: Stage::Create,
        from_project: from.id.clone(),
        to_project: to.id.clone(),
        steps: StageSteps::Downgrade(steps),
        cost_lines,
        warnings,
    };
    let snapshot = snapshot(ports, &spec.from_project, &spec.to_project, app)
        .await
        .map_err(|err| refused(err.to_string()))?;
    Ok(StageOutcome::Planned(StagePlan { spec, snapshot }))
}

/// Firestore: the zero-cost project's `(default)` in the paid one's location, readable by the
/// app's account (writes only from the switch stage on).
async fn plan_firestore(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    runtime: &ServiceAccountName,
    steps: &mut Vec<Step>,
) -> Result<(), GraduateError> {
    let location = ports
        .firestore
        .get_database(to, DEFAULT_DATABASE)
        .await?
        .map(|db| db.location)
        .ok_or_else(|| refused(format!("{to} has no Firestore (default) to move back")))?;
    let zero = ports.firestore.get_database(from, DEFAULT_DATABASE).await?;
    if let Some(zero) = &zero
        && zero.location != location
    {
        return Err(refused(format!(
            "Firestore (default) of {from} is in {}, the paid project's in {location}: zcd cannot \
             import across locations",
            zero.location
        )));
    }
    let reads = zero.is_some()
        && ports
            .projects
            .get_iam_policy(from)
            .await?
            .has_member(ROLE_DATASTORE_VIEWER, &runtime.member());
    if !reads {
        steps.push(Step::FirestoreReader {
            location,
            account: runtime.account_id.clone(),
        });
    }
    Ok(())
}

/// Cloud SQL into Neon: a Neon database linked with `zcd neon link` in `from`, holding nothing
/// but what this downgrade restored, on a Postgres not older than the Cloud SQL instance's.
async fn check_neon(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
    region: &str,
    runtime: &ServiceAccountName,
    instance: &SqlInstance,
    restored: &[String],
) -> Result<(), GraduateError> {
    let link = format!(
        "link an empty Neon database to {app} first (`zcd neon link` in {from}), then plan again"
    );
    let secret = ports
        .secrets
        .get_secret(&database_secret(from, app))
        .await?;
    if !secret.is_some_and(|s| s.annotations.contains_key(ANNOTATION_NEON_PROJECT)) {
        return Err(refused(format!(
            "{app} has no Neon database in {from} to move its Cloud SQL data into: {link}"
        )));
    }
    if ports.iam.get_service_account(runtime).await?.is_none() {
        return Err(refused(format!(
            "the runtime account {} of {app} is missing in {from}: {link}",
            runtime.email()
        )));
    }
    let major = major_of(&instance.database_version).ok_or_else(|| {
        refused(format!(
            "Cloud SQL version {} is not POSTGRES_<major>",
            instance.database_version
        ))
    })?;
    let image = postgres_image(ports, major).await?;
    let survey = neon_objects(ports, from, region, &runtime.email(), app, &image).await?;
    if let Some(why) = objects::older_target(survey.major_version(), major) {
        return Err(refused(format!("{why}, then plan again")));
    }
    let recorded = objects::recorded(restored).map_err(|err| refused(err.to_string()))?;
    let foreign = objects::foreign(&survey.objects, &recorded);
    if !foreign.is_empty() {
        return Err(refused(format!(
            "the Neon database linked to {app} in {from} is not empty ({}): zcd restores only \
             into an empty database and never drops what it did not create. Link an empty one \
             (`zcd neon link`), then plan again",
            foreign
                .iter()
                .take(10)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(())
}

/// The app's secrets of the paid project to copy back: every secret of the app with an enabled
/// version, except the GitHub token (the ci stage copies it), the maintenance page, and with
/// Cloud SQL its connection string and passwords (the Neon link wrote the new one).
async fn plan_secrets(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    manifest: &Manifest,
    transfer: Transfer,
    warnings: &mut Vec<String>,
) -> Result<Vec<SecretCopy>, GraduateError> {
    let app = manifest.name.as_str();
    let cloud_sql = transfer == Transfer::CloudSqlToNeon;
    let skipped = [
        admin_secret(to, app).secret,
        app_password_secret(to, app).secret,
        super::super::filter::PAGE_SECRET.to_owned(),
    ];
    let mut copies = Vec::new();
    for secret in ports.secrets.list_secrets(to).await? {
        if secret.labels.get(LABEL_PROJECT).map(String::as_str) != Some(app)
            || left_out(&secret, cloud_sql)
            || skipped.contains(&secret.name.secret)
        {
            continue;
        }
        let id = secret.name.secret.clone();
        let Some(version) = newest_enabled(ports, &secret.name).await? else {
            warnings.push(format!(
                "secret {id} of {to} has no enabled version: it is not copied"
            ));
            continue;
        };
        let reader = if id == preview_secret_id(app) {
            SA_RUN_PREVIEW.to_owned()
        } else {
            production_account_id(manifest)
        };
        let copy = SecretCopy {
            secret: id.clone(),
            version,
            reader,
        };
        let target = SecretName {
            project: from.clone(),
            secret: id.clone(),
        };
        match ports.secrets.get_secret(&target).await? {
            None => copies.push(copy),
            Some(found) => match found.annotations.get(ANNOTATION_COPIED_FROM) {
                Some(source) if source == &copy.source(to) => {}
                Some(_) => copies.push(copy),
                None => {
                    return Err(refused(format!(
                        "secret {id} exists in {from} but zcd did not copy it there: delete it \
                         or rename it, then plan again"
                    )));
                }
            },
        }
    }
    Ok(copies)
}

/// One service: `<project>/<name>`, its image and its labels.
type ServiceDigest = (String, Option<String>, Vec<(String, String)>);

#[derive(Serialize)]
struct Digest {
    done_steps: Vec<StepId>,
    services: Vec<ServiceDigest>,
    secrets: Vec<(String, Vec<(String, String)>)>,
    sites: Vec<(String, Option<String>)>,
}

/// What a create plan of a downgrade depends on: the steps recorded so far, the app's services
/// in both projects, its secrets and the zero-cost project's sites.
async fn snapshot(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    app: &str,
) -> Result<StateSnapshot, PortError> {
    let paid = ports
        .projects
        .get_project(to)
        .await?
        .ok_or_else(|| PortError::NotFound {
            resource: format!("projects/{to}"),
        })?;
    let done_steps = match ports
        .objects
        .read(&super::super::progress::progress_location(paid.number))
        .await?
    {
        Some(stored) => serde_json::from_slice::<super::super::progress::Progress>(&stored.bytes)
            .map(|progress| progress.done_steps)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let preview = preview_service_name(app);
    let mut services = Vec::new();
    for project in [from, to] {
        for service in ports.run.list_services(project).await? {
            if service.name.service == app || service.name.service == preview {
                services.push((
                    format!("{}/{}", project, service.name.service),
                    service.image.clone(),
                    service.labels.into_iter().collect(),
                ));
            }
        }
    }
    services.sort();
    let mut secrets: Vec<(String, Vec<(String, String)>)> = ports
        .secrets
        .list_secrets(from)
        .await?
        .into_iter()
        .filter(|secret| secret.labels.get(LABEL_PROJECT).map(String::as_str) == Some(app))
        .map(|secret| (secret.name.secret, secret.annotations.into_iter().collect()))
        .collect();
    secrets.sort();
    let mut sites = Vec::new();
    for site in ports.hosting.list_sites(from).await? {
        let release = ports
            .hosting
            .current_release(&site.id)
            .await?
            .and_then(|release| release.version.map(|version| version.0));
        sites.push((site.id.0, release));
    }
    StateSnapshot::of(&Digest {
        done_steps,
        services,
        secrets,
        sites,
    })
    .map_err(|err| PortError::Unsupported {
        message: err.to_string(),
    })
}

struct CreateState<'a> {
    ports: GraduatePorts<'a>,
}

#[async_trait]
impl CurrentState for CreateState<'_> {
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
        snapshot(self.ports, &spec.from_project, &spec.to_project, &spec.app)
            .await
            .map_err(StateError::Port)
    }
}

/// The drift check of a create plan.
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
        &CreateState { ports },
        now,
    )
    .await?;
    Ok(())
}

/// An edited plan cannot do more than a create plan of a downgrade: copies only from the paid
/// project into the app's repositories of the zero-cost project, secrets only for the app's
/// accounts, routes and the domain only on the app's sites there.
pub(super) fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    let from = &spec.from_project;
    let app = spec.app.as_str();
    let accounts = [
        app_runtime_account_id(app),
        SA_RUN.to_owned(),
        SA_RUN_PREVIEW.to_owned(),
    ];
    let own_site = crate::reconcile::route::app_site_id(from, app)
        .ok()
        .map(|site| site.0);
    let site_ok = |site: &Option<String>| site.is_none() || site == &own_site;
    for step in steps {
        match step {
            Step::CopyImage { source, target, .. } => {
                let into = target.split_once('/').map(|(_, path)| path);
                let ok = into.is_some_and(|path| {
                    path == format!("{from}/{APP_REPOSITORY}/{app}")
                        || path
                            == format!("{from}/{PREVIEW_REPOSITORY}/{}", preview_service_name(app))
                }) && source
                    .split_once('/')
                    .is_some_and(|(_, path)| path.starts_with(&format!("{}/", spec.to_project)));
                if !ok {
                    return Err(reject(format!(
                        "its image copy goes from {source} to {target}"
                    )));
                }
            }
            Step::CopySecrets { copies } => {
                if let Some(copy) = copies.iter().find(|copy| !accounts.contains(&copy.reader)) {
                    return Err(reject(format!(
                        "its secret copy lets {} read {}",
                        copy.reader, copy.secret
                    )));
                }
            }
            Step::FirestoreReader { account, .. } if !accounts.contains(account) => {
                return Err(reject(format!("it gives account {account} access")));
            }
            Step::RuntimeAccount { actors, .. }
                if actors
                    .iter()
                    .any(|actor| *actor != killswitch_member(from).0) =>
            {
                return Err(reject(
                    "its runtime-account step lets others act as the app".to_owned(),
                ));
            }
            Step::CreateService { manifest, .. } | Step::Preview { manifest, .. }
                if manifest.name != app =>
            {
                return Err(reject("its service is not the app's".to_owned()));
            }
            Step::Route { site, .. } | Step::Domain { site, .. } if !site_ok(site) => {
                return Err(reject(format!("it routes the app on site {site:?}")));
            }
            Step::Record { .. }
            | Step::RuntimeAccount { .. }
            | Step::FirestoreReader { .. }
            | Step::FilterImage { .. }
            | Step::CreateService { .. }
            | Step::Preview { .. }
            | Step::Route { .. }
            | Step::Domain { .. }
            | Step::Check { .. } => {}
            other => {
                return Err(reject(format!(
                    "step {} is not one of the create stage",
                    other.id()
                )));
            }
        }
    }
    Ok(())
}
