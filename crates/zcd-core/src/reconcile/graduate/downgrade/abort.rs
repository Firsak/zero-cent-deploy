//! `zcd downgrade --abort`: takes a downgrade back while the app still serves only from the paid
//! project, before its data stage starts (from then on maintenance mode, a copy in the zero-cost
//! project's database and the redirects are under way: the downgrade goes on with `--resume`).
//!
//! The steps: the paid services lose `zcd-graduated-to` and their scheduled rebuilds resume; what
//! the create and ci stages made in the zero-cost project goes (the app's service and preview,
//! the copied secrets and images, its runtime account, its routes, its CI identity and jobs);
//! the custom domain the create stage bound on the zero-cost project's site goes. The Neon
//! database the person linked and the sites' redirects stay. The repository must name the paid
//! project again: the person reverts the commit of the ci stage's repository changes first.

use super::super::ci::resume_new_jobs;
use super::super::labels::LABEL_GRADUATED_TO;
use super::super::{
    Direction, GraduateError, GraduatePorts, GraduateRequest, GraduateSpec, Stage, StageOutcome,
    StagePlan, StageSteps,
};
use super::{Error, Step, check_guards, own_site, recorded_down, refused};
use crate::manifest::Manifest;
use crate::plan::StateSnapshot;
use crate::ports::{PortError, Project, ProjectId, SiteId};
use crate::preview::preview_service_name;
use crate::reconcile::down::{DownChange, planned_changes, run_changes};
use crate::reconcile::neon::{ANNOTATION_NEON_PROJECT, app_runtime_account, database_secret};
use crate::reconcile::schedule::token_secret_id;

/// The step of the data stage that starts it.
const DATA_STARTED: &str = "data-setup";
/// The step of the ci stage that writes the repository changes.
const REPO_CHANGED: &str = "ci-repo-changes";

/// `true` for the changes of `zcd down` in the zero-cost project that an abort makes: only what
/// the downgrade made there. The Neon connection string the person linked, data, schedules in
/// the repository and Hosting redirects are never touched.
fn made_by_downgrade(change: &DownChange, zero: &ProjectId, app: &str) -> bool {
    match change {
        DownChange::DeleteSecret { secret, .. } => {
            *secret != database_secret(zero, app).secret && *secret != token_secret_id(app)
        }
        DownChange::DeleteService { .. }
        | DownChange::DeletePackage { .. }
        | DownChange::DeleteServiceAccount { .. }
        | DownChange::RemoveRoutes { .. }
        | DownChange::RemoveDataAccess { .. }
        | DownChange::RemoveServiceBinding { .. }
        | DownChange::RemoveWifMember { .. }
        | DownChange::DeleteProvider { .. }
        | DownChange::DeleteJob { .. } => true,
        _ => false,
    }
}

/// Plans the abort of a downgrade.
pub(in crate::reconcile::graduate) async fn plan(
    ports: GraduatePorts<'_>,
    request: &GraduateRequest,
) -> Result<StageOutcome, GraduateError> {
    let manifest = &request.manifest;
    let app = manifest.name.clone();
    let found = recorded_down(ports, manifest, Stage::Create).await?;
    let (from, to, progress) = (&found.from, &found.to, &found.progress);
    if progress.done_steps.is_empty() {
        return Ok(StageOutcome::Nothing {
            stage: progress.stage,
            reason: format!("no downgrade of {app} is under way"),
        });
    }
    if progress.is_done(DATA_STARTED) {
        return Err(refused(format!(
            "the data stage of the downgrade of {app} has started: `--abort` takes a downgrade \
             back only before it. Run `zcd downgrade {app} --resume` to finish the downgrade"
        )));
    }
    // The repository changed when the ci stage recorded it, or when zcd.toml names the
    // zero-cost project already (an apply stopped after the write, before its record).
    let named = manifest_names(ports);
    let changed = progress.is_done(REPO_CHANGED) || named.as_deref() == Some(from.id.as_str());
    if changed && named.as_deref() != Some(to.id.as_str()) {
        return Err(refused(format!(
            "the repository of {app} names {} since the ci stage of the downgrade: revert the \
             commit of those repository changes (zcd.toml and the workflow) and push it, so \
             zcd.toml names {} with its [graduate] table again, then run `zcd downgrade \
             --abort` again",
            from.id, to.id
        )));
    }
    check_guards(ports, [from, to]).await?;
    let mut steps = vec![Step::AbortSetup {
        manifest: Box::new(manifest.clone()),
    }];
    steps.push(Step::UnmarkPaid);
    let (spec, _) = planned_changes(
        super::super::abort::down_ports(ports),
        &from.id,
        &app,
        false,
        true,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    // The app's runtime account in the zero-cost project belongs to the Neon link when there is
    // one (`zcd neon link` made it, the downgrade found it): it stays with the link.
    let linked = ports
        .secrets
        .get_secret(&database_secret(&from.id, &app))
        .await?
        .is_some_and(|secret| secret.annotations.contains_key(ANNOTATION_NEON_PROJECT));
    let link_account = app_runtime_account(&from.id, &app).account_id;
    let changes: Vec<DownChange> = spec
        .changes
        .into_iter()
        .filter(|change| made_by_downgrade(change, &from.id, &app))
        .filter(|change| {
            !(linked
                && matches!(change, DownChange::DeleteServiceAccount { account_id }
                    if *account_id == link_account))
        })
        .collect();
    if !changes.is_empty() {
        steps.push(Step::RemoveZeroSide { changes });
    }
    if let Some(domain) = manifest.graduate.as_ref().and_then(|g| g.domain.clone()) {
        let site = own_site(from, &app, Some(&domain), &progress.redirects)?
            .unwrap_or_else(|| SiteId(from.id.to_string()));
        let bound = ports
            .hosting
            .list_custom_domains(&from.id, &site)
            .await?
            .into_iter()
            .any(|found| !found.is_deleted() && found.domain == domain);
        if bound {
            steps.push(Step::DeleteZeroDomain {
                site: site.0,
                domain,
            });
        }
    }
    let spec = GraduateSpec {
        app,
        direction: Direction::Down,
        stage: progress.stage,
        from_project: from.id.clone(),
        to_project: to.id.clone(),
        steps: StageSteps::Downgrade(steps),
        cost_lines: Vec::new(),
        warnings: vec![format!(
            "the app keeps serving from {}; the Neon database linked in {} and the redirects of \
             its sites stay",
            to.id, from.id
        )],
    };
    let snapshot =
        StateSnapshot::of(&progress.done_steps).map_err(|err| refused(err.to_string()))?;
    Ok(StageOutcome::Planned(StagePlan { spec, snapshot }))
}

/// The project the repository's zcd.toml names (the request names the zero-cost project
/// whatever zcd.toml says).
fn manifest_names(ports: GraduatePorts<'_>) -> Option<String> {
    let repo = ports.repo?;
    let path = crate::changes::RepoPath::parse(crate::reconcile::down::MANIFEST_PATH).ok()?;
    let bytes = repo.read(&path).ok()??;
    let text = String::from_utf8(bytes).ok()?;
    Manifest::from_toml_str(&text).ok()?.project
}

/// An edited plan cannot do more than an abort plan.
pub(super) fn check_steps(spec: &GraduateSpec, steps: &[Step]) -> Result<(), GraduateError> {
    let reject = |why: String| refused(format!("the plan is not one zcd made: {why}"));
    for step in steps {
        match step {
            Step::AbortSetup { manifest } if manifest.name != spec.app => {
                return Err(reject("its setup is for another app".to_owned()));
            }
            Step::RemoveZeroSide { changes }
                if changes
                    .iter()
                    .any(|change| !made_by_downgrade(change, &spec.from_project, &spec.app)) =>
            {
                return Err(reject(
                    "it deletes what the downgrade did not make".to_owned(),
                ));
            }
            Step::AbortSetup { .. }
            | Step::UnmarkPaid
            | Step::RemoveZeroSide { .. }
            | Step::DeleteZeroDomain { .. } => {}
            other => {
                return Err(reject(format!(
                    "step {} is not one of an abort",
                    other.id()
                )));
            }
        }
    }
    Ok(())
}

/// The paid services lose `zcd-graduated-to`, and their scheduled rebuilds resume.
pub(super) async fn unmark_paid(
    ports: GraduatePorts<'_>,
    paid: &Project,
    app: &str,
) -> Result<Vec<String>, Error> {
    let mut lines = Vec::new();
    let preview = preview_service_name(app);
    for service in ports.run.list_services(&paid.id).await? {
        if service.name.service != app && service.name.service != preview {
            continue;
        }
        if service.labels.contains_key(LABEL_GRADUATED_TO) {
            let mut labels = service.labels.clone();
            labels.remove(LABEL_GRADUATED_TO);
            ports.run.set_labels(&service.name, &labels).await?;
            lines.push(format!("{} deploys again", service.name.service));
        }
    }
    let resumed = resume_new_jobs(ports, &paid.id, app).await?;
    if !resumed.is_empty() {
        lines.push(format!("{} scheduled rebuild(s) resumed", resumed.len()));
    }
    Ok(lines)
}

/// What the downgrade made in the zero-cost project goes, as `zcd down` removes it now.
pub(super) async fn remove_zero_side(
    ports: GraduatePorts<'_>,
    zero: &ProjectId,
    app: &str,
    listed: &[DownChange],
    now: std::time::SystemTime,
) -> Result<Vec<String>, Error> {
    let (current, _) = planned_changes(
        super::super::abort::down_ports(ports),
        zero,
        app,
        false,
        true,
    )
    .await
    .map_err(|err| Error::Refused(err.to_string()))?;
    let changes: Vec<DownChange> = current
        .changes
        .iter()
        .filter(|change| made_by_downgrade(change, zero, app) && listed.contains(change))
        .cloned()
        .collect();
    let spec = crate::reconcile::down::DownSpec { changes, ..current };
    run_changes(super::super::abort::down_ports(ports), &spec, now)
        .await
        .map_err(|err| Error::Refused(err.to_string()))
}

/// The custom domain the create stage bound on the zero-cost project's site goes (the paid site
/// keeps serving it).
pub(super) async fn delete_zero_domain(
    ports: GraduatePorts<'_>,
    zero: &ProjectId,
    site: &str,
    domain: &str,
) -> Result<(), Error> {
    match ports
        .hosting
        .delete_custom_domain(zero, &SiteId(site.to_owned()), domain)
        .await
    {
        Ok(()) | Err(PortError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err.into()),
    }
}
