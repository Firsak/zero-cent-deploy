//! The ci stage taken back, for `--abort`: the old CI may deploy the old services again, the old
//! scheduled rebuilds run again, the repository goes back to the old project (workflow and
//! zcd.toml, for the person to commit and push), the paid project's jobs go, and the old services
//! lose their `zcd-graduated-to` label.

use super::{
    Error, NoRepo, app_jobs, app_services, ci_ports, ci_spec, key_of, manifest_text, observe_paid,
    paid_ci, refused, split_ending, with_comment,
};
use crate::changes::{ChangeSet, Proposed, RepoFiles, RepoPath, protected_paths};
use crate::manifest::Manifest;
use crate::ports::{JobState, Project, ProjectId};
use crate::reconcile::ci::{self as zcd_ci, CiTarget};
use crate::reconcile::down::MANIFEST_PATH;
use crate::reconcile::graduate::labels::LABEL_GRADUATED_TO;
use crate::reconcile::graduate::{GraduateError, GraduatePorts};
use crate::workflow::{self, DistPin};

/// The app's CI target in the old project (from its provider `gh-<app>`), `None` without one.
pub(in crate::reconcile::graduate) async fn old_target(
    ports: GraduatePorts<'_>,
    manifest: &Manifest,
    old: &Project,
    paid: &Project,
) -> Result<Option<CiTarget>, GraduateError> {
    Ok(paid_ci(ports, manifest, old, paid)
        .await?
        .map(|target| CiTarget {
            project: old.id.clone(),
            project_number: old.number.0,
            repository_region: String::new(),
            ..target
        }))
}

/// What `zcd ci` would grant again in the old project (the data stage took the old CI's deploy
/// roles), and the dist pin of its workflow.
pub(in crate::reconcile::graduate) async fn old_identity(
    ports: GraduatePorts<'_>,
    target: &CiTarget,
) -> Result<(DistPin, usize), GraduateError> {
    let observed = observe_paid(ports, target).await?;
    let pin = zcd_ci::require_setup(target, &observed).map_err(|err| refused(err.to_string()))?;
    let changes = zcd_ci::identity_changes(target, &observed, false);
    Ok((pin, changes.len()))
}

/// Grants the old CI what `zcd ci` grants it (its deploy role on the old services among them).
pub(in crate::reconcile::graduate) async fn restore_old_identity(
    ports: GraduatePorts<'_>,
    target: &CiTarget,
) -> Result<String, Error> {
    let observed = observe_paid(ports, target).await?;
    let pin = zcd_ci::require_setup(target, &observed)?;
    let changes = zcd_ci::identity_changes(target, &observed, false);
    if changes.is_empty() {
        return Ok(format!(
            "the CI of {} may deploy to {} already",
            target.slug(),
            target.project
        ));
    }
    let count = changes.len();
    zcd_ci::execute(ci_ports(ports), &ci_spec(target, &pin, changes), &NoRepo).await?;
    Ok(format!(
        "{count} grant(s) of the CI of {} in {} are back",
        target.slug(),
        target.project
    ))
}

/// The app's paused jobs in `project`.
pub(in crate::reconcile::graduate) async fn paused_jobs(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Vec<String>, GraduateError> {
    Ok(app_jobs(ports, project, app)
        .await?
        .into_iter()
        .filter(|job| job.state == JobState::Paused)
        .map(|job| job.name.job)
        .collect())
}

/// Every job of the app in `project`.
pub(in crate::reconcile::graduate) async fn all_jobs(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    app: &str,
) -> Result<Vec<String>, GraduateError> {
    Ok(app_jobs(ports, project, app)
        .await?
        .into_iter()
        .map(|job| job.name.job)
        .collect())
}

/// Resumes the app's paused jobs in the old project.
pub(in crate::reconcile::graduate) async fn resume_old_jobs(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<usize, Error> {
    let mut resumed = 0;
    for job in app_jobs(ports, from, app).await? {
        if job.state == JobState::Paused {
            ports.scheduler.resume_job(&job.name).await?;
            resumed += 1;
        }
    }
    Ok(resumed)
}

/// Deletes the app's jobs in the paid project (the old ones run again).
pub(in crate::reconcile::graduate) async fn delete_paid_jobs(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    app: &str,
) -> Result<usize, Error> {
    let mut deleted = 0;
    for job in app_jobs(ports, to, app).await? {
        match ports.scheduler.delete_job(&job.name).await {
            Ok(()) => deleted += 1,
            Err(crate::ports::PortError::NotFound { .. }) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(deleted)
}

/// The old services that carry `zcd-graduated-to`.
pub(in crate::reconcile::graduate) async fn marked_services(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<Vec<String>, GraduateError> {
    Ok(app_services(ports, from, app)
        .await?
        .into_iter()
        .filter(|service| service.labels.contains_key(LABEL_GRADUATED_TO))
        .map(|service| service.name.service)
        .collect())
}

/// Removes `zcd-graduated-to` from the old services: deploys there work again.
pub(in crate::reconcile::graduate) async fn unmark_old_services(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<usize, Error> {
    let mut unmarked = 0;
    for service in app_services(ports, from, app).await? {
        if service.labels.contains_key(LABEL_GRADUATED_TO) {
            let mut labels = service.labels.clone();
            labels.remove(LABEL_GRADUATED_TO);
            ports.run.set_labels(&service.name, &labels).await?;
            unmarked += 1;
        }
    }
    Ok(unmarked)
}

/// The repository back to the old project: zcd.toml with `project` = `from` and `isolated` as
/// the old project has it, and with CI the workflow `zcd ci` writes for the old project. Empty
/// when zcd.toml does not name the paid project (the ci stage did not change the repository).
pub(in crate::reconcile::graduate) fn revert_changes(
    repo: &dyn RepoFiles,
    to: &ProjectId,
    from: &ProjectId,
    isolated: bool,
    ci: Option<(&CiTarget, &DistPin)>,
) -> Result<ChangeSet, GraduateError> {
    let text = manifest_text(repo)?;
    let fail = |err: &dyn std::fmt::Display| refused(err.to_string());
    let manifest = Manifest::from_toml_str(&text).map_err(|err| fail(&err))?;
    let path = RepoPath::parse(MANIFEST_PATH).map_err(|err| fail(&err))?;
    if manifest.project.as_deref() != Some(to.as_str()) {
        return Ok(ChangeSet {
            repository: repo.id(),
            changes: Vec::new(),
        });
    }
    let protected = protected_paths(&manifest).map_err(|err| fail(&err))?;
    let mut proposals = vec![Proposed::Write {
        path,
        content: restored_manifest(&text, from, isolated).map_err(refused)?,
    }];
    if let Some((target, pin)) = ci {
        proposals.push(
            workflow::workflow_proposal(repo, &target.workflow(pin)).map_err(|err| fail(&err))?,
        );
    }
    ChangeSet::plan(repo, proposals, &protected).map_err(|err| fail(&err))
}

/// Writes `changes` after checking they are what [`revert_changes`] computes now.
pub(in crate::reconcile::graduate) fn write_revert(
    repo: &dyn RepoFiles,
    changes: &ChangeSet,
    wanted: &ChangeSet,
) -> Result<(), Error> {
    if wanted != changes {
        return Err(Error::Refused(
            "the repository changes are not the ones zcd computes now; plan the abort again"
                .to_owned(),
        ));
    }
    let text = manifest_text(repo)?;
    let manifest = Manifest::from_toml_str(&text).map_err(|err| Error::Refused(err.to_string()))?;
    changes.apply(repo, &protected_paths(&manifest)?)?;
    Ok(())
}

/// zcd.toml with `project` = `from` and `isolated` = `isolated`, everything else as it is
/// (comments included). The `isolated = true` line the ci stage added goes again when the old
/// project is shared. Refused when the result would differ from the manifest in anything else.
pub fn restored_manifest(text: &str, from: &ProjectId, isolated: bool) -> Result<String, String> {
    let before = Manifest::from_toml_str(text).map_err(|err| err.to_string())?;
    let by_hand = format!(
        "set project = \"{from}\"{} in zcd.toml by hand",
        if isolated {
            ""
        } else {
            " and remove `isolated = true`"
        }
    );
    let mut out = String::with_capacity(text.len());
    let mut top_level = true;
    let mut project_done = false;
    let mut isolated_done = false;
    for line in text.split_inclusive('\n') {
        let (body, ending) = split_ending(line);
        if body.trim_start().starts_with('[') {
            top_level = false;
        }
        match (top_level, key_of(body)) {
            (true, Some("project")) if !project_done => {
                project_done = true;
                out.push_str(&with_comment(&format!("project = \"{from}\""), body));
                out.push_str(ending);
            }
            (true, Some("isolated")) if !isolated_done => {
                isolated_done = true;
                if isolated {
                    out.push_str(&with_comment("isolated = true", body));
                    out.push_str(ending);
                } else if body.contains('#') {
                    out.push_str(&with_comment("isolated = false", body));
                    out.push_str(ending);
                }
            }
            _ => out.push_str(line),
        }
    }
    if !project_done {
        return Err(format!(
            "zcd.toml has no top-level `project = ...` line; {by_hand}"
        ));
    }
    let after = Manifest::from_toml_str(&out).map_err(|err| err.to_string())?;
    let mut expected = before;
    expected.project = Some(from.to_string());
    expected.isolated = isolated;
    if after != expected {
        return Err(format!(
            "zcd cannot change only `project` and `isolated` in this zcd.toml; {by_hand}"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::moved_manifest;
    use super::*;

    #[test]
    fn the_moved_manifest_goes_back_to_what_it_was() {
        let from = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let to = ProjectId::parse("zcd-shop-9b8c7d").expect("project");
        let shared = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \
                      \"zcd-home-4f2a1c\" # mine\n\n[run]\nport = 8080\n";
        let moved = moved_manifest(shared, &to).expect("moved");
        assert_eq!(
            restored_manifest(&moved, &from, false).expect("back"),
            shared
        );
        let isolated = "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nproject = \
                        \"zcd-home-4f2a1c\"\nisolated = true\n";
        let moved = moved_manifest(isolated, &to).expect("moved");
        assert_eq!(
            restored_manifest(&moved, &from, true).expect("back"),
            isolated
        );
    }
}
