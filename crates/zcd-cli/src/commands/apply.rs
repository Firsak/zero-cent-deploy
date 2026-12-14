//! `zcd apply <plan-id>`: executes a stored plan of any kind. The PreToolUse hook
//! asks the human before this command runs.
//!
//! The plan file says what kind of plan it is (`PlanBody::kind`); each kind has its own
//! executor, which re-checks the target project, the TTL and drift before changing anything.
//! New kinds add a branch here.
//!
//! `repo-changes` (the generated Dockerfile of `zcd deploy`) writes the planned files of
//! the repository the plan names, refusing Dockerfiles except new ones and the manifest's
//! `[build].dockerfile` (re-read from its zcd.toml), then prints `next:` with the command to run
//! again.

use std::time::SystemTime;

use zcd_core::changes::{RepoFiles, RepoPath, apply_repo_changes, protected_paths};
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PlanBody, PlanId, PlanStore, load_plan};
use zcd_core::ports::ProjectId;
use zcd_core::store::DirRepo;
use zcd_gcp::NetworkPolicy;

use crate::commands::{
    ci, deploy, domain, down, firestore, graduate, init, neon, postgres, revive, route, secret,
};

/// A refused or failed apply: the process exit code and the message for stderr. Deploy, route and
/// domain plans keep their kill-switch codes (20 tripped, 21 state not trusted), as their
/// direct commands do; everything else exits 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyFailure {
    pub code: u8,
    pub message: String,
}

impl From<String> for ApplyFailure {
    fn from(message: String) -> Self {
        Self { code: 1, message }
    }
}

/// Runs `zcd apply`.
pub async fn run(
    id: &str,
    target: Option<&ProjectId>,
    network: NetworkPolicy,
    store: &dyn PlanStore,
) -> Result<String, ApplyFailure> {
    let id = PlanId::parse(id).map_err(|err| err.to_string())?;
    let plan = load_plan(store, &id).map_err(|err| err.to_string())?;
    match plan.body.kind() {
        "init" => {
            let sources = KillswitchSources::embedded().map_err(|err| err.to_string())?;
            // The same binary `zcd init` planned with; apply refuses a different one.
            let dist = init::local_dist()?.binary;
            let apis = init::google_apis(network).map_err(|err| err.to_string())?;
            init::apply(
                &apis,
                store,
                &id,
                target,
                &sources,
                &dist,
                SystemTime::now(),
            )
            .await
            .map_err(|err| err.to_string().into())
        }
        "revive" => {
            let apis =
                revive::google_apis(network, &plan.project).map_err(|err| err.to_string())?;
            revive::apply(&apis, store, &id, target, SystemTime::now())
                .await
                .map_err(|err| err.to_string().into())
        }
        "down" => Ok(down::apply_plan(&plan, network, store, &id, target).await?),
        "deploy" => deploy::apply(network, store, &id, target).await,
        "route" => {
            let apis = route::google_apis(network, &plan.project).map_err(|err| err.to_string())?;
            route::apply(&apis, store, &id, target, SystemTime::now())
                .await
                .map_err(|err| ApplyFailure {
                    code: err.exit_code(),
                    message: err.to_string(),
                })
        }
        "domain" => {
            // A plan of the default mode (no zone) never calls Cloudflare: no adapter, no token.
            let with_dns = matches!(&plan.body, PlanBody::Domain(spec) if spec.zone.is_some());
            let apis = domain::google_apis(network, &plan.project, with_dns)?;
            domain::apply(&apis, store, &id, target, SystemTime::now())
                .await
                .map_err(|err| ApplyFailure {
                    code: err.exit_code(),
                    message: err.to_string(),
                })
        }
        "ci" => {
            let PlanBody::Ci(spec) = &plan.body else {
                return Err(format!("plan {id} is not a ci plan").into());
            };
            // The repository the plan was made for (its canonical root).
            let repo = DirRepo::open(&spec.workflow.repository).map_err(|err| err.to_string())?;
            let apis = ci::google_apis(network, &plan.project).map_err(|err| err.to_string())?;
            ci::apply(&apis, &repo, store, &id, target, SystemTime::now())
                .await
                .map_err(|err| err.to_string().into())
        }
        "neon-link" => {
            let apis = neon::link_apis(network, &plan.project).await?;
            neon::apply(apis.ports(), store, &id, target, SystemTime::now())
                .await
                .map_err(|err| err.to_string().into())
        }
        "firestore-init" => {
            let apis = firestore::google_apis(network, &plan.project)?;
            firestore::apply(apis.ports(), store, &id, target, SystemTime::now())
                .await
                .map_err(|err| err.to_string().into())
        }
        "secret-rm" => {
            let apis = secret::google_apis(network, &plan.project)?;
            secret::apply(apis.ports(), store, &id, target, SystemTime::now())
                .await
                .map_err(|err| err.to_string().into())
        }
        "postgres-init" => {
            let apis = postgres::google_apis(network, &plan.project)?;
            postgres::apply(apis.ports(), store, &id, target, SystemTime::now())
                .await
                .map_err(|err| err.to_string().into())
        }
        "repo-changes" => {
            let PlanBody::RepoChanges(changes) = &plan.body else {
                return Err(format!("plan {id} is not a repository change plan").into());
            };
            let repo = DirRepo::open(&changes.repository).map_err(|err| err.to_string())?;
            let protected = manifest_protected(&repo)?;
            let written = apply_repo_changes(
                &id,
                target.unwrap_or(&plan.project),
                &repo,
                &protected,
                store,
                SystemTime::now(),
            )
            .await
            .map_err(|err| err.to_string())?;
            Ok(render_repo_changes(&changes.repository, &written))
        }
        "graduate" => {
            // A ci stage plan writes the app's repository and reads its pushed files.
            let repo = graduate::ci::plan_repo(&plan)?;
            let mut apis = graduate::create::google_apis(network, repo, Some(&plan.project))?;
            // Cloudflare only for a switch plan that moves the app's domain.
            graduate::switch::attach_cloudflare(&mut apis, &plan.body)?;
            graduate::create::apply(&apis, store, &id, target, SystemTime::now())
                .await
                .map_err(|err| ApplyFailure {
                    code: err.code,
                    message: err.message,
                })
        }
        "downgrade" => {
            // Hosting is bound to the zero-cost project: its sites take the app back.
            let PlanBody::Downgrade(spec) = &plan.body else {
                return Err(format!("plan {id} is not a downgrade plan").into());
            };
            let repo = graduate::ci::plan_repo(&plan)?;
            let mut apis = graduate::create::google_apis(network, repo, Some(&spec.from_project))?;
            graduate::switch::attach_cloudflare(&mut apis, &plan.body)?;
            graduate::create::apply_down(&apis, store, &id, target, SystemTime::now())
                .await
                .map_err(|err| ApplyFailure {
                    code: err.code,
                    message: err.message,
                })
        }
        other => Err(format!(
            "plan {id} is a `{other}` plan; `zcd apply` does not execute that kind"
        )
        .into()),
    }
}

/// The manifest's `[build].dockerfile`, which a change plan must not touch besides the
/// Dockerfile names (a new file is still allowed). No or an unreadable zcd.toml protects only
/// those names.
fn manifest_protected(repo: &dyn RepoFiles) -> Result<Vec<RepoPath>, String> {
    let path = RepoPath::parse("zcd.toml").map_err(|err| err.to_string())?;
    let Some(bytes) = repo.read(&path).map_err(|err| err.to_string())? else {
        return Ok(Vec::new());
    };
    let Some(manifest) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| Manifest::from_toml_str(text).ok())
    else {
        return Ok(Vec::new());
    };
    protected_paths(&manifest).map_err(|err| err.to_string())
}

/// Text after a repository change plan was applied. The `next:` line is a contract with
/// `e2e/run.sh`: the planning command must run again.
pub fn render_repo_changes(repository: &str, written: &[RepoPath]) -> String {
    let files: Vec<&str> = written.iter().map(RepoPath::as_str).collect();
    format!(
        "zcd apply: wrote {} file(s) in {repository}: {}\nnext: run the command that made this \
         plan again (`zcd deploy` builds the new Dockerfile); commit the files to deploy them \
         from CI\n",
        files.len(),
        files.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use zcd_core::changes::plan_repo_changes;
    use zcd_core::dockerize::{Dockerize, plan_dockerize};
    use zcd_testkit::{MemoryPlanStore, block_on};

    use super::*;

    #[test]
    fn graduate_and_downgrade_plans_go_to_their_stage() {
        use zcd_core::plan::{StateSnapshot, store_plan};
        use zcd_core::reconcile::graduate::{
            Direction, GraduateSpec, Stage, StageSteps, create, downgrade,
        };
        let store = MemoryPlanStore::new();
        let project = ProjectId::parse("zcd-shop-9b8c7d").expect("project");
        let spec = |direction, steps| GraduateSpec {
            app: "shop".into(),
            direction,
            stage: Stage::Create,
            from_project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            to_project: project.clone(),
            steps,
            cost_lines: Vec::new(),
            warnings: Vec::new(),
        };
        for (body, kind) in [
            (
                PlanBody::Graduate(Box::new(spec(
                    Direction::Up,
                    StageSteps::Create(vec![create::Step::Mirrors]),
                ))),
                "graduate",
            ),
            (
                PlanBody::Downgrade(Box::new(spec(
                    Direction::Down,
                    StageSteps::Downgrade(vec![downgrade::Step::DeleteGuard]),
                ))),
                "downgrade",
            ),
        ] {
            let snapshot = StateSnapshot::of(&"observed").expect("snapshot");
            let stored =
                store_plan(&project, body, snapshot, &store, SystemTime::now()).expect("stored");
            let err = block_on(run(
                stored.id.as_str(),
                None,
                NetworkPolicy::Offline,
                &store,
            ))
            .expect_err("not applied offline");
            assert_eq!(err.code, 1);
            // Both kinds go to their stage (here refused offline before any call).
            assert!(
                !err.message.contains("cannot execute it yet"),
                "{kind}: {}",
                err.message
            );
        }
    }

    #[test]
    fn a_repository_change_plan_from_deploy_is_applied_and_asks_for_the_next_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let manifest_text = "schema = 1\nname = \"site\"\nrecipe = \"static\"\n";
        std::fs::write(root.join("zcd.toml"), manifest_text).expect("manifest");
        std::fs::write(root.join("index.html"), "<h1>hi</h1>\n").expect("page");
        let repo = DirRepo::open(root).expect("repo");
        let manifest = Manifest::from_toml_str(manifest_text).expect("manifest");
        let Dockerize::Generate(generated) = plan_dockerize(&repo, &manifest).expect("detect")
        else {
            panic!("no Dockerfile yet");
        };
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let store = MemoryPlanStore::new();
        let stored = block_on(plan_repo_changes(
            &project,
            &repo,
            generated.proposals(),
            &protected_paths(&manifest).expect("protected"),
            &store,
            SystemTime::now(),
        ))
        .expect("plan")
        .expect("changes");
        assert!(!root.join("Dockerfile").exists(), "planning writes nothing");

        let text = block_on(run(
            stored.id.as_str(),
            None,
            NetworkPolicy::Offline,
            &store,
        ))
        .expect("applied");
        assert!(text.contains("wrote 3 file(s)"), "{text}");
        assert!(
            text.lines().any(|line| line.starts_with("next: ")),
            "e2e/run.sh looks for this line: {text}"
        );
        for file in ["Dockerfile", ".dockerignore", "zcd-nginx.conf"] {
            assert!(root.join(file).exists(), "{file}");
        }
        assert!(store.is_empty(), "the plan is used up");
    }
}
