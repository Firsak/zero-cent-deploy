//! The ci stage of `zcd graduate` in the CLI: the repository diff under its plan, and the
//! repository `zcd apply` of its plan works in (it writes the workflow and zcd.toml there and
//! reads the pushed files of its `origin` remote).

use zcd_core::plan::{Plan, PlanBody};
use zcd_core::reconcile::graduate::ci::{Step, plan_repository};
use zcd_core::reconcile::graduate::{GraduateSpec, StageSteps};
use zcd_core::store::DirRepo;

/// The unified diff of the repository changes of a ci plan or an abort; empty for other plans.
pub fn repo_diff(spec: &GraduateSpec) -> String {
    match &spec.steps {
        StageSteps::Ci(steps) => steps
            .iter()
            .filter_map(|step| match step {
                Step::RepoChanges { changes } => Some(changes.unified_diff()),
                _ => None,
            })
            .collect(),
        StageSteps::Abort(steps) => steps
            .iter()
            .filter_map(|step| match step {
                zcd_core::reconcile::graduate::abort::Step::RevertRepo { changes } => {
                    Some(changes.unified_diff())
                }
                _ => None,
            })
            .collect(),
        _ => String::new(),
    }
}

/// The app's repository of a ci plan, opened; `None` for plans of other stages.
pub fn plan_repo(plan: &Plan) -> Result<Option<DirRepo>, String> {
    let (PlanBody::Graduate(spec) | PlanBody::Downgrade(spec)) = &plan.body else {
        return Ok(None);
    };
    plan_repository(spec)
        .map(|root| DirRepo::open(root).map_err(|err| err.to_string()))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcd_core::changes::{ChangeSet, FileChange, RepoPath};
    use zcd_core::ports::ProjectId;
    use zcd_core::reconcile::graduate::ci::PushCheck;
    use zcd_core::reconcile::graduate::{Direction, Stage};

    fn spec(steps: StageSteps) -> GraduateSpec {
        GraduateSpec {
            app: "shop".into(),
            direction: Direction::Up,
            stage: Stage::Ci,
            from_project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            steps,
            cost_lines: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn the_diff_and_the_repository_come_from_the_ci_steps() {
        let dir = tempfile::tempdir().expect("dir");
        let root = DirRepo::open(dir.path()).expect("repo");
        let changes = ChangeSet {
            repository: zcd_core::changes::RepoFiles::id(&root),
            changes: vec![FileChange {
                path: RepoPath::parse("zcd.toml").expect("path"),
                before_sha256: Some("00".repeat(32)),
                after: Some("project = \"zcd-shop-9b8c7d\"\n".into()),
                diff: "--- a/zcd.toml\n+++ b/zcd.toml\n".into(),
            }],
        };
        let check = PushCheck {
            repository: changes.repository.clone(),
            branch: "main".into(),
            ci: None,
            pin: None,
            resume_jobs: false,
        };
        let ci = spec(StageSteps::Ci(vec![
            Step::RepoChanges { changes },
            Step::Pushed(Box::new(check)),
        ]));
        assert_eq!(repo_diff(&ci), "--- a/zcd.toml\n+++ b/zcd.toml\n");
        let plan = Plan {
            schema: 1,
            project: ci.to_project.clone(),
            created_at: 0,
            expires_at: 1,
            state_sha256: String::new(),
            body: PlanBody::Graduate(Box::new(ci)),
        };
        assert!(plan_repo(&plan).expect("opens").is_some());
        let other = spec(StageSteps::Data(Vec::new()));
        assert_eq!(repo_diff(&other), "");
    }
}
