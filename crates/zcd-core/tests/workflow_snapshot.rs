//! YAML snapshot of the generated workflow: `tests/fixtures/workflow/*.yml` must
//! equal what `workflow::render` produces, byte for byte. After an intended change of the
//! template, regenerate the snapshots with `ZCD_UPDATE_SNAPSHOTS=1 cargo test -p zcd-core --test
//! workflow_snapshot` and review the diff. Reading and writing the snapshots needs `std::fs`,
//! which the crate's clippy.toml forbids in library code.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::path::PathBuf;

use zcd_core::ports::ProjectId;
use zcd_core::workflow::{self, DistPin, WorkflowSpec};

fn snapshot_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/workflow")
        .join(name)
}

fn check(name: &str, rendered: &str) {
    let path = snapshot_path(name);
    if std::env::var_os("ZCD_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().expect("parent")).expect("snapshot directory");
        fs::write(&path, rendered).expect("write snapshot");
        return;
    }
    let expected = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{}: {err}; set ZCD_UPDATE_SNAPSHOTS=1", path.display()));
    assert_eq!(
        rendered,
        expected,
        "{} differs from the rendered workflow; set ZCD_UPDATE_SNAPSHOTS=1 to accept",
        path.display()
    );
}

fn spec() -> WorkflowSpec {
    WorkflowSpec {
        app: "my-blog".into(),
        project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
        project_number: 100000000042,
        region: "europe-west1".into(),
        pool_id: "zcd-github".into(),
        provider_id: "gh-my-blog".into(),
        deploy_branch: "production".into(),
        preview_branch: Some("main".into()),
        schedule: vec!["17 2 * * 3".into()],
        pin: DistPin {
            version: "0.1.0-alpha.1".into(),
            sha256: "0123456789abcdef".repeat(4),
        },
    }
}

#[test]
fn workflow_with_schedule_and_preview() {
    let rendered = workflow::render(&spec()).expect("render");
    check("schedule-preview.yml", &rendered);
}

#[test]
fn workflow_for_the_default_branch_only() {
    let mut spec = spec();
    spec.app = "static-demo".into();
    spec.provider_id = "gh-static-demo".into();
    spec.deploy_branch = "main".into();
    spec.preview_branch = None;
    spec.schedule.clear();
    let rendered = workflow::render(&spec).expect("render");
    check("push-only.yml", &rendered);
}

#[test]
fn removing_the_schedule_matches_a_workflow_without_one() {
    let with = workflow::render(&spec()).expect("render");
    let mut without_spec = spec();
    without_spec.schedule.clear();
    let without = workflow::render(&without_spec).expect("render");
    assert_eq!(
        workflow::remove_schedule(&with).expect("managed"),
        Some(without),
        "`zcd down` must leave exactly the workflow zcd would write without [deploy].schedule"
    );
}
