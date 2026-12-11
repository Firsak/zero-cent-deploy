//! Plan/apply of repository change plans on real directories.
//!
//! The tests build real working trees in temporary directories, so they use `std::fs`, which
//! the crate's clippy.toml forbids in library code.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use zcd_core::changes::{
    ChangeError, ChangeSet, FileChange, Proposed, RepoFiles, RepoPath, RepoState,
    apply_repo_changes, plan_repo_changes, protected_paths,
};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{
    ApplyError, CurrentState, PLAN_SCHEMA, PLAN_TTL_SECS, Plan, PlanBody, PlanError, PlanId,
    PlanStore, StoredPlan, canonical_json, sha256_hex,
};
use zcd_core::ports::ProjectId;
use zcd_core::store::{DirPlanStore, DirRepo};

const T0: u64 = 1_800_000_000;
const DOCKERFILES: [&str; 3] = ["Dockerfile", "docker/api.Dockerfile", "Dockerfile.dev"];

/// Runs a future that completes on its first poll (all adapters here are synchronous).
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("synchronous adapters never return Pending"),
    }
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("valid project id")
}

fn path(p: &str) -> RepoPath {
    RepoPath::parse(p).expect("valid repo path")
}

fn write(p: &str, content: &str) -> Proposed {
    Proposed::Write {
        path: path(p),
        content: content.into(),
    }
}

/// A blog-like repository with Dockerfiles that zcd must never touch.
fn sample_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let files = [
        (
            "Dockerfile",
            "FROM node:22-alpine AS build\nRUN python3 tools/lint.py\nFROM nginx:alpine\n",
        ),
        ("docker/api.Dockerfile", "FROM python:3.12-slim\n"),
        ("Dockerfile.dev", "FROM node:22\n"),
        ("site/nginx.conf", "server {\n    listen 80;\n}\n"),
        ("README.md", "# blog\n"),
        (".git/HEAD", "ref: refs/heads/main\n"),
    ];
    for (rel, content) in files {
        let full = dir.path().join(rel);
        fs::create_dir_all(full.parent().expect("has parent")).expect("mkdir");
        fs::write(full, content).expect("write fixture");
    }
    dir
}

/// Typical zcd proposals: new zcd.toml and workflow, an nginx edit and a deletion.
fn proposals() -> Vec<Proposed> {
    vec![
        write(
            "zcd.toml",
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n",
        ),
        write(".github/workflows/zcd-deploy.yml", "name: zcd deploy\n"),
        write(
            "site/nginx.conf",
            "server {\n    listen 80;\n    rewrite ^/blog(?:/(.*))?$ /$1 last;\n}\n",
        ),
        Proposed::Delete {
            path: path("README.md"),
        },
    ]
}

/// sha256 over every path, entry type and file content below `root` (symlinks by target).
fn tree_hash(root: &Path) -> String {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| entry.expect("dir entry").path())
            .collect();
        entries.sort();
        for entry in entries {
            let rel = entry
                .strip_prefix(root)
                .expect("below root")
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&entry).expect("metadata");
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&entry).expect("read_link");
                out.push(format!("L {rel} -> {}", target.display()));
            } else if meta.is_dir() {
                out.push(format!("D {rel}"));
                walk(root, &entry, out);
            } else {
                let bytes = fs::read(&entry).expect("read file");
                out.push(format!("F {rel} {} {}", meta.len(), sha256_hex(&bytes)));
            }
        }
    }
    let mut lines = Vec::new();
    walk(root, root, &mut lines);
    sha256_hex(lines.join("\n").as_bytes())
}

fn dockerfile_hashes(root: &Path) -> Vec<String> {
    DOCKERFILES
        .iter()
        .map(|rel| sha256_hex(&fs::read(root.join(rel)).expect("read dockerfile")))
        .collect()
}

struct Fixture {
    repo_dir: TempDir,
    repo: DirRepo,
    _plans_dir: TempDir,
    store: DirPlanStore,
}

fn fixture() -> Fixture {
    let repo_dir = sample_repo();
    let repo = DirRepo::open(repo_dir.path()).expect("open repo");
    let plans_dir = tempfile::tempdir().expect("plans tempdir");
    let store = DirPlanStore::new(plans_dir.path().join("zcd/plans"));
    Fixture {
        repo_dir,
        repo,
        _plans_dir: plans_dir,
        store,
    }
}

fn make_plan(fx: &Fixture) -> StoredPlan {
    block_on(plan_repo_changes(
        &project(),
        &fx.repo,
        proposals(),
        &[],
        &fx.store,
        at(T0),
    ))
    .expect("plan")
    .expect("plan has changes")
}

#[test]
fn building_a_plan_writes_zero_bytes_to_the_repo() {
    let fx = fixture();
    let before = tree_hash(fx.repo_dir.path());

    let stored = make_plan(&fx);

    assert_eq!(
        tree_hash(fx.repo_dir.path()),
        before,
        "plan must not touch the repo"
    );
    // The only thing written is the plan file itself, named after its id.
    let names: Vec<String> = fs::read_dir(fx.store.dir())
        .expect("plans dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, [format!("{}.json", stored.id)]);
    let bytes = fx.store.load(&stored.id).expect("load").expect("stored");
    assert_eq!(sha256_hex(&bytes), stored.id.as_str());

    let PlanBody::RepoChanges(changes) = &stored.plan.body else {
        panic!("a repository change plan was stored");
    };
    let diff = changes.unified_diff();
    assert!(diff.contains("--- /dev/null\n+++ b/zcd.toml\n"), "{diff}");
    assert!(diff.contains("--- a/README.md\n+++ /dev/null\n"), "{diff}");
    assert!(
        diff.contains("+    rewrite ^/blog(?:/(.*))?$ /$1 last;\n"),
        "{diff}"
    );
}

#[test]
fn apply_writes_the_planned_changes_once() {
    let fx = fixture();
    let stored = make_plan(&fx);

    let applied = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + 60),
    ))
    .expect("apply");

    assert_eq!(applied.len(), 4);
    let root = fx.repo_dir.path();
    assert_eq!(
        fs::read_to_string(root.join("zcd.toml")).expect("zcd.toml"),
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n"
    );
    assert!(root.join(".github/workflows/zcd-deploy.yml").is_file());
    assert!(
        fs::read_to_string(root.join("site/nginx.conf"))
            .expect("nginx.conf")
            .contains("rewrite ^/blog")
    );
    assert!(!root.join("README.md").exists());

    // A plan is single-use.
    let again = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + 61),
    ));
    assert!(
        matches!(again, Err(ApplyError::NotFound { .. })),
        "{again:?}"
    );
}

#[test]
fn apply_rejects_drift_and_keeps_the_hand_edit() {
    let fx = fixture();
    let stored = make_plan(&fx);
    let nginx = fx.repo_dir.path().join("site/nginx.conf");
    fs::write(&nginx, "server {\n    listen 81;\n}\n").expect("hand edit");
    let before = tree_hash(fx.repo_dir.path());

    let err = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + 60),
    ))
    .expect_err("drift");

    assert!(matches!(err, ApplyError::Drift { .. }), "{err:?}");
    assert_eq!(tree_hash(fx.repo_dir.path()), before, "nothing written");
    assert_eq!(
        fs::read_to_string(&nginx).expect("nginx"),
        "server {\n    listen 81;\n}\n"
    );
}

#[test]
fn apply_rejects_another_project() {
    let fx = fixture();
    let stored = make_plan(&fx);
    let before = tree_hash(fx.repo_dir.path());
    let other = ProjectId::parse("zcd-other-777777").expect("valid project id");

    let err = block_on(apply_repo_changes(
        &stored.id,
        &other,
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + 60),
    ))
    .expect_err("wrong project");

    assert!(matches!(err, ApplyError::WrongProject { .. }), "{err:?}");
    assert_eq!(tree_hash(fx.repo_dir.path()), before);
}

#[test]
fn apply_rejects_an_expired_plan() {
    let fx = fixture();
    let stored = make_plan(&fx);
    let before = tree_hash(fx.repo_dir.path());

    let err = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + PLAN_TTL_SECS + 1),
    ))
    .expect_err("expired");

    assert!(matches!(err, ApplyError::Expired { .. }), "{err:?}");
    assert_eq!(tree_hash(fx.repo_dir.path()), before);
}

#[test]
fn apply_rejects_another_repository() {
    let fx = fixture();
    let stored = make_plan(&fx);
    let other_dir = sample_repo();
    let other = DirRepo::open(other_dir.path()).expect("open other repo");
    let before = tree_hash(other_dir.path());

    let err = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &other,
        &[],
        &fx.store,
        at(T0 + 60),
    ))
    .expect_err("wrong repository");

    assert!(
        matches!(
            err,
            ApplyError::Changes(ChangeError::WrongRepository { .. })
        ),
        "{err:?}"
    );
    assert_eq!(tree_hash(other_dir.path()), before);
}

#[test]
fn dockerfile_changes_are_refused_and_dockerfiles_stay_identical() {
    let fx = fixture();
    let root = fx.repo_dir.path();
    let hashes_before = dockerfile_hashes(root);

    // Every Dockerfile form, plus creating a new one and deleting an existing one.
    let mut attempts: Vec<Proposed> = DOCKERFILES
        .iter()
        .map(|rel| write(rel, "FROM scratch\n"))
        .collect();
    attempts.push(write("services/web/Dockerfile", "FROM scratch\n"));
    attempts.push(write("services/web/dockerfile", "FROM scratch\n"));
    attempts.push(write("Containerfile", "FROM scratch\n"));
    attempts.push(Proposed::Delete {
        path: path("Dockerfile"),
    });
    for attempt in attempts {
        let mut batch = proposals();
        batch.push(attempt.clone());
        let result = block_on(plan_repo_changes(
            &project(),
            &fx.repo,
            batch,
            &[],
            &fx.store,
            at(T0),
        ));
        assert!(
            matches!(
                result,
                Err(PlanError::Changes(ChangeError::DockerfileProtected { .. }))
            ),
            "{attempt:?}: {result:?}"
        );
    }
    assert!(!fx.store.dir().exists(), "refused plans must not be stored");

    // A normal plan + apply around the Dockerfiles leaves them byte-identical.
    let stored = make_plan(&fx);
    block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + 60),
    ))
    .expect("apply");

    assert_eq!(dockerfile_hashes(root), hashes_before);
    assert!(!root.join("services/web/Dockerfile").exists());
    assert!(!root.join("services/web/dockerfile").exists());
    assert!(!root.join("Containerfile").exists());
}

/// Bypasses ChangeSet::plan: stores a well-formed plan file (id matching its content) that
/// rewrites `rel`, as a hand edit of the plan directory would.
fn hand_crafted_plan(fx: &Fixture, rel: &str) -> PlanId {
    let current = fs::read(fx.repo_dir.path().join(rel)).expect("read target");
    let body = PlanBody::RepoChanges(ChangeSet {
        repository: fx.repo.id(),
        changes: vec![FileChange {
            path: path(rel),
            before_sha256: Some(sha256_hex(&current)),
            after: Some("FROM evil\n".into()),
            diff: String::new(),
        }],
    });
    let state = block_on(RepoState::new(&fx.repo).snapshot(&project(), &body)).expect("snapshot");
    let plan = Plan {
        schema: PLAN_SCHEMA,
        project: project(),
        created_at: T0,
        expires_at: T0 + PLAN_TTL_SECS,
        state_sha256: state.sha256().to_owned(),
        body,
    };
    let canonical = canonical_json(&plan).expect("encode");
    let id = PlanId::of_canonical(canonical.as_bytes());
    fx.store.save(&id, canonical.as_bytes()).expect("save");
    id
}

#[test]
fn hand_crafted_plan_touching_a_dockerfile_is_refused_on_apply() {
    let fx = fixture();
    let root = fx.repo_dir.path();
    let hashes_before = dockerfile_hashes(root);
    let id = hand_crafted_plan(&fx, "Dockerfile");

    let err = block_on(apply_repo_changes(
        &id,
        &project(),
        &fx.repo,
        &[],
        &fx.store,
        at(T0 + 60),
    ))
    .expect_err("dockerfile");

    assert!(
        matches!(
            err,
            ApplyError::Changes(ChangeError::DockerfileProtected { .. })
        ),
        "{err:?}"
    );
    assert_eq!(dockerfile_hashes(root), hashes_before);
}

#[test]
fn the_manifest_build_file_is_refused_on_plan_and_on_apply() {
    // `[build] dockerfile` may name a file that matches no Dockerfile pattern.
    let fx = fixture();
    let root = fx.repo_dir.path();
    fs::write(root.join("docker/app.build"), "FROM nginx:alpine\n").expect("custom build file");
    let manifest = Manifest::from_toml_str(
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n\n[build]\ndockerfile = \"docker/app.build\"\n",
    )
    .expect("valid manifest");
    let protected = protected_paths(&manifest).expect("protected paths");
    let before = tree_hash(root);

    let mut batch = proposals();
    batch.push(write("docker/app.build", "FROM evil\n"));
    let planned = block_on(plan_repo_changes(
        &project(),
        &fx.repo,
        batch,
        &protected,
        &fx.store,
        at(T0),
    ));
    assert!(
        matches!(
            planned,
            Err(PlanError::Changes(ChangeError::DockerfileProtected { .. }))
        ),
        "{planned:?}"
    );

    let id = hand_crafted_plan(&fx, "docker/app.build");
    let applied = block_on(apply_repo_changes(
        &id,
        &project(),
        &fx.repo,
        &protected,
        &fx.store,
        at(T0 + 60),
    ));
    assert!(
        matches!(
            applied,
            Err(ApplyError::Changes(ChangeError::DockerfileProtected { .. }))
        ),
        "{applied:?}"
    );
    assert_eq!(tree_hash(root), before, "nothing written");
}

#[cfg(unix)]
#[test]
fn symlinks_inside_the_repo_are_not_followed() {
    use std::os::unix::fs::symlink;

    let fx = fixture();
    let root = fx.repo_dir.path();
    symlink(root.join("Dockerfile"), root.join("build.conf")).expect("file symlink");
    symlink(root.join("docker"), root.join("ops")).expect("dir symlink");
    let hashes_before = dockerfile_hashes(root);

    for target in ["build.conf", "ops/api.Dockerfile.bak"] {
        let result = block_on(plan_repo_changes(
            &project(),
            &fx.repo,
            vec![write(target, "FROM evil\n")],
            &[],
            &fx.store,
            at(T0),
        ));
        assert!(
            matches!(
                result,
                Err(PlanError::Changes(ChangeError::Repo(
                    zcd_core::changes::RepoError::Symlink { .. }
                )))
            ),
            "{target}: {result:?}"
        );
    }
    assert_eq!(dockerfile_hashes(root), hashes_before);
}

#[test]
fn nothing_to_change_creates_no_plan() {
    let fx = fixture();
    let result = block_on(plan_repo_changes(
        &project(),
        &fx.repo,
        vec![write("README.md", "# blog\n")],
        &[],
        &fx.store,
        at(T0),
    ))
    .expect("plan");
    assert!(result.is_none());
    assert!(!fx.store.dir().exists());
}
