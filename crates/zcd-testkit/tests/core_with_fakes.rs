//! zcd-core driven through zcd-testkit fakes: plan/apply over in-memory stores and
//! drift detection. The fakes' own behaviour is tested in `fakes.rs`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use zcd_core::changes::{Proposed, RepoPath, apply_repo_changes, plan_repo_changes};
use zcd_core::plan::{ApplyError, PlanBody, create_plan, load_plan, verify_for_apply};
use zcd_core::ports::{PortError, ProjectId};
use zcd_testkit::{
    CurrentStateCall, FakeCurrentState, MemoryPlanStore, MemoryRepo, PlanStoreCall, RepoCall,
    block_on,
};

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("valid project id")
}

fn path(p: &str) -> RepoPath {
    RepoPath::parse(p).expect("valid repo path")
}

#[test]
fn repo_change_plan_and_apply_through_memory_fakes() {
    let repo = MemoryRepo::new("/repos/blog")
        .with_file("Dockerfile", "FROM nginx:1.29-alpine\n")
        .with_file("nginx.conf", "server { listen 80; }\n");
    let store = MemoryPlanStore::new();
    let proposals = vec![Proposed::Write {
        path: path("nginx.conf"),
        content: "server { listen 80; rewrite ^/my-blog(/.*)$ $1; }\n".into(),
    }];

    let stored = block_on(plan_repo_changes(
        &project(),
        &repo,
        proposals,
        &[],
        &store,
        at(1_800_000_000),
    ))
    .expect("plan")
    .expect("something to change");
    // Planning writes only to the plan store, never to the repository.
    assert_eq!(repo.mutations(), 0);
    assert_eq!(store.calls(), [PlanStoreCall::Save(stored.id.clone())]);

    let applied = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &repo,
        &[],
        &store,
        at(1_800_000_060),
    ))
    .expect("apply");
    assert_eq!(applied, [path("nginx.conf")]);
    assert_eq!(
        repo.file("nginx.conf").as_deref(),
        Some(&b"server { listen 80; rewrite ^/my-blog(/.*)$ $1; }\n"[..])
    );
    assert_eq!(
        repo.file("Dockerfile").as_deref(),
        Some(&b"FROM nginx:1.29-alpine\n"[..])
    );
    assert!(store.is_empty(), "applied plans are removed");
    assert!(repo.calls().contains(&RepoCall::Write {
        path: path("nginx.conf"),
        bytes: b"server { listen 80; rewrite ^/my-blog(/.*)$ $1; }\n".to_vec(),
    }));
    assert_eq!(
        store.calls()[1..],
        [
            PlanStoreCall::Load(stored.id.clone()),
            PlanStoreCall::Remove(stored.id.clone())
        ]
    );
}

#[test]
fn plan_store_failures_surface_as_errors() {
    let repo = MemoryRepo::new("/repos/blog").with_file("a.txt", "old\n");
    let store = MemoryPlanStore::new();
    store.fail_next(
        |call| matches!(call, PlanStoreCall::Save(_)),
        std::io::Error::other("disk full"),
    );
    let result = block_on(plan_repo_changes(
        &project(),
        &repo,
        vec![Proposed::Write {
            path: path("a.txt"),
            content: "new\n".into(),
        }],
        &[],
        &store,
        at(1_800_000_000),
    ));
    assert!(result.is_err());
    assert!(store.is_empty());
}

#[test]
fn drift_between_plan_and_apply_is_detected_with_a_fake_observer() {
    let repo = MemoryRepo::new("/repos/blog").with_file("a.txt", "old\n");
    let store = MemoryPlanStore::new();
    let body = PlanBody::RepoChanges(
        zcd_core::changes::ChangeSet::plan(
            &repo,
            vec![Proposed::Write {
                path: path("a.txt"),
                content: "new\n".into(),
            }],
            &[],
        )
        .expect("change set"),
    );
    let live = FakeCurrentState::new(json!({"service": "blog", "ingress": "all"}));
    let stored = block_on(create_plan(
        &project(),
        body.clone(),
        &live,
        &store,
        at(1_800_000_000),
    ))
    .expect("plan");
    let plan = load_plan(&store, &stored.id).expect("load");

    // Unchanged state: apply may proceed.
    block_on(verify_for_apply(
        &stored.id,
        &plan,
        &project(),
        &live,
        at(1_800_000_010),
    ))
    .expect("no drift");

    // The kill switch closed the service in between: drift.
    live.set_observed(json!({"service": "blog", "ingress": "internal"}));
    let drift = block_on(verify_for_apply(
        &stored.id,
        &plan,
        &project(),
        &live,
        at(1_800_000_020),
    ));
    assert!(matches!(drift, Err(ApplyError::Drift { .. })), "{drift:?}");
    assert_eq!(
        live.calls(),
        vec![
            CurrentStateCall::Snapshot {
                project: project(),
                body: body.clone()
            };
            3
        ]
    );

    // An observer failure is reported, not mistaken for "no drift".
    live.fail_next(
        |_| true,
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let failed = block_on(verify_for_apply(
        &stored.id,
        &plan,
        &project(),
        &live,
        at(1_800_000_030),
    ));
    assert!(matches!(failed, Err(ApplyError::State(_))), "{failed:?}");
}
