//! The app's Firestore documents by collection group: finding the group IDs (subcollections
//! under deleted documents too), refusing an export that would take another app's documents
//! (orphans the walk from the root cannot see included), checking a copy after import, deleting
//! only the app's documents from a shared database (its orphans included, never with
//! `bulk_delete`), and the "empty" check before a move back.

use zcd_core::ports::{DocPath, FirestoreDataApi, ProjectId};
use zcd_core::reconcile::graduate::firestore_groups::{
    DELETE_BATCH, Database, DatabaseScope, Deleted, GroupsError, SAMPLE_SIZE, Source, check_empty,
    check_no_foreign, delete_app_data, find_groups, group_documents, verify_copy,
};
use zcd_testkit::{FakeFirestoreData, FirestoreDataCall, block_on};

const DB: &str = "(default)";
const SEED: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn shared() -> ProjectId {
    ProjectId::parse("zcd-shared-3c1d0b").expect("project")
}

fn paid() -> ProjectId {
    ProjectId::parse("zcd-blog-9e01aa").expect("project")
}

fn elsewhere() -> ProjectId {
    ProjectId::parse("zcd-other-77aa01").expect("project")
}

fn db(project: &ProjectId) -> Database<'_> {
    Database { project, name: DB }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn app() -> Vec<String> {
    strings(&["posts", "users"])
}

/// The blog's documents in the shared database.
fn blog(fake: &FakeFirestoreData, project: &ProjectId) {
    fake.put_document(project, DB, "posts/p1", "title=one");
    fake.put_document(project, DB, "posts/p1/comments/c1", "text=hi");
    fake.put_document(project, DB, "posts/p2", "title=two");
    fake.put_document(project, DB, "users/u1", "name=ann");
}

/// Exports `groups` of `from` and imports them into `to`, as the managed operations do.
fn copy_groups(fake: &FakeFirestoreData, from: &ProjectId, to: &ProjectId, groups: &[String]) {
    let prefix = format!("gs://copy-{from}-{to}");
    block_on(fake.export(from, DB, Some(groups), &prefix)).expect("export");
    block_on(fake.import(to, DB, Some(groups), &prefix)).expect("import");
}

/// Puts `path` into `project` as an orphan: imported by its group alone, without its parent.
fn put_orphan(fake: &FakeFirestoreData, project: &ProjectId, path: &str, group: &str) {
    let scratch = ProjectId::parse("zcd-scratch-0000aa").expect("project");
    fake.put_document(&scratch, DB, path, "orphan");
    copy_groups(fake, &scratch, project, &strings(&[group]));
    assert!(fake.is_orphan(project, DB, path), "{path} is an orphan");
}

fn bulk_deletes(fake: &FakeFirestoreData) -> usize {
    fake.calls()
        .iter()
        .filter(|call| matches!(call, FirestoreDataCall::BulkDelete { .. }))
        .count()
}

#[test]
fn the_walk_finds_subcollections_under_deleted_documents() {
    let fake = FakeFirestoreData::new().with_page_size(1);
    blog(&fake, &shared());
    // `posts/p3` was deleted, its subcollection stays.
    fake.put_document(&shared(), DB, "posts/p3/likes/l1", "by=ann");
    fake.put_document(&shared(), DB, "users/u1/settings/s1/history/h1", "x=1");
    fake.put_document(&shared(), DB, "other/o1/tags/t1", "another app");

    let groups = block_on(find_groups(&fake, db(&shared()), &app())).expect("walk");
    assert_eq!(
        groups,
        strings(&["comments", "history", "likes", "posts", "settings", "users"])
    );
    let mut listings = 0;
    for call in fake.calls() {
        if let FirestoreDataCall::ListDocuments {
            show_missing,
            collection,
            ..
        } = call
        {
            listings += 1;
            assert!(show_missing, "every listing shows missing documents");
            assert_ne!(
                collection, "other",
                "the walk stays in the app's collections"
            );
        }
    }
    assert!(listings > 0);
}

#[test]
fn another_apps_orphan_in_a_group_is_caught_before_export() {
    let fake = FakeFirestoreData::new();
    blog(&fake, &shared());
    // Another app's comment whose parent `other/o1` the walk from the root cannot reach.
    put_orphan(&fake, &shared(), "other/o1/comments/x1", "comments");
    let groups = block_on(find_groups(&fake, db(&shared()), &app())).expect("walk");
    assert_eq!(groups, strings(&["comments", "posts", "users"]));
    fake.clear_calls();

    let err = block_on(check_no_foreign(&fake, db(&shared()), &groups, &app()))
        .expect_err("foreign document");
    let GroupsError::Foreign { group, path } = &err else {
        panic!("expected a refusal, got {err:?}");
    };
    assert_eq!(
        (group.as_str(), path.as_str()),
        ("comments", "other/o1/comments/x1")
    );
    assert!(err.to_string().contains("another app"));
    assert!(
        !fake
            .calls()
            .iter()
            .any(|call| matches!(call, FirestoreDataCall::Export { .. })),
        "nothing is exported"
    );
}

#[test]
fn groups_of_the_app_alone_pass_the_check() {
    let fake = FakeFirestoreData::new().with_page_size(2);
    blog(&fake, &shared());
    fake.put_document(
        &shared(),
        DB,
        "other/o1/tags/t1",
        "another app, another group",
    );
    let groups = block_on(find_groups(&fake, db(&shared()), &app())).expect("walk");
    let documents =
        block_on(check_no_foreign(&fake, db(&shared()), &groups, &app())).expect("no foreign");
    assert_eq!(documents.groups["posts"].len(), 2);
    assert_eq!(documents.groups["comments"].len(), 1);
}

#[test]
fn a_copy_by_group_matches_and_samples_content() {
    let fake = FakeFirestoreData::new().with_database(&paid(), DB);
    blog(&fake, &shared());
    let groups = block_on(find_groups(&fake, db(&shared()), &app())).expect("walk");
    copy_groups(&fake, &shared(), &paid(), &groups);

    let from = shared();
    let source = Source {
        db: db(&from),
        scope: DatabaseScope::Shared,
    };
    let verified = block_on(verify_copy(
        &fake,
        source,
        db(&paid()),
        &groups,
        &app(),
        SEED,
    ))
    .expect("copy matches");
    assert_eq!(verified.documents["posts"], 2);
    assert_eq!(verified.documents["comments"], 1);
    assert_eq!(verified.documents["users"], 1);
    assert_eq!(verified.sampled, 4);
}

#[test]
fn a_large_copy_compares_a_seeded_sample() {
    let fake = FakeFirestoreData::new()
        .with_database(&paid(), DB)
        .with_page_size(50);
    for i in 0..250 {
        fake.put_document(&shared(), DB, &format!("posts/p{i:03}"), &format!("n={i}"));
    }
    let groups = strings(&["posts"]);
    copy_groups(&fake, &shared(), &paid(), &groups);
    let from = shared();
    let source = Source {
        db: db(&from),
        scope: DatabaseScope::Shared,
    };
    fake.clear_calls();
    let verified = block_on(verify_copy(
        &fake,
        source,
        db(&paid()),
        &groups,
        &app(),
        SEED,
    ))
    .expect("copy matches");
    assert_eq!(verified.sampled, SAMPLE_SIZE);
    let sampled: Vec<Vec<DocPath>> = fake
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            FirestoreDataCall::DocumentDigests { paths, .. } => Some(paths),
            _ => None,
        })
        .collect();
    assert_eq!(sampled.len(), 2, "both sides");
    assert_eq!(sampled[0], sampled[1]);
    assert_eq!(sampled[0].len(), SAMPLE_SIZE);
}

#[test]
fn another_apps_document_in_the_copy_is_reported() {
    let fake = FakeFirestoreData::new().with_database(&paid(), DB);
    blog(&fake, &shared());
    fake.put_document(&shared(), DB, "other/o1/comments/x1", "another app");
    let groups = strings(&["comments", "posts", "users"]);
    // As if the check before the export had been skipped.
    copy_groups(&fake, &shared(), &paid(), &groups);
    assert!(fake.is_orphan(&paid(), DB, "other/o1/comments/x1"));

    let from = shared();
    let source = Source {
        db: db(&from),
        scope: DatabaseScope::Shared,
    };
    let err = block_on(verify_copy(
        &fake,
        source,
        db(&paid()),
        &groups,
        &app(),
        SEED,
    ))
    .expect_err("foreign in the copy");
    assert!(
        matches!(&err, GroupsError::ForeignInCopy { group, path }
            if group == "comments" && path == "other/o1/comments/x1"),
        "{err:?}"
    );
}

#[test]
fn a_missing_or_changed_document_fails_the_check() {
    let fake = FakeFirestoreData::new().with_database(&paid(), DB);
    blog(&fake, &shared());
    let groups = strings(&["comments", "posts", "users"]);
    copy_groups(&fake, &shared(), &paid(), &groups);
    let from = shared();
    let source = Source {
        db: db(&from),
        scope: DatabaseScope::Shared,
    };

    fake.put_document(&paid(), DB, "users/u1", "name=bob");
    let err = block_on(verify_copy(
        &fake,
        source,
        db(&paid()),
        &groups,
        &app(),
        SEED,
    ))
    .expect_err("content differs");
    assert!(
        matches!(&err, GroupsError::ContentMismatch { path } if path == "users/u1"),
        "{err:?}"
    );

    block_on(fake.delete_documents(&paid(), DB, &[DocPath("posts/p2".into())])).expect("delete");
    let err = block_on(verify_copy(
        &fake,
        source,
        db(&paid()),
        &groups,
        &app(),
        SEED,
    ))
    .expect_err("document missing");
    assert!(
        matches!(&err, GroupsError::Mismatch { group, missing: 1, extra: 0, example }
            if group == "posts" && example == "posts/p2"),
        "{err:?}"
    );
}

#[test]
fn deleting_from_a_shared_database_takes_the_apps_orphans_and_never_bulk_deletes() {
    let fake = FakeFirestoreData::new().with_page_size(3);
    blog(&fake, &shared());
    // The app's own orphan (a comment left by an earlier import) and another app's comment.
    put_orphan(&fake, &shared(), "posts/p9/comments/c9", "comments");
    fake.put_document(&shared(), DB, "other/o1/comments/x1", "another app");
    fake.put_document(&shared(), DB, "other/o1", "another app");
    let groups = strings(&["comments", "posts", "users"]);
    fake.clear_calls();

    let deleted = block_on(delete_app_data(
        &fake,
        db(&shared()),
        &groups,
        &app(),
        DatabaseScope::Shared,
    ))
    .expect("delete");
    assert_eq!(deleted, Deleted::Documents(5));
    assert_eq!(
        fake.documents(&shared(), DB),
        strings(&["other/o1", "other/o1/comments/x1"])
    );
    assert_eq!(bulk_deletes(&fake), 0);
}

#[test]
fn a_shared_database_is_never_bulk_deleted_whatever_the_groups() {
    // Every subset of the groups, with and without another app's documents in them.
    let all = ["comments", "posts", "users", "tags"];
    for mask in 0..(1u32 << all.len()) {
        for foreign in [false, true] {
            let fake = FakeFirestoreData::new().with_database(&shared(), DB);
            blog(&fake, &shared());
            if foreign {
                fake.put_document(&shared(), DB, "other/o1/comments/x1", "another app");
                fake.put_document(&shared(), DB, "other/o1/tags/t1", "another app");
            }
            let groups: Vec<String> = all
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, group)| (*group).to_owned())
                .collect();
            block_on(delete_app_data(
                &fake,
                db(&shared()),
                &groups,
                &app(),
                DatabaseScope::Shared,
            ))
            .expect("delete");
            assert_eq!(bulk_deletes(&fake), 0, "groups {groups:?}");
            if foreign {
                assert!(
                    fake.documents(&shared(), DB)
                        .contains(&"other/o1/comments/x1".to_owned())
                );
            }
        }
    }
}

#[test]
fn many_documents_are_deleted_in_batches() {
    let fake = FakeFirestoreData::new();
    for i in 0..(DELETE_BATCH + 20) {
        fake.put_document(&shared(), DB, &format!("posts/p{i:04}"), "x");
    }
    let deleted = block_on(delete_app_data(
        &fake,
        db(&shared()),
        &strings(&["posts"]),
        &app(),
        DatabaseScope::Shared,
    ))
    .expect("delete");
    assert_eq!(deleted, Deleted::Documents(DELETE_BATCH + 20));
    let batches: Vec<usize> = fake
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            FirestoreDataCall::DeleteDocuments { paths, .. } => Some(paths.len()),
            _ => None,
        })
        .collect();
    assert_eq!(batches, vec![DELETE_BATCH, 20]);
    assert!(fake.documents(&shared(), DB).is_empty());
}

#[test]
fn a_database_of_the_apps_own_is_bulk_deleted_by_group() {
    let fake = FakeFirestoreData::new();
    blog(&fake, &paid());
    let groups = strings(&["comments", "posts", "users"]);
    let deleted = block_on(delete_app_data(
        &fake,
        db(&paid()),
        &groups,
        &app(),
        DatabaseScope::OwnedByApp,
    ))
    .expect("delete");
    assert_eq!(deleted, Deleted::Groups(groups.clone()));
    assert_eq!(
        fake.calls(),
        vec![FirestoreDataCall::BulkDelete {
            project: paid(),
            database: DB.into(),
            collection_ids: groups,
        }]
    );
    assert!(fake.documents(&paid(), DB).is_empty());

    // No groups: nothing is sent (an empty list would mean every collection).
    fake.clear_calls();
    block_on(delete_app_data(
        &fake,
        db(&paid()),
        &[],
        &app(),
        DatabaseScope::OwnedByApp,
    ))
    .expect("nothing");
    assert!(fake.calls().is_empty());
}

#[test]
fn a_move_back_needs_every_group_empty() {
    let fake = FakeFirestoreData::new().with_database(&shared(), DB);
    fake.put_document(&shared(), DB, "notes/n1", "another app, another group");
    let groups = strings(&["comments", "posts"]);
    block_on(check_empty(&fake, db(&shared()), &groups)).expect("empty");

    // Another app's comment, an orphan the walk would not see.
    put_orphan(&fake, &shared(), "other/o1/comments/x1", "comments");
    let err = block_on(check_empty(&fake, db(&shared()), &groups)).expect_err("not empty");
    assert!(
        matches!(&err, GroupsError::NotEmpty { group, path, .. }
            if group == "comments" && path == "other/o1/comments/x1"),
        "{err:?}"
    );
}

#[test]
fn group_queries_read_every_page() {
    let fake = FakeFirestoreData::new().with_page_size(2);
    for i in 0..7 {
        fake.put_document(&elsewhere(), DB, &format!("posts/p{i}"), "x");
    }
    let documents = block_on(group_documents(
        &fake,
        db(&elsewhere()),
        &strings(&["posts"]),
    ))
    .expect("query");
    assert_eq!(documents.groups["posts"].len(), 7);
}
