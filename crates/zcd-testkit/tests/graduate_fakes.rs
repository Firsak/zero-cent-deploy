//! The fakes of the ports an app needs to move into a paid project of its own (Cloud SQL, Cloud
//! Run jobs, the registry API, Firestore documents, the Catalog API, spend caps, the remote
//! branch, the stepping clock) behave as seen live, record calls and honour injected faults.
//! Each test uses the fake through `dyn Port`, as reconcilers will.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use zcd_core::plan::sha256_hex;
use zcd_core::ports::*;
use zcd_core::reconcile::{Clock, Pause, within};
use zcd_testkit::*;

fn old_project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("valid project id")
}

fn new_project() -> ProjectId {
    ProjectId::parse("zcd-shop-9b8c7d").expect("valid project id")
}

fn unavailable() -> PortError {
    PortError::Unavailable {
        message: "injected".into(),
    }
}

// ---------------------------------------------------------------------------------------------
// Cloud SQL
// ---------------------------------------------------------------------------------------------

fn sql_name() -> SqlInstanceName {
    SqlInstanceName {
        project: new_project(),
        instance: "shop-db".into(),
    }
}

fn new_instance(version: &str) -> NewSqlInstance {
    NewSqlInstance {
        name: sql_name(),
        region: "europe-west1".into(),
        tier: "db-f1-micro".into(),
        edition: SqlEdition::Enterprise,
        zonal: true,
        disk_kind: SqlDiskKind::Hdd,
        disk_gb: 10,
        backups: true,
        deletion_protection: true,
        storage_auto_resize: false,
        pitr: false,
        version: version.into(),
        labels: Labels::new(),
    }
}

#[test]
fn cloud_sql_instance_is_pending_until_its_operation_is_done() {
    let fake = Arc::new(FakeCloudSql::new().with_operation_polls(2));
    let sql: Arc<dyn CloudSqlApi> = fake.clone();
    let versions = block_on(sql.list_database_versions(&new_project())).expect("versions");
    let newest = versions
        .iter()
        .rfind(|version| !version.extended_support)
        .expect("a version outside extended support");
    assert_eq!(newest.version, "POSTGRES_17");
    assert!(versions.iter().any(|version| version.extended_support));

    assert!(matches!(
        block_on(sql.create_instance(&new_instance("POSTGRES_9_6"))),
        Err(PortError::InvalidArgument { .. })
    ));
    let operation = block_on(sql.create_instance(&new_instance("POSTGRES_17"))).expect("create");
    let pending = block_on(sql.get_instance(&sql_name()))
        .expect("get")
        .expect("exists");
    assert_eq!(pending.state, SqlInstanceState::PendingCreate);
    assert_eq!(
        pending.connection_name,
        "zcd-shop-9b8c7d:europe-west1:shop-db"
    );
    // Nothing changes inside an instance that is still being created.
    assert!(matches!(
        block_on(sql.create_database(&sql_name(), "app")),
        Err(PortError::FailedPrecondition { .. })
    ));
    assert_eq!(
        block_on(sql.wait_operation(&operation)),
        Ok(SqlOperationOutcome::StillRunning)
    );
    assert_eq!(
        block_on(sql.wait_operation(&operation)),
        Ok(SqlOperationOutcome::StillRunning)
    );
    assert_eq!(
        block_on(sql.wait_operation(&operation)),
        Ok(SqlOperationOutcome::Done)
    );
    assert_eq!(
        fake.instance(&sql_name()).expect("instance").state,
        SqlInstanceState::Runnable
    );
    assert!(matches!(
        block_on(sql.create_instance(&new_instance("POSTGRES_17"))),
        Err(PortError::AlreadyExists { .. })
    ));
    assert_eq!(fake.databases(&sql_name()), ["postgres"]);
}

#[test]
fn cloud_sql_deletion_needs_protection_off_and_retires_the_name() {
    let fake = Arc::new(FakeCloudSql::new());
    let sql: Arc<dyn CloudSqlApi> = fake.clone();
    let operation = block_on(sql.create_instance(&new_instance("POSTGRES_17"))).expect("create");
    block_on(sql.wait_operation(&operation)).expect("wait");

    block_on(sql.create_database(&sql_name(), "app")).expect("database");
    assert!(matches!(
        block_on(sql.create_database(&sql_name(), "app")),
        Err(PortError::AlreadyExists { .. })
    ));
    let password = SecretValue::new(b"first".to_vec());
    block_on(sql.create_user(&sql_name(), "app", &password)).expect("user");
    assert!(matches!(
        block_on(sql.create_user(&sql_name(), "app", &password)),
        Err(PortError::AlreadyExists { .. })
    ));
    let second = SecretValue::new(b"second".to_vec());
    block_on(sql.set_user_password(&sql_name(), "app", &second)).expect("password");
    assert_eq!(fake.user_password(&sql_name(), "app"), Some(second.clone()));
    assert!(matches!(
        block_on(sql.set_user_password(&sql_name(), "nobody", &second)),
        Err(PortError::NotFound { .. })
    ));

    let export =
        block_on(sql.export_database(&sql_name(), "app", "gs://bucket/app.sql")).expect("export");
    assert!(fake.exports().is_empty(), "an export lands once it is done");
    assert_eq!(
        block_on(sql.wait_operation(&export)),
        Ok(SqlOperationOutcome::Done)
    );
    assert_eq!(
        fake.exports(),
        [(
            sql_name(),
            "app".to_owned(),
            "gs://bucket/app.sql".to_owned()
        )]
    );
    assert!(matches!(
        block_on(sql.export_database(&sql_name(), "missing", "gs://bucket/x.sql")),
        Err(PortError::NotFound { .. })
    ));

    // Dropping a database is its own call; the instance stays.
    block_on(sql.delete_database(&sql_name(), "app")).expect("drop");
    assert_eq!(fake.databases(&sql_name()), ["postgres"]);
    assert!(matches!(
        block_on(sql.delete_database(&sql_name(), "app")),
        Err(PortError::NotFound { .. })
    ));

    assert!(matches!(
        block_on(sql.delete_instance(&sql_name())),
        Err(PortError::FailedPrecondition { .. })
    ));
    assert!(fake.instance(&sql_name()).is_some());
    let unprotected = block_on(sql.set_deletion_protection(&sql_name(), false)).expect("off");
    assert!(!unprotected.deletion_protection);
    block_on(sql.delete_instance(&sql_name())).expect("delete");
    assert_eq!(block_on(sql.get_instance(&sql_name())), Ok(None));
    assert!(matches!(
        block_on(sql.create_instance(&new_instance("POSTGRES_17"))),
        Err(PortError::AlreadyExists { .. })
    ));
}

#[test]
fn cloud_sql_failed_operations_and_faults() {
    let fake = Arc::new(FakeCloudSql::new());
    let sql: Arc<dyn CloudSqlApi> = fake.clone();
    fake.fail_next_operation("out of capacity in the zone");
    let operation = block_on(sql.create_instance(&new_instance("POSTGRES_17"))).expect("create");
    assert_eq!(
        block_on(sql.wait_operation(&operation)),
        Ok(SqlOperationOutcome::Failed {
            message: "out of capacity in the zone".into()
        })
    );
    assert_eq!(
        fake.instance(&sql_name()).expect("instance").state,
        SqlInstanceState::Failed
    );

    fake.fail_next(
        |call| matches!(call, CloudSqlCall::GetInstance(_)),
        unavailable(),
    );
    assert_eq!(block_on(sql.get_instance(&sql_name())), Err(unavailable()));
    assert!(block_on(sql.get_instance(&sql_name())).is_ok());
    assert_eq!(
        fake.calls()[0],
        CloudSqlCall::CreateInstance(new_instance("POSTGRES_17"))
    );
    assert_eq!(fake.calls().len(), 4);
}

// ---------------------------------------------------------------------------------------------
// Cloud Run jobs
// ---------------------------------------------------------------------------------------------

fn job() -> RunJobName {
    RunJobName {
        project: new_project(),
        region: "europe-west1".into(),
        job: "zcd-restore".into(),
    }
}

fn job_spec() -> JobSpec {
    JobSpec {
        image: "postgres:17-alpine".into(),
        args: vec![
            "sh".into(),
            "-c".into(),
            "echo $SCRIPT | base64 -d | sh".into(),
        ],
        env: vec![EnvVar {
            name: "PGHOST".into(),
            value: EnvValue::Literal("/cloudsql/zcd-shop-9b8c7d:europe-west1:shop-db".into()),
        }],
        script: Some(JobScript {
            env: "SCRIPT".into(),
            base64: "c2VsZWN0IDE7".into(),
        }),
        service_account: "zcd-run@zcd-shop-9b8c7d.iam.gserviceaccount.com".into(),
        cloudsql_instances: vec!["zcd-shop-9b8c7d:europe-west1:shop-db".into()],
        vpc_egress: None,
        timeout: Duration::from_secs(600),
        labels: Labels::new(),
        resources: None,
    }
}

#[test]
fn run_jobs_follow_their_script() {
    let fake = Arc::new(FakeRunJobs::new());
    let jobs: Arc<dyn RunJobsApi> = fake.clone();
    assert!(matches!(
        block_on(jobs.run_job(&job(), &[])),
        Err(PortError::NotFound { .. })
    ));
    block_on(jobs.upsert_job(&job(), &job_spec())).expect("upsert");
    fake.script_job(&job(), |n| match n {
        1 => ScriptedExecution::ends(ExecutionOutcome::Failed {
            message: "restore failed".into(),
        })
        .with_log(&["pg_restore: error: connection refused"])
        .running_for(1),
        _ => ExecutionOutcome::Succeeded.into(),
    });
    let first = block_on(jobs.run_job(&job(), &[])).expect("run");
    assert_eq!(
        block_on(jobs.get_execution(&first)),
        Ok(ExecutionOutcome::Running)
    );
    assert_eq!(
        block_on(jobs.get_execution(&first)),
        Ok(ExecutionOutcome::Failed {
            message: "restore failed".into()
        })
    );
    assert_eq!(
        block_on(jobs.execution_log(&first)),
        Ok(vec!["pg_restore: error: connection refused".to_owned()])
    );
    let overrides = [EnvVar {
        name: "ZCD_STEP".into(),
        value: EnvValue::Literal("restore".into()),
    }];
    let second = block_on(jobs.run_job(&job(), &overrides)).expect("rerun");
    assert_ne!(first, second);
    assert_eq!(
        block_on(jobs.get_execution(&second)),
        Ok(ExecutionOutcome::Succeeded)
    );
    let started = fake.executions();
    assert_eq!(started.len(), 2);
    assert_eq!(started[1].number, 2);
    assert_eq!(started[1].env_overrides, overrides);
    assert_eq!(started[1].spec, job_spec());

    // Without a script of its own a job follows the default script, else it succeeds.
    let other = RunJobName {
        job: "zcd-dump".into(),
        ..job()
    };
    block_on(jobs.upsert_job(&other, &job_spec())).expect("upsert");
    let plain = block_on(jobs.run_job(&other, &[])).expect("run");
    assert_eq!(
        block_on(jobs.get_execution(&plain)),
        Ok(ExecutionOutcome::Succeeded)
    );
    fake.script(|_| ExecutionOutcome::Cancelled);
    let cancelled = block_on(jobs.run_job(&other, &[])).expect("run");
    assert_eq!(
        block_on(jobs.get_execution(&cancelled)),
        Ok(ExecutionOutcome::Cancelled)
    );

    block_on(jobs.delete_job(&job())).expect("delete");
    assert!(fake.job(&job()).is_none());
    assert!(matches!(
        block_on(jobs.get_execution(&first)),
        Err(PortError::NotFound { .. })
    ));
    assert!(matches!(
        block_on(jobs.delete_job(&job())),
        Err(PortError::NotFound { .. })
    ));

    fake.fail_next(
        |call| matches!(call, RunJobsCall::RunJob { .. }),
        unavailable(),
    );
    assert_eq!(block_on(jobs.run_job(&other, &[])), Err(unavailable()));
    assert_eq!(fake.executions().len(), 2, "a failed call starts nothing");
    assert!(matches!(
        fake.calls().last(),
        Some(RunJobsCall::RunJob { .. })
    ));
}

// ---------------------------------------------------------------------------------------------
// Registry API and imagetools
// ---------------------------------------------------------------------------------------------

fn repo(project: &ProjectId) -> OciRepo {
    OciRepo {
        host: "europe-west1-docker.pkg.dev".into(),
        path: format!("{project}/zcd-apps/shop"),
    }
}

/// The copy zcd does: blobs (mount, else copy), children first, then the raw manifest bytes.
fn copy(oci: &dyn OciRegistryApi, from: &OciRepo, to: &OciRepo, digest: &str) {
    let manifest =
        block_on(oci.get_manifest(from, &Reference::Digest(digest.into()))).expect("manifest");
    let value: serde_json::Value = serde_json::from_slice(&manifest.bytes).expect("json");
    if let Some(children) = value.get("manifests").and_then(|items| items.as_array()) {
        for child in children {
            copy(oci, from, to, child["digest"].as_str().expect("digest"));
        }
    } else {
        let mut blobs = vec![
            value["config"]["digest"]
                .as_str()
                .expect("config")
                .to_owned(),
        ];
        for layer in value["layers"].as_array().expect("layers") {
            blobs.push(layer["digest"].as_str().expect("digest").to_owned());
        }
        for blob in blobs {
            if block_on(oci.mount_blob(from, to, &blob)).expect("mount") == MountOutcome::NeedsCopy
            {
                block_on(oci.copy_blob(from, to, &blob)).expect("copy");
            }
        }
    }
    let put =
        block_on(oci.put_manifest(to, &Reference::Digest(digest.into()), &manifest)).expect("put");
    assert_eq!(put, digest, "the same bytes give the same digest");
}

#[test]
fn registry_copy_keeps_the_digest_of_an_index_and_its_children() {
    let fake = Arc::new(FakeOci::new());
    let oci: Arc<dyn OciRegistryApi> = fake.clone();
    let (from, to) = (repo(&old_project()), repo(&new_project()));
    let (index, children) = fake.put_index(
        &from,
        "v1",
        &[
            ("amd64", &["base", "app-amd64"]),
            ("arm64", &["base", "app-arm64"]),
        ],
    );
    assert_eq!(
        block_on(oci.head_manifest(&from, &Reference::Tag("v1".into()))),
        Ok(Some(index.clone()))
    );
    let raw = block_on(oci.get_manifest(&from, &Reference::Tag("v1".into()))).expect("raw");
    assert_eq!(raw.media_type, oci::OCI_INDEX);
    assert_eq!(oci_digest(&raw.bytes), index);

    // An index before its children, or an image before its blobs, is refused.
    assert!(matches!(
        block_on(oci.put_manifest(&to, &Reference::Digest(index.clone()), &raw)),
        Err(PortError::InvalidArgument { .. })
    ));
    let child =
        block_on(oci.get_manifest(&from, &Reference::Digest(children[0].clone()))).expect("child");
    assert!(matches!(
        block_on(oci.put_manifest(&to, &Reference::Digest(children[0].clone()), &child)),
        Err(PortError::InvalidArgument { .. })
    ));
    // A digest that does not match the bytes is refused.
    assert!(matches!(
        block_on(oci.put_manifest(&to, &Reference::Digest(index.clone()), &child)),
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(
        !fake.has_manifest(&to, &children[0]),
        "refused puts change nothing"
    );

    copy(oci.as_ref(), &from, &to, &index);
    assert!(fake.has_manifest(&to, &index));
    assert!(children.iter().all(|child| fake.has_manifest(&to, child)));
    assert!(
        fake.calls()
            .iter()
            .all(|call| !matches!(call, OciCall::CopyBlob { .. })),
        "every blob was mounted"
    );
    assert_eq!(
        block_on(oci.head_manifest(&to, &Reference::Digest(index.clone()))),
        Ok(Some(index))
    );
}

#[test]
fn refused_mounts_copy_blobs_and_a_refused_api_leaves_imagetools() {
    let fake = Arc::new(FakeOci::new());
    let oci: Arc<dyn OciRegistryApi> = fake.clone();
    let (from, to) = (repo(&old_project()), repo(&new_project()));
    let digest = fake.put_image(&from, "v1", &["base", "app"]);
    fake.refuse_mount();
    copy(oci.as_ref(), &from, &to, &digest);
    assert!(
        fake.calls()
            .iter()
            .any(|call| matches!(call, OciCall::CopyBlob { .. }))
    );
    assert!(fake.has_blob(&to, &oci_digest(b"app")));
    assert!(matches!(
        block_on(oci.copy_blob(&from, &to, &oci_digest(b"nothing"))),
        Err(PortError::NotFound { .. })
    ));

    // The registry API refuses: imagetools wraps the single image in an index, so the tag gets
    // another digest, while the source digest is present in the target.
    let fake = Arc::new(FakeOci::new());
    let oci: Arc<dyn OciRegistryApi> = fake.clone();
    let digest = fake.put_image(&from, "v1", &["base", "app"]);
    fake.refuse_api();
    assert!(matches!(
        block_on(oci.head_manifest(&from, &Reference::Tag("v1".into()))),
        Err(PortError::PermissionDenied { .. })
    ));
    let fallback: Arc<dyn ImageCopyFallback> = fake.clone();
    let source = format!("{}/{}@{digest}", from.host, from.path);
    let target = format!("{}/{}:v1", to.host, to.path);
    block_on(fallback.imagetools_create(&source, &target)).expect("imagetools");
    let tagged = fake.tag_digest(&to, "v1").expect("tag");
    assert_ne!(tagged, digest);
    assert!(fake.has_manifest(&to, &digest));
    assert!(fake.has_blob(&to, &oci_digest(b"base")));
    assert!(matches!(
        block_on(fallback.imagetools_create("no-repo@sha256:00", &target)),
        Err(PortError::InvalidArgument { .. })
    ));
    fake.fail_next(
        |call| matches!(call, OciCall::ImagetoolsCreate { .. }),
        unavailable(),
    );
    assert_eq!(
        block_on(fallback.imagetools_create(&source, &target)),
        Err(unavailable())
    );
}

// ---------------------------------------------------------------------------------------------
// Firestore documents
// ---------------------------------------------------------------------------------------------

const DB: &str = "(default)";

fn names(page: Page<DocPath>) -> Vec<String> {
    page.items.into_iter().map(|path| path.0).collect()
}

/// The shared database of the live check: the app owns `posts` (with `comments` below), another
/// app has `other/o1/comments/x1` under a missing `other/o1`.
fn shared_firestore() -> FakeFirestoreData {
    let fake = FakeFirestoreData::new();
    let project = old_project();
    fake.put_document(&project, DB, "posts/p1", r#"{"title":"one"}"#);
    fake.put_document(&project, DB, "posts/p1/comments/c1", r#"{"text":"hi"}"#);
    fake.put_document(
        &project,
        DB,
        "posts/p2/comments/c2",
        r#"{"text":"orphaned"}"#,
    );
    fake.put_document(&project, DB, "users/u1", r#"{"name":"a"}"#);
    fake.put_document(
        &project,
        DB,
        "other/o1/comments/x1",
        r#"{"text":"foreign"}"#,
    );
    fake
}

#[test]
fn firestore_walk_finds_missing_parents_and_group_queries_find_everything() {
    let fake = Arc::new(shared_firestore());
    let fs: Arc<dyn FirestoreDataApi> = fake.clone();
    let project = old_project();
    assert_eq!(
        block_on(fs.list_collection_ids(&project, DB, None)),
        Ok(vec!["other".into(), "posts".into(), "users".into()])
    );
    let without =
        block_on(fs.list_documents(&project, DB, None, "posts", false, None)).expect("ls");
    assert_eq!(names(without), ["posts/p1"]);
    let with = block_on(fs.list_documents(&project, DB, None, "posts", true, None)).expect("ls");
    assert_eq!(
        names(with),
        ["posts/p1", "posts/p2"],
        "p2 is a missing parent"
    );
    assert_eq!(
        block_on(fs.list_collection_ids(&project, DB, Some(&DocPath("posts/p2".into())))),
        Ok(vec!["comments".into()])
    );
    let group = block_on(fs.collection_group_names(&project, DB, "comments", None)).expect("group");
    assert_eq!(
        names(group),
        [
            "other/o1/comments/x1",
            "posts/p1/comments/c1",
            "posts/p2/comments/c2"
        ]
    );
    let digests = block_on(fs.document_digests(
        &project,
        DB,
        &[DocPath("posts/p1".into()), DocPath("posts/p9".into())],
    ))
    .expect("digests");
    assert_eq!(
        digests,
        [
            (
                DocPath("posts/p1".into()),
                Some(sha256_hex(br#"{"title":"one"}"#))
            ),
            (DocPath("posts/p9".into()), None)
        ]
    );
    assert!(matches!(
        block_on(fs.list_collection_ids(&new_project(), DB, None)),
        Err(PortError::NotFound { .. })
    ));
}

#[test]
fn firestore_export_by_group_carries_a_foreign_document_that_lands_as_an_orphan() {
    let fake = Arc::new(shared_firestore());
    let fs: Arc<dyn FirestoreDataApi> = fake.clone();
    let (old, new) = (old_project(), new_project());
    let ids = vec!["posts".to_owned(), "comments".to_owned()];
    block_on(fs.export(&old, DB, Some(&ids), "gs://zcd-move/export-1")).expect("export");
    assert_eq!(
        fake.exported_paths("gs://zcd-move/export-1"),
        [
            "other/o1/comments/x1",
            "posts/p1",
            "posts/p1/comments/c1",
            "posts/p2/comments/c2"
        ],
        "the group `comments` is taken at every depth"
    );
    assert!(
        matches!(
            block_on(fs.import(&new, DB, None, "gs://zcd-move/export-1")),
            Err(PortError::NotFound { .. })
        ),
        "the target database does not exist yet"
    );

    // One fake serves both projects, as one Firestore API does.
    let fake = Arc::new(shared_firestore().with_database(&new, DB));
    let fs: Arc<dyn FirestoreDataApi> = fake.clone();
    block_on(fs.export(&old, DB, Some(&ids), "gs://zcd-move/export-1")).expect("export");
    block_on(fs.import(&new, DB, None, "gs://zcd-move/export-1")).expect("import");
    assert!(fake.is_orphan(&new, DB, "other/o1/comments/x1"));
    assert!(fake.is_orphan(&new, DB, "posts/p2/comments/c2"));
    assert!(!fake.is_orphan(&new, DB, "posts/p1/comments/c1"));
    // The walk from the root does not see the foreign orphan ...
    assert_eq!(
        block_on(fs.list_collection_ids(&new, DB, None)),
        Ok(vec!["posts".into()])
    );
    let walk = block_on(fs.list_documents(&new, DB, None, "posts", true, None)).expect("ls");
    assert_eq!(names(walk), ["posts/p1"]);
    // ... the group query does.
    let group = block_on(fs.collection_group_names(&new, DB, "comments", None)).expect("group");
    assert!(names(group).contains(&"other/o1/comments/x1".to_owned()));
    assert_eq!(
        fake.documents(&new, DB),
        [
            "other/o1/comments/x1",
            "posts/p1",
            "posts/p1/comments/c1",
            "posts/p2/comments/c2"
        ]
    );
}

#[test]
fn firestore_pages_bulk_delete_and_batch_writes() {
    let fake = Arc::new(shared_firestore().with_page_size(2));
    let fs: Arc<dyn FirestoreDataApi> = fake.clone();
    let project = old_project();
    let first = block_on(fs.collection_group_names(&project, DB, "comments", None)).expect("p1");
    assert_eq!(first.items.len(), 2);
    let token = first.next_page_token.expect("more");
    let second =
        block_on(fs.collection_group_names(&project, DB, "comments", Some(&token))).expect("p2");
    assert_eq!(names(second.clone()), ["posts/p2/comments/c2"]);
    assert_eq!(second.next_page_token, None);
    assert!(matches!(
        block_on(fs.collection_group_names(&project, DB, "comments", Some("x"))),
        Err(PortError::InvalidArgument { .. })
    ));

    let too_many: Vec<DocPath> = (0..501).map(|n| DocPath(format!("posts/n{n}"))).collect();
    assert!(matches!(
        block_on(fs.delete_documents(&project, DB, &too_many)),
        Err(PortError::InvalidArgument { .. })
    ));
    block_on(fs.delete_documents(
        &project,
        DB,
        &[DocPath("posts/p1".into()), DocPath("posts/none".into())],
    ))
    .expect("delete");
    // Deleting a document leaves its subcollections, now under a missing parent.
    let walk = block_on(fs.list_documents(&project, DB, None, "posts", true, None)).expect("ls");
    assert_eq!(names(walk), ["posts/p1", "posts/p2"]);

    block_on(fs.bulk_delete(&project, DB, &["comments".to_owned()])).expect("bulk");
    assert_eq!(
        fake.documents(&project, DB),
        ["users/u1"],
        "foreign comments too"
    );
    block_on(fs.bulk_delete(&project, DB, &[])).expect("bulk all");
    assert!(
        fake.documents(&project, DB).is_empty(),
        "no IDs: everything"
    );

    fake.fail_next(
        |call| matches!(call, FirestoreDataCall::Export { .. }),
        PortError::PermissionDenied {
            message: "the service agent does not have access to the bucket".into(),
        },
    );
    assert!(matches!(
        block_on(fs.export(&project, DB, None, "gs://zcd-move/x")),
        Err(PortError::PermissionDenied { .. })
    ));
    assert!(fake.exported_paths("gs://zcd-move/x").is_empty());
    assert!(matches!(
        fake.calls().last(),
        Some(FirestoreDataCall::Export { .. })
    ));
}

// ---------------------------------------------------------------------------------------------
// Catalog, billing, budgets with spend caps, Neon, remote branch
// ---------------------------------------------------------------------------------------------

#[test]
fn catalog_serves_synthetic_prices_per_currency() {
    let fake = Arc::new(FakeCatalog::synthetic());
    let catalog: Arc<dyn CatalogApi> = fake.clone();
    let eur = block_on(catalog.skus(CLOUD_RUN_SERVICE_ID, "EUR")).expect("eur");
    let usd = block_on(catalog.skus(CLOUD_RUN_SERVICE_ID, "USD")).expect("usd");
    assert_eq!(eur.len(), usd.len());
    assert!(!eur.is_empty());
    let cpu = &eur[0];
    assert_eq!(
        cpu.unit_price,
        Money {
            currency_code: "EUR".into(),
            units: 0,
            nanos: 21_853,
        }
    );
    assert!(matches!(
        block_on(catalog.skus(CLOUD_RUN_SERVICE_ID, "JPY")),
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(matches!(
        block_on(catalog.skus("0000-0000-0000", "EUR")),
        Err(PortError::NotFound { .. })
    ));
    fake.fail_next(|_| true, unavailable());
    assert_eq!(
        block_on(catalog.skus(CLOUD_RUN_SERVICE_ID, "EUR")),
        Err(unavailable())
    );
    assert_eq!(fake.calls().len(), 5);
    let extra = FakeCatalog::new().with_skus("9999-9999-9999", "EUR", vec![cpu.clone()]);
    assert_eq!(
        block_on(extra.skus("9999-9999-9999", "EUR")),
        Ok(vec![cpu.clone()])
    );
}

fn account() -> BillingAccount {
    BillingAccount {
        id: BillingAccountId("000000-000000-000000".into()),
        display_name: "Main".into(),
        open: true,
        currency_code: "EUR".into(),
    }
}

#[test]
fn billing_tests_permissions_and_refuses_links_past_the_quota() {
    let account = account();
    let fake = Arc::new(
        FakeBilling::new()
            .with_account(account.clone())
            .with_account_permissions(&account.id, &["billing.resourceAssociations.create"])
            .with_link_quota(&account.id, 1),
    );
    let billing: Arc<dyn BillingApi> = fake.clone();
    let held = block_on(billing.test_account_permissions(
        &account.id,
        &[
            "billing.resourceAssociations.create",
            "billing.budgets.create",
        ],
    ))
    .expect("permissions");
    assert_eq!(
        held.into_iter().collect::<Vec<_>>(),
        ["billing.resourceAssociations.create"]
    );
    assert!(matches!(
        block_on(billing.test_account_permissions(
            &BillingAccountId("111111-111111-111111".into()),
            &["billing.budgets.create"]
        )),
        Err(PortError::NotFound { .. })
    ));

    block_on(billing.link_billing(&old_project(), &account.id)).expect("first link");
    assert!(matches!(
        block_on(billing.link_billing(&new_project(), &account.id)),
        Err(PortError::QuotaExceeded { .. })
    ));
    assert!(
        !block_on(billing.billing_info(&new_project()))
            .expect("info")
            .enabled,
        "a refused link leaves the project unlinked"
    );
    // Relinking a project already on the account takes no new slot.
    block_on(billing.link_billing(&old_project(), &account.id)).expect("relink");
    fake.simulate_unlink(&old_project());
    block_on(billing.link_billing(&new_project(), &account.id)).expect("freed slot");
    assert!(matches!(
        fake.calls().last(),
        Some(BillingCall::LinkBilling { .. })
    ));
}

fn cap_spec() -> SpendCapBudgetSpec {
    SpendCapBudgetSpec {
        display_name: "zcd spend cap zcd-shop-9b8c7d".into(),
        amount: Money {
            currency_code: "EUR".into(),
            units: 20,
            nanos: 0,
        },
        project: ProjectNumber(200_000_000_001),
        service: CLOUD_RUN_SERVICE_ID.into(),
    }
}

#[test]
fn spend_cap_budgets_keep_their_fixed_form_and_move_output_only_when_told() {
    let account = account();
    let fake = Arc::new(FakeBudgets::new());
    let budgets: Arc<dyn BudgetsApi> = fake.clone();
    assert!(matches!(
        block_on(budgets.create_spend_cap_budget(
            &account.id,
            &SpendCapBudgetSpec {
                service: "0000-0000-0000".into(),
                ..cap_spec()
            }
        )),
        Err(PortError::InvalidArgument { .. })
    ));
    let budget = block_on(budgets.create_spend_cap_budget(&account.id, &cap_spec())).expect("cap");
    assert_eq!(budget.threshold_percents, [50, 80, 100]);
    assert_eq!(budget.credit_types, CreditTypesTreatment::ExcludeAll);
    assert_eq!(budget.pubsub_topic, None);
    assert_eq!(budget.projects, [ProjectNumber(200_000_000_001)]);
    let configured = SpendCap {
        input: SpendCapInput::Configured,
        output: SpendCapOutput::Configured,
    };
    assert_eq!(
        block_on(budgets.spend_cap(&budget.name)),
        Ok(Some(configured.clone()))
    );

    // A topic, other thresholds or other credits on a spend-cap budget: 400.
    let spec = BudgetSpec {
        display_name: budget.display_name.clone(),
        amount: cap_spec().amount,
        projects: budget.projects.clone(),
        threshold_percents: vec![50, 80, 100],
        credit_types: CreditTypesTreatment::ExcludeAll,
        pubsub_topic: None,
    };
    for refused in [
        BudgetSpec {
            pubsub_topic: Some("projects/zcd-home-4f2a1c/topics/zcd-ks-budget-shop".into()),
            ..spec.clone()
        },
        BudgetSpec {
            threshold_percents: vec![50, 90, 100],
            ..spec.clone()
        },
        BudgetSpec {
            credit_types: CreditTypesTreatment::IncludeAll,
            ..spec.clone()
        },
    ] {
        assert!(matches!(
            block_on(budgets.update_budget(&budget.name, &refused)),
            Err(PortError::InvalidArgument { .. })
        ));
    }
    assert_eq!(fake.budget(&budget.name), Some(budget.clone()));
    block_on(budgets.update_budget(&budget.name, &spec)).expect("same form");

    fake.simulate_output(&budget.name, SpendCapOutput::Enforced);
    let lifted =
        block_on(budgets.set_spend_cap_input(&budget.name, SpendCapInput::AwaitingNextPeriod))
            .expect("lift");
    assert_eq!(
        lifted,
        SpendCap {
            input: SpendCapInput::AwaitingNextPeriod,
            output: SpendCapOutput::Enforced,
        },
        "Google reports the lift minutes later"
    );
    fake.simulate_output(&budget.name, SpendCapOutput::AwaitingNextPeriod);
    assert_eq!(
        fake.stored_spend_cap(&budget.name).expect("cap").output,
        SpendCapOutput::AwaitingNextPeriod
    );

    // A plain budget has no spend cap and cannot get its input changed.
    let plain = block_on(budgets.create_budget(
        &account.id,
        &BudgetSpec {
            display_name: "zcd budget zcd-shop-9b8c7d".into(),
            threshold_percents: vec![50, 90, 100],
            credit_types: CreditTypesTreatment::IncludeSpecified(vec!["FREE_TIER".into()]),
            ..spec.clone()
        },
    ))
    .expect("plain");
    assert_eq!(block_on(budgets.spend_cap(&plain.name)), Ok(None));
    assert!(matches!(
        block_on(budgets.set_spend_cap_input(&plain.name, SpendCapInput::Configured)),
        Err(PortError::FailedPrecondition { .. })
    ));

    block_on(budgets.delete_budget(&budget.name)).expect("delete");
    assert!(fake.stored_spend_cap(&budget.name).is_none());
    assert!(matches!(
        block_on(budgets.spend_cap(&budget.name)),
        Err(PortError::NotFound { .. })
    ));
    assert!(matches!(
        block_on(budgets.delete_budget(&budget.name)),
        Err(PortError::NotFound { .. })
    ));
    fake.fail_next(
        |call| matches!(call, BudgetsCall::DeleteBudget(_)),
        unavailable(),
    );
    assert_eq!(
        block_on(budgets.delete_budget(&plain.name)),
        Err(unavailable())
    );
    assert!(fake.budget(&plain.name).is_some());
}

#[test]
fn budgets_can_refuse_a_topic_of_another_project() {
    let account = account();
    let fake = Arc::new(FakeBudgets::new());
    let budgets: Arc<dyn BudgetsApi> = fake.clone();
    let number = ProjectNumber(200_000_000_001);
    let spec = |topic: &str| BudgetSpec {
        display_name: "zcd budget zcd-shop-9b8c7d".into(),
        amount: cap_spec().amount,
        projects: vec![number],
        threshold_percents: vec![50, 90, 100],
        credit_types: CreditTypesTreatment::ExcludeAll,
        pubsub_topic: Some(topic.into()),
    };
    let foreign = "projects/zcd-home-4f2a1c/topics/zcd-ks-budget-shop";
    block_on(budgets.create_budget(&account.id, &spec(foreign))).expect("allowed by default");
    fake.refuse_cross_project_topic(number, new_project());
    assert!(matches!(
        block_on(budgets.create_budget(&account.id, &spec(foreign))),
        Err(PortError::InvalidArgument { .. })
    ));
    block_on(budgets.create_budget(
        &account.id,
        &spec("projects/zcd-shop-9b8c7d/topics/zcd-ks-budget"),
    ))
    .expect("own topic");
}

#[test]
fn neon_reports_the_plan_and_the_remote_branch_its_files() {
    let neon = Arc::new(FakeNeon::new().with_project(
        NeonProject {
            id: "np-1".into(),
            name: "shop".into(),
            region_id: "aws-eu-central-1".into(),
        },
        Vec::new(),
    ));
    let api: Arc<dyn NeonApi> = neon.clone();
    assert_eq!(block_on(api.spending_limit("np-1")), Ok(NeonPlan::Free));
    neon.set_plan("np-1", NeonPlan::Paid);
    assert_eq!(block_on(api.spending_limit("np-1")), Ok(NeonPlan::Paid));
    assert!(matches!(
        block_on(api.spending_limit("np-2")),
        Err(PortError::NotFound { .. })
    ));
    neon.fail_next(
        |call| matches!(call, NeonCall::SpendingLimit(_)),
        unavailable(),
    );
    assert_eq!(block_on(api.spending_limit("np-1")), Err(unavailable()));
    assert_eq!(neon.calls().len(), 4);

    let remote = Arc::new(FakeRemoteBranch::new());
    let files: Arc<dyn RemoteBranchFile> = remote.clone();
    let workflow = ".github/workflows/zcd.yml";
    assert_eq!(block_on(files.fetch_file("main", workflow)), Ok(None));
    remote.push_file("main", workflow, b"name: zcd".to_vec());
    assert_eq!(
        block_on(files.fetch_file("main", workflow)),
        Ok(Some(b"name: zcd".to_vec()))
    );
    assert_eq!(block_on(files.fetch_file("preview", workflow)), Ok(None));
    remote.fail_next(|_| true, unavailable());
    assert_eq!(
        block_on(files.fetch_file("main", workflow)),
        Err(unavailable())
    );
    assert_eq!(
        remote.calls()[0],
        RemoteBranchCall::FetchFile {
            branch: "main".into(),
            path: workflow.into()
        }
    );
}

// ---------------------------------------------------------------------------------------------
// Stepping clock
// ---------------------------------------------------------------------------------------------

#[test]
fn a_pause_moves_the_stepping_clock() {
    let clock = SteppingClock::at(UNIX_EPOCH + Duration::from_secs(1_000));
    let pause = clock.pause();
    let as_clock: &dyn Clock = &clock;
    let as_pause: &dyn Pause = &pause;
    assert_eq!(as_clock.now(), UNIX_EPOCH + Duration::from_secs(1_000));
    block_on(as_pause.pause(Duration::from_secs(15), "write probe"));
    block_on(as_pause.pause(Duration::from_secs(15), "write probe"));
    assert_eq!(as_clock.now(), UNIX_EPOCH + Duration::from_secs(1_030));
    assert_eq!(pause.total(), Duration::from_secs(30));
    assert_eq!(pause.reasons(), ["write probe", "write probe"]);
    // A future that is ready at once wins its time limit without moving the clock.
    assert_eq!(
        block_on(within(as_pause, Duration::from_secs(60), async { 7 })),
        Some(7)
    );
    assert_eq!(as_clock.now(), UNIX_EPOCH + Duration::from_secs(1_030));
    clock.advance(Duration::from_secs(70));
    assert_eq!(as_clock.now(), UNIX_EPOCH + Duration::from_secs(1_100));
    assert_eq!(pause.pauses().len(), 2);
}
