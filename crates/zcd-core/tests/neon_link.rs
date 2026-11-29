//! `zcd neon link` on fakes: the plan, its apply, 0 changes on a second run, a new connection
//! string, drift and refusals. The connection string must never reach a plan file or an error.
//! The secret is readable by the app's own runtime account only, and the version kept is always
//! the newest one (Cloud Run's `latest`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::manifest::Manifest;
use zcd_core::plan::{ApplyError, PlanStore};
use zcd_core::ports::{
    Annotations, IamApi, IamBinding, NeonBranch, NeonProject, PortError, Principal, Project,
    ProjectId, ProjectNumber, ProjectState, SecretValue, SecretVersionName, SecretVersionState,
    SecretsApi, ServiceAccountName,
};
use zcd_core::reconcile::NoPause;
use zcd_core::reconcile::neon::{
    ANNOTATION_FINGERPRINT, ANNOTATION_NEON_BRANCH, ANNOTATION_NEON_PROJECT, ANNOTATION_VERSION,
    DatabaseSecretProblem, NeonChange, NeonLinkError, NeonLinkPlan, NeonLinkPorts, NeonLinkRequest,
    app_runtime_account, app_runtime_member, apply_neon_link, check_database_secret,
    database_labels, database_secret, fingerprint, plan_neon_link,
};
use zcd_testkit::{
    FakeIam, FakeNeon, FakeProjects, FakeSecrets, MemoryPlanStore, NeonCall, PlanStoreCall,
    SecretsCall, block_on,
};

const T0: u64 = 1_794_045_600;
const NEON_PROJECT: &str = "quiet-river-12345678";
const URI: &str = "postgresql://neondb_owner:npg_FIRSTPASS1@ep-fake.us-east-2.aws.neon.tech/neondb";
const NEW_URI: &str =
    "postgresql://neondb_owner:npg_SECONDPASS2@ep-fake.us-east-2.aws.neon.tech/neondb";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

struct World {
    projects: FakeProjects,
    secrets: FakeSecrets,
    iam: FakeIam,
    neon: FakeNeon,
    plans: MemoryPlanStore,
}

impl World {
    fn new() -> Self {
        Self::with_host(Some("shared"))
    }

    fn with_host(host: Option<&str>) -> Self {
        Self::with_labels(host, None)
    }

    fn with_labels(host: Option<&str>, owner: Option<&str>) -> Self {
        let mut labels = std::collections::BTreeMap::new();
        if let Some(host) = host {
            labels.insert("zcd-host".to_owned(), host.to_owned());
        }
        if let Some(owner) = owner {
            labels.insert("zcd-app".to_owned(), owner.to_owned());
        }
        labels.insert("zcd-region".to_owned(), "europe-west1".to_owned());
        let projects = FakeProjects::new().with_project(Project {
            id: project_id(),
            number: ProjectNumber(123_456_789_012),
            display_name: "zcd".into(),
            labels,
            state: ProjectState::Active,
            parent: None,
            etag: None,
        });
        let neon = FakeNeon::new().with_project(
            NeonProject {
                id: NEON_PROJECT.into(),
                name: "todo-db".into(),
                region_id: "aws-us-east-2".into(),
            },
            vec![
                NeonBranch {
                    id: "br-main-1".into(),
                    name: "main".into(),
                    is_default: true,
                },
                NeonBranch {
                    id: "br-dev-2".into(),
                    name: "dev".into(),
                    is_default: false,
                },
            ],
        );
        neon.set_connection_uri(NEON_PROJECT, "br-main-1", SecretValue::new(URI));
        neon.set_connection_uri(NEON_PROJECT, "br-dev-2", SecretValue::new(NEW_URI));
        Self {
            projects,
            secrets: FakeSecrets::new(),
            iam: FakeIam::new(),
            neon,
            plans: MemoryPlanStore::new(),
        }
    }

    fn ports(&self) -> NeonLinkPorts<'_> {
        NeonLinkPorts {
            projects: &self.projects,
            secrets: &self.secrets,
            iam: &self.iam,
            neon: &self.neon,
            pause: &NoPause,
        }
    }

    fn plan(&self, request: &NeonLinkRequest) -> Result<NeonLinkPlan, NeonLinkError> {
        block_on(plan_neon_link(self.ports(), request, &self.plans, at(T0)))
    }

    fn planned(&self, request: &NeonLinkRequest) -> (Vec<NeonChange>, zcd_core::plan::PlanId) {
        match self.plan(request).expect("plan") {
            NeonLinkPlan::Planned { spec, stored, .. } => (spec.changes, stored.id),
            other => panic!("expected a plan, got {other:?}"),
        }
    }

    fn apply(&self, id: &zcd_core::plan::PlanId) -> Result<(), NeonLinkError> {
        block_on(apply_neon_link(
            self.ports(),
            &self.plans,
            id,
            None,
            at(T0 + 60),
        ))
        .map(|_| ())
    }

    /// Versions of the secret that are not destroyed.
    fn live_versions(&self) -> Vec<String> {
        block_on(
            self.secrets
                .list_versions(&database_secret(&project_id(), "todo")),
        )
        .expect("versions")
        .into_iter()
        .filter(|version| version.state != SecretVersionState::Destroyed)
        .map(|version| version.name.version)
        .collect()
    }

    fn writes(&self) -> Vec<SecretsCall> {
        self.secrets
            .calls()
            .into_iter()
            .filter(|call| {
                !matches!(
                    call,
                    SecretsCall::GetSecret(_)
                        | SecretsCall::ListVersions(_)
                        | SecretsCall::GetSecretPolicy(_)
                        | SecretsCall::ListSecrets(_)
                )
            })
            .collect()
    }
}

fn request() -> NeonLinkRequest {
    NeonLinkRequest {
        project: project_id(),
        manifest: Manifest::from_toml_str(
            "schema = 1\nname = \"todo\"\nrecipe = \"api-neon\"\nregion = \"us-central1\"\n",
        )
        .expect("manifest"),
        neon_project: NEON_PROJECT.into(),
        branch: None,
    }
}

fn account() -> ServiceAccountName {
    app_runtime_account(&project_id(), "todo")
}

fn member() -> Principal {
    app_runtime_member(&project_id(), "todo")
}

fn killswitch() -> Principal {
    Principal(format!(
        "serviceAccount:zcd-killswitch@{}.iam.gserviceaccount.com",
        project_id()
    ))
}

fn version(number: &str) -> SecretVersionName {
    SecretVersionName {
        secret: database_secret(&project_id(), "todo"),
        version: number.into(),
    }
}

/// Every stored plan file, as text.
fn plan_files(world: &World, id: &zcd_core::plan::PlanId) -> String {
    String::from_utf8(world.plans.load(id).expect("load").expect("stored")).expect("utf-8")
}

#[test]
fn a_first_link_creates_the_apps_account_and_a_secret_only_it_reads_then_0_changes() {
    let world = World::new();
    let (changes, id) = world.planned(&request());
    assert_eq!(
        changes,
        [
            NeonChange::CreateAccount,
            NeonChange::AllowKillSwitch,
            NeonChange::CreateSecret,
            NeonChange::RestrictAccess { remove: Vec::new() },
            NeonChange::StoreUri
        ]
    );
    assert_eq!(account().account_id.len(), 30);
    assert!(account().account_id.starts_with("zcd-run-"));
    assert!(world.writes().is_empty(), "planning writes nothing");
    let plan = plan_files(&world, &id);
    assert!(!plan.contains("FIRSTPASS"), "{plan}");
    let name = database_secret(&project_id(), "todo");
    assert!(plan.contains(&fingerprint(&name, &SecretValue::new(URI))));

    world.apply(&id).expect("applied");
    assert!(world.plans.is_empty(), "the plan is used up");
    let secret = block_on(world.secrets.get_secret(&name))
        .expect("read")
        .expect("created");
    assert_eq!(secret.labels, database_labels("todo"));
    assert_eq!(
        world
            .secrets
            .payload(&version("1"))
            .expect("payload")
            .expose(),
        URI.as_bytes()
    );
    assert_eq!(world.secrets.accessors(&name), [member()]);
    let policy = world.secrets.policy(&name).expect("policy");
    assert_eq!(policy.bindings.len(), 1, "{policy:?}");
    let created = block_on(world.iam.get_service_account(&account()))
        .expect("read")
        .expect("the app's account");
    assert_eq!(created.display_name, "zcd runtime of todo");
    let description = world
        .iam
        .calls()
        .into_iter()
        .find_map(|call| match call {
            zcd_testkit::IamCall::CreateServiceAccount { spec, .. } => Some(spec.description),
            _ => None,
        })
        .expect("account created");
    assert_eq!(
        description,
        "Runtime identity of the zcd app todo: the only account that may read its database \
         secret zcd-todo-database-url"
    );
    assert!(
        world
            .iam
            .account_policy(&account())
            .expect("account policy")
            .has_member("roles/iam.serviceAccountUser", &killswitch()),
        "the kill switch may act as the app's account (it closes the service)"
    );
    assert_eq!(
        block_on(check_database_secret(
            &world.secrets,
            &world.iam,
            &project_id(),
            "todo"
        )),
        Ok(())
    );
    let annotations = world.secrets.annotations(&name).expect("annotations");
    assert_eq!(
        annotations[ANNOTATION_FINGERPRINT],
        fingerprint(&name, &SecretValue::new(URI))
    );
    assert_eq!(annotations[ANNOTATION_VERSION], "1");
    assert_eq!(annotations[ANNOTATION_NEON_PROJECT], NEON_PROJECT);
    assert_eq!(annotations[ANNOTATION_NEON_BRANCH], "br-main-1");

    world.secrets.clear_calls();
    match world.plan(&request()).expect("again") {
        NeonLinkPlan::UpToDate { spec, notes } => {
            assert!(spec.changes.is_empty());
            assert_eq!(spec.branch_name, "main");
            // us-central1 and aws-us-east-2 are close: only the kill-switch note.
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes[0].contains("outside the budget kill switch's reach"));
        }
        other => panic!("expected 0 changes, got {other:?}"),
    }
    assert!(world.writes().is_empty());
}

#[test]
fn a_new_connection_string_replaces_the_only_version() {
    let world = World::new();
    let (_, id) = world.planned(&request());
    world.apply(&id).expect("first link");
    // The password was reset in Neon: the same branch hands out another string.
    world
        .neon
        .set_connection_uri(NEON_PROJECT, "br-main-1", SecretValue::new(NEW_URI));
    let (changes, id) = world.planned(&request());
    assert_eq!(
        changes,
        [
            NeonChange::StoreUri,
            NeonChange::DestroyVersions {
                versions: vec!["1".into()]
            }
        ]
    );
    world.apply(&id).expect("re-linked");
    assert_eq!(world.live_versions(), ["2"]);
    assert_eq!(
        world
            .secrets
            .payload(&version("2"))
            .expect("payload")
            .expose(),
        NEW_URI.as_bytes()
    );
    assert_eq!(world.secrets.payload(&version("1")), None, "destroyed");
    let name = database_secret(&project_id(), "todo");
    assert_eq!(
        world.secrets.annotations(&name).expect("a")[ANNOTATION_VERSION],
        "2"
    );
    assert!(matches!(
        world.plan(&request()).expect("again"),
        NeonLinkPlan::UpToDate { .. }
    ));
}

#[test]
fn a_branch_is_picked_by_name_and_a_change_of_string_after_the_plan_is_drift() {
    let world = World::new();
    let mut by_name = request();
    by_name.branch = Some("dev".into());
    let (_, id) = world.planned(&by_name);
    assert!(world.neon.calls().contains(&NeonCall::ConnectionUri {
        project_id: NEON_PROJECT.into(),
        branch_id: Some("br-dev-2".into()),
    }));
    world
        .neon
        .set_connection_uri(NEON_PROJECT, "br-dev-2", SecretValue::new(URI));
    let err = world.apply(&id).expect_err("stale");
    assert!(
        matches!(err, NeonLinkError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(!err.to_string().contains("PASS"), "{err}");
    assert!(world.writes().is_empty(), "nothing written on drift");
}

#[test]
fn only_what_is_missing_is_planned_on_an_existing_secret() {
    let world = World::new();
    let (_, id) = world.planned(&request());
    world.apply(&id).expect("linked");
    let name = database_secret(&project_id(), "todo");

    // Someone removed the app account's access and added a version by hand. That version is
    // the newest, so `latest` names it: keeping version 1 and destroying 2 would leave `latest`
    // on a destroyed version. The link stores the string again as the newest version.
    let mut policy = world.secrets.policy(&name).expect("policy");
    policy.remove_member("roles/secretmanager.secretAccessor", &member());
    block_on(world.secrets.set_secret_policy(&name, &policy)).expect("revoke");
    block_on(
        world
            .secrets
            .add_version(&name, &SecretValue::new("postgresql://old")),
    )
    .expect("extra version");
    assert!(matches!(
        block_on(check_database_secret(
            &world.secrets,
            &world.iam,
            &project_id(),
            "todo"
        )),
        Err(DatabaseSecretProblem::SeveralEnabled { count: 2 })
    ));
    let (changes, id) = world.planned(&request());
    assert_eq!(
        changes,
        [
            NeonChange::RestrictAccess { remove: Vec::new() },
            NeonChange::StoreUri,
            NeonChange::DestroyVersions {
                versions: vec!["1".into(), "2".into()]
            }
        ]
    );
    world.apply(&id).expect("repaired");
    assert_eq!(world.live_versions(), ["3"]);
    assert_eq!(
        world
            .secrets
            .payload(&version("3"))
            .expect("payload")
            .expose(),
        URI.as_bytes()
    );
    assert_eq!(world.secrets.accessors(&name), [member()]);
    assert_eq!(
        block_on(check_database_secret(
            &world.secrets,
            &world.iam,
            &project_id(),
            "todo"
        )),
        Ok(())
    );

    // The same string linked under another branch name only rewrites the annotations.
    let mut annotations: Annotations = world.secrets.annotations(&name).expect("annotations");
    annotations.remove(ANNOTATION_NEON_BRANCH);
    block_on(world.secrets.set_annotations(&name, &annotations)).expect("annotations");
    let (changes, id) = world.planned(&request());
    assert_eq!(changes, [NeonChange::SetAnnotations]);
    world.apply(&id).expect("annotated");
    assert_eq!(
        world.secrets.annotations(&name).expect("a")[ANNOTATION_NEON_BRANCH],
        "br-main-1"
    );
    assert_eq!(world.live_versions(), ["3"], "no new version");
}

#[test]
fn a_destroyed_newest_version_is_never_kept_behind_latest() {
    let world = World::new();
    let (_, id) = world.planned(&request());
    world.apply(&id).expect("linked");
    let name = database_secret(&project_id(), "todo");
    // A version 2 was added and destroyed by hand: `latest` now resolves to a destroyed version,
    // although the annotated version 1 still holds the right string.
    block_on(
        world
            .secrets
            .add_version(&name, &SecretValue::new("postgresql://other")),
    )
    .expect("v2");
    block_on(world.secrets.destroy_version(&version("2"))).expect("destroyed");
    assert_eq!(world.live_versions(), ["1"]);
    assert!(matches!(
        block_on(check_database_secret(&world.secrets, &world.iam, &project_id(), "todo")),
        Err(DatabaseSecretProblem::LatestNotEnabled { ref version, state: "destroyed" })
            if version == "2"
    ));
    let (changes, id) = world.planned(&request());
    assert_eq!(
        changes,
        [
            NeonChange::StoreUri,
            NeonChange::DestroyVersions {
                versions: vec!["1".into()]
            }
        ]
    );
    world.apply(&id).expect("re-stored");
    assert_eq!(world.live_versions(), ["3"]);
    assert_eq!(
        block_on(check_database_secret(
            &world.secrets,
            &world.iam,
            &project_id(),
            "todo"
        )),
        Ok(())
    );
    assert!(matches!(
        world.plan(&request()).expect("again"),
        NeonLinkPlan::UpToDate { .. }
    ));
}

#[test]
fn every_other_reader_is_removed_from_the_secret_zcd_run_included() {
    let world = World::new();
    let (_, id) = world.planned(&request());
    world.apply(&id).expect("linked");
    let name = database_secret(&project_id(), "todo");
    let shared = Principal(format!(
        "serviceAccount:zcd-run@{}.iam.gserviceaccount.com",
        project_id()
    ));
    let mut policy = world.secrets.policy(&name).expect("policy");
    policy.add_member("roles/secretmanager.secretAccessor", &shared);
    block_on(world.secrets.set_secret_policy(&name, &policy)).expect("shared");
    world.secrets.add_foreign_binding(
        &name,
        IamBinding {
            role: "roles/secretmanager.viewer".into(),
            members: vec![Principal("user:someone@example.com".into())],
            condition: None,
        },
    );
    assert!(matches!(
        block_on(check_database_secret(
            &world.secrets,
            &world.iam,
            &project_id(),
            "todo"
        )),
        Ok(())
    ));
    let (changes, id) = world.planned(&request());
    assert_eq!(
        changes,
        [NeonChange::RestrictAccess {
            remove: vec![
                format!("{} (roles/secretmanager.secretAccessor)", shared.0),
                "user:someone@example.com (roles/secretmanager.viewer)".into(),
            ]
        }]
    );
    world.apply(&id).expect("restricted");
    let policy = world.secrets.policy(&name).expect("policy");
    assert_eq!(policy.bindings.len(), 1, "{policy:?}");
    assert_eq!(policy.bindings[0].members, [member()]);
    assert!(matches!(
        world.plan(&request()).expect("again"),
        NeonLinkPlan::UpToDate { .. }
    ));
}

#[test]
fn a_just_created_account_is_waited_for_and_a_lost_plan_file_does_not_hide_the_result() {
    let world = World::new();
    let (_, id) = world.planned(&request());
    // Right after its creation, a policy naming the new account is refused for a while.
    world.secrets.fail_next(
        |call| matches!(call, SecretsCall::SetSecretPolicy { .. }),
        PortError::InvalidArgument {
            message: format!("Service account {} does not exist.", account().email()),
        },
    );
    world.plans.fail_next(
        |call| matches!(call, PlanStoreCall::Remove(_)),
        std::io::Error::other("disk full"),
    );
    let applied = block_on(apply_neon_link(
        world.ports(),
        &world.plans,
        &id,
        None,
        at(T0 + 60),
    ))
    .expect("applied after the wait");
    assert_eq!(applied.done.len(), 5);
    assert_eq!(applied.version.as_deref(), Some("1"));
    assert!(
        applied
            .plan_left
            .as_deref()
            .is_some_and(|err| err.contains("disk full")),
        "{applied:?}"
    );
    assert_eq!(
        world
            .secrets
            .calls()
            .iter()
            .filter(|call| matches!(call, SecretsCall::SetSecretPolicy { .. }))
            .count(),
        2,
        "the refused write was repeated once"
    );
}

#[test]
fn an_app_links_only_in_its_own_project_or_the_shared_host() {
    // Another app's own project.
    let world = World::with_labels(Some("isolated"), Some("shop"));
    let err = world.plan(&request()).expect_err("not this app's project");
    assert!(matches!(err, NeonLinkError::WrongProject { .. }), "{err:?}");
    assert!(err.to_string().contains("own project of app shop"), "{err}");
    assert!(
        world.secrets.calls().is_empty(),
        "nothing read in Secret Manager"
    );

    // An isolated app in the shared host.
    let world = World::new();
    let mut isolated = request();
    isolated.manifest.isolated = true;
    let err = world
        .plan(&isolated)
        .expect_err("isolated app, shared host");
    assert!(matches!(err, NeonLinkError::WrongProject { .. }), "{err:?}");

    // Its own project.
    let world = World::with_labels(Some("isolated"), Some("todo"));
    assert!(matches!(
        world.plan(&isolated).expect("plan"),
        NeonLinkPlan::Planned { .. }
    ));
}

#[test]
fn foreign_secrets_projects_and_neon_refusals_are_reported_without_secrets() {
    // A secret of that name without zcd's labels is never written into.
    let world = World::new();
    world.secrets.insert_secret(
        &database_secret(&project_id(), "todo"),
        Default::default(),
        Default::default(),
        Some(SecretValue::new("postgresql://someone-else")),
    );
    let err = world.plan(&request()).expect_err("foreign");
    assert!(
        matches!(err, NeonLinkError::ForeignSecret { .. }),
        "{err:?}"
    );

    // Not a zcd project.
    let world = World::with_host(None);
    let err = world.plan(&request()).expect_err("not zcd");
    assert!(
        matches!(err, NeonLinkError::NotZcdProject { .. }),
        "{err:?}"
    );

    // Another recipe: nothing is read.
    let world = World::new();
    let mut other = request();
    other.manifest.recipe = zcd_core::manifest::Recipe::ApiFirestore;
    assert!(matches!(
        world.plan(&other),
        Err(NeonLinkError::NotApiNeon { .. })
    ));
    assert!(world.neon.calls().is_empty());

    // A Neon project the key does not see, an unknown branch, a rejected key.
    let world = World::new();
    let mut missing = request();
    missing.neon_project = "other-99".into();
    assert!(matches!(
        world.plan(&missing),
        Err(NeonLinkError::NeonProjectMissing { .. })
    ));
    let mut branch = request();
    branch.branch = Some("nope".into());
    let err = world.plan(&branch).expect_err("branch");
    assert!(
        err.to_string().contains("dev (br-dev-2), main (br-main-1)"),
        "{err}"
    );
    world.neon.fail_next(
        |call| *call == NeonCall::ListProjects,
        PortError::Unauthenticated {
            message: "401".into(),
        },
    );
    let err = world.plan(&request()).expect_err("rejected");
    assert!(matches!(err, NeonLinkError::KeyRejected), "{err:?}");
    assert!(err.to_string().contains("zcd neon login"));
    let mut bad = request();
    bad.neon_project = "../projects".into();
    assert!(matches!(world.plan(&bad), Err(NeonLinkError::Invalid(_))));
}

#[test]
fn a_failed_step_names_what_was_done_and_never_the_string() {
    let world = World::new();
    let (_, id) = world.planned(&request());
    world.secrets.fail_next(
        |call| matches!(call, SecretsCall::AddVersion { .. }),
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let err = world.apply(&id).expect_err("failed");
    let text = err.to_string();
    assert!(
        text.starts_with("step `store the connection string"),
        "{text}"
    );
    assert!(text.contains("done before it:"), "{text}");
    assert!(
        text.contains("create secret zcd-todo-database-url"),
        "{text}"
    );
    assert!(!text.contains("FIRSTPASS"), "{text}");
    assert!(!format!("{err:?}").contains("FIRSTPASS"));
    // Running the command again finishes the link.
    let (changes, id) = world.planned(&request());
    assert_eq!(changes, [NeonChange::StoreUri]);
    world.apply(&id).expect("finished");
    assert_eq!(world.live_versions(), ["1"]);
    assert!(
        text.contains("create the service account zcd-run-"),
        "{text}"
    );
}

#[test]
fn a_neon_region_far_from_the_service_is_noted_and_conditional_grants_do_not_count() {
    let world = World::new();
    let mut far = request();
    far.manifest.region = Some("europe-west1".into());
    let notes = match world.plan(&far).expect("plan") {
        NeonLinkPlan::Planned { notes, .. } => notes,
        other => panic!("{other:?}"),
    };
    assert!(
        notes[0].contains("every query crosses continents"),
        "{notes:?}"
    );

    // The app's account with only a conditional binding still needs the plain one.
    let (_, id) = world.planned(&request());
    world.apply(&id).expect("linked");
    let name = database_secret(&project_id(), "todo");
    let mut policy = world.secrets.policy(&name).expect("policy");
    policy.remove_member("roles/secretmanager.secretAccessor", &member());
    policy.bindings.push(IamBinding {
        role: "roles/secretmanager.secretAccessor".into(),
        members: vec![member()],
        condition: Some(zcd_core::ports::IamCondition {
            title: "temporary".into(),
            description: None,
            expression: "request.time < timestamp('2027-01-01T00:00:00Z')".into(),
            location: None,
        }),
    });
    block_on(world.secrets.set_secret_policy(&name, &policy)).expect("conditional");
    let (changes, _) = world.planned(&request());
    assert_eq!(
        changes,
        [NeonChange::RestrictAccess {
            remove: vec![format!(
                "{} (roles/secretmanager.secretAccessor, conditional)",
                member().0
            )]
        }]
    );
}

#[test]
fn app_account_ids_match_the_vectors_the_kill_switch_tests_too() {
    use zcd_core::reconcile::neon::app_runtime_account_id;
    let text = include_str!("../../../killswitch/tests/fixtures/app_accounts.json");
    let doc: serde_json::Value = serde_json::from_str(text).expect("json");
    let vectors = doc["vectors"].as_array().expect("vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let app = vector["app"].as_str().expect("app");
        let id = vector["account_id"].as_str().expect("id");
        assert_eq!(app_runtime_account_id(app), id, "{app}");
        assert_eq!(id.len(), 30, "the longest account ID");
    }
}

#[test]
fn an_account_with_the_apps_id_but_not_zcds_name_is_refused() {
    use zcd_core::ports::ServiceAccount;
    let world = World::new();
    world.iam.insert_service_account(ServiceAccount {
        email: account().email(),
        name: account(),
        unique_id: "5".into(),
        display_name: "something else".into(),
        disabled: false,
    });
    let err = world.plan(&request()).expect_err("foreign account");
    assert!(
        matches!(err, NeonLinkError::ForeignAccount { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("\"something else\""), "{err}");
    assert!(
        world.secrets.calls().is_empty(),
        "nothing read in Secret Manager"
    );

    // Created meanwhile by someone else between plan and apply: the step fails, nothing else
    // is written.
    let world = World::new();
    let (_, id) = world.planned(&request());
    world.iam.fail_next(
        |call| matches!(call, zcd_testkit::IamCall::CreateServiceAccount { .. }),
        PortError::AlreadyExists {
            resource: account().email(),
        },
    );
    let err = world.apply(&id).expect_err("not zcd's");
    assert!(
        err.to_string()
            .contains("created meanwhile, but not as zcd's"),
        "{err}"
    );
    assert!(world.writes().is_empty(), "{:?}", world.writes());
}
