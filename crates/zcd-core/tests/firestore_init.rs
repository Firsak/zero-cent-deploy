//! `zcd firestore init` on fakes: the consent to a location that can never change, the plan and
//! its apply, 0 changes on a second run, an existing `(default)` here or elsewhere, a shared
//! project with another app, the rules, drift and refusals.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::manifest::Manifest;
use zcd_core::plan::ApplyError;
use zcd_core::ports::{
    FirestoreDatabase, IamApi, PortError, Project, ProjectId, ProjectNumber, ProjectState,
    ProjectsApi, RulesFile, ServiceAccount, ServiceUsageApi,
};
use zcd_core::reconcile::app_account::{
    app_runtime_account, app_runtime_member, killswitch_member,
};
use zcd_core::reconcile::firestore::{
    DENY_ALL_RULES, FIRESTORE_API, FirestoreChange, FirestoreError, FirestorePlan, FirestorePorts,
    FirestoreProblem, FirestoreRequest, RULES_API, RULES_RELEASE, apply_firestore_init,
    check_firestore_setup, plan_firestore_init,
};
use zcd_testkit::{
    FakeFirestore, FakeIam, FakeProjects, FakeServiceUsage, FirestoreCall, IamCall,
    MemoryPlanStore, ProjectsCall, RecordingPause, block_on,
};

const T0: u64 = 1_794_045_600;
const REGION: &str = "europe-west1";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

struct World {
    projects: FakeProjects,
    service_usage: FakeServiceUsage,
    iam: FakeIam,
    firestore: FakeFirestore,
    pause: RecordingPause,
    plans: MemoryPlanStore,
}

impl World {
    fn new() -> Self {
        Self::with_labels(&[("zcd-host", "shared"), ("zcd-region", REGION)])
    }

    fn isolated() -> Self {
        Self::with_labels(&[
            ("zcd-host", "isolated"),
            ("zcd-app", "todo"),
            ("zcd-region", REGION),
        ])
    }

    fn with_labels(labels: &[(&str, &str)]) -> Self {
        let projects = FakeProjects::new().with_project(Project {
            id: project_id(),
            number: ProjectNumber(123_456_789_012),
            display_name: "zcd".into(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        });
        Self {
            projects,
            service_usage: FakeServiceUsage::new(),
            iam: FakeIam::new(),
            firestore: FakeFirestore::new(),
            pause: RecordingPause::new(),
            plans: MemoryPlanStore::new(),
        }
    }

    fn ports(&self) -> FirestorePorts<'_> {
        FirestorePorts {
            projects: &self.projects,
            service_usage: &self.service_usage,
            iam: &self.iam,
            firestore: &self.firestore,
            pause: &self.pause,
        }
    }

    fn plan(&self, request: &FirestoreRequest) -> Result<FirestorePlan, FirestoreError> {
        block_on(plan_firestore_init(
            self.ports(),
            request,
            &self.plans,
            at(T0),
        ))
    }

    fn planned(
        &self,
        request: &FirestoreRequest,
    ) -> (Vec<FirestoreChange>, Vec<String>, zcd_core::plan::PlanId) {
        match self.plan(request).expect("plan") {
            FirestorePlan::Planned {
                spec,
                notes,
                stored,
            } => (spec.changes, notes, stored.id),
            other => panic!("expected a plan, got {other:?}"),
        }
    }

    fn apply(&self, id: &zcd_core::plan::PlanId) -> Result<(), FirestoreError> {
        block_on(apply_firestore_init(
            self.ports(),
            &self.plans,
            id,
            None,
            at(T0 + 60),
        ))
        .map(|_| ())
    }

    /// Everything the reconciler wrote anywhere.
    fn mutations(&self) -> usize {
        self.firestore.mutations().len()
            + self
                .iam
                .calls()
                .iter()
                .filter(|call| {
                    matches!(
                        call,
                        IamCall::CreateServiceAccount { .. }
                            | IamCall::SetServiceAccountPolicy { .. }
                    )
                })
                .count()
            + self
                .projects
                .calls()
                .iter()
                .filter(|call| matches!(call, ProjectsCall::SetIamPolicy { .. }))
                .count()
            + self
                .service_usage
                .calls()
                .iter()
                .filter(|call| matches!(call, zcd_testkit::ServiceUsageCall::BatchEnable { .. }))
                .count()
    }

    /// An existing `(default)` database.
    fn with_database(self, location: &str, database_type: &str, protected: bool) -> Self {
        self.enable_apis();
        self.firestore.insert_database(FirestoreDatabase {
            project: project_id(),
            id: "(default)".into(),
            location: location.into(),
            database_type: database_type.into(),
            delete_protection: protected,
        });
        self
    }

    /// The Firestore and Rules APIs are on.
    fn enable_apis(&self) {
        block_on(self.service_usage.batch_enable(
            &project_id(),
            &[FIRESTORE_API.to_owned(), RULES_API.to_owned()],
        ))
        .expect("enabled");
        self.service_usage.clear_calls();
    }

    /// Another app's own account with `roles/datastore.user`, as `zcd firestore init` leaves it.
    fn with_other_app(self, app: &str) -> Self {
        let other = app_runtime_account(&project_id(), app);
        self.iam.insert_service_account(ServiceAccount {
            email: other.email(),
            name: other.clone(),
            unique_id: "77".into(),
            display_name: format!("zcd runtime of {app}"),
            disabled: false,
        });
        let mut policy = block_on(self.projects.get_iam_policy(&project_id())).expect("policy");
        policy.add_member("roles/datastore.user", &other.member());
        block_on(self.projects.set_iam_policy(&project_id(), &policy)).expect("grant");
        self.projects.clear_calls();
        self
    }
}

fn manifest(recipe: &str, extra: &str) -> Manifest {
    Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\n{extra}"
    ))
    .expect("manifest")
}

/// The request of `todo` in its own (isolated) project.
fn isolated_request(accept: Option<&str>) -> FirestoreRequest {
    FirestoreRequest {
        manifest: manifest("api-firestore", "isolated = true\n"),
        ..request(accept)
    }
}

fn request(accept: Option<&str>) -> FirestoreRequest {
    FirestoreRequest {
        project: project_id(),
        manifest: manifest("api-firestore", ""),
        accept_location: accept.map(str::to_owned),
        keep_rules: false,
        replace_rules: false,
    }
}

#[test]
fn a_fresh_project_needs_consent_then_gets_everything_and_a_rerun_changes_nothing() {
    let world = World::new();
    let err = world.plan(&request(None)).expect_err("consent missing");
    let text = err.to_string();
    assert!(
        matches!(err, FirestoreError::CreateNeedsConsent { .. }),
        "{err:?}"
    );
    assert!(text.contains("its location can never change"), "{text}");
    assert!(text.contains("--accept-location europe-west1"), "{text}");
    assert!(text.contains("shared project"), "{text}");
    assert!(text.ends_with("Nothing was changed"), "{text}");
    assert!(world.plans.is_empty());
    assert_eq!(world.mutations(), 0);

    let err = world
        .plan(&request(Some("us-central1")))
        .expect_err("another region");
    assert!(
        matches!(err, FirestoreError::ConsentMismatch { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("europe-west1"), "{err}");

    let (changes, notes, id) = world.planned(&request(Some(REGION)));
    assert_eq!(
        changes,
        [
            FirestoreChange::EnableApis {
                services: vec![FIRESTORE_API.into(), RULES_API.into()],
            },
            FirestoreChange::CreateAccount,
            FirestoreChange::AllowKillSwitch,
            FirestoreChange::GrantDataAccess,
            FirestoreChange::CreateDatabase {
                location: REGION.into(),
            },
            FirestoreChange::ReleaseRules { replaces: None },
        ]
    );
    assert!(
        notes.iter().any(|note| note.contains("free quota")),
        "{notes:?}"
    );
    assert_eq!(world.mutations(), 0, "planning writes nothing");

    world.apply(&id).expect("applied");
    let database = world
        .firestore
        .database(&project_id(), "(default)")
        .expect("created");
    assert_eq!(database.location, REGION);
    assert_eq!(database.database_type, "FIRESTORE_NATIVE");
    assert!(database.delete_protection);
    let own = app_runtime_account(&project_id(), "todo");
    let account = world
        .iam
        .calls()
        .into_iter()
        .find_map(|call| match call {
            IamCall::CreateServiceAccount { spec, .. } => Some(spec),
            _ => None,
        })
        .expect("account created");
    assert_eq!(account.display_name, "zcd runtime of todo");
    assert_eq!(
        account.description,
        "Runtime identity of the zcd app todo: the only zcd account with roles/datastore.user \
         on the project (Firestore data)"
    );
    assert!(
        world.iam.account_policy(&own).expect("policy").has_member(
            "roles/iam.serviceAccountUser",
            &killswitch_member(&project_id())
        ),
        "the kill switch may act as the app's account"
    );
    let policy = world.projects.iam_policy(&project_id()).expect("policy");
    assert!(policy.has_member("roles/datastore.user", &own.member()));
    assert_eq!(
        world.firestore.released_files(&project_id(), RULES_RELEASE),
        Some(vec![RulesFile {
            name: "firestore.rules".into(),
            content: DENY_ALL_RULES.into(),
        }])
    );
    assert!(world.plans.is_empty(), "the used plan is gone");
    // The deploy check agrees.
    assert_eq!(
        block_on(check_firestore_setup(
            &world.projects,
            &world.iam,
            &world.firestore,
            &project_id(),
            "todo"
        )),
        Ok(())
    );

    // A second run needs no consent and plans nothing.
    match world.plan(&request(None)).expect("again") {
        FirestorePlan::UpToDate { spec, notes } => {
            assert!(spec.changes.is_empty());
            assert!(notes.iter().any(|note| note.contains("shared project")));
        }
        other => panic!("expected 0 changes, got {other:?}"),
    }
}

#[test]
fn an_existing_default_database_in_the_region_needs_no_consent() {
    let world = World::isolated().with_database(REGION, "FIRESTORE_NATIVE", false);
    let (changes, notes, id) = world.planned(&isolated_request(None));
    assert_eq!(
        changes,
        [
            FirestoreChange::CreateAccount,
            FirestoreChange::AllowKillSwitch,
            FirestoreChange::GrantDataAccess,
            FirestoreChange::ProtectDatabase,
            FirestoreChange::ReleaseRules { replaces: None },
        ]
    );
    assert!(
        !notes.iter().any(|note| note.contains("shared project")),
        "an isolated project shares nothing: {notes:?}"
    );
    world.apply(&id).expect("applied");
    assert!(
        world
            .firestore
            .database(&project_id(), "(default)")
            .expect("kept")
            .delete_protection
    );
    assert!(
        !world
            .firestore
            .calls()
            .iter()
            .any(|call| matches!(call, FirestoreCall::CreateDatabase { .. })),
        "never a second database"
    );
}

#[test]
fn a_default_database_elsewhere_is_used_only_with_consent_to_its_location() {
    let world = World::new().with_database("nam5", "FIRESTORE_NATIVE", true);
    let err = world.plan(&request(None)).expect_err("far away");
    let text = err.to_string();
    assert!(
        matches!(err, FirestoreError::FarNeedsConsent { .. }),
        "{err:?}"
    );
    assert!(text.contains("is in nam5"), "{text}");
    assert!(text.contains("every request would cross regions"), "{text}");
    assert!(text.contains("not verified"), "{text}");
    assert!(text.contains("--accept-location nam5"), "{text}");
    assert_eq!(world.mutations(), 0);

    // The service region is not the database's: refused too.
    assert!(matches!(
        world.plan(&request(Some(REGION))),
        Err(FirestoreError::ConsentMismatch { .. })
    ));

    let (changes, notes, id) = world.planned(&request(Some("nam5")));
    assert!(
        !changes
            .iter()
            .any(|change| matches!(change, FirestoreChange::CreateDatabase { .. }))
    );
    assert!(
        notes.iter().any(|note| note.contains("crosses regions")),
        "{notes:?}"
    );
    world.apply(&id).expect("applied");

    // Set up: 0 changes without the flag, still with the warning.
    match world.plan(&request(None)).expect("again") {
        FirestorePlan::UpToDate { notes, .. } => {
            assert!(notes.iter().any(|note| note.starts_with("warning:")));
        }
        other => panic!("expected 0 changes, got {other:?}"),
    }
}

#[test]
fn a_shared_project_with_another_firestore_app_warns_that_the_data_is_shared() {
    let world = World::new()
        .with_database(REGION, "FIRESTORE_NATIVE", true)
        .with_other_app("notes");
    let (_, notes, _) = world.planned(&request(None));
    let shared: Vec<&String> = notes
        .iter()
        .filter(|note| note.starts_with("notes already use(s)"))
        .collect();
    assert_eq!(shared.len(), 1, "{notes:?}");
    assert!(shared[0].contains("same database"), "{}", shared[0]);
    assert!(shared[0].contains("--isolated todo"), "{}", shared[0]);
}

#[test]
fn a_datastore_mode_database_or_a_foreign_account_is_refused() {
    let world = World::new().with_database(REGION, "DATASTORE_MODE", true);
    assert!(matches!(
        world.plan(&request(None)),
        Err(FirestoreError::NotNative { .. })
    ));

    let world = World::new();
    let own = app_runtime_account(&project_id(), "todo");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own,
        unique_id: "1".into(),
        display_name: "someone's account".into(),
        disabled: false,
    });
    let err = world.plan(&request(Some(REGION))).expect_err("foreign");
    assert!(
        matches!(err, FirestoreError::ForeignAccount { .. }),
        "{err:?}"
    );
    assert_eq!(world.mutations(), 0);
}

#[test]
fn custom_rules_are_kept_or_replaced_only_when_asked() {
    let world = World::isolated().with_database(REGION, "FIRESTORE_NATIVE", true);
    let open = world.firestore.seed_release(
        &project_id(),
        RULES_RELEASE,
        vec![RulesFile {
            name: "firestore.rules".into(),
            content: DENY_ALL_RULES.replace("if false", "if true"),
        }],
    );
    // A plain run never replaces rules that are not zcd's: clients may rely on them.
    let err = world
        .plan(&isolated_request(None))
        .expect_err("custom rules");
    let text = err.to_string();
    assert!(matches!(err, FirestoreError::CustomRules { .. }), "{err:?}");
    assert!(text.contains(&open), "{text}");
    assert!(
        text.contains("--keep-rules") && text.contains("--replace-rules"),
        "{text}"
    );
    assert_eq!(world.mutations(), 0);

    let replace = FirestoreRequest {
        replace_rules: true,
        ..isolated_request(None)
    };
    let (changes, _, _) = world.planned(&replace);
    assert!(
        changes.contains(&FirestoreChange::ReleaseRules {
            replaces: Some(open.clone()),
        }),
        "{changes:?}"
    );
    let both = FirestoreRequest {
        keep_rules: true,
        replace_rules: true,
        ..isolated_request(None)
    };
    assert!(matches!(world.plan(&both), Err(FirestoreError::Invalid(_))));

    let keep = FirestoreRequest {
        keep_rules: true,
        replace_rules: false,
        ..isolated_request(None)
    };
    let (changes, notes, id) = world.planned(&keep);
    assert!(
        !changes
            .iter()
            .any(|change| matches!(change, FirestoreChange::ReleaseRules { .. }))
    );
    assert!(
        notes
            .iter()
            .any(|note| note.starts_with("--keep-rules") && note.contains(&open)),
        "{notes:?}"
    );
    world.apply(&id).expect("applied");
    assert_eq!(
        world
            .firestore
            .released_files(&project_id(), RULES_RELEASE)
            .map(|files| files[0].content.contains("if true")),
        Some(true),
        "--keep-rules left them"
    );
}

#[test]
fn a_plan_made_against_another_state_is_refused() {
    let world = World::new();
    let (_, _, id) = world.planned(&request(Some(REGION)));
    // Someone creates the database in the meantime.
    world.enable_apis();
    world.firestore.insert_database(FirestoreDatabase {
        project: project_id(),
        id: "(default)".into(),
        location: "us-central1".into(),
        database_type: "FIRESTORE_NATIVE".into(),
        delete_protection: true,
    });
    let err = world.apply(&id).expect_err("stale");
    assert!(
        matches!(err, FirestoreError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(
        world.firestore.mutations().is_empty()
            && world
                .service_usage
                .calls()
                .iter()
                .all(|call| !matches!(call, zcd_testkit::ServiceUsageCall::BatchEnable { .. })),
        "nothing ran"
    );
}

#[test]
fn propagation_after_enabling_the_api_and_creating_the_account_is_waited_out() {
    let world = World::new();
    let (_, _, id) = world.planned(&request(Some(REGION)));
    let own = app_runtime_account(&project_id(), "todo");
    world.projects.fail_next(
        |call| matches!(call, ProjectsCall::SetIamPolicy { .. }),
        PortError::InvalidArgument {
            message: format!("Service account {} does not exist.", own.email()),
        },
    );
    world.firestore.fail_next(
        |call| matches!(call, FirestoreCall::CreateDatabase { .. }),
        PortError::ServiceDisabled {
            service: FIRESTORE_API.into(),
            project: project_id().to_string(),
        },
    );
    world.apply(&id).expect("applied after the waits");
    let waits = world.pause.reasons();
    assert!(
        waits
            .iter()
            .any(|reason| reason.contains("was just created")),
        "{waits:?}"
    );
    assert!(
        waits
            .iter()
            .any(|reason| reason.contains("was just enabled")),
        "{waits:?}"
    );
    assert!(
        world
            .projects
            .iam_policy(&project_id())
            .expect("policy")
            .has_member(
                "roles/datastore.user",
                &app_runtime_member(&project_id(), "todo")
            )
    );
}

#[test]
fn another_recipe_a_wrong_region_or_a_project_without_zcd_is_refused() {
    let world = World::new();
    let neon = FirestoreRequest {
        manifest: manifest("api-neon", ""),
        ..request(Some(REGION))
    };
    assert!(matches!(
        world.plan(&neon),
        Err(FirestoreError::NotApiFirestore { .. })
    ));
    let elsewhere = FirestoreRequest {
        manifest: manifest("api-firestore", "region = \"us-central1\"\n"),
        ..request(Some("us-central1"))
    };
    let err = world.plan(&elsewhere).expect_err("region");
    assert!(
        err.to_string()
            .contains("zcd deploy refuses another region"),
        "{err}"
    );

    let bare = World::with_labels(&[]);
    assert!(matches!(
        bare.plan(&request(Some(REGION))),
        Err(FirestoreError::NotZcdProject { .. })
    ));
    let bad = FirestoreRequest {
        accept_location: Some("Europe West".into()),
        ..request(None)
    };
    assert!(matches!(world.plan(&bad), Err(FirestoreError::Invalid(_))));
}

#[test]
fn the_deploy_check_names_what_is_missing() {
    let world = World::new();
    let check = || {
        block_on(check_firestore_setup(
            &world.projects,
            &world.iam,
            &world.firestore,
            &project_id(),
            "todo",
        ))
    };
    assert!(matches!(check(), Err(FirestoreProblem::NoAccount { .. })));
    let own = app_runtime_account(&project_id(), "todo");
    world.iam.insert_service_account(ServiceAccount {
        email: own.email(),
        name: own.clone(),
        unique_id: "1".into(),
        display_name: "zcd runtime of todo".into(),
        disabled: false,
    });
    assert!(matches!(check(), Err(FirestoreProblem::NoRole { .. })));
    let mut policy = block_on(world.projects.get_iam_policy(&project_id())).expect("policy");
    policy.add_member("roles/datastore.user", &own.member());
    block_on(world.projects.set_iam_policy(&project_id(), &policy)).expect("grant");
    assert!(matches!(
        check(),
        Err(FirestoreProblem::KillSwitchCannotAct { .. })
    ));
    let mut account = block_on(world.iam.get_service_account_policy(&own)).expect("policy");
    account.add_member(
        "roles/iam.serviceAccountUser",
        &killswitch_member(&project_id()),
    );
    block_on(world.iam.set_service_account_policy(&own, &account)).expect("actAs");
    assert_eq!(check(), Err(FirestoreProblem::NoDatabase));
    world.firestore.insert_database(FirestoreDatabase {
        project: project_id(),
        id: "(default)".into(),
        location: REGION.into(),
        database_type: "FIRESTORE_NATIVE".into(),
        delete_protection: true,
    });
    assert_eq!(check(), Ok(()));
}

#[test]
fn a_service_region_without_firestore_is_refused_before_anything() {
    let world = World::with_labels(&[("zcd-host", "shared"), ("zcd-region", "us-central2")]);
    let err = world
        .plan(&request(Some("us-central2")))
        .expect_err("no Firestore region");
    assert!(
        matches!(err, FirestoreError::NoFirestoreRegion { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("us-central2"), "{err}");
    assert_eq!(world.mutations(), 0);
}

#[test]
fn a_database_that_already_existed_is_used_only_as_planned_and_protected() {
    // The APIs are off at plan time, so the plan cannot see a database; one appears before the
    // create (made by someone else, or an earlier create that timed out).
    let world = World::new();
    let (_, _, id) = world.planned(&request(Some(REGION)));
    world.firestore.insert_database(FirestoreDatabase {
        project: project_id(),
        id: "(default)".into(),
        location: REGION.into(),
        database_type: "FIRESTORE_NATIVE".into(),
        delete_protection: false,
    });
    world.apply(&id).expect("applied");
    assert!(
        world
            .firestore
            .database(&project_id(), "(default)")
            .is_some_and(|database| database.delete_protection),
        "delete protection is turned on"
    );

    // One elsewhere is refused with its real location.
    let world = World::new();
    let (_, _, id) = world.planned(&request(Some(REGION)));
    world.firestore.insert_database(FirestoreDatabase {
        project: project_id(),
        id: "(default)".into(),
        location: "eur3".into(),
        database_type: "FIRESTORE_NATIVE".into(),
        delete_protection: false,
    });
    let err = world.apply(&id).expect_err("elsewhere");
    let text = err.to_string();
    assert!(
        text.contains("already existed, in eur3, not in europe-west1"),
        "{text}"
    );
    assert!(
        !world
            .firestore
            .mutations()
            .iter()
            .any(|call| matches!(call, FirestoreCall::SetDeleteProtection { .. })),
        "nothing changed on it"
    );
}

#[test]
fn a_shared_project_marks_the_plan_shared() {
    let world = World::new().with_other_app("notes");
    match world.plan(&request(Some(REGION))).expect("plan") {
        FirestorePlan::Planned { spec, .. } => {
            assert!(spec.shared);
            let warning = spec.outline_warning().expect("warning");
            assert!(
                warning.contains("read and change each other's data"),
                "{warning}"
            );
        }
        other => panic!("expected a plan, got {other:?}"),
    }
    let world = World::isolated();
    match world.plan(&isolated_request(Some(REGION))).expect("plan") {
        FirestorePlan::Planned { spec, .. } => assert!(!spec.shared),
        other => panic!("expected a plan, got {other:?}"),
    }
}
