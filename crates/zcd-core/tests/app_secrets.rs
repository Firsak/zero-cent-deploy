//! `zcd secret set|ls|rm` on fakes: the app's own account, one binding on the secret, the
//! versions kept and destroyed, the free-tier gate, the deploy side (pinned versions, CI reuse),
//! and that the value never reaches an error, a plan file or `Debug` output.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::manifest::{Manifest, SecretsMode};
use zcd_core::plan::PlanStore;
use zcd_core::ports::{
    EnvValue, EnvVar, IamApi, IamBinding, Ingress, PortError, Principal, Project, ProjectId,
    ProjectNumber, ProjectState, RevisionTemplate, RunApi, SecretValue, SecretVersionName,
    SecretVersionState, SecretsApi, Service, ServiceAccount, ServiceName, ServiceScalingWrite,
    TrafficRevision, TrafficTarget,
};
use zcd_core::reconcile::NoPause;
use zcd_core::reconcile::app_account::{app_runtime_account, killswitch_member};
use zcd_core::reconcile::app_secrets::{
    AppSecretPorts, AppSecretProblem, MAX_SECRET_BYTES, SecretError, SecretTarget, app_secret,
    app_secret_id, app_secret_labels, app_secret_of, apply_secret_rm, check_app_secrets, check_set,
    check_value, ci_app_secrets, destroy_superseded, list_app_secrets, plan_secret_rm,
    store_secret_value,
};
use zcd_testkit::{
    FakeIam, FakeProjects, FakeRun, FakeSecrets, MemoryPlanStore, SecretsCall, block_on,
};

const T0: u64 = 1_794_045_600;
const VALUE: &str = "sk_live_LEAKME_0123456789";
const OTHER_VALUE: &str = "sk_live_LEAKME_SECOND_42";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project_id() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

fn manifest(extra: &str) -> Manifest {
    Manifest::from_toml_str(&format!(
        "schema = 1\nname = \"todo\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n{extra}"
    ))
    .expect("manifest")
}

fn service_name() -> ServiceName {
    ServiceName {
        project: project_id(),
        region: "europe-west1".into(),
        service: "todo".into(),
    }
}

struct World {
    projects: FakeProjects,
    secrets: FakeSecrets,
    iam: FakeIam,
    run: Arc<FakeRun>,
    plans: MemoryPlanStore,
}

/// The template of revision `revision` of the app's service, with `env`.
fn template(revision: &str, env: Vec<EnvVar>) -> RevisionTemplate {
    RevisionTemplate {
        revision: Some(revision.into()),
        image: "img@sha256:1".into(),
        port: 8080,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 2,
        concurrency: None,
        request_timeout: None,
        service_account: app_runtime_account(&project_id(), "todo").email(),
        env,
        labels: Default::default(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

/// The app's live service in `run`, revision `todo-r1` with `env` serving all traffic.
fn deploy_into(run: &FakeRun, env: Vec<EnvVar>) {
    let name = service_name();
    run.insert_service(Service {
        name: name.clone(),
        ingress: Ingress::All,
        labels: [("zcd-project".to_owned(), "todo".to_owned())].into(),
        uri: None,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    });
    block_on(run.update_template(
        &name,
        &template("todo-r1", env),
        &[TrafficTarget {
            revision: TrafficRevision::Named("todo-r1".into()),
            percent: 100,
            tag: None,
        }],
        ServiceScalingWrite::Reset,
    ))
    .expect("template");
    run.clear_calls();
}

impl World {
    fn new() -> Self {
        Self {
            projects: FakeProjects::new().with_project(Project {
                id: project_id(),
                number: ProjectNumber(123_456_789_012),
                display_name: "zcd".into(),
                labels: [
                    ("zcd-host".to_owned(), "shared".to_owned()),
                    ("zcd-region".to_owned(), "europe-west1".to_owned()),
                ]
                .into(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            }),
            secrets: FakeSecrets::new(),
            iam: FakeIam::new(),
            run: Arc::new(FakeRun::new()),
            plans: MemoryPlanStore::new(),
        }
    }

    fn ports(&self) -> AppSecretPorts<'_> {
        AppSecretPorts {
            projects: &self.projects,
            secrets: &self.secrets,
            iam: &self.iam,
            run: &*self.run,
            pause: &NoPause,
        }
    }

    fn set(&self, target: &SecretTarget, value: &str) -> Result<String, SecretError> {
        block_on(store_secret_value(
            self.ports(),
            target,
            false,
            &SecretValue::new(value),
        ))
        .map(|done| done.version)
    }

    /// Version numbers of the secret that are not destroyed.
    fn live_versions(&self, name: &str) -> Vec<String> {
        let mut found: Vec<String> = block_on(self.secrets.list_versions(&app_secret(
            &project_id(),
            "todo",
            name,
        )))
        .expect("versions")
        .into_iter()
        .filter(|version| version.state != SecretVersionState::Destroyed)
        .map(|version| version.name.version)
        .collect();
        found.sort();
        found
    }

    /// The app's live service: revision `todo-r1` with `env` serves all traffic.
    fn deploy_service(&self, env: Vec<EnvVar>) {
        deploy_into(&self.run, env);
    }

    /// A deploy whose candidate `revision` (with `env`) failed: the template is the candidate's,
    /// the traffic stays where it was.
    fn fail_candidate(&self, revision: &str, env: Vec<EnvVar>) {
        block_on(self.run.update_template(
            &service_name(),
            &template(revision, env),
            &[],
            ServiceScalingWrite::Reset,
        ))
        .expect("candidate");
        self.run.clear_calls();
    }
}

fn target(name: &str, manifest: Option<Manifest>) -> SecretTarget {
    SecretTarget {
        project: project_id(),
        app: "todo".into(),
        name: name.into(),
        mode: manifest
            .as_ref()
            .map(|manifest| manifest.secrets.mode)
            .unwrap_or_default(),
        manifest,
    }
}

fn bundle_target(name: &str) -> SecretTarget {
    SecretTarget {
        mode: SecretsMode::Bundle,
        ..target(name, None)
    }
}

fn pinned(name: &str, version: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        value: EnvValue::Secret {
            secret: app_secret(&project_id(), "todo", name),
            version: version.into(),
        },
    }
}

#[test]
fn names_keep_their_case_so_no_two_apps_or_zcd_secrets_collide() {
    assert_eq!(app_secret_id("todo", "API_KEY"), "zcd-todo-API_KEY");
    // `foo` + `BAR_X` and `foo-bar` + `X` differ; `DATABASE_URL` is not the database secret.
    assert_ne!(app_secret_id("foo", "BAR_X"), app_secret_id("foo-bar", "X"));
    assert_ne!(
        app_secret_id("todo", "DATABASE_URL"),
        zcd_core::reconcile::neon::database_secret_id("todo")
    );
    let mut secret = zcd_core::ports::Secret {
        name: app_secret(&project_id(), "foo-bar", "X"),
        labels: app_secret_labels("foo-bar"),
        annotations: Default::default(),
    };
    assert_eq!(app_secret_of(&secret), Some(("foo-bar", "X")));
    // Labelled for another app, or for another purpose: not this app's secret.
    secret.labels = app_secret_labels("foo");
    assert_eq!(app_secret_of(&secret), None);
    secret.labels = zcd_core::reconcile::neon::database_labels("foo-bar");
    assert_eq!(app_secret_of(&secret), None);
}

#[test]
fn bad_names_are_refused_before_anything_is_read() {
    let world = World::new();
    for name in [
        "PORT",
        "K_SERVICE",
        "api_key",
        "1KEY",
        "ZCD_X",
        "CLOUD_RUN_JOB",
        "X_GOOGLE_A",
    ] {
        let err =
            block_on(check_set(world.ports(), &target(name, None), false)).expect_err("refused");
        assert!(matches!(err, SecretError::Invalid(_)), "{name}: {err}");
    }
    // What zcd sets itself for the recipe.
    let neon = Manifest::from_toml_str(
        "schema = 1\nname = \"todo\"\nrecipe = \"api-neon\"\nproject = \"zcd-home-4f2a1c\"\n",
    )
    .expect("manifest");
    let err = block_on(check_set(
        world.ports(),
        &target("DATABASE_URL", Some(neon)),
        false,
    ))
    .expect_err("refused");
    assert!(err.to_string().contains("zcd sets itself"), "{err}");
    assert!(world.secrets.calls().is_empty());
    assert!(world.projects.calls().is_empty());
}

#[test]
fn the_manifest_lists_valid_unique_names_only() {
    assert!(
        manifest("[secrets]\nnames = [\"API_KEY\", \"STRIPE_KEY\"]\n")
            .secrets
            .names
            .len()
            == 2
    );
    for bad in [
        "[secrets]\nnames = [\"PORT\"]\n",
        "[secrets]\nnames = [\"A\", \"A\"]\n",
        "[secrets]\nnames = [\"lower\"]\n",
        "[secrets]\nvalue = \"x\"\n",
    ] {
        let text = format!("schema = 1\nname = \"todo\"\nrecipe = \"static\"\n{bad}");
        assert!(Manifest::from_toml_str(&text).is_err(), "{bad}");
    }
    let text = "schema = 1\nname = \"todo\"\nrecipe = \"api-firestore\"\n[secrets]\nnames = \
                [\"GOOGLE_CLOUD_PROJECT\"]\n";
    assert!(Manifest::from_toml_str(text).is_err());
}

#[test]
fn set_creates_the_account_the_secret_and_one_binding_then_replaces_the_value() {
    let world = World::new();
    let target = target(
        "API_KEY",
        Some(manifest("[secrets]\nnames = [\"API_KEY\"]\n")),
    );
    let check = block_on(check_set(world.ports(), &target, false)).expect("check");
    assert!(!check.exists && !check.account_exists);
    assert_eq!(check.adds(), 1);
    assert!(!check.needs_accept_cost());
    let steps = check.steps(&project_id(), "todo").join("\n");
    assert!(steps.contains("create the service account"), "{steps}");
    assert!(steps.contains("create secret zcd-todo-API_KEY"), "{steps}");

    assert_eq!(world.set(&target, VALUE).expect("set"), "1");
    let account = app_runtime_account(&project_id(), "todo");
    let found = block_on(world.iam.get_service_account(&account))
        .expect("read")
        .expect("account");
    assert_eq!(found.display_name, "zcd runtime of todo");
    assert!(
        world
            .iam
            .account_policy(&account)
            .expect("policy")
            .has_member(
                "roles/iam.serviceAccountUser",
                &killswitch_member(&project_id())
            )
    );
    let secret = app_secret(&project_id(), "todo", "API_KEY");
    let policy = world.secrets.policy(&secret).expect("policy");
    assert_eq!(
        policy.bindings,
        [IamBinding {
            role: "roles/secretmanager.secretAccessor".into(),
            members: vec![account.member()],
            condition: None,
        }]
    );
    let stored = world
        .secrets
        .payload(&SecretVersionName {
            secret: secret.clone(),
            version: "1".into(),
        })
        .expect("payload");
    assert_eq!(stored.expose(), VALUE.as_bytes());

    // A new value without a live service: the old version is destroyed at once.
    assert_eq!(world.set(&target, OTHER_VALUE).expect("set"), "2");
    assert_eq!(world.live_versions("API_KEY"), ["2"]);
}

#[test]
fn set_keeps_the_version_the_live_service_uses_until_the_next_deploy() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    let done = block_on(store_secret_value(
        world.ports(),
        &target,
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("v2");
    assert_eq!(done.version, "2");
    assert_eq!(done.kept_for_live, ["1"]);
    assert_eq!(done.service.as_deref(), Some("todo"));
    assert_eq!(world.live_versions("API_KEY"), ["1", "2"]);
    // A third value destroys the second (unused) and still keeps the live one.
    world.set(&target, "third").expect("v3");
    assert_eq!(world.live_versions("API_KEY"), ["1", "3"]);

    // The deploy side: a person's deploy pins the newest, CI keeps what the service pins.
    let manifest = manifest("[secrets]\nnames = [\"API_KEY\"]\n");
    let env = block_on(check_app_secrets(
        &world.secrets,
        &world.iam,
        &project_id(),
        &manifest,
    ))
    .expect("usable");
    assert_eq!(env, [pinned("API_KEY", "3")]);
    let live = block_on(world.run.template_summary(&service_name()))
        .expect("read")
        .expect("template");
    assert_eq!(
        ci_app_secrets(Some(&live), &project_id(), &manifest).expect("attached"),
        [pinned("API_KEY", "1")]
    );
    // Once the new revision serves, every other version goes.
    world.deploy_service(env.clone());
    let notes = block_on(destroy_superseded(
        &world.secrets,
        &*world.run,
        &project_id(),
        "todo",
        &env,
    ));
    assert_eq!(world.live_versions("API_KEY"), ["3"]);
    assert!(
        notes[0].contains("destroyed older version(s) 1"),
        "{notes:?}"
    );
}

#[test]
fn the_cleanup_after_a_deploy_keeps_what_a_serving_revision_still_reads() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    world.set(&target, OTHER_VALUE).expect("v2");
    // Revision r1 (version 1) still serves, e.g. a CI deploy that read the old template; the
    // template already pins version 2.
    world.fail_candidate("todo-r2", vec![pinned("API_KEY", "2")]);
    let notes = block_on(destroy_superseded(
        &world.secrets,
        &*world.run,
        &project_id(),
        "todo",
        &[pinned("API_KEY", "2")],
    ));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(world.live_versions("API_KEY"), ["1", "2"]);
    // A version stored while a deploy runs is newer than what the deploy pinned: it stays.
    world.set(&target, "third").expect("v3");
    world.deploy_service(vec![pinned("API_KEY", "2")]);
    block_on(destroy_superseded(
        &world.secrets,
        &*world.run,
        &project_id(),
        "todo",
        &[pinned("API_KEY", "2")],
    ));
    assert_eq!(world.live_versions("API_KEY"), ["2", "3"]);
}

#[test]
fn set_after_a_failed_deploy_keeps_what_the_serving_revision_reads() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    world.set(&target, OTHER_VALUE).expect("v2");
    // The deploy pinned version 2, its candidate failed, r1 (version 1) still serves.
    world.fail_candidate("todo-r2", vec![pinned("API_KEY", "2")]);
    let done = block_on(store_secret_value(
        world.ports(),
        &target,
        true,
        &SecretValue::new("third"),
    ))
    .expect("v3");
    assert!(done.destroyed.is_empty(), "{:?}", done.destroyed);
    assert_eq!(world.live_versions("API_KEY"), ["1", "2", "3"]);
}

#[test]
fn a_version_a_deploy_pins_while_set_cleans_up_is_kept() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    // Version 2 added outside this `set` (two versions active).
    world.secrets.push_version(
        &app_secret(&project_id(), "todo", "API_KEY"),
        SecretValue::new(OTHER_VALUE),
    );
    // While `set` destroys version 1, a deploy starts serving version 2.
    let run = Arc::clone(&world.run);
    world.secrets.before_next_destroy(move |_| {
        deploy_into(&run, vec![pinned("API_KEY", "2")]);
    });
    world.set(&target, "third").expect("v3");
    assert_eq!(world.live_versions("API_KEY"), ["2", "3"]);
}

#[test]
fn rm_is_refused_while_a_serving_revision_reads_the_secret() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    // API_KEY left [secrets], but that deploy failed: r1 still reads the secret.
    world.fail_candidate("todo-r2", Vec::new());
    let err = block_on(plan_secret_rm(world.ports(), &target, &world.plans, at(T0)))
        .expect_err("still read");
    assert!(matches!(err, SecretError::StillAttached { .. }), "{err}");
}

#[test]
fn replacing_a_value_the_live_service_uses_counts_the_version_it_keeps() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    for index in 0..5 {
        world.secrets.insert_secret(
            &zcd_core::ports::SecretName {
                project: project_id(),
                secret: format!("other-{index}"),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("x")),
        );
    }
    // 6 active versions; version 1 stays for the service, so the new one is the 7th.
    let err = block_on(check_set(world.ports(), &target, false)).expect_err("7 > 6");
    assert!(matches!(err, SecretError::CostNotAccepted { .. }), "{err}");
    assert!(err.to_string().contains("0.06"), "{err}");
    let check = block_on(check_set(world.ports(), &target, true)).expect("accepted");
    assert_eq!(check.adds(), 1);
    assert!(
        check.cost_note().contains("until `zcd deploy`"),
        "{}",
        check.cost_note()
    );
}

#[test]
fn rm_works_for_a_name_zcd_now_sets_itself() {
    let world = World::new();
    // Stored while the app was static; the app is api-firestore now.
    world
        .set(&target("GOOGLE_CLOUD_PROJECT", None), VALUE)
        .expect("v1");
    let firestore = Manifest::from_toml_str(
        "schema = 1\nname = \"todo\"\nrecipe = \"api-firestore\"\nproject = \"zcd-home-4f2a1c\"\n",
    )
    .expect("manifest");
    let target = target("GOOGLE_CLOUD_PROJECT", Some(firestore));
    let err = block_on(check_set(world.ports(), &target, false)).expect_err("reserved");
    assert!(matches!(err, SecretError::Invalid(_)), "{err}");
    block_on(plan_secret_rm(world.ports(), &target, &world.plans, at(T0))).expect("rm plan");
}

#[test]
fn ci_refuses_names_the_live_service_does_not_use_yet() {
    let manifest = manifest("[secrets]\nnames = [\"API_KEY\", \"OTHER\"]\n");
    assert_eq!(
        ci_app_secrets(None, &project_id(), &manifest).expect_err("missing"),
        ["API_KEY", "OTHER"]
    );
    let live = zcd_core::ports::TemplateSummary {
        env: vec![pinned("API_KEY", "4")],
        ..Default::default()
    };
    assert_eq!(
        ci_app_secrets(Some(&live), &project_id(), &manifest).expect_err("missing"),
        ["OTHER"]
    );
}

#[test]
fn a_deploy_check_names_the_secret_and_what_is_missing() {
    let world = World::new();
    let manifest = manifest("[secrets]\nnames = [\"API_KEY\"]\n");
    let check = |world: &World| {
        block_on(check_app_secrets(
            &world.secrets,
            &world.iam,
            &project_id(),
            &manifest,
        ))
    };
    let (name, problem) = check(&world).expect_err("no account");
    assert_eq!(name, "API_KEY");
    assert!(matches!(problem, AppSecretProblem::NoAccount { .. }));
    world.set(&target("OTHER", None), VALUE).expect("account");
    let (_, problem) = check(&world).expect_err("no secret");
    assert_eq!(problem, AppSecretProblem::Missing);
    world.set(&target("API_KEY", None), VALUE).expect("secret");
    assert!(check(&world).is_ok());
    // Another reader: the policy is fixed by `zcd secret set`, the deploy still reads it.
    world.secrets.add_foreign_binding(
        &app_secret(&project_id(), "todo", "API_KEY"),
        IamBinding {
            role: "roles/secretmanager.secretAccessor".into(),
            members: vec![Principal("user:someone@example.com".into())],
            condition: None,
        },
    );
    assert!(check(&world).is_ok());
}

#[test]
fn a_new_secret_beyond_the_free_versions_needs_accept_cost_and_a_new_value_does_not() {
    let world = World::new();
    world.set(&target("API_KEY", None), VALUE).expect("first");
    for index in 0..5 {
        world.secrets.insert_secret(
            &zcd_core::ports::SecretName {
                project: project_id(),
                secret: format!("other-{index}"),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("x")),
        );
    }
    // 6 active versions: a seventh is refused before the value is read.
    let err = block_on(check_set(world.ports(), &target("STRIPE_KEY", None), false))
        .expect_err("over the free versions");
    let text = err.to_string();
    assert!(text.contains("--accept-cost"), "{text}");
    assert!(text.contains("0.06 USD"), "{text}");
    assert!(
        text.contains("other projects on the same billing account"),
        "{text}"
    );
    assert!(world.live_versions_or_none("STRIPE_KEY").is_none());
    let check =
        block_on(check_set(world.ports(), &target("STRIPE_KEY", None), true)).expect("accepted");
    assert!(check.needs_accept_cost());
    // Replacing a value keeps one active version: no flag.
    world
        .set(&target("API_KEY", None), OTHER_VALUE)
        .expect("replace");
    assert_eq!(world.live_versions("API_KEY"), ["2"]);
}

impl World {
    fn live_versions_or_none(&self, name: &str) -> Option<Vec<String>> {
        block_on(
            self.secrets
                .get_secret(&app_secret(&project_id(), "todo", name)),
        )
        .expect("read")
        .map(|_| self.live_versions(name))
    }
}

#[test]
fn a_secret_that_is_not_zcds_is_never_written() {
    let world = World::new();
    let secret = app_secret(&project_id(), "todo", "API_KEY");
    world
        .secrets
        .insert_secret(&secret, Default::default(), Default::default(), None);
    let err = world
        .set(&target("API_KEY", None), VALUE)
        .expect_err("foreign");
    assert!(matches!(err, SecretError::ForeignSecret { .. }), "{err}");
    assert!(
        !world
            .secrets
            .calls()
            .iter()
            .any(|call| matches!(call, SecretsCall::AddVersion { .. }))
    );
}

#[test]
fn the_value_never_reaches_an_error_or_debug_output() {
    let world = World::new();
    world.set(&target("API_KEY", None), "first").expect("first");
    world.secrets.fail_next(
        |call| matches!(call, SecretsCall::DestroyVersion(_)),
        PortError::Unavailable {
            message: "boom".into(),
        },
    );
    let err = world
        .set(&target("API_KEY", None), VALUE)
        .expect_err("destroy fails");
    let text = format!("{err} {err:?}");
    assert!(!text.contains("LEAKME"), "{text}");
    assert!(
        text.contains("version 2"),
        "the stored version is named: {text}"
    );
    for bad in ["", &"x".repeat(MAX_SECRET_BYTES + 1), "a\0b"] {
        let err = check_value(&SecretValue::new(bad)).expect_err("refused");
        assert!(!err.contains("xxxx"), "{err}");
    }
    let value = SecretValue::new(VALUE);
    assert!(!format!("{value:?}").contains("LEAKME"));
    // The recorded add carries the value only inside a redacting `SecretValue`.
    let calls = format!("{:?}", world.secrets.calls());
    assert!(!calls.contains("LEAKME"), "{calls}");
}

#[test]
fn ls_lists_names_versions_and_what_the_service_uses() {
    let world = World::new();
    world.set(&target("API_KEY", None), VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    world
        .set(&target("API_KEY", None), OTHER_VALUE)
        .expect("v2");
    world.set(&target("OTHER", None), VALUE).expect("other");
    let listing = block_on(list_app_secrets(
        world.ports(),
        &target(
            "",
            Some(manifest("[secrets]\nnames = [\"API_KEY\", \"MISSING\"]\n")),
        ),
    ))
    .expect("ls");
    assert_eq!(listing.service.as_deref(), Some("todo"));
    assert_eq!(listing.missing, ["MISSING"]);
    let api = &listing.secrets[0];
    assert_eq!(api.name, "API_KEY");
    assert_eq!(api.active, 2);
    assert_eq!(api.attached.as_deref(), Some("1"));
    assert_eq!(api.newest.as_ref().map(|n| n.0.as_str()), Some("2"));
    assert_eq!(api.listed, Some(true));
    let other = &listing.secrets[1];
    assert_eq!(other.name, "OTHER");
    assert_eq!(other.attached, None);
    assert_eq!(other.listed, Some(false));
    assert!(!format!("{listing:?}").contains("LEAKME"));
}

#[test]
fn rm_is_a_plan_refused_while_the_service_uses_the_secret() {
    let world = World::new();
    world.set(&target("API_KEY", None), VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "1")]);
    let err = block_on(plan_secret_rm(
        world.ports(),
        &target("API_KEY", None),
        &world.plans,
        at(T0),
    ))
    .expect_err("attached");
    assert!(matches!(err, SecretError::StillAttached { .. }), "{err}");
    assert!(err.to_string().contains("Remove API_KEY from [secrets]"));

    // Once the service no longer uses it: plan, then apply deletes it.
    world.deploy_service(Vec::new());
    let plan = block_on(plan_secret_rm(
        world.ports(),
        &target(
            "API_KEY",
            Some(manifest("[secrets]\nnames = [\"API_KEY\"]\n")),
        ),
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    assert_eq!(plan.spec.secret, "zcd-todo-API_KEY");
    assert!(
        plan.notes[0].contains("still lists API_KEY"),
        "{:?}",
        plan.notes
    );
    let stored = world
        .plans
        .load(&plan.stored.id)
        .expect("read")
        .expect("plan file");
    assert!(!String::from_utf8_lossy(&stored).contains("LEAKME"));
    assert!(
        !world
            .secrets
            .calls()
            .iter()
            .any(|call| matches!(call, SecretsCall::DeleteSecret(_))),
        "planning deletes nothing"
    );
    let applied = block_on(apply_secret_rm(
        world.ports(),
        &world.plans,
        &plan.stored.id,
        None,
        at(T0 + 60),
    ))
    .expect("apply");
    assert_eq!(applied.spec.name, "API_KEY");
    assert!(world.live_versions_or_none("API_KEY").is_none());
    // A second rm finds nothing.
    let err = block_on(plan_secret_rm(
        world.ports(),
        &target("API_KEY", None),
        &world.plans,
        at(T0 + 120),
    ))
    .expect_err("gone");
    assert!(matches!(err, SecretError::NotFound { .. }), "{err}");
}

#[test]
fn rm_apply_refuses_drift() {
    let world = World::new();
    world.set(&target("API_KEY", None), VALUE).expect("v1");
    let plan = block_on(plan_secret_rm(
        world.ports(),
        &target("API_KEY", None),
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    // A new value meanwhile: the plan was made for other versions.
    world
        .set(&target("API_KEY", None), OTHER_VALUE)
        .expect("v2");
    let err = block_on(apply_secret_rm(
        world.ports(),
        &world.plans,
        &plan.stored.id,
        None,
        at(T0 + 60),
    ))
    .expect_err("drift");
    assert!(matches!(err, SecretError::Apply(_)), "{err}");
    assert_eq!(world.live_versions("API_KEY"), ["2"]);
}

#[test]
fn an_account_with_the_apps_id_but_another_name_is_not_used() {
    let world = World::new();
    let account = app_runtime_account(&project_id(), "todo");
    world.iam.insert_service_account(ServiceAccount {
        email: account.email(),
        name: account,
        unique_id: "1".into(),
        display_name: "hand-made".into(),
        disabled: false,
    });
    let err = world
        .set(&target("API_KEY", None), VALUE)
        .expect_err("foreign account");
    assert!(matches!(err, SecretError::ForeignAccount { .. }), "{err}");
    assert!(world.secrets.calls().iter().all(|call| !matches!(
        call,
        SecretsCall::CreateSecret { .. } | SecretsCall::AddVersion { .. }
    )));
}

// ---------------------------------------------------------------------------------------------
// Bundle mode
// ---------------------------------------------------------------------------------------------

/// The payload of the bundle's newest version, as JSON.
fn bundle_json(world: &World) -> serde_json::Value {
    let secret = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    let newest = block_on(world.secrets.list_versions(&secret))
        .expect("versions")
        .into_iter()
        .max_by_key(|version| version.name.version.parse::<u64>().unwrap_or(0))
        .expect("a version");
    let payload = world.secrets.payload(&newest.name).expect("payload");
    serde_json::from_slice(payload.expose()).expect("json")
}

fn bundle_versions(world: &World) -> Vec<String> {
    let secret = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    let mut found: Vec<String> = block_on(world.secrets.list_versions(&secret))
        .expect("versions")
        .into_iter()
        .filter(|version| version.state != SecretVersionState::Destroyed)
        .map(|version| version.name.version)
        .collect();
    found.sort();
    found
}

#[test]
fn bundle_mode_keeps_every_value_in_one_version_and_records_only_names() {
    use zcd_core::reconcile::app_secrets::{
        ANNOTATION_KEYS, ANNOTATION_KEYS_VERSION, bundle_secret,
    };
    let world = World::new();
    let first = block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("first key");
    assert!(first.new_bundle);
    assert_eq!(first.secret.secret, "zcd-todo-bundle");
    let second = block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("second key");
    assert!(!second.new_bundle);
    assert_eq!(second.keys, ["API_KEY", "STRIPE_KEY"]);
    // One active version for both values.
    assert_eq!(bundle_versions(&world), ["2"]);
    assert_eq!(
        bundle_json(&world),
        serde_json::json!({"API_KEY": VALUE, "STRIPE_KEY": OTHER_VALUE})
    );
    let annotations = world
        .secrets
        .annotations(&bundle_secret(&project_id(), "todo"))
        .expect("annotations");
    assert_eq!(annotations[ANNOTATION_KEYS], "API_KEY,STRIPE_KEY");
    assert_eq!(annotations[ANNOTATION_KEYS_VERSION], "2");
    assert!(!format!("{annotations:?} {second:?}").contains("LEAKME"));
    // Only the app's account reads it.
    let policy = world
        .secrets
        .policy(&bundle_secret(&project_id(), "todo"))
        .expect("policy");
    assert_eq!(
        policy.bindings[0].members,
        [app_runtime_account(&project_id(), "todo").member()]
    );
    // A new value for an existing key needs no flag even over the free versions.
    for index in 0..6 {
        world.secrets.insert_secret(
            &zcd_core::ports::SecretName {
                project: project_id(),
                secret: format!("other-{index}"),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("x")),
        );
    }
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new("rotated"),
    ))
    .expect("replace within the bundle");
    assert_eq!(bundle_json(&world)["API_KEY"], "rotated");
}

#[test]
fn a_full_free_tier_suggests_bundle_mode_in_separate_mode_only() {
    let world = World::new();
    for index in 0..6 {
        world.secrets.insert_secret(
            &zcd_core::ports::SecretName {
                project: project_id(),
                secret: format!("other-{index}"),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("x")),
        );
    }
    let err =
        block_on(check_set(world.ports(), &target("API_KEY", None), false)).expect_err("separate");
    assert!(err.to_string().contains("mode = \"bundle\""), "{err}");
    let err = block_on(check_set(world.ports(), &bundle_target("API_KEY"), false))
        .expect_err("a first bundle is a new version too");
    assert!(!err.to_string().contains("mode = \"bundle\""), "{err}");
}

#[test]
fn a_bundle_too_large_for_one_env_var_is_refused_before_anything_is_written() {
    let world = World::new();
    let big = "x".repeat(MAX_SECRET_BYTES - 10);
    let err = block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(big),
    ))
    .expect_err("too large");
    assert!(matches!(err, SecretError::Bundle(_)), "{err}");
    assert!(err.to_string().contains("32768"), "{err}");
    assert!(!err.to_string().contains("xxxx"));
    assert!(world.secrets.calls().iter().all(|call| !matches!(
        call,
        SecretsCall::CreateSecret { .. } | SecretsCall::AddVersion { .. }
    )));
    // Not UTF-8: JSON holds only text.
    let err = block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(vec![0xff, 0xfe]),
    ))
    .expect_err("not text");
    assert!(err.to_string().contains("UTF-8"), "{err}");
}

#[test]
fn bundle_deploy_check_pins_one_env_var_and_names_missing_keys() {
    let world = World::new();
    let manifest =
        manifest("[secrets]\nmode = \"bundle\"\nnames = [\"API_KEY\", \"STRIPE_KEY\"]\n");
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let check = |world: &World| {
        block_on(check_app_secrets(
            &world.secrets,
            &world.iam,
            &project_id(),
            &manifest,
        ))
    };
    let (name, problem) = check(&world).expect_err("STRIPE_KEY missing");
    assert_eq!(name, "STRIPE_KEY");
    assert_eq!(
        problem,
        AppSecretProblem::MissingKeys {
            names: vec!["STRIPE_KEY".into()]
        }
    );
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("set");
    let env = check(&world).expect("usable");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    assert_eq!(
        env,
        [
            EnvVar {
                name: "ZCD_SECRETS".into(),
                value: EnvValue::Secret {
                    secret: bundle.clone(),
                    version: "2".into()
                },
            },
            EnvVar {
                name: "ZCD_SECRETS_KEYS".into(),
                value: EnvValue::Literal("API_KEY,STRIPE_KEY".into()),
            },
        ]
    );
    // CI keeps what the live service passes; without it, CI refuses.
    assert_eq!(
        ci_app_secrets(None, &project_id(), &manifest).expect_err("no service"),
        ["API_KEY", "STRIPE_KEY"]
    );
    // A live service whose bundle lacks STRIPE_KEY: CI refuses that name.
    let older = zcd_core::ports::TemplateSummary {
        env: vec![
            env[0].clone(),
            EnvVar {
                name: "ZCD_SECRETS_KEYS".into(),
                value: EnvValue::Literal("API_KEY".into()),
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        ci_app_secrets(Some(&older), &project_id(), &manifest).expect_err("missing key"),
        ["STRIPE_KEY"]
    );
    let live = zcd_core::ports::TemplateSummary {
        env: env.clone(),
        ..Default::default()
    };
    assert_eq!(
        ci_app_secrets(Some(&live), &project_id(), &manifest).expect("attached"),
        env
    );
}

#[test]
fn bundle_rm_removes_one_key_and_keeps_the_live_version() {
    let world = World::new();
    for (name, value) in [("API_KEY", VALUE), ("STRIPE_KEY", OTHER_VALUE)] {
        block_on(store_secret_value(
            world.ports(),
            &bundle_target(name),
            false,
            &SecretValue::new(value),
        ))
        .expect("set");
    }
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    world.deploy_service(vec![EnvVar {
        name: "ZCD_SECRETS".into(),
        value: EnvValue::Secret {
            secret: bundle,
            version: "2".into(),
        },
    }]);
    // Not refused while the service uses the bundle: its version stays.
    let plan = block_on(plan_secret_rm(
        world.ports(),
        &bundle_target("API_KEY"),
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    assert!(plan.spec.bundle);
    assert!(plan.spec.step().contains("remove API_KEY from the bundle"));
    let applied = block_on(apply_secret_rm(
        world.ports(),
        &world.plans,
        &plan.stored.id,
        None,
        at(T0 + 60),
    ))
    .expect("apply");
    assert_eq!(applied.version.as_deref(), Some("3"));
    assert_eq!(bundle_versions(&world), ["2", "3"]);
    assert_eq!(
        bundle_json(&world),
        serde_json::json!({"STRIPE_KEY": OTHER_VALUE})
    );
    // A key the bundle does not hold.
    let err = block_on(plan_secret_rm(
        world.ports(),
        &bundle_target("API_KEY"),
        &world.plans,
        at(T0 + 120),
    ))
    .expect_err("gone");
    assert!(matches!(err, SecretError::NotFound { .. }), "{err}");
    // ls shows the key names and what the service uses, never values.
    let listing = block_on(list_app_secrets(world.ports(), &bundle_target(""))).expect("ls");
    let bundle = listing.bundle.expect("bundle");
    assert_eq!(bundle.keys.as_deref(), Some(&["STRIPE_KEY".to_owned()][..]));
    assert_eq!(bundle.attached.as_deref(), Some("2"));
    assert_eq!(bundle.active, 2);
    assert!(!format!("{bundle:?}").contains("LEAKME"));
}

#[test]
fn a_value_kept_in_the_other_mode_is_named_for_manual_cleanup() {
    let world = World::new();
    world
        .set(&target("API_KEY", None), VALUE)
        .expect("separate");
    let check =
        block_on(check_set(world.ports(), &bundle_target("API_KEY"), false)).expect("check");
    assert_eq!(check.other_mode.as_deref(), Some("zcd-todo-API_KEY"));
}

#[test]
fn a_disabled_newest_bundle_version_is_refused_and_nothing_is_written() {
    let world = World::new();
    for (name, value) in [("API_KEY", VALUE), ("STRIPE_KEY", OTHER_VALUE)] {
        block_on(store_secret_value(
            world.ports(),
            &bundle_target(name),
            false,
            &SecretValue::new(value),
        ))
        .expect("set");
    }
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    // Version 1 is destroyed already; disable 2 as the console would.
    world.secrets.set_state(
        &SecretVersionName {
            secret: bundle.clone(),
            version: "2".into(),
        },
        SecretVersionState::Disabled,
    );
    world.secrets.clear_calls();
    let err = block_on(store_secret_value(
        world.ports(),
        &bundle_target("THIRD"),
        true,
        &SecretValue::new("third"),
    ))
    .expect_err("disabled");
    assert!(err.to_string().contains("disabled"), "{err}");
    assert!(!err.to_string().contains("LEAKME"));
    assert!(world.secrets.calls().iter().all(|call| !matches!(
        call,
        SecretsCall::AddVersion { .. } | SecretsCall::DestroyVersion(_)
    )));
}

#[test]
fn removing_the_last_key_deletes_a_bundle_nothing_reads() {
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let plan = block_on(plan_secret_rm(
        world.ports(),
        &bundle_target("API_KEY"),
        &world.plans,
        at(T0),
    ))
    .expect("plan");
    assert!(plan.spec.deletes_bundle);
    assert!(
        plan.spec.step().contains("delete the bundle secret"),
        "{}",
        plan.spec.step()
    );
    block_on(apply_secret_rm(
        world.ports(),
        &world.plans,
        &plan.stored.id,
        None,
        at(T0 + 60),
    ))
    .expect("apply");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    assert!(
        block_on(world.secrets.get_secret(&bundle))
            .expect("read")
            .is_none()
    );
}

/// Another `set` of the same name stores version 3 while this one (version 2) cleans up;
/// `destroys_ours` also runs the other command's cleanup of version 2.
fn separate_set_overtaken(destroys_ours: bool) -> (World, SecretError) {
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &target("API_KEY", None),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let secret = zcd_core::reconcile::app_secrets::app_secret(&project_id(), "todo", "API_KEY");
    world.secrets.before_next_destroy(move |secrets| {
        secrets.push_version(&secret, SecretValue::new("other"));
        if destroys_ours {
            secrets.set_state(
                &SecretVersionName {
                    secret: secret.clone(),
                    version: "2".into(),
                },
                SecretVersionState::Destroyed,
            );
        }
    });
    let err = block_on(store_secret_value(
        world.ports(),
        &target("API_KEY", None),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect_err("overtaken");
    (world, err)
}

#[test]
fn a_separate_set_overtaken_by_another_set_does_not_claim_its_value_is_stored() {
    for destroys_ours in [true, false] {
        let (_, err) = separate_set_overtaken(destroys_ours);
        let text = err.to_string();
        assert!(
            matches!(
                err,
                SecretError::Superseded { ref version, ref newer, destroyed, .. }
                    if version == "2" && newer == "3" && destroyed == destroys_ours
            ),
            "{text}"
        );
        assert!(
            text.contains("the other value is the current one"),
            "{text}"
        );
        assert!(text.contains("Run the command again"), "{text}");
        assert!(
            !text.contains(VALUE) && !text.contains(OTHER_VALUE),
            "{text}"
        );
    }
}

#[test]
fn a_newer_bundle_version_after_this_set_is_not_an_overtake() {
    // In bundle mode the later writer sees this version and backs out itself.
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    world.secrets.before_next_destroy(move |secrets| {
        secrets.push_version(&bundle, SecretValue::new(r#"{"API_KEY":"x"}"#));
    });
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("this set holds every key it read");
}

#[test]
fn a_concurrent_bundle_change_fails_and_destroys_nothing() {
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    // Another `set` stores its bundle between this one's read and its own write.
    let other = bundle.clone();
    world.secrets.before_next_add_version(move |secrets| {
        secrets.push_version(&other, SecretValue::new(r#"{"API_KEY":"x","OTHER":"y"}"#));
    });
    let err = block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect_err("concurrent");
    assert!(matches!(err, SecretError::Concurrent { .. }), "{err}");
    assert!(err.to_string().contains("Run the command again"), "{err}");
    // Its own version 3 is destroyed at once; version 2 holds every key recorded for version 1,
    // so the rerun builds on it.
    assert_eq!(bundle_versions(&world), ["1", "2"]);
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("rerun");
    assert_eq!(
        bundle_json(&world),
        serde_json::json!({"API_KEY": "x", "OTHER": "y", "STRIPE_KEY": OTHER_VALUE})
    );
}

/// A bundle whose keys zcd recorded for version 1 (`API_KEY,OTHER`), with an unrecorded newer
/// version 2 holding `payload`.
fn bundle_with_unrecorded_newest(payload: &str) -> World {
    use zcd_core::reconcile::app_secrets::{ANNOTATION_KEYS, ANNOTATION_KEYS_VERSION};
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    world
        .secrets
        .annotate(&bundle, ANNOTATION_KEYS, "API_KEY,OTHER");
    world
        .secrets
        .annotate(&bundle, ANNOTATION_KEYS_VERSION, "1");
    world
        .secrets
        .push_version(&bundle, SecretValue::new(payload.to_owned()));
    world
}

#[test]
fn an_unrecorded_newest_version_with_every_recorded_key_is_built_on() {
    // A command that stopped between storing version 2 and recording its keys.
    let world = bundle_with_unrecorded_newest(r#"{"API_KEY":"a","OTHER":"b","NEW":"c"}"#);
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("only additions");
    assert_eq!(
        bundle_json(&world),
        serde_json::json!({"API_KEY": "a", "OTHER": "b", "NEW": "c", "STRIPE_KEY": OTHER_VALUE})
    );
}

#[test]
fn an_unrecorded_newest_version_missing_a_recorded_key_is_refused() {
    // Another writer's OTHER was recorded; the unrecorded newest version lacks it.
    let world = bundle_with_unrecorded_newest(r#"{"API_KEY":"a","STRIPE_KEY":"s"}"#);
    world.secrets.clear_calls();
    let err = block_on(store_secret_value(
        world.ports(),
        &bundle_target("THIRD"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect_err("OTHER would be lost");
    assert!(err.to_string().contains("OTHER"), "{err}");
    assert!(!err.to_string().contains("LEAKME"));
    assert!(world.secrets.calls().iter().all(|call| !matches!(
        call,
        SecretsCall::AddVersion { .. } | SecretsCall::DestroyVersion(_)
    )));
}

#[test]
fn a_rerun_after_a_concurrent_change_keeps_the_other_key() {
    use zcd_core::reconcile::app_secrets::{ANNOTATION_KEYS, ANNOTATION_KEYS_VERSION};
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    // B finishes a whole `set OTHER` between A's read and A's write: version 2, recorded, and
    // version 1 destroyed.
    let other = bundle.clone();
    world.secrets.before_next_add_version(move |secrets| {
        secrets.push_version(
            &other,
            SecretValue::new(format!(r#"{{"API_KEY":"{VALUE}","OTHER":"b"}}"#)),
        );
        secrets.annotate(&other, ANNOTATION_KEYS, "API_KEY,OTHER");
        secrets.annotate(&other, ANNOTATION_KEYS_VERSION, "2");
        secrets.set_state(
            &SecretVersionName {
                secret: other.clone(),
                version: "1".into(),
            },
            SecretVersionState::Destroyed,
        );
    });
    let err = block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect_err("concurrent");
    assert!(matches!(err, SecretError::Concurrent { .. }), "{err}");
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("STRIPE_KEY"),
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("rerun");
    assert_eq!(
        bundle_json(&world),
        serde_json::json!({"API_KEY": VALUE, "OTHER": "b", "STRIPE_KEY": OTHER_VALUE})
    );
}

#[test]
fn a_bundle_whose_versions_are_all_destroyed_takes_a_new_value() {
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    world.secrets.set_state(
        &SecretVersionName {
            secret: bundle,
            version: "1".into(),
        },
        SecretVersionState::Destroyed,
    );
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        true,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("not a concurrent change");
}

#[test]
fn an_empty_bundle_left_by_rm_goes_once_nothing_reads_it() {
    let world = World::new();
    block_on(store_secret_value(
        world.ports(),
        &bundle_target("API_KEY"),
        false,
        &SecretValue::new(VALUE),
    ))
    .expect("set");
    let bundle = zcd_core::reconcile::app_secrets::bundle_secret(&project_id(), "todo");
    world.deploy_service(vec![EnvVar {
        name: "ZCD_SECRETS".into(),
        value: EnvValue::Secret {
            secret: bundle.clone(),
            version: "1".into(),
        },
    }]);
    let rm = |at_s: u64| {
        let plan = block_on(plan_secret_rm(
            world.ports(),
            &bundle_target("API_KEY"),
            &world.plans,
            at(at_s),
        ))?;
        block_on(apply_secret_rm(
            world.ports(),
            &world.plans,
            &plan.stored.id,
            None,
            at(at_s + 1),
        ))
    };
    // The service reads version 1: the key goes, an empty bundle stays.
    let applied = rm(T0).expect("rm");
    assert!(!applied.spec.deletes_bundle);
    // While the service still reads it, the empty bundle is not deleted.
    let err = rm(T0 + 10).expect_err("still read");
    assert!(matches!(err, SecretError::StillAttached { .. }), "{err}");
    // Deployed without the bundle: the empty bundle goes.
    world.deploy_service(Vec::new());
    let applied = rm(T0 + 20).expect("delete");
    assert!(applied.spec.deletes_bundle);
    assert!(
        block_on(world.secrets.get_secret(&bundle))
            .expect("read")
            .is_none()
    );
}

#[test]
fn cost_texts_say_what_this_set_adds() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.secrets.set_state(
        &SecretVersionName {
            secret: app_secret(&project_id(), "todo", "API_KEY"),
            version: "1".into(),
        },
        SecretVersionState::Destroyed,
    );
    let check = block_on(check_set(world.ports(), &target, true)).expect("check");
    assert_eq!(check.adds(), 1);
    assert!(
        !check.cost_note().contains("keeps one"),
        "{}",
        check.cost_note()
    );
    // A rotation refused at the limit does not call itself a new secret.
    world.deploy_service(vec![pinned("API_KEY", "2")]);
    world.set(&target, OTHER_VALUE).expect("v2");
    for index in 0..5 {
        world.secrets.insert_secret(
            &zcd_core::ports::SecretName {
                project: project_id(),
                secret: format!("other-{index}"),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("x")),
        );
    }
    let err = block_on(check_set(world.ports(), &target, false)).expect_err("7 > 6");
    assert!(!err.to_string().contains("new secret"), "{err}");
    assert!(err.to_string().contains("until `zcd deploy`"), "{err}");
}

#[test]
fn a_service_reading_latest_still_uses_the_secret() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![pinned("API_KEY", "latest")]);
    let err = block_on(plan_secret_rm(world.ports(), &target, &world.plans, at(T0)))
        .expect_err("read as latest");
    assert!(matches!(err, SecretError::StillAttached { .. }), "{err}");
    // A new value moves `latest` itself: version 1 is not kept, and the write adds nothing.
    let check = block_on(check_set(world.ports(), &target, false)).expect("check");
    assert!(check.kept_for_live().is_empty(), "{check:?}");
    assert_eq!(check.adds(), 0);
    for index in 0..5 {
        world.secrets.insert_secret(
            &zcd_core::ports::SecretName {
                project: project_id(),
                secret: format!("other-{index}"),
            },
            Default::default(),
            Default::default(),
            Some(SecretValue::new("x")),
        );
    }
    let done = block_on(store_secret_value(
        world.ports(),
        &target,
        false,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("no flag needed at 6 of 6");
    assert_eq!(done.destroyed, ["1"]);
    assert!(done.kept_for_live.is_empty());
    assert_eq!(world.live_versions("API_KEY"), ["2"]);
    // The new newest enabled version is what the service reads now.
    let err = block_on(plan_secret_rm(
        world.ports(),
        &target,
        &world.plans,
        at(T0 + 5),
    ))
    .expect_err("still read as latest");
    assert!(matches!(err, SecretError::StillAttached { .. }), "{err}");
}

#[test]
fn a_reference_by_project_number_destroys_nothing_of_that_secret() {
    let world = World::new();
    let target = target("API_KEY", None);
    world.set(&target, VALUE).expect("v1");
    world.deploy_service(vec![EnvVar {
        name: "API_KEY".into(),
        value: EnvValue::SecretByProjectNumber {
            project_number: "123456789012".into(),
            secret: "zcd-todo-API_KEY".into(),
            version: "1".into(),
        },
    }]);
    let check = block_on(check_set(world.ports(), &target, true)).expect("check");
    assert!(check.by_project_number, "{check:?}");
    assert!(
        check
            .steps(&project_id(), "todo")
            .iter()
            .any(|step| step.contains("project number")),
        "{:?}",
        check.steps(&project_id(), "todo")
    );
    let done = block_on(store_secret_value(
        world.ports(),
        &target,
        true,
        &SecretValue::new(OTHER_VALUE),
    ))
    .expect("set");
    assert!(done.destroyed.is_empty());
    assert_eq!(world.live_versions("API_KEY"), ["1", "2"]);
    let notes = block_on(destroy_superseded(
        &world.secrets,
        &*world.run,
        &project_id(),
        "todo",
        &[pinned("API_KEY", "2")],
    ));
    assert!(
        notes.iter().any(|note| note.contains("project number")),
        "{notes:?}"
    );
    assert_eq!(world.live_versions("API_KEY"), ["1", "2"]);
    let err = block_on(plan_secret_rm(world.ports(), &target, &world.plans, at(T0)))
        .expect_err("may be read");
    assert!(matches!(err, SecretError::StillAttached { .. }), "{err}");
}
