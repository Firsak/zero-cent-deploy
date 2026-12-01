//! The Neon API key in Secret Manager (`zcd neon login --store secret-manager`) on in-memory
//! fakes: one enabled version, no IAM binding, zcd's label, and the lookup across zcd projects.

use async_trait::async_trait;
use zcd_core::ports::{
    Annotations, IamBinding, IamPolicy, Labels, PortError, Principal, Project, ProjectId,
    ProjectNumber, ProjectState, Secret, SecretName, SecretValue, SecretVersion, SecretVersionName,
    SecretVersionState, SecretsApi,
};
use zcd_core::reconcile::neon_key::{
    NEON_KEY_SECRET, NeonKeyError, check_key_project, find_neon_key, neon_key_candidates,
    neon_key_labels, neon_key_secret, neon_key_versions, read_neon_key, store_neon_key,
};
use zcd_testkit::{FakeProjects, FakeSecrets, ProjectsCall, SecretsCall, block_on};

const KEY: &str = "napi_LEAKME_first_0123456789";
const SECOND: &str = "napi_LEAKME_second_0123456789";

fn project(id: &str) -> ProjectId {
    ProjectId::parse(id).expect("project")
}

fn home() -> ProjectId {
    project("zcd-home-4f2a1c")
}

fn zcd_project(id: &str, number: u64, state: ProjectState) -> Project {
    Project {
        id: project(id),
        number: ProjectNumber(number),
        display_name: id.into(),
        labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
        state,
        parent: None,
        etag: None,
    }
}

fn value(text: &str) -> SecretValue {
    SecretValue::new(text)
}

fn writes(secrets: &FakeSecrets) -> Vec<SecretsCall> {
    secrets
        .calls()
        .into_iter()
        .filter(|call| {
            matches!(
                call,
                SecretsCall::CreateSecret { .. }
                    | SecretsCall::AddVersion { .. }
                    | SecretsCall::DestroyVersion(_)
                    | SecretsCall::SetSecretPolicy { .. }
                    | SecretsCall::GrantAccessor { .. }
            )
        })
        .collect()
}

#[test]
fn the_key_is_the_newest_and_only_version_of_a_secret_without_bindings() {
    let secrets = FakeSecrets::new();
    let stored = block_on(store_neon_key(&secrets, &home(), &value(KEY))).expect("stored");
    let name = neon_key_secret(&home());
    assert_eq!(name.secret, NEON_KEY_SECRET);
    assert!(stored.created);
    assert_eq!(stored.destroyed, 0);
    assert_eq!(stored.version.version, "1");
    assert_eq!(
        secrets
            .payload(&stored.version)
            .map(|v| v.expose().to_vec()),
        Some(KEY.as_bytes().to_vec())
    );
    // zcd's label, no `zcd-project` (no app's `zcd down` deletes it), and no binding at all.
    assert!(secrets.calls().contains(&SecretsCall::CreateSecret {
        name: name.clone(),
        labels: neon_key_labels(),
    }));
    assert!(!neon_key_labels().contains_key("zcd-project"));
    assert!(secrets.policy(&name).expect("policy").bindings.is_empty());
    assert!(
        !format!("{:?}", secrets.calls()).contains("LEAKME"),
        "the key never shows in a call's debug form"
    );

    // A second login adds the new key, then destroys the older version.
    let stored = block_on(store_neon_key(&secrets, &home(), &value(SECOND))).expect("again");
    assert!(!stored.created);
    assert_eq!(stored.destroyed, 1);
    assert_eq!(stored.version.version, "2");
    let versions = block_on(secrets.list_versions(&name)).expect("versions");
    let enabled: Vec<&str> = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Enabled)
        .map(|v| v.name.version.as_str())
        .collect();
    assert_eq!(enabled, ["2"]);
    assert_eq!(
        block_on(neon_key_versions(&secrets, &home())).expect("count"),
        1
    );
    assert_eq!(
        block_on(read_neon_key(&secrets, &home()))
            .expect("read")
            .map(|v| v.expose().to_vec()),
        Some(SECOND.as_bytes().to_vec())
    );
}

#[test]
fn a_secret_that_is_not_zcds_or_has_a_binding_is_refused_before_anything_is_written() {
    // Not labelled as zcd's.
    let secrets = FakeSecrets::new();
    let name = neon_key_secret(&home());
    secrets.insert_secret(
        &name,
        Labels::new(),
        Default::default(),
        Some(value("other")),
    );
    let err = block_on(store_neon_key(&secrets, &home(), &value(KEY))).expect_err("refused");
    assert!(matches!(err, NeonKeyError::Refused(_)), "{err}");
    assert!(err.to_string().contains("not zcd's Neon API key"), "{err}");
    assert!(writes(&secrets).is_empty(), "{:?}", secrets.calls());
    // It is not read either.
    assert!(block_on(read_neon_key(&secrets, &home())).is_err());

    // zcd's, but someone granted access to it.
    let secrets = FakeSecrets::new();
    secrets.insert_secret(
        &name,
        neon_key_labels(),
        Default::default(),
        Some(value(KEY)),
    );
    let reader = Principal("user:someone@example.com".into());
    secrets.add_foreign_binding(
        &name,
        IamBinding {
            role: "roles/secretmanager.secretAccessor".into(),
            members: vec![reader.clone()],
            condition: None,
        },
    );
    let err = block_on(store_neon_key(&secrets, &home(), &value(SECOND))).expect_err("refused");
    let text = err.to_string();
    assert!(text.contains(&reader.0), "{text}");
    assert!(text.contains("without IAM bindings"), "{text}");
    assert!(!text.contains("LEAKME"), "{text}");
    assert!(writes(&secrets).is_empty(), "{:?}", secrets.calls());
}

#[test]
fn the_newest_enabled_version_is_read_and_a_missing_secret_is_no_key() {
    let secrets = FakeSecrets::new();
    assert_eq!(
        block_on(read_neon_key(&secrets, &home())).expect("read"),
        None
    );
    assert_eq!(
        block_on(neon_key_versions(&secrets, &home())).expect("count"),
        0
    );
    // Secret Manager off in the project: no key there either.
    secrets.fail_next(
        |call| matches!(call, SecretsCall::GetSecret(_)),
        PortError::ServiceDisabled {
            service: "secretmanager.googleapis.com".into(),
            project: home().to_string(),
        },
    );
    assert_eq!(
        block_on(read_neon_key(&secrets, &home())).expect("read"),
        None
    );
    // Version 2 destroyed by hand: `latest` would name it, zcd reads version 1.
    let name = neon_key_secret(&home());
    secrets.insert_secret(
        &name,
        neon_key_labels(),
        Default::default(),
        Some(value(KEY)),
    );
    block_on(secrets.add_version(&name, &value(SECOND))).expect("added");
    block_on(secrets.destroy_version(&SecretVersionName {
        secret: name.clone(),
        version: "2".into(),
    }))
    .expect("destroyed");
    assert_eq!(
        block_on(read_neon_key(&secrets, &home()))
            .expect("read")
            .map(|v| v.expose().to_vec()),
        Some(KEY.as_bytes().to_vec())
    );
}

#[test]
fn the_lookup_tries_the_commands_project_first_then_every_zcd_project() {
    let projects = FakeProjects::new()
        .with_project(zcd_project("zcd-b-222222", 2, ProjectState::Active))
        .with_project(zcd_project("zcd-a-111111", 1, ProjectState::Active))
        .with_project(zcd_project(
            "zcd-gone-333333",
            3,
            ProjectState::DeleteRequested,
        ))
        .with_project(zcd_project("zcd-home-4f2a1c", 4, ProjectState::Active));
    assert_eq!(
        block_on(neon_key_candidates(&projects, None)).projects,
        [
            project("zcd-a-111111"),
            project("zcd-b-222222"),
            project("zcd-home-4f2a1c")
        ]
    );
    assert_eq!(
        block_on(neon_key_candidates(&projects, Some(&home()))).projects,
        [home(), project("zcd-a-111111"), project("zcd-b-222222")]
    );

    // Keys in two projects: the first candidate's is used, the other one named.
    let secrets = FakeSecrets::new();
    for (id, key) in [("zcd-b-222222", SECOND), ("zcd-home-4f2a1c", KEY)] {
        secrets.insert_secret(
            &neon_key_secret(&project(id)),
            neon_key_labels(),
            Default::default(),
            Some(value(key)),
        );
    }
    let ids = block_on(neon_key_candidates(&projects, Some(&home()))).projects;
    let candidates: Vec<(ProjectId, &dyn SecretsApi)> = ids
        .iter()
        .map(|id| (id.clone(), &secrets as &dyn SecretsApi))
        .collect();
    let found = block_on(find_neon_key(&candidates))
        .expect("found")
        .expect("a key");
    assert_eq!(found.project, home());
    assert_eq!(found.key.expose(), KEY.as_bytes());
    assert_eq!(found.others, [project("zcd-b-222222")]);
    // Only one payload is read.
    let accessed = secrets
        .calls()
        .iter()
        .filter(|call| matches!(call, SecretsCall::AccessVersion(_)))
        .count();
    assert_eq!(accessed, 1);

    // Without the command's project, the first zcd project by ID that holds one.
    let ids = block_on(neon_key_candidates(&projects, None)).projects;
    let candidates: Vec<(ProjectId, &dyn SecretsApi)> = ids
        .iter()
        .map(|id| (id.clone(), &secrets as &dyn SecretsApi))
        .collect();
    let found = block_on(find_neon_key(&candidates))
        .expect("found")
        .expect("a key");
    assert_eq!(found.project, project("zcd-b-222222"));
    assert_eq!(found.others, [home()]);
}

#[test]
fn a_failed_read_counts_only_when_no_project_holds_a_key() {
    let a = project("zcd-a-111111");
    let secrets = FakeSecrets::new();
    let candidates: Vec<(ProjectId, &dyn SecretsApi)> =
        vec![(a.clone(), &secrets), (home(), &secrets)];
    secrets.fail_next(
        move |call| matches!(call, SecretsCall::GetSecret(name) if name.project == a),
        PortError::PermissionDenied {
            message: "secretmanager.secrets.get".into(),
        },
    );
    let err = block_on(find_neon_key(&candidates)).expect_err("nothing found, one read failed");
    assert!(
        matches!(&err, NeonKeyError::NotSearched { project: Some(p), .. } if p.as_str() == "zcd-a-111111"),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("secretmanager.secrets.get"),
        "{err}"
    );

    secrets.insert_secret(
        &SecretName {
            project: home(),
            secret: NEON_KEY_SECRET.into(),
        },
        neon_key_labels(),
        Default::default(),
        Some(value(KEY)),
    );
    let a = project("zcd-a-111111");
    secrets.fail_next(
        move |call| matches!(call, SecretsCall::GetSecret(name) if name.project == a),
        PortError::PermissionDenied {
            message: "secretmanager.secrets.get".into(),
        },
    );
    let found = block_on(find_neon_key(&candidates))
        .expect("found")
        .expect("a key");
    assert_eq!(found.project, home());
    assert!(block_on(find_neon_key(&[])).expect("none").is_none());
}

/// [`FakeSecrets`] where another `zcd neon login` adds its key between this login's new version
/// and its listing of the versions.
struct RacingLogin {
    inner: FakeSecrets,
    raced: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl SecretsApi for RacingLogin {
    async fn get_secret(&self, name: &SecretName) -> Result<Option<Secret>, PortError> {
        self.inner.get_secret(name).await
    }
    async fn create_secret(&self, name: &SecretName, labels: &Labels) -> Result<Secret, PortError> {
        self.inner.create_secret(name, labels).await
    }
    async fn add_version(
        &self,
        name: &SecretName,
        value: &SecretValue,
    ) -> Result<SecretVersionName, PortError> {
        self.inner.add_version(name, value).await
    }
    async fn list_versions(&self, name: &SecretName) -> Result<Vec<SecretVersion>, PortError> {
        if !self.raced.swap(true, std::sync::atomic::Ordering::SeqCst) {
            self.inner.add_version(name, &value(SECOND)).await?;
        }
        self.inner.list_versions(name).await
    }
    async fn access_version(&self, version: &SecretVersionName) -> Result<SecretValue, PortError> {
        self.inner.access_version(version).await
    }
    async fn destroy_version(&self, version: &SecretVersionName) -> Result<(), PortError> {
        self.inner.destroy_version(version).await
    }
    async fn delete_secret(&self, name: &SecretName) -> Result<(), PortError> {
        self.inner.delete_secret(name).await
    }
    async fn grant_accessor(&self, name: &SecretName, member: &Principal) -> Result<(), PortError> {
        self.inner.grant_accessor(name, member).await
    }
    async fn list_secrets(&self, project: &ProjectId) -> Result<Vec<Secret>, PortError> {
        self.inner.list_secrets(project).await
    }
    async fn get_secret_policy(&self, name: &SecretName) -> Result<IamPolicy, PortError> {
        self.inner.get_secret_policy(name).await
    }
    async fn set_secret_policy(
        &self,
        name: &SecretName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.inner.set_secret_policy(name, policy).await
    }
    async fn set_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError> {
        self.inner.set_annotations(name, annotations).await
    }
    async fn merge_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError> {
        self.inner.merge_annotations(name, annotations).await
    }
}

#[test]
fn a_login_destroys_only_older_versions_never_one_added_meanwhile() {
    let secrets = RacingLogin {
        inner: FakeSecrets::new(),
        raced: Default::default(),
    };
    let name = neon_key_secret(&home());
    secrets.inner.insert_secret(
        &name,
        neon_key_labels(),
        Default::default(),
        Some(value("napi_LEAKME_old_0123456789")),
    );
    let stored = block_on(store_neon_key(&secrets, &home(), &value(KEY))).expect("stored");
    assert_eq!(stored.version.version, "2");
    assert_eq!(stored.destroyed, 1, "only version 1");
    let versions = block_on(secrets.inner.list_versions(&name)).expect("versions");
    let states: Vec<(&str, SecretVersionState)> = versions
        .iter()
        .map(|v| (v.name.version.as_str(), v.state))
        .collect();
    assert_eq!(
        states,
        [
            ("1", SecretVersionState::Destroyed),
            ("2", SecretVersionState::Enabled),
            ("3", SecretVersionState::Enabled),
        ],
        "the other login's newer key stays"
    );
}

#[test]
fn a_key_stored_but_older_versions_kept_says_it_was_stored() {
    for failing in ["list", "destroy"] {
        let secrets = FakeSecrets::new();
        let name = neon_key_secret(&home());
        secrets.insert_secret(
            &name,
            neon_key_labels(),
            Default::default(),
            Some(value("napi_LEAKME_old_0123456789")),
        );
        let error = PortError::Unavailable {
            message: "503 backend error".into(),
        };
        if failing == "list" {
            secrets.fail_next(|call| matches!(call, SecretsCall::ListVersions(_)), error);
        } else {
            secrets.fail_next(|call| matches!(call, SecretsCall::DestroyVersion(_)), error);
        }
        let err = block_on(store_neon_key(&secrets, &home(), &value(KEY))).expect_err("kept");
        let NeonKeyError::OlderVersionsKept { version, .. } = &err else {
            panic!("{failing}: {err:?}");
        };
        assert_eq!(version.version, "2");
        let text = err.to_string();
        assert!(
            text.starts_with(&format!(
                "stored the key as version 2 of the secret {NEON_KEY_SECRET} in {}",
                home()
            )),
            "{text}"
        );
        assert!(text.contains("503 backend error"), "{text}");
        assert!(!text.contains("LEAKME"), "{text}");
        // The new key is the one zcd reads.
        assert_eq!(
            block_on(read_neon_key(&secrets, &home()))
                .expect("read")
                .map(|v| v.expose().to_vec()),
            Some(KEY.as_bytes().to_vec())
        );
    }
}

#[test]
fn the_key_goes_only_into_an_active_zcd_project() {
    let mut foreign = zcd_project("someones-app-123456", 9, ProjectState::Active);
    foreign.labels = Labels::new();
    let projects = FakeProjects::new()
        .with_project(zcd_project("zcd-home-4f2a1c", 4, ProjectState::Active))
        .with_project(zcd_project(
            "zcd-gone-333333",
            3,
            ProjectState::DeleteRequested,
        ))
        .with_project(foreign);
    block_on(check_key_project(&projects, &home())).expect("a zcd project");
    for (id, why) in [
        ("someones-app-123456", "is not a zcd project"),
        ("zcd-gone-333333", "is not active"),
        ("zcd-missing-000000", "does not exist"),
    ] {
        let err = block_on(check_key_project(&projects, &project(id))).expect_err(id);
        assert!(matches!(err, NeonKeyError::Refused(_)), "{err:?}");
        assert!(err.to_string().contains(why), "{err}");
    }
}

#[test]
fn a_failed_project_search_still_looks_in_the_commands_project() {
    let projects = FakeProjects::new();
    projects.fail_next(
        |call| matches!(call, ProjectsCall::SearchByLabel { .. }),
        PortError::Unavailable {
            message: "search down".into(),
        },
    );
    let candidates = block_on(neon_key_candidates(&projects, Some(&home())));
    assert_eq!(candidates.projects, [home()]);
    assert!(candidates.search_failed.is_some());

    // Without a project of its own, nothing to look at.
    projects.fail_next(
        |call| matches!(call, ProjectsCall::SearchByLabel { .. }),
        PortError::Unavailable {
            message: "search down".into(),
        },
    );
    let candidates = block_on(neon_key_candidates(&projects, None));
    assert!(candidates.projects.is_empty());
    assert!(candidates.search_failed.is_some());
}
