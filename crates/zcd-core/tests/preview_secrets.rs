//! Preview password in Secret Manager: the first rotation creates the
//! secret, every rotation destroys all older versions, only the runtime SA may read it.

use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    PortError, Principal, ProjectId, SecretValue, SecretVersionName, SecretVersionState, SecretsApi,
};
use zcd_core::preview::{
    PREVIEW_USER, PreviewError, PreviewSpec, has_password, htpasswd_line, revoke_accessor,
    rotate_password,
};
use zcd_testkit::{FakeSecrets, SecretsCall, block_on};

fn spec() -> PreviewSpec {
    let manifest = Manifest::from_toml_str(
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n[run]\nport = 80\n\
         [preview]\nbranch = \"main\"\n",
    )
    .expect("manifest");
    PreviewSpec::from_manifest(
        &manifest,
        &ProjectId::parse("zcd-home-4f2a1c").expect("project"),
        "europe-west1",
    )
    .expect("spec")
    .expect("preview")
}

fn runtime() -> Principal {
    Principal("serviceAccount:zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com".into())
}

fn line(password: &str, salt: &str) -> SecretValue {
    SecretValue::new(htpasswd_line(PREVIEW_USER, password, salt).expect("line"))
}

fn version(spec: &PreviewSpec, number: u32) -> SecretVersionName {
    SecretVersionName {
        secret: spec.secret.clone(),
        version: number.to_string(),
    }
}

#[test]
fn rotation_destroys_every_older_version() {
    let secrets = FakeSecrets::new();
    let spec = spec();
    assert_eq!(block_on(has_password(&secrets, &spec)), Ok(false));

    let first = block_on(rotate_password(
        &secrets,
        &spec,
        &line("first password 1", "saltAAAA"),
        &runtime(),
    ))
    .expect("first rotation");
    assert!(first.created_secret);
    assert_eq!(first.new_version, version(&spec, 1));
    assert!(first.destroyed.is_empty());
    assert_eq!(block_on(has_password(&secrets, &spec)), Ok(true));
    let secret = block_on(secrets.get_secret(&spec.secret))
        .expect("read")
        .expect("created");
    assert_eq!(
        secret.labels.get("zcd-project").map(String::as_str),
        Some("blog")
    );
    assert_eq!(secrets.accessors(&spec.secret), vec![runtime()]);

    // Two more rotations; the second also cleans up a version a failed run left behind.
    block_on(secrets.add_version(&spec.secret, &line("stray version 12", "saltBBBB")))
        .expect("stray version 2");
    let second = block_on(rotate_password(
        &secrets,
        &spec,
        &line("second password", "saltCCCC"),
        &runtime(),
    ))
    .expect("second rotation");
    assert!(!second.created_secret);
    assert_eq!(second.new_version, version(&spec, 3));
    assert_eq!(second.destroyed, vec![version(&spec, 1), version(&spec, 2)]);

    let third = block_on(rotate_password(
        &secrets,
        &spec,
        &line("third password!", "saltDDDD"),
        &runtime(),
    ))
    .expect("third rotation");
    assert_eq!(
        third.destroyed,
        vec![version(&spec, 3)],
        "destroyed ones stay destroyed"
    );

    let states: Vec<(String, SecretVersionState)> = block_on(secrets.list_versions(&spec.secret))
        .expect("versions")
        .into_iter()
        .map(|v| (v.name.version, v.state))
        .collect();
    assert_eq!(
        states,
        vec![
            ("1".into(), SecretVersionState::Destroyed),
            ("2".into(), SecretVersionState::Destroyed),
            ("3".into(), SecretVersionState::Destroyed),
            ("4".into(), SecretVersionState::Enabled),
        ]
    );
    // Only the newest line remains readable, and it holds a hash, not the password.
    let payload = secrets.payload(&version(&spec, 4)).expect("payload");
    let text = String::from_utf8(payload.expose().to_vec()).expect("utf-8");
    assert!(text.starts_with("preview:$5$saltDDDD$"));
    assert!(!text.contains("third password"));
    assert!(secrets.payload(&version(&spec, 3)).is_none());
    // The value never shows in debug output (call records).
    let calls = format!("{:?}", secrets.calls());
    assert!(!calls.contains("$5$"), "{calls}");
}

#[test]
fn a_failed_destroy_is_finished_by_the_next_rotation() {
    let secrets = FakeSecrets::new();
    let spec = spec();
    block_on(rotate_password(
        &secrets,
        &spec,
        &line("first password 1", "saltAAAA"),
        &runtime(),
    ))
    .expect("first");
    secrets.fail_next(
        |call| matches!(call, SecretsCall::DestroyVersion(_)),
        PortError::Unavailable {
            message: "try again".into(),
        },
    );
    let err = block_on(rotate_password(
        &secrets,
        &spec,
        &line("second password", "saltBBBB"),
        &runtime(),
    ))
    .expect_err("destroy failed");
    assert!(matches!(
        err,
        PreviewError::Port(PortError::Unavailable { .. })
    ));
    // The new version is in place; the old one is still enabled until the next run.
    let enabled = |secrets: &FakeSecrets| {
        block_on(secrets.list_versions(&spec.secret))
            .expect("versions")
            .into_iter()
            .filter(|v| v.state == SecretVersionState::Enabled)
            .count()
    };
    assert_eq!(enabled(&secrets), 2);
    let third = block_on(rotate_password(
        &secrets,
        &spec,
        &line("third password!", "saltCCCC"),
        &runtime(),
    ))
    .expect("third");
    assert_eq!(third.destroyed, vec![version(&spec, 1), version(&spec, 2)]);
    assert_eq!(enabled(&secrets), 1);
}

#[test]
fn revoking_a_reader_removes_only_that_member_and_survives_a_concurrent_change() {
    let secrets = FakeSecrets::new();
    let spec = spec();
    let old = Principal("serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
    // A secret nobody made yet has no reader to remove.
    assert!(!block_on(revoke_accessor(&secrets, &spec, &old)).expect("no secret"));
    block_on(rotate_password(
        &secrets,
        &spec,
        &line("first password", "saltAAAA"),
        &runtime(),
    ))
    .expect("rotation");
    block_on(secrets.grant_accessor(&spec.secret, &old)).expect("old reader");
    // The first write meets a concurrent change: read again and write again.
    secrets.fail_next(
        |call| matches!(call, SecretsCall::SetSecretPolicy { .. }),
        PortError::Conflict {
            resource: "policy".into(),
        },
    );
    assert!(block_on(revoke_accessor(&secrets, &spec, &old)).expect("revoked"));
    assert_eq!(secrets.accessors(&spec.secret), [runtime()]);
    // Nothing left to remove: no write.
    secrets.clear_calls();
    assert!(!block_on(revoke_accessor(&secrets, &spec, &old)).expect("idempotent"));
    assert!(
        !secrets
            .calls()
            .iter()
            .any(|call| matches!(call, SecretsCall::SetSecretPolicy { .. }))
    );
}
