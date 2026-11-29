//! `zcd ci --set-github-token` on fakes: the token is checked with GitHub before anything is
//! written, stored as the only live version of the app's token secret with the annotations the
//! dispatch service reads, and never appears in an error.

use zcd_core::ports::{
    DispatchTokenCheck, PortError, ProjectId, SecretName, SecretValue, SecretVersionName,
    SecretsApi, WorkflowPresence,
};
use zcd_core::reconcile::schedule::{
    self, TokenError, TokenPorts, TokenRequest, check_token_text, store_github_token,
};
use zcd_testkit::{FakeGitHub, FakeSecrets, GitHubCall, SecretsCall, block_on};

const TOKEN: &str = "github_pat_11AAAAAAA0123456789_abcdefghijklmnopqrstuvwxyz";

fn project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project")
}

fn request() -> TokenRequest {
    TokenRequest {
        project: project(),
        app: "blog".into(),
        slug: "Firsak/blog".into(),
        branch: "production".into(),
    }
}

fn secret() -> SecretName {
    schedule::token_secret(&project(), "blog")
}

fn store(
    secrets: &FakeSecrets,
    github: &FakeGitHub,
    token: &str,
) -> Result<schedule::TokenStored, TokenError> {
    let value = check_token_text(token.as_bytes()).expect("token text");
    block_on(store_github_token(
        TokenPorts { secrets, github },
        &request(),
        &value,
    ))
}

fn writes(secrets: &FakeSecrets) -> usize {
    secrets
        .calls()
        .iter()
        .filter(|call| {
            !matches!(
                call,
                SecretsCall::GetSecret(_)
                    | SecretsCall::ListVersions(_)
                    | SecretsCall::GetSecretPolicy(_)
                    | SecretsCall::ListSecrets(_)
            )
        })
        .count()
}

#[test]
fn a_checked_token_becomes_the_only_live_version_with_annotations() {
    let secrets = FakeSecrets::new();
    let github = FakeGitHub::accepting("Firsak/blog");
    github.answer(Ok(DispatchTokenCheck {
        full_name: "Firsak/blog".into(),
        expires: Some("2027-02-01".into()),
        workflow: WorkflowPresence::Found,
        oauth_scopes: None,
        other_private_repositories: Some(0),
    }));

    let stored = store(&secrets, &github, &format!("  {TOKEN}\n")).expect("stored");
    assert!(stored.created);
    assert_eq!(stored.destroyed, 0);
    assert_eq!(stored.expires.as_deref(), Some("2027-02-01"));
    assert_eq!(
        github.calls(),
        vec![GitHubCall::CheckDispatchToken {
            token: SecretValue::new(TOKEN),
            slug: "Firsak/blog".into(),
            workflow: "zcd-deploy.yml".into(),
        }],
        "checked with GitHub, trimmed"
    );
    assert_eq!(
        secrets.payload(&stored.version),
        Some(SecretValue::new(TOKEN))
    );
    let mut wanted = schedule::token_annotations("Firsak/blog", "production", Some("2027-02-01"));
    wanted.insert(
        schedule::ANNOTATION_VERSION.to_owned(),
        stored.version.version.clone(),
    );
    assert_eq!(secrets.annotations(&secret()), Some(wanted));
    let labels = block_on(secrets.get_secret(&secret()))
        .expect("read")
        .expect("secret")
        .labels;
    assert_eq!(labels, schedule::token_labels("blog"));
    // The result never holds the token.
    assert!(!format!("{stored:?}").contains("github_pat"));

    // A new token replaces the old one: the old version is destroyed, not kept.
    github.answer(Ok(DispatchTokenCheck {
        full_name: "Firsak/blog".into(),
        expires: None,
        workflow: WorkflowPresence::Found,
        oauth_scopes: None,
        other_private_repositories: Some(0),
    }));
    let again = store(&secrets, &github, "github_pat_second").expect("stored");
    assert!(!again.created);
    assert_eq!(again.destroyed, 1);
    assert_eq!(secrets.payload(&stored.version), None, "destroyed");
    assert_eq!(
        secrets.payload(&again.version),
        Some(SecretValue::new("github_pat_second"))
    );
    let annotations = secrets.annotations(&secret()).expect("annotations");
    assert_eq!(
        annotations.get(schedule::ANNOTATION_EXPIRES),
        None,
        "no stale expiry"
    );
    assert_eq!(
        annotations.get(schedule::ANNOTATION_VERSION),
        Some(&again.version.version),
        "the dispatch service reads the new version"
    );
    // The annotations name the new token before the old one goes.
    let calls = secrets.calls();
    let annotated = calls
        .iter()
        .rposition(|call| matches!(call, SecretsCall::SetAnnotations { .. }))
        .expect("annotated");
    let destroyed = calls
        .iter()
        .position(|call| matches!(call, SecretsCall::DestroyVersion(_)))
        .expect("destroyed");
    assert!(annotated < destroyed, "{calls:?}");
}

#[test]
fn a_failed_annotation_write_keeps_the_old_token_and_repository_together() {
    let secrets = FakeSecrets::new();
    let github = FakeGitHub::accepting("Firsak/blog");
    let first = store(&secrets, &github, TOKEN).expect("stored");
    secrets.fail_next(
        |call| matches!(call, SecretsCall::SetAnnotations { .. }),
        PortError::Unavailable {
            message: "Secret Manager is down".into(),
        },
    );
    store(&secrets, &github, "github_pat_second").expect_err("annotations failed");
    // Nothing destroyed, and the annotations still pin the first version.
    assert_eq!(
        secrets.payload(&first.version),
        Some(SecretValue::new(TOKEN))
    );
    assert_eq!(
        secrets
            .annotations(&secret())
            .expect("annotations")
            .get(schedule::ANNOTATION_VERSION),
        Some(&first.version.version)
    );
}

#[test]
fn a_secret_without_zcd_labels_is_never_written() {
    for labels in [
        zcd_core::ports::Labels::new(),
        [("zcd-project".to_owned(), "blog".to_owned())].into(),
        [
            ("zcd-project".to_owned(), "notes".to_owned()),
            ("zcd-purpose".to_owned(), "github-dispatch".to_owned()),
        ]
        .into(),
    ] {
        let secrets = FakeSecrets::new();
        secrets.insert_secret(
            &secret(),
            labels,
            Default::default(),
            Some(SecretValue::new("someone else's value")),
        );
        let github = FakeGitHub::accepting("Firsak/blog");
        let err = store(&secrets, &github, TOKEN).expect_err("refused");
        let text = err.to_string();
        assert!(text.contains("is not zcd's token secret of blog"), "{text}");
        assert_eq!(writes(&secrets), 0, "{text}");
    }
}

#[test]
fn a_missing_workflow_is_stored_and_reported() {
    let secrets = FakeSecrets::new();
    let github = FakeGitHub::accepting("Firsak/blog");
    github.answer(Ok(DispatchTokenCheck {
        full_name: "Firsak/blog".into(),
        expires: None,
        workflow: WorkflowPresence::Missing,
        oauth_scopes: None,
        other_private_repositories: Some(0),
    }));
    let stored = store(&secrets, &github, TOKEN).expect("stored");
    assert_eq!(stored.workflow, WorkflowPresence::Missing);
    assert_eq!(
        stored.version,
        SecretVersionName {
            secret: secret(),
            version: stored.version.version.clone(),
        }
    );
}

#[test]
fn refused_tokens_write_nothing_and_errors_never_show_the_token() {
    let cases: Vec<(Result<DispatchTokenCheck, PortError>, &str)> = vec![
        (
            Err(PortError::Unauthenticated {
                message: "Bad credentials".into(),
            }),
            "wrong, expired or revoked",
        ),
        (
            Err(PortError::NotFound {
                resource: "repos/Firsak/blog".into(),
            }),
            "cannot see Firsak/blog",
        ),
        (
            Err(PortError::PermissionDenied {
                message: "Resource not accessible by personal access token".into(),
            }),
            "Actions: Read and write",
        ),
        (
            Ok(DispatchTokenCheck {
                full_name: "Firsak/Blog".into(),
                expires: None,
                workflow: WorkflowPresence::Found,
                oauth_scopes: None,
                other_private_repositories: Some(0),
            }),
            "--github-repo Firsak/Blog",
        ),
    ];
    for (answer, expected) in cases {
        let secrets = FakeSecrets::new();
        let github = FakeGitHub::accepting("Firsak/blog");
        github.answer(answer);
        let err = store(&secrets, &github, TOKEN).expect_err("refused");
        let text = err.to_string();
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("github_pat"), "{text}");
        assert!(!format!("{err:?}").contains("github_pat"));
        assert_eq!(writes(&secrets), 0, "{text}");
    }
}

#[test]
fn token_text_is_one_line_of_printable_characters() {
    assert!(check_token_text(b"").is_err());
    assert!(check_token_text(b" \n").is_err());
    assert!(check_token_text(b"github_pat_a b").is_err());
    assert!(check_token_text(&[b'a'; schedule::MAX_TOKEN_LEN + 1]).is_err());
    let err = check_token_text("ghp_Sekr3t\u{e9}".as_bytes()).expect_err("not ASCII");
    assert!(!err.to_string().contains("Sekr3t"), "{err}");
    assert_eq!(
        check_token_text(b"ghp_abc\r\n").expect("token"),
        SecretValue::new("ghp_abc")
    );
}

#[test]
fn classic_and_oauth_tokens_are_refused() {
    // By prefix, before the token goes anywhere.
    for prefix in schedule::REFUSED_TOKEN_PREFIXES {
        let secrets = FakeSecrets::new();
        let github = FakeGitHub::accepting("Firsak/blog");
        let token = format!("{prefix}Sekr3tSekr3t");
        let err = store(&secrets, &github, &token).expect_err("refused");
        let text = err.to_string();
        assert!(text.contains("not a fine-grained"), "{text}");
        assert!(text.contains("Only select repositories"), "{text}");
        assert!(!text.contains("Sekr3t"), "{text}");
        assert!(github.calls().is_empty(), "{prefix}: never sent to GitHub");
        assert_eq!(writes(&secrets), 0);
    }
    // By GitHub's OAuth scopes header: a classic token from before the prefixes.
    let secrets = FakeSecrets::new();
    let github = FakeGitHub::accepting("Firsak/blog");
    github.answer(Ok(DispatchTokenCheck {
        full_name: "Firsak/blog".into(),
        expires: None,
        workflow: WorkflowPresence::Found,
        oauth_scopes: Some("repo, workflow".into()),
        other_private_repositories: Some(1),
    }));
    let legacy = "0123456789abcdef0123456789abcdef01234567";
    let err = store(&secrets, &github, legacy).expect_err("refused");
    let text = err.to_string();
    assert!(text.contains("OAuth scopes"), "{text}");
    assert!(!text.contains(legacy), "{text}");
    assert_eq!(writes(&secrets), 0);
    // A fine-grained token is never refused for the header.
    let stored = store(&secrets, &github, TOKEN).expect("fine-grained");
    assert_eq!(stored.other_private_repositories, Some(1));
}
