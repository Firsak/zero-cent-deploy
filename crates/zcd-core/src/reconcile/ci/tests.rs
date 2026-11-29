//! Unit tests of the WIF condition, the `repo_target` mapping and the CI roles. The CEL strings
//! are evaluated by a tiny interpreter of the subset zcd generates (string literals,
//! `assertion.<claim>`, `==`, `!=`, `&&`, `||`, `+`, `?:`, parentheses), so the tests check what
//! Google would decide for real GitHub claims, not only what the strings look like.

use std::collections::BTreeMap;

use super::*;
use crate::changes::ChangeSet;

// ---------------------------------------------------------------------------------------------
// A CEL subset interpreter
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Str(String),
    Ident(String),
    Op(&'static str),
}

fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '\'' {
            let end = chars[i + 1..]
                .iter()
                .position(|&d| d == '\'')
                .expect("closed string literal");
            let literal: String = chars[i + 1..i + 1 + end].iter().collect();
            assert!(!literal.contains('\\'), "zcd never writes escapes");
            tokens.push(Token::Str(literal));
            i += end + 2;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || "_.".contains(chars[i])) {
                i += 1;
            }
            tokens.push(Token::Ident(chars[start..i].iter().collect()));
        } else {
            let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
            let op = ["==", "!=", "&&", "||"]
                .into_iter()
                .find(|op| *op == two)
                .map(|op| (op, 2))
                .or_else(|| {
                    ["+", "?", ":", "(", ")"]
                        .into_iter()
                        .find(|op| op.starts_with(c))
                        .map(|op| (op, 1))
                })
                .unwrap_or_else(|| panic!("unexpected `{c}` in {text}"));
            tokens.push(Token::Op(op.0));
            i += op.1;
        }
    }
    tokens
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Str(String),
    Bool(bool),
}

/// Claims of a GitHub OIDC token.
type Claims = BTreeMap<&'static str, String>;

struct Cel<'a> {
    tokens: Vec<Token>,
    at: usize,
    claims: &'a Claims,
}

impl Cel<'_> {
    fn eval(text: &str, claims: &Claims) -> Result<Value, String> {
        let mut cel = Cel {
            tokens: tokenize(text),
            at: 0,
            claims,
        };
        let value = cel.ternary()?;
        if cel.at != cel.tokens.len() {
            return Err(format!("trailing tokens in {text}"));
        }
        Ok(value)
    }

    fn peek_op(&self, op: &str) -> bool {
        matches!(self.tokens.get(self.at), Some(Token::Op(o)) if *o == op)
    }

    fn expect_op(&mut self, op: &str) -> Result<(), String> {
        if self.peek_op(op) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected `{op}`"))
        }
    }

    fn ternary(&mut self) -> Result<Value, String> {
        let condition = self.or()?;
        if !self.peek_op("?") {
            return Ok(condition);
        }
        self.at += 1;
        let yes = self.ternary()?;
        self.expect_op(":")?;
        let no = self.ternary()?;
        match condition {
            Value::Bool(true) => Ok(yes),
            Value::Bool(false) => Ok(no),
            other => Err(format!("ternary on {other:?}")),
        }
    }

    fn or(&mut self) -> Result<Value, String> {
        let mut left = self.and()?;
        while self.peek_op("||") {
            self.at += 1;
            let right = self.and()?;
            left = Value::Bool(truth(&left)? || truth(&right)?);
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Value, String> {
        let mut left = self.eq()?;
        while self.peek_op("&&") {
            self.at += 1;
            let right = self.eq()?;
            left = Value::Bool(truth(&left)? && truth(&right)?);
        }
        Ok(left)
    }

    fn eq(&mut self) -> Result<Value, String> {
        let left = self.add()?;
        for (op, equal) in [("==", true), ("!=", false)] {
            if self.peek_op(op) {
                self.at += 1;
                let right = self.add()?;
                return Ok(Value::Bool((left == right) == equal));
            }
        }
        Ok(left)
    }

    fn add(&mut self) -> Result<Value, String> {
        let mut left = self.primary()?;
        while self.peek_op("+") {
            self.at += 1;
            let right = self.primary()?;
            left = match (left, right) {
                (Value::Str(a), Value::Str(b)) => Value::Str(a + &b),
                (a, b) => return Err(format!("{a:?} + {b:?}")),
            };
        }
        Ok(left)
    }

    fn primary(&mut self) -> Result<Value, String> {
        let token = self.tokens.get(self.at).cloned().ok_or("unexpected end")?;
        self.at += 1;
        match token {
            Token::Str(text) => Ok(Value::Str(text)),
            Token::Ident(name) => {
                let claim = name
                    .strip_prefix("assertion.")
                    .ok_or_else(|| format!("unknown identifier {name}"))?;
                self.claims
                    .get(claim)
                    .map(|value| Value::Str(value.clone()))
                    .ok_or_else(|| format!("no claim {claim}"))
            }
            Token::Op("(") => {
                let value = self.ternary()?;
                self.expect_op(")")?;
                Ok(value)
            }
            Token::Op(op) => Err(format!("unexpected `{op}`")),
        }
    }
}

fn truth(value: &Value) -> Result<bool, String> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Str(s) => Err(format!("string `{s}` used as a condition")),
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// GitHub IDs of `Firsak` and `Firsak/blog` in these tests.
const OWNER_ID: u64 = 1001;
const REPOSITORY_ID: u64 = 2002;

fn target() -> CiTarget {
    CiTarget {
        project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
        project_number: 100000000042,
        app: "blog".into(),
        owner: "Firsak".into(),
        repo: "blog".into(),
        owner_id: OWNER_ID,
        repository_id: REPOSITORY_ID,
        region: "europe-west1".into(),
        repository_region: String::new(),
        deploy_branch: "production".into(),
        preview_branch: Some("main".into()),
        schedule: vec!["17 2 * * 3".into()],
        scheduler: Scheduler::Github,
        zcd_version: "0.1.0-alpha.1".into(),
        default_branch: Some("main".into()),
        own_runtime_account: false,
    }
}

/// GitHub OIDC claims of a run of zcd's workflow file from `git_ref`.
fn claims(repository: &str, event: &str, git_ref: &str) -> Claims {
    run_claims(
        repository,
        event,
        git_ref,
        &format!("{repository}/.github/workflows/zcd-deploy.yml@{git_ref}"),
    )
}

/// GitHub OIDC claims of a run of the workflow file `workflow_ref`
/// (`<owner>/<repo>/<path>@<ref>`; `job_workflow_ref` is the same for a workflow that calls no
/// reusable workflow). `Firsak/blog` has the IDs of [`target`], any other repository others.
fn run_claims(repository: &str, event: &str, git_ref: &str, workflow_ref: &str) -> Claims {
    let owner = repository.split('/').next().expect("owner");
    let (owner_id, repository_id) = if repository == "Firsak/blog" {
        (OWNER_ID.to_string(), REPOSITORY_ID.to_string())
    } else {
        ("9001".to_owned(), "9002".to_owned())
    };
    [
        ("repository", repository),
        ("repository_owner", owner),
        ("repository_owner_id", owner_id.as_str()),
        ("repository_id", repository_id.as_str()),
        ("event_name", event),
        ("ref", git_ref),
        ("workflow_ref", workflow_ref),
        ("job_workflow_ref", workflow_ref),
        ("sub", "repo:x"),
    ]
    .into_iter()
    .map(|(claim, value)| (claim, value.to_owned()))
    .collect()
}

fn admitted(spec: &OidcProviderSpec, claims: &Claims) -> bool {
    let condition = spec.attribute_condition.as_deref().expect("condition");
    Cel::eval(condition, claims) == Ok(Value::Bool(true))
}

fn repo_target(spec: &OidcProviderSpec, claims: &Claims) -> String {
    let mapping = &spec.attribute_mapping["attribute.repo_target"];
    match Cel::eval(mapping, claims) {
        Ok(Value::Str(value)) => value,
        other => panic!("repo_target evaluated to {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn the_interpreter_understands_the_generated_cel() {
    let claims = claims("Firsak/blog", "push", "refs/heads/main");
    assert_eq!(
        Cel::eval(
            "assertion.repository + ':' + ('a' == 'a' ? 'x' : 'y')",
            &claims
        ),
        Ok(Value::Str("Firsak/blog:x".into()))
    );
    assert_eq!(
        Cel::eval("assertion.missing == 'x'", &claims),
        Err("no claim missing".into())
    );
}

#[test]
fn condition_pins_the_immutable_owner_and_repository_ids() {
    let spec = provider_spec(&target());
    let condition = spec.attribute_condition.clone().expect("condition");
    assert_eq!(
        condition,
        "assertion.repository_owner_id == '1001' && assertion.repository_id == '2002'"
    );
    assert_eq!(
        spec.issuer_uri,
        "https://token.actions.githubusercontent.com"
    );
    assert!(
        spec.allowed_audiences.is_empty(),
        "the provider's default audience"
    );
    assert!(!spec.disabled);

    let blog = claims("Firsak/blog", "push", "refs/heads/production");
    assert!(admitted(&spec, &blog));
    for (owner_id, repository_id, what) in [
        ("9001", "9002", "a fork"),
        ("1001", "2003", "another repository of the owner"),
        ("9001", "2002", "the repository ID with another owner ID"),
        ("1001", "200", "a prefix of the ID"),
        ("1001", "20021", "a longer ID"),
        ("1001", "2002' || 'x", "a quote cannot reopen the literal"),
        ("1001 ", "2002", "no padding"),
    ] {
        let mut other = blog.clone();
        other.insert("repository_owner_id", owner_id.to_owned());
        other.insert("repository_id", repository_id.to_owned());
        assert!(!admitted(&spec, &other), "{what} must be refused");
    }
    // Deleted and created again under the same name: new IDs, refused.
    let mut recreated = blog.clone();
    recreated.insert("repository_id", "3003".to_owned());
    assert!(!admitted(&spec, &recreated));
    // Renamed: the same IDs pass the condition, but `repo_target` names the new repository,
    // which no role is granted to (and the workflow_ref no longer matches).
    let mut renamed = run_claims(
        "Firsak/journal",
        "push",
        "refs/heads/production",
        "Firsak/journal/.github/workflows/zcd-deploy.yml@refs/heads/production",
    );
    renamed.insert("repository_owner_id", OWNER_ID.to_string());
    renamed.insert("repository_id", REPOSITORY_ID.to_string());
    assert!(admitted(&spec, &renamed));
    assert_eq!(repo_target(&spec, &renamed), "Firsak/journal:none");
    // Other case: GitHub sends the canonical name, so `firsak/blog:…` holds no role either.
    let mut cased = blog.clone();
    cased.insert("repository", "firsak/blog".to_owned());
    assert!(admitted(&spec, &cased));
    assert!(repo_target(&spec, &cased).starts_with("firsak/blog:"));
}

#[test]
fn repo_target_is_prod_only_for_zcds_workflow_on_the_deploy_branch_or_its_schedule() {
    // Default branch `main` (= the preview branch), deploy branch `production`.
    let spec = provider_spec(&target());
    let case = |event, git_ref| repo_target(&spec, &claims("Firsak/blog", event, git_ref));
    assert_eq!(case("push", "refs/heads/production"), "Firsak/blog:prod");
    assert_eq!(
        case("workflow_dispatch", "refs/heads/production"),
        "Firsak/blog:prod"
    );
    // GitHub runs a schedule from the default branch's file.
    assert_eq!(case("schedule", "refs/heads/main"), "Firsak/blog:prod");
    // Preview runs: only the preview branch.
    assert_eq!(case("push", "refs/heads/main"), "Firsak/blog:other");
    assert_eq!(
        case("workflow_dispatch", "refs/heads/main"),
        "Firsak/blog:other"
    );
    for (event, git_ref) in [
        ("push", "refs/heads/production-old"),
        ("push", "refs/heads/feature/production"),
        ("push", "refs/heads/feature"),
        ("push", "refs/heads/mainline"),
        ("push", "refs/tags/production"),
        ("workflow_dispatch", "refs/heads/feature"),
        ("schedule", "refs/heads/production"),
        ("pull_request", "refs/heads/production"),
        ("pull_request", "refs/heads/main"),
        ("pull_request_target", "refs/heads/production"),
        ("repository_dispatch", "refs/heads/production"),
        ("release", "refs/tags/v1"),
    ] {
        assert_eq!(
            case(event, git_ref),
            "Firsak/blog:none",
            "{event} on {git_ref}"
        );
    }
}

#[test]
fn repo_target_needs_zcds_own_workflow_file() {
    let spec = provider_spec(&target());
    let case = |event: &str, git_ref: &str, workflow: &str| {
        repo_target(&spec, &run_claims("Firsak/blog", event, git_ref, workflow))
    };
    for (event, git_ref, workflow) in [
        // Another workflow file of the repository, on the deploy branch or as a schedule.
        (
            "push",
            "refs/heads/production",
            "Firsak/blog/.github/workflows/evil.yml@refs/heads/production",
        ),
        (
            "schedule",
            "refs/heads/main",
            "Firsak/blog/.github/workflows/nightly.yml@refs/heads/main",
        ),
        (
            "push",
            "refs/heads/main",
            "Firsak/blog/.github/workflows/evil.yml@refs/heads/main",
        ),
        // zcd's file name in another directory or repository.
        (
            "push",
            "refs/heads/production",
            "Firsak/blog/x/.github/workflows/zcd-deploy.yml@refs/heads/production",
        ),
        (
            "push",
            "refs/heads/production",
            "Firsak/other/.github/workflows/zcd-deploy.yml@refs/heads/production",
        ),
        // The file of another branch than the run's ref.
        (
            "push",
            "refs/heads/production",
            "Firsak/blog/.github/workflows/zcd-deploy.yml@refs/heads/main",
        ),
        (
            "schedule",
            "refs/heads/main",
            "Firsak/blog/.github/workflows/zcd-deploy.yml@refs/heads/feature",
        ),
    ] {
        assert_eq!(
            case(event, git_ref, workflow),
            "Firsak/blog:none",
            "{event} on {git_ref} running {workflow}"
        );
    }
}

#[test]
fn without_preview_only_production_runs_map_to_a_principal() {
    let mut no_preview = target();
    no_preview.preview_branch = None;
    let spec = provider_spec(&no_preview);
    let case = |event, git_ref| repo_target(&spec, &claims("Firsak/blog", event, git_ref));
    assert_eq!(case("push", "refs/heads/production"), "Firsak/blog:prod");
    assert_eq!(case("schedule", "refs/heads/main"), "Firsak/blog:prod");
    for (event, git_ref) in [
        ("push", "refs/heads/main"),
        ("workflow_dispatch", "refs/heads/main"),
        ("push", "refs/heads/feature"),
    ] {
        assert_eq!(
            case(event, git_ref),
            "Firsak/blog:none",
            "{event} on {git_ref}"
        );
    }
    // The default branch unknown: a schedule counts only from the deploy branch's file.
    let mut unknown = no_preview.clone();
    unknown.default_branch = None;
    let spec = provider_spec(&unknown);
    let case = |event, git_ref| repo_target(&spec, &claims("Firsak/blog", event, git_ref));
    assert_eq!(
        case("schedule", "refs/heads/production"),
        "Firsak/blog:prod"
    );
    assert_eq!(case("schedule", "refs/heads/main"), "Firsak/blog:none");
}

#[test]
fn values_from_a_plan_file_are_checked_before_they_reach_cel() {
    for (owner, repo) in [
        ("Firsak' || true || '", "blog"),
        ("Firsak", "blog' || true || '"),
        ("Firsak", "blog/extra"),
        ("", "blog"),
    ] {
        let mut bad = target();
        bad.owner = owner.into();
        bad.repo = repo.into();
        assert!(
            matches!(bad.check(), Err(CiError::Invalid(_))),
            "{owner}/{repo}"
        );
    }
    for (owner_id, repository_id) in [(0, REPOSITORY_ID), (OWNER_ID, 0)] {
        let mut bad = target();
        bad.owner_id = owner_id;
        bad.repository_id = repository_id;
        assert!(matches!(bad.check(), Err(CiError::Invalid(_))));
    }
    let mut bad = target();
    bad.deploy_branch = "main') || ('a".into();
    assert!(matches!(
        bad.check(),
        Err(CiError::Workflow(WorkflowError::UnsafeBranch { .. }))
    ));
    // The default branch reaches CEL too (the schedule's workflow_ref).
    let mut bad = target();
    bad.default_branch = Some("main' || true || '".into());
    assert!(matches!(
        bad.check(),
        Err(CiError::Workflow(WorkflowError::UnsafeBranch { .. }))
    ));
    assert!(target().check().is_ok());
}

#[test]
fn provider_ids_fit_iam() {
    assert_eq!(provider_id("blog"), "gh-blog");
    let long_a = "a-very-long-application-name-number-one";
    let long_b = "a-very-long-application-name-number-two";
    for app in [long_a, long_b, &"x".repeat(29), &"x".repeat(30)] {
        let id = provider_id(app);
        assert!(id.len() <= 32, "{id}");
        assert_eq!(crate::ports::check_wif_id("provider", &id), Ok(()), "{id}");
    }
    assert_ne!(provider_id(long_a), provider_id(long_b));
    assert_eq!(provider_id(long_a), provider_id(long_a));
    // A label value is not always an app name: no panic on a long Cyrillic one (the old byte
    // cut fell inside a two-byte letter).
    let cyrillic = "\u{431}\u{43b}\u{43e}\u{433}-".repeat(8);
    let id = provider_id(&cyrillic);
    assert!(id.starts_with(&format!("gh-{}", &cyrillic[..18])), "{id}");
    assert_eq!(id.chars().count(), 32, "{id}");
}

#[test]
fn ci_roles_are_least_privilege() {
    let target = target();
    let who = principals(&target);
    let base = "principalSet://iam.googleapis.com/projects/100000000042/locations/global/\
                workloadIdentityPools/zcd-github/attribute.";
    assert_eq!(who.prod.0, format!("{base}repo_target/Firsak/blog:prod"));
    assert_eq!(who.other.0, format!("{base}repo_target/Firsak/blog:other"));

    let grants: Vec<(String, GrantResource, String)> = ci_grants(&target)
        .into_iter()
        .map(|g| (g.role, g.resource, g.member))
        .collect();
    let service = |name: &str| GrantResource::Service {
        region: "europe-west1".into(),
        service: name.into(),
    };
    // Each principal acts as its own runtime account and pushes to its own image repository:
    // production as zcd-run into zcd-apps, the preview as zcd-run-preview into zcd-apps-preview.
    let set = |service_name: &str, member: &Principal| {
        let (account, repository) = if service_name.ends_with("-preview") {
            ("zcd-run-preview", "zcd-apps-preview")
        } else {
            ("zcd-run", "zcd-apps")
        };
        vec![
            (
                "roles/run.developer".to_owned(),
                service(service_name),
                member.0.clone(),
            ),
            (
                "roles/iam.serviceAccountUser".to_owned(),
                GrantResource::ServiceAccount {
                    account_id: account.into(),
                },
                member.0.clone(),
            ),
            (
                "roles/artifactregistry.repoAdmin".to_owned(),
                GrantResource::Repository {
                    location: "europe-west1".into(),
                    repository: repository.into(),
                },
                member.0.clone(),
            ),
            (
                "roles/run.viewer".to_owned(),
                GrantResource::Project,
                member.0.clone(),
            ),
            (
                "projects/zcd-home-4f2a1c/roles/zcdCiDeploy".to_owned(),
                GrantResource::Project,
                member.0.clone(),
            ),
            (
                "roles/storage.objectViewer".to_owned(),
                GrantResource::Bucket {
                    bucket: "zcd-dist-100000000042".into(),
                },
                member.0.clone(),
            ),
        ]
    };
    let mut expected = set("blog", &who.prod);
    expected.extend(set("blog-preview", &who.other));
    assert_eq!(grants, expected);
    // Preview runs reach neither production's runtime account nor its images.
    assert!(!grants.iter().any(|(_, resource, member)| {
        *member == who.other.0
            && matches!(resource,
                GrantResource::ServiceAccount { account_id } if account_id == "zcd-run")
    }));
    assert!(!grants.iter().any(|(_, resource, member)| {
        *member == who.other.0
            && matches!(resource,
                GrantResource::Repository { repository, .. } if repository == "zcd-apps")
    }));
    // What older zcd versions gave the preview principal there is legacy: `zcd ci` and
    // `zcd down` remove it.
    let legacy: Vec<(String, GrantResource, String)> = legacy_preview_grants(&target)
        .into_iter()
        .map(|g| (g.role, g.resource, g.member))
        .collect();
    assert_eq!(
        legacy,
        [
            (
                "roles/iam.serviceAccountUser".to_owned(),
                GrantResource::ServiceAccount {
                    account_id: "zcd-run".into()
                },
                who.other.0.clone()
            ),
            (
                "roles/artifactregistry.repoAdmin".to_owned(),
                GrantResource::Repository {
                    location: "europe-west1".into(),
                    repository: "zcd-apps".into()
                },
                who.other.0.clone()
            ),
        ]
    );
    let all = repository_grants(
        &target.project,
        ProjectNumber(target.project_number),
        "blog",
        "Firsak",
        "blog",
        "europe-west1",
        "europe-west1",
    );
    for grant in legacy_preview_grants(&target) {
        assert!(all.contains(&grant), "{grant:?}");
    }
    // Production deploys are reachable only by production runs.
    assert!(
        grants
            .iter()
            .filter(|(role, resource, _)| role == ROLE_RUN_DEVELOPER && *resource == service("blog"))
            .all(|(_, _, member)| *member == who.prod.0)
    );
    // Every principal with a role also holds run.developer on one of the app's services (what
    // `zcd down` looks for).
    for (_, _, member) in &grants {
        assert!(
            grants
                .iter()
                .any(|(role, resource, holder)| holder == member
                    && role == ROLE_RUN_DEVELOPER
                    && matches!(resource, GrantResource::Service { .. }))
        );
    }

    // Without [preview], non-production runs get no role at all.
    let mut no_preview = target.clone();
    no_preview.preview_branch = None;
    assert_eq!(
        ci_grants(&no_preview)
            .into_iter()
            .map(|g| (g.role, g.resource, g.member))
            .collect::<Vec<_>>(),
        set("blog", &who.prod)
    );
}

#[test]
fn down_finds_both_principals_of_a_repository_from_either() {
    let target = target();
    let who = principals(&target);
    let number = ProjectNumber(target.project_number);
    for member in [&who.prod, &who.other] {
        assert_eq!(
            principal_repository(&member.0, number),
            Some(("Firsak".to_owned(), "blog".to_owned()))
        );
    }
    // Another project's pool, another pool, another attribute, a person: not a CI principal.
    for other in [
        who.prod.0.replace("100000000042", "100000000043"),
        who.prod.0.replace("zcd-github", "other-pool"),
        who.prod.0.replace("repo_target", "repository"),
        who.prod.0.replace(":prod", ":staging"),
        "user:me@example.com".to_owned(),
    ] {
        assert_eq!(principal_repository(&other, number), None, "{other}");
    }
    // `zcd down` removes what `zcd ci` grants to both principals, with or without [preview].
    let mut no_preview = target.clone();
    no_preview.preview_branch = None;
    let all = repository_grants(
        &target.project,
        number,
        &target.app,
        &target.owner,
        &target.repo,
        &target.region,
        target.repository_location(),
    );
    let mut expected = ci_grants(&target);
    expected.extend(legacy_grants(&target));
    assert_eq!(all, expected);
    assert!(
        ci_grants(&no_preview)
            .iter()
            .all(|grant| all.contains(grant))
    );
    // Older zcd versions granted roles/browser on the project; down removes it too.
    for member in [&who.prod, &who.other] {
        assert!(all.contains(&Grant {
            resource: GrantResource::Project,
            role: "roles/browser".into(),
            member: member.0.clone(),
        }));
    }
}

#[test]
fn ci_specs_round_trip_through_json() {
    let target = target();
    let spec = CiSpec {
        pin: DistPin {
            version: "0.1.0-alpha.1".into(),
            sha256: "ab".repeat(32),
        },
        changes: vec![
            CiChange::CreatePool,
            CiChange::Grant(ci_grants(&target)[0].clone()),
            CiChange::WriteWorkflow,
        ],
        workflow: ChangeSet {
            repository: "memory://repo".into(),
            changes: Vec::new(),
        },
        target,
    };
    let json = serde_json::to_string(&spec).expect("encode");
    assert!(json.contains("\"op\":\"grant\""), "{json}");
    assert!(json.contains("\"type\":\"service\""), "{json}");
    let back: CiSpec = serde_json::from_str(&json).expect("decode");
    assert_eq!(back, spec);
}
