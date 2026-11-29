//! Dockerfile generation on real directories: `examples/static` is detected as a
//! static site, the generated files go through plan/apply, and an existing Dockerfile is never
//! overwritten. The four stack fixtures (`tests/fixtures/stacks/<stack>`) are detected and their
//! generated Dockerfiles are snapshots; `e2e/smoke-stacks.sh` builds and runs them with docker.
//!
//! The tests build working trees in temporary directories, so they use `std::fs`, which the
//! crate's clippy.toml forbids in library code.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use zcd_core::changes::{ChangeError, apply_repo_changes, plan_repo_changes, protected_paths};
use zcd_core::detect::{DetectError, Stack, detect};
use zcd_core::dockerize::{Dockerize, DockerizeError, Generated, plan_dockerize};
use zcd_core::manifest::Manifest;
use zcd_core::plan::ApplyError;
use zcd_core::ports::ProjectId;
use zcd_core::store::{DirPlanStore, DirRepo};
use zcd_testkit::MemoryRepo;

const T0: u64 = 1_800_000_000;

/// Runs a future that completes on its first poll (all adapters here are synchronous).
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("synchronous adapters never return Pending"),
    }
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project() -> ProjectId {
    ProjectId::parse("zcd-e2e-0a1b2c").expect("valid project id")
}

fn example_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/static")
}

fn example_manifest() -> Manifest {
    let text =
        fs::read_to_string(example_dir().join("zcd.toml")).expect("examples/static/zcd.toml");
    Manifest::from_toml_str(&text).expect("the example manifest is valid")
}

/// Copies a directory tree (regular files and directories only).
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for entry in fs::read_dir(from).expect("read_dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

fn generated(repo: &DirRepo, manifest: &Manifest) -> Generated {
    match plan_dockerize(repo, manifest).expect("dockerize") {
        Dockerize::Generate(generated) => generated,
        other => panic!("expected generated files, got {other:?}"),
    }
}

#[test]
fn the_static_example_is_a_static_site_under_a_prefix() {
    let manifest = example_manifest();
    assert_eq!(manifest.port(), 80, "the static image listens on 80");
    assert_eq!(
        manifest.route.as_ref().map(|route| route.path.as_str()),
        Some("/example-static")
    );
    let repo = DirRepo::open(example_dir()).expect("open example");
    let detection = detect(&repo, &manifest.build.context).expect("detect");
    assert_eq!(detection.stack, Stack::Static);
    assert_eq!(detection.site_dir.as_deref(), Some("public"));

    // The example has no Dockerfile on purpose: deploying it exercises generation.
    let generated = generated(&repo, &manifest);
    assert!(generated.notes.is_empty(), "{:?}", generated.notes);
    let nginx = generated
        .files
        .iter()
        .find(|file| file.path.as_str() == "zcd-nginx.conf")
        .expect("nginx config");
    assert!(
        nginx
            .content
            .contains("rewrite ^/example-static(?:/(.*))?$ /$1 last;")
    );
}

#[test]
fn the_api_neon_example_is_a_python_app_that_reads_its_database_from_the_secret() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/api-neon");
    let text = fs::read_to_string(dir.join("zcd.toml")).expect("examples/api-neon/zcd.toml");
    let manifest = Manifest::from_toml_str(&text).expect("the example manifest is valid");
    assert_eq!(manifest.recipe, zcd_core::manifest::Recipe::ApiNeon);
    assert_eq!(manifest.port(), 8080);
    assert_eq!(
        manifest.route.as_ref().map(|route| route.path.as_str()),
        Some("/example-api-neon")
    );
    let env = zcd_core::reconcile::neon::database_env(&manifest, &project()).expect("db env");
    assert_eq!(env.name, "DATABASE_URL");

    let repo = DirRepo::open(&dir).expect("open example");
    assert_eq!(
        detect(&repo, &manifest.build.context)
            .expect("detect")
            .stack,
        Stack::Python
    );
    // No Dockerfile on purpose: the python template builds it, psycopg comes as a binary wheel.
    let generated = generated(&repo, &manifest);
    let dockerfile = generated
        .files
        .iter()
        .find(|file| file.path.as_str() == "Dockerfile")
        .expect("Dockerfile");
    assert!(dockerfile.content.starts_with("# Python app"));
    assert!(
        dockerfile
            .content
            .contains("RUN pip install -r requirements.txt\n")
    );
    assert!(
        dockerfile
            .content
            .contains("CMD [\"/bin/bash\", \"-c\", \"python app.py\"]\n")
    );
}

#[test]
fn the_api_firestore_example_is_a_python_app_without_a_connection_string() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/api-firestore");
    let text = fs::read_to_string(dir.join("zcd.toml")).expect("examples/api-firestore/zcd.toml");
    let manifest = Manifest::from_toml_str(&text).expect("the example manifest is valid");
    assert_eq!(manifest.recipe, zcd_core::manifest::Recipe::ApiFirestore);
    assert_eq!(manifest.port(), 8080);
    assert_eq!(
        manifest.route.as_ref().map(|route| route.path.as_str()),
        Some("/example-api-firestore")
    );
    assert_eq!(
        manifest.db.as_ref().map(|db| db.kind),
        Some(zcd_core::manifest::DbKind::Firestore)
    );

    let repo = DirRepo::open(&dir).expect("open example");
    assert_eq!(
        detect(&repo, &manifest.build.context)
            .expect("detect")
            .stack,
        Stack::Python
    );
    // No Dockerfile on purpose: the python template builds it from binary wheels.
    let generated = generated(&repo, &manifest);
    let dockerfile = generated
        .files
        .iter()
        .find(|file| file.path.as_str() == "Dockerfile")
        .expect("Dockerfile");
    assert!(dockerfile.content.starts_with("# Python app"));
    assert!(
        dockerfile
            .content
            .contains("RUN pip install -r requirements.txt\n")
    );
    assert!(
        dockerfile
            .content
            .contains("CMD [\"/bin/bash\", \"-c\", \"python app.py\"]\n")
    );
}

#[test]
fn the_api_postgres_micro_example_runs_next_to_its_vm_with_the_connection_string() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/api-postgres-micro");
    let text =
        fs::read_to_string(dir.join("zcd.toml")).expect("examples/api-postgres-micro/zcd.toml");
    let manifest = Manifest::from_toml_str(&text).expect("the example manifest is valid");
    assert_eq!(
        manifest.recipe,
        zcd_core::manifest::Recipe::ApiPostgresMicro
    );
    assert_eq!(manifest.region.as_deref(), Some("us-central1"));
    assert_eq!(
        manifest.route.as_ref().map(|route| route.path.as_str()),
        Some("/example-api-postgres-micro")
    );
    let env = zcd_core::reconcile::neon::database_env(&manifest, &project()).expect("db env");
    assert_eq!(env.name, "DATABASE_URL");
    assert!(zcd_core::reconcile::postgres::postgres_vpc_egress(&manifest).is_some());

    let repo = DirRepo::open(&dir).expect("open example");
    assert_eq!(
        detect(&repo, &manifest.build.context)
            .expect("detect")
            .stack,
        Stack::Python
    );
    let generated = generated(&repo, &manifest);
    let dockerfile = generated
        .files
        .iter()
        .find(|file| file.path.as_str() == "Dockerfile")
        .expect("Dockerfile");
    assert!(
        dockerfile
            .content
            .contains("CMD [\"/bin/bash\", \"-c\", \"python app.py\"]\n")
    );
}

#[test]
fn generated_files_are_planned_applied_and_then_used_as_existing() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    copy_tree(&example_dir(), &root);
    let plans = DirPlanStore::new(temp.path().join("plans"));
    let manifest = example_manifest();
    let protected = protected_paths(&manifest).expect("protected");
    let repo = DirRepo::open(&root).expect("open");

    let generated = generated(&repo, &manifest);
    let stored = block_on(plan_repo_changes(
        &project(),
        &repo,
        generated.proposals(),
        &protected,
        &plans,
        at(T0),
    ))
    .expect("plan")
    .expect("three files to create");
    assert!(!root.join("Dockerfile").exists(), "planning writes nothing");

    let applied = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &repo,
        &protected,
        &plans,
        at(T0 + 60),
    ))
    .expect("apply");
    let applied: Vec<&str> = applied.iter().map(|path| path.as_str()).collect();
    assert_eq!(applied, [".dockerignore", "Dockerfile", "zcd-nginx.conf"]);
    let dockerfile = fs::read_to_string(root.join("Dockerfile")).expect("Dockerfile");
    assert!(dockerfile.contains("COPY public/ /usr/share/nginx/html/"));

    // The next deploy builds the file as it is, even after the user edited it.
    fs::write(root.join("Dockerfile"), "FROM nginx:1.29-alpine\n# mine\n").expect("edit");
    let again = plan_dockerize(&repo, &manifest).expect("dockerize");
    assert!(
        matches!(&again, Dockerize::Existing { dockerfile } if dockerfile.as_str() == "Dockerfile"),
        "{again:?}"
    );
    assert_eq!(
        fs::read_to_string(root.join("Dockerfile")).expect("Dockerfile"),
        "FROM nginx:1.29-alpine\n# mine\n"
    );
}

#[test]
fn a_dockerfile_written_between_plan_and_apply_is_kept() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    copy_tree(&example_dir(), &root);
    let plans = DirPlanStore::new(temp.path().join("plans"));
    let manifest = example_manifest();
    let protected = protected_paths(&manifest).expect("protected");
    let repo = DirRepo::open(&root).expect("open");

    let stored = block_on(plan_repo_changes(
        &project(),
        &repo,
        generated(&repo, &manifest).proposals(),
        &protected,
        &plans,
        at(T0),
    ))
    .expect("plan")
    .expect("files to create");
    fs::write(root.join("Dockerfile"), "FROM mine\n").expect("user Dockerfile");

    let err = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &repo,
        &protected,
        &plans,
        at(T0 + 60),
    ))
    .expect_err("drift");
    assert!(
        matches!(
            err,
            ApplyError::Drift { .. } | ApplyError::Changes(ChangeError::FileChanged { .. })
        ),
        "{err:?}"
    );
    assert_eq!(
        fs::read_to_string(root.join("Dockerfile")).expect("Dockerfile"),
        "FROM mine\n"
    );
    assert!(!root.join("zcd-nginx.conf").exists(), "nothing applied");
}

#[test]
fn a_file_named_like_a_site_directory_does_not_break_detection() {
    let temp = TempDir::new().expect("tempdir");
    fs::write(temp.path().join("build"), "#!/bin/sh\n").expect("build script");
    fs::create_dir_all(temp.path().join("site")).expect("site dir");
    fs::write(temp.path().join("site/index.html"), "<p>hi</p>\n").expect("index");
    let repo = DirRepo::open(temp.path()).expect("open");
    let detection = detect(&repo, ".").expect("detect");
    assert_eq!(detection.stack, Stack::Static);
    assert_eq!(detection.site_dir.as_deref(), Some("site"));
}

fn stack_fixture(stack: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/stacks")
        .join(stack)
}

fn read_manifest(dir: &Path) -> Manifest {
    let text = fs::read_to_string(dir.join("zcd.toml")).expect("fixture zcd.toml");
    Manifest::from_toml_str(&text).expect("the fixture manifest is valid")
}

/// The generated file at `path`.
fn file<'a>(generated: &'a Generated, path: &str) -> &'a str {
    generated
        .files
        .iter()
        .find(|file| file.path.as_str() == path)
        .map(|file| file.content.as_str())
        .unwrap_or_else(|| panic!("{path} is not generated"))
}

/// A copy of a stack fixture in a temporary directory, changed by `edit`.
fn edited_fixture(stack: &str, edit: impl FnOnce(&Path)) -> (TempDir, Manifest) {
    let temp = TempDir::new().expect("tempdir");
    copy_tree(&stack_fixture(stack), temp.path());
    edit(temp.path());
    let manifest = read_manifest(temp.path());
    (temp, manifest)
}

#[test]
fn each_stack_fixture_is_detected_and_gets_its_dockerfile() {
    for (name, stack, port, files) in [
        (
            "node",
            Stack::Node,
            8080,
            &[".dockerignore", "Dockerfile"][..],
        ),
        (
            "python",
            Stack::Python,
            8080,
            &[".dockerignore", "Dockerfile"][..],
        ),
        ("go", Stack::Go, 8080, &[".dockerignore", "Dockerfile"][..]),
        (
            "static",
            Stack::Static,
            80,
            &[".dockerignore", "Dockerfile", "zcd-nginx.conf"][..],
        ),
    ] {
        let dir = stack_fixture(name);
        let manifest = read_manifest(&dir);
        let repo = DirRepo::open(&dir).expect("open fixture");
        assert_eq!(detect(&repo, ".").expect("detect").stack, stack, "{name}");

        let generated = generated(&repo, &manifest);
        assert_eq!(generated.detection.stack, stack);
        assert_eq!(generated.port, port, "{name}");
        assert_eq!(manifest.port(), port, "{name}: zcd.toml matches the image");
        assert!(generated.notes.is_empty(), "{name}: {:?}", generated.notes);
        let paths: Vec<&str> = generated.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, files, "{name}");
        insta::assert_snapshot!(format!("{name}_fixture"), file(&generated, "Dockerfile"));
    }
}

#[test]
fn ambiguous_and_entry_point_less_fixtures_are_refused_with_the_reason() {
    // Two server stacks in one context: zcd does not guess.
    let (temp, manifest) = edited_fixture("node", |dir| {
        fs::write(dir.join("go.mod"), "module example.com/x\n").expect("go.mod");
    });
    let repo = DirRepo::open(temp.path()).expect("open");
    let err = plan_dockerize(&repo, &manifest).expect_err("ambiguous");
    assert!(
        matches!(err, DockerizeError::Detect(DetectError::Ambiguous { .. })),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "`.` has markers of more than one stack (go: go.mod, node: package.json); zcd does not \
         guess, add a Dockerfile"
    );

    let cases: [(&str, Edit, &str); 3] = [
        (
            "node",
            drop_start_script,
            "cannot generate a Dockerfile for the node app in `.`: package.json has no `start` \
             script; add one (for example \"start\": \"node server.js\"), set [run].command in \
             zcd.toml, or add a Dockerfile",
        ),
        (
            "python",
            drop_run_command,
            "cannot generate a Dockerfile for the python app in `.`: zcd does not guess how a \
             Python app starts; set [run].command in zcd.toml (for example \"gunicorn --bind \
             :$PORT app:app\") or add a Procfile with a `web:` line, or add a Dockerfile",
        ),
        (
            "go",
            move_main_to_cmd_server,
            "cannot generate a Dockerfile for the go app in `.`: the module root has no main.go \
             with `package main`; set [build].main_package in zcd.toml (for example \
             \"./cmd/server\"), or add a Dockerfile",
        ),
    ];
    for (stack, edit, expected) in cases {
        let (temp, manifest) = edited_fixture(stack, edit);
        let repo = DirRepo::open(temp.path()).expect("open");
        let err = plan_dockerize(&repo, &manifest).expect_err("refused");
        assert_eq!(err.to_string(), expected, "{stack}");
    }

    // Naming the main package fixes the go case.
    let (temp, mut manifest) = edited_fixture("go", move_main_to_cmd_server);
    manifest.build.main_package = Some("./cmd/server".into());
    let repo = DirRepo::open(temp.path()).expect("open");
    let generated = generated(&repo, &manifest);
    assert!(file(&generated, "Dockerfile").contains("-o /out/app ./cmd/server\n"));
}

/// A change to a copied fixture.
type Edit = fn(&Path);

fn drop_start_script(dir: &Path) {
    fs::write(dir.join("package.json"), r#"{"name": "x", "scripts": {}}"#).expect("package.json");
}

fn drop_run_command(dir: &Path) {
    let manifest = "schema = 1\nname = \"fixture-python\"\nrecipe = \"api-firestore\"\n";
    fs::write(dir.join("zcd.toml"), manifest).expect("zcd.toml");
}

fn move_main_to_cmd_server(dir: &Path) {
    fs::create_dir_all(dir.join("cmd/server")).expect("mkdir");
    fs::rename(dir.join("main.go"), dir.join("cmd/server/main.go")).expect("move");
}

#[test]
fn generated_server_files_go_through_plan_and_apply() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    copy_tree(&stack_fixture("python"), &root);
    let plans = DirPlanStore::new(temp.path().join("plans"));
    let manifest = read_manifest(&root);
    let protected = protected_paths(&manifest).expect("protected");
    let repo = DirRepo::open(&root).expect("open");

    let stored = block_on(plan_repo_changes(
        &project(),
        &repo,
        generated(&repo, &manifest).proposals(),
        &protected,
        &plans,
        at(T0),
    ))
    .expect("plan")
    .expect("files to create");
    assert!(!root.join("Dockerfile").exists(), "planning writes nothing");
    let applied = block_on(apply_repo_changes(
        &stored.id,
        &project(),
        &repo,
        &protected,
        &plans,
        at(T0 + 60),
    ))
    .expect("apply");
    let applied: Vec<&str> = applied.iter().map(|path| path.as_str()).collect();
    assert_eq!(applied, [".dockerignore", "Dockerfile"]);
    let again = plan_dockerize(&repo, &manifest).expect("dockerize");
    assert!(matches!(again, Dockerize::Existing { .. }), "{again:?}");
}

/// Dockerfiles of the variants the fixtures do not cover.
#[test]
fn variant_dockerfiles() {
    let app = |extra: &str| {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"app\"\nrecipe = \"api-firestore\"\n{extra}"
        ))
        .expect("valid manifest")
    };
    let package = r#"{"scripts": {"build": "vite build", "start": "node server.js"}}"#;
    let cases = [
        (
            "node_pnpm",
            MemoryRepo::new("/work/app")
                .with_file("package.json", package)
                .with_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            app(""),
        ),
        (
            "node_yarn",
            MemoryRepo::new("/work/app")
                .with_file("package.json", package)
                .with_file("yarn.lock", "# yarn lockfile v1\n"),
            app(""),
        ),
        (
            "node_command",
            MemoryRepo::new("/work/app")
                .with_file("package.json", r#"{"name": "app"}"#)
                .with_file("package-lock.json", "{}"),
            app("[run]\ncommand = \"node --max-old-space-size=200 server.js\"\n"),
        ),
        (
            "python_project_procfile",
            MemoryRepo::new("/work/app")
                .with_file("pyproject.toml", "[project]\nname = \"app\"\n")
                .with_file("Procfile", "web: gunicorn --bind :$PORT app:app\n"),
            app(""),
        ),
        (
            "go_main_package",
            MemoryRepo::new("/work/app").with_file("go.mod", "module example.com/app\n"),
            app("[build]\nmain_package = \"./cmd/server\"\n"),
        ),
    ];
    for (name, repo, manifest) in cases {
        let Dockerize::Generate(generated) = plan_dockerize(&repo, &manifest).expect(name) else {
            panic!("{name}: expected generated files");
        };
        assert!(generated.notes.is_empty(), "{name}: {:?}", generated.notes);
        assert_eq!(repo.mutations(), 0, "{name}: planning reads only");
        insta::assert_snapshot!(name, file(&generated, "Dockerfile"));
    }
}

/// Whether `path` (relative to the build context, `/`-separated) is left out of the build
/// context by the `.dockerignore` `rules`, read the way Docker reads them: a rule matches the path
/// or one of its parent directories, the last matching rule decides (`!` re-includes), `**` spans
/// any number of directories (none included), `*` and `?` stay inside one path segment.
fn docker_ignores(rules: &str, path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let mut excluded = false;
    for rule in rules
        .lines()
        .map(str::trim)
        .filter(|rule| !rule.is_empty() && !rule.starts_with('#'))
    {
        let (exception, rule) = match rule.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, rule),
        };
        let pattern: Vec<&str> = rule.trim_start_matches('/').split('/').collect();
        if (1..=parts.len()).any(|depth| segments_match(&pattern, &parts[..depth])) {
            excluded = !exception;
        }
    }
    excluded
}

fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|skip| segments_match(rest, &path[skip..])),
        Some((segment, rest)) => {
            !path.is_empty()
                && wildcard(segment.as_bytes(), path[0].as_bytes())
                && segments_match(rest, &path[1..])
        }
    }
}

fn wildcard(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|skip| wildcard(rest, &text[skip..])),
        Some((b'?', rest)) => !text.is_empty() && wildcard(rest, &text[1..]),
        Some((byte, rest)) => text.first() == Some(byte) && wildcard(rest, &text[1..]),
    }
}

#[test]
fn the_default_dockerignore_keeps_env_files_keys_and_credentials_out_of_the_image() {
    let rules = zcd_core::dockerize::DOCKERIGNORE_TEMPLATE;
    for secret in [
        ".env",
        ".env.local",
        ".env.production",
        "app/.env",
        "config/.env.staging",
        "deploy/server.key",
        "certs/tls.pem",
        "certs/client.p12",
        "keys/id_rsa",
        "keys/id_ed25519.pub",
        ".ssh/config",
        "home/.ssh/id_ecdsa",
        ".aws/credentials",
        ".npmrc",
        ".netrc",
        ".pypirc",
        "nginx/.htpasswd",
        "credentials.json",
        "gcp-credentials.json",
        "secrets/application_default_credentials.json",
        "secrets/my-service-account.json",
        "infra/terraform.tfstate",
        "infra/terraform.tfstate.backup",
        "infra/prod.tfvars",
        "infra/prod.tfvars.json",
        ".envrc",
        "app/.envrc",
        ".git-credentials",
        ".docker/config.json",
        ".kube/config",
        ".config/gcloud/application_default_credentials.json",
        "gha-creds-0123456789abcdef.json",
        ".git/config",
        ".github/workflows/zcd-deploy.yml",
        "zcd.toml",
        "Dockerfile",
    ] {
        assert!(
            docker_ignores(rules, secret),
            "{secret} would be in the image"
        );
    }
    for site in [
        "index.html",
        "public/index.html",
        "assets/app.js",
        "src/environment.ts",
        "docs/keys.md",
        "package.json",
        "public/.well-known/security.txt",
    ] {
        assert!(!docker_ignores(rules, site), "{site} would be left out");
    }
}

#[test]
fn a_static_site_at_the_context_root_leaves_out_every_hidden_file_but_well_known() {
    let rules = zcd_core::dockerize::render_dockerignore(true);
    for hidden in [
        ".env",
        ".editorconfig",
        ".prettierrc",
        ".vercel/project.json",
        "assets/.hidden",
        "blog/.drafts/post.md",
        ".git/config",
        ".well-known/.env",
        ".well-known/id_rsa",
        "gha-creds-0123456789abcdef.json",
    ] {
        assert!(
            docker_ignores(&rules, hidden),
            "{hidden} would be in the image"
        );
    }
    for site in [
        "index.html",
        "assets/app.js",
        ".well-known/security.txt",
        ".well-known/acme-challenge/token",
    ] {
        assert!(!docker_ignores(&rules, site), "{site} would be left out");
    }
    // The default list on its own keeps tool configs: only the context-root site drops them.
    let default = zcd_core::dockerize::DOCKERIGNORE_TEMPLATE;
    assert!(!docker_ignores(default, ".editorconfig"));
}
