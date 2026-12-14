//! Black-box tests of the `zcd` binary.

use std::process::Command;

fn zcd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zcd"))
}

#[test]
fn version_prints_crate_version_and_build() {
    // --version names the build (e.g. `zcd 0.1.1 (x86_64-unknown-linux-musl)`), -V only the
    // version.
    let out = zcd().arg("--version").output().expect("run zcd --version");
    assert!(out.status.success(), "exit status: {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    assert_eq!(
        stdout.trim(),
        format!("zcd {} ({})", env!("CARGO_PKG_VERSION"), env!("ZCD_TARGET"))
    );
    let out = zcd().arg("-V").output().expect("run zcd -V");
    assert!(out.status.success(), "exit status: {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    assert_eq!(stdout.trim(), format!("zcd {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn the_binary_keeps_its_version_string_in_one_piece() {
    // `zcd init` on macOS recognises the musl build of its own version by this string.
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_zcd")).expect("read zcd");
    let marker = format!("zcd {} ({})", env!("CARGO_PKG_VERSION"), env!("ZCD_TARGET"));
    assert!(
        bytes
            .windows(marker.len())
            .any(|window| window == marker.as_bytes()),
        "{marker} not found in the binary"
    );
}

#[test]
fn unknown_argument_is_rejected() {
    let out = zcd().arg("--no-such-flag").output().expect("run zcd");
    assert_eq!(out.status.code(), Some(2), "clap usage errors exit with 2");
}

/// The fixtures' account data: zcd never prints it in full, not even when the user typed it.
const ACCOUNT_DATA: [&str; 3] = [
    "dev@example.com",
    "000000-000000-000000",
    "01ab23-45cd67-89ef01",
];

#[test]
fn a_usage_error_masks_the_argument_it_echoes_and_help_still_works() {
    for colour in ["1", ""] {
        let out = zcd()
            .args(["init", "000000-000000-000000", "dev@example.com"])
            .env("NO_COLOR", colour)
            .env("CLICOLOR_FORCE", if colour.is_empty() { "1" } else { "0" })
            .output()
            .expect("run zcd");
        assert_eq!(out.status.code(), Some(2), "clap usage errors exit with 2");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("…-0000"), "{stderr}");
        for full in ACCOUNT_DATA {
            assert!(!stderr.contains(full), "{stderr}");
        }
        assert_eq!(stderr.contains('\x1b'), colour.is_empty(), "{stderr:?}");
    }
    // Typed in lower case: masked as well.
    let out = zcd()
        .args(["revive", "01ab23-45cd67-89ef01"])
        .output()
        .expect("run zcd");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("…-ef01"), "{stderr}");
    for full in ACCOUNT_DATA {
        assert!(!stderr.contains(full), "{stderr}");
    }
    for flag in ["--help", "--version"] {
        let out = zcd().arg(flag).output().expect("run zcd");
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(!out.stdout.is_empty(), "{flag} prints to stdout");
    }
}

#[test]
fn an_error_that_echoes_the_users_input_is_masked() {
    let home = tempfile::tempdir().expect("tempdir");
    for confirm in ["dev@example.com", "000000-000000-000000"] {
        let out = zcd()
            .args(["down", "blog", &format!("--confirm={confirm}")])
            .env("ZCD_OFFLINE", "1")
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .output()
            .expect("run zcd down");
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with("zcd: --confirm="), "{stderr}");
        assert!(stderr.contains("does not repeat the app name"), "{stderr}");
        for full in ACCOUNT_DATA {
            assert!(!stderr.contains(full), "{stderr}");
        }
    }
}

#[test]
fn schema_prints_the_zcd_toml_json_schema() {
    let out = zcd().arg("schema").output().expect("run zcd schema");
    assert!(out.status.success(), "exit status: {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let schema: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");
    assert_eq!(schema["title"], "zcd.toml");
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    insta::assert_snapshot!("zcd_schema", stdout);
}

#[test]
fn doctor_whoami_and_ls_reject_an_invalid_project_before_probing_anything() {
    for args in [
        &["doctor", "--project", "Not_A_Project"][..],
        &["debug", "whoami", "--project", "Not_A_Project"],
        &["ls", "--project", "Not_A_Project"],
    ] {
        let out = zcd().args(args).output().expect("run zcd");
        assert_eq!(out.status.code(), Some(2), "{args:?}: clap usage error");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("is not a GCP project ID"),
            "{args:?}: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?}: nothing printed to stdout");
    }
}

#[test]
fn apply_and_repair_state_refuse_bad_input_before_any_request() {
    let home = std::env::temp_dir();
    let out = zcd()
        .args(["apply", "../../etc/passwd"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ZCD_OFFLINE", "1")
        .output()
        .expect("run zcd apply");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is not a plan id"), "{stderr}");

    let out = zcd()
        .args(["doctor", "--repair-state"])
        .env("ZCD_OFFLINE", "1")
        .output()
        .expect("run zcd doctor --repair-state");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--repair-state needs --project"),
        "{stderr}"
    );

    let out = zcd()
        .args(["init", "--accept-hard-stop", "Not_A_Project"])
        .output()
        .expect("run zcd init");
    assert_eq!(out.status.code(), Some(2), "clap usage error");
}

#[test]
fn deploy_needs_a_manifest_and_a_project_before_any_request() {
    let repo = tempfile::tempdir().expect("tempdir");
    let home = tempfile::tempdir().expect("tempdir");
    let deploy = |dir: &std::path::Path| {
        zcd()
            .args(["deploy", "--dir"])
            .arg(dir)
            .env("ZCD_OFFLINE", "1")
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env_remove("GITHUB_ACTIONS")
            .output()
            .expect("run zcd deploy")
    };
    let out = deploy(repo.path());
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no zcd.toml"), "{stderr}");

    std::fs::write(
        repo.path().join("zcd.toml"),
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n",
    )
    .expect("manifest");
    let out = deploy(repo.path());
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no target project"), "{stderr}");
    // Nothing was written into the repository.
    let files: Vec<_> = std::fs::read_dir(repo.path())
        .expect("list")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(files, ["zcd.toml"]);

    let out = zcd()
        .args(["deploy", "--help"])
        .output()
        .expect("run zcd deploy --help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("Exit 20"), "{help}");
}

#[test]
fn route_and_domain_preview_refuse_bad_input_before_any_request() {
    let repo = tempfile::tempdir().expect("tempdir");
    let home = tempfile::tempdir().expect("tempdir");
    let manifest = repo.path().join("zcd.toml");
    std::fs::write(
        &manifest,
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n\
         [route]\ndomain = \"example.com\"\npath = \"/blog\"\n[preview]\nbranch = \"main\"\n",
    )
    .expect("manifest");
    let run = |args: &[&str]| {
        zcd()
            .args(args)
            .arg("--manifest")
            .arg(&manifest)
            .env("ZCD_OFFLINE", "1")
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env_remove("XDG_STATE_HOME")
            .output()
            .expect("run zcd")
    };
    // A rebuild restores what the kill switch recorded; it has no preview form.
    let out = run(&["route", "--preview", "--rebuild"]);
    assert_eq!(out.status.code(), Some(2), "clap usage error");
    // Without --preview the domain is required.
    let out = run(&["domain"]);
    assert_eq!(out.status.code(), Some(2), "clap usage error");
    // With --preview it comes from [preview].domain, which this manifest lacks.
    let out = run(&["domain", "--preview"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no [preview].domain"), "{stderr}");
    assert!(out.stdout.is_empty());

    // A manifest without [preview]: `zcd route --preview` names the command that deploys it.
    std::fs::write(
        &manifest,
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n\
         [route]\ndomain = \"example.com\"\npath = \"/blog\"\n",
    )
    .expect("manifest");
    let out = run(&["route", "--preview"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no [preview] table"), "{stderr}");
}

#[test]
fn plan_show_summarizes_a_stored_plan_without_touching_it() {
    use zcd_core::changes::{ChangeSet, FileChange, RepoPath};
    use zcd_core::plan::{PlanBody, PlanStore, StateSnapshot, store_plan};
    use zcd_core::ports::ProjectId;
    use zcd_core::store::DirPlanStore;

    let state = tempfile::tempdir().expect("tempdir");
    let plans = state.path().join("zcd/plans");
    let store = DirPlanStore::new(&plans);
    let body = PlanBody::RepoChanges(ChangeSet {
        repository: "/work/blog".into(),
        changes: vec![FileChange {
            path: RepoPath::parse("Dockerfile").expect("path"),
            before_sha256: None,
            after: Some("FROM nginx\n".into()),
            diff: String::new(),
        }],
    });
    let project = ProjectId::parse("zcd-e2e-0a1b2c").expect("project");
    let snapshot = StateSnapshot::of(&"observed").expect("snapshot");
    let stored = store_plan(
        &project,
        body,
        snapshot,
        &store,
        std::time::SystemTime::now(),
    )
    .expect("stored");
    let before = store.load(&stored.id).expect("load");
    let show = |id: &str| {
        zcd()
            .args(["plan", "show", id])
            .env("XDG_STATE_HOME", state.path())
            .env("ZCD_OFFLINE", "1")
            .output()
            .expect("run zcd plan show")
    };

    let out = show(stored.id.as_str());
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).expect("utf-8");
    assert!(
        stdout.starts_with(
            "REPOSITORY CHANGES in zcd-e2e-0a1b2c: writes files in /work/blog, 1 changes\n"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("   1. create Dockerfile\n"), "{stdout}");
    assert_eq!(
        store.load(&stored.id).expect("load"),
        before,
        "plan unchanged"
    );

    let unknown = "0".repeat(64);
    let out = show(&unknown);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.starts_with(&format!("zcd: plan {unknown} not found")),
        "{stderr}"
    );

    let files: Vec<String> = std::fs::read_dir(&plans)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        files,
        [format!("{}.json", stored.id)],
        "nothing added or removed"
    );
}

#[test]
fn dashboard_help_names_the_local_read_only_server() {
    let out = zcd()
        .args(["dashboard", "--help"])
        .output()
        .expect("run zcd dashboard --help");
    assert!(out.status.success(), "exit status: {:?}", out.status);
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("read-only dashboard"), "{help}");
    assert!(help.contains("127.0.0.1"), "{help}");
    assert!(help.contains("Ctrl-C"), "{help}");
    assert!(help.contains("GET only"), "{help}");
    assert!(
        help.contains("carries a token drawn for this run"),
        "{help}"
    );
    // The top-level help lists it.
    let out = zcd().arg("--help").output().expect("run zcd --help");
    assert!(String::from_utf8_lossy(&out.stdout).contains("dashboard"));
}

/// `zcd deploy --preview` in a sandbox: an app with `[preview]` and a Dockerfile, offline.
#[cfg(unix)]
fn preview_deploy(home: &std::path::Path, repo: &std::path::Path) -> std::process::Output {
    zcd()
        .args(["deploy", "--preview", "--dir"])
        .arg(repo)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("ZCD_OFFLINE", "1")
        .output()
        .expect("run zcd deploy --preview")
}

#[cfg(unix)]
#[test]
fn a_preview_deploy_is_refused_before_any_request_when_its_password_cannot_be_saved() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir");
    std::fs::write(
        repo.join("zcd.toml"),
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n\
         [preview]\nbranch = \"preview\"\n",
    )
    .expect("manifest");
    std::fs::write(repo.join("Dockerfile"), "FROM nginx:1.29-alpine\n").expect("dockerfile");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir");
    // `~/.config` is a file: no config directory can be created for the password.
    std::fs::write(home.join(".config"), "not a directory\n").expect("write");
    let out = preview_deploy(&home, &repo);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("refusing to deploy the preview"),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed"), "{stderr}");
    assert!(stderr.contains("--print-password"), "{stderr}");
    // Refused before the first request: the offline guard never saw one.
    assert!(!stderr.contains("ZCD_OFFLINE"), "{stderr}");

    // With a usable config directory the deploy goes on and stops at its first request.
    std::fs::remove_file(home.join(".config")).expect("rm");
    let out = preview_deploy(&home, &repo);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("refusing to deploy the preview"),
        "{stderr}"
    );
    assert!(stderr.contains("blocked by ZCD_OFFLINE=1"), "{stderr}");
    // The check leaves nothing behind.
    let config = home.join(".config/zcd");
    let left: Vec<_> = std::fs::read_dir(&config)
        .expect("config dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left, Vec::<std::ffi::OsString>::new());
}

#[test]
fn graduate_and_downgrade_parse_their_flags_and_refuse_what_they_cannot_do() {
    let out = zcd()
        .args(["graduate", "--help"])
        .output()
        .expect("run zcd graduate --help");
    assert!(out.status.success(), "exit status: {:?}", out.status);
    // clap prints the binary's file name, which is `zcd.exe` on Windows.
    let help = String::from_utf8_lossy(&out.stdout).replace("Usage: zcd.exe ", "Usage: zcd ");
    insta::assert_snapshot!("zcd_graduate_help", help);
    let out = zcd()
        .args(["downgrade", "--help"])
        .output()
        .expect("run zcd downgrade --help");
    assert!(out.status.success(), "exit status: {:?}", out.status);
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("[possible values: neon, firestore]"),
        "{help}"
    );
    let out = zcd().arg("--help").output().expect("run zcd --help");
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("graduate") && help.contains("downgrade"),
        "{help}"
    );

    let home = tempfile::tempdir().expect("tempdir");
    let repo = tempfile::tempdir().expect("tempdir");
    let run = |args: &[&str]| {
        zcd()
            .args(args)
            .arg("--dir")
            .arg(repo.path())
            .env("ZCD_OFFLINE", "1")
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .output()
            .expect("run zcd")
    };
    // Without zcd.toml there is nothing to move.
    let out = run(&["graduate", "--share-billing-account"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no zcd.toml"), "{stderr}");

    std::fs::write(
        repo.path().join("zcd.toml"),
        "schema = 1\nname = \"shop\"\nrecipe = \"static\"\n",
    )
    .expect("manifest");
    // graduate refuses a zcd.toml without a project before any call to Google Cloud.
    for args in [
        &[
            "graduate",
            "shop",
            "--share-billing-account",
            "--stage",
            "create",
        ][..],
        &["graduate", "--share-billing-account"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("names no project"), "{stderr}");
    }
    // downgrade too: the app needs a zero-cost project to go back to.
    let out = run(&["downgrade", "shop", "--database", "neon"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("names no project"), "{stderr}");
    // Another app's name is refused.
    let out = run(&["downgrade", "blog"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("app blog is not the app of"), "{stderr}");

    // A usage error masks the billing account it echoes.
    let out = zcd()
        .args([
            "graduate",
            "--billing-account",
            "000000-000000-000000",
            "--share-billing-account",
        ])
        .output()
        .expect("run zcd");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for full in ACCOUNT_DATA {
        assert!(!stderr.contains(full), "{stderr}");
    }
}
