//! The human gate in front of `zcd down`.
//!
//! * `hooks/zcd-guard.sh`, the plugin's PreToolUse hook on Bash, answers `ask` for
//!   `zcd down --confirm` in every form tried (absolute path, `sh -c`, `bash -lc`, `&&`, env
//!   prefix) and for `zcd apply`, which executes a down plan. `zcd down` without `--confirm` only
//!   prints a plan and passes without a decision, like other harmless commands.
//! * `zcd down --confirm=<other>` is refused before anything is read.
//! * Without `--project`, the app's own zcd.toml names the project.

#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;

#[cfg(unix)] // runs the shell hook with sh
fn hook() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../hooks/zcd-guard.sh")
}

/// Runs the hook on a Bash tool call and returns its `permissionDecision`, `None` when it
/// stays silent (no decision: Claude Code's normal permission rules apply).
#[cfg(unix)] // runs the shell hook with sh
fn decision(command: &str) -> Option<String> {
    hook_answer(command, &[])?["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .map(str::to_owned)
}

/// Runs the hook with these environment variables (and no plugin root of the caller); `None`
/// when it prints nothing.
#[cfg(unix)] // runs the shell hook with sh
fn hook_answer(command: &str, env: &[(&str, &Path)]) -> Option<serde_json::Value> {
    let input = serde_json::json!({
        "session_id": "test",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command, "description": "test" },
    })
    .to_string();
    let mut child = Command::new("sh")
        .arg(hook())
        .env_remove("CLAUDE_PLUGIN_ROOT")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run sh hooks/zcd-guard.sh");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write hook input");
    let out = child.wait_with_output().expect("hook finished");
    assert!(
        out.status.success(),
        "{command}: exit {:?}, stderr {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8");
    if stdout.trim().is_empty() {
        return None;
    }
    let answer: serde_json::Value = serde_json::from_str(&stdout).expect("hook prints JSON");
    assert_eq!(answer["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    Some(answer)
}

#[cfg(unix)] // runs the shell hook with sh
#[test]
fn the_apply_prompt_shows_the_summary_of_the_stored_plan() {
    use zcd_core::plan::{PlanBody, StateSnapshot, store_plan};
    use zcd_core::ports::ProjectId;
    use zcd_core::reconcile::down::{DownChange, DownSpec};
    use zcd_core::store::DirPlanStore;

    let state = tempfile::tempdir().expect("tempdir");
    let store = DirPlanStore::new(state.path().join("zcd/plans"));
    let project = ProjectId::parse("zcd-e2e-0a1b2c").expect("project");
    let body = PlanBody::Down(Box::new(DownSpec {
        project: project.clone(),
        app: "example-static".into(),
        repository: None,
        delete_data: false,
        changes: vec![DownChange::DeleteService {
            service: "projects/zcd-e2e-0a1b2c/locations/europe-west1/services/example-static"
                .into(),
        }],
    }));
    let snapshot = StateSnapshot::of(&"observed").expect("snapshot");
    let stored = store_plan(
        &project,
        body,
        snapshot,
        &store,
        std::time::SystemTime::now(),
    )
    .expect("stored");

    // The plugin root as Claude Code sets it: bin/zcd is this build.
    let plugin = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(plugin.path().join("bin")).expect("bin");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_zcd"), plugin.path().join("bin/zcd"))
        .expect("link");

    let command = format!("zcd apply {}", stored.id);
    let answer = hook_answer(
        &command,
        &[
            ("CLAUDE_PLUGIN_ROOT", plugin.path()),
            ("XDG_STATE_HOME", state.path()),
            ("ZCD_OFFLINE", Path::new("1")),
        ],
    )
    .expect("asked");
    let output = &answer["hookSpecificOutput"];
    assert_eq!(output["permissionDecision"], "ask");
    let reason = output["permissionDecisionReason"].as_str().expect("reason");
    let short = format!("{}…{}", &stored.id.as_str()[..8], &stored.id.as_str()[60..]);
    for expected in [
        "zero-cent-deploy: `zcd apply` runs this plan:\nDOWN (irreversible) in zcd-e2e-0a1b2c: \
         removes app example-static, 1 changes\n",
        &format!("\nplan {short}, made "),
        "\n   1. delete Cloud Run service example-static (europe-west1)",
        "\nApprove only if this is what you want.",
    ] {
        assert!(reason.contains(expected), "{expected:?} in {reason}");
    }
    assert!(store.dir().join(format!("{}.json", stored.id)).is_file());
}

#[cfg(unix)] // runs the shell hook with sh
#[test]
fn deleting_an_app_always_asks_the_human() {
    for command in [
        "zcd down blog --confirm=blog",
        "zcd down --confirm blog blog",
        "/home/me/.local/bin/zcd down blog --confirm=blog",
        "~/.cache/zcd/bin/zcd down blog --confirm=blog",
        "sh -c 'zcd down blog --confirm=blog'",
        "bash -lc \"zcd down blog --confirm=blog\"",
        "cd ~/blog && zcd down blog --confirm=blog",
        "true; zcd down blog --confirm=blog",
        "ZCD_OFFLINE=0 zcd down blog --confirm=blog",
        "env FOO=1 zcd down blog --confirm=blog",
        "echo y | zcd down blog --confirm=blog",
        "(zcd down blog --confirm=blog)",
        "zcd down blog\nzcd apply 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "zcd apply 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "zcd apply 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef; echo $?",
    ] {
        assert_eq!(decision(command).as_deref(), Some("ask"), "{command}");
    }
}

#[cfg(unix)] // runs the shell hook with sh
#[test]
fn planning_and_harmless_commands_pass_without_a_decision() {
    for command in [
        "zcd down blog",
        "zcd down blog --project zcd-home-4f2a1c",
        "/home/me/.local/bin/zcd down blog",
        "sh -c 'zcd down blog'",
        "cd ~/blog && zcd down blog",
        "zcd deploy",
        "zcd schema",
        "zcdown blog",
        "git commit -m \"apply the down migration\"",
        "echo down",
        "cargo test -p zcd-core down",
    ] {
        assert_eq!(decision(command), None, "{command}");
    }
}

#[cfg(unix)] // runs the shell hook with sh
#[test]
fn plain_reading_lines_are_allowed() {
    for command in [
        "zcd plan show 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "zcd ls",
        "zcd audit --project zcd-home-4f2a1c",
    ] {
        assert_eq!(decision(command).as_deref(), Some("allow"), "{command}");
    }
    // Anything more on the line is not.
    for command in [
        "zcd ls\nrm -rf /tmp/x",
        "cd ~/blog && zcd ls",
        "zcd ls > out.txt",
    ] {
        assert_eq!(decision(command), None, "{command}");
    }
}

#[test]
fn confirm_must_repeat_the_app_name() {
    let home = std::env::temp_dir();
    let out = Command::new(env!("CARGO_BIN_EXE_zcd"))
        .args(["down", "blog", "--confirm=notes"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ZCD_OFFLINE", "1")
        .output()
        .expect("run zcd down");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--confirm=notes does not repeat the app name `blog`"),
        "{stderr}"
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn the_app_manifest_names_the_project_of_down() {
    let repo = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        repo.path().join("zcd.toml"),
        "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-e2e-0a1b2c\"\n",
    )
    .expect("manifest");
    let down = |app: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_zcd"))
            .args(["down", app])
            .current_dir(repo.path())
            .env("HOME", repo.path())
            .env("USERPROFILE", repo.path())
            .env("ZCD_OFFLINE", "1")
            .env_remove("GOOGLE_APPLICATION_CREDENTIALS")
            .output()
            .expect("run zcd down");
        assert_eq!(out.status.code(), Some(1), "offline: {out:?}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    // The manifest's project is used: no search for the shared host project.
    let stderr = down("blog");
    assert!(!stderr.contains("shared host project"), "{stderr}");
    // Another app's manifest does not name its project: the search runs (and fails offline).
    let stderr = down("notes");
    assert!(
        stderr.contains("cannot search for the shared host project"),
        "{stderr}"
    );
}

#[test]
fn an_invalid_app_name_is_refused_before_any_request() {
    let home = std::env::temp_dir();
    let out = Command::new(env!("CARGO_BIN_EXE_zcd"))
        .args(["down", "Not_An_App", "--project", "zcd-home-4f2a1c"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ZCD_OFFLINE", "1")
        .output()
        .expect("run zcd down");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("app name `Not_An_App` does not match"),
        "{stderr}"
    );
}
