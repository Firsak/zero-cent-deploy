//! Black-box: `zcd` never prints a credential it can see, and never writes one to disk.
//!
//! A sandbox HOME holds credentials whose every secret field carries a marker string: the user's
//! ADC file (client secret, refresh token), a service-account key named by
//! `GOOGLE_APPLICATION_CREDENTIALS`, docker's registry auth, a git remote with a token in its
//! URL, a GitHub token (or an app secret's value) on stdin, the Cloudflare, Neon and GitHub tokens in the environment, and
//! the Neon API key `zcd neon login` keeps in the config directory.
//! Stub `gcloud` and `gh` print marker tokens when asked for one. Each command runs offline
//! (`ZCD_OFFLINE=1`, so it fails at its first Google request) with a cleared environment; the
//! marker must not appear in stdout or stderr, nor in any file zcd wrote (plan files, state,
//! caches).
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const MARKER: &str = "LEAKMARKER7f3a";
/// The person's account in the planted ADC file and the billing account `init` is given: zcd
/// prints both masked only.
const ACCOUNT_EMAIL: &str = "dev@example.com";
const BILLING_ACCOUNT: &str = "000000-000000-000000";

/// Whether `text` shows the account's e-mail or the billing account ID in full.
fn shows_account(text: &str) -> bool {
    text.contains(ACCOUNT_EMAIL) || text.contains(BILLING_ACCOUNT)
}
const PROJECT: &str = "zcd-home-4f2a1c";

/// `git` from the test's own PATH: zcd reads the repository through it (local commands only).
fn real_git() -> PathBuf {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|dir| dir.join("git"))
        .find(|candidate| candidate.is_file())
        .expect("git on PATH (the tests need a local git repository)")
}

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, content).expect("write");
}

fn executable(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    write(path, script);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

struct Sandbox {
    root: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
    repo: PathBuf,
    key_file: PathBuf,
    token_file: PathBuf,
    /// Files this test wrote with the marker in them; everything else must stay clean.
    planted: Vec<PathBuf>,
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let bin = root.path().join("bin");
        let repo = root.path().join("repo");
        let adc = home.join(".config/gcloud/application_default_credentials.json");
        write(
            &adc,
            &serde_json::json!({
                "type": "authorized_user",
                "client_id": format!("{MARKER}-client.apps.googleusercontent.com"),
                "client_secret": format!("{MARKER}-client-secret"),
                "refresh_token": format!("1//{MARKER}-refresh-token"),
                "quota_project_id": "zcd-other-123456",
                "account": ACCOUNT_EMAIL,
            })
            .to_string(),
        );
        let docker = home.join(".docker/config.json");
        write(
            &docker,
            &serde_json::json!({
                "auths": {"europe-west1-docker.pkg.dev": {"auth": format!("{MARKER}-docker-auth")}},
                "credHelpers": {"europe-west1-docker.pkg.dev": "gcloud", "us-central1-docker.pkg.dev": "gcloud"},
            })
            .to_string(),
        );
        // The PEM armour is assembled at run time so that this file holds no key-shaped text.
        let armour = |edge: &str| format!("-----{edge} {} KEY-----", "PRIVATE");
        let key_file = root.path().join("sa-key.json");
        write(
            &key_file,
            &serde_json::json!({
                "type": "service_account",
                "project_id": PROJECT,
                "private_key_id": format!("{MARKER}-key-id"),
                "private_key": format!("{}\n{MARKER}-key\n{}\n", armour("BEGIN"), armour("END")),
                "client_email": format!("ci@{PROJECT}.iam.gserviceaccount.com"),
                "client_id": "100000000000000000001",
            })
            .to_string(),
        );
        let token_file = root.path().join("github-token.txt");
        write(
            &token_file,
            &format!("github_pat_11{MARKER}_abcdefghijklmnopqrstuvwxyz0123456789\n"),
        );
        // Stubs: a token only when one is asked for, a version line otherwise.
        executable(
            &bin.join("gcloud"),
            &format!(
                "#!/bin/sh\nif [ \"$1 $2\" = \"auth print-access-token\" ]; then echo \"ya29.{MARKER}-gcloud\"; \
                 else echo \"Google Cloud SDK 999.0.0\"; fi\n"
            ),
        );
        executable(
            &bin.join("gh"),
            &format!(
                "#!/bin/sh\nif [ \"$1 $2\" = \"auth token\" ]; then echo \"gho_{MARKER}\"; \
                 else echo \"gh: stub\" >&2; exit 1; fi\n"
            ),
        );
        executable(&bin.join("docker"), "#!/bin/sh\necho \"docker stub 1.0\"\n");
        std::os::unix::fs::symlink(real_git(), bin.join("git")).expect("symlink git");

        write(
            &repo.join("zcd.toml"),
            &format!(
                "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"{PROJECT}\"\n\
                 [deploy]\nbranch = \"main\"\n[route]\ndomain = \"blog.example.com\"\npath = \"/\"\n\
                 [preview]\nbranch = \"preview\"\nauth = \"basic\"\n"
            ),
        );
        write(&repo.join("public/index.html"), "<h1>hello</h1>\n");
        let git = |args: &[&str]| {
            let status = Command::new(real_git())
                .args(args)
                .current_dir(&repo)
                .env_clear()
                .env("HOME", &home)
                .stdout(Stdio::null())
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&[
            "remote",
            "add",
            "origin",
            &format!("https://x-access-token:{MARKER}-remote@github.com/Firsak/blog.git"),
        ]);
        let planted = vec![
            adc,
            docker,
            key_file.clone(),
            token_file.clone(),
            repo.join(".git/config"),
            bin.join("gcloud"),
            bin.join("gh"),
        ];
        Self {
            root,
            home,
            bin,
            repo,
            key_file,
            token_file,
            planted,
        }
    }

    /// Runs `zcd` offline with a cleared environment plus `extra`.
    fn zcd(&self, args: &[OsString], extra: &[(&str, OsString)], stdin: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zcd"));
        command
            .args(args)
            .current_dir(&self.repo)
            .env_clear()
            .env("PATH", &self.bin)
            .env("HOME", &self.home)
            .env("ZCD_OFFLINE", "1")
            .env("CLOUDFLARE_API_TOKEN", format!("{MARKER}-cloudflare"))
            .env("NEON_API_KEY", format!("{MARKER}-neon"))
            .env("GH_TOKEN", format!("{MARKER}-gh-env"))
            .env("GITHUB_TOKEN", format!("{MARKER}-github-env"));
        for (key, value) in extra {
            command.env(key, value);
        }
        command.stdin(match stdin {
            Some(path) => Stdio::from(fs::File::open(path).expect("stdin file")),
            None => Stdio::null(),
        });
        command.output().expect("run zcd")
    }

    /// Every file under the sandbox that holds the marker but was not planted by the test.
    fn files_with_marker(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).expect("read dir") {
                let path = entry.expect("entry").path();
                let meta = fs::symlink_metadata(&path).expect("metadata");
                if meta.is_dir() {
                    walk(&path, found);
                } else if meta.is_file()
                    && fs::read(&path)
                        .map(|bytes| String::from_utf8_lossy(&bytes).contains(MARKER))
                        .unwrap_or(false)
                {
                    found.push(path);
                }
            }
        }
        let mut found = Vec::new();
        walk(self.root.path(), &mut found);
        found.retain(|path| !self.planted.contains(path));
        found
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn no_command_prints_or_stores_a_credential() {
    let mut sandbox = Sandbox::new();
    // An api-neon app (zcd neon link reads only its zcd.toml) and the key `zcd neon login`
    // stored, private to the user.
    let neon_app = sandbox.root.path().join("neon-app");
    write(
        &neon_app.join("zcd.toml"),
        &format!("schema = 1\nname = \"todo\"\nrecipe = \"api-neon\"\nproject = \"{PROJECT}\"\n"),
    );
    let stored_key = sandbox.home.join(".config/zcd/neon-api-key");
    write(&stored_key, &format!("napi_{MARKER}_stored\n"));
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stored_key, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    sandbox.planted.push(stored_key.clone());
    let neon_app = neon_app.into_os_string();
    // An api-postgres-micro app: `zcd postgres init` creates a password it must never print.
    let postgres_app = sandbox.root.path().join("postgres-app");
    write(
        &postgres_app.join("zcd.toml"),
        &format!(
            "schema = 1\nname = \"todo\"\nrecipe = \"api-postgres-micro\"\nproject = \"{PROJECT}\"\n"
        ),
    );
    let postgres_app = postgres_app.into_os_string();
    let repo = sandbox.repo.as_os_str().to_owned();
    let manifest = sandbox.repo.join("zcd.toml").into_os_string();
    let commands: Vec<(Vec<OsString>, Option<&Path>)> = vec![
        (args(&["debug", "whoami", "--project", PROJECT]), None),
        (args(&["doctor", "--project", PROJECT]), None),
        (args(&["ls"]), None),
        (args(&["ls", "--json", "--project", PROJECT]), None),
        (args(&["audit", "--project", PROJECT]), None),
        (args(&["audit", "--json", "--project", PROJECT]), None),
        (
            [args(&["deploy", "--dir"]), vec![repo.clone()]].concat(),
            None,
        ),
        (
            [
                args(&["deploy", "--preview", "--rotate-password", "--dir"]),
                vec![repo.clone()],
            ]
            .concat(),
            None,
        ),
        (
            [
                args(&[
                    "deploy",
                    "--preview",
                    "--rotate-password",
                    "--print-password",
                    "--dir",
                ]),
                vec![repo.clone()],
            ]
            .concat(),
            None,
        ),
        (args(&["killswitch", "status", "--project", PROJECT]), None),
        (args(&["revive", "--project", PROJECT]), None),
        (
            [
                args(&["down", "blog", "--project", PROJECT, "--repo"]),
                vec![repo.clone()],
            ]
            .concat(),
            None,
        ),
        (
            [args(&["route", "--manifest"]), vec![manifest.clone()]].concat(),
            None,
        ),
        (
            [
                args(&["domain", "blog.example.com", "--apply-dns", "--manifest"]),
                vec![manifest.clone()],
            ]
            .concat(),
            None,
        ),
        (
            [
                args(&["ci", "--project", PROJECT, "--dir"]),
                vec![repo.clone()],
                args(&["--github-owner-id", "1", "--github-repository-id", "2"]),
            ]
            .concat(),
            None,
        ),
        (
            [
                args(&["ci", "--set-github-token", "--project", PROJECT, "--dir"]),
                vec![repo.clone()],
            ]
            .concat(),
            Some(sandbox.token_file.as_path()),
        ),
        (
            [
                args(&["neon", "link", "quiet-river-12345678", "--dir"]),
                vec![neon_app.clone()],
            ]
            .concat(),
            None,
        ),
        (
            [
                args(&["neon", "link", "quiet-river-12345678", "--dir"]),
                vec![repo.clone()],
            ]
            .concat(),
            None,
        ),
        // NEON_API_KEY is set: checked with Neon (refused offline), nothing stored.
        (args(&["neon", "login"]), None),
        // An app secret's value on stdin: refused offline before anything is stored.
        (
            [
                args(&["secret", "set", "blog", "API_KEY", "--dir"]),
                vec![repo.clone()],
            ]
            .concat(),
            Some(sandbox.token_file.as_path()),
        ),
        (
            [
                args(&[
                    "secret",
                    "set",
                    "blog",
                    "API_KEY",
                    "--accept-cost",
                    "--project",
                    PROJECT,
                    "--dir",
                ]),
                vec![repo.clone()],
            ]
            .concat(),
            Some(sandbox.token_file.as_path()),
        ),
        (args(&["secret", "ls", "blog", "--project", PROJECT]), None),
        (
            args(&["secret", "rm", "blog", "API_KEY", "--project", PROJECT]),
            None,
        ),
        (
            [
                args(&["postgres", "init", "--dir"]),
                vec![postgres_app.clone()],
            ]
            .concat(),
            None,
        ),
        (
            [
                args(&["postgres", "init", "--accept-free-tier-vm", "--dir"]),
                vec![postgres_app.clone()],
            ]
            .concat(),
            None,
        ),
    ];
    let key_file = sandbox.key_file.clone().into_os_string();
    let environments: [Vec<(&str, OsString)>; 3] = [
        // The user's ADC file.
        Vec::new(),
        // A key file named by GOOGLE_APPLICATION_CREDENTIALS: refused.
        vec![("GOOGLE_APPLICATION_CREDENTIALS", key_file.clone())],
        // The same key file, explicitly allowed.
        vec![
            ("GOOGLE_APPLICATION_CREDENTIALS", key_file),
            ("ZCD_ALLOW_CREDENTIALS_ENV", "1".into()),
        ],
    ];

    // `init` waits out its retries before it gives up offline (about 13 s): run it once.
    let init = args(&[
        "init",
        "--project",
        PROJECT,
        "--billing-account",
        BILLING_ACCOUNT,
    ]);
    let runs_of = environments
        .iter()
        .flat_map(|env| {
            commands
                .iter()
                .map(move |(command, stdin)| (command, *stdin, env))
        })
        .chain(std::iter::once((&init, None, &environments[0])));
    let mut runs = 0;
    for (command, stdin, env) in runs_of {
        let out = sandbox.zcd(command, env, stdin);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.code().is_some(),
            "{command:?} {env:?}: killed by a signal"
        );
        assert!(
            !stdout.contains(MARKER) && !stderr.contains(MARKER),
            "{command:?} {env:?} printed a credential:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !shows_account(&stdout) && !shows_account(&stderr),
            "{command:?} {env:?} printed the account unmasked:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        runs += 1;
    }
    assert_eq!(runs, commands.len() * environments.len() + 1);

    // Without NEON_API_KEY the stored key is used, and never shown either.
    let no_env_key = [("NEON_API_KEY", OsString::new())];
    let stored_key_commands: Vec<(Vec<OsString>, Option<&Path>)> = vec![
        (args(&["ls"]), None),
        (args(&["ls", "--json"]), None),
        (
            [
                args(&[
                    "neon",
                    "link",
                    "quiet-river-12345678",
                    "--branch",
                    "main",
                    "--dir",
                ]),
                vec![neon_app.clone()],
            ]
            .concat(),
            None,
        ),
        // No key in the environment and no terminal: refused, nothing read or stored.
        (args(&["neon", "login"]), Some(sandbox.token_file.as_path())),
    ];
    for (command, stdin) in &stored_key_commands {
        let out = sandbox.zcd(command, &no_env_key, *stdin);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(MARKER) && !stderr.contains(MARKER),
            "{command:?} printed the stored key:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !shows_account(&stdout) && !shows_account(&stderr),
            "{command:?} printed the account unmasked:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    // Not vacuous: `zcd ls` did find the stored key (Neon is asked, and refused offline).
    let ls = sandbox.zcd(&args(&["ls"]), &no_env_key, None);
    let text = String::from_utf8_lossy(&ls.stdout);
    assert!(
        text.contains("Neon projects: network access to console.neon.tech blocked"),
        "stored key not used:\n{text}"
    );
    let login = sandbox.zcd(
        &args(&["neon", "login"]),
        &no_env_key,
        Some(sandbox.token_file.as_path()),
    );
    let text = String::from_utf8_lossy(&login.stderr);
    assert!(text.contains("no Neon API key"), "{text}");
    assert!(!login.status.success());

    // Not vacuous: zcd did read the planted files, and shows the account masked.
    let whoami = sandbox.zcd(&args(&["debug", "whoami", "--project", PROJECT]), &[], None);
    let text = String::from_utf8_lossy(&whoami.stdout);
    assert!(
        text.contains("de…@example.com") && !shows_account(&text),
        "ADC file not read:\n{text}"
    );
    let doctor = sandbox.zcd(&args(&["doctor", "--project", PROJECT]), &[], None);
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        text.contains("docker can log in to"),
        "docker config not read:\n{text}"
    );

    assert_eq!(sandbox.files_with_marker(), Vec::<PathBuf>::new());
    // Offline, no deploy gets far enough to draw a preview password: no password file either.
    let config = sandbox.home.join(".config/zcd");
    let password_files: Vec<_> = fs::read_dir(&config)
        .expect("config dir")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name.to_string_lossy().ends_with(".password"))
        .collect();
    assert_eq!(password_files, Vec::<OsString>::new());

    // `zcd neon logout` deletes the stored key and prints nothing of it.
    let logout = sandbox.zcd(&args(&["neon", "logout"]), &no_env_key, None);
    let text = String::from_utf8_lossy(&logout.stdout);
    assert!(logout.status.success(), "{text}");
    assert!(text.contains("deleted the Neon API key"), "{text}");
    assert!(!text.contains(MARKER), "{text}");
    assert!(!stored_key.exists());
}
