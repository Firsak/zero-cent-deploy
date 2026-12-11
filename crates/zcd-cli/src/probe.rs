//! Host probes for `zcd doctor` and `zcd debug whoami`: PATH lookups, short local commands,
//! environment variables and files.
//!
//! Everything those commands learn about the machine goes through [`Probe`], so their tests run
//! against [`fake::FakeProbe`] and never depend on what the host has installed.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;

/// Upper bound for one probe command (`gcloud config get-value account` starts Python).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Result of a finished command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit status 0.
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// First non-empty line of stderr (tools print their reason there).
    pub fn first_stderr_line(&self) -> &str {
        first_line(&self.stderr).unwrap_or("no error output")
    }
}

/// First non-empty, trimmed line of `text`.
pub fn first_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|line| !line.is_empty())
}

/// What `doctor` and `debug whoami` may ask the host.
#[async_trait]
pub trait Probe: Send + Sync {
    /// Path of `program` if an executable of that name is on `PATH`.
    fn which(&self, program: &str) -> Option<PathBuf>;
    /// Runs a short local command with stdin closed. `Err` when it cannot be started or does not
    /// finish in time.
    async fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String>;
    /// Environment variable; `None` when unset.
    fn env(&self, name: &str) -> Option<OsString>;
    /// Whether `path` exists.
    fn exists(&self, path: &Path) -> bool;
    /// Reads a small text file.
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    /// `std::env::consts::OS` of the host (`linux`, `macos`, ...).
    fn os(&self) -> &str;
    /// Running on GCE / Cloud Run, where ADC falls back to the metadata server.
    fn on_google_infrastructure(&self) -> bool;
}

/// The real host.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemProbe;

#[async_trait]
impl Probe for SystemProbe {
    #[cfg(unix)]
    fn which(&self, program: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(program))
            .find(|candidate| is_executable(candidate))
    }

    /// On Windows `gcloud` is `gcloud.cmd`: the name is tried with each `PATHEXT` extension.
    #[cfg(windows)]
    fn which(&self, program: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        let pathext = std::env::var_os("PATHEXT");
        zcd_core::host::windows_candidates(
            std::ffi::OsStr::new(program),
            std::env::split_paths(&path),
            pathext.as_deref(),
        )
        .into_iter()
        .find(|candidate| is_executable(candidate))
    }

    async fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let mut command = tokio::process::Command::new(zcd_gcp::program::resolve(program));
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let shown = format!("{program} {}", args.join(" "));
        let output = tokio::time::timeout(COMMAND_TIMEOUT, crate::process::output(&mut command))
            .await
            .map_err(|_| format!("`{shown}` did not finish within {COMMAND_TIMEOUT:?}"))?
            .map_err(|err| format!("cannot run `{shown}`: {err}"))?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn env(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn os(&self) -> &str {
        std::env::consts::OS
    }

    fn on_google_infrastructure(&self) -> bool {
        zcd_gcp::auth::on_google_infrastructure()
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Windows starts a file by name only when its extension is one of `PATHEXT`.
#[cfg(windows)]
fn is_executable(path: &Path) -> bool {
    let pathext = std::env::var_os("PATHEXT");
    path.is_file() && zcd_core::host::has_executable_extension(path, pathext.as_deref())
}

#[cfg(test)]
pub mod fake {
    //! In-memory [`Probe`] for the `doctor` / `whoami` tests.

    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    /// The user's ADC file on the fake hosts (`HOME=/home/dev`).
    pub const ADC_PATH: &str = "/home/dev/.config/gcloud/application_default_credentials.json";

    /// Synthetic `authorized_user` ADC file for `dev@example.com` (no real credential material).
    pub fn adc_json(quota_project: &str) -> String {
        format!(
            r#"{{"type":"authorized_user","account":"dev@example.com","client_id":"x","client_secret":"s","refresh_token":"r","quota_project_id":"{quota_project}"}}"#
        )
    }

    /// A host described entirely in memory. Commands that were not set up fail, so a test
    /// cannot silently depend on an unplanned probe.
    #[derive(Default)]
    pub struct FakeProbe {
        programs: BTreeMap<String, PathBuf>,
        commands: BTreeMap<String, Result<CommandOutput, String>>,
        env: BTreeMap<String, OsString>,
        files: BTreeMap<PathBuf, Result<String, io::ErrorKind>>,
        os: String,
        on_google: bool,
        runs: Mutex<Vec<String>>,
        touched: Mutex<Vec<PathBuf>>,
    }

    fn key(program: &str, args: &[&str]) -> String {
        std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ")
    }

    impl FakeProbe {
        /// Empty Linux host: nothing installed, no variables, no files.
        pub fn linux() -> Self {
            Self {
                os: "linux".into(),
                ..Self::default()
            }
        }

        /// `program` is installed at `/usr/bin/<program>` (spelled out, so that the path reads
        /// the same on a Windows test host).
        pub fn program(mut self, program: &str) -> Self {
            self.programs
                .insert(program.into(), PathBuf::from(format!("/usr/bin/{program}")));
            self
        }

        /// `program args…` succeeds and prints `stdout`.
        pub fn command_ok(mut self, program: &str, args: &[&str], stdout: &str) -> Self {
            self.commands.insert(
                key(program, args),
                Ok(CommandOutput {
                    success: true,
                    stdout: stdout.into(),
                    stderr: String::new(),
                }),
            );
            self
        }

        /// `program args…` exits non-zero with `stderr`.
        pub fn command_fails(mut self, program: &str, args: &[&str], stderr: &str) -> Self {
            self.commands.insert(
                key(program, args),
                Ok(CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: stderr.into(),
                }),
            );
            self
        }

        /// Sets an environment variable.
        pub fn env(mut self, name: &str, value: &str) -> Self {
            self.env.insert(name.into(), value.into());
            self
        }

        /// A readable file.
        pub fn file(mut self, path: &str, contents: &str) -> Self {
            self.files.insert(path.into(), Ok(contents.into()));
            self
        }

        /// A file that exists but cannot be read.
        pub fn unreadable(mut self, path: &str, error: io::ErrorKind) -> Self {
            self.files.insert(path.into(), Err(error));
            self
        }

        /// Another operating system.
        pub fn os(mut self, os: &str) -> Self {
            self.os = os.into();
            self
        }

        /// Commands run so far, as `program arg…` strings.
        pub fn runs(&self) -> Vec<String> {
            self.runs.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        /// Paths checked or read so far.
        pub fn touched(&self) -> Vec<PathBuf> {
            self.touched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn touch(&self, path: &Path) {
            self.touched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(path.to_owned());
        }
    }

    #[async_trait]
    impl Probe for FakeProbe {
        fn which(&self, program: &str) -> Option<PathBuf> {
            self.programs.get(program).cloned()
        }

        async fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
            let key = key(program, args);
            self.runs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(key.clone());
            self.commands
                .get(&key)
                .cloned()
                .unwrap_or_else(|| Err(format!("`{key}` is not set up in this FakeProbe")))
        }

        fn env(&self, name: &str) -> Option<OsString> {
            self.env.get(name).cloned()
        }

        fn exists(&self, path: &Path) -> bool {
            self.touch(path);
            self.files.contains_key(path)
        }

        fn read_to_string(&self, path: &Path) -> io::Result<String> {
            self.touch(path);
            match self.files.get(path) {
                Some(Ok(contents)) => Ok(contents.clone()),
                Some(Err(kind)) => Err(io::Error::from(*kind)),
                None => Err(io::Error::from(io::ErrorKind::NotFound)),
            }
        }

        fn os(&self) -> &str {
            &self.os
        }

        fn on_google_infrastructure(&self) -> bool {
            self.on_google
        }
    }
}
