//! [`RemoteBranchFile`] over the local `git`: a file as pushed to a branch of `origin`.
//!
//! ```text
//! git -C <repo> fetch --quiet --no-tags origin +refs/heads/<branch>:refs/remotes/origin/<branch>
//! git -C <repo> cat-file -t refs/remotes/origin/<branch>:<path>
//! git -C <repo> cat-file blob refs/remotes/origin/<branch>:<path>
//! ```
//!
//! * The explicit refspec updates the remote-tracking branch whatever `remote.origin.fetch`
//!   says. A branch the remote does not have is `None`, like a path the branch does not hold.
//! * `cat-file blob` hands out the committed bytes exactly (`git show` could apply a text
//!   conversion filter); `cat-file -t` first tells a missing path from a failure.
//! * `GIT_TERMINAL_PROMPT=0`: git fails instead of waiting for a password nobody types.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::Duration;

use async_trait::async_trait;
use zcd_core::ports::{PortError, RemoteBranchFile};

/// Upper bound for one git command (a fetch of a pet project takes seconds).
const GIT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Files of the `origin` remote of a local git repository.
#[derive(Debug, Clone)]
pub struct GitRemoteBranch {
    repo: PathBuf,
    program: OsString,
}

impl GitRemoteBranch {
    /// Reader for the repository at `repo` with the `git` on PATH.
    pub fn new(repo: impl Into<PathBuf>) -> Self {
        Self::with_program(repo, "git")
    }

    /// Reader that runs `program` instead of `git` (tests).
    pub fn with_program(repo: impl Into<PathBuf>, program: impl Into<OsString>) -> Self {
        Self {
            repo: repo.into(),
            program: program.into(),
        }
    }

    async fn git(&self, args: &[&str]) -> Result<Output, PortError> {
        let mut command = tokio::process::Command::new(zcd_gcp::program::resolve(&self.program));
        command
            .arg("-C")
            .arg(&self.repo)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        tokio::time::timeout(GIT_TIMEOUT, crate::process::output(&mut command))
            .await
            .map_err(|_| PortError::Unavailable {
                message: format!("git {} did not finish in 5 min", args[0]),
            })?
            .map_err(|err| PortError::FailedPrecondition {
                message: format!("cannot run {}: {err}", self.program.to_string_lossy()),
            })
    }
}

/// A branch name git accepts and that cannot be read as an option or a revision expression.
fn branch_name(branch: &str) -> Result<&str, PortError> {
    let valid = !branch.is_empty()
        && !branch.starts_with(['-', '/'])
        && !branch.ends_with(['/', '.'])
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && branch.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        });
    if valid {
        Ok(branch)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{branch}` is not a git branch name"),
        })
    }
}

/// A relative path inside the tree: `/`-separated, no empty, `.` or `..` segment.
fn tree_path(path: &str) -> Result<&str, PortError> {
    let valid = !path.is_empty()
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
    if valid {
        Ok(path)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{path}` is not a relative path in the repository"),
        })
    }
}

/// The last non-empty line of stderr.
fn reason(output: &Output) -> String {
    crate::docker::last_line(&String::from_utf8_lossy(&output.stderr))
}

/// `git fetch` stderr for a branch the remote does not have.
fn missing_remote_ref(stderr: &str) -> bool {
    stderr
        .to_ascii_lowercase()
        .contains("couldn't find remote ref")
}

#[async_trait]
impl RemoteBranchFile for GitRemoteBranch {
    async fn fetch_file(&self, branch: &str, path: &str) -> Result<Option<Vec<u8>>, PortError> {
        let branch = branch_name(branch)?;
        let path = tree_path(path)?;
        let refspec = format!("+refs/heads/{branch}:refs/remotes/origin/{branch}");
        let fetched = self
            .git(&["fetch", "--quiet", "--no-tags", "origin", &refspec])
            .await?;
        if !fetched.status.success() {
            if missing_remote_ref(&String::from_utf8_lossy(&fetched.stderr)) {
                return Ok(None);
            }
            return Err(PortError::Unavailable {
                message: format!(
                    "git fetch of branch {branch} from origin failed: {}",
                    reason(&fetched)
                ),
            });
        }
        let object = format!("refs/remotes/origin/{branch}:{path}");
        let kind = self.git(&["cat-file", "-t", &object]).await?;
        if !kind.status.success() {
            return Ok(None);
        }
        let kind = String::from_utf8_lossy(&kind.stdout).trim().to_owned();
        if kind != "blob" {
            return Err(PortError::InvalidArgument {
                message: format!("{path} on branch {branch} is a {kind}, not a file"),
            });
        }
        let blob = self.git(&["cat-file", "blob", &object]).await?;
        if !blob.status.success() {
            return Err(PortError::Unavailable {
                message: format!(
                    "git cat-file of {path} on branch {branch} failed: {}",
                    reason(&blob)
                ),
            });
        }
        Ok(Some(blob.stdout))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::path::Path;

    use super::*;

    #[test]
    fn branch_names_cannot_become_options_or_revisions() {
        for branch in ["main", "preview", "feature/x-1", "v0.3"] {
            assert_eq!(branch_name(branch), Ok(branch));
        }
        for branch in [
            "",
            "-x",
            "--upload-pack=evil",
            "/main",
            "main/",
            "a..b",
            "a//b",
            "main@{1}",
            "main~1",
            "a:b",
            "a b",
            "x.lock",
            "a\\b",
        ] {
            assert!(branch_name(branch).is_err(), "{branch}");
        }
    }

    #[test]
    fn paths_stay_inside_the_tree() {
        assert_eq!(
            tree_path(".github/workflows/zcd.yml"),
            Ok(".github/workflows/zcd.yml")
        );
        for path in ["", "/etc/passwd", "a//b", "../x", "a/./b", "a\\b", "a\nb"] {
            assert!(tree_path(path).is_err(), "{path:?}");
        }
    }

    /// Runs `git` in `dir` and panics on failure.
    #[cfg(unix)]
    fn run(dir: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git runs");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A bare `origin`, a clone that pushes `preview` with a workflow file, and a second clone
    /// (the user's working copy) that has not fetched it yet.
    #[cfg(unix)]
    #[test]
    fn reads_the_pushed_bytes_of_a_branch_and_none_for_what_is_missing() {
        let root = tempfile::tempdir().expect("tempdir");
        let origin = root.path().join("origin.git");
        let pusher = root.path().join("pusher");
        let user = root.path().join("user");
        std::fs::create_dir_all(&origin).expect("origin dir");
        run(
            &origin,
            &["init", "--quiet", "--bare", "--initial-branch=main"],
        );
        let origin_url = origin.to_string_lossy().into_owned();
        run(
            root.path(),
            &["clone", "--quiet", &origin_url, &pusher.to_string_lossy()],
        );
        run(&pusher, &["config", "user.email", "zcd@example.invalid"]);
        run(&pusher, &["config", "user.name", "zcd test"]);
        std::fs::write(pusher.join("README.md"), "app\n").expect("readme");
        run(&pusher, &["add", "README.md"]);
        run(&pusher, &["commit", "--quiet", "-m", "first"]);
        run(&pusher, &["push", "--quiet", "origin", "HEAD:main"]);
        run(
            root.path(),
            &["clone", "--quiet", &origin_url, &user.to_string_lossy()],
        );

        let workflow = b"name: zcd\r\non: push\n\xff\n";
        std::fs::create_dir_all(pusher.join(".github/workflows")).expect("dirs");
        std::fs::write(pusher.join(".github/workflows/zcd.yml"), workflow).expect("workflow");
        run(&pusher, &["add", "."]);
        run(&pusher, &["commit", "--quiet", "-m", "workflow"]);
        run(&pusher, &["push", "--quiet", "origin", "HEAD:preview"]);

        let reader = GitRemoteBranch::new(&user);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let fetched = runtime
            .block_on(reader.fetch_file("preview", ".github/workflows/zcd.yml"))
            .expect("fetched");
        assert_eq!(fetched.as_deref(), Some(&workflow[..]));
        assert_eq!(
            runtime
                .block_on(reader.fetch_file("main", ".github/workflows/zcd.yml"))
                .expect("read"),
            None
        );
        assert_eq!(
            runtime
                .block_on(reader.fetch_file("no-such-branch", "README.md"))
                .expect("read"),
            None
        );
        assert!(matches!(
            runtime.block_on(reader.fetch_file("preview", ".github")),
            Err(PortError::InvalidArgument { .. })
        ));
        assert!(matches!(
            runtime.block_on(reader.fetch_file("--upload-pack=x", "README.md")),
            Err(PortError::InvalidArgument { .. })
        ));

        let elsewhere = GitRemoteBranch::new(root.path().join("not-a-repo"));
        assert!(matches!(
            runtime.block_on(elsewhere.fetch_file("main", "README.md")),
            Err(PortError::Unavailable { .. })
        ));
        let no_git = GitRemoteBranch::with_program(&user, root.path().join("no-git"));
        assert!(matches!(
            runtime.block_on(no_git.fetch_file("main", "README.md")),
            Err(PortError::FailedPrecondition { .. })
        ));
    }
}
