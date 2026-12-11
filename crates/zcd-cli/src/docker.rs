//! [`ImageBuilder`] over the local `docker buildx` (the kill switch image).
//!
//! The in-memory build context is written to a private temporary directory, then:
//!
//! ```text
//! docker buildx build --platform linux/amd64 --provenance=false --sbom=false --push \
//!     --tag <image> --metadata-file <tmp>/metadata.json <tmp>/context
//! ```
//!
//! * `--provenance=false --sbom=false`: a plain image manifest, no attestation manifests that
//!   would count against the Artifact Registry free storage.
//! * The pushed digest comes from the metadata file (`containerimage.digest`).
//! * zcd never runs `gcloud auth configure-docker` itself: a refused push is reported with that
//!   command as the fix.

use std::ffi::OsString;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use zcd_core::ports::{BuildContext, DockerImageRef, ImageBuilder, PortError};

/// Upper bound for one build and push (pip install of the kill switch takes a minute or two).
const BUILD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// `docker buildx` image builder.
#[derive(Debug, Clone)]
pub struct DockerBuildx {
    program: OsString,
}

impl Default for DockerBuildx {
    fn default() -> Self {
        Self::new("docker")
    }
}

impl DockerBuildx {
    /// Builder that runs `program` (normally `docker`; tests pass a stand-in script).
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

/// Registry host of an Artifact Registry image, e.g. `us-central1-docker.pkg.dev`.
pub fn registry_host(image: &DockerImageRef) -> String {
    format!("{}-docker.pkg.dev", image.repository.location)
}

/// Arguments after the program name.
pub fn build_args(
    image: &DockerImageRef,
    platform: &str,
    metadata: &Path,
    context: &Path,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "buildx",
        "build",
        "--platform",
        platform,
        "--provenance=false",
        "--sbom=false",
        "--push",
        "--tag",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    args.push(image.to_string().into());
    args.push("--metadata-file".into());
    args.push(metadata.as_os_str().to_owned());
    args.push(context.as_os_str().to_owned());
    args
}

/// The last non-empty line of a command's stderr.
pub fn last_line(stderr: &str) -> String {
    stderr
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .unwrap_or("no error output")
        .to_owned()
}

/// Maps a failed build to a port error; a refused push names the docker auth command and the
/// command to `rerun` afterwards. A registry role granted minutes ago (for example by `zcd ci`,
/// seen live in a CI deploy right after it) is refused the same way until Google applies it,
/// so the message names that cause first.
pub fn build_failure(image: &DockerImageRef, stderr: &str, rerun: &str) -> PortError {
    let lower = stderr.to_ascii_lowercase();
    let reason = last_line(stderr);
    let refused = [
        "unauthorized",
        "denied",
        "authentication required",
        "403 forbidden",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if refused {
        PortError::PermissionDenied {
            message: format!(
                "docker could not push {image} ({reason}). If its registry role was granted in \
                 the last few minutes (for example by `zcd ci`), Google may still be applying \
                 it: wait about 5 minutes and run {rerun} again. Otherwise let docker use your \
                 gcloud login for the registry, then run {rerun} again: gcloud auth \
                 configure-docker {}",
                registry_host(image)
            ),
        }
    } else {
        PortError::FailedPrecondition {
            message: format!("docker buildx build of {image} failed: {reason}"),
        }
    }
}

/// `containerimage.digest` from the buildx metadata file.
pub fn digest_from_metadata(json: &[u8]) -> Result<String, PortError> {
    let unsupported = |message: String| PortError::Unsupported { message };
    let value: serde_json::Value = serde_json::from_slice(json)
        .map_err(|err| unsupported(format!("docker buildx metadata is not JSON: {err}")))?;
    let digest = value
        .get("containerimage.digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| unsupported("docker buildx metadata has no containerimage.digest".into()))?;
    let hex = digest.strip_prefix("sha256:").unwrap_or("");
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(digest.to_owned())
    } else {
        Err(unsupported(format!("unexpected image digest `{digest}`")))
    }
}

/// Writes the context files below `root` (paths were validated by [`BuildContext::new`]).
fn write_context(context: &BuildContext, root: &Path) -> std::io::Result<()> {
    for file in context.files() {
        let path = root.join(&file.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, &file.bytes)?;
    }
    Ok(())
}

#[async_trait]
impl ImageBuilder for DockerBuildx {
    async fn build_and_push(
        &self,
        context: &BuildContext,
        image: &DockerImageRef,
    ) -> Result<String, PortError> {
        let local = |what: &str, err: std::io::Error| PortError::FailedPrecondition {
            message: format!("{what}: {err}"),
        };
        let temp = tempfile::Builder::new()
            .prefix("zcd-build-")
            .tempdir()
            .map_err(|err| local("cannot create a temporary build directory", err))?;
        let root = temp.path().join("context");
        let metadata = temp.path().join("metadata.json");
        write_context(context, &root)
            .map_err(|err| local("cannot write the build context", err))?;

        let mut command = tokio::process::Command::new(zcd_gcp::program::resolve(&self.program));
        command
            .args(build_args(image, context.platform(), &metadata, &root))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(BUILD_TIMEOUT, crate::process::output(&mut command))
            .await
            .map_err(|_| PortError::Unavailable {
                message: format!("docker buildx build of {image} did not finish in 30 min"),
            })?
            .map_err(|err| PortError::FailedPrecondition {
                message: format!(
                    "cannot run {}: {err} (zcd builds the kill-switch image with docker buildx; \
                     see `zcd doctor`)",
                    self.program.to_string_lossy()
                ),
            })?;
        if !output.status.success() {
            return Err(build_failure(
                image,
                &String::from_utf8_lossy(&output.stderr),
                "zcd init",
            ));
        }
        let json = std::fs::read(&metadata)
            .map_err(|err| local("docker buildx wrote no metadata file", err))?;
        digest_from_metadata(&json)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::path::PathBuf;

    #[cfg(unix)]
    use zcd_core::ports::BuildFile;
    use zcd_core::ports::{ProjectId, RepositoryName};

    use super::*;

    fn image() -> DockerImageRef {
        DockerImageRef {
            repository: RepositoryName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                location: "us-central1".into(),
                repository: "zcd-system".into(),
            },
            package: "killswitch".into(),
            tag: "src-0123456789ab".into(),
        }
    }

    #[test]
    fn arguments_build_for_amd64_without_attestations_and_push() {
        let args = build_args(
            &image(),
            "linux/amd64",
            Path::new("/tmp/x/metadata.json"),
            Path::new("/tmp/x/context"),
        );
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args.join(" "),
            "buildx build --platform linux/amd64 --provenance=false --sbom=false --push --tag \
             us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch:src-0123456789ab \
             --metadata-file /tmp/x/metadata.json /tmp/x/context"
        );
    }

    #[test]
    fn a_refused_push_names_configure_docker() {
        let err = build_failure(
            &image(),
            "#8 pushing layers\nERROR: failed to push: unauthorized: authentication failed\n",
            "zcd init",
        );
        let PortError::PermissionDenied { message } = err else {
            panic!("expected PermissionDenied, got {err:?}");
        };
        assert!(
            message.ends_with("gcloud auth configure-docker us-central1-docker.pkg.dev"),
            "{message}"
        );
        assert!(matches!(
            build_failure(
                &image(),
                "ERROR: failed to solve: pip install failed",
                "zcd init"
            ),
            PortError::FailedPrecondition { .. }
        ));
    }

    #[test]
    fn digest_comes_from_the_metadata_file() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let json = format!(r#"{{"containerimage.digest": "{digest}", "image.name": "x"}}"#);
        assert_eq!(digest_from_metadata(json.as_bytes()), Ok(digest));
        assert!(digest_from_metadata(b"{}").is_err());
        assert!(digest_from_metadata(br#"{"containerimage.digest": "sha256:zz"}"#).is_err());
        assert!(digest_from_metadata(b"not json").is_err());
    }

    /// Runs the adapter against a stand-in `docker` script: checks the context on disk and
    /// writes the metadata file buildx would write.
    #[cfg(unix)]
    #[test]
    fn builds_from_a_temporary_context_and_reads_the_digest() {
        use std::os::unix::fs::PermissionsExt;

        let bin = tempfile::tempdir().expect("tempdir");
        let script: PathBuf = bin.path().join("docker");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             meta=''; ctx=''\n\
             while [ $# -gt 0 ]; do\n\
               case \"$1\" in --metadata-file) meta=\"$2\"; shift ;; *) ctx=\"$1\" ;; esac\n\
               shift\n\
             done\n\
             test -f \"$ctx/Dockerfile\" || { echo 'no Dockerfile' >&2; exit 1; }\n\
             test -f \"$ctx/zcd_killswitch/main.py\" || { echo 'no module' >&2; exit 1; }\n\
             printf '{\"containerimage.digest\": \"sha256:%064d\"}' 7 > \"$meta\"\n",
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let context = BuildContext::new(vec![
            BuildFile {
                path: "Dockerfile".into(),
                bytes: b"FROM scratch\n".to_vec(),
            },
            BuildFile {
                path: "zcd_killswitch/main.py".into(),
                bytes: b"\n".to_vec(),
            },
        ])
        .expect("context");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let digest = runtime
            .block_on(DockerBuildx::new(script.as_os_str()).build_and_push(&context, &image()))
            .expect("built");
        assert_eq!(digest, format!("sha256:{}7", "0".repeat(63)));

        let failing = bin.path().join("docker-fails");
        std::fs::write(
            &failing,
            "#!/bin/sh\necho 'denied: Permission denied' >&2\nexit 1\n",
        )
        .expect("script");
        std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let err = runtime
            .block_on(DockerBuildx::new(failing.as_os_str()).build_and_push(&context, &image()))
            .expect_err("refused");
        assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
    }
}
