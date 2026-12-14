//! [`ImageCopyFallback`] over `docker buildx imagetools create`, for copying an image between
//! registries when the registry API is refused:
//!
//! ```text
//! docker buildx imagetools create --tag <host>/<path>:<tag> <host>/<path>@sha256:<digest>
//! ```
//!
//! For a single image manifest it tags a new one-entry index (another digest), while the source
//! digest is present in the target too (seen live), so the deploy pins the source digest.
//! Docker uses its own registry login (`gcloud auth configure-docker`), not zcd's token.

use std::ffi::OsString;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use zcd_core::ports::{ImageCopyFallback, PortError, is_image_digest};

/// Upper bound for one `imagetools create` (a copy took seconds live).
const IMAGETOOLS_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// `docker buildx imagetools create` image copier.
#[derive(Debug, Clone)]
pub struct DockerImagetools {
    program: OsString,
}

impl Default for DockerImagetools {
    fn default() -> Self {
        Self::new("docker")
    }
}

impl DockerImagetools {
    /// Copier that runs `program` (normally `docker`; tests pass a stand-in script).
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

/// `<host>/<path>` of an image reference: a host with a dot, then path segments of
/// `[a-z0-9._-]`, never an option (`-...`) or anything with whitespace.
fn image_repository(repository: &str) -> bool {
    let Some((host, path)) = repository.split_once('/') else {
        return false;
    };
    let host_ok = host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'));
    let path_ok = path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    });
    !host.starts_with('-') && host_ok && path_ok
}

/// Arguments of `docker buildx imagetools create` after the program name. The source must be
/// pinned by digest and the target must be a tag.
pub fn imagetools_args(
    source_at_digest: &str,
    target_tag: &str,
) -> Result<Vec<OsString>, PortError> {
    let source_ok = source_at_digest
        .split_once('@')
        .is_some_and(|(repository, digest)| {
            image_repository(repository) && is_image_digest(digest)
        });
    if !source_ok {
        return Err(PortError::InvalidArgument {
            message: format!("`{source_at_digest}` is not <host>/<path>@sha256:<digest>"),
        });
    }
    let target_ok = !target_tag.contains('@')
        && target_tag
            .rsplit_once(':')
            .is_some_and(|(repository, tag)| {
                image_repository(repository)
                    && (1..=128).contains(&tag.len())
                    && !tag.starts_with(['.', '-'])
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            });
    if !target_ok {
        return Err(PortError::InvalidArgument {
            message: format!("`{target_tag}` is not <host>/<path>:<tag>"),
        });
    }
    Ok([
        "buildx",
        "imagetools",
        "create",
        "--tag",
        target_tag,
        source_at_digest,
    ]
    .iter()
    .map(OsString::from)
    .collect())
}

/// Maps a failed `imagetools create`; a refusal names the docker auth command for both
/// registries.
pub fn imagetools_failure(source_at_digest: &str, target_tag: &str, stderr: &str) -> PortError {
    let lower = stderr.to_ascii_lowercase();
    let reason = crate::docker::last_line(stderr);
    let refused = [
        "unauthorized",
        "denied",
        "authentication required",
        "403 forbidden",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if refused {
        let mut hosts: Vec<&str> = [source_at_digest, target_tag]
            .iter()
            .filter_map(|image| image.split_once('/').map(|(host, _)| host))
            .collect();
        hosts.dedup();
        PortError::PermissionDenied {
            message: format!(
                "docker could not copy {source_at_digest} to {target_tag} ({reason}). Let docker \
                 use your gcloud login for the registries, then try again: gcloud auth \
                 configure-docker {}",
                hosts.join(",")
            ),
        }
    } else {
        PortError::FailedPrecondition {
            message: format!(
                "docker buildx imagetools create of {target_tag} from {source_at_digest} failed: \
                 {reason}"
            ),
        }
    }
}

#[async_trait]
impl ImageCopyFallback for DockerImagetools {
    async fn imagetools_create(
        &self,
        source_at_digest: &str,
        target_tag: &str,
    ) -> Result<(), PortError> {
        let args = imagetools_args(source_at_digest, target_tag)?;
        let mut command = tokio::process::Command::new(zcd_gcp::program::resolve(&self.program));
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(IMAGETOOLS_TIMEOUT, crate::process::output(&mut command))
            .await
            .map_err(|_| PortError::Unavailable {
                message: format!(
                    "docker buildx imagetools create of {target_tag} did not finish in 15 min"
                ),
            })?
            .map_err(|err| PortError::FailedPrecondition {
                message: format!(
                    "cannot run {}: {err} (zcd copies the image with docker buildx imagetools; \
                     see `zcd doctor`)",
                    self.program.to_string_lossy()
                ),
            })?;
        if output.status.success() {
            Ok(())
        } else {
            Err(imagetools_failure(
                source_at_digest,
                target_tag,
                &String::from_utf8_lossy(&output.stderr),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:\
                          0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TARGET: &str = "europe-west1-docker.pkg.dev/zcd-blog-9f8e7d/zcd-apps/blog:graduate";

    #[test]
    fn imagetools_copies_a_digest_to_a_tag() {
        let args: Vec<String> = imagetools_args(SOURCE, TARGET)
            .expect("args")
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            ["buildx", "imagetools", "create", "--tag", TARGET, SOURCE]
        );
    }

    #[test]
    fn imagetools_refuses_anything_but_digest_to_tag() {
        let tagged_source = "europe-west1-docker.pkg.dev/p/zcd-apps/blog:latest";
        let digest_target = SOURCE;
        for (source, target) in [
            (tagged_source, TARGET),
            (SOURCE, digest_target),
            ("--push@sha256:0", TARGET),
            (SOURCE, "-x.example/p/r:tag"),
            (SOURCE, "europe-west1-docker.pkg.dev/p/r:-tag"),
            (SOURCE, "europe-west1-docker.pkg.dev/p/r:t ag"),
            (SOURCE, "localhost/p:tag"),
            (SOURCE, "europe-west1-docker.pkg.dev/p/../r:tag"),
        ] {
            assert!(
                imagetools_args(source, target).is_err(),
                "{source} -> {target}"
            );
        }
    }

    #[test]
    fn a_refused_copy_names_configure_docker_for_both_hosts() {
        let target = "us-docker.pkg.dev/zcd-blog-9f8e7d/zcd-apps/blog:graduate";
        let err = imagetools_failure(SOURCE, target, "ERROR: unauthorized: no access\n");
        let PortError::PermissionDenied { message } = err else {
            panic!("expected PermissionDenied, got {err:?}");
        };
        assert!(
            message.ends_with(
                "gcloud auth configure-docker europe-west1-docker.pkg.dev,us-docker.pkg.dev"
            ),
            "{message}"
        );
        assert!(matches!(
            imagetools_failure(SOURCE, TARGET, "ERROR: manifest unknown"),
            PortError::FailedPrecondition { .. }
        ));
    }

    /// Runs the copier against a stand-in `docker` script that records its arguments.
    #[cfg(unix)]
    #[test]
    fn imagetools_runs_docker_and_maps_its_failure() {
        use std::os::unix::fs::PermissionsExt;

        let bin = tempfile::tempdir().expect("tempdir");
        let log = bin.path().join("args.txt");
        let script = bin.path().join("docker");
        std::fs::write(
            &script,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", log.display()),
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime
            .block_on(DockerImagetools::new(script.as_os_str()).imagetools_create(SOURCE, TARGET))
            .expect("copied");
        let logged = std::fs::read_to_string(&log).expect("log");
        assert_eq!(
            logged,
            format!("buildx\nimagetools\ncreate\n--tag\n{TARGET}\n{SOURCE}\n")
        );

        let failing = bin.path().join("docker-fails");
        std::fs::write(
            &failing,
            "#!/bin/sh\necho 'error: denied: Permission denied' >&2\nexit 1\n",
        )
        .expect("script");
        std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let err = runtime
            .block_on(DockerImagetools::new(failing.as_os_str()).imagetools_create(SOURCE, TARGET))
            .expect_err("refused");
        assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
        let missing = runtime
            .block_on(
                DockerImagetools::new(bin.path().join("no-docker").as_os_str())
                    .imagetools_create(SOURCE, TARGET),
            )
            .expect_err("missing");
        assert!(
            matches!(missing, PortError::FailedPrecondition { .. }),
            "{missing:?}"
        );
    }
}
