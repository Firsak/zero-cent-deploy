//! Container image builds (kill switch image). The adapter
//! (local `docker buildx`) lives in `zcd-cli`; whether a tag already exists is asked through
//! [`super::ArApi::tag_digest`], so a repeated `zcd init` builds nothing.
//!
//! `zcd deploy` builds the app from the user's repository ([`AppImageBuilder`]) and
//! measures the image locally before pushing a revision ([`LocalSmoke`]); both adapters run
//! the local docker in `zcd-cli`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;

use super::{PortError, RepositoryName};

/// Cloud Run runs `linux/amd64` images only.
pub const PLATFORM_LINUX_AMD64: &str = "linux/amd64";

/// Image in an Artifact Registry Docker repository:
/// `<location>-docker.pkg.dev/<project>/<repository>/<package>:<tag>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DockerImageRef {
    pub repository: RepositoryName,
    /// Image name inside the repository, e.g. `killswitch`.
    pub package: String,
    /// e.g. `src-0123456789ab` (sha256 of the sources, first 12 hex digits).
    pub tag: String,
}

impl fmt::Display for DockerImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}-docker.pkg.dev/{}/{}/{}:{}",
            self.repository.location,
            self.repository.project,
            self.repository.repository,
            self.package,
            self.tag
        )
    }
}

/// One file of a build context. `Debug` shows the size, not the content.
#[derive(Clone, PartialEq, Eq)]
pub struct BuildFile {
    /// Relative path with `/` separators, e.g. `Dockerfile`, `src/main.py`.
    pub path: String,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for BuildFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BuildFile({}, {} bytes)", self.path, self.bytes.len())
    }
}

/// In-memory build context (sources embedded in the zcd binary), built for
/// [`PLATFORM_LINUX_AMD64`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildContext {
    files: Vec<BuildFile>,
}

impl BuildContext {
    /// Checks the files: every path is relative and stays inside the context (no `..`, no
    /// absolute paths, no empty or `.` components, no backslashes or NUL), paths are unique,
    /// and there is a `Dockerfile` at the root.
    pub fn new(files: Vec<BuildFile>) -> Result<Self, PortError> {
        let invalid = |message: String| PortError::InvalidArgument { message };
        let mut seen = std::collections::BTreeSet::new();
        for file in &files {
            let path = file.path.as_str();
            let clean = !path.is_empty()
                && !path.starts_with('/')
                && !path.contains(['\\', '\0'])
                && path
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..");
            if !clean {
                return Err(invalid(format!(
                    "build context path `{path}` must be relative and stay inside the context"
                )));
            }
            if !seen.insert(path) {
                return Err(invalid(format!("build context lists `{path}` twice")));
            }
        }
        if !seen.contains("Dockerfile") {
            return Err(invalid(
                "build context has no Dockerfile at its root".into(),
            ));
        }
        Ok(Self { files })
    }

    /// The files, in the order given.
    pub fn files(&self) -> &[BuildFile] {
        &self.files
    }

    /// Target platform, always [`PLATFORM_LINUX_AMD64`].
    pub fn platform(&self) -> &'static str {
        PLATFORM_LINUX_AMD64
    }
}

/// Builds an image from an in-memory context and pushes it.
#[async_trait]
pub trait ImageBuilder: Send + Sync {
    /// Builds `context` for its platform, pushes it as `image` and returns the pushed digest
    /// (`sha256:...`).
    async fn build_and_push(
        &self,
        context: &BuildContext,
        image: &DockerImageRef,
    ) -> Result<String, PortError>;
}

/// Build of an app image from the user's repository. Never writes the Dockerfile: zcd
/// only reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBuild {
    /// The repository root on the local disk. The adapter refuses a context or Dockerfile that
    /// leaves it, also through a symlink.
    pub repo_root: PathBuf,
    /// Build context on the local disk (`[build].context` resolved against the repository).
    pub context_dir: PathBuf,
    /// Dockerfile relative to `context_dir` (`[build].dockerfile`).
    pub dockerfile: String,
    /// `--build-arg` values (`[build].args`, `[preview].args`, `ZCD_BUILD_DATE`).
    pub build_args: BTreeMap<String, String>,
    /// `--no-cache`: scheduled runs never reuse layers.
    pub no_cache: bool,
    pub image: DockerImageRef,
}

/// Builds an app image for [`PLATFORM_LINUX_AMD64`] without provenance or SBOM attestations
/// and pushes it.
#[async_trait]
pub trait AppImageBuilder: Send + Sync {
    /// Checks, before the (long) build, that the push afterwards can be authorized. The default
    /// has nothing to check.
    async fn preflight(&self, _image: &DockerImageRef) -> Result<(), PortError> {
        Ok(())
    }

    /// Builds and pushes `build.image`; returns the pushed digest (`sha256:...`).
    async fn build_app(&self, build: &AppBuild) -> Result<String, PortError>;
}

/// A local run of a freshly built image: the proxies for `zcd-cold-ms` and `zcd-peak-mib`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSmokeSpec {
    /// Image reference to run (tag or digest form).
    pub image: String,
    /// Container port the app listens on (`[run].port`).
    pub port: u16,
    /// Path requested until the first 200, e.g. the route prefix `/blog/`.
    pub path: String,
    /// Environment of the container (literal values only; no secrets locally).
    pub env: BTreeMap<String, String>,
    /// Give up when no 200 arrives within this time.
    pub timeout: Duration,
}

/// What [`LocalSmoke::smoke`] measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSmokeResult {
    /// Container start → first 200 (`zcd-cold-ms`).
    pub cold_start: Duration,
    /// Highest memory use seen while the container ran (`zcd-peak-mib`).
    pub peak_memory_bytes: u64,
}

/// Runs an image locally, waits for a 200 and samples its memory, then removes the container.
#[async_trait]
pub trait LocalSmoke: Send + Sync {
    /// [`PortError::FailedPrecondition`] when no 200 arrives in time (a broken image never gets
    /// traffic).
    async fn smoke(&self, spec: &LocalSmokeSpec) -> Result<LocalSmokeResult, PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::ProjectId;

    fn file(path: &str) -> BuildFile {
        BuildFile {
            path: path.into(),
            bytes: b"x".to_vec(),
        }
    }

    #[test]
    fn image_refs_use_the_artifact_registry_host() {
        let image = DockerImageRef {
            repository: RepositoryName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                location: "us-central1".into(),
                repository: "zcd-system".into(),
            },
            package: "killswitch".into(),
            tag: "src-0123456789ab".into(),
        };
        assert_eq!(
            image.to_string(),
            "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch:src-0123456789ab"
        );
    }

    #[test]
    fn build_contexts_stay_inside_their_root() {
        let context =
            BuildContext::new(vec![file("Dockerfile"), file("src/main.py")]).expect("valid");
        assert_eq!(context.files().len(), 2);
        assert_eq!(context.platform(), "linux/amd64");
        assert_eq!(
            format!("{:?}", context.files()[0]),
            "BuildFile(Dockerfile, 1 bytes)"
        );
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "a\\b",
            "a\0b",
        ] {
            assert!(
                matches!(
                    BuildContext::new(vec![file("Dockerfile"), file(bad)]),
                    Err(PortError::InvalidArgument { .. })
                ),
                "{bad:?}"
            );
        }
        assert!(BuildContext::new(vec![file("main.py")]).is_err());
        assert!(BuildContext::new(vec![file("Dockerfile"), file("Dockerfile")]).is_err());
    }
}
