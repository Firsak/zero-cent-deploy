//! Local docker adapters of `zcd deploy`: [`AppImageBuilder`] over `docker buildx` and
//! [`LocalSmoke`] over `docker run` / `docker stats`.
//!
//! Build:
//!
//! ```text
//! docker buildx build --platform linux/amd64 --provenance=false --sbom=false [--no-cache] \
//!     [--build-arg K=V]... --file <context>/<dockerfile> --push --tag <image> \
//!     --metadata-file <tmp>/metadata.json <context>
//! ```
//!
//! The Dockerfile is only read by docker; zcd never writes it. The pushed digest comes from the
//! metadata file, as for the kill-switch image.
//!
//! Before docker runs, [`checked_build_paths`] resolves the context and the Dockerfile on disk:
//! both must stay inside the repository without passing a symlink, and no Google credentials
//! file named by the environment may lie inside the context. docker gets the canonical paths.
//!
//! Smoke run: `docker run -d -p 127.0.0.1::<port>` of the pushed tag (docker uses the local copy
//! the build left, or pulls it), then GETs `http://127.0.0.1:<host port><path>` every 100 ms until
//! the first 200 (`zcd-cold-ms` = `docker run` until then), while a second task samples
//! `docker stats --no-stream` (`zcd-peak-mib`, the highest sample, also for 2 s after the 200).
//! The container is always removed (`docker rm -f`). Both numbers are proxies.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use zcd_core::ports::{
    AppBuild, AppImageBuilder, DockerImageRef, HttpProbe, HttpProbeRequest, LocalSmoke,
    LocalSmokeResult, LocalSmokeSpec, PLATFORM_LINUX_AMD64, PortError,
};
use zcd_gcp::auth::{CREDENTIALS_ENV, GITHUB_ACTIONS_ENV};
use zcd_gcp::http::GHA_CREDS_PATH_ENV;

use crate::docker::{build_failure, digest_from_metadata, last_line, registry_host};
use crate::docker_config::{self, RegistryAuth};

/// Upper bound for one app build and push.
const BUILD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Upper bound for one `docker run`, `port`, `stats` or `rm` call (a first pull included).
const DOCKER_CALL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Pause between two GETs of the local container.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Memory sampling after the first 200: start-up peaks often come right after it.
const SAMPLE_AFTER_READY: Duration = Duration::from_secs(2);

/// Variables that may name a Google credentials file. In GitHub Actions
/// `google-github-actions/auth` sets both to the file it writes into the workspace.
const CREDENTIAL_FILE_ENVS: [&str; 2] = [GHA_CREDS_PATH_ENV, CREDENTIALS_ENV];

/// The build context and the Dockerfile as docker gets them: canonical paths inside the
/// canonical repository root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPaths {
    pub context: PathBuf,
    pub dockerfile: PathBuf,
}

fn refused(message: String) -> PortError {
    PortError::FailedPrecondition { message }
}

/// `base` joined with `relative`, `.` and `..` resolved on the text alone.
fn lexical_join(base: &Path, relative: &Path) -> PathBuf {
    let mut out = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves the build on disk and refuses, before docker runs:
/// * a build context or Dockerfile outside the repository, or reached through a symlink (its
///   canonical path differs from the path spelled from the repository root): a `ctx -> ../..`
///   link as `[build].context` would send the home directory, gcloud credentials included, to
///   the build;
/// * a credentials file named by `GOOGLE_GHA_CREDS_PATH` or `GOOGLE_APPLICATION_CREDENTIALS`
///   (`env` reads them) that lies inside the build context: a COPY or a build step could put it
///   in the image. A variable naming no existing file is no risk and is ignored.
pub fn checked_build_paths(
    build: &AppBuild,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<BuildPaths, PortError> {
    let root = std::fs::canonicalize(&build.repo_root).map_err(|err| {
        refused(format!(
            "cannot resolve the repository {}: {err}",
            build.repo_root.display()
        ))
    })?;
    let relative = build
        .context_dir
        .strip_prefix(&build.repo_root)
        .ok()
        .filter(|relative| {
            relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        })
        .ok_or_else(|| {
            refused(format!(
                "the build context {} is not a directory below the repository {}",
                build.context_dir.display(),
                build.repo_root.display()
            ))
        })?;
    let shown_context = if relative.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        relative.display().to_string()
    };
    let lexical_context = root.join(relative);
    let context = std::fs::canonicalize(&lexical_context).map_err(|err| {
        refused(format!(
            "zcd.toml [build].context `{shown_context}`: cannot open {}: {err}",
            lexical_context.display()
        ))
    })?;
    if context != lexical_context {
        return Err(refused(format!(
            "zcd.toml [build].context `{shown_context}` passes through a symlink (it resolves to \
             {}); zcd builds only from real directories inside the repository, so that nothing \
             outside it reaches the image: point [build].context at the directory itself",
            context.display()
        )));
    }
    if !context.is_dir() {
        return Err(refused(format!(
            "zcd.toml [build].context `{shown_context}` is not a directory"
        )));
    }

    let lexical_dockerfile = lexical_join(&lexical_context, Path::new(&build.dockerfile));
    let shown_dockerfile = lexical_dockerfile
        .strip_prefix(&root)
        .map(|path| path.display().to_string())
        .map_err(|_| {
            refused(format!(
                "the Dockerfile {} lies outside the repository {}",
                lexical_dockerfile.display(),
                root.display()
            ))
        })?;
    let dockerfile = std::fs::canonicalize(&lexical_dockerfile).map_err(|err| {
        refused(format!(
            "zcd.toml [build].dockerfile `{shown_dockerfile}`: cannot open {}: {err}",
            lexical_dockerfile.display()
        ))
    })?;
    if dockerfile != lexical_dockerfile {
        return Err(refused(format!(
            "zcd.toml [build].dockerfile `{shown_dockerfile}` is a symlink or lies below one (it \
             resolves to {}); zcd builds only from a real file inside the repository: point \
             [build].dockerfile at the file itself",
            dockerfile.display()
        )));
    }
    if !dockerfile.is_file() {
        return Err(refused(format!(
            "zcd.toml [build].dockerfile `{shown_dockerfile}` is not a file"
        )));
    }

    for name in CREDENTIAL_FILE_ENVS {
        let Some(value) = env(name).filter(|value| !value.is_empty()) else {
            continue;
        };
        let Ok(file) = std::fs::canonicalize(&value) else {
            continue;
        };
        if file.starts_with(&context) {
            return Err(refused(format!(
                "{name} names {}, a file inside the build context {}: docker would send it to the \
                 build, where a COPY or a build step can put it in the image. In GitHub Actions run \
                 `zcd ci` and apply its plan: the updated workflow checks the repository out into \
                 app/, away from the credentials file of google-github-actions/auth. Elsewhere \
                 move the file out of the build context or unset {name}",
                file.display(),
                context.display()
            )));
        }
    }
    Ok(BuildPaths {
        context,
        dockerfile,
    })
}

/// Arguments after the program name for an app build from the checked `paths`.
pub fn app_build_args(build: &AppBuild, paths: &BuildPaths, metadata: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "buildx",
        "build",
        "--platform",
        PLATFORM_LINUX_AMD64,
        "--provenance=false",
        "--sbom=false",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    if build.no_cache {
        args.push("--no-cache".into());
    }
    for (name, value) in &build.build_args {
        args.push("--build-arg".into());
        args.push(format!("{name}={value}").into());
    }
    args.push("--file".into());
    args.push(paths.dockerfile.clone().into_os_string());
    args.push("--push".into());
    args.push("--tag".into());
    args.push(build.image.to_string().into());
    args.push("--metadata-file".into());
    args.push(metadata.as_os_str().to_owned());
    args.push(paths.context.clone().into_os_string());
    args
}

/// Set to `1` to skip the registry login check before a local build.
const SKIP_REGISTRY_CHECK_ENV: &str = "ZCD_SKIP_REGISTRY_CHECK";

/// Fails with the exact fix when the docker config at `config` has no login for the registry
/// host of `image`.
fn registry_preflight(image: &DockerImageRef, config: Option<&Path>) -> Result<(), PortError> {
    let host = registry_host(image);
    match docker_config::registry_auth_at(config, &host, |path| std::fs::read_to_string(path)) {
        RegistryAuth::Missing => Err(PortError::FailedPrecondition {
            message: format!(
                "docker has no credential helper or login for {host}, so pushing {image} after \
                 the build would be refused; give docker your gcloud login for the registry, \
                 then run zcd deploy again: {} (if your client keeps logins elsewhere, set \
                 {SKIP_REGISTRY_CHECK_ENV}=1 to skip this check)",
                docker_config::fix_command(&host)
            ),
        }),
        RegistryAuth::Configured | RegistryAuth::Unknown => Ok(()),
    }
}

/// `docker buildx` app builder.
#[derive(Debug, Clone)]
pub struct DockerAppBuilder {
    program: OsString,
}

impl Default for DockerAppBuilder {
    fn default() -> Self {
        Self::new("docker")
    }
}

impl DockerAppBuilder {
    /// Builder that runs `program` (normally `docker`; tests pass a stand-in script).
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

#[async_trait]
impl AppImageBuilder for DockerAppBuilder {
    /// Stops before the build when docker has no way to log in to the registry host (a refused
    /// push would otherwise show up only after the whole build). Skipped in GitHub Actions,
    /// where the workflow configures docker, and with `ZCD_SKIP_REGISTRY_CHECK=1` for clients
    /// that keep their logins elsewhere (podman and the like).
    async fn preflight(&self, image: &DockerImageRef) -> Result<(), PortError> {
        if std::env::var_os(GITHUB_ACTIONS_ENV).is_some_and(|value| value == "true")
            || std::env::var_os(SKIP_REGISTRY_CHECK_ENV).is_some_and(|value| value == "1")
        {
            return Ok(());
        }
        let path = docker_config::config_path(
            std::env::var_os("DOCKER_CONFIG"),
            zcd_core::store::home_var(),
        );
        registry_preflight(image, path.as_deref())
    }

    async fn build_app(&self, build: &AppBuild) -> Result<String, PortError> {
        let paths = checked_build_paths(build, |name| std::env::var_os(name))?;
        let local = |what: &str, err: std::io::Error| PortError::FailedPrecondition {
            message: format!("{what}: {err}"),
        };
        let temp = tempfile::Builder::new()
            .prefix("zcd-build-")
            .tempdir()
            .map_err(|err| local("cannot create a temporary directory", err))?;
        let metadata = temp.path().join("metadata.json");
        crate::note(format!(
            "building {} with docker buildx (linux/amd64)",
            build.image
        ));
        let mut command = tokio::process::Command::new(zcd_gcp::program::resolve(&self.program));
        command
            .args(app_build_args(build, &paths, &metadata))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(BUILD_TIMEOUT, crate::process::output(&mut command))
            .await
            .map_err(|_| PortError::Unavailable {
                message: format!(
                    "docker buildx build of {} did not finish in 30 min",
                    build.image
                ),
            })?
            .map_err(|err| PortError::FailedPrecondition {
                message: format!(
                    "cannot run {}: {err} (zcd deploy builds with docker buildx; see `zcd doctor`)",
                    self.program.to_string_lossy()
                ),
            })?;
        if !output.status.success() {
            return Err(build_failure(
                &build.image,
                &String::from_utf8_lossy(&output.stderr),
                "zcd deploy",
            ));
        }
        let json = std::fs::read(&metadata)
            .map_err(|err| local("docker buildx wrote no metadata file", err))?;
        digest_from_metadata(&json)
    }
}

/// Bytes of the used part of `docker stats` `MemUsage`, e.g. `12.5MiB / 7.6GiB`.
pub fn parse_mem_usage(text: &str) -> Option<u64> {
    let used = text.split('/').next()?.trim();
    let split = used
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(used.len());
    let (number, unit) = used.split_at(split);
    let number: f64 = number.parse().ok()?;
    let factor: f64 = match unit.trim() {
        "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        _ => return None,
    };
    let bytes = (number * factor).round();
    // A docker stats value is far below 2^53; anything else is not a memory reading.
    (0.0..9.0e15).contains(&bytes).then_some(bytes as u64)
}

/// Host port from `docker port <id> <port>/tcp`, e.g. `127.0.0.1:49153`.
pub fn parse_host_port(text: &str) -> Option<u16> {
    text.lines()
        .filter_map(|line| line.trim().rsplit_once(':'))
        .find_map(|(_, port)| port.parse().ok())
}

/// Arguments of the `docker run` that starts the smoke container.
pub fn run_args(spec: &LocalSmokeSpec) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "run".into(),
        "--detach".into(),
        "--platform".into(),
        PLATFORM_LINUX_AMD64.into(),
        "--publish".into(),
        format!("127.0.0.1::{}", spec.port).into(),
    ];
    for (name, value) in &spec.env {
        args.push("--env".into());
        args.push(format!("{name}={value}").into());
    }
    args.push(spec.image.clone().into());
    args
}

/// `docker` smoke runner. The GETs go through `probe` (loopback only, so `ZCD_OFFLINE` allows
/// them).
pub struct DockerSmoke {
    program: OsString,
    probe: Arc<dyn HttpProbe>,
}

impl DockerSmoke {
    /// Runner that starts `program` (normally `docker`).
    pub fn new(program: impl Into<OsString>, probe: Arc<dyn HttpProbe>) -> Self {
        Self {
            program: program.into(),
            probe,
        }
    }

    /// Runs `docker <args>` and returns its trimmed stdout.
    async fn docker(&self, args: &[OsString]) -> Result<String, PortError> {
        docker_output(&self.program, args).await
    }

    async fn measure(
        &self,
        id: &str,
        spec: &LocalSmokeSpec,
        started: Instant,
    ) -> Result<LocalSmokeResult, PortError> {
        let mapping = self
            .docker(&[
                "port".into(),
                id.into(),
                format!("{}/tcp", spec.port).into(),
            ])
            .await?;
        let host_port = parse_host_port(&mapping).ok_or_else(|| PortError::Unsupported {
            message: format!("unexpected `docker port` output: {mapping}"),
        })?;
        let url = format!("http://127.0.0.1:{host_port}{}", spec.path);

        let peak = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let sampler = tokio::spawn(sample_memory(
            self.program.clone(),
            id.to_owned(),
            peak.clone(),
            stop.clone(),
        ));
        let request = HttpProbeRequest {
            url: url.clone(),
            basic_auth: None,
        };
        let mut last = String::from("no answer yet");
        let cold_start = loop {
            match self.probe.get(&request).await {
                Ok(response) if response.status == 200 => break Some(started.elapsed()),
                Ok(response) => last = format!("HTTP {}", response.status),
                Err(err) => last = err.to_string(),
            }
            if started.elapsed() >= spec.timeout {
                break None;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        };
        if cold_start.is_some() {
            tokio::time::sleep(SAMPLE_AFTER_READY).await;
        }
        stop.store(true, Ordering::Relaxed);
        let _ = sampler.await;
        let Some(cold_start) = cold_start else {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "{} did not answer 200 on {url} within {} s (last: {last}); see `docker logs` \
                     of a local run",
                    spec.image,
                    spec.timeout.as_secs()
                ),
            });
        };
        Ok(LocalSmokeResult {
            cold_start,
            peak_memory_bytes: peak.load(Ordering::Relaxed),
        })
    }
}

/// Runs `program <args>` with a timeout and returns its trimmed stdout.
async fn docker_output(program: &OsString, args: &[OsString]) -> Result<String, PortError> {
    let mut command = tokio::process::Command::new(zcd_gcp::program::resolve(program));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let shown = args
        .first()
        .map(|arg| arg.to_string_lossy().into_owned())
        .unwrap_or_default();
    let output = tokio::time::timeout(DOCKER_CALL_TIMEOUT, crate::process::output(&mut command))
        .await
        .map_err(|_| PortError::Unavailable {
            message: format!("docker {shown} did not finish in 10 min"),
        })?
        .map_err(|err| PortError::FailedPrecondition {
            message: format!(
                "cannot run {}: {err} (see `zcd doctor`)",
                program.to_string_lossy()
            ),
        })?;
    if !output.status.success() {
        return Err(PortError::FailedPrecondition {
            message: format!(
                "docker {shown} failed: {}",
                last_line(&String::from_utf8_lossy(&output.stderr))
            ),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Samples `docker stats --no-stream` until `stop`, keeping the highest reading in `peak`.
async fn sample_memory(program: OsString, id: String, peak: Arc<AtomicU64>, stop: Arc<AtomicBool>) {
    let args: Vec<OsString> = vec![
        "stats".into(),
        "--no-stream".into(),
        "--format".into(),
        "{{.MemUsage}}".into(),
        id.into(),
    ];
    while !stop.load(Ordering::Relaxed) {
        if let Ok(text) = docker_output(&program, &args).await
            && let Some(bytes) = parse_mem_usage(&text)
        {
            peak.fetch_max(bytes, Ordering::Relaxed);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[async_trait]
impl LocalSmoke for DockerSmoke {
    async fn smoke(&self, spec: &LocalSmokeSpec) -> Result<LocalSmokeResult, PortError> {
        crate::note(format!("running {} locally to measure it", spec.image));
        let started = Instant::now();
        let id = self.docker(&run_args(spec)).await?;
        if id.is_empty() {
            return Err(PortError::Unsupported {
                message: "docker run printed no container id".into(),
            });
        }
        let result = self.measure(&id, spec, started).await;
        // Always remove the container, also after a failed measurement.
        let removed = self
            .docker(&["rm".into(), "--force".into(), id.clone().into()])
            .await;
        if let Err(err) = removed {
            crate::note(format!("could not remove the smoke container {id}: {err}"));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use zcd_core::ports::{DockerImageRef, ProjectId, RepositoryName};

    use super::*;

    fn image() -> DockerImageRef {
        DockerImageRef {
            repository: RepositoryName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                location: "europe-west1".into(),
                repository: "zcd-apps".into(),
            },
            package: "blog".into(),
            tag: "r1794045600".into(),
        }
    }

    fn strings(args: &[OsString]) -> String {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn builds_for_amd64_without_attestations_and_skip_the_cache_on_request() {
        let mut build = AppBuild {
            repo_root: PathBuf::from("/work/blog"),
            context_dir: PathBuf::from("/work/blog/site"),
            dockerfile: "../Dockerfile".into(),
            build_args: BTreeMap::from([("ZCD_BUILD_DATE".into(), "2026-11-07T10:00:00Z".into())]),
            no_cache: false,
            image: image(),
        };
        let paths = BuildPaths {
            context: PathBuf::from("/work/blog/site"),
            dockerfile: PathBuf::from("/work/blog/Dockerfile"),
        };
        assert_eq!(
            strings(&app_build_args(&build, &paths, Path::new("/tmp/m.json"))),
            "buildx build --platform linux/amd64 --provenance=false --sbom=false --build-arg \
             ZCD_BUILD_DATE=2026-11-07T10:00:00Z --file /work/blog/Dockerfile --push \
             --tag europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:r1794045600 \
             --metadata-file /tmp/m.json /work/blog/site"
        );
        build.no_cache = true;
        let args = strings(&app_build_args(&build, &paths, Path::new("/tmp/m.json")));
        assert!(
            args.starts_with(
                "buildx build --platform linux/amd64 --provenance=false --sbom=false --no-cache "
            ),
            "{args}"
        );
    }

    /// A build of `context` (relative to `root`, `""` = the root) with `dockerfile` relative
    /// to the context.
    fn build_in(root: &Path, context: &str, dockerfile: &str) -> AppBuild {
        let mut context_dir = root.to_path_buf();
        if !context.is_empty() {
            context_dir.push(context);
        }
        AppBuild {
            repo_root: root.to_path_buf(),
            context_dir,
            dockerfile: dockerfile.into(),
            build_args: BTreeMap::new(),
            no_cache: false,
            image: image(),
        }
    }

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    fn refusal(result: Result<BuildPaths, PortError>) -> String {
        match result {
            Err(PortError::FailedPrecondition { message }) => message,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn real_paths_inside_the_repository_are_built_from_their_canonical_form() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("repo");
        std::fs::create_dir_all(root.join("site/www")).expect("dirs");
        std::fs::write(root.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        let canonical_root = std::fs::canonicalize(&root).expect("root");

        let paths = checked_build_paths(&build_in(&root, "", "Dockerfile"), no_env).expect("ok");
        assert_eq!(paths.context, canonical_root);
        assert_eq!(paths.dockerfile, canonical_root.join("Dockerfile"));

        // A Dockerfile above the context, still inside the repository.
        let paths = checked_build_paths(&build_in(&root, "site/www", "../../Dockerfile"), no_env)
            .expect("ok");
        assert_eq!(paths.context, canonical_root.join("site/www"));
        assert_eq!(paths.dockerfile, canonical_root.join("Dockerfile"));
    }

    #[cfg(unix)]
    #[test]
    fn a_repository_reached_through_a_symlink_is_fine() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("repo");
        std::fs::create_dir_all(&root).expect("dirs");
        std::fs::write(root.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        let link = temp.path().join("checkout");
        std::os::unix::fs::symlink(&root, &link).expect("symlink");
        let paths = checked_build_paths(&build_in(&link, "", "Dockerfile"), no_env).expect("ok");
        assert_eq!(paths.context, std::fs::canonicalize(&root).expect("root"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_context_or_dockerfile_is_refused() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        let root = home.join("repo");
        std::fs::create_dir_all(home.join(".config/gcloud")).expect("home");
        std::fs::write(
            home.join(".config/gcloud/application_default_credentials.json"),
            "{}",
        )
        .expect("adc");
        std::fs::create_dir_all(root.join("site")).expect("site");
        std::fs::write(root.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        std::fs::write(root.join("site/Dockerfile"), "FROM scratch\n").expect("dockerfile");
        // `ctx -> ../..`: the whole home directory as the build context.
        symlink("../..", root.join("ctx")).expect("ctx");
        // Even a link that stays inside the repository is refused: no symlink at all.
        symlink("site", root.join("www")).expect("www");
        symlink("Dockerfile", root.join("Dockerfile.link")).expect("dockerfile link");
        symlink("site", root.join("dir")).expect("dir");

        let message = refusal(checked_build_paths(
            &build_in(&root, "ctx", "Dockerfile"),
            no_env,
        ));
        assert!(
            message.contains("[build].context `ctx` passes through a symlink"),
            "{message}"
        );
        let message = refusal(checked_build_paths(
            &build_in(&root, "www", "Dockerfile"),
            no_env,
        ));
        assert!(
            message.contains("`www` passes through a symlink"),
            "{message}"
        );
        let message = refusal(checked_build_paths(
            &build_in(&root, "ctx/home/repo/site", "Dockerfile"),
            no_env,
        ));
        assert!(message.contains("passes through a symlink"), "{message}");

        let message = refusal(checked_build_paths(
            &build_in(&root, "", "Dockerfile.link"),
            no_env,
        ));
        assert!(
            message.contains("[build].dockerfile `Dockerfile.link` is a symlink or lies below one"),
            "{message}"
        );
        let message = refusal(checked_build_paths(
            &build_in(&root, "", "dir/Dockerfile"),
            no_env,
        ));
        assert!(
            message.contains("`dir/Dockerfile` is a symlink"),
            "{message}"
        );
        let message = refusal(checked_build_paths(
            &build_in(&root, "site", "../../Dockerfile"),
            no_env,
        ));
        assert!(message.contains("lies outside the repository"), "{message}");
    }

    #[test]
    fn a_credentials_file_inside_the_build_context_is_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        // The GitHub Actions layout: the workspace holds the checkout and the auth action's file.
        let workspace = temp.path().join("work");
        let old_root = workspace.clone();
        let new_root = workspace.join("app");
        std::fs::create_dir_all(new_root.join("site")).expect("dirs");
        std::fs::write(workspace.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        std::fs::write(new_root.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        let creds = workspace.join("gha-creds-0123456789abcdef.json");
        std::fs::write(&creds, "{}").expect("creds");
        let env = |wanted: &'static str| {
            let creds = creds.clone();
            move |name: &str| (name == wanted).then(|| creds.clone().into_os_string())
        };

        for name in ["GOOGLE_GHA_CREDS_PATH", "GOOGLE_APPLICATION_CREDENTIALS"] {
            // Checked out into the workspace root: the file is in the context.
            let message = refusal(checked_build_paths(
                &build_in(&old_root, "", "Dockerfile"),
                env(name),
            ));
            assert!(message.starts_with(&format!("{name} names ")), "{message}");
            assert!(message.contains("inside the build context"), "{message}");
            assert!(message.contains("`zcd ci`"), "{message}");
            assert!(
                !message.contains("{}"),
                "never the file's content: {message}"
            );
            // Checked out into app/: the file stays outside.
            checked_build_paths(&build_in(&new_root, "", "Dockerfile"), env(name)).expect("ok");
            checked_build_paths(&build_in(&new_root, "site", "../Dockerfile"), env(name))
                .expect("ok");
        }
        // A variable naming no file, or an empty one, is no risk.
        let missing = |_: &str| Some(OsString::from(workspace.join("gone.json")));
        checked_build_paths(&build_in(&old_root, "", "Dockerfile"), missing).expect("ok");
        let empty = |_: &str| Some(OsString::new());
        checked_build_paths(&build_in(&old_root, "", "Dockerfile"), empty).expect("ok");
    }

    #[cfg(unix)]
    #[test]
    fn a_credentials_link_resolving_into_the_context_is_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("repo");
        std::fs::create_dir_all(&root).expect("dirs");
        std::fs::write(root.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        std::fs::write(root.join("key.json"), "{}").expect("key");
        let link = temp.path().join("adc.json");
        std::os::unix::fs::symlink(root.join("key.json"), &link).expect("symlink");
        let env = |name: &str| {
            (name == "GOOGLE_APPLICATION_CREDENTIALS").then(|| link.clone().into_os_string())
        };
        let message = refusal(checked_build_paths(&build_in(&root, "", "Dockerfile"), env));
        assert!(
            message.contains("key.json, a file inside the build context"),
            "{message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_refused_context_never_starts_docker() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("repo");
        std::fs::create_dir_all(&root).expect("dirs");
        std::fs::write(root.join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        std::os::unix::fs::symlink("..", root.join("ctx")).expect("symlink");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // A docker that does not exist: reaching it would say "cannot run".
        let builder = DockerAppBuilder::new(temp.path().join("no-docker").into_os_string());
        let err = runtime
            .block_on(builder.build_app(&build_in(&root, "ctx", "../Dockerfile")))
            .expect_err("refused");
        let message = err.to_string();
        assert!(message.contains("passes through a symlink"), "{message}");
        assert!(!message.contains("cannot run"), "{message}");
    }

    #[test]
    fn a_missing_registry_login_stops_before_the_build_with_the_fix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("config.json");
        // No config file at all, and a config with only another host.
        for text in [
            None,
            Some(r#"{"auths": {"ghcr.io": {"auth": "c2VjcmV0"}}}"#),
        ] {
            if let Some(text) = text {
                std::fs::write(&config, text).expect("write");
            }
            let err = registry_preflight(&image(), Some(&config)).expect_err("must stop");
            let message = err.to_string();
            assert!(
                message.contains("gcloud auth configure-docker europe-west1-docker.pkg.dev"),
                "{message}"
            );
            assert!(message.contains("ZCD_SKIP_REGISTRY_CHECK=1"), "{message}");
            assert!(!message.contains("c2VjcmV0"), "{message}");
        }
        assert!(registry_preflight(&image(), None).is_err());
    }

    #[test]
    fn a_registry_login_or_a_global_store_lets_the_build_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("config.json");
        for text in [
            r#"{"credHelpers": {"europe-west1-docker.pkg.dev": "gcloud"}}"#,
            r#"{"auths": {"europe-west1-docker.pkg.dev": {}}}"#,
            r#"{"credsStore": "desktop"}"#,
        ] {
            std::fs::write(&config, text).expect("write");
            assert_eq!(
                registry_preflight(&image(), Some(&config)),
                Ok(()),
                "{text}"
            );
        }
    }

    #[test]
    fn a_refused_push_names_configure_docker() {
        let err = build_failure(
            &image(),
            "ERROR: failed to push: unauthorized\n",
            "zcd deploy",
        );
        let PortError::PermissionDenied { message } = err else {
            panic!("expected PermissionDenied, got {err:?}");
        };
        assert!(message.contains("run zcd deploy again"), "{message}");
        assert!(
            message.contains("granted in the last few minutes (for example by `zcd ci`)"),
            "{message}"
        );
        assert!(
            message.ends_with("gcloud auth configure-docker europe-west1-docker.pkg.dev"),
            "{message}"
        );
        assert!(matches!(
            build_failure(&image(), "ERROR: failed to solve: npm ci", "zcd deploy"),
            PortError::FailedPrecondition { .. }
        ));
    }

    #[test]
    fn docker_outputs_are_parsed() {
        assert_eq!(parse_mem_usage("12.5MiB / 7.6GiB"), Some(13_107_200));
        assert_eq!(parse_mem_usage("1.5GiB / 8GiB"), Some(1_610_612_736));
        assert_eq!(parse_mem_usage("800KiB / 7.6GiB"), Some(819_200));
        assert_eq!(parse_mem_usage("2.1MB / 8GB"), Some(2_100_000));
        assert_eq!(parse_mem_usage("--"), None);
        assert_eq!(parse_mem_usage(""), None);
        assert_eq!(parse_host_port("127.0.0.1:49153\n"), Some(49153));
        assert_eq!(parse_host_port("[::1]:49154"), Some(49154));
        assert_eq!(parse_host_port("nothing"), None);
        let spec = LocalSmokeSpec {
            image: "europe-west1-docker.pkg.dev/p/zcd-apps/blog:r1".into(),
            port: 80,
            path: "/blog/".into(),
            env: BTreeMap::from([("MODE".into(), "prod".into())]),
            timeout: Duration::from_secs(60),
        };
        assert_eq!(
            strings(&run_args(&spec)),
            "run --detach --platform linux/amd64 --publish 127.0.0.1::80 --env MODE=prod \
             europe-west1-docker.pkg.dev/p/zcd-apps/blog:r1"
        );
    }

    /// The adapters against stand-in `docker` scripts (no docker runs in tests).
    #[cfg(unix)]
    #[test]
    fn builds_push_and_smoke_runs_measure_and_clean_up() {
        use std::os::unix::fs::PermissionsExt;

        use zcd_core::ports::HttpProbeResponse;

        let bin = tempfile::tempdir().expect("tempdir");
        let log = bin.path().join("calls.log");
        let script = bin.path().join("docker");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 echo \"$*\" >> '{log}'\n\
                 case \"$1\" in\n\
                   buildx)\n\
                     meta=''\n\
                     while [ $# -gt 0 ]; do\n\
                       case \"$1\" in --metadata-file) meta=\"$2\"; shift ;; esac\n\
                       shift\n\
                     done\n\
                     printf '{{\"containerimage.digest\": \"sha256:%064d\"}}' 5 > \"$meta\" ;;\n\
                   run) echo c0ffee ;;\n\
                   port) echo 127.0.0.1:49153 ;;\n\
                   stats) echo '21.5MiB / 7.6GiB' ;;\n\
                   rm) echo c0ffee ;;\n\
                 esac\n",
                log = log.display()
            ),
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        struct Ok200;
        #[async_trait]
        impl HttpProbe for Ok200 {
            async fn get(
                &self,
                request: &HttpProbeRequest,
            ) -> Result<HttpProbeResponse, PortError> {
                assert_eq!(request.url, "http://127.0.0.1:49153/blog/");
                Ok(HttpProbeResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                })
            }
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        std::fs::write(bin.path().join("Dockerfile"), "FROM scratch\n").expect("dockerfile");
        let build = AppBuild {
            repo_root: bin.path().to_path_buf(),
            context_dir: bin.path().to_path_buf(),
            dockerfile: "Dockerfile".into(),
            build_args: BTreeMap::new(),
            no_cache: true,
            image: image(),
        };
        let digest = runtime
            .block_on(DockerAppBuilder::new(script.as_os_str()).build_app(&build))
            .expect("built");
        assert_eq!(digest, format!("sha256:{}5", "0".repeat(63)));

        let smoke = DockerSmoke::new(script.as_os_str(), Arc::new(Ok200));
        let spec = LocalSmokeSpec {
            image: image().to_string(),
            port: 80,
            path: "/blog/".into(),
            env: BTreeMap::new(),
            timeout: Duration::from_secs(5),
        };
        let measured = runtime.block_on(smoke.smoke(&spec)).expect("measured");
        assert_eq!(measured.peak_memory_bytes, 22_544_384);
        assert!(measured.cold_start < Duration::from_secs(5));
        let calls = std::fs::read_to_string(&log).expect("log");
        assert!(calls.contains("--no-cache"), "{calls}");
        assert!(
            calls.lines().any(|line| line == "rm --force c0ffee"),
            "{calls}"
        );
    }
}
