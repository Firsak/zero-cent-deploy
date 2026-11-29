//! What `zcd deploy` builds and where it pushes it: the Dockerfile check, the
//! [`AppBuild`] spec for the `docker buildx` adapter and the image names.
//!
//! * zcd only reads the Dockerfile. Without one, `zcd deploy` proposes the files
//!   of [`crate::dockerize`] as a repository change plan (created only by `zcd apply`, never
//!   over an existing file); a build always starts from a Dockerfile that exists.
//! * The adapter builds for `linux/amd64` without provenance or SBOM attestations;
//!   scheduled runs build with `--no-cache`.
//! * Images go to the `zcd-apps` repository of the project region as
//!   `<name>:r<unix seconds>` (a preview's to `zcd-apps-preview`); the revision template
//!   references them by digest.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::changes::{RepoFiles, RepoPath};
use crate::ks_state::Timestamp;
use crate::manifest::Manifest;
use crate::ports::{AppBuild, DockerImageRef, ProjectId, RepositoryName};
use crate::reconcile::init::{APP_REPOSITORY, PREVIEW_REPOSITORY};

use super::DeployError;

/// Build argument zcd always passes: the build time, so a template's `ARG ZCD_BUILD_DATE` busts
/// the layer cache of the steps after it.
pub const BUILD_DATE_ARG: &str = "ZCD_BUILD_DATE";

/// The app repository `zcd-apps` in `location`.
pub fn app_repository(project: &ProjectId, location: &str) -> RepositoryName {
    RepositoryName {
        project: project.clone(),
        location: location.to_owned(),
        repository: APP_REPOSITORY.to_owned(),
    }
}

/// The preview repository `zcd-apps-preview` in `location`.
pub fn preview_repository(project: &ProjectId, location: &str) -> RepositoryName {
    RepositoryName {
        repository: PREVIEW_REPOSITORY.to_owned(),
        ..app_repository(project, location)
    }
}

/// `r<unix seconds>`: image tag and revision suffix of one deploy.
pub fn deploy_suffix(now: SystemTime) -> String {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    format!("r{seconds}")
}

/// `<location>-docker.pkg.dev/<project>/<repository>/<package>@sha256:...`: the pinned image a
/// revision runs.
pub fn digest_image(repository: &RepositoryName, package: &str, digest: &str) -> String {
    format!(
        "{}-docker.pkg.dev/{}/{}/{package}@{digest}",
        repository.location, repository.project, repository.repository
    )
}

/// Repository-relative segments of a manifest path, without `.` and empty segments (the manifest
/// accepts `./Dockerfile` and `a//b`; validation already rejected `..`).
fn segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect()
}

/// An image in an Artifact Registry Docker repository.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArImage {
    pub location: String,
    pub project: String,
    pub repository: String,
    /// Image name inside the repository; may contain `/`.
    pub package: String,
}

/// Parses `<location>-docker.pkg.dev/<project>/<repository>/<package>[:tag][@sha256:...]`;
/// `None` for any other registry.
pub fn parse_ar_image(image: &str) -> Option<ArImage> {
    let without_digest = image.split_once('@').map_or(image, |(name, _)| name);
    let (host, path) = without_digest.split_once('/')?;
    let location = host.strip_suffix("-docker.pkg.dev")?;
    let mut parts = path.splitn(3, '/');
    let project = parts.next()?;
    let repository = parts.next()?;
    let rest = parts.next()?;
    // A tag follows the last `:` of the last path segment.
    let package = match rest.rfind(':') {
        Some(colon) if !rest[colon..].contains('/') => &rest[..colon],
        _ => rest,
    };
    let valid = !location.is_empty()
        && !project.is_empty()
        && !repository.is_empty()
        && !package.is_empty()
        && package.split('/').all(|segment| !segment.is_empty());
    valid.then(|| ArImage {
        location: location.to_owned(),
        project: project.to_owned(),
        repository: repository.to_owned(),
        package: package.to_owned(),
    })
}

/// The Dockerfile named by `[build].dockerfile`, relative to the repository root.
pub fn dockerfile_path(manifest: &Manifest) -> Result<RepoPath, DeployError> {
    RepoPath::parse(&segments(&manifest.build.dockerfile).join("/")).map_err(|err| {
        DeployError::Invalid(format!(
            "build.dockerfile `{}`: {err}",
            manifest.build.dockerfile
        ))
    })
}

/// Reads the Dockerfile (read-only) and refuses when there is none.
pub fn require_dockerfile(repo: &dyn RepoFiles, manifest: &Manifest) -> Result<(), DeployError> {
    let path = dockerfile_path(manifest)?;
    match repo.read(&path)? {
        Some(_) => Ok(()),
        None => Err(DeployError::NoDockerfile {
            path: path.to_string(),
        }),
    }
}

/// `[build].context` resolved against the repository root.
pub fn context_dir(root: &Path, manifest: &Manifest) -> PathBuf {
    let mut dir = root.to_path_buf();
    dir.extend(segments(&manifest.build.context));
    dir
}

/// The Dockerfile relative to the build context (`../` when it lies outside it), the form the
/// [`AppBuild`] port takes.
pub fn dockerfile_in_context(manifest: &Manifest) -> String {
    let context = segments(&manifest.build.context);
    let dockerfile = segments(&manifest.build.dockerfile);
    let shared = context
        .iter()
        .zip(&dockerfile)
        .take_while(|(a, b)| a == b)
        .count();
    let mut parts: Vec<&str> = vec![".."; context.len() - shared];
    parts.extend(&dockerfile[shared..]);
    parts.join("/")
}

/// The build of one deploy: `[build].args` plus [`BUILD_DATE_ARG`], `--no-cache` when asked.
pub fn app_build(
    manifest: &Manifest,
    root: &Path,
    image: DockerImageRef,
    no_cache: bool,
    now: SystemTime,
) -> AppBuild {
    app_build_with_args(manifest, &manifest.build.args, root, image, no_cache, now)
}

/// [`app_build`] with other build arguments: the preview's `[build].args` overlaid by
/// `[preview].args`. [`BUILD_DATE_ARG`] is always set by zcd.
pub fn app_build_with_args(
    manifest: &Manifest,
    args: &BTreeMap<String, String>,
    root: &Path,
    image: DockerImageRef,
    no_cache: bool,
    now: SystemTime,
) -> AppBuild {
    let mut build_args: BTreeMap<String, String> = args.clone();
    build_args.insert(
        BUILD_DATE_ARG.to_owned(),
        Timestamp::from_system_time(now).as_str().to_owned(),
    );
    AppBuild {
        repo_root: root.to_path_buf(),
        context_dir: context_dir(root, manifest),
        dockerfile: dockerfile_in_context(manifest),
        build_args,
        no_cache,
        image,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(build: &str) -> Manifest {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n\n[build]\n{build}\n"
        ))
        .expect("manifest")
    }

    #[test]
    fn the_dockerfile_is_given_relative_to_the_context() {
        let cases = [
            ("", "Dockerfile", "/repo"),
            (
                "dockerfile = \"./docker//app.build\"",
                "docker/app.build",
                "/repo",
            ),
            (
                "context = \"site\"\ndockerfile = \"site/Dockerfile\"",
                "Dockerfile",
                "/repo/site",
            ),
            (
                "context = \"site/www\"\ndockerfile = \"Dockerfile\"",
                "../../Dockerfile",
                "/repo/site/www",
            ),
            (
                "context = \"./site\"\ndockerfile = \"site2/Dockerfile\"",
                "../site2/Dockerfile",
                "/repo/site",
            ),
        ];
        for (build, dockerfile, context) in cases {
            let manifest = manifest(build);
            assert_eq!(dockerfile_in_context(&manifest), dockerfile, "{build}");
            assert_eq!(
                context_dir(Path::new("/repo"), &manifest),
                PathBuf::from(context),
                "{build}"
            );
        }
    }

    #[test]
    fn builds_carry_the_build_date_and_the_manifest_arguments() {
        let manifest = manifest("args = { BASE = \"/blog\" }");
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_794_045_600);
        let image = DockerImageRef {
            repository: app_repository(&project, "europe-west1"),
            package: "blog".into(),
            tag: deploy_suffix(now),
        };
        assert_eq!(
            image.to_string(),
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog:r1794045600"
        );
        let build = app_build(&manifest, Path::new("/repo"), image, true, now);
        assert_eq!(
            build.build_args,
            BTreeMap::from([
                ("BASE".to_owned(), "/blog".to_owned()),
                (BUILD_DATE_ARG.to_owned(), "2026-11-07T10:00:00Z".to_owned()),
            ])
        );
        assert!(build.no_cache);
        assert_eq!(
            digest_image(&build.image.repository, "blog", "sha256:ab"),
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:ab"
        );
    }
}
