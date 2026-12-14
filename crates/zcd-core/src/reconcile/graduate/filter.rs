//! The maintenance filter: an nginx container (`zcd-maintenance`) in front of the app while
//! maintenance mode is on. Reads (`GET`, `HEAD`, `OPTIONS`) and the entries of
//! `graduate.maintenance_allow` reach the app unchanged; every other request gets `503` with
//! `Retry-After: 300`, `Cache-Control: no-store` and a maintenance page (HTML for browsers, JSON
//! otherwise). The database's read-only mode is the guarantee; the filter only gives users a
//! clear message instead of the app's error.
//!
//! This module gives the stages their building blocks, it runs no stage itself:
//! * the image: sources embedded from `templates/nginx/` ([`FilterSources`]) on an nginx base
//!   pinned by digest, a content-derived `src-<hash>` tag, built and pushed unless the tag exists
//!   ([`ensure_filter_image`]);
//! * the revisions: the filter as a [`Sidecar`] ([`filter_sidecar`]) and the app's template with
//!   it ([`with_filter`]) or without it ([`without_filter`]);
//! * the own maintenance page: a Secret Manager secret mounted as a file of the filter only
//!   ([`page_secret_state`], [`ensure_page_secret`]);
//! * when the filter is left out ([`choose`]) and what to do when its revision does not start
//!   ([`after_failed_revision`]).
//!
//! Ports (verified live): the filter takes the requests on [`DEFAULT_FILTER_PORT`], or
//! [`ALTERNATE_FILTER_PORT`] when the app listens there; the app gets no `ports`, an explicit
//! `PORT` and a TCP startup probe (the Cloud Run adapter writes both), and the filter starts after
//! the app passed it. Both containers are request-billed.

use std::fmt;

use crate::killswitch_image::{EnsuredImage, source_tag};
use crate::manifest::{LABEL_PROJECT, maintenance_allow_problem, maintenance_page_problem};
use crate::plan::sha256_hex;
use crate::ports::{
    Annotations, ArApi, BuildContext, BuildFile, DockerImageRef, EnvValue, EnvVar,
    FILTER_CONTAINER, FILTER_CPU, FILTER_MEMORY, ImageBuilder, Labels, PortError, Principal,
    ProjectId, RepositoryName, RevisionTemplate, SecretName, SecretValue, SecretVersionName,
    SecretVersionState, SecretVolume, SecretsApi, Sidecar,
};

use super::progress::Maintenance;

/// Port of the filter (the ingress container).
pub const DEFAULT_FILTER_PORT: u16 = 8080;
/// Port of the filter when the app itself listens on [`DEFAULT_FILTER_PORT`].
pub const ALTERNATE_FILTER_PORT: u16 = 8081;
/// Image name of the filter inside the repository the stage names.
pub const FILTER_PACKAGE: &str = "maintenance";
/// Base image of the filter, pinned by digest (the multi-platform index of `nginx:1.29-alpine`).
/// `templates/nginx/zcd-maintenance.Dockerfile` names exactly this.
pub const FILTER_BASE_IMAGE: &str = "docker.io/library/nginx:1.29-alpine@sha256:\
                                     5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de";
/// Env var of the filter: its own port.
pub const ENV_FILTER_PORT: &str = "ZCD_FILTER_PORT";
/// Env var of the filter: the app's port.
pub const ENV_APP_PORT: &str = "ZCD_APP_PORT";
/// Env var of the filter: `graduate.maintenance_allow`, comma-separated.
pub const ENV_ALLOW: &str = "ZCD_MAINTENANCE_ALLOW";
/// Env var of the app while maintenance mode is on (`1`): the app may show a banner.
pub const ENV_MAINTENANCE: &str = "ZCD_MAINTENANCE";
/// Env var (`1`) on every revision of the old service that points it at the new database: an
/// abort never takes such a revision for the one from before maintenance mode.
pub const ENV_NEW_DATABASE: &str = "ZCD_GRADUATE_NEW_DATABASE";
/// Secret holding the own maintenance page, one per project.
pub const PAGE_SECRET: &str = "zcd-maint-page";
/// Where the page volume is mounted in the filter (it hides the built-in page there).
pub const PAGE_MOUNT_DIR: &str = "/zcd/page";
/// File name of the page inside [`PAGE_MOUNT_DIR`].
pub const PAGE_FILE: &str = "page.html";
/// Secret annotation: sha256 of the page the secret holds.
pub const PAGE_SHA256_ANNOTATION: &str = "zcd-page-sha256";
/// Secret annotation: the version number holding that page.
pub const PAGE_VERSION_ANNOTATION: &str = "zcd-page-version";
/// A Cloud Run instance has at most 8 vCPUs; an app with 8 leaves no room for the filter's 0.1.
pub const MAX_INSTANCE_CPU: u8 = 8;

/// `templates/nginx/zcd-maintenance.Dockerfile`.
pub const FILTER_DOCKERFILE: &str =
    include_str!("../../../../../templates/nginx/zcd-maintenance.Dockerfile");
/// `templates/nginx/zcd-maintenance.conf`: the nginx config with `${ZCD_FILTER_PORT}` and
/// `${ZCD_APP_PORT}`, filled in at start.
pub const FILTER_CONF_TEMPLATE: &str =
    include_str!("../../../../../templates/nginx/zcd-maintenance.conf");
/// `templates/nginx/41-zcd-maintenance.sh`: renders the config and the allow list at start.
pub const FILTER_ENTRYPOINT_SCRIPT: &str =
    include_str!("../../../../../templates/nginx/41-zcd-maintenance.sh");
/// `templates/nginx/zcd-maintenance.html`: the built-in English maintenance page.
pub const BUILT_IN_PAGE: &str = include_str!("../../../../../templates/nginx/zcd-maintenance.html");

/// Why the filter cannot be described or its page not stored.
#[derive(Debug, thiserror::Error)]
pub enum FilterError {
    #[error("graduate.maintenance_allow[{index}]: `{entry}` {reason}")]
    Allow {
        index: usize,
        entry: String,
        reason: &'static str,
    },
    #[error("graduate.maintenance_page `{path}` {reason}")]
    Page { path: String, reason: String },
    #[error("the app's port {port} must differ from the maintenance filter's")]
    SamePort { port: u16 },
    #[error(transparent)]
    Port(#[from] PortError),
}

/// The filter's port: [`DEFAULT_FILTER_PORT`] unless the app already listens there.
pub fn filter_port(app_port: u16) -> u16 {
    if app_port == DEFAULT_FILTER_PORT {
        ALTERNATE_FILTER_PORT
    } else {
        DEFAULT_FILTER_PORT
    }
}

/// The filter image's build context, embedded in the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSources {
    context: BuildContext,
}

impl FilterSources {
    /// The sources embedded in this binary: Dockerfile, nginx config template, entrypoint
    /// script and built-in page.
    pub fn embedded() -> Result<Self, PortError> {
        let file = |path: &str, text: &str| BuildFile {
            path: path.to_owned(),
            bytes: text.as_bytes().to_vec(),
        };
        let context = BuildContext::new(vec![
            file("Dockerfile", FILTER_DOCKERFILE),
            file("zcd-maintenance.conf", FILTER_CONF_TEMPLATE),
            file("41-zcd-maintenance.sh", FILTER_ENTRYPOINT_SCRIPT),
            file("zcd-maintenance.html", BUILT_IN_PAGE),
        ])?;
        Ok(Self { context })
    }

    /// `src-<12 hex>` of these sources: the same files always give the same tag.
    pub fn tag(&self) -> String {
        source_tag(self.context.files())
    }

    /// The Docker build context (`linux/amd64`).
    pub fn context(&self) -> &BuildContext {
        &self.context
    }
}

/// `<location>-docker.pkg.dev/<project>/<repository>/maintenance:<tag>`.
pub fn filter_image(repository: &RepositoryName, sources: &FilterSources) -> DockerImageRef {
    DockerImageRef {
        repository: repository.clone(),
        package: FILTER_PACKAGE.to_owned(),
        tag: sources.tag(),
    }
}

/// The image by digest, as a revision names it: `<location>-docker.pkg.dev/…/maintenance@sha256:…`.
pub fn pinned_image(ensured: &EnsuredImage) -> String {
    let image = &ensured.image;
    format!(
        "{}-docker.pkg.dev/{}/{}/{}@{}",
        image.repository.location,
        image.repository.project,
        image.repository.repository,
        image.package,
        ensured.digest
    )
}

/// Builds and pushes the filter image into `repository` unless its tag exists already (then
/// nothing is built and the digest is the existing one).
pub async fn ensure_filter_image(
    ar: &dyn ArApi,
    builder: &dyn ImageBuilder,
    repository: &RepositoryName,
    sources: &FilterSources,
) -> Result<EnsuredImage, PortError> {
    let image = filter_image(repository, sources);
    if let Some(digest) = ar
        .tag_digest(&image.repository, &image.package, &image.tag)
        .await?
    {
        return Ok(EnsuredImage {
            image,
            digest,
            built: false,
        });
    }
    let digest = builder.build_and_push(sources.context(), &image).await?;
    Ok(EnsuredImage {
        image,
        digest,
        built: true,
    })
}

/// `graduate.maintenance_allow` as the filter's env value: the entries joined by `,` (an entry
/// holds no comma). Each entry is checked again, so nothing but a method and a safe path reaches
/// the nginx config.
pub fn allow_env(entries: &[String]) -> Result<String, FilterError> {
    for (index, entry) in entries.iter().enumerate() {
        if let Some(reason) = maintenance_allow_problem(entry) {
            return Err(FilterError::Allow {
                index,
                entry: entry.clone(),
                reason,
            });
        }
    }
    Ok(entries.join(","))
}

/// The filter container for an app listening on `app_port`: `image` pinned by digest, the
/// filter's port, the allow list and, with an own page, its secret volume.
pub fn filter_sidecar(
    image: &str,
    app_port: u16,
    allow: &[String],
    page: Option<SecretVolume>,
) -> Result<Sidecar, FilterError> {
    let port = filter_port(app_port);
    let literal = |name: &str, value: String| EnvVar {
        name: name.to_owned(),
        value: EnvValue::Literal(value),
    };
    let mut env = vec![
        literal(ENV_FILTER_PORT, port.to_string()),
        literal(ENV_APP_PORT, app_port.to_string()),
    ];
    let allow = allow_env(allow)?;
    if !allow.is_empty() {
        env.push(literal(ENV_ALLOW, allow));
    }
    Ok(Sidecar {
        name: FILTER_CONTAINER.to_owned(),
        image: image.to_owned(),
        port: Some(port),
        cpu: FILTER_CPU.to_owned(),
        memory: FILTER_MEMORY.to_owned(),
        env,
        depends_on_app: true,
        secret_volume: page,
    })
}

/// The app's revision with the filter in front: the filter as the only sidecar and
/// `ZCD_MAINTENANCE=1` for the app. The app keeps its port; the Cloud Run adapter gives it an
/// explicit `PORT` and a startup probe.
pub fn with_filter(
    app: &RevisionTemplate,
    filter: Sidecar,
) -> Result<RevisionTemplate, FilterError> {
    if filter.port == Some(app.port) {
        return Err(FilterError::SamePort { port: app.port });
    }
    let mut template = without_filter(app);
    template.env.push(EnvVar {
        name: ENV_MAINTENANCE.to_owned(),
        value: EnvValue::Literal("1".to_owned()),
    });
    template.sidecars = vec![filter];
    Ok(template)
}

/// The app's revision without the filter: no sidecar and no `ZCD_MAINTENANCE`; the app takes the
/// requests again and Cloud Run sets its `PORT`.
pub fn without_filter(template: &RevisionTemplate) -> RevisionTemplate {
    let mut template = template.clone();
    template.sidecars.clear();
    template.env.retain(|var| var.name != ENV_MAINTENANCE);
    template
}

/// The page secret of `project`: `zcd-maint-page`.
pub fn page_secret(project: &ProjectId) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: PAGE_SECRET.to_owned(),
    }
}

/// The volume of the filter that mounts `version` of the page secret as `/zcd/page/page.html`.
pub fn page_volume(project: &ProjectId, version: &str) -> SecretVolume {
    SecretVolume {
        secret: page_secret(project),
        version: version.to_owned(),
        mount_dir: PAGE_MOUNT_DIR.to_owned(),
        file: PAGE_FILE.to_owned(),
    }
}

/// The bytes of `graduate.maintenance_page` (read from `path` in the repository) as a secret
/// value; larger than 64 KiB or not UTF-8 refuses the plan.
pub fn page_value(path: &str, bytes: &[u8]) -> Result<SecretValue, FilterError> {
    match maintenance_page_problem(bytes) {
        Some(reason) => Err(FilterError::Page {
            path: path.to_owned(),
            reason,
        }),
        None => Ok(SecretValue::new(bytes)),
    }
}

/// What the page secret of a project holds compared with the page the stage wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageSecretState {
    /// No secret yet.
    Missing,
    /// The secret holds this page in an enabled version.
    Current { version: String },
    /// The secret exists but holds another page, or its version is no longer enabled.
    Outdated,
}

/// Compares the page secret with `page` by the sha256 zcd recorded on it (zcd never reads a
/// payload back).
pub async fn page_secret_state(
    secrets: &dyn SecretsApi,
    project: &ProjectId,
    page: &SecretValue,
) -> Result<PageSecretState, PortError> {
    let name = page_secret(project);
    let Some(secret) = secrets.get_secret(&name).await? else {
        return Ok(PageSecretState::Missing);
    };
    let recorded = (
        secret.annotations.get(PAGE_SHA256_ANNOTATION),
        secret.annotations.get(PAGE_VERSION_ANNOTATION),
    );
    let (Some(sha256), Some(version)) = recorded else {
        return Ok(PageSecretState::Outdated);
    };
    if *sha256 != sha256_hex(page.expose()) {
        return Ok(PageSecretState::Outdated);
    }
    let enabled =
        secrets.list_versions(&name).await?.iter().any(|known| {
            known.name.version == *version && known.state == SecretVersionState::Enabled
        });
    Ok(if enabled {
        PageSecretState::Current {
            version: version.clone(),
        }
    } else {
        PageSecretState::Outdated
    })
}

/// Stores `page` in the page secret of `project` (created with the app's label unless it
/// exists; a new version only when the page changed), lets `runtime_sa` read it and returns the
/// filter's volume. A second call with the same page changes nothing.
pub async fn ensure_page_secret(
    secrets: &dyn SecretsApi,
    project: &ProjectId,
    app: &str,
    page: &SecretValue,
    runtime_sa: &Principal,
) -> Result<SecretVolume, PortError> {
    let name = page_secret(project);
    let version = match page_secret_state(secrets, project, page).await? {
        PageSecretState::Current { version } => version,
        state => {
            if state == PageSecretState::Missing {
                let labels = Labels::from([(LABEL_PROJECT.to_owned(), app.to_owned())]);
                secrets.create_secret(&name, &labels).await?;
            }
            let SecretVersionName { version, .. } = secrets.add_version(&name, page).await?;
            let annotations = Annotations::from([
                (PAGE_SHA256_ANNOTATION.to_owned(), sha256_hex(page.expose())),
                (PAGE_VERSION_ANNOTATION.to_owned(), version.clone()),
            ]);
            secrets.merge_annotations(&name, &annotations).await?;
            version
        }
    };
    secrets.grant_accessor(&name, runtime_sa).await?;
    Ok(page_volume(project, &version))
}

/// Why the plan leaves the filter out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOff {
    /// `--no-maintenance-filter`.
    Flag,
    /// A service of the app uses all 8 vCPUs of an instance: no room for the filter.
    CpuLimit,
}

impl FilterOff {
    /// The warning the plan prints.
    pub fn warning(self) -> &'static str {
        match self {
            Self::Flag => {
                "the maintenance filter is off (--no-maintenance-filter): the database stays \
                 read-only, and users will see the app's errors when they save"
            }
            Self::CpuLimit => {
                "the maintenance filter is off: the app uses 8 vCPUs, the most an instance has, \
                 so its 0.1 vCPU does not fit; the database stays read-only, and users will see \
                 the app's errors when they save"
            }
        }
    }
}

impl fmt::Display for FilterOff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.warning())
    }
}

/// Whether maintenance mode puts the filter in front of the app; `cpus` are the vCPUs of each
/// service it runs on (the old one's `[run].cpu`, the new one's `[graduate].cpu`).
pub fn choose(no_maintenance_filter: bool, cpus: &[u8]) -> Result<(), FilterOff> {
    if no_maintenance_filter {
        Err(FilterOff::Flag)
    } else if cpus.iter().any(|cpu| *cpu >= MAX_INSTANCE_CPU) {
        Err(FilterOff::CpuLimit)
    } else {
        Ok(())
    }
}

/// What to do after a revision with the filter did not become ready (or the API refused it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fallback {
    /// The own page's volume may be the cause (no access to the secret, for one): deploy this
    /// revision again, without the volume and with the built-in page.
    WithoutPage(Box<RevisionTemplate>),
    /// The filter itself did not start (the app does not listen on its port, or the instance has
    /// no room for it): no filter for this move, only the read-only database.
    ReadOnlyOnly,
}

impl Fallback {
    /// The warning the stage prints.
    pub fn warning(&self) -> &'static str {
        match self {
            Self::WithoutPage(_) => {
                "the own maintenance page did not attach: the filter shows the built-in page"
            }
            Self::ReadOnlyOnly => {
                "the maintenance filter did not start: the database stays read-only, and users \
                 will see the app's errors when they save"
            }
        }
    }

    /// Records the outcome in the progress object: without a filter, no later step tries it.
    pub fn record(&self, maintenance: &mut Maintenance) {
        if *self == Self::ReadOnlyOnly {
            maintenance.filter = false;
        }
    }
}

/// The next attempt after `failed`, a revision with the filter that did not become ready: the
/// same revision without the page volume when it had one (unnamed: the stage names the new
/// revision), else no filter at all. The failed revision gets no traffic either way.
pub fn after_failed_revision(failed: &RevisionTemplate) -> Fallback {
    let mut retry = failed.clone();
    let mut had_page = false;
    for sidecar in &mut retry.sidecars {
        had_page |= sidecar.secret_volume.take().is_some();
    }
    if had_page {
        retry.revision = None;
        Fallback::WithoutPage(Box::new(retry))
    } else {
        Fallback::ReadOnlyOnly
    }
}
