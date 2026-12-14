//! Preview service behind basic auth (the preview overlay).
//!
//! The preview of an app is the Cloud Run service `<app>-preview`, built from `[preview].branch`
//! with `[build].args` overlaid by `[preview].args`. On top of that app image zcd adds an overlay
//! image ([`PreviewSpec::overlay_context`]):
//! * `/etc/nginx/conf.d/zcd-preview.conf` (`templates/nginx/zcd-preview.conf`): an nginx server on
//!   the preview port with basic auth that proxies to the app's own nginx on `[run].port`. The
//!   app's port and configuration are unchanged; only the service port differs.
//!   Every answer, 200 and 401 alike, carries `Cache-Control: private, no-store` and
//!   `X-Robots-Tag: noindex, nofollow`, so Firebase Hosting caches nothing in either direction
//!   and search engines skip the preview.
//! * `/docker-entrypoint.d/40-zcd-htpasswd.sh` (`templates/nginx/40-zcd-htpasswd.sh`): the
//!   official nginx entrypoint runs it before nginx starts; it writes the htpasswd line from
//!   the env var [`HTPASSWD_ENV`] to `/tmp/zcd/htpasswd` and fails closed when it is empty.
//!
//! The htpasswd line lives in Secret Manager (`zcd-<app>-preview-htpasswd`) and reaches the
//! container as an env var resolved once at instance start, never as a mounted volume.
//! The revision references version `latest`, so a rotation needs no new revision. [`rotate_password`]
//! destroys every older version right away (≤ 6 active versions are free, and a leaked old
//! line stops working once instances restart); `zcd deploy` uses the pieces ([`draw_password`],
//! [`prepare_secret`], [`add_htpasswd`], [`destroy_older_versions`]) to destroy them only after
//! the new revision serves. zcd stores only a SHA-256-crypt hash ([`htpasswd_line`]), never the
//! password.
//!
//! The overlay assumes an image based on the official nginx image (`/docker-entrypoint.d/`,
//! `conf.d` included by the main config), which is what the `static` recipe builds; other recipes
//! are refused ([`PreviewError::RecipeWithoutNginx`]). Building, pushing and deploying the overlay
//! is `zcd deploy --preview`'s job ([`crate::reconcile::deploy`]); this module describes it and
//! rotates the password ([`rotate_password`]). Live 401/200 and both cache checks
//! are checked against a live project (e2e).

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::manifest::{LABEL_PROJECT, Manifest, PreviewAuth, Recipe};
use crate::ports::{
    BuildContext, BuildFile, EnvValue, EnvVar, Labels, PortError, Principal, ProjectId,
    RevisionTemplate, SecretName, SecretValue, SecretVersionName, SecretVersionState, SecretsApi,
    ServiceName,
};
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;
use crate::workflow::is_sha256;

/// Suffix of the preview service: `<app>-preview`.
pub const PREVIEW_SERVICE_SUFFIX: &str = "-preview";
/// Port of the preview service (the overlay's nginx server).
pub const DEFAULT_PREVIEW_PORT: u16 = 8080;
/// Port of the overlay when the app itself listens on [`DEFAULT_PREVIEW_PORT`].
pub const ALTERNATE_PREVIEW_PORT: u16 = 8081;
/// Env var carrying the htpasswd line; the entrypoint script reads exactly this name.
pub const HTPASSWD_ENV: &str = "ZCD_PREVIEW_HTPASSWD";
/// The one basic-auth user of a preview.
pub const PREVIEW_USER: &str = "preview";
/// Secret version the preview revision references (resolved at instance start).
pub const SECRET_VERSION_LATEST: &str = "latest";
/// `X-Robots-Tag` of every preview answer.
pub const NOINDEX: &str = "noindex, nofollow";
/// `Cache-Control` of every preview answer (nothing cached in either direction).
pub const NO_STORE: &str = "private, no-store";
/// Where the overlay config goes in the image.
pub const OVERLAY_CONF_PATH: &str = "/etc/nginx/conf.d/zcd-preview.conf";
/// Where the entrypoint script goes in the image.
pub const OVERLAY_SCRIPT_PATH: &str = "/docker-entrypoint.d/40-zcd-htpasswd.sh";
/// Shortest password [`htpasswd_line`] accepts.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Read-modify-write attempts on the secret's IAM policy after a concurrent change.
const IAM_ATTEMPTS: u32 = 3;

/// `templates/nginx/zcd-preview.conf` with `{{ZCD_PREVIEW_PORT}}` and `{{ZCD_APP_PORT}}`.
const OVERLAY_CONF_TEMPLATE: &str = include_str!("../../../templates/nginx/zcd-preview.conf");
/// `templates/nginx/40-zcd-htpasswd.sh`, copied verbatim.
pub const OVERLAY_ENTRYPOINT_SCRIPT: &str =
    include_str!("../../../templates/nginx/40-zcd-htpasswd.sh");

/// Why a preview cannot be described or its password not rotated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreviewError {
    #[error(
        "[preview] needs an nginx-based image (the `static` recipe); recipe `{recipe}` has no \
         preview overlay yet"
    )]
    RecipeWithoutNginx { recipe: Recipe },
    #[error(
        "base image `{image}` must be pinned by digest (`<image>@sha256:<64 hex>`) without spaces"
    )]
    UnpinnedBaseImage { image: String },
    #[error("the preview password must have at least {MIN_PASSWORD_CHARS} characters")]
    WeakPassword,
    #[error("the preview password must not contain line breaks or NUL")]
    PasswordControl,
    #[error("htpasswd user `{user}` must be 1-32 characters of a-z, 0-9, '-' or '_'")]
    InvalidUser { user: String },
    #[error("salt `{salt}` must be 1-16 characters of `./0-9A-Za-z`")]
    InvalidSalt { salt: String },
    #[error("cannot build the overlay image context: {0}")]
    Context(PortError),
    #[error("Secret Manager: {0}")]
    Port(#[from] PortError),
}

/// Everything zcd needs to build and run the preview of one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewSpec {
    /// `name` from `zcd.toml`.
    pub app: String,
    /// `[preview].branch`.
    pub branch: String,
    /// `<app>-preview` in the app's region.
    pub service: ServiceName,
    /// `zcd-<app>-preview-htpasswd`.
    pub secret: SecretName,
    /// `[run].port`: where the app's own server listens inside the image (unchanged).
    pub app_port: u16,
    /// Port of the overlay and of the preview service.
    pub port: u16,
    /// `[build].args` overlaid by `[preview].args` (`--build-arg` of the preview app image).
    pub build_args: BTreeMap<String, String>,
    /// `[preview].domain`, if any (bound by `zcd domain`, not here).
    pub domain: Option<String>,
}

/// `<app>-preview`.
pub fn preview_service_name(app: &str) -> String {
    format!("{app}{PREVIEW_SERVICE_SUFFIX}")
}

/// Secret holding the htpasswd line of an app's preview: `zcd-<app>-preview-htpasswd`.
pub fn preview_secret_id(app: &str) -> String {
    format!("zcd-{app}-preview-htpasswd")
}

/// The overlay's port: [`DEFAULT_PREVIEW_PORT`] unless the app already listens there.
pub fn preview_port(app_port: u16) -> u16 {
    if app_port == DEFAULT_PREVIEW_PORT {
        ALTERNATE_PREVIEW_PORT
    } else {
        DEFAULT_PREVIEW_PORT
    }
}

impl PreviewSpec {
    /// The preview of `manifest` in `project`/`region`; `None` without a `[preview]` table.
    pub fn from_manifest(
        manifest: &Manifest,
        project: &ProjectId,
        region: &str,
    ) -> Result<Option<Self>, PreviewError> {
        let Some(preview) = &manifest.preview else {
            return Ok(None);
        };
        // Only basic auth exists; the match breaks the build when another mode is added.
        match preview.auth {
            PreviewAuth::Basic => {}
        }
        if manifest.recipe != Recipe::Static {
            return Err(PreviewError::RecipeWithoutNginx {
                recipe: manifest.recipe,
            });
        }
        let mut build_args = manifest.build.args.clone();
        build_args.extend(
            preview
                .args
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        Ok(Some(Self {
            app: manifest.name.clone(),
            branch: preview.branch.clone(),
            service: ServiceName {
                project: project.clone(),
                region: region.to_owned(),
                service: preview_service_name(&manifest.name),
            },
            secret: SecretName {
                project: project.clone(),
                secret: preview_secret_id(&manifest.name),
            },
            app_port: manifest.port(),
            port: preview_port(manifest.port()),
            build_args,
            domain: preview.domain.clone(),
        }))
    }

    /// Labels of the preview's service and secret.
    pub fn labels(&self) -> Labels {
        Labels::from([(LABEL_PROJECT.to_owned(), self.app.clone())])
    }

    /// The container env of the preview revision: the htpasswd line as a Secret Manager
    /// reference resolved at instance start. Never a literal.
    pub fn env(&self) -> Vec<EnvVar> {
        vec![EnvVar {
            name: HTPASSWD_ENV.to_owned(),
            value: EnvValue::Secret {
                secret: self.secret.clone(),
                version: SECRET_VERSION_LATEST.to_owned(),
            },
        }]
    }

    /// The preview revision for the overlay `image`: the app's `[run]` sizing, the preview port
    /// and [`PreviewSpec::env`]. `zcd deploy` adds revision name and metric labels.
    pub fn template(
        &self,
        manifest: &Manifest,
        image: &str,
        service_account: &str,
    ) -> RevisionTemplate {
        RevisionTemplate {
            revision: None,
            image: image.to_owned(),
            port: self.port,
            memory: manifest.run.memory.clone(),
            cpu: manifest.run.cpu,
            min_instances: manifest.run.min_instances,
            max_instances: manifest.run.max_instances,
            concurrency: None,
            request_timeout: None,
            service_account: service_account.to_owned(),
            env: self.env(),
            labels: Labels::new(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        }
    }

    /// `zcd-preview.conf` with this preview's ports.
    pub fn overlay_conf(&self) -> String {
        render_overlay_conf(self.port, self.app_port)
    }

    /// Dockerfile of the overlay image on top of `base_image`, which must be pinned by digest
    /// (the freshly pushed preview app image).
    pub fn overlay_dockerfile(&self, base_image: &str) -> Result<String, PreviewError> {
        check_pinned_image(base_image)?;
        Ok(format!(
            "# zcd preview overlay: basic auth in front of the app's own\n\
             # server on port {app_port}, which stays unchanged.\n\
             FROM {base_image}\n\
             COPY zcd-preview.conf {OVERLAY_CONF_PATH}\n\
             COPY --chmod=0755 40-zcd-htpasswd.sh {OVERLAY_SCRIPT_PATH}\n\
             EXPOSE {port}\n",
            app_port = self.app_port,
            port = self.port,
        ))
    }

    /// Build context of the overlay image: Dockerfile, config and entrypoint script.
    pub fn overlay_context(&self, base_image: &str) -> Result<BuildContext, PreviewError> {
        let files = vec![
            BuildFile {
                path: "Dockerfile".to_owned(),
                bytes: self.overlay_dockerfile(base_image)?.into_bytes(),
            },
            BuildFile {
                path: "zcd-preview.conf".to_owned(),
                bytes: self.overlay_conf().into_bytes(),
            },
            BuildFile {
                path: "40-zcd-htpasswd.sh".to_owned(),
                bytes: OVERLAY_ENTRYPOINT_SCRIPT.as_bytes().to_vec(),
            },
        ];
        BuildContext::new(files).map_err(PreviewError::Context)
    }
}

/// The overlay config: listens on `preview_port`, proxies to `app_port`.
pub fn render_overlay_conf(preview_port: u16, app_port: u16) -> String {
    OVERLAY_CONF_TEMPLATE
        .replace("{{ZCD_PREVIEW_PORT}}", &preview_port.to_string())
        .replace("{{ZCD_APP_PORT}}", &app_port.to_string())
}

/// `<image>@sha256:<64 lowercase hex>` with no whitespace (a newline would add Dockerfile
/// instructions).
fn check_pinned_image(image: &str) -> Result<(), PreviewError> {
    let pinned = image
        .split_once("@sha256:")
        .is_some_and(|(name, digest)| !name.is_empty() && is_sha256(digest));
    if pinned && !image.chars().any(|c| c.is_whitespace() || c.is_control()) {
        Ok(())
    } else {
        Err(PreviewError::UnpinnedBaseImage {
            image: image.to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// htpasswd: SHA-256-crypt (`$5$`), which nginx hands to the system crypt(3) of both Debian and
// Alpine based nginx images. zcd-core has sha2 only, so MD5 (`$apr1$`) and SHA-1 (`{SSHA}`) are
// out; `{PLAIN}` would keep the password itself in Secret Manager.
// ---------------------------------------------------------------------------------------------

/// Rounds of SHA-256-crypt when the hash names none (the `crypt(3)` default).
const SHA_CRYPT_ROUNDS: usize = 5000;
/// Alphabet of crypt's base64.
const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// One htpasswd line `user:$5$<salt>$<hash>` for the secret. `salt` comes from the caller (the
/// CLI draws it at random): 1–16 characters of `./0-9A-Za-z`.
pub fn htpasswd_line(user: &str, password: &str, salt: &str) -> Result<String, PreviewError> {
    let user_ok = (1..=32).contains(&user.len())
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !user_ok {
        return Err(PreviewError::InvalidUser {
            user: user.to_owned(),
        });
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PreviewError::WeakPassword);
    }
    if password.contains(['\n', '\r', '\0']) {
        return Err(PreviewError::PasswordControl);
    }
    Ok(format!(
        "{user}:{}",
        sha256_crypt(password.as_bytes(), salt)?
    ))
}

/// SHA-256-crypt (Drepper, "Unix crypt using SHA-256 and SHA-512") with the default 5000
/// rounds: `$5$<salt>$<43 characters>`.
pub fn sha256_crypt(key: &[u8], salt: &str) -> Result<String, PreviewError> {
    let salt_ok = (1..=16).contains(&salt.len()) && salt.bytes().all(|b| CRYPT_B64.contains(&b));
    if !salt_ok {
        return Err(PreviewError::InvalidSalt {
            salt: salt.to_owned(),
        });
    }
    let salt = salt.as_bytes();

    let alternate: [u8; 32] = Sha256::new()
        .chain_update(key)
        .chain_update(salt)
        .chain_update(key)
        .finalize()
        .into();
    let mut a = Sha256::new().chain_update(key).chain_update(salt);
    a.update(repeat_to(&alternate, key.len()));
    let mut length = key.len();
    while length > 0 {
        if length & 1 == 1 {
            a.update(alternate);
        } else {
            a.update(key);
        }
        length >>= 1;
    }
    let mut digest: [u8; 32] = a.finalize().into();

    let mut dp = Sha256::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let dp: [u8; 32] = dp.finalize().into();
    let p = repeat_to(&dp, key.len());

    let mut ds = Sha256::new();
    for _ in 0..16 + usize::from(digest[0]) {
        ds.update(salt);
    }
    let ds: [u8; 32] = ds.finalize().into();
    let s = repeat_to(&ds, salt.len());

    for round in 0..SHA_CRYPT_ROUNDS {
        let mut c = Sha256::new();
        if round % 2 == 1 {
            c.update(&p);
        } else {
            c.update(digest);
        }
        if round % 3 != 0 {
            c.update(&s);
        }
        if round % 7 != 0 {
            c.update(&p);
        }
        if round % 2 == 1 {
            c.update(digest);
        } else {
            c.update(&p);
        }
        digest = c.finalize().into();
    }

    const ORDER: [(usize, usize, usize); 10] = [
        (0, 10, 20),
        (21, 1, 11),
        (12, 22, 2),
        (3, 13, 23),
        (24, 4, 14),
        (15, 25, 5),
        (6, 16, 26),
        (27, 7, 17),
        (18, 28, 8),
        (9, 19, 29),
    ];
    let mut out = format!("$5${}$", String::from_utf8_lossy(salt));
    for (b2, b1, b0) in ORDER {
        push_b64(&mut out, digest[b2], digest[b1], digest[b0], 4);
    }
    push_b64(&mut out, 0, digest[31], digest[30], 3);
    Ok(out)
}

/// `block` repeated and cut to `len` bytes.
fn repeat_to(block: &[u8; 32], len: usize) -> Vec<u8> {
    block.iter().copied().cycle().take(len).collect()
}

fn push_b64(out: &mut String, b2: u8, b1: u8, b0: u8, chars: usize) {
    let mut word = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    for _ in 0..chars {
        out.push(char::from(CRYPT_B64[(word & 0x3f) as usize]));
        word >>= 6;
    }
}

// ---------------------------------------------------------------------------------------------
// Secret rotation
// ---------------------------------------------------------------------------------------------

/// What [`rotate_password`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The secret did not exist and was created.
    pub created_secret: bool,
    /// The version holding the new htpasswd line.
    pub new_version: SecretVersionName,
    /// Older versions destroyed after the new one was added, oldest first.
    pub destroyed: Vec<SecretVersionName>,
}

/// Fresh preview credentials. The CLI draws them from the operating system's random source;
/// zcd-core does no I/O.
pub trait PasswordSource: Send + Sync {
    /// A new password of at least [`MIN_PASSWORD_CHARS`] characters (no line breaks) and a salt
    /// of 1–16 characters of `./0-9A-Za-z` for [`htpasswd_line`].
    fn fresh(&self) -> Result<(SecretValue, String), PortError>;
}

/// Draws a new password and its htpasswd line for [`PREVIEW_USER`] (no I/O): the password for
/// the one-time display, the line for Secret Manager.
pub fn draw_password(
    passwords: &dyn PasswordSource,
) -> Result<(SecretValue, SecretValue), PreviewError> {
    let (password, salt) = passwords.fresh()?;
    let text = std::str::from_utf8(password.expose()).map_err(|_| PreviewError::PasswordControl)?;
    let line = htpasswd_line(PREVIEW_USER, text, &salt)?;
    Ok((password, SecretValue::new(line)))
}

/// Creates the preview secret if it is missing (labelled `zcd-project=<app>`) and grants
/// `secretAccessor` on it to the runtime SA only. Returns `true` if it was created. Adds
/// no version: [`add_htpasswd`] does, as the last step, so that the preview asks for a new
/// password only once everything else is in place.
pub async fn prepare_secret(
    secrets: &dyn SecretsApi,
    spec: &PreviewSpec,
    runtime_sa: &Principal,
) -> Result<bool, PreviewError> {
    let created = ensure_secret(secrets, spec).await?;
    secrets.grant_accessor(&spec.secret, runtime_sa).await?;
    Ok(created)
}

/// Removes `member`'s `secretAccessor` on the preview secret (read-modify-write with the etag,
/// retried on a concurrent change); `false` when it had none or the secret is gone. A preview
/// that moved to `zcd-run-preview` takes this read access away from `zcd-run`.
pub async fn revoke_accessor(
    secrets: &dyn SecretsApi,
    spec: &PreviewSpec,
    member: &Principal,
) -> Result<bool, PreviewError> {
    let mut attempt = 1;
    loop {
        let mut policy = match secrets.get_secret_policy(&spec.secret).await {
            Ok(policy) => policy,
            Err(PortError::NotFound { .. }) => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        if !policy.remove_member(ROLE_SECRET_ACCESSOR, member) {
            return Ok(false);
        }
        match secrets.set_secret_policy(&spec.secret, &policy).await {
            Ok(_) => return Ok(true),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err.into()),
        }
    }
}

/// Creates the preview secret (labelled `zcd-project=<app>`) unless it exists; `true` if created.
async fn ensure_secret(secrets: &dyn SecretsApi, spec: &PreviewSpec) -> Result<bool, PreviewError> {
    if secrets.get_secret(&spec.secret).await?.is_some() {
        return Ok(false);
    }
    secrets.create_secret(&spec.secret, &spec.labels()).await?;
    Ok(true)
}

/// Adds `htpasswd` as the newest version of the preview secret: from now on new instances read
/// it (`latest`). Older versions stay until [`destroy_older_versions`].
pub async fn add_htpasswd(
    secrets: &dyn SecretsApi,
    spec: &PreviewSpec,
    htpasswd: &SecretValue,
) -> Result<SecretVersionName, PreviewError> {
    Ok(secrets.add_version(&spec.secret, htpasswd).await?)
}

/// Destroys every version of `secret` except `keep` that is not destroyed yet; returns them
/// oldest first.
pub async fn destroy_older_versions(
    secrets: &dyn SecretsApi,
    secret: &SecretName,
    keep: &SecretVersionName,
) -> Result<Vec<SecretVersionName>, PreviewError> {
    let mut destroyed = Vec::new();
    for version in secrets.list_versions(secret).await? {
        if &version.name != keep && version.state != SecretVersionState::Destroyed {
            secrets.destroy_version(&version.name).await?;
            destroyed.push(version.name);
        }
    }
    destroyed.sort_by_key(|name| name.version.parse::<u64>().unwrap_or(u64::MAX));
    Ok(destroyed)
}

/// `true` if the preview secret has an enabled version (a preview without one locks everybody
/// out: the entrypoint refuses to start).
pub async fn has_password(
    secrets: &dyn SecretsApi,
    spec: &PreviewSpec,
) -> Result<bool, PreviewError> {
    if secrets.get_secret(&spec.secret).await?.is_none() {
        return Ok(false);
    }
    Ok(secrets
        .list_versions(&spec.secret)
        .await?
        .iter()
        .any(|version| version.state == SecretVersionState::Enabled))
}

/// Stores a new htpasswd line ([`htpasswd_line`]) for the preview: creates the secret if needed
/// (labelled `zcd-project=<app>`), adds the line as a new version, grants `secretAccessor` on
/// this secret only to the runtime SA, then destroys every older version that is not
/// destroyed yet. Running instances keep the line they resolved at start; new instances
/// read `latest`. A failure after the add leaves the new version in place; running it again
/// destroys what is left.
pub async fn rotate_password(
    secrets: &dyn SecretsApi,
    spec: &PreviewSpec,
    htpasswd: &SecretValue,
    runtime_sa: &Principal,
) -> Result<Rotation, PreviewError> {
    let created_secret = ensure_secret(secrets, spec).await?;
    let new_version = secrets.add_version(&spec.secret, htpasswd).await?;
    secrets.grant_accessor(&spec.secret, runtime_sa).await?;
    let destroyed = destroy_older_versions(secrets, &spec.secret, &new_version).await?;
    Ok(Rotation {
        created_secret,
        new_version,
        destroyed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;

    fn manifest(extra: &str) -> Manifest {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n{extra}"
        ))
        .expect("valid manifest")
    }

    fn project() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    fn spec(extra: &str) -> PreviewSpec {
        PreviewSpec::from_manifest(&manifest(extra), &project(), "europe-west1")
            .expect("preview")
            .expect("has [preview]")
    }

    const PREVIEW: &str = "[run]\nport = 80\n[build]\nargs = { SITE = \"prod\", KEEP = \"1\" }\n\
                           [preview]\nbranch = \"main\"\nargs = { SITE = \"preview\" }\n";

    #[test]
    fn spec_follows_the_manifest() {
        let spec = spec(PREVIEW);
        assert_eq!(spec.service.service, "blog-preview");
        assert_eq!(spec.service.region, "europe-west1");
        assert_eq!(spec.secret.secret, "zcd-blog-preview-htpasswd");
        assert_eq!(spec.branch, "main");
        assert_eq!((spec.app_port, spec.port), (80, 8080));
        // Preview args win over build args; other build args stay.
        assert_eq!(
            spec.build_args,
            BTreeMap::from([
                ("KEEP".to_owned(), "1".to_owned()),
                ("SITE".to_owned(), "preview".to_owned()),
            ])
        );
        assert_eq!(
            spec.labels().get("zcd-project").map(String::as_str),
            Some("blog")
        );
        assert_eq!(
            PreviewSpec::from_manifest(&manifest(""), &project(), "europe-west1"),
            Ok(None)
        );
    }

    #[test]
    fn overlay_port_moves_when_the_app_uses_8080() {
        // An app on 8080: the overlay cannot listen there too. (A static app without `[run].port`
        // listens on 80, the static default.)
        assert_eq!(spec("[preview]\nbranch = \"main\"\n").app_port, 80);
        let spec = spec("[run]\nport = 8080\n[preview]\nbranch = \"main\"\n");
        assert_eq!((spec.app_port, spec.port), (8080, 8081));
        let conf = spec.overlay_conf();
        assert!(conf.contains("listen 8081;"));
        assert!(conf.contains("proxy_pass http://127.0.0.1:8080;"));
    }

    #[test]
    fn non_nginx_recipes_are_refused() {
        let manifest = Manifest::from_toml_str(
            "schema = 1\nname = \"api\"\nrecipe = \"api-neon\"\n[preview]\nbranch = \"main\"\n",
        )
        .expect("valid manifest");
        assert_eq!(
            PreviewSpec::from_manifest(&manifest, &project(), "europe-west1"),
            Err(PreviewError::RecipeWithoutNginx {
                recipe: Recipe::ApiNeon
            })
        );
    }

    #[test]
    fn overlay_conf_has_auth_no_store_and_noindex() {
        let conf = spec(PREVIEW).overlay_conf();
        assert!(
            !conf.contains("{{"),
            "every placeholder is rendered:\n{conf}"
        );
        for line in [
            "listen 8080;",
            "auth_basic \"preview\";",
            "auth_basic_user_file /tmp/zcd/htpasswd;",
            "proxy_pass http://127.0.0.1:80;",
            "proxy_hide_header Cache-Control;",
            "proxy_hide_header X-Robots-Tag;",
            "add_header Cache-Control \"private, no-store\" always;",
            "add_header X-Robots-Tag \"noindex, nofollow\" always;",
        ] {
            assert!(
                conf.lines().any(|l| l.trim() == line),
                "missing `{line}`:\n{conf}"
            );
        }
        assert!(conf.contains(NO_STORE) && conf.contains(NOINDEX));
        // The app's own server keeps port 80: the overlay never listens there.
        assert!(!conf.contains("listen 80;"));
    }

    #[test]
    fn entrypoint_script_matches_the_env_and_the_auth_file() {
        let script = OVERLAY_ENTRYPOINT_SCRIPT;
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains(&format!("${{{HTPASSWD_ENV}:-}}")));
        assert!(script.contains("/tmp/zcd/htpasswd"));
        assert!(script.contains("exit 1"), "fails closed without a secret");
        assert!(OVERLAY_SCRIPT_PATH.starts_with("/docker-entrypoint.d/"));
    }

    #[test]
    fn overlay_image_is_built_on_the_pinned_app_image() {
        let spec = spec(PREVIEW);
        let base = format!(
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog-preview@sha256:{}",
            "ab".repeat(32)
        );
        let context = spec.overlay_context(&base).expect("context");
        let names: Vec<&str> = context.files().iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            names,
            ["Dockerfile", "zcd-preview.conf", "40-zcd-htpasswd.sh"]
        );
        let dockerfile = String::from_utf8(context.files()[0].bytes.clone()).expect("utf-8");
        assert!(dockerfile.contains(&format!("\nFROM {base}\n")));
        assert!(
            dockerfile.contains("\nCOPY zcd-preview.conf /etc/nginx/conf.d/zcd-preview.conf\n")
        );
        assert!(dockerfile.contains(
            "\nCOPY --chmod=0755 40-zcd-htpasswd.sh /docker-entrypoint.d/40-zcd-htpasswd.sh\n"
        ));
        assert!(dockerfile.ends_with("EXPOSE 8080\n"));
        assert_eq!(context.files()[1].bytes, spec.overlay_conf().into_bytes());
        assert_eq!(
            context.files()[2].bytes,
            OVERLAY_ENTRYPOINT_SCRIPT.as_bytes()
        );

        for bad in [
            "nginx:1.29-alpine",
            "repo/app:latest",
            "@sha256:".to_owned().as_str(),
            &format!("app@sha256:{}", "AB".repeat(32)),
            &format!("app@sha256:{}\nRUN rm -rf /", "ab".repeat(32)),
            &format!("app @sha256:{}", "ab".repeat(32)),
        ] {
            assert!(
                matches!(
                    spec.overlay_dockerfile(bad),
                    Err(PreviewError::UnpinnedBaseImage { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn revision_uses_the_secret_as_env_and_the_preview_port() {
        let manifest = manifest(PREVIEW);
        let spec = spec(PREVIEW);
        let template = spec.template(
            &manifest,
            "image@sha256:00",
            "zcd-run-preview@p.iam.gserviceaccount.com",
        );
        assert_eq!(template.port, 8080);
        assert_eq!(template.memory, "256Mi");
        assert_eq!(
            template.env,
            vec![EnvVar {
                name: "ZCD_PREVIEW_HTPASSWD".into(),
                value: EnvValue::Secret {
                    secret: spec.secret.clone(),
                    version: "latest".into(),
                },
            }]
        );
    }

    #[test]
    fn sha256_crypt_matches_reference_vectors() {
        // Drepper's specification vector and vectors from `openssl passwd -5 -salt <s> <pw>`.
        for (password, salt, expected) in [
            (
                "Hello world!",
                "saltstring",
                "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            ),
            (
                "correct horse",
                "abcdefgh",
                "$5$abcdefgh$ruMep1ijHnJPZbETDNiumskxcX3kN4lzZd5VlsqE7eB",
            ),
            (
                "p@ss w0rd",
                "Ab3/.xyz0123ZZzz",
                "$5$Ab3/.xyz0123ZZzz$TJ1JnPws7Z3JvGZjxzYaJD3JdFa9C41LLWOxWFnBT22",
            ),
            (
                // Longer than one SHA-256 block of key bytes.
                "we have a short salt string but not a short password",
                "saltstringsaltst",
                "$5$saltstringsaltst$8ZD5ySaGIMSonVbwpgjXaa3GFk/Xn5dG1xg3DrcVl6B",
            ),
        ] {
            assert_eq!(
                sha256_crypt(password.as_bytes(), salt).as_deref(),
                Ok(expected),
                "{password:?}"
            );
        }
    }

    #[test]
    fn htpasswd_lines_are_checked() {
        let line = htpasswd_line("preview", "correct horse battery", "abcdefgh").expect("line");
        assert!(line.starts_with("preview:$5$abcdefgh$"));
        assert!(!line.contains("correct horse"), "only the hash is stored");
        assert_eq!(
            htpasswd_line("preview", "short", "abcdefgh"),
            Err(PreviewError::WeakPassword)
        );
        assert_eq!(
            htpasswd_line("preview", "long enough\nsecond", "abcdefgh"),
            Err(PreviewError::PasswordControl)
        );
        for user in ["", "Preview", "a:b", "user name"] {
            assert!(matches!(
                htpasswd_line(user, "correct horse battery", "abcdefgh"),
                Err(PreviewError::InvalidUser { .. })
            ));
        }
        for salt in ["", "salt$", "seventeen-chars-x", "sa lt"] {
            assert!(matches!(
                htpasswd_line("preview", "correct horse battery", salt),
                Err(PreviewError::InvalidSalt { .. })
            ));
        }
    }
}
