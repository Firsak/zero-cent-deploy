//! Token sources: ADC through `google-cloud-auth`, then `gcloud auth print-access-token`.
//!
//! * [`AdcTokenSource`] uses Application Default Credentials. ADC prefers the key file named by
//!   `GOOGLE_APPLICATION_CREDENTIALS` over the user's own login; on a machine where
//!   that variable points at a foreign service account. [`CredentialsEnv`] decides what
//!   happens then. By default ([`CredentialsEnv::Refuse`]) the source refuses while the variable
//!   is set, without opening the file, and the chain does not fall back to gcloud: the user fixes
//!   the environment (`env -u GOOGLE_APPLICATION_CREDENTIALS zcd …`) instead of zcd silently
//!   acting as someone. [`CredentialsEnv::Allow`] (GitHub Actions, where WIF sets the variable,
//!   or `ZCD_ALLOW_CREDENTIALS_ENV=1`) lets google-cloud-auth use the file. zcd itself
//!   never opens that file.
//! * [`GcloudTokenSource`] runs `gcloud auth print-access-token` (gcloud's own login, which does
//!   not read `GOOGLE_APPLICATION_CREDENTIALS`).
//! * [`TokenChain`] tries sources in order and sticks to the first that works, so one zcd run
//!   never switches identity halfway. It moves on only when a source is not configured or its
//!   credentials are rejected; a transient failure is reported, not routed around.
//!
//! Only the bearer token leaves this module. The ADC quota project that google-cloud-auth would
//! attach is never used: [`crate::http`] sets `x-goog-user-project` to the zcd project.
//! Both real sources make network calls zcd's HTTP layer does not see, so they refuse to run when
//! `ZCD_OFFLINE` is set. Tests never fetch a token through them: they use a static fake from
//! `zcd-testkit`, and the ADC source is built only to check its credentials-env gate, offline.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use google_cloud_auth::credentials::{AccessTokenCredentials, Builder};
use serde::Deserialize;
use tokio::sync::{Mutex, OnceCell};
use zcd_core::ports::{AccessToken, CredentialKind, PortError, TokenSource, TokenSourceInfo};

use crate::offline::NetworkPolicy;

/// Variable that makes ADC use a specific key file.
pub const CREDENTIALS_ENV: &str = "GOOGLE_APPLICATION_CREDENTIALS";
/// `ZCD_ALLOW_CREDENTIALS_ENV=1`: the user wants zcd to act as the [`CREDENTIALS_ENV`] identity.
pub const ALLOW_CREDENTIALS_ENV: &str = "ZCD_ALLOW_CREDENTIALS_ENV";
/// `GITHUB_ACTIONS=true` is set by GitHub Actions, where `google-github-actions/auth` (WIF) points
/// [`CREDENTIALS_ENV`] at zcd's intended identity.
pub const GITHUB_ACTIONS_ENV: &str = "GITHUB_ACTIONS";
/// ADC file written by `gcloud auth application-default login`, relative to `$HOME` (Linux,
/// macOS).
pub const WELL_KNOWN_ADC: &str = ".config/gcloud/application_default_credentials.json";
/// The same file on Windows, relative to `%APPDATA%`.
pub const WELL_KNOWN_ADC_WINDOWS: &str = "gcloud/application_default_credentials.json";

/// Where the well-known ADC file lies on the OS `os` (`std::env::consts::OS`): the variable that
/// names its directory and its path below that directory (AIP-4113, as google-cloud-auth
/// resolves it).
pub fn well_known_adc(os: &str) -> (&'static str, &'static str) {
    if os == "windows" {
        ("APPDATA", WELL_KNOWN_ADC_WINDOWS)
    } else {
        ("HOME", WELL_KNOWN_ADC)
    }
}
/// OAuth scope zcd asks for (Cloud Run, Hosting, Billing, ... all accept it).
pub const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// Host the real token sources talk to (named in offline refusals).
const TOKEN_HOST: &str = "oauth2.googleapis.com";
/// Start of every refusal caused by [`CREDENTIALS_ENV`]. [`TokenChain`] does not fall back past
/// such an error: the user has to fix the environment.
const CREDENTIALS_ENV_REFUSAL: &str = "GOOGLE_APPLICATION_CREDENTIALS is set and refused";
/// How long a token printed by gcloud is reused. gcloud tokens live about an hour; five minutes
/// keeps a long command from spawning gcloud per request without ever using a stale token.
const GCLOUD_TOKEN_REUSE: Duration = Duration::from_secs(300);
/// Upper bound for one gcloud invocation (it may refresh its own token over the network).
const GCLOUD_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether ADC may use the key file named by [`CREDENTIALS_ENV`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialsEnv {
    /// Default. While the variable is set, ADC refuses with the `env -u` hint, without opening
    /// the file, and [`TokenChain`] does not fall back to gcloud.
    Refuse,
    /// The file is zcd's identity: GitHub Actions (WIF) or [`ALLOW_CREDENTIALS_ENV`]`=1`.
    Allow,
}

impl CredentialsEnv {
    /// Reads [`GITHUB_ACTIONS_ENV`] and [`ALLOW_CREDENTIALS_ENV`] from the process environment.
    pub fn from_env() -> Self {
        Self::from_env_values(
            std::env::var_os(GITHUB_ACTIONS_ENV).as_deref(),
            std::env::var_os(ALLOW_CREDENTIALS_ENV).as_deref(),
        )
    }

    /// Allows only `GITHUB_ACTIONS=true` or `ZCD_ALLOW_CREDENTIALS_ENV=1`, exactly. Anything else
    /// (unset, empty, `0`, a typo) refuses, so a mistake fails closed.
    pub fn from_env_values(github_actions: Option<&OsStr>, allow: Option<&OsStr>) -> Self {
        if github_actions == Some(OsStr::new("true")) || allow == Some(OsStr::new("1")) {
            Self::Allow
        } else {
            Self::Refuse
        }
    }

    /// Whether ADC must refuse when the variable is set to `path`: not allowed, or an empty value
    /// (google-cloud-auth treats any set value as a key file path and fails on an empty one
    /// without falling back to the user's own login).
    pub fn refuses(self, path: &Path) -> bool {
        self == Self::Refuse || path.as_os_str().is_empty()
    }
}

/// The error ADC returns instead of using the [`CREDENTIALS_ENV`] file. `path` is only printed.
fn credentials_env_refusal(path: &Path) -> PortError {
    let message = if path.as_os_str().is_empty() {
        format!(
            "{CREDENTIALS_ENV_REFUSAL} to an empty value: Application Default Credentials treat it \
             as a key file path and fail instead of using your own `gcloud auth \
             application-default login`. Run zcd as `env -u {CREDENTIALS_ENV} zcd …`"
        )
    } else {
        format!(
            "{CREDENTIALS_ENV_REFUSAL} to {}: Application Default Credentials would act as that \
             key file's identity instead of your own `gcloud auth application-default login`. \
             zcd did not open the file and does not fall back to gcloud. Run zcd as `env -u \
             {CREDENTIALS_ENV} zcd …`, or set {ALLOW_CREDENTIALS_ENV}=1 if that identity is the \
             one zcd should use",
            path.display()
        )
    };
    PortError::Unauthenticated { message }
}

/// Human-readable name of a credential source, for `doctor` / `debug whoami`.
pub fn source_label(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::AuthorizedUser => {
            "ADC (authorized_user, gcloud auth application-default login)"
        }
        CredentialKind::ExternalAccount => "ADC (external_account, Workload Identity Federation)",
        CredentialKind::ServiceAccountKey => "ADC (service account key file)",
        CredentialKind::ImpersonatedServiceAccount => "ADC (impersonated service account)",
        CredentialKind::MetadataServer => "metadata server",
        CredentialKind::GcloudCli => "gcloud auth print-access-token",
        CredentialKind::CredentialsEnvFile => {
            "ADC (GOOGLE_APPLICATION_CREDENTIALS file, type not read by zcd)"
        }
    }
}

// ---------------------------------------------------------------------------------------------
// ADC
// ---------------------------------------------------------------------------------------------

/// The user's own ADC: what ADC uses with `GOOGLE_APPLICATION_CREDENTIALS` unset (`env -u`),
/// resolved the way google-cloud-auth resolves it (AIP-4110).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserAdc {
    /// `~/.config/gcloud/application_default_credentials.json` (on Windows
    /// `%APPDATA%\gcloud\application_default_credentials.json`).
    WellKnown(PathBuf),
    /// No file: google-cloud-auth would ask the GCE/Cloud Run metadata server.
    MetadataServer,
    /// No file and not on Google infrastructure: ADC is not configured.
    Missing,
}

impl UserAdc {
    /// Pure resolution rule (tested without touching the real environment): `root` and
    /// `relative` as [`well_known_adc`] names them (the value of `HOME` and [`WELL_KNOWN_ADC`]
    /// outside Windows).
    pub fn resolve(
        root: Option<OsString>,
        relative: &str,
        exists: impl Fn(&Path) -> bool,
        on_google: bool,
    ) -> Self {
        if let Some(root) = root.filter(|root| !root.is_empty()) {
            let path = PathBuf::from(root).join(relative);
            if exists(&path) {
                return Self::WellKnown(path);
            }
        }
        if on_google {
            Self::MetadataServer
        } else {
            Self::Missing
        }
    }
}

/// Where ADC would come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdcLocation {
    /// `GOOGLE_APPLICATION_CREDENTIALS` is set, possibly to an empty value: ADC uses exactly this
    /// file and fails (does not fall back) when it is missing.
    CredentialsEnv(PathBuf),
    /// The variable is unset.
    User(UserAdc),
}

impl AdcLocation {
    /// Resolves the location from the process environment and the file system. Never opens the
    /// [`CREDENTIALS_ENV`] file.
    pub fn detect() -> Self {
        Self::resolve(
            std::env::var_os(CREDENTIALS_ENV),
            std::env::var_os(well_known_adc(std::env::consts::OS).0),
            |path| path.is_file(),
            on_google_infrastructure(),
        )
    }

    /// Pure resolution rule. Like google-cloud-auth 1.18 (`adc_path`), any set value counts,
    /// including an empty one.
    pub fn resolve(
        credentials_env: Option<OsString>,
        home: Option<OsString>,
        exists: impl Fn(&Path) -> bool,
        on_google: bool,
    ) -> Self {
        match credentials_env {
            Some(path) => Self::CredentialsEnv(PathBuf::from(path)),
            None => Self::User(UserAdc::resolve(
                home,
                well_known_adc(std::env::consts::OS).1,
                exists,
                on_google,
            )),
        }
    }
}

/// `true` on GCE / Cloud Run, where the metadata server answers. Elsewhere zcd does not let
/// google-cloud-auth probe it, which would only add a timeout before the gcloud fallback.
pub fn on_google_infrastructure() -> bool {
    ["K_SERVICE", "CLOUD_RUN_JOB", "GCE_METADATA_HOST"]
        .iter()
        .any(|var| std::env::var_os(var).is_some())
        || std::fs::read_to_string("/sys/class/dmi/id/product_name")
            .map(|name| name.contains("Google"))
            .unwrap_or(false)
}

/// Fields of an ADC file that identify the credential. Secret fields (refresh tokens, private
/// keys) are not part of this struct, so they are dropped while parsing and never held.
#[derive(Deserialize)]
struct AdcSummary {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    client_email: Option<String>,
    #[serde(default)]
    service_account_impersonation_url: Option<String>,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    quota_project_id: Option<String>,
}

/// What an ADC file says about itself, without any secret field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdcFileInfo {
    /// Credential type.
    pub kind: CredentialKind,
    /// Account e-mail, if the file names one.
    pub account: Option<String>,
    /// `quota_project_id`. zcd never sends it; `doctor` compares it with the zcd project.
    pub quota_project: Option<String>,
}

/// Credential type, account and quota project of an ADC JSON document. The document holds
/// secrets (refresh token, client secret, private key), so no error quotes a value from it: only
/// what is wrong and where.
pub fn inspect_adc_json(json: &str) -> Result<AdcFileInfo, PortError> {
    let summary: AdcSummary = serde_json::from_str(json).map_err(|err| {
        use serde_json::error::Category;
        let at = format!("line {}, column {}", err.line(), err.column());
        // serde's own message may quote the value it did not expect; only a missing field (a
        // name of this struct) is safe to show.
        let what = match err.classify() {
            Category::Data if err.to_string().starts_with("missing field `type`") => {
                "it has no `type` field".to_owned()
            }
            Category::Data => format!("a field has the wrong type, or it is no JSON object ({at})"),
            Category::Eof => format!("it ends early ({at})"),
            Category::Syntax | Category::Io => format!("it is not JSON ({at})"),
        };
        PortError::Unauthenticated {
            message: format!("the ADC file is not valid credentials JSON: {what}"),
        }
    })?;
    let impersonated = summary
        .service_account_impersonation_url
        .as_deref()
        .and_then(impersonated_account);
    let non_empty = |value: Option<String>| value.filter(|v| !v.is_empty());
    let (kind, account) = match summary.kind.as_str() {
        "authorized_user" => (CredentialKind::AuthorizedUser, non_empty(summary.account)),
        "service_account" => (
            CredentialKind::ServiceAccountKey,
            non_empty(summary.client_email),
        ),
        "external_account" | "external_account_authorized_user" => {
            (CredentialKind::ExternalAccount, impersonated)
        }
        "impersonated_service_account" => {
            (CredentialKind::ImpersonatedServiceAccount, impersonated)
        }
        other => {
            // A type name is shown; anything else in its place is not (it could be a secret).
            let named = !other.is_empty()
                && other.len() <= 64
                && other.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
            let shown = if named {
                format!("`{other}`")
            } else {
                "of this file".to_owned()
            };
            return Err(PortError::Unsupported {
                message: format!("ADC credential type {shown} is not supported by zcd"),
            });
        }
    };
    Ok(AdcFileInfo {
        kind,
        account,
        quota_project: non_empty(summary.quota_project_id),
    })
}

/// google-cloud-auth's message of a failed load of the credentials file. A parse error quotes
/// what serde did not expect, which may be a secret of the file: its text is not shown.
fn build_error_text(err: &google_cloud_auth::build_errors::Error) -> String {
    if err.is_parsing() {
        "cannot load Application Default Credentials: the credentials file is not valid \
         credentials JSON (its content is not shown: it holds secrets)"
            .to_owned()
    } else {
        format!(
            "cannot load Application Default Credentials: {}",
            without_endpoint_body(&err.to_string())
        )
    }
}

/// A failed token refresh as a [`PortError`], without the token endpoint's answer.
fn token_error(err: &google_cloud_auth::errors::CredentialsError) -> PortError {
    let message = format!(
        "cannot obtain an ADC access token: {}",
        without_endpoint_body(&err.to_string())
    );
    if err.is_transient() {
        PortError::Unavailable { message }
    } else {
        PortError::Unauthenticated { message }
    }
}

/// `message` with the answer google-cloud-auth quotes as `body=<…>` withheld: the token
/// endpoint's answer may hold an access token, or echo the refresh token and client secret
/// zcd sent.
fn without_endpoint_body(message: &str) -> String {
    let Some(start) = message.find("body=<") else {
        return message.to_owned();
    };
    let rest = &message[start..];
    let tail = rest.rfind('>').map_or("", |end| &rest[end + 1..]);
    format!("{}body=<withheld>{tail}", &message[..start])
}

/// `…/serviceAccounts/<email>:generateAccessToken` → `<email>`.
fn impersonated_account(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("/serviceAccounts/")?;
    let email = rest.split(':').next()?;
    (!email.is_empty()).then(|| email.to_owned())
}

/// Application Default Credentials through google-cloud-auth (which caches and refreshes).
pub struct AdcTokenSource {
    network: NetworkPolicy,
    credentials_env: CredentialsEnv,
    /// [`AdcLocation::detect`] in production; a fixed location in tests.
    locate: Box<dyn Fn() -> AdcLocation + Send + Sync>,
    credentials: OnceCell<AccessTokenCredentials>,
}

impl AdcTokenSource {
    /// ADC source; nothing is read or fetched until the first call.
    pub fn new(network: NetworkPolicy, credentials_env: CredentialsEnv) -> Self {
        Self {
            network,
            credentials_env,
            locate: Box::new(AdcLocation::detect),
            credentials: OnceCell::new(),
        }
    }

    /// ADC source pinned to `location` instead of the process environment, so tests exercise the
    /// credentials-env gate without setting variables. Always offline: a token request that passes the
    /// gate would otherwise build google-cloud-auth credentials from the real environment.
    #[cfg(test)]
    fn at(credentials_env: CredentialsEnv, location: AdcLocation) -> Self {
        Self {
            network: NetworkPolicy::Offline,
            credentials_env,
            locate: Box::new(move || location.clone()),
            credentials: OnceCell::new(),
        }
    }

    /// Where ADC comes from, after the credentials-env gate. Opens no file.
    fn location(&self) -> Result<AdcLocation, PortError> {
        let location = (self.locate)();
        match &location {
            AdcLocation::CredentialsEnv(path) if self.credentials_env.refuses(path) => {
                Err(credentials_env_refusal(path))
            }
            _ => Ok(location),
        }
    }

    async fn credentials(
        &self,
        location: &AdcLocation,
    ) -> Result<&AccessTokenCredentials, PortError> {
        self.credentials
            .get_or_try_init(|| async {
                if *location == AdcLocation::User(UserAdc::Missing) {
                    return Err(PortError::Unauthenticated {
                        message: "Application Default Credentials are not configured \
                                  (run `gcloud auth application-default login`)"
                            .into(),
                    });
                }
                Builder::default()
                    .with_scopes([CLOUD_PLATFORM_SCOPE])
                    .build_access_token_credentials()
                    .map_err(|err| PortError::Unauthenticated {
                        message: build_error_text(&err),
                    })
            })
            .await
    }
}

#[async_trait]
impl TokenSource for AdcTokenSource {
    async fn access_token(&self) -> Result<AccessToken, PortError> {
        // The credentials-env gate first: a local decision that needs neither the network nor the file.
        let location = self.location()?;
        // google-cloud-auth has its own HTTP client that ZCD_OFFLINE cannot see.
        self.network.check_remote(TOKEN_HOST)?;
        let token = self
            .credentials(&location)
            .await?
            .access_token()
            .await
            .map_err(|err| token_error(&err))?;
        // google-cloud-auth refreshes internally and does not expose the expiry.
        Ok(AccessToken::new(token.token, None))
    }

    async fn describe(&self) -> Result<TokenSourceInfo, PortError> {
        match self.location()? {
            // Allowed: google-cloud-auth reads that file, zcd does not, so its type is unknown.
            AdcLocation::CredentialsEnv(_) => Ok(TokenSourceInfo {
                kind: CredentialKind::CredentialsEnvFile,
                account: None,
                from_credentials_env: true,
            }),
            AdcLocation::User(UserAdc::WellKnown(path)) => {
                let json =
                    std::fs::read_to_string(&path).map_err(|err| PortError::Unauthenticated {
                        message: format!("cannot read the ADC file {}: {err}", path.display()),
                    })?;
                let info = inspect_adc_json(&json)?;
                Ok(TokenSourceInfo {
                    kind: info.kind,
                    account: info.account,
                    from_credentials_env: false,
                })
            }
            AdcLocation::User(UserAdc::MetadataServer) => Ok(TokenSourceInfo {
                kind: CredentialKind::MetadataServer,
                account: None,
                from_credentials_env: false,
            }),
            AdcLocation::User(UserAdc::Missing) => Err(PortError::Unauthenticated {
                message: "Application Default Credentials are not configured".into(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// gcloud fallback
// ---------------------------------------------------------------------------------------------

/// `gcloud auth print-access-token`, reused for a few minutes.
pub struct GcloudTokenSource {
    network: NetworkPolicy,
    program: OsString,
    cached: Mutex<Option<(AccessToken, Instant)>>,
}

impl GcloudTokenSource {
    /// Runs `gcloud` from `PATH`.
    pub fn new(network: NetworkPolicy) -> Self {
        Self {
            network,
            program: OsString::from("gcloud"),
            cached: Mutex::new(None),
        }
    }

    async fn run(&self, args: &[&str]) -> Result<Output, PortError> {
        let mut command = tokio::process::Command::new(crate::program::resolve(&self.program));
        command
            .args(args)
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null());
        let output = tokio::time::timeout(GCLOUD_TIMEOUT, command.output())
            .await
            .map_err(|_| PortError::Unavailable {
                message: format!(
                    "`gcloud {}` did not finish within {GCLOUD_TIMEOUT:?}",
                    args.join(" ")
                ),
            })?;
        output.map_err(|err| PortError::Unauthenticated {
            message: if err.kind() == std::io::ErrorKind::NotFound {
                "gcloud is not installed or not on PATH".to_owned()
            } else {
                format!("cannot run gcloud: {err}")
            },
        })
    }
}

/// Turns the result of `gcloud auth print-access-token` into a token. The token itself never
/// appears in an error; stderr does (gcloud prints login hints there, not secrets).
pub fn parse_print_access_token(
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<AccessToken, PortError> {
    if !success {
        let stderr = String::from_utf8_lossy(stderr);
        let reason = stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("no error output");
        return Err(PortError::Unauthenticated {
            message: format!("`gcloud auth print-access-token` failed: {reason}"),
        });
    }
    let token = std::str::from_utf8(stdout)
        .map(str::trim)
        .unwrap_or_default();
    let plausible = !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic());
    if !plausible {
        return Err(PortError::Unauthenticated {
            message: "`gcloud auth print-access-token` printed no usable token".into(),
        });
    }
    Ok(AccessToken::new(token, None))
}

/// Account from `gcloud config get-value account` output (`(unset)` and empty mean none).
pub fn parse_gcloud_account(stdout: &[u8]) -> Option<String> {
    let account = String::from_utf8_lossy(stdout).trim().to_owned();
    (!account.is_empty() && account != "(unset)").then_some(account)
}

#[async_trait]
impl TokenSource for GcloudTokenSource {
    async fn access_token(&self) -> Result<AccessToken, PortError> {
        // gcloud may refresh its own token over the network.
        self.network.check_remote(TOKEN_HOST)?;
        let mut cached = self.cached.lock().await;
        if let Some((token, fetched)) = cached.as_ref()
            && fetched.elapsed() < GCLOUD_TOKEN_REUSE
        {
            return Ok(token.clone());
        }
        let output = self.run(&["auth", "print-access-token"]).await?;
        let token =
            parse_print_access_token(output.status.success(), &output.stdout, &output.stderr)?;
        *cached = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    async fn describe(&self) -> Result<TokenSourceInfo, PortError> {
        // `config get-value` itself is local, but gcloud may run its own update or survey checks
        // over the network on any invocation, so offline mode does not start gcloud at all.
        self.network.check_remote(TOKEN_HOST)?;
        let output = self.run(&["config", "get-value", "account"]).await?;
        Ok(TokenSourceInfo {
            kind: CredentialKind::GcloudCli,
            account: output
                .status
                .success()
                .then(|| parse_gcloud_account(&output.stdout))
                .flatten(),
            from_credentials_env: false,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Chain
// ---------------------------------------------------------------------------------------------

/// Tries token sources in order; the first one that yields a token is used from then on.
pub struct TokenChain {
    sources: Vec<Arc<dyn TokenSource>>,
    selected: OnceLock<usize>,
}

impl TokenChain {
    /// Chain over `sources` (first = preferred).
    pub fn new(sources: Vec<Arc<dyn TokenSource>>) -> Self {
        Self {
            sources,
            selected: OnceLock::new(),
        }
    }

    /// Default: ADC (with the `credentials_env` policy), then gcloud.
    pub fn default_chain(network: NetworkPolicy, credentials_env: CredentialsEnv) -> Self {
        Self::new(vec![
            Arc::new(AdcTokenSource::new(network, credentials_env)),
            Arc::new(GcloudTokenSource::new(network)),
        ])
    }

    /// Index of the source in use, once one has produced a token.
    pub fn selected(&self) -> Option<usize> {
        self.selected.get().copied()
    }
}

/// `true` if the chain may try the next source after `err`: this source is not configured or
/// its credentials were rejected. Everything else ends the chain, because the next source would
/// be another identity: `ZCD_OFFLINE` (a policy, not a broken source), the credentials-env refusal (the
/// user fixes the environment) and transient failures (429/5xx, timeouts), which a retry later
/// rides out with the same identity.
fn falls_back(err: &PortError) -> bool {
    match err {
        PortError::Unauthenticated { message } => !message.starts_with(CREDENTIALS_ENV_REFUSAL),
        _ => false,
    }
}

#[async_trait]
impl TokenSource for TokenChain {
    async fn access_token(&self) -> Result<AccessToken, PortError> {
        if let Some(index) = self.selected() {
            return self.sources[index].access_token().await;
        }
        let mut failures = Vec::new();
        for (index, source) in self.sources.iter().enumerate() {
            match source.access_token().await {
                Ok(token) => {
                    // A concurrent first call may have picked a source already; keep that one.
                    let chosen = *self.selected.get_or_init(|| index);
                    if chosen == index {
                        return Ok(token);
                    }
                    return self.sources[chosen].access_token().await;
                }
                Err(err) if falls_back(&err) => failures.push(format!("{}) {err}", index + 1)),
                Err(err) => return Err(err),
            }
        }
        Err(PortError::Unauthenticated {
            message: if failures.is_empty() {
                "no credential source is configured".into()
            } else {
                format!("no credential source worked: {}", failures.join("; "))
            },
        })
    }

    async fn describe(&self) -> Result<TokenSourceInfo, PortError> {
        let index = match self.selected() {
            Some(index) => index,
            None => {
                self.access_token().await?;
                self.selected().ok_or_else(|| PortError::Unauthenticated {
                    message: "no credential source produced a token".into(),
                })?
            }
        };
        self.sources[index].describe().await
    }
}

#[cfg(test)]
mod tests {
    use zcd_testkit::StaticTokenSource;

    use super::*;

    /// A key-file path that is never created. If zcd opened it, the error would be a read error,
    /// not the credentials-env refusal.
    fn absent_key_file() -> PathBuf {
        std::env::temp_dir().join(format!(
            "zcd-credentials-env-{}-never-created.json",
            std::process::id()
        ))
    }

    fn assert_credentials_env_refusal(result: Result<(), PortError>, key: &Path) {
        let Err(PortError::Unauthenticated { message }) = &result else {
            panic!("expected the credentials-env refusal, got {result:?}");
        };
        assert!(message.starts_with(CREDENTIALS_ENV_REFUSAL), "{message}");
        assert!(
            message.contains("env -u GOOGLE_APPLICATION_CREDENTIALS zcd"),
            "{message}"
        );
        assert!(message.contains(&key.display().to_string()), "{message}");
        assert!(!message.contains("cannot read"), "{message}");
    }

    #[test]
    fn refusal_prefix_names_the_variable() {
        assert!(CREDENTIALS_ENV_REFUSAL.starts_with(CREDENTIALS_ENV));
    }

    #[test]
    fn adc_location_follows_aip_4110() {
        let home = Some(OsString::from("/home/dev"));
        let well_known = PathBuf::from("/home/dev").join(well_known_adc(std::env::consts::OS).1);
        let never = |path: &Path| -> bool { panic!("{} must not be checked", path.display()) };
        assert_eq!(
            AdcLocation::resolve(Some("/keys/sa.json".into()), home.clone(), never, false),
            AdcLocation::CredentialsEnv(PathBuf::from("/keys/sa.json"))
        );
        // google-cloud-auth 1.18 treats a set but empty variable as set (and then fails).
        assert_eq!(
            AdcLocation::resolve(Some(OsString::new()), home.clone(), never, false),
            AdcLocation::CredentialsEnv(PathBuf::new()),
            "an empty variable counts as set"
        );
        assert_eq!(
            AdcLocation::resolve(None, home.clone(), |p| p == well_known, false),
            AdcLocation::User(UserAdc::WellKnown(well_known.clone()))
        );
        assert_eq!(
            AdcLocation::resolve(None, home.clone(), |_| false, true),
            AdcLocation::User(UserAdc::MetadataServer)
        );
        assert_eq!(
            AdcLocation::resolve(None, home, |_| false, false),
            AdcLocation::User(UserAdc::Missing)
        );
        assert_eq!(
            UserAdc::resolve(None, WELL_KNOWN_ADC, |_| true, false),
            UserAdc::Missing,
            "no HOME, no well-known file"
        );
    }

    #[test]
    fn credentials_variable_is_allowed_only_explicitly() {
        let os = |value: &'static str| Some(OsStr::new(value));
        assert_eq!(
            CredentialsEnv::from_env_values(None, None),
            CredentialsEnv::Refuse
        );
        assert_eq!(
            CredentialsEnv::from_env_values(os("true"), None),
            CredentialsEnv::Allow
        );
        assert_eq!(
            CredentialsEnv::from_env_values(None, os("1")),
            CredentialsEnv::Allow
        );
        for value in ["", "0", "false", "TRUE", "yes", "1 "] {
            assert_eq!(
                CredentialsEnv::from_env_values(os(value), os(value)),
                CredentialsEnv::Refuse,
                "{value:?}"
            );
        }
        let key = Path::new("/keys/sa.json");
        assert!(CredentialsEnv::Refuse.refuses(key));
        assert!(!CredentialsEnv::Allow.refuses(key));
        assert!(CredentialsEnv::Allow.refuses(Path::new("")));
    }

    #[tokio::test]
    async fn refused_credentials_variable_is_never_opened_and_ends_the_chain() {
        let key = absent_key_file();
        let adc = Arc::new(AdcTokenSource::at(
            CredentialsEnv::Refuse,
            AdcLocation::CredentialsEnv(key.clone()),
        ));
        // The refusal comes before the offline check and before any file access.
        assert_credentials_env_refusal(adc.access_token().await.map(drop), &key);
        assert_credentials_env_refusal(adc.describe().await.map(drop), &key);

        let gcloud = Arc::new(StaticTokenSource::new("ya29.from-gcloud"));
        let chain = TokenChain::new(vec![adc, gcloud.clone()]);
        assert_credentials_env_refusal(chain.access_token().await.map(drop), &key);
        assert_credentials_env_refusal(chain.describe().await.map(drop), &key);
        assert_eq!(gcloud.token_requests(), 0, "no silent switch to gcloud");
        assert_eq!(chain.selected(), None);
        assert!(!key.exists(), "nothing created the key file");
    }

    #[tokio::test]
    async fn allowed_credentials_variable_is_reported_but_not_opened_by_zcd() {
        let key = absent_key_file();
        let adc = AdcTokenSource::at(
            CredentialsEnv::Allow,
            AdcLocation::CredentialsEnv(key.clone()),
        );
        assert_eq!(
            adc.describe().await,
            Ok(TokenSourceInfo {
                kind: CredentialKind::CredentialsEnvFile,
                account: None,
                from_credentials_env: true,
            })
        );
        // Past the credentials-env gate the token request stops at ZCD_OFFLINE: no network, no file.
        assert_eq!(
            adc.access_token().await.map(drop),
            Err(PortError::Offline {
                host: TOKEN_HOST.into()
            })
        );
        assert!(!key.exists());
    }

    #[tokio::test]
    async fn empty_credentials_variable_is_refused_even_when_allowed() {
        for policy in [CredentialsEnv::Refuse, CredentialsEnv::Allow] {
            let adc = AdcTokenSource::at(policy, AdcLocation::CredentialsEnv(PathBuf::new()));
            let result = adc.access_token().await.map(drop);
            assert!(
                matches!(&result, Err(PortError::Unauthenticated { message })
                    if message.starts_with(CREDENTIALS_ENV_REFUSAL)
                        && message.contains("empty value")
                        && message.contains("env -u GOOGLE_APPLICATION_CREDENTIALS zcd")),
                "{policy:?}: {result:?}"
            );
            assert!(!falls_back(&result.expect_err("refused")));
        }
    }

    #[test]
    fn the_chain_falls_back_only_on_rejected_or_missing_credentials() {
        let unauthenticated = |message: &str| PortError::Unauthenticated {
            message: message.into(),
        };
        assert!(falls_back(&unauthenticated(
            "Application Default Credentials are not configured"
        )));
        assert!(falls_back(&unauthenticated(
            "cannot load ADC: invalid_grant"
        )));
        assert!(!falls_back(&credentials_env_refusal(Path::new(
            "/keys/sa.json"
        ))));
        for err in [
            PortError::Unavailable {
                message: "timeout".into(),
            },
            PortError::Offline {
                host: TOKEN_HOST.into(),
            },
            PortError::PermissionDenied {
                message: "denied".into(),
            },
            PortError::Unsupported {
                message: "type".into(),
            },
        ] {
            assert!(!falls_back(&err), "{err:?}");
        }
    }

    #[test]
    fn adc_files_are_classified_without_keeping_secrets() {
        // Synthetic documents; no real credential material.
        let cases = [
            (
                r#"{"type":"authorized_user","client_id":"x","refresh_token":"r","account":"dev@example.com"}"#,
                CredentialKind::AuthorizedUser,
                Some("dev@example.com"),
            ),
            (
                r#"{"type":"authorized_user","refresh_token":"r","account":""}"#,
                CredentialKind::AuthorizedUser,
                None,
            ),
            (
                r#"{"type":"service_account","private_key":"k","client_email":"sa@p.iam.gserviceaccount.com"}"#,
                CredentialKind::ServiceAccountKey,
                Some("sa@p.iam.gserviceaccount.com"),
            ),
            (
                r#"{"type":"external_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/ci@p.iam.gserviceaccount.com:generateAccessToken"}"#,
                CredentialKind::ExternalAccount,
                Some("ci@p.iam.gserviceaccount.com"),
            ),
            (
                r#"{"type":"external_account","audience":"//iam.googleapis.com/x"}"#,
                CredentialKind::ExternalAccount,
                None,
            ),
            (
                r#"{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/deploy@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{}}"#,
                CredentialKind::ImpersonatedServiceAccount,
                Some("deploy@p.iam.gserviceaccount.com"),
            ),
        ];
        for (json, kind, account) in cases {
            assert_eq!(
                inspect_adc_json(json).map(|info| (info.kind, info.account)),
                Ok((kind, account.map(str::to_owned))),
                "{json}"
            );
        }
        assert!(matches!(
            inspect_adc_json(r#"{"type":"gdch_service_account"}"#),
            Err(PortError::Unsupported { .. })
        ));
        assert!(matches!(
            inspect_adc_json("not json"),
            Err(PortError::Unauthenticated { .. })
        ));
    }

    const LEAK: &str = "LEAKMARKER-adc";

    fn assert_no_leak(err: &PortError) {
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(LEAK), "a secret in an error: {text}");
        }
    }

    #[test]
    fn adc_file_errors_never_quote_a_value_of_the_file() {
        let documents = [
            // A JSON string where the object belongs: serde would quote it.
            format!(r#""1//{LEAK}-refresh-token""#),
            // A secret in the `type` field.
            format!(r#"{{"type":"1//{LEAK} refresh"}}"#),
            // Cut short after a secret.
            format!(r#"{{"type":"authorized_user","refresh_token":"1//{LEAK}"#),
            // Broken after a secret.
            format!(r#"{{"type":"authorized_user","client_secret":"{LEAK}" "x"}}"#),
            // A field of the wrong type next to secrets.
            format!(r#"{{"type":"authorized_user","client_secret":"{LEAK}","account":7}}"#),
            format!(r#"{{"client_secret":"{LEAK}"}}"#),
        ];
        for json in documents {
            let err = inspect_adc_json(&json).expect_err(&json);
            assert_no_leak(&err);
        }
        let err = inspect_adc_json(&format!(r#"{{"client_secret":"{LEAK}"}}"#)).expect_err("type");
        assert!(err.to_string().contains("no `type` field"), "{err}");
        let err = inspect_adc_json(r#"{"type":"authorized_user","account":7}"#).expect_err("7");
        assert!(err.to_string().contains("line 1, column"), "{err}");
    }

    #[test]
    fn the_token_endpoint_answer_is_withheld_from_messages() {
        assert_eq!(
            without_endpoint_body(
                "failed to refresh user access token, body=<{\"x\": \"<a>\"}> and future \
                 attempts will not succeed"
            ),
            "failed to refresh user access token, body=<withheld> and future attempts will not \
             succeed"
        );
        assert_eq!(without_endpoint_body("no body here"), "no body here");
        assert_eq!(
            without_endpoint_body("cut body=<abc"),
            "cut body=<withheld>"
        );
    }

    /// A refresh against a local token endpoint answering with `answer`: the text of the error
    /// with its whole source chain, and the error zcd makes of it.
    async fn refresh_error(answer: impl wiremock::Respond + 'static) -> (String, PortError) {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let credentials =
            google_cloud_auth::credentials::user_account::Builder::new(serde_json::json!({
                "type": "authorized_user",
                "client_id": "zcd-test.apps.googleusercontent.com",
                "client_secret": format!("{LEAK}-client-secret"),
                "refresh_token": format!("1//{LEAK}-refresh-token"),
            }))
            .with_token_uri(format!("{}/token", server.uri()))
            .build_access_token_credentials()
            .expect("credentials");
        let raw = credentials.access_token().await.expect_err("refused");
        let mut chain = raw.to_string();
        let mut source = std::error::Error::source(&raw);
        while let Some(inner) = source {
            chain.push_str(&format!(": {inner}"));
            source = inner.source();
        }
        (chain, token_error(&raw))
    }

    #[tokio::test]
    async fn refresh_errors_never_quote_the_endpoint_answer() {
        // The endpoint echoes what zcd sent: the refresh token and the client secret.
        let echo = |request: &wiremock::Request| {
            wiremock::ResponseTemplate::new(400).set_body_string(format!(
                "{{\"error\": \"invalid_grant\", \"sent\": {}}}",
                String::from_utf8_lossy(&request.body)
            ))
        };
        let (chain, err) = refresh_error(echo).await;
        // Not vacuous: google-cloud-auth keeps the answer, secrets included, in the error.
        assert!(chain.contains(LEAK), "{chain}");
        assert!(matches!(err, PortError::Unauthenticated { .. }), "{err:?}");
        assert_no_leak(&err);
        // A 2xx answer that is no token answer: an access token zcd cannot decode.
        let (_, err) = refresh_error(
            wiremock::ResponseTemplate::new(200)
                .set_body_string(format!("\"ya29.{LEAK}-access-token\"")),
        )
        .await;
        assert_no_leak(&err);
    }

    #[test]
    fn adc_quota_project_is_read_for_the_foreign_quota_check() {
        // Synthetic document shaped like `gcloud auth application-default login` output.
        let json = r#"{"type":"authorized_user","account":"","client_id":"x","client_secret":"s","refresh_token":"r","quota_project_id":"authors-other-project"}"#;
        assert_eq!(
            inspect_adc_json(json),
            Ok(AdcFileInfo {
                kind: CredentialKind::AuthorizedUser,
                account: None,
                quota_project: Some("authors-other-project".into()),
            })
        );
        let without = r#"{"type":"service_account","client_email":"sa@p.iam.gserviceaccount.com","quota_project_id":""}"#;
        assert_eq!(
            inspect_adc_json(without).map(|info| info.quota_project),
            Ok(None)
        );
    }

    #[test]
    fn source_labels_name_every_kind() {
        // `source_label` matches without a wildcard, so a new kind cannot be forgotten there;
        // this pins the text of all of them.
        let labels = [
            (
                CredentialKind::AuthorizedUser,
                "ADC (authorized_user, gcloud auth application-default login)",
            ),
            (
                CredentialKind::ExternalAccount,
                "ADC (external_account, Workload Identity Federation)",
            ),
            (
                CredentialKind::ServiceAccountKey,
                "ADC (service account key file)",
            ),
            (
                CredentialKind::ImpersonatedServiceAccount,
                "ADC (impersonated service account)",
            ),
            (CredentialKind::MetadataServer, "metadata server"),
            (CredentialKind::GcloudCli, "gcloud auth print-access-token"),
            (
                CredentialKind::CredentialsEnvFile,
                "ADC (GOOGLE_APPLICATION_CREDENTIALS file, type not read by zcd)",
            ),
        ];
        for (kind, label) in labels {
            assert_eq!(source_label(kind), label, "{kind:?}");
        }
    }

    #[test]
    fn gcloud_output_parsing() {
        assert_eq!(
            parse_print_access_token(true, b"ya29.fake-token\n", b"")
                .map(|t| t.secret().to_owned()),
            Ok("ya29.fake-token".into())
        );
        let failed = parse_print_access_token(
            false,
            b"",
            b"\nERROR: (gcloud.auth.print-access-token) You do not currently have an active account selected.\n",
        );
        assert!(
            matches!(&failed, Err(PortError::Unauthenticated { message }) if message.contains("active account")),
            "{failed:?}"
        );
        for junk in [&b""[..], b"   \n", b"two words"] {
            assert!(parse_print_access_token(true, junk, b"").is_err());
        }
        assert_eq!(
            parse_gcloud_account(b"dev@example.com\n"),
            Some("dev@example.com".into())
        );
        assert_eq!(parse_gcloud_account(b"(unset)\n"), None);
        assert_eq!(parse_gcloud_account(b""), None);
    }
}
