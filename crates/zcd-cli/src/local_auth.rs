//! What the local machine says about Google credentials, read without fetching a token and
//! without any API call (shared by `zcd doctor` and `zcd debug whoami`).
//!
//! * `GOOGLE_APPLICATION_CREDENTIALS` is only reported, never opened: on a machine where it
//!   names a foreign service-account key. Whether zcd may act as that identity is the
//!   [`CredentialsEnv`] policy of `zcd-gcp`, read here from the same environment the token chain
//!   sees. A set but empty value counts as set, as in google-cloud-auth.
//! * The user's own ADC file (`gcloud auth application-default login`) is parsed for its type,
//!   account and `quota_project_id` only; secret fields are dropped while parsing
//!   ([`zcd_gcp::auth::inspect_adc_json`]).
//! * The gcloud account comes from `gcloud config get-value account`. Under `ZCD_OFFLINE` gcloud
//!   is not started at all (it may contact Google on any invocation).

use std::io;
use std::path::{Path, PathBuf};

use zcd_core::ports::{CredentialKind, ProjectId};
use zcd_gcp::auth::{
    ALLOW_CREDENTIALS_ENV, AdcFileInfo, CREDENTIALS_ENV, GITHUB_ACTIONS_ENV, UserAdc,
    inspect_adc_json, parse_gcloud_account, source_label, well_known_adc,
};
use zcd_gcp::{CredentialsEnv, NetworkPolicy};

use crate::probe::Probe;

/// State of the user's own ADC file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdcFile {
    /// The file exists and parses.
    Present { path: PathBuf, info: AdcFileInfo },
    /// The file exists but is not usable credentials JSON.
    Invalid { path: PathBuf, error: String },
    /// The file exists but cannot be read.
    Unreadable {
        path: PathBuf,
        error: String,
        permission: bool,
    },
    /// No file; on Google infrastructure ADC uses the metadata server.
    MetadataServer,
    /// No file (`path` is `None` when `HOME`, on Windows `APPDATA`, is unset).
    Missing { path: Option<PathBuf> },
}

impl AdcFile {
    /// Parsed contents, when the file is usable.
    pub fn info(&self) -> Option<&AdcFileInfo> {
        match self {
            Self::Present { info, .. } => Some(info),
            _ => None,
        }
    }
}

/// Result of asking gcloud for its active account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcloudAccount {
    NotInstalled,
    /// `ZCD_OFFLINE` is set, so gcloud was not started.
    Offline,
    Active(String),
    None,
    /// gcloud could not be asked (message for the user).
    Failed(String),
}

/// Local credential facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAuth {
    /// `$HOME`, used to shorten paths in the output.
    pub home: Option<PathBuf>,
    /// Value of `GOOGLE_APPLICATION_CREDENTIALS` when set, even if empty (never opened).
    pub credentials_env: Option<PathBuf>,
    /// Whether zcd may act as the `GOOGLE_APPLICATION_CREDENTIALS` identity.
    pub credentials_policy: CredentialsEnv,
    /// GitHub Actions with Workload Identity credentials: requests carry no quota project
    /// ([`zcd_gcp::http::github_actions_wif`], the same decision as the HTTP layer).
    pub github_actions_wif: bool,
    /// The user's own ADC file.
    pub adc: AdcFile,
    /// Path of `gcloud` on `PATH`.
    pub gcloud_path: Option<PathBuf>,
    pub gcloud_account: GcloudAccount,
}

/// Reads the local facts through `probe`.
pub async fn gather(probe: &dyn Probe, network: NetworkPolicy) -> LocalAuth {
    let home = zcd_core::host::pick_home(
        probe.env("HOME"),
        probe.env("USERPROFILE"),
        probe.os() == "windows",
    )
    .filter(|home| !home.is_empty())
    .map(PathBuf::from);
    // The directory of the well-known ADC file: HOME, on Windows APPDATA.
    let (adc_root_env, adc_relative) = well_known_adc(probe.os());
    let adc_root = probe
        .env(adc_root_env)
        .filter(|root| !root.is_empty())
        .map(PathBuf::from);
    let credentials_env = probe.env(CREDENTIALS_ENV).map(PathBuf::from);
    let credentials_policy = CredentialsEnv::from_env_values(
        probe.env(GITHUB_ACTIONS_ENV).as_deref(),
        probe.env(ALLOW_CREDENTIALS_ENV).as_deref(),
    );
    let github_actions_wif = zcd_gcp::http::github_actions_wif(|name| probe.env(name));
    // The user's own file, as if the variable were unset: that is what `env -u` would give.
    let adc = match UserAdc::resolve(
        adc_root.clone().map(PathBuf::into_os_string),
        adc_relative,
        |path| probe.exists(path),
        probe.on_google_infrastructure(),
    ) {
        UserAdc::WellKnown(path) => read_adc_file(probe, path),
        UserAdc::MetadataServer => AdcFile::MetadataServer,
        UserAdc::Missing => AdcFile::Missing {
            path: adc_root.as_ref().map(|root| root.join(adc_relative)),
        },
    };
    let gcloud_path = probe.which("gcloud");
    let gcloud_account = gcloud_account(probe, network).await;
    LocalAuth {
        home,
        credentials_env,
        credentials_policy,
        github_actions_wif,
        adc,
        gcloud_path,
        gcloud_account,
    }
}

/// gcloud's active account (`gcloud config get-value account`). Under `ZCD_OFFLINE` gcloud is
/// not started.
pub async fn gcloud_account(probe: &dyn Probe, network: NetworkPolicy) -> GcloudAccount {
    if probe.which("gcloud").is_none() {
        return GcloudAccount::NotInstalled;
    }
    if network.is_offline() {
        return GcloudAccount::Offline;
    }
    match probe
        .run("gcloud", &["config", "get-value", "account"])
        .await
    {
        Ok(output) if output.success => match parse_gcloud_account(output.stdout.as_bytes()) {
            Some(account) => GcloudAccount::Active(account),
            None => GcloudAccount::None,
        },
        Ok(output) => GcloudAccount::Failed(output.first_stderr_line().to_owned()),
        Err(err) => GcloudAccount::Failed(err),
    }
}

fn read_adc_file(probe: &dyn Probe, path: PathBuf) -> AdcFile {
    match probe.read_to_string(&path) {
        Ok(json) => match inspect_adc_json(&json) {
            Ok(info) => AdcFile::Present { path, info },
            Err(err) => AdcFile::Invalid {
                path,
                error: err.to_string(),
            },
        },
        Err(err) => AdcFile::Unreadable {
            path,
            permission: err.kind() == io::ErrorKind::PermissionDenied,
            error: err.to_string(),
        },
    }
}

impl LocalAuth {
    /// `path` with `$HOME` shown as `~` (`""` for the empty value of the variable).
    pub fn show(&self, path: &Path) -> String {
        if path.as_os_str().is_empty() {
            return "\"\"".to_owned();
        }
        match self
            .home
            .as_deref()
            .and_then(|home| path.strip_prefix(home).ok())
        {
            Some(rest) => format!("~/{}", rest.display()),
            None => path.display().to_string(),
        }
    }

    /// `true` when the token chain stops at the credentials-variable refusal: the variable is set and either not
    /// allowed or empty ([`CredentialsEnv::refuses`]). Then no API call can be made until the
    /// user runs zcd with `env -u GOOGLE_APPLICATION_CREDENTIALS`.
    pub fn credentials_env_blocks(&self) -> bool {
        self.credentials_env
            .as_deref()
            .is_some_and(|path| self.credentials_policy.refuses(path))
    }

    /// Whether zcd has any credential source at all once the credentials-variable refusal (if any) is fixed: ADC
    /// (the variable's file when allowed, the user's own usable file or the metadata server) or
    /// a gcloud account.
    pub fn has_any_credentials(&self) -> bool {
        (self.credentials_env.is_some() && !self.credentials_env_blocks())
            || matches!(self.adc, AdcFile::Present { .. } | AdcFile::MetadataServer)
            || matches!(self.gcloud_account, GcloudAccount::Active(_))
    }

    /// The source the token chain (ADC, then gcloud) would try first, predicted from local files.
    /// A broken ADC file makes the chain fall back to gcloud, and so does this prediction; the
    /// credentials-variable refusal does not.
    pub fn predicted_source(&self) -> String {
        if let Some(path) = &self.credentials_env {
            return if self.credentials_env_blocks() {
                format!(
                    "none: zcd refuses ADC while {CREDENTIALS_ENV} is set and does not \
                     fall back to gcloud"
                )
            } else {
                format!(
                    "ADC from {CREDENTIALS_ENV} ({}), allowed by {GITHUB_ACTIONS_ENV}=true or \
                     {ALLOW_CREDENTIALS_ENV}=1; its type is not read, zcd does not open that file",
                    self.show(path)
                )
            };
        }
        match &self.adc {
            AdcFile::Present { path, info } => {
                format!("{} at {}", source_label(info.kind), self.show(path))
            }
            AdcFile::MetadataServer => source_label(CredentialKind::MetadataServer).to_owned(),
            AdcFile::Invalid { .. } | AdcFile::Unreadable { .. } | AdcFile::Missing { .. } => {
                match &self.gcloud_account {
                    GcloudAccount::Active(_) => source_label(CredentialKind::GcloudCli).to_owned(),
                    GcloudAccount::Offline => format!(
                        "{} (if gcloud has an account; not checked offline)",
                        source_label(CredentialKind::GcloudCli)
                    ),
                    _ => "none: no usable ADC file and no gcloud account".to_owned(),
                }
            }
        }
    }

    /// The account zcd would act as, as far as local files tell.
    pub fn predicted_account(&self) -> String {
        if self.credentials_env.is_some() {
            return if self.credentials_env_blocks() {
                format!("none: zcd refuses to act as the {CREDENTIALS_ENV} identity")
            } else {
                format!("unknown: decided by the {CREDENTIALS_ENV} file, which zcd does not open")
            };
        }
        match (&self.adc, &self.gcloud_account) {
            (AdcFile::Present { info, .. }, _) => match &info.account {
                Some(account) => account.clone(),
                None => "not named in the ADC file".to_owned(),
            },
            (AdcFile::MetadataServer, _) => {
                "the attached service account (metadata server)".to_owned()
            }
            (_, GcloudAccount::Active(account)) => format!("{account} (gcloud account)"),
            _ => "unknown".to_owned(),
        }
    }
}

/// The credentials-variable warning: what is wrong.
pub fn credentials_env_message(local: &LocalAuth, path: &Path) -> String {
    if path.as_os_str().is_empty() {
        return format!(
            "{CREDENTIALS_ENV} is set to an empty value, which Application Default Credentials \
             treat as a key file path and fail on instead of using your own `gcloud auth \
             application-default login`"
        );
    }
    format!(
        "{CREDENTIALS_ENV}={} is set, so Application Default Credentials would use that key file \
         instead of your own `gcloud auth application-default login`; zcd did not open it",
        local.show(path)
    )
}

/// The credentials-variable fix: the same zcd command without the variable.
pub fn without_credentials_env(command: &str, project: Option<&ProjectId>) -> String {
    format!(
        "env -u {CREDENTIALS_ENV} zcd {}",
        with_project(command, project)
    )
}

/// `command --project <p>` (or just `command`).
pub fn with_project(command: &str, project: Option<&ProjectId>) -> String {
    match project {
        Some(project) => format!("{command} --project {project}"),
        None => command.to_owned(),
    }
}
