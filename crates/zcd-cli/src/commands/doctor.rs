//! `zcd doctor`: checks the local setup and the billing side, one line per check,
//! each problem with the exact command that fixes it.
//!
//! * Levels: OK, WARN, ERROR, SKIPPED. Only ERROR makes the exit code non-zero. A check the
//!   caller lacks the permission for is `SKIPPED (perm)`, never an error.
//! * Local checks go through [`Probe`] (tests use a fake host). API checks go through the
//!   `TokenSource`, `BillingApi` and `ProjectsApi` ports and issue only GET requests.
//! * The docker registry check covers both Artifact Registry hosts zcd pushes to: the
//!   kill-switch image host (`zcd init`) and the app image host of the project's `zcd-region`
//!   label (`zcd deploy`), the default region when the label is not read.
//! * With `GOOGLE_APPLICATION_CREDENTIALS` set, the API checks are skipped: the token chain
//!   refuses that identity ([`CredentialsEnv`]). When the policy allows it (GitHub Actions,
//!   `ZCD_ALLOW_CREDENTIALS_ENV=1`) they run as that identity. Without `--project` they are
//!   skipped too, because every call bills quota to the zcd project.

use std::fmt::{self, Write as _};
use std::sync::Arc;

use zcd_core::killswitch_image::KILLSWITCH_REGION;
use zcd_core::ports::{
    BillingAccount, BillingApi, PortError, ProjectId, ProjectsApi, TokenSource, TokenSourceInfo,
};
use zcd_core::reconcile::init::{DEFAULT_REGION, LABEL_REGION};
use zcd_core::redact;
use zcd_gcp::auth::source_label;
use zcd_gcp::http::QUOTA_PROJECT_HEADER;
use zcd_gcp::{BillingRest, CredentialsEnv, GcpClient, NetworkPolicy, ProjectsRest, TokenChain};

use crate::docker_config::{self, RegistryAuth};
use crate::local_auth::{
    self, AdcFile, GcloudAccount, LocalAuth, credentials_env_message, with_project,
    without_credentials_env,
};
use crate::probe::{Probe, first_line};

/// Default number of projects a billing account may be linked to.
pub const BILLING_LINK_QUOTA: usize = 5;
/// Google's form for raising the link quota.
pub const QUOTA_INCREASE_URL: &str =
    "https://support.google.com/code/contact/billing_quota_increase";
/// Present only when the unified cgroup v2 hierarchy is mounted.
const CGROUP_V2_MARKER: &str = "/sys/fs/cgroup/cgroup.controllers";
/// Width of the level and name columns.
const LEVEL_WIDTH: usize = 17;
const NAME_WIDTH: usize = 18;

const IDENTITY: &str = "zcd identity";
const ACCOUNTS: &str = "billing accounts";
const PROJECTS: &str = "billing projects";

/// Why a check did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The caller lacks a permission the check needs.
    Perm,
    /// `ZCD_OFFLINE` is set.
    Offline,
    /// The check does not apply to this host.
    NotApplicable,
    /// It needs something another line reports as missing.
    Blocked,
}

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Error,
    Skipped(Skip),
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Skipped(Skip::Perm) => "SKIPPED (perm)",
            Self::Skipped(Skip::Offline) => "SKIPPED (offline)",
            Self::Skipped(Skip::NotApplicable) => "SKIPPED (n/a)",
            Self::Skipped(Skip::Blocked) => "SKIPPED",
        };
        // `pad` keeps the column width given in the format string.
        f.pad(text)
    }
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub level: Level,
    pub message: String,
    /// Exact command (or, where no command exists, the URL) that fixes the problem.
    pub fix: Option<String>,
}

impl Check {
    fn new(name: &'static str, level: Level, message: impl Into<String>) -> Self {
        Self {
            name,
            level,
            message: message.into(),
            fix: None,
        }
    }

    fn ok(name: &'static str, message: impl Into<String>) -> Self {
        Self::new(name, Level::Ok, message)
    }

    fn warn(name: &'static str, message: impl Into<String>) -> Self {
        Self::new(name, Level::Warn, message)
    }

    fn error(name: &'static str, message: impl Into<String>) -> Self {
        Self::new(name, Level::Error, message)
    }

    fn skipped(name: &'static str, skip: Skip, message: impl Into<String>) -> Self {
        Self::new(name, Level::Skipped(skip), message)
    }

    fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

/// The whole doctor run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub project: Option<ProjectId>,
    pub checks: Vec<Check>,
}

impl Report {
    /// `true` if any check is an ERROR (exit code 1).
    pub fn has_errors(&self) -> bool {
        self.checks.iter().any(|check| check.level == Level::Error)
    }

    /// The text `zcd doctor` prints.
    pub fn render(&self) -> String {
        let mut out = match &self.project {
            Some(project) => format!("zcd doctor: project {project}\n\n"),
            None => "zcd doctor: no --project given, API checks are skipped\n\n".to_owned(),
        };
        let indent = LEVEL_WIDTH + NAME_WIDTH + 2;
        // Writing to a String cannot fail.
        for check in &self.checks {
            let _ = writeln!(
                out,
                "{:<LEVEL_WIDTH$} {:<NAME_WIDTH$} {}",
                check.level, check.name, check.message
            );
            if let Some(fix) = &check.fix {
                let _ = writeln!(out, "{:indent$}fix: {fix}", "");
            }
        }
        let count = |wanted: fn(&Level) -> bool| {
            self.checks
                .iter()
                .filter(|check| wanted(&check.level))
                .count()
        };
        let _ = write!(
            out,
            "\n{} OK, {} WARN, {} ERROR, {} SKIPPED\n",
            count(|level| *level == Level::Ok),
            count(|level| *level == Level::Warn),
            count(|level| *level == Level::Error),
            count(|level| matches!(level, Level::Skipped(_))),
        );
        if self.has_errors() {
            let _ = writeln!(
                out,
                "Fix the ERROR lines, then run `zcd {}` again.",
                with_project("doctor", self.project.as_ref())
            );
        }
        // The report names the signed-in account and billing accounts: masked, like all output.
        redact::text(&out)
    }
}

/// The API side of the checks for one zcd project.
pub struct Apis {
    pub tokens: Arc<dyn TokenSource>,
    pub billing: Arc<dyn BillingApi>,
    /// Reads the project's `zcd-region` label for the registry check.
    pub projects: Arc<dyn ProjectsApi>,
}

/// Real adapters: the token chain, Cloud Billing and Resource Manager REST, quota project =
/// `project`.
pub fn google_apis(
    network: NetworkPolicy,
) -> impl Fn(&ProjectId, CredentialsEnv) -> Result<Apis, PortError> {
    move |project, credentials_env| {
        let tokens: Arc<dyn TokenSource> =
            Arc::new(TokenChain::default_chain(network, credentials_env));
        let client = Arc::new(
            GcpClient::builder(tokens.clone(), project.clone())
                .network(network)
                .build()?,
        );
        Ok(Apis {
            tokens,
            billing: Arc::new(BillingRest::new(client.clone())),
            projects: Arc::new(ProjectsRest::new(client)),
        })
    }
}

/// Runs every check. `connect` is called only when the API checks run, with the zcd project
/// (quota project) and the credentials-variable policy read from the host.
pub async fn run(
    probe: &dyn Probe,
    network: NetworkPolicy,
    project: Option<&ProjectId>,
    connect: &dyn Fn(&ProjectId, CredentialsEnv) -> Result<Apis, PortError>,
) -> Report {
    let local = local_auth::gather(probe, network).await;
    let os = probe.os();
    let docker = probe.which("docker");
    // The API checks run first (they also read the project's region for the registry line),
    // their lines come last.
    let mut api = Vec::new();
    let region = api_checks(&local, project, connect, &mut api).await;
    let mut checks = vec![
        gcloud_check(&local, os),
        match &docker {
            Some(path) => Check::ok("docker", format!("found at {}", path.display())),
            None => Check::error(
                "docker",
                "not found on PATH; zcd builds images locally with docker buildx",
            )
            .fix(install(
                os,
                "curl -fsSL https://get.docker.com | sudo sh",
                "brew install --cask docker",
                "https://docs.docker.com/get-docker/",
            )),
        },
        buildx_check(probe, docker.is_some(), os).await,
        registry_login_check(probe, docker.is_some(), region.as_deref()),
        cgroup_check(probe),
        gcloud_account_check(&local),
        adc_check(&local),
        credentials_env_check(&local, project),
        adc_quota_check(&local, project),
    ];
    checks.append(&mut api);
    Report {
        project: project.cloned(),
        checks,
    }
}

/// Install command for the host OS (Linux and macOS; elsewhere the docs URL).
fn install(os: &str, linux: &str, macos: &str, docs: &str) -> String {
    match os {
        "linux" => linux,
        "macos" => macos,
        _ => docs,
    }
    .to_owned()
}

fn gcloud_check(local: &LocalAuth, os: &str) -> Check {
    match &local.gcloud_path {
        Some(path) => Check::ok("gcloud", format!("found at {}", path.display())),
        None => Check::error(
            "gcloud",
            "not found on PATH; zcd uses it for logins and as its token fallback",
        )
        .fix(install(
            os,
            "curl -sSL https://sdk.cloud.google.com | bash",
            "brew install --cask google-cloud-sdk",
            "https://cloud.google.com/sdk/docs/install",
        )),
    }
}

async fn buildx_check(probe: &dyn Probe, has_docker: bool, os: &str) -> Check {
    const NAME: &str = "docker buildx";
    if !has_docker {
        return Check::skipped(NAME, Skip::Blocked, "needs docker");
    }
    let fix = install(
        os,
        "sudo apt-get install docker-buildx-plugin",
        "brew install docker-buildx",
        "https://docs.docker.com/build/install-buildx/",
    );
    match probe.run("docker", &["buildx", "version"]).await {
        Ok(output) if output.success => Check::ok(
            NAME,
            first_line(&output.stdout).unwrap_or("installed").to_owned(),
        ),
        Ok(output) => Check::error(
            NAME,
            format!("not available: {}", output.first_stderr_line()),
        )
        .fix(fix),
        Err(err) => Check::error(NAME, err).fix(fix),
    }
}

/// Whether docker can log in to the Artifact Registry hosts zcd pushes to: the kill-switch
/// image host (`zcd init` builds that image locally) and the app image host of `region`, the
/// project's `zcd-region` label (`zcd deploy`; the default region when the label was not read).
/// Without a credential helper the push after a long local build is refused. Only key names of
/// the docker config are read.
fn registry_login_check(probe: &dyn Probe, has_docker: bool, region: Option<&str>) -> Check {
    const NAME: &str = "docker registry";
    if !has_docker {
        return Check::skipped(NAME, Skip::Blocked, "needs docker");
    }
    let host = |region: &str| format!("{region}-docker.pkg.dev");
    let app_region = region.unwrap_or(DEFAULT_REGION);
    let app_images = if region.is_some() {
        "app images, project region"
    } else {
        "app images, default region"
    };
    let hosts = if app_region == KILLSWITCH_REGION {
        vec![(host(KILLSWITCH_REGION), "kill-switch and app images")]
    } else {
        vec![
            (host(KILLSWITCH_REGION), "kill-switch image"),
            (host(app_region), app_images),
        ]
    };
    let path = docker_config::config_path(
        probe.env("DOCKER_CONFIG"),
        zcd_core::host::pick_home(
            probe.env("HOME"),
            probe.env("USERPROFILE"),
            probe.os() == "windows",
        ),
    );
    let auth: Vec<RegistryAuth> = hosts
        .iter()
        .map(|(host, _)| {
            docker_config::registry_auth_at(path.as_deref(), host, |p| probe.read_to_string(p))
        })
        .collect();
    let with = |wanted: RegistryAuth| -> Vec<&(String, &str)> {
        hosts
            .iter()
            .zip(&auth)
            .filter(|(_, found)| **found == wanted)
            .map(|(entry, _)| entry)
            .collect()
    };
    let describe = |entries: &[&(String, &str)]| {
        entries
            .iter()
            .map(|(host, used)| format!("{host} ({used})"))
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let missing = with(RegistryAuth::Missing);
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(|(host, _)| host.as_str()).collect();
        return Check::warn(
            NAME,
            format!(
                "docker has no credential helper or login for {}; a push there is refused",
                describe(&missing)
            ),
        )
        .fix(docker_config::fix_command(&names.join(",")));
    }
    let unknown = with(RegistryAuth::Unknown);
    if !unknown.is_empty() {
        return Check::ok(
            NAME,
            format!(
                "docker uses a global credential store; cannot tell if it covers {}",
                describe(&unknown)
            ),
        );
    }
    Check::ok(
        NAME,
        format!(
            "docker can log in to {}",
            describe(&with(RegistryAuth::Configured))
        ),
    )
}

fn cgroup_check(probe: &dyn Probe) -> Check {
    const NAME: &str = "cgroup";
    if probe.os() != "linux" {
        return Check::skipped(NAME, Skip::NotApplicable, "checked on Linux only");
    }
    if probe.exists(std::path::Path::new(CGROUP_V2_MARKER)) {
        Check::ok(NAME, "v2 (unified hierarchy)")
    } else {
        Check::warn(
            NAME,
            "cgroup v2 is not mounted (v1 or hybrid hierarchy); zcd's local container \
             measurements (zcd-peak-mib from docker stats) expect v2",
        )
        .fix(
            "sudo sed -i 's/^GRUB_CMDLINE_LINUX=\"/&systemd.unified_cgroup_hierarchy=1 /' \
             /etc/default/grub && sudo update-grub && sudo reboot",
        )
    }
}

fn gcloud_account_check(local: &LocalAuth) -> Check {
    const NAME: &str = "gcloud account";
    match &local.gcloud_account {
        GcloudAccount::Active(account) => Check::ok(NAME, account.clone()),
        GcloudAccount::NotInstalled => Check::skipped(NAME, Skip::Blocked, "needs gcloud"),
        GcloudAccount::Offline => Check::skipped(
            NAME,
            Skip::Offline,
            "gcloud is not started while ZCD_OFFLINE is set",
        ),
        GcloudAccount::None if local.has_any_credentials() => {
            Check::warn(NAME, "gcloud has no active account").fix("gcloud auth login")
        }
        GcloudAccount::None => Check::error(
            NAME,
            "gcloud has no active account and there is no ADC either: zcd cannot authenticate",
        )
        .fix("gcloud auth login"),
        GcloudAccount::Failed(message) => {
            Check::warn(NAME, format!("cannot read the gcloud account: {message}"))
                .fix("gcloud auth login")
        }
    }
}

/// `gcloud auth application-default login`, without the credentials variable when it is set (gcloud
/// then asks a Y/n question and refuses to run without a TTY).
fn adc_login(local: &LocalAuth) -> String {
    let login = "gcloud auth application-default login";
    match local.credentials_env {
        Some(_) => format!("env -u {} {login}", zcd_gcp::auth::CREDENTIALS_ENV),
        None => login.to_owned(),
    }
}

fn adc_check(local: &LocalAuth) -> Check {
    const NAME: &str = "ADC";
    match &local.adc {
        AdcFile::Present { path, info } => Check::ok(
            NAME,
            format!(
                "{}, {}, {}",
                source_label(info.kind),
                info.account.as_deref().unwrap_or("no account named"),
                local.show(path)
            ),
        ),
        AdcFile::MetadataServer => Check::ok(NAME, "metadata server (running on Google Cloud)"),
        AdcFile::Missing { path } => Check::warn(
            NAME,
            format!(
                "no ADC file{}; optional, zcd then uses `gcloud auth print-access-token`",
                path.as_deref()
                    .map(|path| format!(" at {}", local.show(path)))
                    .unwrap_or_default()
            ),
        )
        .fix(adc_login(local)),
        AdcFile::Invalid { path, error } => Check::warn(
            NAME,
            format!("{}: {error}; zcd falls back to gcloud", local.show(path)),
        )
        .fix(adc_login(local)),
        AdcFile::Unreadable {
            path,
            error,
            permission: true,
        } => Check::skipped(NAME, Skip::Perm, format!("{}: {error}", local.show(path))),
        AdcFile::Unreadable { path, error, .. } => {
            Check::warn(NAME, format!("{}: {error}", local.show(path))).fix(adc_login(local))
        }
    }
}

fn credentials_env_check(local: &LocalAuth, project: Option<&ProjectId>) -> Check {
    const NAME: &str = "credentials env";
    match &local.credentials_env {
        None => Check::ok(NAME, "GOOGLE_APPLICATION_CREDENTIALS is not set"),
        Some(path) if !local.credentials_env_blocks() => Check::ok(
            NAME,
            format!(
                "GOOGLE_APPLICATION_CREDENTIALS={} is set and allowed (GITHUB_ACTIONS=true or \
                 ZCD_ALLOW_CREDENTIALS_ENV=1): zcd acts as that file's identity",
                local.show(path)
            ),
        ),
        Some(path) => Check::warn(
            NAME,
            format!(
                "{}; the API checks are skipped",
                credentials_env_message(local, path)
            ),
        )
        .fix(without_credentials_env("doctor", project)),
    }
}

fn adc_quota_check(local: &LocalAuth, project: Option<&ProjectId>) -> Check {
    const NAME: &str = "ADC quota project";
    let Some(info) = local.adc.info() else {
        return Check::skipped(NAME, Skip::NotApplicable, "no usable ADC file");
    };
    match (info.quota_project.as_deref(), project) {
        (None, Some(project)) => Check::ok(
            NAME,
            format!("none in the ADC file; zcd sends {QUOTA_PROJECT_HEADER}: {project}"),
        ),
        (None, None) => Check::ok(NAME, "none in the ADC file"),
        (Some(quota), Some(project)) if quota == project.as_str() => {
            Check::ok(NAME, format!("{quota}, the zcd project"))
        }
        // Not a warning, and no fix: zcd never uses it, and changing it would move the quota of
        // the user's other ADC tools onto the zcd project.
        (Some(quota), Some(project)) => Check::ok(
            NAME,
            format!(
                "the ADC file names {quota}; zcd ignores it and sends \
                 {QUOTA_PROJECT_HEADER}: {project}, nothing to change"
            ),
        ),
        (Some(quota), None) => Check::skipped(
            NAME,
            Skip::Blocked,
            format!("{quota}; pass --project to compare it with the zcd project"),
        )
        .fix("zcd doctor --project <project-id>"),
    }
}

/// Maps an API failure onto a check line: missing permission → `SKIPPED (perm)`. `quota` is the
/// zcd project the calls bill their quota to.
fn api_failure(name: &'static str, prefix: &str, err: &PortError, quota: &ProjectId) -> Check {
    let message = format!("{prefix}{err}");
    match err {
        PortError::PermissionDenied { .. } => Check::skipped(name, Skip::Perm, message),
        // The quota project's billing is off (or just linked): not a missing permission.
        PortError::BillingDisabled { .. } => Check::warn(name, message).fix(format!(
            "link billing to {quota}, or wait a minute after linking"
        )),
        PortError::Offline { .. } => Check::skipped(name, Skip::Offline, message),
        PortError::ServiceDisabled { service, project } => Check::warn(
            name,
            format!("{message}; zcd bills API quota to that project"),
        )
        .fix(format!(
            "gcloud services enable {service} --project {project}"
        )),
        PortError::Unauthenticated { .. } => {
            Check::error(name, message).fix("gcloud auth application-default login")
        }
        _ => Check::warn(name, format!("could not check: {message}")),
    }
}

/// The API checks; returns the project's `zcd-region` label when they could read it.
async fn api_checks(
    local: &LocalAuth,
    project: Option<&ProjectId>,
    connect: &dyn Fn(&ProjectId, CredentialsEnv) -> Result<Apis, PortError>,
    checks: &mut Vec<Check>,
) -> Option<String> {
    let blocked = || Check::skipped(ACCOUNTS, Skip::Blocked, "needs a working zcd identity");
    if local.credentials_env_blocks() {
        checks.push(
            Check::skipped(
                IDENTITY,
                Skip::Blocked,
                "API calls would act as the GOOGLE_APPLICATION_CREDENTIALS identity",
            )
            .fix(without_credentials_env("doctor", project)),
        );
        checks.push(blocked());
        return None;
    }
    let Some(project) = project else {
        checks.push(
            Check::skipped(
                IDENTITY,
                Skip::Blocked,
                "API calls need the zcd project as quota project",
            )
            .fix("zcd doctor --project <project-id>"),
        );
        checks.push(blocked());
        return None;
    };
    let apis = match connect(project, local.credentials_policy) {
        Ok(apis) => apis,
        Err(err) => {
            checks.push(api_failure(IDENTITY, "", &err, project));
            checks.push(blocked());
            return None;
        }
    };
    if let Err(err) = apis.tokens.access_token().await {
        checks.push(api_failure(IDENTITY, "", &err, project));
        checks.push(blocked());
        return None;
    }
    let identity = apis.tokens.describe().await;
    checks.push(match &identity {
        Ok(info) => Check::ok(
            IDENTITY,
            match &info.account {
                Some(account) => format!("{account} via {}", source_label(info.kind)),
                None => format!(
                    "{}; the credentials do not name the account",
                    source_label(info.kind)
                ),
            },
        ),
        Err(err) => Check::ok(
            IDENTITY,
            format!("token obtained, source not described: {err}"),
        ),
    });

    // `zcd deploy` pushes app images to the region of this label. A project that cannot be read
    // (for one, zcd init has not created it yet) gets the default region, as in zcd init.
    let region = match apis.projects.get_project(project).await {
        Ok(Some(found)) => found.labels.get(LABEL_REGION).cloned(),
        Ok(None) | Err(_) => None,
    };

    let accounts = match apis.billing.list_billing_accounts().await {
        Ok(accounts) => accounts,
        Err(err) => {
            checks.push(api_failure(ACCOUNTS, "", &err, project));
            return region;
        }
    };
    let open: Vec<&BillingAccount> = accounts.iter().filter(|account| account.open).collect();
    let closed = match accounts.len() - open.len() {
        0 => String::new(),
        n => format!("; {n} closed (ignored)"),
    };
    if open.is_empty() {
        checks.push(
            Check::error(
                ACCOUNTS,
                format!("no open billing account is visible to this identity{closed}"),
            )
            .fix("https://console.cloud.google.com/billing (create or reopen one)"),
        );
        return region;
    }
    let listed: Vec<String> = open
        .iter()
        .map(|account| {
            let currency = if account.currency_code.is_empty() {
                "currency not reported"
            } else {
                &account.currency_code
            };
            // The display name is the user's own text and may name a person: not shown.
            format!("{} ({currency})", redact::billing_account(&account.id.0))
        })
        .collect();
    checks.push(Check::ok(
        ACCOUNTS,
        format!("{} open: {}{closed}", open.len(), listed.join(", ")),
    ));

    for account in open {
        let id = &account.id.0;
        checks.push(
            match apis.billing.count_linked_projects(&account.id).await {
                Ok(count) if count >= BILLING_LINK_QUOTA => Check::warn(
                    PROJECTS,
                    if count > BILLING_LINK_QUOTA {
                        format!(
                            "{id}: {count} projects linked, more than the default quota of \
                             {BILLING_LINK_QUOTA}: Google raised it for this account, but the API \
                             does not show the new limit; at the limit, linking one more (zcd \
                             init) fails with \"Cloud billing quota exceeded\""
                        )
                    } else {
                        format!(
                            "{id}: {count} projects linked, the default quota is \
                             {BILLING_LINK_QUOTA}: linking one more (zcd init) fails with \"Cloud \
                             billing quota exceeded\" unless Google raised it for this account; or unlink a project you no longer need"
                        )
                    },
                )
                .fix(format!("request a higher quota: {QUOTA_INCREASE_URL}")),
                Ok(count) => Check::ok(
                    PROJECTS,
                    format!(
                        "{id}: {count} of {BILLING_LINK_QUOTA} projects linked (default quota)"
                    ),
                ),
                Err(err @ PortError::PermissionDenied { .. }) => {
                    api_failure(PROJECTS, &format!("{id}: "), &err, project).fix(format!(
                        "a billing admin of {id} runs: gcloud billing accounts \
                         add-iam-policy-binding ACCOUNT_ID --member={} \
                         --role=roles/billing.viewer (ACCOUNT_ID: the full ID of {id}, see \
                         `gcloud billing accounts list`{})",
                        member(identity.as_ref().ok()),
                        member_note(identity.as_ref().ok())
                    ))
                }
                Err(err) => api_failure(PROJECTS, &format!("{id}: "), &err, project),
            },
        );
    }
    region
}

/// IAM member string for the identity doctor ran as. A person's e-mail is printed masked, so
/// the command names it `EMAIL` and [`member_note`] says which one it is.
fn member(identity: Option<&TokenSourceInfo>) -> String {
    match identity.and_then(|info| info.account.as_deref()) {
        Some(account) if account.ends_with(".gserviceaccount.com") => {
            format!("serviceAccount:{account}")
        }
        Some(_) => "user:EMAIL".to_owned(),
        None => "user:<your-account>".to_owned(),
    }
}

/// What `EMAIL` in [`member`] stands for.
fn member_note(identity: Option<&TokenSourceInfo>) -> String {
    match identity.and_then(|info| info.account.as_deref()) {
        Some(account) if !account.ends_with(".gserviceaccount.com") => format!(
            "; EMAIL: {} in full, see `gcloud config get-value account`",
            redact::email(account)
        ),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use zcd_core::ports::{
        BillingAccountId, BillingInfo, CredentialKind, Labels, Project, ProjectNumber, ProjectState,
    };
    use zcd_testkit::{
        BillingCall, FakeBilling, FakeProjects, ProjectsCall, StaticTokenSource, TokenCall,
        block_on,
    };

    use super::*;
    use crate::probe::fake::{ADC_PATH, FakeProbe, adc_json};

    const PROJECT: &str = "zcd-spike-1a2b3c";
    const ACCOUNT: &str = "000000-000000-000000";

    fn project() -> ProjectId {
        ProjectId::parse(PROJECT).expect("valid project id")
    }

    /// A Linux host where everything is in place.
    fn green_host() -> FakeProbe {
        FakeProbe::linux()
            .env("HOME", "/home/dev")
            .program("gcloud")
            .program("docker")
            .command_ok(
                "gcloud",
                &["config", "get-value", "account"],
                "dev@example.com\n",
            )
            .command_ok(
                "docker",
                &["buildx", "version"],
                "github.com/docker/buildx v0.29.1 a32761aeb3debd39be1eca514af3693af0db334b\n",
            )
            .file(ADC_PATH, &adc_json(PROJECT))
            .file(CGROUP_V2_MARKER, "cpuset cpu io memory pids\n")
            .file(
                "/home/dev/.docker/config.json",
                r#"{"credHelpers": {"us-central1-docker.pkg.dev": "gcloud",
                    "europe-west1-docker.pkg.dev": "gcloud"}}"#,
            )
    }

    fn account(id: &str, open: bool) -> BillingAccount {
        BillingAccount {
            id: BillingAccountId(id.into()),
            display_name: if open {
                "My Billing Account"
            } else {
                "Old trial"
            }
            .into(),
            open,
            currency_code: "EUR".into(),
        }
    }

    /// Billing with one open EUR account linked to `linked` projects, plus a closed account.
    fn billing(linked: usize) -> Arc<FakeBilling> {
        let mut fake = FakeBilling::new()
            .with_account(account(ACCOUNT, true))
            .with_account(account("111111-222222-333333", false));
        for index in 0..linked {
            fake = fake.with_link(BillingInfo {
                project: ProjectId::parse(&format!("linked-{index}-abcdef")).expect("project id"),
                account: Some(BillingAccountId(ACCOUNT.into())),
                enabled: true,
            });
        }
        Arc::new(fake)
    }

    /// Fake API side plus a counter of `connect` calls and the credentials-variable policy they got.
    struct Fakes {
        tokens: Arc<StaticTokenSource>,
        billing: Arc<FakeBilling>,
        projects: Arc<FakeProjects>,
        connects: AtomicUsize,
        policies: Mutex<Vec<CredentialsEnv>>,
    }

    impl Fakes {
        /// No zcd project exists yet: its region is the default.
        fn new(billing: Arc<FakeBilling>) -> Self {
            Self::with_projects(billing, FakeProjects::new())
        }

        fn with_projects(billing: Arc<FakeBilling>, projects: FakeProjects) -> Self {
            Self {
                tokens: Arc::new(StaticTokenSource::default()),
                billing,
                projects: Arc::new(projects),
                connects: AtomicUsize::new(0),
                policies: Mutex::new(Vec::new()),
            }
        }

        fn connect(
            &self,
            quota_project: &ProjectId,
            credentials_env: CredentialsEnv,
        ) -> Result<Apis, PortError> {
            assert_eq!(quota_project, &project(), "quota project = the zcd project");
            self.connects.fetch_add(1, Ordering::SeqCst);
            self.policies
                .lock()
                .expect("policies lock")
                .push(credentials_env);
            Ok(Apis {
                tokens: self.tokens.clone(),
                billing: self.billing.clone(),
                projects: self.projects.clone(),
            })
        }
    }

    fn doctor(
        probe: &FakeProbe,
        network: NetworkPolicy,
        project: Option<&ProjectId>,
        fakes: &Fakes,
    ) -> Report {
        block_on(run(
            probe,
            network,
            project,
            &|p: &ProjectId, credentials_env| fakes.connect(p, credentials_env),
        ))
    }

    fn check_of<'a>(report: &'a Report, name: &str) -> &'a Check {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("no `{name}` check in {report:#?}"))
    }

    fn level_of(report: &Report, name: &str) -> Level {
        check_of(report, name).level
    }

    #[test]
    fn all_green() {
        let fakes = Fakes::new(billing(2));
        let report = doctor(
            &green_host(),
            NetworkPolicy::Online,
            Some(&project()),
            &fakes,
        );
        insta::assert_snapshot!("doctor_all_green", report.render());
        assert!(
            report.checks.iter().all(|check| check.level == Level::Ok),
            "{report:#?}"
        );
        assert!(!report.has_errors());
        // Only reads: the token, its description, the account list, one count per open account.
        assert_eq!(
            fakes.billing.calls(),
            [
                BillingCall::ListBillingAccounts,
                BillingCall::CountLinkedProjects(BillingAccountId(ACCOUNT.into())),
            ]
        );
        assert_eq!(
            fakes.tokens.calls(),
            [TokenCall::AccessToken, TokenCall::Describe]
        );
    }

    #[test]
    fn no_docker_shows_the_install_command() {
        let probe = FakeProbe::linux()
            .env("HOME", "/home/dev")
            .program("gcloud")
            .command_ok(
                "gcloud",
                &["config", "get-value", "account"],
                "dev@example.com\n",
            )
            .file(ADC_PATH, &adc_json(PROJECT))
            .file(CGROUP_V2_MARKER, "");
        let fakes = Fakes::new(billing(2));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let text = report.render();
        insta::assert_snapshot!("doctor_no_docker", text);
        assert!(text.contains("fix: curl -fsSL https://get.docker.com | sudo sh"));
        assert_eq!(level_of(&report, "docker"), Level::Error);
        assert_eq!(
            level_of(&report, "docker buildx"),
            Level::Skipped(Skip::Blocked)
        );
        assert!(
            report.has_errors(),
            "missing docker is an ERROR: exit code 1"
        );
        assert!(
            !probe.runs().iter().any(|run| run.starts_with("docker")),
            "docker is never started when it is missing"
        );
    }

    #[test]
    fn credentials_variable_and_foreign_adc_quota_project_warn_and_skip_the_apis() {
        let gac = "/home/dev/keys/foreign-sa.json";
        let probe = green_host()
            .env("GOOGLE_APPLICATION_CREDENTIALS", gac)
            .file(gac, "{}")
            .file(ADC_PATH, &adc_json("authors-other-project"));
        let fakes = Fakes::new(billing(2));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let text = report.render();
        insta::assert_snapshot!("doctor_credentials_env_foreign_quota", text);
        assert!(text.contains(
            "fix: env -u GOOGLE_APPLICATION_CREDENTIALS zcd doctor --project zcd-spike-1a2b3c"
        ));
        assert_eq!(level_of(&report, "credentials env"), Level::Warn);
        assert_eq!(level_of(&report, "ADC quota project"), Level::Ok);
        assert!(
            !report.has_errors(),
            "the credentials finding is a warning only"
        );
        // Credentials variable: no token, no API call, and the variable's file is never opened.
        assert_eq!(fakes.connects.load(Ordering::SeqCst), 0);
        assert!(fakes.tokens.calls().is_empty());
        assert!(fakes.billing.calls().is_empty());
        assert!(!probe.touched().contains(&PathBuf::from(gac)));
    }

    #[test]
    fn an_allowed_credentials_variable_runs_the_api_checks_as_that_identity() {
        // CI with WIF: the variable is zcd's identity there.
        let gac = "/home/runner/work/_temp/gha-creds-abc.json";
        let probe = green_host()
            .env("GOOGLE_APPLICATION_CREDENTIALS", gac)
            .env("GITHUB_ACTIONS", "true");
        let fakes = Fakes::new(billing(1));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        assert_eq!(level_of(&report, "credentials env"), Level::Ok);
        assert_eq!(level_of(&report, IDENTITY), Level::Ok);
        assert_eq!(level_of(&report, ACCOUNTS), Level::Ok);
        assert_eq!(
            *fakes.policies.lock().expect("policies lock"),
            [CredentialsEnv::Allow]
        );
        assert!(!probe.touched().contains(&PathBuf::from(gac)));
        assert!(!report.has_errors(), "{}", report.render());
    }

    #[test]
    fn an_empty_credentials_variable_counts_as_set() {
        let probe = green_host().env("GOOGLE_APPLICATION_CREDENTIALS", "");
        let fakes = Fakes::new(billing(1));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let check = check_of(&report, "credentials env");
        assert_eq!(check.level, Level::Warn);
        assert!(
            check.message.contains("set to an empty value"),
            "{}",
            check.message
        );
        assert_eq!(level_of(&report, IDENTITY), Level::Skipped(Skip::Blocked));
        assert_eq!(fakes.connects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn five_linked_projects_warn_with_the_quota_increase_form() {
        let fakes = Fakes::new(billing(BILLING_LINK_QUOTA));
        let report = doctor(
            &green_host(),
            NetworkPolicy::Online,
            Some(&project()),
            &fakes,
        );
        let text = report.render();
        insta::assert_snapshot!("doctor_billing_quota", text);
        assert_eq!(level_of(&report, PROJECTS), Level::Warn);
        assert!(text.contains(QUOTA_INCREASE_URL));
        assert!(!report.has_errors());

        // Above the default the quota was evidently raised; still a warning, worded so.
        let fakes = Fakes::new(billing(BILLING_LINK_QUOTA + 1));
        let report = doctor(
            &green_host(),
            NetworkPolicy::Online,
            Some(&project()),
            &fakes,
        );
        let projects = check_of(&report, PROJECTS);
        assert_eq!(projects.level, Level::Warn);
        assert!(
            projects
                .message
                .contains("6 projects linked, more than the default quota of 5"),
            "{}",
            projects.message
        );
    }

    #[test]
    fn missing_permissions_are_skipped_not_errors() {
        let probe = green_host().unreadable(ADC_PATH, io::ErrorKind::PermissionDenied);
        let fakes = Fakes::new(billing(1));
        fakes.billing.fail_next(
            |call| matches!(call, BillingCall::CountLinkedProjects(_)),
            PortError::PermissionDenied {
                message: "The caller does not have permission".into(),
            },
        );
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let text = report.render();
        insta::assert_snapshot!("doctor_permission_denied", text);
        assert_eq!(level_of(&report, "ADC"), Level::Skipped(Skip::Perm));
        assert_eq!(level_of(&report, PROJECTS), Level::Skipped(Skip::Perm));
        assert!(text.contains("SKIPPED (perm)"));
        assert!(text.contains("--member=user:EMAIL --role=roles/billing.viewer"));
        assert!(text.contains("EMAIL: de…@example.com in full"));
        assert!(!text.contains("dev@example.com"));
        assert!(!text.contains(ACCOUNT));
        assert!(!report.has_errors());
    }

    #[test]
    fn billing_off_in_the_quota_project_is_a_warning_with_the_fix() {
        let fakes = Fakes::new(billing(1));
        fakes.billing.fail_next(
            |call| matches!(call, BillingCall::CountLinkedProjects(_)),
            PortError::BillingDisabled {
                message: "The billing account for the owning project is disabled in state absent"
                    .into(),
            },
        );
        let report = doctor(
            &green_host(),
            NetworkPolicy::Online,
            Some(&project()),
            &fakes,
        );
        let projects = check_of(&report, PROJECTS);
        assert_eq!(projects.level, Level::Warn);
        assert!(
            projects
                .message
                .contains("billing is disabled, or it was just linked"),
            "{}",
            projects.message
        );
        assert_eq!(
            projects.fix.as_deref(),
            Some(format!("link billing to {PROJECT}, or wait a minute after linking").as_str())
        );
        assert!(!report.has_errors());
    }

    #[test]
    fn offline_runs_no_gcloud_and_reports_the_apis_as_skipped() {
        let probe = green_host();
        let fakes = Fakes::new(billing(1));
        fakes.tokens.fail_next(
            |call| *call == TokenCall::AccessToken,
            PortError::Offline {
                host: "oauth2.googleapis.com".into(),
            },
        );
        let report = doctor(&probe, NetworkPolicy::Offline, Some(&project()), &fakes);
        assert_eq!(
            level_of(&report, "gcloud account"),
            Level::Skipped(Skip::Offline)
        );
        assert_eq!(level_of(&report, IDENTITY), Level::Skipped(Skip::Offline));
        assert_eq!(level_of(&report, ACCOUNTS), Level::Skipped(Skip::Blocked));
        assert!(fakes.billing.calls().is_empty());
        assert_eq!(probe.runs(), ["docker buildx version"]);
        assert!(!report.has_errors());
    }

    #[test]
    fn without_a_project_no_api_is_called() {
        let fakes = Fakes::new(billing(1));
        let report = doctor(&green_host(), NetworkPolicy::Online, None, &fakes);
        assert_eq!(fakes.connects.load(Ordering::SeqCst), 0);
        assert_eq!(level_of(&report, IDENTITY), Level::Skipped(Skip::Blocked));
        assert_eq!(
            level_of(&report, "ADC quota project"),
            Level::Skipped(Skip::Blocked)
        );
        let text = report.render();
        assert!(text.starts_with("zcd doctor: no --project given"));
        assert!(text.contains("fix: zcd doctor --project <project-id>"));
    }

    #[test]
    fn no_credentials_at_all_is_an_error() {
        let probe = FakeProbe::linux()
            .env("HOME", "/home/dev")
            .program("gcloud")
            .program("docker")
            .command_ok("gcloud", &["config", "get-value", "account"], "(unset)\n")
            .command_ok("docker", &["buildx", "version"], "buildx v0.29.1\n")
            .file(CGROUP_V2_MARKER, "");
        let fakes = Fakes::new(billing(1));
        fakes.tokens.fail_next(
            |call| *call == TokenCall::AccessToken,
            PortError::Unauthenticated {
                message: "no credential source worked".into(),
            },
        );
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        assert_eq!(level_of(&report, "gcloud account"), Level::Error);
        assert_eq!(level_of(&report, "ADC"), Level::Warn);
        assert_eq!(
            level_of(&report, "ADC quota project"),
            Level::Skipped(Skip::NotApplicable)
        );
        let identity = check_of(&report, IDENTITY);
        assert_eq!(identity.level, Level::Error);
        assert_eq!(
            identity.fix.as_deref(),
            Some("gcloud auth application-default login")
        );
        assert!(report.has_errors());
        assert!(report.render().contains(
            "Fix the ERROR lines, then run `zcd doctor --project zcd-spike-1a2b3c` again."
        ));
    }

    #[test]
    fn disabled_billing_api_is_a_warning_with_the_enable_command() {
        let fakes = Fakes::new(billing(1));
        fakes.billing.fail_next(
            |call| *call == BillingCall::ListBillingAccounts,
            PortError::ServiceDisabled {
                service: "cloudbilling.googleapis.com".into(),
                project: PROJECT.into(),
            },
        );
        let report = doctor(
            &green_host(),
            NetworkPolicy::Online,
            Some(&project()),
            &fakes,
        );
        let accounts = check_of(&report, ACCOUNTS);
        assert_eq!(accounts.level, Level::Warn);
        assert_eq!(
            accounts.fix.as_deref(),
            Some("gcloud services enable cloudbilling.googleapis.com --project zcd-spike-1a2b3c")
        );
        assert!(report.checks.iter().all(|check| check.name != PROJECTS));
    }

    #[test]
    fn no_open_billing_account_is_an_error() {
        let fakes = Fakes::new(Arc::new(
            FakeBilling::new().with_account(account("111111-222222-333333", false)),
        ));
        let report = doctor(
            &green_host(),
            NetworkPolicy::Online,
            Some(&project()),
            &fakes,
        );
        assert_eq!(level_of(&report, ACCOUNTS), Level::Error);
        assert!(report.has_errors());
    }

    #[test]
    fn service_account_identity_gets_a_service_account_member() {
        let info = TokenSourceInfo {
            kind: CredentialKind::ServiceAccountKey,
            account: Some("ci@p.iam.gserviceaccount.com".into()),
            from_credentials_env: false,
        };
        assert_eq!(
            member(Some(&info)),
            "serviceAccount:ci@p.iam.gserviceaccount.com"
        );
        assert_eq!(member(None), "user:<your-account>");
    }

    #[test]
    fn host_specific_checks() {
        // cgroup v1 on Linux: warning with the GRUB switch.
        let probe = FakeProbe::linux();
        assert_eq!(cgroup_check(&probe).level, Level::Warn);
        // macOS: no cgroup check; install hints use Homebrew.
        let mac = FakeProbe::linux().os("macos").env("HOME", "/Users/dev");
        let fakes = Fakes::new(billing(1));
        let report = doctor(&mac, NetworkPolicy::Online, Some(&project()), &fakes);
        assert_eq!(
            level_of(&report, "cgroup"),
            Level::Skipped(Skip::NotApplicable)
        );
        let fixes: Vec<_> = report
            .checks
            .iter()
            .filter_map(|c| c.fix.as_deref())
            .collect();
        assert!(
            fixes.contains(&"brew install --cask google-cloud-sdk"),
            "{fixes:?}"
        );
        assert!(fixes.contains(&"brew install --cask docker"), "{fixes:?}");
        // docker present but without the buildx plugin.
        let no_buildx = green_host().command_fails(
            "docker",
            &["buildx", "version"],
            "docker: 'buildx' is not a docker command.\n",
        );
        let check = block_on(buildx_check(&no_buildx, true, "linux"));
        assert_eq!(check.level, Level::Error);
        assert_eq!(
            check.fix.as_deref(),
            Some("sudo apt-get install docker-buildx-plugin")
        );
    }

    fn registry_check(probe: &FakeProbe) -> Check {
        registry_login_check(probe, true, None)
    }

    /// A host whose docker config has a credential helper for exactly `hosts`.
    fn docker_logins(hosts: &[&str]) -> FakeProbe {
        let helpers: Vec<String> = hosts
            .iter()
            .map(|host| format!(r#""{host}": "gcloud""#))
            .collect();
        green_host().file(
            "/home/dev/.docker/config.json",
            &format!(r#"{{"credHelpers": {{{}}}}}"#, helpers.join(", ")),
        )
    }

    /// The zcd project with its `zcd-region` label.
    fn project_in(region: &str) -> FakeProjects {
        FakeProjects::new().with_project(Project {
            id: project(),
            number: ProjectNumber(123_456_789_012),
            display_name: "zcd shared host".into(),
            labels: Labels::from([("zcd-region".to_owned(), region.to_owned())]),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        })
    }

    #[test]
    fn a_registry_login_is_reported_by_doctor() {
        let ok = registry_check(&green_host());
        assert_eq!(ok.level, Level::Ok, "{}", ok.message);
        assert_eq!(
            ok.message,
            "docker can log in to us-central1-docker.pkg.dev (kill-switch image) and \
             europe-west1-docker.pkg.dev (app images, default region)"
        );
        // DOCKER_CONFIG wins over HOME.
        let probe = FakeProbe::linux()
            .env("HOME", "/home/dev")
            .env("DOCKER_CONFIG", "/cfg")
            .file("/cfg/config.json", r#"{"credsStore": "desktop"}"#);
        let store = registry_check(&probe);
        assert_eq!(store.level, Level::Ok);
        assert!(
            store.message.starts_with(
                "docker uses a global credential store; cannot tell if it covers \
                 us-central1-docker.pkg.dev (kill-switch image) and europe-west1-docker.pkg.dev"
            ),
            "{}",
            store.message
        );
    }

    #[test]
    fn both_registry_hosts_missing_get_one_fix() {
        let probe = FakeProbe::linux().env("HOME", "/home/dev").file(
            "/home/dev/.docker/config.json",
            r#"{"auths": {"ghcr.io": {"auth": "c2VjcmV0"}}}"#,
        );
        let check = registry_check(&probe);
        assert_eq!(check.level, Level::Warn);
        assert_eq!(
            check.fix.as_deref(),
            Some(
                "gcloud auth configure-docker \
                 us-central1-docker.pkg.dev,europe-west1-docker.pkg.dev"
            )
        );
        assert!(
            check
                .message
                .contains("us-central1-docker.pkg.dev (kill-switch image) and europe-west1"),
            "{}",
            check.message
        );
        assert!(!check.message.contains("c2VjcmV0"));
        // No config file at all: both hosts again.
        let none = registry_check(&FakeProbe::linux().env("HOME", "/home/dev"));
        assert_eq!(none.level, Level::Warn);
        assert_eq!(check.fix, none.fix);
        assert_eq!(
            registry_login_check(&probe, false, None).level,
            Level::Skipped(Skip::Blocked)
        );
    }

    #[test]
    fn on_windows_the_docker_config_is_read_from_the_user_profile() {
        let logins = r#"{"credHelpers": {"us-central1-docker.pkg.dev": "gcloud",
            "europe-west1-docker.pkg.dev": "gcloud"}}"#;
        // The Docker CLI reads %USERPROFILE%\.docker there, whatever HOME Git Bash passes.
        let windows = FakeProbe::linux()
            .os("windows")
            .env("HOME", "/home/dev")
            .env("USERPROFILE", "/Users/dev")
            .file("/Users/dev/.docker/config.json", logins)
            .file("/home/dev/.docker/config.json", "{}");
        assert_eq!(registry_check(&windows).level, Level::Ok);
        // Elsewhere it is HOME.
        let linux = FakeProbe::linux()
            .env("HOME", "/home/dev")
            .env("USERPROFILE", "/Users/dev")
            .file("/Users/dev/.docker/config.json", logins);
        assert_eq!(registry_check(&linux).level, Level::Warn);
    }

    #[test]
    fn one_missing_registry_host_is_the_only_one_in_the_fix() {
        // The app host only (a machine that ran `zcd deploy` but never `zcd init`).
        let check = registry_check(&docker_logins(&["europe-west1-docker.pkg.dev"]));
        assert_eq!(check.level, Level::Warn);
        assert_eq!(
            check.message,
            "docker has no credential helper or login for us-central1-docker.pkg.dev \
             (kill-switch image); a push there is refused"
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("gcloud auth configure-docker us-central1-docker.pkg.dev")
        );
        // The kill-switch host only.
        let check = registry_check(&docker_logins(&["us-central1-docker.pkg.dev"]));
        assert_eq!(
            check.fix.as_deref(),
            Some("gcloud auth configure-docker europe-west1-docker.pkg.dev")
        );
    }

    #[test]
    fn the_app_host_follows_the_project_region_label() {
        // Logins for the default region only: the project's own region is missing.
        let probe = green_host();
        let fakes = Fakes::with_projects(billing(1), project_in("us-east1"));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let check = check_of(&report, "docker registry");
        assert_eq!(check.level, Level::Warn);
        assert_eq!(
            check.message,
            "docker has no credential helper or login for us-east1-docker.pkg.dev (app images, \
             project region); a push there is refused"
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("gcloud auth configure-docker us-east1-docker.pkg.dev")
        );
        assert_eq!(
            fakes.projects.calls(),
            [ProjectsCall::GetProject(project())],
            "one read of the project, nothing written"
        );
        // The line keeps its place among the local checks.
        assert_eq!(report.checks[3].name, "docker registry");

        let probe = docker_logins(&["us-central1-docker.pkg.dev", "us-east1-docker.pkg.dev"]);
        let fakes = Fakes::with_projects(billing(1), project_in("us-east1"));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        assert_eq!(level_of(&report, "docker registry"), Level::Ok);

        // A project in the kill-switch region needs a single host.
        let probe = docker_logins(&["us-central1-docker.pkg.dev"]);
        let fakes = Fakes::with_projects(billing(1), project_in("us-central1"));
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let check = check_of(&report, "docker registry");
        assert_eq!(check.level, Level::Ok);
        assert_eq!(
            check.message,
            "docker can log in to us-central1-docker.pkg.dev (kill-switch and app images)"
        );
    }

    #[test]
    fn an_unreadable_project_falls_back_to_the_default_region() {
        let probe = docker_logins(&["us-central1-docker.pkg.dev"]);
        let fakes = Fakes::new(billing(1));
        fakes.projects.fail_next(
            |call| matches!(call, ProjectsCall::GetProject(_)),
            PortError::PermissionDenied {
                message: "denied (or it may not exist)".into(),
            },
        );
        let report = doctor(&probe, NetworkPolicy::Online, Some(&project()), &fakes);
        let check = check_of(&report, "docker registry");
        assert_eq!(
            check.fix.as_deref(),
            Some("gcloud auth configure-docker europe-west1-docker.pkg.dev")
        );
        assert!(
            check.message.contains("default region"),
            "{}",
            check.message
        );
        // The billing checks still run.
        assert_eq!(level_of(&report, ACCOUNTS), Level::Ok);
    }
}
