//! `zcd deploy [--project] [--dir] [--trigger push|schedule|manual] [--preview] [--no-cache]
//! [--adopt] [--rotate-password] [--print-password]` and the deploy branch of
//! `zcd apply`.
//!
//! * Without a Dockerfile it prints a repository change plan with the generated files; `zcd
//!   apply <plan-id>` writes them, then `zcd deploy` runs again.
//! * An existing service is updated directly: `zcd deploy` is reversible and stays outside the
//!   human gate. `--adopt` (taking over a service zcd did not create) is asked about by the
//!   PreToolUse hook.
//! * A first deploy creates a public service, so `zcd deploy` only prints a plan; `zcd apply
//!   <plan-id>` (asked about by the PreToolUse hook) executes it.
//! * `--preview` deploys `<app>-preview` behind basic auth. A password zcd draws is saved once in
//!   `$XDG_CONFIG_HOME/zcd/preview-<project>-<app>.password` (mode 0600; `~/.config` without
//!   `XDG_CONFIG_HOME`) and only the path is printed: inside Claude Code, stdout and stderr land
//!   in the transcript. `--print-password` prints it instead (for scripts); the plugin asks
//!   before such a command runs.
//! * The embedded audit runs the rules of `zcd audit` (`--fail-on error`, the CI profile in CI).
//! * Exit codes: 20 while the kill switch is tripped, 21 while its state is missing, corrupt or
//!   rebuilt, 1 for any other failure.
//! * In GitHub Actions (`GITHUB_ACTIONS=true`) the guard reads the `zcd-ks-level` mirror instead
//!   of the state bucket and the commit comes from `GITHUB_SHA`. The generated workflow passes
//!   `--trigger` (else `GITHUB_EVENT_NAME` decides); a scheduled trigger always builds without
//!   the layer cache.
//!
//! The reconciler lives in `zcd_core::reconcile::deploy`; this module wires the real adapters
//! and renders the text.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use clap::{Args, ValueEnum};
use zcd_core::audit::LocalFacts;
use zcd_core::changes::{RepoFiles, RepoPath};
use zcd_core::detect::Stack;
use zcd_core::dockerize::Generated;
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanBody, PlanId, PlanStore, StoredPlan, load_plan};
use zcd_core::ports::{
    AppImageBuilder, ArApi, BillingApi, BudgetsApi, ComputeApi, FirestoreApi, HttpProbe, IamApi,
    ImageBuilder, LocalSmoke, PortError, ProjectId, ProjectsApi, RunApi, SecretValue, SecretsApi,
    StateStore,
};
use zcd_core::preview::{MIN_PASSWORD_CHARS, PREVIEW_USER, PasswordSource};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::deploy::{
    AuditFinding, Caller, DeployError, DeployOutcome, DeployPorts, DeployReport, DeployRequest,
    DeploySpec, EmbeddedAudit, RulesAudit, Trigger, Variant, apply_deploy, deploy,
};
use zcd_core::redact;
use zcd_core::store::DirRepo;
use zcd_ext::ReqwestProbe;
use zcd_gcp::{
    ArRest, BillingRest, BudgetsRest, ComputeRest, CredentialsEnv, FirestoreRest, GcpClient,
    IamRest, NetworkPolicy, ProjectsRest, RunRest, SecretsRest, StorageRest, TokenChain,
};

use crate::commands::apply::ApplyFailure;
use crate::commands::audit::{self as audit_cmd, local_facts};
use crate::docker::DockerBuildx;
use crate::docker_app::{DockerAppBuilder, DockerSmoke};
use crate::pause::TokioPause;

/// Manifest file name at the repository root.
const MANIFEST_FILE: &str = "zcd.toml";
/// Timeout of one HTTP GET (tag URL and local container).
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// Length of a preview password zcd draws.
const PASSWORD_CHARS: usize = 24;
/// Characters of a drawn password (no look-alikes matter: it is pasted, not typed).
const PASSWORD_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Characters of a crypt salt.
const SALT_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Length of a drawn salt (the SHA-256-crypt maximum).
const SALT_CHARS: usize = 16;

/// `--trigger`: what started the deploy (`zcd-trigger` label; `schedule` builds without cache).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TriggerArg {
    /// A push to the deploy branch.
    Push,
    /// A scheduled GitHub Actions run (always `--no-cache`).
    Schedule,
    /// A person or `workflow_dispatch`.
    Manual,
}

impl From<TriggerArg> for Trigger {
    fn from(value: TriggerArg) -> Self {
        match value {
            TriggerArg::Push => Self::Push,
            TriggerArg::Schedule => Self::Schedule,
            TriggerArg::Manual => Self::Manual,
        }
    }
}

/// `zcd deploy` arguments. The generated workflow runs `zcd deploy --project <p> --trigger
/// push|schedule|manual [--preview] [--no-cache]` (templates/workflows/zcd-deploy.yml.tmpl).
#[derive(Debug, Args)]
pub struct DeployArgs {
    /// Target project (default: `project` in zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml and the Dockerfile.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// What started this deploy (default: GITHUB_EVENT_NAME in GitHub Actions, else manual).
    /// `schedule` always builds without the layer cache.
    #[arg(long, value_enum)]
    pub trigger: Option<TriggerArg>,
    /// Deploy the preview service <name>-preview (basic auth, [preview] in zcd.toml).
    #[arg(long)]
    pub preview: bool,
    /// Build without the layer cache (always on for scheduled runs).
    #[arg(long)]
    pub no_cache: bool,
    /// Take over an existing service without the zcd-project label (with the plugin, Claude Code asks first: a human's decision).
    #[arg(long)]
    pub adopt: bool,
    /// Draw a new preview password (saved in a file only you can read); the old one stops
    /// working.
    #[arg(long, requires = "preview")]
    pub rotate_password: bool,
    /// Print a preview password zcd draws instead of saving it in a file (for scripts). Inside
    /// Claude Code it then lands in the transcript.
    #[arg(long, requires = "preview")]
    pub print_password: bool,
}

/// Where a preview password zcd just drew goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordOut {
    /// A file only the user can read ([`password_file_in`]), and only its path is printed: an
    /// agent's transcript holds whatever zcd prints.
    File,
    /// Printed with the report (`--print-password`).
    Print,
}

/// zcd's config directory, where `zcd neon login` keeps the Neon key: `$XDG_CONFIG_HOME/zcd`,
/// falling back to `$HOME/.config/zcd`. `None` when neither gives an absolute path.
pub fn config_dir_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let key = crate::commands::neon::key_file_path(xdg_config_home, home)?;
    key.parent().map(Path::to_path_buf)
}

/// [`config_dir_path`] from this process's environment.
pub fn config_dir() -> Option<PathBuf> {
    config_dir_path(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        zcd_core::store::home_var().as_deref(),
    )
}

/// `<config dir>/preview-<project>-<app>.password`: the preview password of `app` in `project`.
/// Project IDs and app names are checked (`[a-z][a-z0-9-]*`), so the name stays one file name.
pub fn password_file_in(config_dir: &Path, project: &ProjectId, app: &str) -> PathBuf {
    config_dir.join(format!("preview-{project}-{app}.password"))
}

/// Checks, before a deploy that may draw a preview password changes anything, that the password
/// can be saved at `path`: the directory exists or can be created for the user only, a file can
/// be written in it, and `path` is no symbolic link. An existing password file is not touched.
/// `Err` says what is wrong.
pub fn check_password_destination(path: Option<&Path>) -> Result<(), String> {
    let path = path.ok_or_else(|| {
        "zcd cannot find a config directory to save it in (set HOME or an absolute \
         XDG_CONFIG_HOME)"
            .to_owned()
    })?;
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(format!(
            "{} is a symbolic link and zcd refuses to write a password through it (remove it)",
            path.display()
        ));
    }
    let name = path
        .file_name()
        .map(OsStr::to_string_lossy)
        .unwrap_or_default();
    let probe = path.with_file_name(format!(".{name}.probe"));
    zcd_core::store::write_private_file(&probe, b"")
        .and_then(|()| std::fs::remove_file(&probe))
        .map_err(|err| format!("zcd cannot write in {}: {err}", path.display()))
}

/// [`check_password_destination`] as the refusal of a command that has not changed anything.
fn refuse_password_destination(path: Option<&Path>, alternative: &str) -> Result<(), String> {
    check_password_destination(path).map_err(|why| {
        format!(
            "refusing to deploy the preview: a new preview password would be saved in a file \
             only you can read, but {why}. Nothing was changed. {alternative}"
        )
    })
}

/// Writes `text` (which shows a password) to `writer`. Any failure, a closed pipe included, is
/// an error that says the password was not shown and how to get a new one.
fn write_shown(writer: &mut dyn std::io::Write, text: &str) -> Result<(), String> {
    // The password alphabet has no `@` and no `-`: masking never touches the password.
    writeln!(writer, "{}", redact::text(text))
        .and_then(|()| writer.flush())
        .map_err(|err| {
            format!(
                "the new preview password for user {PREVIEW_USER} is in effect, but it was not \
                 shown: writing it to stdout failed ({err}). Draw another one with `zcd deploy \
                 --preview --rotate-password`"
            )
        })
}

/// `path` as one shell word, for a command the user can paste.
fn shell_word(path: &Path) -> String {
    let text = path.to_string_lossy();
    let plain = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+@%=:,".contains(&b));
    if plain {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// Hands over a preview password zcd just drew: saved in `path` (directory 0700, file 0600,
/// written atomically, a symbolic link there refused) with only the path in the returned text,
/// or the password itself in the text with [`PasswordOut::Print`]. `Err` when the file cannot be
/// written; that text never contains the password either.
pub fn hand_over_password(
    password: &SecretValue,
    out: PasswordOut,
    path: Option<&Path>,
) -> Result<String, String> {
    if out == PasswordOut::Print {
        return Ok(format!(
            "preview login (shown only now, zcd keeps only its hash): user {PREVIEW_USER}, \
             password {}\n`zcd deploy --preview --rotate-password` draws a new one.\n",
            String::from_utf8_lossy(password.expose())
        ));
    }
    let lost = |why: String| {
        format!(
            "the new preview password for user {PREVIEW_USER} is in effect, but {why}. It is not \
             shown here: draw another one with `zcd deploy --preview --rotate-password` (add \
             --print-password to print it instead of saving it)"
        )
    };
    let path = path.ok_or_else(|| {
        lost(
            "zcd cannot find a config directory to save it in: set HOME or an absolute \
              XDG_CONFIG_HOME"
                .to_owned(),
        )
    })?;
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(lost(format!(
            "{} is a symbolic link and zcd refuses to write the password through it: remove it",
            path.display()
        )));
    }
    let mut bytes = password.expose().to_vec();
    bytes.push(b'\n');
    let written = zcd_core::store::write_private_file(path, &bytes);
    bytes.fill(0);
    written.map_err(|err| lost(format!("zcd cannot save it in {}: {err}", path.display())))?;
    Ok(format!(
        "preview login: user {PREVIEW_USER}, the password is in {} (only you can read it; zcd \
         keeps only its hash). View it in your own terminal, not through Claude Code: cat {}\n\
         Delete the file once the password is kept elsewhere; `zcd deploy --preview \
         --rotate-password` draws a new one.\n",
        path.display(),
        shell_word(path)
    ))
}

/// The text of finished deploys, each with a password zcd drew handed over (saved in `path`
/// with [`PasswordOut::File`]); the second value is the reason when a password could not be
/// saved.
pub fn deployed_text(
    reports: &[DeployReport],
    out: PasswordOut,
    path: Option<&Path>,
) -> (String, Option<String>) {
    let mut text = Vec::new();
    let mut failure = None;
    for report in reports {
        let mut one = render_report(report);
        if let Some(password) = &report.password {
            match hand_over_password(password, out, path) {
                Ok(notice) => {
                    one.push('\n');
                    one.push_str(&notice);
                }
                Err(reason) => failure = Some(reason),
            }
        }
        text.push(one);
    }
    (text.join("\n"), failure)
}

/// The password a failed deploy drew and stored: the preview asks for it from now on.
fn drawn_password(err: &DeployError) -> Option<&SecretValue> {
    match err {
        DeployError::PasswordDrawn { password, .. } => Some(password),
        DeployError::PreviewAfterCreate { source, .. } | DeployError::WithNote { source, .. } => {
            drawn_password(source)
        }
        _ => None,
    }
}

/// The message of a failed deploy, with a password it drew handed over (saved in `path` with
/// [`PasswordOut::File`]).
pub fn failure_text(err: &DeployError, out: PasswordOut, path: Option<&Path>) -> String {
    let mut text = err.to_string();
    if let Some(password) = drawn_password(err) {
        let notice = hand_over_password(password, out, path).unwrap_or_else(|reason| reason);
        text.push('\n');
        text.push_str(notice.trim_end());
    }
    text
}

/// The embedded audit: the rules of `zcd audit` over the real adapters ([`RulesAudit`]), with the
/// local facts of the app repository.
pub struct CliAudit {
    apis: audit_cmd::Apis,
    local: LocalFacts,
}

impl CliAudit {
    /// The audit over `apis` with the local facts of the app repository.
    pub fn new(apis: audit_cmd::Apis, local: LocalFacts) -> Self {
        Self { apis, local }
    }
}

#[async_trait]
impl EmbeddedAudit for CliAudit {
    async fn audit(
        &self,
        project: &ProjectId,
        service: &str,
        ci: bool,
    ) -> Result<Vec<AuditFinding>, PortError> {
        RulesAudit {
            ports: self.apis.ports(),
            local: self.local.clone(),
            now: SystemTime::now(),
        }
        .audit(project, service, ci)
        .await
    }
}

/// Preview passwords from the operating system's random source (`getrandom` on Linux,
/// `ProcessPrng` on Windows); never a weaker fallback.
pub struct OsPasswords;

impl OsPasswords {
    /// `count` characters of `alphabet`, uniformly (rejection sampling, no modulo bias).
    fn draw(alphabet: &[u8], count: usize) -> Result<String, PortError> {
        let unavailable = |err: getrandom::Error| PortError::Unavailable {
            message: format!(
                "no random bytes for a preview password from the operating system: {err}"
            ),
        };
        // Largest multiple of the alphabet size that fits a byte.
        let limit = 256 - 256 % alphabet.len();
        let mut out = String::with_capacity(count);
        let mut buffer = [0u8; 64];
        while out.len() < count {
            getrandom::fill(&mut buffer).map_err(unavailable)?;
            for byte in buffer {
                if usize::from(byte) < limit && out.len() < count {
                    out.push(char::from(alphabet[usize::from(byte) % alphabet.len()]));
                }
            }
        }
        Ok(out)
    }
}

impl PasswordSource for OsPasswords {
    fn fresh(&self) -> Result<(SecretValue, String), PortError> {
        let password = Self::draw(PASSWORD_ALPHABET, PASSWORD_CHARS.max(MIN_PASSWORD_CHARS))?;
        let salt = Self::draw(SALT_ALPHABET, SALT_CHARS)?;
        Ok((SecretValue::new(password), salt))
    }
}

/// Every adapter `zcd deploy` needs, owned.
pub struct DeployApis {
    pub projects: Arc<dyn ProjectsApi>,
    pub objects: Arc<dyn StateStore>,
    pub run: Arc<dyn RunApi>,
    pub ar: Arc<dyn ArApi>,
    pub builder: Arc<dyn AppImageBuilder>,
    pub images: Arc<dyn ImageBuilder>,
    pub secrets: Arc<dyn SecretsApi>,
    pub iam: Arc<dyn IamApi>,
    pub firestore: Arc<dyn FirestoreApi>,
    pub compute: Arc<dyn ComputeApi>,
    pub billing: Arc<dyn BillingApi>,
    pub budgets: Arc<dyn BudgetsApi>,
    pub passwords: Arc<dyn PasswordSource>,
    pub smoke: Arc<dyn LocalSmoke>,
    pub probe: Arc<dyn HttpProbe>,
    pub audit: Arc<dyn EmbeddedAudit>,
    pub repo: Arc<dyn RepoFiles>,
    /// `git rev-parse HEAD` of the repository, if it is a git checkout (first-deploy plan digest).
    pub head: Option<String>,
    pub pause: Arc<dyn Pause>,
}

impl DeployApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> DeployPorts<'_> {
        DeployPorts {
            projects: &*self.projects,
            objects: &*self.objects,
            run: &*self.run,
            ar: &*self.ar,
            builder: &*self.builder,
            images: &*self.images,
            secrets: &*self.secrets,
            iam: &*self.iam,
            firestore: &*self.firestore,
            compute: &*self.compute,
            billing: &*self.billing,
            budgets: &*self.budgets,
            passwords: &*self.passwords,
            smoke: &*self.smoke,
            probe: &*self.probe,
            audit: &*self.audit,
            repo: &*self.repo,
            head: self.head.as_deref(),
            pause: &*self.pause,
        }
    }
}

/// Real adapters: REST with `project` as quota project, local docker, reqwest probes, the
/// audit rules over the app repository's local facts.
pub fn google_apis(
    network: NetworkPolicy,
    project: &ProjectId,
    repo: DirRepo,
) -> Result<DeployApis, String> {
    let local = local_facts(Path::new(&repo.id()))?;
    google_apis_with(network, project, repo, local).map_err(|err| err.to_string())
}

fn google_apis_with(
    network: NetworkPolicy,
    project: &ProjectId,
    repo: DirRepo,
    local: LocalFacts,
) -> Result<DeployApis, PortError> {
    let tokens = Arc::new(TokenChain::default_chain(
        network,
        CredentialsEnv::from_env(),
    ));
    let client = Arc::new(
        GcpClient::builder(tokens, project.clone())
            .network(network)
            .build()?,
    );
    let probe: Arc<dyn HttpProbe> = Arc::new(ReqwestProbe::new(network, PROBE_TIMEOUT)?);
    let audit = CliAudit {
        apis: audit_cmd::Apis::new(&client, project, network)?,
        local,
    };
    let head = local_commit(Path::new(&repo.id()));
    Ok(DeployApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        objects: Arc::new(StorageRest::new(client.clone())),
        run: Arc::new(RunRest::new(client.clone())),
        ar: Arc::new(ArRest::new(client.clone())),
        builder: Arc::new(DockerAppBuilder::default()),
        images: Arc::new(DockerBuildx::default()),
        secrets: Arc::new(SecretsRest::new(client.clone())),
        iam: Arc::new(IamRest::new(client.clone())),
        firestore: Arc::new(FirestoreRest::new(client.clone())),
        billing: Arc::new(BillingRest::new(client.clone())),
        budgets: Arc::new(BudgetsRest::new(client.clone())),
        compute: Arc::new(ComputeRest::new(client)?),
        passwords: Arc::new(OsPasswords),
        smoke: Arc::new(DockerSmoke::new("docker", probe.clone())),
        probe,
        audit: Arc::new(audit),
        repo: Arc::new(repo),
        head,
        pause: Arc::new(TokioPause),
    })
}

/// Prints the warnings of zcd.toml (settings it ignores) to stderr before the deploy starts.
fn warn_manifest(manifest: &Manifest) {
    for line in manifest_warnings(manifest) {
        crate::note(line);
    }
}

/// The warning lines of zcd.toml: settings a deploy ignores.
pub fn manifest_warnings(manifest: &Manifest) -> Vec<String> {
    manifest
        .warnings()
        .iter()
        .map(|warning| format!("warning: {MANIFEST_FILE}: {warning}"))
        .collect()
}

/// Reads and validates `zcd.toml` of the repository.
pub fn read_manifest(repo: &dyn RepoFiles) -> Result<Manifest, String> {
    let path = RepoPath::parse(MANIFEST_FILE).map_err(|err| err.to_string())?;
    let bytes = repo
        .read(&path)
        .map_err(|err| err.to_string())?
        .ok_or_else(|| {
            format!(
                "no {MANIFEST_FILE} in {}; zcd needs the app manifest (see `zcd schema`)",
                repo.id()
            )
        })?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{MANIFEST_FILE} is not UTF-8"))?;
    Manifest::from_toml_str(&text).map_err(|err| err.to_string())
}

/// `--project`, else `project` of zcd.toml; both given and different is an error.
pub fn target_project(flag: Option<&ProjectId>, manifest: &Manifest) -> Result<ProjectId, String> {
    let from_manifest = manifest
        .project
        .as_deref()
        .map(ProjectId::parse)
        .transpose()
        .map_err(|err| err.to_string())?;
    match (flag, from_manifest) {
        (Some(flag), Some(manifest)) if flag != &manifest => Err(format!(
            "--project {flag} differs from project = \"{manifest}\" in {MANIFEST_FILE}"
        )),
        (Some(flag), _) => Ok(flag.clone()),
        (None, Some(manifest)) => Ok(manifest),
        (None, None) => Err(format!(
            "no target project: pass --project or set `project` in {MANIFEST_FILE} (zcd init \
             prints it)"
        )),
    }
}

/// Caller, trigger and commit from the GitHub Actions environment (`None` outside CI).
pub fn ci_context(
    github_actions: Option<&str>,
    event: Option<&str>,
    sha: Option<&str>,
) -> Option<(Caller, Trigger, Option<String>)> {
    (github_actions == Some("true")).then(|| {
        (
            Caller::Ci,
            Trigger::from_github_event(event.unwrap_or_default()),
            sha.map(str::to_owned),
        )
    })
}

/// Caller, trigger, commit and cache flag of a run: `--trigger` wins over `GITHUB_EVENT_NAME`;
/// a scheduled trigger always builds without the layer cache.
pub fn run_context(
    args: &DeployArgs,
    github_actions: Option<&str>,
    event: Option<&str>,
    sha: Option<&str>,
) -> (Caller, Trigger, Option<String>, bool) {
    let (caller, trigger, commit) = ci_context(github_actions, event, sha)
        .unwrap_or_else(|| (Caller::Human, Trigger::Manual, local_commit(&args.dir)));
    let trigger = args.trigger.map_or(trigger, Trigger::from);
    let no_cache = args.no_cache || trigger == Trigger::Schedule;
    (caller, trigger, commit, no_cache)
}

/// `git rev-parse HEAD` of `dir`, if it is a git checkout.
fn local_commit(dir: &Path) -> Option<String> {
    let output = Command::new(zcd_gcp::program::resolve("git"))
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Text of a finished deploy.
pub fn render_report(report: &DeployReport) -> String {
    let mut out = String::new();
    let verb = if report.created { "created" } else { "updated" };
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "zcd deploy: {} {verb}: revision {} serves 100 % in {}",
        report.service.service, report.revision, report.service.region
    );
    if let Some(url) = &report.url {
        let _ = writeln!(out, "url: {url}");
    }
    let _ = writeln!(out, "image: {}", report.image);
    let labels: Vec<String> = report
        .labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    let _ = writeln!(out, "revision labels: {}", labels.join(", "));
    if !report.pruned.is_empty() {
        let _ = writeln!(
            out,
            "deleted {} older image(s) (keep 2)",
            report.pruned.len()
        );
    }
    for note in &report.notes {
        let _ = writeln!(out, "note: {note}");
    }
    // A password zcd drew is never part of this text: see `deployed_text`.
    match &report.route {
        Some(route) if report.preview => {
            let _ = writeln!(
                out,
                "\nReviewers should reach it through Firebase Hosting, under {} of the \
                 project's preview site (`zcd route --preview` sets this up once): requests \
                 straight to run.app pay for egress.",
                route.path
            );
        }
        Some(route) => {
            let _ = writeln!(
                out,
                "\nVisitors should reach it through Firebase Hosting under {}{} (`zcd route` \
                 sets this up once): requests straight to run.app pay for egress.",
                route.domain, route.path
            );
        }
        None => {}
    }
    out
}

/// Text of a first-deploy plan.
pub fn render_plan(spec: &DeploySpec, id: &PlanId) -> String {
    let mut out = String::new();
    let names = |resumed: bool| -> Vec<String> {
        spec.variants
            .iter()
            .filter(|variant| spec.resume.contains(variant) == resumed)
            .map(|variant| variant.service(&spec.manifest.name))
            .collect()
    };
    let (created, resumed) = (names(false), names(true));
    let plural = |services: &[String]| {
        if services.len() == 1 {
            ("service", "it")
        } else {
            ("services", "them")
        }
    };
    if !created.is_empty() {
        let (them, it) = plural(&created);
        let _ = writeln!(
            out,
            "zcd deploy: {them} {} not deployed yet in {} ({}). The first deploy creates {it} \
             and makes {it} public, so it needs your approval.",
            created.join(" and "),
            spec.project,
            spec.region
        );
    }
    if !resumed.is_empty() {
        let (them, it) = plural(&resumed);
        let _ = writeln!(
            out,
            "zcd deploy: {them} {} in {} ({}) not public yet: an earlier first deploy stopped \
             before it finished. Finishing it deploys a new revision and makes {it} public, so it \
             needs your approval.",
            resumed.join(" and "),
            spec.project,
            spec.region
        );
    }
    out.push('\n');
    let steps = spec.steps();
    let _ = writeln!(out, "{} steps:", steps.len());
    for (index, step) in steps.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {step}", index + 1);
    }
    let _ = write!(
        out,
        "\nplan {id} (valid {} min)\napply it with: zcd apply {id}\n",
        PLAN_TTL_SECS / 60
    );
    out
}

/// Text of a repository change plan with the generated Dockerfile and its companions.
pub fn render_dockerize(generated: &Generated, stored: &StoredPlan) -> String {
    let mut out = String::new();
    let PlanBody::RepoChanges(changes) = &stored.plan.body else {
        return out;
    };
    let stack = generated.detection.stack;
    let _ = writeln!(
        out,
        "zcd deploy: there is no {} in {}. zcd detected a {stack} {} and proposes these files \
         (created only by `zcd apply`, never over an existing file):\n",
        generated.dockerfile,
        changes.repository,
        if stack == Stack::Static {
            "site"
        } else {
            "app"
        },
    );
    for change in &changes.changes {
        let _ = writeln!(out, "  {}", change.describe());
    }
    for note in &generated.notes {
        let _ = writeln!(out, "note: {note}");
    }
    let _ = write!(out, "\n{}", changes.unified_diff());
    let id = &stored.id;
    let _ = write!(
        out,
        "\nplan {id} (valid {} min)\napply it with: zcd apply {id}\nthen run `zcd deploy` \
         again (it builds the new Dockerfile)\n",
        PLAN_TTL_SECS / 60
    );
    out
}

/// Prints `zcd: <message>` and returns the deploy exit code (20/21 from the guard, else 1).
fn refuse(err: &DeployError, out: PasswordOut, path: Option<&Path>) -> ExitCode {
    crate::note(failure_text(err, out, path));
    ExitCode::from(err.exit_code())
}

/// `zcd deploy`.
pub fn main(args: DeployArgs) -> ExitCode {
    let network = NetworkPolicy::from_env();
    let repo = match DirRepo::open(&args.dir) {
        Ok(repo) => repo,
        Err(err) => return crate::fail(err),
    };
    let manifest = match read_manifest(&repo) {
        Ok(manifest) => manifest,
        Err(err) => return crate::fail(err),
    };
    let project = match target_project(args.project.as_ref(), &manifest) {
        Ok(project) => project,
        Err(err) => return crate::fail(err),
    };
    warn_manifest(&manifest);
    let env = |name: &str| std::env::var(name).ok();
    let (caller, trigger, commit, no_cache) = run_context(
        &args,
        env("GITHUB_ACTIONS").as_deref(),
        env("GITHUB_EVENT_NAME").as_deref(),
        env("GITHUB_SHA").as_deref(),
    );
    let store = match crate::plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let password_path = config_dir().map(|dir| password_file_in(&dir, &project, &manifest.name));
    let out = if args.print_password {
        PasswordOut::Print
    } else {
        PasswordOut::File
    };
    // A person's preview deploy may draw a password: its destination is checked before
    // anything changes, so a password is never drawn that zcd cannot hand over.
    if args.preview && out == PasswordOut::File && caller == Caller::Human {
        let alternative = "Fix that, or pass --print-password to print the password instead.";
        if let Err(reason) = refuse_password_destination(password_path.as_deref(), alternative) {
            return crate::fail(reason);
        }
    }
    let apis = match google_apis(network, &project, repo) {
        Ok(apis) => apis,
        Err(err) => return crate::fail(err),
    };
    let request = DeployRequest {
        manifest,
        project,
        caller,
        trigger,
        commit,
        no_cache,
        variant: if args.preview {
            Variant::Preview
        } else {
            Variant::Production
        },
        adopt: args.adopt,
        rotate_password: args.rotate_password,
    };
    match crate::block_on(deploy(apis.ports(), &request, &store, SystemTime::now())) {
        None => ExitCode::FAILURE,
        Some(Ok(DeployOutcome::Deployed(report))) => {
            let (text, failure) =
                deployed_text(std::slice::from_ref(&report), out, password_path.as_deref());
            if out == PasswordOut::Print && report.password.is_some() {
                // A closed pipe must not lose the password silently.
                return match write_shown(&mut std::io::stdout().lock(), text.trim_end()) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(reason) => crate::fail(reason),
                };
            }
            let printed = crate::print_stdout(text.trim_end());
            match failure {
                Some(reason) => crate::fail(reason),
                None => printed,
            }
        }
        Some(Ok(DeployOutcome::Planned { spec, stored })) => {
            let mut text = render_plan(&spec, &stored.id);
            if out == PasswordOut::Print {
                // The password is drawn by `zcd apply`, which always saves it in a file.
                let _ = writeln!(
                    text,
                    "note: --print-password does not carry over to `zcd apply`: it saves the \
                     password in a file only you can read and prints the path"
                );
            }
            crate::print_stdout(text.trim_end())
        }
        Some(Ok(DeployOutcome::Dockerize { generated, stored })) => {
            crate::print_stdout(render_dockerize(&generated, &stored).trim_end())
        }
        Some(Err(err)) => refuse(&err, out, password_path.as_deref()),
    }
}

/// The deploy branch of `zcd apply <plan-id>`: the plan names the repository and the project.
pub async fn apply(
    network: NetworkPolicy,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
) -> Result<String, ApplyFailure> {
    let plan = load_plan(store, id).map_err(|err| err.to_string())?;
    let PlanBody::Deploy(spec) = &plan.body else {
        return Err(format!("plan {id} is not a deploy plan").into());
    };
    let password_path =
        config_dir().map(|dir| password_file_in(&dir, &plan.project, &spec.manifest.name));
    if spec.variants.contains(&Variant::Preview) {
        refuse_password_destination(
            password_path.as_deref(),
            "Fix that, then run the same `zcd apply` again.",
        )?;
    }
    warn_manifest(&spec.manifest);
    let repo = DirRepo::open(&spec.repo).map_err(|err| err.to_string())?;
    let apis = google_apis(network, &plan.project, repo)?;
    let reports = apply_deploy(apis.ports(), store, id, target, SystemTime::now())
        .await
        .map_err(|err| ApplyFailure {
            code: err.exit_code(),
            message: failure_text(&err, PasswordOut::File, password_path.as_deref()),
        })?;
    match deployed_text(&reports, PasswordOut::File, password_path.as_deref()) {
        (text, None) => Ok(text),
        (text, Some(reason)) => Err(format!("{}\n{reason}", text.trim_end()).into()),
    }
}

#[cfg(test)]
mod tests {
    use zcd_core::manifest::Route;
    use zcd_core::ports::{Labels, ServiceName};
    use zcd_testkit::MemoryRepo;

    use super::*;

    #[test]
    fn manifest_warnings_name_the_ignored_run_settings() {
        let plain = manifest(None);
        assert!(manifest_warnings(&plain).is_empty());
        let graduated = Manifest::from_toml_str(
            "schema = 1\nname = \"shop\"\nrecipe = \"static\"\nisolated = true\n\n[run]\n\
             cpu = 2\nmemory = \"1Gi\"\n\n[graduate]\nceiling = 20\n",
        )
        .expect("manifest");
        assert_eq!(
            manifest_warnings(&graduated),
            [
                "warning: zcd.toml: run.cpu: ignored with [graduate]; graduate.cpu sets it",
                "warning: zcd.toml: run.memory: ignored with [graduate]; graduate.memory sets it",
            ]
        );
    }

    fn manifest(project: Option<&str>) -> Manifest {
        let line = project
            .map(|p| format!("project = \"{p}\"\n"))
            .unwrap_or_default();
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n{line}"
        ))
        .expect("manifest")
    }

    #[test]
    fn the_target_project_comes_from_the_flag_or_the_manifest() {
        let flag = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        assert_eq!(
            target_project(Some(&flag), &manifest(None)),
            Ok(flag.clone())
        );
        assert_eq!(
            target_project(None, &manifest(Some("zcd-home-4f2a1c"))),
            Ok(flag.clone())
        );
        assert!(target_project(Some(&flag), &manifest(Some("zcd-e2e-123456"))).is_err());
        assert!(target_project(None, &manifest(None)).is_err());
    }

    #[test]
    fn github_actions_selects_the_ci_guard_and_the_trigger() {
        assert_eq!(ci_context(None, Some("push"), Some("abc")), None);
        assert_eq!(
            ci_context(Some("true"), Some("schedule"), Some("0123abc")),
            Some((Caller::Ci, Trigger::Schedule, Some("0123abc".into())))
        );
        assert_eq!(
            ci_context(Some("true"), Some("workflow_dispatch"), None),
            Some((Caller::Ci, Trigger::Manual, None))
        );
    }

    #[test]
    fn the_manifest_is_read_from_the_repository() {
        let repo = MemoryRepo::new("/work/blog");
        assert!(
            read_manifest(&repo)
                .expect_err("missing")
                .contains("no zcd.toml")
        );
        let repo = MemoryRepo::new("/work/blog").with_file(
            "zcd.toml",
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n",
        );
        assert_eq!(read_manifest(&repo).expect("manifest").name, "blog");
        assert_eq!(repo.mutations(), 0);
    }

    #[test]
    fn the_dockerize_plan_names_the_detected_stack() {
        use zcd_core::changes::{plan_repo_changes, protected_paths};
        use zcd_core::dockerize::{Dockerize, plan_dockerize};
        use zcd_testkit::{MemoryPlanStore, block_on};

        for (repo, extra, expected) in [
            (
                MemoryRepo::new("/work/site").with_file("index.html", "<h1>hi</h1>\n"),
                "recipe = \"static\"\n",
                "zcd detected a static site and proposes",
            ),
            (
                MemoryRepo::new("/work/api")
                    .with_file("go.mod", "module example.com/api\n")
                    .with_file("main.go", "package main\n"),
                "recipe = \"api-firestore\"\n",
                "zcd detected a go app and proposes",
            ),
        ] {
            let manifest = Manifest::from_toml_str(&format!("schema = 1\nname = \"app\"\n{extra}"))
                .expect("manifest");
            let Dockerize::Generate(generated) = plan_dockerize(&repo, &manifest).expect("plan")
            else {
                panic!("no Dockerfile yet");
            };
            let store = MemoryPlanStore::new();
            let stored = block_on(plan_repo_changes(
                &ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                &repo,
                generated.proposals(),
                &protected_paths(&manifest).expect("protected"),
                &store,
                std::time::SystemTime::now(),
            ))
            .expect("plan")
            .expect("changes");
            let text = render_dockerize(&generated, &stored);
            assert!(text.contains(expected), "{text}");
            assert!(text.contains("+++ b/Dockerfile\n"), "{text}");
        }
    }

    #[test]
    fn reports_name_the_url_the_labels_and_the_route() {
        let report = DeployReport {
            service: ServiceName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                region: "europe-west1".into(),
                service: "blog".into(),
            },
            revision: "blog-r1794045600".into(),
            image: "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:ab".into(),
            url: Some("https://blog-abc-ew.a.run.app".into()),
            created: false,
            labels: Labels::from([
                ("zcd-cold-ms".to_owned(), "812".to_owned()),
                ("zcd-image-mb".to_owned(), "48".to_owned()),
            ]),
            notes: vec!["audit warning: x: y".into()],
            pruned: vec!["sha256:00".into()],
            route: Some(Route {
                domain: "example.com".into(),
                path: "/blog".into(),
            }),
            preview: false,
            password: None,
        };
        let text = render_report(&report);
        assert!(
            text.starts_with(
                "zcd deploy: blog updated: revision blog-r1794045600 serves 100 % in europe-west1\n\
                 url: https://blog-abc-ew.a.run.app\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("revision labels: zcd-cold-ms=812, zcd-image-mb=48"),
            "{text}"
        );
        assert!(text.contains("deleted 1 older image(s)"), "{text}");
        assert!(text.contains("note: audit warning: x: y"), "{text}");
        assert!(
            text.contains("example.com/blog (`zcd route` sets"),
            "{text}"
        );
        assert!(!text.contains("preview login"), "{text}");
        assert!(!text.contains("--preview"), "{text}");

        // A password zcd just drew is never part of the report text: it is handed over apart.
        let report = DeployReport {
            password: Some(SecretValue::new("s3cret-0123456789abcd")),
            ..report
        };
        let text = render_report(&report);
        assert!(!text.contains("s3cret"), "{text}");
        assert!(!text.contains("preview login"), "{text}");

        // The preview points to its own route command and site, not to the production domain.
        let report = DeployReport {
            preview: true,
            password: None,
            ..report
        };
        let text = render_report(&report);
        assert!(
            text.contains(
                "under /blog of the project's preview site (`zcd route --preview` sets this up \
                 once)"
            ),
            "{text}"
        );
        assert!(!text.contains("example.com"), "{text}");
    }

    /// `zcd deploy` as a subcommand-less parser, to check argument lines.
    #[derive(Debug, clap::Parser)]
    struct Cli {
        #[command(flatten)]
        args: DeployArgs,
    }

    fn parse(line: &[&str]) -> Result<DeployArgs, clap::Error> {
        use clap::Parser as _;
        Cli::try_parse_from(std::iter::once("zcd-deploy").chain(line.iter().copied()))
            .map(|cli| cli.args)
    }

    #[test]
    fn the_generated_workflow_calls_deploy_with_flags_it_accepts() {
        // The deploy step of templates/workflows/zcd-deploy.yml.tmpl builds exactly these lines.
        const TEMPLATE: &str = include_str!("../../../../templates/workflows/zcd-deploy.yml.tmpl");
        for flag in [
            "--project",
            "--trigger \"$TRIGGER\"",
            "--preview",
            "--no-cache",
        ] {
            assert!(TEMPLATE.contains(flag), "{flag} is not in the template");
        }
        assert!(TEMPLATE.contains("zcd deploy \"${args[@]}\""));
        for trigger in ["push", "schedule", "manual"] {
            assert!(
                TEMPLATE.contains(&format!("trigger={trigger}")),
                "{trigger}"
            );
            let args = parse(&[
                "--project",
                "zcd-home-4f2a1c",
                "--trigger",
                trigger,
                "--preview",
                "--no-cache",
            ])
            .expect(trigger);
            assert!(args.preview && args.no_cache);
        }
        let args = parse(&["--project", "zcd-home-4f2a1c", "--trigger", "push"]).expect("push");
        assert_eq!(args.trigger, Some(TriggerArg::Push));
        assert!(!args.preview && !args.adopt && !args.rotate_password);
        assert!(parse(&["--trigger", "nightly"]).is_err());
        // A password rotation only makes sense for the preview, and so does printing it.
        assert!(parse(&["--rotate-password"]).is_err());
        assert!(parse(&["--preview", "--rotate-password"]).is_ok());
        assert!(parse(&["--print-password"]).is_err());
        let args = parse(&["--preview", "--rotate-password", "--print-password"]).expect("args");
        assert!(args.print_password);
        assert!(!parse(&["--preview"]).expect("args").print_password);
    }

    #[test]
    fn the_trigger_flag_wins_and_a_schedule_never_uses_the_cache() {
        let args = parse(&["--trigger", "schedule"]).expect("args");
        let (caller, trigger, commit, no_cache) =
            run_context(&args, Some("true"), Some("workflow_dispatch"), Some("abc"));
        assert_eq!(
            (caller, trigger, commit.as_deref(), no_cache),
            (Caller::Ci, Trigger::Schedule, Some("abc"), true)
        );
        let args = parse(&[]).expect("args");
        let (caller, trigger, _, no_cache) = run_context(&args, Some("true"), Some("push"), None);
        assert_eq!(
            (caller, trigger, no_cache),
            (Caller::Ci, Trigger::Push, false)
        );
        let (caller, trigger, _, no_cache) =
            run_context(&args, Some("true"), Some("schedule"), None);
        assert_eq!(
            (caller, trigger, no_cache),
            (Caller::Ci, Trigger::Schedule, true)
        );
        // Outside GitHub Actions a person deploys; --trigger only changes the label.
        let args = parse(&["--trigger", "push", "--dir", "/nonexistent"]).expect("args");
        let (caller, trigger, _, no_cache) = run_context(&args, None, None, None);
        assert_eq!(
            (caller, trigger, no_cache),
            (Caller::Human, Trigger::Push, false)
        );
    }

    #[test]
    fn a_first_deploy_plan_names_every_service_it_creates() {
        let manifest = Manifest::from_toml_str(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n[preview]\nbranch = \"main\"\n",
        )
        .expect("manifest");
        let spec = DeploySpec {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            region: "europe-west1".into(),
            repository_location: "europe-west1".into(),
            repo: "/work/blog".into(),
            manifest,
            trigger: Trigger::Manual,
            commit: None,
            no_cache: false,
            variants: vec![Variant::Production, Variant::Preview],
            resume: Vec::new(),
        };
        let id = PlanId::parse(&"a".repeat(64)).expect("id");
        let text = render_plan(&spec, &id);
        assert!(
            text.starts_with("zcd deploy: services blog and blog-preview not deployed yet"),
            "{text}"
        );
        assert!(
            text.contains("create Cloud Run service blog-preview"),
            "{text}"
        );
        assert!(text.contains("in a file only you can read"), "{text}");
        assert!(
            text.ends_with(&format!("apply it with: zcd apply {id}\n")),
            "{text}"
        );

        // An unfinished first deploy of the preview: finished, not created.
        let spec = DeploySpec {
            resume: vec![Variant::Preview],
            ..spec
        };
        let text = render_plan(&spec, &id);
        assert!(
            text.starts_with("zcd deploy: service blog not deployed yet"),
            "{text}"
        );
        assert!(
            text.contains("service blog-preview in zcd-home-4f2a1c (europe-west1) not public yet"),
            "{text}"
        );
        assert!(
            text.contains("Cloud Run service blog-preview in europe-west1 exists"),
            "{text}"
        );
        assert!(
            !text.contains("create Cloud Run service blog-preview"),
            "{text}"
        );
    }

    const PASSWORD: &str = "s3cretPass0123456789abcd";

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn the_password_file_lives_next_to_the_neon_key_and_names_project_and_app() {
        let os = |text: &str| std::ffi::OsString::from(text);
        // An absolute path on this host (Windows needs a drive).
        let abs = |path: &str| {
            if cfg!(windows) {
                format!("C:{path}")
            } else {
                path.to_owned()
            }
        };
        assert_eq!(
            config_dir_path(Some(&os(&abs("/xdg"))), Some(&os(&abs("/home/u")))),
            Some(PathBuf::from(abs("/xdg/zcd")))
        );
        // A relative or empty XDG_CONFIG_HOME is ignored, as the XDG spec says.
        for xdg in ["relative", ""] {
            assert_eq!(
                config_dir_path(Some(&os(xdg)), Some(&os(&abs("/home/u")))),
                Some(PathBuf::from(abs("/home/u/.config/zcd"))),
                "{xdg:?}"
            );
        }
        assert_eq!(config_dir_path(None, None), None);
        assert_eq!(config_dir_path(None, Some(&os("home"))), None);
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        assert_eq!(
            password_file_in(Path::new("/xdg/zcd"), &project, "blog"),
            PathBuf::from("/xdg/zcd/preview-zcd-home-4f2a1c-blog.password")
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_destination_is_checked_before_a_deploy_without_touching_a_saved_password() {
        let temp = tempfile::tempdir().expect("tempdir");
        // A directory that does not exist yet is created for the user only; nothing else stays.
        let path = temp.path().join("cfg/zcd/preview-p-blog.password");
        assert_eq!(check_password_destination(Some(&path)), Ok(()));
        assert_eq!(mode(path.parent().expect("dir")), 0o700);
        let names = |dir: &Path| -> Vec<std::ffi::OsString> {
            std::fs::read_dir(dir)
                .expect("list")
                .map(|entry| entry.expect("entry").file_name())
                .collect()
        };
        assert_eq!(
            names(path.parent().expect("dir")),
            Vec::<std::ffi::OsString>::new()
        );
        // A password saved earlier stays as it is.
        std::fs::write(&path, "kept\n").expect("write");
        assert_eq!(check_password_destination(Some(&path)), Ok(()));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "kept\n");
        assert_eq!(
            names(path.parent().expect("dir")),
            ["preview-p-blog.password"]
        );

        // Refused: no config directory, a symbolic link, a directory that cannot be created.
        let reason = check_password_destination(None).expect_err("no dir");
        assert!(reason.contains("XDG_CONFIG_HOME"), "{reason}");
        let link = temp.path().join("cfg/zcd/preview-p-link.password");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let reason = check_password_destination(Some(&link)).expect_err("link");
        assert!(reason.contains("symbolic link"), "{reason}");
        let blocked = temp.path().join("a-file");
        std::fs::write(&blocked, "x").expect("write");
        let reason = check_password_destination(Some(&blocked.join("zcd/preview-p-blog.password")))
            .expect_err("not a directory");
        assert!(reason.contains("cannot write"), "{reason}");
        let refusal = refuse_password_destination(None, "Fix that.").expect_err("refused");
        assert!(
            refusal.starts_with("refusing to deploy the preview"),
            "{refusal}"
        );
        assert!(
            refusal.contains("Nothing was changed. Fix that."),
            "{refusal}"
        );
    }

    /// A writer whose reader went away.
    struct ClosedPipe;

    impl std::io::Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_printed_password_that_cannot_be_written_is_a_failure() {
        let reason = write_shown(&mut ClosedPipe, PASSWORD).expect_err("closed pipe");
        assert!(reason.contains("was not shown"), "{reason}");
        assert!(reason.contains("--rotate-password"), "{reason}");
        assert!(!reason.contains(PASSWORD), "{reason}");
        let mut shown = Vec::new();
        write_shown(&mut shown, "text").expect("written");
        assert_eq!(shown, b"text\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_drawn_password_is_saved_for_the_user_only_and_only_its_path_is_shown() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("config dir/zcd/preview-blog.password");
        let password = SecretValue::new(PASSWORD);
        let text =
            hand_over_password(&password, PasswordOut::File, Some(&path)).expect("handed over");
        assert!(!text.contains(PASSWORD), "{text}");
        assert!(text.contains("user preview"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
        // The command to show it is one shell word, quoted for the space, for the user's own
        // terminal.
        assert!(
            text.contains(&format!(
                "in your own terminal, not through Claude Code: cat '{}'",
                path.display()
            )),
            "{text}"
        );
        assert!(text.contains("Delete the file"), "{text}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            format!("{PASSWORD}\n")
        );
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("dir")), 0o700);
        // A rotation replaces the file in place.
        let rotated = SecretValue::new("an0therPass0123456789xyz");
        hand_over_password(&rotated, PasswordOut::File, Some(&path)).expect("rotated");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "an0therPass0123456789xyz\n"
        );
        assert_eq!(mode(&path), 0o600);
        // No temporary file is left next to it.
        let names: Vec<_> = std::fs::read_dir(path.parent().expect("dir"))
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["preview-blog.password"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_or_no_config_directory_is_refused_without_showing_the_password() {
        let temp = tempfile::tempdir().expect("tempdir");
        let elsewhere = temp.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched\n").expect("write");
        let path = temp.path().join("zcd/preview-blog.password");
        std::fs::create_dir_all(path.parent().expect("dir")).expect("mkdir");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("symlink");
        let password = SecretValue::new(PASSWORD);
        let reason =
            hand_over_password(&password, PasswordOut::File, Some(&path)).expect_err("link");
        assert!(!reason.contains(PASSWORD), "{reason}");
        assert!(reason.contains("symbolic link"), "{reason}");
        assert!(reason.contains("--rotate-password"), "{reason}");
        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("read"),
            "untouched\n"
        );
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("link")
                .file_type()
                .is_symlink()
        );

        let reason = hand_over_password(&password, PasswordOut::File, None).expect_err("no dir");
        assert!(!reason.contains(PASSWORD), "{reason}");
        assert!(reason.contains("XDG_CONFIG_HOME"), "{reason}");

        // A directory that cannot be created.
        let blocked = temp.path().join("file-not-dir");
        std::fs::write(&blocked, "x").expect("write");
        let reason = hand_over_password(
            &password,
            PasswordOut::File,
            Some(&blocked.join("zcd/preview-blog.password")),
        )
        .expect_err("not a directory");
        assert!(!reason.contains(PASSWORD), "{reason}");
        assert!(reason.contains("cannot save it"), "{reason}");
    }

    #[test]
    fn print_password_shows_it_and_writes_nothing() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("zcd/preview-blog.password");
        let text = hand_over_password(&SecretValue::new(PASSWORD), PasswordOut::Print, Some(&path))
            .expect("printed");
        assert!(
            text.contains(&format!("user preview, password {PASSWORD}")),
            "{text}"
        );
        assert!(!path.exists());
        assert!(!temp.path().join("zcd").exists());
    }

    #[cfg(unix)]
    fn preview_report(password: Option<&str>) -> DeployReport {
        DeployReport {
            service: ServiceName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                region: "europe-west1".into(),
                service: "blog-preview".into(),
            },
            revision: "blog-preview-r1794045600".into(),
            image: "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps-preview/blog@sha256:ab"
                .into(),
            url: None,
            created: true,
            labels: Labels::new(),
            notes: Vec::new(),
            pruned: Vec::new(),
            route: None,
            preview: true,
            password: password.map(SecretValue::new),
        }
    }

    #[cfg(unix)]
    #[test]
    fn deploy_and_apply_texts_hand_the_password_over_once() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("zcd/preview-blog.password");
        let reports = [preview_report(None), preview_report(Some(PASSWORD))];
        let (text, failure) = deployed_text(&reports, PasswordOut::File, Some(&path));
        assert_eq!(failure, None);
        assert!(!text.contains(PASSWORD), "{text}");
        assert_eq!(text.matches("preview login").count(), 1, "{text}");
        assert!(text.contains("cat "), "{text}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            format!("{PASSWORD}\n")
        );
        // Nothing drawn: no file and no login line.
        std::fs::remove_file(&path).expect("rm");
        let (text, failure) = deployed_text(&reports[..1], PasswordOut::File, Some(&path));
        assert_eq!(failure, None);
        assert!(!text.contains("preview login"), "{text}");
        assert!(!path.exists());
        // A file that cannot be written: the report is still shown, the reason apart.
        let (text, failure) = deployed_text(&reports, PasswordOut::File, None);
        assert!(
            text.starts_with("zcd deploy: blog-preview created"),
            "{text}"
        );
        let failure = failure.expect("not saved");
        assert!(
            !text.contains(PASSWORD) && !failure.contains(PASSWORD),
            "{failure}"
        );
        // Printed on request.
        let (text, failure) = deployed_text(&reports, PasswordOut::Print, Some(&path));
        assert_eq!(failure, None);
        assert!(text.contains(PASSWORD), "{text}");
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_deploy_hands_over_the_password_it_drew() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("zcd/preview-blog.password");
        let drawn = DeployError::PasswordDrawn {
            source: Box::new(DeployError::PlanRejected("boom".into())),
            password: SecretValue::new(PASSWORD),
            secret: "zcd-blog-preview-htpasswd".into(),
            version: "2".into(),
        };
        // The first deploy created the app, then its preview drew a password and failed.
        let wrapped = DeployError::PreviewAfterCreate {
            created: "blog".into(),
            source: Box::new(drawn),
        };
        let text = failure_text(&wrapped, PasswordOut::File, Some(&path));
        assert!(!text.contains(PASSWORD), "{text}");
        assert!(text.contains("boom"), "{text}");
        assert!(text.contains("already in effect"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(!format!("{wrapped:?}").contains(PASSWORD));
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            format!("{PASSWORD}\n")
        );
        let text = failure_text(&wrapped, PasswordOut::Print, Some(&path));
        assert_eq!(text.matches(PASSWORD).count(), 1, "{text}");
        // An error without a drawn password is shown as it is, and writes nothing.
        std::fs::remove_file(&path).expect("rm");
        let plain = DeployError::PlanRejected("boom".into());
        assert_eq!(
            failure_text(&plain, PasswordOut::File, Some(&path)),
            plain.to_string()
        );
        assert!(!path.exists());
    }

    #[test]
    fn paths_become_one_shell_word() {
        assert_eq!(
            shell_word(Path::new("/home/u/.config/zcd/preview-blog.password")),
            "/home/u/.config/zcd/preview-blog.password"
        );
        assert_eq!(shell_word(Path::new("/a b/c")), "'/a b/c'");
        assert_eq!(shell_word(Path::new("/it's")), "'/it'\\''s'");
        assert_eq!(shell_word(Path::new("/x;rm -rf ~")), "'/x;rm -rf ~'");
    }

    #[test]
    fn drawn_passwords_and_salts_use_their_alphabets() {
        let (password, salt) = OsPasswords.fresh().expect("random");
        let password = String::from_utf8(password.expose().to_vec()).expect("utf-8");
        assert_eq!(password.len(), PASSWORD_CHARS);
        assert!(password.bytes().all(|b| PASSWORD_ALPHABET.contains(&b)));
        assert_eq!(salt.len(), SALT_CHARS);
        assert!(salt.bytes().all(|b| SALT_ALPHABET.contains(&b)));
        // Usable as is for the htpasswd line.
        zcd_core::preview::htpasswd_line("preview", &password, &salt).expect("line");
        let (again, _) = OsPasswords.fresh().expect("random");
        assert_ne!(again.expose(), password.as_bytes());
    }
}
