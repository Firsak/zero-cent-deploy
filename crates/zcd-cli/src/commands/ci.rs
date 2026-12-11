//! `zcd ci` and the `ci` branch of `zcd apply`.
//!
//! `zcd ci` only reads: Google Cloud, `zcd.toml`, the local git metadata of the repository
//! (`git rev-parse`, `git remote get-url origin`, `git symbolic-ref` of `origin/HEAD`) and, from
//! GitHub, the immutable IDs of the repository and its owner (`gh api repos/<owner>/<repo>`
//! with gh's own login; zcd reads no token; `--github-owner-id` / `--github-repository-id`
//! instead when gh cannot be used). It prints the Workload Identity and IAM changes, the diff
//! of `.github/workflows/zcd-deploy.yml` and the plan id, or "0 changes". `zcd apply <plan-id>`
//! (gated by the PreToolUse hook) executes it. The reconciler lives in
//! `zcd_core::reconcile::ci`; this module wires the real adapters and renders the text.

use std::fmt::Write as _;
use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};
#[cfg(unix)]
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::SystemTime;

#[cfg(unix)]
use rustix::termios;

use zcd_core::changes::{RepoFiles, RepoPath};
use zcd_core::git_remote::{self, GitRemote};
use zcd_core::manifest::{Manifest, Scheduler};
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{
    ArApi, BucketsApi, GitHubApi, IamApi, PortError, ProjectId, ProjectsApi, RunApi, SchedulerApi,
    SecretValue, SecretsApi, ServiceUsageApi, StateStore, WorkflowPresence, WorkloadIdentityApi,
};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::ci::{
    CiApplied, CiError, CiPlan, CiPorts, CiRequest, CiSpec, GitHubIds, apply_ci,
    attribute_condition, plan_ci,
};
use zcd_core::reconcile::schedule::{
    self, TokenError, TokenPorts, TokenRequest, TokenStored, check_token_text, store_github_token,
};
use zcd_core::store::DirRepo;
use zcd_gcp::{
    ArRest, IamRest, NetworkPolicy, ProjectsRest, QuotaProject, RunRest, SchedulerRest,
    SecretsRest, ServiceUsageRest, StorageRest, WifRest,
};

use crate::commands::init::bootstrap_client;
use crate::pause::TokioPause;
use crate::probe::Probe;

/// Every adapter `zcd ci` needs, owned.
pub struct CiApis {
    pub projects: Arc<dyn ProjectsApi>,
    pub wif: Arc<dyn WorkloadIdentityApi>,
    pub run: Arc<dyn RunApi>,
    pub iam: Arc<dyn IamApi>,
    pub ar: Arc<dyn ArApi>,
    pub buckets: Arc<dyn BucketsApi>,
    pub objects: Arc<dyn StateStore>,
    pub service_usage: Arc<dyn ServiceUsageApi>,
    pub scheduler: Arc<dyn SchedulerApi>,
    pub secrets: Arc<dyn SecretsApi>,
    pub pause: Arc<dyn Pause>,
}

impl CiApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> CiPorts<'_> {
        CiPorts {
            projects: &*self.projects,
            wif: &*self.wif,
            run: &*self.run,
            iam: &*self.iam,
            ar: &*self.ar,
            buckets: &*self.buckets,
            objects: &*self.objects,
            service_usage: &*self.service_usage,
            scheduler: &*self.scheduler,
            secrets: &*self.secrets,
            pause: &*self.pause,
        }
    }
}

/// Real adapters over one client whose quota project is the zcd project: `zcd ci` runs after
/// `zcd init`, so the project exists with billing linked.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<CiApis, PortError> {
    let (_, client) = bootstrap_client(network)?;
    client.set_quota_project(QuotaProject::Project(project.clone()));
    let storage = Arc::new(StorageRest::new(client.clone()));
    Ok(CiApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        wif: Arc::new(WifRest::new(client.clone())),
        run: Arc::new(RunRest::new(client.clone())),
        iam: Arc::new(IamRest::new(client.clone())),
        ar: Arc::new(ArRest::new(client.clone())),
        buckets: storage.clone(),
        objects: storage,
        service_usage: Arc::new(ServiceUsageRest::new(client.clone())),
        scheduler: Arc::new(SchedulerRest::new(client.clone())),
        secrets: Arc::new(SecretsRest::new(client)),
        pause: Arc::new(TokioPause),
    })
}

/// The repository `zcd ci` works on.
pub struct RepoContext {
    pub repo: DirRepo,
    pub manifest: Manifest,
    pub github: GitRemote,
    pub default_branch: Option<String>,
}

/// Reads `zcd.toml` at the git top level of `dir`, the GitHub remote (`origin`, or
/// `github_repo` = `OWNER/REPO`) and the default branch from `origin/HEAD` (if known locally:
/// a clone has it, a repository created locally and pushed has not; GitHub then names it, see
/// [`github_repository`]).
pub fn repo_context(dir: &Path, github_repo: Option<&str>) -> Result<RepoContext, String> {
    let root = git(dir, &["rev-parse", "--show-toplevel"])
        .map(PathBuf::from)
        .map_err(|err| format!("{} is not inside a git repository: {err}", dir.display()))?;
    let repo = DirRepo::open(&root).map_err(|err| err.to_string())?;
    let manifest_path = RepoPath::parse("zcd.toml").map_err(|err| err.to_string())?;
    let text = repo
        .read(&manifest_path)
        .map_err(|err| err.to_string())?
        .ok_or_else(|| format!("no zcd.toml in {}", root.display()))?;
    let text = String::from_utf8(text).map_err(|_| "zcd.toml is not UTF-8".to_owned())?;
    let manifest = Manifest::from_toml_str(&text).map_err(|err| err.to_string())?;
    let github = match github_repo {
        Some(slug) => parse_slug(slug)?,
        None => {
            let url = git(&root, &["remote", "get-url", "origin"]).map_err(|err| {
                format!("cannot read the `origin` remote ({err}); pass --github-repo OWNER/REPO")
            })?;
            git_remote::parse(&url).map_err(|err| err.to_string())?
        }
    };
    let default_branch = git(
        &root,
        &[
            "symbolic-ref",
            "--quiet",
            "--short",
            "refs/remotes/origin/HEAD",
        ],
    )
    .ok()
    .and_then(|name| default_branch_name(&name));
    Ok(RepoContext {
        repo,
        manifest,
        github,
        default_branch,
    })
}

/// `OWNER/REPO` from `--github-repo`.
fn parse_slug(slug: &str) -> Result<GitRemote, String> {
    if slug.contains("://") || slug.contains(':') || slug.matches('/').count() != 1 {
        return Err(format!("--github-repo `{slug}` is not OWNER/REPO"));
    }
    git_remote::parse(&format!("https://github.com/{slug}")).map_err(|err| err.to_string())
}

/// `origin/main` → `main`.
fn default_branch_name(symbolic: &str) -> Option<String> {
    symbolic
        .trim()
        .strip_prefix("origin/")
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Runs a local, read-only git command and returns its trimmed stdout.
fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(zcd_gcp::program::resolve("git"))
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|err| format!("cannot run git: {err}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// How to give the IDs without gh.
const IDS_HINT: &str = "pass --github-owner-id and --github-repository-id instead (`owner.id` \
                        and `id` of https://api.github.com/repos/OWNER/REPO)";

/// What `GET /repos/<owner>/<repo>` tells `zcd ci`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubRepository {
    /// The immutable IDs for the WIF condition.
    pub ids: GitHubIds,
    /// `default_branch` as GitHub names it; `None` when the IDs came from flags (GitHub was not
    /// asked) or the answer had none.
    pub default_branch: Option<String>,
}

/// The immutable GitHub IDs of `github` and its owner for the WIF condition, and the default
/// branch: both flags when given (nothing runs, no default branch), else `gh api
/// repos/<owner>/<repo>` through `probe` (a read with gh's own login; zcd never reads a token).
/// GitHub must name the repository exactly as the remote does: tokens carry GitHub's current
/// name, and the CI roles are bound to the remote's.
pub async fn github_repository(
    probe: &dyn Probe,
    github: &GitRemote,
    owner_id: Option<u64>,
    repository_id: Option<u64>,
    offline: bool,
) -> Result<GitHubRepository, String> {
    match (owner_id, repository_id) {
        (Some(owner_id), Some(repository_id)) => {
            return Ok(GitHubRepository {
                ids: GitHubIds {
                    owner_id,
                    repository_id,
                },
                default_branch: None,
            });
        }
        (None, None) => {}
        _ => {
            return Err(
                "pass both --github-owner-id and --github-repository-id, or neither".to_owned(),
            );
        }
    }
    let slug = github.slug();
    if offline {
        return Err(format!(
            "ZCD_OFFLINE is set, so zcd does not ask GitHub for the IDs of {slug}; {IDS_HINT}"
        ));
    }
    if probe.which("gh").is_none() {
        return Err(format!(
            "zcd asks the GitHub CLI for the IDs of {slug}, but `gh` is not installed; {IDS_HINT}"
        ));
    }
    let path = format!("repos/{slug}");
    let output = probe
        .run("gh", &["api", &path])
        .await
        .map_err(|err| format!("{err}; {IDS_HINT}"))?;
    if !output.success {
        return Err(format!(
            "`gh api {path}` failed ({}); log in with `gh auth login`, or {IDS_HINT}",
            output.first_stderr_line()
        ));
    }
    parse_repository(&output.stdout, &slug)
}

/// Asks GitHub for the default branch unless `[deploy].branch` names the deploy branch, in the
/// same order as `zcd ci` ([`request`]): GitHub's name wins over a local `origin/HEAD`, which
/// can be stale after a rename on GitHub. Otherwise `zcd ci --set-github-token` would store the
/// old branch and the next `zcd ci` would change it back. When GitHub cannot be asked (offline,
/// no gh, gh not logged in), `origin/HEAD` stays; the caller names the ways out if both fail.
pub async fn fill_default_branch(context: &mut RepoContext, probe: &dyn Probe, offline: bool) {
    if context.manifest.deploy.branch.is_some() {
        return;
    }
    if let Ok(repository) = github_repository(probe, &context.github, None, None, offline).await
        && let Some(branch) = repository.default_branch
    {
        context.default_branch = Some(branch);
    }
}

/// `id`, `owner.id`, `full_name` and `default_branch` of a `GET /repos/<owner>/<repo>` answer.
fn parse_repository(json: &str, slug: &str) -> Result<GitHubRepository, String> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|err| format!("`gh api repos/{slug}` did not answer JSON: {err}"))?;
    let ids = (
        value["owner"]["id"].as_u64().filter(|id| *id > 0),
        value["id"].as_u64().filter(|id| *id > 0),
        value["full_name"].as_str(),
    );
    match ids {
        (Some(owner_id), Some(repository_id), Some(full_name)) if full_name == slug => {
            Ok(GitHubRepository {
                ids: GitHubIds {
                    owner_id,
                    repository_id,
                },
                default_branch: value["default_branch"]
                    .as_str()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            })
        }
        (Some(_), Some(_), Some(full_name)) => Err(format!(
            "GitHub names this repository {full_name}, the git remote {slug} (renamed, moved or \
             spelled in another case): its runs carry {full_name}, so point `origin` at it or \
             pass --github-repo {full_name}"
        )),
        _ => Err(format!(
            "`gh api repos/{slug}` answered without `id`, `owner.id` and `full_name`; {IDS_HINT}"
        )),
    }
}

/// The request for the running zcd.
/// GitHub's default branch wins over a local `origin/HEAD`, which can be stale after a rename on
/// GitHub; scheduled workflows run on GitHub's.
pub fn request(
    context: &RepoContext,
    project: Option<ProjectId>,
    github: GitHubRepository,
) -> Result<CiRequest, String> {
    let project = project_of(context, project)?;
    Ok(CiRequest {
        project,
        manifest: context.manifest.clone(),
        github: context.github.clone(),
        github_ids: github.ids,
        default_branch: github
            .default_branch
            .or_else(|| context.default_branch.clone()),
        zcd_version: env!("CARGO_PKG_VERSION").to_owned(),
    })
}

/// `--project`, else `project` of `zcd.toml`.
fn project_of(context: &RepoContext, project: Option<ProjectId>) -> Result<ProjectId, String> {
    match project {
        Some(project) => Ok(project),
        None => context
            .manifest
            .project
            .as_deref()
            .ok_or_else(|| "zcd.toml has no `project`; pass --project <id>".to_owned())
            .and_then(|id| {
                ProjectId::parse(id).map_err(|_| "invalid `project` in zcd.toml".to_owned())
            }),
    }
}

fn header(out: &mut String, spec: &CiSpec) {
    let target = &spec.target;
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "zcd ci: app {}, repository {}, project {} ({})",
        target.app,
        target.slug(),
        target.project,
        target.region
    );
    let _ = writeln!(
        out,
        "  provider:   {}/providers/{}",
        target.pool(),
        target.provider().provider_id
    );
    let _ = writeln!(
        out,
        "  condition:  {}",
        attribute_condition(target.owner_id, target.repository_id)
    );
    let _ = writeln!(
        out,
        "  production: schedule, or push / workflow_dispatch on refs/heads/{}",
        target.deploy_branch
    );
    if let Some(preview) = &target.preview_branch {
        let _ = writeln!(out, "  preview:    push to refs/heads/{preview}");
    }
    if !target.schedule.is_empty() {
        let how = match target.scheduler {
            Scheduler::Cloud => format!(
                "Cloud Scheduler ({} job(s) in {}) → {} → workflow_dispatch on {}",
                target.schedule.len(),
                schedule::DISPATCH_REGION,
                schedule::DISPATCH_SERVICE,
                target.deploy_branch
            ),
            Scheduler::Github => "GitHub `on: schedule` in the workflow file".to_owned(),
        };
        let _ = writeln!(out, "  schedule:   {how}");
    }
    let _ = writeln!(out, "  pinned:     {}", spec.pin);
}

/// Text of a CI plan, or of "0 changes".
pub fn render_plan(plan: &CiPlan) -> String {
    let mut out = String::new();
    let (spec, notes, stored) = match plan {
        CiPlan::UpToDate { spec, notes } => (spec, notes, None),
        CiPlan::Planned {
            spec,
            notes,
            stored,
        } => (spec, notes, Some(stored)),
    };
    header(&mut out, spec);
    let _ = writeln!(out);
    let Some(stored) = stored else {
        let _ = writeln!(
            out,
            "0 changes: identity, roles and {} are up to date.",
            zcd_core::workflow::WORKFLOW_PATH
        );
        for note in notes {
            let _ = writeln!(out, "\n{note}");
        }
        return out;
    };
    let _ = writeln!(out, "{} changes:", spec.changes.len());
    for (index, change) in spec.changes.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(change));
    }
    if !spec.workflow.is_empty() {
        let _ = write!(out, "\n{}", spec.workflow.unified_diff());
    }
    for note in notes {
        let _ = writeln!(out, "\n{note}");
    }
    let _ = write!(
        out,
        "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
        stored.id,
        PLAN_TTL_SECS / 60,
        stored.id
    );
    out
}

/// Text after a successful apply.
pub fn render_applied(applied: &CiApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    let _ = writeln!(
        out,
        "\nzcd ci applied to {}: {} step(s).",
        applied.project,
        applied.done.len()
    );
    for note in &applied.notes {
        let _ = writeln!(out, "\n{note}");
    }
    out
}

/// The first note of a plan whose GitHub IDs came from `--github-owner-id` and
/// `--github-repository-id`: nobody asked GitHub whether they belong to the repository.
fn unchecked_ids_note(request: &CiRequest) -> String {
    let ids = request.github_ids;
    format!(
        "The GitHub IDs (owner {}, repository {}) come from --github-owner-id and \
         --github-repository-id and were not checked with GitHub: a wrong pair makes every CI \
         sign-in of {} fail. They are `owner.id` and `id` of https://api.github.com/repos/{}.",
        ids.owner_id,
        ids.repository_id,
        request.github.slug(),
        request.github.slug()
    )
}

/// Puts [`unchecked_ids_note`] first in the notes of `plan`.
fn note_unchecked_ids(plan: &mut CiPlan, request: &CiRequest) {
    let (CiPlan::UpToDate { notes, .. } | CiPlan::Planned { notes, .. }) = plan;
    notes.insert(0, unchecked_ids_note(request));
}

/// `zcd ci`: plans and prints. Read-only towards Google Cloud and the repository.
/// `ids_from_flags`: the GitHub IDs were given as flags, not read with `gh api`.
pub async fn plan(
    apis: &CiApis,
    request: &CiRequest,
    repo: &dyn RepoFiles,
    store: &dyn PlanStore,
    now: SystemTime,
    ids_from_flags: bool,
) -> Result<String, CiError> {
    let mut plan = plan_ci(apis.ports(), request, repo, store, now).await?;
    if ids_from_flags {
        note_unchecked_ids(&mut plan, request);
    }
    Ok(render_plan(&plan))
}

/// The `ci` branch of `zcd apply <plan-id>`.
pub async fn apply(
    apis: &CiApis,
    repo: &dyn RepoFiles,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, CiError> {
    let applied = apply_ci(apis.ports(), repo, store, id, target, now).await?;
    Ok(render_applied(&applied))
}

// ---------------------------------------------------------------------------------------------
// `zcd ci --set-github-token`
// ---------------------------------------------------------------------------------------------

/// Longest input read for a token (a terminal line holds at most 4096 bytes anyway).
const MAX_TOKEN_INPUT: u64 = 4096;
/// Bytes of the hidden prompt with a meaning (the terminal sends them as is there).
const CTRL_C: u8 = 0x03;
const CTRL_D: u8 = 0x04;
const BACKSPACE: u8 = 0x08;
const CTRL_U: u8 = 0x15;
/// End of input on a Windows console (Rust reads it as the end of stdin when it comes first).
const CTRL_Z: u8 = 0x1a;
const DELETE: u8 = 0x7f;

/// Where `zcd ci --set-github-token` stores the token: the app and deploy branch of
/// `zcd.toml`, the repository of the git remote, the project of `--project` or `zcd.toml`.
pub fn token_request(
    context: &RepoContext,
    project: Option<ProjectId>,
) -> Result<TokenRequest, String> {
    let project = project_of(context, project)?;
    let branch = context
        .manifest
        .deploy
        .branch
        .clone()
        .or_else(|| context.default_branch.clone())
        .ok_or(
            "the deploy branch is unknown: set [deploy].branch in zcd.toml (there is no local \
             `origin/HEAD`, and GitHub could not be asked with `gh api repos/OWNER/REPO` or did \
             not name the default branch)",
        )?;
    Ok(TokenRequest {
        project,
        app: context.manifest.name.clone(),
        slug: context.github.slug(),
        branch,
    })
}

/// What the person sees before typing the token (stderr; the token itself is never shown).
pub fn token_prompt(request: &TokenRequest) -> String {
    format!(
        "zcd stores a GitHub token for the scheduled rebuilds of {} in Secret Manager \
         (secret {} in project {}).\nCreate {}. `zcd audit` warns 14 days before the token \
         expires; a token without an expiry works for anyone who gets it until you revoke it.\n\
         Paste the token and press Enter (nothing is shown while you type): ",
        request.slug,
        schedule::token_secret_id(&request.app),
        request.project,
        schedule::token_scope(&request.slug)
    )
}

/// The token from `input` (all of it up to [`MAX_TOKEN_INPUT`] bytes, or up to the first
/// newline): for stdin that is not a terminal.
pub fn read_token_from(input: &mut dyn io::BufRead) -> Result<SecretValue, String> {
    let mut bytes = Vec::new();
    let read = input
        .take(MAX_TOKEN_INPUT)
        .read_until(b'\n', &mut bytes)
        .map_err(|err| format!("cannot read the token: {err}"));
    let token = read.and_then(|_| check_token_text(&bytes).map_err(|err| err.to_string()));
    bytes.fill(0);
    token
}

/// Reads the token from the terminal with echo off (stdin is a terminal), else from stdin.
pub fn read_token(prompt: &str) -> Result<SecretValue, String> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return read_token_from(&mut stdin.lock());
    }
    eprint!("{prompt}");
    // A prompt that does not show is no reason to stop.
    let _ = io::stderr().flush();
    let token = read_hidden(terminal(&stdin), &mut stdin.lock());
    // Echo is off, so Enter showed no new line.
    eprintln!();
    token
}

/// Checks what was typed into a hidden prompt: the secret, or why it is none (the message never
/// contains what was typed).
pub type InputCheck = fn(&[u8]) -> Result<SecretValue, String>;

/// [`InputCheck`] of a GitHub token.
fn github_token(bytes: &[u8]) -> Result<SecretValue, String> {
    check_token_text(bytes).map_err(|err| err.to_string())
}

/// [`read_hidden_with`] for a GitHub token.
pub fn read_hidden(
    terminal: Terminal<'_>,
    input: &mut dyn io::Read,
) -> Result<SecretValue, String> {
    read_hidden_with(terminal, input, github_token)
}

/// The terminal whose echo [`read_hidden_with`] turns off: the descriptor of stdin.
#[cfg(unix)]
pub type Terminal<'a> = BorrowedFd<'a>;
/// The console whose echo [`read_hidden_with`] turns off: stdin.
#[cfg(windows)]
pub type Terminal<'a> = &'a io::Stdin;

/// The [`Terminal`] of `stdin`.
#[cfg(unix)]
pub fn terminal(stdin: &io::Stdin) -> Terminal<'_> {
    stdin.as_fd()
}

/// The [`Terminal`] of `stdin`.
#[cfg(windows)]
pub fn terminal(stdin: &io::Stdin) -> Terminal<'_> {
    stdin
}

/// Reads one line from the terminal `fd` (through `input`) with echo, line editing and the
/// signal keys off, and puts the terminal back as it was, whatever was read. Ctrl-C and
/// Ctrl-D arrive as bytes and cancel ([`read_hidden_line_with`]): with `ISIG` on, Ctrl-C would
/// kill zcd before it could turn the echo back on, and the shell would stay blind.
#[cfg(unix)]
pub fn read_hidden_with(
    fd: BorrowedFd<'_>,
    input: &mut dyn io::Read,
    check: InputCheck,
) -> Result<SecretValue, String> {
    let saved =
        termios::tcgetattr(fd).map_err(|err| format!("cannot read the terminal mode: {err}"))?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(
        termios::LocalModes::ECHO
            | termios::LocalModes::ECHONL
            | termios::LocalModes::ICANON
            | termios::LocalModes::ISIG
            | termios::LocalModes::IEXTEN,
    );
    // One byte at a time, no timeout.
    quiet.special_codes[termios::SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[termios::SpecialCodeIndex::VTIME] = 0;
    termios::tcsetattr(fd, termios::OptionalActions::Now, &quiet)
        .map_err(|err| format!("cannot turn off the terminal echo: {err}"))?;
    let token = read_hidden_line_with(input, check);
    // Restore the terminal before anything else, whatever was read.
    if let Err(err) = termios::tcsetattr(fd, termios::OptionalActions::Now, &saved) {
        crate::note(format!(
            "cannot restore the terminal ({err}); run `stty sane`"
        ));
    }
    token
}

/// Reads one line from the Windows console `stdin` (through `input`) with echo, line input and
/// Ctrl-C processing off, and puts the console mode back as it was, whatever was read. Ctrl-C
/// arrives as a byte and cancels ([`read_hidden_line_with`]), so zcd is never stopped with the
/// echo still off; Ctrl-Z ends the input and cancels as well. A terminal that is not a Windows console (mintty without a pseudo console)
/// cannot hide the input, so nothing is read there.
#[cfg(windows)]
pub fn read_hidden_with(
    stdin: Terminal<'_>,
    input: &mut dyn io::Read,
    check: InputCheck,
) -> Result<SecretValue, String> {
    use winapi_util::console;
    // ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT of the console input mode.
    const COOKED: u32 = 0x0001 | 0x0002 | 0x0004;
    let saved = console::mode(stdin).map_err(|err| {
        format!(
            "cannot hide the input in this terminal ({err}): run zcd in Windows Terminal, \
             PowerShell or cmd (mintty, Git Bash's own window, is not a Windows console)"
        )
    })?;
    console::set_mode(stdin, saved & !COOKED)
        .map_err(|err| format!("cannot turn off the console echo: {err}"))?;
    let token = read_hidden_line_with(input, check);
    // Restore the console before anything else, whatever was read.
    if let Err(err) = console::set_mode(stdin, saved) {
        crate::note(format!(
            "cannot restore the console mode ({err}); close this window"
        ));
    }
    token
}

/// The secret typed into a terminal without line editing: Enter ends it, Backspace removes the
/// last character, Ctrl-U the whole line, Ctrl-C, Ctrl-D and Ctrl-Z cancel; `check` decides
/// what was typed. Input that ends before Enter (Ctrl-Z on a Windows console, a closed
/// terminal) cancels too, so a secret cut short is never stored. At most [`MAX_TOKEN_INPUT`]
/// bytes; the bytes read are zeroed afterwards.
pub fn read_hidden_line_with(
    input: &mut dyn io::Read,
    check: InputCheck,
) -> Result<SecretValue, String> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    let ended = loop {
        match input.read(&mut byte) {
            Ok(0) => {
                break Err(
                    "cancelled: the input ended before Enter; nothing was stored".to_owned(),
                );
            }
            Ok(_) => match byte[0] {
                b'\r' | b'\n' => break Ok(()),
                CTRL_C | CTRL_D | CTRL_Z => break Err("cancelled: nothing was stored".to_owned()),
                BACKSPACE | DELETE => {
                    if let Some(last) = bytes.last_mut() {
                        *last = 0;
                        bytes.pop();
                    }
                }
                CTRL_U => {
                    bytes.fill(0);
                    bytes.clear();
                }
                other if bytes.len() < MAX_TOKEN_INPUT as usize => bytes.push(other),
                _ => break Err("that is longer than any token or key zcd reads".to_owned()),
            },
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => break Err(format!("cannot read the token: {err}")),
        }
    };
    let token = ended.and_then(|()| check(&bytes));
    bytes.fill(0);
    token
}

/// The text after a stored token. Never contains the token.
pub fn render_token_stored(
    stored: &TokenStored,
    request: &TokenRequest,
    now: SystemTime,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "stored: the GitHub token for {} is version {} of the secret {} in {}{}.",
        request.slug,
        stored.version.version,
        stored.secret.secret,
        request.project,
        match stored.destroyed {
            0 => String::new(),
            n => format!("; {n} older version(s) destroyed"),
        }
    );
    match &stored.expires {
        Some(date) => {
            let days = schedule::days_until(date, now);
            let _ = match days {
                Some(days) if days <= schedule::TOKEN_WARN_DAYS => writeln!(
                    out,
                    "The token expires on {date}, in {days} day(s): scheduled rebuilds stop \
                     then. Create one with a later expiry soon."
                ),
                Some(days) if days > i64::from(schedule::MAX_RECOMMENDED_EXPIRY_DAYS) => writeln!(
                    out,
                    "The token expires on {date}, in more than a year: next time, give it an \
                     expiry of at most 1 year."
                ),
                _ => writeln!(out, "The token expires on {date}."),
            };
        }
        None => {
            let _ = writeln!(
                out,
                "WARNING: GitHub reports no expiry date: this token never expires. Whoever gets \
                 it can start production rebuilds of {} until you revoke it. Create one with an \
                 expiry of at most 1 year, run `zcd ci --set-github-token` again and revoke this \
                 one (GitHub → Settings → Developer settings → Fine-grained tokens).",
                request.slug
            );
        }
    }
    if stored
        .other_private_repositories
        .is_some_and(|count| count > 0)
    {
        let _ = writeln!(
            out,
            "WARNING: this token also reaches other private repositories: it should reach {} \
             only. Create one with \"Only select repositories\": {}, run `zcd ci \
             --set-github-token` again and revoke this one.",
            request.slug, request.slug
        );
    }
    if stored.workflow == WorkflowPresence::Missing {
        let _ = writeln!(
            out,
            "GitHub does not see {} in {} yet: scheduled rebuilds start once it is committed on \
             the default branch and on {}.",
            zcd_core::workflow::WORKFLOW_PATH,
            request.slug,
            request.branch
        );
    }
    let _ = writeln!(
        out,
        "Next: `zcd ci` plans the Cloud Scheduler jobs that use it."
    );
    out
}

/// Secret Manager (quota project: the zcd project) and the GitHub REST API.
pub fn token_apis(
    network: NetworkPolicy,
    project: &ProjectId,
) -> Result<(SecretsRest, zcd_ext::GitHubRest), PortError> {
    let (_, client) = bootstrap_client(network)?;
    client.set_quota_project(QuotaProject::Project(project.clone()));
    Ok((SecretsRest::new(client), zcd_ext::GitHubRest::from_env()?))
}

/// `zcd ci --set-github-token`: checks the token with GitHub and stores it.
pub async fn set_github_token(
    secrets: &dyn SecretsApi,
    github: &dyn GitHubApi,
    request: &TokenRequest,
    token: &SecretValue,
    now: SystemTime,
) -> Result<String, TokenError> {
    let stored = store_github_token(TokenPorts { secrets, github }, request, token).await?;
    Ok(render_token_stored(&stored, request, now))
}

#[cfg(test)]
mod tests {
    use zcd_core::changes::{ChangeSet, Proposed};
    use zcd_core::plan::{Plan, PlanBody, StoredPlan};
    use zcd_core::reconcile::ci::{CiChange, CiTarget, ci_grants};
    use zcd_core::workflow::{self, DistPin};
    use zcd_testkit::MemoryRepo;

    use super::*;

    fn spec() -> CiSpec {
        let target = CiTarget {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            project_number: 100000000042,
            app: "blog".into(),
            owner: "Firsak".into(),
            repo: "blog".into(),
            owner_id: 1001,
            repository_id: 2002,
            region: "europe-west1".into(),
            repository_region: String::new(),
            deploy_branch: "main".into(),
            preview_branch: None,
            schedule: Vec::new(),
            scheduler: Default::default(),
            zcd_version: "0.1.0-alpha.1".into(),
            default_branch: Some("main".into()),
            own_runtime_account: false,
        };
        let pin = DistPin {
            version: "0.1.0-alpha.1".into(),
            sha256: "ab".repeat(32),
        };
        let repo = MemoryRepo::new("/home/user/blog");
        let workflow_spec = workflow::WorkflowSpec {
            app: target.app.clone(),
            project: target.project.clone(),
            project_number: target.project_number,
            region: target.region.clone(),
            pool_id: "zcd-github".into(),
            provider_id: "gh-blog".into(),
            deploy_branch: "main".into(),
            preview_branch: None,
            schedule: Vec::new(),
            pin: pin.clone(),
        };
        let proposal: Proposed =
            workflow::workflow_proposal(&repo, &workflow_spec).expect("proposal");
        let workflow = ChangeSet::plan(&repo, vec![proposal], &[]).expect("change set");
        let mut changes = vec![CiChange::CreatePool, CiChange::CreateProvider];
        changes.extend(ci_grants(&target).into_iter().map(CiChange::Grant));
        changes.push(CiChange::WriteWorkflow);
        CiSpec {
            target,
            pin,
            changes,
            workflow,
        }
    }

    fn stored(spec: &CiSpec) -> StoredPlan {
        StoredPlan {
            id: PlanId::parse(&"c".repeat(64)).expect("id"),
            plan: Plan {
                schema: 1,
                project: spec.target.project.clone(),
                created_at: 1_794_045_600,
                expires_at: 1_794_045_600 + PLAN_TTL_SECS,
                state_sha256: "0".repeat(64),
                body: PlanBody::Ci(Box::new(spec.clone())),
            },
        }
    }

    #[test]
    fn ci_first_plan() {
        let spec = spec();
        let plan = CiPlan::Planned {
            stored: stored(&spec),
            spec: Box::new(spec),
            notes: vec!["Commit .github/workflows/zcd-deploy.yml on main.".into()],
        };
        insta::assert_snapshot!("ci_first_plan", render_plan(&plan));
    }

    #[test]
    fn ci_up_to_date() {
        let mut spec = spec();
        spec.changes.clear();
        spec.workflow.changes.clear();
        let plan = CiPlan::UpToDate {
            spec: Box::new(spec),
            notes: Vec::new(),
        };
        let text = render_plan(&plan);
        assert!(text.contains("0 changes"), "{text}");
        assert!(!text.contains("zcd apply"), "{text}");
    }

    #[test]
    fn ci_applied() {
        let applied = CiApplied {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            done: vec!["create the Workload Identity pool zcd-github".into()],
            notes: vec!["Commit it.".into()],
        };
        let text = render_applied(&applied);
        assert!(text.contains("1. done: create the Workload Identity pool"));
        assert!(text.contains("zcd ci applied to zcd-home-4f2a1c: 1 step(s)."));
    }

    #[test]
    fn github_ids_come_from_gh_or_from_both_flags() {
        use crate::probe::fake::FakeProbe;
        let remote = parse_slug("Firsak/blog").expect("slug");
        let ids = |probe: &FakeProbe, owner, repository, offline| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime")
                .block_on(github_repository(
                    probe, &remote, owner, repository, offline,
                ))
        };
        let answer = r#"{"id": 2002, "full_name": "Firsak/blog", "default_branch": "trunk",
            "owner": {"login": "Firsak", "id": 1001}}"#;
        let gh = FakeProbe::linux().program("gh").command_ok(
            "gh",
            &["api", "repos/Firsak/blog"],
            answer,
        );
        let expected = GitHubIds {
            owner_id: 1001,
            repository_id: 2002,
        };
        assert_eq!(
            ids(&gh, None, None, false),
            Ok(GitHubRepository {
                ids: expected,
                default_branch: Some("trunk".into()),
            })
        );
        assert_eq!(gh.runs(), ["gh api repos/Firsak/blog"]);
        // An answer without `default_branch` (or an empty one) still gives the IDs.
        for json in [
            r#"{"id": 2002, "full_name": "Firsak/blog", "owner": {"id": 1001}}"#,
            r#"{"id": 2002, "full_name": "Firsak/blog", "default_branch": " ", "owner": {"id": 1001}}"#,
        ] {
            let parsed = parse_repository(json, "Firsak/blog").expect("ids");
            assert_eq!(
                (parsed.ids, parsed.default_branch),
                (expected, None),
                "{json}"
            );
        }

        // Both flags: gh is not asked, also offline; no default branch then.
        let nothing = FakeProbe::linux();
        assert_eq!(
            ids(&nothing, Some(1001), Some(2002), true),
            Ok(GitHubRepository {
                ids: expected,
                default_branch: None,
            })
        );
        assert!(nothing.runs().is_empty());
        // One flag alone, offline without flags, no gh: refused with the way out.
        assert!(ids(&nothing, Some(1001), None, false).is_err());
        for (probe, offline) in [(&gh, true), (&nothing, false)] {
            let err = ids(probe, None, None, offline).expect_err("refused");
            assert!(err.contains("--github-repository-id"), "{err}");
        }
        assert_eq!(gh.runs().len(), 1, "offline: gh is not run");

        // gh fails (not logged in), or GitHub knows the repository under another name.
        let failing = FakeProbe::linux().program("gh").command_fails(
            "gh",
            &["api", "repos/Firsak/blog"],
            "gh: To get started with GitHub CLI, please run:  gh auth login\n",
        );
        let err = ids(&failing, None, None, false).expect_err("refused");
        assert!(err.contains("gh auth login"), "{err}");
        let renamed = FakeProbe::linux().program("gh").command_ok(
            "gh",
            &["api", "repos/Firsak/blog"],
            &answer.replace("Firsak/blog", "Firsak/journal"),
        );
        let err = ids(&renamed, None, None, false).expect_err("refused");
        assert!(err.contains("--github-repo Firsak/journal"), "{err}");
        for bad in ["not json", r#"{"id": 2002, "full_name": "Firsak/blog"}"#] {
            assert!(parse_repository(bad, "Firsak/blog").is_err(), "{bad}");
        }
    }

    #[test]
    fn ids_given_as_flags_are_named_unchecked_in_the_plan() {
        let spec = spec();
        let request = CiRequest {
            project: spec.target.project.clone(),
            manifest: zcd_core::manifest::Manifest::from_toml_str(
                "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n",
            )
            .expect("manifest"),
            github: parse_slug("Firsak/blog").expect("slug"),
            github_ids: GitHubIds {
                owner_id: 1001,
                repository_id: 2002,
            },
            default_branch: Some("main".into()),
            zcd_version: "0.1.0-alpha.1".into(),
        };
        let note = "The GitHub IDs (owner 1001, repository 2002) come from --github-owner-id and \
                    --github-repository-id and were not checked with GitHub: a wrong pair makes \
                    every CI sign-in of Firsak/blog fail. They are `owner.id` and `id` of \
                    https://api.github.com/repos/Firsak/blog.";
        let mut plan = CiPlan::Planned {
            stored: stored(&spec),
            spec: Box::new(spec.clone()),
            notes: vec!["Commit it.".into()],
        };
        note_unchecked_ids(&mut plan, &request);
        let CiPlan::Planned { notes, .. } = &plan else {
            unreachable!("still planned")
        };
        assert_eq!(notes[0], note);
        assert!(render_plan(&plan).contains(note));
        let mut up_to_date = CiPlan::UpToDate {
            spec: Box::new(spec),
            notes: Vec::new(),
        };
        note_unchecked_ids(&mut up_to_date, &request);
        assert!(render_plan(&up_to_date).contains(note));
    }

    #[test]
    fn github_slug_and_default_branch() {
        let remote = parse_slug("Firsak/blog").expect("slug");
        assert_eq!(remote.slug(), "Firsak/blog");
        for bad in [
            "Firsak",
            "Firsak/blog/x",
            "https://github.com/Firsak/blog",
            "a:b/c",
            "x/../y",
        ] {
            assert!(parse_slug(bad).is_err(), "{bad}");
        }
        assert_eq!(default_branch_name("origin/main\n"), Some("main".into()));
        assert_eq!(
            default_branch_name("origin/release/v1"),
            Some("release/v1".into())
        );
        assert_eq!(default_branch_name("upstream/main"), None);
        assert_eq!(default_branch_name("origin/"), None);
    }

    #[test]
    fn ci_cloud_schedule_plan() {
        let mut spec = spec();
        spec.target.schedule = vec!["17 2 * * 3".into(), "0 6 * * 1".into()];
        spec.target.scheduler = Scheduler::Cloud;
        let image = format!(
            "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch@sha256:{}",
            "4f".repeat(32)
        );
        let mut changes = vec![
            CiChange::EnableScheduler,
            CiChange::CreateServiceAccount {
                account_id: "zcd-dispatch".into(),
            },
            CiChange::CreateServiceAccount {
                account_id: "zcd-scheduler".into(),
            },
            CiChange::UpdateTokenAnnotations {
                workflow: "zcd-deploy.yml".into(),
                branch: "main".into(),
            },
            CiChange::CreateDispatch {
                image: image.clone(),
            },
            CiChange::UpdateDispatch {
                image,
                changes: vec!["image a → b".into()],
            },
            CiChange::CloseDispatchIngress,
            CiChange::RemoveDispatchInvoker {
                member: "allUsers".into(),
            },
        ];
        changes.extend(
            zcd_core::reconcile::ci::schedule_grants(&spec.target)
                .into_iter()
                .map(CiChange::Grant),
        );
        changes.extend([
            CiChange::CreateJob {
                job: "zcd-blog-1".into(),
                index: 1,
                schedule: "17 2 * * 3".into(),
            },
            CiChange::UpdateJob {
                job: "zcd-blog-2".into(),
                index: 2,
                schedule: "0 6 * * 1".into(),
                changes: vec!["schedule `0 5 * * 1` → `0 6 * * 1`".into()],
            },
            CiChange::DeleteJob {
                job: "zcd-blog-3".into(),
            },
        ]);
        spec.changes = changes;
        let plan = CiPlan::Planned {
            stored: stored(&spec),
            spec: Box::new(spec),
            notes: Vec::new(),
        };
        insta::assert_snapshot!("ci_cloud_schedule_plan", render_plan(&plan));
    }

    const TOKEN: &str = "github_pat_11AAAAAAA0123456789_abcdefghijklmnopqrstuvwxyz";
    const BASE: &str = "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n";

    fn token_context(dir: &Path, manifest: &str) -> RepoContext {
        RepoContext {
            repo: DirRepo::open(dir).expect("repo"),
            manifest: Manifest::from_toml_str(manifest).expect("manifest"),
            github: parse_slug("Firsak/blog").expect("slug"),
            default_branch: Some("main".into()),
        }
    }

    #[test]
    fn the_default_branch_comes_from_github_before_origin_head() {
        use crate::probe::fake::FakeProbe;
        let dir = tempfile::tempdir().expect("dir");
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let mut context = token_context(dir.path(), BASE);
        let github = |branch: Option<&str>| GitHubRepository {
            ids: GitHubIds {
                owner_id: 1001,
                repository_id: 2002,
            },
            default_branch: branch.map(str::to_owned),
        };
        // GitHub's name wins over a stale `origin/HEAD`; without it, `origin/HEAD` counts.
        let made = request(&context, Some(project.clone()), github(Some("trunk"))).expect("r");
        assert_eq!(made.default_branch.as_deref(), Some("trunk"));
        let made = request(&context, Some(project.clone()), github(None)).expect("r");
        assert_eq!(made.default_branch.as_deref(), Some("main"));
        // A repository created locally and pushed has no `origin/HEAD`: GitHub names it.
        context.default_branch = None;
        let made = request(&context, Some(project.clone()), github(Some("trunk"))).expect("r");
        assert_eq!(made.default_branch.as_deref(), Some("trunk"));

        // `--set-github-token` asks gh only when neither [deploy].branch nor `origin/HEAD` says.
        let run = |context: &mut RepoContext, probe: &FakeProbe, offline: bool| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime")
                .block_on(fill_default_branch(context, probe, offline));
        };
        let answer = r#"{"id": 2002, "full_name": "Firsak/blog", "default_branch": "trunk",
            "owner": {"id": 1001}}"#;
        let gh = FakeProbe::linux().program("gh").command_ok(
            "gh",
            &["api", "repos/Firsak/blog"],
            answer,
        );
        run(&mut context, &gh, false);
        assert_eq!(context.default_branch.as_deref(), Some("trunk"));
        assert_eq!(
            token_request(&context, Some(project.clone()))
                .expect("request")
                .branch,
            "trunk"
        );
        // A stale `origin/HEAD` gives way to GitHub, as in `zcd ci`; gh failing keeps it.
        let mut stale = token_context(dir.path(), BASE);
        run(&mut stale, &gh, false);
        assert_eq!(stale.default_branch.as_deref(), Some("trunk"));
        let mut kept = token_context(dir.path(), BASE);
        let failing = FakeProbe::linux().program("gh").command_fails(
            "gh",
            &["api", "repos/Firsak/blog"],
            "gh: To get started with GitHub CLI, please run:  gh auth login\n",
        );
        run(&mut kept, &failing, false);
        assert_eq!(kept.default_branch.as_deref(), Some("main"));
        run(&mut kept, &gh, true);
        assert_eq!(
            kept.default_branch.as_deref(),
            Some("main"),
            "offline: gh is not asked"
        );
        let mut pinned = token_context(
            dir.path(),
            &format!("{BASE}[deploy]\nbranch = \"production\"\n"),
        );
        pinned.default_branch = None;
        let quiet = FakeProbe::linux();
        run(&mut pinned, &quiet, false);
        assert!(quiet.runs().is_empty(), "[deploy].branch: gh is not asked");
        // Offline, or gh failing: the branch stays unknown and the request names the way out.
        let mut unknown = token_context(dir.path(), BASE);
        unknown.default_branch = None;
        run(&mut unknown, &gh, true);
        run(&mut unknown, &failing, false);
        assert_eq!(unknown.default_branch, None);
        let err = token_request(&unknown, Some(project)).expect_err("no branch");
        assert!(err.contains("[deploy].branch"), "{err}");
    }

    #[test]
    fn the_token_goes_to_the_app_secret_of_the_deploy_branch() {
        let dir = tempfile::tempdir().expect("dir");
        let context = token_context(
            dir.path(),
            &format!(
                "{BASE}project = \"zcd-home-4f2a1c\"\n[deploy]\nbranch = \"production\"\n[run]\nport = 80\n"
            ),
        );
        let request = token_request(&context, None).expect("request");
        assert_eq!(
            request,
            TokenRequest {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                app: "blog".into(),
                slug: "Firsak/blog".into(),
                branch: "production".into(),
            }
        );
        let prompt = token_prompt(&request);
        assert!(prompt.contains("zcd-blog-github-dispatch"), "{prompt}");
        assert!(
            prompt.contains("\"Only select repositories\": Firsak/blog"),
            "{prompt}"
        );
        assert!(prompt.contains("Actions: Read and write"), "{prompt}");
        assert!(prompt.contains("at most 1 year"), "{prompt}");
        assert!(!prompt.contains("any expiry"), "{prompt}");

        // Without [deploy].branch the default branch of `origin` is the deploy branch.
        let context = token_context(dir.path(), BASE);
        let other = ProjectId::parse("zcd-other-000001").expect("project");
        let request = token_request(&context, Some(other.clone())).expect("request");
        assert_eq!((request.project, request.branch.as_str()), (other, "main"));
        let mut context = token_context(dir.path(), BASE);
        assert!(token_request(&context, None).is_err(), "no project");
        context.default_branch = None;
        let err = token_request(
            &context,
            Some(ProjectId::parse("zcd-home-4f2a1c").expect("p")),
        )
        .expect_err("no branch");
        assert!(err.contains("[deploy].branch"), "{err}");
    }

    #[test]
    fn a_piped_token_is_read_up_to_the_first_newline() {
        let mut input = io::Cursor::new(format!("{TOKEN}\nrest\n").into_bytes());
        assert_eq!(read_token_from(&mut input), Ok(SecretValue::new(TOKEN)));
        let mut empty = io::Cursor::new(Vec::new());
        let err = read_token_from(&mut empty).expect_err("empty");
        assert!(err.contains("no token"), "{err}");
        // More than one terminal line is no token, and the error does not echo it.
        let mut long = io::Cursor::new(vec![b'x'; 5000]);
        let err = read_token_from(&mut long).expect_err("too long");
        assert!(!err.contains("xxxx"), "{err}");
    }

    #[test]
    fn the_hidden_prompt_edits_and_cancels_without_signals() {
        let read = |bytes: &[u8]| {
            read_hidden_line_with(&mut io::Cursor::new(bytes.to_vec()), github_token)
        };
        assert_eq!(
            read(format!("{TOKEN}\r").as_bytes()),
            Ok(SecretValue::new(TOKEN))
        );
        // Backspace and Delete remove a character, Ctrl-U the line.
        assert_eq!(
            read(format!("x\x7fy\x08{TOKEN}\n").as_bytes()),
            Ok(SecretValue::new(TOKEN))
        );
        assert_eq!(
            read(format!("junk\x15{TOKEN}\n").as_bytes()),
            Ok(SecretValue::new(TOKEN))
        );
        // Ctrl-C, Ctrl-D and Ctrl-Z cancel; nothing typed before shows in the error.
        for cancel in *b"\x03\x04\x1a" {
            let mut bytes = b"github_pat_SEKRET".to_vec();
            bytes.push(cancel);
            let err = read(&bytes).expect_err("cancelled");
            assert!(err.contains("cancelled"), "{err}");
            assert!(!err.contains("SEKRET"), "{err}");
        }
        // Input that ends before Enter (Ctrl-Z first on a Windows console, a closed terminal)
        // is no secret cut short: nothing is stored.
        for ended in [&b""[..], b"github_pat_SEKRET"] {
            let err = read(ended).expect_err("ended");
            assert!(err.contains("cancelled"), "{err}");
            assert!(!err.contains("SEKRET"), "{err}");
        }
        let err = read(&[b'a'; 5000]).expect_err("too long");
        assert!(!err.contains("aaaa"), "{err}");
    }

    /// A pseudo-terminal: Ctrl-C typed into the hidden prompt cancels it and leaves the
    /// terminal exactly as it was (echo and signal keys on again).
    /// On Windows: when stdin is a console, the hidden prompt reads the line and leaves the
    /// console mode exactly as it was; when it is not (a CI runner, a pipe), it refuses before
    /// reading anything, since nothing could hide the input.
    #[cfg(windows)]
    #[test]
    fn the_hidden_prompt_restores_the_console_or_refuses_without_one() {
        use winapi_util::console;

        let stdin = io::stdin();
        let before = console::mode(&stdin);
        let mut input = io::Cursor::new(format!("{TOKEN}\r").into_bytes());
        let read = read_hidden(terminal(&stdin), &mut input);
        match before {
            Ok(mode) => {
                assert_eq!(read, Ok(SecretValue::new(TOKEN)));
                assert_eq!(console::mode(&stdin).expect("mode"), mode);
            }
            Err(_) => {
                let err = read.expect_err("no console");
                assert!(err.contains("cannot hide the input"), "{err}");
                assert_eq!(input.position(), 0, "nothing was read");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn ctrl_c_in_the_hidden_prompt_restores_the_terminal() {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::os::fd::AsFd;

        // macOS's posix_openpt has no close-on-exec flag (rustix offers it on Linux only here).
        #[cfg(target_os = "linux")]
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        let master = openpt(flags).expect("a pseudo-terminal");
        grantpt(&master).expect("grantpt");
        unlockpt(&master).expect("unlockpt");
        let name = ptsname(&master, Vec::new()).expect("ptsname");
        let path = name.to_str().expect("path").to_owned();
        let terminal = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open the terminal side");
        let before = termios::tcgetattr(&terminal).expect("mode");
        assert!(
            before.local_modes.contains(termios::LocalModes::ECHO)
                && before.local_modes.contains(termios::LocalModes::ISIG)
        );
        for (typed, cancelled) in [(&b"github_pat_x\x03"[..], true), (b"github_pat_x\r", false)] {
            let master = master.try_clone().expect("clone");
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let finished = done.clone();
            let typist = std::thread::spawn(move || {
                let pause = || std::thread::sleep(std::time::Duration::from_millis(2));
                // Type only once the prompt has switched the terminal to raw input.
                let raw = (0..500).any(|_| {
                    let mode = termios::tcgetattr(&master).expect("mode");
                    let raw = !mode.local_modes.contains(termios::LocalModes::ICANON);
                    if !raw {
                        pause();
                    }
                    raw
                });
                if raw {
                    rustix::io::write(&master, typed).expect("type");
                }
                // A prompt that still waits (Ctrl-C swallowed as a signal) gets a new line, so
                // the test fails instead of hanging.
                for _ in 0..2500 {
                    if finished.load(std::sync::atomic::Ordering::SeqCst) {
                        return (raw, false);
                    }
                    pause();
                }
                let _ = rustix::io::write(&master, b"\r");
                (raw, true)
            });
            let mut input = &terminal;
            let read = read_hidden(terminal.as_fd(), &mut input);
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            let (raw, unblocked) = typist.join().expect("typist");
            assert!(raw, "the prompt never went raw");
            assert!(!unblocked, "the prompt did not end on {typed:?}");
            assert_eq!(read.is_err(), cancelled, "{read:?}");
            let after = termios::tcgetattr(&terminal).expect("mode");
            // PENDIN is kernel state, not a mode: BSD kernels (macOS) set it whenever a
            // terminal returns to canonical input.
            let modes = |m: termios::LocalModes| m.difference(termios::LocalModes::PENDIN);
            assert_eq!(modes(after.local_modes), modes(before.local_modes));
            assert_eq!(
                after.special_codes[termios::SpecialCodeIndex::VMIN],
                before.special_codes[termios::SpecialCodeIndex::VMIN]
            );
        }
    }

    #[test]
    fn storing_prints_the_version_and_expiry_never_the_token() {
        use zcd_core::ports::DispatchTokenCheck;
        use zcd_testkit::{FakeGitHub, FakeSecrets, block_on};

        let request = TokenRequest {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            app: "blog".into(),
            slug: "Firsak/blog".into(),
            branch: "production".into(),
        };
        let secrets = FakeSecrets::new();
        let github = FakeGitHub::accepting("Firsak/blog");
        github.answer(Ok(DispatchTokenCheck {
            full_name: "Firsak/blog".into(),
            expires: Some("2026-11-20".into()),
            workflow: WorkflowPresence::Missing,
            oauth_scopes: None,
            other_private_repositories: Some(0),
        }));
        // 2026-11-12T10:00:00Z
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_794_477_600);
        let text = block_on(set_github_token(
            &secrets,
            &github,
            &request,
            &SecretValue::new(TOKEN),
            now,
        ))
        .expect("stored");
        insta::assert_snapshot!("ci_token_stored", text);
        assert!(!text.contains("github_pat"));
        assert!(!text.contains("WARNING"), "{text}");

        // A token that never expires, or that sees more than one repository, is stored with a
        // loud warning.
        github.answer(Ok(DispatchTokenCheck {
            full_name: "Firsak/blog".into(),
            expires: None,
            workflow: WorkflowPresence::Found,
            oauth_scopes: None,
            other_private_repositories: Some(1),
        }));
        let text = block_on(set_github_token(
            &secrets,
            &github,
            &request,
            &SecretValue::new(TOKEN),
            now,
        ))
        .expect("stored");
        assert!(
            text.contains("WARNING: GitHub reports no expiry date: this token never expires"),
            "{text}"
        );
        assert!(text.contains("at most 1 year"), "{text}");
        assert!(
            text.contains("WARNING: this token also reaches other private repositories"),
            "{text}"
        );
        // An expiry more than a year away is a hint.
        github.answer(Ok(DispatchTokenCheck {
            full_name: "Firsak/blog".into(),
            expires: Some("2028-01-01".into()),
            workflow: WorkflowPresence::Found,
            oauth_scopes: None,
            other_private_repositories: None,
        }));
        let text = block_on(set_github_token(
            &secrets,
            &github,
            &request,
            &SecretValue::new(TOKEN),
            now,
        ))
        .expect("stored");
        assert!(text.contains("in more than a year"), "{text}");

        github.answer(Err(PortError::Unauthenticated {
            message: "Bad credentials".into(),
        }));
        let err = block_on(set_github_token(
            &secrets,
            &github,
            &request,
            &SecretValue::new(TOKEN),
            now,
        ))
        .expect_err("refused");
        assert_eq!(
            err.to_string(),
            "GitHub did not accept the token: 401: the token is wrong, expired or revoked"
        );
    }
}
