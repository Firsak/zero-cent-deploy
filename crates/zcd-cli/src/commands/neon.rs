//! `zcd neon login|logout|link` and the `neon-link` branch of `zcd apply`.
//!
//! * `zcd neon login` reads a Neon API key from `NEON_API_KEY` or, when that is unset and stdin
//!   is a terminal, from a hidden prompt; checks it with Neon (it must list projects) and keeps it
//!   in the user's config directory ([`key_file_path`]): directory 0700, file 0600, written
//!   atomically. It never prints the key. Piped input is refused on purpose: the key comes from
//!   the person's own terminal or environment, never through a chat.
//! * `zcd neon login --store secret-manager` keeps it instead in the secret `zcd-neon-api-key` of
//!   a zcd project (`--project` or zcd.toml; refused for a project without the label `zcd-host`),
//!   without IAM bindings of its own, so zcd on the person's other machines finds it
//!   ([`zcd_core::reconcile::neon_key`]). Before it writes, it prints how many of the free active
//!   secret versions of the billing account are in use ([`login_to_secret_manager`]).
//! * `zcd neon logout` deletes the file (a key in Secret Manager stays; the output says how to
//!   delete it).
//! * Every command that talks to Neon (`zcd ls`, `zcd dashboard`, `zcd neon link`, `zcd apply`
//!   of a link plan) takes the key from `NEON_API_KEY` first, then from that file, then from
//!   Secret Manager: of the command's own project first, then of every other zcd project
//!   ([`resolve_key_in_order`]), and says which project's secret it uses. `zcd ls` and `zcd
//!   dashboard` look there only briefly ([`LISTING_LOOKUP_LIMIT`]), before they list Google
//!   Cloud, and say one line when Secret Manager could not be fully searched
//!   ([`listing_key_from`]).
//! * `zcd neon link <neon-project-id> [--branch <branch>]` reads zcd.toml (recipe `api-neon`)
//!   and prints a plan for the database secret (`zcd_core::reconcile::neon`), or "0 changes";
//!   `zcd apply <plan-id>` executes it. The connection string is never printed.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::future::Future;
use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::{Args, Subcommand, ValueEnum};
use zcd_core::audit::{FREE_SECRET_VERSIONS, Observed, secret_versions_in_zcd_projects};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{NeonApi, PortError, ProjectId, ProjectsApi, SecretValue, SecretsApi};
use zcd_core::reconcile::neon::{
    NeonLinkApplied, NeonLinkError, NeonLinkPlan, NeonLinkPorts, NeonLinkRequest, NeonLinkSpec,
    app_runtime_account, apply_neon_link, plan_neon_link,
};
use zcd_core::reconcile::neon_key::{
    FoundNeonKey, NEON_KEY_SECRET, NeonKeyError, check_key_project, find_neon_key,
    neon_key_candidates, neon_key_versions, store_neon_key,
};
use zcd_core::redact;
use zcd_ext::neon::KEY_ENV;
use zcd_ext::{NeonKey, NeonRest};
use zcd_gcp::{GcpClient, IamRest, NetworkPolicy, ProjectsRest, QuotaProject, SecretsRest};

use crate::commands::ci::{read_hidden_with, terminal};
use crate::commands::init::bootstrap_client;
use crate::commands::route::project_of;

/// File name of the stored key in zcd's config directory.
pub const KEY_FILE: &str = "neon-api-key";
/// Longest key zcd accepts (Neon keys are about 64 characters).
pub const MAX_KEY_LEN: usize = 512;

/// `zcd neon` subcommands.
#[derive(Debug, Subcommand)]
pub enum NeonCommand {
    /// Check a Neon API key with Neon and keep it in your config directory for later zcd
    /// commands (with the plugin, Claude Code asks first).
    ///
    /// Reads NEON_API_KEY, else a hidden prompt in your own terminal; piped input is refused.
    /// Run it yourself, never paste the key into a chat. The file is readable only by you;
    /// `zcd neon logout` deletes it. `--store secret-manager` keeps the key in Secret Manager of
    /// a zcd project instead, where zcd on your other machines finds it.
    Login(LoginArgs),
    /// Delete the Neon API key that `zcd neon login` stored (NEON_API_KEY is not touched).
    Logout,
    /// Plan the Secret Manager secret with the connection string of a Neon branch for the
    /// api-neon app of zcd.toml.
    ///
    /// Only reads Neon and Google Cloud. Prints the plan and its id, or "0 changes"; `zcd apply
    /// <id>` executes it. The connection string is never printed.
    Link(LinkArgs),
}

/// Where `zcd neon login` keeps the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyStore {
    /// A file in your config directory, readable only by you.
    File,
    /// The secret zcd-neon-api-key of a zcd project, without IAM bindings of its own: only
    /// principals with Secret Manager access to the whole project can read it. Takes one of the
    /// billing account's free secret versions.
    SecretManager,
}

/// `zcd neon login` arguments.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Where to keep the key: `file` (your config directory) or `secret-manager` (a zcd
    /// project's Secret Manager, which zcd on your other machines reads too).
    #[arg(long, value_enum, default_value_t = KeyStore::File)]
    pub store: KeyStore,
    /// With --store secret-manager: the zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// With --store secret-manager: the repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

/// `zcd neon link` arguments.
#[derive(Debug, Args)]
pub struct LinkArgs {
    /// The Neon project ID, e.g. quiet-river-12345678 (`zcd ls` lists the projects the key sees).
    pub neon_project: String,
    /// A branch ID or name (default: the project's default branch).
    #[arg(long)]
    pub branch: Option<String>,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

// ---------------------------------------------------------------------------------------------
// The stored key
// ---------------------------------------------------------------------------------------------

/// `$XDG_CONFIG_HOME/zcd/neon-api-key`, falling back to `$HOME/.config/zcd/neon-api-key` when
/// `XDG_CONFIG_HOME` is unset, empty or relative. `None` when neither gives an absolute path.
pub fn key_file_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let base = match xdg_config_home.map(Path::new) {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        _ => {
            let home = Path::new(home?);
            if !home.is_absolute() {
                return None;
            }
            home.join(".config")
        }
    };
    Some(base.join("zcd").join(KEY_FILE))
}

/// [`key_file_path`] from this process's environment.
pub fn key_file() -> Option<PathBuf> {
    key_file_path(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        zcd_core::store::home_var().as_deref(),
    )
}

/// The key as typed or stored: surrounding whitespace dropped; printable ASCII without spaces,
/// at most [`MAX_KEY_LEN`] bytes. The message never contains the input.
pub fn check_key_text(bytes: &[u8]) -> Result<SecretValue, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "the Neon API key is not text".to_owned())?
        .trim();
    if text.is_empty() {
        return Err("no Neon API key was given".to_owned());
    }
    if text.len() > MAX_KEY_LEN || !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(
            "that is not a Neon API key (expected one line without spaces, from the Neon \
             console under Account settings, API keys)"
                .to_owned(),
        );
    }
    Ok(SecretValue::new(text))
}

fn key_of(value: &SecretValue) -> Result<NeonKey, String> {
    std::str::from_utf8(value.expose())
        .map(NeonKey::new)
        .map_err(|_| "the Neon API key is not text".to_owned())
}

/// The mode bits of `file`.
#[cfg(unix)]
fn file_mode(file: &std::fs::File) -> io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(file.metadata()?.permissions().mode())
}

/// The mode bits of `file`. Windows has none: the key file there is as private as the user
/// profile it lies in, so nothing is refused (0).
#[cfg(not(unix))]
fn file_mode(_file: &std::fs::File) -> io::Result<u32> {
    Ok(0)
}

/// The stored key, `None` when there is no file. A file other users can read is refused (it
/// holds a credential): fix its mode or log in again.
pub fn read_key_file(path: &Path) -> Result<Option<NeonKey>, String> {
    use std::io::Read as _;
    let cannot = |err: io::Error| format!("cannot read {}: {err}", path.display());
    // One open: the mode checked is the mode of the file that is read.
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(cannot(err)),
    };
    let mode = file_mode(&file).map_err(cannot)?;
    let mut bytes = Vec::new();
    if let Err(err) = file.read_to_end(&mut bytes) {
        bytes.fill(0);
        return Err(cannot(err));
    }
    let checked = if mode & 0o077 != 0 {
        Err(format!(
            "{} holds the Neon API key but other users may read it (mode {:o}): run `chmod 600 \
             {}` or `zcd neon login` again",
            path.display(),
            mode & 0o777,
            path.display()
        ))
    } else {
        check_key_text(&bytes)
            .map_err(|err| format!("{}: {err}; run `zcd neon login` again", path.display()))
            .and_then(|value| key_of(&value))
    };
    bytes.fill(0);
    checked.map(Some)
}

/// The key for a Neon call: `env` (the value of `NEON_API_KEY`) when set, else the stored file.
pub fn resolve_key_from(
    env: Option<String>,
    file: Option<&Path>,
) -> Result<Option<NeonKey>, String> {
    if let Some(key) = NeonKey::from_env_value(env) {
        return Ok(Some(key));
    }
    match file {
        Some(path) => read_key_file(path),
        None => Ok(None),
    }
}

/// Where a key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// `NEON_API_KEY` or the key file.
    Local,
    /// The secret of this project.
    SecretManager {
        project: ProjectId,
        /// Other projects whose secret holds a key too (not used).
        others: Vec<ProjectId>,
    },
}

/// A key read from Secret Manager, checked like a typed one.
fn key_from_secret(found: FoundNeonKey) -> Result<(NeonKey, KeySource), String> {
    let key = check_key_text(found.key.expose())
        .and_then(|value| key_of(&value))
        .map_err(|err| {
            format!(
                "the secret {NEON_KEY_SECRET} in {}: {err}; run `zcd neon login --store \
                 secret-manager --project {}` again",
                found.project, found.project
            )
        })?;
    Ok((
        key,
        KeySource::SecretManager {
            project: found.project,
            others: found.others,
        },
    ))
}

/// The lookup order of every command that talks to Neon: `env` (the value of `NEON_API_KEY`),
/// then the key file, then `secret_manager` ([`find_neon_key`]), which is only awaited when
/// neither of the first two has a key. A key file that cannot be used is an error, not a reason
/// to look further.
pub async fn resolve_key_in_order<F>(
    env: Option<String>,
    file: Option<&Path>,
    secret_manager: F,
) -> Result<Option<(NeonKey, KeySource)>, String>
where
    F: Future<Output = Result<Option<FoundNeonKey>, String>>,
{
    if let Some(key) = resolve_key_from(env, file)? {
        return Ok(Some((key, KeySource::Local)));
    }
    match secret_manager.await? {
        Some(found) => key_from_secret(found).map(Some),
        None => Ok(None),
    }
}

/// The key in Secret Manager: `preferred` (the command's project) first, then every other
/// active zcd project, each read with its own client (that project as the quota project).
/// [`NeonKeyError::NotSearched`] when no key was found but not every place could be looked at
/// (the project search failed, or a secret's metadata could not be read).
pub async fn secret_manager_key(
    network: NetworkPolicy,
    preferred: Option<&ProjectId>,
) -> Result<Option<FoundNeonKey>, NeonKeyError> {
    let (tokens, search) = bootstrap_client(network)?;
    let candidates = neon_key_candidates(&ProjectsRest::new(search), preferred).await;
    let adapters = candidates
        .projects
        .into_iter()
        .map(|id| {
            let client = GcpClient::builder(Arc::clone(&tokens), id.clone())
                .network(network)
                .build()?;
            Ok((id, SecretsRest::new(Arc::new(client))))
        })
        .collect::<Result<Vec<_>, PortError>>()?;
    let looked_at: Vec<(ProjectId, &dyn SecretsApi)> = adapters
        .iter()
        .map(|(id, secrets)| (id.clone(), secrets as &dyn SecretsApi))
        .collect();
    match (find_neon_key(&looked_at).await, candidates.search_failed) {
        (Ok(None) | Err(NeonKeyError::NotSearched { .. }), Some(err)) => {
            Err(NeonKeyError::NotSearched {
                project: None,
                reason: format!("cannot list the zcd projects: {err}"),
            })
        }
        (found, _) => found,
    }
}

/// The line that says which project's secret a key came from.
fn key_source_note(project: &ProjectId) -> String {
    format!("the Neon API key comes from the secret {NEON_KEY_SECRET} in {project}")
}

/// The key of a command with a project (`zcd neon link`, `zcd apply` of a link plan): `None`
/// when there is none anywhere.
pub async fn command_key(
    network: NetworkPolicy,
    project: &ProjectId,
) -> Result<Option<NeonKey>, String> {
    let found = resolve_key_in_order(std::env::var(KEY_ENV).ok(), key_file().as_deref(), async {
        secret_manager_key(network, Some(project))
            .await
            .map_err(|err| err.to_string())
    })
    .await?;
    if let Some((_, KeySource::SecretManager { project, others })) = &found {
        crate::note(key_source_note(project));
        if !others.is_empty() {
            crate::note(several_keys(project, others));
        }
    }
    Ok(found.map(|(key, _)| key))
}

fn several_keys(used: &ProjectId, others: &[ProjectId]) -> String {
    format!(
        "the secret {NEON_KEY_SECRET} holds a Neon API key in {} too; zcd uses the one in {used}",
        others
            .iter()
            .map(ProjectId::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// How long `zcd ls` and `zcd dashboard` look for the key in Secret Manager: they list Google
/// Cloud without Neon just as well.
pub const LISTING_LOOKUP_LIMIT: Duration = Duration::from_secs(5);

/// The key for reads that work without Neon (`zcd ls`, `zcd dashboard`) and the notes for
/// stderr: `env` and `file` as for every command, else `secret_manager` (`None`: it did not answer
/// within [`LISTING_LOOKUP_LIMIT`]). Quiet when no project holds the key, and when only the
/// metadata of a project other than `preferred` (`zcd ls --project`) could not be read (Secret
/// Manager off in a project counts as no key). The project search failing, `preferred` unreadable
/// or the time limit are one note: Secret Manager was not fully searched. A key that was found
/// but cannot be used or read is a note too, and Neon is then not listed. Notes never hold the
/// key.
pub async fn listing_key_from<F>(
    env: Option<String>,
    file: Option<&Path>,
    preferred: Option<&ProjectId>,
    secret_manager: F,
) -> (Option<NeonKey>, Vec<String>)
where
    F: Future<Output = Option<Result<Option<FoundNeonKey>, NeonKeyError>>>,
{
    let not_listed = |err: String| (None, vec![format!("{err}; Neon is not listed")]);
    match resolve_key_from(env, file) {
        Ok(Some(key)) => return (Some(key), Vec::new()),
        Ok(None) => {}
        Err(err) => return not_listed(err),
    }
    match secret_manager.await {
        Some(Ok(Some(found))) => match key_from_secret(found) {
            Ok((key, KeySource::SecretManager { project, others })) => {
                let mut notes = vec![key_source_note(&project)];
                if !others.is_empty() {
                    notes.push(several_keys(&project, &others));
                }
                (Some(key), notes)
            }
            Ok((key, KeySource::Local)) => (Some(key), Vec::new()),
            Err(err) => not_listed(err),
        },
        Some(Ok(None)) => (None, Vec::new()),
        Some(Err(NeonKeyError::NotSearched {
            project: Some(project),
            ..
        })) if Some(&project) != preferred => (None, Vec::new()),
        Some(Err(NeonKeyError::NotSearched { reason, .. })) => not_searched(reason),
        None => not_searched(format!(
            "no answer within {} s",
            LISTING_LOOKUP_LIMIT.as_secs()
        )),
        Some(Err(err)) => not_listed(err.to_string()),
    }
}

/// The note when Secret Manager was not fully searched for the key.
fn not_searched(reason: String) -> (Option<NeonKey>, Vec<String>) {
    (
        None,
        vec![format!(
            "Neon is not listed: Secret Manager was not fully searched for the Neon API key \
             ({reason}); only Neon is missing, the next run searches again"
        )],
    )
}

/// [`listing_key_from`] with the environment, the key file and Secret Manager (`preferred`: `zcd
/// ls --project`), its notes on stderr.
pub async fn listing_key(network: NetworkPolicy, preferred: Option<&ProjectId>) -> Option<NeonKey> {
    let (key, notes) = listing_key_from(
        std::env::var(KEY_ENV).ok(),
        key_file().as_deref(),
        preferred,
        async {
            tokio::time::timeout(LISTING_LOOKUP_LIMIT, secret_manager_key(network, preferred))
                .await
                .ok()
        },
    )
    .await;
    for note in notes {
        crate::note(note);
    }
    key
}

// ---------------------------------------------------------------------------------------------
// login, logout
// ---------------------------------------------------------------------------------------------

/// Checks a key with Neon (it must list projects): the number of projects it sees.
async fn check_with_neon(neon: &dyn NeonApi) -> Result<usize, String> {
    match neon.list_projects().await {
        Ok(projects) => Ok(projects.len()),
        Err(PortError::Unauthenticated { .. }) => {
            Err("Neon rejected the key (wrong, expired or revoked); nothing was stored".to_owned())
        }
        Err(PortError::PermissionDenied { .. }) => Err(
            "Neon refused to list projects with this key (403): use a personal API key of your \
             account; nothing was stored"
                .to_owned(),
        ),
        Err(err) => Err(format!(
            "cannot check the key with Neon: {err}; nothing was stored"
        )),
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// Checks `key` with Neon (it must list projects), then stores it at `path`. Nothing is stored
/// when Neon refuses it.
pub async fn login(neon: &dyn NeonApi, key: &NeonKey, path: &Path) -> Result<String, String> {
    let count = check_with_neon(neon).await?;
    let mut bytes = format!("{}\n", key.expose()).into_bytes();
    let written = zcd_core::store::write_private_file(path, &bytes);
    bytes.fill(0);
    written.map_err(|err| format!("cannot store the key in {}: {err}", path.display()))?;
    Ok(format!(
        "zcd neon login: the key sees {count} Neon project{}; stored in {} (only you can read \
         it).\nzcd ls, zcd dashboard and zcd neon link use it when NEON_API_KEY is not set; `zcd \
         neon logout` deletes it. To use the key from your other machines too, keep it in Secret \
         Manager of a zcd project instead: `zcd neon login --store secret-manager`.\n",
        plural(count),
        path.display()
    ))
}

/// The line `zcd neon login --store secret-manager` prints before it writes: how many of the
/// free active secret versions are in use (`counted`, as the audit rule `secret-versions` counts
/// them) and what the new key changes (`replaced`: active versions of the key's secret, which
/// it destroys).
pub fn versions_note(
    counted: &Observed<Vec<(ProjectId, usize)>>,
    replaced: Result<usize, PortError>,
) -> String {
    let price = "each further one costs about 0.06 USD a month";
    let Observed::Ok(counts) = counted else {
        let why = match counted {
            Observed::Denied(why) | Observed::Failed(why) | Observed::NotApplicable(why) => why,
            Observed::Ok(_) => "",
        };
        return format!(
            "Secret Manager: cannot count the active secret versions ({why}). Google gives each \
             billing account {FREE_SECRET_VERSIONS} free active versions; {price}. Storing the \
             key adds one."
        );
    };
    let used: usize = counts.iter().map(|(_, count)| count).sum();
    let parts: Vec<String> = counts
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(project, count)| format!("{project}: {count}"))
        .collect();
    let in_projects = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let (after, replaces) = match replaced {
        Ok(0) => (used + 1, String::new()),
        Ok(old) => (
            (used + 1).saturating_sub(old),
            format!(
                " and then destroys the {old} older version{} of {NEON_KEY_SECRET}",
                plural(old)
            ),
        ),
        Err(err) => (
            used + 1,
            format!(
                " (cannot tell how many older versions of {NEON_KEY_SECRET} it replaces: {err})"
            ),
        ),
    };
    let over = if after > FREE_SECRET_VERSIONS {
        format!(" That is more than the free ones: {price}.")
    } else {
        String::new()
    };
    format!(
        "Secret Manager: {used} of the {FREE_SECRET_VERSIONS} free active secret versions of the \
         billing account are in use in the zcd projects{in_projects}; secrets of other projects \
         on the same billing account count too. Storing the key adds one version{replaces}, so \
         {after} will be in use.{over}"
    )
}

/// `zcd neon login --store secret-manager` once the key is read: checks it with Neon, writes
/// [`versions_note`] to `note` (before anything is written), then stores it as the newest and
/// only version of the secret, which has no IAM binding ([`store_neon_key`]). Nothing is stored
/// when Neon refuses the key or the secret is refused. `local_first`: a key file or
/// `NEON_API_KEY` that zcd uses before this key, for the output.
pub async fn login_to_secret_manager(
    neon: &dyn NeonApi,
    projects: &dyn ProjectsApi,
    secrets: &dyn SecretsApi,
    project: &ProjectId,
    key: &NeonKey,
    local_first: Option<String>,
    note: &mut dyn io::Write,
) -> Result<String, String> {
    let count = check_with_neon(neon).await?;
    let counted = secret_versions_in_zcd_projects(projects, secrets, project).await;
    let replaced = neon_key_versions(secrets, project).await;
    // Informs only: a full free tier is no reason to refuse.
    let _ = writeln!(note, "{}", redact::text(&versions_note(&counted, replaced)));
    let _ = note.flush();
    let value = SecretValue::new(key.expose().as_bytes());
    let stored = store_neon_key(secrets, project, &value)
        .await
        .map_err(|err| match err {
            // The key is stored; only older versions stay.
            NeonKeyError::OlderVersionsKept { .. } => format!("zcd neon login: {err}"),
            _ => format!("{err}; nothing was stored"),
        })?;
    let mut out = format!(
        "zcd neon login: the key sees {count} Neon project{}; stored as version {} of the secret \
         {} in {project}{}{}. The secret has no IAM binding of its own: only principals with \
         Secret Manager access to the whole project can read it (its owners, and anyone granted a \
         Secret Manager role on the project; `zcd audit` checks only bindings on the secret \
         itself).\nzcd ls, zcd dashboard and zcd neon link use it on any machine where you are signed in to Google Cloud (`gcloud \
         auth application-default login`), when NEON_API_KEY is not set and there is no key \
         file.\n",
        plural(count),
        stored.version.version,
        stored.secret.secret,
        if stored.created { " (new secret)" } else { "" },
        match stored.destroyed {
            0 => String::new(),
            n => format!("; destroyed {n} older version{}", plural(n)),
        }
    );
    if let Some(first) = local_first {
        let _ = writeln!(
            out,
            "note: {first} is used before Secret Manager on this machine."
        );
    }
    Ok(out)
}

/// Deletes the stored key at `path`.
pub fn logout(path: &Path, env_key_set: bool) -> Result<String, String> {
    let mut out = match std::fs::remove_file(path) {
        Ok(()) => format!(
            "zcd neon logout: deleted the Neon API key in {}.\n",
            path.display()
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => format!(
            "zcd neon logout: no stored Neon API key in {} (nothing to delete).\n",
            path.display()
        ),
        Err(err) => return Err(format!("cannot delete {}: {err}", path.display())),
    };
    if env_key_set {
        out.push_str(
            "NEON_API_KEY is still set in this environment: zcd keeps using it until you unset \
             it.\n",
        );
    }
    out.push_str(&format!(
        "A key kept with `zcd neon login --store secret-manager` stays in the secret \
         {NEON_KEY_SECRET} of its project; `gcloud secrets delete {NEON_KEY_SECRET} --project \
         <project>` deletes it.\nThe key itself stays valid at Neon: revoke it in the Neon \
         console (Account settings, API keys) if nothing else uses it.\n"
    ));
    Ok(out)
}

/// `NEON_API_KEY` for `zcd neon login`: `None` when unset, empty or only whitespace (as every
/// lookup of the key treats it), else the trimmed value with the checks of a typed key.
pub fn env_key_to_store(value: Option<String>) -> Option<Result<SecretValue, String>> {
    let value = value?;
    let trimmed = value.trim();
    let checked = (!trimmed.is_empty()).then(|| {
        check_key_text(trimmed.as_bytes())
            .map_err(|err| format!("{KEY_ENV}: {err}; nothing was stored"))
    });
    let mut value = value.into_bytes();
    value.fill(0);
    checked
}

/// The key for `zcd neon login`: `NEON_API_KEY`, else a hidden prompt when stdin is a terminal.
fn key_to_store() -> Result<NeonKey, String> {
    if let Some(checked) = env_key_to_store(std::env::var(KEY_ENV).ok()) {
        return key_of(&checked?);
    }
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(
            "no Neon API key: set NEON_API_KEY, or run `zcd neon login` yourself in a terminal \
             to type the key (the input is hidden). Never paste the key into a chat."
                .to_owned(),
        );
    }
    eprint!(
        "Paste your Neon API key (Neon console: Account settings, API keys) and press Enter \
         (nothing is shown while you type): "
    );
    // A prompt that does not show is no reason to stop.
    let _ = io::stderr().flush();
    let value = read_hidden_with(terminal(&stdin), &mut stdin.lock(), check_key_text);
    // Echo is off, so Enter showed no new line.
    eprintln!();
    key_of(&value?)
}

fn no_key_file() -> String {
    "cannot find a config directory: set HOME or an absolute XDG_CONFIG_HOME".to_owned()
}

/// The project of `zcd neon login --store secret-manager`: `--project`, else zcd.toml in
/// `--dir`.
fn login_project(args: &LoginArgs) -> Result<ProjectId, String> {
    if let Some(project) = &args.project {
        return Ok(project.clone());
    }
    let path = args.dir.join("zcd.toml");
    let manifest = crate::commands::route::load_manifest(&path).map_err(|err| {
        format!("--store secret-manager needs a zcd project: pass --project, or run it next to zcd.toml ({err})")
    })?;
    project_of(None, Some(&manifest))
}

/// [`login_project`], refused unless it is an active zcd project ([`check_key_project`]).
pub async fn checked_login_project(
    projects: &dyn ProjectsApi,
    args: &LoginArgs,
) -> Result<ProjectId, String> {
    let project = login_project(args)?;
    check_key_project(projects, &project)
        .await
        .map_err(|err| format!("{err}; nothing was stored"))?;
    Ok(project)
}

/// `zcd neon login`.
pub async fn run_login(network: NetworkPolicy, args: &LoginArgs) -> Result<String, String> {
    match args.store {
        KeyStore::File => {
            if args.project.is_some() {
                return Err(
                    "--project goes with --store secret-manager; the key file is in your config \
                     directory"
                        .to_owned(),
                );
            }
            let path = key_file().ok_or_else(no_key_file)?;
            let key = key_to_store()?;
            let neon = NeonRest::production(key.clone(), network).map_err(|err| err.to_string())?;
            login(&neon, &key, &path).await
        }
        KeyStore::SecretManager => {
            // Before the key is asked for: a missing or foreign project is no reason to type it.
            let (tokens, search) = bootstrap_client(network).map_err(|err| err.to_string())?;
            let projects = ProjectsRest::new(search);
            let project = checked_login_project(&projects, args).await?;
            let key = key_to_store()?;
            let neon = NeonRest::production(key.clone(), network).map_err(|err| err.to_string())?;
            let client = GcpClient::builder(tokens, project.clone())
                .network(network)
                .build()
                .map_err(|err| err.to_string())?;
            let secrets = SecretsRest::new(Arc::new(client));
            let local_first = if NeonKey::from_env_value(std::env::var(KEY_ENV).ok()).is_some() {
                Some(KEY_ENV.to_owned())
            } else {
                key_file()
                    .filter(|path| path.exists())
                    .map(|path| format!("the key file {}", path.display()))
            };
            login_to_secret_manager(
                &neon,
                &projects,
                &secrets,
                &project,
                &key,
                local_first,
                &mut io::stderr(),
            )
            .await
        }
    }
}

/// `zcd neon logout`.
pub fn run_logout() -> Result<String, String> {
    let path = key_file().ok_or_else(no_key_file)?;
    let env_key_set = NeonKey::from_env_value(std::env::var(KEY_ENV).ok()).is_some();
    logout(&path, env_key_set)
}

// ---------------------------------------------------------------------------------------------
// link and apply
// ---------------------------------------------------------------------------------------------

/// Every adapter `zcd neon link` needs, owned.
pub struct LinkApis {
    projects: ProjectsRest,
    secrets: SecretsRest,
    iam: IamRest,
    neon: NeonRest,
}

impl LinkApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> NeonLinkPorts<'_> {
        NeonLinkPorts {
            projects: &self.projects,
            secrets: &self.secrets,
            iam: &self.iam,
            neon: &self.neon,
            pause: &crate::pause::TokioPause,
        }
    }
}

/// Real adapters: Google with the zcd project as quota project, Neon with the resolved key
/// ([`command_key`]).
pub async fn link_apis(network: NetworkPolicy, project: &ProjectId) -> Result<LinkApis, String> {
    let key = command_key(network, project).await?.ok_or(
        "no Neon API key: run `zcd neon login` yourself in your terminal (or set NEON_API_KEY)",
    )?;
    let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
    client.set_quota_project(QuotaProject::Project(project.clone()));
    Ok(LinkApis {
        projects: ProjectsRest::new(client.clone()),
        secrets: SecretsRest::new(client.clone()),
        iam: IamRest::new(client),
        neon: NeonRest::production(key, network).map_err(|err| err.to_string())?,
    })
}

/// The link request of `args`: zcd.toml in `--dir`, the project of `--project` or zcd.toml.
pub fn link_request(args: &LinkArgs) -> Result<NeonLinkRequest, String> {
    let path = args.dir.join("zcd.toml");
    let manifest: Manifest = crate::commands::route::load_manifest(&path)?;
    let project = project_of(args.project.clone(), Some(&manifest))?;
    Ok(NeonLinkRequest {
        project,
        manifest,
        neon_project: args.neon_project.clone(),
        branch: args.branch.clone(),
    })
}

fn header(spec: &NeonLinkSpec) -> String {
    format!(
        "zcd neon link: app {} in {}, Neon project {} ({}, {}), branch {} ({})",
        spec.app,
        spec.project,
        spec.neon_project_name,
        spec.neon_project,
        spec.neon_region,
        spec.branch_name,
        spec.branch_id
    )
}

/// Text of a link plan, or of "0 changes". Never contains the connection string.
pub fn render_plan(plan: &NeonLinkPlan) -> String {
    let mut out = String::new();
    match plan {
        NeonLinkPlan::UpToDate { spec, notes } => {
            let _ = writeln!(
                out,
                "{}\n0 changes: secret {} already holds this connection string (fingerprint {}) \
                 as its newest and only version, and only {} reads it.",
                header(spec),
                spec.secret,
                zcd_core::reconcile::neon::short_fingerprint(&spec.fingerprint),
                app_runtime_account(&spec.project, &spec.app).email()
            );
            for note in notes {
                let _ = writeln!(out, "\nnote: {note}");
            }
        }
        NeonLinkPlan::Planned {
            spec,
            notes,
            stored,
        } => {
            let _ = writeln!(out, "{}\n", header(spec));
            let _ = writeln!(out, "{} changes:", spec.changes.len());
            for (index, change) in spec.changes.iter().enumerate() {
                let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(change));
            }
            for note in notes {
                let _ = writeln!(out, "\nnote: {note}");
            }
            let _ = write!(
                out,
                "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
                stored.id,
                PLAN_TTL_SECS / 60,
                stored.id
            );
        }
    }
    out
}

/// Text after a successful apply.
pub fn render_applied(applied: &NeonLinkApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    let held = match &applied.version {
        Some(version) => format!("version {version} of {}", applied.secret),
        None => format!("secret {}", applied.secret),
    };
    let _ = writeln!(
        out,
        "\nlinked: {held} holds the connection string of {} in {} (never printed); only {} \
         reads it.\nA deployed service picks it up in every instance that starts from now on, \
         without a deploy (instances already running keep the value they started with). The \
         first `zcd deploy` of the app runs it as {} with the env var from this secret.",
        applied.app,
        applied.project,
        app_runtime_account(&applied.project, &applied.app).email(),
        app_runtime_account(&applied.project, &applied.app).email()
    );
    if let Some(err) = &applied.plan_left {
        let _ = writeln!(
            out,
            "note: the used plan file could not be deleted ({err}); it cannot be applied again, \
             since the state it was made for has changed"
        );
    }
    out
}

/// `zcd neon link`: plans and prints. Read-only towards Neon and Google Cloud.
pub async fn link(
    ports: NeonLinkPorts<'_>,
    request: &NeonLinkRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, NeonLinkError> {
    let plan = plan_neon_link(ports, request, store, now).await?;
    Ok(render_plan(&plan))
}

/// The `neon-link` branch of `zcd apply <plan-id>`.
pub async fn apply(
    ports: NeonLinkPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, NeonLinkError> {
    let applied = apply_neon_link(ports, store, id, target, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use zcd_core::manifest::Manifest;
    use zcd_core::ports::{NeonBranch, NeonProject, Project, ProjectNumber, ProjectState};
    use zcd_core::reconcile::neon::database_secret;
    use zcd_testkit::{FakeIam, FakeNeon, FakeProjects, FakeSecrets, MemoryPlanStore, block_on};

    use super::*;

    const URI: &str = "postgresql://neondb_owner:npg_LEAKME0123@ep-fake.us-east-2.aws.neon.tech/neondb?sslmode=require";
    const KEY: &str = "napi_LEAKME_KEY_0123456789";

    fn project_id() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    struct World {
        projects: FakeProjects,
        secrets: FakeSecrets,
        iam: FakeIam,
        neon: FakeNeon,
        plans: MemoryPlanStore,
    }

    impl World {
        fn new() -> Self {
            let projects = FakeProjects::new().with_project(Project {
                id: project_id(),
                number: ProjectNumber(123_456_789_012),
                display_name: "zcd".into(),
                labels: [
                    ("zcd-host".to_owned(), "shared".to_owned()),
                    ("zcd-region".to_owned(), "us-central1".to_owned()),
                ]
                .into(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            });
            let neon = FakeNeon::new().with_project(
                NeonProject {
                    id: "quiet-river-12345678".into(),
                    name: "todo-db".into(),
                    region_id: "aws-us-east-2".into(),
                },
                vec![NeonBranch {
                    id: "br-main-1".into(),
                    name: "main".into(),
                    is_default: true,
                }],
            );
            neon.set_connection_uri("quiet-river-12345678", "br-main-1", SecretValue::new(URI));
            Self {
                projects,
                secrets: FakeSecrets::new(),
                iam: FakeIam::new(),
                neon,
                plans: MemoryPlanStore::new(),
            }
        }

        fn ports(&self) -> NeonLinkPorts<'_> {
            NeonLinkPorts {
                projects: &self.projects,
                secrets: &self.secrets,
                iam: &self.iam,
                neon: &self.neon,
                pause: &zcd_core::reconcile::NoPause,
            }
        }
    }

    fn request(recipe: &str) -> NeonLinkRequest {
        NeonLinkRequest {
            project: project_id(),
            manifest: Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\nproject = \
                 \"zcd-home-4f2a1c\"\n"
            ))
            .expect("manifest"),
            neon_project: "quiet-river-12345678".into(),
            branch: None,
        }
    }

    fn plan_id(text: &str) -> PlanId {
        let id = text
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        PlanId::parse(id).expect("plan id")
    }

    #[test]
    fn a_blank_env_key_counts_as_unset_for_login_as_for_every_lookup() {
        for blank in ["", "   ", "\t\n"] {
            assert!(env_key_to_store(Some(blank.into())).is_none(), "{blank:?}");
            assert!(
                NeonKey::from_env_value(Some(blank.into())).is_none(),
                "{blank:?}"
            );
        }
        assert!(env_key_to_store(None).is_none());
        let stored = env_key_to_store(Some(format!(" {KEY}\n")))
            .expect("set")
            .expect("valid");
        assert_eq!(stored.expose(), KEY.as_bytes(), "trimmed like a lookup");
        let refused = env_key_to_store(Some("napi\u{7}bell".into()))
            .expect("set")
            .expect_err("control character");
        assert!(refused.starts_with("NEON_API_KEY: "), "{refused}");
        assert!(refused.ends_with("nothing was stored"), "{refused}");
    }

    #[test]
    fn link_plans_applies_and_then_reports_0_changes_without_printing_the_string() {
        let world = World::new();
        let now = SystemTime::now();
        let text =
            block_on(link(world.ports(), &request("api-neon"), &world.plans, now)).expect("plan");
        assert!(
            text.starts_with("zcd neon link: app todo in zcd-home-4f2a1c, Neon project todo-db")
        );
        assert!(text.contains("5 changes:"), "{text}");
        assert!(
            text.contains("create the service account zcd-run-"),
            "the app's own runtime account: {text}"
        );
        assert!(
            text.contains("create secret zcd-todo-database-url"),
            "{text}"
        );
        assert!(!text.contains("LEAKME"), "{text}");
        assert!(
            world.secrets.calls().iter().all(|call| !matches!(
                call,
                zcd_testkit::SecretsCall::CreateSecret { .. }
                    | zcd_testkit::SecretsCall::AddVersion { .. }
            )),
            "planning writes nothing"
        );
        let id = plan_id(&text);
        let stored = world.plans.load(&id).expect("load").expect("stored");
        assert!(
            !String::from_utf8_lossy(&stored).contains("LEAKME"),
            "the plan file holds no connection string"
        );

        let applied =
            block_on(apply(world.ports(), &world.plans, &id, None, now)).expect("applied");
        assert!(
            applied.contains("linked: version 1 of zcd-todo-database-url"),
            "{applied}"
        );
        assert!(!applied.contains("LEAKME"), "{applied}");
        assert!(
            !applied.lines().any(|line| line.starts_with("next:")),
            "e2e/run.sh reruns the planning command after a `next:` line: {applied}"
        );
        let name = database_secret(&project_id(), "todo");
        assert_eq!(
            world
                .secrets
                .payload(&zcd_core::ports::SecretVersionName {
                    secret: name.clone(),
                    version: "1".into(),
                })
                .map(|value| value.expose().to_vec()),
            Some(URI.as_bytes().to_vec())
        );

        let again =
            block_on(link(world.ports(), &request("api-neon"), &world.plans, now)).expect("again");
        assert!(
            again.contains("\n0 changes: secret zcd-todo-database-url"),
            "{again}"
        );
        assert!(!again.contains("apply it with"), "{again}");
    }

    #[test]
    fn link_refuses_another_recipe_before_reading_anything() {
        let world = World::new();
        let err = block_on(link(
            world.ports(),
            &request("api-firestore"),
            &world.plans,
            SystemTime::now(),
        ))
        .expect_err("refused");
        assert!(err.to_string().contains("recipe = \"api-neon\""), "{err}");
        assert!(world.neon.calls().is_empty());
        assert!(world.secrets.calls().is_empty());
    }

    #[test]
    fn the_key_comes_from_the_environment_then_the_private_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("zcd").join(KEY_FILE);
        assert_eq!(resolve_key_from(None, Some(&path)), Ok(None));
        zcd_core::store::write_private_file(&path, format!("{KEY}\n").as_bytes()).expect("write");
        assert_eq!(
            resolve_key_from(None, Some(&path)),
            Ok(Some(NeonKey::new(KEY)))
        );
        assert_eq!(
            resolve_key_from(Some("napi_env".into()), Some(&path)),
            Ok(Some(NeonKey::new("napi_env")))
        );
        assert_eq!(
            resolve_key_from(Some("  ".into()), Some(&path)),
            Ok(Some(NeonKey::new(KEY))),
            "an empty variable counts as unset"
        );
        // Windows has no mode bits: the user profile keeps the file private.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            let err = resolve_key_from(None, Some(&path)).expect_err("readable by others");
            assert!(err.contains("chmod 600"), "{err}");
            assert!(!err.contains("LEAKME"), "{err}");
        }
        std::fs::write(&path, "two words\n").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let err = resolve_key_from(None, Some(&path)).expect_err("not a key");
        assert!(err.contains("zcd neon login"), "{err}");
    }

    #[test]
    fn the_key_file_lives_in_the_config_directory() {
        // An absolute path on this host (Windows needs a drive).
        let abs = |path: &str| {
            if cfg!(windows) {
                format!("C:{path}")
            } else {
                path.to_owned()
            }
        };
        let xdg = abs("/home/me/.cfg");
        let home = abs("/home/me");
        assert_eq!(
            key_file_path(Some(OsStr::new(&xdg)), Some(OsStr::new(&home))),
            Some(PathBuf::from(abs("/home/me/.cfg/zcd/neon-api-key")))
        );
        assert_eq!(
            key_file_path(Some(OsStr::new("relative")), Some(OsStr::new(&home))),
            Some(PathBuf::from(abs("/home/me/.config/zcd/neon-api-key")))
        );
        assert_eq!(key_file_path(None, Some(OsStr::new("rel"))), None);
        assert_eq!(key_file_path(None, None), None);
    }

    #[test]
    fn login_stores_a_key_only_after_neon_accepted_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config/zcd").join(KEY_FILE);
        let neon = FakeNeon::new().with_project(
            NeonProject {
                id: "p-1".into(),
                name: "one".into(),
                region_id: "aws-us-east-2".into(),
            },
            Vec::new(),
        );
        neon.fail_next(
            |_| true,
            PortError::Unauthenticated {
                message: "401".into(),
            },
        );
        let key = NeonKey::new(KEY);
        let err = block_on(login(&neon, &key, &path)).expect_err("rejected");
        assert!(err.contains("nothing was stored"), "{err}");
        assert!(!path.exists());
        let text = block_on(login(&neon, &key, &path)).expect("stored");
        assert!(text.contains("the key sees 1 Neon project;"), "{text}");
        assert!(!text.contains("LEAKME"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(read_key_file(&path), Ok(Some(key)));

        let out = logout(&path, true).expect("logout");
        assert!(out.contains("deleted the Neon API key"), "{out}");
        assert!(out.contains("NEON_API_KEY is still set"), "{out}");
        assert!(!path.exists());
        let out = logout(&path, false).expect("again");
        assert!(out.contains("nothing to delete"), "{out}");
    }

    /// A future the lookup must not await: Secret Manager is only asked when neither the
    /// environment nor the file has a key.
    async fn never() -> Result<Option<FoundNeonKey>, String> {
        panic!("Secret Manager was asked although a local key exists")
    }

    fn found(project: &str, key: &str) -> FoundNeonKey {
        FoundNeonKey {
            project: ProjectId::parse(project).expect("project"),
            key: SecretValue::new(key),
            others: vec![ProjectId::parse("zcd-b-222222").expect("project")],
        }
    }

    #[test]
    fn the_key_comes_from_the_environment_then_the_file_then_secret_manager() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("zcd").join(KEY_FILE);
        type Lookup = std::pin::Pin<Box<dyn Future<Output = Result<Option<FoundNeonKey>, String>>>>;
        let lookup = |env: Option<&str>, secret_manager: Lookup| {
            block_on(resolve_key_in_order(
                env.map(str::to_owned),
                Some(&path),
                secret_manager,
            ))
        };
        let env = lookup(Some("napi_env"), Box::pin(never())).expect("env");
        assert_eq!(env, Some((NeonKey::new("napi_env"), KeySource::Local)));
        zcd_core::store::write_private_file(&path, format!("{KEY}\n").as_bytes()).expect("write");
        let file = lookup(None, Box::pin(never())).expect("file");
        assert_eq!(file, Some((NeonKey::new(KEY), KeySource::Local)));

        // Neither: Secret Manager, of the project it was found in.
        std::fs::remove_file(&path).expect("rm");
        let stored = lookup(
            Some("  "),
            Box::pin(async { Ok(Some(found("zcd-home-4f2a1c", KEY))) }),
        )
        .expect("secret manager")
        .expect("a key");
        assert_eq!(stored.0, NeonKey::new(KEY));
        assert_eq!(
            stored.1,
            KeySource::SecretManager {
                project: project_id(),
                others: vec![ProjectId::parse("zcd-b-222222").expect("project")],
            }
        );
        assert_eq!(
            lookup(None, Box::pin(async { Ok(None) })).expect("none"),
            None
        );
        // A payload that is not a key is refused without showing it.
        let err = lookup(
            None,
            Box::pin(async { Ok(Some(found("zcd-home-4f2a1c", "two LEAKME words"))) }),
        )
        .expect_err("not a key");
        assert!(err.contains("zcd-neon-api-key in zcd-home-4f2a1c"), "{err}");
        assert!(!err.contains("LEAKME"), "{err}");
        // A key file that cannot be used stops the lookup: it is not skipped silently.
        std::fs::write(&path, "two words\n").expect("write");
        assert!(lookup(None, Box::pin(never())).is_err());
    }

    #[test]
    fn the_versions_note_says_how_many_free_versions_are_in_use() {
        let a = ProjectId::parse("zcd-a-111111").expect("project");
        let counted = Observed::Ok(vec![(project_id(), 0), (a.clone(), 3)]);
        assert_eq!(
            versions_note(&counted, Ok(0)),
            "Secret Manager: 3 of the 6 free active secret versions of the billing account are \
             in use in the zcd projects (zcd-a-111111: 3); secrets of other projects on the same \
             billing account count too. Storing the key adds one version, so 4 will be in use."
        );
        let full = Observed::Ok(vec![(a, 6)]);
        let note = versions_note(&full, Ok(1));
        assert!(
            note.contains(
                "adds one version and then destroys the 1 older version of zcd-neon-api-key, so 6 \
                 will be in use."
            ),
            "{note}"
        );
        assert!(!note.contains("more than the free ones"), "{note}");
        let note = versions_note(&full, Ok(0));
        assert!(
            note.ends_with(
                "so 7 will be in use. That is more than the free ones: each further one costs \
                 about 0.06 USD a month."
            ),
            "{note}"
        );
        let note = versions_note(&Observed::Denied("zcd projects: 403".into()), Ok(0));
        assert!(
            note.starts_with(
                "Secret Manager: cannot count the active secret versions (zcd projects: 403)"
            ),
            "{note}"
        );
    }

    /// stderr of the login: it checks, as each line is written, that no version was added yet.
    struct NoteBeforeWrite<'a> {
        secrets: &'a FakeSecrets,
        text: Vec<u8>,
    }

    impl io::Write for NoteBeforeWrite<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            assert!(
                !self.secrets.calls().iter().any(|call| matches!(
                    call,
                    zcd_testkit::SecretsCall::AddVersion { .. }
                        | zcd_testkit::SecretsCall::CreateSecret { .. }
                )),
                "the note comes before any write"
            );
            self.text.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn login_to_secret_manager_prints_the_count_first_and_stores_one_version() {
        // The project carries the label zcd-host: it is one of the zcd projects counted.
        let world = World::new();
        let key = NeonKey::new(KEY);
        let mut note = NoteBeforeWrite {
            secrets: &world.secrets,
            text: Vec::new(),
        };
        let out = block_on(login_to_secret_manager(
            &world.neon,
            &world.projects,
            &world.secrets,
            &project_id(),
            &key,
            Some("the key file /home/me/.config/zcd/neon-api-key".into()),
            &mut note,
        ))
        .expect("stored");
        let note = String::from_utf8(note.text).expect("utf8");
        assert!(
            note.starts_with("Secret Manager: 0 of the 6 free active secret versions"),
            "{note}"
        );
        assert!(
            out.starts_with(
                "zcd neon login: the key sees 1 Neon project; stored as version 1 of the secret \
                 zcd-neon-api-key in zcd-home-4f2a1c (new secret)."
            ),
            "{out}"
        );
        assert!(
            out.contains("note: the key file /home/me/.config/zcd/neon-api-key is used before"),
            "{out}"
        );
        assert!(
            !out.contains("LEAKME") && !note.contains("LEAKME"),
            "{out}{note}"
        );
        let name = zcd_core::reconcile::neon_key::neon_key_secret(&project_id());
        assert_eq!(
            world
                .secrets
                .payload(&zcd_core::ports::SecretVersionName {
                    secret: name.clone(),
                    version: "1".into(),
                })
                .map(|value| value.expose().to_vec()),
            Some(KEY.as_bytes().to_vec())
        );
        assert!(
            world
                .secrets
                .policy(&name)
                .expect("policy")
                .bindings
                .is_empty()
        );

        // Neon refuses the key: nothing is counted or stored.
        world.neon.fail_next(
            |_| true,
            PortError::Unauthenticated {
                message: "401".into(),
            },
        );
        world.secrets.clear_calls();
        let err = block_on(login_to_secret_manager(
            &world.neon,
            &world.projects,
            &world.secrets,
            &project_id(),
            &key,
            None,
            &mut Vec::new(),
        ))
        .expect_err("rejected");
        assert!(err.contains("nothing was stored"), "{err}");
        assert!(
            world.secrets.calls().is_empty(),
            "{:?}",
            world.secrets.calls()
        );
    }

    #[test]
    fn typed_keys_are_trimmed_and_checked_without_echo() {
        assert_eq!(
            check_key_text(format!("  {KEY}\n").as_bytes()).map(|v| v.expose().to_vec()),
            Ok(KEY.as_bytes().to_vec())
        );
        for bad in [
            &b""[..],
            b"  \n",
            b"two LEAKME words",
            b"\xff\xfe",
            &[b'a'; 513],
        ] {
            let err = check_key_text(bad).expect_err("refused");
            assert!(!err.contains("LEAKME") && !err.contains("aaaa"), "{err}");
        }
    }

    #[test]
    fn listings_look_in_secret_manager_quietly_and_say_where_a_key_came_from() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("zcd").join(KEY_FILE);
        type Lookup = std::pin::Pin<
            Box<dyn Future<Output = Option<Result<Option<FoundNeonKey>, NeonKeyError>>>>,
        >;
        let own = project_id();
        let lookup = |secret_manager: Lookup| {
            block_on(listing_key_from(
                None,
                Some(&path),
                Some(&own),
                secret_manager,
            ))
        };
        let not_searched = |project: Option<&str>, reason: &str| -> Lookup {
            let err = NeonKeyError::NotSearched {
                project: project.map(|id| ProjectId::parse(id).expect("project")),
                reason: reason.to_owned(),
            };
            Box::pin(async move { Some(Err(err)) })
        };
        // Nobody keeps a key there, or only another project's metadata could not be read: no
        // key and no note.
        assert_eq!(
            lookup(Box::pin(async { Some(Ok(None)) })),
            (None, Vec::new())
        );
        assert_eq!(
            lookup(not_searched(
                Some("zcd-a-111111"),
                "Secret Manager of zcd-a-111111: 403"
            )),
            (None, Vec::new())
        );
        // The search failed, the command's own project could not be read, or no answer in
        // time: one line that says so.
        let failures: [(Lookup, &str); 3] = [
            (
                not_searched(None, "cannot list the zcd projects: 503"),
                "cannot list the zcd projects: 503",
            ),
            (
                not_searched(
                    Some("zcd-home-4f2a1c"),
                    "Secret Manager of zcd-home-4f2a1c: 403",
                ),
                "Secret Manager of zcd-home-4f2a1c: 403",
            ),
            (Box::pin(async { None }), "no answer within 5 s"),
        ];
        for (secret_manager, reason) in failures {
            assert_eq!(
                lookup(secret_manager),
                (
                    None,
                    vec![format!(
                        "Neon is not listed: Secret Manager was not fully searched for the Neon \
                         API key ({reason}); only Neon is missing, the next run searches again"
                    )]
                )
            );
        }
        // Found: the note names the project.
        let (key, notes) = lookup(Box::pin(async {
            Some(Ok(Some(found("zcd-home-4f2a1c", KEY))))
        }));
        assert_eq!(key, Some(NeonKey::new(KEY)));
        assert_eq!(
            notes,
            [
                "the Neon API key comes from the secret zcd-neon-api-key in zcd-home-4f2a1c",
                "the secret zcd-neon-api-key holds a Neon API key in zcd-b-222222 too; zcd uses \
                 the one in zcd-home-4f2a1c",
            ]
        );
        // Found, but its payload cannot be read: a note, and no Neon.
        let (key, notes) = lookup(Box::pin(async {
            Some(Err(NeonKeyError::Port(PortError::PermissionDenied {
                message: "secretmanager.versions.access".into(),
            })))
        }));
        assert_eq!(key, None);
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].contains("secretmanager.versions.access")
                && notes[0].ends_with("Neon is not listed"),
            "{notes:?}"
        );
        // A local key wins and Secret Manager is not asked.
        zcd_core::store::write_private_file(&path, format!("{KEY}\n").as_bytes()).expect("write");
        let (key, notes) = lookup(Box::pin(async {
            panic!("Secret Manager was asked although a local key exists")
        }));
        assert_eq!((key, notes), (Some(NeonKey::new(KEY)), Vec::new()));
    }

    fn login_args(project: &str) -> LoginArgs {
        LoginArgs {
            store: KeyStore::SecretManager,
            project: Some(ProjectId::parse(project).expect("project")),
            dir: PathBuf::from("."),
        }
    }

    #[test]
    fn the_key_goes_only_into_a_zcd_project() {
        let projects = World::new().projects.with_project(Project {
            id: ProjectId::parse("someones-app-123456").expect("project"),
            number: ProjectNumber(9),
            display_name: "not zcd".into(),
            labels: Default::default(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        });
        assert_eq!(
            block_on(checked_login_project(
                &projects,
                &login_args("zcd-home-4f2a1c")
            )),
            Ok(project_id())
        );
        for (project, why) in [
            ("someones-app-123456", "is not a zcd project"),
            ("zcd-missing-000000", "does not exist"),
        ] {
            let err = block_on(checked_login_project(&projects, &login_args(project)))
                .expect_err(project);
            assert!(
                err.contains(why) && err.ends_with("nothing was stored"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_stored_key_whose_older_versions_stay_is_reported_as_stored() {
        let world = World::new();
        let key = NeonKey::new(KEY);
        let store = |note: &mut Vec<u8>| {
            block_on(login_to_secret_manager(
                &world.neon,
                &world.projects,
                &world.secrets,
                &project_id(),
                &key,
                None,
                note,
            ))
        };
        store(&mut Vec::new()).expect("first");
        world.secrets.fail_next(
            |call| matches!(call, zcd_testkit::SecretsCall::DestroyVersion(_)),
            PortError::Unavailable {
                message: "503 backend error".into(),
            },
        );
        let err = store(&mut Vec::new()).expect_err("older version kept");
        assert!(
            err.starts_with(
                "zcd neon login: stored the key as version 2 of the secret zcd-neon-api-key"
            ),
            "{err}"
        );
        assert!(!err.contains("nothing was stored"), "{err}");
        assert!(!err.contains("LEAKME"), "{err}");
    }
}
