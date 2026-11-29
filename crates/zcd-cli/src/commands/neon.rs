//! `zcd neon login|logout|link` and the `neon-link` branch of `zcd apply`.
//!
//! * `zcd neon login` reads a Neon API key from `NEON_API_KEY` or, when that is unset and stdin
//!   is a terminal, from a hidden prompt; checks it with Neon (it must list projects) and keeps it
//!   in the user's config directory ([`key_file_path`]): directory 0700, file 0600, written
//!   atomically. It never prints the key. Piped input is refused on purpose: the key comes from
//!   the person's own terminal or environment, never through a chat.
//! * `zcd neon logout` deletes that file.
//! * Every command that talks to Neon (`zcd ls`, `zcd dashboard`, `zcd neon link`, `zcd apply`
//!   of a link plan) takes the key from `NEON_API_KEY` first, then from that file
//!   ([`resolve_key`]).
//! * `zcd neon link <neon-project-id> [--branch <branch>]` reads zcd.toml (recipe `api-neon`)
//!   and prints a plan for the database secret (`zcd_core::reconcile::neon`), or "0 changes";
//!   `zcd apply <plan-id>` executes it. The connection string is never printed.
//!
//! Keeping the key in a local file is a temporary choice of this version: a later version keeps
//! it in Secret Manager instead, like the GitHub token of scheduled rebuilds.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::{Args, Subcommand};
use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{NeonApi, PortError, ProjectId, SecretValue};
use zcd_core::reconcile::neon::{
    NeonLinkApplied, NeonLinkError, NeonLinkPlan, NeonLinkPorts, NeonLinkRequest, NeonLinkSpec,
    app_runtime_account, apply_neon_link, plan_neon_link,
};
use zcd_ext::neon::KEY_ENV;
use zcd_ext::{NeonKey, NeonRest};
use zcd_gcp::{IamRest, NetworkPolicy, ProjectsRest, QuotaProject, SecretsRest};

use crate::commands::ci::read_hidden_with;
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
    /// `zcd neon logout` deletes it.
    Login,
    /// Delete the Neon API key that `zcd neon login` stored (NEON_API_KEY is not touched).
    Logout,
    /// Plan the Secret Manager secret with the connection string of a Neon branch for the
    /// api-neon app of zcd.toml.
    ///
    /// Only reads Neon and Google Cloud. Prints the plan and its id, or "0 changes"; `zcd apply
    /// <id>` executes it. The connection string is never printed.
    Link(LinkArgs),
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
        std::env::var_os("HOME").as_deref(),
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

/// The stored key, `None` when there is no file. A file other users can read is refused (it
/// holds a credential): fix its mode or log in again.
pub fn read_key_file(path: &Path) -> Result<Option<NeonKey>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt;
    let cannot = |err: io::Error| format!("cannot read {}: {err}", path.display());
    // One open: the mode checked is the mode of the file that is read.
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(cannot(err)),
    };
    let mode = file.metadata().map_err(cannot)?.permissions().mode();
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

/// [`resolve_key_from`] with this process's environment.
pub fn resolve_key() -> Result<Option<NeonKey>, String> {
    resolve_key_from(std::env::var(KEY_ENV).ok(), key_file().as_deref())
}

/// The key for reads that work without Neon (`zcd ls`, `zcd dashboard`): a stored key that cannot
/// be used is a note on stderr, and Neon is then not listed.
pub fn listing_key() -> Option<NeonKey> {
    match resolve_key() {
        Ok(key) => key,
        Err(err) => {
            eprintln!("zcd: {err}; Neon is not listed");
            None
        }
    }
}

// ---------------------------------------------------------------------------------------------
// login, logout
// ---------------------------------------------------------------------------------------------

/// Checks `key` with Neon (it must list projects), then stores it at `path`. Nothing is stored
/// when Neon refuses it.
pub async fn login(neon: &dyn NeonApi, key: &NeonKey, path: &Path) -> Result<String, String> {
    let projects = match neon.list_projects().await {
        Ok(projects) => projects,
        Err(PortError::Unauthenticated { .. }) => {
            return Err(
                "Neon rejected the key (wrong, expired or revoked); nothing was stored".to_owned(),
            );
        }
        Err(PortError::PermissionDenied { .. }) => {
            return Err(
                "Neon refused to list projects with this key (403): use a personal API key of \
                 your account; nothing was stored"
                    .to_owned(),
            );
        }
        Err(err) => {
            return Err(format!(
                "cannot check the key with Neon: {err}; nothing was stored"
            ));
        }
    };
    let mut bytes = format!("{}\n", key.expose()).into_bytes();
    let written = zcd_core::store::write_private_file(path, &bytes);
    bytes.fill(0);
    written.map_err(|err| format!("cannot store the key in {}: {err}", path.display()))?;
    let count = projects.len();
    Ok(format!(
        "zcd neon login: the key sees {count} Neon project{}; stored in {} (only you can read \
         it).\nzcd ls, zcd dashboard and zcd neon link use it when NEON_API_KEY is not set; `zcd \
         neon logout` deletes it. This version keeps the key in a local file; a later one keeps \
         it in Secret Manager.\n",
        if count == 1 { "" } else { "s" },
        path.display()
    ))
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
    out.push_str(
        "The key itself stays valid at Neon: revoke it in the Neon console (Account settings, \
         API keys) if nothing else uses it.\n",
    );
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
    let value = read_hidden_with(stdin.as_fd(), &mut stdin.lock(), check_key_text);
    // Echo is off, so Enter showed no new line.
    eprintln!();
    key_of(&value?)
}

fn no_key_file() -> String {
    "cannot find a config directory: set HOME or an absolute XDG_CONFIG_HOME".to_owned()
}

/// `zcd neon login`.
pub async fn run_login(network: NetworkPolicy) -> Result<String, String> {
    let path = key_file().ok_or_else(no_key_file)?;
    let key = key_to_store()?;
    let neon = NeonRest::production(key.clone(), network).map_err(|err| err.to_string())?;
    login(&neon, &key, &path).await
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

/// Real adapters: Google with the zcd project as quota project, Neon with the resolved key.
pub fn link_apis(network: NetworkPolicy, project: &ProjectId) -> Result<LinkApis, String> {
    let key = resolve_key()?.ok_or(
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
        use std::os::unix::fs::PermissionsExt;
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
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = resolve_key_from(None, Some(&path)).expect_err("readable by others");
        assert!(err.contains("chmod 600"), "{err}");
        assert!(!err.contains("LEAKME"), "{err}");
        std::fs::write(&path, "two words\n").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let err = resolve_key_from(None, Some(&path)).expect_err("not a key");
        assert!(err.contains("zcd neon login"), "{err}");
    }

    #[test]
    fn the_key_file_lives_in_the_config_directory() {
        let xdg = OsStr::new("/home/me/.cfg");
        let home = OsStr::new("/home/me");
        assert_eq!(
            key_file_path(Some(xdg), Some(home)),
            Some(PathBuf::from("/home/me/.cfg/zcd/neon-api-key"))
        );
        assert_eq!(
            key_file_path(Some(OsStr::new("relative")), Some(home)),
            Some(PathBuf::from("/home/me/.config/zcd/neon-api-key"))
        );
        assert_eq!(key_file_path(None, Some(OsStr::new("rel"))), None);
        assert_eq!(key_file_path(None, None), None);
    }

    #[test]
    fn login_stores_a_key_only_after_neon_accepted_it() {
        use std::os::unix::fs::PermissionsExt;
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
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(read_key_file(&path), Ok(Some(key)));

        let out = logout(&path, true).expect("logout");
        assert!(out.contains("deleted the Neon API key"), "{out}");
        assert!(out.contains("NEON_API_KEY is still set"), "{out}");
        assert!(!path.exists());
        let out = logout(&path, false).expect("again");
        assert!(out.contains("nothing to delete"), "{out}");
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
}
