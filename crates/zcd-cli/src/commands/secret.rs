//! `zcd secret set|ls|rm` and the `secret-rm` branch of `zcd apply`
//! ([`zcd_core::reconcile::app_secrets`]).
//!
//! * `zcd secret set <app> <NAME>` checks the name, the project, the app's account and the free
//!   secret versions first, then reads the value: from a hidden prompt when stdin is a terminal,
//!   else all of stdin (`zcd secret set app NAME < file`). Never from an argument, an environment
//!   variable or zcd.toml, and the value is never printed. It runs at once, without a plan: a
//!   plan file would have to hold the value.
//! * `zcd secret ls <app>` lists names, versions and what the live service uses; never values.
//! * `zcd secret rm <app> <NAME>` only prints a plan; `zcd apply <id>` deletes the secret, or in
//!   bundle mode removes the key from the bundle.
//! * `zcd secret snippet <language>` prints the loader of bundle mode for an app in that language.
//!
//! The mode (`separate` or `bundle`) comes from `[secrets].mode` of the app's zcd.toml, or from
//! `--mode` (needed without that zcd.toml; it must agree with zcd.toml when both are there).

use std::fmt::Write as _;
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand, ValueEnum};
use zcd_core::manifest::{Manifest, SecretsMode};
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{ProjectId, SecretValue};
use zcd_core::reconcile::app_secrets::{
    AppSecretPorts, BUNDLE_ENV, MAX_SECRET_BYTES, SecretError, SecretList, SecretListing,
    SecretRmApplied, SecretRmPlan, SecretTarget, SetCheck, SetDone, apply_secret_rm, check_set,
    check_value, list_app_secrets, plan_secret_rm, store_secret_value,
};
use zcd_core::reconcile::neon::app_runtime_account;
use zcd_gcp::{IamRest, NetworkPolicy, ProjectsRest, QuotaProject, RunRest, SecretsRest};

use crate::commands::ci::read_hidden_with;
use crate::commands::init::bootstrap_client;
use crate::commands::route::{load_manifest, project_of};

/// `zcd secret` subcommands.
#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Store the value of an app secret in Secret Manager (with the plugin, Claude Code asks
    /// first; run it yourself, never paste a value into a chat).
    ///
    /// Reads the value from a hidden prompt in your terminal, or from stdin when it is not a
    /// terminal (`zcd secret set <app> <NAME> < file`, for values longer than one line). Only
    /// the app's own runtime account may read it. `zcd deploy` attaches it as the env var NAME
    /// once NAME is in [secrets] of zcd.toml. A new secret beyond the 6 free active versions of
    /// the billing account needs --accept-cost.
    Set(SetArgs),
    /// List the app secrets of an app: names, versions, what the live service uses. Never values.
    Ls(LsArgs),
    /// Plan to delete an app secret with all its versions, or in bundle mode to remove its key
    /// from the bundle; `zcd apply <id>` runs it.
    ///
    /// A separate secret is refused while the live service uses it: remove the name from
    /// [secrets] and deploy first.
    Rm(RmArgs),
    /// Print the loader of bundle mode for your app's language: a few lines with no dependency
    /// that turn ZCD_SECRETS into environment variables (or a map) at startup.
    Snippet(SnippetArgs),
}

/// `--mode`: where an app secret is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// One Secret Manager secret per name.
    Separate,
    /// All values of the app in one secret, passed as ZCD_SECRETS.
    Bundle,
}

impl From<ModeArg> for SecretsMode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Separate => SecretsMode::Separate,
            ModeArg::Bundle => SecretsMode::Bundle,
        }
    }
}

/// A language with a loader template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Language {
    Python,
    /// JavaScript on Node.js (CommonJS).
    Node,
    /// TypeScript on Node.js.
    Typescript,
    Go,
    Rust,
    Ruby,
    Php,
    Java,
}

impl Language {
    /// The template and the file name to save it as.
    pub fn template(self) -> (&'static str, &'static str) {
        match self {
            Self::Python => (
                "zcd_secrets.py",
                include_str!("../../../../templates/secrets/zcd_secrets.py"),
            ),
            Self::Node => (
                "zcd-secrets.js",
                include_str!("../../../../templates/secrets/zcd-secrets.js"),
            ),
            Self::Typescript => (
                "zcd-secrets.ts",
                include_str!("../../../../templates/secrets/zcd-secrets.ts"),
            ),
            Self::Go => (
                "zcd_secrets.go",
                include_str!("../../../../templates/secrets/zcd_secrets.go"),
            ),
            Self::Rust => (
                "zcd_secrets.rs",
                include_str!("../../../../templates/secrets/zcd_secrets.rs"),
            ),
            Self::Ruby => (
                "zcd_secrets.rb",
                include_str!("../../../../templates/secrets/zcd_secrets.rb"),
            ),
            Self::Php => (
                "zcd_secrets.php",
                include_str!("../../../../templates/secrets/zcd_secrets.php"),
            ),
            Self::Java => (
                "ZcdSecrets.java",
                include_str!("../../../../templates/secrets/ZcdSecrets.java"),
            ),
        }
    }
}

/// `zcd secret snippet` arguments.
#[derive(Debug, Args)]
pub struct SnippetArgs {
    /// The language of the app.
    #[arg(value_enum)]
    pub language: Language,
}

/// `zcd secret set` arguments.
#[derive(Debug, Args)]
pub struct SetArgs {
    /// The app (its name in zcd.toml).
    pub app: String,
    /// The environment variable name, e.g. API_KEY.
    pub name: String,
    /// Store a new secret even when it goes beyond the free active versions of the billing
    /// account (about 0.06 USD a month each), or when zcd cannot count them.
    #[arg(long)]
    pub accept_cost: bool,
    /// `separate` or `bundle` (default: `[secrets].mode` of zcd.toml, else separate).
    #[arg(long, value_enum)]
    pub mode: Option<ModeArg>,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

/// `zcd secret ls` arguments.
#[derive(Debug, Args)]
pub struct LsArgs {
    /// The app (its name in zcd.toml).
    pub app: String,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

/// `zcd secret rm` arguments.
#[derive(Debug, Args)]
pub struct RmArgs {
    /// The app (its name in zcd.toml).
    pub app: String,
    /// The environment variable name.
    pub name: String,
    /// `separate` or `bundle` (default: `[secrets].mode` of zcd.toml, else separate).
    #[arg(long, value_enum)]
    pub mode: Option<ModeArg>,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Repository with zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
}

// ---------------------------------------------------------------------------------------------
// Target and adapters
// ---------------------------------------------------------------------------------------------

/// The target of a `zcd secret` command: zcd.toml in `dir` is used when it describes `app` (a
/// missing zcd.toml is fine, one that does not parse is an error); the project is `--project`,
/// else `project` of that zcd.toml.
pub fn target(
    app: &str,
    name: &str,
    project: Option<ProjectId>,
    dir: &Path,
    mode: Option<ModeArg>,
) -> Result<SecretTarget, String> {
    let path = dir.join("zcd.toml");
    let manifest = if path.exists() {
        let manifest: Manifest = load_manifest(&path)?;
        (manifest.name == app).then_some(manifest)
    } else {
        None
    };
    let project = project_of(project, manifest.as_ref()).map_err(|err| {
        if manifest.is_none() {
            format!("{err} (zcd.toml here is not the one of {app})")
        } else {
            err
        }
    })?;
    let listed = manifest.as_ref().map(|manifest| manifest.secrets.mode);
    let mode = match (mode.map(SecretsMode::from), listed) {
        (Some(asked), Some(listed)) if asked != listed => {
            return Err(format!(
                "--mode {asked} disagrees with mode = \"{listed}\" in [secrets] of zcd.toml; \
                 switching modes is not automatic: set each value again in the new mode, change \
                 zcd.toml, run `zcd deploy`, then `zcd secret rm <app> <NAME> --mode {listed}` \
                 for each old one (pass --dir to a directory without zcd.toml to do that)"
            ));
        }
        (Some(asked), _) => asked,
        (None, Some(listed)) => listed,
        (None, None) => SecretsMode::Separate,
    };
    Ok(SecretTarget {
        project,
        app: app.to_owned(),
        name: name.to_owned(),
        manifest,
        mode,
    })
}

/// Every adapter `zcd secret` needs, owned.
pub struct SecretApis {
    projects: ProjectsRest,
    secrets: SecretsRest,
    iam: IamRest,
    run: RunRest,
}

impl SecretApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> AppSecretPorts<'_> {
        AppSecretPorts {
            projects: &self.projects,
            secrets: &self.secrets,
            iam: &self.iam,
            run: &self.run,
            pause: &crate::pause::TokioPause,
        }
    }
}

/// Real adapters with the zcd project as quota project.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<SecretApis, String> {
    let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
    client.set_quota_project(QuotaProject::Project(project.clone()));
    Ok(SecretApis {
        projects: ProjectsRest::new(client.clone()),
        secrets: SecretsRest::new(client.clone()),
        iam: IamRest::new(client.clone()),
        run: RunRest::new(client),
    })
}

// ---------------------------------------------------------------------------------------------
// The value
// ---------------------------------------------------------------------------------------------

/// The value from `input` when it is not a terminal: all of it, at most [`MAX_SECRET_BYTES`],
/// without one trailing line break (`\n` or `\r\n`, as `echo` and editors add). The bytes read
/// are zeroed when refused; the message never holds them.
pub fn value_from_reader(input: &mut dyn io::Read) -> Result<SecretValue, String> {
    // Sized up front: a growing buffer would leave copies of the value behind when it moves.
    let mut bytes = Vec::with_capacity(MAX_SECRET_BYTES + 3);
    let read = input
        .take(MAX_SECRET_BYTES as u64 + 3)
        .read_to_end(&mut bytes);
    if let Err(err) = read {
        bytes.fill(0);
        return Err(format!("cannot read the value from stdin: {err}"));
    }
    if bytes.is_empty() {
        return Err(
            "stdin is not a terminal and gave no value. Run the command yourself in a terminal \
             of your own (the value is asked for there, hidden), or pipe it in from a password \
             manager or a file (`< file`); never type it into a chat"
                .to_owned(),
        );
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    let value = SecretValue::new(bytes.clone());
    bytes.fill(0);
    check_value(&value)?;
    Ok(value)
}

/// One typed line, kept as typed (the hidden prompt's check).
fn typed(bytes: &[u8]) -> Result<SecretValue, String> {
    Ok(SecretValue::new(bytes.to_vec()))
}

/// The value: a hidden prompt when stdin is a terminal (one line, at most 4 KiB), else all of
/// stdin ([`value_from_reader`]).
fn read_value(app: &str, name: &str) -> Result<SecretValue, String> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        // Says why the command waits, should stdin never end.
        eprintln!(
            "zcd secret set: stdin is not a terminal, reading the value of {name} from it until \
             it ends (Ctrl-D, or Ctrl-C to stop)"
        );
        return value_from_reader(&mut stdin.lock());
    }
    eprint!(
        "Type or paste the value of {name} for {app} and press Enter (nothing is shown while you \
         type; for a value longer than one line, run `zcd secret set {app} {name} < file`): "
    );
    // A prompt that does not show is no reason to stop.
    let _ = io::stderr().flush();
    let value = read_hidden_with(stdin.as_fd(), &mut stdin.lock(), typed);
    // Echo is off, so Enter showed no new line.
    eprintln!();
    let value = value?;
    check_value(&value)?;
    Ok(value)
}

// ---------------------------------------------------------------------------------------------
// Texts
// ---------------------------------------------------------------------------------------------

/// What `zcd secret set` will do, printed before the value is asked for. Never holds a value.
pub fn render_check(target: &SecretTarget, check: &SetCheck) -> String {
    let mut out = format!(
        "zcd secret set: {} of app {} in {} (secret {})\n",
        target.name, target.app, target.project, check.secret.secret
    );
    for (index, step) in check.steps(&target.project, &target.app).iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {step}", index + 1);
    }
    let _ = writeln!(out, "{}", check.cost_note());
    out
}

/// The text after a stored value. Never holds the value.
pub fn render_done(target: &SecretTarget, done: &SetDone, check: &SetCheck) -> String {
    let account_created = !check.account_exists;
    let account = app_runtime_account(&target.project, &target.app).email();
    let mut out = String::new();
    for (index, line) in done.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    match target.mode {
        SecretsMode::Separate => {
            let _ = writeln!(
                out,
                "\nstored: version {} of secret {} in {} (the value is never printed); only \
                 {account} reads it.",
                done.version, done.secret.secret, target.project
            );
        }
        SecretsMode::Bundle => {
            let _ = writeln!(
                out,
                "\nstored: {} in version {} of the bundle secret {} in {} (keys: {}; values are \
                 never printed); only {account} reads it.",
                target.name,
                done.version,
                done.secret.secret,
                target.project,
                done.keys.join(", ")
            );
        }
    }
    match (&done.service, done.kept_for_live.as_slice()) {
        (Some(service), [_, ..]) => {
            let kept = done.kept_for_live.join(", ");
            let _ = writeln!(
                out,
                "Service {service} keeps reading version(s) {kept} until you run `zcd deploy` in \
                 a terminal: that deploy attaches version {} and destroys version(s) {kept}. A \
                 CI deploy keeps the version the service uses (CI cannot read Secret Manager).",
                done.version
            );
        }
        (Some(service), []) => {
            let _ = writeln!(
                out,
                "Service {service} does not use {} yet: run `zcd deploy` in a terminal once {} is \
                 in [secrets] of zcd.toml; it attaches version {}.",
                target.name, target.name, done.version
            );
        }
        (None, _) => {
            let _ = writeln!(
                out,
                "The app has no service yet: its first `zcd deploy` attaches version {} once {} \
                 is in [secrets] of zcd.toml.",
                done.version, target.name
            );
        }
    }
    if target.listed(&target.name) == Some(false) {
        let _ = writeln!(
            out,
            "note: zcd.toml does not list {} yet: add it to [secrets] names = [...].",
            target.name
        );
    }
    if target.mode == SecretsMode::Bundle {
        let _ = writeln!(
            out,
            "Bundle mode: the service gets every value in one environment variable, {BUNDLE_ENV} \
             (a JSON object), and your app must load it. Load it first thing at startup, before \
             anything reads its configuration. A new value reaches the service only with the next \
             `zcd deploy` (the version is pinned). The whole JSON must stay below 32 KiB, and every \
             value in the bundle is readable by the app's one account: there is no access control \
             per value."
        );
        if done.new_bundle {
            let _ = writeln!(
                out,
                "This is the app's first bundle: add a loader to the app before its next deploy. \
                 `zcd secret snippet <language>` prints one for python, node, typescript, go, \
                 rust, ruby, php or java (a few lines, no dependency)."
            );
        }
    }
    if let Some(other) = &check.other_mode {
        let _ = writeln!(
            out,
            "note: {} is still kept in {other} (the other mode). Once `zcd deploy` runs in this \
             mode, delete it there: `zcd secret rm {} {} --mode {}` (run it from a directory \
             without zcd.toml, or with --dir).",
            target.name,
            target.app,
            target.name,
            match target.mode {
                SecretsMode::Separate => "bundle",
                SecretsMode::Bundle => "separate",
            }
        );
    }
    if account_created {
        let _ = writeln!(
            out,
            "note: the app now has its own runtime account {account}; its next deploy runs as it. \
             If the app deploys from GitHub Actions, run `zcd ci` again so its CI may deploy as \
             that account."
        );
    }
    out
}

fn time_text(time: Option<SystemTime>) -> String {
    let Some(seconds) = time
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
    else {
        return "-".to_owned();
    };
    let days = seconds / 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let rest = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The text of `zcd secret ls`. Never holds a value.
pub fn render_list(target: &SecretTarget, list: &SecretList) -> String {
    let mut out = format!(
        "zcd secret ls: app {} in {}{}\n",
        target.app,
        target.project,
        match &list.service {
            Some(service) => format!(", service {service}"),
            None => ", no service yet".to_owned(),
        }
    );
    if list.secrets.is_empty() && list.bundle.is_none() {
        let _ = writeln!(out, "no app secrets");
    }
    // A secret of the mode zcd.toml does not use is left over from before a switch of modes.
    let configured = target
        .manifest
        .as_ref()
        .filter(|manifest| {
            manifest
                .project
                .as_deref()
                .is_none_or(|project| project == target.project.as_str())
        })
        .map(|manifest| manifest.secrets.mode);
    let leftover = |used: String, attached: bool, mode: &str, name: &str, each: &str| {
        format!(
            "{used}, left over from {mode} mode: {}delete with `zcd secret rm {} {name} --mode \
             {mode} --project {}`{each} (from a directory without zcd.toml, or with --dir)",
            if attached {
                "once `zcd deploy` runs in the mode of zcd.toml, "
            } else {
                ""
            },
            target.app,
            target.project.as_str()
        )
    };
    if let Some(bundle) = &list.bundle {
        let newest = match &bundle.newest {
            Some((version, state, created)) => format!(
                "newest version {version} ({}, {})",
                SecretListing::state_text(*state),
                time_text(*created)
            ),
            None => "no version".to_owned(),
        };
        let keys = match &bundle.keys {
            Some(keys) if keys.is_empty() => "no keys".to_owned(),
            Some(keys) => format!("keys {}", keys.join(", ")),
            None => "keys not recorded (changed outside zcd)".to_owned(),
        };
        let mut used = match &bundle.attached {
            Some(version) => format!("service uses version {version} as {BUNDLE_ENV}"),
            None => "not used by the service".to_owned(),
        };
        if configured == Some(SecretsMode::Separate) {
            used = leftover(
                used,
                bundle.attached.is_some(),
                "bundle",
                "<KEY>",
                " for each key, the last one deletes the bundle",
            );
        }
        let _ = writeln!(
            out,
            "  bundle {}: {keys}, {newest}, {} active, {used}",
            bundle.secret, bundle.active
        );
    }
    for SecretListing {
        name,
        secret,
        newest,
        active,
        attached,
        listed,
    } in &list.secrets
    {
        let newest = match newest {
            Some((version, state, created)) => format!(
                "newest version {version} ({}, {})",
                SecretListing::state_text(*state),
                time_text(*created)
            ),
            None => "no version".to_owned(),
        };
        let mut used = match attached {
            Some(version) => format!("service uses version {version}"),
            None => "not used by the service".to_owned(),
        };
        let mut listed = match listed {
            Some(true) => ", in [secrets]",
            Some(false) => ", not in [secrets]",
            None => "",
        };
        // In bundle mode a name of [secrets] is served from the bundle, not from this secret.
        if configured == Some(SecretsMode::Bundle) {
            used = leftover(used, attached.is_some(), "separate", name, "");
            listed = "";
        }
        let _ = writeln!(
            out,
            "  {name}: {secret}, {newest}, {active} active, {used}{listed}"
        );
    }
    for name in &list.missing {
        let _ = writeln!(
            out,
            "  {name}: listed in [secrets] but not stored{}: run `zcd secret set {} {name}` \
             yourself in your terminal",
            if target.mode == SecretsMode::Bundle {
                " in the bundle"
            } else {
                ""
            },
            target.app
        );
    }
    out
}

/// The text of a `zcd secret rm` plan.
pub fn render_rm_plan(plan: &SecretRmPlan) -> String {
    let mut out = format!(
        "zcd secret rm: {} of app {} in {}\n\n1 change:\n   1. {}\n",
        plan.spec.name,
        plan.spec.app,
        plan.spec.project,
        plan.spec.step()
    );
    for note in &plan.notes {
        let _ = writeln!(out, "\nnote: {note}");
    }
    let _ = write!(
        out,
        "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
        plan.stored.id,
        PLAN_TTL_SECS / 60,
        plan.stored.id
    );
    out
}

/// Text after `zcd apply` of a `secret-rm` plan.
pub fn render_rm_applied(applied: &SecretRmApplied) -> String {
    let mut out = match &applied.version {
        Some(version) => format!(
            "   1. done: {}\n\nremoved: {} from the bundle {} of app {} in {} (now version \
             {version}); the service keeps the version it uses until the next `zcd deploy`.\n",
            applied.spec.step(),
            applied.spec.name,
            applied.spec.secret,
            applied.spec.app,
            applied.spec.project
        ),
        None => format!(
            "   1. done: {}\n\ndeleted: secret {} of app {} in {}.\n",
            applied.spec.step(),
            applied.spec.secret,
            applied.spec.app,
            applied.spec.project
        ),
    };
    if let Some(err) = &applied.plan_left {
        let _ = writeln!(
            out,
            "note: the used plan file could not be deleted ({err}); it cannot be applied again, \
             since the secret is gone"
        );
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------------------------

/// `zcd secret set` with the value from `value` (called after [`check_set`] printed what it
/// does): stores it and returns the text for stdout.
pub async fn set_with(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
    accept_cost: bool,
    check: &SetCheck,
    value: &SecretValue,
) -> Result<String, SecretError> {
    let done = store_secret_value(ports, target, accept_cost, value).await?;
    Ok(render_done(target, &done, check))
}

/// `zcd secret set`: checks, prints what it will do on `note`, reads the value with `value`,
/// stores it.
pub async fn set(
    ports: AppSecretPorts<'_>,
    target: &SecretTarget,
    accept_cost: bool,
    note: &mut dyn io::Write,
    value: impl FnOnce() -> Result<SecretValue, String>,
) -> Result<String, String> {
    let check = check_set(ports, target, accept_cost)
        .await
        .map_err(|err| format!("{err}"))?;
    // `note` is the terminal: masked like every other output.
    let _ = write!(
        note,
        "{}",
        zcd_core::redact::text(&render_check(target, &check))
    );
    let _ = note.flush();
    let value = value()?;
    set_with(ports, target, accept_cost, &check, &value)
        .await
        .map_err(|err| err.to_string())
}

/// `zcd secret set` in a terminal.
pub async fn run_set(network: NetworkPolicy, args: &SetArgs) -> Result<String, String> {
    let target = target(
        &args.app,
        &args.name,
        args.project.clone(),
        &args.dir,
        args.mode,
    )?;
    let apis = google_apis(network, &target.project)?;
    set(
        apis.ports(),
        &target,
        args.accept_cost,
        &mut io::stderr(),
        || read_value(&args.app, &args.name),
    )
    .await
}

/// `zcd secret ls`.
pub async fn run_ls(network: NetworkPolicy, args: &LsArgs) -> Result<String, String> {
    let target = target(&args.app, "", args.project.clone(), &args.dir, None)?;
    let apis = google_apis(network, &target.project)?;
    let list = list_app_secrets(apis.ports(), &target)
        .await
        .map_err(|err| err.to_string())?;
    Ok(render_list(&target, &list))
}

/// `zcd secret rm`: plans and prints.
pub async fn run_rm(
    network: NetworkPolicy,
    args: &RmArgs,
    store: &dyn PlanStore,
) -> Result<String, String> {
    let target = target(
        &args.app,
        &args.name,
        args.project.clone(),
        &args.dir,
        args.mode,
    )?;
    let apis = google_apis(network, &target.project)?;
    let plan = plan_secret_rm(apis.ports(), &target, store, SystemTime::now())
        .await
        .map_err(|err| err.to_string())?;
    Ok(render_rm_plan(&plan))
}

/// `zcd secret snippet`: the template on stdout, where to save it on stderr.
pub fn snippet(language: Language, note: &mut dyn io::Write) -> String {
    let (file, template) = language.template();
    let _ = writeln!(
        note,
        "zcd secret snippet: save this as {file} in your app and call its loader first thing at \
         startup (bundle mode, mode = \"bundle\" in [secrets])."
    );
    template.to_owned()
}

/// The `secret-rm` branch of `zcd apply <plan-id>`.
pub async fn apply(
    ports: AppSecretPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, SecretError> {
    let applied = apply_secret_rm(ports, store, id, target, now).await?;
    Ok(render_rm_applied(&applied))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_print_in_utc() {
        assert_eq!(time_text(None), "-");
        assert_eq!(
            time_text(Some(
                UNIX_EPOCH + std::time::Duration::from_secs(1_794_045_600)
            )),
            "2026-11-07 10:00 UTC"
        );
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    mod with_fakes {
        use zcd_core::ports::{Project, ProjectNumber, ProjectState, SecretsApi};
        use zcd_core::reconcile::NoPause;
        use zcd_core::reconcile::app_secrets::app_secret;
        use zcd_testkit::{FakeIam, FakeProjects, FakeRun, FakeSecrets, SecretsCall, block_on};

        use super::*;

        const VALUE: &str = "sk_live_LEAKME_cli_0123";

        struct World {
            projects: FakeProjects,
            secrets: FakeSecrets,
            iam: FakeIam,
            run: FakeRun,
        }

        impl World {
            fn new() -> Self {
                Self {
                    projects: FakeProjects::new().with_project(Project {
                        id: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                        number: ProjectNumber(123_456_789_012),
                        display_name: "zcd".into(),
                        labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
                        state: ProjectState::Active,
                        parent: None,
                        etag: None,
                    }),
                    secrets: FakeSecrets::new(),
                    iam: FakeIam::new(),
                    run: FakeRun::new(),
                }
            }

            fn ports(&self) -> AppSecretPorts<'_> {
                AppSecretPorts {
                    projects: &self.projects,
                    secrets: &self.secrets,
                    iam: &self.iam,
                    run: &self.run,
                    pause: &NoPause,
                }
            }
        }

        fn target(name: &str) -> SecretTarget {
            SecretTarget {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                app: "todo".into(),
                name: name.into(),
                manifest: None,
                mode: SecretsMode::Separate,
            }
        }

        #[test]
        fn set_prints_what_it_does_and_never_the_value() {
            let world = World::new();
            let mut note = Vec::new();
            let out = block_on(set(
                world.ports(),
                &target("API_KEY"),
                false,
                &mut note,
                || Ok(SecretValue::new(VALUE)),
            ))
            .expect("set");
            let note = String::from_utf8(note).expect("utf-8");
            assert!(
                note.contains("zcd secret set: API_KEY of app todo"),
                "{note}"
            );
            assert!(note.contains("free active secret versions"), "{note}");
            assert!(
                out.contains("stored: version 1 of secret zcd-todo-API_KEY"),
                "{out}"
            );
            assert!(out.contains("run `zcd ci` again"), "{out}");
            assert!(!note.contains("LEAKME") && !out.contains("LEAKME"));
            let stored = block_on(world.secrets.list_versions(&app_secret(
                &target("x").project,
                "todo",
                "API_KEY",
            )))
            .expect("versions");
            assert_eq!(stored.len(), 1);
        }

        #[test]
        fn a_value_piped_in_never_reaches_the_output() {
            let world = World::new();
            for mode in [SecretsMode::Separate, SecretsMode::Bundle] {
                let target = SecretTarget {
                    mode,
                    ..target("API_KEY")
                };
                let mut note = Vec::new();
                let out = block_on(set(world.ports(), &target, false, &mut note, || {
                    value_from_reader(&mut format!("{VALUE}\n").as_bytes())
                }))
                .expect("set");
                let note = String::from_utf8(note).expect("utf-8");
                assert!(
                    !out.contains("LEAKME") && !note.contains("LEAKME"),
                    "{out}{note}"
                );
                assert!(out.contains("stored"), "{out}");
                // A refused value (too large) is not echoed either.
                let big = format!("LEAKME{}", "x".repeat(MAX_SECRET_BYTES));
                let err = block_on(set(world.ports(), &target, false, &mut Vec::new(), || {
                    value_from_reader(&mut big.as_bytes())
                }))
                .expect_err("too large");
                assert!(!err.contains("LEAKME"), "{err}");
            }
        }

        #[test]
        fn a_first_bundle_reminds_about_the_loader_and_the_duties() {
            let world = World::new();
            let target = SecretTarget {
                mode: SecretsMode::Bundle,
                ..target("API_KEY")
            };
            let out = block_on(set(world.ports(), &target, false, &mut Vec::new(), || {
                Ok(SecretValue::new(VALUE))
            }))
            .expect("set");
            assert!(out.contains("bundle secret zcd-todo-bundle"), "{out}");
            assert!(out.contains("zcd secret snippet <language>"), "{out}");
            assert!(out.contains("first thing at startup"), "{out}");
            assert!(out.contains("32 KiB"), "{out}");
            assert!(!out.contains("LEAKME"));
            let second = SecretTarget {
                name: "OTHER".into(),
                ..target
            };
            let out = block_on(set(world.ports(), &second, false, &mut Vec::new(), || {
                Ok(SecretValue::new(VALUE))
            }))
            .expect("set");
            assert!(
                !out.contains("zcd secret snippet <language>"),
                "once only: {out}"
            );
            assert!(out.contains("keys: API_KEY, OTHER"), "{out}");
        }

        #[test]
        fn a_failed_set_names_the_step_and_never_the_value() {
            let world = World::new();
            world.secrets.fail_next(
                |call| matches!(call, SecretsCall::AddVersion { .. }),
                zcd_core::ports::PortError::Unavailable {
                    message: "boom".into(),
                },
            );
            let err = block_on(set(
                world.ports(),
                &target("API_KEY"),
                false,
                &mut Vec::new(),
                || Ok(SecretValue::new(VALUE)),
            ))
            .expect_err("add fails");
            assert!(err.contains("store the value as a new version"), "{err}");
            assert!(!err.contains("LEAKME"), "{err}");
        }

        #[test]
        fn a_refused_name_never_asks_for_the_value() {
            let world = World::new();
            let err = block_on(set(
                world.ports(),
                &target("PORT"),
                false,
                &mut Vec::new(),
                || panic!("the value must not be read"),
            ))
            .expect_err("refused");
            assert!(err.contains("set by Cloud Run itself"), "{err}");
        }
    }

    #[test]
    fn every_language_has_a_loader_that_reads_zcd_secrets() {
        for language in Language::value_variants() {
            let mut note = Vec::new();
            let text = snippet(*language, &mut note);
            assert!(text.contains("ZCD_SECRETS"), "{language:?}");
            let note = String::from_utf8(note).expect("utf-8");
            assert!(note.contains(language.template().0), "{note}");
        }
    }

    #[test]
    fn ls_shows_a_secret_of_the_other_mode_as_left_over() {
        use zcd_core::reconcile::app_secrets::BundleListing;

        let manifest = |mode: &str| {
            Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"todo\"\nrecipe = \"static\"\nproject = \
                 \"zcd-home-4f2a1c\"\n[secrets]\nmode = \"{mode}\"\nnames = [\"TEST_A\"]\n"
            ))
            .expect("manifest")
        };
        let separate = |attached: Option<&str>| SecretListing {
            name: "TEST_A".into(),
            secret: "zcd-todo-TEST_A".into(),
            newest: None,
            active: 1,
            attached: attached.map(str::to_owned),
            listed: Some(true),
        };
        let bundle = BundleListing {
            secret: "zcd-todo-bundle".into(),
            keys: Some(vec!["TEST_A".into()]),
            newest: None,
            active: 1,
            attached: None,
        };
        let target = |mode: &str| SecretTarget {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            app: "todo".into(),
            name: String::new(),
            manifest: Some(manifest(mode)),
            mode: if mode == "bundle" {
                SecretsMode::Bundle
            } else {
                SecretsMode::Separate
            },
        };
        let list = |attached: Option<&str>| SecretList {
            secrets: vec![separate(attached)],
            bundle: Some(bundle.clone()),
            service: Some("todo".into()),
            missing: Vec::new(),
        };

        // Bundle mode: the separate secret is the leftover; the bundle is not.
        let out = render_list(&target("bundle"), &list(None));
        assert!(
            out.contains(
                "not used by the service, left over from separate mode: delete with `zcd secret \
                 rm todo TEST_A --mode separate --project zcd-home-4f2a1c` (from a directory \
                 without zcd.toml, or with --dir)\n"
            ),
            "{out}"
        );
        assert!(!out.contains("in [secrets]"), "{out}");
        assert!(!out.contains("left over from bundle mode"), "{out}");
        // zcd.toml of another project says nothing about the secrets of this one.
        let mut elsewhere = target("bundle");
        elsewhere.project = ProjectId::parse("zcd-home-000000").expect("project");
        let out = render_list(&elsewhere, &list(None));
        assert!(!out.contains("left over"), "{out}");
        // Still served: delete it only after the deploy in the new mode.
        let out = render_list(&target("bundle"), &list(Some("3")));
        assert!(
            out.contains(
                "service uses version 3, left over from separate mode: once `zcd deploy` runs in \
                 the mode of zcd.toml, delete with"
            ),
            "{out}"
        );

        // Separate mode: the bundle is the leftover; the separate secret is not.
        let out = render_list(&target("separate"), &list(Some("3")));
        assert!(
            out.contains(
                "left over from bundle mode: delete with `zcd secret rm todo <KEY> --mode \
                 bundle --project zcd-home-4f2a1c` for each key, the last one deletes the bundle"
            ),
            "{out}"
        );
        assert!(
            out.contains("service uses version 3, in [secrets]\n"),
            "{out}"
        );

        // Without the app's zcd.toml nothing is called a leftover.
        let out = render_list(
            &SecretTarget {
                manifest: None,
                ..target("bundle")
            },
            &list(None),
        );
        assert!(!out.contains("left over"), "{out}");
    }

    #[test]
    fn the_mode_comes_from_zcd_toml_and_a_flag_must_agree() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("zcd.toml"),
            "schema = 1\nname = \"todo\"\nrecipe = \"static\"\nproject = \
             \"zcd-home-4f2a1c\"\n[secrets]\nmode = \"bundle\"\nnames = [\"API_KEY\"]\n",
        )
        .expect("write");
        let found = target("todo", "API_KEY", None, dir.path(), None).expect("target");
        assert_eq!(found.mode, SecretsMode::Bundle);
        let err = target("todo", "API_KEY", None, dir.path(), Some(ModeArg::Separate))
            .expect_err("disagrees");
        assert!(err.contains("not automatic"), "{err}");
        // Another app's zcd.toml: the flag decides, the project must be given.
        let other = target(
            "shop",
            "API_KEY",
            Some(ProjectId::parse("zcd-home-4f2a1c").expect("project")),
            dir.path(),
            Some(ModeArg::Separate),
        )
        .expect("target");
        assert_eq!(other.mode, SecretsMode::Separate);
        assert!(other.manifest.is_none());
    }

    #[test]
    fn an_empty_stdin_says_where_to_type_the_value() {
        let err = value_from_reader(&mut io::empty()).expect_err("empty");
        assert!(err.contains("terminal of your own"), "{err}");
    }

    #[test]
    fn a_piped_value_loses_one_trailing_line_break_only() {
        let value = value_from_reader(&mut io::Cursor::new(b"s3cr3t\r\n".to_vec())).expect("value");
        assert_eq!(value.expose(), b"s3cr3t");
        let value = value_from_reader(&mut io::Cursor::new(b"a\nb\n\n".to_vec())).expect("value");
        assert_eq!(value.expose(), b"a\nb\n");
        let err = value_from_reader(&mut io::Cursor::new(b"\n".to_vec())).expect_err("empty");
        assert!(err.contains("empty"), "{err}");
        let big = vec![b'x'; MAX_SECRET_BYTES + 1];
        let err = value_from_reader(&mut io::Cursor::new(big)).expect_err("too big");
        assert!(err.contains("32768"), "{err}");
        assert!(!err.contains("xxxx"), "{err}");
        let err = value_from_reader(&mut io::Cursor::new(b"a\0b".to_vec())).expect_err("nul byte");
        assert!(err.contains("NUL"), "{err}");
    }
}
