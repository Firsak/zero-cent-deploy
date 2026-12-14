//! `zcd` — Zero Cent Deploy command-line interface.

mod commands;
mod docker;
mod docker_app;
mod docker_config;
mod docker_imagetools;
mod git_remote;
mod local_auth;
mod pause;
mod probe;
mod process;

use std::future::Future;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::ks_state::TripLevel;
use zcd_core::ports::{BillingAccountId, ProjectId};
use zcd_core::reconcile::init::InitRequest;
use zcd_core::redact;
use zcd_core::store::DirPlanStore;
use zcd_gcp::NetworkPolicy;

use crate::probe::SystemProbe;

/// Deploy pet projects to Google Cloud while keeping the bill at ~0 €.
#[derive(Debug, Parser)]
#[command(
    name = "zcd",
    version,
    long_version = commands::init::long_version(),
    about,
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the JSON Schema of zcd.toml (schema v1) to stdout.
    Schema,
    /// Check gcloud, docker, credentials and billing; print a fix for every problem.
    ///
    /// Exits with 1 only if a check is an ERROR. Billing checks issue GET requests only.
    Doctor(DoctorArgs),
    /// Plan the shared host project (or with --isolated an app's own project): billing, APIs,
    /// kill switch, budget, buckets, IAM.
    ///
    /// Only reads Google Cloud. Prints the plan and its id, or "0 changes"; `zcd apply <id>`
    /// executes it.
    Init(InitArgs),
    /// Kill switch: publish a fake budget alert (test projects only; with the plugin, Claude Code asks first) or show its state.
    Killswitch {
        #[command(subcommand)]
        command: KillswitchCommand,
    },
    /// Bring a project back after the kill switch tripped: link billing, re-arm, reopen.
    ///
    /// Only reads Google Cloud. Prints the plan and its id, or "nothing to revive"; `zcd apply
    /// <id>` (with the plugin, Claude Code asks first) executes it.
    Revive(ReviveArgs),
    /// Remove an app: its services, images, routes, secrets, CI access and schedule.
    ///
    /// Only reads Google Cloud and the app's repository. Prints the plan and its id, or "nothing
    /// to delete"; `zcd apply <id>` executes it, or --confirm=<name> applies it at once (with the
    /// plugin, Claude Code asks first for both). Data stays: the Firestore database or the Postgres
    /// data disk is deleted only with --delete-data=<name> (Claude Code asks first too).
    Down(DownArgs),
    /// Build the app's Dockerfile and deploy it to Cloud Run through a tested candidate revision.
    ///
    /// Updates an existing service directly. Without a Dockerfile it prints a plan of generated
    /// files; a first deploy (a new public service, with [preview] also <name>-preview) prints a
    /// plan as well; `zcd apply <id>` executes them. --preview deploys the preview service. Exit
    /// 20: kill switch tripped; 21: its state needs `zcd doctor --repair-state`; 22: the app
    /// moved to a paid project of its own (deploy it there); 23: the service is in maintenance
    /// mode while its data moves.
    Deploy(commands::deploy::DeployArgs),
    /// Route the app of zcd.toml under its [route] path on the shared Hosting site.
    ///
    /// Only reads Google Cloud. Prints the plan and its id, or "0 changes"; `zcd apply <id>`
    /// executes it (config-only version, release, check). --preview routes <name>-preview on
    /// the project's preview site instead. Refused while the kill switch is tripped (exit 20) or
    /// its state is not trusted (exit 21).
    Route(RouteArgs),
    /// Bind a custom domain to the Hosting site; prints its DNS records for any registrar.
    ///
    /// Without flags it never calls Cloudflare: for a bound domain it prints the records and
    /// states; for a new one it prints a plan that creates the custom domain (Firebase lists the
    /// records only once it exists), and the apply prints them. --apply-dns, --cutover and
    /// --rollback print a Cloudflare plan; `zcd apply <id>` (with the plugin, Claude Code asks
    /// first) executes it.
    /// --preview binds [preview].domain to the preview site of `zcd route --preview`.
    Domain(DomainArgs),
    /// Plan keyless CI for the app in this repository: Workload Identity pool and provider, the
    /// CI roles, .github/workflows/zcd-deploy.yml and the Cloud Scheduler jobs of
    /// [deploy].schedule.
    ///
    /// Only reads Google Cloud and the repository. Prints the changes, the workflow diff and the
    /// plan id, or "0 changes"; `zcd apply <id>` executes it. --set-github-token stores the
    /// GitHub token scheduled rebuilds need (with the plugin, Claude Code asks first).
    Ci(CiArgs),
    /// Move an app to a paid project of its own under a monthly ceiling, in stages: create, ci,
    /// data, switch, cleanup.
    ///
    /// Each stage only reads Google Cloud and the app's repository and prints a plan and its id;
    /// `zcd apply <id>` (with the plugin, Claude Code asks first) executes it. The create stage
    /// needs --billing-account or --share-billing-account. Not implemented yet in this version:
    /// it reads zcd.toml, then exits with 1 and reads nothing in Google Cloud.
    Graduate(commands::graduate::GraduateArgs),
    /// Move a graduated app back to its zero-cost project, in the same stages as `zcd graduate`.
    ///
    /// Each stage prints a plan and its id; `zcd apply <id>` (with the plugin, Claude Code asks
    /// first) executes it. Not implemented yet in this version: it reads zcd.toml, then exits
    /// with 1 and reads nothing in Google Cloud.
    Downgrade(commands::graduate::DowngradeArgs),
    /// Neon Postgres for the api-neon recipe: keep an API key (login, logout) and plan the
    /// secret with a branch's connection string (link).
    ///
    /// `zcd neon login` checks a key with Neon and stores it in your config directory, readable
    /// only by you, or with --store secret-manager in Secret Manager of a zcd project (with the
    /// plugin, Claude Code asks first; run it yourself, never paste the key into a chat).
    /// `zcd neon link <neon-project-id>` only reads Neon and Google Cloud and prints a plan, or
    /// "0 changes"; `zcd apply <id>` executes it. zcd never changes anything in Neon.
    Neon {
        #[command(subcommand)]
        command: commands::neon::NeonCommand,
    },
    /// Firestore for the api-firestore recipe: plan the app's own account with Firestore access,
    /// the (default) database and deny-all security rules (init).
    ///
    /// `zcd firestore init` only reads Google Cloud and prints a plan, or "0 changes"; `zcd apply
    /// <id>` executes it. Creating the database needs --accept-location <region>: its location
    /// can never change.
    Firestore {
        #[command(subcommand)]
        command: commands::firestore::FirestoreCommand,
    },
    /// Postgres for the api-postgres-micro recipe: plan the zcd network, the app's free e2-micro
    /// VM with a data disk, and its DATABASE_URL secret (init).
    ///
    /// `zcd postgres init` only reads Google Cloud and prints a plan, or "0 changes"; `zcd apply
    /// <id>` executes it. Creating the VM needs --accept-free-tier-vm: only one e2-micro per
    /// billing account is free.
    Postgres {
        #[command(subcommand)]
        command: commands::postgres::PostgresCommand,
    },
    /// App secrets: store a value in Secret Manager for the env var NAME of an app (set), list
    /// them (ls), plan to delete one (rm).
    ///
    /// `zcd secret set <app> <NAME>` reads the value in your own terminal (hidden) or from stdin,
    /// never from an argument (with the plugin, Claude Code asks first; run it yourself). Only the
    /// app's own runtime account may read it; `zcd deploy` attaches it when NAME is in [secrets]
    /// of zcd.toml. `zcd secret rm` prints a plan; `zcd apply <id>` executes it.
    Secret {
        #[command(subcommand)]
        command: commands::secret::SecretCommand,
    },
    /// Execute a plan made by another command (with the plugin, Claude Code asks first; refuses drift, expiry, another project).
    Apply(ApplyArgs),
    /// Stored plans: `zcd plan show <id>` summarizes what `zcd apply <id>` would do.
    Plan {
        #[command(subcommand)]
        command: PlanCommand,
    },
    /// List the services, domains and databases of every zcd project with the kill-switch level
    /// and this month's spend (read-only).
    ///
    /// Reads Google Cloud, and Neon only with a key (NEON_API_KEY, else the one `zcd neon login`
    /// stored). A read that fails is a warning
    /// and the rest still prints; exits with 1 only when nothing could be read. --json prints
    /// schema 1.
    Ls(commands::ls::LsArgs),
    /// Serve a local read-only dashboard: spend, free-tier use, services, databases and audit
    /// findings of every zcd project.
    ///
    /// Listens on 127.0.0.1 on a free port, prints the URL and serves until Ctrl-C. The URL
    /// carries a token drawn for this run; the browser keeps it as a cookie, and a request
    /// without it gets 403, so other users of the machine cannot read the dashboard. It reads
    /// everything once at start; a page opens at once and each panel shows the last data read,
    /// with its age. Data older than 30 s is read again in the background when a page loads, and
    /// nothing is read while no page loads. The reads use your credentials (and Neon with a key
    /// from NEON_API_KEY or `zcd neon login`) and change nothing: GET only, and a request for any host but
    /// 127.0.0.1 or localhost, or from another site, gets 403.
    Dashboard,
    /// Find what costs money, weakens the kill switch or leaks access (read-only).
    ///
    /// Exits with 1 on any finding (or with --fail-on error, only on errors). --profile ci
    /// skips the rules the CI identity has no permission for.
    Audit(commands::audit::AuditArgs),
    /// Diagnostics for zcd itself.
    Debug {
        #[command(subcommand)]
        command: DebugCommand,
    },
}

#[derive(Debug, Subcommand)]
enum KillswitchCommand {
    /// Publish a synthetic budget message at 50 or 100 % (with the plugin, Claude Code asks first). Refused unless the project
    /// carries zcd-purpose=test: even 50 % closes every service of the project.
    Test(KillswitchTestArgs),
    /// Show trip level, mirror label, heartbeat, billing link, hard stop and budget (read-only).
    Status(ProjectArgs),
}

#[derive(Debug, Args)]
struct KillswitchTestArgs {
    /// Budget share the fake alert reports: 50 (close services) or 100 (also unlink billing if
    /// the hard stop is on).
    #[arg(long, value_parser = parse_level)]
    level: TripLevel,
    /// The zcd project (default: the one labelled zcd-host=shared).
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
}

/// `--level 50|100`.
fn parse_level(text: &str) -> Result<TripLevel, String> {
    match text {
        "50" => Ok(TripLevel::L50),
        "100" => Ok(TripLevel::L100),
        _ => Err(format!("`{text}` is not 50 or 100")),
    }
}

#[derive(Debug, Subcommand)]
enum PlanCommand {
    /// Summarize a stored plan: kind, project, expiry and its first steps (read-only).
    ///
    /// Reads only the local plan file: no network, nothing executed, the plan stays as it is.
    /// An unknown, modified or expired plan exits with 1.
    Show(PlanShowArgs),
}

#[derive(Debug, Args)]
struct PlanShowArgs {
    /// The plan id printed by the planning command.
    plan_id: String,
}

#[derive(Debug, Subcommand)]
enum DebugCommand {
    /// Show the account, token source and quota project zcd would use (no token fetched).
    Whoami(ProjectArgs),
}

#[derive(Debug, Args)]
struct DoctorArgs {
    #[command(flatten)]
    project: ProjectArgs,
    /// Accept a kill-switch state the kill switch rebuilt from mirror labels (clears
    /// `rebuilt`; with the plugin, Claude Code asks first). Needs --project.
    #[arg(long)]
    repair_state: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Use (or create) exactly this project instead of the one labelled zcd-host=shared.
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
    /// Billing account to link: its full ID, or its last 4 characters as zcd prints it
    /// (`…-EF01`) (default: your only open account).
    #[arg(long)]
    billing_account: Option<String>,
    /// Region of app services (default: the project's zcd-region label, else europe-west1).
    #[arg(long)]
    region: Option<String>,
    /// Let the kill switch unlink billing at 100 % of the budget; must name the target project.
    #[arg(long, value_parser = ProjectId::parse, value_name = "PROJECT_ID")]
    accept_hard_stop: Option<ProjectId>,
    /// Give this app a project of its own (labels zcd-host=isolated, zcd-app=<APP>) with its own
    /// budget and kill switch. It cannot be routed under the shared domain.
    #[arg(long, value_name = "APP")]
    isolated: Option<String>,
    /// Traffic tripwire: close the project (reversibly, like 50 % of the budget) when the
    /// estimated spend per hour reaches PERCENT of the budget, read from Cloud Monitoring on
    /// every budget message. 1-100, or `off` (default: keep the setting; 10 for a new project).
    #[arg(long, value_name = "PERCENT", value_parser = parse_tripwire)]
    tripwire: Option<u8>,
    /// Also create a Cloud Monitoring alert policy that tells the kill switch within minutes.
    /// NOT FREE once Google charges for alerting (the plan shows the price); every `zcd init`
    /// without this flag removes it again.
    #[arg(long)]
    fast_alerts: bool,
}

/// `--tripwire 25`, `--tripwire off`.
fn parse_tripwire(text: &str) -> Result<u8, String> {
    if text == "off" {
        return Ok(0);
    }
    let max = zcd_core::ks_state::MAX_TRIPWIRE_PERCENT;
    match text.parse::<u8>() {
        Ok(percent) if (1..=max).contains(&percent) => Ok(percent),
        _ => Err(format!("expected a percent from 1 to {max}, or `off`")),
    }
}

#[derive(Debug, Args)]
struct ReviveArgs {
    /// The zcd project whose kill switch tripped (sent as x-goog-user-project once billed).
    #[arg(long, value_parser = ProjectId::parse)]
    project: ProjectId,
    /// Billing account to link if the hard stop unlinked it: its full ID, or its last 4
    /// characters as zcd prints it (default: your only open account).
    #[arg(long)]
    billing_account: Option<String>,
    /// Raise the budget to AMOUNT instead of re-arming relative to today's spend. Refused
    /// unless AMOUNT is more than twice the spend of the current interval.
    #[arg(long, value_name = "AMOUNT", value_parser = parse_amount, conflicts_with = "resume")]
    raise_budget: Option<zcd_core::ks_state::Amount>,
    /// Finish an interrupted revive from restore_pending (no new ack).
    #[arg(long)]
    resume: bool,
    /// Also restore what an earlier degraded episode closed (the kill switch could not write
    /// its state then) and the state does not record: services get the ingress their
    /// zcd-prev-ingress label recorded, VMs are started. Without it they stay closed with their
    /// labels and the plan lists them.
    #[arg(long)]
    restore_earlier_episodes: bool,
    /// An app's paid project only: while Google enforces its Cloud Run spend cap (every service
    /// answers 503), lift it until the next billing month. zcd's kill switch stays.
    #[arg(long)]
    lift_spend_cap: bool,
}

/// `--raise-budget 3`, `2.5`, `2.50`.
fn parse_amount(text: &str) -> Result<zcd_core::ks_state::Amount, String> {
    zcd_core::reconcile::revive::parse_amount_input(text)
}

#[derive(Debug, Args)]
struct DownArgs {
    /// The app to remove: the `name` of its zcd.toml, the value of its zcd-project label.
    name: String,
    /// The zcd project (default: `project` of the app's zcd.toml in --repo or the current
    /// directory, else the one labelled zcd-host=shared).
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
    /// The app's repository, whose workflow schedule is removed (default: the current directory
    /// when its zcd.toml names the app).
    #[arg(long, value_name = "DIR")]
    repo: Option<std::path::PathBuf>,
    /// Apply right away instead of only planning; must repeat the app name.
    #[arg(long, value_name = "NAME")]
    confirm: Option<String>,
    /// Also delete the app's data with ALL of it (cannot be undone): its Firestore (default)
    /// database (refused while anyone else may use it; only in the down that removes the app,
    /// afterwards zcd cannot tell the database is the app's), or the data disk of its Postgres
    /// VM. Must repeat the app name.
    #[arg(long, value_name = "NAME")]
    delete_data: Option<String>,
}

#[derive(Debug, Args)]
struct RouteArgs {
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
    /// Use exactly this Hosting site (default: the site the [route] domain is bound to, else
    /// the project's default site; with --preview the site of [preview].domain, else
    /// <project>-preview).
    #[arg(long)]
    site: Option<String>,
    /// The app manifest.
    #[arg(long, default_value = "zcd.toml")]
    manifest: PathBuf,
    /// Remove the app's route instead of adding it.
    #[arg(long, conflicts_with = "rebuild")]
    remove: bool,
    /// Plan a rebuild of a disabled site from the config the kill switch recorded. Only at
    /// trip level 0, never on a serving site.
    #[arg(long)]
    rebuild: bool,
    /// Route the preview service <name>-preview under the same [route] path on the project's
    /// preview site (created when missing), never on the production site.
    #[arg(long, conflicts_with = "rebuild")]
    preview: bool,
}

#[derive(Debug, Args)]
struct DomainArgs {
    /// The domain, e.g. example.com or blog.example.com (with --preview default:
    /// [preview].domain of zcd.toml).
    #[arg(value_parser = zcd_core::domain::parse_domain, required_unless_present = "preview")]
    domain: Option<String>,
    /// The zcd project (default: `project` of zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
    /// Bind to exactly this Hosting site (default: the site the domain is bound to, else the
    /// project's default site; with --preview the preview site <project>-preview).
    #[arg(long)]
    site: Option<String>,
    /// The app manifest (only read for the project and, with --preview, [preview].domain).
    #[arg(long, default_value = "zcd.toml")]
    manifest: PathBuf,
    /// Bind the preview's domain to the preview site that `zcd route --preview` created, never
    /// to the project's default site.
    #[arg(long)]
    preview: bool,
    /// Plan the DNS records through Cloudflare (needs CLOUDFLARE_API_TOKEN). Never
    /// overwrites an A, AAAA or CNAME that is not Firebase's. For a new domain the first plan
    /// only creates the custom domain; run it again to plan the records.
    #[arg(long, conflicts_with_all = ["cutover", "rollback"])]
    apply_dns: bool,
    /// Like --apply-dns, but the plan replaces the old A, AAAA or CNAME records (the
    /// switch-over).
    #[arg(long, conflicts_with = "rollback")]
    cutover: bool,
    /// Plan putting the domain's A, AAAA and CNAME records back from the newest backup taken
    /// before it pointed at Firebase (on this machine or in the state bucket). Works while the
    /// kill switch is tripped, and with the backups on this machine while billing is unlinked.
    #[arg(long)]
    rollback: bool,
}

#[derive(Debug, Args)]
struct CiArgs {
    /// Directory inside the app's git repository (zcd uses its top level and zcd.toml there).
    #[arg(long, default_value = ".")]
    dir: std::path::PathBuf,
    /// The zcd host project (default: `project` in zcd.toml).
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
    /// GitHub repository as OWNER/REPO (default: the `origin` remote).
    #[arg(long, value_name = "OWNER/REPO")]
    github_repo: Option<String>,
    /// GitHub ID of the repository owner (`owner.id` of `GET /repos/OWNER/REPO`); with
    /// --github-repository-id, instead of asking `gh api`. Not checked with GitHub: a wrong pair
    /// makes every CI sign-in fail.
    #[arg(long, value_name = "ID", requires = "github_repository_id")]
    github_owner_id: Option<u64>,
    /// GitHub ID of the repository (`id` of `GET /repos/OWNER/REPO`); with --github-owner-id.
    #[arg(long, value_name = "ID", requires = "github_owner_id")]
    github_repository_id: Option<u64>,
    /// Instead of planning: read a GitHub token for scheduled rebuilds (hidden input from the
    /// terminal, else stdin), check it with GitHub and store it in Secret Manager (asks for
    /// confirmation). Run it yourself in your own terminal; never paste the token into a chat.
    #[arg(long, conflicts_with_all = ["github_owner_id", "github_repository_id"])]
    set_github_token: bool,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    /// The plan id printed by the planning command.
    plan_id: String,
    /// Refuse unless the plan targets this project.
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
}

#[derive(Debug, Args)]
struct ProjectArgs {
    /// The zcd GCP project (sent as x-goog-user-project).
    #[arg(long, value_parser = ProjectId::parse)]
    project: Option<ProjectId>,
}

fn main() -> ExitCode {
    // Parsing handles --help/--version and rejects unknown arguments with exit code 2.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // --help and --version: printed to stdout, exit 0.
        Err(err) if !err.use_stderr() => err.exit(),
        Err(err) => {
            // The message may echo an argument (a billing account ID, an e-mail): masked, in
            // clap's colours where the terminal takes them.
            let _ = write!(
                anstream::stderr(),
                "{}",
                mask_styled(&err.render().ansi().to_string())
            );
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    match cli.command {
        Some(Command::Schema) => print_stdout(&zcd_core::manifest::json_schema_pretty()),
        Some(Command::Doctor(DoctorArgs {
            project,
            repair_state: true,
        })) => repair_state(project.project),
        Some(Command::Doctor(args)) => {
            let network = NetworkPolicy::from_env();
            let connect = commands::doctor::google_apis(network);
            let Some(report) = block_on(commands::doctor::run(
                &SystemProbe,
                network,
                args.project.project.as_ref(),
                &connect,
            )) else {
                return ExitCode::FAILURE;
            };
            let printed = print_stdout(report.render().trim_end());
            if report.has_errors() {
                ExitCode::FAILURE
            } else {
                printed
            }
        }
        Some(Command::Debug {
            command: DebugCommand::Whoami(args),
        }) => {
            let network = NetworkPolicy::from_env();
            match block_on(commands::whoami::run(
                &SystemProbe,
                network,
                args.project.as_ref(),
            )) {
                Some(text) => print_stdout(text.trim_end()),
                None => ExitCode::FAILURE,
            }
        }
        Some(Command::Init(args)) => init(args),
        Some(Command::Killswitch { command }) => killswitch(command),
        Some(Command::Revive(args)) => revive(args),
        Some(Command::Down(args)) => down(args),
        Some(Command::Deploy(args)) => commands::deploy::main(args),
        Some(Command::Route(args)) => route(args),
        Some(Command::Domain(args)) => domain(args),
        Some(Command::Ci(args)) => ci(args),
        Some(Command::Graduate(args)) => commands::graduate::graduate(args),
        Some(Command::Downgrade(args)) => commands::graduate::downgrade(args),
        Some(Command::Neon { command }) => neon(command),
        Some(Command::Firestore { command }) => firestore(command),
        Some(Command::Postgres { command }) => postgres(command),
        Some(Command::Secret { command }) => secret(command),
        Some(Command::Apply(args)) => apply(args),
        Some(Command::Plan {
            command: PlanCommand::Show(args),
        }) => plan_show(&args.plan_id),
        Some(Command::Audit(args)) => audit(&args),
        Some(Command::Ls(args)) => ls(&args),
        Some(Command::Dashboard) => dashboard(),
        None => ExitCode::SUCCESS,
    }
}

/// Writes `zcd: <message>` and a newline to `writer`, e-mails and billing account IDs masked
/// (a Google error quotes them): the form of every line zcd itself writes to stderr.
fn write_note(writer: &mut dyn Write, message: &dyn std::fmt::Display) {
    let _ = writeln!(writer, "zcd: {}", redact::text(&message.to_string()));
}

/// Prints `zcd: <message>` to stderr, masked ([`write_note`]).
pub(crate) fn note(message: impl std::fmt::Display) {
    write_note(&mut io::stderr().lock(), &message);
}

/// Prints `zcd: <message>` to stderr and returns exit code 1.
fn fail(message: impl std::fmt::Display) -> ExitCode {
    note(message);
    ExitCode::FAILURE
}

/// Prints `zcd: <message>` to stderr and returns `code` (20/21 for the kill-switch guard).
fn fail_with(code: u8, message: impl std::fmt::Display) -> ExitCode {
    note(message);
    ExitCode::from(code)
}

/// The plan directory (`$XDG_STATE_HOME/zcd/plans`).
fn plan_store() -> Result<DirPlanStore, ExitCode> {
    DirPlanStore::from_env()
        .ok_or_else(|| fail("cannot find a plan directory: set HOME or an absolute XDG_STATE_HOME"))
}

fn init(args: InitArgs) -> ExitCode {
    let network = NetworkPolicy::from_env();
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let sources = match KillswitchSources::embedded() {
        Ok(sources) => sources,
        Err(err) => return fail(err),
    };
    let dist = match commands::init::local_dist() {
        Ok(dist) => dist,
        Err(err) => return fail(err),
    };
    let suffix = commands::init::random_suffix();
    // No quota project until the target exists with billing; the reconciler switches to it.
    let apis = match commands::init::google_apis(network) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    // hard_stop.consented_by: the credentials' account, else gcloud's active account.
    let operator = block_on(commands::init::operator(&apis, &SystemProbe, network)).flatten();
    let request = InitRequest {
        project: args.project,
        billing_account: args.billing_account.map(BillingAccountId),
        region: args.region,
        accept_hard_stop: args.accept_hard_stop,
        operator,
        new_project_suffix: suffix,
        isolated: args.isolated,
        tripwire: args.tripwire,
        fast_alerts: args.fast_alerts,
    };
    let result = block_on(commands::init::plan(
        &apis,
        request,
        &sources,
        &dist,
        &store,
        std::time::SystemTime::now(),
    ));
    match result {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

fn killswitch(command: KillswitchCommand) -> ExitCode {
    let apis = match commands::killswitch::google_apis(NetworkPolicy::from_env()) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    let result = match command {
        KillswitchCommand::Test(args) => block_on(commands::killswitch::test(
            apis.ports(),
            args.project.as_ref(),
            args.level,
            std::time::SystemTime::now(),
        )),
        KillswitchCommand::Status(args) => block_on(commands::killswitch::status(
            apis.ports(),
            args.project.as_ref(),
        )),
    };
    match result {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

fn revive(args: ReviveArgs) -> ExitCode {
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let apis = match commands::revive::google_apis(NetworkPolicy::from_env(), &args.project) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    let request = zcd_core::reconcile::revive::ReviveRequest {
        project: args.project,
        billing_account: args.billing_account.map(BillingAccountId),
        raise_budget: args.raise_budget,
        resume: args.resume,
        restore_earlier: args.restore_earlier_episodes,
        lift_spend_cap: args.lift_spend_cap,
    };
    match block_on(commands::revive::plan(
        &apis,
        &request,
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

fn down(args: DownArgs) -> ExitCode {
    if let Some(confirm) = &args.confirm
        && *confirm != args.name
    {
        return fail(format!(
            "--confirm={confirm} does not repeat the app name `{}`; nothing was read or deleted",
            args.name
        ));
    }
    if let Some(delete_data) = &args.delete_data
        && *delete_data != args.name
    {
        return fail(format!(
            "--delete-data={delete_data} does not repeat the app name `{}`; nothing was read or \
             deleted",
            args.name
        ));
    }
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    match block_on(commands::down::run(
        NetworkPolicy::from_env(),
        &args.name,
        args.project.as_ref(),
        args.repo.as_deref(),
        args.confirm.is_some(),
        args.delete_data.is_some(),
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

fn ci(args: CiArgs) -> ExitCode {
    if args.set_github_token {
        return set_github_token(args);
    }
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let context = match commands::ci::repo_context(&args.dir, args.github_repo.as_deref()) {
        Ok(context) => context,
        Err(err) => return fail(err),
    };
    let github = match block_on(commands::ci::github_repository(
        &SystemProbe,
        &context.github,
        args.github_owner_id,
        args.github_repository_id,
        NetworkPolicy::from_env().is_offline(),
    )) {
        None => return ExitCode::FAILURE,
        Some(Ok(github)) => github,
        Some(Err(err)) => return fail(err),
    };
    let request = match commands::ci::request(&context, args.project, github) {
        Ok(request) => request,
        Err(err) => return fail(err),
    };
    let apis = match commands::ci::google_apis(NetworkPolicy::from_env(), &request.project) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    // clap and `github_ids` refuse one flag without the other.
    let ids_from_flags = args.github_owner_id.is_some() && args.github_repository_id.is_some();
    match block_on(commands::ci::plan(
        &apis,
        &request,
        &context.repo,
        &store,
        std::time::SystemTime::now(),
        ids_from_flags,
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

/// `zcd ci --set-github-token`. The token goes from the terminal to GitHub and Secret Manager
/// only: it is never printed, logged or written to a plan.
fn set_github_token(args: CiArgs) -> ExitCode {
    let mut context = match commands::ci::repo_context(&args.dir, args.github_repo.as_deref()) {
        Ok(context) => context,
        Err(err) => return fail(err),
    };
    if block_on(commands::ci::fill_default_branch(
        &mut context,
        &SystemProbe,
        NetworkPolicy::from_env().is_offline(),
    ))
    .is_none()
    {
        return ExitCode::FAILURE;
    }
    let request = match commands::ci::token_request(&context, args.project) {
        Ok(request) => request,
        Err(err) => return fail(err),
    };
    let (secrets, github) =
        match commands::ci::token_apis(NetworkPolicy::from_env(), &request.project) {
            Ok(apis) => apis,
            Err(err) => return fail(err),
        };
    let token = match commands::ci::read_token(&commands::ci::token_prompt(&request)) {
        Ok(token) => token,
        Err(err) => return fail(err),
    };
    match block_on(commands::ci::set_github_token(
        &secrets,
        &github,
        &request,
        &token,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

fn neon(command: commands::neon::NeonCommand) -> ExitCode {
    use commands::neon::NeonCommand;
    let network = NetworkPolicy::from_env();
    let result = match command {
        NeonCommand::Login(args) => match block_on(commands::neon::run_login(network, &args)) {
            None => return ExitCode::FAILURE,
            Some(result) => result,
        },
        NeonCommand::Logout => commands::neon::run_logout(),
        NeonCommand::Link(args) => {
            let store = match plan_store() {
                Ok(store) => store,
                Err(code) => return code,
            };
            let request = match commands::neon::link_request(&args) {
                Ok(request) => request,
                Err(err) => return fail(err),
            };
            // One runtime for the key lookup and the plan: the adapters are made in it.
            match block_on(async {
                let apis = commands::neon::link_apis(network, &request.project).await?;
                commands::neon::link(apis.ports(), &request, &store, std::time::SystemTime::now())
                    .await
                    .map_err(|err| err.to_string())
            }) {
                None => return ExitCode::FAILURE,
                Some(result) => result,
            }
        }
    };
    match result {
        Ok(text) => print_stdout(text.trim_end()),
        Err(err) => fail(err),
    }
}

fn secret(command: commands::secret::SecretCommand) -> ExitCode {
    use commands::secret::SecretCommand;
    let network = NetworkPolicy::from_env();
    let result = match command {
        SecretCommand::Set(args) => block_on(commands::secret::run_set(network, &args)),
        SecretCommand::Ls(args) => block_on(commands::secret::run_ls(network, &args)),
        SecretCommand::Snippet(args) => Some(Ok(commands::secret::snippet(
            args.language,
            &mut io::stderr(),
        ))),
        SecretCommand::Rm(args) => {
            let store = match plan_store() {
                Ok(store) => store,
                Err(code) => return code,
            };
            block_on(commands::secret::run_rm(network, &args, &store))
        }
    };
    match result {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

fn firestore(command: commands::firestore::FirestoreCommand) -> ExitCode {
    use commands::firestore::FirestoreCommand;
    let network = NetworkPolicy::from_env();
    let FirestoreCommand::Init(args) = command;
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let request = match commands::firestore::request(&args) {
        Ok(request) => request,
        Err(err) => return fail(err),
    };
    let apis = match commands::firestore::google_apis(network, &request.project) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    match block_on(commands::firestore::init(
        apis.ports(),
        &request,
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err.to_string()),
    }
}

fn postgres(command: commands::postgres::PostgresCommand) -> ExitCode {
    use commands::postgres::PostgresCommand;
    let network = NetworkPolicy::from_env();
    let PostgresCommand::Init(args) = command;
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let request = match commands::postgres::request(&args) {
        Ok(request) => request,
        Err(err) => return fail(err),
    };
    let apis = match commands::postgres::google_apis(network, &request.project) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    match block_on(commands::postgres::init(
        apis.ports(),
        &request,
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err.to_string()),
    }
}

fn route(args: RouteArgs) -> ExitCode {
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let manifest = commands::route::load_manifest(&args.manifest);
    let options = commands::route::RouteOptions {
        project: args.project,
        site: args.site,
        remove: args.remove,
        rebuild: args.rebuild,
        preview: args.preview,
    };
    let request = match commands::route::request(manifest, options) {
        Ok(request) => request,
        Err(err) => return fail(err),
    };
    let apis = match commands::route::google_apis(NetworkPolicy::from_env(), &request.project) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    match block_on(commands::route::plan(
        &apis,
        &request,
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail_with(err.exit_code(), err),
    }
}

fn domain(args: DomainArgs) -> ExitCode {
    use zcd_core::reconcile::domain::{DomainAction, DomainRequest};
    let action = match (args.apply_dns, args.cutover, args.rollback) {
        (_, true, _) => DomainAction::Cutover,
        (true, _, _) => DomainAction::ApplyDns,
        (_, _, true) => DomainAction::Rollback,
        _ => DomainAction::Print,
    };
    let manifest = commands::route::load_manifest(&args.manifest);
    let domain = match commands::domain::domain_of(args.domain, args.preview, &manifest) {
        Ok(domain) => domain,
        Err(err) => return fail(err),
    };
    let project = match commands::route::project_of(args.project, manifest.as_ref().ok()) {
        Ok(project) => project,
        Err(err) => return fail(err),
    };
    let request = DomainRequest {
        project,
        domain,
        site: args.site.map(zcd_core::ports::SiteId),
        preview: args.preview,
        action,
    };
    // The Cloudflare adapter (and with it the token) only for the modes that write DNS.
    let with_dns = action != DomainAction::Print;
    let apis = match commands::domain::google_apis(
        NetworkPolicy::from_env(),
        &request.project,
        with_dns,
    ) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    // Every mode may store a plan: the default one when the custom domain does not exist yet.
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let now = std::time::SystemTime::now();
    let result = if with_dns {
        block_on(commands::domain::plan(&apis, &request, &store, now))
    } else {
        block_on(commands::domain::show(&apis, &request, &store, now))
    };
    match result {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail_with(err.exit_code(), err),
    }
}

fn apply(args: ApplyArgs) -> ExitCode {
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let network = NetworkPolicy::from_env();
    match block_on(commands::apply::run(
        &args.plan_id,
        args.project.as_ref(),
        network,
        &store,
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail_with(err.code, err.message),
    }
}

fn plan_show(id: &str) -> ExitCode {
    let store = match plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    match commands::plan::show(id, &store, std::time::SystemTime::now()) {
        Ok(text) => print_stdout(text.trim_end()),
        Err(err) => fail(err),
    }
}

fn audit(args: &commands::audit::AuditArgs) -> ExitCode {
    match block_on(commands::audit::run(args, NetworkPolicy::from_env())) {
        None => ExitCode::FAILURE,
        Some(Ok(output)) => {
            let printed = print_stdout(output.text.trim_end());
            if output.fails {
                ExitCode::FAILURE
            } else {
                printed
            }
        }
        Some(Err(err)) => fail(err),
    }
}

fn ls(args: &commands::ls::LsArgs) -> ExitCode {
    match block_on(commands::ls::run(args, NetworkPolicy::from_env())) {
        None => ExitCode::FAILURE,
        Some(Ok(output)) => {
            let printed = print_stdout(output.text.trim_end());
            if output.fails {
                ExitCode::FAILURE
            } else {
                printed
            }
        }
        Some(Err(err)) => fail(err),
    }
}

fn dashboard() -> ExitCode {
    match block_on(commands::dashboard::run(NetworkPolicy::from_env())) {
        None => ExitCode::FAILURE,
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(err)) => fail(err),
    }
}

fn repair_state(project: Option<ProjectId>) -> ExitCode {
    let Some(project) = project else {
        return fail("--repair-state needs --project <id>");
    };
    let network = NetworkPolicy::from_env();
    let apis = match commands::repair_state::google_apis(network, &project) {
        Ok(apis) => apis,
        Err(err) => return fail(err),
    };
    match block_on(commands::repair_state::repair(
        &apis.projects,
        &*apis.storage,
        &apis.run,
        &apis.hosting,
        &apis.compute,
        &project,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => print_stdout(text.trim_end()),
        Some(Err(err)) => fail(err),
    }
}

/// Runs `future` on a single-threaded runtime; `None` (after a message) if none can be built.
fn block_on<F: Future>(future: F) -> Option<F::Output> {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => Some(runtime.block_on(future)),
        Err(err) => {
            note(format!("cannot start the async runtime: {err}"));
            None
        }
    }
}

/// Writes `text` and a newline to stdout ([`write_text`]). A closed pipe (`zcd schema | head`)
/// is not an error.
fn print_stdout(text: &str) -> ExitCode {
    match write_text(&mut io::stdout().lock(), text) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => fail(format!("cannot write to stdout: {err}")),
    }
}

/// `styled` (text with ANSI colour sequences) masked piece by piece, so that masking never
/// takes a colour sequence for part of an address and the sequences stay intact. It echoes
/// what the user typed: a billing account ID is masked in any letter case
/// ([`redact::typed_text`]).
fn mask_styled(styled: &str) -> String {
    let mut out = String::with_capacity(styled.len());
    let mut rest = styled;
    while let Some(start) = rest.find('\x1b') {
        out.push_str(&redact::typed_text(&rest[..start]));
        // `ESC [ … <letter>`: copied as is.
        let sequence = rest[start..]
            .char_indices()
            .skip(1)
            .find(|(_, c)| c.is_ascii_alphabetic() && *c != '[')
            .map_or(rest.len() - start, |(end, c)| end + c.len_utf8());
        out.push_str(&rest[start..start + sequence]);
        rest = &rest[start + sequence..];
    }
    out.push_str(&redact::typed_text(rest));
    out
}

/// Writes `text` and a newline to `writer`, e-mails and billing account IDs masked: every
/// command's output passes here.
fn write_text(writer: &mut dyn Write, text: &str) -> io::Result<()> {
    writeln!(writer, "{}", redact::text(text))?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixtures' account: never printed in full.
    const FULL: [&str; 2] = ["dev@example.com", "000000-000000-000000"];

    #[test]
    fn every_stdout_text_is_masked() {
        let mut out = Vec::new();
        write_text(
            &mut out,
            "account dev@example.com\nbilling account 000000-000000-000000",
        )
        .expect("write");
        let out = String::from_utf8(out).expect("utf-8");
        assert_eq!(out, "account de…@example.com\nbilling account …-0000\n");
        for full in FULL {
            assert!(!out.contains(full), "{out}");
        }
    }

    #[test]
    fn a_usage_error_is_masked_and_keeps_its_colours() {
        let styled = "\x1b[1m\x1b[31merror:\x1b[0m unexpected argument \
                      '\x1b[33m000000-000000-000000\x1b[0m' (\x1b[33mdev@example.com\x1b[0m)";
        assert_eq!(
            mask_styled(styled),
            "\x1b[1m\x1b[31merror:\x1b[0m unexpected argument '\x1b[33m…-0000\x1b[0m' \
             (\x1b[33mde…@example.com\x1b[0m)"
        );
        // A real clap error: the argument comes back masked.
        let err = Cli::try_parse_from(["zcd", "init", "000000-000000-000000", "dev@example.com"])
            .expect_err("unexpected argument");
        assert_eq!(err.exit_code(), 2);
        let shown = mask_styled(&err.render().ansi().to_string());
        for full in FULL {
            assert!(!shown.contains(full), "{shown}");
        }
        assert!(shown.contains("…-0000"), "{shown}");
    }

    #[test]
    fn graduate_flags_parse_and_exclusive_pairs_are_refused() {
        use zcd_core::reconcile::graduate::{DowngradeDatabase, Stage};
        let Command::Graduate(args) = Cli::try_parse_from([
            "zcd",
            "graduate",
            "shop",
            "--billing-account",
            "000000-000000-000000",
            "--stage",
            "data",
            "--resume",
            "--no-maintenance-filter",
            "--accept-downtime=shop",
            "--accept-hard-stop=shop",
        ])
        .expect("parses")
        .command
        .expect("a command") else {
            panic!("not graduate");
        };
        assert_eq!(args.app.as_deref(), Some("shop"));
        assert_eq!(args.stage.stage, Some(Stage::Data));
        assert!(args.stage.resume && args.stage.no_maintenance_filter);
        assert_eq!(args.stage.accept_downtime.as_deref(), Some("shop"));
        assert_eq!(args.accept_hard_stop.as_deref(), Some("shop"));
        assert_eq!(
            args.billing_account.map(|id| id.0).as_deref(),
            Some("000000-000000-000000")
        );

        let Command::Downgrade(args) = Cli::try_parse_from([
            "zcd",
            "downgrade",
            "--database",
            "neon",
            "--stage",
            "cleanup",
            "--delete-data=shop",
            "--confirm=shop",
        ])
        .expect("parses")
        .command
        .expect("a command") else {
            panic!("not downgrade");
        };
        assert_eq!(args.app, None);
        assert_eq!(args.database, Some(DowngradeDatabase::Neon));
        assert_eq!(args.stage.stage, Some(Stage::Cleanup));
        assert_eq!(args.stage.delete_data.as_deref(), Some("shop"));
        assert_eq!(args.stage.confirm.as_deref(), Some("shop"));

        for refused in [
            &[
                "graduate",
                "--billing-account",
                "000000-000000-000000",
                "--share-billing-account",
            ][..],
            &["graduate", "--abort", "--resume"],
            &["graduate", "--abort", "--stage", "ci"],
            &["downgrade", "--abort", "--confirm=shop"],
            &["graduate", "--billing-account", "0000"],
            &["graduate", "--billing-account", "billing"],
            &["downgrade", "--resume", "--abort"],
            &[
                "graduate",
                "--no-maintenance=shop",
                "--no-maintenance-filter",
            ],
            &["graduate", "--stage", "deploy"],
            &["downgrade", "--database", "cloud-sql"],
            &["downgrade", "--share-billing-account"],
        ] {
            let err = Cli::try_parse_from(std::iter::once("zcd").chain(refused.iter().copied()))
                .expect_err("refused");
            assert_eq!(err.exit_code(), 2, "{refused:?}: {err}");
        }
    }

    #[test]
    fn every_stderr_line_is_masked() {
        let mut out = Vec::new();
        write_note(
            &mut out,
            &"PERMISSION_DENIED: user:dev@example.com on billingAccounts/000000-000000-000000",
        );
        let out = String::from_utf8(out).expect("utf-8");
        assert_eq!(
            out,
            "zcd: PERMISSION_DENIED: user:de…@example.com on billingAccounts/…-0000\n"
        );
    }
}
