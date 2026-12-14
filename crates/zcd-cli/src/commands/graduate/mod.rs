//! `zcd graduate` and `zcd downgrade`: the flags of both commands.
//!
//! Every flag is parsed, the app's zcd.toml loaded and both turned into the request of the
//! reconciler. `zcd graduate` and `zcd downgrade` plan the next (or the given) stage of the
//! move.

pub mod ci;
pub mod create;
pub mod switch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use clap::builder::{PossibleValuesParser, TypedValueParser};
use zcd_core::changes::RepoFiles;
use zcd_core::manifest::Manifest;
use zcd_core::ports::BillingAccountId;
use zcd_core::reconcile::graduate::{BillingChoice, DowngradeDatabase, GraduateRequest, Stage};
use zcd_core::store::DirRepo;

/// Flags shared by `zcd graduate` and `zcd downgrade`.
#[derive(Debug, Args)]
pub struct StageArgs {
    /// The app's repository, with its zcd.toml.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// Plan this stage (default: the next unfinished one).
    #[arg(
        long,
        value_name = "STAGE",
        value_parser = PossibleValuesParser::new(Stage::ALL.map(Stage::as_str))
            .try_map(|text| text.parse::<Stage>())
    )]
    pub stage: Option<Stage>,
    /// After an interruption: plan the stage again. The same as a plain run (every plan of a
    /// stage starts from its first unfinished step); kept because zcd's messages name it.
    #[arg(long, conflicts_with = "abort")]
    pub resume: bool,
    /// Take the move back (not with --stage or --confirm). Refused once the switch stage has
    /// made the new database writable: users may have written to it; finish the switch with
    /// --resume, then move back the other way.
    #[arg(long, conflicts_with_all = ["stage", "confirm"])]
    pub abort: bool,
    /// Also delete the data the move leaves behind (cannot be undone): only the app's own
    /// documents in a shared Firestore database, or the Cloud SQL instance after an export. Must
    /// repeat the app name.
    #[arg(long, value_name = "NAME")]
    pub delete_data: Option<String>,
    /// Consent to the cleanup stage, which deletes the old services, images, secrets and CI
    /// access and makes a redirect to the app's own domain permanent (301). Must repeat the app
    /// name.
    #[arg(long, value_name = "NAME")]
    pub confirm: Option<String>,
    /// Allow the fallback domain move when the new site cannot take the domain alongside the old
    /// one: about 35 minutes of errors while the domain and its certificate move. Must repeat the
    /// app name.
    #[arg(long, value_name = "NAME")]
    pub accept_downtime: Option<String>,
    /// Skip maintenance mode while the data moves: writes in that window may be lost. Must
    /// repeat the app name.
    #[arg(long, value_name = "NAME")]
    pub no_maintenance: Option<String>,
    /// Keep the database read-only while the data moves but serve no maintenance page: users
    /// see the app's own errors on writes.
    #[arg(long, conflicts_with = "no_maintenance")]
    pub no_maintenance_filter: bool,
}

impl StageArgs {
    fn into_request(
        self,
        manifest: Manifest,
        billing: Option<BillingChoice>,
        accept_hard_stop: Option<String>,
        database: Option<DowngradeDatabase>,
        new_project_suffix: String,
    ) -> GraduateRequest {
        GraduateRequest {
            manifest,
            billing,
            stage: self.stage,
            resume: self.resume,
            abort: self.abort,
            delete_data: self.delete_data,
            confirm: self.confirm,
            accept_downtime: self.accept_downtime,
            no_maintenance: self.no_maintenance,
            no_maintenance_filter: self.no_maintenance_filter,
            accept_hard_stop,
            database,
            new_project_suffix,
        }
    }
}

/// `zcd graduate`.
#[derive(Debug, Args)]
pub struct GraduateArgs {
    /// The app: the `name` of its zcd.toml (default: the zcd.toml in the current directory).
    pub app: Option<String>,
    /// Billing account of the app's paid project, its full ID. Use another account than the one
    /// of your zero-cost projects: the free tier is per account, and the app's minimum instances
    /// would use it up.
    #[arg(
        long,
        value_name = "ID",
        value_parser = parse_billing_account,
        conflicts_with = "share_billing_account"
    )]
    pub billing_account: Option<BillingAccountId>,
    /// Bill the paid project to the account of your zero-cost projects. They share its free tier
    /// with the app, may start paying, and their kill switch may close them.
    #[arg(long)]
    pub share_billing_account: bool,
    /// Consent to `on_ceiling = "unlink"` in [graduate]: at the ceiling the kill switch unlinks
    /// billing of the paid project, which stops everything in it. Must repeat the app name.
    #[arg(long, value_name = "NAME")]
    pub accept_hard_stop: Option<String>,
    #[command(flatten)]
    pub stage: StageArgs,
}

impl GraduateArgs {
    /// The reconciler's request for the app of `manifest`.
    fn into_request(self, manifest: Manifest, new_project_suffix: String) -> GraduateRequest {
        let billing = match (self.billing_account, self.share_billing_account) {
            (Some(id), _) => Some(BillingChoice::Own(id)),
            (None, true) => Some(BillingChoice::Shared),
            (None, false) => None,
        };
        self.stage.into_request(
            manifest,
            billing,
            self.accept_hard_stop,
            None,
            new_project_suffix,
        )
    }
}

/// `zcd downgrade`.
#[derive(Debug, Args)]
pub struct DowngradeArgs {
    /// The app: the `name` of its zcd.toml (default: the zcd.toml in the current directory).
    pub app: Option<String>,
    /// Where a Cloud SQL database goes: a Neon database linked with `zcd neon link` that holds
    /// no tables yet, or Firestore.
    #[arg(
        long,
        value_name = "DATABASE",
        value_parser = PossibleValuesParser::new(
            DowngradeDatabase::ALL.map(DowngradeDatabase::as_str)
        )
        .try_map(|text| text.parse::<DowngradeDatabase>())
    )]
    pub database: Option<DowngradeDatabase>,
    #[command(flatten)]
    pub stage: StageArgs,
}

/// `--billing-account`: only the full ID, in Google's upper-case spelling.
fn parse_billing_account(text: &str) -> Result<BillingAccountId, String> {
    let id = text.trim();
    let id = id.strip_prefix("billingAccounts/").unwrap_or(id);
    if zcd_core::redact::is_billing_account_id(id) {
        Ok(BillingAccountId(id.to_ascii_uppercase()))
    } else {
        Err("expected the full billing account ID, XXXXXX-XXXXXX-XXXXXX".to_owned())
    }
}

/// The zcd.toml in `dir`; a given app name must be its `name`.
fn load_manifest(dir: &Path, app: Option<&str>) -> Result<Manifest, String> {
    let repo = DirRepo::open(dir).map_err(|err| err.to_string())?;
    let manifest = crate::commands::deploy::read_manifest(&repo)?;
    match app {
        Some(app) if app != manifest.name => Err(format!(
            "app {app} is not the app of {}: its zcd.toml names {}",
            repo.id(),
            manifest.name
        )),
        _ => Ok(manifest),
    }
}

/// Runs `zcd graduate`.
pub fn graduate(args: GraduateArgs) -> ExitCode {
    let manifest = match load_manifest(&args.stage.dir, args.app.as_deref()) {
        Ok(manifest) => manifest,
        Err(err) => return crate::fail(err),
    };
    let repo = match create::repo(&args.stage.dir) {
        Ok(repo) => repo,
        Err(err) => return crate::fail(err),
    };
    let request = args.into_request(manifest, crate::commands::init::random_suffix());
    let store = match crate::plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let mut apis = match create::google_apis(zcd_gcp::NetworkPolicy::from_env(), Some(repo), None) {
        Ok(apis) => apis,
        Err(err) => return crate::fail(err),
    };
    match crate::block_on(create::plan(
        &mut apis,
        &request,
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => crate::print_stdout(text.trim_end()),
        Some(Err(err)) => crate::fail_with(err.code, err.message),
    }
}

/// Runs `zcd downgrade`.
pub fn downgrade(args: DowngradeArgs) -> ExitCode {
    let manifest = match load_manifest(&args.stage.dir, args.app.as_deref()) {
        Ok(manifest) => manifest,
        Err(err) => return crate::fail(err),
    };
    let repo = match create::repo(&args.stage.dir) {
        Ok(repo) => repo,
        Err(err) => return crate::fail(err),
    };
    let request = args.stage.into_request(
        manifest,
        None,
        None,
        args.database,
        crate::commands::init::random_suffix(),
    );
    let store = match crate::plan_store() {
        Ok(store) => store,
        Err(code) => return code,
    };
    let mut apis = match create::google_apis(zcd_gcp::NetworkPolicy::from_env(), Some(repo), None) {
        Ok(apis) => apis,
        Err(err) => return crate::fail(err),
    };
    match crate::block_on(create::plan_down(
        &mut apis,
        &request,
        &store,
        std::time::SystemTime::now(),
    )) {
        None => ExitCode::FAILURE,
        Some(Ok(text)) => crate::print_stdout(text.trim_end()),
        Some(Err(err)) => crate::fail_with(err.code, err.message),
    }
}
