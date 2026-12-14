//! `zcd audit [--project] [--profile full|ci] [--fail-on error|warning] [--json]`
//! (rules in `zcd_core::audit`).
//!
//! * Only reads Google Cloud. One line per rule: OK, ERROR, WARN, SKIPPED (perm or n/a) or
//!   UNKNOWN (a read failed), each finding with its fix.
//! * Exit code 1 when the report fails at `--fail-on` (default `warning`: any finding,
//!   or a rule that could not run); `--fail-on error` is what a deploy uses.
//! * `--profile ci` sends only the reads the CI identity may make; the other rules
//!   are `SKIPPED (perm)`, never an error.
//! * The project: `--project`, else `project` of `zcd.toml` in the working directory, else the
//!   shared host (`zcd-host=shared`, full profile only).
//! * Local facts come from the working directory: `zcd.toml`, nginx configs and
//!   `astro.config.*` of the build context (route prefix), `.github/workflows/*.yml`
//!   (pinned zcd), and `GOOGLE_APPLICATION_CREDENTIALS` (only its value; the file is
//!   never opened).

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use clap::{Args, ValueEnum};
use zcd_core::audit::{
    AuditInput, AuditPorts, AuditReport, LocalFacts, Outcome, Profile, Severity, SkipReason,
    SourceFile, run as run_audit,
};
use zcd_core::manifest::{Manifest, Recipe};
use zcd_core::ports::{PortError, ProjectId, ProjectState, ProjectsApi};
use zcd_core::reconcile::init::{HOST_SHARED, LABEL_HOST, QuotaScope};
use zcd_ext::ReqwestProbe;
use zcd_gcp::auth::{CREDENTIALS_ENV, GITHUB_ACTIONS_ENV};
use zcd_gcp::{
    ArRest, BillingRest, BudgetsRest, CloudSqlRest, ComputeRest, FirestoreRest, GcpClient,
    HostingRest, IamRest, LoggingRest, MonitoringRest, NetworkPolicy, ProjectsRest, RunRest,
    SchedulerRest, SecretsRest, ServiceUsageRest, StorageRest, WifRest,
};

use crate::commands::init::{ClientQuota, bootstrap_client, local_dist_sha256};

/// Largest local file the audit reads (configs are small; anything bigger is not one).
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// How deep the build context is searched for nginx configs.
const NGINX_SEARCH_DEPTH: usize = 3;
/// Directories never searched for nginx configs.
const SKIP_DIRS: [&str; 7] = [
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    ".git",
    ".astro",
];
/// Astro config names (`astro.config.*`).
const ASTRO_CONFIGS: [&str; 5] = [
    "astro.config.mjs",
    "astro.config.js",
    "astro.config.ts",
    "astro.config.mts",
    "astro.config.cjs",
];
/// Width of the level and rule columns.
const LEVEL_WIDTH: usize = 14;
const RULE_WIDTH: usize = 21;

/// `--profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    /// Every rule (a human's local audit).
    Full,
    /// Only what the CI identity may read; the rest is SKIPPED (perm).
    Ci,
}

/// `--fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOnArg {
    /// Fail on any finding or on a rule that could not run.
    Warning,
    /// Fail only on error findings (what a deploy does).
    Error,
}

/// `zcd audit` arguments.
#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    /// The zcd project (default: `project` of ./zcd.toml, else the one labelled
    /// zcd-host=shared).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// `ci` sends only the reads the CI identity may make; the other rules are skipped.
    #[arg(long, value_enum, default_value = "full")]
    pub profile: ProfileArg,
    /// Lowest finding severity that makes the exit code 1.
    #[arg(long, value_enum, default_value = "warning")]
    pub fail_on: FailOnArg,
    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,
}

impl AuditArgs {
    fn profile(&self) -> Profile {
        match self.profile {
            ProfileArg::Full => Profile::Full,
            ProfileArg::Ci => Profile::Ci,
        }
    }

    fn fail_on(&self) -> Severity {
        match self.fail_on {
            FailOnArg::Warning => Severity::Warning,
            FailOnArg::Error => Severity::Error,
        }
    }
}

/// What `zcd audit` prints and whether it exits with 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOutput {
    pub text: String,
    pub fails: bool,
}

// ---------------------------------------------------------------------------------------------
// Local facts
// ---------------------------------------------------------------------------------------------

/// A text file, `None` if it does not exist or is too large to be a config.
fn read_small(path: &Path) -> Result<Option<String>, String> {
    match fs::metadata(path) {
        Ok(meta) if !meta.is_file() || meta.len() > MAX_FILE_BYTES => return Ok(None),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    }
    match fs::read(path) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

/// `path` relative to `root` for messages, with `/` on every platform (as the repository spells
/// it); a path outside `root` as the system shows it.
fn shown(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(relative) => zcd_core::host::slash_path(relative),
        Err(_) => path.display().to_string(),
    }
}

fn source(root: &Path, path: &Path) -> Result<Option<SourceFile>, String> {
    Ok(read_small(path)?.map(|content| SourceFile {
        path: shown(root, path),
        content,
    }))
}

/// `*.conf` files below `dir`, `depth` levels deep, skipping dependency and output folders.
fn nginx_configs(root: &Path, dir: &Path, depth: usize, out: &mut Vec<SourceFile>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            if depth > 0 && !SKIP_DIRS.contains(&name.as_str()) && !name.starts_with('.') {
                nginx_configs(root, &path, depth - 1, out);
            }
        } else if meta.is_file()
            && name.ends_with(".conf")
            && let Ok(Some(file)) = source(root, &path)
        {
            out.push(file);
        }
    }
}

/// Reads the local facts of the app repository at `root` (the working directory).
pub fn local_facts(root: &Path) -> Result<LocalFacts, String> {
    let manifest = match read_small(&root.join("zcd.toml"))? {
        Some(text) => {
            Some(Manifest::from_toml_str(&text).map_err(|err| format!("zcd.toml: {err}"))?)
        }
        None => None,
    };
    let dist = local_dist_sha256();
    let mut facts = LocalFacts {
        zcd_version: env!("CARGO_PKG_VERSION").to_owned(),
        zcd_sha256: dist.clone().ok().flatten(),
        zcd_dist_error: dist.err(),
        credentials_env: std::env::var_os(CREDENTIALS_ENV)
            .map(|value| value.to_string_lossy().into_owned()),
        github_actions: std::env::var_os(GITHUB_ACTIONS_ENV).is_some_and(|value| value == "true"),
        ..LocalFacts::default()
    };
    // Prefix files matter only for a routed static app.
    if let Some(manifest) = &manifest
        && manifest.recipe == Recipe::Static
        && manifest.route.is_some()
    {
        let context = root.join(&manifest.build.context);
        nginx_configs(root, &context, NGINX_SEARCH_DEPTH, &mut facts.nginx_configs);
        for name in ASTRO_CONFIGS {
            if let Some(file) = source(root, &context.join(name))? {
                facts.astro_configs.push(file);
            }
        }
    }
    let workflows = root.join(".github").join("workflows");
    if let Ok(entries) = fs::read_dir(&workflows) {
        let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        paths.sort();
        for path in paths {
            let yaml = path
                .extension()
                .is_some_and(|ext| ext == "yml" || ext == "yaml");
            if yaml && let Some(file) = source(root, &path)? {
                facts.workflows.push(file);
            }
        }
    }
    facts.manifest = manifest;
    Ok(facts)
}

// ---------------------------------------------------------------------------------------------
// Project
// ---------------------------------------------------------------------------------------------

/// `--project`, else `project` of zcd.toml, else the single shared host (full profile only).
/// Switches the quota project to it.
pub async fn resolve_project(
    projects: &dyn ProjectsApi,
    quota: &dyn QuotaScope,
    requested: Option<&ProjectId>,
    manifest: Option<&Manifest>,
    profile: Profile,
) -> Result<ProjectId, String> {
    let from_manifest = match manifest.and_then(|m| m.project.as_deref()) {
        Some(id) => Some(ProjectId::parse(id).map_err(|err| format!("zcd.toml: {err}"))?),
        None => None,
    };
    let project = match (requested, from_manifest) {
        (Some(id), _) => id.clone(),
        (None, Some(id)) => id,
        (None, None) if profile == Profile::Ci => {
            return Err("--profile ci needs --project (or `project` in zcd.toml)".to_owned());
        }
        (None, None) => {
            quota.bootstrap();
            let mut hosts: Vec<ProjectId> = projects
                .search_by_label(LABEL_HOST, Some(HOST_SHARED))
                .await
                .map_err(|err| format!("cannot search for the shared host project: {err}"))?
                .into_iter()
                .filter(|project| project.state == ProjectState::Active)
                .map(|project| project.id)
                .collect();
            match hosts.len() {
                0 => {
                    return Err(
                        "no shared zcd host project (zcd-host=shared); pass --project".into(),
                    );
                }
                1 => hosts.remove(0),
                _ => {
                    let ids: Vec<String> = hosts.iter().map(ToString::to_string).collect();
                    return Err(format!(
                        "several shared zcd host projects: {}; pass --project",
                        ids.join(", ")
                    ));
                }
            }
        }
    };
    quota.use_project(&project);
    Ok(project)
}

// ---------------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------------

fn line(out: &mut String, level: &str, rule: &str, text: &str) {
    let _ = writeln!(out, "{level:<LEVEL_WIDTH$} {rule:<RULE_WIDTH$} {text}");
}

/// The text `zcd audit` prints.
pub fn render(report: &AuditReport, fail_on: Severity) -> String {
    let profile = match report.profile {
        Profile::Full => "full",
        Profile::Ci => "ci",
    };
    let mut out = format!(
        "zcd audit: project {} (profile {profile})\n\n",
        report.project
    );
    let indent = LEVEL_WIDTH + RULE_WIDTH + 2;
    let (mut ok, mut errors, mut warnings, mut infos, mut skipped, mut unknown) =
        (0, 0, 0, 0, 0, 0);
    for result in &report.results {
        let rule = result.rule.as_str();
        match &result.outcome {
            Outcome::Pass => {
                ok += 1;
                line(&mut out, "OK", rule, result.rule.summary());
            }
            Outcome::Findings { findings } => {
                for finding in findings {
                    let level = match finding.severity {
                        Severity::Error => {
                            errors += 1;
                            "ERROR"
                        }
                        Severity::Warning => {
                            warnings += 1;
                            "WARN"
                        }
                        Severity::Info => {
                            infos += 1;
                            "INFO"
                        }
                    };
                    line(
                        &mut out,
                        level,
                        rule,
                        &format!("{}: {}", finding.resource, finding.message),
                    );
                    let _ = writeln!(out, "{:indent$}fix: {}", "", finding.fix);
                }
            }
            Outcome::Skipped { reason, message } => {
                skipped += 1;
                let level = match reason {
                    SkipReason::Perm => "SKIPPED (perm)",
                    SkipReason::NotApplicable => "SKIPPED (n/a)",
                };
                line(&mut out, level, rule, message);
            }
            Outcome::Unknown { message } => {
                unknown += 1;
                line(&mut out, "UNKNOWN", rule, message);
            }
        }
    }
    let _ = writeln!(
        out,
        "\n{} rules: {ok} OK, {skipped} SKIPPED, {unknown} UNKNOWN; findings: {errors} ERROR, \
         {warnings} WARN{}",
        report.results.len(),
        if infos > 0 {
            format!(", {infos} INFO")
        } else {
            String::new()
        }
    );
    if report.fails(fail_on) {
        let _ = writeln!(
            out,
            "Fix the ERROR and WARN lines (UNKNOWN: run again), then run `zcd audit --project {}` \
             again.",
            report.project
        );
    }
    out
}

/// Resolves the project, audits it and renders the report.
pub async fn audit(
    ports: AuditPorts<'_>,
    args: &AuditArgs,
    project: ProjectId,
    local: LocalFacts,
    now: SystemTime,
) -> Result<AuditOutput, String> {
    let mut input = AuditInput::new(project, args.profile(), now);
    input.local = local;
    let report = run_audit(ports, &input).await;
    output(&report, args)
}

/// The report as `zcd audit` prints it (table or JSON). Findings quote IAM members
/// (`user:<e-mail>`) and Google errors: masked in the table, and string by string in JSON.
fn output(report: &AuditReport, args: &AuditArgs) -> Result<AuditOutput, String> {
    let encode = |err: serde_json::Error| format!("cannot encode the report: {err}");
    let text = if args.json {
        zcd_core::redact::json_text(&serde_json::to_string_pretty(report).map_err(encode)?)
    } else {
        zcd_core::redact::text(&render(report, args.fail_on()))
    };
    Ok(AuditOutput {
        text,
        fails: report.fails(args.fail_on()),
    })
}

// ---------------------------------------------------------------------------------------------
// Real adapters
// ---------------------------------------------------------------------------------------------

/// Owned real adapters for one project (also the embedded audit of `zcd deploy`).
pub struct Apis {
    projects: ProjectsRest,
    run: RunRest,
    hosting: HostingRest,
    billing: BillingRest,
    budgets: BudgetsRest,
    ar: ArRest,
    storage: StorageRest,
    monitoring: MonitoringRest,
    service_usage: ServiceUsageRest,
    logging: LoggingRest,
    compute: ComputeRest,
    iam: IamRest,
    wif: WifRest,
    secrets: SecretsRest,
    scheduler: SchedulerRest,
    firestore: FirestoreRest,
    cloudsql: CloudSqlRest,
    http: ReqwestProbe,
}

impl Apis {
    /// REST adapters over `client`; `project` is the Hosting site's project.
    pub fn new(
        client: &Arc<GcpClient>,
        project: &ProjectId,
        network: NetworkPolicy,
    ) -> Result<Self, PortError> {
        Self::with_hosting(
            client,
            HostingRest::new(client.clone(), project.clone()),
            network,
        )
    }

    /// REST adapters over `client` with a Hosting adapter bound to no project (reads across
    /// projects: the dashboard's project search).
    pub fn unbound(client: &Arc<GcpClient>, network: NetworkPolicy) -> Result<Self, PortError> {
        Self::with_hosting(client, HostingRest::unbound(client.clone()), network)
    }

    fn with_hosting(
        client: &Arc<GcpClient>,
        hosting: HostingRest,
        network: NetworkPolicy,
    ) -> Result<Self, PortError> {
        Ok(Self {
            projects: ProjectsRest::new(client.clone()),
            run: RunRest::new(client.clone()),
            hosting,
            billing: BillingRest::new(client.clone()),
            budgets: BudgetsRest::new(client.clone()),
            ar: ArRest::new(client.clone()),
            storage: StorageRest::new(client.clone()),
            monitoring: MonitoringRest::new(client.clone()),
            service_usage: ServiceUsageRest::new(client.clone()),
            logging: LoggingRest::new(client.clone()),
            compute: ComputeRest::new(client.clone())?,
            iam: IamRest::new(client.clone()),
            wif: WifRest::new(client.clone()),
            secrets: SecretsRest::new(client.clone()),
            scheduler: SchedulerRest::new(client.clone()),
            firestore: FirestoreRest::new(client.clone()),
            cloudsql: CloudSqlRest::new(client.clone()),
            http: ReqwestProbe::new(network, std::time::Duration::from_secs(30))?,
        })
    }

    /// Firestore databases and rules (the dashboard's Data screen too).
    pub fn firestore(&self) -> &dyn zcd_core::ports::FirestoreApi {
        &self.firestore
    }

    /// Borrowed view for the rules.
    pub fn ports(&self) -> AuditPorts<'_> {
        AuditPorts {
            projects: &self.projects,
            run: &self.run,
            hosting: &self.hosting,
            billing: &self.billing,
            budgets: &self.budgets,
            ar: &self.ar,
            objects: &self.storage,
            buckets: &self.storage,
            monitoring: &self.monitoring,
            service_usage: &self.service_usage,
            logging: &self.logging,
            compute: &self.compute,
            iam: &self.iam,
            wif: &self.wif,
            secrets: &self.secrets,
            scheduler: &self.scheduler,
            http: &self.http,
            firestore: Some(&self.firestore),
            cloudsql: Some(&self.cloudsql),
        }
    }
}

/// `zcd audit` with the real adapters, run in the working directory.
pub async fn run(args: &AuditArgs, network: NetworkPolicy) -> Result<AuditOutput, String> {
    let root = std::env::current_dir()
        .map_err(|err| format!("cannot read the working directory: {err}"))?;
    let local = local_facts(&root)?;
    let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
    let quota = ClientQuota(Arc::clone(&client));
    let project = resolve_project(
        &ProjectsRest::new(client.clone()),
        &quota,
        args.project.as_ref(),
        local.manifest.as_ref(),
        args.profile(),
    )
    .await?;
    let apis = Apis::new(&client, &project, network).map_err(|err| err.to_string())?;
    audit(apis.ports(), args, project, local, SystemTime::now()).await
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::audit::{Finding, RuleId, RuleResult};
    use zcd_core::ports::{Project, ProjectNumber};
    use zcd_core::reconcile::init::FixedQuota;
    use zcd_testkit::{
        FakeAr, FakeBilling, FakeBuckets, FakeBudgets, FakeCompute, FakeHosting, FakeHttpProbe,
        FakeIam, FakeLogging, FakeMonitoring, FakeProjects, FakeRun, FakeSecrets, FakeServiceUsage,
        FakeStateStore, FakeWorkloadIdentity, block_on,
    };

    use super::*;

    fn project_id() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    fn args(profile: ProfileArg, fail_on: FailOnArg, json: bool) -> AuditArgs {
        AuditArgs {
            project: Some(project_id()),
            profile,
            fail_on,
            json,
        }
    }

    fn host(labels: &[(&str, &str)]) -> Project {
        Project {
            id: project_id(),
            number: ProjectNumber(123_456_789_012),
            display_name: "zcd home".into(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        }
    }

    #[test]
    fn the_project_comes_from_the_flag_the_manifest_or_the_shared_label() {
        let projects = FakeProjects::new().with_project(host(&[(LABEL_HOST, HOST_SHARED)]));
        let other = ProjectId::parse("zcd-other-000001").expect("project");
        let resolved = block_on(resolve_project(
            &projects,
            &FixedQuota,
            Some(&other),
            None,
            Profile::Full,
        ));
        assert_eq!(resolved, Ok(other));
        let manifest = Manifest::from_toml_str(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-third-000002\"\n",
        )
        .expect("manifest");
        let resolved = block_on(resolve_project(
            &projects,
            &FixedQuota,
            None,
            Some(&manifest),
            Profile::Ci,
        ));
        assert_eq!(
            resolved.map(|p| p.to_string()),
            Ok("zcd-third-000002".into())
        );
        let resolved = block_on(resolve_project(
            &projects,
            &FixedQuota,
            None,
            None,
            Profile::Full,
        ));
        assert_eq!(resolved, Ok(project_id()));
        let refused = block_on(resolve_project(
            &projects,
            &FixedQuota,
            None,
            None,
            Profile::Ci,
        ));
        assert!(refused.expect_err("ci").contains("--project"));
    }

    fn report(results: Vec<RuleResult>) -> AuditReport {
        AuditReport {
            project: project_id(),
            profile: Profile::Ci,
            results,
        }
    }

    #[test]
    fn a_persons_member_and_a_billing_account_are_masked_in_the_table_and_json() {
        let report = report(vec![RuleResult {
            rule: RuleId::NeonKeySecret,
            severity: Severity::Error,
            outcome: Outcome::Findings {
                findings: vec![Finding::new(
                    RuleId::NeonKeySecret,
                    "secret zcd-neon-api-key",
                    "user:dev@example.com has roles/secretmanager.secretAccessor\n\
                     ab@example.com, budget of billingAccounts/000000-000000-000000",
                    "remove it",
                )],
            },
        }]);
        for json in [false, true] {
            let output =
                output(&report, &args(ProfileArg::Ci, FailOnArg::Error, json)).expect("output");
            for full in ["dev@example.com", "ab@example.com", "000000-000000-000000"] {
                assert!(!output.text.contains(full), "{full}:\n{}", output.text);
            }
            assert!(
                output.text.contains("user:de…@example.com has"),
                "{}",
                output.text
            );
            if json {
                let value: serde_json::Value =
                    serde_json::from_str(&output.text).expect("valid JSON");
                assert!(
                    value
                        .to_string()
                        .contains("\\n…@example.com, budget of billingAccounts/…-0000")
                );
            }
        }
    }

    #[test]
    fn render_shows_every_rule_with_its_level_and_fix() {
        let report = report(vec![
            RuleResult {
                rule: RuleId::MinInstances,
                severity: Severity::Error,
                outcome: Outcome::Findings {
                    findings: vec![Finding::new(
                        RuleId::MinInstances,
                        "service blog (europe-west1)",
                        "min-instances is 1",
                        "set `min_instances = 0`",
                    )],
                },
            },
            RuleResult {
                rule: RuleId::MaxInstances,
                severity: Severity::Error,
                outcome: Outcome::Pass,
            },
            RuleResult {
                rule: RuleId::LogRetention,
                severity: Severity::Error,
                outcome: Outcome::Skipped {
                    reason: SkipReason::Perm,
                    message: "the CI identity has no logging.buckets.get".into(),
                },
            },
            RuleResult {
                rule: RuleId::Images,
                severity: Severity::Error,
                outcome: Outcome::Unknown {
                    message: "AR: service unavailable".into(),
                },
            },
        ]);
        let text = render(&report, Severity::Warning);
        let expected = "\
zcd audit: project zcd-home-4f2a1c (profile ci)

ERROR          min-instances         service blog (europe-west1): min-instances is 1
                                     fix: set `min_instances = 0`
OK             max-instances         Cloud Run max-instances is at most 2
SKIPPED (perm) log-retention         the CI identity has no logging.buckets.get
UNKNOWN        images                AR: service unavailable

4 rules: 1 OK, 1 SKIPPED, 1 UNKNOWN; findings: 1 ERROR, 0 WARN
Fix the ERROR and WARN lines (UNKNOWN: run again), then run `zcd audit --project zcd-home-4f2a1c` again.
";
        assert_eq!(text, expected);
    }

    struct Fakes {
        projects: FakeProjects,
        run: FakeRun,
        hosting: FakeHosting,
        billing: FakeBilling,
        budgets: FakeBudgets,
        ar: FakeAr,
        objects: FakeStateStore,
        buckets: FakeBuckets,
        monitoring: FakeMonitoring,
        service_usage: FakeServiceUsage,
        logging: FakeLogging,
        compute: FakeCompute,
        iam: FakeIam,
        wif: FakeWorkloadIdentity,
        secrets: FakeSecrets,
        scheduler: zcd_testkit::FakeScheduler,
        firestore: zcd_testkit::FakeFirestore,
        http: FakeHttpProbe,
    }

    impl Fakes {
        fn ports(&self) -> AuditPorts<'_> {
            AuditPorts {
                projects: &self.projects,
                run: &self.run,
                hosting: &self.hosting,
                billing: &self.billing,
                budgets: &self.budgets,
                ar: &self.ar,
                objects: &self.objects,
                buckets: &self.buckets,
                monitoring: &self.monitoring,
                service_usage: &self.service_usage,
                logging: &self.logging,
                compute: &self.compute,
                iam: &self.iam,
                wif: &self.wif,
                secrets: &self.secrets,
                scheduler: &self.scheduler,
                http: &self.http,
                firestore: Some(&self.firestore),
                cloudsql: None,
            }
        }
    }

    /// A project that `zcd init` never touched: no kill switch, no state, no budget.
    fn bare() -> Fakes {
        Fakes {
            projects: FakeProjects::new().with_project(host(&[(LABEL_HOST, HOST_SHARED)])),
            run: FakeRun::new(),
            hosting: FakeHosting::new(),
            billing: FakeBilling::new(),
            budgets: FakeBudgets::new(),
            ar: FakeAr::new(),
            objects: FakeStateStore::new(),
            buckets: FakeBuckets::new(),
            monitoring: FakeMonitoring::new(),
            service_usage: FakeServiceUsage::new(),
            logging: FakeLogging::new(),
            compute: FakeCompute::new(),
            iam: FakeIam::new(),
            wif: FakeWorkloadIdentity::new(),
            secrets: FakeSecrets::new(),
            scheduler: zcd_testkit::FakeScheduler::new(),
            firestore: zcd_testkit::FakeFirestore::new(),
            http: FakeHttpProbe::new(),
        }
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_794_301_200)
    }

    #[test]
    fn a_project_without_kill_switch_fails_the_audit() {
        let fakes = bare();
        let local = LocalFacts {
            zcd_version: "0.1.0".into(),
            ..LocalFacts::default()
        };
        let output = block_on(audit(
            fakes.ports(),
            &args(ProfileArg::Full, FailOnArg::Warning, false),
            project_id(),
            local.clone(),
            now(),
        ))
        .expect("audit");
        assert!(output.fails);
        assert!(
            output.text.contains(
                "ERROR          kill-switch           service zcd-killswitch (us-central1): the \
                 project has no kill switch"
            ),
            "{}",
            output.text
        );
        // In CI the same project is refused by the deploy only on errors; it has one.
        let output = block_on(audit(
            fakes.ports(),
            &args(ProfileArg::Ci, FailOnArg::Error, true),
            project_id(),
            local,
            now(),
        ))
        .expect("audit");
        assert!(output.fails);
        let json: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert_eq!(json["profile"], "ci");
        let kill_switch = json["results"]
            .as_array()
            .expect("results")
            .iter()
            .find(|result| result["rule"] == "kill-switch")
            .expect("kill-switch");
        assert_eq!(kill_switch["status"], "findings");
        let budget = json["results"]
            .as_array()
            .expect("results")
            .iter()
            .find(|result| result["rule"] == "budget")
            .expect("budget");
        assert_eq!(budget["status"], "skipped");
        assert_eq!(budget["reason"], "perm");
    }

    #[test]
    fn local_facts_read_the_app_repository() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::write(
            root.join("zcd.toml"),
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n[route]\ndomain = \
             \"example.com\"\npath = \"/blog\"\n",
        )
        .expect("manifest");
        fs::create_dir_all(root.join("site")).expect("dir");
        fs::write(
            root.join("site/nginx.conf"),
            "server { rewrite ^/blog(?:/(.*))?$ /$1 last; }\n",
        )
        .expect("nginx");
        fs::create_dir_all(root.join("node_modules/x")).expect("dir");
        fs::write(root.join("node_modules/x/ignored.conf"), "server {}").expect("ignored");
        fs::write(
            root.join("astro.config.mjs"),
            "export default { base: '/blog' }",
        )
        .expect("astro");
        fs::create_dir_all(root.join(".github/workflows")).expect("dir");
        fs::write(
            root.join(".github/workflows/zcd-deploy.yml"),
            "env:\n  ZCD_VERSION: 0.1.0\n",
        )
        .expect("workflow");
        let facts = local_facts(root).expect("facts");
        assert_eq!(
            facts.manifest.as_ref().map(|m| m.name.as_str()),
            Some("blog")
        );
        let nginx: Vec<&str> = facts
            .nginx_configs
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(nginx, ["site/nginx.conf"]);
        assert_eq!(facts.astro_configs[0].path, "astro.config.mjs");
        assert_eq!(facts.workflows[0].path, ".github/workflows/zcd-deploy.yml");
        assert_eq!(facts.zcd_version, env!("CARGO_PKG_VERSION"));

        fs::write(root.join("zcd.toml"), "schema = 1\nname = \"Bad Name\"\n").expect("bad");
        assert!(
            local_facts(root)
                .expect_err("invalid")
                .starts_with("zcd.toml:")
        );
        let empty = tempfile::tempdir().expect("tempdir");
        assert_eq!(local_facts(empty.path()).expect("facts").manifest, None);
    }
}
