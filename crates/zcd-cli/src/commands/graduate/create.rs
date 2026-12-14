//! The real adapters of `zcd graduate` and the text of its plans, for the create stage and for
//! `zcd apply` of a graduate plan.
//!
//! One HTTP client serves both projects of the move. It starts without a quota project; the
//! reconciler sets a route per target project ([`ClientQuota`]): calls into the paid project send
//! none until its billing is linked, every other call sends the zero-cost project.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use zcd_core::audit::LocalFacts;
use zcd_core::changes::RepoFiles;
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{
    AlertingApi, ArApi, AssetApi, BillingApi, BucketsApi, BudgetsApi, CatalogApi, CloudSqlApi,
    ComputeApi, DnsApi, FirebaseApi, FirestoreApi, FirestoreDataApi, GitHubApi, HostingApi,
    HttpProbe, IamApi, IdTokenSource, ImageBuilder, ImageCopyFallback, ImageRegistry, LoggingApi,
    MonitoringApi, OciRegistryApi, PortError, ProjectId, ProjectsApi, PubSubApi, RemoteBranchFile,
    RunApi, RunJobsApi, SchedulerApi, SecretValue, SecretsApi, ServiceUsageApi, StateStore,
    WorkloadIdentityApi,
};
use zcd_core::preview::PasswordSource;
use zcd_core::reconcile::graduate::create::paid_project_of;
use zcd_core::reconcile::graduate::{
    Direction, GraduateApplied, GraduateError, GraduatePlan, GraduatePorts, GraduateRequest,
    apply_downgrade, apply_graduate, plan_downgrade, plan_graduate,
};
use zcd_core::reconcile::init::DistBinary;
use zcd_core::reconcile::{Clock, Pause};
use zcd_core::store::DirRepo;
use zcd_ext::{DockerHubRegistry, GitHubRest, ReqwestProbe};
use zcd_gcp::firestore_data::FirestoreDataRest;
use zcd_gcp::http::GcpClient;
use zcd_gcp::oci::OciRest;
use zcd_gcp::{
    AlertingRest, ArRest, AssetRest, BillingRest, BudgetsRest, CatalogRest, CloudSqlRest,
    ComputeRest, FirebaseRest, FirestoreRest, HostingRest, IamRest, LoggingRest, MonitoringRest,
    NetworkPolicy, ProjectsRest, PubSubRest, RunJobsRest, RunRest, SchedulerRest, SecretsRest,
    ServiceUsageRest, StorageRest, WifRest,
};

use crate::commands::audit::{self as audit_cmd, local_facts};
use crate::commands::deploy::{CliAudit, OsPasswords};
use crate::commands::domain::DirDnsBackups;
use crate::commands::init::{ClientQuota, bootstrap_client, local_dist};
use crate::docker::DockerBuildx;
use crate::docker_app::{DockerAppBuilder, DockerSmoke};
use crate::docker_imagetools::DockerImagetools;
use crate::git_remote::GitRemoteBranch;
use crate::pause::TokioPause;

/// Time limit of one HTTP probe of the new address.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// The system clock.
struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// How long `gcloud auth print-identity-token` may take.
const ID_TOKEN_TIMEOUT: Duration = Duration::from_secs(60);

/// ID tokens of the person's gcloud account for the closed new service: `gcloud auth
/// print-identity-token`, the way Google documents testing a private Cloud Run service. A user
/// account's token names gcloud as its audience; Cloud Run accepts it for a member with
/// `run.invoker` (the project owner has it). The token is never printed or logged.
struct GcloudIdTokens {
    network: NetworkPolicy,
}

#[async_trait]
impl IdTokenSource for GcloudIdTokens {
    async fn id_token(&self, audience: &str) -> Result<SecretValue, PortError> {
        if self.network.is_offline() {
            return Err(PortError::Unavailable {
                message: format!("ZCD_OFFLINE is set: no ID token for {audience}"),
            });
        }
        let mut command = tokio::process::Command::new(zcd_gcp::program::resolve("gcloud"));
        command
            .args(["auth", "print-identity-token"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(ID_TOKEN_TIMEOUT, crate::process::output(&mut command))
            .await
            .map_err(|_| PortError::Unavailable {
                message: "gcloud auth print-identity-token did not finish in 60 s".to_owned(),
            })?
            .map_err(|err| PortError::FailedPrecondition {
                message: format!(
                    "cannot run gcloud: {err} (zcd checks the closed new service of {audience} \
                     with the ID token of your gcloud account)"
                ),
            })?;
        let token = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !output.status.success() || token.is_empty() || token.contains(char::is_whitespace) {
            // stderr names the problem (no account, expired login), never a token.
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "gcloud auth print-identity-token failed: {}; run `gcloud auth login`",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            });
        }
        Ok(SecretValue::new(token.into_bytes()))
    }
}

/// Every adapter `zcd graduate` needs, owned.
pub struct GraduateApis {
    projects: Arc<dyn ProjectsApi>,
    billing: Arc<dyn BillingApi>,
    budgets: Arc<dyn BudgetsApi>,
    service_usage: Arc<dyn ServiceUsageApi>,
    firebase: Arc<dyn FirebaseApi>,
    logging: Arc<dyn LoggingApi>,
    iam: Arc<dyn IamApi>,
    buckets: Arc<dyn BucketsApi>,
    objects: Arc<dyn StateStore>,
    ar: Arc<dyn ArApi>,
    builder: Arc<dyn ImageBuilder>,
    app_builder: Arc<DockerAppBuilder>,
    run: Arc<dyn RunApi>,
    pubsub: Arc<dyn PubSubApi>,
    alerting: Arc<dyn AlertingApi>,
    hosting: Arc<dyn HostingApi>,
    compute: Arc<dyn ComputeApi>,
    secrets: Arc<dyn SecretsApi>,
    passwords: Arc<dyn PasswordSource>,
    registry: Arc<dyn ImageRegistry>,
    wif: Arc<dyn WorkloadIdentityApi>,
    scheduler: Arc<dyn SchedulerApi>,
    github: Arc<dyn GitHubApi>,
    firestore: Arc<dyn FirestoreApi>,
    monitoring: Arc<dyn MonitoringApi>,
    asset: Arc<dyn AssetApi>,
    probe: Arc<dyn HttpProbe>,
    smoke: Arc<DockerSmoke>,
    id_tokens: GcloudIdTokens,
    audit: CliAudit,
    /// Cloudflare: only for a plan that writes DNS (the switch stage's domain move).
    dns: Option<Arc<dyn DnsApi>>,
    dns_backups: DirDnsBackups,
    cloudsql: Arc<dyn CloudSqlApi>,
    run_jobs: Arc<dyn RunJobsApi>,
    oci: Arc<dyn OciRegistryApi>,
    image_copy: Arc<dyn ImageCopyFallback>,
    firestore_data: Arc<dyn FirestoreDataApi>,
    catalog: Arc<dyn CatalogApi>,
    remote: Arc<dyn RemoteBranchFile>,
    repo: Option<DirRepo>,
    sources: KillswitchSources,
    dist: DistBinary,
    pause: Arc<dyn Pause>,
    clock: SystemClock,
    quota: ClientQuota,
    client: Arc<GcpClient>,
    network: NetworkPolicy,
    local: LocalFacts,
}

impl GraduateApis {
    /// Binds the Hosting adapter and the embedded audit to the app's paid project: its custom
    /// domains live under that project, and the audit of its first deploy reads it.
    pub fn bind(&mut self, project: &ProjectId) -> Result<(), String> {
        self.hosting = Arc::new(HostingRest::new(self.client.clone(), project.clone()));
        self.audit = CliAudit::new(
            audit_cmd::Apis::new(&self.client, project, self.network)
                .map_err(|err| err.to_string())?,
            self.local.clone(),
        );
        Ok(())
    }

    /// Cloudflare for a plan that writes DNS records.
    pub fn set_dns(&mut self, dns: Arc<dyn DnsApi>) {
        self.dns = Some(dns);
    }

    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> GraduatePorts<'_> {
        GraduatePorts {
            projects: &*self.projects,
            billing: &*self.billing,
            budgets: &*self.budgets,
            service_usage: &*self.service_usage,
            firebase: &*self.firebase,
            logging: &*self.logging,
            iam: &*self.iam,
            buckets: &*self.buckets,
            objects: &*self.objects,
            ar: &*self.ar,
            builder: &*self.builder,
            app_builder: &*self.app_builder,
            run: &*self.run,
            pubsub: &*self.pubsub,
            alerting: &*self.alerting,
            hosting: &*self.hosting,
            compute: &*self.compute,
            secrets: &*self.secrets,
            passwords: &*self.passwords,
            registry: &*self.registry,
            wif: &*self.wif,
            scheduler: &*self.scheduler,
            github: &*self.github,
            firestore: &*self.firestore,
            monitoring: &*self.monitoring,
            asset: &*self.asset,
            probe: &*self.probe,
            id_tokens: &self.id_tokens,
            smoke: &*self.smoke,
            audit: &self.audit,
            dns: self.dns.as_deref(),
            dns_backups: &self.dns_backups,
            neon: None,
            cloudsql: &*self.cloudsql,
            run_jobs: &*self.run_jobs,
            oci: &*self.oci,
            image_copy: &*self.image_copy,
            firestore_data: &*self.firestore_data,
            catalog: &*self.catalog,
            remote: &*self.remote,
            repo: self.repo.as_ref().map(|repo| repo as &dyn RepoFiles),
            killswitch_sources: &self.sources,
            dist: &self.dist,
            pause: &*self.pause,
            clock: &self.clock,
            quota: &self.quota,
        }
    }
}

/// Real adapters over one client that starts without a quota project. `repo` is the app's
/// repository (`None` for `zcd apply`, which runs from anywhere: the audit then reads the local
/// facts of the working directory). `project` binds Hosting and the audit to the paid project
/// (see [`GraduateApis::bind`]); without it they start bound to no project.
pub fn google_apis(
    network: NetworkPolicy,
    repo: Option<DirRepo>,
    project: Option<&ProjectId>,
) -> Result<GraduateApis, String> {
    let text = |err: PortError| err.to_string();
    let (_tokens, client) = bootstrap_client(network).map_err(text)?;
    let root = repo
        .as_ref()
        .map_or_else(|| PathBuf::from("."), |repo| PathBuf::from(repo.id()));
    let local = local_facts(&root)?;
    let storage = Arc::new(StorageRest::new(client.clone()));
    let probe: Arc<dyn HttpProbe> =
        Arc::new(ReqwestProbe::new(network, PROBE_TIMEOUT).map_err(text)?);
    let remote_dir = repo
        .as_ref()
        .map_or_else(|| ".".to_owned(), |repo| repo.id());
    let dns_backups = DirDnsBackups::from_env()
        .ok_or("cannot find a directory for DNS backups: set XDG_STATE_HOME or HOME")?;
    let audit = CliAudit::new(
        audit_cmd::Apis::unbound(&client, network).map_err(text)?,
        local.clone(),
    );
    let mut apis = GraduateApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        billing: Arc::new(BillingRest::new(client.clone())),
        budgets: Arc::new(BudgetsRest::new(client.clone())),
        service_usage: Arc::new(ServiceUsageRest::new(client.clone())),
        firebase: Arc::new(FirebaseRest::new(client.clone())),
        logging: Arc::new(LoggingRest::new(client.clone())),
        iam: Arc::new(IamRest::new(client.clone())),
        buckets: storage.clone(),
        objects: storage,
        ar: Arc::new(ArRest::new(client.clone())),
        builder: Arc::new(DockerBuildx::default()),
        app_builder: Arc::new(DockerAppBuilder::default()),
        run: Arc::new(RunRest::new(client.clone())),
        pubsub: Arc::new(PubSubRest::new(client.clone())),
        alerting: Arc::new(AlertingRest::new(client.clone())),
        hosting: Arc::new(HostingRest::unbound(client.clone())),
        compute: Arc::new(ComputeRest::new(client.clone()).map_err(text)?),
        secrets: Arc::new(SecretsRest::new(client.clone())),
        passwords: Arc::new(OsPasswords),
        registry: Arc::new(DockerHubRegistry::from_env().map_err(text)?),
        wif: Arc::new(WifRest::new(client.clone())),
        scheduler: Arc::new(SchedulerRest::new(client.clone())),
        github: Arc::new(GitHubRest::from_env().map_err(text)?),
        firestore: Arc::new(FirestoreRest::new(client.clone())),
        monitoring: Arc::new(MonitoringRest::new(client.clone())),
        asset: Arc::new(AssetRest::new(client.clone())),
        smoke: Arc::new(DockerSmoke::new("docker", probe.clone())),
        probe,
        id_tokens: GcloudIdTokens { network },
        audit,
        dns: None,
        dns_backups,
        cloudsql: Arc::new(CloudSqlRest::new(client.clone())),
        run_jobs: Arc::new(RunJobsRest::new(client.clone())),
        oci: Arc::new(OciRest::new(client.clone())),
        image_copy: Arc::new(DockerImagetools::default()),
        firestore_data: Arc::new(FirestoreDataRest::new(client.clone())),
        catalog: Arc::new(CatalogRest::new(client.clone())),
        remote: Arc::new(GitRemoteBranch::new(remote_dir)),
        repo,
        sources: KillswitchSources::embedded().map_err(|err| err.to_string())?,
        dist: local_dist()?.binary,
        pause: Arc::new(TokioPause),
        clock: SystemClock,
        quota: ClientQuota(client.clone()),
        client,
        network,
        local,
    };
    if let Some(project) = project {
        apis.bind(project)?;
    }
    Ok(apis)
}

/// A refusal or failure: the exit code (20/21 from a kill switch, 22, 23, else 1) and the text.
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl From<GraduateError> for Failure {
    fn from(err: GraduateError) -> Self {
        Self {
            code: err.exit_code(),
            message: err.to_string(),
        }
    }
}

/// `zcd graduate`: plans the next (or the given) stage and prints the plan. Hosting and the
/// audit are bound to the app's paid project first.
pub async fn plan(
    apis: &mut GraduateApis,
    request: &GraduateRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, Failure> {
    let paid = paid_project_of(apis.ports(), request).await?;
    apis.bind(&paid)
        .map_err(|message| Failure { code: 1, message })?;
    let planned = plan_graduate(apis.ports(), request, store, now).await?;
    Ok(render_plan(&request.manifest.name, Direction::Up, &planned))
}

/// `zcd downgrade`: plans the next (or the given) stage and prints the plan. Hosting and the
/// audit are bound to the zero-cost project the app goes back to: its sites take the app and its
/// custom domain.
pub async fn plan_down(
    apis: &mut GraduateApis,
    request: &GraduateRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, Failure> {
    let zero = zcd_core::reconcile::graduate::downgrade::zero_cost_request(apis.ports(), request)
        .await?
        .manifest
        .project
        .and_then(|id| ProjectId::parse(&id).ok())
        .ok_or_else(|| Failure {
            code: 1,
            message: format!(
                "zcd.toml of {} names no project: run `zcd init` first",
                request.manifest.name
            ),
        })?;
    apis.bind(&zero)
        .map_err(|message| Failure { code: 1, message })?;
    let planned = plan_downgrade(apis.ports(), request, store, now).await?;
    Ok(render_plan(
        &request.manifest.name,
        Direction::Down,
        &planned,
    ))
}

/// The text of a plan.
pub fn render_plan(app: &str, direction: Direction, plan: &GraduatePlan) -> String {
    let mut out = String::new();
    let command = direction.command();
    let (spec, stored) = match plan {
        GraduatePlan::Nothing { stage, reason } => {
            // Writing to a String cannot fail.
            let _ = writeln!(
                out,
                "zcd {command} {app}: stage {stage}: 0 changes: {reason}."
            );
            return out;
        }
        GraduatePlan::Planned { spec, stored } => (spec, stored),
    };
    let _ = match direction {
        Direction::Up => writeln!(
            out,
            "zcd graduate {app}: stage {}, from project {} to its own project {}",
            spec.stage, spec.from_project, spec.to_project
        ),
        Direction::Down => writeln!(
            out,
            "zcd downgrade {app}: stage {}, from its paid project {} back to project {}",
            spec.stage, spec.to_project, spec.from_project
        ),
    };
    for line in &spec.cost_lines {
        let _ = writeln!(out, "{line}");
    }
    out.push('\n');
    for warning in &spec.warnings {
        let _ = writeln!(out, "warning: {warning}\n");
    }
    let steps = spec.steps.describe();
    let _ = writeln!(out, "{} steps:", steps.len());
    for (index, step) in steps.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {step}", index + 1);
    }
    let diff = super::ci::repo_diff(spec);
    if !diff.is_empty() {
        let _ = write!(out, "\n{diff}");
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

/// `zcd apply` of a graduate plan.
pub async fn apply(
    apis: &GraduateApis,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, Failure> {
    let applied = apply_graduate(apis.ports(), store, id, target, now).await?;
    Ok(render_applied(&applied))
}

/// `zcd apply` of a downgrade plan.
pub async fn apply_down(
    apis: &GraduateApis,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, Failure> {
    let applied = apply_downgrade(apis.ports(), store, id, target, now).await?;
    Ok(render_applied(&applied))
}

/// Text after a successful apply.
pub fn render_applied(applied: &GraduateApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.lines.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {line}", index + 1);
    }
    // The plan's warnings again (a shared billing account and its free tier among them).
    for warning in &applied.spec.warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    let command = applied.spec.direction.command();
    let _ = write!(
        out,
        "\nzcd {command} {}: stage {} applied to {}. Run `zcd {command}` again for what is \
         left.\n",
        applied.spec.app,
        applied.spec.stage,
        applied.spec.new_project()
    );
    out
}

/// The repository directory of a request (for the remote-branch adapter and the audit).
pub fn repo(dir: &Path) -> Result<DirRepo, String> {
    DirRepo::open(dir).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcd_core::reconcile::graduate::{GraduateSpec, Stage, StageSteps, create};

    /// The text after an apply repeats every warning of the plan, the shared billing account's
    /// among them, whatever its place.
    #[test]
    fn the_apply_text_repeats_every_warning_of_the_plan() {
        let applied = GraduateApplied {
            spec: GraduateSpec {
                app: "shop".into(),
                direction: Direction::Up,
                stage: Stage::Create,
                from_project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
                steps: StageSteps::Create(vec![create::Step::Mirrors]),
                cost_lines: Vec::new(),
                warnings: vec![
                    "billing account …0000 has 5 linked projects".into(),
                    "This app will share billing account …0000".into(),
                ],
            },
            lines: vec!["mirrored".into()],
        };
        let out = render_applied(&applied);
        assert!(out.contains("   1. mirrored\n"), "{out}");
        assert!(
            out.contains("warning: billing account …0000 has 5 linked projects\n"),
            "{out}"
        );
        assert!(
            out.contains("warning: This app will share billing account …0000\n"),
            "{out}"
        );
    }
}
