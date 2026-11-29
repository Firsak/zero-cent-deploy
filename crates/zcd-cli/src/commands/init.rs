//! `zcd init [--isolated <app>]` and the init branch of `zcd apply`.
//!
//! `zcd init` only reads Google Cloud: it prints the plan of the shared host project (or of an
//! isolated app's own project) with its id, or "0 changes". `zcd apply <plan-id>` (gated by the
//! PreToolUse hook) executes it. The reconciler lives in
//! `zcd_core::reconcile::init`; this module wires the real adapters, reads the running binary
//! for the dist bucket and renders the text.
//!
//! Quota project: the HTTP client starts without `x-goog-user-project` and the
//! reconciler switches it to the target project once that project exists with billing linked
//! ([`ClientQuota`]). Dist binary: only a musl build is uploaded, under the musl name CI
//! downloads; another build prints a warning and skips the upload.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::killswitch_image::{KillswitchSources, image_ref};
use zcd_core::plan::{PLAN_TTL_SECS, PlanStore};
use zcd_core::ports::{
    AlertingApi, ArApi, BillingApi, BucketsApi, BudgetsApi, FirebaseApi, IamApi, ImageBuilder,
    LoggingApi, PortError, ProjectId, ProjectsApi, PubSubApi, RunApi, ServiceUsageApi, StateStore,
    TokenSource,
};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::init::{
    DistBinary, InitApplied, InitError, InitPlan, InitPorts, InitRequest, QuotaScope, apply_init,
    plan_init,
};
use zcd_gcp::{
    AlertingRest, ArRest, BillingRest, BudgetsRest, CredentialsEnv, FirebaseRest, GcpClient,
    IamRest, LoggingRest, NetworkPolicy, ProjectsRest, PubSubRest, QuotaProject, RunRest,
    ServiceUsageRest, StorageRest, TokenChain,
};

use crate::docker::DockerBuildx;
use crate::local_auth::{GcloudAccount, gcloud_account};
use crate::pause::TokioPause;
use crate::probe::Probe;

/// Every adapter `zcd init` needs, owned.
pub struct InitApis {
    pub tokens: Arc<dyn TokenSource>,
    pub projects: Arc<dyn ProjectsApi>,
    pub billing: Arc<dyn BillingApi>,
    pub budgets: Arc<dyn BudgetsApi>,
    pub service_usage: Arc<dyn ServiceUsageApi>,
    pub firebase: Arc<dyn FirebaseApi>,
    pub logging: Arc<dyn LoggingApi>,
    pub iam: Arc<dyn IamApi>,
    pub buckets: Arc<dyn BucketsApi>,
    pub objects: Arc<dyn StateStore>,
    pub ar: Arc<dyn ArApi>,
    pub builder: Arc<dyn ImageBuilder>,
    pub run: Arc<dyn RunApi>,
    pub pubsub: Arc<dyn PubSubApi>,
    pub alerting: Arc<dyn AlertingApi>,
    pub pause: Arc<dyn Pause>,
    pub quota: Arc<dyn QuotaScope>,
}

impl InitApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> InitPorts<'_> {
        InitPorts {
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
            run: &*self.run,
            pubsub: &*self.pubsub,
            alerting: &*self.alerting,
            pause: &*self.pause,
            quota: &*self.quota,
        }
    }
}

/// [`QuotaScope`] over the shared HTTP client: every adapter built on it follows the switch.
pub struct ClientQuota(pub Arc<GcpClient>);

impl QuotaScope for ClientQuota {
    fn bootstrap(&self) {
        self.0.set_quota_project(QuotaProject::None);
    }

    fn use_project(&self, project: &ProjectId) {
        self.0
            .set_quota_project(QuotaProject::Project(project.clone()));
    }
}

/// An HTTP client over the token chain that starts without a quota project.
pub fn bootstrap_client(
    network: NetworkPolicy,
) -> Result<(Arc<dyn TokenSource>, Arc<GcpClient>), PortError> {
    let tokens: Arc<dyn TokenSource> = Arc::new(TokenChain::default_chain(
        network,
        CredentialsEnv::from_env(),
    ));
    let client = Arc::new(
        GcpClient::bootstrap_builder(tokens.clone())
            .network(network)
            .build()?,
    );
    Ok((tokens, client))
}

/// Real adapters: the token chain, REST for every API, `docker buildx` for the image. The
/// client starts without a quota project; the reconciler switches it to the target project once
/// that project exists with billing linked.
pub fn google_apis(network: NetworkPolicy) -> Result<InitApis, PortError> {
    let (tokens, client) = bootstrap_client(network)?;
    let storage = Arc::new(StorageRest::new(client.clone()));
    Ok(InitApis {
        tokens,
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
        run: Arc::new(RunRest::new(client.clone())),
        pubsub: Arc::new(PubSubRest::new(client.clone())),
        alerting: Arc::new(AlertingRest::new(client.clone())),
        pause: Arc::new(TokioPause),
        quota: Arc::new(ClientQuota(client)),
    })
}

/// Target triple of this binary. Only `x86_64-unknown-linux-musl` is uploaded to the dist
/// bucket (`zcd_core::reconcile::init::DIST_TARGET`).
pub fn target_triple() -> String {
    let env = if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "gnu"
    } else {
        "unknown"
    };
    format!(
        "{}-unknown-{}-{env}",
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

/// The running zcd binary (its bytes go to `zcd-dist-<projnum>`).
pub fn running_binary() -> Result<DistBinary, String> {
    let path = std::env::current_exe()
        .map_err(|err| format!("cannot locate the running zcd binary: {err}"))?;
    let bytes = std::fs::read(&path).map_err(|err| {
        format!(
            "cannot read the running zcd binary {}: {err}",
            path.display()
        )
    })?;
    Ok(DistBinary {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        target: target_triple(),
        bytes,
    })
}

/// 6 random lowercase hex digits for a new `zcd-home-<suffix>` project ID.
pub fn random_suffix() -> String {
    use std::io::Read as _;
    let mut bytes = [0u8; 3];
    let from_os = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
    if from_os.is_err() {
        // No /dev/urandom: time and pid are unique enough for a project ID (a taken ID fails
        // the create step, and the next `zcd init` draws again).
        let seed = format!(
            "{:?}{}",
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default(),
            std::process::id()
        );
        let digest = zcd_core::plan::sha256_hex(seed.as_bytes());
        return digest[..6].to_owned();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Text of a planned (or up-to-date) init.
pub fn render_plan(plan: &InitPlan) -> String {
    let spec = &plan.spec;
    let mut out = String::new();
    let state = if spec.project_number.is_some() {
        "existing"
    } else {
        "new"
    };
    let command = match &spec.isolated_app {
        Some(app) => format!("zcd init --isolated {app}"),
        None => "zcd init".to_owned(),
    };
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "{command}: project {} ({state}), services region {}, billing account {} ({})",
        spec.project, spec.region, spec.billing_account, spec.currency
    );
    let _ = writeln!(
        out,
        "kill-switch image: {}",
        image_ref(&spec.project, &spec.image_tag)
    );
    let _ = writeln!(
        out,
        "zcd binary for CI: zcd {} {} (sha256 {})\n",
        spec.dist.version,
        spec.dist.target,
        &spec.dist.sha256[..12.min(spec.dist.sha256.len())]
    );
    for note in &plan.notes {
        let _ = writeln!(out, "{note}\n");
    }
    let Some(stored) = &plan.stored else {
        let _ = writeln!(out, "0 changes: project {} is up to date.", spec.project);
        return out;
    };
    let _ = writeln!(out, "{} changes:", spec.changes.len());
    for (index, change) in spec.changes.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(change));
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
pub fn render_applied(applied: &InitApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    if let Some(image) = &applied.image {
        let _ = writeln!(
            out,
            "kill-switch image: {image}{}",
            if image.built { "" } else { " (already there)" }
        );
    }
    let _ = write!(
        out,
        "\nzcd init applied to {}: {} change(s). Run `zcd init` again: it should report 0 \
         changes.\n",
        applied.project,
        applied.done.len()
    );
    out
}

/// Who runs `zcd init`, recorded as `hard_stop.consented_by`: the account the credentials
/// name, else gcloud's active account, read like `zcd doctor` does (a user's ADC login,
/// `authorized_user`, does not name its account). The token is never sent to Google's tokeninfo
/// endpoint to learn it. `None` when neither is known (also under `ZCD_OFFLINE`).
pub async fn operator(
    apis: &InitApis,
    probe: &dyn Probe,
    network: NetworkPolicy,
) -> Option<String> {
    if let Some(account) = apis
        .tokens
        .describe()
        .await
        .ok()
        .and_then(|info| info.account)
    {
        return Some(account);
    }
    match gcloud_account(probe, network).await {
        GcloudAccount::Active(account) => Some(account),
        _ => None,
    }
}

/// `zcd init`: plans and prints. Read-only towards Google Cloud.
pub async fn plan(
    apis: &InitApis,
    request: InitRequest,
    sources: &KillswitchSources,
    dist: &DistBinary,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, InitError> {
    let plan = plan_init(apis.ports(), &request, sources, dist, store, now).await?;
    Ok(render_plan(&plan))
}

/// The init branch of `zcd apply <plan-id>`.
pub async fn apply(
    apis: &InitApis,
    store: &dyn PlanStore,
    id: &zcd_core::plan::PlanId,
    target: Option<&ProjectId>,
    sources: &KillswitchSources,
    dist: &DistBinary,
    now: SystemTime,
) -> Result<String, InitError> {
    let applied = apply_init(apis.ports(), store, id, target, sources, dist, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::ports::{BillingAccount, BillingAccountId, BuildFile};
    use zcd_core::reconcile::NoPause;
    use zcd_core::reconcile::init::FixedQuota;
    use zcd_testkit::{
        FakeAlerting, FakeAr, FakeBilling, FakeBuckets, FakeBudgets, FakeFirebase, FakeIam,
        FakeImageBuilder, FakeLogging, FakeProjects, FakePubSub, FakeRun, FakeServiceUsage,
        FakeStateStore, MemoryPlanStore, StaticTokenSource, block_on,
    };

    use super::*;

    const T0: u64 = 1_794_045_600; // 2026-11-07T10:00:00Z

    fn fakes() -> InitApis {
        let ar = Arc::new(FakeAr::new());
        InitApis {
            tokens: Arc::new(StaticTokenSource::default()),
            projects: Arc::new(FakeProjects::new()),
            billing: Arc::new(FakeBilling::new().with_account(BillingAccount {
                id: BillingAccountId("000000-000000-000000".into()),
                display_name: "My Billing Account".into(),
                open: true,
                currency_code: "EUR".into(),
            })),
            budgets: Arc::new(FakeBudgets::new()),
            service_usage: Arc::new(FakeServiceUsage::new()),
            firebase: Arc::new(FakeFirebase::new()),
            logging: Arc::new(FakeLogging::new()),
            iam: Arc::new(FakeIam::new()),
            buckets: Arc::new(FakeBuckets::new()),
            objects: Arc::new(FakeStateStore::new()),
            builder: Arc::new(FakeImageBuilder::pushing_to(ar.clone())),
            ar,
            run: Arc::new(FakeRun::new()),
            pubsub: Arc::new(FakePubSub::new()),
            alerting: Arc::new(FakeAlerting::new()),
            pause: Arc::new(NoPause),
            quota: Arc::new(FixedQuota),
        }
    }

    fn sources() -> KillswitchSources {
        KillswitchSources::from_files(vec![
            BuildFile {
                path: "Dockerfile".into(),
                bytes: b"FROM python:3.12-slim\n".to_vec(),
            },
            BuildFile {
                path: "requirements.txt".into(),
                bytes: b"requests==2.32.5\n".to_vec(),
            },
            BuildFile {
                path: "zcd_killswitch/main.py".into(),
                bytes: b"print('kill switch')\n".to_vec(),
            },
        ])
        .expect("valid sources")
    }

    fn dist() -> DistBinary {
        DistBinary {
            version: "0.0.1-alpha.1".into(),
            target: "x86_64-unknown-linux-musl".into(),
            bytes: b"\x7fELF zcd".to_vec(),
        }
    }

    fn request(accept: bool) -> InitRequest {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        InitRequest {
            new_project_suffix: "4f2a1c".into(),
            operator: Some("owner@example.com".into()),
            accept_hard_stop: accept.then_some(project),
            ..InitRequest::default()
        }
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn first_init_prints_the_whole_plan_with_its_id() {
        let apis = fakes();
        let store = MemoryPlanStore::new();
        let out = block_on(plan(
            &apis,
            request(false),
            &sources(),
            &dist(),
            &store,
            at(T0),
        ))
        .expect("plan");
        insta::assert_snapshot!("init_first_plan", out);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn init_with_hard_stop_consent_then_zero_changes() {
        let apis = fakes();
        let store = MemoryPlanStore::new();
        let out = block_on(plan(
            &apis,
            request(true),
            &sources(),
            &dist(),
            &store,
            at(T0),
        ))
        .expect("plan");
        assert!(out.contains("hard stop: ON for zcd-home-4f2a1c"), "{out}");
        let id = out
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        let id = zcd_core::plan::PlanId::parse(id).expect("plan id");
        let applied = block_on(apply(
            &apis,
            &store,
            &id,
            None,
            &sources(),
            &dist(),
            at(T0 + 30),
        ))
        .expect("apply");
        insta::assert_snapshot!("init_applied", applied);
        let again = block_on(plan(
            &apis,
            request(false),
            &sources(),
            &dist(),
            &store,
            at(T0 + 60),
        ))
        .expect("plan");
        insta::assert_snapshot!("init_zero_changes", again);
        assert!(store.is_empty());
    }

    #[test]
    fn consent_names_the_gcloud_account_when_the_adc_login_does_not() {
        use crate::probe::fake::FakeProbe;
        use zcd_core::ports::{CredentialKind, TokenSourceInfo};

        let gcloud = ["config", "get-value", "account"];
        let unnamed = || InitApis {
            tokens: Arc::new(StaticTokenSource::default().with_info(TokenSourceInfo {
                kind: CredentialKind::AuthorizedUser,
                account: None,
                from_credentials_env: false,
            })),
            ..fakes()
        };
        let probe = FakeProbe::linux().program("gcloud").command_ok(
            "gcloud",
            &gcloud,
            "owner@example.com\n",
        );
        // A user's ADC login does not name its account: gcloud's active account does.
        assert_eq!(
            block_on(operator(&unnamed(), &probe, NetworkPolicy::Online)),
            Some("owner@example.com".to_owned())
        );
        // The credentials name it: gcloud is not asked.
        let probe = FakeProbe::linux().program("gcloud").command_ok(
            "gcloud",
            &gcloud,
            "other@example.com\n",
        );
        assert_eq!(
            block_on(operator(&fakes(), &probe, NetworkPolicy::Online)),
            Some("dev@example.com".to_owned())
        );
        assert!(probe.runs().is_empty(), "{:?}", probe.runs());
        // ZCD_OFFLINE: gcloud is not started; no gcloud or no active account: unknown.
        let probe = FakeProbe::linux().program("gcloud").command_ok(
            "gcloud",
            &gcloud,
            "owner@example.com\n",
        );
        assert_eq!(
            block_on(operator(&unnamed(), &probe, NetworkPolicy::Offline)),
            None
        );
        assert!(probe.runs().is_empty(), "{:?}", probe.runs());
        assert_eq!(
            block_on(operator(
                &unnamed(),
                &FakeProbe::linux(),
                NetworkPolicy::Online
            )),
            None
        );
        let probe = FakeProbe::linux()
            .program("gcloud")
            .command_ok("gcloud", &gcloud, "(unset)\n");
        assert_eq!(
            block_on(operator(&unnamed(), &probe, NetworkPolicy::Online)),
            None
        );
    }

    #[test]
    fn target_triple_names_this_build() {
        let triple = target_triple();
        assert!(triple.starts_with(std::env::consts::ARCH), "{triple}");
        assert_eq!(random_suffix().len(), 6);
        assert!(random_suffix().bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
