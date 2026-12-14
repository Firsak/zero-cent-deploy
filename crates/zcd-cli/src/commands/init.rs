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
//! downloads. Another build (macOS) uploads the musl build `ZCD_DIST_BINARY` names, after
//! checking it is that build of the same version ([`dist_from_env`]); without the variable it
//! prints a warning and skips the upload.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::killswitch_image::{KillswitchSources, image_ref};
use zcd_core::plan::{PLAN_TTL_SECS, PlanStore};
use zcd_core::ports::{
    AlertingApi, ArApi, BillingApi, BucketsApi, BudgetsApi, FirebaseApi, IamApi, ImageBuilder,
    LoggingApi, PortError, ProjectId, ProjectsApi, PubSubApi, QuotaRoutes, QuotaRouting, RunApi,
    ServiceUsageApi, StateStore, TokenSource,
};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::init::{
    DIST_TARGET, DistBinary, InitApplied, InitError, InitPlan, InitPorts, InitRequest, QuotaScope,
    apply_init, plan_init,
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

/// The quota project per target project, for commands that work in two projects (`zcd
/// graduate`): every adapter over the client follows the routes.
impl QuotaRouting for ClientQuota {
    fn route(&self, routes: &QuotaRoutes) {
        self.0.set_quota_routes(Some(routes.clone()));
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

/// The first line of `zcd --version`, e.g. `zcd 0.1.1 (x86_64-unknown-linux-musl)`. Finding it
/// in a file proves the file is that version and build ([`dist_from_env`]); the leading `zcd `
/// keeps `0.1.1` from matching inside `zcd 10.1.1`.
const BUILD_STRING: &str = concat!(
    "zcd ",
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("ZCD_TARGET"),
    ")"
);

/// `zcd --version` after the name: [`BUILD_STRING`] without `zcd `. Sliced at run time from
/// the whole string behind `black_box`, so the binary keeps all of it, `zcd ` included.
pub fn long_version() -> &'static str {
    &std::hint::black_box(BUILD_STRING)["zcd ".len()..]
}

/// Names a musl build of this zcd version for the dist bucket when the running zcd is another
/// build (the plugin shim sets it on macOS).
pub const DIST_BINARY_ENV: &str = "ZCD_DIST_BINARY";

/// Largest file `ZCD_DIST_BINARY` may name (a zcd release build is a few MB).
const MAX_DIST_BINARY_BYTES: u64 = 100 * 1024 * 1024;

/// Target triple of this binary, as cargo built it (`build.rs`). Only
/// `x86_64-unknown-linux-musl` is uploaded to the dist bucket
/// (`zcd_core::reconcile::init::DIST_TARGET`).
pub fn target_triple() -> String {
    env!("ZCD_TARGET").to_owned()
}

/// The zcd binary for the dist bucket, and the file it came from when `ZCD_DIST_BINARY`
/// supplied it.
#[derive(Debug)]
pub struct LocalDist {
    pub binary: DistBinary,
    /// The file `ZCD_DIST_BINARY` names; `None` for the running binary.
    pub from_env: Option<PathBuf>,
}

/// The binary `zcd init` uploads for CI: the running zcd when it is the musl build, else the
/// musl build `ZCD_DIST_BINARY` names, else the running zcd (the plan then warns and skips the
/// upload).
pub fn local_dist() -> Result<LocalDist, String> {
    let value = std::env::var_os(DIST_BINARY_ENV);
    match dist_from_env(
        value.as_deref(),
        &target_triple(),
        env!("CARGO_PKG_VERSION"),
    )? {
        Some(local) => Ok(local),
        None => Ok(LocalDist {
            binary: running_binary()?,
            from_env: None,
        }),
    }
}

/// sha256 of the musl build CI downloads, as [`local_dist`] picks it. `Ok(None)`: nothing to
/// compare (another build without `ZCD_DIST_BINARY`, or the running binary cannot be read).
/// `Err`: why the file `ZCD_DIST_BINARY` names was refused, for audit to report.
pub fn local_dist_sha256() -> Result<Option<String>, String> {
    let value = std::env::var_os(DIST_BINARY_ENV);
    let binary = match dist_from_env(
        value.as_deref(),
        &target_triple(),
        env!("CARGO_PKG_VERSION"),
    )? {
        Some(local) => Some(local.binary),
        None if target_triple() == DIST_TARGET => running_binary().ok(),
        None => None,
    };
    Ok(binary.map(|binary| binary.info().sha256))
}

/// The musl build that `value` (of `ZCD_DIST_BINARY`) names, for a zcd of `running_target` and
/// `version`. `Ok(None)` when the running binary is to be used: it is the musl build itself, or
/// the variable is unset or empty. `Err` when the file fails a check: a regular file of at most
/// 100 MiB, matching its `<file>.sha256` when there is one, an x86_64 ELF binary, and carrying
/// the version string of this zcd version's musl build.
pub fn dist_from_env(
    value: Option<&OsStr>,
    running_target: &str,
    version: &str,
) -> Result<Option<LocalDist>, String> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if running_target == DIST_TARGET {
        return Ok(None);
    }
    let file = PathBuf::from(value);
    let refuse = |why: String| {
        format!(
            "{DIST_BINARY_ENV}={}: {why}. It must name the {DIST_TARGET} build of zcd {version} \
             (the binary in the release archive), which `zcd init` uploads for CI",
            file.display()
        )
    };
    let bytes = read_regular_file(&file, MAX_DIST_BINARY_BYTES)
        .map_err(|why| refuse(format!("the file {why}")))?;
    let sha256 = zcd_core::plan::sha256_hex(&bytes);
    let mut sidecar = file.clone().into_os_string();
    sidecar.push(".sha256");
    let sidecar = PathBuf::from(sidecar);
    match std::fs::symlink_metadata(&sidecar) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(refuse(format!(
                "{} cannot be read: {err}",
                sidecar.display()
            )));
        }
        Ok(_) => {
            let text = read_regular_file(&sidecar, 65)
                .map_err(|why| refuse(format!("{} {why}", sidecar.display())))?;
            let expected = text.strip_suffix(b"\n").unwrap_or(&text);
            let valid = expected.len() == 64
                && expected
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
            if !valid {
                return Err(refuse(format!(
                    "{} must hold just the file's sha256 (64 lowercase hex digits)",
                    sidecar.display()
                )));
            }
            if expected != sha256.as_bytes() {
                return Err(refuse(format!(
                    "its sha256 {sha256} differs from {} ({}): the file changed after it was \
                     installed",
                    sidecar.display(),
                    String::from_utf8_lossy(expected)
                )));
            }
        }
    }
    // ELF magic, 64-bit (EI_CLASS 2), little-endian (EI_DATA 1), e_machine x86_64 (0x3E).
    let elf_x86_64 = bytes.len() >= 64
        && bytes.starts_with(b"\x7fELF")
        && bytes[4] == 2
        && bytes[5] == 1
        && bytes[18..20] == [0x3E, 0x00];
    if !elf_x86_64 {
        return Err(refuse("it is not an x86_64 Linux binary".to_owned()));
    }
    let marker = format!("zcd {version} ({DIST_TARGET})");
    if !bytes
        .windows(marker.len())
        .any(|window| window == marker.as_bytes())
    {
        return Err(refuse(format!(
            "it lacks the version string `{marker}`, so it is another version or build (or a \
             release older than this check)"
        )));
    }
    Ok(Some(LocalDist {
        binary: DistBinary {
            version: version.to_owned(),
            target: DIST_TARGET.to_owned(),
            bytes,
        },
        from_env: Some(file),
    }))
}

/// Bytes of the regular file at `file` (a symbolic link is refused), at most `limit` bytes.
/// `Err` says what is wrong without naming the file (`is a symbolic link`).
fn read_regular_file(file: &Path, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    // The clear message for the common case; `open_regular` closes the race after it.
    let meta = std::fs::symlink_metadata(file).map_err(|err| format!("cannot be read: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("is a symbolic link".to_owned());
    }
    if !meta.is_file() {
        return Err("is not a regular file".to_owned());
    }
    let mut bytes = Vec::new();
    open_regular(file)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot be read: {err}"))?;
    if bytes.len() as u64 > limit {
        let shown = if limit >= 1024 * 1024 {
            format!("{} MiB", limit / (1024 * 1024))
        } else {
            format!("{limit} bytes")
        };
        return Err(format!("is larger than {shown}"));
    }
    Ok(bytes)
}

/// `file` opened for reading without following a symlink and without blocking (a FIFO swapped
/// in after [`read_regular_file`]'s first check cannot hang zcd); `Err` unless the opened file
/// itself is a regular file.
#[cfg(unix)]
fn open_regular(file: &Path) -> Result<std::fs::File, String> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let opened = rustix::fs::open(file, flags, Mode::empty())
        .map(std::fs::File::from)
        .map_err(|err| format!("cannot be read: {}", std::io::Error::from(err)))?;
    let meta = opened
        .metadata()
        .map_err(|err| format!("cannot be read: {err}"))?;
    if !meta.is_file() {
        return Err("is not a regular file".to_owned());
    }
    Ok(opened)
}

/// `file` opened for reading without following a symbolic link or junction: with
/// `FILE_FLAG_OPEN_REPARSE_POINT` a link swapped in after [`read_regular_file`]'s first check
/// opens as the link itself, which is then refused. `Err` unless the opened file itself is a
/// regular file.
#[cfg(windows)]
fn open_regular(file: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(file)
        .map_err(|err| format!("cannot be read: {err}"))?;
    let meta = opened
        .metadata()
        .map_err(|err| format!("cannot be read: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("is a symbolic link".to_owned());
    }
    if !meta.is_file() {
        return Err("is not a regular file".to_owned());
    }
    Ok(opened)
}

/// The running zcd binary (its bytes go to `zcd-dist-<projnum>`).
fn running_binary() -> Result<DistBinary, String> {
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
    let mut bytes = [0u8; 3];
    if getrandom::fill(&mut bytes).is_err() {
        // No random source: time and pid are unique enough for a project ID (a taken ID fails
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

/// Text of a planned (or up-to-date) init. `from_env`: the file `ZCD_DIST_BINARY` named, when
/// the dist binary came from it.
pub fn render_plan(plan: &InitPlan, from_env: Option<&Path>) -> String {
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
        "{command}: project {} ({state}), services region {}, billing account {}",
        spec.project,
        spec.region,
        spec.billing_text(&spec.billing_account)
    );
    let _ = writeln!(
        out,
        "kill-switch image: {}",
        image_ref(&spec.project, &spec.image_tag)
    );
    let _ = writeln!(
        out,
        "zcd binary for CI: zcd {} {} (sha256 {})",
        spec.dist.version,
        spec.dist.target,
        &spec.dist.sha256[..12.min(spec.dist.sha256.len())]
    );
    if let Some(file) = from_env {
        let _ = writeln!(
            out,
            "  read from {} ({DIST_BINARY_ENV}; this zcd is a {} build)",
            file.display(),
            target_triple()
        );
    }
    out.push('\n');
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
    dist: &LocalDist,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, InitError> {
    let plan = plan_init(apis.ports(), &request, sources, &dist.binary, store, now).await?;
    Ok(render_plan(&plan, dist.from_env.as_deref()))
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

    fn running(binary: DistBinary) -> LocalDist {
        LocalDist {
            binary,
            from_env: None,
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
            &running(dist()),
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
            &running(dist()),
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
            &running(dist()),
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
        // The exact triple cargo built for, e.g. `aarch64-apple-darwin` on an Apple Silicon Mac.
        let triple = target_triple();
        assert_eq!(triple, env!("ZCD_TARGET"));
        assert!(triple.starts_with(std::env::consts::ARCH), "{triple}");
        assert!(triple.split('-').count() >= 3, "{triple}");
        assert_eq!(
            long_version(),
            format!("{} ({triple})", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(BUILD_STRING, format!("zcd {}", long_version()));
        assert_eq!(random_suffix().len(), 6);
        assert!(random_suffix().bytes().all(|b| b.is_ascii_hexdigit()));
    }

    const VERSION: &str = "0.1.1";
    const DARWIN: &str = "aarch64-apple-darwin";

    /// A 64-byte x86_64 little-endian ELF header followed by `tail`.
    fn elf(tail: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little-endian
        bytes[6] = 1; // ELF version
        bytes[18] = 0x3E; // x86_64
        bytes.extend_from_slice(tail);
        bytes
    }

    /// A file that passes every check: ELF header and the musl build's version string.
    fn musl_build() -> Vec<u8> {
        elf(b"\0clap\0repoAdminzcd 0.1.1 (x86_64-unknown-linux-musl)\0more")
    }

    /// Writes `bytes` to `<dir>/zcd` and returns that file.
    fn write_binary(dir: &tempfile::TempDir, bytes: &[u8]) -> PathBuf {
        let file = dir.path().join("zcd");
        std::fs::write(&file, bytes).expect("write");
        file
    }

    fn from_env(file: &Path, target: &str) -> Result<Option<LocalDist>, String> {
        dist_from_env(Some(file.as_os_str()), target, VERSION)
    }

    #[test]
    fn dist_binary_variable_is_used_only_by_a_build_ci_cannot_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = write_binary(&dir, &musl_build());
        // Unset or empty: the running binary.
        assert!(
            dist_from_env(None, DARWIN, VERSION)
                .expect("unset")
                .is_none()
        );
        assert!(
            dist_from_env(Some(OsStr::new("")), DARWIN, VERSION)
                .expect("empty")
                .is_none()
        );
        // The musl build itself ignores the variable, even when it names nothing usable.
        assert!(from_env(&file, DIST_TARGET).expect("musl").is_none());
        let missing = dir.path().join("missing");
        assert!(from_env(&missing, DIST_TARGET).expect("musl").is_none());
        // Another build reads the named file as this version's musl build.
        let local = from_env(&file, DARWIN).expect("valid").expect("from env");
        assert_eq!(local.from_env.as_deref(), Some(file.as_path()));
        assert_eq!(local.binary.version, VERSION);
        assert_eq!(local.binary.target, DIST_TARGET);
        assert_eq!(local.binary.bytes, musl_build());
        assert!(local.binary.info().is_dist_target());
        // So does a Linux gnu build.
        assert!(
            from_env(&file, "x86_64-unknown-linux-gnu")
                .expect("gnu")
                .is_some()
        );
    }

    #[test]
    fn dist_binary_must_match_its_sha256_file_when_there_is_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = write_binary(&dir, &musl_build());
        let sidecar = dir.path().join("zcd.sha256");
        let sha = zcd_core::plan::sha256_hex(&musl_build());
        for text in [sha.clone(), format!("{sha}\n")] {
            std::fs::write(&sidecar, &text).expect("write");
            assert!(from_env(&file, DARWIN).expect("matching sha").is_some());
        }
        // Another hash: the binary changed after the launcher installed it.
        std::fs::write(&sidecar, "0".repeat(64)).expect("write");
        let err = from_env(&file, DARWIN).expect_err("changed binary");
        assert!(err.contains("differs"), "{err}");
        assert!(err.starts_with("ZCD_DIST_BINARY="), "{err}");
        // Anything but exactly 64 lowercase hex digits (and one optional newline).
        for text in [
            sha.to_uppercase(),
            format!("{sha}  zcd\n"),
            format!("{sha}\n\n"),
            format!(" {sha}"),
            sha[..63].to_owned(),
            String::new(),
        ] {
            std::fs::write(&sidecar, &text).expect("write");
            let err = from_env(&file, DARWIN).expect_err("bad sha file");
            assert!(err.contains("zcd.sha256"), "{text:?}: {err}");
        }
        // A symbolic link as the sha256 file is refused, even to the right content.
        #[cfg(unix)]
        {
            let real = dir.path().join("real.sha256");
            std::fs::write(&real, &sha).expect("write");
            std::fs::remove_file(&sidecar).expect("remove");
            std::os::unix::fs::symlink(&real, &sidecar).expect("symlink");
            let err = from_env(&file, DARWIN).expect_err("symlinked sha file");
            assert!(err.contains("symbolic link"), "{err}");
        }
    }

    #[test]
    fn dist_binary_must_be_a_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = write_binary(&dir, &musl_build());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&file, &link).expect("symlink");
            let err = from_env(&link, DARWIN).expect_err("symlink");
            assert!(err.contains("symbolic link"), "{err}");
        }
        let err = from_env(dir.path(), DARWIN).expect_err("directory");
        assert!(err.contains("not a regular file"), "{err}");
        let err = from_env(&dir.path().join("missing"), DARWIN).expect_err("missing");
        assert!(err.contains("the file cannot be read"), "{err}");
        // The size limit applies to what is read, not only to what the metadata says.
        std::fs::write(&file, [0u8; 11]).expect("write");
        assert_eq!(
            read_regular_file(&file, 11).expect("at the limit").len(),
            11
        );
        let err = read_regular_file(&file, 10).expect_err("over the limit");
        assert!(err.contains("larger than 10 bytes"), "{err}");
    }

    /// On Windows `open_regular` opens a symbolic link as the link itself and refuses it.
    #[cfg(windows)]
    #[test]
    fn dist_binary_open_refuses_a_link_swapped_in_on_windows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = write_binary(&dir, &musl_build());
        assert!(open_regular(&file).is_ok());
        let link = dir.path().join("link");
        match std::os::windows::fs::symlink_file(&file, &link) {
            Ok(()) => {
                assert_eq!(
                    open_regular(&link).expect_err("symlink"),
                    "is a symbolic link"
                );
                let err = from_env(&link, DARWIN).expect_err("symlink");
                assert!(err.contains("symbolic link"), "{err}");
            }
            // A symbolic link needs Developer Mode or an administrator on Windows; GitHub's
            // runners have the latter, so there the check always runs.
            Err(err) => assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "cannot create a symbolic link on the runner: {err}"
            ),
        }
        // A directory (what a junction leads to) is no regular file either.
        assert!(open_regular(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dist_binary_open_refuses_what_was_swapped_in_after_the_first_check() {
        // `open_regular` is what runs after `read_regular_file`'s symlink check: a symlink or a
        // FIFO put there in between is refused, and the FIFO does not block the open.
        let dir = tempfile::tempdir().expect("tempdir");
        let file = write_binary(&dir, &musl_build());
        assert!(open_regular(&file).is_ok());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).expect("symlink");
        let err = open_regular(&link).expect_err("symlink");
        assert!(err.starts_with("cannot be read"), "{err}");
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo failed");
        assert_eq!(
            open_regular(&fifo).expect_err("fifo"),
            "is not a regular file"
        );
        assert_eq!(
            read_regular_file(&fifo, 10).expect_err("fifo"),
            "is not a regular file"
        );
    }

    #[test]
    fn dist_binary_must_be_the_x86_64_musl_build_of_this_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = b"zcd 0.1.1 (x86_64-unknown-linux-musl)".as_slice();
        let mutate = |at: usize, value: u8| {
            let mut bytes = elf(marker);
            bytes[at] = value;
            bytes
        };
        let not_elf = "it is not an x86_64 Linux binary";
        let not_build = "it lacks the version string `zcd 0.1.1 (x86_64-unknown-linux-musl)`";
        let refused: [(&str, Vec<u8>, &str); 12] = [
            (
                "not ELF",
                [b"#!/bin/sh\n".as_slice(), &[0u8; 64], marker].concat(),
                not_elf,
            ),
            ("32-bit", mutate(4, 1), not_elf),
            ("big-endian", mutate(5, 2), not_elf),
            ("aarch64", mutate(18, 0xB7), not_elf),
            ("short header", b"\x7fELF\x02\x01".to_vec(), not_elf),
            (
                "gnu build",
                elf(b"zcd 0.1.1 (x86_64-unknown-linux-gnu)"),
                not_build,
            ),
            (
                "other version",
                elf(b"zcd 0.1.0 (x86_64-unknown-linux-musl)"),
                not_build,
            ),
            // 0.1.1 inside a longer version is no match.
            (
                "version 10.1.1",
                elf(b"zcd 10.1.1 (x86_64-unknown-linux-musl)"),
                not_build,
            ),
            (
                "version 2.0.1.1",
                elf(b"zcd 2.0.1.1 (x86_64-unknown-linux-musl)"),
                not_build,
            ),
            // A release built before `--version` named the build.
            (
                "bare version",
                elf(b"0.1.1 (x86_64-unknown-linux-musl)"),
                not_build,
            ),
            ("no version string", elf(b"zcd 0.1.1"), not_build),
            (
                "darwin build",
                elf(b"zcd 0.1.1 (aarch64-apple-darwin)"),
                not_build,
            ),
        ];
        for (case, bytes, why) in refused {
            let file = write_binary(&dir, &bytes);
            let err = from_env(&file, DARWIN).expect_err(case);
            assert!(err.contains(why), "{case}: {err}");
        }
        let file = write_binary(&dir, &elf(marker));
        assert!(from_env(&file, DARWIN).expect("valid").is_some());
    }

    #[test]
    fn plan_names_the_file_the_dist_binary_came_from() {
        let apis = fakes();
        let store = MemoryPlanStore::new();
        let file = PathBuf::from("/opt/zcd/zcd-x86_64-unknown-linux-musl");
        let local = LocalDist {
            binary: dist(),
            from_env: Some(file),
        };
        let out = block_on(plan(
            &apis,
            request(false),
            &sources(),
            &local,
            &store,
            at(T0),
        ))
        .expect("plan");
        let line = format!(
            "  read from /opt/zcd/zcd-x86_64-unknown-linux-musl (ZCD_DIST_BINARY; this zcd is a \
             {} build)\n\n",
            target_triple()
        );
        assert!(out.contains(&line), "{out}");
        // The running binary: no such line.
        let out = block_on(plan(
            &apis,
            request(false),
            &sources(),
            &running(dist()),
            &MemoryPlanStore::new(),
            at(T0),
        ))
        .expect("plan");
        assert!(!out.contains("ZCD_DIST_BINARY"), "{out}");
    }
}
