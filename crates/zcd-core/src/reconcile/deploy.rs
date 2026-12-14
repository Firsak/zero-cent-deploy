//! `zcd deploy`.
//!
//! **Three paths.**
//! * *No Dockerfile* (a human's run): the files of [`crate::dockerize`] are proposed as a
//!   repository change plan (`PlanBody::RepoChanges`, diff + `zcd apply`); nothing is written
//!   until then and an existing file is never overwritten. CI refuses instead.
//! * *Update* (the service exists) runs directly, without a plan. A plain
//!   `zcd deploy` stays outside the human gate: it is reversible (traffic moves only to a tested
//!   revision; the previous revision and its image stay) and a deploy should need only one request from the
//!   user.
//! * *First deploy* (no service yet): creating the service includes the `allUsers`
//!   `roles/run.invoker` binding, which only a human grants. So [`deploy`] only reads,
//!   stores a plan (`PlanBody::Deploy`, the plan/apply of init and revive) and returns it;
//!   [`apply_deploy`] (`zcd apply <plan-id>`, with the plugin, Claude Code asks first) builds and creates the service. With
//!   `[preview]` the first deploy also creates the preview service. CI never creates services.
//! * *Unfinished first deploy*: a service labelled for the app without the `allUsers` invoker
//!   (a first deploy that stopped after creating it: audit, readiness, kill switch, smoke) is not
//!   updated, it could never pass a smoke test. [`deploy`] plans the rest of its first deploy
//!   instead (`DeploySpec::resume`): `zcd apply` builds, deploys a new revision with all traffic
//!   (the service serves no one yet), audits and makes it public. CI refuses.
//!
//! **Preview** (`--preview`): the service `<app>-preview` runs the app image built with
//! the preview build arguments plus the overlay of [`crate::preview`] (basic auth, `no-store`,
//! `noindex`), as its own runtime account `zcd-run-preview` and from its own image repository
//! `zcd-apps-preview`: the CI of the preview branch can neither run code as production's
//! `zcd-run` nor overwrite or delete production's images. The app image is pushed first (the
//! overlay is built `FROM` it by digest), then the overlay, and the app image is deleted again:
//! the package holds overlay images only. The local smoke run measures the app image (the
//! overlay asks for a password). The password is drawn when
//! the preview has none, when the service is created, or when `--rotate-password` asks (a
//! human's run only: CI has no Secret Manager access): only its htpasswd hash goes to Secret
//! Manager, older versions are destroyed, and the password itself is returned once in
//! [`DeployReport::password`]. The smoke test expects 401 without the password, and 200 with it
//! when zcd just drew it. A drawn password is never lost: its version is added last, older
//! versions are destroyed only once the new revision serves, and any failure after the add
//! carries the password ([`DeployError::PasswordDrawn`], never in its message). The CLI hands
//! the password over: by default in a file only the user can read, so it never reaches a
//! terminal or an agent's transcript.
//!
//! **A preview an older zcd deployed** runs as `zcd-run` from `zcd-apps`. A person's preview
//! deploy moves it: the password secret becomes readable by `zcd-run-preview` before the new
//! revision starts; once that revision serves, `zcd-run` loses read access to the secret and
//! the preview's old package in `zcd-apps` is deleted (a rollback to a revision that ran as
//! `zcd-run` could not read the password any more; the package stays when another service
//! still runs an image of it). The report's notes say so. CI cannot move it (no Secret Manager
//! access) and refuses with that hint ([`DeployError::PreviewNotMoved`]).
//!
//! **Database** (`api-neon`): the production revision runs as the app's own account
//! `zcd-run-<hash>` and gets the env var `[db].env` (default `DATABASE_URL`) from the secret
//! `zcd neon link` stores ([`crate::reconcile::neon`]), version `latest`. A person's deploy
//! refuses before it builds when that secret is missing, its newest version is not its only
//! enabled one, or the app's account may not read it; CI cannot read Secret Manager, so there a
//! missing secret stops the candidate revision before it gets traffic. Previews exist only for
//! the static recipe, so an `api-neon` app has none.
//!
//! **Firestore** (`api-firestore`): the production revision runs as the app's own account too,
//! which holds `roles/datastore.user` (`zcd firestore init`, [`crate::reconcile::firestore`]),
//! with the env vars `GOOGLE_CLOUD_PROJECT` and `FIRESTORE_DATABASE=(default)`; the client
//! libraries take the account's credentials from the metadata server. A person's deploy refuses
//! before it builds when the account, its role, the kill switch's actAs on it or the `(default)`
//! database is missing; CI cannot read the project policy, so it does not check.
//!
//! **Postgres on a VM** (`api-postgres-micro`): the production revision runs as the app's own
//! account with `[db].env` from the secret `zcd postgres init` stores, like `api-neon`, and
//! reaches the database VM through Direct VPC egress in the zcd subnet (private ranges only, so
//! no Cloud NAT). The service runs in `us-central1`, the recipe's region, also without `region`
//! in zcd.toml. A person's deploy refuses before it builds when the subnet, the VM (also a VM
//! the kill switch stopped) or the connection string is missing.
//!
//! **App secrets** (`[secrets]` in zcd.toml, any recipe): the production revision runs as the
//! app's own account `zcd-run-<hash>` and gets one env var per listed name from the secret
//! `zcd-<app>-<NAME>` ([`crate::reconcile::app_secrets`]), pinned to a version number, never
//! `latest`. A person's deploy pins each secret's newest version and refuses before it builds
//! when a secret is missing, not zcd's, its newest version is not enabled, or the app's account
//! cannot read it or be acted as by the kill switch; once the new revision serves, the older
//! versions are destroyed. CI cannot read Secret Manager: it keeps the versions the live
//! service's template pins, and refuses a listed name the live service does not have yet. In
//! bundle mode (`mode = "bundle"`) the revision gets the one env var `ZCD_SECRETS` from the
//! secret `zcd-<app>-bundle` instead, and a person's deploy also refuses when the bundle's
//! recorded key names lack a listed name.
//!
//! **Adoption**: a service named like the app without the `zcd-project` label is refused unless
//! the request says `adopt` (`--adopt`, asked about by the PreToolUse hook): taking over a service is a
//! human's decision.
//!
//! **Order of an update** (single-phase deploy):
//! 1. read-only checks: a zcd project whose `zcd-host` / `zcd-app` labels match `isolated` in
//!    zcd.toml, the deploy guard (exit 20/21; for a person the state object **and** the
//!    `zcd-ks-level` mirror), the money rules on the planned revision (min instances
//!    0, at most 2 instances, the project region unless the recipe requires another), the
//!    service belongs to this app (or `--adopt`), is public and not closed, the Dockerfile
//!    exists, the app did not move to a paid project (`zcd-graduated-to` on the service, exit
//!    22) and the service is not in maintenance mode (`zcd-maintenance=on` or zcd's filter
//!    container, exit 23);
//! 2. build and push (`docker buildx`, `linux/amd64`, no attestations; `--no-cache` for
//!    scheduled runs);
//! 3. local smoke run: cold start and peak memory; a broken image stops here and its
//!    pushed version is deleted;
//! 4. candidate revision `<name>-r<unix seconds>` tagged `zcd-cand` with 0 % traffic: one PATCH
//!    `updateMask=template,traffic`, never `ingress`, with the current traffic pinned by revision
//!    name. The template always runs as `zcd-run@<project>` (a preview as
//!    `zcd-run-preview@<project>`, the production service of an `api-neon` or `api-firestore`
//!    app as the app's own `zcd-run-<hash>@<project>`; the kill switch may act only as these)
//!    and carries the four
//!    metric labels;
//! 5. after the operation: re-read the service ingress and `zcd-ks-level` (Cloud Run does not
//!    check the etag in the body, so this re-read is what protects against the kill-switch race);
//! 6. service labels: read-modify-write merge of `zcd-project` (`updateMask=labels` replaces the
//!    whole map); `zcd-prev-ingress` is never written;
//! 7. candidate readiness, then a GET through the tag URL;
//! 8. prune: keep the new and the previously serving image (keep 2), so the audit's `images` rule
//!    sees what stays;
//! 9. the embedded audit ([`RulesAudit`], `zcd audit --fail-on error`; the CI profile in CI):
//!    error findings stop the deploy, warnings are printed. Findings about another service or
//!    its image package (another app, or this app's other variant, perhaps mid-deploy elsewhere)
//!    are printed as warnings; project-wide findings and those about this service stop it;
//! 10. re-check the kill-switch state and the ingress; tripped meanwhile → stop, no traffic moves;
//! 11. 100 % of the traffic to the candidate; the same PATCH drops the `zcd-cand` tag.
//!
//! Any failure after step 4 puts the traffic back on the revisions that served before and drops
//! the `zcd-cand` tag (a traffic-only PATCH, never ingress): a failed candidate must not stay
//! reachable through its public, billed tag URL.
//!
//! A first deploy runs step 1 and the audit (read-only, before anything is built or created),
//! steps 2–3, creates the service (ingress all, label `zcd-project`), checks 5 and 7 (readiness),
//! prunes, runs the audit and checks the kill switch again, then grants `allUsers` and smoke tests
//! the service URL. The plan's digest covers the Dockerfile's content and the HEAD commit, so
//! `zcd apply` refuses a build that changed since the plan.
//!
//! **An app's paid project** (project label `zcd-graduate`, made by `zcd graduate`): the guard
//! reads the kill-switch mirror on the project's own labels (its kill switch runs in the old
//! project); the production revision is sized by `[graduate]` and keeps no instance in its
//! template, while each deploy writes `[graduate].min_instances` at the service level (and sends
//! the service maximum back); a preview keeps none. The production service is created by `zcd
//! graduate`, not by a first deploy. While the service carries `zcd-graduate-private` (before
//! the move's switch stage) a deploy never grants `allUsers` and requests nothing over HTTP. A
//! person's deploy warns while Google enforces the project's spend cap.
//!
//! **Kill-switch gate** (before the first deploy to a project that is not a test project)
//! is recorded as the project label `zcd-g2=passed`. Once the kill switch has been
//! tested end to end in a test project, the operator sets it by hand:
//! `gcloud projects update <project> --update-labels=zcd-g2=passed`. Projects labelled
//! `zcd-purpose=test` need no gate. Without either label, deploy refuses.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::Pause;
use crate::audit::{
    self, AuditInput, AuditPorts, LocalFacts, Profile, Severity, planned_service_findings,
};
use crate::changes::{RepoError, RepoFiles, plan_repo_changes, protected_paths};
use crate::dockerize::{Dockerize, DockerizeError, Generated, plan_dockerize};
use crate::ks_guard::{
    EXIT_GRADUATED, EXIT_MAINTENANCE, EXIT_TRIPPED, KILLSWITCH_SERVICE, MirrorSource, Verdict,
    check_human, check_level_label, check_state, is_paid_project,
};
use crate::manifest::{Graduate, GraduateDatabase, Manifest, Route};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, sha256_hex, store_plan, verify_for_apply,
};
use crate::ports::{
    AppImageBuilder, ArApi, BillingApi, BudgetsApi, ComputeApi, DockerImageRef, EnvValue, EnvVar,
    FILTER_CONTAINER, FirestoreApi, HttpProbe, HttpProbeRequest, IamApi, ImageBuilder, Ingress,
    Labels, LocalSmoke, LocalSmokeSpec, NewService, PortError, Principal, ProjectId, ProjectNumber,
    ProjectsApi, RepositoryName, Revision, RevisionName, RevisionReadiness, RevisionTemplate,
    RunApi, SecretName, SecretValue, SecretVersionName, SecretsApi, Service, ServiceAccountName,
    ServiceName, ServiceScalingWrite, SpendCapOutput, StateStore, TrafficRevision, TrafficTarget,
};
use crate::preview::{
    PREVIEW_USER, PasswordSource, PreviewError, PreviewSpec, add_htpasswd, destroy_older_versions,
    draw_password, has_password, prepare_secret, preview_service_name, revoke_accessor,
};
use crate::reconcile::app_account::production_account_id;
use crate::reconcile::app_secrets::{
    AppSecretProblem, BUNDLE_ENV, app_secret_id, bundle_secret_id, check_app_secrets,
    ci_app_secrets, destroy_superseded, secret_id_for,
};
use crate::reconcile::firestore::{
    DEFAULT_DATABASE, ENV_DATABASE, ENV_PROJECT, FirestoreProblem, check_firestore_setup,
    firestore_env,
};
use crate::reconcile::graduate::create::spend_cap_display_name;
use crate::reconcile::graduate::labels::{
    LABEL_GRADUATE, LABEL_GRADUATE_PRIVATE, LABEL_GRADUATED_TO, LABEL_MAINTENANCE, MAINTENANCE_ON,
};
use crate::reconcile::graduate::prices::{GraduatePrices, prices_object};
use crate::reconcile::init::{
    APP_REPOSITORY, DEFAULT_REGION, HOST_ISOLATED, HOST_SHARED, LABEL_APP, LABEL_HOST,
    LABEL_PURPOSE, LABEL_REGION, PREVIEW_REPOSITORY, ROLE_RUN_INVOKER, SA_RUN, SA_RUN_PREVIEW,
};
use crate::reconcile::neon::{
    DatabaseSecretProblem, check_database_secret, database_env, database_env_name,
    database_secret_id,
};
use crate::reconcile::postgres::{PostgresProblem, check_postgres_setup, postgres_vpc_egress};
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;

pub mod build;
pub mod metrics;
pub mod prune;

pub use metrics::Trigger;

use build::{
    app_build, app_build_with_args, app_repository, deploy_suffix, digest_image, parse_ar_image,
    preview_repository, require_dockerfile,
};
use metrics::{Metrics, revision_labels};
use prune::prune_images;

/// Service label naming the app (`zcd ls`, `zcd down`).
pub use crate::manifest::LABEL_PROJECT;
/// Project label recording that the kill-switch gate passed.
pub const LABEL_G2: &str = "zcd-g2";
/// Value of [`LABEL_G2`] once the gate passed.
pub const G2_PASSED: &str = "passed";
/// Value of `zcd-purpose` on test projects; they need no gate.
pub const PURPOSE_TEST: &str = "test";
/// Tag of the candidate revision; its URL is smoke tested before traffic moves.
pub const CANDIDATE_TAG: &str = "zcd-cand";
/// The member a first deploy grants `roles/run.invoker`: Firebase Hosting routes only to
/// public services.
pub const PUBLIC_INVOKER: &str = "allUsers";

/// How long the local container may take to answer 200.
const LOCAL_SMOKE_TIMEOUT: Duration = Duration::from_secs(60);
/// Reads of a revision that is not ready yet.
const READY_ATTEMPTS: u32 = 12;
const READY_PAUSE: Duration = Duration::from_secs(5);
/// GETs of the tag or service URL while it answers 5xx, 429 or not at all.
const PROBE_ATTEMPTS: u32 = 4;
const PROBE_PAUSE: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------------------------

/// Which deploy-guard path applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// A person: the guard reads the authoritative state object in GCS.
    Human,
    /// CI through WIF: it cannot read the state bucket, so the guard reads the
    /// `zcd-ks-level` mirror and fails closed without it. CI never creates a service.
    Ci,
}

/// Severity of an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSeverity {
    /// Stops the deploy (`--fail-on error`).
    Error,
    /// Printed; the deploy goes on.
    Warning,
}

/// One finding of the embedded audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    pub severity: AuditSeverity,
    /// Rule id, e.g. `service-not-zcd-run`.
    pub rule: String,
    pub message: String,
}

impl fmt::Display for AuditFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.rule, self.message)
    }
}

/// The audit a deploy runs before it moves traffic (`zcd audit --fail-on error`; in CI with the
/// CI profile). The rules live with `zcd audit`; deploy only needs the findings.
#[async_trait]
pub trait EmbeddedAudit: Send + Sync {
    /// Every finding for `project` as the deploy of `service` (the Cloud Run service and its
    /// image package) sees it; `ci` selects the CI profile (rules without CI permissions are
    /// skipped there, not reported as errors).
    async fn audit(
        &self,
        project: &ProjectId,
        service: &str,
        ci: bool,
    ) -> Result<Vec<AuditFinding>, PortError>;
}

/// [`EmbeddedAudit`] over the rules of `zcd audit` ([`crate::audit::run`]): the CI profile in CI,
/// the full profile for a person; every finding with its severity, except that a finding about
/// another service than the deployed one is only a warning. `local` are the facts of the app
/// repository (zcd.toml, nginx and Astro configs, workflows).
pub struct RulesAudit<'a> {
    pub ports: AuditPorts<'a>,
    pub local: LocalFacts,
    /// The billing month of `cost` and `invalid-budget`.
    pub now: SystemTime,
}

#[async_trait]
impl EmbeddedAudit for RulesAudit<'_> {
    async fn audit(
        &self,
        project: &ProjectId,
        service: &str,
        ci: bool,
    ) -> Result<Vec<AuditFinding>, PortError> {
        let profile = if ci { Profile::Ci } else { Profile::Full };
        let mut input = AuditInput::new(project.clone(), profile, self.now);
        input.local = self.local.clone();
        // A deploy prints no hints: no free-tier reads.
        input.free_tier = false;
        // Firestore reads only for an api-firestore app: other deploys send no new requests.
        input.firestore = self
            .local
            .manifest
            .as_ref()
            .is_some_and(|manifest| manifest.recipe == crate::manifest::Recipe::ApiFirestore);
        // The same for the VM, network and firewall reads of an api-postgres-micro app.
        input.postgres =
            self.local.manifest.as_ref().is_some_and(|manifest| {
                manifest.recipe == crate::manifest::Recipe::ApiPostgresMicro
            });
        let report = audit::run(self.ports, &input).await;
        // Hints (`info`) are for the standalone audit only.
        Ok(report
            .findings()
            .filter(|finding| finding.severity > Severity::Info)
            .map(|finding| {
                let rule = finding.rule.as_str().to_owned();
                if finding.about_other_service(service) {
                    return AuditFinding {
                        severity: AuditSeverity::Warning,
                        rule,
                        message: format!(
                            "{}: {} (does not stop the deploy of {service}; `zcd audit` shows \
                             the fix)",
                            finding.resource, finding.message
                        ),
                    };
                }
                AuditFinding {
                    severity: match finding.severity {
                        Severity::Error => AuditSeverity::Error,
                        Severity::Warning | Severity::Info => AuditSeverity::Warning,
                    },
                    rule,
                    message: format!(
                        "{}: {} (fix: {})",
                        finding.resource, finding.message, finding.fix
                    ),
                }
            })
            .collect())
    }
}

/// Which service of the app a deploy targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Variant {
    /// The service `<app>`.
    Production,
    /// The service `<app>-preview` behind basic auth (`--preview`).
    Preview,
}

impl Variant {
    /// The Cloud Run service (and Artifact Registry package) of `app`.
    pub fn service(self, app: &str) -> String {
        match self {
            Self::Production => app.to_owned(),
            Self::Preview => preview_service_name(app),
        }
    }

    /// The runtime service account the service runs as: `zcd-run`, or `zcd-run-preview` for a
    /// preview.
    pub fn account_id(self) -> &'static str {
        match self {
            Self::Production => SA_RUN,
            Self::Preview => SA_RUN_PREVIEW,
        }
    }

    /// The Artifact Registry repository of its images: `zcd-apps`, or `zcd-apps-preview`.
    pub fn repository_id(self) -> &'static str {
        match self {
            Self::Production => APP_REPOSITORY,
            Self::Preview => PREVIEW_REPOSITORY,
        }
    }
}

/// The ports `zcd deploy` uses.
#[derive(Clone, Copy)]
pub struct DeployPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    /// The kill-switch state object (human guard path).
    pub objects: &'a dyn StateStore,
    pub run: &'a dyn RunApi,
    pub ar: &'a dyn ArApi,
    pub builder: &'a dyn AppImageBuilder,
    /// Builds the preview overlay from its in-memory context.
    pub images: &'a dyn ImageBuilder,
    /// The preview's htpasswd secret.
    pub secrets: &'a dyn SecretsApi,
    /// Read only: the own runtime account of an `api-neon` or `api-firestore` app and who may
    /// act as it.
    pub iam: &'a dyn IamApi,
    /// Read only: the `(default)` database of an `api-firestore` app.
    pub firestore: &'a dyn FirestoreApi,
    /// Read only: the database VM and the zcd subnet of an `api-postgres-micro` app.
    pub compute: &'a dyn ComputeApi,
    /// Read only: the billing account of an app's paid project (a person's deploy looks for
    /// Google's spend cap there).
    pub billing: &'a dyn BillingApi,
    /// Read only: Google's spend cap of an app's paid project.
    pub budgets: &'a dyn BudgetsApi,
    /// New preview passwords.
    pub passwords: &'a dyn PasswordSource,
    pub smoke: &'a dyn LocalSmoke,
    pub probe: &'a dyn HttpProbe,
    pub audit: &'a dyn EmbeddedAudit,
    /// The app repository, read-only. Its `id()` is the build root (the canonical directory of
    /// a `DirRepo`).
    pub repo: &'a dyn RepoFiles,
    /// The repository's HEAD commit, if it is a git checkout (read by the caller): part of a
    /// first-deploy plan's digest, so `zcd apply` refuses a build of another commit.
    pub head: Option<&'a str>,
    pub pause: &'a dyn Pause,
}

/// What to deploy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployRequest {
    pub manifest: Manifest,
    /// Target project (`--project`, else `project` in `zcd.toml`).
    pub project: ProjectId,
    pub caller: Caller,
    pub trigger: Trigger,
    /// Commit of the working tree, for `zcd-commit`.
    pub commit: Option<String>,
    /// Build without the layer cache; always on for [`Trigger::Schedule`].
    pub no_cache: bool,
    /// Which service: `--preview` deploys `<app>-preview`.
    pub variant: Variant,
    /// `--adopt`: take over an existing service that has no `zcd-project` label (a human's
    /// decision; refused otherwise).
    pub adopt: bool,
    /// `--rotate-password`: draw a new preview password even if one exists.
    pub rotate_password: bool,
}

/// The plan of a first deploy (`PlanBody::Deploy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploySpec {
    pub project: ProjectId,
    /// Region of the new service.
    pub region: String,
    /// Location of the `zcd-apps` and `zcd-apps-preview` repositories (the project region).
    pub repository_location: String,
    /// The repository the plan was made for (`RepoFiles::id`).
    pub repo: String,
    pub manifest: Manifest,
    pub trigger: Trigger,
    pub commit: Option<String>,
    pub no_cache: bool,
    /// The services to create, in order: the app, its preview, or both (a first deploy of an
    /// app with `[preview]`).
    pub variants: Vec<Variant>,
    /// Those of `variants` whose service exists already without public access (an earlier first
    /// deploy stopped after creating it): `zcd apply` finishes it instead of creating it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resume: Vec<Variant>,
}

impl DeploySpec {
    /// The steps `zcd apply` will run, in order.
    pub fn steps(&self) -> Vec<String> {
        self.variants
            .iter()
            .flat_map(|variant| self.variant_steps(*variant))
            .collect()
    }

    fn variant_steps(&self, variant: Variant) -> Vec<String> {
        let manifest = &self.manifest;
        let run = &manifest.run;
        let account = service_account(&self.project, manifest, variant);
        let service = variant.service(&manifest.name);
        let repository = format!(
            "{}-docker.pkg.dev/{}/{}/{service}",
            self.repository_location,
            self.project,
            variant.repository_id()
        );
        let cache = if self.no_cache || self.trigger == Trigger::Schedule {
            ", without the layer cache"
        } else {
            ""
        };
        let mut steps = vec![format!(
            "build {} (context {}{}) for linux/amd64 without attestations{cache} and push it \
             to {repository}",
            manifest.build.dockerfile,
            manifest.build.context,
            if variant == Variant::Preview {
                ", preview build arguments"
            } else {
                ""
            },
        )];
        steps.push(format!(
            "run the image locally on port {}: time to the first 200 and peak memory",
            manifest.port()
        ));
        let mut port = manifest.port();
        let mut env = String::new();
        if variant == Variant::Production && database_env(manifest, &self.project).is_some() {
            env = format!(
                ", env {} from secret {} (version latest, resolved when an instance starts)",
                database_env_name(manifest),
                database_secret_id(&manifest.name)
            );
        }
        if variant == Variant::Production
            && let Some(vpc) = postgres_vpc_egress(manifest)
        {
            env.push_str(&format!(
                ", Direct VPC egress through {}/{} (private ranges only) to the database VM {}",
                vpc.network,
                vpc.subnetwork,
                crate::reconcile::postgres::vm_name(&manifest.name)
            ));
        }
        if variant == Variant::Production && !firestore_env(manifest, &self.project).is_empty() {
            env = format!(
                ", env {ENV_PROJECT}={} and {ENV_DATABASE}={DEFAULT_DATABASE} (Firestore through \
                 the account's {} role)",
                self.project,
                crate::reconcile::firestore::ROLE_DATASTORE_USER
            );
        }
        if variant == Variant::Production
            && !manifest.secrets.is_empty()
            && manifest.secrets.mode == crate::manifest::SecretsMode::Bundle
        {
            env.push_str(&format!(
                ", env {BUNDLE_ENV} from the bundle secret {} with {} (pinned to its newest \
                 version, resolved when an instance starts; the app loads it; older versions are \
                 destroyed once it serves)",
                bundle_secret_id(&manifest.name),
                manifest.secrets.names.join(", ")
            ));
        } else if variant == Variant::Production && !manifest.secrets.is_empty() {
            env.push_str(&format!(
                ", env {} from the app secrets {} (each pinned to its newest version, resolved \
                 when an instance starts; older versions are destroyed once it serves)",
                manifest.secrets.names.join(", "),
                manifest
                    .secrets
                    .names
                    .iter()
                    .map(|name| app_secret_id(&manifest.name, name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if variant == Variant::Preview {
            let preview = PreviewSpec::from_manifest(manifest, &self.project, &self.region)
                .ok()
                .flatten();
            if let Some(preview) = &preview {
                port = preview.port;
                env = format!(
                    ", env {} from secret {}",
                    crate::preview::HTPASSWD_ENV,
                    preview.secret.secret
                );
                steps.push(format!(
                    "build the preview overlay on that image (basic auth on port {port}, \
                     Cache-Control: private, no-store, X-Robots-Tag: noindex) and push it to \
                     {repository}"
                ));
                steps.push(format!(
                    "unless secret {} has a password: draw one, store only its htpasswd hash \
                     (labelled {LABEL_PROJECT}={}), let {account} read it, destroy older \
                     versions; the password is handed over once, in a file only you can read",
                    preview.secret.secret, manifest.name
                ));
            }
        }
        let revision = format!(
            "port {port}, memory {}, {} vCPU, CPU only during requests, {} to {} instances, \
             service account {account}{env}, revision labels zcd-image-mb, zcd-build-s, \
             zcd-cold-ms, zcd-peak-mib",
            run.memory, run.cpu, run.min_instances, run.max_instances
        );
        if self.resume.contains(&variant) {
            steps.push(format!(
                "Cloud Run service {service} in {} exists (label {LABEL_PROJECT}={}) but is not \
                 public: an earlier first deploy stopped before it finished. Deploy the new image \
                 to it as a new revision with all of its traffic (it serves no one yet): \
                 {revision}",
                self.region, manifest.name
            ));
        } else {
            steps.push(format!(
                "create Cloud Run service {service} in {}: ingress all, label \
                 {LABEL_PROJECT}={}, {revision}",
                self.region, manifest.name
            ));
        }
        steps.push(format!("delete older images of {service} (keep 2)"));
        steps.push(format!(
            "grant {ROLE_RUN_INVOKER} to {PUBLIC_INVOKER} on {service}: the service becomes \
             public (Firebase Hosting routes only to public services)"
        ));
        steps.push(match variant {
            Variant::Production => {
                format!(
                    "GET {} on the service URL: expect 200",
                    smoke_path(manifest)
                )
            }
            Variant::Preview => format!(
                "GET {} on the service URL: expect 401 without the password and 200 with it",
                smoke_path(manifest)
            ),
        });
        steps
    }
}

// ---------------------------------------------------------------------------------------------
// Results and errors
// ---------------------------------------------------------------------------------------------

/// A finished deploy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployReport {
    pub service: ServiceName,
    /// The revision now serving 100 %.
    pub revision: String,
    /// Its image, pinned by digest.
    pub image: String,
    /// The service URL (`run.app`).
    pub url: Option<String>,
    /// `true` for a first deploy.
    pub created: bool,
    /// Labels of the new revision.
    pub labels: Labels,
    /// Audit warnings, an adopted service, prune failures.
    pub notes: Vec<String>,
    /// Image digests deleted by the prune.
    pub pruned: Vec<String>,
    /// `[route]` of the manifest, for the hint to `zcd route` (`zcd route --preview`).
    pub route: Option<Route>,
    /// The deploy was the preview service `<app>-preview`.
    pub preview: bool,
    /// A preview password zcd just drew (user `preview`): handed over once by the CLI (by
    /// default in a local file only the user can read); only its hash is in Secret Manager.
    /// `Debug` redacts it.
    pub password: Option<SecretValue>,
}

/// Result of [`deploy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployOutcome {
    /// The existing service now runs the new revision.
    Deployed(Box<DeployReport>),
    /// No service yet: a plan for `zcd apply` (with the plugin, Claude Code asks first) was stored.
    Planned {
        spec: Box<DeploySpec>,
        stored: StoredPlan,
    },
    /// No Dockerfile: a repository change plan with the generated files was stored; after
    /// `zcd apply`, `zcd deploy` runs again.
    Dockerize {
        generated: Box<Generated>,
        stored: StoredPlan,
    },
}

/// Why `zcd deploy` refused or failed. [`DeployError::exit_code`] maps to the process exit code.
#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    /// The deploy guard refused before anything changed (exit 20 or 21).
    #[error("{0}")]
    Guard(Verdict),
    /// The kill switch tripped (or its state became unreadable) while the deploy ran; traffic did
    /// not move.
    #[error(
        "stopped {stage}: {verdict}; no traffic was moved, the kill switch's reconcile is in charge"
    )]
    Stopped {
        stage: &'static str,
        verdict: Verdict,
    },
    /// The service is closed (ingress internal): the kill switch closed it, or someone did by
    /// hand. Deploy never changes ingress.
    #[error(
        "service {service} is closed (ingress internal) {stage}; zcd deploy never changes \
         ingress: check `zcd killswitch status`, then `zcd revive` if the kill switch \
         closed it"
    )]
    Closed {
        service: String,
        stage: &'static str,
    },
    #[error("project {project} does not exist or you cannot see it")]
    ProjectMissing { project: ProjectId },
    #[error(
        "project {project} is not a zcd project (no {LABEL_HOST}=shared|isolated label); zcd \
         deploys only into projects made by `zcd init`"
    )]
    NotZcdProject { project: ProjectId },
    #[error(
        "project {project} is not a test project ({LABEL_PURPOSE}=test) and has no record that its \
         kill switch was tested (label {LABEL_G2}={G2_PASSED}). Test the kill switch first (for \
         example `zcd killswitch test` in a test project), then record it with: gcloud projects \
         update {project} --update-labels={LABEL_G2}={G2_PASSED}"
    )]
    G2Missing { project: ProjectId },
    #[error(
        "there is no Dockerfile at `{path}` ([build].dockerfile in zcd.toml); a deploy builds \
         only a Dockerfile that is in the repository. Run `zcd deploy` in a terminal to get one \
         proposed for your stack (written only after `zcd apply`), commit it, then deploy again"
    )]
    NoDockerfile { path: String },
    #[error(
        "refusing to deploy {app} over service {service}: it belongs to {owner} \
         ({LABEL_PROJECT} label); pick another name in zcd.toml"
    )]
    ForeignService {
        app: String,
        service: String,
        owner: String,
    },
    #[error(
        "service {service} exists but has no {LABEL_PROJECT} label: zcd did not create it. \
         Taking it over replaces its revision and makes zcd manage it; if that is what you want, \
         run `zcd deploy --adopt` (with the plugin, Claude Code asks first), else pick another name in zcd.toml"
    )]
    Unlabelled { service: String },
    /// The live revision runs containers zcd did not put there: replacing the template would
    /// silently drop them.
    #[error(
        "service {service} runs container(s) zcd does not know besides the app: {}. A deploy \
         replaces the whole revision and would remove them; remove them yourself (or deploy \
         under another name in zcd.toml), then deploy again. {outcome}",
        .containers.join(", ")
    )]
    UnexpectedContainers {
        service: String,
        containers: Vec<String>,
        /// What the deploy did before it stopped ([`ContainerCheck::outcome`]).
        outcome: String,
    },
    /// The service is in maintenance mode (label `zcd-maintenance=on`, or its revision runs
    /// zcd's maintenance filter): a move to or from a paid project is moving its data, and a new
    /// revision would remove the filter (exit 23).
    #[error(
        "service {service} is in maintenance mode while its data moves ({why}). A deploy \
         replaces the whole revision and would remove the filter, so zcd deploy refuses. Finish \
         the move that turned it on (`zcd graduate --resume` or `zcd downgrade --resume`), then \
         deploy again. {outcome}"
    )]
    InMaintenance {
        service: String,
        /// The label, the filter container, or both.
        why: String,
        outcome: String,
    },
    /// The app moved to a paid project of its own (label `zcd-graduated-to` on the service):
    /// it is deployed there now (exit 22).
    #[error(
        "service {service} belongs to an app that moved to project {to_project} \
         ({LABEL_GRADUATED_TO} label): deploy it there (set project = \"{to_project}\" and \
         isolated = true in zcd.toml; `zcd graduate --stage ci` proposes that change). {outcome}"
    )]
    Graduated {
        service: String,
        to_project: String,
        outcome: String,
    },
    #[error(
        "zcd.toml has no [preview] table: `zcd deploy --preview` deploys <name>-preview from \
         [preview].branch"
    )]
    NoPreview,
    /// An `api-neon` app without a usable database secret: its revision would never start.
    #[error(
        "the api-neon app {app} has no database connection string yet: secret {secret} in \
         {project} {problem}. Run `zcd neon link <neon-project-id>` in the repository (it stores \
         the Neon connection string there; `zcd apply` its plan), then deploy again. Nothing was \
         built or changed"
    )]
    DatabaseNotLinked {
        app: String,
        secret: String,
        project: ProjectId,
        problem: String,
    },
    /// An app secret listed in zcd.toml that a revision could not read: it would never start, or
    /// the kill switch could not close it.
    #[error(
        "app secret {secret} of {app} in {project} {problem}. Run `zcd secret set {app} {name}` \
         yourself in your terminal (it stores the value, lets only the app's runtime account read \
         it and the kill switch act as that account), then deploy again. Nothing was built or \
         changed"
    )]
    SecretNotReady {
        app: String,
        name: String,
        secret: String,
        project: ProjectId,
        problem: String,
    },
    /// CI deploy of an app whose live service does not use every listed app secret yet.
    #[error(
        "service {service} does not use the app secret(s) {} yet, and CI cannot read Secret \
         Manager: run `zcd deploy` once in a terminal (it attaches their current versions); CI \
         deploys keep them after that",
        .names.join(", ")
    )]
    SecretsNotAttached { service: String, names: Vec<String> },
    /// An `api-firestore` app whose Firestore setup is incomplete: its revision could not reach
    /// its data, or the kill switch could not close it.
    #[error(
        "the api-firestore app {app} cannot use Firestore in {project} yet: {problem}. Run `zcd \
         firestore init` in the repository (it plans the app's own account, its access and the \
         {DEFAULT_DATABASE} database; creating the database needs --accept-location <region>, \
         security rules that are not zcd's are replaced only with --replace-rules, and `zcd \
         apply` runs the plan), then deploy again. Nothing was built or changed"
    )]
    FirestoreNotReady {
        app: String,
        project: ProjectId,
        problem: String,
    },
    /// An `api-postgres-micro` app whose database VM, network or connection string is not
    /// ready: its revision could not reach the database, or the kill switch could not close it.
    #[error(
        "the api-postgres-micro app {app} cannot reach its database in {project} yet: {problem}. \
         Run `zcd postgres init` in the repository (it plans the network, the VM with its data \
         disk and the connection string; creating the VM needs --accept-free-tier-vm, and `zcd \
         apply` runs the plan), then deploy again. Nothing was built or changed"
    )]
    PostgresNotReady {
        app: String,
        project: ProjectId,
        problem: String,
    },
    #[error("preview: {0}")]
    Preview(#[from] PreviewError),
    /// `zcd init` of an older zcd made the project: previews have no repository and runtime
    /// account of their own yet.
    #[error(
        "project {project} has no Artifact Registry repository {PREVIEW_REPOSITORY} in \
         {location}: previews run as their own account {SA_RUN_PREVIEW} with images in their own \
         repository, which `zcd init` creates. Run `zcd init --project {project}` first"
    )]
    PreviewSetupMissing {
        project: ProjectId,
        location: String,
    },
    /// An older zcd deployed the preview as another account; only a person's deploy can let
    /// `zcd-run-preview` read the password secret.
    #[error(
        "preview {service} still runs as {account}, deployed by an older zcd. Run `zcd deploy \
         --preview` once on your machine: it moves the preview to its own account \
         {SA_RUN_PREVIEW} and image repository {PREVIEW_REPOSITORY} and lets that account read \
         the preview password (CI has no Secret Manager access). CI deploys it after that"
    )]
    PreviewNotMoved { service: String, account: String },
    #[error(transparent)]
    Dockerize(#[from] DockerizeError),
    /// The first deploy created the app's service, then its preview failed.
    #[error(
        "service {created} was created and is public; creating its preview failed: {source}\n\
         Run `zcd deploy --preview` to plan the preview again."
    )]
    PreviewAfterCreate {
        created: String,
        #[source]
        source: Box<DeployError>,
    },
    #[error(
        "service {service} does not exist yet; CI never creates services: run `zcd deploy` \
         once in a terminal and approve the plan with `zcd apply`"
    )]
    CreateInCi { service: String },
    /// The service exists, labelled for the app, but without the `allUsers` invoker: its first
    /// deploy stopped before it finished, and only a person makes a service public.
    #[error(
        "service {service} exists but is not public: its first deploy stopped before it finished, \
         and CI never makes a service public. Run `zcd deploy` once in a terminal and \
         approve the plan with `zcd apply`"
    )]
    NotPublic { service: String },
    /// zcd.toml asks for a revision that breaks the money rules; nothing was built.
    #[error(
        "refusing to deploy {service}: zcd.toml asks for a revision that breaks the money rules; \
         nothing was built or changed:\n  {}",
        .findings.join("\n  ")
    )]
    MoneyRules {
        service: String,
        findings: Vec<String>,
    },
    /// The sizing in `[graduate]` of zcd.toml does not fit the paid project's ceiling, or cannot
    /// be checked against it; nothing was built.
    #[error(
        "refusing to deploy {app} into its paid project {project}: {detail}. Nothing was built \
         or changed"
    )]
    Ceiling {
        app: String,
        project: ProjectId,
        detail: String,
    },
    /// `isolated` in zcd.toml does not match the project's `zcd-host` / `zcd-app` labels.
    #[error("refusing to deploy {app} into project {project}: {detail}")]
    IsolationMismatch {
        app: String,
        project: ProjectId,
        detail: String,
    },
    /// zcd drew a new preview password and stored it as the newest secret version, then the
    /// deploy failed: the preview asks for this password from now on, so the error carries it
    /// for the CLI to hand over (once; zcd keeps only its hash). Neither the message nor `Debug`
    /// contains it.
    #[error(
        "{source}\n\nThe new preview password for user {PREVIEW_USER} is already in effect \
         (secret {secret}, version {version}; older versions are kept until a deploy succeeds); \
         zcd keeps only its hash"
    )]
    PasswordDrawn {
        #[source]
        source: Box<DeployError>,
        password: SecretValue,
        secret: String,
        version: String,
    },
    /// A failure, plus what a best-effort cleanup could not do.
    #[error("{source}\nnote: {note}")]
    WithNote {
        #[source]
        source: Box<DeployError>,
        note: String,
    },
    /// The image failed a check; it never got traffic.
    #[error("{stage} failed: {detail}; no traffic was moved to the new revision")]
    SmokeFailed { stage: &'static str, detail: String },
    #[error(
        "the embedded audit found {} error(s); no traffic was moved to the new revision:\n  {}",
        .errors.len(),
        .errors.join("\n  ")
    )]
    Audit { errors: Vec<String> },
    #[error("cannot {what}: {source}")]
    Port {
        what: String,
        #[source]
        source: PortError,
    },
    #[error("{0}")]
    Invalid(String),
    #[error("deploy plan rejected: {0}")]
    PlanRejected(String),
    #[error(transparent)]
    Repo(#[from] RepoError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

impl DeployError {
    /// Process exit code: 20 while the kill switch is tripped or the service closed, 21 while
    /// the state cannot be trusted, 22 once the app moved to a paid project, 23 in maintenance
    /// mode, 1 for everything else.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Guard(verdict) | Self::Stopped { verdict, .. } => {
                verdict.exit_code().unwrap_or(1)
            }
            Self::Closed { .. } => EXIT_TRIPPED,
            Self::Graduated { .. } => EXIT_GRADUATED,
            Self::InMaintenance { .. } => EXIT_MAINTENANCE,
            Self::PreviewAfterCreate { source, .. }
            | Self::PasswordDrawn { source, .. }
            | Self::WithNote { source, .. } => source.exit_code(),
            _ => 1,
        }
    }
}

fn port(what: impl Into<String>) -> impl FnOnce(PortError) -> DeployError {
    let what = what.into();
    move |source| DeployError::Port { what, source }
}

// ---------------------------------------------------------------------------------------------
// Target and read-only checks
// ---------------------------------------------------------------------------------------------

/// Where the deploy goes.
#[derive(Debug, Clone)]
struct Target {
    project: ProjectId,
    number: ProjectNumber,
    service: ServiceName,
    repository: RepositoryName,
    caller: Caller,
    variant: Variant,
    /// An existing preview that this deploy moves to `zcd-run-preview` and `zcd-apps-preview`.
    moving: Option<PreviewMove>,
    /// The project is the app's own paid project (label `zcd-graduate`): the kill-switch mirror
    /// is on its labels, and the production service is sized by `[graduate]`.
    paid: bool,
}

impl Target {
    /// Where the kill-switch mirror of the project is.
    fn mirror<'a>(&self, ports: DeployPorts<'a>) -> MirrorSource<'a> {
        if self.paid {
            MirrorSource::Paid {
                run: ports.run,
                projects: ports.projects,
            }
        } else {
            MirrorSource::Service(ports.run)
        }
    }

    /// `[graduate]` when the target is the production service of the app's paid project: its
    /// minimum instances are kept at the service level, the template keeps none. A preview is
    /// sized by `[run]` and keeps no instance.
    fn paid_sizing<'m>(&self, manifest: &'m Manifest) -> Option<&'m Graduate> {
        if self.paid && self.variant == Variant::Production {
            manifest.graduate.as_ref()
        } else {
            None
        }
    }

    /// The service-level scaling a new revision writes: the paid minimum, else none kept.
    fn scaling(&self, manifest: &Manifest) -> ServiceScalingWrite {
        match self.paid_sizing(manifest) {
            Some(graduate) => ServiceScalingWrite::Keep {
                min: graduate.min_instances,
            },
            None => ServiceScalingWrite::Reset,
        }
    }
}

/// What an older zcd left on an existing preview: it runs as another account than
/// `zcd-run-preview`, or an image of `zcd-apps`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PreviewMove {
    /// The account it runs as now (`None`: the Compute Engine default account).
    account: Option<String>,
    /// It runs an image of `zcd-apps` in this project.
    legacy_image: bool,
}

impl PreviewMove {
    /// `true` while it does not run as `zcd-run-preview`: only a person's deploy can let that
    /// account read the password secret.
    fn needs_secret(&self, project: &ProjectId) -> bool {
        let wanted = runtime_account(project, Variant::Preview);
        !self
            .account
            .as_deref()
            .is_some_and(|account| account.eq_ignore_ascii_case(&wanted))
    }
}

/// Outcome of the read-only checks.
struct Checked {
    target: Target,
    existing: Option<Service>,
    notes: Vec<String>,
    /// The app secrets of the revision, pinned (production only).
    secret_env: Vec<EnvVar>,
}

/// The runtime service account of `variant` in `project`: `zcd-run`, or `zcd-run-preview`.
fn runtime_sa(project: &ProjectId, variant: Variant) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: variant.account_id().to_owned(),
    }
}

/// `zcd-run@<project>.iam.gserviceaccount.com` (or `zcd-run-preview@...`).
fn runtime_account(project: &ProjectId, variant: Variant) -> String {
    runtime_sa(project, variant).email()
}

/// The account the service of `variant` runs as: [`runtime_account`], except the production
/// service of an `api-neon` or `api-firestore` app, which runs as the app's own account (only
/// that account reads the database secret or holds the Firestore role; `zcd neon link` or `zcd
/// firestore init` creates it).
fn service_account(project: &ProjectId, manifest: &Manifest, variant: Variant) -> String {
    match variant {
        Variant::Production => ServiceAccountName {
            project: project.clone(),
            account_id: production_account_id(manifest),
        }
        .email(),
        Variant::Preview => runtime_account(project, variant),
    }
}

/// `true` while the service carries `zcd-graduate-private`: the new service of a move before its
/// switch stage, which no deploy makes public.
fn private(service: &Service) -> bool {
    service.labels.contains_key(LABEL_GRADUATE_PRIVATE)
}

/// The note of a deploy to a service with `zcd-graduate-private`: no `allUsers`, no GET.
fn private_note(service: &str) -> String {
    format!(
        "service {service} stays private until the move's switch stage ({LABEL_GRADUATE_PRIVATE} \
         label): this deploy did not make it public and did not request it over HTTP; the local \
         smoke run and the revision's readiness checked the image"
    )
}

/// `true` if the service carries the `zcd-project` label of `app`.
fn owned_by(service: &Service, app: &str) -> bool {
    service.labels.get(LABEL_PROJECT).map(String::as_str) == Some(app)
}

/// A traffic share of `revision`, pinned by name and without a tag.
fn share(revision: String, percent: u8) -> TrafficTarget {
    TrafficTarget {
        revision: TrafficRevision::Named(revision),
        percent,
        tag: None,
    }
}

/// A port error for a resource that is gone when `what` re-reads it.
fn vanished(what: &str, resource: String) -> DeployError {
    DeployError::Port {
        what: what.into(),
        source: PortError::NotFound { resource },
    }
}

/// The path the smoke GETs request: the route prefix with a trailing slash, else `/`.
fn smoke_path(manifest: &Manifest) -> String {
    match &manifest.route {
        Some(route) if route.path != "/" => format!("{}/", route.path),
        _ => "/".to_owned(),
    }
}

fn join_url(base: &str, path: &str) -> String {
    format!("{}{path}", base.trim_end_matches('/'))
}

/// The deploy guard for `caller`. A person's guard reads the state object, then the mirror
/// label (a mirror above the state is refused, so a missing or tripped mirror stops here,
/// before the build); CI reads only the mirror: on the kill-switch service, or on the labels of
/// an app's paid project, both readable with CI's viewer roles.
async fn guard(
    ports: DeployPorts<'_>,
    caller: Caller,
    mirror: MirrorSource<'_>,
    project: &ProjectId,
    number: ProjectNumber,
) -> Verdict {
    match caller {
        Caller::Human => check_human(ports.objects, mirror, project, number).await,
        Caller::Ci => check_level_label(mirror, project).await,
    }
}

/// Every read-only check, in order; nothing is changed (exit 20/21 with zero mutations). The
/// Dockerfile is checked by the callers ([`deploy`] proposes one, apply requires it).
async fn check(
    ports: DeployPorts<'_>,
    manifest: &Manifest,
    project_id: &ProjectId,
    caller: Caller,
    variant: Variant,
    adopt: bool,
    now: SystemTime,
) -> Result<Checked, DeployError> {
    manifest
        .validate()
        .map_err(|err| DeployError::Invalid(err.to_string()))?;
    if manifest.name == KILLSWITCH_SERVICE {
        return Err(DeployError::Invalid(format!(
            "`{KILLSWITCH_SERVICE}` is the kill switch's own service name; pick another name in \
             zcd.toml"
        )));
    }
    if manifest.name == super::schedule::DISPATCH_SERVICE {
        return Err(DeployError::Invalid(format!(
            "`{}` is the service name of zcd's scheduled rebuilds; pick another name in zcd.toml",
            super::schedule::DISPATCH_SERVICE
        )));
    }
    let project = ports
        .projects
        .get_project(project_id)
        .await
        .map_err(port(format!("read project {project_id}")))?
        .ok_or_else(|| DeployError::ProjectMissing {
            project: project_id.clone(),
        })?;
    let label = |key: &str| project.labels.get(key).map(String::as_str);
    if !matches!(label(LABEL_HOST), Some(HOST_SHARED | HOST_ISOLATED)) {
        return Err(DeployError::NotZcdProject {
            project: project_id.clone(),
        });
    }
    if let Some(detail) = isolation_mismatch(
        manifest.isolated,
        &manifest.name,
        label(LABEL_HOST),
        label(LABEL_APP),
    ) {
        return Err(DeployError::IsolationMismatch {
            app: manifest.name.clone(),
            project: project_id.clone(),
            detail,
        });
    }
    let paid = is_paid_project(&project.labels);
    if paid {
        paid_mismatch(manifest, project_id, label(LABEL_GRADUATE))?;
    }
    let mirror = MirrorSource::of(&project.labels, ports.run, ports.projects);
    let verdict = guard(ports, caller, mirror, project_id, project.number).await;
    if verdict != Verdict::Clear {
        return Err(DeployError::Guard(verdict));
    }
    if label(LABEL_PURPOSE) != Some(PURPOSE_TEST) && label(LABEL_G2) != Some(G2_PASSED) {
        return Err(DeployError::G2Missing {
            project: project_id.clone(),
        });
    }

    let project_region = label(LABEL_REGION).unwrap_or(DEFAULT_REGION).to_owned();
    let mut target = Target {
        project: project_id.clone(),
        number: project.number,
        service: ServiceName {
            project: project_id.clone(),
            // A recipe that requires a region runs there, also without `region` in zcd.toml.
            region: manifest
                .region
                .clone()
                .or_else(|| manifest.recipe.required_region().map(str::to_owned))
                .unwrap_or_else(|| project_region.clone()),
            service: variant.service(&manifest.name),
        },
        repository: match variant {
            Variant::Production => app_repository(project_id, &project_region),
            Variant::Preview => preview_repository(project_id, &project_region),
        },
        caller,
        variant,
        moving: None,
        paid,
    };
    // The money rules on the planned revision: refused before anything is built. The
    // preview runs the same `[run]` sizing in the same region. In the app's paid project the
    // production template keeps no instance and its maximum is `[graduate]`'s, which the
    // ceiling bounds instead of the zero-cost limit.
    let findings: Vec<_> = match target.paid_sizing(manifest) {
        Some(graduate) => planned_service_findings(
            &target.service,
            0,
            graduate.max_instances,
            &project_region,
            manifest,
        )
        .into_iter()
        .filter(|finding| finding.rule != audit::RuleId::MaxInstances)
        .collect(),
        None => planned_service_findings(
            &target.service,
            manifest.run.min_instances,
            manifest.run.max_instances,
            &project_region,
            manifest,
        ),
    };
    if !findings.is_empty() {
        return Err(DeployError::MoneyRules {
            service: target.service.service.clone(),
            findings: findings.iter().map(ToString::to_string).collect(),
        });
    }
    // An api-neon revision reads its connection string from Secret Manager when an instance
    // starts: without the secret it never starts. CI has no Secret Manager access; a missing
    // secret there stops the candidate revision before it gets traffic.
    if caller == Caller::Human
        && variant == Variant::Production
        && database_env(manifest, project_id).is_some()
    {
        match check_database_secret(ports.secrets, ports.iam, project_id, &manifest.name).await {
            Ok(()) => {}
            Err(DatabaseSecretProblem::Read(source)) => {
                return Err(DeployError::Port {
                    what: format!("read secret {}", database_secret_id(&manifest.name)),
                    source,
                });
            }
            Err(problem) if manifest.recipe == crate::manifest::Recipe::ApiPostgresMicro => {
                return Err(DeployError::PostgresNotReady {
                    app: manifest.name.clone(),
                    project: project_id.clone(),
                    problem: format!(
                        "its connection string secret {} {}",
                        database_secret_id(&manifest.name),
                        problem.text()
                    ),
                });
            }
            Err(problem) => {
                return Err(DeployError::DatabaseNotLinked {
                    app: manifest.name.clone(),
                    secret: database_secret_id(&manifest.name),
                    project: project_id.clone(),
                    problem: problem.text(),
                });
            }
        }
    }
    // App secrets: a revision that cannot read one never starts. CI cannot read Secret Manager;
    // it keeps what the live service pins (below).
    let mut secret_env = Vec::new();
    if caller == Caller::Human && variant == Variant::Production {
        secret_env = match check_app_secrets(ports.secrets, ports.iam, project_id, manifest).await {
            Ok(env) => env,
            Err((name, AppSecretProblem::Read(source))) => {
                return Err(DeployError::Port {
                    what: format!("read secret {}", secret_id_for(manifest, &name)),
                    source,
                });
            }
            Err((name, problem)) => {
                return Err(DeployError::SecretNotReady {
                    app: manifest.name.clone(),
                    secret: secret_id_for(manifest, &name),
                    name,
                    project: project_id.clone(),
                    problem: problem.text(),
                });
            }
        };
    }
    // An api-firestore revision reaches Firestore as the app's own account: without its role or
    // the database it cannot serve, and without the kill switch's actAs it cannot be closed.
    if caller == Caller::Human
        && variant == Variant::Production
        && !firestore_env(manifest, project_id).is_empty()
    {
        match check_firestore_setup(
            ports.projects,
            ports.iam,
            ports.firestore,
            project_id,
            &manifest.name,
        )
        .await
        {
            Ok(()) => {}
            Err(FirestoreProblem::Read(source)) => {
                return Err(DeployError::Port {
                    what: "read the Firestore setup of the app".to_owned(),
                    source,
                });
            }
            Err(problem) => {
                return Err(DeployError::FirestoreNotReady {
                    app: manifest.name.clone(),
                    project: project_id.clone(),
                    problem: problem.text(),
                });
            }
        }
    }
    // An api-postgres-micro revision reaches its VM through the zcd subnet: without the VM (or
    // with the kill switch's stop still in effect) it cannot serve.
    if caller == Caller::Human
        && variant == Variant::Production
        && postgres_vpc_egress(manifest).is_some()
    {
        match check_postgres_setup(ports.compute, project_id, &manifest.name).await {
            Ok(()) => {}
            Err(PostgresProblem::Read(source)) => {
                return Err(DeployError::Port {
                    what: "read the database VM of the app".to_owned(),
                    source,
                });
            }
            Err(problem) => {
                return Err(DeployError::PostgresNotReady {
                    app: manifest.name.clone(),
                    project: project_id.clone(),
                    problem: problem.text(),
                });
            }
        }
    }
    if variant == Variant::Preview {
        PreviewSpec::from_manifest(manifest, project_id, &target.service.region)?
            .ok_or(DeployError::NoPreview)?;
        // Previews have their own image repository and runtime account (`zcd init` makes both).
        let repository = ports
            .ar
            .get_repository(&target.repository)
            .await
            .map_err(port(format!(
                "read the Artifact Registry repository {PREVIEW_REPOSITORY}"
            )))?;
        if repository.is_none() {
            return Err(DeployError::PreviewSetupMissing {
                project: project_id.clone(),
                location: target.repository.location.clone(),
            });
        }
    }
    let mut notes = Vec::new();
    let existing = ports
        .run
        .get_service(&target.service)
        .await
        .map_err(port(format!("read service {}", target.service.service)))?;
    if let Some(service) = &existing {
        match service.labels.get(LABEL_PROJECT) {
            Some(owner) if owner == &manifest.name => {}
            Some(owner) => {
                return Err(DeployError::ForeignService {
                    app: manifest.name.clone(),
                    service: service.name.service.clone(),
                    owner: owner.clone(),
                });
            }
            // Taking over a service zcd did not create is a human's decision (CI never adopts).
            None if adopt && caller == Caller::Human => notes.push(format!(
                "service {} had no {LABEL_PROJECT} label; --adopt: this deploy takes it over",
                service.name.service
            )),
            None => {
                return Err(DeployError::Unlabelled {
                    service: service.name.service.clone(),
                });
            }
        }
        check_live_service(service, ContainerCheck::BeforeBuild)?;
        if service.ingress == Ingress::Internal {
            return Err(DeployError::Closed {
                service: service.name.service.clone(),
                stage: "before the deploy",
            });
        }
        if variant == Variant::Preview {
            target.moving = preview_move(ports, &target, service).await?;
        }
    }
    if let Some(moving) = &target.moving {
        let from = moving
            .account
            .as_deref()
            .unwrap_or("the Compute Engine default service account");
        if caller == Caller::Ci && moving.needs_secret(project_id) {
            return Err(DeployError::PreviewNotMoved {
                service: target.service.service.clone(),
                account: from.to_owned(),
            });
        }
    }
    if caller == Caller::Ci && variant == Variant::Production && !manifest.secrets.is_empty() {
        let live = match &existing {
            Some(_) => ports
                .run
                .template_summary(&target.service)
                .await
                .map_err(port(format!(
                    "read the template of service {}",
                    target.service.service
                )))?,
            None => None,
        };
        secret_env = ci_app_secrets(live.as_ref(), project_id, manifest).map_err(|names| {
            DeployError::SecretsNotAttached {
                service: target.service.service.clone(),
                names,
            }
        })?;
        notes.push(ci_secrets_note(&secret_env));
    }
    // Only a person's deploy finishes the move (the secret, the old images).
    if let (Some(moving), Caller::Human) = (&target.moving, caller) {
        let from = moving
            .account
            .as_deref()
            .unwrap_or("the Compute Engine default service account");
        notes.push(format!(
            "preview {} ran as {from}{}: this deploy moves it to {} and its images to \
             {PREVIEW_REPOSITORY}; once the new revision serves, {SA_RUN} can no longer read the \
             preview password and the preview's old images in {APP_REPOSITORY} are deleted",
            target.service.service,
            if moving.legacy_image {
                format!(" from an image in {APP_REPOSITORY}")
            } else {
                String::new()
            },
            runtime_account(project_id, Variant::Preview),
        ));
    }
    // Google's spend cap pauses every Cloud Run service of the paid project: a new revision
    // would not serve either. A person is told; CI reads no budgets.
    if caller == Caller::Human && target.paid {
        notes.extend(spend_cap_warning(ports, project_id).await);
    }
    // The sizing this deploy writes must fit the ceiling the guard enforces.
    if let Some(graduate) = target.paid_sizing(manifest) {
        notes.extend(
            paid_ceiling(ports, &target, manifest, graduate, existing.as_ref(), now).await?,
        );
    }
    Ok(Checked {
        target,
        existing,
        notes,
        secret_env,
    })
}

/// Why zcd.toml does not fit the app's paid project (label `zcd-graduate=<owner>`): it must be
/// the same app, with a `[graduate]` table.
fn paid_mismatch(
    manifest: &Manifest,
    project: &ProjectId,
    owner: Option<&str>,
) -> Result<(), DeployError> {
    let owner = owner.unwrap_or_default();
    if owner != manifest.name {
        return Err(DeployError::Invalid(format!(
            "project {project} is the paid project of app {owner} ({LABEL_GRADUATE} label), not \
             of {}; deploy {} into its own project",
            manifest.name, manifest.name
        )));
    }
    if manifest.graduate.is_none() {
        return Err(DeployError::Invalid(format!(
            "project {project} is the paid project of {owner} ({LABEL_GRADUATE} label), but \
             zcd.toml has no [graduate] table: it sets the minimum instances, CPU and memory \
             there. Put the table back (as `zcd graduate` left it), or move the app back with \
             `zcd downgrade`"
        )));
    }
    Ok(())
}

/// The ceiling of the paid project against the sizing of `[graduate]` this deploy writes
/// (minimum at the service level, maximum, CPU, memory), before anything is built:
/// * a person's deploy reads the kill-switch state (ceiling, fixed costs, `on_ceiling`) and the
///   prices object, and refuses when the ceiling plan breaks ([`audit::check_ceiling`]), or when
///   either is missing or unreadable (fail closed). With `on_ceiling = "alert"` nothing is
///   refused, a month above the ceiling is a warning; so is a ceiling the kill switch recorded as
///   reached this month;
/// * CI cannot read either: it deploys only the sizing the live service already runs (a
///   person's deploy or `zcd graduate` checked it), and refuses a changed one.
async fn paid_ceiling(
    ports: DeployPorts<'_>,
    target: &Target,
    manifest: &Manifest,
    graduate: &Graduate,
    existing: Option<&Service>,
    now: SystemTime,
) -> Result<Vec<String>, DeployError> {
    let refuse = |detail: String| DeployError::Ceiling {
        app: manifest.name.clone(),
        project: target.project.clone(),
        detail,
    };
    let memory_mib = graduate
        .memory_mib()
        .ok_or_else(|| refuse(format!("memory `{}` is not a memory size", graduate.memory)))?;
    let sizing = audit::PaidSizing {
        min_instances: graduate.min_instances,
        max_instances: graduate.max_instances,
        cpu: u32::from(graduate.cpu),
        memory_mib,
    };
    if target.caller == Caller::Ci {
        let Some(service) = existing else {
            return Ok(Vec::new());
        };
        let template = ports
            .run
            .template_summary(&service.name)
            .await
            .map_err(port(format!(
                "read the template of {}",
                service.name.service
            )))?;
        let live = template
            .as_ref()
            .and_then(|template| audit::paid_sizing_of(service, template));
        if live == Some(sizing) {
            return Ok(Vec::new());
        }
        return Err(refuse(
            "[graduate] asks for another size than the service runs (minimum, maximum, CPU or \
             memory), and CI cannot read the prices and the ceiling to check it; deploy once \
             with `zcd deploy` from a terminal, which checks it, then CI deploys it again"
                .to_owned(),
        ));
    }
    let state_at = crate::ks_state::state_object(target.number);
    let state = match ports.objects.read(&state_at).await {
        Ok(Some(stored)) => crate::ks_state::KsState::parse(&stored.bytes)
            .map_err(|err| refuse(format!("the kill-switch state does not parse ({err})")))?,
        Ok(None) => return Err(refuse("the kill-switch state is missing".to_owned())),
        Err(source) => {
            return Err(DeployError::Port {
                what: "read the kill-switch state for the ceiling".to_owned(),
                source,
            });
        }
    };
    let Some(settings) = state.graduate.as_ref() else {
        return Err(refuse(
            "its kill-switch state has no ceiling (no graduate settings); run `zcd graduate \
             --stage create`"
                .to_owned(),
        ));
    };
    let prices_at = prices_object(target.number);
    let prices = match ports.objects.read(&prices_at).await {
        Ok(Some(stored)) => GraduatePrices::parse(&stored.bytes).map_err(|err| {
            refuse(format!(
                "its prices object gs://{}/{} does not parse ({err}); run `zcd graduate --stage \
                 create`",
                prices_at.bucket, prices_at.object
            ))
        })?,
        Ok(None) => {
            return Err(refuse(format!(
                "its prices object gs://{}/{} is missing; run `zcd graduate --stage create`",
                prices_at.bucket, prices_at.object
            )));
        }
        Err(source) => {
            return Err(DeployError::Port {
                what: "read the prices object for the ceiling".to_owned(),
                source,
            });
        }
    };
    let mut notes = Vec::new();
    match audit::check_ceiling(settings, &prices, sizing, graduate.cloud_run_cap) {
        audit::CeilingCheck::Fits => {}
        audit::CeilingCheck::AlertOver(summary) => notes.push(format!(
            "warning: {summary}; on_ceiling = \"alert\" stops nothing"
        )),
        audit::CeilingCheck::Breaks(why) => {
            return Err(refuse(format!(
                "the sizing in [graduate] does not fit the ceiling: {why}; lower min_instances, \
                 max_instances, cpu or memory, or raise the ceiling with `zcd graduate --stage \
                 create`"
            )));
        }
    }
    notes.extend(audit::ceiling_alert_note(&state, now));
    Ok(notes)
}

/// A person's deploy to an app's paid project: a warning while Google enforces the project's
/// spend cap (every Cloud Run service answers 503 until the next month or until the cap is
/// lifted). Not a refusal; a cap that cannot be read is a note, not a stop.
async fn spend_cap_warning(ports: DeployPorts<'_>, project: &ProjectId) -> Option<String> {
    let skipped = |reason: String| {
        Some(format!(
            "could not read Google's spend cap of project {project} ({reason}); this deploy did \
             not check whether it is enforced (`zcd audit` does)"
        ))
    };
    let account = match ports.billing.billing_info(project).await {
        Ok(info) => info.account?,
        Err(err) => return skipped(err.to_string()),
    };
    let budgets = match ports.budgets.list_budgets(&account).await {
        Ok(budgets) => budgets,
        Err(err) => return skipped(err.to_string()),
    };
    let wanted = spend_cap_display_name(project);
    // No spend-cap budget: `on_ceiling = "alert"` sets none.
    let budget = budgets
        .into_iter()
        .find(|budget| budget.display_name == wanted)?;
    match ports.budgets.spend_cap(&budget.name).await {
        Ok(Some(cap)) if cap.output == SpendCapOutput::Enforced => Some(format!(
            "warning: Google enforces the spend cap of project {project}: every Cloud Run \
             service there answers 503, the new revision too, until the next billing month or \
             `zcd revive --lift-spend-cap`"
        )),
        Ok(_) => None,
        Err(err) => skipped(err.to_string()),
    }
}

/// The CI log line on app secrets: CI cannot read Secret Manager, so it keeps the versions the
/// live service uses; a value stored since then waits for a deploy from a terminal.
fn ci_secrets_note(env: &[EnvVar]) -> String {
    let kept: Vec<String> = env
        .iter()
        .filter_map(|var| match &var.value {
            EnvValue::Secret { secret, version } => {
                Some(format!("{} version {version}", secret.secret))
            }
            _ => None,
        })
        .collect();
    format!(
        "app secrets: CI cannot read Secret Manager, so this deploy keeps what the live service \
         uses ({}). A value stored with `zcd secret set` after the last deploy from a terminal \
         goes live only with the next `zcd deploy` from a terminal",
        kept.join(", ")
    )
}

/// What an older zcd left on the existing preview `service` (see [`PreviewMove`]); `None` when it
/// runs as `zcd-run-preview` and not from `zcd-apps`.
async fn preview_move(
    ports: DeployPorts<'_>,
    target: &Target,
    service: &Service,
) -> Result<Option<PreviewMove>, DeployError> {
    let account = ports
        .run
        .template_summary(&target.service)
        .await
        .map_err(port(format!(
            "read the template of service {}",
            target.service.service
        )))?
        .and_then(|template| template.service_account);
    let legacy_image = service
        .image
        .as_deref()
        .and_then(parse_ar_image)
        .is_some_and(|image| {
            image.repository == APP_REPOSITORY && image.project == target.project.as_str()
        });
    let found = PreviewMove {
        account,
        legacy_image,
    };
    Ok((found.legacy_image || found.needs_secret(&target.project)).then_some(found))
}

/// Why `isolated` in zcd.toml does not fit a project labelled `zcd-host=<host>` and
/// `zcd-app=<owner>`; `None` when it does. An isolated app deploys only into its own project
/// (`zcd-host=isolated`, `zcd-app=<name>`), a shared app only into the shared host.
pub(crate) fn isolation_mismatch(
    isolated: bool,
    name: &str,
    host: Option<&str>,
    owner: Option<&str>,
) -> Option<String> {
    match (isolated, host) {
        (false, Some(HOST_SHARED)) => None,
        (true, Some(HOST_ISOLATED)) if owner == Some(name) => None,
        (true, Some(HOST_SHARED)) => Some(format!(
            "zcd.toml says isolated = true, but the project is the shared host \
             ({LABEL_HOST}={HOST_SHARED}); an isolated app runs in a project of its own: run \
             `zcd init --isolated {name}` and set `project` in zcd.toml to the project it prints"
        )),
        (false, Some(HOST_ISOLATED)) if owner == Some(name) => Some(format!(
            "the project is {name}'s own project ({LABEL_HOST}={HOST_ISOLATED}, \
             {LABEL_APP}={name}), but zcd.toml says isolated = false; set isolated = true"
        )),
        (_, Some(HOST_ISOLATED)) => Some(format!(
            "the project is the own project of {} ({LABEL_HOST}={HOST_ISOLATED}); deploy {name} \
             into the shared host or into a project of its own (`zcd init --isolated {name}`)",
            owner.map_or_else(
                || format!("an app without a {LABEL_APP} label"),
                |owner| format!("app {owner}")
            )
        )),
        (_, host) => Some(format!(
            "{LABEL_HOST}={} is neither {HOST_SHARED} nor {HOST_ISOLATED}",
            host.unwrap_or("<missing>")
        )),
    }
}

/// `true` if `allUsers` holds `roles/run.invoker` on the service: only a person's first deploy
/// grants it.
async fn is_public(ports: DeployPorts<'_>, name: &ServiceName) -> Result<bool, DeployError> {
    Ok(ports
        .run
        .iam_members(name, ROLE_RUN_INVOKER)
        .await
        .map_err(port(format!(
            "read who may invoke service {}",
            name.service
        )))?
        .iter()
        .any(|member| member.0 == PUBLIC_INVOKER))
}

/// When a container check runs: what the deploy did before it refused.
#[derive(Debug, Clone, Copy)]
enum ContainerCheck {
    BeforeBuild,
    /// A re-read at this stage of the deploy ([`still_open`]).
    Stage(&'static str),
}

impl ContainerCheck {
    fn outcome(self) -> String {
        match self {
            Self::BeforeBuild => "Nothing was built or changed".to_owned(),
            Self::Stage(stage) => format!(
                "Found {stage}; the deploy stopped there, so the new revision serves no \
                 public traffic"
            ),
        }
    }
}

/// Refuses a service that a deploy must not touch: the app moved to a paid project
/// (`zcd-graduated-to`, exit 22), it is in maintenance mode (`zcd-maintenance=on` or the filter
/// container, exit 23), or its live revision runs containers zcd does not know.
fn check_live_service(service: &Service, when: ContainerCheck) -> Result<(), DeployError> {
    if let Some(to_project) = service.labels.get(LABEL_GRADUATED_TO) {
        return Err(DeployError::Graduated {
            service: service.name.service.clone(),
            to_project: to_project.clone(),
            outcome: when.outcome(),
        });
    }
    let label = service.labels.get(LABEL_MAINTENANCE).map(String::as_str) == Some(MAINTENANCE_ON);
    let filter = !service.sidecars.is_empty();
    if label || filter {
        let why = match (label, filter) {
            (true, true) => format!(
                "label {LABEL_MAINTENANCE}={MAINTENANCE_ON}, and its revision runs zcd's \
                 maintenance filter {FILTER_CONTAINER} in front of the app"
            ),
            (true, false) => format!("label {LABEL_MAINTENANCE}={MAINTENANCE_ON}"),
            _ => format!(
                "its revision runs zcd's maintenance filter {FILTER_CONTAINER} in front of the app"
            ),
        };
        return Err(DeployError::InMaintenance {
            service: service.name.service.clone(),
            why,
            outcome: when.outcome(),
        });
    }
    if !service.unexpected_containers.is_empty() {
        return Err(DeployError::UnexpectedContainers {
            service: service.name.service.clone(),
            containers: service.unexpected_containers.clone(),
            outcome: when.outcome(),
        });
    }
    Ok(())
}

/// Re-reads the service ingress, the `zcd-ks-level` mirror and, for a person, the state object.
/// Returns the re-read service.
async fn still_open(
    ports: DeployPorts<'_>,
    target: &Target,
    stage: &'static str,
) -> Result<Service, DeployError> {
    let service = ports
        .run
        .get_service(&target.service)
        .await
        .map_err(port("re-read the service"))?
        .ok_or_else(|| vanished("re-read the service", target.service.service.clone()))?;
    if service.ingress == Ingress::Internal {
        return Err(DeployError::Closed {
            service: target.service.service.clone(),
            stage,
        });
    }
    check_live_service(&service, ContainerCheck::Stage(stage))?;
    let label = check_level_label(target.mirror(ports), &target.project).await;
    if label != Verdict::Clear {
        return Err(DeployError::Stopped {
            stage,
            verdict: label,
        });
    }
    if target.caller == Caller::Human {
        let state = check_state(ports.objects, target.number).await;
        if state != Verdict::Clear {
            return Err(DeployError::Stopped {
                stage,
                verdict: state,
            });
        }
    }
    Ok(service)
}

// ---------------------------------------------------------------------------------------------
// Build, measure, check
// ---------------------------------------------------------------------------------------------

/// What one deploy runs.
struct Job<'a> {
    target: Target,
    manifest: &'a Manifest,
    trigger: Trigger,
    commit: Option<&'a str>,
    no_cache: bool,
    now: SystemTime,
    /// `[preview]` of the manifest when the target is the preview service.
    preview: Option<PreviewSpec>,
    /// Draw a new preview password even if one exists (`--rotate-password`).
    rotate_password: bool,
    /// The app secrets of the revision, pinned (production only).
    secret_env: Vec<EnvVar>,
}

impl<'a> Job<'a> {
    fn new(
        target: Target,
        manifest: &'a Manifest,
        settings: JobSettings<'a>,
        secret_env: Vec<EnvVar>,
    ) -> Result<Self, DeployError> {
        let preview = match target.variant {
            Variant::Production => None,
            Variant::Preview => Some(
                PreviewSpec::from_manifest(manifest, &target.project, &target.service.region)?
                    .ok_or(DeployError::NoPreview)?,
            ),
        };
        Ok(Self {
            target,
            manifest,
            trigger: settings.trigger,
            commit: settings.commit,
            no_cache: settings.no_cache,
            now: settings.now,
            preview,
            rotate_password: settings.rotate_password,
            secret_env,
        })
    }

    /// The service and its Artifact Registry package.
    fn service(&self) -> &str {
        &self.target.service.service
    }
}

/// The request values a [`Job`] carries.
struct JobSettings<'a> {
    trigger: Trigger,
    commit: Option<&'a str>,
    no_cache: bool,
    now: SystemTime,
    rotate_password: bool,
}

/// The pushed and measured image.
struct Built {
    digest: String,
    revision: String,
    template: RevisionTemplate,
}

/// Steps 2 and 3: build and push, local smoke run, size; the candidate template. A preview gets
/// its overlay on top: the app image (tag `<suffix>-app`) is smoke tested, the overlay (tag
/// `<suffix>`) is what the revision runs.
async fn build_and_measure(ports: DeployPorts<'_>, job: &Job<'_>) -> Result<Built, DeployError> {
    let manifest = job.manifest;
    let package = job.service().to_owned();
    let suffix = deploy_suffix(job.now);
    let image = DockerImageRef {
        repository: job.target.repository.clone(),
        package: package.clone(),
        tag: if job.preview.is_some() {
            format!("{suffix}-app")
        } else {
            suffix.clone()
        },
    };
    let no_cache = job.no_cache || job.trigger == Trigger::Schedule;
    let root = PathBuf::from(ports.repo.id());
    let build = match &job.preview {
        Some(preview) => app_build_with_args(
            manifest,
            &preview.build_args,
            &root,
            image.clone(),
            no_cache,
            job.now,
        ),
        None => app_build(manifest, &root, image.clone(), no_cache, job.now),
    };
    ports
        .builder
        .preflight(&image)
        .await
        .map_err(port(format!("prepare to push {image}")))?;
    let started = Instant::now();
    let app_digest = ports
        .builder
        .build_app(&build)
        .await
        .map_err(port(format!("build and push {image}")))?;
    let mut build_time = started.elapsed();

    let spec = LocalSmokeSpec {
        image: image.to_string(),
        port: manifest.port(),
        path: smoke_path(manifest),
        env: BTreeMap::new(),
        timeout: LOCAL_SMOKE_TIMEOUT,
    };
    let measured = match ports.smoke.smoke(&spec).await {
        Ok(measured) => measured,
        Err(err) => {
            drop_image(ports, job, &app_digest).await;
            return Err(DeployError::SmokeFailed {
                stage: "the local smoke run",
                detail: err.to_string(),
            });
        }
    };
    let digest = match &job.preview {
        None => app_digest,
        Some(preview) => {
            let base = digest_image(&job.target.repository, &package, &app_digest);
            let overlay = DockerImageRef {
                repository: job.target.repository.clone(),
                package: package.clone(),
                tag: suffix.clone(),
            };
            let started = Instant::now();
            let built = match preview.overlay_context(&base) {
                Ok(context) => ports
                    .images
                    .build_and_push(&context, &overlay)
                    .await
                    .map_err(port(format!(
                        "build and push the preview overlay {overlay}"
                    ))),
                Err(err) => Err(DeployError::Preview(err)),
            };
            match built {
                Ok(digest) => {
                    build_time += started.elapsed();
                    // The app image was only the overlay's base: the revision runs the overlay,
                    // whose manifest references the same layers (a registry keeps layers another
                    // manifest still uses; checked live). Dropping it now keeps the
                    // package at the overlays only (keep 2, the audit's `images` rule).
                    drop_image(ports, job, &app_digest).await;
                    digest
                }
                Err(err) => {
                    drop_image(ports, job, &app_digest).await;
                    return Err(err);
                }
            }
        }
    };
    let size = ports
        .ar
        .list_images(&job.target.repository)
        .await
        .map_err(port("read the pushed image's size"))?
        .into_iter()
        .find(|known| known.package == package && known.digest == digest)
        .map(|known| known.size_bytes)
        .ok_or_else(|| {
            vanished(
                "read the pushed image's size",
                format!("{package}@{digest}"),
            )
        })?;
    let metrics = Metrics {
        image_bytes: size,
        build: build_time,
        cold_start: measured.cold_start,
        peak_memory_bytes: measured.peak_memory_bytes,
    };
    let revision = format!("{package}-{suffix}");
    let pinned = digest_image(&job.target.repository, &package, &digest);
    let account = service_account(&job.target.project, manifest, job.target.variant);
    let labels = revision_labels(&metrics, job.trigger, job.commit);
    let sizing = Sizing::of(&job.target, manifest);
    let template = match &job.preview {
        Some(preview) => RevisionTemplate {
            revision: Some(revision.clone()),
            labels,
            ..preview.template(manifest, &pinned, &account)
        },
        None => RevisionTemplate {
            revision: Some(revision.clone()),
            image: pinned,
            port: manifest.port(),
            memory: sizing.memory,
            cpu: sizing.cpu,
            min_instances: sizing.min,
            max_instances: sizing.max,
            concurrency: None,
            request_timeout: None,
            service_account: account,
            env: database_env(manifest, &job.target.project)
                .into_iter()
                .chain(firestore_env(manifest, &job.target.project))
                .chain(job.secret_env.iter().cloned())
                .collect(),
            labels,
            vpc_egress: postgres_vpc_egress(manifest),
            // A paid app on Cloud SQL reaches its instance through the connector.
            cloudsql_instances: job
                .target
                .paid_sizing(manifest)
                .filter(|_| manifest.graduate_database() == Some(GraduateDatabase::CloudSql))
                .map(|_| {
                    vec![crate::reconcile::graduate::data::sql_connection(
                        &job.target.project,
                        &job.target.service.region,
                        &manifest.name,
                    )]
                })
                .unwrap_or_default(),
            sidecars: Vec::new(),
        },
    };
    Ok(Built {
        digest,
        revision,
        template,
    })
}

/// The size of the production revision: `[run]`, or `[graduate]` in the app's paid project,
/// whose template keeps no instance (the minimum is kept at the service level).
struct Sizing {
    memory: String,
    cpu: u8,
    min: u32,
    max: u32,
}

impl Sizing {
    fn of(target: &Target, manifest: &Manifest) -> Self {
        match target.paid_sizing(manifest) {
            Some(graduate) => Self {
                memory: graduate.memory.clone(),
                cpu: graduate.cpu,
                min: 0,
                max: graduate.max_instances,
            },
            None => Self {
                memory: manifest.run.memory.clone(),
                cpu: manifest.run.cpu,
                min: manifest.run.min_instances,
                max: manifest.run.max_instances,
            },
        }
    }
}

/// A broken or unusable image never gets a revision; its pushed version is dropped right away
/// so it cannot push a good one out of the keep-2 cleanup policy. Best effort.
async fn drop_image(ports: DeployPorts<'_>, job: &Job<'_>, digest: &str) {
    let _ = ports
        .ar
        .delete_image(&job.target.repository, job.service(), digest)
        .await;
}

/// A preview password zcd just drew, stored as the newest version of the preview secret.
struct FreshPassword {
    password: SecretValue,
    secret: SecretName,
    version: SecretVersionName,
}

/// The preview password step: a new password when the preview has none, when
/// `--rotate-password` asks, or when the service is being created (the person must learn it).
/// Only a person's run touches Secret Manager; CI has no access. The secret and its reader
/// come first and the new version last, so a failure here stores no password; older versions
/// stay until [`finish_password`].
async fn ensure_password(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    creating: bool,
    notes: &mut Vec<String>,
) -> Result<Option<FreshPassword>, DeployError> {
    let Some(preview) = &job.preview else {
        return Ok(None);
    };
    if job.target.caller == Caller::Ci {
        if job.rotate_password {
            notes.push(
                "CI has no Secret Manager access: the preview password was not rotated".into(),
            );
        }
        return Ok(None);
    }
    let runtime = runtime_sa(&job.target.project, Variant::Preview).member();
    let wanted = creating || job.rotate_password || !has_password(ports.secrets, preview).await?;
    if !wanted {
        // A preview an older zcd deployed as `zcd-run`: its new revision starts as
        // `zcd-run-preview`, which must read the password first.
        if job.target.moving.is_some() {
            ports
                .secrets
                .grant_accessor(&preview.secret, &runtime)
                .await
                .map_err(port(format!(
                    "let {SA_RUN_PREVIEW} read secret {}",
                    preview.secret.secret
                )))?;
            notes.push(format!(
                "secret {}: {SA_RUN_PREVIEW} may read it now",
                preview.secret.secret
            ));
        }
        return Ok(None);
    }
    let (password, htpasswd) = draw_password(ports.passwords)?;
    let created = prepare_secret(ports.secrets, preview, &runtime).await?;
    let version = add_htpasswd(ports.secrets, preview, &htpasswd).await?;
    notes.push(format!(
        "new preview password in secret {} (version {}){}",
        preview.secret.secret,
        version.version,
        if created { ", secret created" } else { "" }
    ));
    Ok(Some(FreshPassword {
        password,
        secret: preview.secret.clone(),
        version,
    }))
}

/// After a deploy that drew a password: on success the older versions are destroyed (the new
/// revision serves) and the password goes into the report; on failure the error carries it, since
/// the preview asks for it from now on.
async fn finish_password(
    ports: DeployPorts<'_>,
    fresh: Option<FreshPassword>,
    result: Result<DeployReport, DeployError>,
) -> Result<DeployReport, DeployError> {
    let Some(fresh) = fresh else {
        return result;
    };
    let mut report = match result {
        Ok(report) => report,
        Err(source) => {
            return Err(DeployError::PasswordDrawn {
                source: Box::new(source),
                password: fresh.password,
                secret: fresh.secret.secret,
                version: fresh.version.version,
            });
        }
    };
    match destroy_older_versions(ports.secrets, &fresh.secret, &fresh.version).await {
        Ok(destroyed) if destroyed.is_empty() => {}
        Ok(destroyed) => report.notes.push(format!(
            "secret {}: {} older version(s) destroyed after the new revision took over",
            fresh.secret.secret,
            destroyed.len()
        )),
        Err(err) => report.notes.push(format!(
            "could not destroy the older versions of secret {} ({err}): the old password keeps \
             working on new instances until they are destroyed (`gcloud secrets versions destroy`)",
            fresh.secret.secret
        )),
    }
    report.password = Some(fresh.password);
    Ok(report)
}

/// Waits until `name` is ready; a failed revision never gets traffic.
async fn wait_ready(ports: DeployPorts<'_>, name: &RevisionName) -> Result<(), DeployError> {
    for attempt in 1..=READY_ATTEMPTS {
        let revision = ports
            .run
            .get_revision(name)
            .await
            .map_err(port(format!("read revision {}", name.revision)))?;
        match revision {
            Some(Revision {
                readiness: RevisionReadiness::Ready,
                ..
            }) => return Ok(()),
            Some(Revision {
                readiness: RevisionReadiness::Failed { message },
                ..
            }) => {
                return Err(DeployError::SmokeFailed {
                    stage: "the new revision",
                    detail: format!("{} is not ready: {message}", name.revision),
                });
            }
            _ => {}
        }
        if attempt < READY_ATTEMPTS {
            ports
                .pause
                .pause(
                    READY_PAUSE,
                    &format!("waiting for revision {} to become ready", name.revision),
                )
                .await;
        }
    }
    Err(DeployError::SmokeFailed {
        stage: "the new revision",
        detail: format!(
            "{} did not become ready in {} s",
            name.revision,
            READY_PAUSE.as_secs() * u64::from(READY_ATTEMPTS - 1)
        ),
    })
}

/// What a smoke GET must answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// 2xx.
    Ok,
    /// 401: the preview overlay asks for its password.
    Unauthorized,
}

/// GETs `url` until it answers what `want` says; 5xx, 429 and transport errors are retried.
async fn smoke_get(
    ports: DeployPorts<'_>,
    url: &str,
    stage: &'static str,
    want: Want,
    basic_auth: Option<(String, SecretValue)>,
) -> Result<(), DeployError> {
    let request = HttpProbeRequest {
        url: url.to_owned(),
        basic_auth,
    };
    let mut last = String::new();
    for attempt in 1..=PROBE_ATTEMPTS {
        match ports.probe.get(&request).await {
            Ok(response) if want == Want::Ok && (200..300).contains(&response.status) => {
                return Ok(());
            }
            Ok(response) if want == Want::Unauthorized && response.status == 401 => return Ok(()),
            Ok(response) if want == Want::Unauthorized && (200..300).contains(&response.status) => {
                return Err(DeployError::SmokeFailed {
                    stage,
                    detail: format!(
                        "{url} answered HTTP {} without a password: the preview overlay is not \
                         in front of the app",
                        response.status
                    ),
                });
            }
            Ok(response) if matches!(response.status, 401 | 403) => {
                return Err(DeployError::SmokeFailed {
                    stage,
                    detail: format!(
                        "{url} answered HTTP {}: the service is not public ({PUBLIC_INVOKER} \
                         {ROLE_RUN_INVOKER} is granted only when zcd creates the service){}",
                        response.status,
                        if request.basic_auth.is_some() {
                            ", or the preview password was not accepted"
                        } else {
                            ""
                        }
                    ),
                });
            }
            Ok(response) if response.status >= 500 || response.status == 429 => {
                last = format!("{url} answered HTTP {}", response.status);
            }
            Ok(response) => {
                return Err(DeployError::SmokeFailed {
                    stage,
                    detail: format!("{url} answered HTTP {}", response.status),
                });
            }
            Err(err) => last = err.to_string(),
        }
        if attempt < PROBE_ATTEMPTS {
            ports
                .pause
                .pause(PROBE_PAUSE, &format!("waiting for {url} to answer"))
                .await;
        }
    }
    Err(DeployError::SmokeFailed {
        stage,
        detail: last,
    })
}

/// The smoke test of a URL: 200 for the app; for a preview 401 without the password and, when
/// zcd just drew it, 200 with it.
async fn smoke_url(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    url: &str,
    stage: &'static str,
    password: Option<&SecretValue>,
) -> Result<(), DeployError> {
    if job.preview.is_none() {
        return smoke_get(ports, url, stage, Want::Ok, None).await;
    }
    smoke_get(ports, url, stage, Want::Unauthorized, None).await?;
    match password {
        Some(password) => {
            smoke_get(
                ports,
                url,
                stage,
                Want::Ok,
                Some((PREVIEW_USER.to_owned(), password.clone())),
            )
            .await
        }
        None => Ok(()),
    }
}

/// Step 9: error findings stop the deploy; warnings come back as notes.
async fn embedded_audit(
    ports: DeployPorts<'_>,
    target: &Target,
) -> Result<Vec<String>, DeployError> {
    let findings = ports
        .audit
        .audit(
            &target.project,
            &target.service.service,
            target.caller == Caller::Ci,
        )
        .await
        .map_err(port("run the embedded audit"))?;
    let errors: Vec<String> = findings
        .iter()
        .filter(|finding| finding.severity == AuditSeverity::Error)
        .map(ToString::to_string)
        .collect();
    if !errors.is_empty() {
        return Err(DeployError::Audit { errors });
    }
    Ok(findings
        .iter()
        .map(|finding| format!("audit warning: {finding}"))
        .collect())
}

/// Read-modify-write of the service labels: adds `zcd-project`, keeps every other label as
/// read.
async fn merge_project_label(
    ports: DeployPorts<'_>,
    service: &Service,
    app: &str,
) -> Result<(), DeployError> {
    if owned_by(service, app) {
        return Ok(());
    }
    let mut labels = service.labels.clone();
    labels.insert(LABEL_PROJECT.to_owned(), app.to_owned());
    ports
        .run
        .set_labels(&service.name, &labels)
        .await
        .map_err(port(format!("label service {app}")))?;
    Ok(())
}

/// The serving part of a traffic split, pinned by revision name (`LATEST` would move traffic to
/// the candidate the moment it is ready). Tags are dropped: zcd owns the service.
fn pinned_traffic(service: &Service) -> Result<Vec<TrafficTarget>, DeployError> {
    let mut serving: Vec<TrafficTarget> = Vec::new();
    for status in &service.traffic {
        if status.target.percent == 0 {
            continue;
        }
        let name = match &status.target.revision {
            TrafficRevision::Named(name) => name.clone(),
            TrafficRevision::Latest => service.latest_ready_revision.clone().ok_or_else(|| {
                DeployError::Invalid(format!(
                    "service {} sends traffic to its latest revision but reports none ready",
                    service.name.service
                ))
            })?,
        };
        let entry = share(name, status.target.percent);
        match serving
            .iter_mut()
            .find(|known| known.revision == entry.revision)
        {
            Some(known) => known.percent = known.percent.saturating_add(entry.percent),
            None => serving.push(entry),
        }
    }
    if serving.is_empty() {
        let latest = service.latest_ready_revision.clone().ok_or_else(|| {
            DeployError::Invalid(format!(
                "service {} has no serving revision to keep traffic on",
                service.name.service
            ))
        })?;
        serving.push(share(latest, 100));
    }
    Ok(serving)
}

/// Step 8: keeps the new image and the images of `previous` revisions.
async fn prune(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    digest: &str,
    previous: &[String],
    notes: &mut Vec<String>,
) -> Vec<String> {
    let mut images = Vec::new();
    for revision in previous {
        let name = RevisionName {
            service: job.target.service.clone(),
            revision: revision.clone(),
        };
        if let Ok(Some(Revision {
            image: Some(image), ..
        })) = ports.run.get_revision(&name).await
        {
            images.push(image);
        }
    }
    match prune_images(
        ports.ar,
        &job.target.repository,
        job.service(),
        digest,
        &images,
    )
    .await
    {
        Ok(report) => {
            notes.extend(
                report
                    .failed
                    .iter()
                    .map(|failure| format!("could not delete an old image: {failure}")),
            );
            report.deleted
        }
        Err(err) => {
            notes.push(format!("could not prune old images: {err}"));
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Update and create
// ---------------------------------------------------------------------------------------------

/// Steps 2–11 for an existing service.
async fn update(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    existing: &Service,
    mut notes: Vec<String>,
) -> Result<DeployReport, DeployError> {
    let target = &job.target;
    let serving = pinned_traffic(existing)?;
    let built = build_and_measure(ports, job).await?;
    let fresh = ensure_password(ports, job, false, &mut notes).await?;

    let mut traffic = serving.clone();
    traffic.push(TrafficTarget {
        revision: TrafficRevision::Named(built.revision.clone()),
        percent: 0,
        tag: Some(CANDIDATE_TAG.to_owned()),
    });
    let result = match ports
        .run
        .update_template(
            &target.service,
            &built.template,
            &traffic,
            target.scaling(job.manifest),
        )
        .await
    {
        Err(source) => Err(DeployError::Port {
            what: format!(
                "create the candidate revision {} (traffic stays where it was)",
                built.revision
            ),
            source,
        }),
        Ok(_) => {
            let password = fresh.as_ref().map(|fresh| &fresh.password);
            match candidate(ports, job, &serving, &built, password, notes).await {
                Ok(report) => Ok(finish_move(ports, job, report).await),
                Err(err) => Err(restore_traffic(ports, target, &serving, err).await),
            }
        }
    };
    let result = finish_secrets(ports, job, result).await;
    finish_password(ports, fresh, result).await
}

/// After a person's deploy moved a preview to `zcd-run-preview` (the new revision serves):
/// `zcd-run` loses read access to the password secret, and the preview's package in `zcd-apps`
/// is deleted unless another service still runs one of its images. Best effort: what fails
/// becomes a note with the command that finishes it.
async fn finish_move(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    mut report: DeployReport,
) -> DeployReport {
    let (Some(_), Caller::Human, Some(preview)) =
        (&job.target.moving, job.target.caller, &job.preview)
    else {
        return report;
    };
    let project = &job.target.project;
    let old = runtime_sa(project, Variant::Production);
    match revoke_accessor(ports.secrets, preview, &old.member()).await {
        Ok(true) => report.notes.push(format!(
            "secret {}: {SA_RUN} may no longer read it",
            preview.secret.secret
        )),
        Ok(false) => {}
        Err(err) => report.notes.push(format!(
            "could not remove {SA_RUN}'s read access to secret {} ({err}): run `gcloud secrets \
             remove-iam-policy-binding {} --project {project} --member {} --role \
             {ROLE_SECRET_ACCESSOR}`",
            preview.secret.secret,
            preview.secret.secret,
            old.member().0
        )),
    }
    let legacy = app_repository(project, &job.target.repository.location);
    let package = job.service();
    let delete = format!(
        "gcloud artifacts packages delete {package} --repository {APP_REPOSITORY} --location {} \
         --project {project}",
        legacy.location
    );
    let users = match ports.run.list_services(project).await {
        Ok(services) => services
            .into_iter()
            .filter(|service| service.name != job.target.service)
            .filter(|service| {
                service
                    .image
                    .as_deref()
                    .and_then(parse_ar_image)
                    .is_some_and(|image| {
                        image.project == project.as_str()
                            && image.location == legacy.location
                            && image.repository == APP_REPOSITORY
                            && image.package == package
                    })
            })
            .map(|service| service.name.service)
            .collect::<Vec<_>>(),
        Err(err) => {
            report.notes.push(format!(
                "could not check which services run the preview's old images in \
                 {APP_REPOSITORY} ({err}); they stay: `{delete}` deletes them"
            ));
            return report;
        }
    };
    if !users.is_empty() {
        report.notes.push(format!(
            "the preview's old package {package} in {APP_REPOSITORY} stays: service(s) {} run an \
             image of it",
            users.join(", ")
        ));
        return report;
    }
    match ports.ar.delete_package(&legacy, package).await {
        Ok(()) => report.notes.push(format!(
            "deleted the preview's old package {package} in {APP_REPOSITORY}"
        )),
        Err(PortError::NotFound { .. }) => {}
        Err(err) => report.notes.push(format!(
            "could not delete the preview's old package {package} in {APP_REPOSITORY} ({err}): \
             `{delete}` deletes it"
        )),
    }
    report
}

/// Steps 5–11, once the candidate revision exists with 0 % of the traffic.
async fn candidate(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    serving: &[TrafficTarget],
    built: &Built,
    password: Option<&SecretValue>,
    mut notes: Vec<String>,
) -> Result<DeployReport, DeployError> {
    let target = &job.target;
    let current = still_open(ports, target, "after the candidate revision was created").await?;
    merge_project_label(ports, &current, &job.manifest.name).await?;
    wait_ready(
        ports,
        &RevisionName {
            service: target.service.clone(),
            revision: built.revision.clone(),
        },
    )
    .await?;
    if private(&current) {
        notes.push(private_note(job.service()));
    } else {
        let tag_url = current
            .traffic
            .iter()
            .find(|status| status.target.tag.as_deref() == Some(CANDIDATE_TAG))
            .and_then(|status| status.uri.clone())
            .ok_or_else(|| DeployError::SmokeFailed {
                stage: "the tag URL smoke test",
                detail: format!("Cloud Run reported no URL for the {CANDIDATE_TAG} tag"),
            })?;
        smoke_url(
            ports,
            job,
            &join_url(&tag_url, &smoke_path(job.manifest)),
            "the tag URL smoke test",
            password,
        )
        .await?;
    }
    let previous: Vec<String> = serving
        .iter()
        .filter_map(|entry| match &entry.revision {
            TrafficRevision::Named(name) => Some(name.clone()),
            TrafficRevision::Latest => None,
        })
        .collect();
    let pruned = prune(ports, job, &built.digest, &previous, &mut notes).await;
    notes.extend(embedded_audit(ports, target).await?);
    still_open(ports, target, "before the traffic switch").await?;
    let switched = ports
        .run
        .set_traffic(&target.service, &[share(built.revision.clone(), 100)])
        .await
        .map_err(port(format!("move traffic to {}", built.revision)))?;
    Ok(DeployReport {
        service: target.service.clone(),
        revision: built.revision.clone(),
        image: built.template.image.clone(),
        url: switched.uri.or(current.uri),
        created: false,
        labels: built.template.labels.clone(),
        notes,
        pruned,
        route: job.manifest.route.clone(),
        preview: job.preview.is_some(),
        password: None,
    })
}

/// After a failure past the candidate PATCH: the traffic goes back to the revisions that served
/// before and the `zcd-cand` tag is dropped (its URL is public and billed). A traffic-only
/// PATCH, never ingress. Best effort: a failed restore is added to the error.
async fn restore_traffic(
    ports: DeployPorts<'_>,
    target: &Target,
    serving: &[TrafficTarget],
    err: DeployError,
) -> DeployError {
    match ports.run.set_traffic(&target.service, serving).await {
        Ok(_) => err,
        Err(restore) => DeployError::WithNote {
            source: Box::new(err),
            note: format!(
                "could not put the traffic back and drop the {CANDIDATE_TAG} tag of service {} \
                 ({restore}): the failed candidate stays reachable through its tag URL until the \
                 next deploy",
                target.service.service
            ),
        },
    }
}

/// A first deploy (plans only): audit, build, create, check, make public, smoke test. `existing` is a
/// service an earlier first deploy left without public access: it gets the new revision with all
/// of its traffic instead of being created (it serves no one).
async fn create(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    existing: Option<&Service>,
    mut notes: Vec<String>,
) -> Result<DeployReport, DeployError> {
    // The audit only reads: errors stop the first deploy before anything is built or created.
    // Its warnings come from the run after the service exists.
    embedded_audit(ports, &job.target).await?;
    let built = build_and_measure(ports, job).await?;
    // The revision resolves the secret when it starts: it must hold a line first.
    let fresh = ensure_password(ports, job, true, &mut notes).await?;
    let password = fresh.as_ref().map(|fresh| &fresh.password);
    let result = match publish(ports, job, existing, &built, password, notes).await {
        Ok(report) => Ok(finish_move(ports, job, report).await),
        Err(err) => Err(err),
    };
    let result = finish_secrets(ports, job, result).await;
    finish_password(ports, fresh, result).await
}

/// After a person's deploy whose new revision serves: every version of the attached app secrets
/// except the pinned one is destroyed (best effort, a note per secret). A failed deploy destroys
/// nothing: the revisions that still serve may pin an older version.
async fn finish_secrets(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    result: Result<DeployReport, DeployError>,
) -> Result<DeployReport, DeployError> {
    let mut report = result?;
    if job.target.caller == Caller::Human && !job.secret_env.is_empty() {
        report.notes.extend(
            destroy_superseded(
                ports.secrets,
                ports.run,
                &job.target.project,
                &job.manifest.name,
                &job.secret_env,
            )
            .await,
        );
        drop_cleaned_version_warnings(ports, job, &mut report.notes).await;
    }
    Ok(report)
}

/// The embedded audit ran before the cleanup: its warning that an attached secret has several
/// active versions is dropped once the secret, read again, keeps one (best effort: on a failed
/// read the warning stays). `zcd audit` on its own is unchanged.
async fn drop_cleaned_version_warnings(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    notes: &mut Vec<String>,
) {
    use crate::ports::{EnvValue, SecretVersionState};

    for var in &job.secret_env {
        let EnvValue::Secret { secret, .. } = &var.value else {
            continue;
        };
        let prefix = format!(
            "audit warning: {}: secret {}: ",
            crate::audit::RuleId::AppSecret,
            secret.secret
        );
        let stale = |note: &String| {
            note.strip_prefix(&prefix)
                .is_some_and(|rest| rest.contains(" active versions: "))
        };
        if !notes.iter().any(stale) {
            continue;
        }
        if let Ok(versions) = ports.secrets.list_versions(secret).await
            && versions
                .iter()
                .filter(|version| version.state != SecretVersionState::Destroyed)
                .count()
                <= 1
        {
            notes.retain(|note| !stale(note));
        }
    }
}

/// The rest of [`create`]: create (or redeploy) the service, wait for it, prune, audit, check
/// the kill switch, grant `allUsers`, smoke test the service URL.
async fn publish(
    ports: DeployPorts<'_>,
    job: &Job<'_>,
    existing: Option<&Service>,
    built: &Built,
    password: Option<&SecretValue>,
    mut notes: Vec<String>,
) -> Result<DeployReport, DeployError> {
    let target = &job.target;
    match existing {
        None => {
            let spec = NewService {
                template: built.template.clone(),
                ingress: Ingress::All,
                labels: Labels::from([(LABEL_PROJECT.to_owned(), job.manifest.name.clone())]),
            };
            ports
                .run
                .create_service(&target.service, &spec)
                .await
                .map_err(port(format!("create service {}", job.service())))?;
        }
        Some(_) => {
            ports
                .run
                .update_template(
                    &target.service,
                    &built.template,
                    &[share(built.revision.clone(), 100)],
                    target.scaling(job.manifest),
                )
                .await
                .map_err(port(format!(
                    "deploy revision {} to service {}",
                    built.revision,
                    job.service()
                )))?;
        }
    }
    still_open(ports, target, "after the service was created").await?;
    wait_ready(
        ports,
        &RevisionName {
            service: target.service.clone(),
            revision: built.revision.clone(),
        },
    )
    .await?;
    let pruned = prune(ports, job, &built.digest, &[], &mut notes).await;
    notes.extend(embedded_audit(ports, target).await?);
    let current = still_open(ports, target, "before the service was made public").await?;
    let url = current
        .uri
        .clone()
        .ok_or_else(|| DeployError::SmokeFailed {
            stage: "the service smoke test",
            detail: "Cloud Run reported no service URL".into(),
        })?;
    if private(&current) {
        notes.push(private_note(job.service()));
    } else {
        ports
            .run
            .add_iam_binding(
                &target.service,
                ROLE_RUN_INVOKER,
                &Principal(PUBLIC_INVOKER.to_owned()),
            )
            .await
            .map_err(port(format!("make service {} public", job.service())))?;
        smoke_url(
            ports,
            job,
            &join_url(&url, &smoke_path(job.manifest)),
            "the service smoke test",
            password,
        )
        .await?;
    }
    Ok(DeployReport {
        service: target.service.clone(),
        revision: built.revision.clone(),
        image: built.template.image.clone(),
        url: Some(url),
        created: true,
        labels: built.template.labels.clone(),
        notes,
        pruned,
        route: job.manifest.route.clone(),
        preview: job.preview.is_some(),
        password: None,
    })
}

// ---------------------------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------------------------

/// `zcd deploy`: updates an existing service directly, stores the plan of a first deploy, or,
/// without a Dockerfile, stores a repository change plan with the generated files.
pub async fn deploy(
    ports: DeployPorts<'_>,
    request: &DeployRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<DeployOutcome, DeployError> {
    let manifest = &request.manifest;
    let checked = check(
        ports,
        manifest,
        &request.project,
        request.caller,
        request.variant,
        request.adopt,
        now,
    )
    .await?;
    match plan_dockerize(ports.repo, manifest)? {
        Dockerize::Existing { .. } => {}
        // CI never proposes repository changes: the Dockerfile must be committed.
        Dockerize::Generate(_) if request.caller == Caller::Ci => {
            require_dockerfile(ports.repo, manifest)?;
        }
        Dockerize::Generate(generated) => {
            let protected =
                protected_paths(manifest).map_err(|err| DeployError::Invalid(err.to_string()))?;
            let stored = plan_repo_changes(
                &request.project,
                ports.repo,
                generated.proposals(),
                &protected,
                store,
                now,
            )
            .await?
            .ok_or_else(|| {
                DeployError::Invalid(
                    "the generated files exist already; run `zcd deploy` again".into(),
                )
            })?;
            return Ok(DeployOutcome::Dockerize {
                generated: Box::new(generated),
                stored,
            });
        }
    }
    let settings = JobSettings {
        trigger: request.trigger,
        commit: request.commit.as_deref(),
        no_cache: request.no_cache,
        now,
        rotate_password: request.rotate_password,
    };
    let job = Job::new(checked.target, manifest, settings, checked.secret_env)?;
    let mut notes = checked.notes;
    // A service labelled for the app without public access is an unfinished first deploy: an
    // update could never pass its smoke test, and only a person makes a service public. The new
    // service of a move (`zcd-graduate-private`) stays private on purpose: it is updated.
    let unfinished = match &checked.existing {
        Some(existing) => {
            owned_by(existing, &manifest.name)
                && !private(existing)
                && !is_public(ports, &existing.name).await?
        }
        None => false,
    };
    if let (Some(existing), false) = (&checked.existing, unfinished) {
        if request.variant == Variant::Production && manifest.preview.is_some() {
            let preview = Variant::Preview.service(&manifest.name);
            match service_state(ports, &job.target, Variant::Preview, &manifest.name).await? {
                ServiceState::Missing => notes.push(format!(
                    "zcd.toml has [preview] but service {preview} does not exist yet: `zcd deploy \
                     --preview` plans it"
                )),
                ServiceState::Unfinished => notes.push(format!(
                    "service {preview} is not public: its first deploy stopped before it \
                     finished; `zcd deploy --preview` plans the rest"
                )),
                ServiceState::Other => {}
            }
        }
        let report = update(ports, &job, existing, notes).await?;
        return Ok(DeployOutcome::Deployed(Box::new(report)));
    }
    // The production service of a paid project is created by `zcd graduate`, closed until its
    // switch stage and with its minimum instances kept; a first deploy would make it public.
    if job.target.paid_sizing(manifest).is_some() && checked.existing.is_none() {
        return Err(DeployError::Invalid(format!(
            "service {} does not exist in the app's paid project {}: `zcd graduate` creates it \
             (closed until its switch stage); run `zcd graduate --resume`",
            job.service(),
            request.project
        )));
    }
    if request.caller == Caller::Ci {
        let service = job.service().to_owned();
        return Err(if unfinished {
            DeployError::NotPublic { service }
        } else {
            DeployError::CreateInCi { service }
        });
    }
    // A first deploy of an app with [preview] creates the preview too (CI never creates it).
    let mut variants = vec![request.variant];
    let mut resume = Vec::new();
    if unfinished {
        resume.push(request.variant);
    }
    if request.variant == Variant::Production && manifest.preview.is_some() {
        match service_state(ports, &job.target, Variant::Preview, &manifest.name).await? {
            ServiceState::Missing => variants.push(Variant::Preview),
            ServiceState::Unfinished => {
                variants.push(Variant::Preview);
                resume.push(Variant::Preview);
            }
            ServiceState::Other => {}
        }
    }
    let spec = DeploySpec {
        project: request.project.clone(),
        region: job.target.service.region.clone(),
        repository_location: job.target.repository.location.clone(),
        repo: ports.repo.id(),
        manifest: manifest.clone(),
        trigger: request.trigger,
        commit: request.commit.clone(),
        no_cache: request.no_cache,
        variants,
        resume,
    };
    let observed = observe(ports, &spec).await?;
    let snapshot = StateSnapshot::of(&observed).map_err(PlanError::from)?;
    let body = PlanBody::Deploy(Box::new(spec.clone()));
    let stored = store_plan(&request.project, body, snapshot, store, now)?;
    Ok(DeployOutcome::Planned {
        spec: Box::new(spec),
        stored,
    })
}

/// What a service of the app looks like to a first deploy.
enum ServiceState {
    /// It does not exist.
    Missing,
    /// It exists, labelled for the app, without public access: its first deploy did not finish.
    Unfinished,
    /// It exists otherwise: public, or not the app's.
    Other,
}

/// The state of the `variant` service of `app` (same project and region as the target).
async fn service_state(
    ports: DeployPorts<'_>,
    target: &Target,
    variant: Variant,
    app: &str,
) -> Result<ServiceState, DeployError> {
    let name = ServiceName {
        service: variant.service(app),
        ..target.service.clone()
    };
    let found = ports
        .run
        .get_service(&name)
        .await
        .map_err(port(format!("read service {}", name.service)))?;
    Ok(match found {
        None => ServiceState::Missing,
        Some(service) if owned_by(&service, app) && !is_public(ports, &name).await? => {
            ServiceState::Unfinished
        }
        Some(_) => ServiceState::Other,
    })
}

/// `zcd apply <plan-id>` for a first-deploy plan: refuses another kind, another project or
/// repository, an expired plan and drift, then builds and creates the planned services (the app,
/// then its preview). The plan file is deleted once execution starts, also after a failure.
pub async fn apply_deploy(
    ports: DeployPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<Vec<DeployReport>, DeployError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Deploy(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "deploy",
            found: plan.body.kind(),
        }
        .into());
    };
    if spec.project != plan.project {
        return Err(DeployError::PlanRejected(format!(
            "it is for project {}, stored for {}",
            spec.project, plan.project
        )));
    }
    if spec.variants.is_empty() {
        return Err(DeployError::PlanRejected("it creates no service".into()));
    }
    let repo = ports.repo.id();
    if repo != spec.repo {
        return Err(DeployError::PlanRejected(format!(
            "it was made for repository {}, this is {repo}",
            spec.repo
        )));
    }
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &DeployState::new(ports),
        now,
    )
    .await?;
    store.remove(id).map_err(ApplyError::Store)?;
    let mut reports: Vec<DeployReport> = Vec::new();
    for variant in &spec.variants {
        match apply_spec(ports, spec, *variant, now).await {
            Ok(report) => reports.push(report),
            Err(err) => {
                return Err(match reports.first() {
                    Some(done) => DeployError::PreviewAfterCreate {
                        created: done.service.service.clone(),
                        source: Box::new(err),
                    },
                    None => err,
                });
            }
        }
    }
    Ok(reports)
}

async fn apply_spec(
    ports: DeployPorts<'_>,
    spec: &DeploySpec,
    variant: Variant,
    now: SystemTime,
) -> Result<DeployReport, DeployError> {
    let checked = check(
        ports,
        &spec.manifest,
        &spec.project,
        Caller::Human,
        variant,
        false,
        now,
    )
    .await?;
    require_dockerfile(ports.repo, &spec.manifest)?;
    let mut notes = checked.notes;
    let service = checked.target.service.service.clone();
    let existing = match (checked.existing, spec.resume.contains(&variant)) {
        (None, false) => None,
        (None, true) => {
            return Err(DeployError::PlanRejected(format!(
                "service {service} no longer exists; run `zcd deploy` again"
            )));
        }
        (Some(found), true)
            if owned_by(&found, &spec.manifest.name) && !is_public(ports, &found.name).await? =>
        {
            notes.push(format!(
                "service {service} existed without public access (an earlier first deploy \
                 stopped); this deploy finished it"
            ));
            Some(found)
        }
        (Some(_), _) => {
            return Err(DeployError::PlanRejected(format!(
                "service {service} exists now and is not the unfinished one the plan was made for; \
                 run `zcd deploy` again"
            )));
        }
    };
    if checked.target.service.region != spec.region
        || checked.target.repository.location != spec.repository_location
    {
        return Err(DeployError::PlanRejected(
            "the project region changed since the plan was made; run `zcd deploy` again".into(),
        ));
    }
    let settings = JobSettings {
        trigger: spec.trigger,
        commit: spec.commit.as_deref(),
        no_cache: spec.no_cache,
        now,
        rotate_password: false,
    };
    let job = Job::new(checked.target, &spec.manifest, settings, checked.secret_env)?;
    create(ports, &job, existing.as_ref(), notes).await
}

// ---------------------------------------------------------------------------------------------
// Drift observer
// ---------------------------------------------------------------------------------------------

/// What a first-deploy plan depends on: the project labels deploy checks, the guard verdict,
/// whether the planned services exist (and are public), and what the build would use: the
/// Dockerfile's content and the HEAD commit.
#[derive(Debug, Serialize)]
struct Observed {
    project: ProjectId,
    labels: BTreeMap<String, Option<String>>,
    guard: String,
    services: BTreeMap<String, Option<ObservedService>>,
    dockerfile_sha256: Option<String>,
    head: Option<String>,
}

#[derive(Debug, Serialize)]
struct ObservedService {
    labels: Labels,
    ingress: String,
    public: bool,
}

async fn observe(ports: DeployPorts<'_>, spec: &DeploySpec) -> Result<Observed, DeployError> {
    let project = ports
        .projects
        .get_project(&spec.project)
        .await
        .map_err(port(format!("read project {}", spec.project)))?
        .ok_or_else(|| DeployError::ProjectMissing {
            project: spec.project.clone(),
        })?;
    let labels = [
        LABEL_HOST,
        LABEL_APP,
        LABEL_PURPOSE,
        LABEL_G2,
        LABEL_REGION,
        LABEL_GRADUATE,
    ]
    .into_iter()
    .map(|key| (key.to_owned(), project.labels.get(key).cloned()))
    .collect();
    let guard = format!("{:?}", check_state(ports.objects, project.number).await);
    let mut services = BTreeMap::new();
    for variant in &spec.variants {
        let name = ServiceName {
            project: spec.project.clone(),
            region: spec.region.clone(),
            service: variant.service(&spec.manifest.name),
        };
        let found = match ports
            .run
            .get_service(&name)
            .await
            .map_err(port(format!("read service {}", name.service)))?
        {
            Some(found) => Some(ObservedService {
                public: is_public(ports, &found.name).await?,
                labels: found.labels,
                ingress: format!("{:?}", found.ingress),
            }),
            None => None,
        };
        services.insert(name.service, found);
    }
    // Same normalisation as the build (`./Dockerfile`, `a//b`), so the digest reads the file the
    // build will use.
    let dockerfile = build::dockerfile_path(&spec.manifest)?;
    let dockerfile_sha256 = ports.repo.read(&dockerfile)?.as_deref().map(sha256_hex);
    Ok(Observed {
        project: spec.project.clone(),
        labels,
        guard,
        services,
        dockerfile_sha256,
        head: ports.head.map(str::to_owned),
    })
}

/// Plan-digest observer for `zcd apply` of a deploy plan.
pub struct DeployState<'a> {
    ports: DeployPorts<'a>,
}

impl<'a> DeployState<'a> {
    /// Observer over `ports`.
    pub fn new(ports: DeployPorts<'a>) -> Self {
        Self { ports }
    }
}

#[async_trait]
impl CurrentState for DeployState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Deploy(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "deploy",
                found: body.kind(),
            });
        };
        let observed = observe(self.ports, spec).await.map_err(|err| match err {
            DeployError::Port { source, .. } => StateError::Port(source),
            other => StateError::Encode(other.to_string()),
        })?;
        StateSnapshot::of(&observed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ks_state::TripLevel;
    use crate::ports::TrafficStatus;

    fn service(traffic: Vec<(TrafficRevision, u8, Option<&str>)>) -> Service {
        Service {
            name: ServiceName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                region: "europe-west1".into(),
                service: "blog".into(),
            },
            ingress: Ingress::All,
            labels: Labels::new(),
            uri: None,
            latest_ready_revision: Some("blog-r2".into()),
            scaling: Default::default(),
            traffic: traffic
                .into_iter()
                .map(|(revision, percent, tag)| TrafficStatus {
                    target: TrafficTarget {
                        revision,
                        percent,
                        tag: tag.map(str::to_owned),
                    },
                    uri: None,
                })
                .collect(),
            image: None,
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        }
    }

    fn named(name: &str, percent: u8) -> TrafficTarget {
        TrafficTarget {
            revision: TrafficRevision::Named(name.into()),
            percent,
            tag: None,
        }
    }

    #[test]
    fn traffic_is_pinned_by_name_without_candidates() {
        let pinned = pinned_traffic(&service(vec![
            (TrafficRevision::Latest, 100, None),
            (
                TrafficRevision::Named("blog-r1".into()),
                0,
                Some(CANDIDATE_TAG),
            ),
        ]))
        .expect("pinned");
        assert_eq!(pinned, [named("blog-r2", 100)]);

        let pinned = pinned_traffic(&service(vec![
            (TrafficRevision::Named("blog-r1".into()), 90, Some("old")),
            (TrafficRevision::Latest, 10, None),
        ]))
        .expect("pinned");
        assert_eq!(pinned, [named("blog-r1", 90), named("blog-r2", 10)]);

        // No split reported: the latest ready revision serves.
        assert_eq!(
            pinned_traffic(&service(Vec::new())).expect("pinned"),
            [named("blog-r2", 100)]
        );
    }

    #[test]
    fn exit_codes_follow_the_guard() {
        assert_eq!(
            DeployError::Guard(Verdict::Tripped(TripLevel::L50)).exit_code(),
            20
        );
        assert_eq!(
            DeployError::Stopped {
                stage: "x",
                verdict: Verdict::Invalid(crate::ks_guard::InvalidReason::Missing),
            }
            .exit_code(),
            21
        );
        assert_eq!(
            DeployError::Closed {
                service: "blog".into(),
                stage: "x"
            }
            .exit_code(),
            20
        );
        assert_eq!(DeployError::Invalid("x".into()).exit_code(), 1);
    }

    #[test]
    fn smoke_paths_end_with_a_slash() {
        let mut manifest =
            Manifest::from_toml_str("schema = 1\nname = \"blog\"\nrecipe = \"static\"\n")
                .expect("manifest");
        assert_eq!(smoke_path(&manifest), "/");
        manifest.route = Some(Route {
            domain: "example.com".into(),
            path: "/blog".into(),
        });
        assert_eq!(smoke_path(&manifest), "/blog/");
        assert_eq!(
            join_url("https://x.run.app/", "/blog/"),
            "https://x.run.app/blog/"
        );
    }
}
