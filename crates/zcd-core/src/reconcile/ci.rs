//! `zcd ci`: keyless GitHub Actions for one app.
//!
//! Shape, like [`super::init`]:
//! 1. [`plan_ci`] reads the project, the Workload Identity pool and provider, the IAM policies
//!    below and the workflow file, and stores one plan (`PlanBody::Ci`) with the GCP changes and
//!    the workflow diff. Nothing is written, neither to Google Cloud nor to the repository.
//! 2. [`apply_ci`] (`zcd apply <plan-id>`, gated) re-observes everything; drift, another project,
//!    an expired plan or a plan whose changes are not what zcd computes for its target are
//!    refused. Then it writes Google Cloud first and the workflow last, so the file never refers
//!    to an identity that does not exist yet.
//!
//! **Identity** (direct WIF, no service account, no key):
//! * one pool per host project, [`POOL_ID`], shared by the CI of every app in it;
//! * one GitHub OIDC provider per app ([`provider_id`]) whose attribute condition admits only
//!   tokens of that repository: the immutable `repository_owner_id` **and** `repository_id`
//!   claims must match ([`attribute_condition`]; `zcd ci` asks GitHub for them with `gh api`, or
//!   takes them from flags). Forks, other repositories of the same owner and a repository or
//!   account recreated under the same name are refused by Google before any role applies. A
//!   renamed repository still passes the condition, but its `repo_target` carries the new name,
//!   which holds no role until `zcd ci` runs again;
//! * the attribute `repo_target` ([`repo_target_mapping`]; the CEL ternary is
//!   accepted). Every value requires the token's `workflow_ref` to be this repository's
//!   [`WORKFLOW_PATH`], so no other workflow file of the repository reaches a role:
//!   * `<owner>/<repo>:prod` for `push` and `workflow_dispatch` on `refs/heads/<deploy branch>`
//!     running the file of that branch, and for `schedule` running the file of the default
//!     branch (GitHub runs schedules only there; the deploy branch when the default branch
//!     is unknown);
//!   * `<owner>/<repo>:other` only with `[preview]`: `push` and `workflow_dispatch` on
//!     `refs/heads/<preview branch>` running the file of that branch;
//!   * `<owner>/<repo>:none` for everything else, a value no role is ever granted to.
//!
//! **Roles**, each to a `principalSet` of the pool ([`ci_grants`]):
//! * `repo_target=<repo>:prod` gets `roles/run.developer` on the service `<app>`;
//!   `repo_target=<repo>:other` (preview runs) gets it on `<app>-preview`, and only when the app
//!   has a preview and that service exists. Both services are created by a human's first deploy (no
//!   `setIamPolicy` and no `allUsers` for CI): a missing production service is an error, a missing
//!   preview service a note;
//! * the production principal also gets `roles/iam.serviceAccountUser` on `zcd-run` (actAs) and
//!   `roles/artifactregistry.repoAdmin` on the app repository `zcd-apps` (push, pull and deleting
//!   old versions after a deploy; no rights on the repository itself or its IAM); the preview
//!   principal gets the same two roles on the preview's own account `zcd-run-preview` and
//!   repository `zcd-apps-preview` instead, and nothing on `zcd-run` or `zcd-apps`: a push to the
//!   preview branch can neither run code as production nor overwrite or delete its images;
//! * both principals get `roles/run.viewer` on the project (`zcd-ks-level`,
//!   `run.operations.get`), the custom role
//!   `zcdCiDeploy` on the project (only `resourcemanager.projects.get`: deploy reads the project
//!   labels; `zcd init` creates the role, `zcd ci` refuses without it) and
//!   `roles/storage.objectViewer` on `zcd-dist-<projnum>` only (the zcd binary). No
//!   `serviceusage.services.use`: with GitHub Actions' Workload Identity credentials zcd sends no
//!   quota project (`x-goog-user-project`). Runs that are neither production nor a preview
//!   deploy get nothing.
//!
//! Known gap, left for later: `repoAdmin` covers every package of the shared `zcd-apps`
//! repository (and of `zcd-apps-preview`), so one app's CI can push or delete another app's
//! images there. An IAM condition
//! cannot narrow it: Artifact Registry is not among the services whose permission checks expose
//! `resource.name` / `resource.type` to IAM Conditions, and a condition on an attribute a service
//! does not provide never grants access, so a package-scoped binding would also break the app's
//! own push. Narrowing it needs one repository per app.
//!
//! Nothing else: no billing, Pub/Sub, state bucket, Hosting, Secret Manager or `zcd-system`
//! rights. Roles older zcd versions granted that this model does not want
//! ([`LEGACY_PROJECT_ROLES`]) are removed from the two principals of this repository, and only
//! from them: other members and conditional bindings stay. `roles/browser` goes in the same apply
//! as the grant of `zcdCiDeploy`: an older zcd needs only `resourcemanager.projects.get` of it.
//! `roles/serviceusage.serviceUsageConsumer` goes only in a plan that does not write the
//! workflow: committed workflow files that still pin an older zcd (on the deploy branch, the
//! default branch's schedule, another branch) send the project as quota project and need it until
//! they pin this version. The preview principal's `serviceAccountUser` on `zcd-run` and
//! `repoAdmin` on `zcd-apps` ([`legacy_preview_grants`], what older zcd versions granted it) go by
//! the same rule: an older zcd deploys the preview as `zcd-run` into `zcd-apps`. A repository
//! whose CI deploys two apps shares those principals, so its other app's workflow should pin this
//! zcd version too. Other bindings this reconciler no longer
//! wants (e.g. after the repository moved) are not removed here; `zcd down` removes an app's WIF
//! bindings.
//!
//! The workflow ([`crate::workflow`]) pins the zcd binary that `gs://zcd-dist-<projnum>` holds
//! for the running zcd version (`zcd init` uploads it); without it `zcd ci` stops.
//!
//! **Scheduled rebuilds** (`[deploy].schedule` with `scheduler = "cloud"`, the default): the
//! same plan enables Cloud Scheduler, creates the shared dispatch service and its two service
//! accounts when missing, grants the dispatch service read access to the app's token secret and
//! keeps one Cloud Scheduler job per entry ([`super::schedule`]): new entries are created,
//! changed ones updated, removed ones (or all, once the app has no cloud schedule) deleted.
//! The token secret is written only by `zcd ci --set-github-token` (a direct command the user
//! runs in their own terminal); without it `zcd ci` refuses. The dispatch service runs the
//! kill-switch image, so the kill switch must run the image of this zcd version (`zcd init`).
//! With `scheduler = "github"` the workflow gets GitHub's `schedule` trigger instead, and the
//! app's Cloud Scheduler jobs, if any, are deleted.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::deploy::build::parse_ar_image;
use super::init::{
    APP_REPOSITORY, CI_ROLE_ID, CI_ROLE_PERMISSIONS, DEFAULT_REGION, DIST_TARGET, LABEL_REGION,
    PREVIEW_REPOSITORY, ROLE_RUN_INVOKER, ROLE_SA_USER, SA_RUN, SA_RUN_PREVIEW, ci_role_name,
    dist_bucket, names_new_account, service_scaling_difference, template_differences,
};
use super::schedule::{
    self, ANNOTATION_REF, ANNOTATION_REPO, ANNOTATION_WORKFLOW, DISPATCH_SERVICE, FREE_JOBS,
    ROLE_SECRET_ACCESSOR, ROLE_SECRET_VIEWER, SA_DISPATCH, SA_SCHEDULER, SCHEDULER_API,
    TOKEN_WARN_DAYS,
};
use super::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, Pause};
use crate::changes::{ChangeError, ChangeSet, RepoFiles, RepoPath, protected_paths};
use crate::git_remote::{self, GitRemote};
use crate::killswitch_image::{KILLSWITCH_PACKAGE, KillswitchSources, system_repository};
use crate::ks_guard::killswitch_service;
use crate::manifest::{LABEL_PROJECT, Manifest, Scheduler};
use crate::plan::{
    ApplyError, CurrentState, PlanBody, PlanError, PlanId, PlanStore, StateError, StateSnapshot,
    StoredPlan, load_plan, sha256_hex, store_plan, verify_for_apply,
};
use crate::ports::{
    ArApi, BucketsApi, GITHUB_OIDC_ISSUER, IamApi, IamPolicy, Ingress, JobState, NewService,
    NewServiceAccount, ObjectName, OidcProviderSpec, PortError, Principal, ProjectId,
    ProjectNumber, ProjectsApi, RepositoryName, RunApi, SchedulerApi, SchedulerJob, SecretName,
    SecretVersionState, SecretsApi, Service, ServiceAccountName, ServiceName, ServiceScalingWrite,
    ServiceState, ServiceUsageApi, StateStore, TemplateSummary, WifState, WorkloadIdentityApi,
    WorkloadIdentityPoolName, WorkloadIdentityPoolSpec, WorkloadIdentityProviderName,
};
use crate::preview::preview_service_name;
use crate::workflow::{self, DistPin, WORKFLOW_PATH, WorkflowError, WorkflowSpec, is_sha256};

/// The Workload Identity pool of a host project.
pub const POOL_ID: &str = "zcd-github";
/// Display name of the pool (≤ 32 characters).
pub const POOL_DISPLAY_NAME: &str = "zcd GitHub Actions";
/// Prefix of an app's provider ID.
pub const PROVIDER_PREFIX: &str = "gh-";
/// Mapped attribute with `<owner>/<repo>`.
pub const ATTR_REPOSITORY: &str = "repository";
/// Mapped attribute with `<owner>/<repo>:prod|other`.
pub const ATTR_REPO_TARGET: &str = "repo_target";
/// `repo_target` suffix of production runs.
pub const TARGET_PROD: &str = "prod";
/// `repo_target` suffix of preview runs (`[preview].branch`, only with `[preview]`).
pub const TARGET_OTHER: &str = "other";
/// `repo_target` suffix of every other run: no role is ever granted to it.
pub const TARGET_NONE: &str = "none";
/// Deploys a revision of one service.
pub const ROLE_RUN_DEVELOPER: &str = "roles/run.developer";
/// Reads services and operations of the project.
pub const ROLE_RUN_VIEWER: &str = "roles/run.viewer";
/// What older zcd versions granted for `resourcemanager.projects.get`; it also reads the
/// project's IAM policy. The custom role [`CI_ROLE_ID`] replaces it.
pub const ROLE_BROWSER: &str = "roles/browser";
/// `serviceusage.services.use`, which older zcd versions granted CI because they sent the
/// project as `x-goog-user-project` from CI too. zcd in GitHub Actions now sends none, but a
/// committed workflow that pins an older zcd still does: `zcd ci` removes this role only in a
/// plan that leaves the workflow file as it is.
pub const ROLE_SERVICE_USAGE_CONSUMER: &str = "roles/serviceusage.serviceUsageConsumer";
/// Project roles older zcd versions granted CI that the current model does not: `zcd ci`
/// removes them from this repository's principals, `zcd down` with their other bindings.
pub const LEGACY_PROJECT_ROLES: [&str; 2] = [ROLE_BROWSER, ROLE_SERVICE_USAGE_CONSUMER];
/// Pushes, pulls and deletes versions in one Artifact Registry repository.
pub const ROLE_AR_REPO_ADMIN: &str = "roles/artifactregistry.repoAdmin";
/// Reads objects of one bucket.
pub const ROLE_OBJECT_VIEWER: &str = "roles/storage.objectViewer";
/// Read-modify-write attempts on an IAM policy before a conflict is an error.
const IAM_ATTEMPTS: usize = 3;
/// Longest provider ID (IAM).
const MAX_PROVIDER_ID: usize = 32;

/// The ports `zcd ci` uses.
#[derive(Clone, Copy)]
pub struct CiPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub wif: &'a dyn WorkloadIdentityApi,
    pub run: &'a dyn RunApi,
    pub iam: &'a dyn IamApi,
    pub ar: &'a dyn ArApi,
    pub buckets: &'a dyn BucketsApi,
    /// Reads the dist `.sha256` object.
    pub objects: &'a dyn StateStore,
    /// Whether Cloud Scheduler is on, and turning it on.
    pub service_usage: &'a dyn ServiceUsageApi,
    /// The app's Cloud Scheduler jobs.
    pub scheduler: &'a dyn SchedulerApi,
    /// The app's token secret (metadata and IAM only; never a payload).
    pub secrets: &'a dyn SecretsApi,
    /// Waits while a just-created service account or a just-enabled API settles.
    pub pause: &'a dyn Pause,
}

/// The immutable GitHub IDs of a repository and its owner (`id` and `owner.id` of
/// `GET /repos/<owner>/<repo>`; the OIDC claims `repository_id` and `repository_owner_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitHubIds {
    pub owner_id: u64,
    pub repository_id: u64,
}

/// What `zcd ci` was asked to set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiRequest {
    /// The host project (`--project` or `project` in `zcd.toml`).
    pub project: ProjectId,
    pub manifest: Manifest,
    /// The repository's GitHub remote (owner and name go into the `repo_target` mapping).
    pub github: GitRemote,
    /// The IDs of that repository and its owner (the WIF condition).
    pub github_ids: GitHubIds,
    /// The repository's default branch, used when `[deploy].branch` is not set; scheduled
    /// runs execute its workflow file.
    pub default_branch: Option<String>,
    /// Version of the running zcd: the workflow pins this version's binary in the dist bucket.
    pub zcd_version: String,
}

/// The inputs of a CI plan; every other value is derived from them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiTarget {
    pub project: ProjectId,
    pub project_number: u64,
    pub app: String,
    pub owner: String,
    pub repo: String,
    /// GitHub ID of the owner (user or organisation).
    pub owner_id: u64,
    /// GitHub ID of the repository.
    pub repository_id: u64,
    /// The region of the app's Cloud Run services.
    pub region: String,
    /// The region of the image repositories (`zcd-apps`, `zcd-apps-preview`) when it is not
    /// [`CiTarget::region`]: an api-postgres-micro service runs in `us-central1`, its images stay
    /// in the project region. Empty when both are the same.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repository_region: String,
    pub deploy_branch: String,
    pub preview_branch: Option<String>,
    /// `[deploy].schedule` as written (UTC).
    pub schedule: Vec<String>,
    pub zcd_version: String,
    /// The repository's default branch, if known: scheduled runs execute its workflow file
    /// ([`CiTarget::schedule_branch`]), so the `:prod` mapping names it.
    pub default_branch: Option<String>,
    /// `[deploy].scheduler`: who runs `schedule`.
    #[serde(default)]
    pub scheduler: Scheduler,
    /// The production service runs as the app's own account (`api-neon`: only that account
    /// reads the database secret; `api-firestore`: only that account holds the Firestore role;
    /// an app with app secrets: only that account reads them), not as the shared `zcd-run`.
    #[serde(default)]
    pub own_runtime_account: bool,
}

impl CiTarget {
    /// The runtime account the production service runs as: the app's own account
    /// (`zcd-run-<hash>`) for `api-neon` and `api-firestore`, else `zcd-run`. Production CI may
    /// act as this one only.
    pub fn production_account_id(&self) -> String {
        if self.own_runtime_account {
            super::neon::app_runtime_account_id(&self.app)
        } else {
            SA_RUN.to_owned()
        }
    }

    /// The region of the image repositories.
    pub fn repository_location(&self) -> &str {
        if self.repository_region.is_empty() {
            &self.region
        } else {
            &self.repository_region
        }
    }

    /// `<owner>/<repo>`.
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    /// The pool resource name.
    pub fn pool(&self) -> WorkloadIdentityPoolName {
        WorkloadIdentityPoolName {
            project: self.project.clone(),
            pool_id: POOL_ID.to_owned(),
        }
    }

    /// The app's provider resource name.
    pub fn provider(&self) -> WorkloadIdentityProviderName {
        WorkloadIdentityProviderName {
            pool: self.pool(),
            provider_id: provider_id(&self.app),
        }
    }

    fn number(&self) -> ProjectNumber {
        ProjectNumber(self.project_number)
    }

    pub(crate) fn workflow(&self, pin: &DistPin) -> WorkflowSpec {
        WorkflowSpec {
            app: self.app.clone(),
            project: self.project.clone(),
            project_number: self.project_number,
            // `gcloud auth configure-docker <region>-docker.pkg.dev`: where the images go.
            region: self.repository_location().to_owned(),
            pool_id: POOL_ID.to_owned(),
            provider_id: provider_id(&self.app),
            deploy_branch: self.deploy_branch.clone(),
            preview_branch: self.preview_branch.clone(),
            schedule: self.github_schedule().to_vec(),
            pin: pin.clone(),
        }
    }

    /// The entries Cloud Scheduler runs (one job each), normalized; empty with
    /// `scheduler = "github"`.
    pub fn cloud_schedule(&self) -> Vec<String> {
        match self.scheduler {
            Scheduler::Cloud => self
                .schedule
                .iter()
                .map(|entry| schedule::normalize_cron(entry))
                .collect(),
            Scheduler::Github => Vec::new(),
        }
    }

    /// The entries of GitHub's own `schedule` trigger; empty with Cloud Scheduler.
    pub fn github_schedule(&self) -> &[String] {
        match self.scheduler {
            Scheduler::Github => &self.schedule,
            Scheduler::Cloud => &[],
        }
    }

    fn dist_objects(&self) -> (ObjectName, ObjectName) {
        let bucket = dist_bucket(self.number());
        let binary = format!("zcd/{}/zcd-{DIST_TARGET}", self.zcd_version);
        (
            ObjectName {
                bucket: bucket.clone(),
                object: binary.clone(),
            },
            ObjectName {
                bucket,
                object: format!("{binary}.sha256"),
            },
        )
    }

    /// Values from a plan file are checked again before they reach CEL, YAML or IAM.
    pub(crate) fn check(&self) -> Result<(), CiError> {
        check_slug(&self.owner, &self.repo)?;
        if self.owner_id == 0 || self.repository_id == 0 {
            return Err(CiError::Invalid(format!(
                "the GitHub IDs of {} are unknown (owner {}, repository {})",
                self.slug(),
                self.owner_id,
                self.repository_id
            )));
        }
        workflow::check_branch("[deploy].branch", &self.deploy_branch)?;
        if let Some(preview) = &self.preview_branch {
            workflow::check_branch("[preview].branch", preview)?;
        }
        if let Some(default) = &self.default_branch {
            workflow::check_branch("the default branch", default)?;
        }
        Ok(())
    }

    /// The branch whose workflow file a scheduled run executes: the default branch, else
    /// the deploy branch.
    pub fn schedule_branch(&self) -> &str {
        self.default_branch
            .as_deref()
            .unwrap_or(&self.deploy_branch)
    }
}

/// `<owner>/<repo>` must be a valid GitHub repository (the same rules as a git remote).
fn check_slug(owner: &str, repo: &str) -> Result<(), CiError> {
    git_remote::parse(&format!("https://github.com/{owner}/{repo}"))
        .map(|_| ())
        .map_err(|err| CiError::Invalid(err.to_string()))
}

/// The app's provider ID: `gh-<app>`, or for long names `gh-<first 23 characters>-<5 hex of
/// sha256(app)>` (IAM allows 32 characters). Only a valid app name
/// ([`crate::reconcile::down::check_app`]) gives a valid ID; anything else (e.g. a label value
/// with non-ASCII letters) gives an ID no provider has, and never a panic.
pub fn provider_id(app: &str) -> String {
    let id = format!("{PROVIDER_PREFIX}{app}");
    if id.len() <= MAX_PROVIDER_ID {
        return id;
    }
    let hash = sha256_hex(app.as_bytes());
    let keep = MAX_PROVIDER_ID - PROVIDER_PREFIX.len() - 6;
    let head: String = app.chars().take(keep).collect();
    format!("{PROVIDER_PREFIX}{head}-{}", &hash[..5])
}

/// The attribute condition of an app's provider: the owner's **and** the repository's immutable
/// GitHub IDs must match (numbers, so nothing can reopen the CEL string literals).
pub fn attribute_condition(owner_id: u64, repository_id: u64) -> String {
    format!(
        "assertion.repository_owner_id == '{owner_id}' && assertion.repository_id == \
         '{repository_id}'"
    )
}

/// `workflow_ref` claim of a run of [`WORKFLOW_PATH`] of `<owner>/<repo>` from `branch`.
pub fn workflow_ref(owner: &str, repo: &str, branch: &str) -> String {
    format!("{owner}/{repo}/{WORKFLOW_PATH}@refs/heads/{branch}")
}

/// CEL of `attribute.repo_target`: `:prod`, `:other` (preview runs, only with a
/// `preview_branch`) or `:none`; see the module documentation.
pub fn repo_target_mapping(target: &CiTarget) -> String {
    let branch_run = |branch: &str| {
        format!(
            "((assertion.event_name == 'push' || assertion.event_name == 'workflow_dispatch') && \
             assertion.ref == 'refs/heads/{branch}' && assertion.workflow_ref == '{}')",
            workflow_ref(&target.owner, &target.repo, branch)
        )
    };
    let prod = format!(
        "({} || (assertion.event_name == 'schedule' && assertion.workflow_ref == '{}'))",
        branch_run(&target.deploy_branch),
        workflow_ref(&target.owner, &target.repo, target.schedule_branch())
    );
    let rest = match &target.preview_branch {
        Some(preview) => format!(
            "({} ? '{TARGET_OTHER}' : '{TARGET_NONE}')",
            branch_run(preview)
        ),
        None => format!("'{TARGET_NONE}'"),
    };
    format!("assertion.repository + ':' + ({prod} ? '{TARGET_PROD}' : {rest})")
}

/// The pool zcd wants.
pub fn pool_spec() -> WorkloadIdentityPoolSpec {
    WorkloadIdentityPoolSpec {
        display_name: POOL_DISPLAY_NAME.to_owned(),
        description: "GitHub Actions of zcd apps (one provider per app repository)".to_owned(),
        disabled: false,
    }
}

/// The provider zcd wants for `target`.
pub fn provider_spec(target: &CiTarget) -> OidcProviderSpec {
    let display: String = format!("zcd {}", target.app).chars().take(32).collect();
    OidcProviderSpec {
        display_name: display,
        description: format!(
            "GitHub Actions of {} for the zcd app {}",
            target.slug(),
            target.app
        ),
        disabled: false,
        issuer_uri: GITHUB_OIDC_ISSUER.to_owned(),
        allowed_audiences: Vec::new(),
        attribute_mapping: BTreeMap::from([
            ("google.subject".to_owned(), "assertion.sub".to_owned()),
            (
                format!("attribute.{ATTR_REPOSITORY}"),
                "assertion.repository".to_owned(),
            ),
            (
                "attribute.repository_owner".to_owned(),
                "assertion.repository_owner".to_owned(),
            ),
            (
                format!("attribute.{ATTR_REPO_TARGET}"),
                repo_target_mapping(target),
            ),
        ]),
        attribute_condition: Some(attribute_condition(target.owner_id, target.repository_id)),
    }
}

// ---------------------------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------------------------

/// A resource CI gets a role on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GrantResource {
    /// A Cloud Run service.
    Service { region: String, service: String },
    /// A service account of the project (`zcd-run`, `zcd-run-preview`).
    ServiceAccount { account_id: String },
    /// An Artifact Registry repository.
    Repository {
        location: String,
        repository: String,
    },
    /// The project itself.
    Project,
    /// A Cloud Storage bucket.
    Bucket { bucket: String },
    /// A Secret Manager secret (the dispatch service reads the app's token secret).
    Secret { secret: String },
}

/// One role binding for CI.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub resource: GrantResource,
    pub role: String,
    /// A `principalSet://` of the pool.
    pub member: String,
}

/// The principals of one repository's CI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiPrincipals {
    /// `repo_target=<owner>/<repo>:prod`.
    pub prod: Principal,
    /// `repo_target=<owner>/<repo>:other`.
    pub other: Principal,
}

/// The principal sets of `target`'s repository in its pool.
pub fn principals(target: &CiTarget) -> CiPrincipals {
    let pool = target.pool();
    let slug = target.slug();
    CiPrincipals {
        prod: pool.principal_set(
            target.number(),
            ATTR_REPO_TARGET,
            &format!("{slug}:{TARGET_PROD}"),
        ),
        other: pool.principal_set(
            target.number(),
            ATTR_REPO_TARGET,
            &format!("{slug}:{TARGET_OTHER}"),
        ),
    }
}

/// Every binding the CI of `target` needs, in apply order: first the production
/// principal, then (with `[preview]`) the non-production one. Each principal gets
/// `run.developer` on exactly one service plus the same shared roles, so a principal holding a
/// shared role always also holds `run.developer` on one of the app's services (how `zcd down`
/// finds what to remove). Without `[preview]` non-production runs get no role at all.
pub fn ci_grants(target: &CiTarget) -> Vec<Grant> {
    let who = principals(target);
    let mut grants = shared_grants(
        target,
        &target.app,
        &who.prod,
        &target.production_account_id(),
        APP_REPOSITORY,
    );
    if target.preview_branch.is_some() {
        grants.extend(shared_grants(
            target,
            &preview_service_name(&target.app),
            &who.other,
            SA_RUN_PREVIEW,
            PREVIEW_REPOSITORY,
        ));
    }
    grants
}

/// Every binding `zcd ci` can have made for the repository `<owner>/<repo>` of `app` in
/// `region`: [`ci_grants`] of both principals, production and preview, whether or not the app
/// has `[preview]` today, plus the [`legacy_grants`] of older zcd versions (the preview
/// principal's roles on `zcd-run` and `zcd-apps` among them). `zcd down` removes these.
pub fn repository_grants(
    project: &ProjectId,
    number: ProjectNumber,
    app: &str,
    owner: &str,
    repo: &str,
    region: &str,
    repository_region: &str,
) -> Vec<Grant> {
    let target = CiTarget {
        project: project.clone(),
        project_number: number.0,
        app: app.to_owned(),
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        // The IDs reach only the provider, not the grants.
        owner_id: 0,
        repository_id: 0,
        region: region.to_owned(),
        repository_region: if repository_region == region {
            String::new()
        } else {
            repository_region.to_owned()
        },
        deploy_branch: String::new(),
        // Any value: only its presence matters to `ci_grants` (the preview principal's roles).
        preview_branch: Some(String::new()),
        schedule: Vec::new(),
        zcd_version: String::new(),
        default_branch: None,
        scheduler: Scheduler::default(),
        // Production's actAs on zcd-run; an own account goes away with `zcd down` itself.
        own_runtime_account: false,
    };
    let mut grants = ci_grants(&target);
    grants.extend(legacy_grants(&target));
    grants
}

/// [`LEGACY_PROJECT_ROLES`] of both principals (production and preview) of `target`'s
/// repository and the [`legacy_preview_grants`]: bindings of older zcd versions that no deploy
/// of this version needs.
pub fn legacy_grants(target: &CiTarget) -> Vec<Grant> {
    let who = principals(target);
    let mut grants: Vec<Grant> = [who.prod, who.other]
        .into_iter()
        .flat_map(|member| {
            LEGACY_PROJECT_ROLES.iter().map(move |role| Grant {
                resource: GrantResource::Project,
                role: (*role).to_owned(),
                member: member.0.clone(),
            })
        })
        .collect();
    grants.extend(legacy_preview_grants(target));
    // An app that moved to its own runtime account (`api-neon`, `api-firestore`) no longer deploys
    // as zcd-run: its production CI must not keep acting as the account every other app runs as.
    if target.own_runtime_account {
        grants.push(Grant {
            resource: GrantResource::ServiceAccount {
                account_id: SA_RUN.to_owned(),
            },
            role: ROLE_SA_USER.to_owned(),
            member: principals(target).prod.0,
        });
    }
    grants
}

/// What older zcd versions granted the preview principal on production's runtime account and
/// image repository: `serviceAccountUser` on `zcd-run` and `repoAdmin` on `zcd-apps`. Previews
/// now run as `zcd-run-preview` with images in `zcd-apps-preview`.
pub fn legacy_preview_grants(target: &CiTarget) -> Vec<Grant> {
    let other = principals(target).other.0;
    vec![
        Grant {
            resource: GrantResource::ServiceAccount {
                account_id: SA_RUN.to_owned(),
            },
            role: ROLE_SA_USER.to_owned(),
            member: other.clone(),
        },
        Grant {
            resource: GrantResource::Repository {
                location: target.repository_location().to_owned(),
                repository: APP_REPOSITORY.to_owned(),
            },
            role: ROLE_AR_REPO_ADMIN.to_owned(),
            member: other,
        },
    ]
}

/// `(<owner>, <repo>)` of a CI principal of the pool [`POOL_ID`] of project `number`
/// (`.../attribute.repo_target/<owner>/<repo>:prod|other`, the inverse of [`principals`]);
/// `None` for any other member.
pub fn principal_repository(member: &str, number: ProjectNumber) -> Option<(String, String)> {
    let prefix = format!(
        "principalSet://iam.googleapis.com/projects/{}/locations/global/workloadIdentityPools/\
         {POOL_ID}/attribute.{ATTR_REPO_TARGET}/",
        number.0
    );
    let value = member.strip_prefix(&prefix)?;
    let slug = value
        .strip_suffix(&format!(":{TARGET_PROD}"))
        .or_else(|| value.strip_suffix(&format!(":{TARGET_OTHER}")))?;
    let (owner, repo) = slug.split_once('/')?;
    check_slug(owner, repo).ok()?;
    Some((owner.to_owned(), repo.to_owned()))
}

/// The bindings of scheduled rebuilds (`scheduler = "cloud"` with entries): the dispatch
/// service may read the app's token secret (its version and its annotations), and the jobs'
/// service account may invoke the dispatch service. Nothing else.
pub fn schedule_grants(target: &CiTarget) -> Vec<Grant> {
    let dispatch = schedule::account(&target.project, SA_DISPATCH).member().0;
    let scheduler = schedule::account(&target.project, SA_SCHEDULER).member().0;
    let secret = schedule::token_secret_id(&target.app);
    vec![
        Grant {
            resource: GrantResource::Secret {
                secret: secret.clone(),
            },
            role: ROLE_SECRET_ACCESSOR.to_owned(),
            member: dispatch.clone(),
        },
        Grant {
            resource: GrantResource::Secret { secret },
            role: ROLE_SECRET_VIEWER.to_owned(),
            member: dispatch,
        },
        Grant {
            resource: GrantResource::Service {
                region: schedule::DISPATCH_REGION.to_owned(),
                service: DISPATCH_SERVICE.to_owned(),
            },
            role: ROLE_RUN_INVOKER.to_owned(),
            member: scheduler,
        },
    ]
}

/// `run.developer` on `service` and the roles every deploy needs, for `member`: actAs on the
/// service's runtime account `account_id` and `repoAdmin` on its image repository `repository`.
fn shared_grants(
    target: &CiTarget,
    service: &str,
    member: &Principal,
    account_id: &str,
    repository: &str,
) -> Vec<Grant> {
    let grant = |resource, role: &str| Grant {
        resource,
        role: role.to_owned(),
        member: member.0.clone(),
    };
    vec![
        grant(
            GrantResource::Service {
                region: target.region.clone(),
                service: service.to_owned(),
            },
            ROLE_RUN_DEVELOPER,
        ),
        grant(
            GrantResource::ServiceAccount {
                account_id: account_id.to_owned(),
            },
            ROLE_SA_USER,
        ),
        grant(
            GrantResource::Repository {
                location: target.repository_location().to_owned(),
                repository: repository.to_owned(),
            },
            ROLE_AR_REPO_ADMIN,
        ),
        grant(GrantResource::Project, ROLE_RUN_VIEWER),
        grant(
            GrantResource::Project,
            &ci_role_name(&target.project).role(),
        ),
        grant(
            GrantResource::Bucket {
                bucket: dist_bucket(target.number()),
            },
            ROLE_OBJECT_VIEWER,
        ),
    ]
}

// ---------------------------------------------------------------------------------------------
// Plan body
// ---------------------------------------------------------------------------------------------

/// One change of a CI plan, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum CiChange {
    CreatePool,
    /// The pool was deleted less than 30 days ago: restore it (its ID cannot be reused).
    UndeletePool,
    UpdatePool,
    CreateProvider,
    UndeleteProvider,
    UpdateProvider,
    Grant(Grant),
    /// Removes a binding of an older zcd version ([`legacy_grants`]) from one of this
    /// repository's principals.
    Revoke(Grant),
    /// Turns on `cloudscheduler.googleapis.com`.
    EnableScheduler,
    /// Creates `zcd-dispatch@` or `zcd-scheduler@`.
    CreateServiceAccount {
        account_id: String,
    },
    /// Rewrites the annotations of the token secret that name the workflow and the branch
    /// (the repository and the token itself only change with `--set-github-token`).
    UpdateTokenAnnotations {
        workflow: String,
        branch: String,
    },
    /// Creates the dispatch service with the kill switch's image (by digest).
    CreateDispatch {
        image: String,
    },
    /// Brings the dispatch service's template back (`changes` for people).
    UpdateDispatch {
        image: String,
        changes: Vec<String>,
    },
    /// Sets the dispatch service's ingress back to internal.
    CloseDispatchIngress,
    /// Removes an invoker of the dispatch service other than `zcd-scheduler@` (`allUsers`, a
    /// person, another service account): only the jobs may start rebuilds.
    RemoveDispatchInvoker {
        member: String,
    },
    /// Creates the job of schedule entry `index` (from 1).
    CreateJob {
        job: String,
        index: usize,
        schedule: String,
    },
    /// Rewrites a job (`changes` for people).
    UpdateJob {
        job: String,
        index: usize,
        schedule: String,
        changes: Vec<String>,
    },
    /// Deletes a job whose entry is gone.
    DeleteJob {
        job: String,
    },
    WriteWorkflow,
}

/// The `zcd ci` plan (`PlanBody::Ci`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiSpec {
    pub target: CiTarget,
    /// The zcd binary the workflow pins.
    pub pin: DistPin,
    pub changes: Vec<CiChange>,
    /// The workflow diff; empty when the file is already current.
    pub workflow: ChangeSet,
}

impl CiSpec {
    /// One line for the plan text.
    pub fn describe(&self, change: &CiChange) -> String {
        let target = &self.target;
        let provider = provider_id(&target.app);
        match change {
            CiChange::CreatePool => format!(
                "create the Workload Identity pool {POOL_ID} (shared by the CI of every zcd app \
                 in {})",
                target.project
            ),
            CiChange::UndeletePool => {
                format!(
                    "restore the Workload Identity pool {POOL_ID}, deleted less than 30 days ago"
                )
            }
            CiChange::UpdatePool => {
                format!("update the Workload Identity pool {POOL_ID} (enabled, names)")
            }
            CiChange::CreateProvider => format!(
                "create the GitHub OIDC provider {provider}: only tokens of {} (owner ID {} and \
                 repository ID {} must match)",
                target.slug(),
                target.owner_id,
                target.repository_id
            ),
            CiChange::UndeleteProvider => {
                format!("restore the provider {provider}, deleted less than 30 days ago")
            }
            CiChange::UpdateProvider => format!(
                "update the provider {provider}: only tokens of {} (owner ID {}, repository ID \
                 {}) running {WORKFLOW_PATH}; production = push / workflow_dispatch on \
                 refs/heads/{} or a schedule of the file on refs/heads/{}{}",
                target.slug(),
                target.owner_id,
                target.repository_id,
                target.deploy_branch,
                target.schedule_branch(),
                target
                    .preview_branch
                    .as_ref()
                    .map(|preview| format!(
                        "; preview = push / workflow_dispatch on refs/heads/{preview}"
                    ))
                    .unwrap_or_default()
            ),
            CiChange::Grant(grant) => format!(
                "grant {} on {} to {}",
                grant.role,
                resource_text(target, &grant.resource),
                self.member_text(&grant.member)
            ),
            CiChange::Revoke(grant) => format!(
                "remove {} on {} from {} (an older zcd granted it; deploys of this zcd version \
                 no longer need it)",
                grant.role,
                resource_text(target, &grant.resource),
                self.member_text(&grant.member)
            ),
            CiChange::EnableScheduler => format!(
                "enable {SCHEDULER_API} (scheduled rebuilds; {FREE_JOBS} jobs per billing account \
                 are free)"
            ),
            CiChange::CreateServiceAccount { account_id } => format!(
                "create the service account {}{}",
                sa_name(&target.project, account_id).email(),
                match account_id.as_str() {
                    SA_DISPATCH => " (runs the dispatch service)",
                    SA_SCHEDULER => " (signs the Cloud Scheduler calls)",
                    _ => "",
                }
            ),
            CiChange::UpdateTokenAnnotations { workflow, branch } => format!(
                "secret {}: dispatch {workflow} on {branch} (annotations only; the token stays)",
                schedule::token_secret_id(&target.app)
            ),
            CiChange::CreateDispatch { image } => format!(
                "create the Cloud Run service {DISPATCH_SERVICE} ({}): internal, runs as {}, \
                 image {image} (the kill switch's), FUNCTION_TARGET=dispatch, 0-1 instances",
                schedule::DISPATCH_REGION,
                sa_name(&target.project, SA_DISPATCH).email()
            ),
            CiChange::UpdateDispatch { changes, .. } => format!(
                "update the Cloud Run service {DISPATCH_SERVICE}: {}",
                changes.join("; ")
            ),
            CiChange::CloseDispatchIngress => {
                format!("set the ingress of {DISPATCH_SERVICE} back to internal")
            }
            CiChange::RemoveDispatchInvoker { member } => {
                format!("remove {member} as invoker of {DISPATCH_SERVICE}")
            }
            CiChange::CreateJob {
                job,
                index,
                schedule,
            } => format!(
                "create the Cloud Scheduler job {job} ({}): `{schedule}` UTC, entry {index} → \
                 {DISPATCH_SERVICE} → workflow_dispatch of {} on {}",
                schedule::DISPATCH_REGION,
                target.slug(),
                target.deploy_branch
            ),
            CiChange::UpdateJob {
                job,
                schedule,
                changes,
                ..
            } => format!(
                "update the Cloud Scheduler job {job} (`{schedule}` UTC): {}",
                changes.join("; ")
            ),
            CiChange::DeleteJob { job } => {
                format!("delete the Cloud Scheduler job {job} (its schedule entry is gone)")
            }
            CiChange::WriteWorkflow => format!("write {WORKFLOW_PATH} (diff below)"),
        }
    }

    fn member_text(&self, member: &str) -> String {
        let who = principals(&self.target);
        let slug = self.target.slug();
        if member == who.prod.0 {
            format!("production runs of {slug}")
        } else if member == who.other.0 {
            format!("preview runs of {slug}")
        } else {
            member
                .strip_prefix("serviceAccount:")
                .unwrap_or(member)
                .to_owned()
        }
    }
}

fn resource_text(target: &CiTarget, resource: &GrantResource) -> String {
    match resource {
        GrantResource::Service { region, service } => {
            format!("the Cloud Run service {service} ({region})")
        }
        GrantResource::ServiceAccount { account_id } => format!(
            "the service account {}",
            sa_name(&target.project, account_id).email()
        ),
        GrantResource::Repository {
            location,
            repository,
        } => format!("the Artifact Registry repository {repository} ({location})"),
        GrantResource::Project => format!("the project {}", target.project),
        GrantResource::Bucket { bucket } => format!("gs://{bucket}"),
        GrantResource::Secret { secret } => format!("the secret {secret}"),
    }
}

fn sa_name(project: &ProjectId, account_id: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: account_id.to_owned(),
    }
}

/// Result of [`plan_ci`].
#[derive(Debug)]
pub enum CiPlan {
    /// Identity, roles and workflow are as they should be; no plan was stored.
    UpToDate {
        spec: Box<CiSpec>,
        notes: Vec<String>,
    },
    /// A plan was stored; `zcd apply <id>` executes it.
    Planned {
        spec: Box<CiSpec>,
        notes: Vec<String>,
        stored: StoredPlan,
    },
}

/// What [`apply_ci`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiApplied {
    pub project: ProjectId,
    /// One line per executed change.
    pub done: Vec<String>,
    /// Hints after the apply (branches to commit the workflow to, propagation).
    pub notes: Vec<String>,
}

/// Why `zcd ci` failed.
#[derive(Debug, thiserror::Error)]
pub enum CiError {
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Workflow(#[from] WorkflowError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
    #[error(transparent)]
    Changes(#[from] ChangeError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("project {0} does not exist or you cannot see it")]
    ProjectMissing(ProjectId),
    #[error(
        "zcd.toml has no [deploy].branch and the repository's default branch is unknown; set \
         [deploy].branch"
    )]
    NoDeployBranch,
    /// A resource `zcd init` or the first deploy creates is missing.
    #[error("{what} does not exist: {fix}")]
    Missing { what: String, fix: String },
    #[error("refusing the plan: {0}")]
    PlanRejected(String),
    #[error("{0}")]
    Invalid(String),
}

// ---------------------------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------------------------

/// What `zcd ci` depends on, as read. Its canonical JSON is the plan's state digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Observed {
    pool: Option<PoolView>,
    provider: Option<ProviderView>,
    pub(crate) prod_service: bool,
    preview_service: Option<bool>,
    /// The preview service runs an image of `zcd-apps`: an older zcd deployed it.
    preview_unmoved: bool,
    runtime_sa: bool,
    /// `zcd-run-preview` exists; only read with `[preview]`.
    preview_sa: Option<bool>,
    /// The custom role [`CI_ROLE_ID`] exists, is not deleted, is at launch stage GA (a
    /// `DISABLED` role grants nothing) and holds its permissions.
    ci_role: bool,
    app_repository: bool,
    /// `zcd-apps-preview` exists; only read with `[preview]`.
    preview_repository: Option<bool>,
    dist_bucket: bool,
    /// The dist binary of the target version; `None` if the binary or its `.sha256` is missing.
    pub(crate) pin: Option<DistPin>,
    /// Present (`true`) or missing bindings, only for resources that exist.
    grants: Vec<(Grant, bool)>,
    /// Bindings of older zcd versions still held by this repository's principals.
    legacy: Vec<Grant>,
    /// Services of other apps that this repository's production identity deploys too (two apps
    /// from one repository): its grant on `zcd-run` stays while they need it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shared_production: Vec<String>,
    workflow_sha256: Option<String>,
    /// Scheduled rebuilds with Cloud Scheduler.
    pub(crate) schedule: ScheduleObs,
}

/// Cloud Scheduler as `zcd ci` sees it. API values enter the plan digest through their `Debug`
/// form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ScheduleObs {
    /// `cloudscheduler.googleapis.com` is on (else nothing below was listed).
    api: bool,
    /// The app's jobs (`zcd-<app>-<n>` calling the dispatch service for the app) by entry
    /// index.
    #[serde(serialize_with = "debug_text")]
    jobs: BTreeMap<usize, SchedulerJob>,
    /// Jobs with such a name that are not the app's dispatch call ([`schedule::job_app`]): zcd
    /// never rewrites or deletes them.
    foreign: BTreeMap<usize, String>,
    /// Only when the app wants Cloud Scheduler.
    pub(crate) wanted: Option<WantedObs>,
    /// Without a cloud schedule: the app's token secret is still there.
    leftover_token: bool,
}

/// What a cloud schedule depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct WantedObs {
    /// `zcd-dispatch` and `zcd-scheduler`: exists.
    accounts: BTreeMap<String, bool>,
    /// The kill switch's image as written on its service.
    killswitch_image: Option<String>,
    /// That image by digest, when its tag is the one of this zcd version.
    pub(crate) dispatch_image: Option<String>,
    #[serde(serialize_with = "debug_text")]
    dispatch: Option<Service>,
    #[serde(serialize_with = "debug_text")]
    dispatch_template: Option<TemplateSummary>,
    /// Members of `run.invoker` on the dispatch service.
    dispatch_invokers: Vec<String>,
    token: Option<TokenObs>,
    /// The secret grants of [`schedule_grants`], when the secret exists.
    grants: Vec<(Grant, bool)>,
}

/// The token secret, without its payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct TokenObs {
    enabled_versions: usize,
    annotations: BTreeMap<String, String>,
}

/// Serializes a value through its `Debug` text (plan digest of API types without serde).
fn debug_text<T: Debug, S: serde::Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format!("{value:?}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct PoolView {
    deleted: bool,
    state: String,
    display_name: String,
    description: String,
    disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProviderView {
    deleted: bool,
    state: String,
    spec: ProviderSpecView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProviderSpecView {
    display_name: String,
    description: String,
    disabled: bool,
    issuer_uri: String,
    allowed_audiences: Vec<String>,
    attribute_mapping: BTreeMap<String, String>,
    attribute_condition: Option<String>,
}

impl From<&OidcProviderSpec> for ProviderSpecView {
    fn from(spec: &OidcProviderSpec) -> Self {
        Self {
            display_name: spec.display_name.clone(),
            description: spec.description.clone(),
            disabled: spec.disabled,
            issuer_uri: spec.issuer_uri.clone(),
            allowed_audiences: spec.allowed_audiences.clone(),
            attribute_mapping: spec.attribute_mapping.clone(),
            attribute_condition: spec.attribute_condition.clone(),
        }
    }
}

fn state_text(state: &WifState) -> String {
    match state {
        WifState::Active => "ACTIVE".to_owned(),
        WifState::Deleted => "DELETED".to_owned(),
        WifState::Other(other) => other.clone(),
    }
}

pub(crate) async fn observe(
    ports: CiPorts<'_>,
    target: &CiTarget,
    repo: &dyn RepoFiles,
) -> Result<Observed, StateError> {
    let pool = ports.wif.get_pool(&target.pool()).await?;
    let provider = match &pool {
        Some(_) => ports.wif.get_provider(&target.provider()).await?,
        None => None,
    };
    let service = |name: &str| service_name(target, &target.region, name);
    let prod_service = ports
        .run
        .get_service(&service(&target.app))
        .await?
        .is_some();
    let preview = match &target.preview_branch {
        Some(_) => Some(
            ports
                .run
                .get_service(&service(&preview_service_name(&target.app)))
                .await?,
        ),
        None => None,
    };
    let preview_service = preview.as_ref().map(Option::is_some);
    // A preview an older zcd deployed runs an image of `zcd-apps` (as `zcd-run`).
    let preview_unmoved = preview
        .flatten()
        .and_then(|found| found.image)
        .and_then(|image| parse_ar_image(&image))
        .is_some_and(|image| {
            image.repository == APP_REPOSITORY && image.project == target.project.as_str()
        });
    let production_account = target.production_account_id();
    let runtime_sa = ports
        .iam
        .get_service_account(&sa_name(&target.project, &production_account))
        .await?
        .is_some();
    let preview_sa = match &target.preview_branch {
        Some(_) => Some(
            ports
                .iam
                .get_service_account(&sa_name(&target.project, SA_RUN_PREVIEW))
                .await?
                .is_some(),
        ),
        None => None,
    };
    let ci_role = ports
        .iam
        .get_custom_role(&ci_role_name(&target.project))
        .await?
        .is_some_and(|role| {
            !role.deleted
                && role.is_ga()
                && CI_ROLE_PERMISSIONS
                    .iter()
                    .all(|permission| role.spec.permissions.contains(*permission))
        });
    let app_repository = ports
        .ar
        .get_repository(&repository_name(
            target,
            target.repository_location(),
            APP_REPOSITORY,
        ))
        .await?
        .is_some();
    let preview_repository = match &target.preview_branch {
        Some(_) => Some(
            ports
                .ar
                .get_repository(&repository_name(
                    target,
                    target.repository_location(),
                    PREVIEW_REPOSITORY,
                ))
                .await?
                .is_some(),
        ),
        None => None,
    };
    let bucket = dist_bucket(target.number());
    let dist_bucket_exists = ports.buckets.get_bucket(&bucket).await?.is_some();

    let mut pin = None;
    if dist_bucket_exists {
        let (binary, sha) = target.dist_objects();
        if ports.buckets.object_info(&binary).await?.is_some()
            && let Some(object) = ports.objects.read(&sha).await?
        {
            pin = parse_sha_object(&object.bytes).map(|sha256| DistPin {
                version: target.zcd_version.clone(),
                sha256,
            });
        }
    }

    // Grants of the preview principal only once the preview service exists (it would hold
    // roles without a service to deploy, and `zcd down` would not find it).
    let preview_principal = principals(target).other.0;
    let mut grants = Vec::new();
    for grant in ci_grants(target) {
        let exists = match &grant.resource {
            _ if grant.member == preview_principal && preview_service != Some(true) => false,
            GrantResource::Service { service, .. } if *service == target.app => prod_service,
            GrantResource::Service { .. } => preview_service == Some(true),
            GrantResource::ServiceAccount { account_id } if *account_id == production_account => {
                runtime_sa
            }
            GrantResource::ServiceAccount { .. } => preview_sa == Some(true),
            GrantResource::Repository { repository, .. } if repository == APP_REPOSITORY => {
                app_repository
            }
            GrantResource::Repository { .. } => preview_repository == Some(true),
            GrantResource::Project if grant.role == ci_role_name(&target.project).role() => ci_role,
            GrantResource::Project => true,
            GrantResource::Bucket { .. } => dist_bucket_exists,
            // Secrets are only in `schedule_grants`, observed with the schedule.
            GrantResource::Secret { .. } => false,
        };
        if exists {
            let present = has_grant(ports, target, &grant).await?;
            grants.push((grant, present));
        }
    }

    let mut legacy = Vec::new();
    for grant in legacy_grants(target) {
        if has_grant(ports, target, &grant).await? {
            legacy.push(grant);
        }
    }
    // An api-neon app's production identity loses its grant on zcd-run only when no other app's
    // service still lets it deploy (the check `zcd down` makes for shared identities).
    let prod_on_shared = |grant: &Grant| {
        grant.member == principals(target).prod.0
            && grant.resource
                == GrantResource::ServiceAccount {
                    account_id: SA_RUN.to_owned(),
                }
    };
    let mut shared_production = Vec::new();
    if legacy.iter().any(prod_on_shared) {
        let prod = principals(target).prod;
        for service in ports.run.list_services(&target.project).await? {
            if service.labels.get(LABEL_PROJECT).map(String::as_str) == Some(target.app.as_str()) {
                continue;
            }
            if ports
                .run
                .iam_members(&service.name, ROLE_RUN_DEVELOPER)
                .await?
                .contains(&prod)
            {
                shared_production.push(service.name.service.clone());
            }
        }
        shared_production.sort();
        if !shared_production.is_empty() {
            legacy.retain(|grant| !prod_on_shared(grant));
        }
    }

    let workflow_sha256 = repo
        .read(&workflow::workflow_path())?
        .as_deref()
        .map(sha256_hex);
    let schedule = observe_schedule(ports, target).await?;
    Ok(Observed {
        pool: pool.map(|pool| PoolView {
            deleted: pool.state == WifState::Deleted,
            state: state_text(&pool.state),
            display_name: pool.spec.display_name,
            description: pool.spec.description,
            disabled: pool.spec.disabled,
        }),
        provider: provider.map(|provider| ProviderView {
            deleted: provider.state == WifState::Deleted,
            state: state_text(&provider.state),
            spec: ProviderSpecView::from(&provider.spec),
        }),
        prod_service,
        preview_service,
        preview_unmoved,
        runtime_sa,
        preview_sa,
        ci_role,
        app_repository,
        preview_repository,
        dist_bucket: dist_bucket_exists,
        pin,
        grants,
        shared_production,
        legacy,
        workflow_sha256,
        schedule,
    })
}

async fn observe_schedule(ports: CiPorts<'_>, target: &CiTarget) -> Result<ScheduleObs, PortError> {
    let project = &target.project;
    let api = ports
        .service_usage
        .service_state(project, SCHEDULER_API)
        .await?
        == ServiceState::Enabled;
    let mut jobs = BTreeMap::new();
    let mut foreign = BTreeMap::new();
    if api {
        for job in ports
            .scheduler
            .list_jobs(project, schedule::DISPATCH_REGION)
            .await?
        {
            if let Some(index) = schedule::job_index(&target.app, &job.name.job) {
                if schedule::job_app(project, &job).as_deref() == Some(target.app.as_str()) {
                    jobs.insert(index, job);
                } else {
                    foreign.insert(index, job.name.job);
                }
            }
        }
    }
    if target.cloud_schedule().is_empty() {
        let leftover_token = ports
            .secrets
            .get_secret(&schedule::token_secret(project, &target.app))
            .await?
            .is_some();
        return Ok(ScheduleObs {
            api,
            jobs,
            foreign,
            wanted: None,
            leftover_token,
        });
    }
    let mut accounts = BTreeMap::new();
    for account_id in [SA_DISPATCH, SA_SCHEDULER] {
        let exists = ports
            .iam
            .get_service_account(&sa_name(project, account_id))
            .await?
            .is_some();
        accounts.insert(account_id.to_owned(), exists);
    }
    let killswitch_image = ports
        .run
        .get_service(&killswitch_service(project))
        .await?
        .and_then(|service| service.image);
    let dispatch_image = match (&killswitch_image, embedded_killswitch_tag()) {
        (Some(image), Some(tag)) if image_tag(image) == Some(tag.as_str()) => ports
            .ar
            .tag_digest(&system_repository(project), KILLSWITCH_PACKAGE, &tag)
            .await?
            .map(|digest| schedule::dispatch_image(project, &digest)),
        _ => None,
    };
    let name = schedule::dispatch_service(project);
    let dispatch = ports.run.get_service(&name).await?;
    let (dispatch_template, dispatch_invokers) = match &dispatch {
        Some(_) => {
            let template = ports.run.template_summary(&name).await?;
            let mut invokers: Vec<String> = ports
                .run
                .iam_members(&name, ROLE_RUN_INVOKER)
                .await?
                .into_iter()
                .map(|member| member.0)
                .collect();
            invokers.sort();
            (template, invokers)
        }
        None => (None, Vec::new()),
    };
    let secret = schedule::token_secret(project, &target.app);
    let token = match ports.secrets.get_secret(&secret).await? {
        None => None,
        Some(found) => {
            let enabled_versions = ports
                .secrets
                .list_versions(&secret)
                .await?
                .iter()
                .filter(|version| version.state == SecretVersionState::Enabled)
                .count();
            Some(TokenObs {
                enabled_versions,
                annotations: found.annotations,
            })
        }
    };
    let mut grants = Vec::new();
    if token.is_some() {
        for grant in schedule_grants(target)
            .into_iter()
            .filter(|grant| matches!(grant.resource, GrantResource::Secret { .. }))
        {
            let present = has_grant(ports, target, &grant).await?;
            grants.push((grant, present));
        }
    }
    Ok(ScheduleObs {
        api,
        jobs,
        foreign,
        wanted: Some(WantedObs {
            accounts,
            killswitch_image,
            dispatch_image,
            dispatch,
            dispatch_template,
            dispatch_invokers,
            token,
            grants,
        }),
        leftover_token: false,
    })
}

/// The `src-<hash>` tag of the kill-switch sources in this zcd binary.
pub(crate) fn embedded_killswitch_tag() -> Option<String> {
    KillswitchSources::embedded()
        .ok()
        .map(|sources| sources.tag())
}

/// The tag of an image reference written as `<name>:<tag>` (no digest).
fn image_tag(image: &str) -> Option<&str> {
    if image.contains('@') {
        return None;
    }
    let (name, tag) = image.rsplit_once(':')?;
    (!tag.contains('/') && !name.is_empty()).then_some(tag)
}

/// The hash in a `sha256sum`-style `.sha256` object (`<hex>  zcd-<target>`).
fn parse_sha_object(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let hash = text.split_whitespace().next()?;
    is_sha256(hash).then(|| hash.to_owned())
}

fn service_name(target: &CiTarget, region: &str, service: &str) -> ServiceName {
    ServiceName {
        project: target.project.clone(),
        region: region.to_owned(),
        service: service.to_owned(),
    }
}

fn repository_name(target: &CiTarget, location: &str, repository: &str) -> RepositoryName {
    RepositoryName {
        project: target.project.clone(),
        location: location.to_owned(),
        repository: repository.to_owned(),
    }
}

async fn has_grant(
    ports: CiPorts<'_>,
    target: &CiTarget,
    grant: &Grant,
) -> Result<bool, PortError> {
    let member = Principal(grant.member.clone());
    if let GrantResource::Service { region, service } = &grant.resource {
        let name = service_name(target, region, service);
        return Ok(ports
            .run
            .iam_members(&name, &grant.role)
            .await?
            .contains(&member));
    }
    Ok(read_policy(ports, target, &grant.resource)
        .await?
        .has_member(&grant.role, &member))
}

async fn read_policy(
    ports: CiPorts<'_>,
    target: &CiTarget,
    resource: &GrantResource,
) -> Result<IamPolicy, PortError> {
    match resource {
        GrantResource::Service { .. } => Err(PortError::Unsupported {
            message: "service policies go through RunApi bindings".to_owned(),
        }),
        GrantResource::ServiceAccount { account_id } => {
            ports
                .iam
                .get_service_account_policy(&sa_name(&target.project, account_id))
                .await
        }
        GrantResource::Repository {
            location,
            repository,
        } => {
            ports
                .ar
                .get_repository_policy(&repository_name(target, location, repository))
                .await
        }
        GrantResource::Project => ports.projects.get_iam_policy(&target.project).await,
        GrantResource::Bucket { bucket } => ports.buckets.get_bucket_policy(bucket).await,
        GrantResource::Secret { secret } => {
            ports
                .secrets
                .get_secret_policy(&secret_name(target, secret))
                .await
        }
    }
}

fn secret_name(target: &CiTarget, secret: &str) -> SecretName {
    SecretName {
        project: target.project.clone(),
        secret: secret.to_owned(),
    }
}

async fn write_policy(
    ports: CiPorts<'_>,
    target: &CiTarget,
    resource: &GrantResource,
    policy: &IamPolicy,
) -> Result<(), PortError> {
    match resource {
        GrantResource::Service { .. } => Err(PortError::Unsupported {
            message: "service policies go through RunApi bindings".to_owned(),
        }),
        GrantResource::ServiceAccount { account_id } => ports
            .iam
            .set_service_account_policy(&sa_name(&target.project, account_id), policy)
            .await
            .map(drop),
        GrantResource::Repository {
            location,
            repository,
        } => ports
            .ar
            .set_repository_policy(&repository_name(target, location, repository), policy)
            .await
            .map(drop),
        GrantResource::Project => ports
            .projects
            .set_iam_policy(&target.project, policy)
            .await
            .map(drop),
        GrantResource::Bucket { bucket } => ports
            .buckets
            .set_bucket_policy(bucket, policy)
            .await
            .map(drop),
        GrantResource::Secret { secret } => ports
            .secrets
            .set_secret_policy(&secret_name(target, secret), policy)
            .await
            .map(drop),
    }
}

/// The plan's [`CurrentState`]: the same observation as [`plan_ci`].
struct CiState<'a> {
    ports: CiPorts<'a>,
    repo: &'a dyn RepoFiles,
}

#[async_trait]
impl CurrentState for CiState<'_> {
    async fn snapshot(
        &self,
        _project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        let PlanBody::Ci(spec) = body else {
            return Err(StateError::WrongKind {
                expected: "ci",
                found: body.kind(),
            });
        };
        StateSnapshot::of(&observe(self.ports, &spec.target, self.repo).await?)
    }
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

/// The changes `target` needs given `observed`; GCP only (the workflow is a separate diff).
/// `writes_workflow`: the plan also writes the workflow file, so the committed one may still pin
/// an older zcd that needs [`ROLE_SERVICE_USAGE_CONSUMER`]; that revoke waits for a later plan.
fn gcp_changes(target: &CiTarget, observed: &Observed, writes_workflow: bool) -> Vec<CiChange> {
    let mut changes = identity_changes(target, observed, writes_workflow);
    changes.extend(schedule_changes(target, &observed.schedule));
    changes
}

/// The identity changes of [`gcp_changes`]: the pool, the provider, the grants and the
/// revocations of older zcd versions' grants, without Cloud Scheduler.
pub(crate) fn identity_changes(
    target: &CiTarget,
    observed: &Observed,
    writes_workflow: bool,
) -> Vec<CiChange> {
    let mut changes = Vec::new();
    let want_pool = pool_spec();
    match &observed.pool {
        None => changes.push(CiChange::CreatePool),
        Some(pool) => {
            if pool.deleted {
                changes.push(CiChange::UndeletePool);
            }
            let same = pool.display_name == want_pool.display_name
                && pool.description == want_pool.description
                && pool.disabled == want_pool.disabled;
            if !same {
                changes.push(CiChange::UpdatePool);
            }
        }
    }
    let want_provider = ProviderSpecView::from(&provider_spec(target));
    match &observed.provider {
        None => changes.push(CiChange::CreateProvider),
        Some(provider) => {
            if provider.deleted {
                changes.push(CiChange::UndeleteProvider);
            }
            if provider.spec != want_provider {
                changes.push(CiChange::UpdateProvider);
            }
        }
    }
    changes.extend(
        observed
            .grants
            .iter()
            .filter(|(_, present)| !present)
            .map(|(grant, _)| CiChange::Grant(grant.clone())),
    );
    // After the grants, so the role that replaces a legacy one is there first.
    changes.extend(
        observed
            .legacy
            .iter()
            .filter(|grant| !(writes_workflow && waits_for_workflow(grant)))
            .cloned()
            .map(CiChange::Revoke),
    );
    changes
}

/// The Cloud Scheduler changes for `target`: shared pieces first (API, accounts, the token's
/// readers, the dispatch service, its invoker), then the app's jobs. Without a cloud schedule
/// only the deletion of the app's jobs.
pub(crate) fn schedule_changes(target: &CiTarget, obs: &ScheduleObs) -> Vec<CiChange> {
    let mut changes = Vec::new();
    let entries = target.cloud_schedule();
    let Some(wanted) = obs.wanted.as_ref().filter(|_| !entries.is_empty()) else {
        changes.extend(obs.jobs.values().map(|job| CiChange::DeleteJob {
            job: job.name.job.clone(),
        }));
        return changes;
    };
    if !obs.api {
        changes.push(CiChange::EnableScheduler);
    }
    for (account_id, exists) in &wanted.accounts {
        if !exists {
            changes.push(CiChange::CreateServiceAccount {
                account_id: account_id.clone(),
            });
        }
    }
    changes.extend(
        wanted
            .grants
            .iter()
            .filter(|(_, present)| !present)
            .map(|(grant, _)| CiChange::Grant(grant.clone())),
    );
    if let Some(token) = &wanted.token {
        let workflow = schedule::workflow_file();
        let same = token
            .annotations
            .get(ANNOTATION_WORKFLOW)
            .map(String::as_str)
            == Some(workflow)
            && token.annotations.get(ANNOTATION_REF) == Some(&target.deploy_branch);
        if !same {
            changes.push(CiChange::UpdateTokenAnnotations {
                workflow: workflow.to_owned(),
                branch: target.deploy_branch.clone(),
            });
        }
    }
    // `require` refuses a plan without the image, so it is there whenever changes are planned.
    let image = wanted.dispatch_image.clone().unwrap_or_default();
    let scheduler = schedule::account(&target.project, SA_SCHEDULER).member().0;
    match &wanted.dispatch {
        None => changes.push(CiChange::CreateDispatch {
            image: image.clone(),
        }),
        Some(service) => {
            let summary = schedule::dispatch_summary(&target.project, &image);
            let mut differences = wanted.dispatch_template.as_ref().map_or_else(
                || vec!["the template cannot be read; write it again".to_owned()],
                |live| template_differences(live, &summary),
            );
            differences.extend(service_scaling_difference(&service.scaling));
            if !differences.is_empty() {
                changes.push(CiChange::UpdateDispatch {
                    image: image.clone(),
                    changes: differences,
                });
            }
            if service.ingress != Ingress::Internal {
                changes.push(CiChange::CloseDispatchIngress);
            }
            // Only the jobs' identity may start rebuilds: every other invoker goes.
            for member in &wanted.dispatch_invokers {
                if *member != scheduler {
                    changes.push(CiChange::RemoveDispatchInvoker {
                        member: member.clone(),
                    });
                }
            }
        }
    }
    if wanted.dispatch.is_none() || !wanted.dispatch_invokers.contains(&scheduler) {
        changes.extend(
            schedule_grants(target)
                .into_iter()
                .filter(|grant| matches!(grant.resource, GrantResource::Service { .. }))
                .map(CiChange::Grant),
        );
    }
    let uri = wanted
        .dispatch
        .as_ref()
        .and_then(|service| service.uri.clone());
    for (offset, entry) in entries.iter().enumerate() {
        let index = offset + 1;
        let job = schedule::job_id(&target.app, index);
        match obs.jobs.get(&index) {
            None => changes.push(CiChange::CreateJob {
                job,
                index,
                schedule: entry.clone(),
            }),
            Some(live) => {
                let differences = match &uri {
                    Some(uri) => schedule::job_differences(
                        live,
                        &schedule::job_spec(&target.project, &target.app, index, entry, uri),
                    ),
                    None => vec![format!("call the new {DISPATCH_SERVICE}")],
                };
                if !differences.is_empty() {
                    changes.push(CiChange::UpdateJob {
                        job,
                        index,
                        schedule: entry.clone(),
                        changes: differences,
                    });
                }
            }
        }
    }
    changes.extend(
        obs.jobs
            .iter()
            .filter(|(index, _)| **index > entries.len())
            .map(|(_, job)| CiChange::DeleteJob {
                job: job.name.job.clone(),
            }),
    );
    changes
}

/// A legacy binding that older zcd versions still use from CI: the quota role, and the preview
/// principal's roles on `zcd-run` and `zcd-apps` (an older zcd deploys the preview as `zcd-run`
/// into `zcd-apps`). `roles/browser` does not wait, since `zcdCiDeploy` grants the one
/// permission an older zcd needs of it.
fn waits_for_workflow(grant: &Grant) -> bool {
    grant.role == ROLE_SERVICE_USAGE_CONSUMER || grant.resource != GrantResource::Project
}

/// Refuses a target whose required resources are missing; returns the dist binary to pin.
fn require(target: &CiTarget, observed: &Observed) -> Result<DistPin, CiError> {
    let pin = require_setup(target, observed)?;
    if !observed.prod_service {
        return Err(CiError::Missing {
            what: format!("the Cloud Run service {} ({})", target.app, target.region),
            fix: "deploy once with `zcd deploy` (a human creates the service and its public \
                  access), then run `zcd ci` again"
                .to_owned(),
        });
    }
    require_jobs(target, &observed.schedule)?;
    Ok(pin)
}

/// The part of [`require`] that `zcd init` makes: accounts, the CI role, the image repositories
/// and the dist binary to pin. The app's service may still be missing.
pub(crate) fn require_setup(target: &CiTarget, observed: &Observed) -> Result<DistPin, CiError> {
    let missing = |what: String, fix: &str| {
        Err(CiError::Missing {
            what,
            fix: fix.to_owned(),
        })
    };
    if !observed.runtime_sa && target.own_runtime_account {
        return missing(
            format!(
                "the service account {} in {} (the app's own runtime account: an api-neon, \
                 api-firestore or api-postgres-micro app, or an app with [secrets], runs as it, \
                 and only it reads the database secret or the app secrets or holds the \
                 Firestore role)",
                target.production_account_id(),
                target.project
            ),
            "run `zcd neon link <neon-project-id>` (api-neon), `zcd firestore init` \
             (api-firestore), `zcd postgres init` (api-postgres-micro) or `zcd secret set <app> \
             <NAME>` (an app with [secrets]) first: it creates the account",
        );
    }
    if !observed.runtime_sa {
        return missing(
            format!("the service account {SA_RUN} in {}", target.project),
            "run `zcd init` first",
        );
    }
    if !observed.ci_role {
        return missing(
            format!(
                "the custom role {CI_ROLE_ID} ({}, launch stage GA) in {}",
                CI_ROLE_PERMISSIONS.join(", "),
                target.project
            ),
            "run `zcd init` first",
        );
    }
    if !observed.app_repository {
        return missing(
            format!(
                "the Artifact Registry repository {APP_REPOSITORY} in {}",
                target.repository_location()
            ),
            "run `zcd init` first (with --region if the app runs elsewhere)",
        );
    }
    // Previews run as their own account with images in their own repository (`zcd init` of
    // this zcd version makes both).
    if observed.preview_sa == Some(false) {
        return missing(
            format!(
                "the service account {SA_RUN_PREVIEW} in {} (previews run as it)",
                target.project
            ),
            "run `zcd init` first",
        );
    }
    if observed.preview_repository == Some(false) {
        return missing(
            format!(
                "the Artifact Registry repository {PREVIEW_REPOSITORY} in {} (preview images)",
                target.repository_location()
            ),
            "run `zcd init` first (with --region if the app runs elsewhere)",
        );
    }
    if !observed.dist_bucket {
        return missing(
            format!("the bucket gs://{}", dist_bucket(target.number())),
            "run `zcd init` first",
        );
    }
    let Some(pin) = observed.pin.clone() else {
        let (binary, _) = target.dist_objects();
        return missing(
            format!(
                "zcd {} in gs://{}/{} (or its .sha256)",
                target.zcd_version, binary.bucket, binary.object
            ),
            "run `zcd init` with the release build of this zcd version (it uploads that build), \
             then `zcd ci` again to update the pin",
        );
    };
    Ok(pin)
}

/// The part of [`require`] about scheduled rebuilds: the token, the kill-switch image, and no
/// job of another tool under the name of one of the app's jobs.
pub(crate) fn require_jobs(target: &CiTarget, schedule: &ScheduleObs) -> Result<(), CiError> {
    if let Some(wanted) = &schedule.wanted {
        require_schedule(target, wanted)?;
    }
    // A job of another tool in the place of one of the app's jobs: never overwritten.
    let entries = target.cloud_schedule().len();
    if let Some((_, job)) = schedule
        .foreign
        .iter()
        .find(|(index, _)| **index <= entries)
    {
        return Err(CiError::Invalid(format!(
            "the Cloud Scheduler job {job} ({}) has the name zcd gives a scheduled rebuild of \
             {}, but it does not call {DISPATCH_SERVICE} for {}: zcd does not overwrite it. If \
             nothing needs it, delete it (`gcloud scheduler jobs delete {job} --location {} \
             --project {}`), then run `zcd ci` again",
            schedule::DISPATCH_REGION,
            target.app,
            target.app,
            schedule::DISPATCH_REGION,
            target.project
        )));
    }
    Ok(())
}

/// A cloud schedule needs the token secret (with a version, for this repository) and the
/// kill switch running the image of this zcd version (the dispatch service runs it too).
fn require_schedule(target: &CiTarget, wanted: &WantedObs) -> Result<(), CiError> {
    let secret = schedule::token_secret_id(&target.app);
    let slug = target.slug();
    let set_token = format!(
        "run `zcd ci --set-github-token` yourself, in your own terminal (never paste the token \
         into a chat): it asks for {}, checks it with GitHub and stores it in Secret Manager. \
         Then run `zcd ci` again",
        schedule::token_scope(&slug)
    );
    match &wanted.token {
        None => {
            return Err(CiError::Missing {
                what: format!(
                    "the GitHub token for scheduled rebuilds (secret {secret} in {})",
                    target.project
                ),
                fix: set_token,
            });
        }
        Some(token) if token.enabled_versions == 0 => {
            return Err(CiError::Missing {
                what: format!("an enabled version of the secret {secret} (the GitHub token)"),
                fix: set_token,
            });
        }
        Some(token) if token.annotations.get(ANNOTATION_REPO) != Some(&slug) => {
            return Err(CiError::Missing {
                what: format!(
                    "a GitHub token for {slug} (the secret {secret} holds one for {})",
                    token
                        .annotations
                        .get(ANNOTATION_REPO)
                        .map_or("no repository", String::as_str)
                ),
                fix: set_token,
            });
        }
        Some(_) => {}
    }
    if wanted.dispatch_image.is_none() {
        let running = wanted
            .killswitch_image
            .as_deref()
            .unwrap_or("no kill-switch service");
        return Err(CiError::Missing {
            what: format!(
                "the kill-switch image of this zcd version (with the dispatch handler of \
                 scheduled rebuilds) in {}; it runs {running}",
                target.project
            ),
            fix: format!(
                "run `zcd init --project {}` first (it builds and deploys that image), then \
                 `zcd ci` again",
                target.project
            ),
        });
    }
    Ok(())
}

/// The workflow change set for `target` with `pin` (reads only).
fn workflow_changes(
    target: &CiTarget,
    pin: &DistPin,
    repo: &dyn RepoFiles,
    protected: &[RepoPath],
) -> Result<ChangeSet, CiError> {
    let proposal = workflow::workflow_proposal(repo, &target.workflow(pin))?;
    Ok(ChangeSet::plan(repo, vec![proposal], protected)?)
}

fn notes(
    target: &CiTarget,
    observed: &Observed,
    writes_workflow: bool,
    now: SystemTime,
    jobs: Option<&Result<JobTotal, String>>,
) -> Vec<String> {
    let mut notes = Vec::new();
    if observed.preview_service == Some(false) {
        notes.push(format!(
            "The preview service {} does not exist yet, so CI cannot deploy the preview: deploy \
             it once by hand, then run `zcd ci` again to grant CI access to it.",
            preview_service_name(&target.app)
        ));
    }
    if observed.preview_unmoved {
        notes.push(format!(
            "The preview service {} still runs an image of {APP_REPOSITORY} as an older zcd \
             deployed it: run `zcd deploy --preview` once on your machine. That deploy moves it \
             to its own account {SA_RUN_PREVIEW} and repository {PREVIEW_REPOSITORY}; CI \
             refuses to deploy the preview until then.",
            preview_service_name(&target.app)
        ));
    }
    if target.default_branch.is_none() && !target.github_schedule().is_empty() {
        notes.push(format!(
            "The repository's default branch is unknown: scheduled runs get production access \
             only if it is {} (GitHub runs schedules from the default branch's file).",
            target.deploy_branch
        ));
    }
    let mut branches: Vec<&str> = Vec::new();
    for branch in [
        target.default_branch.as_deref(),
        Some(target.deploy_branch.as_str()),
        target.preview_branch.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !branches.contains(&branch) {
            branches.push(branch);
        }
    }
    let branches = branches.join(", ");
    notes.push(format!(
        "Commit {WORKFLOW_PATH} on {branches}: a push runs the file of the pushed branch, a \
         schedule the one on the default branch."
    ));
    if writes_workflow
        && observed
            .legacy
            .iter()
            .any(|grant| grant.role == ROLE_SERVICE_USAGE_CONSUMER)
    {
        notes.push(format!(
            "{ROLE_SERVICE_USAGE_CONSUMER} stays on this repository's CI for now: committed \
             workflow files that pin an older zcd still need it. Commit {WORKFLOW_PATH} on \
             {branches}, then run `zcd ci` again to remove the old quota role."
        ));
    }
    let prod = principals(target).prod.0;
    if !observed.shared_production.is_empty() {
        notes.push(format!(
            "Production CI of {} keeps {ROLE_SA_USER} on {SA_RUN}: it also deploys {} (another \
             app from the same repository), which runs as {SA_RUN}. This app's production runs \
             as its own account {}.",
            target.slug(),
            observed.shared_production.join(", "),
            target.production_account_id()
        ));
    }
    if writes_workflow
        && observed
            .legacy
            .iter()
            .any(|grant| grant.member == prod && grant.resource != GrantResource::Project)
    {
        notes.push(format!(
            "Production CI keeps {ROLE_SA_USER} on {SA_RUN} for now: a committed workflow that \
             pins an older zcd deploys production as {SA_RUN}. Commit {WORKFLOW_PATH} on \
             {branches}, then run `zcd ci` again to remove it; from then on production CI acts \
             only as {}.",
            target.production_account_id()
        ));
    }
    if writes_workflow
        && observed
            .legacy
            .iter()
            .any(|grant| grant.member != prod && grant.resource != GrantResource::Project)
    {
        notes.push(format!(
            "Preview runs keep {ROLE_SA_USER} on {SA_RUN} and {ROLE_AR_REPO_ADMIN} on \
             {APP_REPOSITORY} for now: a committed workflow that pins an older zcd deploys the \
             preview with them. Commit {WORKFLOW_PATH} on {branches}, then run `zcd ci` again to \
             remove them; from then on a push to the preview branch reaches neither production's \
             runtime account nor its images."
        ));
    }
    let (schedule, deploy) = (target.schedule_branch(), target.deploy_branch.as_str());
    notes.push(if schedule == deploy {
        format!(
            "Pushes, manual and scheduled runs deploy production from {deploy}: protect {deploy} \
             in the GitHub repository settings (branch protection)."
        )
    } else {
        format!(
            "Pushes and manual runs on {deploy} and scheduled runs with the workflow file of \
             {schedule} deploy production: protect both branches in the GitHub repository \
             settings (branch protection)."
        )
    });
    if let Some(preview) = &target.preview_branch {
        notes.push(format!(
            "Pushes and manual runs on {preview} deploy the preview {} and run its code behind \
             the preview password: protect {preview} too, like {deploy}.",
            preview_service_name(&target.app)
        ));
    }
    notes.extend(schedule_notes(target, &observed.schedule, now, jobs));
    notes.push(
        "New Workload Identity settings and IAM bindings can take a few minutes before a CI run \
         can use them."
            .to_owned(),
    );
    notes
}

/// Cloud Scheduler jobs of every zcd project, every location, for the cost note. Not part of
/// the plan's state: other projects change on their own.
#[derive(Debug, Clone, PartialEq, Eq)]
struct JobTotal {
    /// Counted now.
    now: usize,
    /// After the planned creations and deletions.
    after: usize,
    /// Per project, for people.
    counts: String,
}

/// [`JobTotal`] with `changes` still to run; `None` without a cloud schedule. A failed count is
/// only a note: nothing depends on it.
async fn job_total(
    ports: CiPorts<'_>,
    target: &CiTarget,
    changes: &[CiChange],
) -> Option<Result<JobTotal, String>> {
    if target.cloud_schedule().is_empty() {
        return None;
    }
    let counted = match schedule::zcd_projects(ports.projects, &target.project).await {
        Ok(projects) => schedule::count_jobs(ports.scheduler, &projects).await,
        Err(err) => Err(err),
    };
    Some(counted.map_err(|err| err.to_string()).map(|counts| {
        let now: usize = counts.iter().map(|(_, count)| count).sum();
        let created = changes
            .iter()
            .filter(|change| matches!(change, CiChange::CreateJob { .. }))
            .count();
        let deleted = changes
            .iter()
            .filter(|change| matches!(change, CiChange::DeleteJob { .. }))
            .count();
        JobTotal {
            now,
            after: (now + created).saturating_sub(deleted),
            counts: schedule::job_counts_text(&counts),
        }
    }))
}

fn schedule_notes(
    target: &CiTarget,
    obs: &ScheduleObs,
    now: SystemTime,
    jobs: Option<&Result<JobTotal, String>>,
) -> Vec<String> {
    let mut notes = Vec::new();
    let entries = target.cloud_schedule();
    // Foreign jobs in a place the plan needs are refused in `require`; these are only named.
    for (_, job) in obs
        .foreign
        .iter()
        .filter(|(index, _)| **index > entries.len())
    {
        notes.push(format!(
            "The Cloud Scheduler job {job} ({}) has the name zcd gives a scheduled rebuild of {}, \
             but it does not call {DISPATCH_SERVICE} for {}: zcd leaves it alone; delete it by \
             hand if nothing needs it.",
            schedule::DISPATCH_REGION,
            target.app,
            target.app
        ));
    }
    if entries.is_empty() {
        if obs.leftover_token {
            let secret = schedule::token_secret_id(&target.app);
            notes.push(format!(
                "{} has no Cloud Scheduler rebuilds, but its GitHub token stays in the secret \
                 {secret} (zcd ci never deletes it). If it will not use them again, delete the \
                 secret with `gcloud secrets delete {secret} --project {}` and revoke the token \
                 on GitHub (Settings → Developer settings → Fine-grained tokens); `zcd down {}` \
                 deletes the secret too.",
                target.app, target.project, target.app
            ));
        }
        return notes;
    }
    let default = target.default_branch.as_deref().map_or_else(
        || "the default branch".to_owned(),
        |branch| format!("the default branch {branch}"),
    );
    let counted = match jobs {
        Some(Ok(total)) if total.after != total.now => format!(
            " The zcd projects have {} job(s) now ({}), {} after this plan.",
            total.now, total.counts, total.after
        ),
        Some(Ok(total)) => format!(
            " The zcd projects have {} job(s) ({}).",
            total.now, total.counts
        ),
        Some(Err(err)) => format!(" zcd could not count the jobs of the zcd projects ({err})."),
        None => String::new(),
    };
    notes.push(format!(
        "Scheduled rebuilds: {} Cloud Scheduler job(s) in {} call {DISPATCH_SERVICE}, which starts \
         {WORKFLOW_PATH} on {} with trigger=schedule (production, no build cache). GitHub \
         dispatches a workflow only when the file is on {default} too. Cloud Scheduler bills per \
         job: {FREE_JOBS} per billing account are free, each further one costs $0.10 per 31 days \
         ($0.003 a day).{counted} Jobs of non-zcd projects on the same billing account count too.",
        entries.len(),
        schedule::DISPATCH_REGION,
        target.deploy_branch
    ));
    for job in obs.jobs.values() {
        if matches!(job.state, JobState::Paused | JobState::Disabled) {
            notes.push(format!(
                "The Cloud Scheduler job {} is {:?} and does not run, but still counts as a \
                 billed job; `zcd ci` leaves its state alone (resume it with `gcloud scheduler \
                 jobs resume {} --location {} --project {}`).",
                job.name.job, job.state, job.name.job, job.name.location, target.project
            ));
        }
    }
    let expires = obs
        .wanted
        .as_ref()
        .and_then(|wanted| wanted.token.as_ref())
        .and_then(|token| token.annotations.get(schedule::ANNOTATION_EXPIRES));
    if let Some(expires) = expires
        && let Some(days) = schedule::days_until(expires, now)
        && days <= TOKEN_WARN_DAYS
    {
        notes.push(format!(
            "The GitHub token of the scheduled rebuilds expires on {expires}: create a new one and \
             run `zcd ci --set-github-token` yourself, in your own terminal."
        ));
    }
    notes
}

/// The target from the request and the project: region from `zcd.toml`, else the project label
/// `zcd-region`, else the default.
async fn resolve_target(ports: CiPorts<'_>, request: &CiRequest) -> Result<CiTarget, CiError> {
    let project = ports
        .projects
        .get_project(&request.project)
        .await?
        .ok_or_else(|| CiError::ProjectMissing(request.project.clone()))?;
    let manifest = &request.manifest;
    // Like `zcd deploy`: the service runs where zcd.toml or the recipe says, the images stay in
    // the project region.
    let project_region = project
        .labels
        .get(LABEL_REGION)
        .cloned()
        .unwrap_or_else(|| DEFAULT_REGION.to_owned());
    let region = manifest
        .region
        .clone()
        .or_else(|| manifest.recipe.required_region().map(str::to_owned))
        .unwrap_or_else(|| project_region.clone());
    let deploy_branch = manifest
        .deploy
        .branch
        .clone()
        .or_else(|| request.default_branch.clone())
        .ok_or(CiError::NoDeployBranch)?;
    let target = CiTarget {
        project: request.project.clone(),
        project_number: project.number.0,
        app: manifest.name.clone(),
        owner: request.github.owner.clone(),
        repo: request.github.repo.clone(),
        owner_id: request.github_ids.owner_id,
        repository_id: request.github_ids.repository_id,
        repository_region: if project_region == region {
            String::new()
        } else {
            project_region
        },
        region,
        deploy_branch,
        preview_branch: manifest.preview.as_ref().map(|p| p.branch.clone()),
        schedule: manifest.deploy.schedule.clone(),
        zcd_version: request.zcd_version.clone(),
        default_branch: request.default_branch.clone(),
        scheduler: manifest.deploy.scheduler,
        own_runtime_account: super::app_account::needs_own_account(manifest),
    };
    target.check()?;
    if target.preview_branch.as_deref() == Some(target.deploy_branch.as_str()) {
        return Err(CiError::Invalid(format!(
            "[preview].branch `{}` is the deploy branch; preview and production must deploy \
             from different branches",
            target.deploy_branch
        )));
    }
    Ok(target)
}

/// `zcd ci`: observes, and stores a plan when anything differs. Writes nothing but the plan.
pub async fn plan_ci(
    ports: CiPorts<'_>,
    request: &CiRequest,
    repo: &dyn RepoFiles,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<CiPlan, CiError> {
    let target = resolve_target(ports, request).await?;
    let observed = observe(ports, &target, repo).await?;
    let pin = require(&target, &observed)?;
    let protected = protected_paths(&request.manifest)?;
    let workflow = workflow_changes(&target, &pin, repo, &protected)?;
    let writes_workflow = !workflow.is_empty();
    let mut changes = gcp_changes(&target, &observed, writes_workflow);
    if writes_workflow {
        changes.push(CiChange::WriteWorkflow);
    }
    let jobs = job_total(ports, &target, &changes).await;
    let notes = notes(&target, &observed, writes_workflow, now, jobs.as_ref());
    let spec = Box::new(CiSpec {
        target,
        pin,
        changes,
        workflow,
    });
    if spec.changes.is_empty() {
        return Ok(CiPlan::UpToDate { spec, notes });
    }
    let snapshot = StateSnapshot::of(&observed)?;
    let stored = store_plan(
        &spec.target.project,
        PlanBody::Ci(spec.clone()),
        snapshot,
        store,
        now,
    )?;
    Ok(CiPlan::Planned {
        spec,
        notes,
        stored,
    })
}

// ---------------------------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------------------------

/// `zcd apply <plan-id>` for a CI plan: refuses another project, an expired plan, drift and a
/// plan whose changes are not what zcd computes for its target, then writes Google Cloud and,
/// last, the workflow. The plan is deleted once it ran.
pub async fn apply_ci(
    ports: CiPorts<'_>,
    repo: &dyn RepoFiles,
    store: &dyn PlanStore,
    id: &PlanId,
    target_project: Option<&ProjectId>,
    now: SystemTime,
) -> Result<CiApplied, CiError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Ci(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "ci",
            found: plan.body.kind(),
        }
        .into());
    };
    let target = &spec.target;
    if target.project != plan.project {
        return Err(CiError::PlanRejected(format!(
            "it is for project {}, stored for {}",
            target.project, plan.project
        )));
    }
    target.check()?;
    spec.pin.check()?;
    check_workflow_set(spec, repo)?;
    verify_for_apply(
        id,
        &plan,
        target_project.unwrap_or(&plan.project),
        &CiState { ports, repo },
        now,
    )
    .await?;

    // The changes must be exactly what zcd computes for this target now (an edited plan file
    // cannot add a grant or loosen the provider).
    let observed = observe(ports, target, repo).await?;
    if require(target, &observed)? != spec.pin {
        return Err(CiError::PlanRejected(
            "its pinned zcd binary is not the one in the dist bucket".to_owned(),
        ));
    }
    let writes_workflow = !spec.workflow.is_empty();
    let mut expected = gcp_changes(target, &observed, writes_workflow);
    let rendered = workflow::render(&target.workflow(&spec.pin))?;
    if writes_workflow {
        expected.push(CiChange::WriteWorkflow);
        if spec.workflow.changes[0].after.as_deref() != Some(rendered.as_str()) {
            return Err(CiError::PlanRejected(
                "its workflow is not the one zcd renders for its target".to_owned(),
            ));
        }
    } else if repo
        .read(&workflow::workflow_path())
        .map_err(ChangeError::from)?
        .as_deref()
        != Some(rendered.as_bytes())
    {
        // Without the write, the quota role's removal would be expected as well.
        return Err(CiError::PlanRejected(
            "it leaves out the workflow change zcd computes for its target".to_owned(),
        ));
    }
    if expected != spec.changes {
        return Err(CiError::PlanRejected(
            "its changes are not the ones zcd computes for its target".to_owned(),
        ));
    }

    let result = execute(ports, spec, repo).await;
    store.remove(id).map_err(ApplyError::Store)?;
    let done = result?;
    let jobs = job_total(ports, target, &[]).await;
    Ok(CiApplied {
        project: target.project.clone(),
        done,
        notes: notes(target, &observed, writes_workflow, now, jobs.as_ref()),
    })
}

/// The workflow change set may touch only [`WORKFLOW_PATH`] of the repository it was made for.
fn check_workflow_set(spec: &CiSpec, repo: &dyn RepoFiles) -> Result<(), CiError> {
    let set = &spec.workflow;
    if set.repository != repo.id() {
        return Err(ChangeError::WrongRepository {
            planned: set.repository.clone(),
            actual: repo.id(),
        }
        .into());
    }
    let only_workflow = set.changes.len() <= 1
        && set
            .changes
            .iter()
            .all(|change| change.path.as_str() == WORKFLOW_PATH && change.after.is_some());
    if !only_workflow {
        return Err(CiError::PlanRejected(format!(
            "its repository changes touch more than {WORKFLOW_PATH}"
        )));
    }
    set.check_allowed(&[])?;
    Ok(())
}

pub(crate) async fn execute(
    ports: CiPorts<'_>,
    spec: &CiSpec,
    repo: &dyn RepoFiles,
) -> Result<Vec<String>, CiError> {
    let total = spec.changes.len();
    let mut done = Vec::new();
    let mut state = ExecState::default();
    for (index, change) in spec.changes.iter().enumerate() {
        let mut attempt = 1;
        loop {
            match run_change(ports, spec, repo, change, &mut state).await {
                Ok(()) => break,
                // Right after their creation, an account named as a member (or as a runtime or
                // OIDC identity) is refused for a few seconds, and a just-enabled API answers
                // SERVICE_DISABLED for up to a minute. Nothing changed; the same request
                // succeeds later.
                Err(CiError::Port(err))
                    if attempt < BILLING_PROPAGATION_ATTEMPTS && state.settling(&err) =>
                {
                    let reason = format!(
                        "step {}/{total} waits for a service account or API this apply has just \
                         created: waiting {} s ({attempt}/{})",
                        index + 1,
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
        if matches!(change, CiChange::EnableScheduler) {
            state.enabled_now = true;
        }
        done.push(spec.describe(change));
    }
    Ok(done)
}

/// What earlier steps of the same apply did.
#[derive(Default)]
struct ExecState {
    /// E-mails of the service accounts this apply created.
    created: Vec<String>,
    /// Cloud Scheduler was enabled by this apply.
    enabled_now: bool,
    /// URL of the dispatch service, once known.
    dispatch_uri: Option<String>,
}

impl ExecState {
    fn settling(&self, err: &PortError) -> bool {
        names_new_account(err, &self.created)
            || (self.enabled_now
                && matches!(err, PortError::ServiceDisabled { service, .. }
                    if service.contains(SCHEDULER_API)))
    }
}

async fn run_change(
    ports: CiPorts<'_>,
    spec: &CiSpec,
    repo: &dyn RepoFiles,
    change: &CiChange,
    state: &mut ExecState,
) -> Result<(), CiError> {
    let target = &spec.target;
    let project = &target.project;
    let dispatch = schedule::dispatch_service(project);
    match change {
        CiChange::CreatePool => {
            ports.wif.create_pool(&target.pool(), &pool_spec()).await?;
        }
        CiChange::UndeletePool => {
            ports.wif.undelete_pool(&target.pool()).await?;
        }
        CiChange::UpdatePool => {
            ports.wif.update_pool(&target.pool(), &pool_spec()).await?;
        }
        CiChange::CreateProvider => {
            ports
                .wif
                .create_provider(&target.provider(), &provider_spec(target))
                .await?;
        }
        CiChange::UndeleteProvider => {
            ports.wif.undelete_provider(&target.provider()).await?;
        }
        CiChange::UpdateProvider => {
            ports
                .wif
                .update_provider(&target.provider(), &provider_spec(target))
                .await?;
        }
        CiChange::Grant(grant) => add_grant(ports, target, grant).await?,
        CiChange::Revoke(grant) => remove_grant(ports, target, grant).await?,
        CiChange::EnableScheduler => {
            ports
                .service_usage
                .batch_enable(project, &[SCHEDULER_API.to_owned()])
                .await?;
        }
        CiChange::CreateServiceAccount { account_id } => {
            let name = sa_name(project, account_id);
            let (display_name, description) = match account_id.as_str() {
                SA_DISPATCH => (
                    "zcd dispatch",
                    "Runs zcd-dispatch: reads the GitHub token secrets of scheduled rebuilds",
                ),
                _ => (
                    "zcd scheduler",
                    "Identity of zcd's Cloud Scheduler jobs: may only invoke zcd-dispatch",
                ),
            };
            let new = NewServiceAccount {
                display_name: display_name.to_owned(),
                description: description.to_owned(),
            };
            match ports.iam.create_service_account(&name, &new).await {
                Ok(_) | Err(PortError::AlreadyExists { .. }) => {}
                Err(err) => return Err(err.into()),
            }
            state.created.push(name.email());
        }
        CiChange::UpdateTokenAnnotations { workflow, branch } => {
            let name = schedule::token_secret(project, &target.app);
            let secret =
                ports
                    .secrets
                    .get_secret(&name)
                    .await?
                    .ok_or_else(|| PortError::NotFound {
                        resource: name.secret.clone(),
                    })?;
            let mut annotations = secret.annotations;
            annotations.insert(ANNOTATION_WORKFLOW.to_owned(), workflow.clone());
            annotations.insert(ANNOTATION_REF.to_owned(), branch.clone());
            ports.secrets.set_annotations(&name, &annotations).await?;
        }
        CiChange::CreateDispatch { image } => {
            let new = NewService {
                template: schedule::dispatch_template(project, image),
                ingress: Ingress::Internal,
                labels: schedule::dispatch_labels(),
            };
            let service = match ports.run.create_service(&dispatch, &new).await {
                Ok(service) => service,
                Err(PortError::AlreadyExists { .. }) => ports
                    .run
                    .get_service(&dispatch)
                    .await?
                    .ok_or_else(|| PortError::NotFound {
                        resource: DISPATCH_SERVICE.to_owned(),
                    })?,
                Err(err) => return Err(err.into()),
            };
            state.dispatch_uri = service.uri;
        }
        CiChange::UpdateDispatch { image, .. } => {
            let service = ports
                .run
                .update_template(
                    &dispatch,
                    &schedule::dispatch_template(project, image),
                    &[],
                    ServiceScalingWrite::Reset,
                )
                .await?;
            state.dispatch_uri = service.uri;
        }
        CiChange::CloseDispatchIngress => {
            ports.run.set_ingress(&dispatch, Ingress::Internal).await?;
        }
        CiChange::RemoveDispatchInvoker { member } => {
            ports
                .run
                .remove_iam_binding(&dispatch, ROLE_RUN_INVOKER, &Principal(member.clone()))
                .await?;
        }
        CiChange::CreateJob {
            index, schedule, ..
        }
        | CiChange::UpdateJob {
            index, schedule, ..
        } => {
            let uri = dispatch_uri(ports, project, state).await?;
            let name = schedule::job_name(project, &target.app, *index);
            let wanted = schedule::job_spec(project, &target.app, *index, schedule, &uri);
            let created = match change {
                CiChange::CreateJob { .. } => ports.scheduler.create_job(&name, &wanted).await,
                _ => ports.scheduler.update_job(&name, &wanted).await,
            };
            match created {
                Ok(_) => {}
                // An earlier, interrupted apply made it: write it again.
                Err(PortError::AlreadyExists { .. }) => {
                    ports.scheduler.update_job(&name, &wanted).await?;
                }
                Err(err) => return Err(err.into()),
            }
        }
        CiChange::DeleteJob { job } => {
            let name = crate::ports::JobName {
                project: project.clone(),
                location: schedule::DISPATCH_REGION.to_owned(),
                job: job.clone(),
            };
            match ports.scheduler.delete_job(&name).await {
                Ok(()) | Err(PortError::NotFound { .. }) => {}
                Err(err) => return Err(err.into()),
            }
        }
        CiChange::WriteWorkflow => {
            spec.workflow.apply(repo, &[])?;
        }
    }
    Ok(())
}

/// The dispatch service's URL: from the step that created or updated it, else read.
async fn dispatch_uri(
    ports: CiPorts<'_>,
    project: &ProjectId,
    state: &mut ExecState,
) -> Result<String, CiError> {
    if let Some(uri) = &state.dispatch_uri {
        return Ok(uri.clone());
    }
    let uri = ports
        .run
        .get_service(&schedule::dispatch_service(project))
        .await?
        .and_then(|service| service.uri)
        .ok_or_else(|| CiError::Missing {
            what: format!("the URL of the Cloud Run service {DISPATCH_SERVICE}"),
            fix: "wait until the service is ready, then run `zcd ci` again".to_owned(),
        })?;
    state.dispatch_uri = Some(uri.clone());
    Ok(uri)
}

async fn add_grant(ports: CiPorts<'_>, target: &CiTarget, grant: &Grant) -> Result<(), CiError> {
    let member = Principal(grant.member.clone());
    if let GrantResource::Service { region, service } = &grant.resource {
        let name = service_name(target, region, service);
        ports
            .run
            .add_iam_binding(&name, &grant.role, &member)
            .await?;
        return Ok(());
    }
    for _ in 0..IAM_ATTEMPTS {
        let mut policy = read_policy(ports, target, &grant.resource).await?;
        if !policy.add_member(&grant.role, &member) {
            return Ok(());
        }
        match write_policy(ports, target, &grant.resource, &policy).await {
            Ok(()) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(PortError::Conflict {
        resource: format!("IAM policy of {}", resource_text(target, &grant.resource)),
    }
    .into())
}

/// Removes `grant.member` from the unconditional binding of `grant.role` (read-modify-write with
/// the etag); nothing else of the policy changes.
async fn remove_grant(ports: CiPorts<'_>, target: &CiTarget, grant: &Grant) -> Result<(), CiError> {
    let member = Principal(grant.member.clone());
    for _ in 0..IAM_ATTEMPTS {
        let mut policy = read_policy(ports, target, &grant.resource).await?;
        if !policy.remove_member(&grant.role, &member) {
            return Ok(());
        }
        match write_policy(ports, target, &grant.resource, &policy).await {
            Ok(()) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(PortError::Conflict {
        resource: format!("IAM policy of {}", resource_text(target, &grant.resource)),
    }
    .into())
}

#[cfg(test)]
mod tests;
