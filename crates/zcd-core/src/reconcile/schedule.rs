//! Scheduled rebuilds with Cloud Scheduler (`[deploy].scheduler = "cloud"`, the default).
//!
//! GitHub's own `schedule` trigger delays or drops runs, and for some accounts never fires, while
//! `push` and `workflow_dispatch` work. So a Cloud Scheduler job per `[deploy].schedule` entry
//! calls the internal Cloud Run service [`DISPATCH_SERVICE`], which starts the app's workflow
//! through GitHub's `workflow_dispatch` API with `trigger=schedule` on the deploy branch. The
//! workflow deploys that run exactly like a scheduled one ([`crate::workflow`]).
//!
//! **Shared by every app of the project** (made by `zcd ci` when an app needs them, removed by
//! `zcd down` of the last app with jobs):
//! * the API `cloudscheduler.googleapis.com`;
//! * the service account [`SA_DISPATCH`] (runtime of the dispatch service) and
//!   [`SA_SCHEDULER`] (OIDC identity of the jobs);
//! * the Cloud Run service [`DISPATCH_SERVICE`] in [`DISPATCH_REGION`], ingress internal (Cloud
//!   Scheduler of the same project reaches internal services through the default `run.app` URL),
//!   no `allUsers`, `roles/run.invoker` for [`SA_SCHEDULER`] only. It runs the exact image (by
//!   digest) the kill switch runs, with `FUNCTION_TARGET=dispatch`; the label
//!   `zcd-purpose=dispatch` marks it as zcd's own service, not an app.
//!
//! **Per app:**
//! * one job `zcd-<app>-<n>` per schedule entry ([`job_id`], `n` from 1), in
//!   [`DISPATCH_REGION`], time zone [`JOB_TIME_ZONE`], `POST` of `{"app": "<app>"}` to the
//!   service URL with an OIDC token of [`SA_SCHEDULER`] (audience = the URL), [`JOB_RETRY`];
//! * the secret `zcd-<app>-github-dispatch` ([`token_secret_id`]): a fine-grained GitHub token
//!   (only the app's repository, Actions: read and write) and the annotations
//!   [`ANNOTATION_REPO`], [`ANNOTATION_WORKFLOW`], [`ANNOTATION_REF`], [`ANNOTATION_VERSION`]
//!   and, when GitHub reports it, [`ANNOTATION_EXPIRES`]. [`SA_DISPATCH`] gets `secretAccessor`
//!   and `viewer` on that secret only. Only [`store_github_token`] (`zcd ci --set-github-token`, a direct command the
//!   user runs in their own terminal) writes the token; it is never in a plan, a log or the
//!   output.
//!
//! Cost: Cloud Scheduler bills per job, not per run: 3 jobs per billing account are free, each
//! further job costs about 0.0029 EUR per day. The dispatch service idles at 0 instances.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::killswitch_image::{KILLSWITCH_PACKAGE, KILLSWITCH_REGION, SYSTEM_REPOSITORY};
use crate::manifest::LABEL_PROJECT;
use crate::ports::{
    Annotations, EnvValue, EnvVar, GitHubApi, HttpJobTarget, JobName, JobRetry, JobState, Labels,
    PortError, ProjectId, ProjectState, ProjectsApi, RevisionTemplate, SchedulerApi, SchedulerJob,
    SchedulerJobSpec, SecretName, SecretValue, SecretVersionName, SecretVersionState, SecretsApi,
    ServiceAccountName, ServiceName, TemplateSummary, WorkflowPresence,
};
use crate::reconcile::down::check_app;
use crate::reconcile::init::{LABEL_HOST, LABEL_PURPOSE};
use crate::reconcile::revive::history::days_from_civil;
use crate::workflow::{WORKFLOW_PATH, check_branch};

/// Cloud Run service that turns a Cloud Scheduler call into a `workflow_dispatch`.
pub const DISPATCH_SERVICE: &str = "zcd-dispatch";
/// Region of the dispatch service and of every job: the kill switch's, whose image it runs.
pub const DISPATCH_REGION: &str = KILLSWITCH_REGION;
/// Runtime service account of the dispatch service.
pub const SA_DISPATCH: &str = "zcd-dispatch";
/// Service account whose OIDC token the jobs send.
pub const SA_SCHEDULER: &str = "zcd-scheduler";
/// The API of the jobs.
pub const SCHEDULER_API: &str = "cloudscheduler.googleapis.com";
/// Time zone of every job: cron entries in `zcd.toml` are UTC.
pub const JOB_TIME_ZONE: &str = "Etc/UTC";
/// Environment variable that picks the functions-framework target of the image.
pub const DISPATCH_TARGET_ENV: &str = "FUNCTION_TARGET";
/// The dispatch handler's target (`killswitch/zcd_killswitch/dispatch.py`).
pub const DISPATCH_TARGET: &str = "dispatch";
/// Suffix of the token secret: `zcd-<app>-github-dispatch`.
pub const TOKEN_SECRET_SUFFIX: &str = "-github-dispatch";
/// Annotation with `<owner>/<repo>`.
pub const ANNOTATION_REPO: &str = "zcd-github-repo";
/// Annotation with the workflow file name.
pub const ANNOTATION_WORKFLOW: &str = "zcd-workflow";
/// Annotation with the branch the dispatch runs on (the deploy branch).
pub const ANNOTATION_REF: &str = "zcd-ref";
/// Annotation with the token's expiry date (`YYYY-MM-DD`), when GitHub reports one.
pub const ANNOTATION_EXPIRES: &str = "zcd-token-expires";
/// Annotation with the number of the secret version that holds the token of
/// [`ANNOTATION_REPO`]: the dispatch service reads that version, so the repository and the
/// token always change together (secrets written by older zcd versions without it: `latest`).
pub const ANNOTATION_VERSION: &str = "zcd-token-version";
/// Reads a secret version (the token).
pub const ROLE_SECRET_ACCESSOR: &str = "roles/secretmanager.secretAccessor";
/// Reads a secret's metadata (the annotations).
pub const ROLE_SECRET_VIEWER: &str = "roles/secretmanager.viewer";
/// `zcd-purpose` of the dispatch service.
pub const PURPOSE_DISPATCH: &str = "dispatch";
/// `zcd-purpose` of a token secret.
pub const PURPOSE_TOKEN: &str = "github-dispatch";
/// Cloud Scheduler jobs per billing account that cost nothing.
pub const FREE_JOBS: usize = 3;
/// A token that expires within this many days is a warning.
pub const TOKEN_WARN_DAYS: i64 = 14;
/// Retries of a failed attempt: 3, after 1, 2 and 4 minutes (Cloud Scheduler retries any answer
/// outside 200-299; the dispatch service answers 2xx for a refusal for good).
pub const JOB_RETRY: JobRetry = JobRetry {
    retry_count: 3,
    max_retry_duration: Duration::ZERO,
    min_backoff: Duration::from_secs(60),
    max_backoff: Duration::from_secs(600),
    max_doublings: 2,
};
/// How long a job waits for the dispatch service (its GitHub call times out after 20 s).
pub const JOB_DEADLINE: Duration = Duration::from_secs(60);
/// Port of the image (functions-framework listens on `$PORT`).
pub const DISPATCH_PORT: u16 = 8080;
/// Memory of the dispatch container.
pub const DISPATCH_MEMORY: &str = "256Mi";
/// The dispatch service keeps no warm instance.
pub const DISPATCH_MIN_INSTANCES: u32 = 0;
/// One instance is plenty: a request takes a second.
pub const DISPATCH_MAX_INSTANCES: u32 = 1;
/// Jobs of several apps may fire in the same minute.
pub const DISPATCH_CONCURRENCY: u32 = 4;
/// Request timeout of the dispatch service.
pub const DISPATCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Fine-grained tokens are `github_pat_...`, classic ones `ghp_...`; zcd accepts any printable
/// ASCII without spaces up to this length.
pub const MAX_TOKEN_LEN: usize = 512;
/// Prefix of a fine-grained personal access token.
pub const FINE_GRAINED_PREFIX: &str = "github_pat_";
/// Prefixes of GitHub tokens that are not fine-grained personal access tokens (GitHub's token
/// formats): `ghp_` classic personal access token, `gho_` OAuth token, `ghu_` GitHub App
/// user-to-server token, `ghs_` GitHub App server-to-server token, `ghr_` refresh token. Each
/// reaches more than one repository or expires within hours.
pub const REFUSED_TOKEN_PREFIXES: [&str; 5] = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"];
/// Longest token lifetime zcd recommends.
pub const MAX_RECOMMENDED_EXPIRY_DAYS: u32 = 366;

/// The workflow file name GitHub dispatches (`zcd-deploy.yml`).
pub fn workflow_file() -> &'static str {
    WORKFLOW_PATH.rsplit('/').next().unwrap_or(WORKFLOW_PATH)
}

/// `projects/<p>/locations/us-central1/services/zcd-dispatch`.
pub fn dispatch_service(project: &ProjectId) -> ServiceName {
    ServiceName {
        project: project.clone(),
        region: DISPATCH_REGION.to_owned(),
        service: DISPATCH_SERVICE.to_owned(),
    }
}

/// Whether `name` is the dispatch service (by name **and** region: a look-alike elsewhere is an
/// app).
pub fn is_dispatch(name: &ServiceName) -> bool {
    name.service == DISPATCH_SERVICE && name.region == DISPATCH_REGION
}

/// A service account of the project.
pub fn account(project: &ProjectId, account_id: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: account_id.to_owned(),
    }
}

/// `zcd-<app>-github-dispatch`.
pub fn token_secret_id(app: &str) -> String {
    format!("zcd-{app}{TOKEN_SECRET_SUFFIX}")
}

/// The token secret of `app`.
pub fn token_secret(project: &ProjectId, app: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: token_secret_id(app),
    }
}

/// `zcd-<app>-<index>`, `index` from 1.
pub fn job_id(app: &str, index: usize) -> String {
    format!("zcd-{app}-{index}")
}

/// The job of entry `index` (from 1) of `app`.
pub fn job_name(project: &ProjectId, app: &str, index: usize) -> JobName {
    JobName {
        project: project.clone(),
        location: DISPATCH_REGION.to_owned(),
        job: job_id(app, index),
    }
}

/// The entry index of `job` if it is a job of `app` (`zcd-<app>-<digits>`, from 1). App names
/// may end in digits, but `zcd-blog-2-1` is never a job of `blog`: the rest after `zcd-blog-`
/// must be digits only.
pub fn job_index(app: &str, job: &str) -> Option<usize> {
    let rest = job
        .strip_prefix("zcd-")?
        .strip_prefix(app)?
        .strip_prefix('-')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) || rest.starts_with('0') {
        return None;
    }
    rest.parse().ok().filter(|index| *index > 0)
}

/// The app a job *name* `zcd-<app>-<n>` is for (everything between `zcd-` and the last `-`),
/// whatever the job does: a drifted or foreign job named so still names that app.
pub fn name_app(job: &str) -> Option<String> {
    let (app, _) = job.strip_prefix("zcd-")?.rsplit_once('-')?;
    check_app(app).ok()?;
    job_index(app, job).map(|_| app.to_owned())
}

/// The app in the `{"app": "<app>"}` body of an HTTP job.
pub fn body_app(job: &SchedulerJob) -> Option<String> {
    let body = &job.http.as_ref()?.body;
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let app = value.get("app")?.as_str()?;
    check_app(app).ok()?;
    Some(app.to_owned())
}

/// Whether a job calls zcd's dispatch service of `project`: an HTTP target with the OIDC
/// identity [`SA_SCHEDULER`] of the project, or a `zcd-dispatch-*.run.app` URL. The URL alone
/// may be stale (`zcd ci` points it at the service again).
pub fn calls_dispatch(project: &ProjectId, job: &SchedulerJob) -> bool {
    let Some(http) = job.http.as_ref() else {
        return false;
    };
    let identity = account(project, SA_SCHEDULER).email();
    let host = http
        .uri
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or_default();
    http.oidc_service_account.as_deref() == Some(identity.as_str())
        || (host.starts_with(&format!("{DISPATCH_SERVICE}-")) && host.ends_with(".run.app"))
}

/// The app a zcd job dispatches for: named `zcd-<app>-<n>`, posting `{"app": "<app>"}` for
/// that same app, and calling the dispatch service ([`calls_dispatch`]). `None` for any other
/// job, a job that only carries the name of a zcd job included: zcd never rewrites or deletes
/// such a job.
pub fn job_app(project: &ProjectId, job: &SchedulerJob) -> Option<String> {
    let app = body_app(job)?;
    (job_index(&app, &job.name.job).is_some() && calls_dispatch(project, job)).then_some(app)
}

/// `{"app":"<app>"}`.
pub fn job_body(app: &str) -> Vec<u8> {
    serde_json::json!({ "app": app }).to_string().into_bytes()
}

/// A cron entry with single spaces.
pub fn normalize_cron(entry: &str) -> String {
    entry.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The job zcd wants for entry `index` (from 1) of `app`, calling the dispatch service at `uri`.
pub fn job_spec(
    project: &ProjectId,
    app: &str,
    index: usize,
    schedule: &str,
    uri: &str,
) -> SchedulerJobSpec {
    SchedulerJobSpec {
        description: format!(
            "zcd: scheduled rebuild of {app} ([deploy].schedule entry {index}, UTC)"
        ),
        schedule: normalize_cron(schedule),
        time_zone: JOB_TIME_ZONE.to_owned(),
        http: HttpJobTarget {
            uri: uri.to_owned(),
            method: "POST".to_owned(),
            headers: BTreeMap::from([("Content-Type".to_owned(), "application/json".to_owned())]),
            body: job_body(app),
            oidc_service_account: Some(account(project, SA_SCHEDULER).email()),
            oidc_audience: Some(uri.to_owned()),
        },
        retry: JOB_RETRY,
        attempt_deadline: JOB_DEADLINE,
    }
}

/// Cloud Scheduler stores a URL without a path with a trailing `/` (seen live): `https://host`
/// and `https://host/` are the same target.
fn same_url(live: &str, wanted: &str) -> bool {
    live.strip_suffix('/').unwrap_or(live) == wanted.strip_suffix('/').unwrap_or(wanted)
}

/// What differs between a live job and the wanted spec, for people. Headers are compared only
/// for `Content-Type` (Cloud Scheduler may report more).
pub fn job_differences(live: &SchedulerJob, wanted: &SchedulerJobSpec) -> Vec<String> {
    let mut out = Vec::new();
    if normalize_cron(&live.schedule) != wanted.schedule {
        out.push(format!(
            "schedule `{}` → `{}`",
            live.schedule, wanted.schedule
        ));
    }
    if live.time_zone != wanted.time_zone {
        out.push(format!(
            "time zone {} → {}",
            if live.time_zone.is_empty() {
                "<unset>"
            } else {
                &live.time_zone
            },
            wanted.time_zone
        ));
    }
    if live.description != wanted.description {
        out.push("description".to_owned());
    }
    match &live.http {
        None => out.push("target: not an HTTP call → the dispatch service".to_owned()),
        Some(http) => {
            let want = &wanted.http;
            if !same_url(&http.uri, &want.uri) {
                out.push(format!("URL {} → {}", http.uri, want.uri));
            }
            if http.method != want.method {
                out.push(format!("method {} → {}", http.method, want.method));
            }
            if http.headers.get("Content-Type") != want.headers.get("Content-Type") {
                out.push("Content-Type header".to_owned());
            }
            if http.body != want.body {
                out.push("request body".to_owned());
            }
            if http.oidc_service_account != want.oidc_service_account
                || http.oidc_audience != want.oidc_audience
            {
                out.push("OIDC token (service account, audience)".to_owned());
            }
        }
    }
    if live.retry != Some(wanted.retry) {
        out.push("retry settings".to_owned());
    }
    if live.attempt_deadline != Some(wanted.attempt_deadline) {
        out.push("attempt deadline".to_owned());
    }
    if live.state == JobState::UpdateFailed {
        out.push("finish its failed update (state UPDATE_FAILED)".to_owned());
    }
    out
}

/// The dispatch image: the kill-switch image of `project` by `digest` (`sha256:...`).
pub fn dispatch_image(project: &ProjectId, digest: &str) -> String {
    format!(
        "{DISPATCH_REGION}-docker.pkg.dev/{project}/{SYSTEM_REPOSITORY}/{KILLSWITCH_PACKAGE}@{digest}"
    )
}

/// The dispatch handler's only configuration: its functions-framework target.
fn dispatch_env() -> Vec<EnvVar> {
    vec![EnvVar {
        name: DISPATCH_TARGET_ENV.to_owned(),
        value: EnvValue::Literal(DISPATCH_TARGET.to_owned()),
    }]
}

/// The template fields `zcd ci` owns on the dispatch service.
pub fn dispatch_summary(project: &ProjectId, image: &str) -> TemplateSummary {
    TemplateSummary {
        image: Some(image.to_owned()),
        min_instances: Some(DISPATCH_MIN_INSTANCES),
        max_instances: Some(DISPATCH_MAX_INSTANCES),
        concurrency: Some(DISPATCH_CONCURRENCY),
        request_timeout: Some(DISPATCH_TIMEOUT),
        memory: Some(DISPATCH_MEMORY.to_owned()),
        cpu: Some("1".to_owned()),
        cpu_idle: Some(true),
        service_account: Some(account(project, SA_DISPATCH).email()),
        env: dispatch_env(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

/// The revision template of the dispatch service.
pub fn dispatch_template(project: &ProjectId, image: &str) -> RevisionTemplate {
    RevisionTemplate {
        revision: None,
        image: image.to_owned(),
        port: DISPATCH_PORT,
        memory: DISPATCH_MEMORY.to_owned(),
        cpu: 1,
        min_instances: DISPATCH_MIN_INSTANCES,
        max_instances: DISPATCH_MAX_INSTANCES,
        concurrency: Some(DISPATCH_CONCURRENCY),
        request_timeout: Some(DISPATCH_TIMEOUT),
        service_account: account(project, SA_DISPATCH).email(),
        env: dispatch_env(),
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

/// Labels of the dispatch service: zcd's own, not an app (no `zcd-project`).
pub fn dispatch_labels() -> Labels {
    [(LABEL_PURPOSE.to_owned(), PURPOSE_DISPATCH.to_owned())].into()
}

/// Labels of the token secret of `app`: `zcd down <app>` deletes it with the app's other
/// secrets.
pub fn token_labels(app: &str) -> Labels {
    [
        (LABEL_PROJECT.to_owned(), app.to_owned()),
        (LABEL_PURPOSE.to_owned(), PURPOSE_TOKEN.to_owned()),
    ]
    .into()
}

/// The annotations the dispatch service reads.
pub fn token_annotations(slug: &str, branch: &str, expires: Option<&str>) -> Annotations {
    let mut annotations: Annotations = [
        (ANNOTATION_REPO.to_owned(), slug.to_owned()),
        (ANNOTATION_WORKFLOW.to_owned(), workflow_file().to_owned()),
        (ANNOTATION_REF.to_owned(), branch.to_owned()),
    ]
    .into();
    if let Some(expires) = expires {
        annotations.insert(ANNOTATION_EXPIRES.to_owned(), expires.to_owned());
    }
    annotations
}

/// Whole days from `now` until the start (UTC) of `date` (`YYYY-MM-DD`): 0 on the day itself,
/// negative once past. `None` when `date` is no date.
pub fn days_until(date: &str, now: SystemTime) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = date.get(range)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let today = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs() / 86_400).ok()?;
    Some(days_from_civil(year, month, day) - today)
}

/// The active zcd projects the caller can see (label `zcd-host`), `project` always among them,
/// sorted: Google counts the free Cloud Scheduler jobs (and other free tiers) per billing
/// account, so the audit and `zcd ci` add up every zcd project. Projects without zcd are never
/// read.
pub async fn zcd_projects(
    projects: &dyn ProjectsApi,
    project: &ProjectId,
) -> Result<Vec<ProjectId>, PortError> {
    let mut found: Vec<ProjectId> = projects
        .search_by_label(LABEL_HOST, None)
        .await?
        .into_iter()
        .filter(|found| found.state == ProjectState::Active)
        .map(|found| found.id)
        .collect();
    found.push(project.clone());
    found.sort();
    found.dedup();
    Ok(found)
}

/// Cloud Scheduler jobs of each project in every location; 0 where Cloud Scheduler is off.
pub async fn count_jobs(
    scheduler: &dyn SchedulerApi,
    projects: &[ProjectId],
) -> Result<Vec<(ProjectId, usize)>, PortError> {
    let listed = futures_util::future::join_all(
        projects
            .iter()
            .map(|project| scheduler.list_all_jobs(project)),
    )
    .await;
    let mut counts = Vec::with_capacity(projects.len());
    for (project, listed) in projects.iter().zip(listed) {
        let count = match listed {
            Ok(jobs) => jobs.len(),
            Err(PortError::ServiceDisabled { .. }) => 0,
            Err(err) => return Err(err),
        };
        counts.push((project.clone(), count));
    }
    Ok(counts)
}

/// `p1: 2, p2: 3` for the cost texts.
pub fn job_counts_text(counts: &[(ProjectId, usize)]) -> String {
    counts
        .iter()
        .map(|(project, count)| format!("{project}: {count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------------------------
// `zcd ci --set-github-token`
// ---------------------------------------------------------------------------------------------

/// The ports [`store_github_token`] uses.
#[derive(Clone, Copy)]
pub struct TokenPorts<'a> {
    pub secrets: &'a dyn SecretsApi,
    pub github: &'a dyn GitHubApi,
}

/// Where the token goes and what it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRequest {
    pub project: ProjectId,
    pub app: String,
    /// `<owner>/<repo>` of the git remote.
    pub slug: String,
    /// The deploy branch: the dispatch runs there.
    pub branch: String,
}

/// What [`store_github_token`] did. Never holds the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStored {
    pub secret: SecretName,
    /// The new version.
    pub version: SecretVersionName,
    /// The secret did not exist before.
    pub created: bool,
    /// Older versions destroyed now.
    pub destroyed: usize,
    /// `YYYY-MM-DD`, when GitHub reported it; `None`: the token never expires.
    pub expires: Option<String>,
    pub workflow: WorkflowPresence,
    /// Private repositories other than the target that GitHub lists for the token (at most 2),
    /// when it answered.
    pub other_private_repositories: Option<usize>,
}

/// Why the token was not stored. Messages never contain the token.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("{0}")]
    Invalid(String),
    #[error("GitHub did not accept the token: {0}")]
    GitHub(String),
    #[error("cannot store the token: {0}")]
    Port(#[from] PortError),
}

/// The token scope to ask for, in one sentence (CLI, refusals of `zcd ci`).
pub fn token_scope(slug: &str) -> String {
    format!(
        "a fine-grained personal access token (GitHub → Settings → Developer settings → \
         Fine-grained tokens) with repository access \"Only select repositories\": {slug}, the \
         repository permission Actions: Read and write (Metadata: Read-only comes with it) and an \
         expiration of at most 1 year"
    )
}

/// The token as typed: surrounding whitespace dropped; printable ASCII without spaces, at most
/// [`MAX_TOKEN_LEN`] bytes.
pub fn check_token_text(bytes: &[u8]) -> Result<SecretValue, TokenError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| TokenError::Invalid("the token is not text".to_owned()))?
        .trim();
    if text.is_empty() {
        return Err(TokenError::Invalid("no token was given".to_owned()));
    }
    if text.len() > MAX_TOKEN_LEN || !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(TokenError::Invalid(
            "that is not a GitHub token (expected one line without spaces, like github_pat_...)"
                .to_owned(),
        ));
    }
    Ok(SecretValue::new(text))
}

/// An existing secret named like the token secret is zcd's only with the labels
/// [`token_labels`] gives it: anything else is never written into.
fn check_token_secret(name: &SecretName, app: &str, labels: &Labels) -> Result<(), TokenError> {
    let wanted = token_labels(app);
    if wanted
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
    {
        return Ok(());
    }
    Err(TokenError::Invalid(format!(
        "the secret {} in {} exists but is not zcd's token secret of {app} (it lacks the labels \
         {LABEL_PROJECT}={app} and {LABEL_PURPOSE}={PURPOSE_TOKEN}): zcd does not write into it. \
         Check what it holds and delete it if nothing needs it, then run `zcd ci \
         --set-github-token` again",
        name.secret, name.project
    )))
}

/// Refuses a token whose prefix marks a classic personal access token, an OAuth token or a
/// GitHub App token, before it is sent anywhere. The message never contains the token.
pub fn check_token_kind(token: &SecretValue, slug: &str) -> Result<(), TokenError> {
    let text = token.expose();
    match REFUSED_TOKEN_PREFIXES
        .iter()
        .find(|prefix| text.starts_with(prefix.as_bytes()))
    {
        Some(prefix) => Err(TokenError::Invalid(format!(
            "this is not a fine-grained personal access token (it starts with {prefix}): a \
             classic or OAuth token reaches every repository you can. Create {} instead",
            token_scope(slug)
        ))),
        None => Ok(()),
    }
}

/// `zcd ci --set-github-token`: checks `token` with GitHub (the repository and the workflow),
/// then stores it as a new version of `zcd-<app>-github-dispatch` (created with the app's
/// labels when missing; an existing secret without them is not zcd's and is refused), writes
/// the annotations with that version's number and only then destroys every older version: a
/// failure in between leaves the annotations naming the old repository with the old token, or
/// the new ones together, never a mix. A direct mutation, like `zcd deploy --rotate-password`:
/// the plugin hook asks before it runs, and the token never enters a plan.
pub async fn store_github_token(
    ports: TokenPorts<'_>,
    request: &TokenRequest,
    token: &SecretValue,
) -> Result<TokenStored, TokenError> {
    check_app(&request.app).map_err(|err| TokenError::Invalid(err.to_string()))?;
    check_branch("[deploy].branch", &request.branch)
        .map_err(|err| TokenError::Invalid(err.to_string()))?;
    check_token_kind(token, &request.slug)?;
    let check = match ports
        .github
        .check_dispatch_token(token, &request.slug, workflow_file())
        .await
    {
        Ok(check) => check,
        Err(PortError::Unauthenticated { .. }) => {
            return Err(TokenError::GitHub(
                "401: the token is wrong, expired or revoked".to_owned(),
            ));
        }
        Err(PortError::NotFound { .. }) => {
            return Err(TokenError::GitHub(format!(
                "the token cannot see {} (404): give it access to that repository",
                request.slug
            )));
        }
        Err(PortError::PermissionDenied { message }) => {
            return Err(TokenError::GitHub(format!(
                "{message}: give it the repository permission Actions: Read and write"
            )));
        }
        Err(err) => return Err(err.into()),
    };
    // A token with OAuth scopes is a classic or OAuth token, whatever its prefix (tokens made
    // before 2021 have none). A fine-grained token is never refused for the header.
    if check.oauth_scopes.is_some() && !token.expose().starts_with(FINE_GRAINED_PREFIX.as_bytes()) {
        return Err(TokenError::Invalid(format!(
            "GitHub reports OAuth scopes for this token, so it is a classic or OAuth token, which \
             reaches every repository you can. Create {} instead",
            token_scope(&request.slug)
        )));
    }
    if check.full_name != request.slug {
        return Err(TokenError::Invalid(format!(
            "GitHub names this repository {}, the git remote {} (renamed, moved or spelled in \
             another case): point `origin` at it or pass --github-repo {}",
            check.full_name, request.slug, check.full_name
        )));
    }
    let name = token_secret(&request.project, &request.app);
    let created =
        match ports.secrets.get_secret(&name).await? {
            Some(found) => {
                check_token_secret(&name, &request.app, &found.labels)?;
                false
            }
            None => match ports
                .secrets
                .create_secret(&name, &token_labels(&request.app))
                .await
            {
                Ok(_) => true,
                // Created at the same moment by someone else: zcd's only if labelled so.
                Err(PortError::AlreadyExists { .. }) => {
                    let found = ports.secrets.get_secret(&name).await?.ok_or_else(|| {
                        PortError::NotFound {
                            resource: name.secret.clone(),
                        }
                    })?;
                    check_token_secret(&name, &request.app, &found.labels)?;
                    false
                }
                Err(err) => return Err(err.into()),
            },
        };
    let version = ports.secrets.add_version(&name, token).await?;
    let mut annotations =
        token_annotations(&request.slug, &request.branch, check.expires.as_deref());
    annotations.insert(ANNOTATION_VERSION.to_owned(), version.version.clone());
    ports.secrets.set_annotations(&name, &annotations).await?;
    let mut destroyed = 0;
    for old in ports.secrets.list_versions(&name).await? {
        if old.name != version && old.state != SecretVersionState::Destroyed {
            match ports.secrets.destroy_version(&old.name).await {
                Ok(()) => destroyed += 1,
                Err(PortError::NotFound { .. }) => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(TokenStored {
        secret: name,
        version,
        created,
        destroyed,
        expires: check.expires,
        workflow: check.workflow,
        other_private_repositories: check.other_private_repositories,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::SchedulerJob;

    fn project() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    #[test]
    fn job_names_belong_to_exactly_one_app() {
        assert_eq!(job_id("blog", 1), "zcd-blog-1");
        assert_eq!(job_index("blog", "zcd-blog-1"), Some(1));
        assert_eq!(job_index("blog", "zcd-blog-12"), Some(12));
        assert_eq!(job_index("blog", "zcd-blog-2-1"), None);
        assert_eq!(job_index("blog-2", "zcd-blog-2-1"), Some(1));
        assert_eq!(job_index("blog-2", "zcd-blog-2"), None);
        for other in [
            "zcd-blog-",
            "zcd-blog-0",
            "zcd-blog-01",
            "zcd-blog-x",
            "blog-1",
            "zcd-blogs-1",
        ] {
            assert_eq!(job_index("blog", other), None, "{other}");
        }
    }

    #[test]
    fn the_app_of_a_job_comes_from_its_body_and_name() {
        let uri = "https://zcd-dispatch-x.a.run.app";
        let spec = job_spec(&project(), "blog", 2, "17  2 * * 3", uri);
        assert_eq!(spec.schedule, "17 2 * * 3");
        assert_eq!(spec.http.body, br#"{"app":"blog"}"#);
        assert_eq!(spec.http.oidc_audience.as_deref(), Some(uri));
        assert_eq!(
            spec.http.oidc_service_account.as_deref(),
            Some("zcd-scheduler@zcd-home-4f2a1c.iam.gserviceaccount.com")
        );
        let job = |name: &str, spec: &SchedulerJobSpec| SchedulerJob {
            name: JobName {
                job: name.into(),
                ..job_name(&project(), "blog", 1)
            },
            description: spec.description.clone(),
            schedule: spec.schedule.clone(),
            time_zone: spec.time_zone.clone(),
            http: Some(spec.http.clone()),
            retry: Some(spec.retry),
            attempt_deadline: Some(spec.attempt_deadline),
            state: JobState::Enabled,
        };
        let p = project();
        assert_eq!(job_app(&p, &job("zcd-blog-2", &spec)), Some("blog".into()));
        // The body names another app than the name: not a job of either.
        assert_eq!(job_app(&p, &job("zcd-notes-2", &spec)), None);
        assert_eq!(name_app("zcd-notes-2"), Some("notes".into()));
        let mut foreign = job("zcd-blog-2", &spec);
        foreign.http = None;
        assert_eq!(job_app(&p, &foreign), None);
        assert_eq!(name_app("zcd-blog-2"), Some("blog".into()));
        // The right name and body, but it calls something else as someone else: foreign.
        let mut elsewhere = job("zcd-blog-2", &spec);
        let http = elsewhere.http.as_mut().expect("http");
        http.uri = "https://example.com/hook".into();
        http.oidc_service_account = Some("me@other.iam.gserviceaccount.com".into());
        assert_eq!(job_app(&p, &elsewhere), None);
        assert_eq!(body_app(&elsewhere), Some("blog".into()));
        // A stale URL with zcd's identity, or zcd's URL without the identity: still zcd's.
        let mut stale = job("zcd-blog-2", &spec);
        stale.http.as_mut().expect("http").uri = "https://old.example".into();
        assert_eq!(job_app(&p, &stale), Some("blog".into()));
        let mut unsigned = job("zcd-blog-2", &spec);
        unsigned.http.as_mut().expect("http").oidc_service_account = None;
        assert_eq!(job_app(&p, &unsigned), Some("blog".into()));
        for name in ["zcd-blog", "blog-1", "zcd-Blog-1", "zcd-blog-01", "zcd--1"] {
            assert_eq!(name_app(name), None, "{name}");
        }
        assert_eq!(name_app("zcd-blog-2-1"), Some("blog-2".into()));
        assert!(job_differences(&job("zcd-blog-2", &spec), &spec).is_empty());
        // Cloud Scheduler gives the URL back with a trailing slash: not a change.
        let mut slashed = job("zcd-blog-2", &spec);
        slashed.http.as_mut().expect("http").uri = format!("{uri}/");
        assert!(job_differences(&slashed, &spec).is_empty());
        let mut drifted = job("zcd-blog-2", &spec);
        drifted.schedule = "0 3 * * *".into();
        drifted.state = JobState::UpdateFailed;
        drifted.retry = None;
        let changes = job_differences(&drifted, &spec);
        assert_eq!(changes.len(), 3, "{changes:?}");
    }

    #[test]
    fn the_dispatch_service_runs_the_kill_switch_image_by_digest() {
        let image = dispatch_image(&project(), "sha256:abc");
        assert_eq!(
            image,
            "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/killswitch@sha256:abc"
        );
        let template = dispatch_template(&project(), &image);
        assert_eq!(template.env[0].name, "FUNCTION_TARGET");
        assert_eq!(
            template.service_account,
            "zcd-dispatch@zcd-home-4f2a1c.iam.gserviceaccount.com"
        );
        assert_eq!(template.min_instances, 0);
        let summary = dispatch_summary(&project(), &image);
        assert_eq!(summary.image.as_deref(), Some(image.as_str()));
        assert!(is_dispatch(&dispatch_service(&project())));
        let elsewhere = ServiceName {
            region: "europe-west1".into(),
            ..dispatch_service(&project())
        };
        assert!(!is_dispatch(&elsewhere));
        assert_eq!(dispatch_labels()["zcd-purpose"], "dispatch");
        assert!(!dispatch_labels().contains_key(LABEL_PROJECT));
    }

    #[test]
    fn expiry_dates_count_days_from_today() {
        let day =
            |d: i64| UNIX_EPOCH + Duration::from_secs(u64::try_from(d).expect("day") * 86_400);
        let new_year = days_from_civil(2027, 1, 1);
        assert_eq!(days_until("2027-01-01", day(new_year)), Some(0));
        assert_eq!(days_until("2027-01-15", day(new_year)), Some(14));
        assert_eq!(days_until("2026-12-31", day(new_year)), Some(-1));
        for bad in ["", "2027-1-1", "2027-13-01", "2027/01/01", "abcd-ef-gh"] {
            assert_eq!(days_until(bad, day(new_year)), None, "{bad}");
        }
    }

    #[test]
    fn tokens_are_trimmed_and_checked() {
        let token = check_token_text(b"  github_pat_ABC_123\n").expect("token");
        assert_eq!(token.expose(), b"github_pat_ABC_123");
        for bad in [&b""[..], b"   \n", b"two words", b"\xff\xfe", &[b'a'; 513]] {
            assert!(check_token_text(bad).is_err(), "{bad:?}");
        }
        let message = check_token_text(b"secret value")
            .expect_err("space")
            .to_string();
        assert!(!message.contains("secret value"), "{message}");
    }

    #[test]
    fn annotations_name_repository_workflow_and_branch() {
        let annotations = token_annotations("Firsak/blog", "main", Some("2027-02-10"));
        assert_eq!(annotations[ANNOTATION_REPO], "Firsak/blog");
        assert_eq!(annotations[ANNOTATION_WORKFLOW], "zcd-deploy.yml");
        assert_eq!(annotations[ANNOTATION_REF], "main");
        assert_eq!(annotations[ANNOTATION_EXPIRES], "2027-02-10");
        assert!(!token_annotations("a/b", "main", None).contains_key(ANNOTATION_EXPIRES));
        assert_eq!(token_secret_id("blog"), "zcd-blog-github-dispatch");
        assert_eq!(token_labels("blog")[LABEL_PROJECT], "blog");
    }
}
