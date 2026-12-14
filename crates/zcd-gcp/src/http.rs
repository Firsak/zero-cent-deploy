//! The single HTTP layer every Google REST adapter goes through.
//!
//! One place for:
//! * `ZCD_OFFLINE` enforcement before any token, DNS lookup or socket ([`NetworkPolicy`]);
//! * bearer token from the [`TokenSource`] port (tests use a static fake);
//! * `x-goog-user-project` = the zcd project, **replacing** any value from elsewhere
//!   (google-cloud-auth injects the ADC quota project, and a second value makes Google answer
//!   400 "Project 'projects/a,b' not found"); or, while the zcd project does not exist yet or has
//!   no billing, **no** quota project at all ([`QuotaProject::None`]). The mode can be
//!   switched at run time ([`GcpClient::set_quota_project`]): `zcd init` starts without one and
//!   switches once the project exists and billing is linked. In GitHub Actions with Workload
//!   Identity credentials ([`github_actions_wif`]) no request carries the header at all,
//!   whatever the mode: the CI identity is not granted `serviceusage.services.use`;
//! * retries with exponential backoff, at most [`RetryPolicy::max_attempts`] attempts, aware of
//!   the method (`is_retryable`): GET/PATCH/PUT/DELETE on 429, 5xx, connect errors and
//!   timeouts; POST only when the request provably did not take effect (429, connect error),
//!   except a POST that only reads ([`GcpClient::post_read`]), which is retried like a GET.
//!   A 429 without `Retry-After` waits on the longer [`RetryPolicy::rate_limit_backoff`]
//!   schedule (Google's rate quotas are per minute). A transient token failure is tried again
//!   up to [`TOKEN_ATTEMPTS`] times before anything is sent, outside the request's attempts;
//! * mapping of Google error JSON to typed [`PortError`]s ([`crate::errors`]);
//! * redaction of every answer before anything quotes it ([`without_token`]): the bearer token
//!   and a secret the request body carries ([`GcpClient::post_secret`]) never reach an error.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use reqwest::header::{
    AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER,
};
use reqwest::{Method, StatusCode, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zcd_core::ports::{PortError, ProjectId, QuotaRoutes, SecretValue, TokenSource};

use crate::auth::{CREDENTIALS_ENV, GITHUB_ACTIONS_ENV};
use crate::errors;
use crate::lro::LroPolicy;
use crate::offline::NetworkPolicy;
use crate::wire::base64_encode;

/// Header naming the project that is billed for quota.
pub const QUOTA_PROJECT_HEADER: &str = "x-goog-user-project";
/// Production Cloud Monitoring API root.
pub const MONITORING_ENDPOINT: &str = "https://monitoring.googleapis.com/";
/// Production Cloud Run Admin API root.
pub const RUN_ENDPOINT: &str = "https://run.googleapis.com/";
/// Production Firebase Hosting API root.
pub const HOSTING_ENDPOINT: &str = "https://firebasehosting.googleapis.com/";
/// Production Cloud Billing API root.
pub const BILLING_ENDPOINT: &str = "https://cloudbilling.googleapis.com/";
/// Production Cloud Billing Budget API root.
pub const BUDGETS_ENDPOINT: &str = "https://billingbudgets.googleapis.com/";
/// Production Service Usage API root.
pub const SERVICE_USAGE_ENDPOINT: &str = "https://serviceusage.googleapis.com/";
/// Production Cloud Resource Manager API root.
pub const RESOURCE_MANAGER_ENDPOINT: &str = "https://cloudresourcemanager.googleapis.com/";
/// Production IAM API root.
pub const IAM_ENDPOINT: &str = "https://iam.googleapis.com/";
/// Production Pub/Sub API root.
pub const PUBSUB_ENDPOINT: &str = "https://pubsub.googleapis.com/";
/// Production Cloud Storage JSON API root (also serves `upload/storage/v1/...`).
pub const STORAGE_ENDPOINT: &str = "https://storage.googleapis.com/";
/// Production Artifact Registry API root.
pub const ARTIFACT_REGISTRY_ENDPOINT: &str = "https://artifactregistry.googleapis.com/";
/// Production Cloud Logging API root.
pub const LOGGING_ENDPOINT: &str = "https://logging.googleapis.com/";
/// Production Firebase Management API root.
pub const FIREBASE_ENDPOINT: &str = "https://firebase.googleapis.com/";
/// Production Secret Manager API root.
pub const SECRET_MANAGER_ENDPOINT: &str = "https://secretmanager.googleapis.com/";
/// Production Cloud Asset Inventory API root.
pub const ASSET_ENDPOINT: &str = "https://cloudasset.googleapis.com/";
/// Production Cloud Scheduler API root.
pub const SCHEDULER_ENDPOINT: &str = "https://cloudscheduler.googleapis.com/";
/// Production Firestore API root (the Admin API's `projects.databases`).
pub const FIRESTORE_ENDPOINT: &str = "https://firestore.googleapis.com/";
/// Production Firebase Rules API root.
pub const FIREBASE_RULES_ENDPOINT: &str = "https://firebaserules.googleapis.com/";
/// Production Cloud SQL Admin API root.
pub const SQL_ADMIN_ENDPOINT: &str = "https://sqladmin.googleapis.com/";

/// Base URLs of the APIs (overridden in contract tests to point at a local mock server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// Cloud Run Admin API root, e.g. `https://run.googleapis.com/`.
    pub run: Url,
    /// Firebase Hosting API root, e.g. `https://firebasehosting.googleapis.com/`.
    pub hosting: Url,
    /// Cloud Billing API root, e.g. `https://cloudbilling.googleapis.com/`.
    pub billing: Url,
    /// Cloud Billing Budget API root.
    pub budgets: Url,
    /// Service Usage API root.
    pub service_usage: Url,
    /// Cloud Resource Manager API root.
    pub resource_manager: Url,
    /// IAM API root.
    pub iam: Url,
    /// Pub/Sub API root.
    pub pubsub: Url,
    /// Cloud Storage JSON API root.
    pub storage: Url,
    /// Artifact Registry API root.
    pub artifact_registry: Url,
    /// Cloud Logging API root.
    pub logging: Url,
    /// Firebase Management API root.
    pub firebase: Url,
    /// Cloud Monitoring API root.
    pub monitoring: Url,
    /// Secret Manager API root.
    pub secret_manager: Url,
    /// Cloud Asset Inventory API root.
    pub asset: Url,
    /// Cloud Scheduler API root.
    pub scheduler: Url,
    /// Firestore API root.
    pub firestore: Url,
    /// Firebase Rules API root.
    pub firebase_rules: Url,
    /// Cloud SQL Admin API root.
    pub sql_admin: Url,
}

/// Parses one of the `*_ENDPOINT` constants.
fn google(root: &'static str) -> Url {
    // Compile-time constants; the `default_endpoints_are_google` unit test pins that every one
    // parses, so this `expect` cannot fire at run time.
    Url::parse(root).expect("API endpoint constants are valid absolute URLs")
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            run: google(RUN_ENDPOINT),
            hosting: google(HOSTING_ENDPOINT),
            billing: google(BILLING_ENDPOINT),
            budgets: google(BUDGETS_ENDPOINT),
            service_usage: google(SERVICE_USAGE_ENDPOINT),
            resource_manager: google(RESOURCE_MANAGER_ENDPOINT),
            iam: google(IAM_ENDPOINT),
            pubsub: google(PUBSUB_ENDPOINT),
            storage: google(STORAGE_ENDPOINT),
            artifact_registry: google(ARTIFACT_REGISTRY_ENDPOINT),
            logging: google(LOGGING_ENDPOINT),
            firebase: google(FIREBASE_ENDPOINT),
            monitoring: google(MONITORING_ENDPOINT),
            secret_manager: google(SECRET_MANAGER_ENDPOINT),
            asset: google(ASSET_ENDPOINT),
            scheduler: google(SCHEDULER_ENDPOINT),
            firestore: google(FIRESTORE_ENDPOINT),
            firebase_rules: google(FIREBASE_RULES_ENDPOINT),
            sql_admin: google(SQL_ADMIN_ENDPOINT),
        }
    }
}

impl Endpoints {
    /// Every API under one root, e.g. a wiremock server (`http://127.0.0.1:PORT`).
    pub fn all(root: &str) -> Result<Self, PortError> {
        let root = parse_root(root)?;
        Ok(Self {
            run: root.clone(),
            hosting: root.clone(),
            billing: root.clone(),
            budgets: root.clone(),
            service_usage: root.clone(),
            resource_manager: root.clone(),
            iam: root.clone(),
            pubsub: root.clone(),
            storage: root.clone(),
            artifact_registry: root.clone(),
            logging: root.clone(),
            firebase: root.clone(),
            monitoring: root.clone(),
            secret_manager: root.clone(),
            asset: root.clone(),
            scheduler: root.clone(),
            firestore: root.clone(),
            firebase_rules: root.clone(),
            sql_admin: root,
        })
    }
}

/// Parses an API root and makes sure it ends with `/`, so relative joins keep its path.
fn parse_root(root: &str) -> Result<Url, PortError> {
    let normalized = if root.ends_with('/') {
        root.to_owned()
    } else {
        format!("{root}/")
    };
    Url::parse(&normalized).map_err(|err| PortError::InvalidArgument {
        message: format!("`{root}` is not a valid API root URL: {err}"),
    })
}

/// Retry policy for transient failures (429, 5xx, connect errors, timeouts; POST: see
/// `is_retryable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first one (zcd uses 5).
    pub max_attempts: u32,
    /// Delay before the first retry; doubled before each further retry.
    pub initial_backoff: Duration,
    /// Upper bound for one delay, also for a server-sent `Retry-After`.
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        // 0.5 + 1 + 2 + 4 s between the five attempts: rides out a short 503 burst without
        // making a broken call hang for long.
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
        }
    }
}

/// First wait after a 429 that names no `Retry-After`, doubled per retry and capped by
/// [`RetryPolicy::max_backoff`]. Google counts rate quotas per minute ("All requests per
/// minute"), so the short schedule for 5xx (7.5 s over five attempts) would fail inside the same
/// minute; 5 + 10 + 20 + 30 s outlasts it. Seen live: the Cloud Billing API answered 429 for
/// about a minute to reads sent without a quota project.
pub const RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(5);

/// Tries of one token fetch that fails transiently (`PortError::Unavailable`), seen live once:
/// "Fetching the token resulted in transient errors". Counted apart from the request's
/// attempts, so a token hiccup never shortens the wait for a rate quota. Few, because a hung
/// `gcloud` takes its whole timeout on each try.
pub const TOKEN_ATTEMPTS: u32 = 3;

impl RetryPolicy {
    /// Delay before retry number `retry` (1 = first retry): `initial · 2^(retry-1)`, capped.
    pub fn backoff(&self, retry: u32) -> Duration {
        doubled(self.initial_backoff, retry).min(self.max_backoff)
    }

    /// Delay before retry number `retry`: a server-sent `Retry-After` (capped), else
    /// [`RetryPolicy::rate_limit_backoff`] after a 429, else [`RetryPolicy::backoff`].
    pub fn retry_delay(
        &self,
        retry: u32,
        retry_after: Option<Duration>,
        rate_limited: bool,
    ) -> Duration {
        match retry_after {
            Some(delay) => delay.min(self.max_backoff),
            None if rate_limited => self.rate_limit_backoff(retry),
            None => self.backoff(retry),
        }
    }

    /// Delay before retry number `retry` after a 429 without `Retry-After`:
    /// [`RATE_LIMIT_BACKOFF`] `· 2^(retry-1)` (never shorter than [`RetryPolicy::backoff`]),
    /// capped by `max_backoff` like every other delay.
    pub fn rate_limit_backoff(&self, retry: u32) -> Duration {
        doubled(RATE_LIMIT_BACKOFF, retry)
            .max(self.backoff(retry))
            .min(self.max_backoff)
    }
}

/// `initial · 2^(retry-1)`, saturating at [`Duration::MAX`].
fn doubled(initial: Duration, retry: u32) -> Duration {
    let factor = 1u32
        .checked_shl(retry.saturating_sub(1))
        .unwrap_or(u32::MAX);
    initial.checked_mul(factor).unwrap_or(Duration::MAX)
}

/// What `x-goog-user-project` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaProject {
    /// Every request names this project as the quota project, replacing any other value.
    /// zcd uses this as soon as its project exists and has billing linked.
    Project(ProjectId),
    /// No request carries `x-goog-user-project`; a value already in the request headers is
    /// removed. Only while the zcd project does not exist yet or has no billing linked,
    /// and only for calls Google accepts without a quota project: Resource Manager v3 projects
    /// search/create/get, Cloud Billing `projects.getBillingInfo` / `updateBillingInfo` and
    /// `billingAccounts.list`, plus Service Usage `services.list` / `batchEnable` for the
    /// bootstrap APIs (assumption: gcloud does the same). The Budgets API refuses calls without
    /// one, so it never runs in this mode.
    ///
    /// Limit: a reqwest client passed to [`GcpClientBuilder::http_client`] that carries the
    /// header as a *default* header still sends it (reqwest adds default headers after zcd built
    /// the request). zcd's own client has no default headers, and the ADC quota project never
    /// reaches this layer (only the bearer token leaves [`crate::auth`]).
    None,
}

impl QuotaProject {
    /// The project that is billed, if any.
    pub fn project(&self) -> Option<&ProjectId> {
        match self {
            Self::Project(project) => Some(project),
            Self::None => None,
        }
    }
}

/// Set by the GitHub Actions runner in a job with `permissions: id-token: write` (the job can
/// ask GitHub for an OIDC token).
pub const ACTIONS_ID_TOKEN_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
/// Exported by `google-github-actions/auth` with the path of the credentials file it wrote.
pub const GHA_CREDS_PATH_ENV: &str = "GOOGLE_GHA_CREDS_PATH";

/// Whether zcd runs in GitHub Actions on the Workload Identity credentials that
/// `google-github-actions/auth` writes: `GITHUB_ACTIONS=true` (exactly, like
/// [`crate::auth::CredentialsEnv`]), `GOOGLE_APPLICATION_CREDENTIALS` naming a file (an
/// `external_account` configuration; zcd never opens it) and a trace of the runner's OIDC
/// setup: [`ACTIONS_ID_TOKEN_ENV`] or [`GHA_CREDS_PATH_ENV`]. The first two alone are not
/// enough: a local shell can export both. Then no request carries `x-goog-user-project`: the
/// CI identity holds no `serviceusage.services.use`, and Google refuses a quota project the
/// caller may not use. `env` looks a variable up; an empty value counts as unset.
pub fn github_actions_wif(env: impl Fn(&str) -> Option<OsString>) -> bool {
    let set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    env(GITHUB_ACTIONS_ENV).as_deref() == Some(OsStr::new("true"))
        && set(CREDENTIALS_ENV)
        && (set(ACTIONS_ID_TOKEN_ENV) || set(GHA_CREDS_PATH_ENV))
}

/// [`github_actions_wif`] of the process environment.
pub fn github_actions_wif_from_env() -> bool {
    github_actions_wif(|name| std::env::var_os(name))
}

/// Builder for [`GcpClient`].
pub struct GcpClientBuilder {
    tokens: Arc<dyn TokenSource>,
    quota_project: QuotaProject,
    github_actions_wif: bool,
    network: NetworkPolicy,
    endpoints: Endpoints,
    retry: RetryPolicy,
    lro: LroPolicy,
    http: Option<reqwest::Client>,
}

impl GcpClientBuilder {
    /// Quota project mode (default: the project given to [`GcpClient::builder`]); bootstrap
    /// passes [`QuotaProject::None`].
    pub fn quota_project(mut self, quota: QuotaProject) -> Self {
        self.quota_project = quota;
        self
    }

    /// Never send `x-goog-user-project` (default: [`github_actions_wif_from_env`]).
    pub fn github_actions_wif(mut self, on: bool) -> Self {
        self.github_actions_wif = on;
        self
    }

    /// Network policy (default: read from `ZCD_OFFLINE`).
    pub fn network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    /// API base URLs (default: production Google endpoints).
    pub fn endpoints(mut self, endpoints: Endpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    /// Retry policy (default: 5 attempts, 0.5 s doubling backoff).
    pub fn retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Long-running-operation polling policy.
    pub fn lro(mut self, lro: LroPolicy) -> Self {
        self.lro = lro;
        self
    }

    /// Uses a preconfigured reqwest client (tests: custom DNS resolver, default headers). The
    /// default client refuses redirects and, offline, ignores proxy variables; a supplied client
    /// is responsible for that itself.
    pub fn http_client(mut self, http: reqwest::Client) -> Self {
        self.http = Some(http);
        self
    }

    /// Builds the client. Creating the default reqwest client opens no connection.
    pub fn build(self) -> Result<GcpClient, PortError> {
        let http = match self.http {
            Some(http) => http,
            None => {
                let mut builder = reqwest::Client::builder()
                    .user_agent(concat!("zcd/", env!("CARGO_PKG_VERSION")))
                    .connect_timeout(Duration::from_secs(10))
                    .timeout(Duration::from_secs(60))
                    // The offline check sees only the first URL: a redirect could lead to a
                    // remote host behind its back. Google REST APIs do not redirect.
                    .redirect(reqwest::redirect::Policy::none());
                if self.network.is_offline() {
                    // An HTTP(S)_PROXY from the environment would turn a loopback request into
                    // a connection to the proxy host.
                    builder = builder.no_proxy();
                }
                builder.build().map_err(|err| PortError::Unavailable {
                    message: format!("cannot initialise the HTTP client: {err}"),
                })?
            }
        };
        Ok(GcpClient {
            http,
            tokens: self.tokens,
            quota_project: RwLock::new(self.quota_project),
            routes: RwLock::new(None),
            github_actions_wif: self.github_actions_wif,
            network: self.network,
            endpoints: self.endpoints,
            retry: self.retry,
            lro: self.lro,
        })
    }
}

/// Authenticated, retrying, offline-aware client for Google REST APIs.
pub struct GcpClient {
    http: reqwest::Client,
    tokens: Arc<dyn TokenSource>,
    /// Shared by every adapter over this client, switched once bootstrap is over.
    quota_project: RwLock<QuotaProject>,
    /// Quota project per target project (a command that works in two projects); when set it
    /// decides instead of `quota_project`.
    routes: RwLock<Option<QuotaRoutes>>,
    /// GitHub Actions with Workload Identity: no quota project, whatever `quota_project` says.
    github_actions_wif: bool,
    network: NetworkPolicy,
    endpoints: Endpoints,
    retry: RetryPolicy,
    lro: LroPolicy,
}

impl GcpClient {
    /// Starts a builder; `quota_project` is sent as `x-goog-user-project` on every request
    /// unless [`GcpClientBuilder::quota_project`] says otherwise.
    pub fn builder(tokens: Arc<dyn TokenSource>, quota_project: ProjectId) -> GcpClientBuilder {
        GcpClientBuilder {
            tokens,
            quota_project: QuotaProject::Project(quota_project),
            github_actions_wif: github_actions_wif_from_env(),
            network: NetworkPolicy::from_env(),
            endpoints: Endpoints::default(),
            retry: RetryPolicy::default(),
            lro: LroPolicy::default(),
            http: None,
        }
    }

    /// Starts a builder in bootstrap mode: no `x-goog-user-project` until
    /// [`GcpClient::set_quota_project`] names the project.
    pub fn bootstrap_builder(tokens: Arc<dyn TokenSource>) -> GcpClientBuilder {
        GcpClientBuilder {
            tokens,
            quota_project: QuotaProject::None,
            github_actions_wif: github_actions_wif_from_env(),
            network: NetworkPolicy::from_env(),
            endpoints: Endpoints::default(),
            retry: RetryPolicy::default(),
            lro: LroPolicy::default(),
            http: None,
        }
    }

    /// The current quota project mode.
    pub fn quota_project(&self) -> QuotaProject {
        self.quota_project
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What requests send: [`QuotaProject::None`] with GitHub Actions Workload Identity
    /// credentials, else [`GcpClient::quota_project`].
    pub fn sent_quota_project(&self) -> QuotaProject {
        if self.github_actions_wif {
            QuotaProject::None
        } else {
            self.quota_project()
        }
    }

    /// Sends every later request the quota project `routes` gives the project it targets
    /// ([`target_project`]); `None` goes back to the single mode of
    /// [`GcpClient::set_quota_project`].
    pub fn set_quota_routes(&self, routes: Option<QuotaRoutes>) {
        *self.routes.write().unwrap_or_else(PoisonError::into_inner) = routes;
    }

    /// What a request to `url` sends: [`QuotaProject::None`] with GitHub Actions Workload
    /// Identity credentials, else the route of its target project when routes are set, else
    /// [`GcpClient::quota_project`].
    pub fn sent_quota_project_for(&self, url: &Url) -> QuotaProject {
        if self.github_actions_wif {
            return QuotaProject::None;
        }
        let routes = self.routes.read().unwrap_or_else(PoisonError::into_inner);
        match routes.as_ref() {
            None => self.quota_project(),
            Some(routes) => match routes.for_target(target_project(url).as_ref()) {
                Some(project) => QuotaProject::Project(project.clone()),
                None => QuotaProject::None,
            },
        }
    }

    /// Switches the quota project mode for every later request of every adapter over this
    /// client (`zcd init`: [`QuotaProject::None`] until the project exists and billing is
    /// linked, then [`QuotaProject::Project`]).
    pub fn set_quota_project(&self, quota: QuotaProject) {
        *self
            .quota_project
            .write()
            .unwrap_or_else(PoisonError::into_inner) = quota;
    }

    /// API base URLs.
    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// Long-running-operation polling policy.
    pub fn lro_policy(&self) -> &LroPolicy {
        &self.lro
    }

    /// `GET` and decode JSON.
    pub async fn get<T: DeserializeOwned>(&self, url: Url) -> Result<T, PortError> {
        self.call(Method::GET, url, None).await
    }

    /// `GET` and decode JSON; a 404 is `None` instead of an error.
    pub async fn get_optional<T: DeserializeOwned>(
        &self,
        url: Url,
    ) -> Result<Option<T>, PortError> {
        match self.get(url).await {
            Ok(value) => Ok(Some(value)),
            Err(PortError::NotFound { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// `GET`s every page of a list call: `take` consumes one page and returns its
    /// `nextPageToken`. Stops after a page without (or with an empty) token, or at the first error.
    pub(crate) async fn get_all_pages<P, F>(&self, url: Url, mut take: F) -> Result<(), PortError>
    where
        P: DeserializeOwned + Send,
        F: FnMut(P) -> Result<Option<String>, PortError> + Send,
    {
        let mut page_url = url.clone();
        loop {
            let page: P = self.get(page_url).await?;
            let Some(token) = take(page)?.filter(|token| !token.is_empty()) else {
                return Ok(());
            };
            page_url = url.clone();
            page_url.query_pairs_mut().append_pair("pageToken", &token);
        }
    }

    /// `POST` a JSON body and decode the JSON answer.
    pub async fn post<B, T>(&self, url: Url, body: &B) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        let body = encode_body(body)?;
        self.call(Method::POST, url, Some(body)).await
    }

    /// `POST` a JSON body that only reads (Cloud Logging `entries:list`) and decode the JSON
    /// answer. Retried like a GET (429, 5xx, connect errors, timeouts): repeating a read cannot
    /// do more than the first attempt.
    pub async fn post_read<B, T>(&self, url: Url, body: &B) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        let mut body = encode_body(body)?;
        body.read_only = true;
        self.call(Method::POST, url, Some(body)).await
    }

    /// `POST` a JSON body that carries `secret` (Secret Manager `addVersion`) and decode the JSON
    /// answer. An error answer that quotes the secret back, in any of its [`secret_forms`], is
    /// redacted like an echoed bearer token. A 2xx answer is only decoded into `T` and never
    /// quoted, not even when it cannot be decoded: the caller must not quote the fields it reads
    /// either. It is not searched for the secret: a short value turns up in an ordinary answer by
    /// chance (`123` in the secret `zcd-app-KEY_123`), and refusing such an answer reported a
    /// stored value as a failure.
    pub async fn post_secret<B, T>(
        &self,
        url: Url,
        body: &B,
        secret: &SecretValue,
    ) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        self.send_secret(Method::POST, url, body, secret).await
    }

    /// `PUT` a JSON body that carries `secret` (Cloud SQL `users.update` with a password) and
    /// decode the JSON answer, redacted and never quoted like [`GcpClient::post_secret`].
    pub async fn put_secret<B, T>(
        &self,
        url: Url,
        body: &B,
        secret: &SecretValue,
    ) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        self.send_secret(Method::PUT, url, body, secret).await
    }

    async fn send_secret<B, T>(
        &self,
        method: Method,
        url: Url,
        body: &B,
        secret: &SecretValue,
    ) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        let mut body = encode_body(body)?;
        body.secrets = secret_forms(secret.expose());
        let resource = resource_of(&url);
        let (_, bytes) = self.execute(method, url, Some(body), &resource).await?;
        serde_json::from_slice(&bytes).map_err(|_| PortError::Unsupported {
            message: format!(
                "cannot decode the response for {resource} (not quoted: the request carried a \
                 secret; the request may have taken effect)"
            ),
        })
    }

    /// `PATCH` a JSON body and decode the JSON answer.
    pub async fn patch<B, T>(&self, url: Url, body: &B) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        let body = encode_body(body)?;
        self.call(Method::PATCH, url, Some(body)).await
    }

    /// `PUT` a JSON body and decode the JSON answer.
    pub async fn put<B, T>(&self, url: Url, body: &B) -> Result<T, PortError>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned,
    {
        let body = encode_body(body)?;
        self.call(Method::PUT, url, Some(body)).await
    }

    /// `DELETE` and decode the JSON answer.
    pub async fn delete<T: DeserializeOwned>(&self, url: Url) -> Result<T, PortError> {
        self.call(Method::DELETE, url, None).await
    }

    /// `GET` the raw body with the response headers (GCS `alt=media` downloads carry the
    /// object generation in `x-goog-generation`).
    pub async fn get_raw(&self, url: Url) -> Result<(HeaderMap, Vec<u8>), PortError> {
        let resource = resource_of(&url);
        self.execute(Method::GET, url, None, &resource).await
    }

    /// `POST` raw bytes with `content_type` and decode the JSON answer (GCS media uploads).
    /// Retried like any POST: only on 429 and connect errors.
    pub async fn post_raw<T: DeserializeOwned>(
        &self,
        url: Url,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<T, PortError> {
        let content_type =
            HeaderValue::from_str(content_type).map_err(|_| PortError::InvalidArgument {
                message: format!("`{content_type}` is not a valid content type"),
            })?;
        self.call(
            Method::POST,
            url,
            Some(Body {
                bytes,
                content_type,
                secrets: Vec::new(),
                read_only: false,
            }),
        )
        .await
    }

    /// Sends a request of an API that is not JSON (the Docker registry API) and hands back the
    /// response with its body unread, so the caller can stream it. 2xx and 3xx answers come back
    /// (the client follows no redirect: the caller decides where a `Location` may lead); any
    /// other status is a typed error after the same retries as every request, judged as if the
    /// method were `request.retry_as`. Without `request.authenticated` neither the bearer token
    /// nor `x-goog-user-project` is sent (a pre-signed download URL).
    pub(crate) async fn send_raw(
        &self,
        request: RawRequest,
    ) -> Result<reqwest::Response, PortError> {
        let RawRequest {
            method,
            url,
            headers: extra,
            body,
            authenticated,
            retry_as,
            timeout,
        } = request;
        // Offline refusal comes first: no token fetch, no DNS lookup, no socket.
        self.network.check(&url)?;
        let resource = resource_of(&url);
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        let mut token_tries = 0;
        loop {
            let mut headers = extra.clone();
            let mut token = None;
            if authenticated {
                let current = match self.tokens.access_token().await {
                    Ok(token) => token,
                    Err(PortError::Unavailable { .. }) if token_tries + 1 < TOKEN_ATTEMPTS => {
                        token_tries += 1;
                        tokio::time::sleep(self.retry.backoff(token_tries)).await;
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                let mut bearer = HeaderValue::from_str(&format!("Bearer {}", current.secret()))
                    .map_err(|_| PortError::Unauthenticated {
                        message: "the access token contains characters not allowed in an HTTP \
                                  header"
                            .into(),
                    })?;
                bearer.set_sensitive(true);
                headers.insert(AUTHORIZATION, bearer);
                set_quota_header(&mut headers, &self.sent_quota_project_for(&url))?;
                token = Some(current);
            }
            let mut builder = self.http.request(method.clone(), url.clone());
            if let Some(timeout) = timeout {
                builder = builder.timeout(timeout);
            }
            if let Some((bytes, content_type)) = &body {
                headers.insert(CONTENT_TYPE, content_type.clone());
                builder = builder.body(bytes.clone());
            }
            let (retry_after, rate_limited) = match builder.headers(headers).send().await {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() || status.is_redirection() {
                        return Ok(response);
                    }
                    let retry_after = parse_retry_after(response.headers());
                    if !is_retryable(&retry_as, Failure::Status(status)) || attempt >= max_attempts
                    {
                        let bytes = response.bytes().await.unwrap_or_default();
                        let body = match &token {
                            Some(token) => redacted(&bytes, token.secret(), &[]),
                            None => bytes.to_vec(),
                        };
                        return Err(with_attempts(
                            errors::from_http(status.as_u16(), &body, &resource),
                            attempt,
                        ));
                    }
                    (retry_after, status == StatusCode::TOO_MANY_REQUESTS)
                }
                Err(err) => {
                    let failure = if err.is_connect() {
                        Failure::Connect
                    } else if err.is_timeout() {
                        Failure::Timeout
                    } else {
                        Failure::Other
                    };
                    if !is_retryable(&retry_as, failure) || attempt >= max_attempts {
                        return Err(PortError::Unavailable {
                            message: format!(
                                "{method} {resource} failed after {attempt} attempt(s): {err}"
                            ),
                        });
                    }
                    (None, false)
                }
            };
            tokio::time::sleep(self.retry.retry_delay(attempt, retry_after, rate_limited)).await;
            attempt += 1;
        }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<Body>,
    ) -> Result<T, PortError> {
        let resource = resource_of(&url);
        let (_, bytes) = self.execute(method, url, body, &resource).await?;
        // Some methods (DELETE of a few APIs) answer with an empty body; treat it as `{}`.
        let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
            b"{}"
        } else {
            &bytes
        };
        serde_json::from_slice(bytes).map_err(|err| PortError::Unsupported {
            message: format!("cannot decode the response for {resource}: {err}"),
        })
    }

    /// Sends one logical request with retries and returns the headers and body of the 2xx answer.
    async fn execute(
        &self,
        method: Method,
        url: Url,
        body: Option<Body>,
        resource: &str,
    ) -> Result<(HeaderMap, Vec<u8>), PortError> {
        // Offline refusal comes first: no token fetch, no DNS lookup, no socket.
        self.network.check(&url)?;
        let secrets = body
            .as_ref()
            .map_or(&[][..], |body| body.secrets.as_slice());
        // A POST that only reads is retried like a GET.
        let retry_as = if body.as_ref().is_some_and(|body| body.read_only) {
            Method::GET
        } else {
            method.clone()
        };
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        let mut token_tries = 0;
        loop {
            let token = match self.tokens.access_token().await {
                Ok(token) => token,
                // A transient token failure: nothing was sent yet, so any method may try again.
                // A refused credential (`Unauthenticated`) is final.
                Err(PortError::Unavailable { .. }) if token_tries + 1 < TOKEN_ATTEMPTS => {
                    token_tries += 1;
                    tokio::time::sleep(self.retry.backoff(token_tries)).await;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let mut headers = HeaderMap::new();
            let mut bearer =
                HeaderValue::from_str(&format!("Bearer {}", token.secret())).map_err(|_| {
                    PortError::Unauthenticated {
                        message:
                            "the access token contains characters not allowed in an HTTP header"
                                .into(),
                    }
                })?;
            bearer.set_sensitive(true);
            headers.insert(AUTHORIZATION, bearer);
            set_quota_header(&mut headers, &self.sent_quota_project_for(&url))?;
            let mut request = self.http.request(method.clone(), url.clone());
            if let Some(body) = &body {
                headers.insert(CONTENT_TYPE, body.content_type.clone());
                request = request.body(body.bytes.clone());
            }
            let outcome = request.headers(headers).send().await;
            let (retry_after, rate_limited) = match outcome {
                Ok(response) => {
                    let status = response.status();
                    let retry_after = parse_retry_after(response.headers());
                    let response_headers = response.headers().clone();
                    let bytes = response
                        .bytes()
                        .await
                        .map_err(|err| PortError::Unavailable {
                            message: format!(
                                "{method} {resource}: reading the response failed: {err}"
                            ),
                        })?;
                    // A 2xx answer loses the bearer token too: an operation's `error.message`
                    // or name, and decode errors (serde quotes a string it did not expect),
                    // become error messages. It is not rewritten for the secrets of the
                    // request: rewritten, an answer could read as another result (a version
                    // named like a one-digit secret); `post_secret` never quotes it instead.
                    if status.is_success() {
                        let body = without_token(&bytes, token.secret().as_bytes()).into_owned();
                        return Ok((response_headers, body));
                    }
                    if !is_retryable(&retry_as, Failure::Status(status)) || attempt >= max_attempts
                    {
                        let body = redacted(&bytes, token.secret(), secrets);
                        return Err(with_attempts(
                            errors::from_http(status.as_u16(), &body, resource),
                            attempt,
                        ));
                    }
                    (retry_after, status == StatusCode::TOO_MANY_REQUESTS)
                }
                Err(err) => {
                    let failure = if err.is_connect() {
                        Failure::Connect
                    } else if err.is_timeout() {
                        Failure::Timeout
                    } else {
                        Failure::Other
                    };
                    if !is_retryable(&retry_as, failure) || attempt >= max_attempts {
                        return Err(PortError::Unavailable {
                            message: format!(
                                "{method} {resource} failed after {attempt} attempt(s): {err}"
                            ),
                        });
                    }
                    (None, false)
                }
            };
            tokio::time::sleep(self.retry.retry_delay(attempt, retry_after, rate_limited)).await;
            attempt += 1;
        }
    }
}

/// The project a request targets: the segment after the first `projects` segment of its path
/// (`v2/projects/<id>/locations/...`, `v1/projects/<id>:addFirebase`), when it is a project ID.
/// A project number, a billing account or a bucket path names none.
pub fn target_project(url: &Url) -> Option<ProjectId> {
    let mut segments = url.path_segments()?;
    segments.find(|segment| *segment == "projects")?;
    let next = segments.next()?;
    let id = next.split(':').next().unwrap_or(next);
    ProjectId::parse(id).ok()
}

/// Applies a [`QuotaProject`] mode to request headers: `Project` replaces every earlier value
/// (never append), `None` removes them all.
pub fn set_quota_header(headers: &mut HeaderMap, quota: &QuotaProject) -> Result<(), PortError> {
    match quota {
        QuotaProject::Project(project) => apply_quota_project(headers, project),
        QuotaProject::None => {
            // `remove` drops every value of the header, also several appended ones.
            headers.remove(QUOTA_PROJECT_HEADER);
            Ok(())
        }
    }
}

/// Sets `x-goog-user-project` to `project`, replacing every earlier value (never append).
pub fn apply_quota_project(headers: &mut HeaderMap, project: &ProjectId) -> Result<(), PortError> {
    let value =
        HeaderValue::from_str(project.as_str()).map_err(|_| PortError::InvalidArgument {
            message: format!("project id `{project}` is not a valid header value"),
        })?;
    // `insert` drops all existing values of the header; `append` would produce the
    // "projects/<adc>,<zcd>" 400 seen against the live API.
    headers.insert(HeaderName::from_static(QUOTA_PROJECT_HEADER), value);
    Ok(())
}

/// A request for [`GcpClient::send_raw`].
pub(crate) struct RawRequest {
    pub method: Method,
    pub url: Url,
    /// Headers besides the bearer token, the quota project and `Content-Type`.
    pub headers: HeaderMap,
    /// Bytes and their `Content-Type`.
    pub body: Option<(Vec<u8>, HeaderValue)>,
    /// Send the bearer token and `x-goog-user-project`.
    pub authenticated: bool,
    /// Retried as if it were this method (POST: only when the request provably did not take
    /// effect).
    pub retry_as: Method,
    /// Replaces the client's 60 s limit for the whole request (a blob of hundreds of MB).
    pub timeout: Option<Duration>,
}

/// A request body with its content type. No `Debug`: it may carry a secret.
struct Body {
    bytes: Vec<u8>,
    content_type: HeaderValue,
    /// The [`secret_forms`] of a secret in `bytes` ([`GcpClient::post_secret`]): an error answer
    /// that quotes one is redacted like an echoed bearer token.
    secrets: Vec<Vec<u8>>,
    /// The request only reads ([`GcpClient::post_read`]): retried like a GET.
    read_only: bool,
}

fn encode_body<B: Serialize + ?Sized>(body: &B) -> Result<Body, PortError> {
    let bytes = serde_json::to_vec(body).map_err(|err| PortError::InvalidArgument {
        message: format!("cannot encode the request body: {err}"),
    })?;
    Ok(Body {
        bytes,
        content_type: HeaderValue::from_static("application/json"),
        secrets: Vec::new(),
        read_only: false,
    })
}

/// How one attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// A non-2xx answer.
    Status(StatusCode),
    /// No connection was established, so the request was never sent.
    Connect,
    /// The request may have reached the server before the deadline.
    Timeout,
    /// Any other transport error (TLS, body, protocol).
    Other,
}

/// Whether a failed attempt is worth repeating.
///
/// * GET, PATCH, PUT, DELETE: 429, every 5xx, connect errors and timeouts. Repeating them cannot
///   do more than the first attempt: reads, update-mask patches and deletes are idempotent.
/// * POST: only 429 and connect errors, where Google did not act on the request. A 5xx or a
///   timeout may come after the POST took effect, and not every zcd POST is idempotent: Hosting
///   `versions.create` has no client-chosen ID (a repeat creates a second version) and
///   `releases.create` is not idempotent either; a repeated Cloud Run create would answer
///   ALREADY_EXISTS and hide the first attempt's operation. The error surfaces instead, and the
///   caller re-reads the state.
///
/// Public so that the non-Google adapters (`zcd-ext`: Cloudflare) apply the same rule.
pub fn is_retryable(method: &Method, failure: Failure) -> bool {
    match failure {
        Failure::Status(StatusCode::TOO_MANY_REQUESTS) | Failure::Connect => true,
        Failure::Status(status) => status.is_server_error() && *method != Method::POST,
        Failure::Timeout => *method != Method::POST,
        Failure::Other => false,
    }
}

/// `Retry-After` in seconds (the HTTP-date form is not used by Google APIs and is ignored).
pub fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds))
}

/// `body` with every occurrence of the secret `needle` (a bearer token, an API key, a secret
/// payload) replaced by `<redacted>`. Error messages quote the body of an error answer, and a
/// proxy or a misbehaving server may echo the request headers or body back in it; the secret must
/// not reach the terminal or a log that way.
///
/// Escaped copies count too: serde decodes escapes before an error message or a result quotes a
/// value, and a decoder may be lenient. So the body is also unescaped (`\uXXXX`, `\X`) without
/// regard to quotes, twice for a double-encoded echo, and every raw span whose unescaped text
/// holds the secret is replaced as a whole. A body without the secret comes back byte for byte;
/// valid JSON stays valid, since only whole escape sequences inside a string are replaced.
///
/// Public so that the non-Google adapters (`zcd-ext`) redact their own credentials the same way.
pub fn without_token<'a>(body: &'a [u8], needle: &[u8]) -> Cow<'a, [u8]> {
    let raw = replace_all(body, needle);
    let current = raw.as_deref().unwrap_or(body);
    match replace_spans(current, escaped_spans(current, needle)) {
        Some(redacted) => Cow::Owned(redacted),
        None => raw.map_or(Cow::Borrowed(body), Cow::Owned),
    }
}

/// The forms in which a secret the request carried can come back: as it is, and base64-encoded
/// (standard and URL-safe, without padding, so a copy that drops it is caught too), also for its
/// longest prefix of whole 3-byte groups, which is what shows when the secret is encoded at the
/// start of a longer value. No empty form, no form twice.
///
/// Public so that `zcd-ext` redacts a Basic-auth password the same way.
pub fn secret_forms(secret: &[u8]) -> Vec<Vec<u8>> {
    let aligned = &secret[..secret.len() - secret.len() % 3];
    let mut forms = vec![secret.to_vec()];
    for part in [secret, aligned] {
        let standard = base64_encode(part).trim_end_matches('=').to_owned();
        let url_safe = standard.replace('+', "-").replace('/', "_");
        forms.push(standard.into_bytes());
        forms.push(url_safe.into_bytes());
    }
    let mut unique: Vec<Vec<u8>> = Vec::new();
    for form in forms {
        if !form.is_empty() && !unique.contains(&form) {
            unique.push(form);
        }
    }
    unique
}

/// Start and end of every occurrence of `needle` in `haystack`, left to right, not overlapping.
fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    if needle.is_empty() {
        return found;
    }
    let mut at = 0;
    while let Some(offset) = haystack[at..]
        .windows(needle.len())
        .position(|window| window == needle)
    {
        found.push((at + offset, at + offset + needle.len()));
        at += offset + needle.len();
    }
    found
}

/// `haystack` with every `needle` replaced by `<redacted>`; `None` when it holds none.
fn replace_all(haystack: &[u8], needle: &[u8]) -> Option<Vec<u8>> {
    replace_spans(haystack, find_all(haystack, needle))
}

/// `raw` with each span replaced by `<redacted>` (overlapping spans merged); `None` for none.
fn replace_spans(raw: &[u8], mut spans: Vec<(usize, usize)>) -> Option<Vec<u8>> {
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable();
    let mut out = Vec::with_capacity(raw.len());
    let mut copied = 0;
    for (start, end) in spans {
        if start >= copied {
            out.extend_from_slice(&raw[copied..start]);
            out.extend_from_slice(b"<redacted>");
        }
        // An overlapping span widens the one already written.
        copied = copied.max(end);
    }
    out.extend_from_slice(&raw[copied..]);
    Some(out)
}

/// One round of lenient unescaping, and for every output byte the raw span it came from.
struct Unescaped {
    bytes: Vec<u8>,
    /// `starts[i]..ends[i]` is the raw text that produced `bytes[i]`.
    starts: Vec<usize>,
    ends: Vec<usize>,
}

/// Decodes `\uXXXX` (a surrogate pair as one character, a lone surrogate as U+FFFD) and every
/// other `\X` (the JSON ones to their character, any other byte to itself) anywhere in `raw`,
/// inside a string or not; every other byte, valid UTF-8 or not, is copied. Linear in `raw`.
fn unescape(raw: &[u8]) -> Unescaped {
    let hex = |at: usize| {
        let digits = raw.get(at..at + 4)?;
        let text = std::str::from_utf8(digits).ok()?;
        digits
            .iter()
            .all(u8::is_ascii_hexdigit)
            .then(|| u32::from_str_radix(text, 16).ok())
            .flatten()
    };
    let encode = |unit: u32, buf: &mut [u8; 4]| -> usize {
        char::from_u32(unit)
            .unwrap_or(char::REPLACEMENT_CHARACTER)
            .encode_utf8(buf)
            .len()
    };
    let mut out = Unescaped {
        bytes: Vec::with_capacity(raw.len()),
        starts: Vec::with_capacity(raw.len()),
        ends: Vec::with_capacity(raw.len()),
    };
    let mut at = 0;
    while at < raw.len() {
        let mut buf = [0u8; 4];
        let (count, len) = if raw[at] != b'\\' || at + 1 == raw.len() {
            buf[0] = raw[at];
            (1, 1)
        } else {
            match raw[at + 1] {
                b'u' => match hex(at + 2) {
                    Some(high @ 0xD800..=0xDBFF) => {
                        let low = (raw.get(at + 6..at + 8) == Some(&b"\\u"[..]))
                            .then(|| hex(at + 8))
                            .flatten()
                            .filter(|low| (0xDC00..=0xDFFF).contains(low));
                        match low {
                            Some(low) => (
                                encode(
                                    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00),
                                    &mut buf,
                                ),
                                12,
                            ),
                            None => (encode(0xFFFD, &mut buf), 6),
                        }
                    }
                    // A lone low surrogate is no `char` either: U+FFFD.
                    Some(unit) => (encode(unit, &mut buf), 6),
                    // `\u` without four hex digits: the backslash stays, the rest is text.
                    None => {
                        buf[0] = b'\\';
                        (1, 1)
                    }
                },
                escaped => {
                    buf[0] = match escaped {
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        other => other,
                    };
                    (1, 2)
                }
            }
        };
        for &byte in &buf[..count] {
            out.bytes.push(byte);
            out.starts.push(at);
            out.ends.push(at + len);
        }
        at += len;
    }
    out
}

/// Raw spans of `raw` whose unescaped text holds `needle`: after one round, and after a second
/// one for a double-encoded body (the spans of the second round are mapped back through the
/// first). Empty when `raw` has no backslash.
fn escaped_spans(raw: &[u8], needle: &[u8]) -> Vec<(usize, usize)> {
    if !raw.contains(&b'\\') {
        return Vec::new();
    }
    let first = unescape(raw);
    let mut spans: Vec<(usize, usize)> = find_all(&first.bytes, needle)
        .into_iter()
        .map(|(start, end)| (first.starts[start], first.ends[end - 1]))
        .collect();
    if first.bytes.contains(&b'\\') {
        let second = unescape(&first.bytes);
        spans.extend(
            find_all(&second.bytes, needle)
                .into_iter()
                .map(|(start, end)| {
                    let (start, end) = (second.starts[start], second.ends[end - 1]);
                    (first.starts[start], first.ends[end - 1])
                }),
        );
    }
    spans
}

/// `bytes` without the bearer token and without the secrets the request body carried.
fn redacted(bytes: &[u8], token: &str, secrets: &[Vec<u8>]) -> Vec<u8> {
    secrets.iter().fold(
        without_token(bytes, token.as_bytes()).into_owned(),
        |body, secret| without_token(&body, secret).into_owned(),
    )
}

/// Adds the attempt count to errors that persisted through retries.
fn with_attempts(err: PortError, attempts: u32) -> PortError {
    if attempts <= 1 {
        return err;
    }
    match err {
        PortError::Unavailable { message } => PortError::Unavailable {
            message: format!("{message} (after {attempts} attempts)"),
        },
        PortError::QuotaExceeded { message } => PortError::QuotaExceeded {
            message: format!("{message} (after {attempts} attempts)"),
        },
        other => other,
    }
}

/// Resource name for error messages: the URL path without the API version segment
/// (`/v2/projects/p/locations/r/services/s` → `projects/p/locations/r/services/s`).
fn resource_of(url: &Url) -> String {
    let path = url.path().trim_start_matches('/');
    match path.split_once('/') {
        Some((version, rest)) if version.starts_with('v') && !rest.is_empty() => rest.to_owned(),
        _ => path.to_owned(),
    }
}

/// Joins `relative` (no leading `/`) onto an API root. The result must stay on the root's
/// origin and below its path: `relative` may come from a server (LRO operation names), and
/// `Url::join` alone would follow `//other.host/x`, `https://other.host/x`, `/x` or `../x`, which
/// would send the bearer token elsewhere.
pub(crate) fn api_url(root: &Url, relative: &str) -> Result<Url, PortError> {
    let url = root
        .join(relative)
        .map_err(|err| PortError::InvalidArgument {
            message: format!("cannot build a request URL for `{relative}`: {err}"),
        })?;
    let inside = url.origin() == root.origin()
        && url.username() == root.username()
        && url.password() == root.password()
        && url.path().starts_with(root.path());
    if inside {
        Ok(url)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{relative}` leaves the API root {root}"),
        })
    }
}

/// Checks that a value is safe as one URL path segment (IDs, regions, domains).
pub(crate) fn path_segment<'a>(kind: &str, value: &'a str) -> Result<&'a str, PortError> {
    let valid = !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' || b == b'_'
        })
        && value != "."
        && value != "..";
    if valid {
        Ok(value)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{value}` is not a valid {kind}"),
        })
    }
}

/// Percent-encodes `value` as one URL path segment: every byte except unreserved characters
/// (`A-Za-z0-9-._~`) and the bytes in `keep` becomes `%XX`, so a `/` in a GCS object or an AR
/// package name cannot start a new segment and a `%` cannot smuggle an escape. Empty values,
/// `.` and `..` are refused: a URL parser would still resolve those as traversal.
pub(crate) fn encoded_segment(kind: &str, value: &str, keep: &[u8]) -> Result<String, PortError> {
    if value.is_empty() || value == "." || value == ".." || value.contains(char::is_control) {
        return Err(PortError::InvalidArgument {
            message: format!("`{value}` is not a valid {kind}"),
        });
    }
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved || keep.contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_segments_cannot_add_path_segments() {
        assert_eq!(
            encoded_segment("object", "killswitch/state.json", b""),
            Ok("killswitch%2Fstate.json".into())
        );
        assert_eq!(
            encoded_segment("object", "a b%2F..", b""),
            Ok("a%20b%252F..".into())
        );
        assert_eq!(
            encoded_segment("digest", "sha256:ab", b":"),
            Ok("sha256:ab".into())
        );
        assert_eq!(
            encoded_segment("object", "zcd/0.1.0/zcd-x86_64", b""),
            Ok("zcd%2F0.1.0%2Fzcd-x86_64".into())
        );
        for bad in ["", ".", "..", "a\nb"] {
            assert!(encoded_segment("object", bad, b"").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_the_github_actions_runner_with_wif_credentials_drops_the_quota_project() {
        const CREDS: &str = "/runner/_temp/gha-creds-1.json";
        const ID_TOKEN_URL: &str = "https://pipelines.actions.githubusercontent.com/x/idtoken";
        let wif = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, OsString)> = vars
                .iter()
                .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
                .collect();
            github_actions_wif(|name| {
                vars.iter()
                    .find(|(var, _)| var == name)
                    .map(|(_, value)| value.clone())
            })
        };
        let base = [
            ("GITHUB_ACTIONS", "true"),
            ("GOOGLE_APPLICATION_CREDENTIALS", CREDS),
        ];
        for trace in [
            ("ACTIONS_ID_TOKEN_REQUEST_URL", ID_TOKEN_URL),
            ("GOOGLE_GHA_CREDS_PATH", CREDS),
        ] {
            assert!(wif(&[base[0], base[1], trace]), "{trace:?}");
        }
        let token = ("ACTIONS_ID_TOKEN_REQUEST_URL", ID_TOKEN_URL);
        for vars in [
            // A local shell that exported both: no trace of the runner's OIDC setup.
            &base[..],
            &[base[0], base[1], ("ACTIONS_ID_TOKEN_REQUEST_URL", "")],
            &[base[0], base[1], ("GOOGLE_GHA_CREDS_PATH", "")],
            &[base[1], token],
            &[("GITHUB_ACTIONS", "1"), base[1], token],
            &[("GITHUB_ACTIONS", "TRUE"), base[1], token],
            &[base[0], token],
            &[base[0], ("GOOGLE_APPLICATION_CREDENTIALS", ""), token],
        ] {
            assert!(!wif(vars), "{vars:?}");
        }
    }

    #[test]
    fn quota_routes_follow_the_project_a_request_targets() {
        let project = |id: &str| ProjectId::parse(id).expect("project");
        let url = |text: &str| Url::parse(text).expect("url");
        let old = project("zcd-home-4f2a1c");
        let paid = project("zcd-shop-9b8c7d");
        assert_eq!(
            target_project(&url(
                "https://run.googleapis.com/v2/projects/zcd-shop-9b8c7d/locations/-/services"
            )),
            Some(paid.clone())
        );
        assert_eq!(
            target_project(&url(
                "https://firebase.googleapis.com/v1beta1/projects/zcd-shop-9b8c7d:addFirebase"
            )),
            Some(paid.clone())
        );
        for none in [
            "https://cloudbilling.googleapis.com/v1/billingAccounts/x/projects",
            "https://storage.googleapis.com/storage/v1/b/zcd-state-1/o/killswitch%2Fstate.json",
            "https://billingbudgets.googleapis.com/v1/projects/100000000001/budgets",
        ] {
            assert_eq!(target_project(&url(none)), None, "{none}");
        }
        let client = GcpClient::builder(
            Arc::new(zcd_testkit::StaticTokenSource::new("ya29.test")),
            old.clone(),
        )
        .github_actions_wif(false)
        .build()
        .expect("client");
        let to_paid = url("https://run.googleapis.com/v2/projects/zcd-shop-9b8c7d/locations/-");
        let to_old = url("https://run.googleapis.com/v2/projects/zcd-home-4f2a1c/locations/-");
        let billing = url("https://cloudbilling.googleapis.com/v1/billingAccounts");
        assert_eq!(
            client.sent_quota_project_for(&to_paid),
            QuotaProject::Project(old.clone()),
            "no routes: the single quota project"
        );
        let mut routes = QuotaRoutes {
            per_project: [(old.clone(), Some(old.clone())), (paid.clone(), None)].into(),
            default: Some(old.clone()),
        };
        client.set_quota_routes(Some(routes.clone()));
        assert_eq!(client.sent_quota_project_for(&to_paid), QuotaProject::None);
        assert_eq!(
            client.sent_quota_project_for(&to_old),
            QuotaProject::Project(old.clone())
        );
        assert_eq!(
            client.sent_quota_project_for(&billing),
            QuotaProject::Project(old.clone())
        );
        routes.per_project.insert(paid.clone(), Some(paid.clone()));
        client.set_quota_routes(Some(routes));
        assert_eq!(
            client.sent_quota_project_for(&to_paid),
            QuotaProject::Project(paid)
        );
        client.set_quota_routes(None);
        assert_eq!(
            client.sent_quota_project_for(&billing),
            QuotaProject::Project(old)
        );
    }

    #[test]
    fn default_endpoints_are_google() {
        let endpoints = Endpoints::default();
        assert_eq!(endpoints.run.as_str(), RUN_ENDPOINT);
        assert_eq!(endpoints.hosting.as_str(), HOSTING_ENDPOINT);
        assert_eq!(endpoints.billing.as_str(), BILLING_ENDPOINT);
        assert_eq!(endpoints.budgets.as_str(), BUDGETS_ENDPOINT);
        assert_eq!(endpoints.service_usage.as_str(), SERVICE_USAGE_ENDPOINT);
        assert_eq!(
            endpoints.resource_manager.as_str(),
            RESOURCE_MANAGER_ENDPOINT
        );
        assert_eq!(endpoints.iam.as_str(), IAM_ENDPOINT);
        assert_eq!(endpoints.pubsub.as_str(), PUBSUB_ENDPOINT);
        assert_eq!(endpoints.storage.as_str(), STORAGE_ENDPOINT);
        assert_eq!(
            endpoints.artifact_registry.as_str(),
            ARTIFACT_REGISTRY_ENDPOINT
        );
        assert_eq!(endpoints.logging.as_str(), LOGGING_ENDPOINT);
        assert_eq!(endpoints.firebase.as_str(), FIREBASE_ENDPOINT);
        assert_eq!(endpoints.monitoring.as_str(), MONITORING_ENDPOINT);
        assert_eq!(endpoints.secret_manager.as_str(), SECRET_MANAGER_ENDPOINT);
        assert_eq!(endpoints.asset.as_str(), ASSET_ENDPOINT);
        assert_eq!(endpoints.scheduler.as_str(), SCHEDULER_ENDPOINT);
        assert_eq!(endpoints.firestore.as_str(), FIRESTORE_ENDPOINT);
        assert_eq!(endpoints.firebase_rules.as_str(), FIREBASE_RULES_ENDPOINT);
        assert_eq!(endpoints.sql_admin.as_str(), SQL_ADMIN_ENDPOINT);
        let local = Endpoints::all("http://127.0.0.1:9000").expect("valid root");
        assert_eq!(local.run.as_str(), "http://127.0.0.1:9000/");
        assert_eq!(local.billing.as_str(), "http://127.0.0.1:9000/");
        assert_eq!(local.firebase.as_str(), "http://127.0.0.1:9000/");
        assert!(Endpoints::all("not a url").is_err());
    }

    #[test]
    fn quota_project_header_is_replaced_not_appended() {
        // What google-cloud-auth 1.18 does with an ADC file whose quota project is foreign.
        let mut headers = HeaderMap::new();
        headers.append(
            QUOTA_PROJECT_HEADER,
            HeaderValue::from_static("authors-other-project"),
        );
        headers.append(
            QUOTA_PROJECT_HEADER,
            HeaderValue::from_static("second-foreign-value"),
        );
        let zcd = ProjectId::parse("zcd-home-4f2a1c").expect("valid project id");
        apply_quota_project(&mut headers, &zcd).expect("valid header");
        let values: Vec<_> = headers.get_all(QUOTA_PROJECT_HEADER).iter().collect();
        assert_eq!(values, [HeaderValue::from_static("zcd-home-4f2a1c")]);
    }

    #[test]
    fn quota_mode_none_removes_every_value_and_project_mode_replaces_them() {
        let foreign = || {
            let mut headers = HeaderMap::new();
            headers.append(
                QUOTA_PROJECT_HEADER,
                HeaderValue::from_static("authors-other-project"),
            );
            headers.append(
                QUOTA_PROJECT_HEADER,
                HeaderValue::from_static("second-foreign-value"),
            );
            headers
        };
        let mut headers = foreign();
        set_quota_header(&mut headers, &QuotaProject::None).expect("none");
        assert_eq!(headers.get_all(QUOTA_PROJECT_HEADER).iter().count(), 0);
        let zcd = ProjectId::parse("zcd-home-4f2a1c").expect("valid project id");
        let mut headers = foreign();
        set_quota_header(&mut headers, &QuotaProject::Project(zcd.clone())).expect("project");
        let values: Vec<_> = headers.get_all(QUOTA_PROJECT_HEADER).iter().collect();
        assert_eq!(values, [HeaderValue::from_static("zcd-home-4f2a1c")]);
        assert_eq!(QuotaProject::Project(zcd.clone()).project(), Some(&zcd));
        assert_eq!(QuotaProject::None.project(), None);
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        let policy = RetryPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(3),
        };
        let delays: Vec<_> = (1..=5).map(|retry| policy.backoff(retry)).collect();
        assert_eq!(
            delays,
            [
                Duration::from_millis(500),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(3),
                Duration::from_secs(3),
            ]
        );
        assert_eq!(policy.backoff(200), Duration::from_secs(3));
    }

    #[test]
    fn rate_limit_backoff_outlasts_a_per_minute_quota() {
        let policy = RetryPolicy::default();
        let delays: Vec<_> = (1..=4)
            .map(|retry| policy.rate_limit_backoff(retry))
            .collect();
        assert_eq!(
            delays,
            [5, 10, 20, 30].map(Duration::from_secs),
            "the four waits between five attempts"
        );
        assert!(delays.iter().sum::<Duration>() > Duration::from_secs(60));
        assert_eq!(policy.rate_limit_backoff(200), Duration::from_secs(30));
        // Never shorter than the normal schedule, and capped like it (tests use tiny caps).
        let slow = RetryPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_secs(8),
            max_backoff: Duration::from_secs(60),
        };
        assert_eq!(slow.rate_limit_backoff(1), Duration::from_secs(8));
        let fast = RetryPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
        };
        assert_eq!(fast.rate_limit_backoff(3), Duration::from_millis(5));
    }

    #[test]
    fn retry_delay_prefers_retry_after_then_the_rate_limit_schedule() {
        let policy = RetryPolicy::default();
        let after = Some(Duration::from_secs(7));
        assert_eq!(policy.retry_delay(1, after, true), Duration::from_secs(7));
        assert_eq!(
            policy.retry_delay(1, Some(Duration::from_secs(600)), false),
            Duration::from_secs(30)
        );
        assert_eq!(policy.retry_delay(1, None, true), Duration::from_secs(5));
        assert_eq!(
            policy.retry_delay(1, None, false),
            Duration::from_millis(500)
        );
        assert_eq!(policy.retry_delay(3, None, true), Duration::from_secs(20));
        assert_eq!(policy.retry_delay(3, None, false), Duration::from_secs(2));
    }

    fn status(code: u16) -> Failure {
        Failure::Status(StatusCode::from_u16(code).expect("status"))
    }

    #[test]
    fn idempotent_methods_retry_429_5xx_connect_errors_and_timeouts() {
        for method in [Method::GET, Method::PATCH, Method::PUT, Method::DELETE] {
            for failure in [
                status(429),
                status(500),
                status(502),
                status(503),
                status(504),
                Failure::Connect,
                Failure::Timeout,
            ] {
                assert!(is_retryable(&method, failure), "{method} {failure:?}");
            }
            for failure in [
                status(400),
                status(401),
                status(403),
                status(404),
                status(409),
                status(412),
                Failure::Other,
            ] {
                assert!(!is_retryable(&method, failure), "{method} {failure:?}");
            }
        }
    }

    #[test]
    fn post_retries_only_when_the_request_did_not_take_effect() {
        assert!(is_retryable(&Method::POST, status(429)));
        assert!(is_retryable(&Method::POST, Failure::Connect));
        for failure in [
            status(500),
            status(502),
            status(503),
            status(504),
            Failure::Timeout,
            Failure::Other,
            status(400),
            status(409),
        ] {
            assert!(!is_retryable(&Method::POST, failure), "POST {failure:?}");
        }
    }

    #[test]
    fn api_urls_stay_below_the_api_root() {
        let root = Url::parse("https://run.googleapis.com/v2/").expect("root");
        assert_eq!(
            api_url(&root, "projects/p/locations/r/operations/o")
                .expect("inside")
                .as_str(),
            "https://run.googleapis.com/v2/projects/p/locations/r/operations/o"
        );
        for escape in [
            "//attacker.example/x",
            "https://attacker.example/x",
            "http://run.googleapis.com/v2/x",
            "https://run.googleapis.com:8443/v2/x",
            "//user:pass@run.googleapis.com/v2/x",
            "/v1/projects/p",
            "../v1/projects/p",
            "projects/../../v1/x",
            "%2e%2e/v1/x",
        ] {
            let err = api_url(&root, escape).expect_err(escape);
            assert!(
                matches!(&err, PortError::InvalidArgument { message } if message.contains("leaves the API root")),
                "{escape}: {err:?}"
            );
        }
        // A loopback mock root keeps its port.
        let mock = Url::parse("http://127.0.0.1:9000/v1beta1/").expect("mock root");
        assert!(api_url(&mock, "sites/s").is_ok());
        assert!(api_url(&mock, "//127.0.0.1:9001/v1beta1/sites/s").is_err());
    }

    #[test]
    fn resource_names_drop_the_api_version() {
        let url = Url::parse("https://run.googleapis.com/v2/projects/p/locations/r/services/s")
            .expect("url");
        assert_eq!(resource_of(&url), "projects/p/locations/r/services/s");
        let url = Url::parse("https://firebasehosting.googleapis.com/v1beta1/sites/s/releases")
            .expect("url");
        assert_eq!(resource_of(&url), "sites/s/releases");
        let url = Url::parse("https://cloudbilling.googleapis.com/v1/projects/p/billingInfo")
            .expect("url");
        assert_eq!(resource_of(&url), "projects/p/billingInfo");
    }

    #[test]
    fn secrets_are_redacted_raw_and_in_every_escaped_form() {
        let secret = b"ya29.SECRET";
        let redact = |body: &[u8]| without_token(body, secret).into_owned();
        let text = |body: &str| String::from_utf8(redact(body.as_bytes())).expect("utf-8");
        // `\u0079` is `y`: the escapes are built at run time.
        let y = "\\u0079";
        let all: String = "ya29.SECRET"
            .encode_utf16()
            .map(|unit| format!("\\u{unit:04x}"))
            .collect();
        assert_eq!(
            text("a ya29.SECRET b ya29.SECRET"),
            "a <redacted> b <redacted>"
        );
        // Valid JSON stays valid; the escape sequences are replaced whole.
        for (body, want) in [
            (
                format!(r#"{{"message": "had {all}", "n": 1}}"#),
                r#"{"message": "had <redacted>", "n": 1}"#.to_owned(),
            ),
            (
                format!(r#"["{y}a29.SECRET\n", "ok \"quoted\""]"#),
                r#"["<redacted>\n", "ok \"quoted\""]"#.to_owned(),
            ),
            // A surrogate pair right before the secret is one character.
            (
                format!(r#""\ud83d\ude00{y}a29.SECRET""#),
                r#""\ud83d\ude00<redacted>""#.to_owned(),
            ),
            // Double-encoded: JSON in a JSON string.
            (
                r#"{"body": "{\"m\": \"\\u0079a29.SECRET\"}"}"#.to_owned(),
                r#"{"body": "{\"m\": \"<redacted>\"}"}"#.to_owned(),
            ),
        ] {
            assert_eq!(text(&body), want, "{body}");
            serde_json::from_str::<serde_json::Value>(&want).expect("still JSON");
        }
        // What serde rejects or a parser that tracks quotes would pair wrongly.
        for (body, want) in [
            // A lone surrogate before the secret.
            (
                format!(r#""\ud800{y}a29.SECRET""#),
                r#""\ud800<redacted>""#.to_owned(),
            ),
            // A body cut off inside the literal.
            (
                format!(r#"{{"m": "{y}a29.SECRET"#),
                r#"{"m": "<redacted>"#.to_owned(),
            ),
            // A raw tab inside the literal.
            (
                format!("\"{y}a29.SECRET\t\""),
                "\"<redacted>\t\"".to_owned(),
            ),
            // An HTML page with an unbalanced quote before the echo; a raw copy as well.
            (
                format!(r#"<p>He said "hi</p><pre>{{"h":"{y}a29.SECRET"}}</pre> ya29.SECRET"#),
                r#"<p>He said "hi</p><pre>{"h":"<redacted>"}</pre> <redacted>"#.to_owned(),
            ),
        ] {
            assert_eq!(text(&body), want, "{body}");
        }
        // Bytes that are no UTF-8 at all.
        let mut body = b"\"\xff".to_vec();
        body.extend_from_slice(format!("{y}a29.SECRET\"").as_bytes());
        assert_eq!(redact(&body), b"\"\xff<redacted>\"");
        // Nothing to redact: the body comes back unchanged and borrowed, escapes included.
        for body in [
            format!(
                r#"{{"name": "a\"b", "path": "x\/y", "note": "{}"}}"#,
                "\\u00e9"
            ),
            format!(r#"{{"open": "{y}a29.SECRE"#),
            format!(r#"\uZZZZ {y}a29.SECRE \"#),
            "no quotes \\ at all\\".to_owned(),
            String::new(),
        ] {
            let kept = without_token(body.as_bytes(), secret);
            assert!(matches!(kept, Cow::Borrowed(_)), "{body}");
            assert_eq!(&*kept, body.as_bytes());
        }
        // An empty needle redacts nothing.
        let kept = without_token(b"a\\\"b\"", b"");
        assert!(matches!(kept, Cow::Borrowed(_)));
        assert_eq!(&*kept, b"a\\\"b\"");
    }

    #[test]
    fn secret_forms_cover_base64_variants_and_aligned_prefixes() {
        let forms = |secret: &[u8]| -> Vec<String> {
            secret_forms(secret)
                .into_iter()
                .map(|form| String::from_utf8_lossy(&form).into_owned())
                .collect()
        };
        // `abcd` is `YWJjZA==`; its aligned prefix `abc` is `YWJj`; URL-safe is the same.
        assert_eq!(forms(b"abcd"), ["abcd", "YWJjZA", "YWJj"]);
        // `0xfb 0xff` is `+/8=`: both alphabets; no aligned prefix.
        assert_eq!(forms(&[0xfb, 0xff])[1..], ["+/8", "-_8"]);
        assert_eq!(forms(b"abc"), ["abc", "YWJj"]);
        assert!(secret_forms(b"").is_empty());
    }

    #[test]
    fn path_segments_reject_traversal_and_separators() {
        for ok in ["us-central1", "zcd-s4-us", "zcd-spike.example.com", "a_b"] {
            assert_eq!(path_segment("id", ok), Ok(ok));
        }
        for bad in ["", ".", "..", "a/b", "a?b", "a#b", "A", "a b", "a%2fb"] {
            assert!(path_segment("id", bad).is_err(), "{bad}");
        }
    }
}
