//! Read-only [`NeonApi`] over the Neon API v2 (`zcd ls`, `zcd neon login`, `zcd neon link`).
//!
//! * Key: a Neon API key, from [`KEY_ENV`] or the file `zcd neon login` writes (the CLI picks).
//!   It is sent as a bearer header marked sensitive, `Debug` prints `<redacted>`, and no error
//!   message contains it; Neon's own error messages are not copied into errors either.
//! * `ZCD_OFFLINE`: every URL is checked with the same [`NetworkPolicy`] as the Google adapters
//!   before anything else happens.
//! * Only GETs, retried on 429, 5xx, connect errors and timeouts (`zcd_gcp::http::is_retryable`).
//!   zcd never changes anything in Neon.
//! * Calls: `GET projects?limit=400` (then `cursor=<pagination.cursor>` while a page is full),
//!   `GET projects/{id}/branches`, and for [`NeonApi::connection_uri`] `GET
//!   projects/{id}/branches/{branch}/databases` (the branch must hold exactly one database; its
//!   owner is the role) and `GET projects/{id}/connection_uri?branch_id=&database_name=
//!   &role_name=&pooled=false`. The connection string goes straight into a [`SecretValue`]: a
//!   failed decode of that answer reports no detail of it.
//! * [`NeonApi::spending_limit`]: `GET projects/{id}` for its `org_id`, then `GET
//!   organizations/{org_id}/billing/spending_limit`. Neon serves that only on the paid plans
//!   (Launch, Scale) and answers 422 on the others, so 200 is [`NeonPlan::Paid`] and 422 is
//!   [`NeonPlan::Free`]. The threshold itself is ignored: it only sends e-mails, and the plan
//!   is changed in the Neon console, not through the API.
//!
//! Assumed (Neon API reference, not exercised live): the shapes `{projects[], pagination{cursor}}`,
//! `{branches[]}`, `{databases[{name, owner_name}]}` and `{uri}`, the `limit` maximum of 400, the
//! branch flag `default` (older answers call it `primary`), that a key of a personal account
//! lists its own projects without `org_id`, that `connection_uri` hands out the role's
//! current password without resetting it, and that every project answers its `org_id` (a
//! project without one is reported as unsupported rather than guessed free or paid).

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zcd_core::ports::{NeonApi, NeonBranch, NeonPlan, NeonProject, PortError, SecretValue};
use zcd_gcp::http::{Failure, is_retryable, parse_retry_after, without_token};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

/// Environment variable holding the Neon API key.
pub const KEY_ENV: &str = "NEON_API_KEY";
/// Production API root.
pub const NEON_ENDPOINT: &str = "https://console.neon.tech/api/v2/";
/// The longest connection string zcd stores (Secret Manager takes 64 KiB; Neon's are ~150 B).
const MAX_URI_BYTES: usize = 4096;
/// Projects per listing page (the API's maximum).
const PAGE_LIMIT: usize = 400;
/// Pages followed at most: far more projects than a free account holds.
const MAX_PAGES: usize = 50;

/// Neon API key. `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct NeonKey(String);

impl NeonKey {
    /// Wraps a key.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Reads [`KEY_ENV`]; `None` when it is unset or empty (Neon is then not listed).
    pub fn from_env() -> Option<Self> {
        Self::from_env_value(std::env::var(KEY_ENV).ok())
    }

    /// Interprets a value of [`KEY_ENV`] (tests pass it directly).
    pub fn from_env_value(value: Option<String>) -> Option<Self> {
        value
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty())
            .map(Self)
    }

    /// The key itself, for `zcd neon login` to store it. Callers must never print or log it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    fn header(&self) -> Result<HeaderValue, PortError> {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", self.0)).map_err(|_| {
            PortError::Unauthenticated {
                message: "the Neon API key contains characters not allowed in an HTTP header"
                    .to_owned(),
            }
        })?;
        value.set_sensitive(true);
        Ok(value)
    }
}

impl fmt::Debug for NeonKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NeonKey(<redacted>)")
    }
}

/// Neon REST adapter (reads only).
pub struct NeonRest {
    http: reqwest::Client,
    key: NeonKey,
    root: Url,
    network: NetworkPolicy,
    retry: RetryPolicy,
}

impl fmt::Debug for NeonRest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeonRest")
            .field("key", &self.key)
            .field("root", &self.root.as_str())
            .field("network", &self.network)
            .finish()
    }
}

impl NeonRest {
    /// Production adapter with `key`; `ZCD_OFFLINE` from `network`.
    pub fn production(key: NeonKey, network: NetworkPolicy) -> Result<Self, PortError> {
        Self::new(key, NEON_ENDPOINT, network, RetryPolicy::default())
    }

    /// Adapter against `root` (tests: a local mock server). Creating it opens no connection.
    pub fn new(
        key: NeonKey,
        root: &str,
        network: NetworkPolicy,
        retry: RetryPolicy,
    ) -> Result<Self, PortError> {
        let normalized = if root.ends_with('/') {
            root.to_owned()
        } else {
            format!("{root}/")
        };
        let root = Url::parse(&normalized).map_err(|err| PortError::InvalidArgument {
            message: format!("`{root}` is not an API root URL: {err}"),
        })?;
        let mut builder = reqwest::Client::builder()
            .user_agent(concat!("zcd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            // A redirect would carry the key to wherever it points; zcd follows none.
            .redirect(reqwest::redirect::Policy::none());
        if network.is_offline() {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| PortError::Unavailable {
            message: format!("cannot initialise the HTTP client: {err}"),
        })?;
        Ok(Self {
            http,
            key,
            root,
            network,
            retry,
        })
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        let url = self
            .root
            .join(relative)
            .map_err(|err| PortError::InvalidArgument {
                message: format!("cannot build a Neon URL for `{relative}`: {err}"),
            })?;
        if url.origin() == self.root.origin() && url.path().starts_with(self.root.path()) {
            Ok(url)
        } else {
            Err(PortError::InvalidArgument {
                message: format!("`{relative}` leaves the Neon API root"),
            })
        }
    }

    /// One GET with retries, decoded from JSON; a non-2xx answer is a typed error.
    async fn get<T: DeserializeOwned>(&self, url: Url, what: &str) -> Result<T, PortError> {
        let bytes = self.get_bytes(url, what).await?;
        serde_json::from_slice(&bytes).map_err(|err| PortError::Unsupported {
            message: format!("cannot decode Neon's answer for {what}: {err}"),
        })
    }

    /// One GET with retries: the body of a 2xx answer; a non-2xx answer is a typed error.
    async fn get_bytes(&self, url: Url, what: &str) -> Result<Vec<u8>, PortError> {
        // Without a tolerated status every answer is a body or an error.
        Ok(self.fetch(url, what, None).await?.unwrap_or_default())
    }

    /// One GET with retries: the body of a 2xx answer, `None` for the `tolerated` status, a
    /// typed error for any other non-2xx answer.
    async fn fetch(
        &self,
        url: Url,
        what: &str,
        tolerated: Option<StatusCode>,
    ) -> Result<Option<Vec<u8>>, PortError> {
        // Offline refusal first: no header is built, no DNS lookup, no socket.
        self.network.check(&url)?;
        let auth = self.key.header()?;
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            let request = self
                .http
                .request(Method::GET, url.clone())
                .header(AUTHORIZATION, auth.clone())
                .header(ACCEPT, "application/json");
            let retry_after = match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let retry_after = parse_retry_after(response.headers());
                    let transient = is_retryable(&Method::GET, Failure::Status(status));
                    if !transient || attempt >= max_attempts {
                        if tolerated == Some(status) {
                            return Ok(None);
                        }
                        if !status.is_success() {
                            return Err(refused(status, what));
                        }
                        let bytes =
                            response
                                .bytes()
                                .await
                                .map_err(|err| PortError::Unavailable {
                                    message: format!(
                                        "GET {what}: reading the answer failed: {err}"
                                    ),
                                })?;
                        // An answer that echoes the key is redacted before a decode error or
                        // a name from it can quote the key.
                        return Ok(Some(
                            without_token(&bytes, self.key.0.as_bytes()).into_owned(),
                        ));
                    }
                    retry_after
                }
                Err(err) => {
                    let failure = if err.is_connect() {
                        Failure::Connect
                    } else if err.is_timeout() {
                        Failure::Timeout
                    } else {
                        Failure::Other
                    };
                    if !is_retryable(&Method::GET, failure) || attempt >= max_attempts {
                        return Err(PortError::Unavailable {
                            message: format!("GET {what} failed after {attempt} attempt(s): {err}"),
                        });
                    }
                    None
                }
            };
            let delay = retry_after
                .map(|delay| delay.min(self.retry.max_backoff))
                .unwrap_or_else(|| self.retry.backoff(attempt));
            tokio::time::sleep(delay).await;
            attempt += 1;
        }
    }
}

/// Maps a non-2xx answer. Neon's own message is left out on purpose.
fn refused(status: StatusCode, what: &str) -> PortError {
    match status {
        StatusCode::UNAUTHORIZED => PortError::Unauthenticated {
            message: "Neon rejected the API key (401: wrong, expired or revoked)".to_owned(),
        },
        StatusCode::FORBIDDEN => PortError::PermissionDenied {
            message: format!("Neon refused {what} with this key (403)"),
        },
        StatusCode::NOT_FOUND => PortError::NotFound {
            resource: what.to_owned(),
        },
        StatusCode::TOO_MANY_REQUESTS => PortError::QuotaExceeded {
            message: format!("Neon rate-limited {what}; try again later"),
        },
        other if other.is_server_error() => PortError::Unavailable {
            message: format!("Neon answered {other} for {what}"),
        },
        other => PortError::Unsupported {
            message: format!("Neon answered {other} for {what}"),
        },
    }
}

/// A Neon project ID such as `quiet-river-12345678`: letters, digits, `-` and `_` only, so it
/// stays one path segment.
fn project_segment(id: &str) -> Result<&str, PortError> {
    id_segment("project", id)
}

/// A Neon ID (`project`, `branch`): letters, digits, `-` and `_` only.
fn id_segment<'a>(what: &str, id: &'a str) -> Result<&'a str, PortError> {
    let valid = !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if valid {
        Ok(id)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a Neon {what} ID"),
        })
    }
}

/// The connection string of an answer `{"uri": "postgres..."}`, as a secret. Nothing of the
/// answer goes into an error: it may hold the password.
fn uri_of(mut bytes: Vec<u8>, what: &str) -> Result<SecretValue, PortError> {
    let decoded: Result<WireUri, _> = serde_json::from_slice(&bytes);
    bytes.fill(0);
    let unusable = || PortError::Unsupported {
        message: format!("Neon's answer for {what} holds no Postgres connection string"),
    };
    let wire = decoded.map_err(|_| unusable())?;
    let uri = wire.uri.into_bytes();
    let postgres = uri.starts_with(b"postgresql://") || uri.starts_with(b"postgres://");
    if !postgres || uri.len() > MAX_URI_BYTES || uri.iter().any(|b| !(0x21..=0x7e).contains(b)) {
        return Err(unusable());
    }
    Ok(SecretValue::new(uri))
}

#[derive(Deserialize)]
struct ProjectsPage {
    #[serde(default)]
    projects: Vec<WireProject>,
    #[serde(default)]
    pagination: Option<WirePagination>,
}

#[derive(Deserialize)]
struct WirePagination {
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct WireProject {
    id: String,
    name: String,
    region_id: String,
}

#[derive(Deserialize)]
struct DatabasesPage {
    #[serde(default)]
    databases: Vec<WireDatabase>,
}

#[derive(Deserialize)]
struct WireDatabase {
    name: String,
    owner_name: String,
}

#[derive(Deserialize)]
struct ProjectAnswer {
    project: WireProjectOrg,
}

#[derive(Deserialize)]
struct WireProjectOrg {
    #[serde(default)]
    org_id: Option<String>,
}

/// `Debug` is not derived: the value holds a password.
#[derive(Deserialize)]
struct WireUri {
    uri: String,
}

#[derive(Deserialize)]
struct BranchesPage {
    #[serde(default)]
    branches: Vec<WireBranch>,
}

#[derive(Deserialize)]
struct WireBranch {
    id: String,
    name: String,
    #[serde(default)]
    default: Option<bool>,
    /// The name older answers use for `default`.
    #[serde(default)]
    primary: Option<bool>,
}

#[async_trait]
impl NeonApi for NeonRest {
    async fn list_projects(&self) -> Result<Vec<NeonProject>, PortError> {
        let mut projects = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = self.url("projects")?;
            url.query_pairs_mut()
                .append_pair("limit", &PAGE_LIMIT.to_string());
            if let Some(cursor) = &cursor {
                url.query_pairs_mut().append_pair("cursor", cursor);
            }
            let page: ProjectsPage = self.get(url, "the Neon projects").await?;
            let full = page.projects.len() >= PAGE_LIMIT;
            projects.extend(page.projects.into_iter().map(|wire| NeonProject {
                id: wire.id,
                name: wire.name,
                region_id: wire.region_id,
            }));
            let next = page
                .pagination
                .and_then(|pagination| pagination.cursor)
                .filter(|next| !next.is_empty());
            match next {
                Some(next) if full && cursor.as_ref() != Some(&next) => cursor = Some(next),
                _ => return Ok(projects),
            }
        }
        Err(PortError::Unsupported {
            message: format!("Neon listed more than {MAX_PAGES} pages of projects"),
        })
    }

    async fn list_branches(&self, project_id: &str) -> Result<Vec<NeonBranch>, PortError> {
        let segment = project_segment(project_id)?;
        let url = self.url(&format!("projects/{segment}/branches"))?;
        let page: BranchesPage = self
            .get(url, &format!("the branches of Neon project {segment}"))
            .await?;
        Ok(page
            .branches
            .into_iter()
            .map(|wire| NeonBranch {
                id: wire.id,
                name: wire.name,
                is_default: wire.default.or(wire.primary).unwrap_or(false),
            })
            .collect())
    }

    async fn connection_uri(
        &self,
        project_id: &str,
        branch_id: Option<&str>,
    ) -> Result<SecretValue, PortError> {
        let project = project_segment(project_id)?;
        let branch = match branch_id {
            Some(branch) => id_segment("branch", branch)?.to_owned(),
            None => self
                .list_branches(project)
                .await?
                .into_iter()
                .find(|branch| branch.is_default)
                .map(|branch| branch.id)
                .ok_or_else(|| PortError::NotFound {
                    resource: format!("the default branch of Neon project {project}"),
                })?,
        };
        let branch = id_segment("branch", &branch)?.to_owned();
        let url = self.url(&format!("projects/{project}/branches/{branch}/databases"))?;
        let page: DatabasesPage = self
            .get(
                url,
                &format!("the databases of Neon project {project}, branch {branch}"),
            )
            .await?;
        let database = match page.databases.as_slice() {
            [only] => only,
            [] => {
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "branch {branch} of Neon project {project} has no database: create one in \
                         the Neon console"
                    ),
                });
            }
            several => {
                let mut names: Vec<&str> = several.iter().map(|db| db.name.as_str()).collect();
                names.sort_unstable();
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "branch {branch} of Neon project {project} has {} databases ({}): zcd \
                         links a branch with exactly one database",
                        names.len(),
                        names.join(", ")
                    ),
                });
            }
        };
        let mut url = self.url(&format!("projects/{project}/connection_uri"))?;
        url.query_pairs_mut()
            .append_pair("branch_id", &branch)
            .append_pair("database_name", &database.name)
            .append_pair("role_name", &database.owner_name)
            .append_pair("pooled", "false");
        let what = format!("the connection string of Neon project {project}, branch {branch}");
        let bytes = self.get_bytes(url, &what).await?;
        uri_of(bytes, &what)
    }

    async fn spending_limit(&self, project_id: &str) -> Result<NeonPlan, PortError> {
        let project = project_segment(project_id)?;
        let url = self.url(&format!("projects/{project}"))?;
        let answer: ProjectAnswer = self.get(url, &format!("Neon project {project}")).await?;
        let org = answer
            .project
            .org_id
            .filter(|org| !org.is_empty())
            .ok_or_else(|| PortError::Unsupported {
                message: format!(
                    "Neon project {project} belongs to no organization, so zcd cannot read its \
                     plan; check it in the Neon console"
                ),
            })?;
        let org = id_segment("organization", &org)?;
        let url = self.url(&format!("organizations/{org}/billing/spending_limit"))?;
        let what = format!("the spending limit of Neon organization {org}");
        match self
            .fetch(url, &what, Some(StatusCode::UNPROCESSABLE_ENTITY))
            .await?
        {
            // A paid plan answers `{"spending_limit_cents": <n or null>}`; anything else
            // (a proxy page) is not taken as proof of a paid plan.
            Some(bytes) => {
                let answer: serde_json::Value =
                    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                if answer.get("spending_limit_cents").is_some() {
                    Ok(NeonPlan::Paid)
                } else {
                    Err(PortError::Unsupported {
                        message: format!("cannot decode Neon's answer for {what}"),
                    })
                }
            }
            None => Ok(NeonPlan::Free),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_never_shows_in_debug_or_errors() {
        let key = NeonKey::new("napi_SECRET");
        assert_eq!(format!("{key:?}"), "NeonKey(<redacted>)");
        let header = key.header().expect("header");
        assert!(header.is_sensitive());
        assert!(!format!("{header:?}").contains("SECRET"));
        let err = NeonKey::new("napi_SECRET\n").header().expect_err("newline");
        assert!(!format!("{err:?}").contains("SECRET"));
        let api = NeonRest::new(
            key,
            "http://127.0.0.1:9",
            NetworkPolicy::Offline,
            RetryPolicy::default(),
        )
        .expect("adapter");
        assert!(!format!("{api:?}").contains("SECRET"), "{api:?}");
    }

    #[test]
    fn an_empty_key_is_no_key() {
        assert_eq!(NeonKey::from_env_value(None), None);
        assert_eq!(NeonKey::from_env_value(Some("  ".into())), None);
        assert_eq!(
            NeonKey::from_env_value(Some(" napi_x \n".into())),
            Some(NeonKey::new("napi_x"))
        );
    }

    #[test]
    fn a_connection_string_is_taken_whole_or_refused_without_detail() {
        let ok = uri_of(
            br#"{"uri":"postgresql://owner:npg_SECRET@ep-x.eu-central-1.aws.neon.tech/neondb?sslmode=require"}"#.to_vec(),
            "x",
        )
        .expect("uri");
        assert!(ok.expose().starts_with(b"postgresql://owner:npg_SECRET@"));
        for bad in [
            &br#"{"uri":"mysql://owner:npg_SECRET@host/db"}"#[..],
            br#"{"uri":"postgresql://owner:npg_SECRET@host/db with space"}"#,
            br#"{"uri":7}"#,
            br#"{"other":"postgresql://owner:npg_SECRET@host/db"}"#,
            b"not json npg_SECRET",
        ] {
            let err = uri_of(bad.to_vec(), "x").expect_err("refused");
            assert!(matches!(err, PortError::Unsupported { .. }));
            assert!(!err.to_string().contains("SECRET"), "{err}");
        }
    }

    #[test]
    fn project_ids_stay_one_path_segment() {
        assert_eq!(
            project_segment("quiet-river-12345678"),
            Ok("quiet-river-12345678")
        );
        for bad in ["", "../x", "a/b", "a?b", "a b"] {
            assert!(project_segment(bad).is_err(), "{bad}");
        }
    }
}
