//! [`GitHubApi`] over the GitHub REST API (`zcd ci --set-github-token`).
//!
//! Three reads with the token the user typed: `GET /repos/<owner>/<repo>` (the Metadata
//! permission every fine-grained token has), `GET /repos/<owner>/<repo>/actions/workflows/
//! <file>` (Actions: read) and, only as a hint, `GET /user/repos?visibility=private&per_page=2`
//! (a token for one repository lists no other private one; public repositories are listed for
//! every fine-grained token, so they say nothing about its scope). A write cannot be checked without dispatching a run, so the Actions
//! write permission shows on the first scheduled run.
//! * `X-OAuth-Scopes` of the repository answer is passed on: GitHub documents it for tokens
//!   with OAuth scopes (classic personal access tokens, OAuth tokens), which zcd refuses.
//!
//! * The token is sent as a bearer header marked sensitive and is never logged; reqwest errors
//!   name the URL, never the headers, and GitHub error messages are not copied into errors.
//! * `ZCD_OFFLINE`: every URL is checked with the same [`NetworkPolicy`] as the Google adapters
//!   before anything else happens.
//! * Retries: GETs on 429, 5xx, connect errors and timeouts (`zcd_gcp::http::is_retryable`).
//! * `GitHub-Authentication-Token-Expiration`: GitHub's changelog names the header but not its
//!   format; seen as `2026-12-31 00:00:00 UTC` (assumed). Only a leading `YYYY-MM-DD` is kept.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;
use zcd_core::ports::{DispatchTokenCheck, GitHubApi, PortError, SecretValue, WorkflowPresence};
use zcd_gcp::http::{Failure, is_retryable, parse_retry_after, without_token};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

/// Production API root.
pub const GITHUB_ENDPOINT: &str = "https://api.github.com/";
/// The REST API version zcd speaks.
pub const API_VERSION: &str = "2022-11-28";
/// Response header with the expiry of a personal access token.
pub const EXPIRATION_HEADER: &str = "github-authentication-token-expiration";
/// Response header with the OAuth scopes of a classic personal access token or OAuth token.
pub const SCOPES_HEADER: &str = "x-oauth-scopes";

/// GitHub REST adapter. Holds no token: each call gets one.
#[derive(Debug)]
pub struct GitHubRest {
    http: reqwest::Client,
    root: Url,
    network: NetworkPolicy,
    retry: RetryPolicy,
}

impl GitHubRest {
    /// Production adapter: `ZCD_OFFLINE` from the environment.
    pub fn from_env() -> Result<Self, PortError> {
        Self::new(
            GITHUB_ENDPOINT,
            NetworkPolicy::from_env(),
            RetryPolicy::default(),
        )
    }

    /// Adapter against `root` (tests: a local mock server). Creating it opens no connection.
    pub fn new(root: &str, network: NetworkPolicy, retry: RetryPolicy) -> Result<Self, PortError> {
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
            // A redirect would carry the token to wherever GitHub points; zcd follows none.
            .redirect(reqwest::redirect::Policy::none());
        if network.is_offline() {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| PortError::Unavailable {
            message: format!("cannot initialise the HTTP client: {err}"),
        })?;
        Ok(Self {
            http,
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
                message: format!("cannot build a GitHub URL for `{relative}`: {err}"),
            })?;
        if url.origin() == self.root.origin() && url.path().starts_with(self.root.path()) {
            Ok(url)
        } else {
            Err(PortError::InvalidArgument {
                message: format!("`{relative}` leaves the GitHub API root"),
            })
        }
    }

    /// One GET with retries; the status, headers and body of the final answer.
    async fn get(
        &self,
        url: Url,
        token: &SecretValue,
        resource: &str,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), PortError> {
        self.network.check(&url)?;
        let auth = bearer(token)?;
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            let request = self
                .http
                .request(Method::GET, url.clone())
                .header(AUTHORIZATION, auth.clone())
                .header(ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", API_VERSION);
            let retry_after = match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let headers = response.headers().clone();
                    let retry_after = parse_retry_after(&headers);
                    let bytes = response
                        .bytes()
                        .await
                        .map_err(|err| PortError::Unavailable {
                            message: format!("GET {resource}: reading the answer failed: {err}"),
                        })?;
                    let transient = is_retryable(&Method::GET, Failure::Status(status));
                    if !transient || attempt >= max_attempts {
                        // An answer that echoes the token is redacted before a decode error,
                        // the repository name or the scopes header can quote it.
                        let bytes = without_token(&bytes, token.expose()).into_owned();
                        return Ok((status, headers, bytes));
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
                            message: format!(
                                "GET {resource} failed after {attempt} attempt(s): {err}"
                            ),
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

/// `Bearer <token>`, marked sensitive. A token with characters a header cannot carry is
/// refused without naming them.
fn bearer(token: &SecretValue) -> Result<HeaderValue, PortError> {
    let mut value = std::str::from_utf8(token.expose())
        .ok()
        .and_then(|text| HeaderValue::from_str(&format!("Bearer {text}")).ok())
        .ok_or_else(|| PortError::InvalidArgument {
            message: "the token contains characters an HTTP header cannot carry".to_owned(),
        })?;
    value.set_sensitive(true);
    Ok(value)
}

/// `owner/repo` with GitHub's characters only (letters, digits, `-`, `_`, `.`).
fn slug_path(slug: &str) -> Result<&str, PortError> {
    let part = |text: &str| {
        !text.is_empty()
            && !text.starts_with('.')
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    match slug.split_once('/') {
        Some((owner, repo)) if part(owner) && part(repo) => Ok(slug),
        _ => Err(PortError::InvalidArgument {
            message: format!("`{slug}` is not OWNER/REPO"),
        }),
    }
}

/// A workflow file name such as `zcd-deploy.yml`.
fn workflow_file(file: &str) -> Result<&str, PortError> {
    let valid = (file.ends_with(".yml") || file.ends_with(".yaml"))
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid {
        Ok(file)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{file}` is not a workflow file name"),
        })
    }
}

/// `YYYY-MM-DD` at the start of the expiration header, if it has one.
pub fn expiry_date(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(EXPIRATION_HEADER)?.to_str().ok()?.trim();
    let date = value.get(..10)?;
    let bytes = date.as_bytes();
    let shape = bytes.iter().enumerate().all(|(index, b)| match index {
        4 | 7 => *b == b'-',
        _ => b.is_ascii_digit(),
    });
    let month: u32 = date.get(5..7)?.parse().ok()?;
    let day: u32 = date.get(8..10)?.parse().ok()?;
    (shape && (1..=12).contains(&month) && (1..=31).contains(&day)).then(|| date.to_owned())
}

/// Maps a non-2xx answer of a token check. GitHub's own message is left out on purpose.
fn refused(status: StatusCode, headers: &HeaderMap, what: &str) -> PortError {
    let rate_limited = headers
        .get("x-ratelimit-remaining")
        .and_then(|value| value.to_str().ok())
        == Some("0");
    match status {
        StatusCode::UNAUTHORIZED => PortError::Unauthenticated {
            message: "GitHub rejected the token (401: wrong, expired or revoked)".to_owned(),
        },
        StatusCode::TOO_MANY_REQUESTS => PortError::QuotaExceeded {
            message: format!("GitHub rate-limited {what}; try again later"),
        },
        StatusCode::FORBIDDEN if rate_limited => PortError::QuotaExceeded {
            message: format!("GitHub rate-limited {what}; try again later"),
        },
        StatusCode::FORBIDDEN => PortError::PermissionDenied {
            message: format!("GitHub refused {what} with this token (403)"),
        },
        StatusCode::NOT_FOUND => PortError::NotFound {
            resource: what.to_owned(),
        },
        other if other.is_server_error() => PortError::Unavailable {
            message: format!("GitHub answered {other} for {what}"),
        },
        other => PortError::Unsupported {
            message: format!("GitHub answered {other} for {what}"),
        },
    }
}

#[derive(Deserialize)]
struct WireRepository {
    full_name: String,
}

#[async_trait]
impl GitHubApi for GitHubRest {
    async fn check_dispatch_token(
        &self,
        token: &SecretValue,
        slug: &str,
        workflow: &str,
    ) -> Result<DispatchTokenCheck, PortError> {
        let slug = slug_path(slug)?;
        let workflow = workflow_file(workflow)?;
        let what = format!("repository {slug}");
        let (status, headers, body) = self
            .get(self.url(&format!("repos/{slug}"))?, token, &what)
            .await?;
        if !status.is_success() {
            return Err(refused(status, &headers, &what));
        }
        let repository: WireRepository =
            serde_json::from_slice(&body).map_err(|err| PortError::Unsupported {
                message: format!("GitHub's answer for {what} is not a repository: {err}"),
            })?;
        let expires = expiry_date(&headers);
        let oauth_scopes = headers.get(SCOPES_HEADER).map(|value| {
            String::from_utf8_lossy(&without_token(value.as_bytes(), token.expose()))
                .trim()
                .to_owned()
        });
        let what = format!("workflow {workflow} of {slug}");
        let (status, headers, _) = self
            .get(
                self.url(&format!("repos/{slug}/actions/workflows/{workflow}"))?,
                token,
                &what,
            )
            .await?;
        let workflow = match status {
            status if status.is_success() => WorkflowPresence::Found,
            StatusCode::NOT_FOUND => WorkflowPresence::Missing,
            other => return Err(refused(other, &headers, &what)),
        };
        // Only a hint: a token limited to one repository lists no other private one. Every
        // fine-grained token reads all public repositories, and GitHub lists them too, so only
        // private ones count. Any failure is no answer.
        let other_private_repositories = match self
            .get(
                self.url("user/repos?visibility=private&per_page=2")?,
                token,
                "the repositories of the token",
            )
            .await
        {
            Ok((status, _, body)) if status.is_success() => {
                serde_json::from_slice::<Vec<WireRepository>>(&body)
                    .ok()
                    .map(|repositories| {
                        repositories
                            .iter()
                            .filter(|listed| !listed.full_name.eq_ignore_ascii_case(slug))
                            .count()
                    })
            }
            _ => None,
        };
        Ok(DispatchTokenCheck {
            full_name: repository.full_name,
            expires,
            workflow,
            oauth_scopes,
            other_private_repositories,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(
            EXPIRATION_HEADER,
            HeaderValue::from_str(value).expect("header"),
        );
        map
    }

    #[test]
    fn expiry_keeps_only_a_leading_date() {
        assert_eq!(
            expiry_date(&headers("2026-12-31 00:00:00 UTC")),
            Some("2026-12-31".into())
        );
        assert_eq!(
            expiry_date(&headers("2027-01-05 10:11:12 +0100")),
            Some("2027-01-05".into())
        );
        for bad in ["", "tomorrow", "2026-13-01 00:00:00 UTC", "26-12-31"] {
            assert_eq!(expiry_date(&headers(bad)), None, "{bad}");
        }
        assert_eq!(expiry_date(&HeaderMap::new()), None);
    }

    #[test]
    fn names_are_checked_before_they_reach_a_path() {
        assert_eq!(slug_path("Firsak/blog"), Ok("Firsak/blog"));
        for bad in ["Firsak", "a/b/c", "../x", "a/.git", "a b/c", "a/b?x"] {
            assert!(slug_path(bad).is_err(), "{bad}");
        }
        assert_eq!(workflow_file("zcd-deploy.yml"), Ok("zcd-deploy.yml"));
        for bad in ["zcd-deploy", "../x.yml", "a/b.yml", ".yml"] {
            assert!(workflow_file(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_token_never_shows_in_errors_or_debug() {
        let token = SecretValue::new("github_pat_SECRET\n");
        let err = bearer(&token).expect_err("newline refused");
        assert!(!format!("{err:?}").contains("SECRET"));
        let fine = bearer(&SecretValue::new("github_pat_SECRET")).expect("header");
        assert!(fine.is_sensitive());
        assert!(!format!("{fine:?}").contains("SECRET"));
    }
}
