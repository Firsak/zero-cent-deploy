//! [`ImageRegistry`] over the Docker Hub registry API (anonymous, read only): the digest a tag of
//! an official image points at, for the image copy of `zcd postgres init`.
//!
//! * Token: `GET <auth>/token?service=registry.docker.io&scope=repository:<repo>:pull`, anonymous;
//!   the answer's `token` (or `access_token`) is sent as a bearer header marked sensitive and is
//!   never logged.
//! * Digest: `HEAD <registry>/v2/<repo>/manifests/<tag>` with the manifest-list and OCI-index
//!   media types accepted; the digest is the `Docker-Content-Digest` header. Docker documents
//!   that a HEAD does not count toward the pull rate limit (assumed here, not verified by zcd).
//! * `ZCD_OFFLINE`: every URL is checked with the same [`NetworkPolicy`] as the Google adapters
//!   before anything is sent. No redirect is followed.
//! * Retries: the shared rule (`zcd_gcp::http::is_retryable`) on 429, 5xx, connect errors and
//!   timeouts (GET and HEAD only).

use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;
use zcd_core::ports::{ImageRegistry, PortError, PublicImage, is_image_digest};
use zcd_gcp::http::{Failure, is_retryable, parse_retry_after};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

/// Token service of Docker Hub.
pub const DOCKER_HUB_AUTH: &str = "https://auth.docker.io/";
/// Registry API of Docker Hub.
pub const DOCKER_HUB_REGISTRY: &str = "https://registry-1.docker.io/";
/// The registry host `docker.io` references use.
pub const DOCKER_IO: &str = "docker.io";
/// Media types of a multi-platform image and of a single manifest, most specific first.
const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";
/// Response header with the manifest digest.
const DIGEST_HEADER: &str = "docker-content-digest";

/// Docker Hub adapter.
#[derive(Debug)]
pub struct DockerHubRegistry {
    http: reqwest::Client,
    auth: Url,
    registry: Url,
    network: NetworkPolicy,
    retry: RetryPolicy,
}

fn root(text: &str) -> Result<Url, PortError> {
    let normalized = if text.ends_with('/') {
        text.to_owned()
    } else {
        format!("{text}/")
    };
    Url::parse(&normalized).map_err(|err| PortError::InvalidArgument {
        message: format!("`{text}` is not a root URL: {err}"),
    })
}

/// A repository path (`library/postgres`) or tag of Docker's own characters only.
fn path_part(what: &str, text: &str, extra: &[u8]) -> Result<(), PortError> {
    let valid = !text.is_empty()
        && !text.starts_with(['.', '-', '/'])
        && !text.contains("..")
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(&b));
    if valid {
        Ok(())
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{text}` is not a valid image {what}"),
        })
    }
}

#[derive(Deserialize)]
struct TokenAnswer {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

impl DockerHubRegistry {
    /// Production adapter: `ZCD_OFFLINE` from the environment.
    pub fn from_env() -> Result<Self, PortError> {
        Self::new(
            DOCKER_HUB_AUTH,
            DOCKER_HUB_REGISTRY,
            NetworkPolicy::from_env(),
            RetryPolicy::default(),
        )
    }

    /// Adapter against other roots (tests: a local mock server). Opens no connection.
    pub fn new(
        auth: &str,
        registry: &str,
        network: NetworkPolicy,
        retry: RetryPolicy,
    ) -> Result<Self, PortError> {
        let mut builder = reqwest::Client::builder()
            .user_agent(concat!("zcd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        if network.is_offline() {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| PortError::Unavailable {
            message: format!("cannot initialise the HTTP client: {err}"),
        })?;
        Ok(Self {
            http,
            auth: root(auth)?,
            registry: root(registry)?,
            network,
            retry,
        })
    }

    /// One request with retries; the status and headers and body of the final answer.
    async fn send(
        &self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        what: &str,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), PortError> {
        self.network.check(&url)?;
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            let request = self
                .http
                .request(method.clone(), url.clone())
                .headers(headers.clone());
            let retry_after = match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let answer_headers = response.headers().clone();
                    let retry_after = parse_retry_after(&answer_headers);
                    let bytes = response
                        .bytes()
                        .await
                        .map_err(|err| PortError::Unavailable {
                            message: format!("{what}: reading the answer failed: {err}"),
                        })?;
                    if !is_retryable(&method, Failure::Status(status)) || attempt >= max_attempts {
                        return Ok((status, answer_headers, bytes.to_vec()));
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
                    if !is_retryable(&method, failure) || attempt >= max_attempts {
                        return Err(PortError::Unavailable {
                            message: format!("{what} failed after {attempt} attempt(s): {err}"),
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

    async fn token(&self, repository: &str) -> Result<HeaderValue, PortError> {
        let mut url = self
            .auth
            .join("token")
            .map_err(|err| PortError::InvalidArgument {
                message: format!("cannot build the token URL: {err}"),
            })?;
        url.query_pairs_mut()
            .append_pair("service", "registry.docker.io")
            .append_pair("scope", &format!("repository:{repository}:pull"));
        let what = format!("the Docker Hub token for {repository}");
        let (status, _, body) = self.send(Method::GET, url, HeaderMap::new(), &what).await?;
        if !status.is_success() {
            return Err(refused(status, &what));
        }
        // serde would quote a string it did not expect, and the answer holds the token: the
        // error says nothing of it.
        let answer: TokenAnswer =
            serde_json::from_slice(&body).map_err(|_| PortError::Unsupported {
                message: format!("{what}: the answer is not the expected JSON"),
            })?;
        let token = answer
            .token
            .or(answer.access_token)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| PortError::Unsupported {
                message: format!("{what}: the answer holds no token"),
            })?;
        let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            PortError::Unsupported {
                message: format!("{what}: the token cannot be sent as a header"),
            }
        })?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// Maps a non-2xx answer; Docker's own message is left out.
fn refused(status: StatusCode, what: &str) -> PortError {
    match status {
        StatusCode::NOT_FOUND => PortError::NotFound {
            resource: what.to_owned(),
        },
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PortError::PermissionDenied {
            message: format!("Docker Hub refused {what} ({status})"),
        },
        StatusCode::TOO_MANY_REQUESTS => PortError::QuotaExceeded {
            message: format!("Docker Hub rate-limited {what}; try again later"),
        },
        status if status.is_server_error() => PortError::Unavailable {
            message: format!("Docker Hub answered {status} to {what}"),
        },
        status => PortError::Unsupported {
            message: format!("Docker Hub answered {status} to {what}"),
        },
    }
}

#[async_trait]
impl ImageRegistry for DockerHubRegistry {
    async fn tag_digest(&self, image: &PublicImage) -> Result<String, PortError> {
        if image.registry != DOCKER_IO {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "{image}: this adapter reads only {DOCKER_IO} images, not {}",
                    image.registry
                ),
            });
        }
        path_part("repository", &image.repository, b"-_./")?;
        path_part("tag", &image.tag, b"-_.")?;
        let auth = self.token(&image.repository).await?;
        let url = self
            .registry
            .join(&format!("v2/{}/manifests/{}", image.repository, image.tag))
            .map_err(|err| PortError::InvalidArgument {
                message: format!("cannot build the manifest URL of {image}: {err}"),
            })?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, auth);
        headers.insert(ACCEPT, HeaderValue::from_static(MANIFEST_TYPES));
        let what = format!("the manifest of {image}");
        let (status, answer, _) = self.send(Method::HEAD, url, headers, &what).await?;
        if !status.is_success() {
            return Err(refused(status, &what));
        }
        let digest = answer
            .get(DIGEST_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .unwrap_or_default();
        if is_image_digest(digest) {
            Ok(digest.to_owned())
        } else {
            Err(PortError::Unsupported {
                message: format!("{what}: no sha256 digest in the {DIGEST_HEADER} header"),
            })
        }
    }
}
