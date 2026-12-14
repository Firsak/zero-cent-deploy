//! [`HttpProbe`] over reqwest: one plain GET, no redirects followed, no retries (a probe is a
//! measurement; the caller decides whether to ask again). `ZCD_OFFLINE` is checked on the URL
//! before anything else happens. No Google credentials are attached unless the caller passes an ID token. With a Basic-auth
//! password, response headers that echo it (as it is, or the base64 `user:password` of the
//! header) come back with it redacted. A GET with a bearer token (an ID token for a closed
//! Cloud Run service) goes only to an https URL, and headers that echo the token are redacted
//! the same way.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use zcd_core::ports::{HttpProbe, HttpProbeRequest, HttpProbeResponse, PortError, SecretValue};
use zcd_gcp::NetworkPolicy;
use zcd_gcp::http::{secret_forms, without_token};

/// reqwest-based probe.
#[derive(Debug, Clone)]
pub struct ReqwestProbe {
    http: reqwest::Client,
    network: NetworkPolicy,
}

impl ReqwestProbe {
    /// Probe with `ZCD_OFFLINE` read from the environment and a 30 s timeout.
    pub fn from_env() -> Result<Self, PortError> {
        Self::new(NetworkPolicy::from_env(), Duration::from_secs(30))
    }

    /// Probe with an explicit policy and timeout. Creating it opens no connection.
    pub fn new(network: NetworkPolicy, timeout: Duration) -> Result<Self, PortError> {
        let mut builder = reqwest::Client::builder()
            .user_agent(concat!("zcd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        if network.is_offline() {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| PortError::Unavailable {
            message: format!("cannot initialise the HTTP client: {err}"),
        })?;
        Ok(Self { http, network })
    }
}

#[async_trait]
impl HttpProbe for ReqwestProbe {
    async fn get(&self, request: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError> {
        self.send(&request.url, request.basic_auth.as_ref(), None)
            .await
    }

    async fn get_with_bearer(
        &self,
        url: &str,
        token: &SecretValue,
    ) -> Result<HttpProbeResponse, PortError> {
        self.send(url, None, Some(token)).await
    }
}

impl ReqwestProbe {
    /// One GET with at most one kind of credentials. Response headers that echo them come back
    /// redacted.
    async fn send(
        &self,
        url_text: &str,
        basic_auth: Option<&(String, SecretValue)>,
        bearer: Option<&SecretValue>,
    ) -> Result<HttpProbeResponse, PortError> {
        let url = Url::parse(url_text).map_err(|err| PortError::InvalidArgument {
            message: format!("`{url_text}` is not a URL: {err}"),
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(PortError::InvalidArgument {
                message: format!("`{url_text}` is not an http(s) URL"),
            });
        }
        // A bearer token is a Google ID token: it goes over https only (or to this machine).
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if bearer.is_some() && url.scheme() != "https" && !loopback {
            return Err(PortError::InvalidArgument {
                message: format!("`{url_text}` is not an https URL: no token is sent over http"),
            });
        }
        self.network.check(&url)?;
        let mut builder = self.http.get(url);
        // What an answer must not quote back: the password, the token and the credentials of
        // the header.
        let mut secrets = Vec::new();
        if let Some((user, password)) = basic_auth {
            let password = String::from_utf8_lossy(password.expose()).into_owned();
            secrets.extend(secret_forms(password.as_bytes()));
            secrets.extend(secret_forms(format!("{user}:{password}").as_bytes()));
            builder = builder.basic_auth(user, Some(password));
        }
        if let Some(token) = bearer {
            let token = String::from_utf8_lossy(token.expose()).into_owned();
            secrets.extend(secret_forms(token.as_bytes()));
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await.map_err(|err| PortError::Unavailable {
            // reqwest errors name the URL, never the credentials.
            message: format!("GET {url_text} failed: {err}"),
        })?;
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in response.headers() {
            let value = secrets
                .iter()
                .fold(value.as_bytes().to_vec(), |value, secret| {
                    without_token(&value, secret).into_owned()
                });
            let value = String::from_utf8_lossy(&value).into_owned();
            headers
                .entry(name.as_str().to_ascii_lowercase())
                .and_modify(|joined| {
                    joined.push_str(", ");
                    joined.push_str(&value);
                })
                .or_insert(value);
        }
        Ok(HttpProbeResponse {
            status: response.status().as_u16(),
            headers,
        })
    }
}
