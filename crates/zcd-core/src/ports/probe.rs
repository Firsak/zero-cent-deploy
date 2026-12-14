//! HTTP probes of deployed URLs: the deploy smoke through the `zcd-cand` tag URL, `audit`
//! cache-header checks of static apps and the e2e checks through Hosting. Plain GETs
//! without Google credentials; `ZCD_OFFLINE` applies like everywhere else.

use std::collections::BTreeMap;

use async_trait::async_trait;

use super::{PortError, SecretValue};

/// One GET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProbeRequest {
    /// `https://...` URL.
    pub url: String,
    /// Basic auth user and password (preview); the password is redacted in `Debug`.
    pub basic_auth: Option<(String, SecretValue)>,
}

/// The answer, without following redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProbeResponse {
    pub status: u16,
    /// Response headers with lower-case names; repeated headers are joined with `, `.
    pub headers: BTreeMap<String, String>,
}

/// Plain HTTP GET.
#[async_trait]
pub trait HttpProbe: Send + Sync {
    /// Any HTTP status is a successful probe; only transport failures and `ZCD_OFFLINE` are
    /// errors.
    async fn get(&self, request: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError>;
    /// A GET with `Authorization: Bearer <token>` (a closed Cloud Run service checked with an
    /// ID token before it is made public). The default answers [`PortError::Unsupported`].
    async fn get_with_bearer(
        &self,
        url: &str,
        token: &SecretValue,
    ) -> Result<HttpProbeResponse, PortError> {
        let _ = token;
        Err(PortError::Unsupported {
            message: format!("a GET of {url} with a bearer token is not supported"),
        })
    }
}

/// Google ID tokens of the person running zcd, for requests to a Cloud Run service without
/// `allUsers`.
#[async_trait]
pub trait IdTokenSource: Send + Sync {
    /// An ID token for `audience` (the service URL). `Debug` of the value never prints it.
    async fn id_token(&self, audience: &str) -> Result<SecretValue, PortError>;
}
