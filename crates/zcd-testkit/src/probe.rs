//! In-memory [`HttpProbe`]: answers set per URL by the test; an unknown URL fails like an
//! unreachable host.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{HttpProbe, HttpProbeRequest, HttpProbeResponse, PortError, SecretValue};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeHttpProbe`] (the basic-auth password stays redacted in `Debug`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProbeCall {
    Get(HttpProbeRequest),
}

/// Answers of one URL: one without credentials and, optionally, one for requests that carry
/// basic auth (preview: 401 without the password, 200 with it).
#[derive(Default, Clone)]
struct Answers {
    anonymous: Option<HttpProbeResponse>,
    authenticated: Option<HttpProbeResponse>,
    /// The answer to a GET with a bearer token (a closed Cloud Run service).
    bearer: Option<HttpProbeResponse>,
}

/// In-memory HTTP probe.
#[derive(Default)]
pub struct FakeHttpProbe {
    answers: Mutex<BTreeMap<String, Answers>>,
    /// URLs of the GETs with a bearer token, in order (the token is not kept).
    bearer_urls: Mutex<Vec<String>>,
    recorder: Recorder<HttpProbeCall>,
}

recording_api!(FakeHttpProbe, HttpProbeCall);

/// A response with `status` and lower-case `headers`.
pub fn http_response(status: u16, headers: &[(&str, &str)]) -> HttpProbeResponse {
    HttpProbeResponse {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_owned()))
            .collect(),
    }
}

impl FakeHttpProbe {
    /// Fake that knows no URL.
    pub fn new() -> Self {
        Self::default()
    }

    /// What a GET of `url` without credentials answers from now on.
    pub fn set_response(&self, url: &str, response: HttpProbeResponse) {
        lock(&self.answers)
            .entry(url.to_owned())
            .or_default()
            .anonymous = Some(response);
    }

    /// What a GET of `url` with basic auth answers from now on.
    pub fn set_authenticated_response(&self, url: &str, response: HttpProbeResponse) {
        lock(&self.answers)
            .entry(url.to_owned())
            .or_default()
            .authenticated = Some(response);
    }

    /// URLs of the GETs with a bearer token so far.
    pub fn bearer_urls(&self) -> Vec<String> {
        lock(&self.bearer_urls).clone()
    }

    /// What a GET of `url` with a bearer token answers from now on.
    pub fn set_bearer_response(&self, url: &str, response: HttpProbeResponse) {
        lock(&self.answers)
            .entry(url.to_owned())
            .or_default()
            .bearer = Some(response);
    }
}

#[async_trait]
impl HttpProbe for FakeHttpProbe {
    async fn get(&self, request: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError> {
        self.recorder.enter(HttpProbeCall::Get(request.clone()))?;
        let answers = lock(&self.answers).get(&request.url).cloned();
        let answer = answers.and_then(|answers| match &request.basic_auth {
            Some(_) => answers.authenticated.or(answers.anonymous),
            None => answers.anonymous,
        });
        answer.ok_or_else(|| PortError::Unavailable {
            message: format!("no answer configured for {}", request.url),
        })
    }

    async fn get_with_bearer(
        &self,
        url: &str,
        _token: &SecretValue,
    ) -> Result<HttpProbeResponse, PortError> {
        lock(&self.bearer_urls).push(url.to_owned());
        lock(&self.answers)
            .get(url)
            .and_then(|answers| answers.bearer.clone())
            .ok_or_else(|| PortError::Unavailable {
                message: format!("no answer configured for {url} with a bearer token"),
            })
    }
}
