//! Static fake [`TokenSource`] (tests never get a token from the real ADC/gcloud sources).

use async_trait::async_trait;
use zcd_core::ports::{AccessToken, CredentialKind, PortError, TokenSource, TokenSourceInfo};

use crate::record::{Recorder, recording_api};

/// Token every [`StaticTokenSource`] hands out unless told otherwise.
pub const FAKE_TOKEN: &str = "ya29.zcd-testkit-fake-token";

/// A call to the fake token source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenCall {
    AccessToken,
    Describe,
}

/// Always returns the same token and identity.
pub struct StaticTokenSource {
    token: String,
    info: TokenSourceInfo,
    recorder: Recorder<TokenCall>,
}

impl Default for StaticTokenSource {
    fn default() -> Self {
        Self::new(FAKE_TOKEN)
    }
}

impl StaticTokenSource {
    /// Fake that returns `token` and describes itself as a user ADC login.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            info: TokenSourceInfo {
                kind: CredentialKind::AuthorizedUser,
                account: Some("dev@example.com".into()),
                from_credentials_env: false,
            },
            recorder: Recorder::default(),
        }
    }

    /// Replaces the identity [`TokenSource::describe`] reports.
    pub fn with_info(mut self, info: TokenSourceInfo) -> Self {
        self.info = info;
        self
    }

    /// Number of tokens handed out (or refused) so far.
    pub fn token_requests(&self) -> usize {
        self.calls()
            .iter()
            .filter(|call| **call == TokenCall::AccessToken)
            .count()
    }
}

recording_api!(StaticTokenSource, TokenCall);

#[async_trait]
impl TokenSource for StaticTokenSource {
    async fn access_token(&self) -> Result<AccessToken, PortError> {
        self.recorder.enter(TokenCall::AccessToken)?;
        Ok(AccessToken::new(self.token.clone(), None))
    }

    async fn describe(&self) -> Result<TokenSourceInfo, PortError> {
        self.recorder.enter(TokenCall::Describe)?;
        Ok(self.info.clone())
    }
}
