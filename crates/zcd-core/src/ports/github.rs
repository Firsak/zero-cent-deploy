//! GitHub REST API, only as far as `zcd ci --set-github-token` needs it: checking a token
//! before it is stored for scheduled rebuilds. The token is passed per call and never kept.

use async_trait::async_trait;

use super::{PortError, SecretValue};

/// Whether the workflow file is known to GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowPresence {
    /// `GET .../actions/workflows/<file>` answered 200.
    Found,
    /// It answered 404: the file is not on the default branch yet (GitHub dispatches only
    /// workflows that exist there).
    Missing,
}

/// What GitHub said about a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchTokenCheck {
    /// `full_name` of the repository as GitHub names it.
    pub full_name: String,
    /// The day the token stops working (`YYYY-MM-DD`, from the
    /// `GitHub-Authentication-Token-Expiration` header); `None` when GitHub sent no such header
    /// (a token without an expiry).
    pub expires: Option<String>,
    pub workflow: WorkflowPresence,
    /// The `X-OAuth-Scopes` header of the repository answer, when GitHub sent one: classic
    /// personal access tokens and OAuth tokens carry scopes, fine-grained tokens do not.
    pub oauth_scopes: Option<String>,
    /// How many private repositories other than the target `GET /user/repos?visibility=private
    /// &per_page=2` lists for the token (at most 2). Public repositories are no signal: every
    /// fine-grained token can read all of them, so they are listed whatever the token selects.
    /// `None` when that optional read failed.
    pub other_private_repositories: Option<usize>,
}

/// GitHub REST API v3 (`X-GitHub-Api-Version: 2022-11-28`).
#[async_trait]
pub trait GitHubApi: Send + Sync {
    /// `GET /repos/<slug>`, `GET /repos/<slug>/actions/workflows/<workflow>` and
    /// `GET /user/repos?visibility=private&per_page=2` (optional: its failure is
    /// `other_private_repositories: None`) with `token`.
    /// A rejected token is [`PortError::Unauthenticated`]; a repository the token cannot see is
    /// [`PortError::NotFound`]; a token without the Actions permission is
    /// [`PortError::PermissionDenied`]. Error messages never contain the token.
    async fn check_dispatch_token(
        &self,
        token: &SecretValue,
        slug: &str,
        workflow: &str,
    ) -> Result<DispatchTokenCheck, PortError>;
}
