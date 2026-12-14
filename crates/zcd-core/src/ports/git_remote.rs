//! A file as pushed to a branch of the app's GitHub repository: a step that waits for the
//! human to push the new workflow checks it there, not in the working tree.

use async_trait::async_trait;

use super::PortError;

/// Reads a file of a remote branch (the CLI runs `git fetch` and
/// `git show origin/<branch>:<path>`).
#[async_trait]
pub trait RemoteBranchFile: Send + Sync {
    /// The bytes of `path` on `branch` of the `origin` remote, `None` if the branch or the
    /// file does not exist.
    async fn fetch_file(&self, branch: &str, path: &str) -> Result<Option<Vec<u8>>, PortError>;
}
