//! In-memory [`RemoteBranchFile`]: the files pushed to branches of the app's repository.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{PortError, RemoteBranchFile};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeRemoteBranch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteBranchCall {
    FetchFile { branch: String, path: String },
}

/// In-memory `origin` remote: file bytes per branch and path.
#[derive(Default)]
pub struct FakeRemoteBranch {
    files: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    recorder: Recorder<RemoteBranchCall>,
}

recording_api!(FakeRemoteBranch, RemoteBranchCall);

impl FakeRemoteBranch {
    /// No branches.
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates a push of `bytes` to `path` on `branch`.
    pub fn push_file(&self, branch: &str, path: &str, bytes: impl Into<Vec<u8>>) {
        lock(&self.files).insert((branch.to_owned(), path.to_owned()), bytes.into());
    }
}

#[async_trait]
impl RemoteBranchFile for FakeRemoteBranch {
    async fn fetch_file(&self, branch: &str, path: &str) -> Result<Option<Vec<u8>>, PortError> {
        self.recorder.enter(RemoteBranchCall::FetchFile {
            branch: branch.to_owned(),
            path: path.to_owned(),
        })?;
        Ok(lock(&self.files)
            .get(&(branch.to_owned(), path.to_owned()))
            .cloned())
    }
}
