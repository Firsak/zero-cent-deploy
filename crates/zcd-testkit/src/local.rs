//! In-memory versions of zcd-core's local traits: [`PlanStore`], [`RepoFiles`] and
//! [`CurrentState`] (the plan/apply drift observer).

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;
use zcd_core::changes::{RepoError, RepoFiles, RepoPath};
use zcd_core::plan::{CurrentState, PlanBody, PlanId, PlanStore, StateError, StateSnapshot};
use zcd_core::ports::ProjectId;

use crate::record::{Recorder, lock, recording_api};

/// A call to [`MemoryPlanStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanStoreCall {
    Save(PlanId),
    Load(PlanId),
    Remove(PlanId),
}

/// Plans in a map instead of `$XDG_STATE_HOME/zcd/plans`.
#[derive(Default)]
pub struct MemoryPlanStore {
    plans: Mutex<BTreeMap<PlanId, Vec<u8>>>,
    recorder: Recorder<PlanStoreCall, io::Error>,
}

recording_api!(MemoryPlanStore, PlanStoreCall, io::Error);

impl MemoryPlanStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stored bytes of a plan.
    pub fn plan_bytes(&self, id: &PlanId) -> Option<Vec<u8>> {
        lock(&self.plans).get(id).cloned()
    }

    /// Overwrites a stored plan (tamper tests).
    pub fn tamper(&self, id: &PlanId, bytes: Vec<u8>) {
        lock(&self.plans).insert(id.clone(), bytes);
    }

    /// Number of stored plans.
    pub fn len(&self) -> usize {
        lock(&self.plans).len()
    }

    /// `true` if no plan is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl PlanStore for MemoryPlanStore {
    fn save(&self, id: &PlanId, canonical_json: &[u8]) -> io::Result<()> {
        self.recorder.enter(PlanStoreCall::Save(id.clone()))?;
        lock(&self.plans).insert(id.clone(), canonical_json.to_vec());
        Ok(())
    }

    fn load(&self, id: &PlanId) -> io::Result<Option<Vec<u8>>> {
        self.recorder.enter(PlanStoreCall::Load(id.clone()))?;
        Ok(self.plan_bytes(id))
    }

    fn remove(&self, id: &PlanId) -> io::Result<()> {
        self.recorder.enter(PlanStoreCall::Remove(id.clone()))?;
        lock(&self.plans).remove(id);
        Ok(())
    }
}

/// A call to [`MemoryRepo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoCall {
    Read(RepoPath),
    Write { path: RepoPath, bytes: Vec<u8> },
    Remove(RepoPath),
}

/// A repository working tree in memory.
pub struct MemoryRepo {
    id: String,
    files: Mutex<BTreeMap<RepoPath, Vec<u8>>>,
    recorder: Recorder<RepoCall, RepoError>,
}

recording_api!(MemoryRepo, RepoCall, RepoError);

impl MemoryRepo {
    /// Empty repository identified as `id` (what `DirRepo` reports as its canonical root).
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            files: Mutex::new(BTreeMap::new()),
            recorder: Recorder::default(),
        }
    }

    /// Adds a file (builder style). Panics on an invalid path: that is a typo in the test.
    pub fn with_file(self, path: &str, content: impl Into<Vec<u8>>) -> Self {
        let path = RepoPath::parse(path)
            .unwrap_or_else(|err| panic!("test repository path `{path}` is invalid: {err}"));
        lock(&self.files).insert(path, content.into());
        self
    }

    /// Current content of a file.
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        let path = RepoPath::parse(path).ok()?;
        lock(&self.files).get(&path).cloned()
    }

    /// Every file path, sorted.
    pub fn paths(&self) -> Vec<RepoPath> {
        lock(&self.files).keys().cloned().collect()
    }

    /// Number of `write`/`remove` calls so far.
    pub fn mutations(&self) -> usize {
        self.calls()
            .iter()
            .filter(|call| !matches!(call, RepoCall::Read(_)))
            .count()
    }
}

impl RepoFiles for MemoryRepo {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn read(&self, path: &RepoPath) -> Result<Option<Vec<u8>>, RepoError> {
        self.recorder.enter(RepoCall::Read(path.clone()))?;
        Ok(lock(&self.files).get(path).cloned())
    }

    fn write(&self, path: &RepoPath, bytes: &[u8]) -> Result<(), RepoError> {
        self.recorder.enter(RepoCall::Write {
            path: path.clone(),
            bytes: bytes.to_vec(),
        })?;
        lock(&self.files).insert(path.clone(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, path: &RepoPath) -> Result<(), RepoError> {
        self.recorder.enter(RepoCall::Remove(path.clone()))?;
        lock(&self.files).remove(path);
        Ok(())
    }
}

/// A call to [`FakeCurrentState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrentStateCall {
    Snapshot { project: ProjectId, body: PlanBody },
}

/// Live state as a JSON value the test controls; change it between plan and apply to simulate
/// drift.
pub struct FakeCurrentState {
    observed: Mutex<Value>,
    recorder: Recorder<CurrentStateCall>,
}

recording_api!(FakeCurrentState, CurrentStateCall);

impl FakeCurrentState {
    /// Observer reporting `observed`.
    pub fn new(observed: Value) -> Self {
        Self {
            observed: Mutex::new(observed),
            recorder: Recorder::default(),
        }
    }

    /// Changes what the next snapshot sees.
    pub fn set_observed(&self, observed: Value) {
        *lock(&self.observed) = observed;
    }
}

#[async_trait]
impl CurrentState for FakeCurrentState {
    async fn snapshot(
        &self,
        project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError> {
        self.recorder.enter(CurrentStateCall::Snapshot {
            project: project.clone(),
            body: body.clone(),
        })?;
        let observed = lock(&self.observed).clone();
        StateSnapshot::of(&(project.as_str(), observed))
    }
}
