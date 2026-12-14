//! In-memory [`StateStore`] with GCS `ifGenerationMatch` semantics.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    Generation, ObjectName, PortError, StateStore, StoredObject, WritePrecondition,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeStateStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateCall {
    Read(ObjectName),
    Write {
        object: ObjectName,
        bytes: Vec<u8>,
        precondition: WritePrecondition,
    },
    List {
        bucket: String,
        prefix: String,
    },
}

#[derive(Default)]
struct Objects {
    objects: BTreeMap<ObjectName, StoredObject>,
    last_generation: i64,
}

impl Objects {
    fn store(&mut self, object: &ObjectName, bytes: &[u8]) -> Generation {
        self.last_generation += 1;
        let generation = Generation(self.last_generation);
        self.objects.insert(
            object.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation,
            },
        );
        generation
    }
}

/// In-memory GCS objects. Every write is conditional; a failed precondition is
/// [`PortError::Conflict`], as GCS's 412 is.
#[derive(Default)]
pub struct FakeStateStore {
    objects: Mutex<Objects>,
    recorder: Recorder<StateCall>,
}

recording_api!(FakeStateStore, StateCall);

impl FakeStateStore {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes an object unconditionally (seeding; no call recorded), e.g. a corrupt state file.
    pub fn put(&self, object: &ObjectName, bytes: &[u8]) -> Generation {
        lock(&self.objects).store(object, bytes)
    }

    /// Deletes an object (seeding; no call recorded).
    pub fn remove(&self, object: &ObjectName) {
        lock(&self.objects).objects.remove(object);
    }

    /// Current object, if any.
    pub fn object(&self, object: &ObjectName) -> Option<StoredObject> {
        lock(&self.objects).objects.get(object).cloned()
    }

    /// Every object name, sorted (history / archive checks).
    pub fn object_names(&self) -> Vec<ObjectName> {
        lock(&self.objects).objects.keys().cloned().collect()
    }
}

#[async_trait]
impl StateStore for FakeStateStore {
    async fn read(&self, object: &ObjectName) -> Result<Option<StoredObject>, PortError> {
        self.recorder.enter(StateCall::Read(object.clone()))?;
        Ok(self.object(object))
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: WritePrecondition,
    ) -> Result<Generation, PortError> {
        self.recorder.enter(StateCall::Write {
            object: object.clone(),
            bytes: bytes.to_vec(),
            precondition,
        })?;
        let mut objects = lock(&self.objects);
        let current = objects.objects.get(object).map(|stored| stored.generation);
        let allowed = match precondition {
            WritePrecondition::DoesNotExist => current.is_none(),
            WritePrecondition::GenerationMatch(expected) => current == Some(expected),
        };
        if !allowed {
            return Err(PortError::Conflict {
                resource: format!("gs://{}/{}", object.bucket, object.object),
            });
        }
        Ok(objects.store(object, bytes))
    }

    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.recorder.enter(StateCall::List {
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
        })?;
        // BTreeMap order: sorted by bucket, then name.
        Ok(lock(&self.objects)
            .objects
            .keys()
            .filter(|name| name.bucket == bucket && name.object.starts_with(prefix))
            .cloned()
            .collect())
    }
}
