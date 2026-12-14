//! In-memory [`BucketsApi`]: buckets, bucket IAM and object uploads with GCS generation
//! preconditions.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    Bucket, BucketSpec, BucketsApi, Generation, IamPolicy, ObjectInfo, ObjectName, PortError,
    ProjectId, ProjectNumber, WritePrecondition,
};

use crate::iam::Policies;
use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeBuckets`]. Uploads record the size, not the bytes, so a 5 MB binary does not
/// bloat the call log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketsCall {
    GetBucket(String),
    CreateBucket {
        project: ProjectId,
        spec: BucketSpec,
    },
    GetBucketPolicy(String),
    SetBucketPolicy {
        bucket: String,
        policy: IamPolicy,
    },
    ObjectInfo(ObjectName),
    UploadObject {
        object: ObjectName,
        size_bytes: usize,
        content_type: String,
        precondition: Option<WritePrecondition>,
    },
    DeleteBucket(String),
}

struct StoredObject {
    bytes: Vec<u8>,
    generation: Generation,
    content_type: String,
}

#[derive(Default)]
struct BucketsState {
    buckets: BTreeMap<String, (ProjectId, Bucket)>,
    objects: BTreeMap<ObjectName, StoredObject>,
    /// Metadata of objects kept elsewhere (the state object lives in the `FakeStateStore`).
    infos: BTreeMap<ObjectName, ObjectInfo>,
    policies: Policies,
    last_generation: i64,
    /// What `projectNumber` the buckets of a project answer with.
    numbers: BTreeMap<ProjectId, ProjectNumber>,
}

/// In-memory Cloud Storage buckets. Created buckets are Standard class with uniform access and
/// public access prevention, as the adapter requests.
#[derive(Default)]
pub struct FakeBuckets {
    state: Mutex<BucketsState>,
    recorder: Recorder<BucketsCall>,
}

recording_api!(FakeBuckets, BucketsCall);

fn bucket_missing(bucket: &str) -> PortError {
    PortError::NotFound {
        resource: format!("b/{bucket}"),
    }
}

impl FakeBuckets {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds an existing bucket of `project` (builder style).
    pub fn with_bucket(self, project: &ProjectId, bucket: Bucket) -> Self {
        lock(&self.state)
            .buckets
            .insert(bucket.name.clone(), (project.clone(), bucket));
        self
    }

    /// Metadata `object_info` answers for an object that was not uploaded here, e.g. the
    /// state object with a hold (builder style).
    pub fn with_object_info(self, info: ObjectInfo) -> Self {
        lock(&self.state).infos.insert(info.name.clone(), info);
        self
    }

    /// Seeds the IAM policy of `bucket` (builder style).
    pub fn with_policy(self, bucket: &str, policy: &IamPolicy) -> Self {
        lock(&self.state)
            .policies
            .set(bucket, policy)
            .expect("a seeded policy without etag never conflicts");
        self
    }

    /// The buckets of `project` answer with `number` as their `projectNumber` (builder style).
    pub fn with_project_number(self, project: &ProjectId, number: ProjectNumber) -> Self {
        lock(&self.state).numbers.insert(project.clone(), number);
        self
    }

    /// Project a bucket was created in.
    pub fn owner(&self, bucket: &str) -> Option<ProjectId> {
        lock(&self.state)
            .buckets
            .get(bucket)
            .map(|(project, _)| project.clone())
    }

    /// Content of an uploaded object.
    pub fn object_bytes(&self, object: &ObjectName) -> Option<Vec<u8>> {
        lock(&self.state)
            .objects
            .get(object)
            .map(|stored| stored.bytes.clone())
    }

    /// Current bucket policy, if one was ever read or written.
    pub fn bucket_policy(&self, bucket: &str) -> Option<IamPolicy> {
        lock(&self.state).policies.peek(bucket)
    }
}

#[async_trait]
impl BucketsApi for FakeBuckets {
    async fn get_bucket(&self, name: &str) -> Result<Option<Bucket>, PortError> {
        self.recorder
            .enter(BucketsCall::GetBucket(name.to_owned()))?;
        let state = lock(&self.state);
        Ok(state.buckets.get(name).map(|(project, bucket)| {
            let mut bucket = bucket.clone();
            if bucket.project_number.is_none() {
                bucket.project_number = state.numbers.get(project).copied();
            }
            bucket
        }))
    }

    async fn create_bucket(
        &self,
        project: &ProjectId,
        spec: &BucketSpec,
    ) -> Result<Bucket, PortError> {
        self.recorder.enter(BucketsCall::CreateBucket {
            project: project.clone(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        if state.buckets.contains_key(&spec.name) {
            return Err(PortError::AlreadyExists {
                resource: format!("b/{}", spec.name),
            });
        }
        let bucket = Bucket {
            name: spec.name.clone(),
            location: spec.location.to_ascii_lowercase(),
            storage_class: "STANDARD".into(),
            uniform_access: true,
            public_access_prevented: true,
            labels: spec.labels.clone(),
            retention: None,
            default_event_based_hold: false,
            project_number: None,
        };
        state
            .buckets
            .insert(spec.name.clone(), (project.clone(), bucket.clone()));
        Ok(bucket)
    }

    async fn get_bucket_policy(&self, bucket: &str) -> Result<IamPolicy, PortError> {
        self.recorder
            .enter(BucketsCall::GetBucketPolicy(bucket.to_owned()))?;
        let mut state = lock(&self.state);
        if !state.buckets.contains_key(bucket) {
            return Err(bucket_missing(bucket));
        }
        Ok(state.policies.get(bucket))
    }

    async fn set_bucket_policy(
        &self,
        bucket: &str,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.recorder.enter(BucketsCall::SetBucketPolicy {
            bucket: bucket.to_owned(),
            policy: policy.clone(),
        })?;
        let mut state = lock(&self.state);
        if !state.buckets.contains_key(bucket) {
            return Err(bucket_missing(bucket));
        }
        state.policies.set(bucket, policy)
    }

    async fn object_info(&self, object: &ObjectName) -> Result<Option<ObjectInfo>, PortError> {
        self.recorder
            .enter(BucketsCall::ObjectInfo(object.clone()))?;
        let state = lock(&self.state);
        Ok(state
            .objects
            .get(object)
            .map(|stored| ObjectInfo {
                name: object.clone(),
                generation: stored.generation,
                size_bytes: stored.bytes.len() as u64,
                content_type: Some(stored.content_type.clone()),
                event_based_hold: false,
                temporary_hold: false,
                retain_until: None,
            })
            .or_else(|| state.infos.get(object).cloned()))
    }

    async fn upload_object(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        content_type: &str,
        precondition: Option<WritePrecondition>,
    ) -> Result<Generation, PortError> {
        self.recorder.enter(BucketsCall::UploadObject {
            object: object.clone(),
            size_bytes: bytes.len(),
            content_type: content_type.to_owned(),
            precondition,
        })?;
        let mut state = lock(&self.state);
        if !state.buckets.contains_key(&object.bucket) {
            return Err(bucket_missing(&object.bucket));
        }
        let current = state.objects.get(object).map(|stored| stored.generation);
        let allowed = match precondition {
            None => true,
            Some(WritePrecondition::DoesNotExist) => current.is_none(),
            Some(WritePrecondition::GenerationMatch(expected)) => current == Some(expected),
        };
        if !allowed {
            return Err(PortError::Conflict {
                resource: format!("gs://{}/{}", object.bucket, object.object),
            });
        }
        state.last_generation += 1;
        let generation = Generation(state.last_generation);
        state.objects.insert(
            object.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation,
                content_type: content_type.to_owned(),
            },
        );
        Ok(generation)
    }

    async fn delete_bucket(&self, name: &str) -> Result<(), PortError> {
        self.recorder
            .enter(BucketsCall::DeleteBucket(name.to_owned()))?;
        let mut state = lock(&self.state);
        if state.buckets.remove(name).is_none() {
            return Err(bucket_missing(name));
        }
        state.objects.retain(|object, _| object.bucket != name);
        state.infos.retain(|object, _| object.bucket != name);
        Ok(())
    }
}
