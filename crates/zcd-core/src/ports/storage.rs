//! Cloud Storage buckets: the kill-switch state bucket `zcd-state-<projnum>` and the binary
//! bucket `zcd-dist-<projnum>`. Object reads and conditional
//! writes of the state go through [`super::StateStore`].

use async_trait::async_trait;

use super::{
    Generation, IamPolicy, Labels, ObjectName, PortError, ProjectId, ProjectNumber,
    WritePrecondition,
};

/// A bucket to create. zcd buckets are always Standard class with uniform bucket-level access
/// and public access prevention enforced; the location is `us-central1` for the free tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketSpec {
    /// Globally unique bucket name.
    pub name: String,
    /// Region in lower case, e.g. `us-central1`.
    pub location: String,
    pub labels: Labels,
}

/// Observed bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    pub name: String,
    /// Location in lower case (the API answers `US-CENTRAL1`).
    pub location: String,
    /// Storage class as the API names it, e.g. `STANDARD`.
    pub storage_class: String,
    /// Uniform bucket-level access (IAM only, no object ACLs).
    pub uniform_access: bool,
    /// Public access prevention is `enforced`.
    pub public_access_prevented: bool,
    pub labels: Labels,
    /// `retentionPolicy`: objects younger than this cannot be replaced or deleted (GCS answers
    /// 403 `retentionPolicyNotMet`); `None` without a policy.
    pub retention: Option<RetentionPolicy>,
    /// `defaultEventBasedHold`: every new object gets an event-based hold, so it cannot be
    /// replaced until someone releases it.
    pub default_event_based_hold: bool,
    /// `projectNumber`: the project the bucket belongs to (`None` when the answer names none).
    pub project_number: Option<ProjectNumber>,
}

/// A bucket's `retentionPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// `retentionPeriod` in seconds.
    pub period_secs: u64,
    /// `isLocked`: the policy can never be removed or shortened.
    pub locked: bool,
}

/// Object metadata (no content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    pub name: ObjectName,
    pub generation: Generation,
    pub size_bytes: u64,
    pub content_type: Option<String>,
    /// `eventBasedHold`, `temporaryHold`: the object cannot be replaced while either is set
    /// (GCS answers 403 `objectUnderActiveHold`).
    pub event_based_hold: bool,
    pub temporary_hold: bool,
    /// `retention.retainUntilTime` of an object retention configuration, as the API sent it.
    pub retain_until: Option<String>,
}

/// Cloud Storage JSON API: buckets, bucket IAM and object uploads.
#[async_trait]
pub trait BucketsApi: Send + Sync {
    /// A bucket, `None` if missing. A bucket owned by someone else answers 403
    /// ([`PortError::PermissionDenied`]); one of a project whose billing is off answers
    /// [`PortError::BillingDisabled`].
    async fn get_bucket(&self, name: &str) -> Result<Option<Bucket>, PortError>;
    /// Creates a bucket in `project`; [`PortError::AlreadyExists`] if the name is taken.
    async fn create_bucket(
        &self,
        project: &ProjectId,
        spec: &BucketSpec,
    ) -> Result<Bucket, PortError>;
    /// Bucket IAM policy, read at version 3.
    async fn get_bucket_policy(&self, bucket: &str) -> Result<IamPolicy, PortError>;
    /// Writes an edited bucket policy with its etag; a concurrent change is
    /// [`PortError::Conflict`].
    async fn set_bucket_policy(
        &self,
        bucket: &str,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError>;
    /// Object metadata, `None` if missing (the dist binary is not downloaded to check it).
    async fn object_info(&self, object: &ObjectName) -> Result<Option<ObjectInfo>, PortError>;
    /// Uploads an object (the zcd binary and its `.sha256`). With a precondition, a mismatch is
    /// [`PortError::Conflict`]; without one the object is overwritten.
    async fn upload_object(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        content_type: &str,
        precondition: Option<WritePrecondition>,
    ) -> Result<Generation, PortError>;
    /// Deletes every object of the bucket, then the bucket (the export bucket of a move).
    /// [`PortError::NotFound`] when there is no such bucket.
    async fn delete_bucket(&self, name: &str) -> Result<(), PortError> {
        Err(PortError::Unsupported {
            message: format!("deleting the bucket gs://{name} is not supported"),
        })
    }
}
