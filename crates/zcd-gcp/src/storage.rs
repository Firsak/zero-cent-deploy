//! [`BucketsApi`] and [`StateStore`] over the Cloud Storage JSON API `v1` (REST).
//!
//! * buckets: `GET storage/v1/b/{b}`, `POST storage/v1/b?project=<id>` (Standard class, uniform
//!   bucket-level access, public access prevention enforced); a taken name answers 409 →
//!   `AlreadyExists` (GCS does not send a canonical status, so the generic mapping would read it
//!   as `ABORTED`);
//! * bucket IAM: `GET .../iam?optionsRequestedPolicyVersion=3`, `PUT .../iam` with the policy as
//!   the body; a stale etag answers 412 → `Conflict`;
//! * objects: names are percent-encoded as one path segment (`killswitch%2Fstate.json`); reads
//!   use `alt=media` and take the generation from `x-goog-generation`; writes are media uploads
//!   to `upload/storage/v1/b/{b}/o?uploadType=media&name=...` with `ifGenerationMatch`
//!   (0 = create only); a failed precondition answers 412 → `Conflict`; listings are
//!   `GET storage/v1/b/{b}/o?prefix=...` (paginated, names only).

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use reqwest::header::HeaderMap;
use serde::Deserialize;
use serde_json::json;
use zcd_core::ports::{
    Bucket, BucketSpec, BucketsApi, Generation, IAM_POLICY_VERSION, IamPolicy, Labels, ObjectInfo,
    ObjectName, PortError, ProjectId, ProjectNumber, RetentionPolicy, StateStore, StoredObject,
    WritePrecondition,
};

use crate::http::{GcpClient, api_url, encoded_segment, path_segment};
use crate::labels;
use crate::wire::{WirePolicy, int64, policy_to_wire};

/// Response header carrying the object generation of a media download.
const GENERATION_HEADER: &str = "x-goog-generation";
/// Content type of the kill-switch state and its history objects.
const STATE_CONTENT_TYPE: &str = "application/json";

/// Cloud Storage JSON API adapter (buckets, bucket IAM, objects).
pub struct StorageRest {
    client: Arc<GcpClient>,
}

impl StorageRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    /// `storage/v1/<relative>`.
    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().storage, "storage/v1/")?,
            relative,
        )
    }

    fn object_url(&self, object: &ObjectName) -> Result<Url, PortError> {
        self.url(&format!(
            "b/{}/o/{}",
            bucket_segment(&object.bucket)?,
            encoded_segment("object name", &object.object, b"")?
        ))
    }

    /// Media upload with an optional generation precondition.
    async fn upload(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        content_type: &str,
        precondition: Option<WritePrecondition>,
    ) -> Result<Generation, PortError> {
        // Same checks as for every other object URL, although the name goes into the query.
        encoded_segment("object name", &object.object, b"")?;
        let mut url = api_url(
            &api_url(&self.client.endpoints().storage, "upload/storage/v1/")?,
            &format!("b/{}/o", bucket_segment(&object.bucket)?),
        )?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("uploadType", "media")
                .append_pair("name", &object.object);
            match precondition {
                Some(WritePrecondition::DoesNotExist) => {
                    query.append_pair("ifGenerationMatch", "0");
                }
                Some(WritePrecondition::GenerationMatch(Generation(generation))) => {
                    query.append_pair("ifGenerationMatch", &generation.to_string());
                }
                None => {}
            }
        }
        let wire: WireObject = self
            .client
            .post_raw(url, bytes.to_vec(), content_type)
            .await
            .map_err(|err| precondition_conflict(err, object))?;
        Ok(Generation(wire.generation))
    }
}

#[async_trait]
impl BucketsApi for StorageRest {
    async fn get_bucket(&self, name: &str) -> Result<Option<Bucket>, PortError> {
        let url = self.url(&format!("b/{}", bucket_segment(name)?))?;
        let wire: Option<WireBucket> = self.client.get_optional(url).await?;
        Ok(wire.map(bucket_from_wire))
    }

    async fn create_bucket(
        &self,
        project: &ProjectId,
        spec: &BucketSpec,
    ) -> Result<Bucket, PortError> {
        labels::validate(&spec.labels)?;
        let mut url = self.url("b")?;
        url.query_pairs_mut()
            .append_pair("project", project.as_str());
        let body = json!({
            "name": bucket_segment(&spec.name)?,
            "location": path_segment("location", &spec.location)?,
            "storageClass": "STANDARD",
            "iamConfiguration": {
                "uniformBucketLevelAccess": { "enabled": true },
                "publicAccessPrevention": "enforced",
            },
            "labels": spec.labels,
        });
        let wire: WireBucket = self
            .client
            .post(url, &body)
            .await
            .map_err(|err| match err {
                // GCS answers 409 without a canonical status for a taken name.
                PortError::Conflict { resource } => PortError::AlreadyExists { resource },
                other => other,
            })?;
        Ok(bucket_from_wire(wire))
    }

    async fn get_bucket_policy(&self, bucket: &str) -> Result<IamPolicy, PortError> {
        let mut url = self.url(&format!("b/{}/iam", bucket_segment(bucket)?))?;
        url.query_pairs_mut().append_pair(
            "optionsRequestedPolicyVersion",
            &IAM_POLICY_VERSION.to_string(),
        );
        let wire: WirePolicy = self.client.get(url).await?;
        Ok(wire.into())
    }

    async fn set_bucket_policy(
        &self,
        bucket: &str,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        let url = self.url(&format!("b/{}/iam", bucket_segment(bucket)?))?;
        let wire: WirePolicy = self.client.put(url, &policy_to_wire(policy)).await?;
        Ok(wire.into())
    }

    async fn object_info(&self, object: &ObjectName) -> Result<Option<ObjectInfo>, PortError> {
        let wire: Option<WireObject> = self.client.get_optional(self.object_url(object)?).await?;
        wire.map(|wire| {
            let size_bytes = wire.size.as_deref().unwrap_or("0").parse().map_err(|_| {
                PortError::Unsupported {
                    message: format!("object {} has size {:?}", object.object, wire.size),
                }
            })?;
            Ok(ObjectInfo {
                name: object.clone(),
                generation: Generation(wire.generation),
                size_bytes,
                content_type: wire.content_type,
                event_based_hold: wire.event_based_hold.unwrap_or(false),
                temporary_hold: wire.temporary_hold.unwrap_or(false),
                retain_until: wire.retention.and_then(|r| r.retain_until_time),
            })
        })
        .transpose()
    }

    async fn upload_object(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        content_type: &str,
        precondition: Option<WritePrecondition>,
    ) -> Result<Generation, PortError> {
        self.upload(object, bytes, content_type, precondition).await
    }

    async fn delete_bucket(&self, name: &str) -> Result<(), PortError> {
        // A bucket goes only once it is empty: every object first (one page at a time).
        for object in StateStore::list(self, name, "").await? {
            match self
                .client
                .delete::<serde_json::Value>(self.object_url(&object)?)
                .await
            {
                Ok(_) | Err(PortError::NotFound { .. }) => {}
                Err(err) => return Err(err),
            }
        }
        let url = self.url(&format!("b/{}", bucket_segment(name)?))?;
        let _: serde_json::Value = self.client.delete(url).await?;
        Ok(())
    }
}

#[async_trait]
impl StateStore for StorageRest {
    async fn read(&self, object: &ObjectName) -> Result<Option<StoredObject>, PortError> {
        let mut url = self.object_url(object)?;
        url.query_pairs_mut().append_pair("alt", "media");
        let (headers, bytes) = match self.client.get_raw(url).await {
            Ok(answer) => answer,
            Err(PortError::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(Some(StoredObject {
            bytes,
            generation: generation_header(&headers, object)?,
        }))
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: WritePrecondition,
    ) -> Result<Generation, PortError> {
        self.upload(object, bytes, STATE_CONTENT_TYPE, Some(precondition))
            .await
    }

    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        let mut url = self.url(&format!("b/{}/o", bucket_segment(bucket)?))?;
        url.query_pairs_mut().append_pair("prefix", prefix);
        let mut names = Vec::new();
        self.client
            .get_all_pages(url, |page: WireObjectsPage| {
                for item in page.items {
                    // A listing never answers names outside the prefix; one that did is not
                    // trusted.
                    if !item.name.starts_with(prefix) {
                        return Err(PortError::Unsupported {
                            message: format!(
                                "the listing of gs://{bucket}/{prefix} returned {}",
                                item.name
                            ),
                        });
                    }
                    names.push(ObjectName {
                        bucket: bucket.to_owned(),
                        object: item.name,
                    });
                }
                Ok(page.next_page_token)
            })
            .await?;
        names.sort();
        names.dedup();
        Ok(names)
    }
}

/// One page of `objects.list` (`items` is left out when there are none).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireObjectsPage {
    #[serde(default)]
    items: Vec<WireListedObject>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct WireListedObject {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBucket {
    name: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    storage_class: String,
    #[serde(default)]
    iam_configuration: Option<WireIamConfiguration>,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    retention_policy: Option<WireRetentionPolicy>,
    #[serde(default)]
    default_event_based_hold: Option<bool>,
    #[serde(default)]
    project_number: Option<String>,
}

/// `retentionPolicy` of the bucket resource: `retentionPeriod` is an unsigned 64-bit count of
/// seconds, a decimal string in the JSON API.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRetentionPolicy {
    #[serde(default)]
    retention_period: Option<String>,
    #[serde(default)]
    is_locked: Option<bool>,
}

/// `retention` of the object resource (object retention configuration).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireObjectRetention {
    #[serde(default)]
    retain_until_time: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireIamConfiguration {
    #[serde(default)]
    uniform_bucket_level_access: Option<WireEnabled>,
    #[serde(default)]
    public_access_prevention: Option<String>,
}

#[derive(Deserialize)]
struct WireEnabled {
    #[serde(default)]
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireObject {
    #[serde(deserialize_with = "int64")]
    generation: i64,
    /// uint64 as a decimal string.
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    event_based_hold: Option<bool>,
    #[serde(default)]
    temporary_hold: Option<bool>,
    #[serde(default)]
    retention: Option<WireObjectRetention>,
}

fn bucket_from_wire(wire: WireBucket) -> Bucket {
    let iam = wire.iam_configuration;
    Bucket {
        name: wire.name,
        location: wire.location.to_ascii_lowercase(),
        storage_class: wire.storage_class,
        uniform_access: iam
            .as_ref()
            .and_then(|iam| iam.uniform_bucket_level_access.as_ref())
            .is_some_and(|ubla| ubla.enabled),
        public_access_prevented: iam.and_then(|iam| iam.public_access_prevention).as_deref()
            == Some("enforced"),
        labels: wire.labels,
        // A policy whose period does not parse still blocks writes: kept, with period 0.
        retention: wire.retention_policy.map(|policy| RetentionPolicy {
            period_secs: policy
                .retention_period
                .as_deref()
                .and_then(|period| period.parse().ok())
                .unwrap_or(0),
            locked: policy.is_locked.unwrap_or(false),
        }),
        default_event_based_hold: wire.default_event_based_hold.unwrap_or(false),
        project_number: wire
            .project_number
            .as_deref()
            .and_then(|number| number.parse().ok())
            .map(ProjectNumber),
    }
}

/// Bucket names: 3–63 characters of `[a-z0-9._-]` that start and end with a letter or digit.
fn bucket_segment(name: &str) -> Result<&str, PortError> {
    let edges_ok = name
        .bytes()
        .next()
        .zip(name.bytes().last())
        .is_some_and(|(first, last)| first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric());
    if (3..=63).contains(&name.len()) && edges_ok {
        path_segment("bucket name", name)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{name}` is not a bucket name"),
        })
    }
}

/// A 412 on an upload is the generation check failing (`Conflict`) whatever the body says.
fn precondition_conflict(err: PortError, object: &ObjectName) -> PortError {
    match err {
        PortError::Conflict { .. } => PortError::Conflict {
            resource: format!("gs://{}/{}", object.bucket, object.object),
        },
        other => other,
    }
}

fn generation_header(headers: &HeaderMap, object: &ObjectName) -> Result<Generation, PortError> {
    headers
        .get(GENERATION_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
        .map(Generation)
        .ok_or_else(|| PortError::Unsupported {
            message: format!(
                "download of gs://{}/{} has no {GENERATION_HEADER} header",
                object.bucket, object.object
            ),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_names_are_checked() {
        for ok in ["zcd-state-100000000879", "zcd-dist-1", "a.b_c"] {
            assert_eq!(bucket_segment(ok), Ok(ok));
        }
        for bad in [
            "ab",
            "-zcd",
            "zcd-",
            "Zcd-state",
            "zcd/state",
            "..",
            "a..",
            &"a".repeat(64),
        ] {
            assert!(bucket_segment(bad).is_err(), "{bad}");
        }
    }
}
