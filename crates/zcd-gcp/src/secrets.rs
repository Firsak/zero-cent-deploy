//! [`SecretsApi`] over the Secret Manager API `v1` (REST).
//!
//! * secrets: `GET`/`DELETE projects/{p}/secrets/{s}`, `POST projects/{p}/secrets?secretId=`
//!   with automatic replication and labels, `GET projects/{p}/secrets` (paginated);
//! * versions: `POST ...:addVersion` (payload base64), `GET .../versions` (paginated),
//!   `POST .../versions/{v}:destroy`;
//! * annotations: `PATCH projects/{p}/secrets/{s}?updateMask=annotations` replaces the map;
//! * IAM: `GET ...:getIamPolicy?options.requestedPolicyVersion=3`, `POST ...:setIamPolicy`;
//!   [`SecretsApi::grant_accessor`] is a read-modify-write guarded by the etag.
//!
//! * payload: `GET .../versions/{v}:access`, only for the Neon API key the user stored with `zcd
//!   neon login --store secret-manager`; the answer is decoded by hand so that no error message
//!   quotes it, and its buffers are zeroed.
//!
//! Secret Manager answers resource names with the project **number**
//! (`projects/123/secrets/s`), so only the trailing IDs are read from them. No error message
//! carries a payload.
//! `addVersion` is a POST without a client-chosen ID: it is not repeated on 5xx or timeout (a
//! repeat could add a second version, and more than 6 active versions cost money).
//!
//! Shapes follow the REST reference; none was recorded live yet (assumed), except that the
//! asset index showed a secret named by project number.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{
    Annotations, IAM_POLICY_VERSION, IamPolicy, Labels, PortError, Principal, ProjectId, Secret,
    SecretName, SecretValue, SecretVersion, SecretVersionName, SecretVersionState, SecretsApi,
};

use crate::http::{GcpClient, api_url, encoded_segment};
use crate::labels;
use crate::wire::{WirePolicy, base64_decode, base64_encode, policy_to_wire, unsupported};

/// Role [`SecretsApi::grant_accessor`] grants (runtime service account).
pub const ACCESSOR_ROLE: &str = "roles/secretmanager.secretAccessor";
/// How often an IAM read-modify-write is retried after a concurrent policy change.
const IAM_ATTEMPTS: u32 = 3;

/// Secret Manager API v1 adapter.
pub struct SecretsRest {
    client: Arc<GcpClient>,
}

impl SecretsRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().secret_manager, "v1/")?,
            relative,
        )
    }

    fn secret_url(&self, name: &SecretName, suffix: &str) -> Result<Url, PortError> {
        self.url(&format!("{}{suffix}", secret_path(name)?))
    }

    async fn set_policy(&self, name: &SecretName, policy: &IamPolicy) -> Result<(), PortError> {
        self.write_policy(name, policy).await.map(drop)
    }

    async fn write_policy(
        &self,
        name: &SecretName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        let url = self.secret_url(name, ":setIamPolicy")?;
        let wire: WirePolicy = self
            .client
            .post(url, &json!({ "policy": policy_to_wire(policy) }))
            .await?;
        Ok(wire.into())
    }
}

#[async_trait]
impl SecretsApi for SecretsRest {
    async fn get_secret(&self, name: &SecretName) -> Result<Option<Secret>, PortError> {
        let wire: Option<WireSecret> = self.client.get_optional(self.secret_url(name, "")?).await?;
        wire.map(|wire| secret_from_wire(&name.project, wire))
            .transpose()
    }

    async fn create_secret(&self, name: &SecretName, labels: &Labels) -> Result<Secret, PortError> {
        labels::validate(labels)?;
        let mut url = self.url(&format!("projects/{}/secrets", name.project))?;
        url.query_pairs_mut()
            .append_pair("secretId", &secret_id(&name.secret)?);
        let body = json!({
            "replication": { "automatic": {} },
            "labels": labels,
        });
        let wire: WireSecret = self.client.post(url, &body).await?;
        secret_from_wire(&name.project, wire)
    }

    async fn add_version(
        &self,
        name: &SecretName,
        value: &SecretValue,
    ) -> Result<SecretVersionName, PortError> {
        let url = self.secret_url(name, ":addVersion")?;
        let body = json!({ "payload": { "data": base64_encode(value.expose()) } });
        let wire: WireVersion = self.client.post_secret(url, &body, value).await?;
        // The answer is never quoted (see `post_secret`): only a version number of this secret
        // is taken from it.
        added_version(name, &wire.name).ok_or_else(|| {
            unsupported(format!(
                "the answer to adding a version of secret {} names no version of it (not quoted: \
                 the request carried the value; the version may have been added)",
                name.secret
            ))
        })
    }

    async fn list_versions(&self, name: &SecretName) -> Result<Vec<SecretVersion>, PortError> {
        let mut url = self.secret_url(name, "/versions")?;
        url.query_pairs_mut().append_pair("pageSize", "100");
        let mut versions = Vec::new();
        self.client
            .get_all_pages(url, |page: VersionsPage| {
                for wire in page.versions {
                    versions.push(version_from_wire(name, wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(versions)
    }

    async fn access_version(&self, version: &SecretVersionName) -> Result<SecretValue, PortError> {
        let url = self.secret_url(
            &version.secret,
            &format!("/versions/{}:access", version_id(&version.version)?),
        )?;
        let (_, mut body) = self.client.get_raw(url).await?;
        let undecodable = || {
            unsupported(format!(
                "cannot decode the payload of version {} of secret {}",
                version.version, version.secret.secret
            ))
        };
        // The decode error is dropped: it could quote the payload.
        let parsed: Result<WireAccess, _> = serde_json::from_slice(&body);
        body.fill(0);
        let mut data = parsed.map_err(|_| undecodable())?.payload.data.into_bytes();
        let decoded = std::str::from_utf8(&data)
            .ok()
            .and_then(|text| base64_decode(text).ok());
        data.fill(0);
        decoded.map(SecretValue::new).ok_or_else(undecodable)
    }

    async fn destroy_version(&self, version: &SecretVersionName) -> Result<(), PortError> {
        let url = self.secret_url(
            &version.secret,
            &format!("/versions/{}:destroy", version_id(&version.version)?),
        )?;
        let wire: WireVersion = match self.client.post(url, &json!({})).await {
            Ok(wire) => wire,
            // Google refuses to destroy a version that is destroyed already (another command
            // destroyed it at the same moment, verified live): read it, and if it is destroyed
            // the call has done its job.
            Err(err @ PortError::FailedPrecondition { .. }) => {
                let url = self.secret_url(
                    &version.secret,
                    &format!("/versions/{}", version_id(&version.version)?),
                )?;
                let wire: WireVersion = self.client.get(url).await?;
                if version_from_wire(&version.secret, wire)?.state == SecretVersionState::Destroyed
                {
                    return Ok(());
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let destroyed = version_from_wire(&version.secret, wire)?;
        if destroyed.state != SecretVersionState::Destroyed {
            return Err(unsupported(format!(
                "version {} of {} is {:?} after destroy",
                version.version, version.secret.secret, destroyed.state
            )));
        }
        Ok(())
    }

    async fn delete_secret(&self, name: &SecretName) -> Result<(), PortError> {
        let _: Value = self.client.delete(self.secret_url(name, "")?).await?;
        Ok(())
    }

    async fn grant_accessor(&self, name: &SecretName, member: &Principal) -> Result<(), PortError> {
        let mut attempt = 1;
        loop {
            let mut policy = self.get_secret_policy(name).await?;
            if !policy.add_member(ACCESSOR_ROLE, member) {
                return Ok(()); // already granted: no write
            }
            match self.set_policy(name, &policy).await {
                Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
                other => return other,
            }
        }
    }

    async fn list_secrets(&self, project: &ProjectId) -> Result<Vec<Secret>, PortError> {
        let mut url = self.url(&format!("projects/{project}/secrets"))?;
        url.query_pairs_mut().append_pair("pageSize", "100");
        let mut secrets = Vec::new();
        self.client
            .get_all_pages(url, |page: SecretsPage| {
                for wire in page.secrets {
                    secrets.push(secret_from_wire(project, wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(secrets)
    }

    async fn get_secret_policy(&self, name: &SecretName) -> Result<IamPolicy, PortError> {
        let mut url = self.secret_url(name, ":getIamPolicy")?;
        url.query_pairs_mut().append_pair(
            "options.requestedPolicyVersion",
            &IAM_POLICY_VERSION.to_string(),
        );
        let wire: WirePolicy = self.client.get(url).await?;
        Ok(wire.into())
    }

    async fn set_secret_policy(
        &self,
        name: &SecretName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.write_policy(name, policy).await
    }

    async fn set_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError> {
        for key in annotations.keys() {
            annotation_key(key)?;
        }
        let mut url = self.secret_url(name, "")?;
        url.query_pairs_mut()
            .append_pair("updateMask", "annotations");
        let wire: WireSecret = self
            .client
            .patch(url, &json!({ "annotations": annotations }))
            .await?;
        secret_from_wire(&name.project, wire)
    }

    async fn merge_annotations(
        &self,
        name: &SecretName,
        annotations: &Annotations,
    ) -> Result<Secret, PortError> {
        for key in annotations.keys() {
            annotation_key(key)?;
        }
        let mut attempt = 1;
        loop {
            let current: WireSecret = self.client.get(self.secret_url(name, "")?).await?;
            let mut merged = current.annotations;
            merged.extend(annotations.clone());
            let mut url = self.secret_url(name, "")?;
            url.query_pairs_mut()
                .append_pair("updateMask", "annotations");
            let mut body = json!({ "annotations": merged });
            if let Some(etag) = current.etag {
                body["etag"] = json!(etag);
            }
            match self.client.patch::<_, WireSecret>(url, &body).await {
                Ok(wire) => return secret_from_wire(&name.project, wire),
                Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Annotation keys: 1–63 characters, alphanumeric at both ends, `-`, `_` and `.` inside.
fn annotation_key(key: &str) -> Result<(), PortError> {
    let bytes = key.as_bytes();
    let valid = (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{key}` is not a secret annotation key"),
        })
    }
}

/// `projects/{project}/secrets/{secret}` with the secret ID encoded as one segment.
fn secret_path(name: &SecretName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/secrets/{}",
        name.project,
        secret_id(&name.secret)?
    ))
}

/// Secret IDs: 1–255 characters of `[A-Za-z0-9_-]`.
fn secret_id(id: &str) -> Result<String, PortError> {
    let valid = (1..=255).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a secret ID"),
        });
    }
    encoded_segment("secret ID", id, b"")
}

/// Version IDs: a positive number (zcd never addresses `latest` for a write).
fn version_id(id: &str) -> Result<&str, PortError> {
    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) {
        Ok(id)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a secret version number"),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretsPage {
    #[serde(default)]
    secrets: Vec<WireSecret>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionsPage {
    #[serde(default)]
    versions: Vec<WireVersion>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// `AccessSecretVersionResponse`.
#[derive(Deserialize)]
struct WireAccess {
    payload: WirePayload,
}

#[derive(Deserialize)]
struct WirePayload {
    /// Base64.
    data: String,
}

#[derive(Deserialize)]
struct WireSecret {
    /// `projects/<number>/secrets/<id>`.
    name: String,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    annotations: Annotations,
    /// Concurrency token: a patch that sends it fails if the secret changed since the read.
    #[serde(default)]
    etag: Option<String>,
}

#[derive(Deserialize)]
struct WireVersion {
    /// `projects/<number>/secrets/<id>/versions/<n>`.
    name: String,
    #[serde(default)]
    state: Option<String>,
    /// RFC 3339.
    #[serde(default, rename = "createTime")]
    create_time: Option<String>,
}

fn secret_from_wire(project: &ProjectId, wire: WireSecret) -> Result<Secret, PortError> {
    let secret = match wire.name.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", _, "secrets", secret] if !secret.is_empty() => (*secret).to_owned(),
        _ => {
            return Err(unsupported(format!("`{}` is not a secret name", wire.name)));
        }
    };
    Ok(Secret {
        name: SecretName {
            project: project.clone(),
            secret,
        },
        labels: wire.labels,
        annotations: wire.annotations,
    })
}

/// The version `addVersion` answered with: `projects/<p>/secrets/<secret>/versions/<n>` of
/// `secret` (`n` a number), else `None`. A short value may equal that number by chance ("stored
/// version 1" for the value `1`): that is Google's version number, not the value leaking.
fn added_version(secret: &SecretName, name: &str) -> Option<SecretVersionName> {
    match name.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", project, "secrets", owner, "versions", version]
            if !project.is_empty()
                && *owner == secret.secret
                && !version.is_empty()
                && version.bytes().all(|byte| byte.is_ascii_digit())
                && version.parse::<u64>().is_ok() =>
        {
            Some(SecretVersionName {
                secret: secret.clone(),
                version: (*version).to_owned(),
            })
        }
        _ => None,
    }
}

fn version_from_wire(secret: &SecretName, wire: WireVersion) -> Result<SecretVersion, PortError> {
    let version = match wire.name.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", _, "secrets", owner, "versions", version]
            if *owner == secret.secret && !version.is_empty() =>
        {
            (*version).to_owned()
        }
        _ => {
            return Err(unsupported(format!(
                "`{}` is not a version of secret {}",
                wire.name, secret.secret
            )));
        }
    };
    let state = match wire.state.as_deref() {
        Some("ENABLED") => SecretVersionState::Enabled,
        Some("DISABLED") => SecretVersionState::Disabled,
        Some("DESTROYED") => SecretVersionState::Destroyed,
        other => {
            return Err(unsupported(format!(
                "secret version {} has unknown state {other:?}",
                wire.name
            )));
        }
    };
    Ok(SecretVersion {
        name: SecretVersionName {
            secret: secret.clone(),
            version,
        },
        state,
        // An unreadable time only means zcd cannot compare it; the version stays usable.
        create_time: wire
            .create_time
            .as_deref()
            .and_then(|text| crate::wire::timestamp_from_wire(text).ok()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_checked_before_they_reach_a_path() {
        assert_eq!(
            secret_id("blog-preview_htpasswd"),
            Ok("blog-preview_htpasswd".into())
        );
        for bad in ["", "a/b", "a b", "..", &"a".repeat(256)] {
            assert!(secret_id(bad).is_err(), "{bad:?}");
        }
        assert_eq!(version_id("12"), Ok("12"));
        for bad in ["", "latest", "1/2", "-1"] {
            assert!(version_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn annotation_keys_are_checked() {
        for ok in ["zcd-github-repo", "a", "a.b_c-d", "Z9"] {
            assert!(annotation_key(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "a-", "a/b", "a b", &"a".repeat(64)] {
            assert!(annotation_key(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn versions_of_another_secret_fail_closed() {
        let name = SecretName {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            secret: "blog-preview".into(),
        };
        let wire = WireVersion {
            name: "projects/100000000042/secrets/other/versions/1".into(),
            state: Some("ENABLED".into()),
            create_time: None,
        };
        assert!(matches!(
            version_from_wire(&name, wire),
            Err(PortError::Unsupported { .. })
        ));
    }

    #[test]
    fn a_versions_create_time_is_read() {
        let name = SecretName {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            secret: "blog-preview".into(),
        };
        let wire = WireVersion {
            name: "projects/100000000042/secrets/blog-preview/versions/2".into(),
            state: Some("ENABLED".into()),
            create_time: Some("2026-11-14T09:00:00.123456Z".into()),
        };
        let version = version_from_wire(&name, wire).expect("version");
        assert_eq!(
            version.create_time,
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_micros(1_794_646_800_123_456))
        );
    }
}
