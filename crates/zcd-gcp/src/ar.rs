//! [`ArApi`] over the Artifact Registry API `v1` (REST).
//!
//! * repositories: `GET`, `POST ...repositories?repositoryId=` (long-running operation),
//!   `PATCH ...?updateMask=cleanupPolicies,cleanupPolicyDryRun` (returns the repository);
//! * cleanup: a KEEP `mostRecentVersions{keepCount}` rule plus a DELETE rule for any tag
//!   state, so everything but the newest `keep_count` versions of each package goes (keep wins
//!   over delete); `cleanupPolicyDryRun` first, then enforce;
//! * images: `GET .../dockerImages` (paginated), tags `GET .../packages/{p}/tags/{t}`, deletes
//!   `DELETE .../packages/{p}[/versions/{digest}?force=true]` (long-running operations).
//!
//! * listing `GET projects/{p}/locations/{l}/repositories` (paginated) for the AR size audit;
//! * repository IAM: `GET ...:getIamPolicy?options.requestedPolicyVersion=3` and
//!   `POST ...:setIamPolicy` (CI writer role). The HTTP method of `getIamPolicy` follows the
//!   REST reference (GET for Artifact Registry) and is assumed, not yet seen live.
//!
//! Package names may contain `/`; in paths they are percent-encoded as one segment.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{
    ArApi, CleanupPolicy, DockerImage, IAM_POLICY_VERSION, IamPolicy, PortError, ProjectId,
    Repository, RepositoryName,
};

use crate::http::{GcpClient, api_url, encoded_segment, path_segment};
use crate::lro::{self, Operation};
use crate::wire::{WirePolicy, int64, opt_int64, policy_to_wire, timestamp_from_wire, unsupported};

/// ID of the KEEP rule zcd writes.
const KEEP_POLICY: &str = "zcd-keep-recent";
/// ID of the DELETE rule zcd writes.
const DELETE_POLICY: &str = "zcd-delete-older";

/// Artifact Registry API v1 adapter.
pub struct ArRest {
    client: Arc<GcpClient>,
}

impl ArRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().artifact_registry, "v1/")
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&self.root()?, relative)
    }

    fn package_path(&self, name: &RepositoryName, package: &str) -> Result<String, PortError> {
        Ok(format!(
            "{}/packages/{}",
            repository_path(name)?,
            encoded_segment("package name", package, b"")?
        ))
    }

    async fn delete_and_wait(&self, url: Url) -> Result<(), PortError> {
        let operation: Operation = self.client.delete(url).await?;
        lro::wait(&self.client, &self.root()?, operation).await?;
        Ok(())
    }
}

#[async_trait]
impl ArApi for ArRest {
    async fn get_repository(&self, name: &RepositoryName) -> Result<Option<Repository>, PortError> {
        let raw: Option<Value> = self
            .client
            .get_optional(self.url(&repository_path(name)?)?)
            .await?;
        raw.map(|raw| repository_from_wire(name, raw)).transpose()
    }

    async fn create_repository(
        &self,
        name: &RepositoryName,
        cleanup: &CleanupPolicy,
    ) -> Result<Repository, PortError> {
        let mut url = self.url(&format!(
            "projects/{}/locations/{}/repositories",
            name.project,
            path_segment("location", &name.location)?
        ))?;
        url.query_pairs_mut().append_pair(
            "repositoryId",
            path_segment("repository", &name.repository)?,
        );
        let body = json!({
            "format": "DOCKER",
            "cleanupPolicies": cleanup_to_wire(cleanup)?,
            "cleanupPolicyDryRun": cleanup.dry_run,
        });
        let operation: Operation = self.client.post(url, &body).await?;
        let response = lro::wait(&self.client, &self.root()?, operation).await?;
        repository_from_wire(name, response)
    }

    async fn set_cleanup_policy(
        &self,
        name: &RepositoryName,
        cleanup: &CleanupPolicy,
    ) -> Result<Repository, PortError> {
        let mut url = self.url(&repository_path(name)?)?;
        url.query_pairs_mut()
            .append_pair("updateMask", "cleanupPolicies,cleanupPolicyDryRun");
        let body = json!({
            "cleanupPolicies": cleanup_to_wire(cleanup)?,
            "cleanupPolicyDryRun": cleanup.dry_run,
        });
        let raw: Value = self.client.patch(url, &body).await?;
        repository_from_wire(name, raw)
    }

    async fn list_images(&self, name: &RepositoryName) -> Result<Vec<DockerImage>, PortError> {
        let url = self.url(&format!("{}/dockerImages", repository_path(name)?))?;
        let mut images = Vec::new();
        self.client
            .get_all_pages(url, |page: ImagesPage| {
                for wire in page.docker_images {
                    images.push(image_from_wire(wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(images)
    }

    async fn tag_digest(
        &self,
        name: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<Option<String>, PortError> {
        let url = self.url(&format!(
            "{}/tags/{}",
            self.package_path(name, package)?,
            encoded_segment("tag", tag, b"")?
        ))?;
        let wire: Option<WireTag> = self.client.get_optional(url).await?;
        wire.map(|wire| {
            wire.version
                .rsplit_once("/versions/")
                .map(|(_, digest)| digest.to_owned())
                .filter(|digest| digest.starts_with("sha256:"))
                .ok_or_else(|| PortError::Unsupported {
                    message: format!("tag {tag} points at `{}`", wire.version),
                })
        })
        .transpose()
    }

    async fn delete_image(
        &self,
        name: &RepositoryName,
        package: &str,
        digest: &str,
    ) -> Result<(), PortError> {
        let digest_ok = digest
            .strip_prefix("sha256:")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if !digest_ok {
            return Err(PortError::InvalidArgument {
                message: format!("`{digest}` is not a sha256 digest"),
            });
        }
        let mut url = self.url(&format!(
            "{}/versions/{digest}",
            self.package_path(name, package)?
        ))?;
        // Tagged versions are deleted too: pruning works on digests, not on tags.
        url.query_pairs_mut().append_pair("force", "true");
        self.delete_and_wait(url).await
    }

    async fn delete_package(&self, name: &RepositoryName, package: &str) -> Result<(), PortError> {
        let url = self.url(&self.package_path(name, package)?)?;
        self.delete_and_wait(url).await
    }

    async fn list_repositories(
        &self,
        project: &ProjectId,
        location: &str,
    ) -> Result<Vec<Repository>, PortError> {
        let mut url = self.url(&format!(
            "projects/{project}/locations/{}/repositories",
            path_segment("location", location)?
        ))?;
        url.query_pairs_mut().append_pair("pageSize", "1000");
        let mut repositories = Vec::new();
        self.client
            .get_all_pages(url, |page: RepositoriesPage| {
                for wire in page.repositories {
                    repositories.push(listed_repository(project, location, wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(repositories)
    }

    async fn get_repository_policy(&self, name: &RepositoryName) -> Result<IamPolicy, PortError> {
        let mut url = self.url(&format!("{}:getIamPolicy", repository_path(name)?))?;
        url.query_pairs_mut().append_pair(
            "options.requestedPolicyVersion",
            &IAM_POLICY_VERSION.to_string(),
        );
        let wire: WirePolicy = self.client.get(url).await?;
        Ok(wire.into())
    }

    async fn set_repository_policy(
        &self,
        name: &RepositoryName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        let url = self.url(&format!("{}:setIamPolicy", repository_path(name)?))?;
        let body = json!({ "policy": policy_to_wire(policy) });
        let wire: WirePolicy = self.client.post(url, &body).await?;
        Ok(wire.into())
    }
}

/// A repository from a listing: every format counts towards the size audit, and rules that are
/// not zcd's are reported as `cleanup: None` instead of failing the whole listing.
fn listed_repository(
    project: &ProjectId,
    location: &str,
    wire: WireRepository,
) -> Result<Repository, PortError> {
    let prefix = format!("projects/{project}/locations/{location}/repositories/");
    let repository = wire
        .name
        .strip_prefix(&prefix)
        .filter(|id| !id.is_empty() && !id.contains('/'))
        .ok_or_else(|| unsupported(format!("`{}` is not a repository of {prefix}", wire.name)))?
        .to_owned();
    let size_bytes = u64::try_from(wire.size_bytes.unwrap_or(0))
        .map_err(|_| unsupported(format!("repository {} has a negative size", wire.name)))?;
    Ok(Repository {
        name: RepositoryName {
            project: project.clone(),
            location: location.to_owned(),
            repository,
        },
        size_bytes,
        cleanup: cleanup_from_wire(&wire).ok().flatten(),
    })
}

fn repository_path(name: &RepositoryName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/locations/{}/repositories/{}",
        name.project,
        path_segment("location", &name.location)?,
        path_segment("repository", &name.repository)?
    ))
}

// ---------------------------------------------------------------------------------------------
// Wire ↔ domain
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRepository {
    name: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default, deserialize_with = "opt_int64")]
    size_bytes: Option<i64>,
    #[serde(default)]
    cleanup_policies: BTreeMap<String, WireCleanupRule>,
    #[serde(default)]
    cleanup_policy_dry_run: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCleanupRule {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    condition: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    most_recent_versions: Option<WireMostRecent>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMostRecent {
    #[serde(default)]
    keep_count: Option<u32>,
    #[serde(default)]
    package_name_prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RepositoriesPage {
    #[serde(default)]
    repositories: Vec<WireRepository>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImagesPage {
    #[serde(default)]
    docker_images: Vec<WireImage>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireImage {
    /// `<host>/<project>/<repository>/<package>@sha256:...`.
    uri: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "int64")]
    image_size_bytes: i64,
    upload_time: String,
}

#[derive(Deserialize)]
struct WireTag {
    /// `projects/.../packages/<p>/versions/sha256:...`.
    #[serde(default)]
    version: String,
}

fn cleanup_to_wire(cleanup: &CleanupPolicy) -> Result<Value, PortError> {
    if cleanup.keep_count == 0 {
        return Err(PortError::InvalidArgument {
            message: "a cleanup policy must keep at least one version".into(),
        });
    }
    Ok(json!({
        KEEP_POLICY: {
            "id": KEEP_POLICY,
            "action": "KEEP",
            "mostRecentVersions": { "keepCount": cleanup.keep_count },
        },
        DELETE_POLICY: {
            "id": DELETE_POLICY,
            "action": "DELETE",
            "condition": { "tagState": "ANY" },
        },
    }))
}

fn repository_from_wire(name: &RepositoryName, raw: Value) -> Result<Repository, PortError> {
    let wire: WireRepository = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a repository: {err}")))?;
    if wire.name != repository_path(name)? {
        return Err(unsupported(format!(
            "repository {} answered as `{}`",
            name.repository, wire.name
        )));
    }
    if wire
        .format
        .as_deref()
        .is_some_and(|format| format != "DOCKER")
    {
        return Err(unsupported(format!(
            "repository {} has format {:?}, not DOCKER",
            name.repository, wire.format
        )));
    }
    let size_bytes = u64::try_from(wire.size_bytes.unwrap_or(0))
        .map_err(|_| unsupported(format!("repository {} has a negative size", wire.name)))?;
    Ok(Repository {
        name: name.clone(),
        size_bytes,
        cleanup: cleanup_from_wire(&wire)?,
    })
}

/// No rules → `None`; exactly zcd's two rules (any IDs) → the policy; anything else fails
/// closed: replacing it would drop someone else's rules.
fn cleanup_from_wire(wire: &WireRepository) -> Result<Option<CleanupPolicy>, PortError> {
    if wire.cleanup_policies.is_empty() {
        return Ok(None);
    }
    let mut keep_count = None;
    let mut delete_any = false;
    let mut foreign = false;
    for rule in wire.cleanup_policies.values() {
        match (
            rule.action.as_deref(),
            &rule.most_recent_versions,
            &rule.condition,
        ) {
            // An empty `condition` echoed back on the KEEP rule means the same as none.
            (Some("KEEP"), Some(recent), condition)
                if recent.package_name_prefixes.is_empty()
                    && condition.as_ref().is_none_or(BTreeMap::is_empty) =>
            {
                foreign |= keep_count.is_some();
                keep_count = recent.keep_count;
            }
            (Some("DELETE"), None, Some(condition))
                if condition.len() == 1
                    && condition.get("tagState").and_then(Value::as_str) == Some("ANY") =>
            {
                foreign |= delete_any;
                delete_any = true;
            }
            _ => foreign = true,
        }
    }
    match (keep_count, delete_any, foreign) {
        (Some(keep_count), true, false) => Ok(Some(CleanupPolicy {
            keep_count,
            dry_run: wire.cleanup_policy_dry_run,
        })),
        _ => Err(unsupported(format!(
            "repository {} has cleanup rules zcd did not write",
            wire.name
        ))),
    }
}

fn image_from_wire(wire: WireImage) -> Result<DockerImage, PortError> {
    let malformed = || unsupported(format!("`{}` is not a Docker image URI", wire.uri));
    let (path, digest) = wire.uri.rsplit_once('@').ok_or_else(malformed)?;
    // host / project / repository / package (the package itself may contain `/`).
    let package = path
        .splitn(4, '/')
        .nth(3)
        .filter(|p| !p.is_empty())
        .ok_or_else(malformed)?;
    if !digest.starts_with("sha256:") {
        return Err(malformed());
    }
    let size_bytes = u64::try_from(wire.image_size_bytes)
        .map_err(|_| unsupported(format!("image {} has a negative size", wire.uri)))?;
    Ok(DockerImage {
        package: package.to_owned(),
        digest: digest.to_owned(),
        tags: wire.tags,
        size_bytes,
        uploaded_at: timestamp_from_wire(&wire.upload_time)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire_repo(policies: Value) -> WireRepository {
        serde_json::from_value(json!({
            "name": "projects/p/locations/l/repositories/r",
            "cleanupPolicies": policies,
            "cleanupPolicyDryRun": true
        }))
        .expect("repository")
    }

    #[test]
    fn cleanup_policies_round_trip_and_foreign_rules_fail_closed() {
        let policy = CleanupPolicy {
            keep_count: 2,
            dry_run: true,
        };
        let wire = wire_repo(cleanup_to_wire(&policy).expect("wire"));
        assert_eq!(cleanup_from_wire(&wire), Ok(Some(policy)));
        assert_eq!(cleanup_from_wire(&wire_repo(json!({}))), Ok(None));
        let mut echoed = cleanup_to_wire(&policy).expect("wire");
        echoed["zcd-keep-recent"]["condition"] = json!({});
        assert_eq!(cleanup_from_wire(&wire_repo(echoed)), Ok(Some(policy)));
        let foreign = wire_repo(json!({
            "old": {"id": "old", "action": "DELETE",
                    "condition": {"tagState": "TAGGED", "olderThan": "2592000s"}}
        }));
        assert!(cleanup_from_wire(&foreign).is_err());
        assert!(
            cleanup_to_wire(&CleanupPolicy {
                keep_count: 0,
                dry_run: false
            })
            .is_err()
        );
    }
}
