//! [`ProjectsApi`] over the Cloud Resource Manager API `v3` (REST).
//!
//! * `GET projects:search?query=labels.<k>:<v>`: the shared host project is found by its
//!   `zcd-host=shared` label;
//! * `POST projects` (client-chosen `projectId`) and `PATCH projects/{id}?updateMask=labels`
//!   return long-running operations whose response is the project;
//! * `getIamPolicy` / `setIamPolicy` are both `POST`; the read asks for policy version 3 and the
//!   write sends the etag back, so a concurrent change answers 409 ABORTED → `Conflict`.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    IAM_POLICY_VERSION, IamPolicy, Labels, NewProject, PortError, Project, ProjectId,
    ProjectNumber, ProjectState, ProjectsApi,
};

use crate::http::{GcpClient, api_url};
use crate::labels;
use crate::lro::{self, Operation};
use crate::wire::{WirePolicy, policy_to_wire, unsupported};

/// Cloud Resource Manager API v3 adapter.
pub struct ProjectsRest {
    client: Arc<GcpClient>,
}

impl ProjectsRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().resource_manager, "v3/")
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&self.root()?, relative)
    }

    /// Waits for an operation whose response is a project.
    async fn finish(&self, operation: Operation) -> Result<Project, PortError> {
        let response = lro::wait(&self.client, &self.root()?, operation).await?;
        parse_project(response)
    }
}

#[async_trait]
impl ProjectsApi for ProjectsRest {
    async fn search_by_label(
        &self,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<Project>, PortError> {
        // The codec keeps the query free of spaces, quotes and operators: nothing the caller
        // passes can widen the search.
        labels::validate_key(key)?;
        if let Some(value) = value {
            labels::validate_value(value)?;
        }
        // `./`: a bare `projects:search` would parse as a URL with the scheme `projects`.
        let mut url = self.url("./projects:search")?;
        url.query_pairs_mut()
            .append_pair("query", &format!("labels.{key}:{}", value.unwrap_or("*")));
        let mut projects = Vec::new();
        self.client
            .get_all_pages(url, |page: SearchPage| {
                for raw in page.projects {
                    projects.push(parse_project(raw)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(projects)
    }

    async fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, PortError> {
        let raw: Option<Value> = self
            .client
            .get_optional(self.url(&format!("projects/{id}"))?)
            .await?;
        raw.map(parse_project).transpose()
    }

    async fn create_project(&self, spec: &NewProject) -> Result<Project, PortError> {
        labels::validate(&spec.labels)?;
        let mut body = Map::new();
        body.insert("projectId".into(), json!(spec.id));
        body.insert("displayName".into(), json!(spec.display_name));
        body.insert("labels".into(), json!(spec.labels));
        if let Some(parent) = &spec.parent {
            body.insert("parent".into(), json!(parent_name(parent)?));
        }
        let operation: Operation = self
            .client
            .post(self.url("projects")?, &Value::Object(body))
            .await?;
        self.finish(operation).await
    }

    async fn set_labels(
        &self,
        id: &ProjectId,
        labels: &Labels,
        etag: Option<&str>,
    ) -> Result<Project, PortError> {
        // Sent as is: the caller's merge result may hold labels of other tools; Google
        // validates them.
        let mut url = self.url(&format!("projects/{id}"))?;
        url.query_pairs_mut().append_pair("updateMask", "labels");
        let mut body = Map::new();
        body.insert("labels".into(), json!(labels));
        if let Some(etag) = etag {
            body.insert("etag".into(), json!(etag));
        }
        let operation: Operation = self.client.patch(url, &Value::Object(body)).await?;
        self.finish(operation).await
    }

    async fn get_iam_policy(&self, id: &ProjectId) -> Result<IamPolicy, PortError> {
        let body = json!({ "options": { "requestedPolicyVersion": IAM_POLICY_VERSION } });
        let wire: WirePolicy = self
            .client
            .post(self.url(&format!("projects/{id}:getIamPolicy"))?, &body)
            .await?;
        Ok(wire.into())
    }

    async fn set_iam_policy(
        &self,
        id: &ProjectId,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        // No updateMask: the default `bindings,etag` leaves audit configs as they are.
        let body = json!({ "policy": policy_to_wire(policy) });
        let wire: WirePolicy = self
            .client
            .post(self.url(&format!("projects/{id}:setIamPolicy"))?, &body)
            .await?;
        Ok(wire.into())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchPage {
    #[serde(default)]
    projects: Vec<Value>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireProject {
    /// `projects/<number>`.
    name: String,
    project_id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    etag: Option<String>,
}

/// Decodes a v3 `Project` (from `get`, a search page or an LRO response).
fn parse_project(raw: Value) -> Result<Project, PortError> {
    let wire: WireProject = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a project: {err}")))?;
    let id = ProjectId::parse(&wire.project_id).map_err(|err| unsupported(err.to_string()))?;
    let number = wire
        .name
        .strip_prefix("projects/")
        .and_then(|digits| digits.parse().ok())
        .map(ProjectNumber)
        .ok_or_else(|| unsupported(format!("`{}` is not a project number name", wire.name)))?;
    let state = match wire.state.as_deref() {
        Some("ACTIVE") => ProjectState::Active,
        Some("DELETE_REQUESTED") => ProjectState::DeleteRequested,
        other => {
            return Err(unsupported(format!("project {id} has state {other:?}")));
        }
    };
    Ok(Project {
        id,
        number,
        display_name: wire.display_name,
        labels: wire.labels,
        state,
        parent: wire.parent.filter(|parent| !parent.is_empty()),
        etag: wire.etag.filter(|etag| !etag.is_empty()),
    })
}

/// Accepts `organizations/<digits>` and `folders/<digits>` only.
fn parent_name(parent: &str) -> Result<&str, PortError> {
    let valid = ["organizations/", "folders/"].iter().any(|prefix| {
        parent
            .strip_prefix(prefix)
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    });
    if valid {
        Ok(parent)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{parent}` is not an organizations/<n> or folders/<n> parent"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents_are_organizations_or_folders() {
        assert_eq!(parent_name("organizations/123"), Ok("organizations/123"));
        assert_eq!(parent_name("folders/9"), Ok("folders/9"));
        for bad in ["organizations/", "projects/1", "folders/1/x", "folders/a"] {
            assert!(parent_name(bad).is_err(), "{bad}");
        }
    }
}
