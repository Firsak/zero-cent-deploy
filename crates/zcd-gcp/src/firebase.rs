//! [`FirebaseApi`] over the Firebase Management API `v1beta1` (REST).
//!
//! * `GET projects/{p}`: the Firebase view of a project (number, default Hosting site); 404 when
//!   Firebase was never added;
//! * `POST projects/{p}:addFirebase` with an empty body: a long-running operation
//!   (`operations/...`) whose response is the `FirebaseProject`. It works without the console
//!   and without accepting terms. A project that already has Firebase answers 409
//!   ALREADY_EXISTS → `AlreadyExists`.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{FirebaseApi, FirebaseProject, PortError, ProjectId, ProjectNumber, SiteId};

use crate::http::{GcpClient, api_url};
use crate::lro::{self, Operation};
use crate::wire::{int64, unsupported};

/// Firebase Management API v1beta1 adapter.
pub struct FirebaseRest {
    client: Arc<GcpClient>,
}

impl FirebaseRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().firebase, "v1beta1/")
    }
}

#[async_trait]
impl FirebaseApi for FirebaseRest {
    async fn get_firebase_project(
        &self,
        project: &ProjectId,
    ) -> Result<Option<FirebaseProject>, PortError> {
        let url = api_url(&self.root()?, &format!("projects/{project}"))?;
        let raw: Option<Value> = self.client.get_optional(url).await?;
        raw.map(|raw| parse_project(project, raw)).transpose()
    }

    async fn add_firebase(&self, project: &ProjectId) -> Result<FirebaseProject, PortError> {
        let url = api_url(&self.root()?, &format!("projects/{project}:addFirebase"))?;
        let operation: Operation = self.client.post(url, &json!({})).await?;
        let response = lro::wait(&self.client, &self.root()?, operation).await?;
        if response.is_null() {
            // Done without a response body: read the result instead of guessing it.
            return self.get_firebase_project(project).await?.ok_or_else(|| {
                PortError::Unsupported {
                    message: format!(
                        "addFirebase for {project} finished but the project is missing"
                    ),
                }
            });
        }
        parse_project(project, response)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireProject {
    project_id: String,
    #[serde(deserialize_with = "int64")]
    project_number: i64,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    resources: WireResources,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireResources {
    #[serde(default)]
    hosting_site: Option<String>,
}

fn parse_project(project: &ProjectId, raw: Value) -> Result<FirebaseProject, PortError> {
    let wire: WireProject = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a Firebase project: {err}")))?;
    if wire.project_id != project.as_str() {
        return Err(unsupported(format!(
            "Firebase project {project} answered as `{}`",
            wire.project_id
        )));
    }
    let number = u64::try_from(wire.project_number)
        .map(ProjectNumber)
        .map_err(|_| unsupported(format!("project {project} has a negative number")))?;
    Ok(FirebaseProject {
        project: project.clone(),
        number,
        display_name: wire.display_name,
        default_site: wire
            .resources
            .hosting_site
            .filter(|site| !site.is_empty())
            .map(SiteId),
    })
}
