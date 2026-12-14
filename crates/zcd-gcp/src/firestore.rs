//! [`FirestoreApi`] over the Firestore Admin API `v1` (`projects.databases`) and the Firebase
//! Rules API `v1` (`projects.rulesets`, `projects.releases`), both REST.
//!
//! Databases (`firestore.googleapis.com`):
//! * `GET v1/projects/{p}/databases`: every database (the response is not paginated). A project
//!   whose Firestore API is off answers 403 `SERVICE_DISABLED`: it has no database, so the list
//!   is empty;
//! * `GET v1/projects/{p}/databases/{d}`; 404 is `None`;
//! * `POST v1/projects/{p}/databases?databaseId={d}` with `locationId`, `type` and
//!   `deleteProtectionState`: a long-running operation whose response is the database. The ID is
//!   chosen by the client, so a repeat gets ALREADY_EXISTS (the HTTP client never repeats a POST
//!   on 5xx anyway);
//! * `PATCH v1/projects/{p}/databases/{d}?updateMask=deleteProtectionState`: an operation;
//! * `DELETE v1/projects/{p}/databases/{d}`: an operation. Google refuses it while delete
//!   protection is on.
//!
//! The default database's ID is `(default)`; the parentheses stay literal in the path (they are
//! allowed in a URL path segment, and Google's reference writes them so).
//!
//! Rules (`firebaserules.googleapis.com`):
//! * `POST v1/projects/{p}/rulesets` with `source.files`: Google compiles the rules and answers
//!   the ruleset (`projects/{p}/rulesets/{uuid}`), or 400 when they do not compile;
//! * `GET v1/projects/{p}/rulesets/{id}` with its source;
//! * `GET v1/projects/{p}/releases/{r}`: which ruleset a release points at (`rulesetName`);
//! * `POST v1/projects/{p}/releases` creates a release, `PATCH v1/projects/{p}/releases/{r}` with
//!   `{"release": {...}}` points an existing one at another ruleset.
//!
//! Shapes follow the REST references; none was recorded live yet (assumed).

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{
    FirestoreApi, FirestoreDatabase, NewDatabase, PortError, ProjectId, RulesFile, RulesRelease,
    Ruleset,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::lro::{self, Operation};
use crate::wire::unsupported;

/// `deleteProtectionState` of a protected database.
pub const PROTECTION_ENABLED: &str = "DELETE_PROTECTION_ENABLED";
/// `deleteProtectionState` of an unprotected database.
pub const PROTECTION_DISABLED: &str = "DELETE_PROTECTION_DISABLED";
/// ID of a project's default database.
const DEFAULT_DATABASE: &str = "(default)";

/// Firestore Admin API v1 and Firebase Rules API v1 adapter.
pub struct FirestoreRest {
    client: Arc<GcpClient>,
}

impl FirestoreRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn firestore_root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().firestore, "v1/")
    }

    fn rules_root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().firebase_rules, "v1/")
    }

    fn database_url(&self, project: &ProjectId, database: &str) -> Result<Url, PortError> {
        api_url(
            &self.firestore_root()?,
            &format!("projects/{project}/databases/{}", database_id(database)?),
        )
    }

    /// Waits for a Firestore operation and decodes the database it answers with; an operation
    /// done without a response is read back instead.
    async fn database_operation(
        &self,
        project: &ProjectId,
        database: &str,
        operation: Operation,
    ) -> Result<FirestoreDatabase, PortError> {
        let response = lro::wait(&self.client, &self.firestore_root()?, operation).await?;
        if response.is_null() {
            return self.get_database(project, database).await?.ok_or_else(|| {
                unsupported(format!(
                    "the operation on database {database} of {project} finished but the \
                         database is missing"
                ))
            });
        }
        parse_database(project, response)
    }
}

/// A database ID as one path segment: `(default)`, or 4–63 characters of `[a-z0-9-]` starting
/// with a letter (Google's rule for named databases).
pub(crate) fn database_id(database: &str) -> Result<&str, PortError> {
    let named = (4..=63).contains(&database.len())
        && database
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase())
        && database
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if database == DEFAULT_DATABASE || named {
        Ok(database)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{database}` is not a Firestore database ID"),
        })
    }
}

/// The ID of a ruleset of `project` from its full name `projects/{project}/rulesets/{id}`.
fn ruleset_id<'a>(project: &ProjectId, name: &'a str) -> Result<&'a str, PortError> {
    let prefix = format!("projects/{project}/rulesets/");
    let id = name
        .strip_prefix(&prefix)
        .ok_or_else(|| PortError::InvalidArgument {
            message: format!("`{name}` is not a ruleset of project {project}"),
        })?;
    path_segment("ruleset ID", id)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDatabase {
    name: String,
    #[serde(default)]
    location_id: String,
    #[serde(default, rename = "type")]
    database_type: String,
    #[serde(default)]
    delete_protection_state: Option<String>,
}

#[derive(Deserialize)]
struct DatabasesPage {
    #[serde(default)]
    databases: Vec<Value>,
}

fn parse_database(project: &ProjectId, raw: Value) -> Result<FirestoreDatabase, PortError> {
    let wire: WireDatabase = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a Firestore database: {err}")))?;
    // `projects/{project}/databases/{id}`; the project may come back as its number.
    let id = wire
        .name
        .rsplit_once("/databases/")
        .map(|(_, id)| id.to_owned())
        .filter(|id| !id.is_empty() && !id.contains('/'))
        .ok_or_else(|| unsupported(format!("unexpected database name `{}`", wire.name)))?;
    Ok(FirestoreDatabase {
        project: project.clone(),
        id,
        location: wire.location_id,
        database_type: wire.database_type,
        delete_protection: wire.delete_protection_state.as_deref() == Some(PROTECTION_ENABLED),
    })
}

#[derive(Deserialize)]
struct WireFile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    content: String,
}

#[derive(Deserialize, Default)]
struct WireSource {
    #[serde(default)]
    files: Vec<WireFile>,
}

#[derive(Deserialize)]
struct WireRuleset {
    name: String,
    #[serde(default)]
    source: WireSource,
}

fn parse_ruleset(raw: WireRuleset) -> Ruleset {
    Ruleset {
        name: raw.name,
        files: raw
            .source
            .files
            .into_iter()
            .map(|file| RulesFile {
                name: file.name,
                content: file.content,
            })
            .collect(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRelease {
    name: String,
    #[serde(default)]
    ruleset_name: String,
}

fn parse_release(raw: WireRelease) -> Result<RulesRelease, PortError> {
    let id = raw
        .name
        .split_once("/releases/")
        .map(|(_, id)| id.to_owned())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| unsupported(format!("unexpected release name `{}`", raw.name)))?;
    Ok(RulesRelease {
        id,
        ruleset: raw.ruleset_name,
    })
}

#[async_trait]
impl FirestoreApi for FirestoreRest {
    async fn list_databases(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<FirestoreDatabase>, PortError> {
        let url = api_url(
            &self.firestore_root()?,
            &format!("projects/{project}/databases"),
        )?;
        let page: DatabasesPage = match self.client.get(url).await {
            Ok(page) => page,
            // The Firestore API is off: no database can exist.
            Err(PortError::ServiceDisabled { .. }) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        page.databases
            .into_iter()
            .map(|raw| parse_database(project, raw))
            .collect()
    }

    async fn get_database(
        &self,
        project: &ProjectId,
        database: &str,
    ) -> Result<Option<FirestoreDatabase>, PortError> {
        let raw: Option<Value> = self
            .client
            .get_optional(self.database_url(project, database)?)
            .await?;
        raw.map(|raw| parse_database(project, raw)).transpose()
    }

    async fn create_database(
        &self,
        project: &ProjectId,
        database: &str,
        spec: &NewDatabase,
    ) -> Result<FirestoreDatabase, PortError> {
        let mut url = api_url(
            &self.firestore_root()?,
            &format!("projects/{project}/databases"),
        )?;
        url.query_pairs_mut()
            .append_pair("databaseId", database_id(database)?);
        let body = json!({
            "locationId": path_segment("location", &spec.location)?,
            "type": spec.database_type,
            "deleteProtectionState": if spec.delete_protection {
                PROTECTION_ENABLED
            } else {
                PROTECTION_DISABLED
            },
        });
        let operation: Operation = self.client.post(url, &body).await?;
        self.database_operation(project, database, operation).await
    }

    async fn set_delete_protection(
        &self,
        project: &ProjectId,
        database: &str,
        enabled: bool,
    ) -> Result<FirestoreDatabase, PortError> {
        let mut url = self.database_url(project, database)?;
        url.query_pairs_mut()
            .append_pair("updateMask", "deleteProtectionState");
        let state = if enabled {
            PROTECTION_ENABLED
        } else {
            PROTECTION_DISABLED
        };
        let operation: Operation = self
            .client
            .patch(url, &json!({ "deleteProtectionState": state }))
            .await?;
        self.database_operation(project, database, operation).await
    }

    async fn delete_database(&self, project: &ProjectId, database: &str) -> Result<(), PortError> {
        let operation: Operation = self
            .client
            .delete(self.database_url(project, database)?)
            .await?;
        lro::wait(&self.client, &self.firestore_root()?, operation)
            .await
            .map(drop)
    }

    async fn get_release(
        &self,
        project: &ProjectId,
        release: &str,
    ) -> Result<Option<RulesRelease>, PortError> {
        let url = api_url(
            &self.rules_root()?,
            &format!(
                "projects/{project}/releases/{}",
                path_segment("release ID", release)?
            ),
        )?;
        let raw: Option<WireRelease> = self.client.get_optional(url).await?;
        raw.map(parse_release).transpose()
    }

    async fn get_ruleset(
        &self,
        project: &ProjectId,
        ruleset: &str,
    ) -> Result<Option<Ruleset>, PortError> {
        let url = api_url(
            &self.rules_root()?,
            &format!(
                "projects/{project}/rulesets/{}",
                ruleset_id(project, ruleset)?
            ),
        )?;
        let raw: Option<WireRuleset> = self.client.get_optional(url).await?;
        Ok(raw.map(parse_ruleset))
    }

    async fn create_ruleset(
        &self,
        project: &ProjectId,
        files: &[RulesFile],
    ) -> Result<Ruleset, PortError> {
        let url = api_url(&self.rules_root()?, &format!("projects/{project}/rulesets"))?;
        let files: Vec<Value> = files
            .iter()
            .map(|file| json!({ "name": file.name, "content": file.content }))
            .collect();
        let raw: WireRuleset = self
            .client
            .post(url, &json!({ "source": { "files": files } }))
            .await?;
        Ok(parse_ruleset(raw))
    }

    async fn create_release(
        &self,
        project: &ProjectId,
        release: &str,
        ruleset: &str,
    ) -> Result<RulesRelease, PortError> {
        ruleset_id(project, ruleset)?;
        let url = api_url(&self.rules_root()?, &format!("projects/{project}/releases"))?;
        let name = format!(
            "projects/{project}/releases/{}",
            path_segment("release ID", release)?
        );
        let raw: WireRelease = self
            .client
            .post(url, &json!({ "name": name, "rulesetName": ruleset }))
            .await?;
        parse_release(raw)
    }

    async fn update_release(
        &self,
        project: &ProjectId,
        release: &str,
        ruleset: &str,
    ) -> Result<RulesRelease, PortError> {
        ruleset_id(project, ruleset)?;
        let name = format!(
            "projects/{project}/releases/{}",
            path_segment("release ID", release)?
        );
        let url = api_url(&self.rules_root()?, &name)?;
        let raw: WireRelease = self
            .client
            .patch(
                url,
                &json!({ "release": { "name": name, "rulesetName": ruleset } }),
            )
            .await?;
        parse_release(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> ProjectId {
        ProjectId::parse("zcd-home-4f2a1c").expect("project")
    }

    #[test]
    fn database_ids_are_the_default_or_a_named_id() {
        assert_eq!(database_id("(default)"), Ok("(default)"));
        assert_eq!(database_id("todo-db"), Ok("todo-db"));
        for bad in ["", "(other)", "../x", "a/b", "Todo", "abc", "1abc"] {
            assert!(database_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ruleset_names_must_belong_to_the_project() {
        assert_eq!(
            ruleset_id(&project(), "projects/zcd-home-4f2a1c/rulesets/abc-1"),
            Ok("abc-1")
        );
        for bad in [
            "projects/other-project/rulesets/abc",
            "projects/zcd-home-4f2a1c/rulesets/../releases/x",
            "projects/zcd-home-4f2a1c/rulesets/",
            "abc",
        ] {
            assert!(ruleset_id(&project(), bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_database_decodes_by_its_trailing_id() {
        let parsed = parse_database(
            &project(),
            json!({
                "name": "projects/123456789012/databases/(default)",
                "locationId": "europe-west1",
                "type": "FIRESTORE_NATIVE",
                "deleteProtectionState": "DELETE_PROTECTION_ENABLED",
            }),
        )
        .expect("decoded");
        assert_eq!(parsed.id, "(default)");
        assert!(parsed.delete_protection);
        let unprotected = parse_database(
            &project(),
            json!({"name": "projects/p/databases/x-db1", "locationId": "nam5"}),
        )
        .expect("decoded");
        assert!(!unprotected.delete_protection);
        assert_eq!(unprotected.database_type, "");
        assert!(parse_database(&project(), json!({"name": "projects/p"})).is_err());
    }
}
