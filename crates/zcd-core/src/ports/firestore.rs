//! Firestore: the databases of a project (Firestore Admin API v1) and the security rules released
//! for them (Firebase Rules API v1). `zcd firestore init` creates the `(default)` database and
//! releases deny-all rules, `zcd down --delete-data` deletes it, `zcd ls`, the dashboard and
//! `zcd audit` read both.

use async_trait::async_trait;

use super::{PortError, ProjectId};

/// A Firestore database of a project (`projects/{project}/databases/{id}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirestoreDatabase {
    pub project: ProjectId,
    /// Database ID; the default database is `(default)`.
    pub id: String,
    /// `locationId`, e.g. `eur3` or `europe-west1`. It cannot change after creation.
    pub location: String,
    /// The API's `type`: `FIRESTORE_NATIVE` or `DATASTORE_MODE`, kept verbatim.
    pub database_type: String,
    /// `deleteProtectionState` is `DELETE_PROTECTION_ENABLED`: the database cannot be deleted
    /// until it is turned off.
    pub delete_protection: bool,
}

/// A database to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDatabase {
    /// `locationId`: a region such as `europe-west1`, or a multi-region such as `eur3`.
    pub location: String,
    /// `FIRESTORE_NATIVE` or `DATASTORE_MODE`.
    pub database_type: String,
    /// Created with `DELETE_PROTECTION_ENABLED`.
    pub delete_protection: bool,
}

/// One file of a ruleset (`source.files[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesFile {
    /// File name, e.g. `firestore.rules`.
    pub name: String,
    pub content: String,
}

/// A ruleset (`projects/{project}/rulesets/{id}`): immutable once created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruleset {
    /// Full resource name, `projects/{project}/rulesets/{id}`.
    pub name: String,
    pub files: Vec<RulesFile>,
}

/// A release (`projects/{project}/releases/{id}`): which ruleset a service enforces. The rules of
/// a Firestore database are the release `cloud.firestore` for `(default)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesRelease {
    /// Release ID, e.g. `cloud.firestore`.
    pub id: String,
    /// Full name of the ruleset it points at.
    pub ruleset: String,
}

/// Firestore Admin API v1 (`projects.databases`) and Firebase Rules API v1 (`projects.rulesets`,
/// `projects.releases`). Mutating methods return once their operation is done.
#[async_trait]
pub trait FirestoreApi: Send + Sync {
    /// Every database of the project. A project without the Firestore API has none.
    async fn list_databases(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<FirestoreDatabase>, PortError>;

    /// One database, `None` when it does not exist.
    async fn get_database(
        &self,
        project: &ProjectId,
        database: &str,
    ) -> Result<Option<FirestoreDatabase>, PortError>;

    /// Creates a database and waits for it; [`PortError::AlreadyExists`] when the ID is taken.
    async fn create_database(
        &self,
        project: &ProjectId,
        database: &str,
        spec: &NewDatabase,
    ) -> Result<FirestoreDatabase, PortError>;

    /// Turns delete protection on or off (`updateMask=deleteProtectionState`).
    async fn set_delete_protection(
        &self,
        project: &ProjectId,
        database: &str,
        enabled: bool,
    ) -> Result<FirestoreDatabase, PortError>;

    /// Deletes a database with all its data; refused while delete protection is on.
    async fn delete_database(&self, project: &ProjectId, database: &str) -> Result<(), PortError>;

    /// A release, `None` when nothing is released under that ID.
    async fn get_release(
        &self,
        project: &ProjectId,
        release: &str,
    ) -> Result<Option<RulesRelease>, PortError>;

    /// A ruleset by its full name, `None` when it does not exist.
    async fn get_ruleset(
        &self,
        project: &ProjectId,
        ruleset: &str,
    ) -> Result<Option<Ruleset>, PortError>;

    /// Creates a ruleset from `files`; Google checks that it compiles.
    async fn create_ruleset(
        &self,
        project: &ProjectId,
        files: &[RulesFile],
    ) -> Result<Ruleset, PortError>;

    /// Creates the release `release` pointing at `ruleset`.
    async fn create_release(
        &self,
        project: &ProjectId,
        release: &str,
        ruleset: &str,
    ) -> Result<RulesRelease, PortError>;

    /// Points the existing release `release` at `ruleset`.
    async fn update_release(
        &self,
        project: &ProjectId,
        release: &str,
        ruleset: &str,
    ) -> Result<RulesRelease, PortError>;
}
