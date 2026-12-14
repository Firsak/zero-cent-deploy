//! Cloud SQL Admin API: the Postgres instance of an app that runs past the free tier with a
//! paid database.
//!
//! zcd creates the smallest shared-core instance: Enterprise edition, zonal, no point-in-time
//! recovery, a fixed disk without automatic growth (an automatically growing disk would raise
//! the fixed monthly cost by itself). Deleting an instance deletes its data; callers export the
//! database first and turn deletion protection off as a separate, planned step.

use async_trait::async_trait;

use super::{Labels, PortError, ProjectId, SecretValue};

/// `projects/{project}/instances/{instance}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SqlInstanceName {
    pub project: ProjectId,
    pub instance: String,
}

/// Lifecycle state of an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlInstanceState {
    Runnable,
    PendingCreate,
    Maintenance,
    Suspended,
    Failed,
    /// A state zcd does not model; callers treat it as not ready.
    Other(String),
}

/// Storage type of the data disk. It cannot change after creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDiskKind {
    Hdd,
    Ssd,
}

/// Cloud SQL edition. zcd creates only Enterprise (shared-core tiers are not offered in
/// Enterprise Plus).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlEdition {
    Enterprise,
}

/// A live instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlInstance {
    pub name: SqlInstanceName,
    pub state: SqlInstanceState,
    /// `<project>:<region>:<instance>`, the value of the Cloud Run connector.
    pub connection_name: String,
    /// e.g. `POSTGRES_17`.
    pub database_version: String,
    /// e.g. `db-f1-micro`.
    pub tier: String,
    pub disk_kind: SqlDiskKind,
    pub disk_gb: u32,
    /// Bytes used on the data disk, when the API reports it.
    pub disk_used_bytes: Option<u64>,
    /// The instance's own service account, which needs object access to the bucket of an
    /// export.
    pub service_account_email: String,
    pub deletion_protection: bool,
    /// Automated daily backups.
    pub backups: bool,
    pub storage_auto_resize: bool,
}

/// An instance to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSqlInstance {
    pub name: SqlInstanceName,
    pub region: String,
    pub tier: String,
    pub edition: SqlEdition,
    /// One zone, no standby (`ZONAL`).
    pub zonal: bool,
    pub disk_kind: SqlDiskKind,
    pub disk_gb: u32,
    pub backups: bool,
    pub deletion_protection: bool,
    /// Always sent explicitly; zcd sends `false`.
    pub storage_auto_resize: bool,
    /// Point-in-time recovery; zcd sends `false`.
    pub pitr: bool,
    /// e.g. `POSTGRES_17`, chosen from [`CloudSqlApi::list_database_versions`].
    pub version: String,
    pub labels: Labels,
}

/// A Postgres major version the API offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlDatabaseVersion {
    /// e.g. `POSTGRES_17`.
    pub version: String,
    /// The version is in extended support, which Google bills at a higher price: zcd picks
    /// the newest version that is not.
    pub extended_support: bool,
}

/// A long-running Cloud SQL operation (`projects/{project}/operations/{operation}`). zcd
/// records its name before waiting, so an interrupted apply waits for the same operation
/// instead of starting a second one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SqlOperation {
    pub project: ProjectId,
    pub operation: String,
}

/// What waiting for an operation found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlOperationOutcome {
    Done,
    Failed {
        message: String,
    },
    /// The adapter's polling deadline passed first; wait again.
    StillRunning,
}

/// Cloud SQL Admin API v1.
#[async_trait]
pub trait CloudSqlApi: Send + Sync {
    /// The instance, `None` if it does not exist.
    async fn get_instance(&self, name: &SqlInstanceName) -> Result<Option<SqlInstance>, PortError>;
    /// Starts creating an instance (about 10 minutes); wait with
    /// [`CloudSqlApi::wait_operation`].
    async fn create_instance(&self, spec: &NewSqlInstance) -> Result<SqlOperation, PortError>;
    /// Waits for an operation up to the adapter's polling deadline.
    async fn wait_operation(
        &self,
        operation: &SqlOperation,
    ) -> Result<SqlOperationOutcome, PortError>;
    /// The Postgres versions available to the project.
    async fn list_database_versions(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<SqlDatabaseVersion>, PortError>;
    /// Turns deletion protection on or off.
    async fn set_deletion_protection(
        &self,
        name: &SqlInstanceName,
        on: bool,
    ) -> Result<SqlInstance, PortError>;
    /// Deletes the instance with all its data. Fails while deletion protection is on.
    async fn delete_instance(&self, name: &SqlInstanceName) -> Result<(), PortError>;
    /// Creates a database in the instance.
    async fn create_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
    ) -> Result<(), PortError>;
    /// Drops one database of the instance (a separate call: the instance stays).
    async fn delete_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
    ) -> Result<(), PortError>;
    /// Creates a built-in Postgres user.
    async fn create_user(
        &self,
        name: &SqlInstanceName,
        user: &str,
        password: &SecretValue,
    ) -> Result<(), PortError>;
    /// Sets the password of an existing user.
    async fn set_user_password(
        &self,
        name: &SqlInstanceName,
        user: &str,
        password: &SecretValue,
    ) -> Result<(), PortError>;
    /// Starts exporting one database as a SQL dump to `gs_uri` (`gs://bucket/object`); wait
    /// with [`CloudSqlApi::wait_operation`].
    async fn export_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
        gs_uri: &str,
    ) -> Result<SqlOperation, PortError>;
}
