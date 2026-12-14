//! In-memory [`CloudSqlApi`].
//!
//! Rules the fake keeps, as Cloud SQL does:
//! * creating an instance is a long-running operation: the instance is `PendingCreate` until a
//!   [`CloudSqlApi::wait_operation`] reports the operation done (it took about 9 minutes live);
//! * an instance comes with the `postgres` database and the `postgres` user, and databases and
//!   users of an instance that is not `Runnable` cannot be changed;
//! * deleting an instance fails while deletion protection is on, deletes every database with
//!   it, and its name stays taken (Cloud SQL does not reuse a deleted instance's name for up
//!   to a week);
//! * a database is dropped with a call of its own, the instance stays.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    CloudSqlApi, NewSqlInstance, PortError, ProjectId, SecretValue, SqlDatabaseVersion,
    SqlInstance, SqlInstanceName, SqlInstanceState, SqlOperation, SqlOperationOutcome,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeCloudSql`]. Passwords are not recorded; read them with
/// [`FakeCloudSql::user_password`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudSqlCall {
    GetInstance(SqlInstanceName),
    CreateInstance(NewSqlInstance),
    WaitOperation(SqlOperation),
    ListDatabaseVersions(ProjectId),
    SetDeletionProtection {
        name: SqlInstanceName,
        on: bool,
    },
    DeleteInstance(SqlInstanceName),
    CreateDatabase {
        name: SqlInstanceName,
        database: String,
    },
    DeleteDatabase {
        name: SqlInstanceName,
        database: String,
    },
    CreateUser {
        name: SqlInstanceName,
        user: String,
    },
    SetUserPassword {
        name: SqlInstanceName,
        user: String,
    },
    ExportDatabase {
        name: SqlInstanceName,
        database: String,
        gs_uri: String,
    },
}

/// What an operation does once it is done.
#[derive(Debug, Clone)]
enum OperationKind {
    Create(SqlInstanceName),
    Export {
        name: SqlInstanceName,
        database: String,
        gs_uri: String,
    },
}

#[derive(Debug, Clone)]
struct Operation {
    kind: OperationKind,
    /// `wait_operation` calls still answering `StillRunning`.
    polls_left: u32,
    /// `Some`: the operation ends failed with this message.
    failure: Option<String>,
    finished: bool,
}

struct Instance {
    instance: SqlInstance,
    databases: BTreeSet<String>,
    users: BTreeMap<String, SecretValue>,
}

struct State {
    instances: BTreeMap<SqlInstanceName, Instance>,
    /// Names of deleted instances: not reusable.
    retired: BTreeSet<SqlInstanceName>,
    operations: BTreeMap<SqlOperation, Operation>,
    versions: Vec<SqlDatabaseVersion>,
    /// `StillRunning` answers of each new operation before it is done.
    operation_polls: u32,
    /// Failure message of the next operation started.
    fail_next_operation: Option<String>,
    /// Finished exports: instance, database, object.
    exports: Vec<(SqlInstanceName, String, String)>,
    counter: u64,
}

impl Default for State {
    fn default() -> Self {
        let version = |version: &str, extended_support| SqlDatabaseVersion {
            version: version.to_owned(),
            extended_support,
        };
        Self {
            instances: BTreeMap::new(),
            retired: BTreeSet::new(),
            operations: BTreeMap::new(),
            versions: vec![
                version("POSTGRES_13", true),
                version("POSTGRES_14", false),
                version("POSTGRES_15", false),
                version("POSTGRES_16", false),
                version("POSTGRES_17", false),
            ],
            operation_polls: 0,
            fail_next_operation: None,
            exports: Vec::new(),
            counter: 0,
        }
    }
}

/// In-memory Cloud SQL Admin API of every project.
#[derive(Default)]
pub struct FakeCloudSql {
    state: Mutex<State>,
    recorder: Recorder<CloudSqlCall>,
}

recording_api!(FakeCloudSql, CloudSqlCall);

fn not_found(name: &SqlInstanceName) -> PortError {
    PortError::NotFound {
        resource: format!("projects/{}/instances/{}", name.project, name.instance),
    }
}

impl FakeCloudSql {
    /// No instances; Postgres 13 (in extended support) to 17 offered.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the offered Postgres versions (builder style).
    pub fn with_database_versions(self, versions: Vec<SqlDatabaseVersion>) -> Self {
        lock(&self.state).versions = versions;
        self
    }

    /// Every new operation answers `StillRunning` to its first `polls` waits (builder style).
    pub fn with_operation_polls(self, polls: u32) -> Self {
        lock(&self.state).operation_polls = polls;
        self
    }

    /// Seeds a `Runnable` instance with its databases (builder style).
    pub fn with_instance(self, instance: SqlInstance, databases: &[&str]) -> Self {
        lock(&self.state).instances.insert(
            instance.name.clone(),
            Instance {
                instance,
                databases: databases.iter().map(|db| (*db).to_owned()).collect(),
                users: BTreeMap::new(),
            },
        );
        self
    }

    /// The next operation started ends `Failed` with `message` (a failed create leaves the
    /// instance `Failed`).
    pub fn fail_next_operation(&self, message: &str) {
        lock(&self.state).fail_next_operation = Some(message.to_owned());
    }

    /// The stored instance (no call recorded).
    pub fn instance(&self, name: &SqlInstanceName) -> Option<SqlInstance> {
        lock(&self.state)
            .instances
            .get(name)
            .map(|stored| stored.instance.clone())
    }

    /// Databases of an instance, sorted (no call recorded).
    pub fn databases(&self, name: &SqlInstanceName) -> Vec<String> {
        lock(&self.state)
            .instances
            .get(name)
            .map(|stored| stored.databases.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The password last set for a user (no call recorded).
    pub fn user_password(&self, name: &SqlInstanceName, user: &str) -> Option<SecretValue> {
        lock(&self.state)
            .instances
            .get(name)
            .and_then(|stored| stored.users.get(user).cloned())
    }

    /// Finished exports, oldest first: instance, database, `gs://` object.
    pub fn exports(&self) -> Vec<(SqlInstanceName, String, String)> {
        lock(&self.state).exports.clone()
    }

    fn start(state: &mut State, project: &ProjectId, kind: OperationKind) -> SqlOperation {
        state.counter += 1;
        let operation = SqlOperation {
            project: project.clone(),
            operation: format!("fake-op-{}", state.counter),
        };
        let failure = state.fail_next_operation.take();
        state.operations.insert(
            operation.clone(),
            Operation {
                kind,
                polls_left: state.operation_polls,
                failure,
                finished: false,
            },
        );
        operation
    }

    /// The instance, if it can take changes to its databases and users.
    fn runnable<'a>(
        state: &'a mut State,
        name: &SqlInstanceName,
    ) -> Result<&'a mut Instance, PortError> {
        let stored = state
            .instances
            .get_mut(name)
            .ok_or_else(|| not_found(name))?;
        if stored.instance.state != SqlInstanceState::Runnable {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "instance {} is {:?}, not runnable",
                    name.instance, stored.instance.state
                ),
            });
        }
        Ok(stored)
    }
}

#[async_trait]
impl CloudSqlApi for FakeCloudSql {
    async fn get_instance(&self, name: &SqlInstanceName) -> Result<Option<SqlInstance>, PortError> {
        self.recorder
            .enter(CloudSqlCall::GetInstance(name.clone()))?;
        Ok(self.instance(name))
    }

    async fn create_instance(&self, spec: &NewSqlInstance) -> Result<SqlOperation, PortError> {
        self.recorder
            .enter(CloudSqlCall::CreateInstance(spec.clone()))?;
        let mut state = lock(&self.state);
        if state.instances.contains_key(&spec.name) || state.retired.contains(&spec.name) {
            return Err(PortError::AlreadyExists {
                resource: format!(
                    "projects/{}/instances/{}",
                    spec.name.project, spec.name.instance
                ),
            });
        }
        if !state
            .versions
            .iter()
            .any(|offered| offered.version == spec.version)
        {
            return Err(PortError::InvalidArgument {
                message: format!("database version {} is not offered", spec.version),
            });
        }
        let name = &spec.name;
        let instance = SqlInstance {
            name: name.clone(),
            state: SqlInstanceState::PendingCreate,
            connection_name: format!("{}:{}:{}", name.project, spec.region, name.instance),
            database_version: spec.version.clone(),
            tier: spec.tier.clone(),
            disk_kind: spec.disk_kind,
            disk_gb: spec.disk_gb,
            disk_used_bytes: None,
            service_account_email: format!(
                "fake-{}@gcp-sa-cloud-sql.iam.gserviceaccount.com",
                name.instance
            ),
            deletion_protection: spec.deletion_protection,
            backups: spec.backups,
            storage_auto_resize: spec.storage_auto_resize,
        };
        state.instances.insert(
            name.clone(),
            Instance {
                instance,
                databases: BTreeSet::from(["postgres".to_owned()]),
                users: BTreeMap::from([("postgres".to_owned(), SecretValue::new(Vec::new()))]),
            },
        );
        Ok(Self::start(
            &mut state,
            &name.project,
            OperationKind::Create(name.clone()),
        ))
    }

    async fn wait_operation(
        &self,
        operation: &SqlOperation,
    ) -> Result<SqlOperationOutcome, PortError> {
        self.recorder
            .enter(CloudSqlCall::WaitOperation(operation.clone()))?;
        let mut state = lock(&self.state);
        let stored = state
            .operations
            .get_mut(operation)
            .ok_or_else(|| PortError::NotFound {
                resource: format!(
                    "projects/{}/operations/{}",
                    operation.project, operation.operation
                ),
            })?;
        if stored.polls_left > 0 {
            stored.polls_left -= 1;
            return Ok(SqlOperationOutcome::StillRunning);
        }
        let outcome = match &stored.failure {
            Some(message) => SqlOperationOutcome::Failed {
                message: message.clone(),
            },
            None => SqlOperationOutcome::Done,
        };
        if stored.finished {
            return Ok(outcome);
        }
        stored.finished = true;
        let (kind, failed) = (stored.kind.clone(), stored.failure.is_some());
        match kind {
            OperationKind::Create(name) => {
                if let Some(created) = state.instances.get_mut(&name) {
                    created.instance.state = if failed {
                        SqlInstanceState::Failed
                    } else {
                        SqlInstanceState::Runnable
                    };
                }
            }
            OperationKind::Export {
                name,
                database,
                gs_uri,
            } => {
                if !failed {
                    state.exports.push((name, database, gs_uri));
                }
            }
        }
        Ok(outcome)
    }

    async fn list_database_versions(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<SqlDatabaseVersion>, PortError> {
        self.recorder
            .enter(CloudSqlCall::ListDatabaseVersions(project.clone()))?;
        Ok(lock(&self.state).versions.clone())
    }

    async fn set_deletion_protection(
        &self,
        name: &SqlInstanceName,
        on: bool,
    ) -> Result<SqlInstance, PortError> {
        self.recorder.enter(CloudSqlCall::SetDeletionProtection {
            name: name.clone(),
            on,
        })?;
        let mut state = lock(&self.state);
        let stored = state
            .instances
            .get_mut(name)
            .ok_or_else(|| not_found(name))?;
        stored.instance.deletion_protection = on;
        Ok(stored.instance.clone())
    }

    async fn delete_instance(&self, name: &SqlInstanceName) -> Result<(), PortError> {
        self.recorder
            .enter(CloudSqlCall::DeleteInstance(name.clone()))?;
        let mut state = lock(&self.state);
        let stored = state.instances.get(name).ok_or_else(|| not_found(name))?;
        if stored.instance.deletion_protection {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "instance {} has deletion protection on; turn it off first",
                    name.instance
                ),
            });
        }
        state.instances.remove(name);
        state.retired.insert(name.clone());
        Ok(())
    }

    async fn create_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(CloudSqlCall::CreateDatabase {
            name: name.clone(),
            database: database.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let stored = Self::runnable(&mut state, name)?;
        if !stored.databases.insert(database.to_owned()) {
            return Err(PortError::AlreadyExists {
                resource: format!("{}/databases/{database}", name.instance),
            });
        }
        Ok(())
    }

    async fn delete_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(CloudSqlCall::DeleteDatabase {
            name: name.clone(),
            database: database.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let stored = Self::runnable(&mut state, name)?;
        if !stored.databases.remove(database) {
            return Err(PortError::NotFound {
                resource: format!("{}/databases/{database}", name.instance),
            });
        }
        Ok(())
    }

    async fn create_user(
        &self,
        name: &SqlInstanceName,
        user: &str,
        password: &SecretValue,
    ) -> Result<(), PortError> {
        self.recorder.enter(CloudSqlCall::CreateUser {
            name: name.clone(),
            user: user.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let stored = Self::runnable(&mut state, name)?;
        if stored.users.contains_key(user) {
            return Err(PortError::AlreadyExists {
                resource: format!("{}/users/{user}", name.instance),
            });
        }
        stored.users.insert(user.to_owned(), password.clone());
        Ok(())
    }

    async fn set_user_password(
        &self,
        name: &SqlInstanceName,
        user: &str,
        password: &SecretValue,
    ) -> Result<(), PortError> {
        self.recorder.enter(CloudSqlCall::SetUserPassword {
            name: name.clone(),
            user: user.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let stored = Self::runnable(&mut state, name)?;
        let slot = stored
            .users
            .get_mut(user)
            .ok_or_else(|| PortError::NotFound {
                resource: format!("{}/users/{user}", name.instance),
            })?;
        *slot = password.clone();
        Ok(())
    }

    async fn export_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
        gs_uri: &str,
    ) -> Result<SqlOperation, PortError> {
        self.recorder.enter(CloudSqlCall::ExportDatabase {
            name: name.clone(),
            database: database.to_owned(),
            gs_uri: gs_uri.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let stored = Self::runnable(&mut state, name)?;
        if !stored.databases.contains(database) {
            return Err(PortError::NotFound {
                resource: format!("{}/databases/{database}", name.instance),
            });
        }
        if !gs_uri.starts_with("gs://") {
            return Err(PortError::InvalidArgument {
                message: format!("export destination {gs_uri} is not a gs:// URI"),
            });
        }
        Ok(Self::start(
            &mut state,
            &name.project,
            OperationKind::Export {
                name: name.clone(),
                database: database.to_owned(),
                gs_uri: gs_uri.to_owned(),
            },
        ))
    }
}
