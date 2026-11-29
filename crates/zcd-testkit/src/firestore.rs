//! In-memory [`FirestoreApi`]: databases per project, rulesets and releases. Like Google, it
//! refuses to delete a database with delete protection on and to create one whose ID is taken.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{
    FirestoreApi, FirestoreDatabase, NewDatabase, PortError, ProjectId, RulesFile, RulesRelease,
    Ruleset,
};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeFirestore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirestoreCall {
    ListDatabases(ProjectId),
    GetDatabase {
        project: ProjectId,
        database: String,
    },
    CreateDatabase {
        project: ProjectId,
        database: String,
        spec: NewDatabase,
    },
    SetDeleteProtection {
        project: ProjectId,
        database: String,
        enabled: bool,
    },
    DeleteDatabase {
        project: ProjectId,
        database: String,
    },
    GetRelease {
        project: ProjectId,
        release: String,
    },
    GetRuleset {
        project: ProjectId,
        ruleset: String,
    },
    CreateRuleset {
        project: ProjectId,
        files: Vec<RulesFile>,
    },
    CreateRelease {
        project: ProjectId,
        release: String,
        ruleset: String,
    },
    UpdateRelease {
        project: ProjectId,
        release: String,
        ruleset: String,
    },
}

impl FirestoreCall {
    /// `true` for a call that changes something.
    pub fn is_mutation(&self) -> bool {
        !matches!(
            self,
            Self::ListDatabases(_)
                | Self::GetDatabase { .. }
                | Self::GetRelease { .. }
                | Self::GetRuleset { .. }
        )
    }
}

#[derive(Default)]
struct State {
    databases: Vec<FirestoreDatabase>,
    /// Full ruleset name → files.
    rulesets: BTreeMap<String, Vec<RulesFile>>,
    /// (project, release ID) → full ruleset name.
    releases: BTreeMap<(ProjectId, String), String>,
    counter: u64,
}

/// In-memory Firestore databases and Firebase rules.
#[derive(Default)]
pub struct FakeFirestore {
    state: Mutex<State>,
    recorder: Recorder<FirestoreCall>,
}

recording_api!(FakeFirestore, FirestoreCall);

fn missing(project: &ProjectId, database: &str) -> PortError {
    PortError::NotFound {
        resource: format!("projects/{project}/databases/{database}"),
    }
}

impl FakeFirestore {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a database (builder style).
    pub fn with_database(self, database: FirestoreDatabase) -> Self {
        lock(&self.state).databases.push(database);
        self
    }

    /// Seeds a database into an existing fake.
    pub fn insert_database(&self, database: FirestoreDatabase) {
        lock(&self.state).databases.push(database);
    }

    /// Seeds a ruleset with `files` and releases it as `release` in `project`; returns the
    /// ruleset's full name.
    pub fn seed_release(
        &self,
        project: &ProjectId,
        release: &str,
        files: Vec<RulesFile>,
    ) -> String {
        let mut state = lock(&self.state);
        state.counter += 1;
        let name = format!("projects/{project}/rulesets/seeded-{}", state.counter);
        state.rulesets.insert(name.clone(), files);
        state
            .releases
            .insert((project.clone(), release.to_owned()), name.clone());
        name
    }

    /// One database as it is now.
    pub fn database(&self, project: &ProjectId, database: &str) -> Option<FirestoreDatabase> {
        lock(&self.state)
            .databases
            .iter()
            .find(|found| &found.project == project && found.id == database)
            .cloned()
    }

    /// The files of the ruleset `release` points at in `project`.
    pub fn released_files(&self, project: &ProjectId, release: &str) -> Option<Vec<RulesFile>> {
        let state = lock(&self.state);
        let ruleset = state.releases.get(&(project.clone(), release.to_owned()))?;
        state.rulesets.get(ruleset).cloned()
    }

    /// The calls that changed something, oldest first.
    pub fn mutations(&self) -> Vec<FirestoreCall> {
        self.calls()
            .into_iter()
            .filter(FirestoreCall::is_mutation)
            .collect()
    }
}

#[async_trait]
impl FirestoreApi for FakeFirestore {
    async fn list_databases(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<FirestoreDatabase>, PortError> {
        self.recorder
            .enter(FirestoreCall::ListDatabases(project.clone()))?;
        Ok(lock(&self.state)
            .databases
            .iter()
            .filter(|database| &database.project == project)
            .cloned()
            .collect())
    }

    async fn get_database(
        &self,
        project: &ProjectId,
        database: &str,
    ) -> Result<Option<FirestoreDatabase>, PortError> {
        self.recorder.enter(FirestoreCall::GetDatabase {
            project: project.clone(),
            database: database.to_owned(),
        })?;
        Ok(self.database(project, database))
    }

    async fn create_database(
        &self,
        project: &ProjectId,
        database: &str,
        spec: &NewDatabase,
    ) -> Result<FirestoreDatabase, PortError> {
        self.recorder.enter(FirestoreCall::CreateDatabase {
            project: project.clone(),
            database: database.to_owned(),
            spec: spec.clone(),
        })?;
        let mut state = lock(&self.state);
        if state
            .databases
            .iter()
            .any(|found| &found.project == project && found.id == database)
        {
            return Err(PortError::AlreadyExists {
                resource: format!("projects/{project}/databases/{database}"),
            });
        }
        let created = FirestoreDatabase {
            project: project.clone(),
            id: database.to_owned(),
            location: spec.location.clone(),
            database_type: spec.database_type.clone(),
            delete_protection: spec.delete_protection,
        };
        state.databases.push(created.clone());
        Ok(created)
    }

    async fn set_delete_protection(
        &self,
        project: &ProjectId,
        database: &str,
        enabled: bool,
    ) -> Result<FirestoreDatabase, PortError> {
        self.recorder.enter(FirestoreCall::SetDeleteProtection {
            project: project.clone(),
            database: database.to_owned(),
            enabled,
        })?;
        let mut state = lock(&self.state);
        let found = state
            .databases
            .iter_mut()
            .find(|found| &found.project == project && found.id == database)
            .ok_or_else(|| missing(project, database))?;
        found.delete_protection = enabled;
        Ok(found.clone())
    }

    async fn delete_database(&self, project: &ProjectId, database: &str) -> Result<(), PortError> {
        self.recorder.enter(FirestoreCall::DeleteDatabase {
            project: project.clone(),
            database: database.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let index = state
            .databases
            .iter()
            .position(|found| &found.project == project && found.id == database)
            .ok_or_else(|| missing(project, database))?;
        if state.databases[index].delete_protection {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "database projects/{project}/databases/{database} has delete protection \
                     enabled"
                ),
            });
        }
        state.databases.remove(index);
        Ok(())
    }

    async fn get_release(
        &self,
        project: &ProjectId,
        release: &str,
    ) -> Result<Option<RulesRelease>, PortError> {
        self.recorder.enter(FirestoreCall::GetRelease {
            project: project.clone(),
            release: release.to_owned(),
        })?;
        Ok(lock(&self.state)
            .releases
            .get(&(project.clone(), release.to_owned()))
            .map(|ruleset| RulesRelease {
                id: release.to_owned(),
                ruleset: ruleset.clone(),
            }))
    }

    async fn get_ruleset(
        &self,
        project: &ProjectId,
        ruleset: &str,
    ) -> Result<Option<Ruleset>, PortError> {
        self.recorder.enter(FirestoreCall::GetRuleset {
            project: project.clone(),
            ruleset: ruleset.to_owned(),
        })?;
        Ok(lock(&self.state)
            .rulesets
            .get(ruleset)
            .map(|files| Ruleset {
                name: ruleset.to_owned(),
                files: files.clone(),
            }))
    }

    async fn create_ruleset(
        &self,
        project: &ProjectId,
        files: &[RulesFile],
    ) -> Result<Ruleset, PortError> {
        self.recorder.enter(FirestoreCall::CreateRuleset {
            project: project.clone(),
            files: files.to_vec(),
        })?;
        let mut state = lock(&self.state);
        state.counter += 1;
        let name = format!("projects/{project}/rulesets/ruleset-{}", state.counter);
        state.rulesets.insert(name.clone(), files.to_vec());
        Ok(Ruleset {
            name,
            files: files.to_vec(),
        })
    }

    async fn create_release(
        &self,
        project: &ProjectId,
        release: &str,
        ruleset: &str,
    ) -> Result<RulesRelease, PortError> {
        self.recorder.enter(FirestoreCall::CreateRelease {
            project: project.clone(),
            release: release.to_owned(),
            ruleset: ruleset.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let key = (project.clone(), release.to_owned());
        if state.releases.contains_key(&key) {
            return Err(PortError::AlreadyExists {
                resource: format!("projects/{project}/releases/{release}"),
            });
        }
        state.releases.insert(key, ruleset.to_owned());
        Ok(RulesRelease {
            id: release.to_owned(),
            ruleset: ruleset.to_owned(),
        })
    }

    async fn update_release(
        &self,
        project: &ProjectId,
        release: &str,
        ruleset: &str,
    ) -> Result<RulesRelease, PortError> {
        self.recorder.enter(FirestoreCall::UpdateRelease {
            project: project.clone(),
            release: release.to_owned(),
            ruleset: ruleset.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let key = (project.clone(), release.to_owned());
        if !state.releases.contains_key(&key) {
            return Err(PortError::NotFound {
                resource: format!("projects/{project}/releases/{release}"),
            });
        }
        state.releases.insert(key, ruleset.to_owned());
        Ok(RulesRelease {
            id: release.to_owned(),
            ruleset: ruleset.to_owned(),
        })
    }
}
