//! In-memory [`NeonApi`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{NeonApi, NeonBranch, NeonPlan, NeonProject, PortError, SecretValue};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeNeon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeonCall {
    ListProjects,
    ListBranches(String),
    ConnectionUri {
        project_id: String,
        branch_id: Option<String>,
    },
    SpendingLimit(String),
}

#[derive(Default)]
struct Account {
    projects: Vec<NeonProject>,
    branches: BTreeMap<String, Vec<NeonBranch>>,
    uris: BTreeMap<(String, String), SecretValue>,
    /// Projects on a paid plan; every other known project is on the free plan.
    paid: BTreeSet<String>,
}

/// In-memory Neon account.
#[derive(Default)]
pub struct FakeNeon {
    account: Mutex<Account>,
    recorder: Recorder<NeonCall>,
}

recording_api!(FakeNeon, NeonCall);

impl FakeNeon {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a project with its branches (builder style).
    pub fn with_project(self, project: NeonProject, branches: Vec<NeonBranch>) -> Self {
        {
            let mut account = lock(&self.account);
            account.branches.insert(project.id.clone(), branches);
            account.projects.push(project);
        }
        self
    }

    /// Puts a project on a paid plan (or back on the free one).
    pub fn set_plan(&self, project_id: &str, plan: NeonPlan) {
        let mut account = lock(&self.account);
        match plan {
            NeonPlan::Paid => account.paid.insert(project_id.to_owned()),
            NeonPlan::Free => account.paid.remove(project_id),
        };
    }

    /// Sets the connection URI of a branch.
    pub fn set_connection_uri(&self, project_id: &str, branch_id: &str, uri: SecretValue) {
        lock(&self.account)
            .uris
            .insert((project_id.to_owned(), branch_id.to_owned()), uri);
    }
}

#[async_trait]
impl NeonApi for FakeNeon {
    async fn list_projects(&self) -> Result<Vec<NeonProject>, PortError> {
        self.recorder.enter(NeonCall::ListProjects)?;
        Ok(lock(&self.account).projects.clone())
    }

    async fn list_branches(&self, project_id: &str) -> Result<Vec<NeonBranch>, PortError> {
        self.recorder
            .enter(NeonCall::ListBranches(project_id.to_owned()))?;
        lock(&self.account)
            .branches
            .get(project_id)
            .cloned()
            .ok_or_else(|| PortError::NotFound {
                resource: format!("projects/{project_id}"),
            })
    }

    async fn connection_uri(
        &self,
        project_id: &str,
        branch_id: Option<&str>,
    ) -> Result<SecretValue, PortError> {
        self.recorder.enter(NeonCall::ConnectionUri {
            project_id: project_id.to_owned(),
            branch_id: branch_id.map(str::to_owned),
        })?;
        let account = lock(&self.account);
        let branch = match branch_id {
            Some(branch) => branch.to_owned(),
            None => account
                .branches
                .get(project_id)
                .and_then(|branches| branches.iter().find(|branch| branch.is_default))
                .map(|branch| branch.id.clone())
                .ok_or_else(|| PortError::NotFound {
                    resource: format!("projects/{project_id}/branches/<default>"),
                })?,
        };
        account
            .uris
            .get(&(project_id.to_owned(), branch.clone()))
            .cloned()
            .ok_or_else(|| PortError::NotFound {
                resource: format!("projects/{project_id}/branches/{branch}"),
            })
    }

    /// Neon answers 422 for the spending limit of a free-plan project; the adapter maps that
    /// to [`NeonPlan::Free`], so the fake answers `Free` for every known project not set paid.
    async fn spending_limit(&self, project_id: &str) -> Result<NeonPlan, PortError> {
        self.recorder
            .enter(NeonCall::SpendingLimit(project_id.to_owned()))?;
        let account = lock(&self.account);
        if !account
            .projects
            .iter()
            .any(|project| project.id == project_id)
        {
            return Err(PortError::NotFound {
                resource: format!("projects/{project_id}"),
            });
        }
        Ok(if account.paid.contains(project_id) {
            NeonPlan::Paid
        } else {
            NeonPlan::Free
        })
    }
}
