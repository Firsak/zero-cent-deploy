//! In-memory [`ServiceUsageApi`], [`ProjectsApi`], [`LoggingApi`] and [`FirebaseApi`]: the
//! project plumbing of `zcd init`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::SystemTime;

use async_trait::async_trait;
use zcd_core::ports::{
    DISPATCH_LOG_PAGE_SIZE, DISPATCH_LOG_PAGES, DispatchLog, DispatchRefusal, DispatchedAfter,
    FirebaseApi, FirebaseProject, IamPolicy, Labels, LogBucket, LoggingApi, NewProject, PortError,
    Project, ProjectId, ProjectNumber, ProjectState, ProjectsApi, ServiceName, ServiceState,
    ServiceUsageApi, SiteId, check_enable_allowed,
};

use crate::iam::Policies;
use crate::record::{Recorder, lock, recording_api};

// ---------------------------------------------------------------------------------------------
// FakeServiceUsage
// ---------------------------------------------------------------------------------------------

/// A call to [`FakeServiceUsage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceUsageCall {
    ServiceState {
        project: ProjectId,
        service: String,
    },
    ListEnabled(ProjectId),
    BatchEnable {
        project: ProjectId,
        services: Vec<String>,
    },
}

/// In-memory Service Usage. Refuses [`zcd_core::ports::NEVER_ENABLE`] like the adapter does,
/// leaving every API of the request disabled.
#[derive(Default)]
pub struct FakeServiceUsage {
    enabled: Mutex<BTreeMap<ProjectId, BTreeSet<String>>>,
    recorder: Recorder<ServiceUsageCall>,
}

recording_api!(FakeServiceUsage, ServiceUsageCall);

impl FakeServiceUsage {
    /// Empty fake: no API is enabled anywhere.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds enabled APIs of a project (builder style).
    pub fn with_enabled(self, project: &ProjectId, services: &[&str]) -> Self {
        lock(&self.enabled)
            .entry(project.clone())
            .or_default()
            .extend(services.iter().map(|s| (*s).to_owned()));
        self
    }

    /// APIs currently enabled in a project.
    pub fn enabled(&self, project: &ProjectId) -> BTreeSet<String> {
        lock(&self.enabled)
            .get(project)
            .cloned()
            .unwrap_or_default()
    }
}

#[async_trait]
impl ServiceUsageApi for FakeServiceUsage {
    async fn service_state(
        &self,
        project: &ProjectId,
        service: &str,
    ) -> Result<ServiceState, PortError> {
        self.recorder.enter(ServiceUsageCall::ServiceState {
            project: project.clone(),
            service: service.to_owned(),
        })?;
        Ok(if self.enabled(project).contains(service) {
            ServiceState::Enabled
        } else {
            ServiceState::Disabled
        })
    }

    async fn list_enabled(&self, project: &ProjectId) -> Result<BTreeSet<String>, PortError> {
        self.recorder
            .enter(ServiceUsageCall::ListEnabled(project.clone()))?;
        Ok(self.enabled(project))
    }

    async fn batch_enable(
        &self,
        project: &ProjectId,
        services: &[String],
    ) -> Result<(), PortError> {
        self.recorder.enter(ServiceUsageCall::BatchEnable {
            project: project.clone(),
            services: services.to_vec(),
        })?;
        for service in services {
            check_enable_allowed(service)?;
        }
        lock(&self.enabled)
            .entry(project.clone())
            .or_default()
            .extend(services.iter().cloned());
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// FakeProjects
// ---------------------------------------------------------------------------------------------

/// A call to [`FakeProjects`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectsCall {
    SearchByLabel {
        key: String,
        value: Option<String>,
    },
    GetProject(ProjectId),
    CreateProject(NewProject),
    SetLabels {
        id: ProjectId,
        labels: Labels,
        etag: Option<String>,
    },
    GetIamPolicy(ProjectId),
    SetIamPolicy {
        id: ProjectId,
        policy: IamPolicy,
    },
}

#[derive(Default)]
struct ProjectsState {
    projects: BTreeMap<ProjectId, Project>,
    policies: Policies,
    counter: u64,
    /// Grants [`FakeProjects::grant_when`] makes at the first policy read after their flag.
    pending: Vec<PendingGrant>,
}

/// A role binding someone adds while a test runs (see [`FakeProjects::grant_when`]).
struct PendingGrant {
    when: std::sync::Arc<std::sync::atomic::AtomicBool>,
    project: ProjectId,
    role: String,
    member: zcd_core::ports::Principal,
}

impl ProjectsState {
    fn next_etag(&mut self) -> Option<String> {
        self.counter += 1;
        Some(format!("project-etag-{}", self.counter))
    }
}

/// In-memory Resource Manager. Project numbers are assigned from 100000000001 upwards; label
/// writes check the etag like the real API.
#[derive(Default)]
pub struct FakeProjects {
    state: Mutex<ProjectsState>,
    recorder: Recorder<ProjectsCall>,
}

recording_api!(FakeProjects, ProjectsCall);

fn project_missing(id: &ProjectId) -> PortError {
    PortError::NotFound {
        resource: format!("projects/{id}"),
    }
}

impl FakeProjects {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds an existing project (builder style).
    pub fn with_project(self, project: Project) -> Self {
        lock(&self.state)
            .projects
            .insert(project.id.clone(), project);
        self
    }

    /// Current state of a project.
    pub fn project(&self, id: &ProjectId) -> Option<Project> {
        lock(&self.state).projects.get(id).cloned()
    }

    /// Current project IAM policy, if one was ever read or written.
    pub fn iam_policy(&self, id: &ProjectId) -> Option<IamPolicy> {
        lock(&self.state).policies.peek(&format!("projects/{id}"))
    }

    /// A change made by someone else in the middle of a run: once `when` is set (by another
    /// fake's call, say), the next read of `project`'s policy first grants `member` the `role`.
    pub fn grant_when(
        &self,
        when: std::sync::Arc<std::sync::atomic::AtomicBool>,
        project: &ProjectId,
        role: &str,
        member: zcd_core::ports::Principal,
    ) {
        lock(&self.state).pending.push(PendingGrant {
            when,
            project: project.clone(),
            role: role.to_owned(),
            member,
        });
    }
}

#[async_trait]
impl ProjectsApi for FakeProjects {
    async fn search_by_label(
        &self,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<Project>, PortError> {
        self.recorder.enter(ProjectsCall::SearchByLabel {
            key: key.to_owned(),
            value: value.map(str::to_owned),
        })?;
        Ok(lock(&self.state)
            .projects
            .values()
            .filter(|project| match (project.labels.get(key), value) {
                (Some(found), Some(wanted)) => found == wanted,
                (Some(_), None) => true,
                (None, _) => false,
            })
            .cloned()
            .collect())
    }

    async fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, PortError> {
        self.recorder.enter(ProjectsCall::GetProject(id.clone()))?;
        Ok(self.project(id))
    }

    async fn create_project(&self, spec: &NewProject) -> Result<Project, PortError> {
        self.recorder
            .enter(ProjectsCall::CreateProject(spec.clone()))?;
        let mut state = lock(&self.state);
        if state.projects.contains_key(&spec.id) {
            return Err(PortError::AlreadyExists {
                resource: format!("projects/{}", spec.id),
            });
        }
        let etag = state.next_etag();
        let project = Project {
            id: spec.id.clone(),
            number: ProjectNumber(100_000_000_000 + state.counter),
            display_name: spec.display_name.clone(),
            labels: spec.labels.clone(),
            state: ProjectState::Active,
            parent: spec.parent.clone(),
            etag,
        };
        state.projects.insert(spec.id.clone(), project.clone());
        Ok(project)
    }

    async fn set_labels(
        &self,
        id: &ProjectId,
        labels: &Labels,
        etag: Option<&str>,
    ) -> Result<Project, PortError> {
        self.recorder.enter(ProjectsCall::SetLabels {
            id: id.clone(),
            labels: labels.clone(),
            etag: etag.map(str::to_owned),
        })?;
        let mut state = lock(&self.state);
        let fresh = state.next_etag();
        let project = state
            .projects
            .get_mut(id)
            .ok_or_else(|| project_missing(id))?;
        if etag.is_some() && etag != project.etag.as_deref() {
            return Err(PortError::Conflict {
                resource: format!("projects/{id}"),
            });
        }
        project.labels = labels.clone();
        project.etag = fresh;
        Ok(project.clone())
    }

    async fn get_iam_policy(&self, id: &ProjectId) -> Result<IamPolicy, PortError> {
        self.recorder
            .enter(ProjectsCall::GetIamPolicy(id.clone()))?;
        let mut state = lock(&self.state);
        if !state.projects.contains_key(id) {
            return Err(project_missing(id));
        }
        let resource = format!("projects/{id}");
        let (due, pending): (Vec<PendingGrant>, Vec<PendingGrant>) =
            std::mem::take(&mut state.pending)
                .into_iter()
                .partition(|grant| {
                    grant.project == *id && grant.when.load(std::sync::atomic::Ordering::SeqCst)
                });
        state.pending = pending;
        for grant in due {
            let mut policy = state.policies.get(&resource);
            policy.add_member(&grant.role, &grant.member);
            state.policies.set(&resource, &policy)?;
        }
        Ok(state.policies.get(&resource))
    }

    async fn set_iam_policy(
        &self,
        id: &ProjectId,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        self.recorder.enter(ProjectsCall::SetIamPolicy {
            id: id.clone(),
            policy: policy.clone(),
        })?;
        let mut state = lock(&self.state);
        if !state.projects.contains_key(id) {
            return Err(project_missing(id));
        }
        state.policies.set(&format!("projects/{id}"), policy)
    }
}

// ---------------------------------------------------------------------------------------------
// FakeLogging
// ---------------------------------------------------------------------------------------------

/// A call to [`FakeLogging`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoggingCall {
    DefaultBucket(ProjectId),
    SetDefaultRetention {
        project: ProjectId,
        days: u32,
    },
    DispatchRefusals {
        service: ServiceName,
        since: SystemTime,
    },
    DispatchedAfter {
        service: ServiceName,
        app: String,
        after: SystemTime,
    },
}

/// The `_Default` bucket of a project nobody changed: 30 days, unlocked.
const DEFAULT_BUCKET: LogBucket = LogBucket {
    retention_days: 30,
    locked: false,
};

/// In-memory Cloud Logging: the `_Default` retention and the `dispatch` events of Cloud Run
/// services. A read of them pages like the adapter's: [`DISPATCH_LOG_PAGE_SIZE`] refusals (one
/// accepted rebuild) per page, after [`FakeLogging::set_empty_pages`] empty pages with a
/// next-page token, at most [`DISPATCH_LOG_PAGES`] pages; a page left over makes the read
/// truncated (refusals) or unknown (accepted rebuild).
#[derive(Default)]
pub struct FakeLogging {
    buckets: Mutex<BTreeMap<ProjectId, LogBucket>>,
    refusals: Mutex<Vec<(ServiceName, DispatchRefusal)>>,
    accepted: Mutex<Vec<(ServiceName, String, SystemTime)>>,
    empty_pages: Mutex<usize>,
    recorder: Recorder<LoggingCall>,
}

recording_api!(FakeLogging, LoggingCall);

impl FakeLogging {
    /// Fake where every project has the default 30-day bucket.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds the `_Default` bucket of a project (builder style).
    pub fn with_bucket(self, project: &ProjectId, bucket: LogBucket) -> Self {
        lock(&self.buckets).insert(project.clone(), bucket);
        self
    }

    /// Logs a refusal of `service`.
    pub fn push_refusal(&self, service: &ServiceName, refusal: DispatchRefusal) {
        lock(&self.refusals).push((service.clone(), refusal));
    }

    /// Logs a rebuild of `app` that `service` dispatched (GitHub accepted it) at `at`.
    pub fn push_dispatched(&self, service: &ServiceName, app: &str, at: SystemTime) {
        lock(&self.accepted).push((service.clone(), app.to_owned(), at));
    }

    /// Every later read of the dispatch log first gets `pages` empty pages with a next-page
    /// token, as Cloud Logging sends when it stopped searching for now.
    pub fn set_empty_pages(&self, pages: usize) {
        *lock(&self.empty_pages) = pages;
    }

    /// Current `_Default` bucket of a project.
    pub fn bucket(&self, project: &ProjectId) -> LogBucket {
        lock(&self.buckets)
            .get(project)
            .copied()
            .unwrap_or(DEFAULT_BUCKET)
    }
}

#[async_trait]
impl LoggingApi for FakeLogging {
    async fn default_bucket(&self, project: &ProjectId) -> Result<LogBucket, PortError> {
        self.recorder
            .enter(LoggingCall::DefaultBucket(project.clone()))?;
        Ok(self.bucket(project))
    }

    async fn set_default_retention(
        &self,
        project: &ProjectId,
        days: u32,
    ) -> Result<LogBucket, PortError> {
        self.recorder.enter(LoggingCall::SetDefaultRetention {
            project: project.clone(),
            days,
        })?;
        let current = self.bucket(project);
        if current.locked {
            return Err(PortError::FailedPrecondition {
                message: format!("the _Default bucket of {project} is locked"),
            });
        }
        if !(1..=3650).contains(&days) {
            return Err(PortError::InvalidArgument {
                message: format!("retention {days} is outside 1–3650"),
            });
        }
        let updated = LogBucket {
            retention_days: days,
            ..current
        };
        lock(&self.buckets).insert(project.clone(), updated);
        Ok(updated)
    }

    async fn dispatch_refusals(
        &self,
        service: &ServiceName,
        since: SystemTime,
    ) -> Result<DispatchLog, PortError> {
        self.recorder.enter(LoggingCall::DispatchRefusals {
            service: service.clone(),
            since,
        })?;
        let mut refusals: Vec<DispatchRefusal> = lock(&self.refusals)
            .iter()
            .filter(|(logged, refusal)| logged == service && refusal.at >= since)
            .map(|(_, refusal)| refusal.clone())
            .collect();
        // Newest first, like `orderBy: "timestamp desc"`.
        refusals.sort_by_key(|refusal| std::cmp::Reverse(refusal.at));
        let (refusals, truncated) =
            pages(refusals, DISPATCH_LOG_PAGE_SIZE, *lock(&self.empty_pages));
        Ok(DispatchLog {
            refusals,
            truncated,
        })
    }

    async fn dispatched_after(
        &self,
        service: &ServiceName,
        app: &str,
        after: SystemTime,
    ) -> Result<DispatchedAfter, PortError> {
        self.recorder.enter(LoggingCall::DispatchedAfter {
            service: service.clone(),
            app: app.to_owned(),
            after,
        })?;
        let mut accepted: Vec<SystemTime> = lock(&self.accepted)
            .iter()
            .filter(|(logged, logged_app, at)| {
                logged == service && logged_app == app && *at > after
            })
            .map(|(_, _, at)| *at)
            .collect();
        accepted.sort_by_key(|at| std::cmp::Reverse(*at));
        let (read, left) = pages(accepted, 1, *lock(&self.empty_pages));
        Ok(match read.first() {
            Some(at) => DispatchedAfter::At(*at),
            None if left => DispatchedAfter::Unknown,
            None => DispatchedAfter::None,
        })
    }
}

/// What a read of `entries` (newest first) gets: `empty` empty pages with a next-page token,
/// then the entries `size` per page, the last page without a token (an empty one when there is
/// no entry). The read follows at most [`DISPATCH_LOG_PAGES`] pages; `true` when a page is left.
fn pages<T>(mut entries: Vec<T>, size: usize, empty: usize) -> (Vec<T>, bool) {
    let total = empty + entries.len().div_ceil(size).max(1);
    let read = total.min(DISPATCH_LOG_PAGES);
    entries.truncate(read.saturating_sub(empty) * size);
    (entries, total > DISPATCH_LOG_PAGES)
}

// ---------------------------------------------------------------------------------------------
// FakeFirebase
// ---------------------------------------------------------------------------------------------

/// A call to [`FakeFirebase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirebaseCall {
    GetFirebaseProject(ProjectId),
    AddFirebase(ProjectId),
}

#[derive(Default)]
struct FirebaseState {
    projects: BTreeMap<ProjectId, FirebaseProject>,
    numbers: BTreeMap<ProjectId, ProjectNumber>,
}

/// In-memory Firebase Management. `add_firebase` creates the default Hosting site `<project>`
/// The project number comes from [`FakeFirebase::with_number`] or is 0.
#[derive(Default)]
pub struct FakeFirebase {
    state: Mutex<FirebaseState>,
    recorder: Recorder<FirebaseCall>,
}

recording_api!(FakeFirebase, FirebaseCall);

impl FakeFirebase {
    /// Empty fake: no project has Firebase.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a project that already has Firebase (builder style).
    pub fn with_project(self, project: FirebaseProject) -> Self {
        lock(&self.state)
            .projects
            .insert(project.project.clone(), project);
        self
    }

    /// Number reported for `project` once Firebase is added (builder style).
    pub fn with_number(self, project: &ProjectId, number: ProjectNumber) -> Self {
        lock(&self.state).numbers.insert(project.clone(), number);
        self
    }
}

#[async_trait]
impl FirebaseApi for FakeFirebase {
    async fn get_firebase_project(
        &self,
        project: &ProjectId,
    ) -> Result<Option<FirebaseProject>, PortError> {
        self.recorder
            .enter(FirebaseCall::GetFirebaseProject(project.clone()))?;
        Ok(lock(&self.state).projects.get(project).cloned())
    }

    async fn add_firebase(&self, project: &ProjectId) -> Result<FirebaseProject, PortError> {
        self.recorder
            .enter(FirebaseCall::AddFirebase(project.clone()))?;
        let mut state = lock(&self.state);
        if state.projects.contains_key(project) {
            return Err(PortError::AlreadyExists {
                resource: format!("projects/{project}"),
            });
        }
        let added = FirebaseProject {
            project: project.clone(),
            number: state
                .numbers
                .get(project)
                .copied()
                .unwrap_or(ProjectNumber(0)),
            display_name: project.to_string(),
            default_site: Some(SiteId(project.to_string())),
        };
        state.projects.insert(project.clone(), added.clone());
        Ok(added)
    }
}
