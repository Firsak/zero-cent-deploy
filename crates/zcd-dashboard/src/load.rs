//! The data behind each panel.
//!
//! * Every read is shared and kept ([`crate::cache`]): the project search, the inventory of
//!   every project, the audit of each project, the Cloud Monitoring values of the Overview
//!   (free tier, Hosting egress, heartbeat) and the request counts of the services. A panel
//!   answers from the kept result with its age; a result 30 s old is refreshed in the
//!   background.
//! * A read runs within [`PANEL_BUDGET`]: every call it makes ends by then. Reads that build on
//!   another one (the inventory on the project search) wait for its refresh first. Every project
//!   is read at once, each through its own [`Reads`] (its quota project); within a project the
//!   inventory and the audit run their reads at once as well.
//! * [`Reader::prefetch`] reads everything once when the dashboard starts; after that nothing
//!   is read without a request.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::future::{join, join_all};
use zcd_core::audit::{
    self, AuditInput, AuditReport, HEARTBEAT_WINDOW, HOSTING_WINDOW, Outcome, Profile,
};
use zcd_core::inventory::{self, Found, Inventory, Warning};
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ports::{MonitoringApi, PortError, ProjectId, RunMeter, ServiceName};
use zcd_core::reconcile::revive::history;

use crate::backend::{Backend, Reads};
use crate::cache::{Freshness, Mode, Served, Swr};
use crate::guard::{Guarded, Limits, PANEL_BUDGET};

/// Window of the request count on the Services screen.
pub const REQUESTS_WINDOW: Duration = Duration::from_secs(30 * 86_400);
/// Extra time a panel waits after a read's budget, so a read that ends at its deadline still
/// reaches the panel.
const PANEL_GRACE: Duration = Duration::from_millis(250);

/// Data, or why there is none.
pub type Loaded<T> = Result<T, String>;

fn shown(err: PortError) -> String {
    err.to_string()
}

/// One Cloud Monitoring value of a project.
#[derive(Debug, Clone, Copy)]
pub enum Probe {
    /// A free-tier meter this billing month.
    Usage(RunMeter),
    /// Bytes Firebase Hosting sent in the last 24 h.
    HostingBytes,
    /// Requests the kill switch served in the last 26 h (each is a budget message).
    Heartbeat,
}

/// The values of each project for a list of [`Probe`]s, in the probes' order.
pub type ProjectProbes = Vec<(ProjectId, Vec<Loaded<u64>>)>;

/// Seconds since the start of the billing month, at least the 60 s Monitoring accepts.
fn month_window(now: SystemTime) -> Duration {
    let start = history::instant(&history::interval_start(now)).0;
    let now = now.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
    });
    Duration::from_secs(u64::try_from(now - start).unwrap_or(0).max(60))
}

async fn probe(
    monitoring: &dyn MonitoringApi,
    project: &ProjectId,
    probe: Probe,
    now: SystemTime,
) -> Loaded<u64> {
    let read = match probe {
        Probe::Usage(meter) => {
            monitoring
                .run_usage(project, meter, month_window(now))
                .await
        }
        Probe::HostingBytes => monitoring.hosting_sent_bytes(project, HOSTING_WINDOW).await,
        Probe::Heartbeat => {
            monitoring
                .run_success_count(&killswitch_service(project), HEARTBEAT_WINDOW)
                .await
        }
    };
    read.map_err(shown)
}

/// The request counts of the services in the last 30 days, by (project, region, service).
pub type RequestCounts = BTreeMap<(String, String, String), Loaded<u64>>;

/// The Services panel: the inventory and the request count of every service.
#[derive(Debug, Clone)]
pub struct ServiceRequests {
    pub inventory: Arc<Inventory>,
    /// The counts, or why there are none (every service then shows the reason).
    pub requests: Loaded<Arc<RequestCounts>>,
}

/// The audit of every zcd project.
#[derive(Debug, Clone)]
pub struct Audits {
    /// The project search's failed reads (no project can be audited without it).
    pub search: Vec<Warning>,
    pub reports: Vec<(ProjectId, Loaded<Arc<AuditReport>>)>,
}

/// What a panel shows: its data (or why there is none) and how fresh it is (`None`: nothing
/// was read in time).
#[derive(Debug, Clone)]
pub struct Shown<T> {
    pub data: Loaded<T>,
    pub freshness: Option<Freshness>,
}

fn timed_out() -> String {
    format!(
        "the reads did not finish within {} s",
        PANEL_BUDGET.as_secs()
    )
}

impl<T: Clone> Shown<T> {
    fn of(served: Option<Served<Loaded<T>>>) -> Self {
        match served {
            Some(served) => Self {
                data: served.value,
                freshness: Some(served.freshness),
            },
            None => Self {
                data: Err(timed_out()),
                freshness: None,
            },
        }
    }
}

/// The freshness of a panel built from several results.
pub fn combined<'a>(parts: impl IntoIterator<Item = &'a Option<Freshness>>) -> Option<Freshness> {
    parts
        .into_iter()
        .flatten()
        .cloned()
        .reduce(|all, part| all.and(&part))
}

/// The Cloud Monitoring values of an Overview panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProbeSet {
    /// The three free-tier meters, in [`RunMeter::ALL`] order.
    FreeTier,
    /// Hosting egress of the last 24 h.
    Hosting,
    /// The kill switch's requests in the last 26 h.
    Heartbeat,
}

impl ProbeSet {
    const ALL: [Self; 3] = [Self::FreeTier, Self::Hosting, Self::Heartbeat];

    fn probes(self) -> Vec<Probe> {
        match self {
            Self::FreeTier => RunMeter::ALL.into_iter().map(Probe::Usage).collect(),
            Self::Hosting => vec![Probe::HostingBytes],
            Self::Heartbeat => vec![Probe::Heartbeat],
        }
    }
}

/// The first of `warnings`, and how many more: why a read is not complete.
fn first_warning(warnings: &[Warning]) -> Option<String> {
    let first = warnings.first()?;
    let project = first
        .project
        .as_ref()
        .map_or_else(String::new, |project| format!("{project}: "));
    let more = match warnings.len() {
        1 => String::new(),
        count => format!(" (and {} more)", count - 1),
    };
    Some(format!(
        "{project}{}: {}{more}",
        first.source, first.message
    ))
}

fn judge_projects(value: &Loaded<Arc<Found>>) -> Option<String> {
    match value {
        Err(reason) => Some(reason.clone()),
        Ok(found) => search_failure(found.warnings()),
    }
}

fn judge_inventory(value: &Loaded<Arc<Inventory>>) -> Option<String> {
    match value {
        Err(reason) => Some(reason.clone()),
        Ok(inventory) => first_warning(&inventory.warnings),
    }
}

fn judge_audit(value: &Loaded<Arc<AuditReport>>) -> Option<String> {
    let report = match value {
        Err(reason) => return Some(reason.clone()),
        Ok(report) => report,
    };
    let unknown: Vec<(&str, &str)> = report
        .results
        .iter()
        .filter_map(|result| match &result.outcome {
            Outcome::Unknown { message } => Some((result.rule.as_str(), message.as_str())),
            _ => None,
        })
        .collect();
    let (rule, message) = unknown.first()?;
    Some(format!(
        "{} rule(s) could not read their data, first {rule}: {message}",
        unknown.len()
    ))
}

/// The first failed value of `values`, named after its project or service.
fn first_failure<'a, K: std::fmt::Display + 'a>(
    values: impl IntoIterator<Item = (K, &'a Loaded<u64>)>,
) -> Option<String> {
    values.into_iter().find_map(|(name, value)| {
        value
            .as_ref()
            .err()
            .map(|reason| format!("{name}: {reason}"))
    })
}

fn judge_probes(value: &Loaded<Arc<ProjectProbes>>) -> Option<String> {
    match value {
        Err(reason) => Some(reason.clone()),
        Ok(probes) => first_failure(
            probes
                .iter()
                .flat_map(|(project, values)| values.iter().map(move |value| (project, value))),
        ),
    }
}

fn judge_requests(value: &Loaded<Arc<RequestCounts>>) -> Option<String> {
    match value {
        Err(reason) => Some(reason.clone()),
        Ok(counts) => first_failure(counts.iter().map(|((project, region, service), count)| {
            (format!("{project}: {service} ({region})"), count)
        })),
    }
}

/// The reads behind the panels, each shared and kept.
pub struct Reader {
    backend: Arc<dyn Backend>,
    projects: Arc<Swr<(), Loaded<Arc<Found>>>>,
    inventory: Arc<Swr<(), Loaded<Arc<Inventory>>>>,
    audits: Arc<Swr<ProjectId, Loaded<Arc<AuditReport>>>>,
    probes: Arc<Swr<ProbeSet, Loaded<Arc<ProjectProbes>>>>,
    requests: Arc<Swr<(), Loaded<Arc<RequestCounts>>>>,
}

impl Reader {
    pub fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            projects: Arc::new(Swr::new(judge_projects)),
            inventory: Arc::new(Swr::new(judge_inventory)),
            audits: Arc::new(Swr::new(judge_audit)),
            probes: Arc::new(Swr::new(judge_probes)),
            requests: Arc::new(Swr::new(judge_requests)),
        })
    }

    pub fn backend(&self) -> &dyn Backend {
        &*self.backend
    }

    fn limits(&self) -> Limits {
        Limits::starting_now(self.backend.latency())
    }

    /// The deadline of a panel starting now.
    fn panel_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + PANEL_BUDGET + PANEL_GRACE
    }

    // -----------------------------------------------------------------------------------------
    // Kept results
    // -----------------------------------------------------------------------------------------

    async fn projects(
        self: &Arc<Self>,
        mode: Mode,
        deadline: tokio::time::Instant,
    ) -> Option<Served<Loaded<Arc<Found>>>> {
        let reader = Arc::clone(self);
        self.projects
            .get(&(), mode, deadline, move || reader.read_projects())
            .await
    }

    async fn inventory(
        self: &Arc<Self>,
        mode: Mode,
        deadline: tokio::time::Instant,
    ) -> Option<Served<Loaded<Arc<Inventory>>>> {
        let reader = Arc::clone(self);
        self.inventory
            .get(&(), mode, deadline, move || reader.read_inventory())
            .await
    }

    async fn audit(
        self: &Arc<Self>,
        project: &ProjectId,
        deadline: tokio::time::Instant,
    ) -> Option<Served<Loaded<Arc<AuditReport>>>> {
        let reader = Arc::clone(self);
        let id = project.clone();
        self.audits
            .get(project, Mode::Panel, deadline, move || {
                reader.read_audit(id)
            })
            .await
    }

    async fn probe_set(
        self: &Arc<Self>,
        set: ProbeSet,
        deadline: tokio::time::Instant,
    ) -> Option<Served<Loaded<Arc<ProjectProbes>>>> {
        let reader = Arc::clone(self);
        self.probes
            .get(&set, Mode::Panel, deadline, move || reader.read_probes(set))
            .await
    }

    async fn request_counts(
        self: &Arc<Self>,
        deadline: tokio::time::Instant,
    ) -> Option<Served<Loaded<Arc<RequestCounts>>>> {
        let reader = Arc::clone(self);
        self.requests
            .get(&(), Mode::Panel, deadline, move || reader.read_requests())
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Reads
    // -----------------------------------------------------------------------------------------

    /// The project search, without a quota project.
    async fn read_projects(self: Arc<Self>) -> (Loaded<Arc<Found>>, SystemTime) {
        let found = match self.backend.search() {
            Ok(search) => {
                let guarded = Guarded::new(search.as_ref(), self.limits());
                Ok(Arc::new(
                    inventory::find(guarded.inventory(), None, self.backend.now()).await,
                ))
            }
            Err(reason) => Err(reason),
        };
        (found, self.backend.now())
    }

    /// The project list for a read that builds on it.
    async fn fresh_projects(self: &Arc<Self>, limits: Limits) -> Loaded<Arc<Found>> {
        match self.projects(Mode::Fresh, limits.deadline).await {
            Some(served) => served.value,
            None => Err(timed_out()),
        }
    }

    /// The inventory of every zcd project at once.
    async fn read_inventory(self: Arc<Self>) -> (Loaded<Arc<Inventory>>, SystemTime) {
        let limits = self.limits();
        let inventory = async {
            let found = self.fresh_projects(limits).await?;
            let search = self.backend.search()?;
            let reads: BTreeMap<ProjectId, Loaded<Box<dyn Reads>>> = found
                .projects()
                .map(|id| (id.clone(), self.backend.project(id)))
                .collect();
            let guarded: BTreeMap<&ProjectId, Loaded<Guarded<'_>>> = reads
                .iter()
                .map(|(id, reads)| {
                    let guarded = reads
                        .as_ref()
                        .map(|reads| Guarded::new(reads.as_ref(), limits))
                        .map_err(Clone::clone);
                    (id, guarded)
                })
                .collect();
            let guarded = &guarded;
            let ports_of = move |id: &ProjectId| match guarded.get(id) {
                Some(Ok(project)) => Ok(project.inventory()),
                Some(Err(message)) => Err(message.clone()),
                None => Err("no reads for this project".to_owned()),
            };
            let search = Guarded::new(search.as_ref(), limits);
            let inventory =
                inventory::read_found(search.inventory(), (*found).clone(), &ports_of).await;
            Ok(Arc::new(inventory))
        }
        .await;
        (inventory, self.backend.now())
    }

    /// `zcd audit` (full profile) of one project.
    async fn read_audit(
        self: Arc<Self>,
        project: ProjectId,
    ) -> (Loaded<Arc<AuditReport>>, SystemTime) {
        let report = match self.backend.project(&project) {
            Ok(reads) => {
                let guarded = Guarded::new(reads.as_ref(), self.limits());
                let input = AuditInput {
                    project: project.clone(),
                    profile: Profile::Full,
                    now: self.backend.now(),
                    local: self.backend.local_facts(),
                    firestore: true,
                    postgres: true,
                    // The free-tier panel reads the same meters.
                    free_tier: false,
                };
                Ok(Arc::new(audit::run(guarded.audit(), &input).await))
            }
            Err(reason) => Err(reason),
        };
        (report, self.backend.now())
    }

    /// The values of `set` for every zcd project at once.
    async fn read_probes(
        self: Arc<Self>,
        set: ProbeSet,
    ) -> (Loaded<Arc<ProjectProbes>>, SystemTime) {
        let limits = self.limits();
        let probes = set.probes();
        let probes = &probes;
        let values = async {
            let found = self.fresh_projects(limits).await?;
            if let Some(reason) = search_failure(found.warnings()) {
                return Err(reason);
            }
            let now = self.backend.now();
            let projects: Vec<ProjectId> = found.projects().cloned().collect();
            let reader = &self;
            let per_project = join_all(projects.into_iter().map(|project| async move {
                let values = match reader.backend.project(&project) {
                    Ok(reads) => {
                        let guarded = Guarded::new(reads.as_ref(), limits);
                        let monitoring = guarded.monitoring();
                        let project = &project;
                        join_all(
                            probes
                                .iter()
                                .map(|kind| probe(monitoring, project, *kind, now)),
                        )
                        .await
                    }
                    Err(message) => probes.iter().map(|_| Err(message.clone())).collect(),
                };
                (project, values)
            }))
            .await;
            Ok(Arc::new(per_project))
        }
        .await;
        (values, self.backend.now())
    }

    /// The request count of every service of the inventory in the last 30 days.
    async fn read_requests(self: Arc<Self>) -> (Loaded<Arc<RequestCounts>>, SystemTime) {
        let limits = self.limits();
        let counts = async {
            let inventory = match self.inventory(Mode::Fresh, limits.deadline).await {
                Some(served) => served.value?,
                None => return Err(timed_out()),
            };
            let mut reads: BTreeMap<String, Loaded<Box<dyn Reads>>> = BTreeMap::new();
            for row in &inventory.services {
                if !reads.contains_key(&row.project) {
                    let opened = ProjectId::parse(&row.project)
                        .map_err(|err| err.to_string())
                        .and_then(|project| self.backend.project(&project));
                    reads.insert(row.project.clone(), opened);
                }
            }
            let guarded: BTreeMap<&String, Loaded<Guarded<'_>>> = reads
                .iter()
                .map(|(project, reads)| {
                    let guarded = reads
                        .as_ref()
                        .map(|reads| Guarded::new(reads.as_ref(), limits))
                        .map_err(Clone::clone);
                    (project, guarded)
                })
                .collect();
            let guarded = &guarded;
            let counts = join_all(inventory.services.iter().map(|row| async move {
                let key = (row.project.clone(), row.region.clone(), row.service.clone());
                let count = match (guarded.get(&row.project), ProjectId::parse(&row.project)) {
                    (Some(Ok(ports)), Ok(project)) => {
                        let name = ServiceName {
                            project,
                            region: row.region.clone(),
                            service: row.service.clone(),
                        };
                        ports
                            .monitoring()
                            .run_request_count(&name, REQUESTS_WINDOW)
                            .await
                            .map_err(shown)
                    }
                    (Some(Err(message)), _) => Err(message.clone()),
                    (_, Err(err)) => Err(err.to_string()),
                    (None, _) => Err("no reads for this project".to_owned()),
                };
                (key, count)
            }))
            .await;
            Ok(Arc::new(counts.into_iter().collect::<RequestCounts>()))
        }
        .await;
        (counts, self.backend.now())
    }

    // -----------------------------------------------------------------------------------------
    // Panels
    // -----------------------------------------------------------------------------------------

    /// Reads everything once, in the background, when the dashboard starts.
    pub async fn prefetch(self: &Arc<Self>) {
        let deadline = Self::panel_deadline();
        let found = self.projects(Mode::Panel, deadline).await;
        let projects: Vec<ProjectId> = match found.map(|served| served.value) {
            Some(Ok(found)) => found.projects().cloned().collect(),
            _ => Vec::new(),
        };
        let audits = join_all(projects.iter().map(|project| self.audit(project, deadline)));
        let probes = join_all(ProbeSet::ALL.map(|set| self.probe_set(set, deadline)));
        futures_util::join!(
            self.inventory(Mode::Panel, deadline),
            self.request_counts(deadline),
            probes,
            audits,
        );
    }

    /// The inventory, for a panel.
    pub async fn inventory_panel(self: &Arc<Self>) -> Shown<Arc<Inventory>> {
        Shown::of(self.inventory(Mode::Panel, Self::panel_deadline()).await)
    }

    /// Cloud Monitoring values of every zcd project, for a panel.
    pub async fn probes_panel(self: &Arc<Self>, set: ProbeSet) -> Shown<Arc<ProjectProbes>> {
        Shown::of(self.probe_set(set, Self::panel_deadline()).await)
    }

    /// The inventory and the request count of every service in the last 30 days.
    pub async fn services_panel(self: &Arc<Self>) -> Shown<ServiceRequests> {
        let deadline = Self::panel_deadline();
        let (inventory, requests) = join(
            self.inventory(Mode::Panel, deadline),
            self.request_counts(deadline),
        )
        .await;
        let inventory = Shown::of(inventory);
        let requests = Shown::of(requests);
        let freshness = combined([&inventory.freshness, &requests.freshness]);
        let data = inventory.data.map(|inventory| ServiceRequests {
            inventory,
            requests: requests.data,
        });
        Shown { data, freshness }
    }

    /// The audit of every zcd project at once.
    pub async fn audits_panel(self: &Arc<Self>) -> Shown<Audits> {
        let deadline = Self::panel_deadline();
        let found = Shown::of(self.projects(Mode::Panel, deadline).await);
        let projects = match &found.data {
            Ok(found) => found,
            Err(reason) => {
                return Shown {
                    data: Err(reason.clone()),
                    freshness: found.freshness,
                };
            }
        };
        let ids: Vec<ProjectId> = projects.projects().cloned().collect();
        let reports = join_all(ids.iter().map(|project| async move {
            (
                project.clone(),
                Shown::of(self.audit(project, deadline).await),
            )
        }))
        .await;
        let freshness = combined(
            std::iter::once(&found.freshness)
                .chain(reports.iter().map(|(_, shown)| &shown.freshness)),
        );
        Shown {
            data: Ok(Audits {
                search: projects.warnings().to_vec(),
                reports: reports
                    .into_iter()
                    .map(|(project, shown)| (project, shown.data))
                    .collect(),
            }),
            freshness,
        }
    }
}

/// "zcd projects: <why>" when the project search failed.
pub fn search_failure(warnings: &[Warning]) -> Option<String> {
    warnings
        .iter()
        .find(|warning| warning.project.is_none() && warning.source == "zcd projects")
        .map(|warning| format!("{}: {}", warning.source, warning.message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_month_window_starts_at_the_billing_month() {
        // 2026-11-12T12:00:00Z: the month started 2026-11-01T07:00:00Z.
        let now = UNIX_EPOCH + Duration::from_secs(1_794_484_800);
        assert_eq!(
            month_window(now),
            Duration::from_secs(11 * 86_400 + 5 * 3600)
        );
        // The first seconds of a month still give Monitoring its minimum.
        let start = UNIX_EPOCH + Duration::from_secs(1_793_516_400);
        assert_eq!(month_window(start), Duration::from_secs(60));
    }
}
