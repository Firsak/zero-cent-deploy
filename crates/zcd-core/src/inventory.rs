//! The read-only inventory behind `zcd ls` (and the local dashboard): every zcd project the caller
//! can see, with its Cloud Run services, Hosting sites and domains, databases, kill-switch level
//! and the spend of the current billing month.
//!
//! * Projects: the one asked for, else every active project labelled `zcd-host` (`shared` and
//!   `isolated`). The project search runs without a quota project; each project is then read with
//!   itself as the quota project. [`collect`] switches one set of ports from project to project,
//!   so it reads one project after the other; [`find`] and [`read_found`] take ports per project
//!   and read every project at once (the dashboard). The reads of one project always run at
//!   once.
//! * Services: the template's min and max instances, and the labels `zcd deploy` writes on every
//!   revision (`zcd-image-mb`, `zcd-cold-ms`, `zcd-build-s`, `zcd-trigger`, `zcd-commit`), read
//!   from the latest ready revision. The role is `system` for the kill switch and `zcd-dispatch`,
//!   `preview` for `<app>-preview` labelled `zcd-project=<app>`, else `app`.
//! * Domains: every Hosting site with its `web.app` domain, its custom domains and the Cloud Run
//!   rewrites of its newest release that has a version (the release `zcd audit` reads): what the
//!   site serves, or served before the kill switch disabled it.
//! * Databases: Firestore databases (only with a Firestore port; the `(default)` database names
//!   the apps of the project whose own account holds a Firestore data role, by the `zcd-project`
//!   label of their services), Compute Engine VMs, and Neon
//!   projects with their default branch when a Neon port is given (the CLI gives one only with a
//!   Neon API key). Neon is outside the kill switch's reach. With a Secret Manager port, the
//!   database secrets of `zcd neon link` (`zcd-<app>-database-url`) name the app that uses each
//!   Neon project ([`DatabaseRow::linked_apps`]); a linked project the key does not see is a
//!   warning.
//! * Spend: the highest `costAmount` of the current billing month (a Pacific calendar month) in
//!   the spend history the kill switch writes, the value the `cost` rule of `zcd audit` and the
//!   kill switch act on. No record this month is "no data", never 0.
//! * Partial failures: a read that fails becomes a [`Warning`] and leaves its rows or fields
//!   empty; every other read still runs. A project that cannot be read at all (`--project`) keeps
//!   a row with [`ProjectRow::complete`] false. [`Inventory::nothing_read`] is true only when no
//!   read succeeded.
//! * Order: projects by ID; services by project, name and region; sites by project and ID;
//!   databases by kind, project and name; warnings project by project in the order of the reads
//!   above (search first, Neon last, then links to Neon projects the key does not see),
//!   whichever answer came first. The same fakes give the same
//!   document.

use std::time::SystemTime;

use futures_util::future::{join, join_all};
use schemars::JsonSchema;
use serde::Serialize;

use crate::audit::is_system;
use crate::ks_state::{KsState, LABEL_KS_DEGRADED, Timestamp, state_bucket, state_object};
use crate::manifest::LABEL_PROJECT;
use crate::ports::{
    ComputeApi, FirestoreApi, HostingApi, HostingConfig, Ingress, NeonApi, ObjectName, PortError,
    Project, ProjectId, ProjectNumber, ProjectState, ProjectsApi, ReleaseKind, RevisionName,
    RewriteTarget, RunApi, SecretsApi, Service, Site, StateStore, UrlPattern,
};
use crate::preview::preview_service_name;
use crate::reconcile::app_account::app_runtime_account_id;
use crate::reconcile::deploy::metrics::{
    LABEL_BUILD_S, LABEL_COLD_MS, LABEL_COMMIT, LABEL_IMAGE_MB, LABEL_TRIGGER,
};
use crate::reconcile::firestore::{DEFAULT_DATABASE, app_account_of_member, data_role_members};
use crate::reconcile::init::{LABEL_APP, LABEL_HOST, LABEL_REGION, QuotaScope};
use crate::reconcile::neon::{
    ANNOTATION_NEON_BRANCH, ANNOTATION_NEON_PROJECT, database_secret_app,
};
use crate::reconcile::revive::history::{self, SpendPoint, TripwireMark};
use crate::routes::route_path_of;

/// Version of the [`Inventory`] document. A new version is a breaking change.
pub const INVENTORY_SCHEMA: u32 = 1;

/// The ports the inventory reads through. It never calls a mutating method.
#[derive(Clone, Copy)]
pub struct InventoryPorts<'a> {
    pub projects: &'a dyn ProjectsApi,
    pub run: &'a dyn RunApi,
    pub hosting: &'a dyn HostingApi,
    pub compute: &'a dyn ComputeApi,
    /// The state buckets: kill-switch state and spend history.
    pub objects: &'a dyn StateStore,
    /// `None` when zcd cannot list Firestore here ([`Sources::firestore`] says so).
    pub firestore: Option<&'a dyn FirestoreApi>,
    /// `None` without a Neon API key ([`Sources::neon`] says so).
    pub neon: Option<&'a dyn NeonApi>,
    /// Secret Manager, for the database secrets that link apps to Neon projects; `None` reads
    /// no secrets (and links nothing).
    pub secrets: Option<&'a dyn SecretsApi>,
    /// Cleared for the project search, switched to each project before its reads.
    pub quota: &'a dyn QuotaScope,
}

// ---------------------------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------------------------

/// Everything `zcd ls` shows; `zcd ls --json` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(
    title = "zcd ls",
    description = "Inventory of the zcd projects (`zcd ls --json`), schema 1."
)]
pub struct Inventory {
    /// Version of this document. Only `1` exists.
    #[schemars(extend("const" = 1))]
    pub schema: u32,
    /// Start of the billing month `cost_this_month` covers: midnight Pacific time of its first
    /// day, in UTC, as Google's budget messages write it.
    pub billing_month_start: String,
    pub projects: Vec<ProjectRow>,
    pub services: Vec<ServiceRow>,
    /// Hosting sites with their domains and routes.
    pub domains: Vec<SiteRow>,
    pub databases: Vec<DatabaseRow>,
    pub sources: Sources,
    /// Reads that failed; the rows they would have filled are missing or incomplete.
    pub warnings: Vec<Warning>,
    /// No read succeeded (`zcd ls` exits with 1). Not part of the JSON.
    #[serde(skip)]
    pub nothing_read: bool,
}

/// One zcd project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ProjectRow {
    pub project: String,
    /// Label `zcd-host`: `shared` or `isolated`; `null` when the project has none or could not
    /// be read.
    pub host: Option<String>,
    /// Label `zcd-app` of an isolated project: the app it was made for.
    pub app: Option<String>,
    /// Label `zcd-region`: the region of the project's app services.
    pub region: Option<String>,
    pub kill_switch: KillSwitchView,
    /// Trip level of the kill-switch state: 0, 50 (services closed) or 100; `null` without a
    /// readable state.
    pub kill_switch_level: Option<u8>,
    /// Highest spend the budget reported this billing month, in the billing account's currency,
    /// e.g. `0.05`. `null` when `cost` is not `recorded`. Google's data lags hours behind.
    pub cost_this_month: Option<String>,
    pub cost: CostView,
    /// Every read of this project succeeded (no warning names it).
    pub complete: bool,
    /// The kill-switch state when `kill_switch` is `ok` (the dashboard shows its hard stop and
    /// re-arm). Not part of the JSON.
    #[serde(skip)]
    pub state: Option<KsState>,
    /// `zcd-ks-degraded` of the kill-switch service: the kill switch closed the project while its
    /// state object refused every write (the dashboard says so). Not part of the JSON.
    #[serde(skip)]
    pub kill_switch_degraded: Option<String>,
    /// The real spend records of this billing month, oldest first (the dashboard's chart). Not
    /// part of the JSON.
    #[serde(skip)]
    pub spend: Vec<SpendPoint>,
    /// The traffic tripwire's trips this billing month, oldest first (marks on the chart). Not
    /// part of the JSON.
    #[serde(skip)]
    pub tripwire_marks: Vec<TripwireMark>,
}

/// What zcd found of the kill-switch state object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KillSwitchView {
    /// The state was read; `kill_switch_level` holds its trip level.
    Ok,
    /// No state object: `zcd init` has not set up the kill switch here.
    Missing,
    /// The state object does not parse; `zcd killswitch status` says why.
    Corrupt,
    /// The state could not be read (see `warnings`).
    Unreadable,
}

/// Where `cost_this_month` comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CostView {
    /// The spend history has a record for this billing month.
    Recorded,
    /// No record this month yet (no budget message, or no kill switch): no data, not 0.
    NoData,
    /// The spend history could not be read (see `warnings`).
    Unreadable,
}

/// One Cloud Run service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ServiceRow {
    pub project: String,
    pub service: String,
    pub region: String,
    pub role: ServiceRole,
    /// Label `zcd-project`: the app the service belongs to (`null` for system services).
    pub app: Option<String>,
    /// The service's `run.app` URL, once it is ready.
    pub url: Option<String>,
    pub ingress: IngressView,
    pub latest_ready_revision: Option<String>,
    /// Compressed image size in decimal MB (revision label `zcd-image-mb`).
    pub image_mb: Option<u64>,
    /// Local start of the container until its first 200 at deploy time, ms (revision label
    /// `zcd-cold-ms`; a proxy for Cloud Run's cold start).
    pub cold_start_ms: Option<u64>,
    /// Build and push time, seconds (revision label `zcd-build-s`).
    pub build_s: Option<u64>,
    /// What started the deploy: `push`, `schedule` or `manual` (revision label `zcd-trigger`).
    pub trigger: Option<String>,
    /// Commit the image was built from (revision label `zcd-commit`).
    pub commit: Option<String>,
    pub min_instances: Option<u32>,
    pub max_instances: Option<u32>,
}

/// What a service is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceRole {
    /// An app deployed with `zcd deploy`.
    App,
    /// The password-protected preview `<app>-preview` of an app.
    Preview,
    /// zcd itself: the kill switch or the scheduled-rebuild dispatcher.
    System,
}

/// Cloud Run ingress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IngressView {
    /// Public.
    All,
    /// Closed to the internet (the kill switch sets this at 50 %).
    Internal,
    /// Internal traffic and Cloud Load Balancing only.
    InternalAndCloudLoadBalancing,
}

/// One Firebase Hosting site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SiteRow {
    pub project: String,
    pub site: String,
    /// `<site>.web.app`.
    pub default_domain: String,
    pub custom_domains: Vec<CustomDomainRow>,
    pub release: ReleaseView,
    /// Cloud Run rewrites in first-match order.
    pub routes: Vec<RouteRow>,
}

/// A custom domain bound to a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CustomDomainRow {
    pub domain: String,
    /// Hosting's host state; `HOST_ACTIVE` once it serves the site.
    pub host_state: String,
    /// Hosting's certificate state; `CERT_ACTIVE` once TLS works.
    pub cert_state: String,
}

/// The site's live release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseView {
    /// A version is released.
    Live,
    /// The kill switch disabled the site; `routes` are those it served before.
    Disabled,
    /// Never released.
    None,
    /// The releases could not be read (see `warnings`).
    Unknown,
}

/// A Hosting rewrite to a Cloud Run service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RouteRow {
    /// The app path (`/blog`, `/` for everything) for a rule in zcd's route shape, else the rule's
    /// pattern as `glob <glob>` or `regex <regex>`.
    pub path: String,
    pub service: String,
    pub region: String,
}

/// One database or VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DatabaseRow {
    pub kind: DatabaseKind,
    /// The Google Cloud project; `null` for Neon.
    pub project: Option<String>,
    /// Firestore: database ID (`(default)`); VM: instance name; Neon: project name.
    pub name: String,
    /// Neon: project ID; `null` otherwise.
    pub id: Option<String>,
    /// Firestore: location; VM: zone; Neon: region.
    pub location: Option<String>,
    /// Firestore: database type; VM: status; Neon: default branch.
    pub detail: Option<String>,
    /// Neon: the zcd apps whose database secret (`zcd neon link`) names this project; Firestore
    /// `(default)`: the apps of its project whose own account holds a Firestore data role
    /// (`zcd firestore init`), named by their services' `zcd-project` label; VM: the app whose
    /// database VM it is (`zcd postgres init`, by the VM's own labels). Sorted; empty otherwise.
    pub linked_apps: Vec<LinkedApp>,
}

/// A zcd app that uses a Neon project, a Firestore database or a database VM.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
pub struct LinkedApp {
    /// The Google Cloud project of the app (of its database secret, for Neon).
    pub project: String,
    pub app: String,
    /// Neon: the branch ID the secret's connection string is for; `null` otherwise.
    pub branch: Option<String>,
}

/// Kind of a database row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DatabaseKind {
    /// A Firestore database.
    Firestore,
    /// A Compute Engine VM (the e2-micro of a Postgres recipe, or anything else).
    Vm,
    /// A Neon project (outside the kill switch's reach).
    Neon,
}

/// Which optional sources were asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Sources {
    pub firestore: SourceView,
    pub neon: SourceView,
}

/// Whether an optional source was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SourceView {
    /// Asked; a failure shows in `warnings`.
    Included,
    /// Not asked: no credentials for it (Neon: `NEON_API_KEY` is not set).
    NotConfigured,
    /// Not asked: this version of zcd cannot list it.
    NotSupported,
}

/// A read that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Warning {
    /// The project the read was about; `null` for the project search and Neon.
    pub project: Option<String>,
    /// What could not be read, e.g. `Cloud Run services`.
    pub source: String,
    pub message: String,
}

impl Sources {
    /// What `ports` can read.
    fn of(ports: &InventoryPorts<'_>) -> Self {
        Self {
            firestore: if ports.firestore.is_some() {
                SourceView::Included
            } else {
                SourceView::NotSupported
            },
            neon: if ports.neon.is_some() {
                SourceView::Included
            } else {
                SourceView::NotConfigured
            },
        }
    }
}

/// JSON Schema (draft 2020-12) of [`Inventory`].
pub fn json_schema() -> schemars::Schema {
    schemars::schema_for!(Inventory)
}

/// [`json_schema`] as pretty-printed JSON.
pub fn json_schema_pretty() -> String {
    format!("{:#}", json_schema().as_value())
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

/// What a group of reads produced: its rows, the reads that failed and how many succeeded.
/// Reads that run at once fill parts of their own; [`Part::merge`] puts them together in a fixed
/// order, so the document does not depend on which answer came first.
#[derive(Clone, Default)]
struct Part {
    projects: Vec<ProjectRow>,
    services: Vec<ServiceRow>,
    domains: Vec<SiteRow>,
    databases: Vec<DatabaseRow>,
    /// Database secrets that name a Neon project: (Neon project ID, app).
    links: Vec<(String, LinkedApp)>,
    /// Own accounts of apps (`zcd-run-<hash>` IDs) that hold a Firestore data role, by project.
    data_accounts: Vec<(String, String)>,
    /// The Neon projects were listed (a link to a project missing from that list is a warning).
    neon_listed: bool,
    /// `zcd-ks-degraded` of a project's kill-switch service: (project, value).
    degraded: Vec<(String, String)>,
    warnings: Vec<Warning>,
    reads_ok: usize,
}

impl Part {
    /// The value of a successful read; a failed one becomes a warning and `None`.
    fn take<T>(
        &mut self,
        project: Option<&ProjectId>,
        source: impl Into<String>,
        result: Result<T, PortError>,
    ) -> Option<T> {
        match result {
            Ok(value) => {
                self.reads_ok += 1;
                Some(value)
            }
            Err(err) => {
                self.warn(project, source, err.to_string());
                None
            }
        }
    }

    fn warn(&mut self, project: Option<&ProjectId>, source: impl Into<String>, message: String) {
        self.warnings.push(Warning {
            project: project.map(ToString::to_string),
            source: source.into(),
            message,
        });
    }

    /// Appends the rows, warnings and successful reads of `other`.
    fn merge(&mut self, other: Part) {
        self.projects.extend(other.projects);
        self.services.extend(other.services);
        self.domains.extend(other.domains);
        self.databases.extend(other.databases);
        self.links.extend(other.links);
        self.data_accounts.extend(other.data_accounts);
        self.neon_listed |= other.neon_listed;
        self.degraded.extend(other.degraded);
        self.warnings.extend(other.warnings);
        self.reads_ok += other.reads_ok;
    }
}

/// A project to read: its metadata, or `None` when even that could not be read.
#[derive(Clone)]
struct Target {
    id: ProjectId,
    meta: Option<Project>,
}

/// The projects an inventory covers, as [`find`] found them; [`read_found`] reads them.
#[derive(Clone)]
pub struct Found {
    interval: Timestamp,
    targets: Vec<Target>,
    part: Part,
}

impl Found {
    /// The projects [`read_found`] needs ports for (those whose metadata was read), by ID.
    pub fn projects(&self) -> impl Iterator<Item = &ProjectId> {
        self.targets
            .iter()
            .filter(|target| target.meta.is_some())
            .map(|target| &target.id)
    }

    /// The reads of the search that failed (the project search itself, or `requested`).
    pub fn warnings(&self) -> &[Warning] {
        &self.part.warnings
    }
}

/// Reads the inventory of `requested`, or of every zcd project when `None`. `now` picks the
/// billing month. Never fails: failed reads are [`Inventory::warnings`]. One project after the
/// other, each with itself as the quota project of `ports`.
pub async fn collect(
    ports: InventoryPorts<'_>,
    requested: Option<&ProjectId>,
    now: SystemTime,
) -> Inventory {
    let found = find(ports, requested, now).await;
    let Found {
        interval,
        targets,
        mut part,
    } = found;
    for target in targets {
        part.merge(read_project(ports, target, &interval).await);
    }
    ports.quota.bootstrap();
    if let Some(neon) = ports.neon {
        part.merge(read_neon(neon).await);
    }
    assemble(&interval, Sources::of(&ports), part)
}

/// The first half of [`collect`]: the project search (without a quota project), or the
/// metadata of `requested`.
pub async fn find(
    ports: InventoryPorts<'_>,
    requested: Option<&ProjectId>,
    now: SystemTime,
) -> Found {
    ports.quota.bootstrap();
    let mut part = Part::default();
    let targets = find_projects(ports, requested, &mut part).await;
    Found {
        interval: history::interval_start(now),
        targets,
        part,
    }
}

/// The second half of [`collect`] with ports per project: every found project at once through
/// `ports_of(project)` (whose quota project must be that project; an error leaves the
/// project's row incomplete with the error as a warning), and Neon through `search`, the ports
/// [`find`] used.
pub async fn read_found<'a>(
    search: InventoryPorts<'_>,
    found: Found,
    ports_of: &(dyn Fn(&ProjectId) -> Result<InventoryPorts<'a>, String> + Sync),
) -> Inventory {
    let Found {
        interval,
        targets,
        mut part,
    } = found;
    let interval_ref = &interval;
    let projects = join_all(targets.into_iter().map(|target| async move {
        if target.meta.is_none() {
            return unreadable_project(&target.id);
        }
        match ports_of(&target.id) {
            Ok(ports) => read_project(ports, target, interval_ref).await,
            Err(message) => {
                let mut part = unreadable_project(&target.id);
                part.warn(Some(&target.id), format!("project {}", target.id), message);
                part
            }
        }
    }));
    let neon = async {
        match search.neon {
            Some(neon) => read_neon(neon).await,
            None => Part::default(),
        }
    };
    let (projects, neon) = join(projects, neon).await;
    for project in projects {
        part.merge(project);
    }
    part.merge(neon);
    assemble(&interval, Sources::of(&search), part)
}

/// The document of `part`, sorted (see the module docs).
fn assemble(interval: &Timestamp, sources: Sources, mut part: Part) -> Inventory {
    // Each link goes to the row of its Neon project; with Neon listed, a link to a project the
    // key does not see is a warning (the app's connection string may belong to another account).
    for (neon_project, linked) in std::mem::take(&mut part.links) {
        let row = part.databases.iter_mut().find(|row| {
            row.kind == DatabaseKind::Neon && row.id.as_deref() == Some(neon_project.as_str())
        });
        match row {
            Some(row) => row.linked_apps.push(linked),
            None if part.neon_listed => part.warnings.push(Warning {
                project: Some(linked.project.clone()),
                source: format!("database secret of {}", linked.app),
                message: format!(
                    "app {} uses Neon project {neon_project}, which the Neon API key does not \
                     see",
                    linked.app
                ),
            }),
            None => {}
        }
    }
    for row in &mut part.databases {
        row.linked_apps.sort();
    }
    let mut inventory = Inventory {
        schema: INVENTORY_SCHEMA,
        billing_month_start: interval.as_str().to_owned(),
        projects: part.projects,
        services: part.services,
        domains: part.domains,
        databases: part.databases,
        sources,
        warnings: part.warnings,
        nothing_read: part.reads_ok == 0,
    };
    inventory.projects.sort_by(|a, b| a.project.cmp(&b.project));
    inventory.services.sort_by(|a, b| {
        (&a.project, &a.service, &a.region).cmp(&(&b.project, &b.service, &b.region))
    });
    inventory
        .domains
        .sort_by(|a, b| (&a.project, &a.site).cmp(&(&b.project, &b.site)));
    inventory.databases.sort_by(|a, b| {
        (a.kind, &a.project, &a.name, &a.id).cmp(&(b.kind, &b.project, &b.name, &b.id))
    });
    inventory
}

/// `requested` (kept as a row even when it cannot be read), else every active `zcd-host` project.
async fn find_projects(
    ports: InventoryPorts<'_>,
    requested: Option<&ProjectId>,
    part: &mut Part,
) -> Vec<Target> {
    if let Some(id) = requested {
        let what = format!("project {id}");
        let meta = match ports.projects.get_project(id).await {
            Ok(Some(project)) => {
                part.reads_ok += 1;
                Some(project)
            }
            Ok(None) => {
                part.warn(Some(id), what, "the project does not exist".to_owned());
                None
            }
            Err(err) => {
                part.warn(Some(id), what, err.to_string());
                None
            }
        };
        return vec![Target {
            id: id.clone(),
            meta,
        }];
    }
    let found = part.take(
        None,
        "zcd projects",
        ports.projects.search_by_label(LABEL_HOST, None).await,
    );
    let mut targets: Vec<Target> = found
        .unwrap_or_default()
        .into_iter()
        .filter(|project| project.state == ProjectState::Active)
        .map(|project| Target {
            id: project.id.clone(),
            meta: Some(project),
        })
        .collect();
    targets.sort_by(|a, b| a.id.cmp(&b.id));
    targets
}

/// The row of a project whose metadata could not be read: nothing else is read.
fn unreadable_project(id: &ProjectId) -> Part {
    Part {
        projects: vec![ProjectRow {
            project: id.to_string(),
            host: None,
            app: None,
            region: None,
            kill_switch: KillSwitchView::Unreadable,
            kill_switch_level: None,
            cost_this_month: None,
            cost: CostView::Unreadable,
            complete: false,
            state: None,
            kill_switch_degraded: None,
            spend: Vec::new(),
            tripwire_marks: Vec::new(),
        }],
        ..Part::default()
    }
}

/// Every read of one project at once, then its row. A project without metadata gets only its
/// row.
async fn read_project(ports: InventoryPorts<'_>, target: Target, interval: &Timestamp) -> Part {
    let id = &target.id;
    let Some(meta) = target.meta else {
        return unreadable_project(id);
    };
    ports.quota.use_project(id);
    let (services, sites, firestore, vms, links, state, cost) = futures_util::join!(
        read_services(ports, id),
        read_sites(ports, id),
        read_firestore(ports, id),
        read_vms(ports, id),
        read_links(ports, id),
        read_state(ports, id, meta.number),
        read_cost(ports, id, meta.number, interval),
    );
    let mut part = Part::default();
    let mut firestore = firestore;
    link_firestore_apps(&mut firestore, &services);
    for read in [services, sites, firestore, vms, links] {
        part.merge(read);
    }
    let (state_part, kill_switch, kill_switch_level, state) = state;
    part.merge(state_part);
    let (cost_part, cost_this_month, cost, (spend, tripwire_marks)) = cost;
    part.merge(cost_part);
    let label = |key: &str| meta.labels.get(key).cloned();
    let complete = part.warnings.is_empty();
    let kill_switch_degraded = part
        .degraded
        .iter()
        .find(|(project, _)| project == id.as_str())
        .map(|(_, since)| since.clone());
    part.projects.push(ProjectRow {
        project: id.to_string(),
        host: label(LABEL_HOST),
        app: label(LABEL_APP),
        region: label(LABEL_REGION),
        kill_switch,
        kill_switch_level,
        cost_this_month,
        cost,
        complete,
        state,
        kill_switch_degraded,
        spend,
        tripwire_marks,
    });
    part
}

/// What a service is for (see the module docs).
pub fn service_role(service: &Service) -> ServiceRole {
    if is_system(&service.name) {
        return ServiceRole::System;
    }
    match service.labels.get(LABEL_PROJECT) {
        Some(app) if service.name.service == preview_service_name(app) => ServiceRole::Preview,
        _ => ServiceRole::App,
    }
}

fn ingress_view(ingress: Ingress) -> IngressView {
    match ingress {
        Ingress::All => IngressView::All,
        Ingress::Internal => IngressView::Internal,
        Ingress::InternalAndCloudLoadBalancing => IngressView::InternalAndCloudLoadBalancing,
    }
}

async fn read_services(ports: InventoryPorts<'_>, id: &ProjectId) -> Part {
    let mut part = Part::default();
    let listed = ports.run.list_services(id).await;
    let Some(services) = part.take(Some(id), "Cloud Run services", listed) else {
        return part;
    };
    let own = crate::ks_guard::killswitch_service(id);
    part.degraded.extend(
        services
            .iter()
            .filter(|service| service.name == own)
            .filter_map(|service| service.labels.get(LABEL_KS_DEGRADED))
            .map(|since| (id.to_string(), since.clone())),
    );
    let rows = join_all(
        services
            .into_iter()
            .map(|service| read_service(ports, id, service)),
    )
    .await;
    for row in rows {
        part.merge(row);
    }
    part
}

/// The template and the latest ready revision of one service, read at once.
async fn read_service(ports: InventoryPorts<'_>, id: &ProjectId, service: Service) -> Part {
    let mut part = Part::default();
    let name = &service.name;
    let revision_read = async {
        match &service.latest_ready_revision {
            Some(revision) => {
                let read = ports
                    .run
                    .get_revision(&RevisionName {
                        service: name.clone(),
                        revision: revision.clone(),
                    })
                    .await;
                Some((revision, read))
            }
            None => None,
        }
    };
    let (template, revision) = join(ports.run.template_summary(name), revision_read).await;
    let template = part
        .take(
            Some(id),
            format!("template of service {}", name.service),
            template,
        )
        .flatten();
    let revision = revision.and_then(|(revision, read)| {
        part.take(Some(id), format!("revision {revision}"), read)
            .flatten()
    });
    let label = |key: &str| {
        revision
            .as_ref()
            .and_then(|revision| revision.labels.get(key).cloned())
    };
    let number = |key: &str| label(key).and_then(|value| value.parse::<u64>().ok());
    let role = service_role(&service);
    part.services.push(ServiceRow {
        project: id.to_string(),
        service: name.service.clone(),
        region: name.region.clone(),
        role,
        app: match role {
            ServiceRole::System => None,
            _ => service.labels.get(LABEL_PROJECT).cloned(),
        },
        url: service.uri.clone(),
        ingress: ingress_view(service.ingress),
        latest_ready_revision: service.latest_ready_revision.clone(),
        image_mb: number(LABEL_IMAGE_MB),
        cold_start_ms: number(LABEL_COLD_MS),
        build_s: number(LABEL_BUILD_S),
        trigger: label(LABEL_TRIGGER),
        commit: label(LABEL_COMMIT),
        min_instances: template.as_ref().and_then(|t| t.min_instances),
        max_instances: template.as_ref().and_then(|t| t.max_instances),
    });
    part
}

async fn read_sites(ports: InventoryPorts<'_>, id: &ProjectId) -> Part {
    let mut part = Part::default();
    let listed = ports.hosting.list_sites(id).await;
    let Some(sites) = part.take(Some(id), "Hosting sites", listed) else {
        return part;
    };
    let rows = join_all(sites.into_iter().map(|site| read_site(ports, id, site))).await;
    for row in rows {
        part.merge(row);
    }
    part
}

/// The custom domains of one site, and its releases with the config of the newest release that
/// has a version, read at once.
async fn read_site(ports: InventoryPorts<'_>, id: &ProjectId, site: Site) -> Part {
    let mut part = Part::default();
    let releases_read = async {
        let releases = ports.hosting.list_releases(&site.id).await;
        let version = match &releases {
            Ok(releases) => match releases.iter().find_map(|release| release.version.clone()) {
                Some(version) => {
                    let read = ports.hosting.get_version(&version).await;
                    Some((version, read))
                }
                None => None,
            },
            Err(_) => None,
        };
        (releases, version)
    };
    let (domains, (releases, version)) = join(
        ports.hosting.list_custom_domains(id, &site.id),
        releases_read,
    )
    .await;
    let mut custom_domains: Vec<CustomDomainRow> = part
        .take(
            Some(id),
            format!("custom domains of site {}", site.id.0),
            domains,
        )
        .unwrap_or_default()
        .into_iter()
        .map(|domain| CustomDomainRow {
            domain: domain.domain,
            host_state: domain.host_state,
            cert_state: domain.cert_state,
        })
        .collect();
    custom_domains.sort_by(|a, b| a.domain.cmp(&b.domain));
    let (release, routes) = match part.take(
        Some(id),
        format!("releases of site {}", site.id.0),
        releases,
    ) {
        None => (ReleaseView::Unknown, Vec::new()),
        Some(releases) => {
            let release = match releases.first() {
                None => ReleaseView::None,
                Some(first) if first.kind == ReleaseKind::SiteDisable => ReleaseView::Disabled,
                Some(_) => ReleaseView::Live,
            };
            let routes = match version {
                Some((version, read)) => part
                    .take(Some(id), format!("version {}", version.0), read)
                    .flatten()
                    .map(|version| routes_of(&version.config))
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            (release, routes)
        }
    };
    part.domains.push(SiteRow {
        project: id.to_string(),
        site: site.id.0.clone(),
        default_domain: site
            .default_url
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_owned(),
        custom_domains,
        release,
        routes,
    });
    part
}

/// The Cloud Run rewrites of a config, in first-match order.
fn routes_of(config: &HostingConfig) -> Vec<RouteRow> {
    config
        .rewrites
        .iter()
        .filter_map(|rule| match &rule.target {
            RewriteTarget::Run { service_id, region } => Some(RouteRow {
                path: match &rule.pattern {
                    UrlPattern::Glob(glob) => {
                        route_path_of(glob).map_or_else(|| format!("glob {glob}"), str::to_owned)
                    }
                    UrlPattern::Regex(regex) => format!("regex {regex}"),
                },
                service: service_id.clone(),
                region: region.clone(),
            }),
            _ => None,
        })
        .collect()
}

async fn read_firestore(ports: InventoryPorts<'_>, id: &ProjectId) -> Part {
    let mut part = Part::default();
    let Some(firestore) = ports.firestore else {
        return part;
    };
    let listed = firestore.list_databases(id).await;
    let Some(databases) = part.take(Some(id), "Firestore databases", listed) else {
        return part;
    };
    // Who uses `(default)`: the own accounts of apps that hold a Firestore data role.
    if databases.iter().any(|db| db.id == DEFAULT_DATABASE) {
        let policy = ports.projects.get_iam_policy(id).await;
        if let Some(policy) = part.take(Some(id), "project IAM policy", policy) {
            for (member, _) in data_role_members(&policy) {
                if let Some(account) = app_account_of_member(id, &member) {
                    part.data_accounts.push((id.to_string(), account));
                }
            }
        }
    }
    for database in databases {
        part.databases.push(DatabaseRow {
            kind: DatabaseKind::Firestore,
            project: Some(id.to_string()),
            name: database.id,
            id: None,
            location: Some(database.location),
            detail: Some(database.database_type),
            linked_apps: Vec::new(),
        });
    }
    part
}

/// Names the apps of `services` whose own account holds a Firestore data role on the `(default)`
/// rows of `firestore`.
fn link_firestore_apps(firestore: &mut Part, services: &Part) {
    let accounts = std::mem::take(&mut firestore.data_accounts);
    for row in firestore
        .databases
        .iter_mut()
        .filter(|row| row.kind == DatabaseKind::Firestore && row.name == DEFAULT_DATABASE)
    {
        let mut apps: Vec<LinkedApp> = services
            .services
            .iter()
            .filter(|service| Some(&service.project) == row.project.as_ref())
            .filter_map(|service| service.app.as_ref())
            .filter(|app| {
                let wanted = app_runtime_account_id(app);
                accounts.iter().any(|(project, account)| {
                    Some(project) == row.project.as_ref() && *account == wanted
                })
            })
            .map(|app| LinkedApp {
                project: row.project.clone().unwrap_or_default(),
                app: app.clone(),
                branch: None,
            })
            .collect();
        apps.sort();
        apps.dedup();
        row.linked_apps = apps;
    }
}

async fn read_vms(ports: InventoryPorts<'_>, id: &ProjectId) -> Part {
    let mut part = Part::default();
    let listed = ports.compute.list_instances(id).await;
    let Some(instances) = part.take(Some(id), "VM instances", listed) else {
        return part;
    };
    for instance in instances {
        let linked_apps = crate::reconcile::postgres::vm_app(&instance)
            .map(|app| LinkedApp {
                project: id.to_string(),
                app: app.to_owned(),
                branch: None,
            })
            .into_iter()
            .collect();
        part.databases.push(DatabaseRow {
            kind: DatabaseKind::Vm,
            project: Some(id.to_string()),
            name: instance.name.instance.clone(),
            id: None,
            location: Some(instance.name.zone.clone()),
            detail: Some(instance.status.as_api().to_owned()),
            linked_apps,
        });
    }
    part
}

async fn read_state(
    ports: InventoryPorts<'_>,
    id: &ProjectId,
    number: ProjectNumber,
) -> (Part, KillSwitchView, Option<u8>, Option<KsState>) {
    let mut part = Part::default();
    let object = state_object(number);
    let read = ports.objects.read(&object).await;
    let (view, level, state) = match part.take(Some(id), "kill-switch state", read) {
        None => (KillSwitchView::Unreadable, None, None),
        Some(None) => (KillSwitchView::Missing, None, None),
        Some(Some(stored)) => match KsState::parse(&stored.bytes) {
            Ok(state) => (
                KillSwitchView::Ok,
                Some(state.trip_level.as_u8()),
                Some(state),
            ),
            Err(_) => (KillSwitchView::Corrupt, None, None),
        },
    };
    (part, view, level, state)
}

async fn read_cost(
    ports: InventoryPorts<'_>,
    id: &ProjectId,
    number: ProjectNumber,
    interval: &Timestamp,
) -> (
    Part,
    Option<String>,
    CostView,
    (Vec<SpendPoint>, Vec<TripwireMark>),
) {
    let mut part = Part::default();
    let object = ObjectName {
        bucket: state_bucket(number),
        object: history::history_object_name(interval),
    };
    let read = ports.objects.read(&object).await;
    let (cost, view, spend) = match part.take(Some(id), "spend history", read) {
        None => (None, CostView::Unreadable, (Vec::new(), Vec::new())),
        Some(None) => (None, CostView::NoData, (Vec::new(), Vec::new())),
        Some(Some(stored)) => {
            let spend = (
                history::spend_points(&stored.bytes, interval),
                history::tripwire_marks(&stored.bytes, interval),
            );
            match history::max_cost(&stored.bytes, interval) {
                Some(cost) => (Some(cost.to_string()), CostView::Recorded, spend),
                None => (None, CostView::NoData, spend),
            }
        }
    };
    (part, cost, view, spend)
}

/// The database secrets of `zcd neon link` in the project: which app uses which Neon project.
/// Without a Secret Manager port nothing is read; a project where Secret Manager is off has none.
async fn read_links(ports: InventoryPorts<'_>, id: &ProjectId) -> Part {
    let mut part = Part::default();
    // The links only annotate Neon rows: without a Neon key there are none to annotate.
    let (Some(secrets), Some(_)) = (ports.secrets, ports.neon) else {
        return part;
    };
    let listed = match secrets.list_secrets(id).await {
        Err(PortError::ServiceDisabled { .. }) => Ok(Vec::new()),
        other => other,
    };
    let Some(listed) = part.take(Some(id), "database secrets", listed) else {
        return part;
    };
    for secret in &listed {
        let (Some(app), Some(neon_project)) = (
            database_secret_app(secret),
            secret.annotations.get(ANNOTATION_NEON_PROJECT),
        ) else {
            continue;
        };
        part.links.push((
            neon_project.clone(),
            LinkedApp {
                project: id.to_string(),
                app: app.to_owned(),
                branch: secret.annotations.get(ANNOTATION_NEON_BRANCH).cloned(),
            },
        ));
    }
    part
}

async fn read_neon(neon: &dyn NeonApi) -> Part {
    let mut part = Part::default();
    let listed = neon.list_projects().await;
    let Some(mut projects) = part.take(None, "Neon projects", listed) else {
        return part;
    };
    part.neon_listed = true;
    projects.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    let branches = join_all(
        projects
            .iter()
            .map(|project| neon.list_branches(&project.id)),
    )
    .await;
    for (project, branches) in projects.into_iter().zip(branches) {
        let branch = part
            .take(
                None,
                format!("branches of Neon project {}", project.id),
                branches,
            )
            .and_then(|branches| {
                branches
                    .into_iter()
                    .find(|branch| branch.is_default)
                    .map(|branch| branch.name)
            });
        part.databases.push(DatabaseRow {
            kind: DatabaseKind::Neon,
            project: None,
            name: project.name,
            id: Some(project.id),
            location: Some(project.region_id),
            detail: branch,
            linked_apps: Vec::new(),
        });
    }
    part
}
