//! Read phase of the audit: every port call the rules need, read-only, in one place.
//!
//! * A 403 becomes [`Observed::Denied`] (rules then report `skipped (perm)`); any other error
//!   [`Observed::Failed`] (rules report `unknown`).
//! * In [`Profile::Ci`] the reads the CI identity has no role for are not sent; they are
//!   `Denied` with the missing permission named. CI reads Cloud Run (`run.viewer`), its app's AR
//!   repository, the dist bucket and, if allowed, the project; nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::future::{join, join_all};

use crate::killswitch_image::KILLSWITCH_REGION;
use crate::ks_guard::killswitch_service;
use crate::ks_state::{KsState, STATE_OBJECT, state_bucket, state_object};
use crate::manifest::LABEL_PROJECT;
use crate::ports::{
    DispatchLog, DispatchedAfter, HttpProbeRequest, Ingress, ObjectName, PortError, ProjectId,
    ProjectNumber, ProjectState, ProjectsApi, RepositoryName, RewriteTarget, SchedulerJob,
    SecretVersionState, SecretsApi,
};
use crate::preview::preview_service_name;
use crate::reconcile::app_account::app_of_account;
use crate::reconcile::app_secrets::{BUNDLE_ENV, app_secret_of, bundle_app_of, bundle_keys};
use crate::reconcile::ci::ROLE_RUN_DEVELOPER;
use crate::reconcile::down::check_app;
use crate::reconcile::firestore::{
    BROAD_DATA_ROLES, DATA_ROLES, DEFAULT_DATABASE, RULES_RELEASE, app_account_of_member,
    is_deny_all, is_google_agent,
};
use crate::reconcile::init::{
    APP_REPOSITORY, DEFAULT_REGION, LABEL_HOST, LABEL_REGION, PREVIEW_REPOSITORY, ROLE_RUN_INVOKER,
    budget_display_name, dist_bucket,
};
use crate::reconcile::neon::{
    ANNOTATION_NEON_PROJECT, app_runtime_account, database_secret_app, is_apps_account,
};
use crate::reconcile::postgres::{
    AccountCompute, NETWORK, POSTGRES_REGION, SUBNET, read_account_compute,
};
use crate::reconcile::revive::history;
use crate::reconcile::schedule::{self as dispatch, SCHEDULER_API};

use super::local::{dist_sha_object, dist_versions};
use super::services::static_app;
use super::snapshot::{
    AccountKeys, AppAccount, AppSecretView, BucketPolicy, CacheProbe, DataAccess, DataGrant,
    DatabaseSecret, DispatchView, DistObjects, ExternalGuard, FirestoreView, FreeTierUse,
    GraduateView, GuardView, Observed, PaidView, PostgresView, RefusedApp, RepositoryView,
    RoutedService, RulesView, ServiceView, Snapshot, StateBucketView, StateObject,
};
use super::{AuditInput, AuditPorts, Profile, app_wif_provider, zcd_pool};
use crate::ks_guard::{guard_service, guarded_app};
use crate::ports::{FILTER_CONTAINER, RunMeter};
use crate::reconcile::graduate::create::sql_instance_name;
use crate::reconcile::graduate::labels::{LABEL_GRADUATE, LABEL_GRADUATED_TO, LABEL_MAINTENANCE};
use crate::reconcile::graduate::prices::{GraduatePrices, prices_object};
use crate::reconcile::graduate::progress::{self as graduate_progress, Progress};
use crate::reconcile::revive::spend_cap_of;

/// Kill-switch heartbeat window: alerts arrive several times a day.
pub const HEARTBEAT_WINDOW: Duration = Duration::from_secs(26 * 3600);
/// Window of the Hosting egress check (360 MiB per day).
pub const HOSTING_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// Window of the refused-dispatch check: a week holds a run of every daily or weekly schedule,
/// so a job that keeps being refused shows on any day.
pub const DISPATCH_LOG_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
/// Refused apps the refused-dispatch check follows up, those with the newest refusals: each
/// costs one read of the log (up to 3 requests while Cloud Logging answers empty pages) and one
/// of its token secret's versions. The free Cloud Scheduler jobs (3 per billing account) keep a
/// project well below it; `dispatch-refused` names the apps beyond it as not checked.
pub const DISPATCH_APPS_MAX: usize = 5;

/// A read the CI identity has no role for: not sent.
fn ci_denied<T>(missing: &str) -> Observed<T> {
    Observed::Denied(format!("the CI identity has no {missing}"))
}

/// Reads everything [`super::evaluate`] needs. Reads that do not depend on each other run at
/// once, in three rounds: the project and its services; everything that needs only those (each
/// with its own follow-up reads); then the cross-project counts that need the zcd project list
/// and the scheduler jobs.
pub async fn observe(ports: AuditPorts<'_>, input: &AuditInput) -> Snapshot {
    let project = &input.project;
    let full = input.profile == Profile::Full;
    let local = &input.local;

    let project_read = async {
        match ports.projects.get_project(project).await {
            Ok(Some(meta)) => Observed::Ok(meta),
            Ok(None) => Observed::Failed(format!("project {project} does not exist")),
            Err(err) => Observed::from_error(err, &format!("project {project}")),
        }
    };
    let (project_meta, services) = join(project_read, read_services(ports, project)).await;
    let number = project_meta.ok().map(|meta| meta.number);
    let home_region = project_meta.ok().map(|meta| {
        meta.labels
            .get(LABEL_REGION)
            .cloned()
            .unwrap_or_else(|| DEFAULT_REGION.to_owned())
    });
    let service_regions: BTreeSet<String> = services
        .ok()
        .map(|views| {
            views
                .iter()
                .map(|view| view.service.name.region.clone())
                .collect()
        })
        .unwrap_or_default();

    let repositories = async {
        if full {
            let mut locations = service_regions.clone();
            locations.insert(KILLSWITCH_REGION.to_owned());
            locations.insert(
                home_region
                    .clone()
                    .unwrap_or_else(|| DEFAULT_REGION.to_owned()),
            );
            if let Some(region) = local.manifest.as_ref().and_then(|m| m.region.clone()) {
                locations.insert(region);
            }
            read_repositories(ports, project, &locations).await
        } else {
            read_app_repositories(ports, input, &services).await
        }
    };
    let zcd_projects = async {
        let zcd_projects = if full {
            read_zcd_projects(ports.projects, project).await
        } else {
            ci_denied("resourcemanager.projects.list and no access to other zcd projects")
        };
        let ar_bytes = match &zcd_projects {
            Observed::Ok(regions) => read_ar_total(ports, regions).await,
            other => other.blocked(),
        };
        (zcd_projects, ar_bytes)
    };
    let log_bucket = async {
        if full {
            Observed::from_result(
                ports.logging.default_bucket(project).await,
                "the _Default log bucket",
            )
        } else {
            ci_denied("logging.buckets.get")
        }
    };
    let billing = async {
        if full {
            let billing =
                Observed::from_result(ports.billing.billing_info(project).await, "billing info");
            let budget = read_budget(ports, project, &billing).await;
            (billing, budget)
        } else {
            (
                ci_denied("billing permission"),
                ci_denied("billing permission"),
            )
        }
    };
    let state = async {
        match (full, number) {
            (false, _) => (
                ci_denied("access to the state bucket"),
                ci_denied("access to the state bucket"),
            ),
            (true, None) => (project_meta.blocked(), project_meta.blocked()),
            (true, Some(number)) => {
                let object = ObjectName {
                    bucket: state_bucket(number),
                    object: history::history_object_name(&history::interval_start(input.now)),
                };
                let history = async {
                    Observed::from_result(
                        ports
                            .objects
                            .read(&object)
                            .await
                            .map(|stored| stored.map(|stored| stored.bytes)),
                        &format!("gs://{}/{}", object.bucket, object.object),
                    )
                };
                join(read_state(ports, &state_object(number)), history).await
            }
        }
    };
    let heartbeat = async {
        if full {
            Observed::from_result(
                ports
                    .monitoring
                    .run_success_count(&killswitch_service(project), HEARTBEAT_WINDOW)
                    .await,
                "kill-switch request count",
            )
        } else {
            ci_denied("monitoring.timeSeries.list")
        }
    };
    let hosting_bytes = async {
        if full {
            Observed::from_result(
                ports
                    .monitoring
                    .hosting_sent_bytes(project, HOSTING_WINDOW)
                    .await,
                "Hosting sent bytes",
            )
        } else {
            ci_denied("monitoring.timeSeries.list")
        }
    };
    let routes = async {
        if full {
            read_routes(ports, project).await
        } else {
            ci_denied("Firebase Hosting access")
        }
    };
    let scheduler = async {
        let enabled_apis = if full {
            Observed::from_result(
                ports.service_usage.list_enabled(project).await,
                "enabled APIs",
            )
        } else {
            ci_denied("serviceusage.services.list")
        };
        let scheduler_jobs = if full {
            read_scheduler_jobs(ports, project, &enabled_apis).await
        } else {
            ci_denied("cloudscheduler.jobs.list")
        };
        (enabled_apis, scheduler_jobs)
    };
    let instances = async {
        if full {
            Observed::from_result(ports.compute.list_instances(project).await, "VM instances")
        } else {
            ci_denied("compute.instances.list")
        }
    };
    let disks = async {
        if full {
            Observed::from_result(ports.compute.list_disks(project).await, "persistent disks")
        } else {
            ci_denied("compute.disks.list")
        }
    };
    let sa_keys = async {
        if full {
            read_sa_keys(ports, project).await
        } else {
            ci_denied("iam.serviceAccountKeys.list")
        }
    };
    let buckets = async {
        match (full, number) {
            (false, _) => ci_denied("storage.buckets.getIamPolicy"),
            (true, None) => project_meta.blocked(),
            (true, Some(number)) => {
                read_bucket_policies(ports, &[state_bucket(number), dist_bucket(number)]).await
            }
        }
    };
    let state_bucket = async {
        match (full, number) {
            (false, _) => ci_denied("storage.buckets.get"),
            (true, None) => project_meta.blocked(),
            (true, Some(number)) => read_state_bucket(ports, number).await,
        }
    };
    let wif = async {
        if full {
            read_wif(ports, input, &services).await
        } else {
            ci_denied("iam.workloadIdentityPoolProviders.get")
        }
    };
    let wif_pool = async {
        if full {
            Observed::from_result(
                ports.wif.list_providers(&zcd_pool(project)).await,
                "the providers of the zcd Workload Identity pool",
            )
        } else {
            ci_denied("iam.workloadIdentityPoolProviders.list")
        }
    };
    let secrets = async {
        if full {
            read_secrets(ports, project, &services).await
        } else {
            (
                ci_denied("Secret Manager access"),
                ci_denied("Secret Manager access"),
                ci_denied("Secret Manager access"),
                ci_denied("Secret Manager access"),
            )
        }
    };
    let own_accounts = async {
        if full {
            read_own_accounts(ports, project, &services).await
        } else {
            ci_denied("iam.serviceAccounts.getIamPolicy")
        }
    };
    let dist = async {
        match number {
            None => project_meta.blocked(),
            Some(number) => read_dist(ports, &dist_bucket(number), input).await,
        }
    };
    let not_firestore = "the audit of a deploy reads Firestore only for an api-firestore app";
    let firestore = async {
        match (full, input.firestore, ports.firestore) {
            (false, _, _) => ci_denied("Firestore access"),
            (true, false, _) => Observed::NotApplicable(not_firestore.to_owned()),
            (true, true, None) => {
                Observed::NotApplicable("this zcd cannot read Firestore here".to_owned())
            }
            (true, true, Some(firestore)) => read_firestore(firestore, project).await,
        }
    };
    let data_access = async {
        match (full, input.firestore) {
            (false, _) => ci_denied("resourcemanager.projects.getIamPolicy"),
            (true, false) => Observed::NotApplicable(not_firestore.to_owned()),
            (true, true) => read_data_access(ports, project).await,
        }
    };
    let (
        repositories,
        (zcd_projects, ar_bytes),
        log_bucket,
        (billing, budget),
        (state, history),
        heartbeat,
        hosting_bytes,
        routes,
        (enabled_apis, scheduler_jobs),
        instances,
        disks,
        sa_keys,
        (buckets, state_bucket),
        wif,
        wif_pool,
        (secrets, dispatch_tokens, database_secrets, app_secrets),
        dispatch_invokers,
        dispatch_refusals,
        cache_probe,
        dist,
        own_accounts,
        firestore,
        data_access,
    ) = futures_util::join!(
        repositories,
        zcd_projects,
        log_bucket,
        billing,
        state,
        heartbeat,
        hosting_bytes,
        routes,
        scheduler,
        instances,
        disks,
        sa_keys,
        join(buckets, state_bucket),
        wif,
        wif_pool,
        secrets,
        read_dispatch_invokers(ports, project, &services),
        read_dispatch_refusals(ports, input, &services),
        read_cache_probe(ports, input, &services),
        dist,
        own_accounts,
        firestore,
        data_access,
    );
    let secret_versions = async {
        match &zcd_projects {
            Observed::Ok(projects) => read_secret_versions(ports.secrets, projects).await,
            other => other.blocked(),
        }
    };
    let not_postgres =
        "the audit of a deploy reads VMs and the zcd network only for an api-postgres-micro app";
    let postgres = async {
        match (full, input.postgres) {
            (false, _) => ci_denied("compute.firewalls.list"),
            (true, false) => Observed::NotApplicable(not_postgres.to_owned()),
            (true, true) => read_postgres(ports, project).await,
        }
    };
    let account_compute = async {
        match (full, input.postgres) {
            (false, _) => ci_denied("compute.instances.list in the other zcd projects"),
            (true, false) => Observed::NotApplicable(not_postgres.to_owned()),
            (true, true) => read_account(ports, project, &zcd_projects, &billing).await,
        }
    };
    let graduate = async {
        if full {
            read_graduate(ports, project, &project_meta, &services, &billing).await
        } else {
            ci_denied("access to the state buckets and budgets")
        }
    };
    let free_tier_use = async {
        match (full, input.free_tier) {
            (false, _) => ci_denied("monitoring.timeSeries.list"),
            (true, false) => Observed::NotApplicable(
                "the free-tier use is read only by `zcd audit` itself".to_owned(),
            ),
            (true, true) => read_free_tier(ports, project).await,
        }
    };
    let (
        scheduler_counts,
        secret_versions,
        postgres,
        account_compute,
        dispatch_log,
        graduate,
        free_tier_use,
    ) = futures_util::join!(
        read_scheduler_counts(ports, project, &zcd_projects, &scheduler_jobs),
        secret_versions,
        postgres,
        account_compute,
        read_dispatch_followups(ports, project, dispatch_refusals, &scheduler_jobs),
        graduate,
        free_tier_use,
    );

    Snapshot {
        project: project.clone(),
        profile: input.profile,
        now: input.now,
        local: local.clone(),
        project_meta,
        services,
        repositories,
        ar_bytes,
        log_bucket,
        billing,
        budget,
        state,
        history,
        heartbeat,
        hosting_bytes,
        routes,
        enabled_apis,
        instances,
        disks,
        sa_keys,
        buckets,
        state_bucket,
        wif,
        wif_pool,
        secrets,
        cache_probe,
        dist,
        dispatch_invokers,
        scheduler_jobs,
        scheduler_counts,
        secret_versions,
        dispatch_tokens,
        dispatch_log,
        database_secrets,
        app_secrets,
        own_accounts,
        firestore,
        data_access,
        postgres,
        account_compute,
        graduate,
        free_tier_use,
    }
}

/// Window of the free-tier meters of `ready-to-graduate`.
const FREE_TIER_WINDOW: Duration = Duration::from_secs(30 * 24 * 3600);
/// Window of the Hosting egress part of `ready-to-graduate`.
const HOSTING_WEEK: Duration = Duration::from_secs(7 * 24 * 3600);

/// The Cloud Run free-tier meters over 30 days and Hosting egress over 7 days of a zero-cost
/// project; a paid project reads none of it.
async fn read_free_tier(ports: AuditPorts<'_>, project: &ProjectId) -> Observed<FreeTierUse> {
    let meter = |meter| ports.monitoring.run_usage(project, meter, FREE_TIER_WINDOW);
    let (requests, vcpu, gib, hosting) = futures_util::join!(
        meter(RunMeter::Requests),
        meter(RunMeter::VcpuSeconds),
        meter(RunMeter::GibSeconds),
        ports.monitoring.hosting_sent_bytes(project, HOSTING_WEEK),
    );
    let read = || -> Result<FreeTierUse, PortError> {
        Ok(FreeTierUse {
            requests: requests?,
            vcpu_seconds: vcpu?,
            gib_seconds: gib?,
            hosting_bytes_week: hosting?,
        })
    };
    Observed::from_result(read(), "Cloud Run and Hosting use over 30 days")
}

/// The progress of `app`'s move as a rule wants it: `Err` with the reason when unreadable.
fn progress_result(
    result: Result<Option<Progress>, PortError>,
) -> Result<Option<Progress>, String> {
    result.map_err(|err| err.to_string())
}

/// What the graduate rules read: a paid project's progress, prices, spend cap, guard and Cloud
/// SQL instance; a zero-cost project's guards with their heartbeats and the progress of the
/// moves of its apps.
async fn read_graduate(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    project_meta: &Observed<crate::ports::Project>,
    services: &Observed<Vec<ServiceView>>,
    billing: &Observed<crate::ports::BillingInfo>,
) -> Observed<GraduateView> {
    let meta = match project_meta {
        Observed::Ok(meta) => meta,
        other => return other.blocked(),
    };
    let services = match services {
        Observed::Ok(services) => services,
        other => return other.blocked(),
    };
    if let Some(app) = meta.labels.get(LABEL_GRADUATE) {
        return Observed::Ok(read_paid(ports, project, meta.number, app, billing).await);
    }
    // A zero-cost project: its guards, and the apps a move touches here.
    let guard_reads = services.iter().filter_map(|view| {
        let app = guarded_app(&view.service.name)?.to_owned();
        let name = view.service.name.clone();
        Some(async move {
            let heartbeat = Observed::from_result(
                ports
                    .monitoring
                    .run_success_count(&name, HEARTBEAT_WINDOW)
                    .await,
                &format!("request count of {}", name.service),
            );
            GuardView {
                app,
                service: name,
                heartbeat,
            }
        })
    });
    let mut apps: BTreeSet<String> = services
        .iter()
        .filter_map(|view| guarded_app(&view.service.name).map(str::to_owned))
        .collect();
    apps.extend(services.iter().filter_map(|view| {
        let service = &view.service;
        let touched = service.labels.contains_key(LABEL_MAINTENANCE)
            || service.labels.contains_key(LABEL_GRADUATED_TO)
            || service.sidecars.iter().any(|name| name == FILTER_CONTAINER);
        touched
            .then(|| service.labels.get(LABEL_PROJECT).cloned())
            .flatten()
    }));
    let move_reads = apps.into_iter().map(|app| async move {
        let progress = graduate_progress::load(ports.projects, ports.objects, project, &app).await;
        (app, progress_result(progress))
    });
    let (guards, moves) = join(join_all(guard_reads), join_all(move_reads)).await;
    Observed::Ok(GraduateView {
        moves: moves.into_iter().collect(),
        guards,
        paid: None,
    })
}

async fn read_paid(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    number: ProjectNumber,
    app: &str,
    billing: &Observed<crate::ports::BillingInfo>,
) -> GraduateView {
    let progress_at = graduate_progress::progress_location(number);
    let progress = async {
        match ports.objects.read(&progress_at).await {
            Ok(None) => Ok(None),
            Ok(Some(stored)) => graduate_progress::parse_progress(&progress_at, &stored.bytes)
                .map(Some)
                .map_err(|err| err.to_string()),
            Err(err) => Err(err.to_string()),
        }
    };
    let prices_at = prices_object(number);
    let prices = async {
        Observed::from_result(
            ports.objects.read(&prices_at).await.map(|stored| {
                stored.map(|stored| {
                    GraduatePrices::parse(&stored.bytes).map_err(|err| err.to_string())
                })
            }),
            &format!("gs://{}/{}", prices_at.bucket, prices_at.object),
        )
    };
    let spend_cap = async {
        let info = match billing {
            Observed::Ok(info) => info,
            other => return other.blocked(),
        };
        match &info.account {
            Some(account) => Observed::from_result(
                spend_cap_of(ports.budgets, project, &account.0).await,
                "the spend-cap budget",
            ),
            None => Observed::NotApplicable("billing is not linked".to_owned()),
        }
    };
    let cloud_sql = async {
        match ports.cloudsql {
            Some(cloudsql) => Observed::from_result(
                cloudsql
                    .get_instance(&sql_instance_name(project, app))
                    .await,
                "the Cloud SQL instance",
            ),
            None => Observed::NotApplicable("this zcd cannot read Cloud SQL here".to_owned()),
        }
    };
    let (progress, prices, spend_cap, cloud_sql) =
        futures_util::join!(progress, prices, spend_cap, cloud_sql);
    let guard = match &progress {
        Ok(Some(progress)) => read_external_guard(ports, &progress.from_project, app).await,
        Ok(None) => Observed::NotApplicable("no move recorded in this project".to_owned()),
        Err(why) => Observed::Failed(format!("the progress of the move: {why}")),
    };
    GraduateView {
        moves: [(app.to_owned(), progress)].into_iter().collect(),
        guards: Vec::new(),
        paid: Some(PaidView {
            app: app.to_owned(),
            prices,
            spend_cap,
            guard,
            cloud_sql,
        }),
    }
}

/// The guard of `app`'s paid project in `from`, its heartbeat and the labels of `from`.
async fn read_external_guard(
    ports: AuditPorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Observed<ExternalGuard> {
    let name = guard_service(from, app);
    let labels = async {
        match ports.projects.get_project(from).await {
            Ok(Some(found)) => Observed::Ok(found.labels),
            Ok(None) => Observed::Failed(format!("project {from} does not exist")),
            Err(err) => Observed::from_error(err, &format!("project {from}")),
        }
    };
    let (labels, service) = join(labels, ports.run.get_service(&name)).await;
    let service = match service {
        Ok(service) => service,
        Err(err) => return Observed::from_error(err, &format!("service {}", name.service)),
    };
    let heartbeat = match &service {
        Some(_) => Observed::from_result(
            ports
                .monitoring
                .run_success_count(&name, HEARTBEAT_WINDOW)
                .await,
            &format!("request count of {}", name.service),
        ),
        None => Observed::NotApplicable("no guard service".to_owned()),
    };
    Observed::Ok(ExternalGuard {
        project: from.clone(),
        project_labels: labels,
        service,
        heartbeat,
    })
}

/// The zcd subnet, the firewall rules of the zcd network and the project's Cloud Routers (of
/// every network: a Cloud NAT anywhere in the project is billed).
async fn read_postgres(ports: AuditPorts<'_>, project: &ProjectId) -> Observed<PostgresView> {
    let subnet = match ports
        .compute
        .get_subnetwork(project, POSTGRES_REGION, SUBNET)
        .await
    {
        Ok(subnet) => subnet,
        Err(err) => return Observed::from_error(err, "the zcd subnet"),
    };
    let firewalls = match ports.compute.list_firewalls(project).await {
        Ok(rules) => rules
            .into_iter()
            .filter(|rule| rule.network == NETWORK)
            .collect(),
        Err(err) => return Observed::from_error(err, "firewall rules"),
    };
    let routers = match ports.compute.list_routers(project).await {
        Ok(routers) => routers,
        Err(err) => return Observed::from_error(err, "Cloud Routers"),
    };
    Observed::Ok(PostgresView {
        subnet,
        firewalls,
        routers,
    })
}

/// The e2-micros and pd-standard disks of the other zcd projects on `project`'s billing account.
async fn read_account(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    zcd_projects: &Observed<BTreeMap<ProjectId, String>>,
    billing: &Observed<crate::ports::BillingInfo>,
) -> Observed<AccountCompute> {
    let projects = match zcd_projects {
        Observed::Ok(projects) => projects,
        other => return other.blocked(),
    };
    let account = match billing {
        Observed::Ok(info) => match info.account.as_ref().filter(|_| info.enabled) {
            Some(account) => account,
            None => {
                return Observed::NotApplicable(
                    "billing is not linked: no free tier to share".to_owned(),
                );
            }
        },
        other => return other.blocked(),
    };
    let others: Vec<ProjectId> = projects
        .keys()
        .filter(|other| *other != project)
        .cloned()
        .collect();
    match read_account_compute(ports.billing, ports.compute, account, &others).await {
        Ok(found) => Observed::Ok(found),
        Err(err) => Observed::from_error(
            err.source,
            &format!(
                "VMs and disks of {}, another zcd project on the billing account (get read access \
                 to it, or move it to another billing account or delete it)",
                err.project
            ),
        ),
    }
}

/// The project's Firestore databases and, when `(default)` exists, the ruleset released for it.
async fn read_firestore(
    firestore: &dyn crate::ports::FirestoreApi,
    project: &ProjectId,
) -> Observed<FirestoreView> {
    let databases = match firestore.list_databases(project).await {
        Ok(databases) => databases,
        Err(err) => return Observed::from_error(err, "Firestore databases"),
    };
    if !databases.iter().any(|db| db.id == DEFAULT_DATABASE) {
        return Observed::Ok(FirestoreView {
            databases,
            rules: None,
        });
    }
    let release = match firestore.get_release(project, RULES_RELEASE).await {
        Ok(release) => release,
        // The Firebase Rules API is off: nothing is released.
        Err(PortError::ServiceDisabled { .. }) => None,
        Err(err) => {
            return Observed::from_error(
                err,
                &format!("the security rules release {RULES_RELEASE}"),
            );
        }
    };
    let rules = match release {
        None => None,
        Some(release) => match firestore.get_ruleset(project, &release.ruleset).await {
            Ok(ruleset) => Some(RulesView {
                deny_all: ruleset.is_some_and(|ruleset| is_deny_all(&ruleset.files)),
                ruleset: release.ruleset,
            }),
            Err(err) => {
                return Observed::from_error(err, &format!("the ruleset {}", release.ruleset));
            }
        },
    };
    Observed::Ok(FirestoreView { databases, rules })
}

/// Who holds a Firestore data role on the project, and which of them are zcd's own accounts of
/// apps (display name and hash agree).
async fn read_data_access(ports: AuditPorts<'_>, project: &ProjectId) -> Observed<DataAccess> {
    let policy = match ports.projects.get_iam_policy(project).await {
        Ok(policy) => policy,
        Err(err) => return Observed::from_error(err, &format!("IAM policy of project {project}")),
    };
    let mut grants: Vec<DataGrant> = Vec::new();
    for binding in &policy.bindings {
        let data = DATA_ROLES.contains(&binding.role.as_str());
        let broad = BROAD_DATA_ROLES.contains(&binding.role.as_str());
        for member in &binding.members {
            // A broad role counts on a service account (an owner one too: something runs as
            // it), apart from Google's own agents (the API agent holds editor in every project).
            let account =
                member.0.starts_with("serviceAccount:") && !is_google_agent(project, &member.0);
            if data || (broad && account) {
                grants.push(DataGrant {
                    member: member.0.clone(),
                    role: binding.role.clone(),
                    condition: binding.condition.clone(),
                });
            }
        }
    }
    grants.sort_by(|a, b| {
        let key = |grant: &DataGrant| {
            (
                grant.member.clone(),
                grant.role.clone(),
                grant.condition.as_ref().map(|c| c.title.clone()),
            )
        };
        key(a).cmp(&key(b))
    });
    grants.dedup();
    let mut app_accounts = BTreeSet::new();
    if grants
        .iter()
        .any(|grant| app_account_of_member(project, &grant.member).is_some())
    {
        match ports.iam.list_service_accounts(project).await {
            Ok(accounts) => {
                for account in accounts {
                    let member = account.name.member().0;
                    if app_of_account(&account).is_some()
                        && grants.iter().any(|grant| grant.member == member)
                    {
                        app_accounts.insert(member);
                    }
                }
            }
            Err(err) => {
                return Observed::from_error(err, &format!("the service accounts of {project}"));
            }
        }
    }
    Observed::Ok(DataAccess {
        grants,
        app_accounts,
    })
}

/// Who may invoke `zcd-dispatch` (both profiles: `run.viewer` reads service IAM policies).
async fn read_dispatch_invokers(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    services: &Observed<Vec<ServiceView>>,
) -> Observed<Option<Vec<String>>> {
    let views = match services {
        Observed::Ok(views) => views,
        other => return other.blocked(),
    };
    if !views
        .iter()
        .any(|view| dispatch::is_dispatch(&view.service.name))
    {
        return Observed::Ok(None);
    }
    let name = dispatch::dispatch_service(project);
    Observed::from_result(
        ports
            .run
            .iam_members(&name, ROLE_RUN_INVOKER)
            .await
            .map(|members| {
                let mut members: Vec<String> = members.into_iter().map(|m| m.0).collect();
                members.sort();
                Some(members)
            }),
        &format!("IAM policy of service {}", name.service),
    )
}

/// The refusals `zcd-dispatch` logged over [`DISPATCH_LOG_WINDOW`]; `None`, with no read, when
/// the project has no such service. The CI identity holds no Logging role, so CI sends no read
/// either.
async fn read_dispatch_refusals(
    ports: AuditPorts<'_>,
    input: &AuditInput,
    services: &Observed<Vec<ServiceView>>,
) -> Observed<Option<DispatchLog>> {
    let views = match services {
        Observed::Ok(views) => views,
        other => return other.blocked(),
    };
    if !views
        .iter()
        .any(|view| dispatch::is_dispatch(&view.service.name))
    {
        return Observed::Ok(None);
    }
    if input.profile == Profile::Ci {
        return ci_denied("logging.logEntries.list");
    }
    let since = input
        .now
        .checked_sub(DISPATCH_LOG_WINDOW)
        .unwrap_or(UNIX_EPOCH);
    Observed::from_result(
        ports
            .logging
            .dispatch_refusals(&dispatch::dispatch_service(&input.project), since)
            .await
            .map(Some),
        &format!("the log of {}", dispatch::DISPATCH_SERVICE),
    )
}

/// What followed the latest refusal of each refused app: whether a rebuild was accepted after
/// it, and when the app's newest token version was added. Only apps whose name passes the app
/// check (the names come from the log) and, while the jobs are known, that still have a Cloud
/// Scheduler job; at most [`DISPATCH_APPS_MAX`] of them, those with the newest refusals.
async fn read_dispatch_followups(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    refusals: Observed<Option<DispatchLog>>,
    jobs: &Observed<Vec<SchedulerJob>>,
) -> Observed<Option<DispatchView>> {
    let log = match refusals {
        Observed::Ok(Some(log)) => log,
        Observed::Ok(None) => return Observed::Ok(None),
        other => return other.blocked(),
    };
    let scheduled: Option<BTreeSet<String>> = jobs.ok().map(|jobs| {
        jobs.iter()
            .filter_map(|job| dispatch::job_app(project, job))
            .collect()
    });
    // The latest refusal of each app.
    let mut latest: BTreeMap<&str, SystemTime> = BTreeMap::new();
    for refusal in &log.refusals {
        let Some(app) = refusal.app.as_deref().filter(|app| check_app(app).is_ok()) else {
            continue;
        };
        if scheduled.as_ref().is_some_and(|apps| !apps.contains(app)) {
            continue;
        }
        let at = latest.entry(app).or_insert(refusal.at);
        *at = (*at).max(refusal.at);
    }
    let mut latest: Vec<(&str, SystemTime)> = latest.into_iter().collect();
    latest.sort_by_key(|(app, at)| (std::cmp::Reverse(*at), *app));
    latest.truncate(DISPATCH_APPS_MAX);
    let service = dispatch::dispatch_service(project);
    let checked = join_all(latest.iter().map(|(app, at)| {
        let service = &service;
        async move {
            let (accepted, versions) = join(
                ports.logging.dispatched_after(service, app, *at),
                ports
                    .secrets
                    .list_versions(&dispatch::token_secret(project, app)),
            )
            .await;
            // Without the versions the refusal simply stays reported.
            let token_added = versions.ok().and_then(|versions| {
                versions
                    .iter()
                    .filter(|version| version.state == SecretVersionState::Enabled)
                    .filter_map(|version| version.create_time)
                    .max()
            });
            accepted.map(|accepted| {
                (
                    (*app).to_owned(),
                    RefusedApp {
                        accepted,
                        token_added,
                    },
                )
            })
        }
    }))
    .await;
    let mut apps = BTreeMap::new();
    for ((app, _), result) in latest.iter().zip(checked) {
        match result {
            Ok((app, followup)) => {
                apps.insert(app, followup);
            }
            // No permission to read the log: the rule is skipped as a whole.
            Err(err @ PortError::PermissionDenied { .. }) => {
                return Observed::from_error(
                    err,
                    &format!("the log of {}", dispatch::DISPATCH_SERVICE),
                );
            }
            // Any other failure of one follow-up read keeps the refusals already read: that app
            // is reported with "not known whether one was accepted after it".
            Err(_) => {
                apps.insert(
                    (*app).to_owned(),
                    RefusedApp {
                        accepted: DispatchedAfter::Unknown,
                        token_added: None,
                    },
                );
            }
        }
    }
    Observed::Ok(Some(DispatchView { log, apps }))
}

/// The project's Cloud Scheduler jobs in every location; none while the API is off.
async fn read_scheduler_jobs(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    enabled_apis: &Observed<BTreeSet<String>>,
) -> Observed<Vec<crate::ports::SchedulerJob>> {
    if enabled_apis
        .ok()
        .is_some_and(|apis| !apis.contains(SCHEDULER_API))
    {
        return Observed::Ok(Vec::new());
    }
    match ports.scheduler.list_all_jobs(project).await {
        Ok(jobs) => Observed::Ok(jobs),
        Err(PortError::ServiceDisabled { .. }) => Observed::Ok(Vec::new()),
        Err(err) => Observed::from_error(err, "Cloud Scheduler jobs"),
    }
}

/// Cloud Scheduler jobs of every zcd project in every location (the audited project's from
/// `jobs`): the free jobs are counted per billing account.
async fn read_scheduler_counts(
    ports: AuditPorts<'_>,
    audited: &ProjectId,
    zcd_projects: &Observed<BTreeMap<ProjectId, String>>,
    jobs: &Observed<Vec<crate::ports::SchedulerJob>>,
) -> Observed<Vec<(ProjectId, usize)>> {
    let (projects, own) = match (zcd_projects, jobs) {
        (Observed::Ok(projects), Observed::Ok(jobs)) => (projects, jobs.len()),
        (Observed::Ok(_), other) => return other.blocked(),
        (other, _) => return other.blocked(),
    };
    let others: Vec<ProjectId> = projects.keys().filter(|p| *p != audited).cloned().collect();
    match dispatch::count_jobs(ports.scheduler, &others).await {
        Ok(mut counts) => {
            counts.push((audited.clone(), own));
            counts.sort();
            Observed::Ok(counts)
        }
        Err(err) => Observed::from_error(err, "Cloud Scheduler jobs of the other zcd projects"),
    }
}

async fn read_services(ports: AuditPorts<'_>, project: &ProjectId) -> Observed<Vec<ServiceView>> {
    let list = match ports.run.list_services(project).await {
        Ok(list) => list,
        Err(err) => return Observed::from_error(err, "Cloud Run services"),
    };
    let templates = join_all(
        list.iter()
            .map(|service| ports.run.template_summary(&service.name)),
    )
    .await;
    let mut views = Vec::with_capacity(list.len());
    for (service, template) in list.into_iter().zip(templates) {
        match template {
            Ok(template) => views.push(ServiceView { service, template }),
            Err(err) => {
                return Observed::from_error(
                    err,
                    &format!("template of service {}", service.name.service),
                );
            }
        }
    }
    Observed::Ok(views)
}

/// Every repository in `locations` with its images (full profile).
async fn read_repositories(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    locations: &BTreeSet<String>,
) -> Observed<Vec<RepositoryView>> {
    let listed = join_all(
        locations
            .iter()
            .map(|location| ports.ar.list_repositories(project, location)),
    )
    .await;
    let mut repositories = Vec::new();
    for (location, listed) in locations.iter().zip(listed) {
        match listed {
            Ok(found) => repositories.extend(found),
            Err(err) => {
                return Observed::from_error(
                    err,
                    &format!("Artifact Registry repositories in {location}"),
                );
            }
        }
    }
    let images = join_all(
        repositories
            .iter()
            .map(|repository| ports.ar.list_images(&repository.name)),
    )
    .await;
    let mut views = Vec::with_capacity(repositories.len());
    for (repository, images) in repositories.into_iter().zip(images) {
        match images {
            Ok(images) => views.push(RepositoryView { repository, images }),
            Err(err) => {
                return Observed::from_error(
                    err,
                    &format!("images of {}", repository.name.repository),
                );
            }
        }
    }
    Observed::Ok(views)
}

/// CI profile: only the app's repositories `zcd-apps` and `zcd-apps-preview`, in the regions of
/// the app's services and of zcd.toml. A CI identity holds `repoAdmin` on one of them (production
/// on `zcd-apps`, preview runs on `zcd-apps-preview`), so a repository it may not read is
/// skipped; only when it may read none is the rule skipped for permissions.
async fn read_app_repositories(
    ports: AuditPorts<'_>,
    input: &AuditInput,
    services: &Observed<Vec<ServiceView>>,
) -> Observed<Vec<RepositoryView>> {
    let Some(manifest) = input.local.manifest.as_ref() else {
        return Observed::NotApplicable(
            "no zcd.toml: the CI identity reads only its app's repository".to_owned(),
        );
    };
    let preview = preview_service_name(&manifest.name);
    let mut locations: BTreeSet<String> = services
        .ok()
        .into_iter()
        .flatten()
        .filter(|view| {
            view.service.name.service == manifest.name || view.service.name.service == preview
        })
        .map(|view| view.service.name.region.clone())
        .collect();
    locations.extend(manifest.region.clone());
    if locations.is_empty() {
        return Observed::NotApplicable(format!(
            "{} has no service yet and zcd.toml names no region",
            manifest.name
        ));
    }
    let mut views = Vec::new();
    let mut denied: Option<PortError> = None;
    let mut readable = false;
    for location in locations {
        for repository_id in [APP_REPOSITORY, PREVIEW_REPOSITORY] {
            let name = RepositoryName {
                project: input.project.clone(),
                location: location.clone(),
                repository: repository_id.to_owned(),
            };
            let repository = match ports.ar.get_repository(&name).await {
                Ok(Some(repository)) => repository,
                Ok(None) | Err(PortError::NotFound { .. }) => {
                    readable = true;
                    continue;
                }
                Err(err @ PortError::PermissionDenied { .. }) => {
                    denied.get_or_insert(err);
                    continue;
                }
                Err(err) => {
                    return Observed::from_error(err, &format!("repository {repository_id}"));
                }
            };
            match ports.ar.list_images(&name).await {
                Ok(images) => {
                    readable = true;
                    views.push(RepositoryView { repository, images });
                }
                Err(err @ PortError::PermissionDenied { .. }) => {
                    denied.get_or_insert(err);
                }
                Err(err) => {
                    return Observed::from_error(err, &format!("images of {repository_id}"));
                }
            }
        }
    }
    match denied {
        Some(err) if !readable => Observed::from_error(
            err,
            &format!("repositories {APP_REPOSITORY}, {PREVIEW_REPOSITORY}"),
        ),
        _ => Observed::Ok(views),
    }
}

/// Active Secret Manager versions of every zcd project the caller can see, `home` included
/// (rule `secret-versions`; `zcd neon login --store secret-manager` prints the same count
/// before it adds a version).
pub async fn secret_versions_in_zcd_projects(
    projects: &dyn ProjectsApi,
    secrets: &dyn SecretsApi,
    home: &ProjectId,
) -> Observed<Vec<(ProjectId, usize)>> {
    match read_zcd_projects(projects, home).await {
        Observed::Ok(found) => read_secret_versions(secrets, &found).await,
        other => other.blocked(),
    }
}

/// Active Secret Manager versions (enabled or disabled; destroyed ones are free) of every zcd
/// project: the free versions are counted per billing account.
async fn read_secret_versions(
    secrets_api: &dyn SecretsApi,
    projects: &BTreeMap<ProjectId, String>,
) -> Observed<Vec<(ProjectId, usize)>> {
    let counts = join_all(projects.keys().map(|project| async move {
        let secrets = match secrets_api.list_secrets(project).await {
            Ok(secrets) => secrets,
            Err(PortError::ServiceDisabled { .. }) => Vec::new(),
            Err(err) => return Err(Observed::from_error(err, &format!("secrets of {project}"))),
        };
        let versions = join_all(
            secrets
                .iter()
                .map(|secret| secrets_api.list_versions(&secret.name)),
        )
        .await;
        let mut active = 0;
        for (secret, versions) in secrets.iter().zip(versions) {
            match versions {
                Ok(versions) => {
                    active += versions
                        .iter()
                        .filter(|version| version.state != SecretVersionState::Destroyed)
                        .count();
                }
                Err(PortError::NotFound { .. }) => {}
                Err(err) => {
                    return Err(Observed::from_error(
                        err,
                        &format!("versions of secret {} in {project}", secret.name.secret),
                    ));
                }
            }
        }
        Ok((project.clone(), active))
    }))
    .await;
    match counts.into_iter().collect::<Result<Vec<_>, _>>() {
        Ok(counts) => Observed::Ok(counts),
        Err(failed) => failed,
    }
}

/// Every active zcd project (label `zcd-host`) with its services region; the audited project
/// is always included. The cross-project rules (`ar-total`, `scheduler-jobs`,
/// `secret-versions`) read only these projects, never others.
async fn read_zcd_projects(
    projects_api: &dyn ProjectsApi,
    audited: &ProjectId,
) -> Observed<BTreeMap<ProjectId, String>> {
    let projects = match projects_api.search_by_label(LABEL_HOST, None).await {
        Ok(projects) => projects,
        Err(err) => return Observed::from_error(err, "zcd projects"),
    };
    let mut regions: BTreeMap<ProjectId, String> = projects
        .into_iter()
        .filter(|project| project.state == ProjectState::Active)
        .map(|project| {
            let region = project
                .labels
                .get(LABEL_REGION)
                .cloned()
                .unwrap_or_else(|| DEFAULT_REGION.to_owned());
            (project.id, region)
        })
        .collect();
    regions
        .entry(audited.clone())
        .or_insert_with(|| DEFAULT_REGION.to_owned());
    Observed::Ok(regions)
}

/// Stored AR bytes of every zcd project, in its services region and in `us-central1`
/// (kill-switch image).
async fn read_ar_total(
    ports: AuditPorts<'_>,
    regions: &BTreeMap<ProjectId, String>,
) -> Observed<Vec<(ProjectId, u64)>> {
    let sizes = join_all(regions.iter().map(|(project, region)| async move {
        let locations: BTreeSet<&str> = [region.as_str(), KILLSWITCH_REGION].into();
        let listed = join_all(
            locations
                .iter()
                .map(|location| ports.ar.list_repositories(project, location)),
        )
        .await;
        let mut total = 0u64;
        for (location, listed) in locations.iter().zip(listed) {
            match listed {
                Ok(repositories) => {
                    total += repositories.iter().map(|r| r.size_bytes).sum::<u64>();
                }
                Err(err) => {
                    return Err(Observed::from_error(
                        err,
                        &format!("Artifact Registry of {project} in {location}"),
                    ));
                }
            }
        }
        Ok((project.clone(), total))
    }))
    .await;
    match sizes.into_iter().collect::<Result<Vec<_>, _>>() {
        Ok(sizes) => Observed::Ok(sizes),
        Err(failed) => failed,
    }
}

/// The zcd budget on the project's billing account (display name `zcd budget <project>`).
async fn read_budget(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    billing: &Observed<crate::ports::BillingInfo>,
) -> Observed<Option<crate::ports::Budget>> {
    let info = match billing {
        Observed::Ok(info) => info,
        other => return other.blocked(),
    };
    let account = match (&info.account, info.enabled) {
        (Some(account), true) => account,
        _ => {
            return Observed::NotApplicable(
                "billing is not linked: nothing can be billed".to_owned(),
            );
        }
    };
    let name = budget_display_name(project);
    match ports.budgets.list_budgets(account).await {
        Ok(budgets) => {
            let mut found: Vec<_> = budgets
                .into_iter()
                .filter(|budget| budget.display_name == name)
                .collect();
            match found.len() {
                0 => Observed::Ok(None),
                1 => Observed::Ok(found.pop()),
                count => Observed::Failed(format!(
                    "{count} budgets are named `{name}`; run `zcd init --project {project}`"
                )),
            }
        }
        Err(err) => Observed::from_error(err, &format!("budgets of {}", account.0)),
    }
}

async fn read_state(ports: AuditPorts<'_>, object: &ObjectName) -> Observed<StateObject> {
    match ports.objects.read(object).await {
        Ok(None) => Observed::Ok(StateObject::Missing),
        Ok(Some(stored)) => Observed::Ok(match KsState::parse(&stored.bytes) {
            Ok(state) => StateObject::Present(Box::new(state)),
            Err(err) => StateObject::Corrupt(err.to_string()),
        }),
        Err(err) => Observed::from_error(err, &format!("gs://{}/{}", object.bucket, object.object)),
    }
}

/// Run targets of each site's newest release with a version (a `SITE_DISABLE` release of the
/// kill switch has none, so the release before it counts).
async fn read_routes(ports: AuditPorts<'_>, project: &ProjectId) -> Observed<Vec<RoutedService>> {
    let sites = match ports.hosting.list_sites(project).await {
        Ok(sites) => sites,
        Err(err) => return Observed::from_error(err, "Hosting sites"),
    };
    let per_site = join_all(sites.iter().map(|site| async move {
        let releases = match ports.hosting.list_releases(&site.id).await {
            Ok(releases) => releases,
            Err(err) => {
                return Err(Observed::from_error(
                    err,
                    &format!("releases of site {}", site.id.0),
                ));
            }
        };
        let Some(version) = releases.into_iter().find_map(|release| release.version) else {
            return Ok(Vec::new());
        };
        let config = match ports.hosting.get_version(&version).await {
            Ok(Some(version)) => version.config,
            Ok(None) => return Ok(Vec::new()),
            Err(err) => {
                return Err(Observed::from_error(err, &format!("version {}", version.0)));
            }
        };
        Ok(config
            .rewrites
            .into_iter()
            .filter_map(|rewrite| match rewrite.target {
                RewriteTarget::Run { service_id, region } => Some(RoutedService {
                    site: site.id.clone(),
                    service_id,
                    region,
                }),
                _ => None,
            })
            .collect::<Vec<_>>())
    }))
    .await;
    let mut routes = Vec::new();
    for site in per_site {
        match site {
            Ok(found) => routes.extend(found),
            Err(failed) => return failed,
        }
    }
    Observed::Ok(routes)
}

async fn read_sa_keys(ports: AuditPorts<'_>, project: &ProjectId) -> Observed<Vec<AccountKeys>> {
    let accounts = match ports.iam.list_service_accounts(project).await {
        Ok(accounts) => accounts,
        Err(err) => return Observed::from_error(err, "service accounts"),
    };
    let keys = join_all(
        accounts
            .iter()
            .map(|account| ports.iam.list_user_managed_keys(project, &account.email)),
    )
    .await;
    let mut out = Vec::with_capacity(accounts.len());
    for (account, keys) in accounts.into_iter().zip(keys) {
        match keys {
            Ok(keys) => out.push(AccountKeys {
                email: account.email,
                keys,
            }),
            Err(err) => {
                return Observed::from_error(err, &format!("keys of {}", account.email));
            }
        }
    }
    Observed::Ok(out)
}

/// The state bucket's metadata and that of `killswitch/state.json` (reads `zcd init` makes too:
/// `storage.buckets.get`, `storage.objects.get`).
async fn read_state_bucket(
    ports: AuditPorts<'_>,
    number: ProjectNumber,
) -> Observed<StateBucketView> {
    let name = state_bucket(number);
    let bucket = match ports.buckets.get_bucket(&name).await {
        Ok(bucket) => bucket,
        Err(err) => return Observed::from_error(err, &format!("bucket gs://{name}")),
    };
    let object = match &bucket {
        None => None,
        Some(_) => match ports.buckets.object_info(&state_object(number)).await {
            Ok(info) => info,
            Err(err) => {
                return Observed::from_error(
                    err,
                    &format!("metadata of gs://{name}/{STATE_OBJECT}"),
                );
            }
        },
    };
    Observed::Ok(StateBucketView {
        name,
        bucket,
        object,
    })
}

async fn read_bucket_policies(
    ports: AuditPorts<'_>,
    buckets: &[String],
) -> Observed<Vec<BucketPolicy>> {
    let policies = join_all(
        buckets
            .iter()
            .map(|bucket| ports.buckets.get_bucket_policy(bucket)),
    )
    .await;
    let mut out = Vec::with_capacity(buckets.len());
    for (bucket, policy) in buckets.iter().zip(policies) {
        let policy = match policy {
            Ok(policy) => Some(policy),
            Err(PortError::NotFound { .. }) => None,
            Err(err) => {
                return Observed::from_error(err, &format!("IAM policy of gs://{bucket}"));
            }
        };
        out.push(BucketPolicy {
            bucket: bucket.clone(),
            policy,
        });
    }
    Observed::Ok(out)
}

/// The WIF providers of every app the audit knows: the `name` of zcd.toml and the
/// `zcd-project` label of each Cloud Run service (one provider per app, `zcd ci`). Missing
/// providers are left out (the app has no CI), and so are label values that are no app name
/// (`zcd ci` made no provider for them).
async fn read_wif(
    ports: AuditPorts<'_>,
    input: &AuditInput,
    services: &Observed<Vec<ServiceView>>,
) -> Observed<Vec<crate::ports::WorkloadIdentityProvider>> {
    let mut apps: BTreeSet<&str> = services
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|view| view.service.labels.get(LABEL_PROJECT).map(String::as_str))
        .filter(|app| check_app(app).is_ok())
        .collect();
    apps.extend(input.local.manifest.as_ref().map(|m| m.name.as_str()));
    let names: Vec<_> = apps
        .into_iter()
        .map(|app| app_wif_provider(&input.project, app))
        .collect();
    let providers = join_all(names.iter().map(|name| ports.wif.get_provider(name))).await;
    let mut out = Vec::new();
    for (name, provider) in names.iter().zip(providers) {
        match provider {
            Ok(Some(provider)) => out.push(provider),
            Ok(None) | Err(PortError::NotFound { .. }) => {}
            Err(err) => return Observed::from_error(err, &format!("WIF provider {name}")),
        }
    }
    Observed::Ok(out)
}

/// Every secret with its IAM policy, the annotations of the apps' GitHub token secrets
/// (`zcd-<app>-github-dispatch` labelled for `<app>`), the apps' database secrets with their
/// versions and the app secrets with their active versions, from the same listing.
async fn read_secrets(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    services: &Observed<Vec<ServiceView>>,
) -> (
    Observed<Vec<(crate::ports::SecretName, crate::ports::IamPolicy)>>,
    Observed<BTreeMap<String, crate::ports::Annotations>>,
    Observed<Vec<DatabaseSecret>>,
    Observed<Vec<AppSecretView>>,
) {
    let secrets = match ports.secrets.list_secrets(project).await {
        Ok(secrets) => secrets,
        Err(err) => {
            let failed: Observed<()> = Observed::from_error(err, "secrets");
            return (
                failed.blocked(),
                failed.blocked(),
                failed.blocked(),
                failed.blocked(),
            );
        }
    };
    let mut tokens = BTreeMap::new();
    for secret in &secrets {
        if let Some(app) = secret.labels.get(LABEL_PROJECT)
            && secret.name.secret == dispatch::token_secret_id(app)
        {
            tokens.insert(app.clone(), secret.annotations.clone());
        }
    }
    let policies = join_all(
        secrets
            .iter()
            .map(|secret| ports.secrets.get_secret_policy(&secret.name)),
    )
    .await;
    let mut out = Vec::with_capacity(secrets.len());
    let mut databases: Vec<(String, Option<String>, crate::ports::SecretName)> = Vec::new();
    let mut app_secrets: Vec<(String, String, crate::ports::Secret)> = Vec::new();
    for (secret, policy) in secrets.into_iter().zip(policies) {
        if let Some((app, env)) = app_secret_of(&secret) {
            app_secrets.push((app.to_owned(), env.to_owned(), secret.clone()));
        } else if let Some(app) = bundle_app_of(&secret) {
            app_secrets.push((app.to_owned(), BUNDLE_ENV.to_owned(), secret.clone()));
        }
        if let Some(app) = database_secret_app(&secret) {
            databases.push((
                app.to_owned(),
                secret.annotations.get(ANNOTATION_NEON_PROJECT).cloned(),
                secret.name.clone(),
            ));
        }
        match policy {
            Ok(policy) => out.push((secret.name, policy)),
            Err(err) => {
                let failed: Observed<()> = Observed::from_error(
                    err,
                    &format!("IAM policy of secret {}", secret.name.secret),
                );
                return (
                    failed.blocked(),
                    Observed::Ok(tokens),
                    failed.blocked(),
                    failed.blocked(),
                );
            }
        }
    }
    let (database_secrets, app_secrets) = join(
        read_database_versions(ports, project, databases, &out, services),
        read_app_secret_versions(ports, app_secrets, &out),
    )
    .await;
    (
        Observed::Ok(out),
        Observed::Ok(tokens),
        database_secrets,
        app_secrets,
    )
}

/// The active versions of each app secret, with its policy from `policies`.
async fn read_app_secret_versions(
    ports: AuditPorts<'_>,
    found: Vec<(String, String, crate::ports::Secret)>,
    policies: &[(crate::ports::SecretName, crate::ports::IamPolicy)],
) -> Observed<Vec<AppSecretView>> {
    let versions = join_all(
        found
            .iter()
            .map(|(_, _, secret)| ports.secrets.list_versions(&secret.name)),
    )
    .await;
    let mut out = Vec::with_capacity(found.len());
    for ((app, env, secret), versions) in found.into_iter().zip(versions) {
        let name = secret.name.clone();
        let versions = match versions {
            Ok(versions) => versions,
            Err(PortError::NotFound { .. }) => continue,
            Err(err) => {
                return Observed::from_error(err, &format!("versions of secret {}", name.secret));
            }
        };
        let policy = policies
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, policy)| policy.clone())
            .unwrap_or_default();
        let bundle = env == BUNDLE_ENV;
        let keys = if bundle {
            versions
                .iter()
                .max_by_key(|version| version.name.version.parse::<u64>().unwrap_or(0))
                .and_then(|newest| bundle_keys(&secret, &newest.name.version))
        } else {
            None
        };
        out.push(AppSecretView {
            app,
            env,
            bundle,
            keys,
            active: versions
                .iter()
                .filter(|version| version.state != SecretVersionState::Destroyed)
                .count(),
            name,
            policy,
        });
    }
    Observed::Ok(out)
}

/// The versions of each database secret, with its policy from `policies`.
async fn read_database_versions(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    databases: Vec<(String, Option<String>, crate::ports::SecretName)>,
    policies: &[(crate::ports::SecretName, crate::ports::IamPolicy)],
    services: &Observed<Vec<ServiceView>>,
) -> Observed<Vec<DatabaseSecret>> {
    // The apps' production services name their CI identities (`run.developer`).
    let services: Vec<crate::ports::Service> = match services {
        _ if databases.is_empty() => Vec::new(),
        Observed::Ok(views) => views.iter().map(|view| view.service.clone()).collect(),
        other => return other.blocked(),
    };
    // Versions and the app's account in parallel: chained reads would add up.
    let (versions, accounts) = join(
        join_all(
            databases
                .iter()
                .map(|(_, _, name)| ports.secrets.list_versions(name)),
        ),
        join_all(
            databases
                .iter()
                .map(|(app, _, _)| read_app_account(ports, project, app, &services)),
        ),
    )
    .await;
    let mut out = Vec::with_capacity(databases.len());
    for (((app, neon_project, name), versions), account) in
        databases.into_iter().zip(versions).zip(accounts)
    {
        let versions = match versions {
            Ok(versions) => versions,
            Err(err) => {
                return Observed::from_error(err, &format!("versions of secret {}", name.secret));
            }
        };
        let count = |state| versions.iter().filter(|v| v.state == state).count();
        let latest = versions
            .iter()
            .max_by_key(|v| v.name.version.parse::<u64>().unwrap_or(0))
            .map(|v| (v.name.version.clone(), v.state));
        let policy = policies
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, policy)| policy.clone())
            .unwrap_or_default();
        let account = match account {
            Ok(account) => account,
            Err((err, what)) => return Observed::from_error(err, &what),
        };
        out.push(DatabaseSecret {
            account,
            enabled: count(SecretVersionState::Enabled),
            disabled: count(SecretVersionState::Disabled),
            latest,
            app,
            neon_project,
            name,
            policy,
        });
    }
    Observed::Ok(out)
}

/// The own accounts that production services run as: every app whose labelled service runs as
/// [`app_runtime_account`] of that app.
async fn read_own_accounts(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    services: &Observed<Vec<ServiceView>>,
) -> Observed<Vec<crate::audit::OwnAccount>> {
    let views = match services {
        Observed::Ok(views) => views,
        other => return other.blocked(),
    };
    let mut apps = BTreeSet::new();
    for view in views {
        let (Some(template), Some(owner)) =
            (&view.template, view.service.labels.get(LABEL_PROJECT))
        else {
            continue;
        };
        if template.service_account.as_deref().is_some_and(|actual| {
            actual.eq_ignore_ascii_case(&app_runtime_account(project, owner).email())
        }) {
            apps.insert(owner.clone());
        }
    }
    let plain: Vec<crate::ports::Service> = views.iter().map(|view| view.service.clone()).collect();
    let reads = join_all(
        apps.iter()
            .map(|app| read_app_account(ports, project, app, &plain)),
    )
    .await;
    let mut out = Vec::with_capacity(apps.len());
    for (app, read) in apps.into_iter().zip(reads) {
        match read {
            Ok(account) => out.push(crate::audit::OwnAccount { app, account }),
            Err((err, what)) => return Observed::from_error(err, &what),
        }
    }
    Observed::Ok(out)
}

/// The own runtime account of `app` with its policy and the CI identities of the app's
/// production service; `None` when the account does not exist.
async fn read_app_account(
    ports: AuditPorts<'_>,
    project: &ProjectId,
    app: &str,
    services: &[crate::ports::Service],
) -> Result<Option<AppAccount>, (crate::ports::PortError, String)> {
    let name = app_runtime_account(project, app);
    let email = name.email();
    let production: Vec<&crate::ports::Service> = services
        .iter()
        .filter(|service| {
            service.name.service == app
                && service.labels.get(LABEL_PROJECT).map(String::as_str) == Some(app)
        })
        .collect();
    // The three reads at once; the policy of a missing account is not looked at.
    let (found, policy, developers) = futures_util::join!(
        ports.iam.get_service_account(&name),
        ports.iam.get_service_account_policy(&name),
        join_all(
            production
                .iter()
                .map(|service| ports.run.iam_members(&service.name, ROLE_RUN_DEVELOPER)),
        ),
    );
    let Some(found) = found.map_err(|err| (err, format!("service account {email}")))? else {
        return Ok(None);
    };
    let policy = policy.map_err(|err| (err, format!("IAM policy of service account {email}")))?;
    let mut ci = Vec::new();
    for (service, members) in production.iter().zip(developers) {
        ci.extend(members.map_err(|err| {
            (
                err,
                format!("IAM policy of service {}", service.name.service),
            )
        })?);
    }
    Ok(Some(AppAccount {
        email,
        zcd: is_apps_account(&found, app),
        display_name: found.display_name,
        policy,
        ci,
    }))
}

/// One GET of a static app's page under its route, straight from its run.app URL (both
/// profiles: no Google permission is needed).
async fn read_cache_probe(
    ports: AuditPorts<'_>,
    input: &AuditInput,
    services: &Observed<Vec<ServiceView>>,
) -> Observed<CacheProbe> {
    let manifest = match static_app(input.local.manifest.as_ref()) {
        Ok(manifest) => manifest,
        Err(reason) => return Observed::NotApplicable(reason),
    };
    let views = match services {
        Observed::Ok(views) => views,
        other => return other.blocked(),
    };
    let Some(view) = views
        .iter()
        .find(|view| view.service.name.service == manifest.name)
    else {
        return Observed::NotApplicable(format!("{} is not deployed yet", manifest.name));
    };
    if view.service.ingress != Ingress::All {
        return Observed::NotApplicable(format!("{} is not public", manifest.name));
    }
    let Some(uri) = view.service.uri.as_deref() else {
        return Observed::NotApplicable(format!("{} has no URL yet", manifest.name));
    };
    let path = manifest
        .route
        .as_ref()
        .map(|route| route.path.trim().trim_matches('/'))
        .filter(|path| !path.is_empty())
        .map_or_else(String::new, |path| format!("/{path}"));
    let url = format!("{}{path}/", uri.trim_end_matches('/'));
    let request = HttpProbeRequest {
        url: url.clone(),
        basic_auth: None,
    };
    match ports.http.get(&request).await {
        Ok(response) if (200..300).contains(&response.status) => Observed::Ok(CacheProbe {
            url,
            status: response.status,
            cache_control: response.headers.get("cache-control").cloned(),
        }),
        Ok(response) => Observed::Failed(format!("GET {url} answered {}", response.status)),
        Err(err) => Observed::from_error(err, &format!("GET {url}")),
    }
}

/// The `.sha256` objects of the local zcd version and of every workflow pin.
async fn read_dist(
    ports: AuditPorts<'_>,
    bucket: &str,
    input: &AuditInput,
) -> Observed<DistObjects> {
    let objects: Vec<(String, ObjectName)> = dist_versions(&input.local)
        .into_iter()
        .map(|version| {
            let object = ObjectName {
                bucket: bucket.to_owned(),
                object: dist_sha_object(&version),
            };
            (version, object)
        })
        .collect();
    let reads = join_all(objects.iter().map(|(_, object)| ports.objects.read(object))).await;
    let mut sha256 = BTreeMap::new();
    for ((version, object), read) in objects.into_iter().zip(reads) {
        let text = match read {
            Ok(stored) => stored.map(|stored| String::from_utf8_lossy(&stored.bytes).into_owned()),
            Err(PortError::NotFound { .. }) => None,
            Err(err) => {
                return Observed::from_error(err, &format!("gs://{bucket}/{}", object.object));
            }
        };
        // `sha256sum` format: the hash, two spaces, the file name.
        let hash =
            text.and_then(|text| text.split_whitespace().next().map(str::to_ascii_lowercase));
        sha256.insert(version, hash);
    }
    Observed::Ok(DistObjects {
        bucket: bucket.to_owned(),
        sha256,
    })
}
