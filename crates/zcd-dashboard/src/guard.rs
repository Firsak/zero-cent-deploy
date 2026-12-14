//! Port decorators that keep a panel inside its budget and read-only.
//!
//! Every port the dashboard reads through is wrapped in a [`Guard`]:
//! * a read gets until the deadline of its chain of reads ([`Limits::deadline`], 20 s after the
//!   panel, or the shared read, started); a call still open then fails with
//!   [`PortError::Unavailable`] ("no answer within 20 s"), and the inventory and the audit turn
//!   that into a warning or an unknown rule like any other failed read;
//! * a mutating method fails with [`PortError::Forbidden`] without being sent: the dashboard has
//!   no code path that changes anything, and this makes it impossible by construction.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use zcd_core::audit::AuditPorts;
use zcd_core::inventory::InventoryPorts;
use zcd_core::ports::{
    Address, Annotations, ArApi, BillingAccount, BillingAccountId, BillingApi, BillingInfo, Bucket,
    BucketSpec, BucketsApi, Budget, BudgetName, BudgetSpec, BudgetsApi, CleanupPolicy, CloudSqlApi,
    ComputeApi, CustomDomain, CustomRole, CustomRoleName, CustomRoleSpec, Disk, DispatchLog,
    DispatchedAfter, DockerImage, FirestoreApi, FirestoreDatabase, Firewall, Generation,
    HostingApi, HostingConfig, HostingVersion, HostingVersionInfo, HttpProbe, HttpProbeRequest,
    HttpProbeResponse, IamApi, IamPolicy, Ingress, Instance, InstanceName, JobName, Labels,
    LogBucket, LoggingApi, Money, MonitoringApi, NeonApi, NeonBranch, NeonProject, Network,
    NewDatabase, NewFirewall, NewInstance, NewInternalAddress, NewProject, NewService,
    NewServiceAccount, NewSqlInstance, NewSubnetwork, ObjectInfo, ObjectName, OidcProviderSpec,
    PortError, Principal, Project, ProjectId, ProjectsApi, Release, Repository, RepositoryName,
    Revision, RevisionName, RevisionTemplate, Router, RulesFile, RulesRelease, Ruleset, RunApi,
    RunMeter, SchedulerApi, SchedulerJob, SchedulerJobSpec, Secret, SecretName, SecretValue,
    SecretVersion, SecretVersionName, SecretsApi, Service, ServiceAccount, ServiceAccountKey,
    ServiceAccountName, ServiceName, ServiceScaling, ServiceScalingWrite, ServiceState,
    ServiceUsageApi, Site, SiteId, SqlDatabaseVersion, SqlInstance, SqlInstanceName, SqlOperation,
    SqlOperationOutcome, StateStore, StoredObject, Subnetwork, TemplateSummary, TrafficTarget,
    VersionName, WorkloadIdentityApi, WorkloadIdentityPool, WorkloadIdentityPoolName,
    WorkloadIdentityPoolSpec, WorkloadIdentityProvider, WorkloadIdentityProviderName,
    WritePrecondition,
};
use zcd_core::reconcile::init::FixedQuota;

use crate::backend::Reads;

/// How long the chain of reads behind one panel may take.
pub const PANEL_BUDGET: Duration = Duration::from_secs(20);

/// When a chain of reads must be done, and the latency every call waits first (zero for
/// Google; tests of the panel budget simulate API latency with it).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub deadline: tokio::time::Instant,
    pub latency: Duration,
}

impl Limits {
    /// A chain of reads starting now.
    pub fn starting_now(latency: Duration) -> Self {
        Self {
            deadline: tokio::time::Instant::now() + PANEL_BUDGET,
            latency,
        }
    }

    /// Runs one read, failing it at the deadline.
    async fn read<T>(
        self,
        call: impl Future<Output = Result<T, PortError>> + Send,
    ) -> Result<T, PortError> {
        let call = async move {
            if !self.latency.is_zero() {
                tokio::time::sleep(self.latency).await;
            }
            call.await
        };
        tokio::time::timeout_at(self.deadline, call)
            .await
            .unwrap_or_else(|_| Err(timed_out()))
    }
}

/// The error of a call still open at the deadline.
pub(crate) fn timed_out() -> PortError {
    PortError::Unavailable {
        message: format!("no answer within {} s", PANEL_BUDGET.as_secs()),
    }
}

/// The error of every mutating call.
fn read_only() -> PortError {
    PortError::Forbidden {
        message: "the dashboard only reads".to_owned(),
    }
}

/// One port behind the page deadline, its mutating methods refused.
pub(crate) struct Guard<'a, T: ?Sized> {
    inner: &'a T,
    limits: Limits,
}

impl<'a, T: ?Sized> Guard<'a, T> {
    fn new(inner: &'a T, limits: Limits) -> Self {
        Self { inner, limits }
    }
}

/// Implements a port for its [`Guard`]: `read` methods go through [`Limits::read`], `write`
/// methods fail with [`read_only`] and send nothing.
macro_rules! guard {
    (
        $port:ident {
            $(read $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*
            $(write $wname:ident($($warg:ident: $wty:ty),*) -> $wret:ty;)*
        }
    ) => {
        #[async_trait]
        impl<'a> $port for Guard<'a, dyn $port + 'a> {
            $(
                async fn $name(&self, $($arg: $ty),*) -> Result<$ret, PortError> {
                    self.limits.read(self.inner.$name($($arg),*)).await
                }
            )*
            $(
                async fn $wname(&self, $($warg: $wty),*) -> Result<$wret, PortError> {
                    let _ = ($($warg,)*);
                    Err(read_only())
                }
            )*
        }
    };
}

guard!(ProjectsApi {
    read search_by_label(key: &str, value: Option<&str>) -> Vec<Project>;
    read get_project(id: &ProjectId) -> Option<Project>;
    read get_iam_policy(id: &ProjectId) -> IamPolicy;
    write create_project(spec: &NewProject) -> Project;
    write set_labels(id: &ProjectId, labels: &Labels, etag: Option<&str>) -> Project;
    write set_iam_policy(id: &ProjectId, policy: &IamPolicy) -> IamPolicy;
});

guard!(RunApi {
    read list_services(project: &ProjectId) -> Vec<Service>;
    read get_service(name: &ServiceName) -> Option<Service>;
    read iam_members(name: &ServiceName, role: &str) -> Vec<Principal>;
    read template_summary(name: &ServiceName) -> Option<TemplateSummary>;
    read get_revision(name: &RevisionName) -> Option<Revision>;
    read list_revisions(service: &ServiceName) -> Vec<Revision>;
    write create_service(name: &ServiceName, spec: &NewService) -> Service;
    write update_template(
        name: &ServiceName,
        template: &RevisionTemplate,
        traffic: &[TrafficTarget],
        scaling: ServiceScalingWrite
    ) -> Service;
    write set_traffic(name: &ServiceName, traffic: &[TrafficTarget]) -> Service;
    write set_labels(name: &ServiceName, labels: &Labels) -> Service;
    write set_ingress(name: &ServiceName, ingress: Ingress) -> Service;
    write set_scaling(name: &ServiceName, scaling: &ServiceScaling) -> Service;
    write delete_service(name: &ServiceName) -> ();
    write add_iam_binding(name: &ServiceName, role: &str, member: &Principal) -> ();
    write remove_iam_binding(name: &ServiceName, role: &str, member: &Principal) -> ();
});

guard!(HostingApi {
    read list_sites(project: &ProjectId) -> Vec<Site>;
    read current_release(site: &SiteId) -> Option<Release>;
    read get_version(version: &VersionName) -> Option<HostingVersion>;
    read site_file_count(version: &HostingVersion) -> u64;
    read get_custom_domain(site: &SiteId, domain: &str) -> Option<CustomDomain>;
    read list_versions(site: &SiteId) -> Vec<HostingVersionInfo>;
    read list_releases(site: &SiteId) -> Vec<Release>;
    read list_custom_domains(project: &ProjectId, site: &SiteId) -> Vec<CustomDomain>;
    write create_site(project: &ProjectId, site: &SiteId) -> Site;
    write create_version(site: &SiteId, config: &HostingConfig) -> VersionName;
    write release(site: &SiteId, version: &VersionName) -> Release;
    write disable_site(site: &SiteId) -> Release;
    write create_custom_domain(site: &SiteId, domain: &str) -> CustomDomain;
    write delete_version(version: &VersionName) -> ();
});

guard!(ComputeApi {
    read list_instances(project: &ProjectId) -> Vec<Instance>;
    read list_disks(project: &ProjectId) -> Vec<Disk>;
    read get_instance(name: &InstanceName) -> Option<Instance>;
    read instance_labels(name: &InstanceName) -> Option<(Labels, String)>;
    read instance_metadata(name: &InstanceName) -> Option<(BTreeMap<String, String>, String)>;
    read get_disk(project: &ProjectId, zone: &str, disk: &str) -> Option<Disk>;
    read get_network(project: &ProjectId, name: &str) -> Option<Network>;
    read get_subnetwork(project: &ProjectId, region: &str, name: &str) -> Option<Subnetwork>;
    read list_firewalls(project: &ProjectId) -> Vec<Firewall>;
    read get_address(project: &ProjectId, region: &str, name: &str) -> Option<Address>;
    read list_routers(project: &ProjectId) -> Vec<Router>;
    write start_instance(name: &InstanceName) -> ();
    write stop_instance(name: &InstanceName) -> ();
    write set_instance_labels(name: &InstanceName, labels: &Labels, fingerprint: &str) -> ();
    write set_instance_metadata(
        name: &InstanceName,
        items: &BTreeMap<String, String>,
        fingerprint: &str
    ) -> ();
    write insert_instance(spec: &NewInstance) -> ();
    write set_deletion_protection(name: &InstanceName, protect: bool) -> ();
    write delete_instance(name: &InstanceName) -> ();
    write set_disk_auto_delete(name: &InstanceName, device_name: &str, auto_delete: bool) -> ();
    write delete_disk(project: &ProjectId, zone: &str, disk: &str) -> ();
    write insert_network(project: &ProjectId, name: &str, description: &str) -> ();
    write delete_network(project: &ProjectId, name: &str) -> ();
    write insert_subnetwork(project: &ProjectId, spec: &NewSubnetwork) -> ();
    write set_private_google_access(project: &ProjectId, region: &str, name: &str, on: bool) -> ();
    write delete_subnetwork(project: &ProjectId, region: &str, name: &str) -> ();
    write insert_firewall(project: &ProjectId, spec: &NewFirewall) -> ();
    write patch_firewall(project: &ProjectId, spec: &NewFirewall) -> ();
    write delete_firewall(project: &ProjectId, name: &str) -> ();
    write insert_internal_address(project: &ProjectId, spec: &NewInternalAddress) -> ();
    write delete_address(project: &ProjectId, region: &str, name: &str) -> ();
});

guard!(StateStore {
    read read(object: &ObjectName) -> Option<StoredObject>;
    read list(bucket: &str, prefix: &str) -> Vec<ObjectName>;
    write write(
        object: &ObjectName,
        bytes: &[u8],
        precondition: WritePrecondition
    ) -> Generation;
});

guard!(FirestoreApi {
    read list_databases(project: &ProjectId) -> Vec<FirestoreDatabase>;
    read get_database(project: &ProjectId, database: &str) -> Option<FirestoreDatabase>;
    read get_release(project: &ProjectId, release: &str) -> Option<RulesRelease>;
    read get_ruleset(project: &ProjectId, ruleset: &str) -> Option<Ruleset>;
    write create_database(
        project: &ProjectId,
        database: &str,
        spec: &NewDatabase
    ) -> FirestoreDatabase;
    write set_delete_protection(
        project: &ProjectId,
        database: &str,
        enabled: bool
    ) -> FirestoreDatabase;
    write delete_database(project: &ProjectId, database: &str) -> ();
    write create_ruleset(project: &ProjectId, files: &[RulesFile]) -> Ruleset;
    write create_release(project: &ProjectId, release: &str, ruleset: &str) -> RulesRelease;
    write update_release(project: &ProjectId, release: &str, ruleset: &str) -> RulesRelease;
});

guard!(NeonApi {
    read list_projects() -> Vec<NeonProject>;
    read list_branches(project_id: &str) -> Vec<NeonBranch>;
    // A connection string is a credential: the dashboard never asks for one.
    write connection_uri(project_id: &str, branch_id: Option<&str>) -> SecretValue;
});

guard!(MonitoringApi {
    read run_request_count(service: &ServiceName, window: Duration) -> u64;
    read run_success_count(service: &ServiceName, window: Duration) -> u64;
    read hosting_sent_bytes(project: &ProjectId, window: Duration) -> u64;
    read run_usage(project: &ProjectId, meter: RunMeter, window: Duration) -> u64;
});

guard!(BillingApi {
    read billing_info(project: &ProjectId) -> BillingInfo;
    read list_billing_accounts() -> Vec<BillingAccount>;
    read count_linked_projects(account: &BillingAccountId) -> usize;
    write link_billing(project: &ProjectId, account: &BillingAccountId) -> BillingInfo;
});

guard!(BudgetsApi {
    read list_budgets(account: &BillingAccountId) -> Vec<Budget>;
    write create_budget(account: &BillingAccountId, spec: &BudgetSpec) -> Budget;
    write set_budget_amount(budget: &BudgetName, amount: &Money) -> Budget;
    write update_budget(budget: &BudgetName, spec: &BudgetSpec) -> Budget;
});

guard!(ArApi {
    read get_repository(name: &RepositoryName) -> Option<Repository>;
    read list_images(name: &RepositoryName) -> Vec<DockerImage>;
    read tag_digest(name: &RepositoryName, package: &str, tag: &str) -> Option<String>;
    read list_repositories(project: &ProjectId, location: &str) -> Vec<Repository>;
    read get_repository_policy(name: &RepositoryName) -> IamPolicy;
    write create_repository(name: &RepositoryName, cleanup: &CleanupPolicy) -> Repository;
    write set_cleanup_policy(name: &RepositoryName, cleanup: &CleanupPolicy) -> Repository;
    write delete_image(name: &RepositoryName, package: &str, digest: &str) -> ();
    write delete_package(name: &RepositoryName, package: &str) -> ();
    write set_repository_policy(name: &RepositoryName, policy: &IamPolicy) -> IamPolicy;
});

guard!(BucketsApi {
    read get_bucket(name: &str) -> Option<Bucket>;
    read get_bucket_policy(bucket: &str) -> IamPolicy;
    read object_info(object: &ObjectName) -> Option<ObjectInfo>;
    write create_bucket(project: &ProjectId, spec: &BucketSpec) -> Bucket;
    write set_bucket_policy(bucket: &str, policy: &IamPolicy) -> IamPolicy;
    write upload_object(
        object: &ObjectName,
        bytes: &[u8],
        content_type: &str,
        precondition: Option<WritePrecondition>
    ) -> Generation;
});

guard!(ServiceUsageApi {
    read service_state(project: &ProjectId, service: &str) -> ServiceState;
    read list_enabled(project: &ProjectId) -> std::collections::BTreeSet<String>;
    write batch_enable(project: &ProjectId, services: &[String]) -> ();
});

guard!(LoggingApi {
    read default_bucket(project: &ProjectId) -> LogBucket;
    read dispatch_refusals(service: &ServiceName, since: std::time::SystemTime) -> DispatchLog;
    read dispatched_after(service: &ServiceName, app: &str, after: std::time::SystemTime) -> DispatchedAfter;
    write set_default_retention(project: &ProjectId, days: u32) -> LogBucket;
});

guard!(IamApi {
    read get_service_account(name: &ServiceAccountName) -> Option<ServiceAccount>;
    read get_custom_role(name: &CustomRoleName) -> Option<CustomRole>;
    read get_service_account_policy(name: &ServiceAccountName) -> IamPolicy;
    read list_service_accounts(project: &ProjectId) -> Vec<ServiceAccount>;
    read list_user_managed_keys(project: &ProjectId, email: &str) -> Vec<ServiceAccountKey>;
    write create_service_account(
        name: &ServiceAccountName,
        spec: &NewServiceAccount
    ) -> ServiceAccount;
    write create_custom_role(name: &CustomRoleName, spec: &CustomRoleSpec) -> CustomRole;
    write update_custom_role(
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
        etag: Option<&str>
    ) -> CustomRole;
    write set_service_account_policy(
        name: &ServiceAccountName,
        policy: &IamPolicy
    ) -> IamPolicy;
    write delete_service_account(name: &ServiceAccountName) -> ();
});

guard!(WorkloadIdentityApi {
    read get_pool(name: &WorkloadIdentityPoolName) -> Option<WorkloadIdentityPool>;
    read get_provider(name: &WorkloadIdentityProviderName) -> Option<WorkloadIdentityProvider>;
    read list_providers(pool: &WorkloadIdentityPoolName) -> Vec<WorkloadIdentityProvider>;
    write create_pool(
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec
    ) -> WorkloadIdentityPool;
    write update_pool(
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec
    ) -> WorkloadIdentityPool;
    write undelete_pool(name: &WorkloadIdentityPoolName) -> WorkloadIdentityPool;
    write create_provider(
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec
    ) -> WorkloadIdentityProvider;
    write update_provider(
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec
    ) -> WorkloadIdentityProvider;
    write undelete_provider(name: &WorkloadIdentityProviderName) -> WorkloadIdentityProvider;
    write delete_provider(name: &WorkloadIdentityProviderName) -> ();
});

guard!(SecretsApi {
    read get_secret(name: &SecretName) -> Option<Secret>;
    read list_versions(name: &SecretName) -> Vec<SecretVersion>;
    read list_secrets(project: &ProjectId) -> Vec<Secret>;
    read get_secret_policy(name: &SecretName) -> IamPolicy;
    write create_secret(name: &SecretName, labels: &Labels) -> Secret;
    write add_version(name: &SecretName, value: &SecretValue) -> SecretVersionName;
    write destroy_version(version: &SecretVersionName) -> ();
    write delete_secret(name: &SecretName) -> ();
    write grant_accessor(name: &SecretName, member: &Principal) -> ();
    write set_secret_policy(name: &SecretName, policy: &IamPolicy) -> IamPolicy;
    write set_annotations(name: &SecretName, annotations: &Annotations) -> Secret;
    write merge_annotations(name: &SecretName, annotations: &Annotations) -> Secret;
    // Not a change, but the dashboard never reads a secret's payload either: refused the same
    // way.
    write access_version(version: &SecretVersionName) -> SecretValue;
});

guard!(SchedulerApi {
    read list_jobs(project: &ProjectId, location: &str) -> Vec<SchedulerJob>;
    read list_all_jobs(project: &ProjectId) -> Vec<SchedulerJob>;
    read get_job(name: &JobName) -> Option<SchedulerJob>;
    write create_job(name: &JobName, spec: &SchedulerJobSpec) -> SchedulerJob;
    write update_job(name: &JobName, spec: &SchedulerJobSpec) -> SchedulerJob;
    write delete_job(name: &JobName) -> ();
});

guard!(HttpProbe {
    read get(request: &HttpProbeRequest) -> HttpProbeResponse;
});

guard!(CloudSqlApi {
    read get_instance(name: &SqlInstanceName) -> Option<SqlInstance>;
    read list_database_versions(project: &ProjectId) -> Vec<SqlDatabaseVersion>;
    write create_instance(spec: &NewSqlInstance) -> SqlOperation;
    write wait_operation(operation: &SqlOperation) -> SqlOperationOutcome;
    write set_deletion_protection(name: &SqlInstanceName, on: bool) -> SqlInstance;
    write delete_instance(name: &SqlInstanceName) -> ();
    write create_database(name: &SqlInstanceName, database: &str) -> ();
    write delete_database(name: &SqlInstanceName, database: &str) -> ();
    write create_user(name: &SqlInstanceName, user: &str, password: &SecretValue) -> ();
    write set_user_password(name: &SqlInstanceName, user: &str, password: &SecretValue) -> ();
    write export_database(name: &SqlInstanceName, database: &str, gs_uri: &str) -> SqlOperation;
});

/// Every port of one [`Reads`] behind its guard.
pub(crate) struct Guarded<'a> {
    projects: Guard<'a, dyn ProjectsApi + 'a>,
    run: Guard<'a, dyn RunApi + 'a>,
    hosting: Guard<'a, dyn HostingApi + 'a>,
    billing: Guard<'a, dyn BillingApi + 'a>,
    budgets: Guard<'a, dyn BudgetsApi + 'a>,
    ar: Guard<'a, dyn ArApi + 'a>,
    objects: Guard<'a, dyn StateStore + 'a>,
    buckets: Guard<'a, dyn BucketsApi + 'a>,
    monitoring: Guard<'a, dyn MonitoringApi + 'a>,
    service_usage: Guard<'a, dyn ServiceUsageApi + 'a>,
    logging: Guard<'a, dyn LoggingApi + 'a>,
    compute: Guard<'a, dyn ComputeApi + 'a>,
    iam: Guard<'a, dyn IamApi + 'a>,
    wif: Guard<'a, dyn WorkloadIdentityApi + 'a>,
    secrets: Guard<'a, dyn SecretsApi + 'a>,
    scheduler: Guard<'a, dyn SchedulerApi + 'a>,
    http: Guard<'a, dyn HttpProbe + 'a>,
    firestore: Option<Guard<'a, dyn FirestoreApi + 'a>>,
    neon: Option<Guard<'a, dyn NeonApi + 'a>>,
    cloudsql: Option<Guard<'a, dyn CloudSqlApi + 'a>>,
}

impl<'a> Guarded<'a> {
    /// The ports of `reads`, each behind `limits`.
    pub fn new(reads: &'a dyn Reads, limits: Limits) -> Self {
        let ports = reads.ports();
        Self {
            projects: Guard::new(ports.projects, limits),
            run: Guard::new(ports.run, limits),
            hosting: Guard::new(ports.hosting, limits),
            billing: Guard::new(ports.billing, limits),
            budgets: Guard::new(ports.budgets, limits),
            ar: Guard::new(ports.ar, limits),
            objects: Guard::new(ports.objects, limits),
            buckets: Guard::new(ports.buckets, limits),
            monitoring: Guard::new(ports.monitoring, limits),
            service_usage: Guard::new(ports.service_usage, limits),
            logging: Guard::new(ports.logging, limits),
            compute: Guard::new(ports.compute, limits),
            iam: Guard::new(ports.iam, limits),
            wif: Guard::new(ports.wif, limits),
            secrets: Guard::new(ports.secrets, limits),
            scheduler: Guard::new(ports.scheduler, limits),
            http: Guard::new(ports.http, limits),
            firestore: reads
                .firestore()
                .map(|firestore| Guard::new(firestore, limits)),
            neon: reads.neon().map(|neon| Guard::new(neon, limits)),
            cloudsql: ports.cloudsql.map(|cloudsql| Guard::new(cloudsql, limits)),
        }
    }

    /// The ports of the audit.
    pub fn audit(&self) -> AuditPorts<'_> {
        AuditPorts {
            projects: &self.projects,
            run: &self.run,
            hosting: &self.hosting,
            billing: &self.billing,
            budgets: &self.budgets,
            ar: &self.ar,
            objects: &self.objects,
            buckets: &self.buckets,
            monitoring: &self.monitoring,
            service_usage: &self.service_usage,
            logging: &self.logging,
            compute: &self.compute,
            iam: &self.iam,
            wif: &self.wif,
            secrets: &self.secrets,
            scheduler: &self.scheduler,
            http: &self.http,
            firestore: self
                .firestore
                .as_ref()
                .map(|firestore| firestore as &dyn FirestoreApi),
            // Only the instance of a paid project is read, never changed.
            cloudsql: self
                .cloudsql
                .as_ref()
                .map(|cloudsql| cloudsql as &dyn CloudSqlApi),
        }
    }

    /// The ports of the inventory. The quota project is fixed per [`Reads`], never switched.
    pub fn inventory(&self) -> InventoryPorts<'_> {
        InventoryPorts {
            projects: &self.projects,
            run: &self.run,
            hosting: &self.hosting,
            compute: &self.compute,
            objects: &self.objects,
            firestore: self
                .firestore
                .as_ref()
                .map(|firestore| firestore as &dyn FirestoreApi),
            neon: self.neon.as_ref().map(|neon| neon as &dyn NeonApi),
            secrets: Some(&self.secrets),
            quota: &FixedQuota,
            budgets: Some(zcd_core::inventory::BudgetReads {
                billing: &self.billing,
                budgets: &self.budgets,
            }),
        }
    }

    /// Cloud Monitoring.
    pub fn monitoring(&self) -> &dyn MonitoringApi {
        &self.monitoring
    }
}

#[cfg(test)]
mod tests {
    use zcd_core::ports::{HttpProbeRequest, ProjectNumber};
    use zcd_testkit::{FakeHttpProbe, FakeProjects, FakeStateStore};

    use super::*;

    fn limits(budget: Duration) -> Limits {
        Limits {
            deadline: tokio::time::Instant::now() + budget,
            latency: Duration::ZERO,
        }
    }

    #[tokio::test]
    async fn reads_pass_and_writes_are_refused_without_a_call() {
        let objects = FakeStateStore::new();
        let object = zcd_core::ks_state::state_object(ProjectNumber(1));
        objects.put(&object, b"{}");
        let guard = Guard::new(&objects as &dyn StateStore, limits(PANEL_BUDGET));
        assert!(guard.read(&object).await.expect("read").is_some());
        let err = guard
            .write(&object, b"x", WritePrecondition::DoesNotExist)
            .await
            .expect_err("refused");
        assert!(matches!(err, PortError::Forbidden { .. }), "{err:?}");
        assert_eq!(objects.calls().len(), 1, "only the read reached the fake");

        let projects = FakeProjects::new();
        let guard = Guard::new(&projects as &dyn ProjectsApi, limits(PANEL_BUDGET));
        let err = guard
            .set_iam_policy(
                &ProjectId::parse("zcd-home-4f2a1c").expect("id"),
                &IamPolicy::default(),
            )
            .await
            .expect_err("refused");
        assert_eq!(
            err.to_string(),
            "refused by zcd policy: the dashboard only reads"
        );
        assert!(projects.calls().is_empty());

        let cloudsql = zcd_testkit::FakeCloudSql::new();
        let guard = Guard::new(&cloudsql as &dyn CloudSqlApi, limits(PANEL_BUDGET));
        let name = SqlInstanceName {
            project: ProjectId::parse("zcd-shop-9b8c7d").expect("id"),
            instance: "zcd-shop".to_owned(),
        };
        assert!(guard.get_instance(&name).await.expect("read").is_none());
        let err = guard.delete_instance(&name).await.expect_err("refused");
        assert!(matches!(err, PortError::Forbidden { .. }), "{err:?}");
        assert_eq!(cloudsql.calls().len(), 1, "only the read reached the fake");
    }

    /// An HTTP probe that never answers.
    struct Hanging;

    #[async_trait]
    impl HttpProbe for Hanging {
        async fn get(&self, _: &HttpProbeRequest) -> Result<HttpProbeResponse, PortError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_call_still_open_at_the_deadline_fails() {
        let request = HttpProbeRequest {
            url: "http://127.0.0.1:9/".to_owned(),
            basic_auth: None,
        };
        let started = tokio::time::Instant::now();
        let guard = Guard::new(
            &Hanging as &dyn HttpProbe,
            limits(Duration::from_millis(50)),
        );
        let err = guard.get(&request).await.expect_err("timed out");
        assert_eq!(
            err.to_string(),
            "service unavailable: no answer within 20 s"
        );
        assert!(started.elapsed() < Duration::from_secs(1));

        // Latency counts against the same deadline.
        let probe = FakeHttpProbe::new();
        let slow = Limits {
            deadline: tokio::time::Instant::now() + Duration::from_millis(50),
            latency: Duration::from_millis(200),
        };
        let guard = Guard::new(&probe as &dyn HttpProbe, slow);
        assert!(guard.get(&request).await.is_err());
        assert!(probe.calls().is_empty(), "never sent");
    }
}
