//! In-memory [`RunApi`] with Cloud Run's observable semantics: template
//! patches never touch ingress and set the service-level scaling back to its default (or keep
//! the minimum asked for), replace every container (sidecars as written, unknown ones gone),
//! `set_labels` replaces the whole map, a missing service is `NotFound`. Every template write records an immutable revision (ready by default; a test
//! can mark one failed to model a broken candidate image).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::ports::{
    Ingress, Labels, NewService, PortError, Principal, ProjectId, Revision, RevisionName,
    RevisionReadiness, RevisionTemplate, RunApi, Service, ServiceName, ServiceScaling,
    ServiceScalingWrite, TemplateSummary, TrafficRevision, TrafficStatus, TrafficTarget,
};

use crate::record::{Recorder, lock, recording_api};
use crate::vpc::SubnetHolds;

/// A call to [`FakeRun`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunCall {
    ListServices(ProjectId),
    GetService(ServiceName),
    CreateService {
        name: ServiceName,
        spec: NewService,
    },
    UpdateTemplate {
        name: ServiceName,
        template: RevisionTemplate,
        traffic: Vec<TrafficTarget>,
        scaling: ServiceScalingWrite,
    },
    SetTraffic {
        name: ServiceName,
        traffic: Vec<TrafficTarget>,
    },
    SetLabels {
        name: ServiceName,
        labels: Labels,
    },
    SetIngress {
        name: ServiceName,
        ingress: Ingress,
    },
    SetScaling {
        name: ServiceName,
        scaling: ServiceScaling,
    },
    DeleteService(ServiceName),
    AddIamBinding {
        name: ServiceName,
        role: String,
        member: Principal,
    },
    RemoveIamBinding {
        name: ServiceName,
        role: String,
        member: Principal,
    },
    IamMembers {
        name: ServiceName,
        role: String,
    },
    TemplateSummary(ServiceName),
    GetRevision(RevisionName),
    ListRevisions(ServiceName),
}

struct Entry {
    service: Service,
    template: Option<RevisionTemplate>,
    revisions: u32,
    /// Revision records, oldest first.
    history: Vec<Revision>,
    iam: BTreeMap<String, BTreeSet<Principal>>,
}

impl Entry {
    /// Records a new ready revision created from `template`.
    fn record_revision(&mut self, name: &ServiceName, revision: &str, template: &RevisionTemplate) {
        let created = UNIX_EPOCH + Duration::from_secs(u64::from(self.revisions));
        self.history.push(Revision {
            name: RevisionName {
                service: name.clone(),
                revision: revision.to_owned(),
            },
            readiness: RevisionReadiness::Ready,
            labels: template.labels.clone(),
            image: Some(template.image.clone()),
            created_at: Some(created),
            // What the REST adapter writes for the app container (`PORT` with sidecars).
            env: template.app_env(),
            sidecars: sidecar_names(template),
            unexpected_containers: Vec::new(),
        });
    }
}

fn seeded_history(service: &Service) -> Vec<Revision> {
    service
        .latest_ready_revision
        .iter()
        .map(|revision| Revision {
            name: RevisionName {
                service: service.name.clone(),
                revision: revision.clone(),
            },
            readiness: RevisionReadiness::Ready,
            labels: Labels::new(),
            image: service.image.clone(),
            created_at: Some(UNIX_EPOCH),
            env: Vec::new(),
            sidecars: service.sidecars.clone(),
            unexpected_containers: service.unexpected_containers.clone(),
        })
        .collect()
}

/// Container names of the template's sidecars, as reads report them.
fn sidecar_names(template: &RevisionTemplate) -> Vec<String> {
    template
        .sidecars
        .iter()
        .map(|sidecar| sidecar.name.clone())
        .collect()
}

/// In-memory Cloud Run.
#[derive(Default)]
pub struct FakeRun {
    services: Mutex<BTreeMap<ServiceName, Entry>>,
    /// Subnets the services' Direct VPC egress holds (see [`SubnetHolds`]).
    holds: SubnetHolds,
    recorder: Recorder<RunCall>,
}

recording_api!(FakeRun, RunCall);

/// `NotFound` for a service, with the REST resource name.
pub fn service_not_found(name: &ServiceName) -> PortError {
    PortError::NotFound {
        resource: format!(
            "projects/{}/locations/{}/services/{}",
            name.project, name.region, name.service
        ),
    }
}

fn traffic_statuses(name: &ServiceName, traffic: &[TrafficTarget]) -> Vec<TrafficStatus> {
    traffic
        .iter()
        .map(|target| TrafficStatus {
            target: target.clone(),
            uri: target.tag.as_ref().map(|tag| {
                format!(
                    "https://{tag}---{}-fake.{}.run.app",
                    name.service, name.region
                )
            }),
        })
        .collect()
}

fn latest_100() -> Vec<TrafficTarget> {
    vec![TrafficTarget {
        revision: TrafficRevision::Latest,
        percent: 100,
        tag: None,
    }]
}

impl FakeRun {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Shares `holds` with a [`crate::FakeCompute`], so that a subnet a service sends egress
    /// into cannot be deleted while (or shortly after) it exists.
    pub fn with_subnet_holds(mut self, holds: SubnetHolds) -> Self {
        self.holds = holds;
        self
    }

    /// Seeds an existing service (builder style).
    pub fn with_service(self, service: Service) -> Self {
        self.insert_service(service);
        self
    }

    /// Seeds or replaces a service without recording a call. Its `latest_ready_revision`, if
    /// any, becomes a ready revision record without labels.
    pub fn insert_service(&self, service: Service) {
        let history = seeded_history(&service);
        lock(&self.services).insert(
            service.name.clone(),
            Entry {
                service,
                template: None,
                revisions: 1,
                history,
                iam: BTreeMap::new(),
            },
        );
    }

    /// Seeds or replaces a revision record of an existing service (no call recorded).
    pub fn insert_revision(&self, revision: Revision) {
        if let Some(entry) = lock(&self.services).get_mut(&revision.name.service) {
            entry
                .history
                .retain(|known| known.name.revision != revision.name.revision);
            entry.history.push(revision);
        }
    }

    /// Simulates a revision that failed to start (bad image, crash, failed startup probe): its
    /// readiness becomes [`RevisionReadiness::Failed`] (no call recorded).
    pub fn simulate_revision_failed(&self, name: &RevisionName, message: &str) {
        if let Some(entry) = lock(&self.services).get_mut(&name.service)
            && let Some(revision) = entry
                .history
                .iter_mut()
                .find(|known| known.name.revision == name.revision)
        {
            revision.readiness = RevisionReadiness::Failed {
                message: message.to_owned(),
            };
        }
    }

    /// Current state of a service.
    pub fn service(&self, name: &ServiceName) -> Option<Service> {
        lock(&self.services)
            .get(name)
            .map(|entry| entry.service.clone())
    }

    /// Last template written by `create_service` / `update_template`.
    pub fn template(&self, name: &ServiceName) -> Option<RevisionTemplate> {
        lock(&self.services)
            .get(name)
            .and_then(|entry| entry.template.clone())
    }

    /// Members bound to `role` on the service.
    pub fn iam_members(&self, name: &ServiceName, role: &str) -> Vec<Principal> {
        lock(&self.services)
            .get(name)
            .and_then(|entry| entry.iam.get(role))
            .map(|members| members.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Seeds the template of an existing service, as if zcd had written it (no call recorded).
    pub fn seed_template(&self, name: &ServiceName, template: RevisionTemplate) {
        if let Some(entry) = lock(&self.services).get_mut(name) {
            entry.service.image = Some(template.image.clone());
            entry.service.sidecars = sidecar_names(&template);
            entry.template = Some(template);
        }
    }

    /// Simulates a template edit behind zcd's back, e.g. in the console (no call recorded).
    pub fn simulate_template_change(
        &self,
        name: &ServiceName,
        change: impl FnOnce(&mut RevisionTemplate),
    ) {
        if let Some(entry) = lock(&self.services).get_mut(name)
            && let Some(template) = &mut entry.template
        {
            change(template);
            entry.service.image = Some(template.image.clone());
            entry.service.sidecars = sidecar_names(template);
        }
    }

    /// Simulates the kill switch closing a service behind zcd's back (no call recorded).
    pub fn simulate_ingress_change(&self, name: &ServiceName, ingress: Ingress) {
        if let Some(entry) = lock(&self.services).get_mut(name) {
            entry.service.ingress = ingress;
        }
    }

    /// Simulates a service-level scaling change behind zcd's back: the kill switch, or
    /// `gcloud run services update --min` (no call recorded).
    pub fn simulate_scaling_change(&self, name: &ServiceName, scaling: ServiceScaling) {
        if let Some(entry) = lock(&self.services).get_mut(name) {
            entry.service.scaling = scaling;
        }
    }

    fn with_entry<T>(
        &self,
        name: &ServiceName,
        change: impl FnOnce(&mut Entry) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        let mut services = lock(&self.services);
        let entry = services
            .get_mut(name)
            .ok_or_else(|| service_not_found(name))?;
        change(entry)
    }
}

#[async_trait]
impl RunApi for FakeRun {
    async fn list_services(&self, project: &ProjectId) -> Result<Vec<Service>, PortError> {
        self.recorder
            .enter(RunCall::ListServices(project.clone()))?;
        Ok(lock(&self.services)
            .values()
            .filter(|entry| &entry.service.name.project == project)
            .map(|entry| entry.service.clone())
            .collect())
    }

    async fn get_service(&self, name: &ServiceName) -> Result<Option<Service>, PortError> {
        self.recorder.enter(RunCall::GetService(name.clone()))?;
        Ok(self.service(name))
    }

    async fn create_service(
        &self,
        name: &ServiceName,
        spec: &NewService,
    ) -> Result<Service, PortError> {
        self.recorder.enter(RunCall::CreateService {
            name: name.clone(),
            spec: spec.clone(),
        })?;
        // Like the REST adapter: a template it would refuse is refused here too.
        spec.template.check_sidecars()?;
        let mut services = lock(&self.services);
        if services.contains_key(name) {
            return Err(PortError::AlreadyExists {
                resource: format!(
                    "projects/{}/locations/{}/services/{}",
                    name.project, name.region, name.service
                ),
            });
        }
        let revision = spec
            .template
            .revision
            .clone()
            .unwrap_or_else(|| format!("{}-00001-fak", name.service));
        let service = Service {
            name: name.clone(),
            ingress: spec.ingress,
            labels: spec.labels.clone(),
            uri: Some(format!(
                "https://{}-fake.{}.run.app",
                name.service, name.region
            )),
            latest_ready_revision: Some(revision),
            scaling: Default::default(),
            traffic: traffic_statuses(name, &latest_100()),
            image: Some(spec.template.image.clone()),
            sidecars: sidecar_names(&spec.template),
            unexpected_containers: Vec::new(),
        };
        let mut entry = Entry {
            service: service.clone(),
            template: Some(spec.template.clone()),
            revisions: 1,
            history: Vec::new(),
            iam: BTreeMap::new(),
        };
        if let Some(revision) = &service.latest_ready_revision {
            entry.record_revision(name, revision, &spec.template);
        }
        services.insert(name.clone(), entry);
        if let Some(vpc) = &spec.template.vpc_egress {
            self.holds.hold(name, &vpc.subnetwork);
        }
        Ok(service)
    }

    async fn update_template(
        &self,
        name: &ServiceName,
        template: &RevisionTemplate,
        traffic: &[TrafficTarget],
        scaling: ServiceScalingWrite,
    ) -> Result<Service, PortError> {
        self.recorder.enter(RunCall::UpdateTemplate {
            name: name.clone(),
            template: template.clone(),
            traffic: traffic.to_vec(),
            scaling,
        })?;
        // Like the REST adapter: the template is checked before anything changes.
        template.check_sidecars()?;
        let min_instances = template.kept_instances(scaling)?;
        if let Some(vpc) = &template.vpc_egress
            && lock(&self.services).contains_key(name)
        {
            self.holds.hold(name, &vpc.subnetwork);
        }
        self.with_entry(name, |entry| {
            // Like the REST adapter: more kept instances than the service-level maximum are
            // refused before anything changes.
            if let Some(max) = entry.service.scaling.max_instances
                && max < min_instances
            {
                return Err(PortError::InvalidArgument {
                    message: format!(
                        "{min_instances} kept instances exceed the service-level maximum {max}"
                    ),
                });
            }
            entry.revisions += 1;
            let revision = template
                .revision
                .clone()
                .unwrap_or_else(|| format!("{}-{:05}-fak", name.service, entry.revisions));
            entry.record_revision(name, &revision, template);
            entry.template = Some(template.clone());
            entry.service.image = Some(template.image.clone());
            // The whole template is replaced: containers zcd did not write are gone.
            entry.service.sidecars = sidecar_names(template);
            entry.service.unexpected_containers = Vec::new();
            entry.service.latest_ready_revision = Some(revision);
            // Like the REST adapter: an empty split keeps the current traffic.
            if !traffic.is_empty() {
                entry.service.traffic = traffic_statuses(name, traffic);
            }
            // updateMask=template,scaling: the service-level scaling goes back to automatic with
            // the instances `scaling` keeps (none by default); the adapter sends the maximum the
            // service has back.
            entry.service.scaling = ServiceScaling {
                min_instances,
                max_instances: entry.service.scaling.max_instances,
                ..ServiceScaling::default()
            };
            // Ingress deliberately untouched.
            Ok(entry.service.clone())
        })
    }

    async fn set_traffic(
        &self,
        name: &ServiceName,
        traffic: &[TrafficTarget],
    ) -> Result<Service, PortError> {
        self.recorder.enter(RunCall::SetTraffic {
            name: name.clone(),
            traffic: traffic.to_vec(),
        })?;
        let total: u32 = traffic.iter().map(|t| u32::from(t.percent)).sum();
        if total != 100 {
            return Err(PortError::InvalidArgument {
                message: format!("traffic percentages add up to {total}, not 100"),
            });
        }
        self.with_entry(name, |entry| {
            entry.service.traffic = traffic_statuses(name, traffic);
            Ok(entry.service.clone())
        })
    }

    async fn set_labels(&self, name: &ServiceName, labels: &Labels) -> Result<Service, PortError> {
        self.recorder.enter(RunCall::SetLabels {
            name: name.clone(),
            labels: labels.clone(),
        })?;
        self.with_entry(name, |entry| {
            // Whole-map replacement, exactly like `updateMask=labels`.
            entry.service.labels = labels.clone();
            Ok(entry.service.clone())
        })
    }

    async fn set_ingress(
        &self,
        name: &ServiceName,
        ingress: Ingress,
    ) -> Result<Service, PortError> {
        self.recorder.enter(RunCall::SetIngress {
            name: name.clone(),
            ingress,
        })?;
        self.with_entry(name, |entry| {
            entry.service.ingress = ingress;
            Ok(entry.service.clone())
        })
    }

    async fn set_scaling(
        &self,
        name: &ServiceName,
        scaling: &ServiceScaling,
    ) -> Result<Service, PortError> {
        self.recorder.enter(RunCall::SetScaling {
            name: name.clone(),
            scaling: *scaling,
        })?;
        self.with_entry(name, |entry| {
            entry.service.scaling = *scaling;
            Ok(entry.service.clone())
        })
    }

    async fn delete_service(&self, name: &ServiceName) -> Result<(), PortError> {
        self.recorder.enter(RunCall::DeleteService(name.clone()))?;
        lock(&self.services)
            .remove(name)
            .ok_or_else(|| service_not_found(name))?;
        self.holds.service_deleted(name);
        Ok(())
    }

    async fn add_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError> {
        self.recorder.enter(RunCall::AddIamBinding {
            name: name.clone(),
            role: role.to_owned(),
            member: member.clone(),
        })?;
        self.with_entry(name, |entry| {
            entry
                .iam
                .entry(role.to_owned())
                .or_default()
                .insert(member.clone());
            Ok(())
        })
    }

    async fn remove_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError> {
        self.recorder.enter(RunCall::RemoveIamBinding {
            name: name.clone(),
            role: role.to_owned(),
            member: member.clone(),
        })?;
        self.with_entry(name, |entry| {
            if let Some(members) = entry.iam.get_mut(role) {
                members.remove(member);
                if members.is_empty() {
                    entry.iam.remove(role);
                }
            }
            Ok(())
        })
    }

    async fn iam_members(
        &self,
        name: &ServiceName,
        role: &str,
    ) -> Result<Vec<Principal>, PortError> {
        self.recorder.enter(RunCall::IamMembers {
            name: name.clone(),
            role: role.to_owned(),
        })?;
        self.with_entry(name, |entry| {
            Ok(entry
                .iam
                .get(role)
                .map(|members| members.iter().cloned().collect())
                .unwrap_or_default())
        })
    }

    async fn template_summary(
        &self,
        name: &ServiceName,
    ) -> Result<Option<TemplateSummary>, PortError> {
        self.recorder
            .enter(RunCall::TemplateSummary(name.clone()))?;
        Ok(lock(&self.services).get(name).map(|entry| {
            // A service seeded without a template reports only its image, like a template the
            // fake knows nothing about.
            match &entry.template {
                Some(template) => TemplateSummary {
                    image: Some(template.image.clone()),
                    min_instances: Some(template.min_instances),
                    max_instances: Some(template.max_instances),
                    concurrency: template.concurrency,
                    request_timeout: template.request_timeout,
                    memory: Some(template.memory.clone()),
                    cpu: Some(template.cpu.to_string()),
                    // The REST adapter always writes request-based CPU (`cpuIdle: true`), in
                    // every container.
                    cpu_idle: Some(true),
                    service_account: Some(template.service_account.clone()),
                    env: template.app_env(),
                    vpc_egress: template.vpc_egress.clone(),
                    cloudsql_instances: template.cloudsql_instances.clone(),
                    sidecars: sidecar_names(template),
                    unexpected_containers: Vec::new(),
                },
                None => TemplateSummary {
                    image: entry.service.image.clone(),
                    sidecars: entry.service.sidecars.clone(),
                    unexpected_containers: entry.service.unexpected_containers.clone(),
                    ..TemplateSummary::default()
                },
            }
        }))
    }

    async fn get_revision(&self, name: &RevisionName) -> Result<Option<Revision>, PortError> {
        self.recorder.enter(RunCall::GetRevision(name.clone()))?;
        Ok(lock(&self.services).get(&name.service).and_then(|entry| {
            entry
                .history
                .iter()
                .find(|revision| revision.name.revision == name.revision)
                .cloned()
        }))
    }

    async fn list_revisions(&self, service: &ServiceName) -> Result<Vec<Revision>, PortError> {
        self.recorder
            .enter(RunCall::ListRevisions(service.clone()))?;
        self.with_entry(service, |entry| {
            Ok(entry.history.iter().rev().cloned().collect())
        })
    }
}
