//! [`RunApi`] over the Cloud Run Admin API v2 (REST).
//!
//! Rules observed on the live API, enforced here:
//! * ingress changes only through `updateMask=ingress` ([`RunApi::set_ingress`]); no new revision;
//! * template patches use `updateMask=template,scaling[,traffic]` and the body never contains
//!   `ingress`, so a concurrent kill-switch ingress patch survives a deploy (the etag in the body
//!   is not enforced by Cloud Run, only the mask protects ingress). `scaling` is the
//!   service-level scaling, set to automatic with no instance kept on every deploy, or with the
//!   minimum a paid app keeps (its maximum read first and sent back): instances it keeps are
//!   billed whatever the template says;
//! * the app is `containers[0]`; with sidecars (the maintenance filter) it is named `app`, has no
//!   `ports`, an explicit `PORT` and a TCP startup probe, and the sidecar with a port takes the
//!   requests after it (`dependsOn`). Every container is request-billed (`cpuIdle: true`).
//!   Without sidecars the template is written exactly as before (one unnamed container).
//!   Reads find the app by name: the only container not named `zcd-maintenance` (old revisions
//!   name none); any other container is reported as unexpected;
//! * service-level scaling alone changes through `updateMask=scaling` ([`RunApi::set_scaling`]);
//!   no new revision;
//! * `updateMask=labels` replaces the whole map, so callers merge first
//!   ([`crate::labels::merge_service_labels`]).
//!
//! Mutations return long-running operations; the adapter waits for them ([`crate::lro`]).
//!
//! Revisions (`.../services/{s}/revisions[/{r}]`) are read for the deploy candidate: the
//! `Ready` entry of `conditions` gives the readiness. Shape from the REST reference, not yet seen
//! on a live revision (assumed).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    APP_CONTAINER, ContainerRoles, EnvValue, EnvVar, Ingress, Labels, NewService, PortError,
    Principal, ProjectId, Revision, RevisionName, RevisionReadiness, RevisionTemplate, RunApi,
    SecretName, Service, ServiceName, ServiceScaling, ServiceScalingWrite, Sidecar,
    TemplateSummary, TrafficRevision, TrafficStatus, TrafficTarget, VpcEgress,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::labels;
use crate::lro::{self, Operation};
use crate::wire::{duration_from_wire, duration_to_wire, timestamp_from_wire, unsupported};

/// Highest per-instance request concurrency Cloud Run accepts.
const MAX_CONCURRENCY: u32 = 1000;
/// Longest request timeout Cloud Run accepts.
const MAX_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);
/// Volume of the Cloud SQL connector and where the app's container sees its sockets.
const CLOUDSQL_VOLUME: &str = "cloudsql";
const CLOUDSQL_MOUNT: &str = "/cloudsql";

/// How often an IAM read-modify-write is retried after a concurrent policy change (409 ABORTED).
const IAM_ATTEMPTS: u32 = 3;
/// IAM policy version zcd reads. Conditional bindings exist only in version 3; a lower requested
/// version makes the read fail for a policy that has them, or hides their conditions.
const IAM_POLICY_VERSION: &str = "3";

/// Cloud Run Admin API v2 adapter.
///
/// [`RunApi::list_services`] uses the `locations/-` wildcard: one listing covers every region
/// (verified against the real API on 2026-11-08), so no region list is needed.
pub struct RunRest {
    client: Arc<GcpClient>,
}

impl RunRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().run, "v2/")
    }

    fn service_url(&self, name: &ServiceName) -> Result<Url, PortError> {
        api_url(&self.root()?, &service_path(name)?)
    }

    /// `PATCH ...services/{s}?updateMask=<mask>` with `body`, then waits for the operation.
    async fn patch_service(
        &self,
        name: &ServiceName,
        mask: &str,
        body: Value,
    ) -> Result<Service, PortError> {
        let mut url = self.service_url(name)?;
        url.query_pairs_mut().append_pair("updateMask", mask);
        let operation: Operation = self.client.patch(url, &body).await?;
        self.finish(operation).await
    }

    /// Waits for an operation whose response is a Service and decodes it.
    async fn finish(&self, operation: Operation) -> Result<Service, PortError> {
        let response = lro::wait(&self.client, &self.root()?, operation).await?;
        parse_service(response)
    }

    async fn get_policy(&self, name: &ServiceName) -> Result<Policy, PortError> {
        let mut url = api_url(
            &self.root()?,
            &format!("{}:getIamPolicy", service_path(name)?),
        )?;
        url.query_pairs_mut()
            .append_pair("options.requestedPolicyVersion", IAM_POLICY_VERSION);
        self.client.get(url).await
    }

    async fn set_policy(&self, name: &ServiceName, policy: &Policy) -> Result<(), PortError> {
        let url = api_url(
            &self.root()?,
            &format!("{}:setIamPolicy", service_path(name)?),
        )?;
        let _: Value = self.client.post(url, &json!({ "policy": policy })).await?;
        Ok(())
    }

    /// Read-modify-write of the service IAM policy guarded by its etag; retried when another
    /// writer changed the policy in between (409 ABORTED → [`PortError::Conflict`]).
    async fn edit_policy(
        &self,
        name: &ServiceName,
        edit: impl Fn(&mut Policy) -> bool + Send + Sync,
    ) -> Result<(), PortError> {
        let mut attempt = 1;
        loop {
            let mut policy = self.get_policy(name).await?;
            if !edit(&mut policy) {
                return Ok(()); // already in the wanted state: no write
            }
            match self.set_policy(name, &policy).await {
                Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
                other => return other,
            }
        }
    }
}

#[async_trait]
impl RunApi for RunRest {
    async fn list_services(&self, project: &ProjectId) -> Result<Vec<Service>, PortError> {
        // `-` = every location; each service name still carries its real region.
        let url = api_url(
            &self.root()?,
            &format!("projects/{project}/locations/-/services"),
        )?;
        let mut services = Vec::new();
        self.client
            .get_all_pages(url, |page: ListServicesPage| {
                for raw in page.services {
                    services.push(parse_service(raw)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(services)
    }

    async fn get_service(&self, name: &ServiceName) -> Result<Option<Service>, PortError> {
        let raw: Option<Value> = self.client.get_optional(self.service_url(name)?).await?;
        raw.map(parse_service).transpose()
    }

    async fn create_service(
        &self,
        name: &ServiceName,
        spec: &NewService,
    ) -> Result<Service, PortError> {
        labels::validate(&spec.labels)?;
        let parent = format!(
            "projects/{}/locations/{}/services",
            name.project,
            path_segment("region", &name.region)?
        );
        let mut url = api_url(&self.root()?, &parent)?;
        url.query_pairs_mut()
            .append_pair("serviceId", path_segment("service name", &name.service)?);
        let body = json!({
            "ingress": ingress_to_wire(spec.ingress),
            "labels": spec.labels,
            "template": template_to_wire(&spec.template)?,
        });
        let operation: Operation = self.client.post(url, &body).await?;
        self.finish(operation).await
    }

    async fn update_template(
        &self,
        name: &ServiceName,
        template: &RevisionTemplate,
        traffic: &[TrafficTarget],
        scaling: ServiceScalingWrite,
    ) -> Result<Service, PortError> {
        // Never `ingress` here: a kill switch may have closed the service mid-deploy.
        // Service-level scaling automatic, no instance kept unless `scaling` asks for some (a
        // paid app's minimum): instances kept at the service level are billed around the clock.
        // An empty traffic list keeps the current split instead of sending `traffic: []`, which
        // Cloud Run would read as "100% to the latest revision" and expose an untested candidate.
        // The template is checked before any request. The service-level maximum the service has
        // is sent back, not wiped: Google gives every service one (`maxInstanceCount: 20`,
        // verified live), and it caps a traffic spike.
        let wire_template = template_to_wire(template)?;
        let min_instances = template.kept_instances(scaling)?;
        let max_instances = self
            .get_service(name)
            .await?
            .and_then(|service| service.scaling.max_instances);
        if let Some(max) = max_instances
            && max < min_instances
        {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "{min_instances} kept instances exceed the service-level maximum {max} of {}",
                    name.service
                ),
            });
        }
        let mut body = Map::new();
        body.insert("template".into(), wire_template);
        body.insert(
            "scaling".into(),
            scaling_to_wire(&ServiceScaling {
                min_instances,
                max_instances,
                ..ServiceScaling::default()
            }),
        );
        let mask = if traffic.is_empty() {
            "template,scaling"
        } else {
            body.insert("traffic".into(), traffic_to_wire(traffic)?);
            "template,scaling,traffic"
        };
        self.patch_service(name, mask, Value::Object(body)).await
    }

    async fn set_traffic(
        &self,
        name: &ServiceName,
        traffic: &[TrafficTarget],
    ) -> Result<Service, PortError> {
        if traffic.is_empty() {
            return Err(PortError::InvalidArgument {
                message: "a traffic split needs at least one entry".into(),
            });
        }
        self.patch_service(
            name,
            "traffic",
            json!({ "traffic": traffic_to_wire(traffic)? }),
        )
        .await
    }

    async fn set_labels(&self, name: &ServiceName, labels: &Labels) -> Result<Service, PortError> {
        // The map is sent as is: it is the caller's merge result and may hold labels of
        // other tools that zcd's stricter codec would reject; Google validates them.
        self.patch_service(name, "labels", json!({ "labels": labels }))
            .await
    }

    async fn set_ingress(
        &self,
        name: &ServiceName,
        ingress: Ingress,
    ) -> Result<Service, PortError> {
        self.patch_service(
            name,
            "ingress",
            json!({ "ingress": ingress_to_wire(ingress) }),
        )
        .await
    }

    async fn set_scaling(
        &self,
        name: &ServiceName,
        scaling: &ServiceScaling,
    ) -> Result<Service, PortError> {
        self.patch_service(
            name,
            "scaling",
            json!({ "scaling": scaling_to_wire(scaling) }),
        )
        .await
    }

    async fn delete_service(&self, name: &ServiceName) -> Result<(), PortError> {
        let operation: Operation = self.client.delete(self.service_url(name)?).await?;
        lro::wait(&self.client, &self.root()?, operation).await?;
        Ok(())
    }

    async fn add_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError> {
        self.edit_policy(name, |policy| policy.add(role, &member.0))
            .await
    }

    async fn remove_iam_binding(
        &self,
        name: &ServiceName,
        role: &str,
        member: &Principal,
    ) -> Result<(), PortError> {
        self.edit_policy(name, |policy| policy.remove(role, &member.0))
            .await
    }

    async fn iam_members(
        &self,
        name: &ServiceName,
        role: &str,
    ) -> Result<Vec<Principal>, PortError> {
        let policy = self.get_policy(name).await?;
        Ok(policy
            .bindings
            .iter()
            .filter(|binding| binding.role == role && binding.is_unconditional())
            .flat_map(|binding| binding.members.iter().cloned().map(Principal))
            .collect())
    }

    async fn template_summary(
        &self,
        name: &ServiceName,
    ) -> Result<Option<TemplateSummary>, PortError> {
        let raw: Option<Value> = self.client.get_optional(self.service_url(name)?).await?;
        raw.map(|raw| parse_template_summary(name, raw)).transpose()
    }

    async fn get_revision(&self, name: &RevisionName) -> Result<Option<Revision>, PortError> {
        let url = api_url(
            &self.root()?,
            &format!(
                "{}/revisions/{}",
                service_path(&name.service)?,
                path_segment("revision name", &name.revision)?
            ),
        )?;
        let wire: Option<WireRevision> = self.client.get_optional(url).await?;
        wire.map(|wire| revision_from_wire(&name.service, wire))
            .transpose()
    }

    async fn list_revisions(&self, service: &ServiceName) -> Result<Vec<Revision>, PortError> {
        let url = api_url(
            &self.root()?,
            &format!("{}/revisions", service_path(service)?),
        )?;
        let mut revisions = Vec::new();
        self.client
            .get_all_pages(url, |page: ListRevisionsPage| {
                for wire in page.revisions {
                    revisions.push(revision_from_wire(service, wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        // Newest first; revisions without a creation time sort last.
        revisions.sort_by_key(|revision| std::cmp::Reverse(revision.created_at));
        Ok(revisions)
    }
}

// ---------------------------------------------------------------------------------------------
// Revisions
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListRevisionsPage {
    #[serde(default)]
    revisions: Vec<WireRevision>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRevision {
    name: String,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    create_time: Option<String>,
    #[serde(default)]
    containers: Vec<WireContainer>,
    #[serde(default)]
    conditions: Vec<WireCondition>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCondition {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// Decodes a Cloud Run v2 `Revision` of `service`; one that names another service fails closed.
fn revision_from_wire(service: &ServiceName, wire: WireRevision) -> Result<Revision, PortError> {
    let parts: Vec<&str> = wire.name.split('/').collect();
    let revision = match parts.as_slice() {
        [
            "projects",
            _,
            "locations",
            region,
            "services",
            owner,
            "revisions",
            revision,
        ] if *region == service.region && *owner == service.service && !revision.is_empty() => {
            (*revision).to_owned()
        }
        _ => {
            return Err(unsupported(format!(
                "`{}` is not a revision of {}",
                wire.name, service.service
            )));
        }
    };
    let ready = wire
        .conditions
        .iter()
        .find(|condition| condition.kind.as_deref() == Some("Ready"));
    let readiness = match ready {
        Some(condition) if condition.state.as_deref() == Some("CONDITION_SUCCEEDED") => {
            RevisionReadiness::Ready
        }
        Some(condition) if condition.state.as_deref() == Some("CONDITION_FAILED") => {
            let message = condition
                .message
                .clone()
                .filter(|message| !message.is_empty())
                .or_else(|| condition.reason.clone())
                .unwrap_or_else(|| "the revision failed to become ready".to_owned());
            RevisionReadiness::Failed { message }
        }
        _ => RevisionReadiness::Pending,
    };
    let roles = ContainerRoles::of(wire.containers.iter().map(|c| c.name.as_deref()));
    let first = roles
        .app
        .and_then(|index| wire.containers.into_iter().nth(index));
    let env = match &first {
        Some(container) => container
            .env
            .iter()
            .map(|var| env_from_wire(service, var))
            .collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    Ok(Revision {
        sidecars: roles.sidecars,
        unexpected_containers: roles.unexpected,
        name: RevisionName {
            service: service.clone(),
            revision,
        },
        readiness,
        labels: wire.labels,
        image: first
            .and_then(|container| container.image)
            .filter(|image| !image.is_empty()),
        env,
        created_at: wire
            .create_time
            .as_deref()
            .map(timestamp_from_wire)
            .transpose()?,
    })
}

/// `Service.template` as `zcd init` compares it on the kill switch.
#[derive(Deserialize)]
struct WireSummaryService {
    #[serde(default)]
    template: Option<WireSummaryTemplate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSummaryTemplate {
    #[serde(default)]
    scaling: Option<WireScaling>,
    #[serde(default)]
    max_instance_request_concurrency: Option<u32>,
    #[serde(default)]
    timeout: Option<String>,
    #[serde(default)]
    service_account: Option<String>,
    #[serde(default)]
    containers: Vec<WireSummaryContainer>,
    #[serde(default)]
    volumes: Vec<WireSummaryVolume>,
    #[serde(default)]
    vpc_access: Option<WireVpcAccess>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSummaryVolume {
    #[serde(default)]
    cloud_sql_instance: Option<WireCloudSqlInstance>,
}

#[derive(Deserialize)]
struct WireCloudSqlInstance {
    #[serde(default)]
    instances: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireVpcAccess {
    #[serde(default)]
    network_interfaces: Vec<WireNetworkInterface>,
}

#[derive(Deserialize)]
struct WireNetworkInterface {
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    subnetwork: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireScaling {
    #[serde(default)]
    min_instance_count: Option<u32>,
    #[serde(default)]
    max_instance_count: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSummaryContainer {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    env: Vec<WireEnv>,
    #[serde(default)]
    resources: Option<WireResources>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireResources {
    #[serde(default)]
    limits: BTreeMap<String, String>,
    #[serde(default)]
    cpu_idle: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireEnv {
    name: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    value_source: Option<WireValueSource>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireValueSource {
    secret_key_ref: WireSecretRef,
}

#[derive(Deserialize)]
struct WireSecretRef {
    secret: String,
    #[serde(default)]
    version: Option<String>,
}

/// Decodes the template fields of a Cloud Run v2 `Service` for [`RunApi::template_summary`].
fn parse_template_summary(name: &ServiceName, raw: Value) -> Result<TemplateSummary, PortError> {
    let wire: WireSummaryService = serde_json::from_value(raw).map_err(|err| {
        unsupported(format!(
            "cannot decode the template of {}: {err}",
            name.service
        ))
    })?;
    let Some(template) = wire.template else {
        return Ok(TemplateSummary::default());
    };
    let roles = ContainerRoles::of(template.containers.iter().map(|c| c.name.as_deref()));
    // Discovery document, `ResourceRequirements.cpuIdle`: "true by default. However, if
    // ResourceRequirements is set, the caller must explicitly set this field to true to preserve
    // the default behavior." Resources without `cpuIdle` therefore mean CPU always allocated.
    // Folded over every container: one that keeps CPU allocated bills the whole instance.
    let cpu_idle = template
        .containers
        .iter()
        .filter_map(|container| container.resources.as_ref())
        .map(|resources| resources.cpu_idle.unwrap_or(false))
        .reduce(|all, idle| all && idle);
    // The Cloud SQL connector and Direct VPC egress, as the adapter writes them: a template
    // rebuilt from this summary keeps the app's way to its database.
    let cloudsql_instances = template
        .volumes
        .iter()
        .filter_map(|volume| volume.cloud_sql_instance.as_ref())
        .flat_map(|sql| sql.instances.iter().cloned())
        .collect();
    let vpc_egress = template
        .vpc_access
        .as_ref()
        .and_then(|vpc| vpc.network_interfaces.first())
        .and_then(|interface| {
            Some(VpcEgress {
                network: interface.network.clone().filter(|n| !n.is_empty())?,
                subnetwork: interface.subnetwork.clone().filter(|n| !n.is_empty())?,
            })
        });
    let container = roles
        .app
        .and_then(|index| template.containers.into_iter().nth(index));
    let env = match &container {
        Some(container) => container
            .env
            .iter()
            .map(|var| env_from_wire(name, var))
            .collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    let limits = container
        .as_ref()
        .and_then(|container| container.resources.as_ref())
        .map(|resources| resources.limits.clone())
        .unwrap_or_default();
    let limit = |key: &str| limits.get(key).filter(|value| !value.is_empty()).cloned();
    Ok(TemplateSummary {
        memory: limit("memory"),
        cpu: limit("cpu"),
        cpu_idle,
        image: container
            .and_then(|container| container.image)
            .filter(|image| !image.is_empty()),
        // proto3 JSON leaves out 0: a template without `minInstanceCount` keeps none warm.
        min_instances: Some(
            template
                .scaling
                .as_ref()
                .and_then(|scaling| scaling.min_instance_count)
                .unwrap_or(0),
        ),
        max_instances: template
            .scaling
            .and_then(|scaling| scaling.max_instance_count),
        concurrency: template.max_instance_request_concurrency,
        request_timeout: template
            .timeout
            .as_deref()
            .map(duration_from_wire)
            .transpose()?,
        service_account: template
            .service_account
            .filter(|account| !account.is_empty()),
        env,
        vpc_egress,
        cloudsql_instances,
        sidecars: roles.sidecars,
        unexpected_containers: roles.unexpected,
    })
}

fn env_from_wire(service: &ServiceName, var: &WireEnv) -> Result<EnvVar, PortError> {
    let value = match (&var.value, &var.value_source) {
        (_, Some(source)) => {
            let reference = &source.secret_key_ref;
            // Either `projects/<p>/secrets/<s>` or a bare name in the service's project.
            let version = reference
                .version
                .clone()
                .unwrap_or_else(|| "latest".to_owned());
            let secret = match reference.secret.split('/').collect::<Vec<_>>().as_slice() {
                // The project number form (`gcloud` may write it): kept as such, not resolved.
                ["projects", number, "secrets", secret]
                    if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    return Ok(EnvVar {
                        name: var.name.clone(),
                        value: EnvValue::SecretByProjectNumber {
                            project_number: (*number).to_owned(),
                            secret: (*secret).to_owned(),
                            version,
                        },
                    });
                }
                ["projects", project, "secrets", secret] => SecretName {
                    project: ProjectId::parse(project)
                        .map_err(|err| unsupported(err.to_string()))?,
                    secret: (*secret).to_owned(),
                },
                [secret] => SecretName {
                    project: service.project.clone(),
                    secret: (*secret).to_owned(),
                },
                _ => {
                    return Err(unsupported(format!(
                        "`{}` is not a secret reference",
                        reference.secret
                    )));
                }
            };
            EnvValue::Secret { secret, version }
        }
        (value, None) => EnvValue::Literal(value.clone().unwrap_or_default()),
    };
    Ok(EnvVar {
        name: var.name.clone(),
        value,
    })
}

/// `projects/{p}/locations/{r}/services/{s}` with every segment checked.
fn service_path(name: &ServiceName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/locations/{}/services/{}",
        name.project,
        path_segment("region", &name.region)?,
        path_segment("service name", &name.service)?
    ))
}

// ---------------------------------------------------------------------------------------------
// Wire → domain
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListServicesPage {
    #[serde(default)]
    services: Vec<Value>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireService {
    name: String,
    #[serde(default)]
    ingress: Option<String>,
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    latest_ready_revision: Option<String>,
    #[serde(default)]
    traffic_statuses: Vec<WireTrafficStatus>,
    #[serde(default)]
    template: Option<WireTemplate>,
    #[serde(default)]
    scaling: Option<WireServiceScaling>,
}

/// `Service.scaling`: service-level scaling (field names from the v2 discovery document).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireServiceScaling {
    #[serde(default)]
    scaling_mode: Option<String>,
    #[serde(default)]
    min_instance_count: Option<u32>,
    #[serde(default)]
    max_instance_count: Option<u32>,
    #[serde(default)]
    manual_instance_count: Option<u32>,
}

/// The part of `Service.template` the domain reads: the containers' names and images.
#[derive(Deserialize)]
struct WireTemplate {
    #[serde(default)]
    containers: Vec<WireContainer>,
}

#[derive(Deserialize)]
struct WireContainer {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    env: Vec<WireEnv>,
}

#[derive(Deserialize)]
struct WireTrafficStatus {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    revision: Option<String>,
    #[serde(default)]
    percent: i64,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    uri: Option<String>,
}

/// Decodes a Cloud Run v2 `Service` (from `services.get`, a list page or an LRO response).
fn parse_service(raw: Value) -> Result<Service, PortError> {
    let wire: WireService = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a Cloud Run service: {err}")))?;
    let name = parse_service_name(&wire.name)?;
    let ingress = match wire.ingress.as_deref() {
        Some(raw) => ingress_from_wire(raw)?,
        // Fail closed: an unknown exposure must not be reported as "internal" or "all".
        None => return Err(unsupported(format!("service {} has no ingress", wire.name))),
    };
    let traffic = wire
        .traffic_statuses
        .into_iter()
        .map(|status| traffic_status_from_wire(&wire.name, status))
        .collect::<Result<_, _>>()?;
    let containers = wire
        .template
        .map(|template| template.containers)
        .unwrap_or_default();
    let roles = ContainerRoles::of(containers.iter().map(|c| c.name.as_deref()));
    let app = roles
        .app
        .and_then(|index| containers.into_iter().nth(index));
    Ok(Service {
        name,
        ingress,
        labels: wire.labels,
        uri: wire.uri.filter(|uri| !uri.is_empty()),
        // v2 returns the full revision resource name; the domain uses the short revision name,
        // the same form traffic entries use.
        latest_ready_revision: wire
            .latest_ready_revision
            .filter(|revision| !revision.is_empty())
            .map(|revision| short_revision(&revision).to_owned()),
        traffic,
        image: app
            .and_then(|container| container.image)
            .filter(|image| !image.is_empty()),
        sidecars: roles.sidecars,
        unexpected_containers: roles.unexpected,
        scaling: wire.scaling.map(scaling_from_wire).unwrap_or_default(),
    })
}

/// proto3 JSON leaves out 0 and the unspecified mode: both read as the default (automatic, no
/// instance kept). A mode zcd does not know counts as manual, so the audit flags it instead of
/// taking it for automatic.
fn scaling_from_wire(wire: WireServiceScaling) -> ServiceScaling {
    ServiceScaling {
        manual: !matches!(
            wire.scaling_mode.as_deref(),
            None | Some("" | "AUTOMATIC" | "SCALING_MODE_UNSPECIFIED")
        ),
        min_instances: wire.min_instance_count.unwrap_or(0),
        max_instances: wire.max_instance_count.filter(|max| *max > 0),
        manual_instances: wire.manual_instance_count,
    }
}

/// `Service.scaling` as sent with `updateMask=scaling`: the mode, the minimum (in manual mode only
/// when above 0, like the manual body verified live with `validateOnly`) and the counts that are
/// set.
fn scaling_to_wire(scaling: &ServiceScaling) -> Value {
    let mut body = Map::new();
    body.insert(
        "scalingMode".into(),
        json!(if scaling.manual {
            "MANUAL"
        } else {
            "AUTOMATIC"
        }),
    );
    if !scaling.manual || scaling.min_instances > 0 {
        body.insert("minInstanceCount".into(), json!(scaling.min_instances));
    }
    if let Some(max) = scaling.max_instances {
        body.insert("maxInstanceCount".into(), json!(max));
    }
    if let Some(manual) = scaling.manual_instances {
        body.insert("manualInstanceCount".into(), json!(manual));
    }
    Value::Object(body)
}

fn parse_service_name(name: &str) -> Result<ServiceName, PortError> {
    let parts: Vec<&str> = name.split('/').collect();
    match parts.as_slice() {
        [
            "projects",
            project,
            "locations",
            region,
            "services",
            service,
        ] => Ok(ServiceName {
            project: ProjectId::parse(project).map_err(|err| unsupported(err.to_string()))?,
            region: (*region).to_owned(),
            service: (*service).to_owned(),
        }),
        _ => Err(unsupported(format!(
            "`{name}` is not a Cloud Run service name"
        ))),
    }
}

fn short_revision(revision: &str) -> &str {
    revision.rsplit('/').next().unwrap_or(revision)
}

fn ingress_from_wire(raw: &str) -> Result<Ingress, PortError> {
    match raw {
        "INGRESS_TRAFFIC_ALL" => Ok(Ingress::All),
        "INGRESS_TRAFFIC_INTERNAL_ONLY" => Ok(Ingress::Internal),
        "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" => Ok(Ingress::InternalAndCloudLoadBalancing),
        other => Err(unsupported(format!("unknown ingress `{other}`"))),
    }
}

fn ingress_to_wire(ingress: Ingress) -> &'static str {
    match ingress {
        Ingress::All => "INGRESS_TRAFFIC_ALL",
        Ingress::Internal => "INGRESS_TRAFFIC_INTERNAL_ONLY",
        Ingress::InternalAndCloudLoadBalancing => "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
    }
}

fn traffic_status_from_wire(
    service: &str,
    status: WireTrafficStatus,
) -> Result<TrafficStatus, PortError> {
    let revision = match (status.kind.as_deref(), status.revision) {
        (Some("TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"), _) => TrafficRevision::Latest,
        (Some("TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION") | None, Some(revision))
            if !revision.is_empty() =>
        {
            TrafficRevision::Named(short_revision(&revision).to_owned())
        }
        (kind, revision) => {
            return Err(unsupported(format!(
                "traffic entry of {service} with type {kind:?} and revision {revision:?}"
            )));
        }
    };
    let percent = u8::try_from(status.percent)
        .ok()
        .filter(|percent| *percent <= 100)
        .ok_or_else(|| {
            unsupported(format!(
                "traffic percent {} of {service} is out of range",
                status.percent
            ))
        })?;
    Ok(TrafficStatus {
        target: TrafficTarget {
            revision,
            percent,
            tag: status.tag.filter(|tag| !tag.is_empty()),
        },
        uri: status.uri.filter(|uri| !uri.is_empty()),
    })
}

// ---------------------------------------------------------------------------------------------
// Domain → wire
// ---------------------------------------------------------------------------------------------

pub(crate) fn env_to_wire(env: &[EnvVar]) -> Vec<Value> {
    env.iter()
        .map(|var| match &var.value {
            EnvValue::Literal(value) => json!({ "name": var.name, "value": value }),
            EnvValue::Secret { secret, version } => json!({
                "name": var.name,
                "valueSource": { "secretKeyRef": {
                    "secret": format!("projects/{}/secrets/{}", secret.project, secret.secret),
                    "version": version,
                }},
            }),
            EnvValue::SecretByProjectNumber {
                project_number,
                secret,
                version,
            } => json!({
                "name": var.name,
                "valueSource": { "secretKeyRef": {
                    "secret": format!("projects/{project_number}/secrets/{secret}"),
                    "version": version,
                }},
            }),
        })
        .collect()
}

/// Cloud Run's documented default startup probe of the ingress container (TCP on its port,
/// 240 s timeout and period, one failure), written out for the app once a sidecar takes the
/// requests: a non-ingress container gets no probe by default.
fn app_startup_probe(port: u16) -> Value {
    json!({
        "tcpSocket": { "port": port },
        "timeoutSeconds": 240,
        "periodSeconds": 240,
        "failureThreshold": 1,
    })
}

fn template_to_wire(template: &RevisionTemplate) -> Result<Value, PortError> {
    labels::validate(&template.labels)?;
    if template.max_instances < template.min_instances {
        return Err(PortError::InvalidArgument {
            message: format!(
                "max_instances {} is below min_instances {}",
                template.max_instances, template.min_instances
            ),
        });
    }
    template.check_sidecars()?;
    let resources = |cpu: String, memory: &str| {
        json!({
            "limits": { "cpu": cpu, "memory": memory },
            // Once `resources` is set, Cloud Run v2 no longer defaults to request-based CPU
            // allocation: without an explicit `cpuIdle: true` the revision would be billed for
            // CPU all the time it runs, which breaks the zero-cost model. Every container.
            "cpuIdle": true,
        })
    };
    let containers = if template.sidecars.is_empty() {
        json!([{
            "image": template.image,
            "ports": [{ "containerPort": template.port }],
            "resources": resources(template.cpu.to_string(), &template.memory),
            "env": env_to_wire(&template.env),
        }])
    } else {
        // The app stays `containers[0]` but no longer takes requests: no `ports`, its port
        // given explicitly, and a startup probe the sidecars wait for (verified live).
        let mut containers = vec![json!({
            "name": APP_CONTAINER,
            "image": template.image,
            "resources": resources(template.cpu.to_string(), &template.memory),
            "env": env_to_wire(&template.app_env()),
            "startupProbe": app_startup_probe(template.port),
        })];
        for sidecar in &template.sidecars {
            let mut container = Map::new();
            container.insert("name".into(), json!(sidecar.name));
            container.insert("image".into(), json!(sidecar.image));
            if let Some(port) = sidecar.port {
                container.insert("ports".into(), json!([{ "containerPort": port }]));
            }
            container.insert(
                "resources".into(),
                resources(sidecar.cpu.clone(), &sidecar.memory),
            );
            container.insert("env".into(), json!(env_to_wire(&sidecar.env)));
            if sidecar.depends_on_app {
                container.insert("dependsOn".into(), json!([APP_CONTAINER]));
            }
            if let Some(volume) = &sidecar.secret_volume {
                container.insert(
                    "volumeMounts".into(),
                    json!([{ "name": volume_name(sidecar), "mountPath": volume.mount_dir }]),
                );
            }
            containers.push(Value::Object(container));
        }
        Value::Array(containers)
    };
    let mut containers = containers;
    if !template.cloudsql_instances.is_empty()
        && let Some(app) = containers.get_mut(0).and_then(Value::as_object_mut)
    {
        // Only the app talks to the database: the connector's sockets go into its container.
        app.insert(
            "volumeMounts".into(),
            json!([{ "name": CLOUDSQL_VOLUME, "mountPath": CLOUDSQL_MOUNT }]),
        );
    }
    let mut volumes: Vec<Value> = template
        .sidecars
        .iter()
        .filter_map(|sidecar| {
            let volume = sidecar.secret_volume.as_ref()?;
            Some(json!({
                "name": volume_name(sidecar),
                "secret": {
                    "secret": format!(
                        "projects/{}/secrets/{}",
                        volume.secret.project, volume.secret.secret
                    ),
                    "items": [{ "path": volume.file, "version": volume.version }],
                },
            }))
        })
        .collect();
    if !template.cloudsql_instances.is_empty() {
        for connection in &template.cloudsql_instances {
            if connection.split(':').count() != 3 || connection.split(':').any(str::is_empty) {
                return Err(PortError::InvalidArgument {
                    message: format!(
                        "`{connection}` is not a Cloud SQL connection name \
                         (<project>:<region>:<instance>)"
                    ),
                });
            }
        }
        volumes.push(json!({
            "name": CLOUDSQL_VOLUME,
            "cloudSqlInstance": { "instances": template.cloudsql_instances },
        }));
    }
    let mut wire = Map::new();
    if let Some(revision) = &template.revision {
        wire.insert("revision".into(), json!(revision));
    }
    if let Some(concurrency) = template.concurrency {
        if !(1..=MAX_CONCURRENCY).contains(&concurrency) {
            return Err(PortError::InvalidArgument {
                message: format!("concurrency {concurrency} is outside 1–{MAX_CONCURRENCY}"),
            });
        }
        wire.insert("maxInstanceRequestConcurrency".into(), json!(concurrency));
    }
    if let Some(timeout) = template.request_timeout {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(PortError::InvalidArgument {
                message: format!("request timeout {timeout:?} is outside (0, 3600 s]"),
            });
        }
        wire.insert("timeout".into(), json!(duration_to_wire(timeout)));
    }
    wire.insert("labels".into(), json!(template.labels));
    wire.insert("serviceAccount".into(), json!(template.service_account));
    wire.insert(
        "scaling".into(),
        json!({
            "minInstanceCount": template.min_instances,
            "maxInstanceCount": template.max_instances,
        }),
    );
    wire.insert("containers".into(), containers);
    if !volumes.is_empty() {
        wire.insert("volumes".into(), Value::Array(volumes));
    }
    if let Some(vpc) = &template.vpc_egress {
        // Direct VPC egress: one interface in the subnet, only private ranges go through it
        // (everything else leaves as before), so no Cloud NAT is ever needed. No network tags:
        // ingress firewall rules cannot match them (Google's Direct VPC egress limitations).
        let interface = json!({
            "network": vpc.network,
            "subnetwork": vpc.subnetwork,
        });
        wire.insert(
            "vpcAccess".into(),
            json!({
                "networkInterfaces": [interface],
                "egress": "PRIVATE_RANGES_ONLY",
            }),
        );
    }
    Ok(Value::Object(wire))
}

/// Revision volume of a sidecar's secret file (volume names are per revision).
fn volume_name(sidecar: &Sidecar) -> String {
    format!("{}-secret", sidecar.name)
}

fn traffic_to_wire(traffic: &[TrafficTarget]) -> Result<Value, PortError> {
    let total: u32 = traffic.iter().map(|t| u32::from(t.percent)).sum();
    if total != 100 {
        return Err(PortError::InvalidArgument {
            message: format!("traffic percentages add up to {total}, not 100"),
        });
    }
    let entries = traffic
        .iter()
        .map(|target| {
            let mut entry = Map::new();
            match &target.revision {
                TrafficRevision::Latest => {
                    entry.insert(
                        "type".into(),
                        json!("TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"),
                    );
                }
                TrafficRevision::Named(revision) => {
                    entry.insert(
                        "type".into(),
                        json!("TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION"),
                    );
                    entry.insert("revision".into(), json!(revision));
                }
            }
            entry.insert("percent".into(), json!(target.percent));
            if let Some(tag) = &target.tag {
                entry.insert("tag".into(), json!(tag));
            }
            Value::Object(entry)
        })
        .collect();
    Ok(Value::Array(entries))
}

// ---------------------------------------------------------------------------------------------
// IAM policy (read-modify-write with etag)
// ---------------------------------------------------------------------------------------------

/// `google.iam.v1.Policy`; fields zcd does not model (`version`, audit configs, future ones)
/// round-trip through `extra` so a write never drops them. `version` must go back unchanged:
/// `setIamPolicy` without version 3 rejects a policy with conditional bindings.
#[derive(Debug, Clone, Default, serde::Serialize, Deserialize)]
struct Policy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bindings: Vec<Binding>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct Binding {
    role: String,
    #[serde(default)]
    members: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl Binding {
    /// Conditional bindings belong to someone else's policy design; zcd never edits them.
    fn is_unconditional(&self) -> bool {
        !self.extra.contains_key("condition")
    }
}

impl Policy {
    /// Adds `member` to the unconditional binding of `role`; `false` if it is already there.
    fn add(&mut self, role: &str, member: &str) -> bool {
        let existing = self
            .bindings
            .iter_mut()
            .find(|binding| binding.role == role && binding.is_unconditional());
        match existing {
            Some(binding) if binding.members.iter().any(|m| m == member) => false,
            Some(binding) => {
                binding.members.push(member.to_owned());
                true
            }
            None => {
                self.bindings.push(Binding {
                    role: role.to_owned(),
                    members: vec![member.to_owned()],
                    extra: BTreeMap::new(),
                });
                true
            }
        }
    }

    /// Removes `member` from the unconditional binding of `role`; `false` if it was not there.
    fn remove(&mut self, role: &str, member: &str) -> bool {
        let mut changed = false;
        for binding in self
            .bindings
            .iter_mut()
            .filter(|binding| binding.role == role && binding.is_unconditional())
        {
            let before = binding.members.len();
            binding.members.retain(|m| m != member);
            changed |= binding.members.len() != before;
        }
        self.bindings.retain(|binding| !binding.members.is_empty());
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcd_core::ports::{EnvVar, SecretName};

    fn template() -> RevisionTemplate {
        RevisionTemplate {
            revision: Some("blog-00002-abc".into()),
            image: "us-central1-docker.pkg.dev/p/blog/blog:src-1".into(),
            port: 80,
            memory: "256Mi".into(),
            cpu: 1,
            min_instances: 0,
            max_instances: 2,
            concurrency: None,
            request_timeout: None,
            service_account: "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
            env: vec![
                EnvVar {
                    name: "MODE".into(),
                    value: EnvValue::Literal("prod".into()),
                },
                EnvVar {
                    name: "DATABASE_URL".into(),
                    value: EnvValue::Secret {
                        secret: SecretName {
                            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                            secret: "blog-db".into(),
                        },
                        version: "latest".into(),
                    },
                },
            ],
            labels: [("zcd-commit".to_owned(), "abc123".to_owned())].into(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        }
    }

    #[test]
    fn template_wire_form_is_request_billed_and_has_no_ingress() {
        let wire = template_to_wire(&template()).expect("valid template");
        assert_eq!(wire["revision"], "blog-00002-abc");
        assert_eq!(wire["scaling"]["maxInstanceCount"], 2);
        let container = &wire["containers"][0];
        assert_eq!(container["resources"]["cpuIdle"], true);
        assert_eq!(container["resources"]["limits"]["cpu"], "1");
        assert_eq!(container["ports"][0]["containerPort"], 80);
        assert_eq!(
            container["env"][1]["valueSource"]["secretKeyRef"]["secret"],
            "projects/zcd-home-4f2a1c/secrets/blog-db"
        );
        assert!(wire.get("ingress").is_none());
        assert!(wire.get("maxInstanceRequestConcurrency").is_none());
        assert!(wire.get("timeout").is_none());
        assert!(wire.get("volumes").is_none());
        assert!(container.get("volumeMounts").is_none());
    }

    #[test]
    fn the_cloud_sql_connector_mounts_into_the_app_container_only() {
        let mut sql = template();
        sql.cloudsql_instances = vec!["zcd-shop-9b8c7d:europe-west1:zcd-shop".into()];
        let wire = template_to_wire(&sql).expect("valid template");
        assert_eq!(
            wire["volumes"],
            json!([{
                "name": "cloudsql",
                "cloudSqlInstance": { "instances": ["zcd-shop-9b8c7d:europe-west1:zcd-shop"] },
            }])
        );
        assert_eq!(
            wire["containers"][0]["volumeMounts"],
            json!([{ "name": "cloudsql", "mountPath": "/cloudsql" }])
        );
        sql.cloudsql_instances = vec!["zcd-shop".into()];
        assert!(matches!(
            template_to_wire(&sql),
            Err(PortError::InvalidArgument { .. })
        ));
    }

    #[test]
    fn the_summary_keeps_the_connector_and_the_vpc_egress_the_adapter_wrote() {
        let mut written = template();
        written.cloudsql_instances = vec!["zcd-shop-9b8c7d:europe-west1:zcd-shop".into()];
        written.vpc_egress = Some(VpcEgress {
            network: "zcd-net".into(),
            subnetwork: "zcd-subnet".into(),
        });
        let wire = template_to_wire(&written).expect("valid template");
        let name = ServiceName {
            project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            region: "europe-west1".into(),
            service: "shop".into(),
        };
        let summary = parse_template_summary(&name, json!({ "template": wire })).expect("summary");
        assert_eq!(summary.cloudsql_instances, written.cloudsql_instances);
        assert_eq!(summary.vpc_egress, written.vpc_egress);
        let plain = parse_template_summary(
            &name,
            json!({ "template": template_to_wire(&template()).expect("valid") }),
        )
        .expect("summary");
        assert!(plain.cloudsql_instances.is_empty() && plain.vpc_egress.is_none());
    }

    #[test]
    fn kill_switch_template_limits_concurrency_and_timeout() {
        let mut ks = template();
        ks.concurrency = Some(1);
        ks.request_timeout = Some(std::time::Duration::from_secs(600));
        let wire = template_to_wire(&ks).expect("valid template");
        assert_eq!(wire["maxInstanceRequestConcurrency"], 1);
        assert_eq!(wire["timeout"], "600s");
        ks.concurrency = Some(0);
        assert!(template_to_wire(&ks).is_err());
        ks.concurrency = Some(1);
        ks.request_timeout = Some(std::time::Duration::from_secs(3601));
        assert!(template_to_wire(&ks).is_err());
    }

    #[test]
    fn invalid_templates_and_traffic_are_rejected_before_any_request() {
        let mut bad = template();
        bad.labels.insert("zcd-cost".into(), "1.05".into());
        assert!(matches!(
            template_to_wire(&bad),
            Err(PortError::InvalidArgument { .. })
        ));
        let mut bad = template();
        bad.min_instances = 3;
        assert!(matches!(
            template_to_wire(&bad),
            Err(PortError::InvalidArgument { .. })
        ));
        let split = [TrafficTarget {
            revision: TrafficRevision::Latest,
            percent: 90,
            tag: None,
        }];
        assert!(matches!(
            traffic_to_wire(&split),
            Err(PortError::InvalidArgument { .. })
        ));
    }

    #[test]
    fn policy_edits_are_idempotent_and_leave_conditional_bindings_alone() {
        let mut policy: Policy = serde_json::from_value(json!({
            "version": 3,
            "etag": "BwX1",
            "bindings": [
                {"role": "roles/run.invoker", "members": ["user:a@example.com"],
                 "condition": {"title": "t", "expression": "true"}},
            ]
        }))
        .expect("policy");
        assert!(policy.add("roles/run.invoker", "allUsers"));
        assert!(!policy.add("roles/run.invoker", "allUsers"));
        assert_eq!(policy.bindings.len(), 2);
        assert!(!policy.remove("roles/run.invoker", "user:a@example.com"));
        assert!(policy.remove("roles/run.invoker", "allUsers"));
        assert_eq!(policy.bindings.len(), 1);
        let wire = serde_json::to_value(&policy).expect("encode");
        assert_eq!(wire["etag"], "BwX1");
        assert_eq!(wire["version"], 3);
        assert!(wire["bindings"][0].get("condition").is_some());
    }
}
