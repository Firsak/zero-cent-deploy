//! `zcd apply <plan-id>` for an init plan: checks, then executes the changes in
//! order. Every step tolerates a resource that appeared in the meantime (`AlreadyExists` is
//! success), IAM and state edits are read-modify-write with etag / `ifGenerationMatch`, and a
//! step that hits 403 `SERVICE_DISABLED` right after its API was enabled is retried. So is a step
//! that hits 403 "billing account ... disabled" while billing is linked (by this apply, or
//! already at plan time): the link has not reached that API yet.
//!
//! Before anything runs, [`check_plan`] holds every change against what `zcd init` itself plans
//! for the spec: roles and members only the wanted ones, APIs only from [`REQUIRED_APIS`], the
//! image only `zcd-system` with the computed tag, labels only zcd's own with the spec's values,
//! a budget update only on a budget of the spec's account. An edited plan with a new id cannot
//! grant other roles or run another image.

use std::collections::BTreeSet;
use std::time::SystemTime;

use super::{
    ACK_DEADLINE_SECONDS, BUCKET_LOCATION, BucketPurpose, CI_ROLE_PERMISSIONS, CLEANUP_KEEP,
    DistBinary, DistInfo, ENABLEMENT_ATTEMPTS, ENABLEMENT_PAUSE, IAM_ATTEMPTS, InitChange,
    InitError, InitPorts, InitSpec, InitState, KILLSWITCH_CONCURRENCY, KILLSWITCH_CPU,
    KILLSWITCH_MAX_INSTANCES, KILLSWITCH_MEMORY, KILLSWITCH_MIN_INSTANCES, KILLSWITCH_PERMISSIONS,
    KILLSWITCH_PORT, KILLSWITCH_TIMEOUT, LABEL_APP, LABEL_HOST, LABEL_PURPOSE, LABEL_REGION,
    LOG_RETENTION_DAYS, MESSAGE_RETENTION, PUBLIC_MEMBERS, PUSH_RETRY, REQUIRED_APIS,
    ROLE_OBJECT_ADMIN, ROLE_RUN_INVOKER, SA_KILLSWITCH, SA_PUSH, SA_RUN_PREVIEW, STATE_ATTEMPTS,
    ZCD_SERVICE_ACCOUNTS, budget_display_name, budget_spec, check_app_name, check_region,
    ci_role_name, dist_bucket, is_wanted_sa_binding, killswitch_env, repository, role_name, sa,
    short, subscription, subscription_drift, subscription_patch, topic, tripwire,
    wanted_project_bindings, wanted_repositories,
};
use crate::killswitch_image::{self, EnsuredImage, KillswitchSources};
use crate::ks_guard::killswitch_service;
use crate::ks_state::{
    AckMode, HardStopMode, KsState, LABEL_FAST_ALERTS, LABEL_HARD_STOP, LABEL_KS_LEVEL,
    LABEL_TRIPWIRE, MAX_TRIPWIRE_PERCENT, TripLevel, Tripwire, state_object,
};
use crate::plan::{ApplyError, PlanBody, PlanId, PlanStore, load_plan, verify_for_apply};
use crate::ports::{
    BillingAccountId, BucketSpec, BudgetName, CleanupPolicy, CustomRoleSpec, IamPolicy, Ingress,
    Labels, NEVER_ENABLE, NewProject, NewPushSubscription, NewService, NewServiceAccount,
    ObjectName, PortError, Principal, ProjectId, ProjectNumber, PushConfig, RevisionTemplate,
    ServiceScalingWrite, WritePrecondition,
};
use crate::reconcile::deploy::prune::{prune_images, resolve_digest};
use crate::reconcile::schedule;
use crate::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE};

/// Result of a successful [`apply_init`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitApplied {
    pub project: ProjectId,
    /// Descriptions of the executed changes, in order.
    pub done: Vec<String>,
    /// The kill-switch image, when a build step ran.
    pub image: Option<EnsuredImage>,
}

/// `zcd apply <plan-id>` for an init plan: refuses another kind, another project, an expired
/// plan, drift, and changed local inputs (kill-switch sources, zcd binary), then executes the
/// changes in order. The plan file is deleted once execution starts, also after a failure: the
/// live state has moved, so the next step is a fresh `zcd init`.
pub async fn apply_init(
    ports: InitPorts<'_>,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    sources: &KillswitchSources,
    dist: &DistBinary,
    now: SystemTime,
) -> Result<InitApplied, InitError> {
    let plan = load_plan(store, id)?;
    let PlanBody::Init(spec) = &plan.body else {
        return Err(ApplyError::WrongKind {
            id: id.clone(),
            expected: "init",
            found: plan.body.kind(),
        }
        .into());
    };
    let tag = sources.tag();
    if tag != spec.image_tag {
        return Err(InitError::InputsChanged {
            what: "the embedded kill-switch sources",
            planned: spec.image_tag.clone(),
            current: tag,
        });
    }
    let current = dist.info();
    if current != spec.dist {
        // The target says which build each was (a Mac build, or the musl build it supplied).
        let shown = |info: &DistInfo| format!("{} {}", info.target, short(&info.sha256));
        return Err(InitError::DistChanged {
            planned: shown(&spec.dist),
            current: shown(&current),
        });
    }
    check_plan(spec, &plan.project)?;
    verify_for_apply(
        id,
        &plan,
        target.unwrap_or(&plan.project),
        &InitState::new(ports),
        now,
    )
    .await?;
    let result = execute(ports, spec, sources, dist).await;
    store.remove(id).map_err(ApplyError::Store)?;
    result
}

/// Every change of `spec` must be one `zcd init` plans for that spec. The checks use zcd's
/// own constants (roles, permissions, image repository) and values derived from the
/// spec, never values from other changes.
pub(crate) fn check_plan(spec: &InitSpec, project: &ProjectId) -> Result<(), InitError> {
    let reject = |why: String| Err(InitError::PlanRejected(why));
    if &spec.project != project {
        return reject(format!(
            "it is for project {}, stored for {project}",
            spec.project
        ));
    }
    if spec.hard_stop.project_id != project.as_str() {
        return reject(format!(
            "its hard-stop consent names project {}",
            spec.hard_stop.project_id
        ));
    }
    check_region(&spec.region).or_else(|err| reject(err.to_string()))?;
    if let Some(app) = &spec.isolated_app {
        check_app_name(app).or_else(|err| reject(err.to_string()))?;
    }
    let ks = sa(project, SA_KILLSWITCH).member().0;
    let push = sa(project, SA_PUSH).member().0;
    let image = killswitch_image::image_ref(project, &spec.image_tag).to_string();
    let label_ok = |key: &str, value: &str| match key {
        LABEL_HOST => value == spec.host(),
        LABEL_REGION => value == spec.region,
        LABEL_APP => spec.isolated_app.as_deref() == Some(value),
        LABEL_HARD_STOP => value == spec.hard_stop.mode.label(),
        LABEL_TRIPWIRE | LABEL_FAST_ALERTS => tripwire::mirror_labels(
            tripwire::effective_percent(spec.tripwire_percent),
            spec.fast_alerts,
        )
        .iter()
        .any(|(k, v)| *k == key && v == value),
        _ => false,
    };
    let owned = |name: &str, kind: &str| {
        let by_id = format!("projects/{project}/{kind}/");
        let by_number = spec
            .project_number
            .map(|number| format!("projects/{number}/{kind}/"));
        let id = name.strip_prefix(&by_id).or_else(|| {
            by_number
                .as_deref()
                .and_then(|prefix| name.strip_prefix(prefix))
        });
        id.is_some_and(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    };
    if spec
        .tripwire_percent
        .is_some_and(|percent| percent > MAX_TRIPWIRE_PERCENT)
        || (spec.fast_alerts && tripwire::effective_percent(spec.tripwire_percent) == 0)
    {
        return reject(format!(
            "its tripwire setting {:?} (fast alerts {}) is not one zcd init plans",
            spec.tripwire_percent, spec.fast_alerts
        ));
    }
    let level_ok = |level: &str| TripLevel::from_label(level).is_some();
    for change in &spec.changes {
        let ok = match change {
            InitChange::CreateProject { labels: set } | InitChange::MergeProjectLabels { set } => {
                !set.is_empty() && set.iter().all(|(key, value)| label_ok(key, value))
            }
            InitChange::LinkBilling { account, .. } => account == &spec.billing_account,
            InitChange::EnableApis { services } => {
                !services.is_empty()
                    && services.iter().all(|api| {
                        REQUIRED_APIS.contains(&api.as_str())
                            && !NEVER_ENABLE.contains(&api.as_str())
                    })
            }
            InitChange::SetLogRetention { to, .. } => *to == LOG_RETENTION_DAYS,
            InitChange::CreateServiceAccount { account_id } => {
                ZCD_SERVICE_ACCOUNTS.contains(&account_id.as_str())
            }
            InitChange::UpdateCustomRole { add, .. } => add
                .iter()
                .all(|permission| KILLSWITCH_PERMISSIONS.contains(&permission.as_str())),
            InitChange::UpdateCiRole { add, .. } => add
                .iter()
                .all(|permission| CI_ROLE_PERMISSIONS.contains(&permission.as_str())),
            InitChange::GrantProjectRole { role, member } => {
                wanted_project_bindings(project).contains(&(role.clone(), member.clone()))
            }
            InitChange::GrantServiceAccountRole {
                account_id,
                role,
                member,
            } => is_wanted_sa_binding(project, account_id, role, member),
            InitChange::GrantBucketRole {
                purpose,
                role,
                member,
            } => *purpose == BucketPurpose::State && role == ROLE_OBJECT_ADMIN && member == &ks,
            InitChange::CreateRepository {
                repository,
                location,
            }
            | InitChange::EnforceCleanup {
                repository,
                location,
            } => wanted_repositories(&spec.region)
                .iter()
                .any(|(name, at)| name == repository && at == location),
            InitChange::BuildImage { image: built } => built == &image,
            InitChange::CreateKillswitchService {
                image: created,
                level,
            } => created == &image && level_ok(level),
            InitChange::UpdateKillswitchImage { to, .. } => to == &image,
            InitChange::RemoveKillswitchInvoker { member } => {
                PUBLIC_MEMBERS.contains(&member.as_str())
            }
            InitChange::GrantKillswitchInvoker { member } => member == &push,
            InitChange::SetKillswitchLevelLabel { level } => level_ok(level),
            InitChange::UpdateBudget { budget, .. } => budget.starts_with(&format!(
                "billingAccounts/{}/budgets/",
                spec.billing_account
            )),
            InitChange::EnableHardStop => spec.hard_stop.mode == HardStopMode::On,
            InitChange::CreateAlertChannel | InitChange::GrantAlertPublisher => spec.fast_alerts,
            InitChange::CreateAlertPolicy { conditions } => {
                spec.fast_alerts && *conditions == tripwire::ALERT_CONDITIONS
            }
            InitChange::RevokeAlertPublisher => !spec.fast_alerts,
            InitChange::DeleteAlertPolicy { policy } => owned(policy, "alertPolicies"),
            InitChange::DeleteAlertChannel { channel } => owned(channel, "notificationChannels"),
            InitChange::SetTripwire {
                percent,
                fast_alerts,
            } => *percent == spec.tripwire_percent && *fast_alerts == spec.fast_alerts,
            // Everything these write is derived from constants and the spec when they run.
            InitChange::AddFirebase
            | InitChange::CreateCustomRole
            | InitChange::CreateCiRole
            | InitChange::CreateBucket { .. }
            | InitChange::UploadDist
            | InitChange::CreateState
            | InitChange::UpdateKillswitchTemplate { .. }
            | InitChange::UpdateDispatchImage { .. }
            | InitChange::PruneKillswitchImages
            | InitChange::CloseKillswitchIngress
            | InitChange::CreateTopic
            | InitChange::CreatePushSubscription
            | InitChange::UpdatePushSubscription { .. }
            | InitChange::CreateBudget
            | InitChange::ResetRaisedBudget { .. } => true,
        };
        if !ok {
            return reject(format!("not a zcd init step: {}", spec.describe(change)));
        }
    }
    Ok(())
}

/// Executes the changes of `spec` in order.
async fn execute(
    ports: InitPorts<'_>,
    spec: &InitSpec,
    sources: &KillswitchSources,
    dist: &DistBinary,
) -> Result<InitApplied, InitError> {
    // A project created by this apply becomes usable as the quota project a few minutes later.
    let created_now = spec
        .changes
        .iter()
        .any(|change| matches!(change, InitChange::CreateProject { .. }));
    execute_changes(ports, spec, sources, dist, created_now).await
}

/// Executes the changes of `spec` in order, as [`apply_init`] does after its checks. With
/// `created_now` the project was created minutes ago (by this apply or by the step before it),
/// and a 403 about using it as the quota project is waited out. `zcd graduate` runs the init
/// steps of a paid project through this.
pub(crate) async fn execute_changes(
    ports: InitPorts<'_>,
    spec: &InitSpec,
    sources: &KillswitchSources,
    dist: &DistBinary,
    created_now: bool,
) -> Result<InitApplied, InitError> {
    let mut exec = Executor {
        ports,
        spec,
        sources,
        dist,
        number: spec.project_number.map(ProjectNumber),
        ks_uri: None,
        enabled_now: false,
        image: None,
        alert_channel: None,
    };
    let total = spec.changes.len();
    let mut done = Vec::with_capacity(total);
    // Descriptions name the buckets once the project number is known (after `CreateProject`).
    let mut view = spec.clone();
    // Billing is linked once the plan's link step ran; a plan without one found it linked.
    let mut billing_linked = !spec
        .changes
        .iter()
        .any(|change| matches!(change, InitChange::LinkBilling { .. }));
    // A service account created by this apply is not visible to IAM policies for a few seconds:
    // the e-mails of those accounts.
    let mut accounts_created_now: Vec<String> = spec
        .changes
        .iter()
        .filter_map(|change| match change {
            InitChange::CreateServiceAccount { account_id } => {
                Some(sa(&spec.project, account_id).email())
            }
            _ => None,
        })
        .collect();
    // Monitoring creates its notification service agent with the first Pub/Sub channel of the
    // project; the publisher grant right after may not see it yet.
    if let Some(number) = spec.project_number
        && spec.changes.contains(&InitChange::CreateAlertChannel)
    {
        let agent = tripwire::notification_agent(ProjectNumber(number));
        accounts_created_now.push(agent.trim_start_matches("serviceAccount:").to_owned());
    }
    for (index, change) in spec.changes.iter().enumerate() {
        let mut attempt = 1;
        let mut billing_attempt = 1;
        let mut quota_attempt = 1;
        let mut account_attempt = 1;
        loop {
            match exec.run(change).await {
                Ok(()) => break,
                // A just-enabled API answers SERVICE_DISABLED for up to about a minute.
                Err(InitError::Port(PortError::ServiceDisabled { service, .. }))
                    if exec.enabled_now && attempt < ENABLEMENT_ATTEMPTS =>
                {
                    let reason = format!(
                        "{service} is not enabled in {} yet: waiting {} s ({attempt}/{})",
                        spec.project,
                        ENABLEMENT_PAUSE.as_secs(),
                        ENABLEMENT_ATTEMPTS - 1
                    );
                    attempt += 1;
                    ports.pause.pause(ENABLEMENT_PAUSE, &reason).await;
                }
                // A fresh billing link reaches the other APIs 10–30 s later; until then they
                // answer 403 "billing account ... disabled" and the request changes nothing.
                Err(InitError::Port(PortError::BillingDisabled { .. }))
                    if billing_linked && billing_attempt < BILLING_PROPAGATION_ATTEMPTS =>
                {
                    let reason = format!(
                        "billing of {} is linked, but step {}/{total} ({}) does not see it yet: \
                         waiting {} s ({billing_attempt}/{})",
                        spec.project,
                        index + 1,
                        view.describe(change),
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    billing_attempt += 1;
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                }
                // A project created minutes ago is not usable as the quota project yet: calls
                // answer 403 "Caller does not have required permission to use project"
                // (serviceusage.services.use) and change nothing (live, 2026-11-11).
                Err(InitError::Port(PortError::PermissionDenied { message }))
                    if created_now
                        && quota_project_not_ready(&message)
                        && quota_attempt < BILLING_PROPAGATION_ATTEMPTS =>
                {
                    let reason = format!(
                        "{} was just created and cannot be the quota project of step {}/{total} \
                         yet: waiting {} s ({quota_attempt}/{})",
                        spec.project,
                        index + 1,
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    quota_attempt += 1;
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                }
                // Right after its creation, a member naming the new account is rejected:
                // setIamPolicy answers 400 "Service account ... does not exist" (live,
                // 2026-11-11), a call on the account itself may answer 404, and acting as it
                // may answer 403 actAs. Nothing changed; the same request succeeds later.
                Err(InitError::Port(err))
                    if names_new_account(&err, &accounts_created_now)
                        && account_attempt < BILLING_PROPAGATION_ATTEMPTS =>
                {
                    let reason = format!(
                        "a service account created by this apply is not visible to step {}/{total} \
                         yet: waiting {} s ({account_attempt}/{})",
                        index + 1,
                        BILLING_PROPAGATION_PAUSE.as_secs(),
                        BILLING_PROPAGATION_ATTEMPTS - 1
                    );
                    account_attempt += 1;
                    ports.pause.pause(BILLING_PROPAGATION_PAUSE, &reason).await;
                }
                Err(err) => {
                    return Err(InitError::Step {
                        index: index + 1,
                        total,
                        step: view.describe(change),
                        source: Box::new(err),
                    });
                }
            }
        }
        if matches!(change, InitChange::LinkBilling { .. }) {
            billing_linked = true;
        }
        if matches!(change, InitChange::EnableApis { .. }) {
            exec.enabled_now = true;
            // The first enable step turns on the bootstrap APIs: from here on the project is the
            // quota project for every call.
            ports.quota.use_project(&spec.project);
        }
        view.project_number = exec.number.map(|n| n.0);
        done.push(view.describe(change));
    }
    Ok(InitApplied {
        project: spec.project.clone(),
        done,
        image: exec.image,
    })
}

/// The error a call gives while a service account it names is still propagating: the error
/// names one of the accounts this apply created (`created`, e-mails). A 400 or 404 is matched
/// by the account alone, so a reworded message is still waited out; a 403 only when it is about
/// `iam.serviceAccounts.actAs` (creating a service that runs as the new account, or a Cloud
/// Scheduler job whose OIDC token it signs: "Permission 'iam.serviceaccounts.actAs' denied on
/// service account ... (or it may not exist)"), never any other refusal.
pub(crate) fn names_new_account(err: &PortError, created: &[String]) -> bool {
    let text = match err {
        PortError::InvalidArgument { message } => message,
        PortError::NotFound { resource } => resource,
        PortError::PermissionDenied { message }
            if message
                .to_ascii_lowercase()
                .contains("iam.serviceaccounts.actas") =>
        {
            message
        }
        _ => return false,
    };
    created.iter().any(|email| text.contains(email.as_str()))
}

/// The 403 a fresh project gives while the caller's right to use it as the quota project
/// (`serviceusage.services.use`) has not propagated yet.
fn quota_project_not_ready(message: &str) -> bool {
    message.contains("serviceusage.services.use")
        || message.contains("does not have required permission to use project")
}

struct Executor<'a> {
    ports: InitPorts<'a>,
    spec: &'a InitSpec,
    sources: &'a KillswitchSources,
    dist: &'a DistBinary,
    number: Option<ProjectNumber>,
    ks_uri: Option<String>,
    enabled_now: bool,
    image: Option<EnsuredImage>,
    /// zcd's notification channel, once this apply created or found it.
    alert_channel: Option<String>,
}

/// `AlreadyExists` from a create is success: the resource is there (a concurrent run, or an
/// observation that could not see it while its API was off).
fn created<T>(result: Result<T, PortError>) -> Result<(), PortError> {
    match result {
        Ok(_) | Err(PortError::AlreadyExists { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

impl Executor<'_> {
    fn project(&self) -> &ProjectId {
        &self.spec.project
    }

    fn number(&self) -> Result<ProjectNumber, InitError> {
        self.number.ok_or_else(|| {
            InitError::Invalid("the project number is unknown before the project exists".into())
        })
    }

    async fn run(&mut self, change: &InitChange) -> Result<(), InitError> {
        let ports = self.ports;
        let project = self.project().clone();
        match change {
            InitChange::CreateProject { labels } => {
                let display_name = match &self.spec.isolated_app {
                    // Display names are at most 30 characters.
                    Some(app) => format!("zcd {}", app.chars().take(26).collect::<String>()),
                    None => "zcd shared host".to_owned(),
                };
                let created = ports
                    .projects
                    .create_project(&NewProject {
                        id: project.clone(),
                        display_name,
                        labels: labels.clone(),
                        parent: None,
                    })
                    .await
                    .map_err(|err| match err {
                        PortError::QuotaExceeded { message } => {
                            InitError::ProjectQuota { project, message }
                        }
                        // The plan saw a 403, which Resource Manager also gives for a project
                        // that exists but is not visible to the caller.
                        PortError::AlreadyExists { .. } => InitError::ForeignProject {
                            project,
                            reason: "ID is already taken by a project you cannot see; \
                                     pass another --project"
                                .to_owned(),
                        },
                        PortError::FailedPrecondition { message }
                            if message.to_ascii_lowercase().contains("quota") =>
                        {
                            InitError::ProjectQuota { project, message }
                        }
                        other => other.into(),
                    })?;
                self.number = Some(created.number);
            }
            InitChange::MergeProjectLabels { set } => self.merge_project_labels(set).await?,
            InitChange::LinkBilling { account, .. } => {
                self.link_billing(account).await?;
                // Bootstrap is over: the project exists and pays.
                ports.quota.use_project(&project);
            }
            InitChange::EnableApis { services } => {
                ports.service_usage.batch_enable(&project, services).await?;
            }
            InitChange::AddFirebase => created(ports.firebase.add_firebase(&project).await)?,
            InitChange::SetLogRetention { to, .. } => {
                ports.logging.set_default_retention(&project, *to).await?;
            }
            InitChange::CreateServiceAccount { account_id } => {
                let spec = NewServiceAccount {
                    display_name: format!("zcd {account_id}"),
                    description: service_account_description(account_id).to_owned(),
                };
                created(
                    ports
                        .iam
                        .create_service_account(&sa(&project, account_id), &spec)
                        .await,
                )?;
            }
            InitChange::CreateCustomRole => {
                created(
                    ports
                        .iam
                        .create_custom_role(&role_name(&project), &custom_role_spec())
                        .await,
                )?;
            }
            InitChange::UpdateCustomRole { .. } => {
                let name = role_name(&project);
                let etag = ports
                    .iam
                    .get_custom_role(&name)
                    .await?
                    .and_then(|role| role.etag);
                ports
                    .iam
                    .update_custom_role(&name, &custom_role_spec(), etag.as_deref())
                    .await?;
            }
            InitChange::CreateCiRole => {
                created(
                    ports
                        .iam
                        .create_custom_role(&ci_role_name(&project), &ci_role_spec())
                        .await,
                )?;
            }
            InitChange::UpdateCiRole { .. } => {
                let name = ci_role_name(&project);
                let etag = ports
                    .iam
                    .get_custom_role(&name)
                    .await?
                    .and_then(|role| role.etag);
                ports
                    .iam
                    .update_custom_role(&name, &ci_role_spec(), etag.as_deref())
                    .await?;
            }
            InitChange::GrantProjectRole { role, member } => {
                self.grant_project(role, member).await?;
            }
            InitChange::GrantServiceAccountRole {
                account_id,
                role,
                member,
            } => self.grant_service_account(account_id, role, member).await?,
            InitChange::CreateBucket { purpose } => self.create_bucket(*purpose).await?,
            InitChange::GrantBucketRole {
                purpose,
                role,
                member,
            } => {
                let bucket = purpose.bucket(self.number()?);
                self.grant_bucket(&bucket, role, member).await?;
            }
            InitChange::UploadDist => self.upload_dist().await?,
            InitChange::CreateState => self.create_state().await?,
            InitChange::CreateRepository {
                repository: name,
                location,
            } => {
                let cleanup = CleanupPolicy {
                    keep_count: CLEANUP_KEEP,
                    dry_run: true,
                };
                created(
                    ports
                        .ar
                        .create_repository(&repository(&project, name, location), &cleanup)
                        .await,
                )?;
            }
            InitChange::EnforceCleanup {
                repository: name,
                location,
            } => {
                let cleanup = CleanupPolicy {
                    keep_count: CLEANUP_KEEP,
                    dry_run: false,
                };
                ports
                    .ar
                    .set_cleanup_policy(&repository(&project, name, location), &cleanup)
                    .await?;
            }
            InitChange::BuildImage { .. } => {
                let ensured =
                    killswitch_image::ensure_image(ports.ar, ports.builder, &project, self.sources)
                        .await?;
                self.image = Some(ensured);
            }
            InitChange::CreateKillswitchService { image, level } => {
                let spec = NewService {
                    template: self.killswitch_template(image)?,
                    ingress: Ingress::Internal,
                    labels: [(LABEL_KS_LEVEL.to_owned(), level.clone())].into(),
                };
                let service = match ports
                    .run
                    .create_service(&killswitch_service(&project), &spec)
                    .await
                {
                    Ok(service) => service,
                    Err(PortError::AlreadyExists { .. }) => ports
                        .run
                        .get_service(&killswitch_service(&project))
                        .await?
                        .ok_or_else(|| PortError::NotFound {
                            resource: "zcd-killswitch".into(),
                        })?,
                    Err(err) => return Err(err.into()),
                };
                self.ks_uri = service.uri;
                // A subscription that outlived the service must push to the new URL; its other
                // settings are patched in place.
                let uri = self.ks_uri.clone();
                self.fix_subscription(uri.as_deref()).await?;
            }
            InitChange::UpdateKillswitchTemplate { .. } => {
                let image = killswitch_image::image_ref(&project, &self.spec.image_tag).to_string();
                let template = self.killswitch_template(&image)?;
                let service = ports
                    .run
                    .update_template(
                        &killswitch_service(&project),
                        &template,
                        &[],
                        ServiceScalingWrite::Reset,
                    )
                    .await?;
                self.ks_uri = service.uri;
            }
            InitChange::UpdateKillswitchImage { to, .. } => {
                let template = self.killswitch_template(to)?;
                let service = ports
                    .run
                    .update_template(
                        &killswitch_service(&project),
                        &template,
                        &[],
                        ServiceScalingWrite::Reset,
                    )
                    .await?;
                self.ks_uri = service.uri;
            }
            InitChange::CloseKillswitchIngress => {
                ports
                    .run
                    .set_ingress(&killswitch_service(&project), Ingress::Internal)
                    .await?;
            }
            InitChange::UpdateDispatchImage { .. } => {
                // The digest of the image this apply built, or of the one already there.
                let digest = match &self.image {
                    Some(ensured) => ensured.digest.clone(),
                    None => {
                        let image = killswitch_image::image_ref(&project, &self.spec.image_tag);
                        killswitch_image::existing_digest(ports.ar, &image)
                            .await?
                            .ok_or_else(|| PortError::NotFound {
                                resource: image.to_string(),
                            })?
                    }
                };
                let image = schedule::dispatch_image(&project, &digest);
                ports
                    .run
                    .update_template(
                        &schedule::dispatch_service(&project),
                        &schedule::dispatch_template(&project, &image),
                        &[],
                        ServiceScalingWrite::Reset,
                    )
                    .await?;
            }
            InitChange::PruneKillswitchImages => self.prune_killswitch_images().await?,
            InitChange::RemoveKillswitchInvoker { member } => {
                ports
                    .run
                    .remove_iam_binding(
                        &killswitch_service(&project),
                        ROLE_RUN_INVOKER,
                        &Principal(member.clone()),
                    )
                    .await?;
            }
            InitChange::GrantKillswitchInvoker { member } => {
                ports
                    .run
                    .add_iam_binding(
                        &killswitch_service(&project),
                        ROLE_RUN_INVOKER,
                        &Principal(member.clone()),
                    )
                    .await?;
            }
            InitChange::SetKillswitchLevelLabel { level } => {
                let name = killswitch_service(&project);
                let service =
                    ports
                        .run
                        .get_service(&name)
                        .await?
                        .ok_or_else(|| PortError::NotFound {
                            resource: "zcd-killswitch".into(),
                        })?;
                let mut labels = service.labels;
                // Never overwrite a level the kill switch mirrored in the meantime.
                if !labels.contains_key(LABEL_KS_LEVEL) {
                    labels.insert(LABEL_KS_LEVEL.to_owned(), level.clone());
                    ports.run.set_labels(&name, &labels).await?;
                }
            }
            InitChange::CreateTopic => {
                let labels: Labels = [(LABEL_PURPOSE.to_owned(), "killswitch".to_owned())].into();
                created(ports.pubsub.create_topic(&topic(&project), &labels).await)?;
            }
            InitChange::CreatePushSubscription => {
                let uri = self.killswitch_uri().await?;
                let spec = NewPushSubscription {
                    topic: topic(&project),
                    push: PushConfig {
                        endpoint: uri.clone(),
                        oidc_service_account: Some(sa(&project, SA_PUSH).email()),
                        oidc_audience: Some(uri),
                    },
                    ack_deadline_seconds: ACK_DEADLINE_SECONDS,
                    message_retention: MESSAGE_RETENTION,
                    retry_policy: Some(PUSH_RETRY),
                    labels: [(LABEL_PURPOSE.to_owned(), "killswitch".to_owned())].into(),
                };
                created(
                    ports
                        .pubsub
                        .create_push_subscription(&subscription(&project), &spec)
                        .await,
                )?;
            }
            InitChange::UpdatePushSubscription { .. } => {
                let uri = self.killswitch_uri().await?;
                self.fix_subscription(Some(&uri)).await?;
            }
            InitChange::CreateBudget => {
                let spec = budget_spec(self.spec, Some(self.number()?));
                let account = BillingAccountId(self.spec.billing_account.clone());
                // A create is not idempotent; a budget made by an earlier, interrupted
                // run (or one the observation could not see) is updated instead.
                match self.zcd_budgets(&account).await?.as_slice() {
                    [] => {
                        ports.budgets.create_budget(&account, &spec).await?;
                    }
                    [existing] => {
                        ports.budgets.update_budget(existing, &spec).await?;
                    }
                    many => {
                        return Err(InitError::SeveralBudgets {
                            name: budget_display_name(&project),
                            budgets: many.iter().map(|name| name.0.clone()).collect(),
                        });
                    }
                }
            }
            InitChange::UpdateBudget { budget, .. } => {
                let spec = budget_spec(self.spec, Some(self.number()?));
                let account = BillingAccountId(self.spec.billing_account.clone());
                let name = BudgetName(budget.clone());
                // Only zcd's own budget of this project is ever written.
                if !self.zcd_budgets(&account).await?.contains(&name) {
                    return Err(InitError::PlanRejected(format!(
                        "budget {budget} is not `{}` of billing account {}",
                        budget_display_name(&project),
                        account.0
                    )));
                }
                ports.budgets.update_budget(&name, &spec).await?;
            }
            InitChange::EnableHardStop => {
                let wanted = self.spec.hard_stop.clone();
                self.update_state(|state| state.hard_stop = wanted.clone())
                    .await?;
            }
            InitChange::ResetRaisedBudget { .. } => {
                self.update_state(|state| {
                    if let Some(ack) = &mut state.ack
                        && ack.mode == AckMode::RaiseBudget
                    {
                        ack.mode = AckMode::Rearm;
                        ack.budget_amount = None;
                        ack.raised_at = None;
                    }
                })
                .await?;
            }
            InitChange::CreateAlertChannel => {
                let name = self.alert_channel().await?;
                self.alert_channel = Some(name);
            }
            InitChange::DeleteAlertChannel { channel } => {
                let listed = tripwire::zcd_channels(
                    ports.alerting.list_notification_channels(&project).await?,
                );
                // Only a channel that still carries zcd's label is ever deleted.
                if listed.iter().any(|c| &c.name == channel) {
                    gone_is_fine(ports.alerting.delete_notification_channel(channel).await)?;
                }
            }
            InitChange::GrantAlertPublisher => self.alert_publisher(true).await?,
            InitChange::RevokeAlertPublisher => self.alert_publisher(false).await?,
            InitChange::CreateAlertPolicy { .. } => {
                let channel = match &self.alert_channel {
                    Some(name) => name.clone(),
                    None => self.alert_channel().await?,
                };
                let percent = tripwire::effective_percent(self.spec.tripwire_percent);
                let listed =
                    tripwire::zcd_policies(ports.alerting.list_alert_policies(&project).await?);
                // A policy made by an interrupted earlier run counts: a create is not
                // idempotent.
                if !listed
                    .iter()
                    .any(|p| tripwire::policy_up_to_date(p, percent, Some(&channel)))
                {
                    let spec =
                        tripwire::policy_spec(&project, percent, &channel).ok_or_else(|| {
                            InitError::Invalid("the traffic tripwire is off".to_owned())
                        })?;
                    ports.alerting.create_alert_policy(&project, &spec).await?;
                }
            }
            InitChange::DeleteAlertPolicy { policy } => {
                let listed =
                    tripwire::zcd_policies(ports.alerting.list_alert_policies(&project).await?);
                if listed.iter().any(|p| &p.name == policy) {
                    gone_is_fine(ports.alerting.delete_alert_policy(policy).await)?;
                }
            }
            InitChange::SetTripwire {
                percent,
                fast_alerts,
            } => {
                self.update_state(|state| {
                    let tw = state.tripwire.get_or_insert_with(Tripwire::default);
                    tw.percent_per_hour = *percent;
                    tw.fast_alerts = *fast_alerts;
                })
                .await?;
            }
        }
        Ok(())
    }

    /// zcd's `pubsub` channel on the budget topic: an existing one, else a new one.
    async fn alert_channel(&self) -> Result<String, InitError> {
        let project = self.project();
        let wanted = topic(project).resource();
        let listed = tripwire::zcd_channels(
            self.ports
                .alerting
                .list_notification_channels(project)
                .await?,
        );
        if let Some(found) = listed
            .iter()
            .find(|c| c.channel_type == "pubsub" && c.topic.as_deref() == Some(wanted.as_str()))
        {
            return Ok(found.name.clone());
        }
        Ok(self
            .ports
            .alerting
            .create_notification_channel(project, &tripwire::channel_spec(&wanted))
            .await?
            .name)
    }

    /// Adds (`grant`) or removes the Monitoring notification service agent as a publisher on
    /// the budget topic (read-modify-write with the etag).
    async fn alert_publisher(&self, grant: bool) -> Result<(), InitError> {
        let name = topic(self.project());
        let member = Principal(tripwire::notification_agent(self.number()?));
        for _ in 0..IAM_ATTEMPTS {
            let mut policy = self.ports.pubsub.get_topic_policy(&name).await?;
            let changed = if grant {
                policy.add_member(tripwire::ROLE_PUBLISHER, &member)
            } else {
                policy.remove_member(tripwire::ROLE_PUBLISHER, &member)
            };
            if !changed {
                return Ok(());
            }
            match self.ports.pubsub.set_topic_policy(&name, &policy).await {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!("IAM policy of {}", name.resource())))
    }

    async fn merge_project_labels(&self, set: &Labels) -> Result<(), InitError> {
        let project = self.project();
        for _ in 0..IAM_ATTEMPTS {
            let current = self
                .ports
                .projects
                .get_project(project)
                .await?
                .ok_or_else(|| PortError::NotFound {
                    resource: format!("projects/{project}"),
                })?;
            let mut labels = current.labels;
            labels.extend(set.clone());
            match self
                .ports
                .projects
                .set_labels(project, &labels, current.etag.as_deref())
                .await
            {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!("labels of projects/{project}")))
    }

    async fn link_billing(&self, account: &str) -> Result<(), InitError> {
        let project = self.project();
        // Billing is read and linked without a quota project. A project created minutes
        // ago cannot be the quota project yet (403 "serviceusage.services.use", live
        // 2026-11-11). The caller switches back to the project once the link is done.
        self.ports.quota.bootstrap();
        // Billing could not be observed while its API was off: never move a linked project.
        let info = self.ports.billing.billing_info(project).await?;
        match info.account {
            Some(linked) if info.enabled && linked.0 == account => return Ok(()),
            Some(linked) if info.enabled => {
                return Err(InitError::BillingAccountMismatch {
                    project: project.clone(),
                    linked: linked.0,
                    requested: account.to_owned(),
                });
            }
            _ => {}
        }
        match self
            .ports
            .billing
            .link_billing(project, &BillingAccountId(account.to_owned()))
            .await
        {
            Ok(_) => Ok(()),
            Err(PortError::QuotaExceeded { message }) => Err(InitError::BillingQuota {
                account: account.to_owned(),
                message,
            }),
            Err(err) => Err(err.into()),
        }
    }

    async fn grant_project(&self, role: &str, member: &str) -> Result<(), InitError> {
        let project = self.project();
        let member = Principal(member.to_owned());
        for _ in 0..IAM_ATTEMPTS {
            let mut policy = self.ports.projects.get_iam_policy(project).await?;
            if !policy.add_member(role, &member) {
                return Ok(());
            }
            match self.ports.projects.set_iam_policy(project, &policy).await {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!("IAM policy of projects/{project}")))
    }

    async fn grant_service_account(
        &self,
        account_id: &str,
        role: &str,
        member: &str,
    ) -> Result<(), InitError> {
        let name = sa(self.project(), account_id);
        let member = Principal(member.to_owned());
        // An app's own account gets the kill switch only while it is zcd's for that app.
        if !ZCD_SERVICE_ACCOUNTS.contains(&account_id) {
            let found = self.ports.iam.get_service_account(&name).await?;
            if !found
                .as_ref()
                .is_some_and(|found| crate::reconcile::neon::app_of_account(found).is_some())
            {
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "{} is not zcd's runtime account of an app (display name and ID do not \
                         match): zcd init grants nothing on it",
                        name.email()
                    ),
                }
                .into());
            }
        }
        for _ in 0..IAM_ATTEMPTS {
            let mut policy: IamPolicy = self.ports.iam.get_service_account_policy(&name).await?;
            if !policy.add_member(role, &member) {
                return Ok(());
            }
            match self
                .ports
                .iam
                .set_service_account_policy(&name, &policy)
                .await
            {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!("IAM policy of {}", name.email())))
    }

    async fn grant_bucket(&self, bucket: &str, role: &str, member: &str) -> Result<(), InitError> {
        let member = Principal(member.to_owned());
        for _ in 0..IAM_ATTEMPTS {
            let mut policy = self.ports.buckets.get_bucket_policy(bucket).await?;
            if !policy.add_member(role, &member) {
                return Ok(());
            }
            match self.ports.buckets.set_bucket_policy(bucket, &policy).await {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!("IAM policy of gs://{bucket}")))
    }

    async fn create_bucket(&self, purpose: BucketPurpose) -> Result<(), InitError> {
        let name = purpose.bucket(self.number()?);
        let spec = BucketSpec {
            name: name.clone(),
            location: BUCKET_LOCATION.to_owned(),
            labels: [(LABEL_PURPOSE.to_owned(), purpose.label().to_owned())].into(),
        };
        match self
            .ports
            .buckets
            .create_bucket(self.project(), &spec)
            .await
        {
            Ok(_) => Ok(()),
            // Bucket names are global: make sure the existing one is ours (visible to us).
            Err(PortError::AlreadyExists { .. }) => {
                match self.ports.buckets.get_bucket(&name).await {
                    Ok(Some(_)) => Ok(()),
                    Ok(None) | Err(PortError::PermissionDenied { .. }) => {
                        Err(InitError::BucketMismatch {
                            bucket: name,
                            detail: "is taken by someone else".to_owned(),
                        })
                    }
                    Err(err) => Err(err.into()),
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    async fn upload_dist(&self) -> Result<(), InitError> {
        let bucket = dist_bucket(self.number()?);
        let info = self.dist.info();
        let binary = ObjectName {
            bucket: bucket.clone(),
            object: info.object(),
        };
        self.ports
            .buckets
            .upload_object(&binary, &self.dist.bytes, "application/octet-stream", None)
            .await?;
        // The checksum goes last, so it never names a binary that is not there yet.
        let sha = ObjectName {
            bucket,
            object: info.sha_object(),
        };
        for _ in 0..STATE_ATTEMPTS {
            let precondition = match self.ports.objects.read(&sha).await? {
                Some(current) if current.bytes == info.sha_text().as_bytes() => return Ok(()),
                Some(current) => WritePrecondition::GenerationMatch(current.generation),
                None => WritePrecondition::DoesNotExist,
            };
            match self
                .ports
                .objects
                .write(&sha, info.sha_text().as_bytes(), precondition)
                .await
            {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!("gs://{}/{}", sha.bucket, sha.object)))
    }

    async fn create_state(&self) -> Result<(), InitError> {
        let object = state_object(self.number()?);
        let mut state = KsState::fresh(self.spec.hard_stop.clone());
        if self.spec.tripwire_percent.is_some() || self.spec.fast_alerts {
            state.tripwire = Some(Tripwire {
                percent_per_hour: self.spec.tripwire_percent,
                fast_alerts: self.spec.fast_alerts,
                ..Tripwire::default()
            });
        }
        let bytes = state
            .to_canonical_bytes()
            .map_err(InitError::StateCorrupt)?;
        match self
            .ports
            .objects
            .write(&object, &bytes, WritePrecondition::DoesNotExist)
            .await
        {
            Ok(_) => Ok(()),
            // Created in the meantime (the kill switch rebuilds a missing object): keep it.
            Err(PortError::Conflict { .. }) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Read-modify-write of the state object with `ifGenerationMatch`, re-reading on 412.
    async fn update_state(&self, edit: impl Fn(&mut KsState)) -> Result<(), InitError> {
        let object = state_object(self.number()?);
        for _ in 0..STATE_ATTEMPTS {
            let stored =
                self.ports
                    .objects
                    .read(&object)
                    .await?
                    .ok_or_else(|| PortError::NotFound {
                        resource: format!("gs://{}/{}", object.bucket, object.object),
                    })?;
            let mut state = KsState::parse(&stored.bytes).map_err(InitError::StateCorrupt)?;
            edit(&mut state);
            let bytes = state
                .to_canonical_bytes()
                .map_err(InitError::StateCorrupt)?;
            if bytes == stored.bytes {
                return Ok(());
            }
            match self
                .ports
                .objects
                .write(
                    &object,
                    &bytes,
                    WritePrecondition::GenerationMatch(stored.generation),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(PortError::Conflict { .. }) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(conflict(format!(
            "gs://{}/{}",
            object.bucket, object.object
        )))
    }

    async fn killswitch_uri(&self) -> Result<String, InitError> {
        if let Some(uri) = &self.ks_uri {
            return Ok(uri.clone());
        }
        self.ports
            .run
            .get_service(&killswitch_service(self.project()))
            .await?
            .and_then(|service| service.uri)
            .ok_or_else(|| {
                InitError::Port(PortError::NotFound {
                    resource: "URL of the kill-switch service".into(),
                })
            })
    }

    /// Keeps the new kill-switch image and the one before it; the digests the kill switch and
    /// the dispatch service run now are never deleted (when more than one besides the new one
    /// is in use, nothing is deleted).
    async fn prune_killswitch_images(&self) -> Result<(), InitError> {
        let ports = self.ports;
        let project = self.project();
        let repository = killswitch_image::system_repository(project);
        let package = killswitch_image::KILLSWITCH_PACKAGE;
        let new_digest = match &self.image {
            Some(ensured) => ensured.digest.clone(),
            None => {
                let image = killswitch_image::image_ref(project, &self.spec.image_tag);
                killswitch_image::existing_digest(ports.ar, &image)
                    .await?
                    .ok_or_else(|| PortError::NotFound {
                        resource: image.to_string(),
                    })?
            }
        };
        let images = ports.ar.list_images(&repository).await?;
        let mut running = Vec::new();
        for name in [
            killswitch_service(project),
            schedule::dispatch_service(project),
        ] {
            if let Some(image) = ports.run.get_service(&name).await?.and_then(|s| s.image) {
                running.push(image);
            }
        }
        // The guards of paid projects (`zcd-ks-<app>`) run this image too.
        for service in ports.run.list_services(project).await? {
            if crate::ks_guard::guarded_app(&service.name).is_some()
                && let Some(image) = service.image
            {
                running.push(image);
            }
        }
        let others: BTreeSet<String> = running
            .iter()
            .filter_map(|image| resolve_digest(image, package, &images))
            .filter(|digest| *digest != new_digest)
            .collect();
        if others.len() > 1 {
            return Ok(());
        }
        let report = prune_images(ports.ar, &repository, package, &new_digest, &running).await?;
        if let Some(failure) = report.failed.first() {
            return Err(PortError::Unavailable {
                message: format!("could not delete an old kill-switch image: {failure}"),
            }
            .into());
        }
        Ok(())
    }

    /// Brings the existing push subscription to zcd's settings in place
    /// (`subscriptions.patch`, queued messages stay), from what it is now; refuses what only a
    /// delete fixes (another topic or endpoint, a pull subscription). Nothing to do when it is
    /// gone: the next `zcd init` creates it.
    async fn fix_subscription(&self, ks_uri: Option<&str>) -> Result<(), InitError> {
        let project = self.project().clone();
        let name = subscription(&project);
        let Some(existing) = self.ports.pubsub.get_subscription(&name).await? else {
            return Ok(());
        };
        if let Some(detail) = subscription_drift(&project, &existing, ks_uri) {
            return Err(InitError::SubscriptionDrift { project, detail });
        }
        let Some(uri) = ks_uri else {
            return Ok(());
        };
        let (patch, _) = subscription_patch(&project, &existing, uri);
        if !patch.is_empty() {
            self.ports.pubsub.patch_subscription(&name, &patch).await?;
        }
        Ok(())
    }

    /// Names of the budgets of `account` that carry this project's zcd display name.
    async fn zcd_budgets(&self, account: &BillingAccountId) -> Result<Vec<BudgetName>, InitError> {
        let name = budget_display_name(self.project());
        Ok(self
            .ports
            .budgets
            .list_budgets(account)
            .await?
            .into_iter()
            .filter(|budget| budget.display_name == name)
            .map(|budget| budget.name)
            .collect())
    }

    fn killswitch_template(&self, image: &str) -> Result<RevisionTemplate, InitError> {
        let number = self.number()?;
        Ok(RevisionTemplate {
            revision: None,
            image: image.to_owned(),
            port: KILLSWITCH_PORT,
            memory: KILLSWITCH_MEMORY.to_owned(),
            cpu: KILLSWITCH_CPU,
            min_instances: KILLSWITCH_MIN_INSTANCES,
            max_instances: KILLSWITCH_MAX_INSTANCES,
            concurrency: Some(KILLSWITCH_CONCURRENCY),
            request_timeout: Some(KILLSWITCH_TIMEOUT),
            service_account: sa(self.project(), SA_KILLSWITCH).email(),
            // The kill switch takes project and region from the metadata server and its own
            // name from `K_SERVICE` (set by Cloud Run); only the bucket is configuration
            // (`killswitch/zcd_killswitch/main.py`, `BUCKET_ENV_VARS`).
            env: killswitch_env(number),
            labels: Labels::new(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        })
    }
}

/// A delete that finds the resource gone is done.
fn gone_is_fine(result: Result<(), PortError>) -> Result<(), PortError> {
    match result {
        Ok(()) | Err(PortError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

fn conflict(resource: String) -> InitError {
    InitError::Port(PortError::Conflict { resource })
}

fn custom_role_spec() -> CustomRoleSpec {
    CustomRoleSpec {
        title: "zcd kill switch".to_owned(),
        description: "Closes services, disables zcd sites and stops VMs at 50 %/100 % of the \
                      zcd budget or at a spend rate the traffic tripwire reads from Cloud \
                      Monitoring."
            .to_owned(),
        permissions: KILLSWITCH_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
    }
}

fn ci_role_spec() -> CustomRoleSpec {
    CustomRoleSpec {
        title: "zcd CI deploy".to_owned(),
        description: "Granted by `zcd ci` to the GitHub Actions of zcd apps: reads the project \
                      and its labels during a deploy."
            .to_owned(),
        permissions: CI_ROLE_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
    }
}

fn service_account_description(account_id: &str) -> &'static str {
    match account_id {
        SA_KILLSWITCH => "zcd kill switch: closes services at 50 %/100 % of the budget",
        SA_PUSH => "Signs the OIDC token of the budget push subscription",
        SA_RUN_PREVIEW => "Runtime identity of zcd preview services",
        _ => "Runtime identity of zcd app services",
    }
}
