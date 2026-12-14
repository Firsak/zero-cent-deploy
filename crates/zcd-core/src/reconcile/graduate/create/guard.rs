//! The guard of a paid project in the app's old project: a kill switch that runs there and acts
//! on the paid project.
//!
//! Google's spend cap pauses every Cloud Run service of the paid project, a kill switch inside
//! it included, while Hosting egress keeps being billed. So the guard runs in the old project:
//! - service `zcd-ks-<app>` in us-central1, ingress internal, the kill-switch image of the old
//!   project, with `ZCD_TARGET_PROJECT` (the paid project) and `ZCD_STATE_BUCKET` (its state
//!   bucket) as its only configuration;
//! - topic `zcd-ks-budget-<app>` and its push subscription, OIDC tokens from `zcd-ks-push@`;
//!   the paid project's budget notifies this topic;
//! - service account `zcd-ksg-<22 hex of sha256(app)>` (the kill switch computes the same ID and
//!   leaves services running as it alone), with a custom role in the paid project (the kill
//!   switch's permissions and `resourcemanager.projects.update` for the level mirror on the
//!   project's labels), and `roles/billing.projectManager` there,
//!   actAs on the paid project's runtime accounts and object admin on its state bucket.
//!
//! When Google refuses a budget that notifies another project's topic, the guard falls back to a
//! kill switch inside the paid project (label `zcd-ks-guard=in-project`): `zcd init`'s own kill
//! switch, topic and subscription there, the level mirrored on its service.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::super::GraduatePorts;
use super::Error;
use crate::killswitch_image::{self, KillswitchSources, SOURCE_TAG_PREFIX};
use crate::ks_guard::guard_service;
use crate::ks_state::state_bucket;
use crate::plan::sha256_hex;
use crate::ports::{
    CustomRoleName, CustomRoleSpec, EnvValue, EnvVar, IamPolicy, Ingress, Labels,
    NewPushSubscription, NewService, NewServiceAccount, PortError, Principal, Project, ProjectId,
    ProjectNumber, PushConfig, RevisionTemplate, ServiceAccountName, ServiceName,
    ServiceScalingWrite, Subscription, SubscriptionName, SubscriptionPatch, TemplateSummary,
    TopicName,
};
use crate::reconcile::init::{
    ACK_DEADLINE_SECONDS, KILLSWITCH_BUCKET_ENV, KILLSWITCH_CONCURRENCY, KILLSWITCH_CPU,
    KILLSWITCH_MAX_INSTANCES, KILLSWITCH_MEMORY, KILLSWITCH_MIN_INSTANCES, KILLSWITCH_PERMISSIONS,
    KILLSWITCH_PORT, KILLSWITCH_TIMEOUT, LABEL_PURPOSE, MESSAGE_RETENTION, PUSH_RETRY,
    ROLE_BILLING_PROJECT_MANAGER, ROLE_OBJECT_ADMIN, ROLE_RUN_INVOKER, ROLE_SA_USER, SA_PUSH,
    SA_RUN, SA_RUN_PREVIEW, names_new_account, template_differences,
};

/// Prefix of the guard's service account ([`guard_account_id`]).
pub const GUARD_ACCOUNT_PREFIX: &str = "zcd-ksg-";
/// Hex characters of the app name's SHA-256 in [`guard_account_id`] (30 characters in all).
pub const GUARD_ACCOUNT_HASH_CHARS: usize = 22;
/// Name prefix of the guard's budget topic in the old project (`zcd-ks-budget-<app>`).
pub const GUARD_TOPIC_PREFIX: &str = "zcd-ks-budget-";
/// The guard's push subscription is its topic's name with this suffix.
pub const GUARD_SUBSCRIPTION_SUFFIX: &str = "-push";
/// ID of the guard's custom role in the paid project.
pub const GUARD_ROLE_ID: &str = "zcdKillswitchGuard";
/// The permission the guard needs beyond the kill switch's: it mirrors its level on the paid
/// project's labels (`projects.patch`, verified live).
pub const GUARD_EXTRA_PERMISSION: &str = "resourcemanager.projects.update";
/// Environment variable naming the project the guard acts on.
pub const TARGET_PROJECT_ENV: &str = "ZCD_TARGET_PROJECT";
/// Project label of a paid project whose guard fell back to running inside it.
pub const LABEL_GUARD: &str = "zcd-ks-guard";
/// Value of [`LABEL_GUARD`]: the guard runs inside the paid project.
pub const GUARD_IN_PROJECT: &str = "in-project";

/// Runtime accounts of the paid project the guard acts as when it closes their services.
const PAID_RUNTIME_ACCOUNTS: [&str; 2] = [SA_RUN, SA_RUN_PREVIEW];
/// Roles of the guard on the paid project, besides its custom role (which holds
/// `monitoring.timeSeries.list`, all the traffic tripwire reads).
const PAID_PROJECT_ROLES: [&str; 1] = [ROLE_BILLING_PROJECT_MANAGER];
/// IAM read-modify-write attempts after a concurrent policy change.
const IAM_ATTEMPTS: u32 = 3;
/// How long a step waits for the guard's new service account to become visible.
const ACCOUNT_ATTEMPTS: u32 = 17;
const ACCOUNT_PAUSE: Duration = Duration::from_secs(10);

/// `zcd-ksg-` and the first 22 hex characters of the SHA-256 of the app name: the guard's
/// service account ID, 30 characters for any app name. The kill switch computes the same ID.
pub fn guard_account_id(app: &str) -> String {
    let hash = sha256_hex(app.as_bytes());
    format!(
        "{GUARD_ACCOUNT_PREFIX}{}",
        &hash[..GUARD_ACCOUNT_HASH_CHARS]
    )
}

/// The guard's service account of `app`, in the old project `from`.
pub fn guard_account(from: &ProjectId, app: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: from.clone(),
        account_id: guard_account_id(app),
    }
}

/// The guard's budget topic in the old project.
pub fn guard_topic(from: &ProjectId, app: &str) -> TopicName {
    TopicName {
        project: from.clone(),
        topic: format!("{GUARD_TOPIC_PREFIX}{app}"),
    }
}

/// The guard's push subscription in the old project.
pub fn guard_subscription(from: &ProjectId, app: &str) -> SubscriptionName {
    SubscriptionName {
        project: from.clone(),
        subscription: format!("{GUARD_TOPIC_PREFIX}{app}{GUARD_SUBSCRIPTION_SUFFIX}"),
    }
}

/// The guard's custom role in the paid project `to`.
pub fn guard_role(to: &ProjectId) -> CustomRoleName {
    CustomRoleName {
        project: to.clone(),
        role_id: GUARD_ROLE_ID.to_owned(),
    }
}

/// The exact permissions of the guard's custom role.
pub fn guard_permissions() -> BTreeSet<String> {
    KILLSWITCH_PERMISSIONS
        .iter()
        .chain(&[GUARD_EXTRA_PERMISSION])
        .map(|p| (*p).to_owned())
        .collect()
}

/// `true` for a paid project whose guard runs inside it ([`LABEL_GUARD`]).
pub fn guard_in_project(labels: &Labels) -> bool {
    labels.get(LABEL_GUARD).map(String::as_str) == Some(GUARD_IN_PROJECT)
}

/// The guard's configuration: the paid project's state bucket and the paid project.
fn guard_env(to: &ProjectId, number: ProjectNumber) -> Vec<EnvVar> {
    vec![
        EnvVar {
            name: KILLSWITCH_BUCKET_ENV.to_owned(),
            value: EnvValue::Literal(state_bucket(number)),
        },
        EnvVar {
            name: TARGET_PROJECT_ENV.to_owned(),
            value: EnvValue::Literal(to.to_string()),
        },
    ]
}

fn image(from: &ProjectId, tag: &str) -> String {
    killswitch_image::image_ref(from, tag).to_string()
}

/// The template fields the guard's service must have (those of the kill switch, another
/// account and environment).
fn guard_summary(
    from: &ProjectId,
    to: &ProjectId,
    number: ProjectNumber,
    app: &str,
    tag: &str,
) -> TemplateSummary {
    TemplateSummary {
        image: Some(image(from, tag)),
        min_instances: Some(KILLSWITCH_MIN_INSTANCES),
        max_instances: Some(KILLSWITCH_MAX_INSTANCES),
        concurrency: Some(KILLSWITCH_CONCURRENCY),
        request_timeout: Some(KILLSWITCH_TIMEOUT),
        memory: Some(KILLSWITCH_MEMORY.to_owned()),
        cpu: Some(KILLSWITCH_CPU.to_string()),
        cpu_idle: Some(true),
        service_account: Some(guard_account(from, app).email()),
        env: guard_env(to, number),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

fn guard_template(
    from: &ProjectId,
    to: &ProjectId,
    number: ProjectNumber,
    app: &str,
    tag: &str,
) -> RevisionTemplate {
    RevisionTemplate {
        revision: None,
        image: image(from, tag),
        port: KILLSWITCH_PORT,
        memory: KILLSWITCH_MEMORY.to_owned(),
        cpu: KILLSWITCH_CPU,
        min_instances: KILLSWITCH_MIN_INSTANCES,
        max_instances: KILLSWITCH_MAX_INSTANCES,
        concurrency: Some(KILLSWITCH_CONCURRENCY),
        request_timeout: Some(KILLSWITCH_TIMEOUT),
        service_account: guard_account(from, app).email(),
        env: guard_env(to, number),
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

fn role_spec(app: &str) -> CustomRoleSpec {
    CustomRoleSpec {
        title: format!("zcd guard of {app}"),
        description: "The kill switch of this paid project, running in the app's old project: \
                      closes services, disables zcd sites and mirrors its level on the \
                      project's labels."
            .to_owned(),
        permissions: guard_permissions(),
    }
}

fn purpose_labels() -> Labels {
    [(LABEL_PURPOSE.to_owned(), "killswitch".to_owned())].into()
}

/// One change of the guard step, as stored in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "kebab-case")]
pub enum GuardChange {
    /// The guard's service account in the old project.
    CreateAccount,
    /// The guard's custom role in the paid project.
    CreateRole,
    /// The custom role's permissions or launch stage differ.
    UpdateRole { differences: Vec<String> },
    /// A role of the guard on the paid project: its custom role, billing or monitoring.
    GrantProjectRole { role: String },
    /// actAs on a runtime account of the paid project.
    GrantAccountRole { account_id: String },
    /// Object admin on the paid project's state bucket.
    GrantBucketRole,
    /// The kill-switch image of this zcd in the old project's `zcd-system` repository.
    BuildImage,
    /// The guard's service.
    CreateService,
    /// Its template differs.
    UpdateService { differences: Vec<String> },
    /// Its ingress is not internal.
    CloseIngress,
    /// `allUsers` or `allAuthenticatedUsers` may invoke it.
    RemovePublicInvoker { member: String },
    /// `zcd-ks-push@` may invoke it.
    GrantInvoker,
    /// The push subscription of the guard's topic.
    CreateSubscription,
    /// Its settings differ (patched in place, its queue stays).
    UpdateSubscription { differences: Vec<String> },
}

impl GuardChange {
    /// The line the plan prints.
    pub fn describe(&self, from: &ProjectId, to: &ProjectId, app: &str) -> String {
        let account = guard_account(from, app).email();
        let service = guard_service(from, app).service;
        match self {
            Self::CreateAccount => format!("create service account {account}"),
            Self::CreateRole => format!(
                "create custom role {} in {to} ({} permissions)",
                GUARD_ROLE_ID,
                guard_permissions().len()
            ),
            Self::UpdateRole { differences } => format!(
                "update custom role {GUARD_ROLE_ID} in {to}: {}",
                differences.join(", ")
            ),
            Self::GrantProjectRole { role } => format!("grant {role} on {to} to {account}"),
            Self::GrantAccountRole { account_id } => {
                format!("grant {ROLE_SA_USER} on {account_id}@{to} to {account}")
            }
            Self::GrantBucketRole => {
                format!("grant {ROLE_OBJECT_ADMIN} on the state bucket of {to} to {account}")
            }
            Self::BuildImage => format!("build the kill-switch image in {from}"),
            Self::CreateService => {
                format!("create service {service} in {from} (us-central1, internal), guarding {to}")
            }
            Self::UpdateService { differences } => {
                format!("update service {service}: {}", differences.join(", "))
            }
            Self::CloseIngress => format!("set the ingress of {service} to internal"),
            Self::RemovePublicInvoker { member } => {
                format!("remove {member} from the invokers of {service}")
            }
            Self::GrantInvoker => format!(
                "let {} invoke {service}",
                ServiceAccountName {
                    project: from.clone(),
                    account_id: SA_PUSH.to_owned(),
                }
                .email()
            ),
            Self::CreateSubscription => format!(
                "create push subscription {} to {service}",
                guard_subscription(from, app).subscription
            ),
            Self::UpdateSubscription { differences } => format!(
                "update push subscription {}: {}",
                guard_subscription(from, app).subscription,
                differences.join(", ")
            ),
        }
    }
}

/// The guard's resources, as the plan finds them.
pub(super) struct GuardPlan {
    /// The topic is missing (its own step, before the budget).
    pub(super) topic_missing: bool,
    /// The rest, in order.
    pub(super) changes: Vec<GuardChange>,
}

fn refused(message: impl Into<String>) -> super::super::GraduateError {
    super::super::GraduateError::Refused(message.into())
}

/// `None` for a resource the plan cannot see because its project or API is not there yet.
fn absent<T>(result: Result<Option<T>, PortError>) -> Result<Option<T>, PortError> {
    match result {
        Err(PortError::NotFound { .. } | PortError::ServiceDisabled { .. }) => Ok(None),
        other => other,
    }
}

/// A policy the plan cannot read yet (its resource or API is not there): nothing granted.
fn policy_or_empty(result: Result<IamPolicy, PortError>) -> Result<IamPolicy, PortError> {
    match result {
        Err(PortError::NotFound { .. } | PortError::ServiceDisabled { .. }) => {
            Ok(IamPolicy::default())
        }
        other => other,
    }
}

fn push_member(from: &ProjectId) -> Principal {
    ServiceAccountName {
        project: from.clone(),
        account_id: SA_PUSH.to_owned(),
    }
    .member()
}

/// The subscription settings that differ from the guard's, as the patch that fixes them and one
/// line per difference.
fn subscription_patch(
    from: &ProjectId,
    existing: &Subscription,
    uri: &str,
) -> (SubscriptionPatch, Vec<String>) {
    let mut patch = SubscriptionPatch::default();
    let mut differences = Vec::new();
    let oidc = ServiceAccountName {
        project: from.clone(),
        account_id: SA_PUSH.to_owned(),
    }
    .email();
    if let Some(push) = &existing.push
        && (push.oidc_service_account.as_deref() != Some(oidc.as_str())
            || push.oidc_audience.as_deref().is_some_and(|aud| aud != uri))
    {
        differences.push(format!("OIDC token → {oidc} (audience {uri})"));
        patch.push = Some(PushConfig {
            endpoint: uri.to_owned(),
            oidc_service_account: Some(oidc),
            oidc_audience: Some(uri.to_owned()),
        });
    }
    if existing.ack_deadline_seconds != ACK_DEADLINE_SECONDS {
        differences.push(format!(
            "ack deadline {} s → {ACK_DEADLINE_SECONDS} s",
            existing.ack_deadline_seconds
        ));
        patch.ack_deadline_seconds = Some(ACK_DEADLINE_SECONDS);
    }
    if existing.retry_policy != Some(PUSH_RETRY) {
        differences.push(format!(
            "retry backoff → {}–{} s",
            PUSH_RETRY.minimum_backoff.as_secs(),
            PUSH_RETRY.maximum_backoff.as_secs()
        ));
        patch.retry_policy = Some(PUSH_RETRY);
    }
    if existing.expiration_ttl.is_some() {
        differences.push("expires after inactivity → never expires".to_owned());
        patch.never_expire = true;
    }
    (patch, differences)
}

/// Reads the guard's resources in the old project `from` and on the paid project `to` (`paid`
/// once it exists) and plans what is missing or differs.
pub(super) async fn plan_guard(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    to: &ProjectId,
    paid: Option<&Project>,
    app: &str,
    tag: &str,
) -> Result<GuardPlan, super::super::GraduateError> {
    let topic_missing = ports
        .pubsub
        .get_topic(&guard_topic(from, app))
        .await?
        .is_none();
    let mut changes = Vec::new();
    let account = guard_account(from, app);
    let member = account.member();
    if ports.iam.get_service_account(&account).await?.is_none() {
        changes.push(GuardChange::CreateAccount);
    }

    // The paid project's side; all of it is missing before the project exists.
    let role = match paid {
        Some(_) => absent(ports.iam.get_custom_role(&guard_role(to)).await)?,
        None => None,
    };
    match role {
        None => changes.push(GuardChange::CreateRole),
        Some(role) if role.deleted => {
            return Err(refused(format!(
                "custom role {} was deleted; IAM keeps its ID for 7 days: undelete it with \
                 `gcloud iam roles undelete {GUARD_ROLE_ID} --project={to}`, then plan again",
                guard_role(to).role()
            )));
        }
        Some(role) => {
            let wanted = guard_permissions();
            let mut differences: Vec<String> = wanted
                .difference(&role.spec.permissions)
                .map(|p| format!("+{p}"))
                .chain(
                    role.spec
                        .permissions
                        .difference(&wanted)
                        .map(|p| format!("-{p}")),
                )
                .collect();
            if !role.is_ga() {
                differences.push(format!("stage {} → GA", role.stage));
            }
            if !differences.is_empty() {
                changes.push(GuardChange::UpdateRole { differences });
            }
        }
    }
    let policy = match paid {
        Some(_) => policy_or_empty(ports.projects.get_iam_policy(to).await)?,
        None => IamPolicy::default(),
    };
    for role in std::iter::once(guard_role(to).role())
        .chain(PAID_PROJECT_ROLES.iter().map(|r| (*r).to_owned()))
    {
        if !policy.has_member(&role, &member) {
            changes.push(GuardChange::GrantProjectRole { role });
        }
    }
    for account_id in PAID_RUNTIME_ACCOUNTS {
        let policy = match paid {
            Some(_) => policy_or_empty(
                ports
                    .iam
                    .get_service_account_policy(&ServiceAccountName {
                        project: to.clone(),
                        account_id: account_id.to_owned(),
                    })
                    .await,
            )?,
            None => IamPolicy::default(),
        };
        if !policy.has_member(ROLE_SA_USER, &member) {
            changes.push(GuardChange::GrantAccountRole {
                account_id: account_id.to_owned(),
            });
        }
    }
    let bucket = match paid {
        Some(project) => policy_or_empty(
            ports
                .buckets
                .get_bucket_policy(&state_bucket(project.number))
                .await,
        )?,
        None => IamPolicy::default(),
    };
    if !bucket.has_member(ROLE_OBJECT_ADMIN, &member) {
        changes.push(GuardChange::GrantBucketRole);
    }

    // The service and its subscription in the old project.
    let image_ref = killswitch_image::image_ref(from, tag);
    if killswitch_image::existing_digest(ports.ar, &image_ref)
        .await?
        .is_none()
    {
        changes.push(GuardChange::BuildImage);
    }
    let name = guard_service(from, app);
    let service = ports.run.get_service(&name).await?;
    let uri = service.as_ref().and_then(|s| s.uri.clone());
    match (&service, paid) {
        (None, _) => {
            changes.push(GuardChange::CreateService);
            changes.push(GuardChange::GrantInvoker);
        }
        (Some(found), paid) => {
            let live = ports.run.template_summary(&name).await?.unwrap_or_default();
            let differences = match paid {
                Some(project) => {
                    template_differences(&live, &guard_summary(from, to, project.number, app, tag))
                }
                None => vec![format!("guards {to}, which does not exist")],
            };
            if !differences.is_empty() {
                changes.push(GuardChange::UpdateService { differences });
            }
            if found.ingress != Ingress::Internal {
                changes.push(GuardChange::CloseIngress);
            }
            let invokers = ports.run.iam_members(&name, ROLE_RUN_INVOKER).await?;
            for public in ["allUsers", "allAuthenticatedUsers"] {
                if invokers.iter().any(|m| m.0 == public) {
                    changes.push(GuardChange::RemovePublicInvoker {
                        member: public.to_owned(),
                    });
                }
            }
            if !invokers.contains(&push_member(from)) {
                changes.push(GuardChange::GrantInvoker);
            }
        }
    }
    let subscription = guard_subscription(from, app);
    match ports.pubsub.get_subscription(&subscription).await? {
        None => changes.push(GuardChange::CreateSubscription),
        Some(existing) => {
            let topic = guard_topic(from, app);
            let drift = if existing.topic.as_ref() != Some(&topic) {
                Some(format!("is not attached to {}", topic.resource()))
            } else if existing.push.is_none() {
                Some("is a pull subscription".to_owned())
            } else if let Some(uri) = &uri
                && existing.push.as_ref().is_some_and(|p| &p.endpoint != uri)
            {
                Some(format!("does not push to {uri}"))
            } else {
                None
            };
            if let Some(why) = drift {
                return Err(refused(format!(
                    "subscription {} of {from} {why}: zcd does not delete it (its queued budget \
                     messages would go); delete it with `gcloud pubsub subscriptions delete {} \
                     --project={from}`, then plan again",
                    subscription.subscription, subscription.subscription
                )));
            }
            let (_, differences) =
                subscription_patch(from, &existing, uri.as_deref().unwrap_or(""));
            if !differences.is_empty() {
                changes.push(GuardChange::UpdateSubscription { differences });
            }
        }
    }
    Ok(GuardPlan {
        topic_missing,
        changes,
    })
}

/// An edited plan cannot make the guard do more: roles and accounts only these, the image only
/// a kill-switch tag.
pub(super) fn check_guard(changes: &[GuardChange], tag: &str) -> Result<(), String> {
    let tag_ok = tag
        .strip_prefix(SOURCE_TAG_PREFIX)
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if !tag_ok {
        return Err(format!(
            "its guard image tag `{tag}` is not a kill-switch tag"
        ));
    }
    for change in changes {
        let ok = match change {
            GuardChange::GrantProjectRole { role } => {
                role.ends_with(&format!("/roles/{GUARD_ROLE_ID}"))
                    || PAID_PROJECT_ROLES.contains(&role.as_str())
            }
            GuardChange::GrantAccountRole { account_id } => {
                PAID_RUNTIME_ACCOUNTS.contains(&account_id.as_str())
            }
            GuardChange::RemovePublicInvoker { member } => {
                member == "allUsers" || member == "allAuthenticatedUsers"
            }
            _ => true,
        };
        if !ok {
            return Err(format!("its guard step has the change {change:?}"));
        }
    }
    Ok(())
}

/// Creates the guard's topic.
pub(super) async fn create_topic(
    ports: GraduatePorts<'_>,
    from: &ProjectId,
    app: &str,
) -> Result<(), Error> {
    created(
        ports
            .pubsub
            .create_topic(&guard_topic(from, app), &purpose_labels())
            .await,
    )?;
    Ok(())
}

/// `AlreadyExists` from a create is success.
fn created<T>(result: Result<T, PortError>) -> Result<(), PortError> {
    match result {
        Ok(_) | Err(PortError::AlreadyExists { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

/// What the guard step needs to run.
pub(super) struct GuardTarget<'a> {
    pub(super) from: &'a ProjectId,
    pub(super) to: &'a ProjectId,
    pub(super) number: ProjectNumber,
    pub(super) app: &'a str,
    pub(super) tag: &'a str,
    pub(super) sources: &'a KillswitchSources,
}

/// Runs the guard's changes in order. A change that names the guard's account right after this
/// step created it is retried while IAM does not see the account yet.
pub(super) async fn execute_guard(
    ports: GraduatePorts<'_>,
    target: &GuardTarget<'_>,
    changes: &[GuardChange],
) -> Result<(), Error> {
    let mut created_accounts = Vec::new();
    let mut uri: Option<String> = None;
    for change in changes {
        let mut attempt = 1;
        loop {
            match run_change(ports, target, change, &mut uri).await {
                Ok(()) => break,
                Err(err)
                    if names_new_account(&err, &created_accounts) && attempt < ACCOUNT_ATTEMPTS =>
                {
                    attempt += 1;
                    ports
                        .pause
                        .pause(
                            ACCOUNT_PAUSE,
                            &format!(
                                "service account {} is not visible yet: waiting {} s \
                                 ({attempt}/{ACCOUNT_ATTEMPTS})",
                                guard_account(target.from, target.app).email(),
                                ACCOUNT_PAUSE.as_secs()
                            ),
                        )
                        .await;
                }
                Err(err) => return Err(err.into()),
            }
        }
        if matches!(change, GuardChange::CreateAccount) {
            created_accounts.push(guard_account(target.from, target.app).email());
        }
    }
    Ok(())
}

/// The resource whose IAM policy a grant changes.
pub(super) enum PolicyOf<'a> {
    Project(&'a ProjectId),
    Account(&'a ServiceAccountName),
    Bucket(&'a str),
}

impl PolicyOf<'_> {
    async fn read(&self, ports: GraduatePorts<'_>) -> Result<IamPolicy, PortError> {
        match self {
            Self::Project(project) => ports.projects.get_iam_policy(project).await,
            Self::Account(account) => ports.iam.get_service_account_policy(account).await,
            Self::Bucket(bucket) => ports.buckets.get_bucket_policy(bucket).await,
        }
    }

    async fn write(&self, ports: GraduatePorts<'_>, policy: &IamPolicy) -> Result<(), PortError> {
        match self {
            Self::Project(project) => ports.projects.set_iam_policy(project, policy).await?,
            Self::Account(account) => {
                ports
                    .iam
                    .set_service_account_policy(account, policy)
                    .await?
            }
            Self::Bucket(bucket) => ports.buckets.set_bucket_policy(bucket, policy).await?,
        };
        Ok(())
    }

    fn text(&self) -> String {
        match self {
            Self::Project(project) => format!("IAM policy of projects/{project}"),
            Self::Account(account) => format!("IAM policy of {}", account.email()),
            Self::Bucket(bucket) => format!("IAM policy of gs://{bucket}"),
        }
    }
}

/// Adds `member` to `role` on `of` (read-modify-write, again after a concurrent change).
pub(super) async fn grant(
    ports: GraduatePorts<'_>,
    of: PolicyOf<'_>,
    role: &str,
    member: &Principal,
) -> Result<(), PortError> {
    for _ in 0..IAM_ATTEMPTS {
        let mut policy = of.read(ports).await?;
        if !policy.add_member(role, member) {
            return Ok(());
        }
        match of.write(ports, &policy).await {
            Ok(()) => return Ok(()),
            Err(PortError::Conflict { .. }) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(PortError::Conflict {
        resource: of.text(),
    })
}

async fn service_uri(
    ports: GraduatePorts<'_>,
    name: &ServiceName,
    known: &mut Option<String>,
) -> Result<String, PortError> {
    if let Some(uri) = known {
        return Ok(uri.clone());
    }
    let uri = ports
        .run
        .get_service(name)
        .await?
        .and_then(|service| service.uri)
        .ok_or_else(|| PortError::NotFound {
            resource: format!("URL of service {}", name.service),
        })?;
    *known = Some(uri.clone());
    Ok(uri)
}

async fn run_change(
    ports: GraduatePorts<'_>,
    target: &GuardTarget<'_>,
    change: &GuardChange,
    uri: &mut Option<String>,
) -> Result<(), PortError> {
    let GuardTarget {
        from,
        to,
        number,
        app,
        tag,
        sources,
    } = *target;
    let account = guard_account(from, app);
    let member = account.member();
    let name = guard_service(from, app);
    match change {
        GuardChange::CreateAccount => created(
            ports
                .iam
                .create_service_account(
                    &account,
                    &NewServiceAccount {
                        display_name: format!("zcd guard of {app}"),
                        description: format!(
                            "Kill switch of the paid project {to} of app {app}, running here"
                        ),
                    },
                )
                .await,
        ),
        GuardChange::CreateRole => created(
            ports
                .iam
                .create_custom_role(&guard_role(to), &role_spec(app))
                .await,
        ),
        GuardChange::UpdateRole { .. } => {
            let role = guard_role(to);
            let etag = ports
                .iam
                .get_custom_role(&role)
                .await?
                .and_then(|found| found.etag);
            ports
                .iam
                .update_custom_role(&role, &role_spec(app), etag.as_deref())
                .await?;
            Ok(())
        }
        GuardChange::GrantProjectRole { role } => {
            grant(ports, PolicyOf::Project(to), role, &member).await
        }
        GuardChange::GrantAccountRole { account_id } => {
            let runtime = ServiceAccountName {
                project: to.clone(),
                account_id: account_id.clone(),
            };
            grant(ports, PolicyOf::Account(&runtime), ROLE_SA_USER, &member).await
        }
        GuardChange::GrantBucketRole => {
            let bucket = state_bucket(number);
            grant(ports, PolicyOf::Bucket(&bucket), ROLE_OBJECT_ADMIN, &member).await
        }
        GuardChange::BuildImage => {
            if sources.tag() != tag {
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "the plan wants kill-switch image {tag}, this zcd builds {}: plan again",
                        sources.tag()
                    ),
                });
            }
            killswitch_image::ensure_image(ports.ar, ports.builder, from, sources).await?;
            Ok(())
        }
        GuardChange::CreateService => {
            let spec = NewService {
                template: guard_template(from, to, number, app, tag),
                ingress: Ingress::Internal,
                labels: Labels::new(),
            };
            let service = match ports.run.create_service(&name, &spec).await {
                Ok(service) => service,
                Err(PortError::AlreadyExists { .. }) => ports
                    .run
                    .get_service(&name)
                    .await?
                    .ok_or_else(|| PortError::NotFound {
                        resource: name.service.clone(),
                    })?,
                Err(err) => return Err(err),
            };
            *uri = service.uri;
            Ok(())
        }
        GuardChange::UpdateService { .. } => {
            let service = ports
                .run
                .update_template(
                    &name,
                    &guard_template(from, to, number, app, tag),
                    &[],
                    ServiceScalingWrite::Reset,
                )
                .await?;
            *uri = service.uri;
            Ok(())
        }
        GuardChange::CloseIngress => {
            ports.run.set_ingress(&name, Ingress::Internal).await?;
            Ok(())
        }
        GuardChange::RemovePublicInvoker { member } => {
            ports
                .run
                .remove_iam_binding(&name, ROLE_RUN_INVOKER, &Principal(member.clone()))
                .await
        }
        GuardChange::GrantInvoker => {
            ports
                .run
                .add_iam_binding(&name, ROLE_RUN_INVOKER, &push_member(from))
                .await
        }
        GuardChange::CreateSubscription => {
            let endpoint = service_uri(ports, &name, uri).await?;
            let spec = NewPushSubscription {
                topic: guard_topic(from, app),
                push: PushConfig {
                    endpoint: endpoint.clone(),
                    oidc_service_account: Some(
                        ServiceAccountName {
                            project: from.clone(),
                            account_id: SA_PUSH.to_owned(),
                        }
                        .email(),
                    ),
                    oidc_audience: Some(endpoint),
                },
                ack_deadline_seconds: ACK_DEADLINE_SECONDS,
                message_retention: MESSAGE_RETENTION,
                retry_policy: Some(PUSH_RETRY),
                labels: purpose_labels(),
            };
            created(
                ports
                    .pubsub
                    .create_push_subscription(&guard_subscription(from, app), &spec)
                    .await,
            )
        }
        GuardChange::UpdateSubscription { .. } => {
            let endpoint = service_uri(ports, &name, uri).await?;
            let subscription = guard_subscription(from, app);
            let Some(existing) = ports.pubsub.get_subscription(&subscription).await? else {
                return Err(PortError::NotFound {
                    resource: subscription.subscription,
                });
            };
            let (patch, _) = subscription_patch(from, &existing, &endpoint);
            if !patch.is_empty() {
                ports
                    .pubsub
                    .patch_subscription(&subscription, &patch)
                    .await?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guard_account_has_the_hash_of_the_app_accounts() {
        // The same 22 hex characters as the app's own runtime account (pinned for both the
        // Rust CLI and the kill switch in killswitch/tests/fixtures/app_accounts.json).
        assert_eq!(guard_account_id("shop"), "zcd-ksg-8d9001d32c6a703d95921a");
        assert_eq!(guard_account_id("todo"), "zcd-ksg-602fae580f5863abfb31bf");
        for app in [
            "a",
            "example-api-neon",
            "a-very-long-app-name-of-forty-chars",
        ] {
            assert_eq!(guard_account_id(app).len(), 30, "{app}");
            assert_eq!(
                guard_account_id(app).trim_start_matches(GUARD_ACCOUNT_PREFIX),
                crate::reconcile::app_account::app_runtime_account_id(app)
                    .trim_start_matches(crate::reconcile::app_account::APP_RUNTIME_PREFIX)
            );
        }
    }

    #[test]
    fn the_guard_role_is_the_kill_switch_role_and_the_project_label_write() {
        let permissions = guard_permissions();
        assert_eq!(permissions.len(), KILLSWITCH_PERMISSIONS.len() + 1);
        assert!(permissions.contains(GUARD_EXTRA_PERMISSION));
        assert!(permissions.contains("run.services.update"));
    }

    #[test]
    fn an_edited_guard_step_cannot_grant_other_roles() {
        let tag = "src-0123abcd";
        assert!(check_guard(&[GuardChange::CreateService], tag).is_ok());
        assert!(check_guard(&[GuardChange::CreateService], "latest").is_err());
        assert!(
            check_guard(
                &[GuardChange::GrantProjectRole {
                    role: "roles/owner".into()
                }],
                tag
            )
            .is_err()
        );
        assert!(
            check_guard(
                &[GuardChange::GrantAccountRole {
                    account_id: "zcd-dispatch".into()
                }],
                tag
            )
            .is_err()
        );
        assert!(
            check_guard(
                &[GuardChange::GrantProjectRole {
                    role: "projects/zcd-shop-9b8c7d/roles/zcdKillswitchGuard".into()
                }],
                tag
            )
            .is_ok()
        );
    }
}
