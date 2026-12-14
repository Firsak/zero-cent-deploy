//! IAM: policies shared by every resource type, service accounts and project custom roles
//! (`zcd init`).

use std::collections::BTreeSet;
use std::time::SystemTime;

use async_trait::async_trait;

use super::{PortError, Principal, ProjectId};

/// IAM policy version zcd requests and writes. Only version 3 can carry conditional bindings; a
/// lower requested version fails for such a policy or hides its conditions, and a write without
/// version 3 is rejected once a binding has a condition.
pub const IAM_POLICY_VERSION: i32 = 3;

/// Condition of a conditional binding (`google.type.Expr`). zcd never writes one; it only keeps
/// those of others intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamCondition {
    pub title: String,
    pub description: Option<String>,
    /// CEL expression.
    pub expression: String,
    pub location: Option<String>,
}

/// One role binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamBinding {
    /// `roles/run.invoker`, `projects/<p>/roles/<id>`, ...
    pub role: String,
    pub members: Vec<Principal>,
    pub condition: Option<IamCondition>,
}

impl IamBinding {
    /// zcd edits only unconditional bindings; conditional ones belong to someone else's design.
    pub fn is_unconditional(&self) -> bool {
        self.condition.is_none()
    }
}

/// IAM policy of a project, service account, topic or bucket, read for a read-modify-write.
///
/// The write sends `etag` back: if someone changed the policy in between, the API answers 409
/// ABORTED or 412 and the adapter returns [`PortError::Conflict`], so the caller re-reads and
/// re-applies its edit. Project audit configs are not modelled: Resource Manager's
/// `setIamPolicy` without an update mask touches only `bindings` and `etag`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IamPolicy {
    /// Policy version as read (0 or 1 for policies without conditions).
    pub version: i32,
    /// Concurrency token of the read; `None` only for a policy built from scratch.
    pub etag: Option<String>,
    pub bindings: Vec<IamBinding>,
}

impl IamPolicy {
    /// `true` if `member` is in the unconditional binding of `role`.
    pub fn has_member(&self, role: &str, member: &Principal) -> bool {
        self.bindings.iter().any(|binding| {
            binding.role == role && binding.is_unconditional() && binding.members.contains(member)
        })
    }

    /// Adds `member` to the unconditional binding of `role`; `false` if it is already there (the
    /// caller then skips the write).
    pub fn add_member(&mut self, role: &str, member: &Principal) -> bool {
        if self.has_member(role, member) {
            return false;
        }
        match self
            .bindings
            .iter_mut()
            .find(|binding| binding.role == role && binding.is_unconditional())
        {
            Some(binding) => binding.members.push(member.clone()),
            None => self.bindings.push(IamBinding {
                role: role.to_owned(),
                members: vec![member.clone()],
                condition: None,
            }),
        }
        true
    }

    /// Removes `member` from the unconditional bindings of `role` and drops bindings left empty;
    /// `false` if it was not there. Conditional bindings are never touched.
    pub fn remove_member(&mut self, role: &str, member: &Principal) -> bool {
        self.remove_members_matching(role, |candidate| candidate == member)
    }

    /// `true` if a member `matches` in the unconditional binding of `role`.
    pub fn has_member_matching(&self, role: &str, matches: impl Fn(&Principal) -> bool) -> bool {
        self.bindings.iter().any(|binding| {
            binding.role == role
                && binding.is_unconditional()
                && binding.members.iter().any(&matches)
        })
    }

    /// [`Self::remove_member`] for every member that `matches`.
    pub fn remove_members_matching(
        &mut self,
        role: &str,
        matches: impl Fn(&Principal) -> bool,
    ) -> bool {
        let mut changed = false;
        for binding in self
            .bindings
            .iter_mut()
            .filter(|binding| binding.role == role && binding.is_unconditional())
        {
            let before = binding.members.len();
            binding.members.retain(|candidate| !matches(candidate));
            changed |= binding.members.len() != before;
        }
        self.bindings.retain(|binding| !binding.members.is_empty());
        changed
    }
}

/// Service account `<account_id>@<project>.iam.gserviceaccount.com` (`zcd-run`,
/// `zcd-run-preview`, `zcd-killswitch`, `zcd-ks-push`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceAccountName {
    pub project: ProjectId,
    /// 6–30 characters of `[a-z0-9-]`.
    pub account_id: String,
}

impl ServiceAccountName {
    /// The account's e-mail address.
    pub fn email(&self) -> String {
        format!(
            "{}@{}.iam.gserviceaccount.com",
            self.account_id, self.project
        )
    }

    /// The account as an IAM member (`serviceAccount:<email>`).
    pub fn member(&self) -> Principal {
        Principal(format!("serviceAccount:{}", self.email()))
    }
}

/// A service account to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewServiceAccount {
    pub display_name: String,
    pub description: String,
}

/// Observed service account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount {
    pub name: ServiceAccountName,
    pub email: String,
    /// Numeric ID; stays stable across a delete and re-create of the same e-mail only in name.
    pub unique_id: String,
    pub display_name: String,
    pub disabled: bool,
}

/// A user-managed key of a service account (metadata only, never the private key). Keys are
/// long-lived credentials that zcd never creates: CI uses WIF, so `audit` reports any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountKey {
    /// `projects/<project>/serviceAccounts/<email>/keys/<key-id>`.
    pub name: String,
    /// The last path segment of [`ServiceAccountKey::name`].
    pub key_id: String,
    pub valid_after: Option<SystemTime>,
    pub valid_before: Option<SystemTime>,
    pub disabled: bool,
}

/// Project-level custom role `projects/<project>/roles/<role_id>` (kill-switch role).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomRoleName {
    pub project: ProjectId,
    /// 3–64 characters of `[a-zA-Z0-9_.]`, e.g. `zcdKillswitch`.
    pub role_id: String,
}

impl CustomRoleName {
    /// Role name as used in bindings: `projects/<project>/roles/<role_id>`.
    pub fn role(&self) -> String {
        format!("projects/{}/roles/{}", self.project, self.role_id)
    }
}

/// The launch stage of every custom role zcd writes. Any other stage is drift: a `DISABLED`
/// role grants nothing to the principals it is bound to.
pub const ROLE_STAGE_GA: &str = "GA";

/// What zcd wants a custom role to be (launch stage is always [`ROLE_STAGE_GA`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRoleSpec {
    pub title: String,
    pub description: String,
    /// Exact permission set, e.g. `run.services.update`.
    pub permissions: BTreeSet<String>,
}

/// Observed custom role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRole {
    pub name: CustomRoleName,
    pub spec: CustomRoleSpec,
    /// Concurrency token for [`IamApi::update_custom_role`].
    pub etag: Option<String>,
    /// A deleted role keeps its ID for 7 days: it cannot be re-created, only undeleted.
    pub deleted: bool,
    /// Launch stage as read: `GA`, `BETA`, `DEPRECATED`, `DISABLED`, `EAP` or `ALPHA` (IAM
    /// leaves the field out for `ALPHA`).
    pub stage: String,
}

impl CustomRole {
    /// Whether the role is at the stage zcd writes ([`ROLE_STAGE_GA`]).
    pub fn is_ga(&self) -> bool {
        self.stage == ROLE_STAGE_GA
    }
}

/// IAM API v1: service accounts, project custom roles and service-account-level policies
/// (`iam.serviceAccountUser` on the runtime SA).
#[async_trait]
pub trait IamApi: Send + Sync {
    /// A service account, `None` if missing.
    async fn get_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Option<ServiceAccount>, PortError>;
    /// Creates a service account; [`PortError::AlreadyExists`] if the ID is taken (re-read).
    async fn create_service_account(
        &self,
        name: &ServiceAccountName,
        spec: &NewServiceAccount,
    ) -> Result<ServiceAccount, PortError>;
    /// A custom role (also a deleted one, see [`CustomRole::deleted`]), `None` if missing.
    async fn get_custom_role(&self, name: &CustomRoleName)
    -> Result<Option<CustomRole>, PortError>;
    /// Creates a custom role; [`PortError::AlreadyExists`] if the ID is taken.
    async fn create_custom_role(
        &self,
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
    ) -> Result<CustomRole, PortError>;
    /// Replaces title, description and permissions; with `etag`, a concurrent change is
    /// [`PortError::Conflict`].
    async fn update_custom_role(
        &self,
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
        etag: Option<&str>,
    ) -> Result<CustomRole, PortError>;
    /// IAM policy on a service account (who may act as it), read at version 3.
    async fn get_service_account_policy(
        &self,
        name: &ServiceAccountName,
    ) -> Result<IamPolicy, PortError>;
    /// Writes the policy read by [`IamApi::get_service_account_policy`] after an edit.
    async fn set_service_account_policy(
        &self,
        name: &ServiceAccountName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError>;
    /// Deletes a service account (`zcd down` of the last app with scheduled rebuilds). Its
    /// bindings on other resources stay until Google drops them; the ID can be undeleted for
    /// 30 days.
    async fn delete_service_account(&self, name: &ServiceAccountName) -> Result<(), PortError>;
    /// Every service account of the project (`audit`). Accounts outside the
    /// `<id>@<project>.iam.gserviceaccount.com` form (e.g. the Compute default
    /// `<number>-compute@developer.gserviceaccount.com`) are listed too: their
    /// [`ServiceAccount::email`] is authoritative, `name.account_id` is the e-mail's local part
    /// and `name.email()` does not rebuild it.
    async fn list_service_accounts(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<ServiceAccount>, PortError>;
    /// User-managed keys of the service account with e-mail `email` in `project`
    /// (`keyTypes=USER_MANAGED`; Google-managed keys are never reported). `audit` flags any.
    async fn list_user_managed_keys(
        &self,
        project: &ProjectId,
        email: &str,
    ) -> Result<Vec<ServiceAccountKey>, PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(text: &str) -> Principal {
        Principal(text.into())
    }

    #[test]
    fn policy_edits_are_idempotent_and_skip_conditional_bindings() {
        let conditional = IamBinding {
            role: "roles/run.invoker".into(),
            members: vec![member("user:a@example.com")],
            condition: Some(IamCondition {
                title: "t".into(),
                description: None,
                expression: "true".into(),
                location: None,
            }),
        };
        let mut policy = IamPolicy {
            version: 3,
            etag: Some("BwX1".into()),
            bindings: vec![conditional.clone()],
        };
        let push = member("serviceAccount:zcd-ks-push@zcd-home-4f2a1c.iam.gserviceaccount.com");
        assert!(!policy.has_member("roles/run.invoker", &member("user:a@example.com")));
        assert!(policy.add_member("roles/run.invoker", &push));
        assert!(!policy.add_member("roles/run.invoker", &push));
        assert!(policy.has_member("roles/run.invoker", &push));
        assert_eq!(policy.bindings.len(), 2);
        assert!(!policy.remove_member("roles/run.invoker", &member("user:a@example.com")));
        assert!(policy.remove_member("roles/run.invoker", &push));
        assert_eq!(policy.bindings, [conditional]);
        assert_eq!(policy.etag.as_deref(), Some("BwX1"));
    }

    #[test]
    fn service_account_and_role_names() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let sa = ServiceAccountName {
            project: project.clone(),
            account_id: "zcd-killswitch".into(),
        };
        assert_eq!(
            sa.email(),
            "zcd-killswitch@zcd-home-4f2a1c.iam.gserviceaccount.com"
        );
        assert_eq!(
            sa.member().0,
            "serviceAccount:zcd-killswitch@zcd-home-4f2a1c.iam.gserviceaccount.com"
        );
        let role = CustomRoleName {
            project,
            role_id: "zcdKillswitch".into(),
        };
        assert_eq!(role.role(), "projects/zcd-home-4f2a1c/roles/zcdKillswitch");
    }
}
