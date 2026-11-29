//! [`IamApi`] over the IAM API `v1` (REST).
//!
//! * service accounts: `GET`/`POST projects/{p}/serviceAccounts[/{email}]` with a client-chosen
//!   `accountId` (409 ALREADY_EXISTS → `AlreadyExists`), `DELETE .../{email}`;
//! * custom roles: `GET`/`POST projects/{p}/roles[/{id}]` and `PATCH ...?updateMask=...` with the
//!   etag of the read (409 ABORTED on a concurrent change → `Conflict`); launch stage GA;
//! * service-account policies: `POST ...:getIamPolicy?options.requestedPolicyVersion=3` and
//!   `POST ...:setIamPolicy`;
//! * listings for `audit`: `GET projects/{p}/serviceAccounts` (paginated) and
//!   `GET projects/{p}/serviceAccounts/{email}/keys?keyTypes=USER_MANAGED` (`keys[]`, not
//!   paginated; shape from the REST reference, assumed).
//!
//! None of these calls is a long-running operation. A just-created service account can take a
//! few seconds before IAM accepts it in a binding; callers re-try such writes.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::ports::{
    CustomRole, CustomRoleName, CustomRoleSpec, IAM_POLICY_VERSION, IamApi, IamPolicy,
    NewServiceAccount, PortError, ProjectId, ROLE_STAGE_GA, ServiceAccount, ServiceAccountKey,
    ServiceAccountName,
};

use crate::http::{GcpClient, api_url, encoded_segment};
use crate::wire::{WirePolicy, policy_to_wire, timestamp_from_wire, unsupported};

/// Launch stage of every role zcd writes.
const ROLE_STAGE: &str = ROLE_STAGE_GA;
/// What a role without `stage` is: IAM leaves the field out for this stage.
const OMITTED_STAGE: &str = "ALPHA";

/// IAM API v1 adapter.
pub struct IamRest {
    client: Arc<GcpClient>,
}

impl IamRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&api_url(&self.client.endpoints().iam, "v1/")?, relative)
    }

    fn account_url(&self, name: &ServiceAccountName, suffix: &str) -> Result<Url, PortError> {
        account_id(&name.account_id)?;
        self.url(&format!(
            "projects/{}/serviceAccounts/{}{suffix}",
            name.project,
            name.email()
        ))
    }

    fn role_url(&self, name: &CustomRoleName) -> Result<Url, PortError> {
        self.url(&format!(
            "projects/{}/roles/{}",
            name.project,
            role_id(&name.role_id)?
        ))
    }
}

#[async_trait]
impl IamApi for IamRest {
    async fn get_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Option<ServiceAccount>, PortError> {
        let wire: Option<WireServiceAccount> = self
            .client
            .get_optional(self.account_url(name, "")?)
            .await?;
        wire.map(|wire| account_from_wire(name, wire)).transpose()
    }

    async fn create_service_account(
        &self,
        name: &ServiceAccountName,
        spec: &NewServiceAccount,
    ) -> Result<ServiceAccount, PortError> {
        let url = self.url(&format!("projects/{}/serviceAccounts", name.project))?;
        let body = json!({
            "accountId": account_id(&name.account_id)?,
            "serviceAccount": {
                "displayName": spec.display_name,
                "description": spec.description,
            },
        });
        let wire: WireServiceAccount = self.client.post(url, &body).await?;
        account_from_wire(name, wire)
    }

    async fn get_custom_role(
        &self,
        name: &CustomRoleName,
    ) -> Result<Option<CustomRole>, PortError> {
        let wire: Option<WireRole> = self.client.get_optional(self.role_url(name)?).await?;
        wire.map(|wire| role_from_wire(name, wire)).transpose()
    }

    async fn create_custom_role(
        &self,
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
    ) -> Result<CustomRole, PortError> {
        let url = self.url(&format!("projects/{}/roles", name.project))?;
        let body = json!({
            "roleId": role_id(&name.role_id)?,
            "role": role_to_wire(spec, None),
        });
        let wire: WireRole = self.client.post(url, &body).await?;
        role_from_wire(name, wire)
    }

    async fn update_custom_role(
        &self,
        name: &CustomRoleName,
        spec: &CustomRoleSpec,
        etag: Option<&str>,
    ) -> Result<CustomRole, PortError> {
        let mut url = self.role_url(name)?;
        url.query_pairs_mut()
            .append_pair("updateMask", "title,description,includedPermissions,stage");
        let wire: WireRole = self.client.patch(url, &role_to_wire(spec, etag)).await?;
        role_from_wire(name, wire)
    }

    async fn get_service_account_policy(
        &self,
        name: &ServiceAccountName,
    ) -> Result<IamPolicy, PortError> {
        let mut url = self.account_url(name, ":getIamPolicy")?;
        url.query_pairs_mut().append_pair(
            "options.requestedPolicyVersion",
            &IAM_POLICY_VERSION.to_string(),
        );
        let wire: WirePolicy = self.client.post(url, &json!({})).await?;
        Ok(wire.into())
    }

    async fn set_service_account_policy(
        &self,
        name: &ServiceAccountName,
        policy: &IamPolicy,
    ) -> Result<IamPolicy, PortError> {
        let url = self.account_url(name, ":setIamPolicy")?;
        let body = json!({ "policy": policy_to_wire(policy) });
        let wire: WirePolicy = self.client.post(url, &body).await?;
        Ok(wire.into())
    }

    async fn delete_service_account(&self, name: &ServiceAccountName) -> Result<(), PortError> {
        let _: Value = self.client.delete(self.account_url(name, "")?).await?;
        Ok(())
    }

    async fn list_service_accounts(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<ServiceAccount>, PortError> {
        let mut url = self.url(&format!("projects/{project}/serviceAccounts"))?;
        url.query_pairs_mut().append_pair("pageSize", "100");
        let mut accounts = Vec::new();
        self.client
            .get_all_pages(url, |page: AccountsPage| {
                for wire in page.accounts {
                    let account_id = match wire.email.split_once('@') {
                        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
                            local.to_owned()
                        }
                        _ => {
                            return Err(unsupported(format!(
                                "service account e-mail `{}` has no domain",
                                wire.email
                            )));
                        }
                    };
                    accounts.push(ServiceAccount {
                        name: ServiceAccountName {
                            project: project.clone(),
                            account_id,
                        },
                        email: wire.email,
                        unique_id: wire.unique_id,
                        display_name: wire.display_name,
                        disabled: wire.disabled,
                    });
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(accounts)
    }

    async fn list_user_managed_keys(
        &self,
        project: &ProjectId,
        email: &str,
    ) -> Result<Vec<ServiceAccountKey>, PortError> {
        let mut url = self.url(&format!(
            "projects/{project}/serviceAccounts/{}/keys",
            account_email(email)?
        ))?;
        url.query_pairs_mut()
            .append_pair("keyTypes", "USER_MANAGED");
        let page: KeysPage = self.client.get(url).await?;
        page.keys
            .into_iter()
            // The filter is the server's; a key of another type in the answer is dropped, never
            // reported as user-managed.
            .filter(|key| {
                key.key_type
                    .as_deref()
                    .is_none_or(|kind| kind == "USER_MANAGED")
            })
            .map(|key| {
                let key_id = key
                    .name
                    .rsplit_once("/keys/")
                    .map(|(_, id)| id.to_owned())
                    .filter(|id| !id.is_empty() && !id.contains('/'))
                    .ok_or_else(|| unsupported(format!("`{}` is not a key name", key.name)))?;
                Ok(ServiceAccountKey {
                    key_id,
                    valid_after: key
                        .valid_after_time
                        .as_deref()
                        .map(timestamp_from_wire)
                        .transpose()?,
                    valid_before: key
                        .valid_before_time
                        .as_deref()
                        .map(timestamp_from_wire)
                        .transpose()?,
                    disabled: key.disabled,
                    name: key.name,
                })
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountsPage {
    #[serde(default)]
    accounts: Vec<WireServiceAccount>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct KeysPage {
    #[serde(default)]
    keys: Vec<WireKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireKey {
    name: String,
    #[serde(default)]
    valid_after_time: Option<String>,
    #[serde(default)]
    valid_before_time: Option<String>,
    #[serde(default)]
    key_type: Option<String>,
    #[serde(default)]
    disabled: bool,
}

/// A service account e-mail as one path segment: exactly one `@` with a local part and a domain
/// of `[a-z0-9.-]`.
fn account_email(email: &str) -> Result<String, PortError> {
    let valid = match email.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && !domain.is_empty()
                && !domain.contains('@')
                && email.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'-' | b'_' | b'@')
                })
        }
        None => false,
    };
    if !valid {
        return Err(PortError::InvalidArgument {
            message: format!("`{email}` is not a service account e-mail"),
        });
    }
    encoded_segment("service account e-mail", email, b"@")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireServiceAccount {
    email: String,
    #[serde(default)]
    unique_id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    disabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRole {
    #[serde(default)]
    name: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    included_permissions: BTreeSet<String>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    stage: Option<String>,
}

fn account_from_wire(
    name: &ServiceAccountName,
    wire: WireServiceAccount,
) -> Result<ServiceAccount, PortError> {
    // An answer for another account would mean the request went somewhere else.
    if !wire.email.eq_ignore_ascii_case(&name.email()) {
        return Err(PortError::Unsupported {
            message: format!(
                "service account {} answered as `{}`",
                name.email(),
                wire.email
            ),
        });
    }
    Ok(ServiceAccount {
        name: name.clone(),
        email: wire.email,
        unique_id: wire.unique_id,
        display_name: wire.display_name,
        disabled: wire.disabled,
    })
}

fn role_from_wire(name: &CustomRoleName, wire: WireRole) -> Result<CustomRole, PortError> {
    if !wire.name.is_empty() && wire.name != name.role() {
        return Err(PortError::Unsupported {
            message: format!("custom role {} answered as `{}`", name.role(), wire.name),
        });
    }
    Ok(CustomRole {
        name: name.clone(),
        spec: CustomRoleSpec {
            title: wire.title,
            description: wire.description,
            permissions: wire.included_permissions,
        },
        etag: wire.etag.filter(|etag| !etag.is_empty()),
        deleted: wire.deleted,
        stage: wire
            .stage
            .filter(|stage| !stage.is_empty())
            .unwrap_or_else(|| OMITTED_STAGE.to_owned()),
    })
}

fn role_to_wire(spec: &CustomRoleSpec, etag: Option<&str>) -> Value {
    let mut role = json!({
        "title": spec.title,
        "description": spec.description,
        "includedPermissions": spec.permissions,
        "stage": ROLE_STAGE,
    });
    if let Some(etag) = etag {
        role["etag"] = json!(etag);
    }
    role
}

/// Service account IDs: 6–30 characters of `[a-z0-9-]`, starting with a letter, not ending
/// with `-`.
fn account_id(id: &str) -> Result<&str, PortError> {
    let bytes = id.as_bytes();
    let valid = (6..=30).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if valid {
        Ok(id)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a service account ID"),
        })
    }
}

/// Custom role IDs: 3–64 characters of `[a-zA-Z0-9_.]` with at least one letter or digit.
fn role_id(id: &str) -> Result<&str, PortError> {
    let valid = (3..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && id.bytes().any(|b| b.is_ascii_alphanumeric());
    if valid {
        Ok(id)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a custom role ID"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_checked_before_they_reach_a_path() {
        for ok in ["zcd-run", "zcd-killswitch", "zcd-ks-push"] {
            assert_eq!(account_id(ok), Ok(ok));
        }
        for bad in [
            "zcd", "Zcd-run", "zcd-run-", "1zcd-run", "zcd/../x", "zcd_run1",
        ] {
            assert!(account_id(bad).is_err(), "{bad}");
        }
        for ok in ["zcdKillswitch", "zcd.ks_v2"] {
            assert_eq!(role_id(ok), Ok(ok));
        }
        for bad in ["ab", "...", "zcd/x", "zcd-ks", &"a".repeat(65)] {
            assert!(role_id(bad).is_err(), "{bad}");
        }
    }
}
