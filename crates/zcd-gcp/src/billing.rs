//! [`BillingApi`] over the Cloud Billing API `v1` (REST).
//!
//! * `projects/{p}/billingInfo`: `GET` reads the link (`billingAccountName` is empty when the
//!   project has none), `PUT` links the project (`zcd init`, `zcd revive`);
//! * `billingAccounts`: the accounts the caller can see, with `open` and `currencyCode`;
//! * `billingAccounts/{a}/projects`: projects linked to an account; `doctor` counts them against
//!   the default link quota of 5. It needs `billing.resourceAssociations.list` on the
//!   account (Billing Account Viewer), so callers expect [`PortError::PermissionDenied`];
//! * `billingAccounts/{a}:testIamPermissions`: the subset of the asked permissions the caller
//!   holds on the account. A POST that only reads, so it is retried like a GET; permissions the
//!   answer names but nobody asked for are dropped.
//!
//! Unlinking is the Python kill switch's job and has no method here. Like every adapter, the
//! calls go through [`GcpClient`], which sends the zcd project as `x-goog-user-project`.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BillingApi, BillingInfo, PortError, ProjectId,
};

use crate::http::{GcpClient, api_url};

/// Prefix of billing account resource names.
const ACCOUNT_PREFIX: &str = "billingAccounts/";

/// Cloud Billing API v1 adapter.
pub struct BillingRest {
    client: Arc<GcpClient>,
}

impl BillingRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&api_url(&self.client.endpoints().billing, "v1/")?, relative)
    }
}

#[async_trait]
impl BillingApi for BillingRest {
    async fn billing_info(&self, project: &ProjectId) -> Result<BillingInfo, PortError> {
        let wire: WireBillingInfo = self
            .client
            .get(self.url(&format!("projects/{project}/billingInfo"))?)
            .await?;
        billing_info_from_wire(project, wire)
    }

    async fn link_billing(
        &self,
        project: &ProjectId,
        account: &BillingAccountId,
    ) -> Result<BillingInfo, PortError> {
        let body = json!({
            "billingAccountName": format!("{ACCOUNT_PREFIX}{}", account_segment(account)?),
        });
        let wire: WireBillingInfo = self
            .client
            .put(self.url(&format!("projects/{project}/billingInfo"))?, &body)
            .await?;
        billing_info_from_wire(project, wire)
    }

    async fn list_billing_accounts(&self) -> Result<Vec<BillingAccount>, PortError> {
        let mut accounts = Vec::new();
        self.client
            .get_all_pages(self.url("billingAccounts")?, |page: AccountsPage| {
                for wire in page.billing_accounts {
                    accounts.push(account_from_wire(wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(accounts)
    }

    async fn count_linked_projects(&self, account: &BillingAccountId) -> Result<usize, PortError> {
        let url = self.url(&format!(
            "{ACCOUNT_PREFIX}{}/projects",
            account_segment(account)?
        ))?;
        let mut count = 0;
        self.client
            .get_all_pages(url, |page: ProjectsPage| {
                count += page.project_billing_info.len();
                Ok(page.next_page_token)
            })
            .await?;
        Ok(count)
    }

    async fn test_account_permissions(
        &self,
        account: &BillingAccountId,
        permissions: &[&str],
    ) -> Result<BTreeSet<String>, PortError> {
        if permissions.is_empty() {
            return Ok(BTreeSet::new());
        }
        let url = self.url(&format!(
            "{ACCOUNT_PREFIX}{}:testIamPermissions",
            account_segment(account)?
        ))?;
        let answer: WirePermissions = self
            .client
            .post_read(url, &json!({ "permissions": permissions }))
            .await?;
        Ok(answer
            .permissions
            .into_iter()
            .filter(|held| permissions.contains(&held.as_str()))
            .collect())
    }
}

/// `TestIamPermissionsResponse`; Google leaves `permissions` out when none is held.
#[derive(Deserialize)]
struct WirePermissions {
    #[serde(default)]
    permissions: Vec<String>,
}

/// `ProjectBillingInfo`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBillingInfo {
    #[serde(default)]
    project_id: Option<String>,
    /// `billingAccounts/<id>`, or empty when the project has no billing account.
    #[serde(default)]
    billing_account_name: String,
    #[serde(default)]
    billing_enabled: bool,
}

/// `BillingAccount`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAccount {
    name: String,
    #[serde(default)]
    open: bool,
    #[serde(default)]
    display_name: String,
    /// ISO 4217; optional in the API reference, so an account without it keeps an empty code.
    #[serde(default)]
    currency_code: String,
}

/// `ListBillingAccountsResponse`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountsPage {
    #[serde(default)]
    billing_accounts: Vec<WireAccount>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// `ListProjectBillingInfoResponse`: only the number of entries matters.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectsPage {
    #[serde(default)]
    project_billing_info: Vec<IgnoredAny>,
    #[serde(default)]
    next_page_token: Option<String>,
}

fn billing_info_from_wire(
    project: &ProjectId,
    wire: WireBillingInfo,
) -> Result<BillingInfo, PortError> {
    // A different project in the answer would mean the request went somewhere else.
    if let Some(answered) = wire.project_id.as_deref()
        && answered != project.as_str()
    {
        return Err(PortError::Unsupported {
            message: format!("billingInfo of {project} answered for project `{answered}`"),
        });
    }
    let account = if wire.billing_account_name.is_empty() {
        None
    } else {
        Some(account_id(&wire.billing_account_name)?)
    };
    Ok(BillingInfo {
        project: project.clone(),
        account,
        enabled: wire.billing_enabled,
    })
}

fn account_from_wire(wire: WireAccount) -> Result<BillingAccount, PortError> {
    Ok(BillingAccount {
        id: account_id(&wire.name)?,
        display_name: wire.display_name,
        open: wire.open,
        currency_code: wire.currency_code,
    })
}

/// `billingAccounts/<id>` → `<id>`.
fn account_id(name: &str) -> Result<BillingAccountId, PortError> {
    name.strip_prefix(ACCOUNT_PREFIX)
        .filter(|id| is_account_id(id))
        .map(|id| BillingAccountId(id.to_owned()))
        .ok_or_else(|| PortError::Unsupported {
            message: format!("`{name}` is not a billing account name"),
        })
}

/// Billing account IDs (`012345-6789AB-CDEF01`) are upper-case, so the generic lower-case path
/// segment check does not fit; this one still rules out separators and traversal.
fn account_segment(account: &BillingAccountId) -> Result<&str, PortError> {
    if is_account_id(&account.0) {
        Ok(&account.0)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{}` is not a billing account ID", account.0),
        })
    }
}

fn is_account_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_ids_are_checked_both_ways() {
        assert_eq!(
            account_id("billingAccounts/01AB23-45CD67-89EF01"),
            Ok(BillingAccountId("01AB23-45CD67-89EF01".into()))
        );
        for bad in [
            "01AB23-45CD67-89EF01",
            "billingAccounts/",
            "billingAccounts/a/b",
            "organizations/1",
        ] {
            assert!(account_id(bad).is_err(), "{bad}");
        }
        for bad in ["", "..", "a/b", "a?b", "01AB23 45CD67"] {
            assert!(
                account_segment(&BillingAccountId(bad.into())).is_err(),
                "{bad}"
            );
        }
    }
}
