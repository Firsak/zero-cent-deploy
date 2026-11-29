//! [`BudgetsApi`] over the Cloud Billing Budget API `v1` (REST).
//!
//! * `billingAccounts/{a}/budgets`: `GET` (paginated) and `POST`; `PATCH {name}?updateMask=...`;
//! * amounts are always explicit `units` (int64 as a string) + `nanos`, never a float: `gcloud
//!   --budget-amount=0.01EUR` once stored 10⁻⁹ EUR instead;
//! * zcd budgets track the calendar month (`calendarPeriod: MONTH`) with `CURRENT_SPEND`
//!   thresholds and `schemaVersion: "1.0"` notifications to the kill-switch topic;
//! * a fresh Budgets API enablement answers 403 `SERVICE_DISABLED` for up to a minute, so every
//!   call goes through [`EnablementWait`] (20 s steps, 3 min);
//! * the quota project header is the zcd project ([`GcpClient`]).
//!
//! Accounts may hold foreign budgets (Firebase ones, other tools). Listing reads only the fields
//! the domain models and ignores others, so a foreign filter never breaks `zcd init`; threshold
//! rules with `FORECASTED_SPEND` are skipped (the kill switch reacts to current spend only).

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    BillingAccountId, Budget, BudgetName, BudgetSpec, BudgetsApi, CreditTypesTreatment, Money,
    PortError, ProjectNumber,
};

use crate::enablement::EnablementWait;
use crate::http::{GcpClient, api_url, path_segment};
use crate::wire::{opt_int64, unsupported};

/// Fields [`BudgetsApi::update_budget`] rewrites.
const MANAGED_FIELDS: &str = "displayName,amount,budgetFilter,thresholdRules,notificationsRule";

/// Cloud Billing Budget API v1 adapter.
pub struct BudgetsRest {
    client: Arc<GcpClient>,
    wait: EnablementWait,
}

impl BudgetsRest {
    /// Adapter over `client` with the default enablement wait (20 s steps, 3 min).
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self {
            client,
            wait: EnablementWait::default(),
        }
    }

    /// Replaces the `SERVICE_DISABLED` retry schedule (tests inject a sleeper that does not
    /// wait).
    pub fn with_enablement_wait(mut self, wait: EnablementWait) -> Self {
        self.wait = wait;
        self
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(&api_url(&self.client.endpoints().budgets, "v1/")?, relative)
    }

    async fn list_once(&self, account: &BillingAccountId) -> Result<Vec<Budget>, PortError> {
        let url = self.url(&format!(
            "billingAccounts/{}/budgets",
            account_segment(account)?
        ))?;
        let mut budgets = Vec::new();
        self.client
            .get_all_pages(url, |page: BudgetsPage| {
                for wire in page.budgets {
                    budgets.push(budget_from_wire(wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(budgets)
    }

    async fn patch(
        &self,
        budget: &BudgetName,
        mask: &str,
        body: &Value,
    ) -> Result<Budget, PortError> {
        let mut url = self.url(&budget_path(budget)?)?;
        url.query_pairs_mut().append_pair("updateMask", mask);
        let url = &url;
        self.wait
            .run(|| async move {
                let wire: WireBudget = self.client.patch(url.clone(), body).await?;
                budget_from_wire(wire)
            })
            .await
    }
}

#[async_trait]
impl BudgetsApi for BudgetsRest {
    async fn list_budgets(&self, account: &BillingAccountId) -> Result<Vec<Budget>, PortError> {
        self.wait.run(|| self.list_once(account)).await
    }

    async fn create_budget(
        &self,
        account: &BillingAccountId,
        spec: &BudgetSpec,
    ) -> Result<Budget, PortError> {
        let url = self.url(&format!(
            "billingAccounts/{}/budgets",
            account_segment(account)?
        ))?;
        let body = &budget_to_wire(spec)?;
        let url = &url;
        // A 403 SERVICE_DISABLED answer means the POST did not take effect: safe to repeat.
        self.wait
            .run(|| async move {
                let wire: WireBudget = self.client.post(url.clone(), body).await?;
                budget_from_wire(wire)
            })
            .await
    }

    async fn set_budget_amount(
        &self,
        budget: &BudgetName,
        amount: &Money,
    ) -> Result<Budget, PortError> {
        let body = json!({ "amount": { "specifiedAmount": money_to_wire(amount)? } });
        self.patch(budget, "amount", &body).await
    }

    async fn update_budget(
        &self,
        budget: &BudgetName,
        spec: &BudgetSpec,
    ) -> Result<Budget, PortError> {
        let body = budget_to_wire(spec)?;
        self.patch(budget, MANAGED_FIELDS, &body).await
    }
}

// ---------------------------------------------------------------------------------------------
// Wire → domain
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BudgetsPage {
    #[serde(default)]
    budgets: Vec<WireBudget>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBudget {
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    budget_filter: WireFilter,
    #[serde(default)]
    amount: WireAmount,
    #[serde(default)]
    threshold_rules: Vec<WireThreshold>,
    #[serde(default)]
    notifications_rule: WireNotifications,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFilter {
    #[serde(default)]
    projects: Vec<String>,
    #[serde(default)]
    credit_types_treatment: Option<String>,
    #[serde(default)]
    credit_types: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAmount {
    #[serde(default)]
    specified_amount: Option<WireMoney>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMoney {
    #[serde(default)]
    currency_code: String,
    #[serde(default, deserialize_with = "opt_int64")]
    units: Option<i64>,
    #[serde(default)]
    nanos: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireThreshold {
    threshold_percent: f64,
    #[serde(default)]
    spend_basis: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireNotifications {
    #[serde(default)]
    pubsub_topic: Option<String>,
}

fn budget_from_wire(wire: WireBudget) -> Result<Budget, PortError> {
    let name = BudgetName(wire.name);
    budget_path(&name).map_err(|_| unsupported(format!("`{}` is not a budget name", name.0)))?;
    let projects = wire
        .budget_filter
        .projects
        .iter()
        .map(|project| {
            project
                .strip_prefix("projects/")
                .and_then(|digits| digits.parse().ok())
                .map(ProjectNumber)
                .ok_or_else(|| unsupported(format!("budget {} filters on `{project}`", name.0)))
        })
        .collect::<Result<_, _>>()?;
    let credit_types = match wire.budget_filter.credit_types_treatment.as_deref() {
        // The API default when the field is absent.
        None | Some("INCLUDE_ALL_CREDITS") => CreditTypesTreatment::IncludeAll,
        Some("EXCLUDE_ALL_CREDITS") => CreditTypesTreatment::ExcludeAll,
        Some("INCLUDE_SPECIFIED_CREDITS") => {
            CreditTypesTreatment::IncludeSpecified(wire.budget_filter.credit_types)
        }
        Some(other) => {
            return Err(unsupported(format!(
                "budget {} has credit treatment {other}",
                name.0
            )));
        }
    };
    let amount = wire.amount.specified_amount.map(|money| Money {
        currency_code: money.currency_code,
        units: money.units.unwrap_or(0),
        nanos: money.nanos,
    });
    let threshold_percents = wire
        .threshold_rules
        .iter()
        .filter(|rule| rule.spend_basis.as_deref() != Some("FORECASTED_SPEND"))
        .map(|rule| percent_from_wire(&name, rule.threshold_percent))
        .collect::<Result<_, _>>()?;
    Ok(Budget {
        display_name: wire.display_name,
        amount,
        projects,
        threshold_percents,
        credit_types,
        pubsub_topic: wire
            .notifications_rule
            .pubsub_topic
            .filter(|topic| !topic.is_empty()),
        name,
    })
}

/// `0.5` → 50. Fractions of a percent cannot be represented and fail closed.
fn percent_from_wire(name: &BudgetName, fraction: f64) -> Result<u16, PortError> {
    let percent = (fraction * 100.0).round();
    let exact = (percent / 100.0 - fraction).abs() < 1e-9;
    if exact && (0.0..=f64::from(u16::MAX)).contains(&percent) {
        Ok(percent as u16)
    } else {
        Err(unsupported(format!(
            "budget {} has threshold {fraction}, not a whole percent",
            name.0
        )))
    }
}

// ---------------------------------------------------------------------------------------------
// Domain → wire
// ---------------------------------------------------------------------------------------------

fn budget_to_wire(spec: &BudgetSpec) -> Result<Value, PortError> {
    if spec.threshold_percents.is_empty() {
        return Err(PortError::InvalidArgument {
            message: "a budget needs at least one threshold for Pub/Sub notifications".into(),
        });
    }
    let mut filter = Map::new();
    filter.insert(
        "projects".into(),
        json!(
            spec.projects
                .iter()
                .map(|number| format!("projects/{}", number.0))
                .collect::<Vec<_>>()
        ),
    );
    filter.insert("calendarPeriod".into(), json!("MONTH"));
    match &spec.credit_types {
        CreditTypesTreatment::IncludeAll => {
            filter.insert("creditTypesTreatment".into(), json!("INCLUDE_ALL_CREDITS"));
        }
        CreditTypesTreatment::ExcludeAll => {
            filter.insert("creditTypesTreatment".into(), json!("EXCLUDE_ALL_CREDITS"));
        }
        CreditTypesTreatment::IncludeSpecified(types) => {
            filter.insert(
                "creditTypesTreatment".into(),
                json!("INCLUDE_SPECIFIED_CREDITS"),
            );
            filter.insert("creditTypes".into(), json!(types));
        }
    }
    let thresholds: Vec<Value> = spec
        .threshold_percents
        .iter()
        .map(|percent| {
            json!({
                "thresholdPercent": f64::from(*percent) / 100.0,
                "spendBasis": "CURRENT_SPEND",
            })
        })
        .collect();
    let notifications = match &spec.pubsub_topic {
        Some(topic) => json!({ "pubsubTopic": topic, "schemaVersion": "1.0" }),
        None => json!({}),
    };
    Ok(json!({
        "displayName": spec.display_name,
        "budgetFilter": filter,
        "amount": { "specifiedAmount": money_to_wire(&spec.amount)? },
        "thresholdRules": thresholds,
        "notificationsRule": notifications,
    }))
}

/// `google.type.Money` with explicit `units` (int64 as a string) and `nanos`.
fn money_to_wire(money: &Money) -> Result<Value, PortError> {
    let invalid = |message: String| PortError::InvalidArgument { message };
    let code = money.currency_code.as_bytes();
    if code.len() != 3 || !code.iter().all(u8::is_ascii_uppercase) {
        return Err(invalid(format!(
            "`{}` is not an ISO 4217 currency code",
            money.currency_code
        )));
    }
    let signs_agree =
        (money.units >= 0 && money.nanos >= 0) || (money.units <= 0 && money.nanos <= 0);
    if money.nanos.unsigned_abs() >= 1_000_000_000 || !signs_agree {
        return Err(invalid(format!(
            "{} units and {} nanos is not a valid amount",
            money.units, money.nanos
        )));
    }
    Ok(json!({
        "currencyCode": money.currency_code,
        "units": money.units.to_string(),
        "nanos": money.nanos,
    }))
}

/// Billing account IDs are upper-case (`012345-6789AB-CDEF01`).
fn account_segment(account: &BillingAccountId) -> Result<&str, PortError> {
    let id = account.0.as_str();
    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(id)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a billing account ID"),
        })
    }
}

/// Checks `billingAccounts/{a}/budgets/{id}` and returns it as a relative path.
fn budget_path(budget: &BudgetName) -> Result<String, PortError> {
    match budget.0.split('/').collect::<Vec<_>>().as_slice() {
        ["billingAccounts", account, "budgets", id] => Ok(format!(
            "billingAccounts/{}/budgets/{}",
            account_segment(&BillingAccountId((*account).to_owned()))?,
            path_segment("budget id", id)?
        )),
        _ => Err(PortError::InvalidArgument {
            message: format!("`{}` is not a budget name", budget.0),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eur(units: i64, nanos: i32) -> Money {
        Money {
            currency_code: "EUR".into(),
            units,
            nanos,
        }
    }

    #[test]
    fn money_is_sent_as_units_and_nanos() {
        assert_eq!(
            money_to_wire(&eur(0, 10_000_000)),
            Ok(json!({"currencyCode": "EUR", "units": "0", "nanos": 10_000_000}))
        );
        assert_eq!(
            money_to_wire(&eur(1, 0)),
            Ok(json!({"currencyCode": "EUR", "units": "1", "nanos": 0}))
        );
        for bad in [eur(1, -1), eur(-1, 1), eur(0, 1_000_000_000)] {
            assert!(money_to_wire(&bad).is_err(), "{bad:?}");
        }
        let lower = Money {
            currency_code: "eur".into(),
            ..eur(1, 0)
        };
        assert!(money_to_wire(&lower).is_err());
    }

    #[test]
    fn thresholds_are_whole_percents() {
        let name = BudgetName("billingAccounts/A/budgets/b".into());
        assert_eq!(percent_from_wire(&name, 0.5), Ok(50));
        assert_eq!(percent_from_wire(&name, 1.0), Ok(100));
        assert_eq!(percent_from_wire(&name, 0.01), Ok(1));
        assert!(percent_from_wire(&name, 0.125).is_err());
        assert!(percent_from_wire(&name, -0.5).is_err());
    }

    #[test]
    fn budget_names_are_checked() {
        assert!(
            budget_path(&BudgetName(
                "billingAccounts/01AB23-45CD67-89EF01/budgets/22222222-2222".into()
            ))
            .is_ok()
        );
        for bad in [
            "budgets/x",
            "billingAccounts/../budgets/x",
            "billingAccounts/A/budgets/../x",
            "billingAccounts/A/budgets/x/y",
        ] {
            assert!(budget_path(&BudgetName(bad.into())).is_err(), "{bad}");
        }
    }
}
