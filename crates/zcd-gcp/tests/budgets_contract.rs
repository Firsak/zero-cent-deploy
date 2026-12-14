//! `BudgetsRest` against Cloud Billing Budget v1 responses.
//!
//! * `budgets_list.json` is **recorded** (real budgets, account ID scrubbed); it includes the
//!   `nanos: 1` budget of the gcloud bug and budgets without a topic.
//! * Single-budget answers and the SERVICE_DISABLED error are synthetic.
//!
//! Amounts go out as explicit `units` + `nanos`; a fresh API enablement is waited out every 20 s
//! for up to 3 min with an injected sleeper, so the tests do not wait.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};
use zcd_core::ports::{
    BillingAccountId, BudgetName, BudgetSpec, BudgetsApi, CLOUD_RUN_SERVICE_ID,
    CreditTypesTreatment, Money, PortError, ProjectNumber, SpendCap, SpendCapBudgetSpec,
    SpendCapInput, SpendCapOutput,
};
use zcd_gcp::enablement::Sleeper;
use zcd_gcp::{BudgetsRest, EnablementWait};

use common::*;

const ACCOUNT: &str = "000000-000000-000000";
const BUDGETS_PATH: &str = "/v1/billingAccounts/000000-000000-000000/budgets";
const BUDGET_NAME: &str =
    "billingAccounts/000000-000000-000000/budgets/7f2b9c1e-4d3a-4b5c-8e6f-0a1b2c3d4e5f";

/// What the recorded budget and zcd budgets use.
const CREDIT_TYPES: [&str; 6] = zcd_core::ports::ZCD_BUDGET_CREDIT_TYPES;

/// Adapter whose enablement wait records the sleeps instead of sleeping.
fn budgets(h: &Harness) -> (BudgetsRest, Arc<Mutex<Vec<Duration>>>) {
    let slept = Arc::new(Mutex::new(Vec::new()));
    let log = slept.clone();
    let sleeper: Sleeper = Arc::new(move |duration| {
        log.lock().expect("sleep log").push(duration);
        Box::pin(async {})
    });
    let api = BudgetsRest::new(h.client.clone())
        .with_enablement_wait(EnablementWait::default().with_sleeper(sleeper));
    (api, slept)
}

fn account() -> BillingAccountId {
    BillingAccountId(ACCOUNT.into())
}

fn eur(units: i64, nanos: i32) -> Money {
    Money {
        currency_code: "EUR".into(),
        units,
        nanos,
    }
}

fn spec() -> BudgetSpec {
    BudgetSpec {
        display_name: "zcd-zcd-home-4f2a1c".into(),
        amount: eur(1, 0),
        projects: vec![ProjectNumber(100_000_000_042)],
        threshold_percents: vec![50, 100],
        credit_types: CreditTypesTreatment::IncludeSpecified(
            CREDIT_TYPES.iter().map(|t| (*t).to_owned()).collect(),
        ),
        pubsub_topic: Some("projects/zcd-home-4f2a1c/topics/zcd-ks-budget".into()),
    }
}

/// The full wire form zcd sends for [`spec`].
fn spec_wire() -> Value {
    json!({
        "displayName": "zcd-zcd-home-4f2a1c",
        "budgetFilter": {
            "projects": ["projects/100000000042"],
            "calendarPeriod": "MONTH",
            "creditTypesTreatment": "INCLUDE_SPECIFIED_CREDITS",
            "creditTypes": CREDIT_TYPES,
        },
        "amount": {"specifiedAmount": {"currencyCode": "EUR", "units": "1", "nanos": 0}},
        "thresholdRules": [
            {"thresholdPercent": 0.5, "spendBasis": "CURRENT_SPEND"},
            {"thresholdPercent": 1.0, "spendBasis": "CURRENT_SPEND"},
        ],
        "notificationsRule": {
            "pubsubTopic": "projects/zcd-home-4f2a1c/topics/zcd-ks-budget",
            "schemaVersion": "1.0",
        },
    })
}

#[tokio::test]
async fn recorded_budgets_are_parsed_including_foreign_ones() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(BUDGETS_PATH))
        .respond_with(replay("budgets_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, _) = budgets(&h);
    let list = api.list_budgets(&account()).await.expect("list");
    assert_eq!(list.len(), 4);
    let nanos_bug = &list[0];
    assert_eq!(nanos_bug.display_name, "zcd-s8-killswitch-test");
    // The gcloud bug: 10⁻⁹ EUR, units absent.
    assert_eq!(nanos_bug.amount, Some(eur(0, 1)));
    assert_eq!(nanos_bug.projects, [ProjectNumber(100_000_000_879)]);
    assert_eq!(nanos_bug.threshold_percents, [50, 100]);
    assert_eq!(
        nanos_bug.pubsub_topic.as_deref(),
        Some("projects/zcd-ks-test-5e6f70/topics/zcd-ks-budget")
    );
    assert_eq!(
        nanos_bug.credit_types,
        CreditTypesTreatment::IncludeSpecified(
            CREDIT_TYPES.iter().map(|t| (*t).to_owned()).collect()
        )
    );
    assert_eq!(list[1].amount, Some(eur(1, 0)));
    assert_eq!(list[1].threshold_percents, [1, 50, 100]);
    assert_eq!(list[1].pubsub_topic, None);
    // An account-wide budget has no project filter.
    assert!(list[3].projects.is_empty());
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn create_sends_units_nanos_credits_thresholds_and_topic() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(BUDGETS_PATH))
        .and(body_json(spec_wire()))
        .respond_with(replay_synthetic("budgets_budget.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, slept) = budgets(&h);
    let created = api
        .create_budget(&account(), &spec())
        .await
        .expect("create");
    assert_eq!(created.name, BudgetName(BUDGET_NAME.into()));
    assert_eq!(created.amount, Some(eur(1, 0)));
    assert_eq!(created.threshold_percents, [50, 100]);
    assert!(slept.lock().expect("log").is_empty());
    h.server.verify().await;
    // The budget call is billed to the zcd project.
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn amount_patch_touches_only_the_amount() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(format!("/v1/{BUDGET_NAME}")))
        .and(query_param("updateMask", "amount"))
        .and(body_json(json!({"amount": {"specifiedAmount": {
            "currencyCode": "EUR", "units": "0", "nanos": 10_000_000
        }}})))
        .respond_with(replay_synthetic("budgets_budget.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, _) = budgets(&h);
    api.set_budget_amount(&BudgetName(BUDGET_NAME.into()), &eur(0, 10_000_000))
        .await
        .expect("patched");
    h.server.verify().await;
}

#[tokio::test]
async fn update_rewrites_every_managed_field() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(format!("/v1/{BUDGET_NAME}")))
        .and(query_param(
            "updateMask",
            "displayName,amount,budgetFilter,thresholdRules,notificationsRule",
        ))
        .and(body_json(spec_wire()))
        .respond_with(replay_synthetic("budgets_budget.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, _) = budgets(&h);
    api.update_budget(&BudgetName(BUDGET_NAME.into()), &spec())
        .await
        .expect("updated");
    h.server.verify().await;
}

#[tokio::test]
async fn freshly_enabled_api_is_waited_out_every_20_seconds() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(BUDGETS_PATH))
        .respond_with(replay_synthetic("budgets_error_403_service_disabled.json"))
        .up_to_n_times(2)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(BUDGETS_PATH))
        .respond_with(replay_synthetic("budgets_budget.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, slept) = budgets(&h);
    api.create_budget(&account(), &spec())
        .await
        .expect("create");
    assert_eq!(
        *slept.lock().expect("log"),
        vec![Duration::from_secs(20); 2]
    );
    assert_eq!(h.requests().await.len(), 3);
    h.server.verify().await;
}

#[tokio::test]
async fn a_disabled_api_gives_up_after_3_minutes() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(BUDGETS_PATH))
        .respond_with(replay_synthetic("budgets_error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    let (api, slept) = budgets(&h);
    assert_eq!(
        api.list_budgets(&account()).await,
        Err(PortError::ServiceDisabled {
            service: "billingbudgets.googleapis.com".into(),
            project: PROJECT.into(),
        })
    );
    assert_eq!(
        slept.lock().expect("log").iter().sum::<Duration>(),
        Duration::from_secs(180)
    );
    assert_eq!(h.requests().await.len(), 10);
}

#[tokio::test]
async fn other_errors_are_not_waited_out() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(BUDGETS_PATH))
        .respond_with(replay_synthetic("error_403_permission.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/v1/{BUDGET_NAME}")))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    let (api, slept) = budgets(&h);
    assert!(matches!(
        api.list_budgets(&account()).await,
        Err(PortError::PermissionDenied { .. })
    ));
    assert!(matches!(
        api.set_budget_amount(&BudgetName(BUDGET_NAME.into()), &eur(1, 0))
            .await,
        Err(PortError::NotFound { .. })
    ));
    assert!(slept.lock().expect("log").is_empty());
}

#[tokio::test]
async fn invalid_amounts_and_names_are_refused_locally() {
    let h = Harness::start().await;
    let (api, _) = budgets(&h);
    let mut bad = spec();
    bad.amount = eur(1, -5);
    assert!(matches!(
        api.create_budget(&account(), &bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    let mut bad = spec();
    bad.threshold_percents.clear();
    assert!(matches!(
        api.create_budget(&account(), &bad).await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(matches!(
        api.set_budget_amount(&BudgetName("budgets/../x".into()), &eur(1, 0))
            .await,
        Err(PortError::InvalidArgument { .. })
    ));
    assert!(h.requests().await.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Spend caps
// ---------------------------------------------------------------------------------------------

const CAP_NAME: &str =
    "billingAccounts/000000-000000-000000/budgets/3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f";

fn cap_spec() -> SpendCapBudgetSpec {
    SpendCapBudgetSpec {
        display_name: "zcd spend cap zcd-shop-9b8c7d".into(),
        amount: eur(20, 0),
        project: ProjectNumber(100_000_000_077),
        service: CLOUD_RUN_SERVICE_ID.into(),
    }
}

/// The only form Google accepts: one project and service, no credits, 50/80/100 % of current
/// spend, project-level recipients, no topic, cap configured.
fn cap_wire() -> Value {
    json!({
        "displayName": "zcd spend cap zcd-shop-9b8c7d",
        "budgetFilter": {
            "projects": ["projects/100000000077"],
            "services": ["services/152E-C115-5142"],
            "creditTypesTreatment": "EXCLUDE_ALL_CREDITS",
            "calendarPeriod": "MONTH",
        },
        "amount": {"specifiedAmount": {"currencyCode": "EUR", "units": "20", "nanos": 0}},
        "thresholdRules": [
            {"thresholdPercent": 0.5, "spendBasis": "CURRENT_SPEND"},
            {"thresholdPercent": 0.8, "spendBasis": "CURRENT_SPEND"},
            {"thresholdPercent": 1.0, "spendBasis": "CURRENT_SPEND"},
        ],
        "notificationsRule": {"enableProjectLevelRecipients": true},
        "spendCap": {"inputState": "CONFIGURED"},
    })
}

#[tokio::test]
async fn a_spend_cap_budget_is_created_in_the_one_accepted_form() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(BUDGETS_PATH))
        .and(body_json(cap_wire()))
        .respond_with(replay_synthetic("budgets_spend_cap_budget.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, _) = budgets(&h);
    let created = api
        .create_spend_cap_budget(&account(), &cap_spec())
        .await
        .expect("created");
    assert_eq!(created.name, BudgetName(CAP_NAME.into()));
    assert_eq!(created.threshold_percents, [50, 80, 100]);
    assert_eq!(created.credit_types, CreditTypesTreatment::ExcludeAll);
    assert_eq!(created.pubsub_topic, None);
    let sent: Value = serde_json::from_slice(&h.requests().await[0].body).expect("json");
    assert!(!contains_key(&sent, "pubsubTopic"), "{sent}");
    assert!(
        !contains_key(&sent, "monitoringNotificationChannels"),
        "{sent}"
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn bad_spend_cap_specs_are_refused_before_sending() {
    let h = Harness::start().await;
    let (api, _) = budgets(&h);
    let negative = SpendCapBudgetSpec {
        amount: eur(-1, 0),
        ..cap_spec()
    };
    let service = SpendCapBudgetSpec {
        service: "services/152E-C115-5142".into(),
        ..cap_spec()
    };
    for bad in [negative, service] {
        assert!(
            matches!(
                api.create_spend_cap_budget(&account(), &bad).await,
                Err(PortError::InvalidArgument { .. })
            ),
            "{bad:?}"
        );
    }
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn google_s_refusal_of_a_spend_cap_form_is_not_waited_out() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(BUDGETS_PATH))
        .respond_with(replay_synthetic("budgets_error_400_spend_cap_topic.json"))
        .mount(&h.server)
        .await;
    let (api, slept) = budgets(&h);
    let refused = api.create_spend_cap_budget(&account(), &cap_spec()).await;
    assert!(
        matches!(&refused, Err(PortError::InvalidArgument { message }) if message.contains("PubSub")),
        "{refused:?}"
    );
    assert_eq!(h.requests().await.len(), 1);
    assert!(slept.lock().expect("log").is_empty());
}

#[tokio::test]
async fn the_spend_cap_state_is_read_and_unknown_output_states_are_kept() {
    let h = Harness::start().await;
    let mut unknown = synthetic_body("budgets_spend_cap_budget.json");
    unknown["spendCap"]["outputState"] = json!("SUSPENDED_FOR_REVIEW");
    let mut plain = synthetic_body("budgets_spend_cap_budget.json");
    plain.as_object_mut().expect("budget").remove("spendCap");
    let mut no_output = synthetic_body("budgets_spend_cap_budget.json");
    no_output["spendCap"] = json!({"inputState": "CONFIGURED", "reconciling": true});
    for body in [
        synthetic_body("budgets_spend_cap_budget.json"),
        unknown,
        plain,
        no_output,
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/v1/{CAP_NAME}")))
            .respond_with(json(200, body))
            .up_to_n_times(1)
            .mount(&h.server)
            .await;
    }
    let (api, _) = budgets(&h);
    let name = BudgetName(CAP_NAME.into());
    assert_eq!(
        api.spend_cap(&name).await,
        Ok(Some(SpendCap {
            input: SpendCapInput::Configured,
            output: SpendCapOutput::Enforced,
        }))
    );
    assert_eq!(
        api.spend_cap(&name).await,
        Ok(Some(SpendCap {
            input: SpendCapInput::Configured,
            output: SpendCapOutput::Other("SUSPENDED_FOR_REVIEW".into()),
        }))
    );
    assert_eq!(api.spend_cap(&name).await, Ok(None));
    assert_eq!(
        api.spend_cap(&name).await,
        Ok(Some(SpendCap {
            input: SpendCapInput::Configured,
            output: SpendCapOutput::Other("STATE_UNSPECIFIED".into()),
        }))
    );
}

#[tokio::test]
async fn lifting_a_cap_patches_only_its_input_state() {
    let h = Harness::start().await;
    let mut lifted = synthetic_body("budgets_spend_cap_budget.json");
    lifted["spendCap"] = json!({"inputState": "AWAITING_NEXT_PERIOD", "outputState": "ENFORCED"});
    Mock::given(method("PATCH"))
        .and(path(format!("/v1/{CAP_NAME}")))
        .and(query_param("updateMask", "spendCap.inputState"))
        .and(body_json(
            json!({"spendCap": {"inputState": "AWAITING_NEXT_PERIOD"}}),
        ))
        .respond_with(json(200, lifted))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, _) = budgets(&h);
    assert_eq!(
        api.set_spend_cap_input(
            &BudgetName(CAP_NAME.into()),
            SpendCapInput::AwaitingNextPeriod
        )
        .await,
        Ok(SpendCap {
            input: SpendCapInput::AwaitingNextPeriod,
            output: SpendCapOutput::Enforced,
        })
    );
    h.server.verify().await;
}

#[tokio::test]
async fn delete_waits_out_a_fresh_enablement() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/{CAP_NAME}")))
        .respond_with(replay_synthetic("budgets_error_403_service_disabled.json"))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/{CAP_NAME}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .expect(1)
        .mount(&h.server)
        .await;
    let (api, slept) = budgets(&h);
    api.delete_budget(&BudgetName(CAP_NAME.into()))
        .await
        .expect("deleted");
    assert_eq!(*slept.lock().expect("log"), vec![Duration::from_secs(20)]);
    h.server.verify().await;
}
