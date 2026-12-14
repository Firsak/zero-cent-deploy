//! `zcd ls [--project <id>] [--json]`: what zcd runs where (the inventory in
//! `zcd_core::inventory`).
//!
//! * Only reads Google Cloud, and Neon with a key: `NEON_API_KEY`, else the one `zcd neon login`
//!   stored (the key is never printed). The database secrets of `zcd neon link` name the app that
//!   uses each Neon project; the Firestore role of an app's own account names the app that uses
//!   the project's Firestore `(default)` database.
//! * Default: every active project labelled `zcd-host` (shared and isolated); `--project` limits
//!   it to one, labelled or not.
//! * Tables of projects (kill-switch level, spend this billing month), services, domains and
//!   databases, then the warnings. `--json` prints the document of schema 1 instead.
//! * A read that fails is a warning and the rest still prints. Exit code 1 only when nothing at
//!   all could be read (the output still names why).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::SystemTime;

use clap::Args;
use zcd_core::inventory::{
    BudgetReads, CostView, DatabaseKind, IngressView, Inventory, InventoryPorts, KillSwitchView,
    ReleaseView, ServiceRole, SourceView, SpendCapView, collect,
};
use zcd_core::ks_state::AckMode;
use zcd_core::ports::{NeonApi, PortError, ProjectId};
use zcd_core::reconcile::revive::raised_budget_stays;
use zcd_ext::{NeonKey, NeonRest};
use zcd_gcp::{
    BillingRest, BudgetsRest, ComputeRest, FirestoreRest, GcpClient, HostingRest, NetworkPolicy,
    ProjectsRest, RunRest, SecretsRest, StorageRest,
};

use crate::commands::init::{ClientQuota, bootstrap_client};

/// `zcd ls` arguments.
#[derive(Debug, Clone, Args)]
pub struct LsArgs {
    /// Only this project (default: every project labelled zcd-host).
    #[arg(long, value_parser = ProjectId::parse)]
    pub project: Option<ProjectId>,
    /// Print the inventory as JSON (schema 1).
    #[arg(long)]
    pub json: bool,
}

/// What `zcd ls` prints and whether it exits with 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsOutput {
    pub text: String,
    pub fails: bool,
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

/// Columns separated by two spaces, each as wide as its widest cell; the last one unpadded.
fn table(out: &mut String, header: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = header.iter().map(|title| title.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut line = |cells: Vec<&str>| {
        let mut text = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                text.push_str(cell);
            } else {
                let pad = widths[index] - cell.chars().count();
                let _ = write!(text, "{cell}{:pad$}  ", "");
            }
        }
        let _ = writeln!(out, "{}", text.trim_end());
    };
    line(header.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

fn section(out: &mut String, title: &str, header: &[&str], rows: &[Vec<String>]) {
    let _ = writeln!(out, "\n{title}");
    if rows.is_empty() {
        let _ = writeln!(out, "none");
    } else {
        table(out, header, rows);
    }
}

fn or_dash(value: Option<&str>) -> String {
    value.unwrap_or("-").to_owned()
}

fn ingress(view: IngressView) -> &'static str {
    match view {
        IngressView::All => "all",
        IngressView::Internal => "internal",
        IngressView::InternalAndCloudLoadBalancing => "internal-and-cloud-load-balancing",
    }
}

fn role(view: ServiceRole) -> &'static str {
    match view {
        ServiceRole::App => "app",
        ServiceRole::Preview => "preview",
        ServiceRole::System => "system",
    }
}

fn spend_cap(view: SpendCapView) -> &'static str {
    match view {
        SpendCapView::Configured => "configured",
        SpendCapView::Enforced => "ENFORCED (Cloud Run answers 503)",
        SpendCapView::AwaitingNextPeriod => "lifted until next month",
        SpendCapView::Other => "unknown state",
        SpendCapView::None => "none",
        SpendCapView::NotRead => "not read",
        SpendCapView::Unreadable => "unreadable",
    }
}

fn release(view: ReleaseView) -> &'static str {
    match view {
        ReleaseView::Live => "live",
        ReleaseView::Disabled => "disabled",
        ReleaseView::None => "not released",
        ReleaseView::Unknown => "unknown",
    }
}

/// The text `zcd ls` prints.
pub fn render(inventory: &Inventory) -> String {
    let count = inventory.projects.len();
    let mut out = format!(
        "zcd ls: {count} project{}, billing month from {}\n",
        if count == 1 { "" } else { "s" },
        inventory.billing_month_start
    );

    let projects: Vec<Vec<String>> = inventory
        .projects
        .iter()
        .map(|row| {
            let name = if row.complete {
                row.project.clone()
            } else {
                format!("{} (incomplete)", row.project)
            };
            let kill_switch = match (row.kill_switch, row.kill_switch_level) {
                (KillSwitchView::Ok, Some(level)) => format!("level {level}"),
                (KillSwitchView::Ok | KillSwitchView::Unreadable, _) => "unreadable".to_owned(),
                (KillSwitchView::Missing, _) => "missing".to_owned(),
                (KillSwitchView::Corrupt, _) => "corrupt".to_owned(),
            };
            let cost = match (row.cost, row.cost_this_month.as_deref()) {
                (CostView::Recorded, Some(amount)) => amount.to_owned(),
                (CostView::NoData, _) => "no data".to_owned(),
                (CostView::Recorded | CostView::Unreadable, _) => "unreadable".to_owned(),
            };
            vec![
                name,
                or_dash(row.host.as_deref()),
                or_dash(row.app.as_deref()),
                or_dash(row.region.as_deref()),
                kill_switch,
                cost,
            ]
        })
        .collect();
    section(
        &mut out,
        "PROJECTS",
        &[
            "PROJECT",
            "HOST",
            "APP",
            "REGION",
            "KILL SWITCH",
            "COST THIS MONTH",
        ],
        &projects,
    );

    let services: Vec<Vec<String>> = inventory
        .services
        .iter()
        .map(|row| {
            let bound =
                |value: Option<u32>| value.map_or_else(|| "?".to_owned(), |n| n.to_string());
            vec![
                row.project.clone(),
                row.service.clone(),
                row.region.clone(),
                role(row.role).to_owned(),
                ingress(row.ingress).to_owned(),
                format!("{}-{}", bound(row.min_instances), bound(row.max_instances)),
                or_dash(row.latest_ready_revision.as_deref()),
                row.image_mb
                    .map_or_else(|| "-".to_owned(), |mb| format!("{mb} MB")),
                row.cold_start_ms
                    .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms")),
                or_dash(row.url.as_deref()),
            ]
        })
        .collect();
    section(
        &mut out,
        "SERVICES",
        &[
            "PROJECT", "SERVICE", "REGION", "ROLE", "INGRESS", "MIN-MAX", "REVISION", "IMAGE",
            "COLD", "URL",
        ],
        &services,
    );

    let domains: Vec<Vec<String>> = inventory
        .domains
        .iter()
        .map(|row| {
            let mut names = vec![row.default_domain.clone()];
            names.extend(row.custom_domains.iter().map(|domain| {
                if domain.host_state == "HOST_ACTIVE" && domain.cert_state == "CERT_ACTIVE" {
                    domain.domain.clone()
                } else {
                    format!("{} (pending)", domain.domain)
                }
            }));
            let routes: Vec<String> = row
                .routes
                .iter()
                .map(|route| format!("{} → {}", route.path, route.service))
                .collect();
            vec![
                row.project.clone(),
                row.site.clone(),
                release(row.release).to_owned(),
                names.join(", "),
                if routes.is_empty() {
                    "-".to_owned()
                } else {
                    routes.join(", ")
                },
            ]
        })
        .collect();
    section(
        &mut out,
        "DOMAINS",
        &["PROJECT", "SITE", "RELEASE", "DOMAINS", "ROUTES"],
        &domains,
    );

    let databases: Vec<Vec<String>> = inventory
        .databases
        .iter()
        .map(|row| {
            let (kind, detail) = match row.kind {
                DatabaseKind::Firestore => {
                    let mut detail = or_dash(row.detail.as_deref());
                    for linked in &row.linked_apps {
                        let _ = write!(detail, ", app {}", linked.app);
                    }
                    ("firestore", detail)
                }
                DatabaseKind::Vm => {
                    let mut detail = or_dash(row.detail.as_deref());
                    for linked in &row.linked_apps {
                        let _ = write!(detail, ", database of app {}", linked.app);
                    }
                    ("vm", detail)
                }
                DatabaseKind::Neon => {
                    let mut detail = format!(
                        "id {}, branch {}",
                        row.id.as_deref().unwrap_or("-"),
                        row.detail.as_deref().unwrap_or("-")
                    );
                    for linked in &row.linked_apps {
                        let _ = write!(
                            detail,
                            ", app {} ({}{})",
                            linked.app,
                            linked.project,
                            linked
                                .branch
                                .as_deref()
                                .map(|branch| format!(", branch {branch}"))
                                .unwrap_or_default()
                        );
                    }
                    ("neon", detail)
                }
            };
            vec![
                kind.to_owned(),
                or_dash(row.project.as_deref()),
                row.name.clone(),
                or_dash(row.location.as_deref()),
                detail,
            ]
        })
        .collect();
    section(
        &mut out,
        "DATABASES",
        &["KIND", "PROJECT", "NAME", "LOCATION", "DETAIL"],
        &databases,
    );

    // Apps in a paid project of their own: ceiling, spend and where the month is heading.
    let paid: Vec<Vec<String>> = inventory
        .projects
        .iter()
        .filter_map(|row| {
            let graduate = row.graduate.as_ref()?;
            let cost = match row.cost {
                CostView::Recorded => or_dash(row.cost_this_month.as_deref()),
                CostView::NoData => "no data".to_owned(),
                CostView::Unreadable => "unreadable".to_owned(),
            };
            let stage = graduate.move_progress.as_ref().map_or_else(
                || "-".to_owned(),
                |progress| {
                    let mut text = format!("{} {}", progress.direction, progress.stage);
                    if progress.maintenance {
                        text.push_str(", maintenance on");
                    }
                    text
                },
            );
            let mut ceiling = or_dash(graduate.ceiling.as_deref());
            if let Some(on_ceiling) = &graduate.on_ceiling {
                let _ = write!(ceiling, " ({on_ceiling})");
            }
            let mut forecast = or_dash(graduate.forecast.as_deref());
            if let Some(alert) = &graduate.ceiling_alert {
                let _ = write!(
                    forecast,
                    "; ceiling reached ({} at {})",
                    alert.cost, alert.at
                );
            }
            Some(vec![
                row.project.clone(),
                graduate.app.clone(),
                ceiling,
                cost,
                forecast,
                spend_cap(graduate.spend_cap).to_owned(),
                stage,
            ])
        })
        .collect();
    if !paid.is_empty() {
        section(
            &mut out,
            "PAID PROJECTS",
            &[
                "PROJECT",
                "APP",
                "CEILING",
                "SPENT",
                "FORECAST",
                "SPEND CAP",
                "MOVE",
            ],
            &paid,
        );
    }
    let moved: Vec<Vec<String>> = inventory
        .projects
        .iter()
        .flat_map(|row| {
            row.moved_apps.iter().map(|moved| {
                vec![
                    row.project.clone(),
                    moved.app.clone(),
                    moved.to_project.clone(),
                    moved.stage.clone(),
                ]
            })
        })
        .collect();
    if !moved.is_empty() {
        section(
            &mut out,
            "MOVED APPS",
            &["PROJECT", "APP", "PAID PROJECT", "STAGE"],
            &moved,
        );
    }

    if !inventory.warnings.is_empty() {
        let _ = writeln!(out, "\nWARNINGS");
        for warning in &inventory.warnings {
            match &warning.project {
                Some(project) => {
                    let _ = writeln!(out, "{project}: {}: {}", warning.source, warning.message);
                }
                None => {
                    let _ = writeln!(out, "{}: {}", warning.source, warning.message);
                }
            }
        }
    }

    // A raised budget stays until `zcd init`: every listing reminds of it.
    let raised: Vec<String> = inventory
        .projects
        .iter()
        .filter_map(|row| {
            let ack = row
                .state
                .as_ref()?
                .ack
                .as_ref()
                .filter(|ack| ack.mode == AckMode::RaiseBudget)?;
            Some(format!(
                "{}: the budget is {} instead of 1 (raised at {}): the kill switch acts only at \
                 the higher thresholds; {}",
                row.project,
                ack.budget_amount
                    .map_or_else(|| "above 1".to_owned(), |amount| amount.to_string()),
                ack.raised_at
                    .as_ref()
                    .map_or("an unknown time", |at| at.as_str()),
                raised_budget_stays(&row.project)
            ))
        })
        .collect();
    if !raised.is_empty() {
        let _ = writeln!(out, "\nBUDGET RAISED");
        for line in raised {
            let _ = writeln!(out, "{line}");
        }
    }

    let _ = writeln!(
        out,
        "\nCost: the highest spend the budget reported this billing month, in the billing \
         account's currency; Google's data lags hours behind."
    );
    if inventory.sources.firestore == SourceView::NotSupported {
        let _ = writeln!(
            out,
            "Firestore databases are not listed by this version of zcd."
        );
    }
    if inventory.sources.neon == SourceView::NotConfigured {
        let _ = writeln!(
            out,
            "Neon: run `zcd neon login` (or set NEON_API_KEY) to list Neon projects."
        );
    }
    if inventory.nothing_read {
        let _ = writeln!(out, "Nothing could be read; see the warnings.");
    }
    out
}

/// Reads the inventory and renders it (table or JSON).
pub async fn ls(
    ports: InventoryPorts<'_>,
    args: &LsArgs,
    now: SystemTime,
) -> Result<LsOutput, String> {
    let inventory = collect(ports, args.project.as_ref(), now).await;
    // IAM members and Google errors in the inventory may name a person or a billing account:
    // masked in the table, and string by string in JSON.
    let text = if args.json {
        zcd_core::redact::json_text(
            &serde_json::to_string_pretty(&inventory)
                .map_err(|err| format!("cannot encode the inventory: {err}"))?,
        )
    } else {
        zcd_core::redact::text(&render(&inventory))
    };
    Ok(LsOutput {
        text,
        fails: inventory.nothing_read,
    })
}

// ---------------------------------------------------------------------------------------------
// Real adapters
// ---------------------------------------------------------------------------------------------

/// Owned real adapters for every project `zcd ls` reads.
pub struct Apis {
    projects: ProjectsRest,
    run: RunRest,
    /// Bound to no project: `zcd ls` lists sites and custom domains of several projects.
    hosting: HostingRest,
    compute: ComputeRest,
    storage: StorageRest,
    secrets: SecretsRest,
    firestore: FirestoreRest,
    neon: Option<NeonRest>,
    quota: ClientQuota,
    billing: BillingRest,
    budgets: BudgetsRest,
}

impl Apis {
    /// REST adapters over `client`; Neon only with a key.
    pub fn new(
        client: &Arc<GcpClient>,
        network: NetworkPolicy,
        neon_key: Option<NeonKey>,
    ) -> Result<Self, PortError> {
        Ok(Self {
            projects: ProjectsRest::new(client.clone()),
            run: RunRest::new(client.clone()),
            hosting: HostingRest::unbound(client.clone()),
            compute: ComputeRest::new(client.clone())?,
            storage: StorageRest::new(client.clone()),
            secrets: SecretsRest::new(client.clone()),
            firestore: FirestoreRest::new(client.clone()),
            neon: neon_key
                .map(|key| NeonRest::production(key, network))
                .transpose()?,
            quota: ClientQuota(Arc::clone(client)),
            billing: BillingRest::new(client.clone()),
            budgets: BudgetsRest::new(client.clone()),
        })
    }

    /// Borrowed view for the inventory.
    pub fn ports(&self) -> InventoryPorts<'_> {
        InventoryPorts {
            projects: &self.projects,
            run: &self.run,
            hosting: &self.hosting,
            compute: &self.compute,
            objects: &self.storage,
            firestore: Some(&self.firestore),
            neon: self.neon.as_ref().map(|neon| neon as &dyn NeonApi),
            secrets: Some(&self.secrets),
            quota: &self.quota,
            // Read only for an app's paid project (its spend cap).
            budgets: Some(BudgetReads {
                billing: &self.billing,
                budgets: &self.budgets,
            }),
        }
    }
}

/// `zcd ls` with the real adapters.
pub async fn run(args: &LsArgs, network: NetworkPolicy) -> Result<LsOutput, String> {
    let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
    let key = crate::commands::neon::listing_key(network, args.project.as_ref()).await;
    let apis = Apis::new(&client, network, key).map_err(|err| err.to_string())?;
    ls(apis.ports(), args, SystemTime::now()).await
}

#[cfg(test)]
mod tests {
    use zcd_core::ports::{PortError, SiteId};
    use zcd_testkit::inventory::{ISOLATED, InventoryFakes, SHARED, now, project_id};
    use zcd_testkit::{ProjectsCall, RunCall, block_on};

    use super::*;

    fn args(project: Option<&str>, json: bool) -> LsArgs {
        LsArgs {
            project: project.map(project_id),
            json,
        }
    }

    fn ls_text(ports: InventoryPorts<'_>, project: Option<&str>, json: bool) -> LsOutput {
        block_on(ls(ports, &args(project, json), now())).expect("ls")
    }

    /// An app's paid project gets a section of its own: ceiling, spend, forecast, spend cap
    /// and move; the zero-cost project lists the app it moved by its pointer.
    #[test]
    fn a_paid_project_and_a_moved_app_are_listed() {
        use zcd_core::ks_state::{
            Amount, GraduateState, HardStop, HardStopMode, KsState, OnCeiling, state_object,
        };
        use zcd_core::ports::BillingInfo;
        use zcd_core::reconcile::graduate::progress::{Pointer, PointerStage, pointer_location};
        use zcd_testkit::FakeProjects;
        use zcd_testkit::inventory::{ISOLATED_NUMBER, SHARED_NUMBER};

        let mut fakes = InventoryFakes::two_projects();
        let paid = project_id(ISOLATED);
        let mut isolated = fakes.projects.project(&paid).expect("isolated");
        isolated.labels.insert("zcd-graduate".into(), "shop".into());
        fakes.projects = FakeProjects::new()
            .with_project(fakes.projects.project(&project_id(SHARED)).expect("shared"))
            .with_project(isolated);
        let state = KsState::fresh_graduate(
            HardStop {
                mode: HardStopMode::Off,
                consented_by: None,
                consented_at: None,
                project_id: ISOLATED.into(),
            },
            GraduateState {
                app: "shop".into(),
                ceiling: "20".parse().expect("ceiling"),
                currency: "EUR".into(),
                fixed_monthly: Amount::ZERO,
                on_ceiling: OnCeiling::Stop,
                budget_id: "b2".into(),
                prices_sha256: "ab".repeat(32),
                ceiling_alert: None,
            },
        );
        fakes.objects.put(
            &state_object(ISOLATED_NUMBER),
            &state.to_canonical_bytes().expect("state"),
        );
        fakes.objects.put(
            &pointer_location(SHARED_NUMBER, "shop"),
            &serde_json::to_vec(&Pointer {
                to_project: paid.clone(),
                stage: PointerStage::Switch,
            })
            .expect("pointer"),
        );
        fakes.billing = zcd_testkit::FakeBilling::new().with_link(BillingInfo {
            project: paid,
            account: None,
            enabled: false,
        });
        let output = ls_text(fakes.ports(false), None, false);
        assert!(output.text.contains("\nPAID PROJECTS\n"), "{}", output.text);
        assert!(
            output.text.contains("shop  20.00 EUR (stop)"),
            "{}",
            output.text
        );
        assert!(output.text.contains("\nMOVED APPS\n"), "{}", output.text);
        assert!(
            output
                .text
                .contains(&format!("{SHARED}  shop  {ISOLATED}  switch")),
            "{}",
            output.text
        );
    }

    #[test]
    fn table_of_two_projects_with_neon() {
        let fakes = InventoryFakes::two_projects();
        let output = ls_text(fakes.ports(true), None, false);
        assert!(!output.fails);
        insta::assert_snapshot!("ls_table", output.text);
    }

    #[test]
    fn a_raised_budget_is_listed_until_zcd_init_returns_it_to_1() {
        use zcd_core::ks_state::{Ack, KsState, TripLevel, state_object};
        use zcd_testkit::inventory::{SHARED_NUMBER, fresh_state};
        let fakes = InventoryFakes::two_projects();
        let mut state = KsState::parse(&fresh_state(SHARED)).expect("state");
        state.ack = Some(Ack {
            mode: AckMode::RaiseBudget,
            acked_through_interval: None,
            tripped_level: TripLevel::L50,
            cost_at_ack: Default::default(),
            budget_amount: Some("3".parse().expect("amount")),
            raised_at: Some(
                zcd_core::ks_state::Timestamp::parse("2026-11-09T18:00:00Z").expect("ts"),
            ),
        });
        fakes.objects.put(
            &state_object(SHARED_NUMBER),
            &state.to_canonical_bytes().expect("bytes"),
        );
        let output = ls_text(fakes.ports(true), None, false);
        let section = output
            .text
            .split_once("\nBUDGET RAISED\n")
            .map(|(_, rest)| rest.lines().next().unwrap_or_default())
            .expect("a BUDGET RAISED section");
        assert_eq!(
            section,
            format!(
                "{SHARED}: the budget is 3 instead of 1 (raised at 2026-11-09T18:00:00Z): the kill \
                 switch acts only at the higher thresholds; it stays raised until you run `zcd \
                 init --project {SHARED}`, which returns it to 1; zcd never lowers it by itself"
            )
        );
        // Without a raise, no such section (the snapshot of the table shows the rest).
        let output = ls_text(InventoryFakes::two_projects().ports(true), None, false);
        assert!(!output.text.contains("BUDGET RAISED"), "{}", output.text);
    }

    #[test]
    fn json_of_two_projects_with_neon() {
        let fakes = InventoryFakes::two_projects();
        let output = ls_text(fakes.ports(true), None, true);
        assert!(!output.fails);
        let value: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert_eq!(value["schema"], 1);
        assert!(value.get("nothing_read").is_none());
        insta::assert_snapshot!("ls_json", output.text);
    }

    #[test]
    fn json_schema_of_the_inventory() {
        let schema = zcd_core::inventory::json_schema_pretty();
        let value: serde_json::Value = serde_json::from_str(&schema).expect("json");
        assert_eq!(value["title"], "zcd ls");
        assert_eq!(value["properties"]["schema"]["const"], 1);
        insta::assert_snapshot!("ls_json_schema", schema);
    }

    #[test]
    fn the_real_adapters_list_firestore_and_neon_only_with_a_key() {
        let network = NetworkPolicy::Offline;
        let tokens: Arc<dyn zcd_core::ports::TokenSource> =
            Arc::new(zcd_testkit::StaticTokenSource::new(zcd_testkit::FAKE_TOKEN));
        let client = Arc::new(
            GcpClient::bootstrap_builder(tokens)
                .network(network)
                .build()
                .expect("client"),
        );
        let without = Apis::new(&client, network, None).expect("adapters");
        assert!(without.ports().firestore.is_some());
        assert!(without.ports().neon.is_none());
        let with = Apis::new(&client, network, Some(NeonKey::new("napi_fake"))).expect("adapters");
        assert!(with.ports().neon.is_some());
    }

    #[test]
    fn one_unreadable_project_is_marked_and_the_rest_prints() {
        let fakes = InventoryFakes::two_projects();
        fakes.run.fail_next(
            |call| matches!(call, RunCall::ListServices(p) if p.as_str() == ISOLATED),
            PortError::PermissionDenied {
                message: "run.services.list on zcd-shop-7b1d2e".into(),
            },
        );
        fakes.hosting.simulate_site_disable(&SiteId(SHARED.into()));
        let ports = InventoryPorts {
            firestore: None,
            ..fakes.ports(false)
        };
        let output = ls_text(ports, None, false);
        assert!(!output.fails, "something was read: exit 0");
        insta::assert_snapshot!("ls_partial", output.text);
    }

    #[test]
    fn an_email_or_billing_account_in_a_google_error_is_masked_in_the_table_and_json() {
        // After `\n` in JSON text a value is easy to miss; JSON values are masked one by one.
        let message = "user:dev@example.com lacks run.services.list\nbillingAccounts/\
                       000000-000000-000000\nab@example.com";
        for json in [false, true] {
            let fakes = InventoryFakes::two_projects();
            fakes.run.fail_next(
                |call| matches!(call, RunCall::ListServices(p) if p.as_str() == ISOLATED),
                PortError::PermissionDenied {
                    message: message.into(),
                },
            );
            let output = ls_text(fakes.ports(false), None, json);
            for full in ["dev@example.com", "000000-000000-000000", "ab@example.com"] {
                assert!(!output.text.contains(full), "{full}:\n{}", output.text);
            }
            if json {
                let value: serde_json::Value =
                    serde_json::from_str(&output.text).expect("valid JSON");
                let warning = value["warnings"]
                    .as_array()
                    .expect("warnings")
                    .iter()
                    .find_map(|w| w["message"].as_str().filter(|m| m.contains("lacks")))
                    .expect("the warning");
                assert!(
                    warning.contains("user:de…@example.com lacks")
                        && warning.contains("billingAccounts/…-0000\n…@example.com"),
                    "{warning}"
                );
            } else {
                assert!(
                    output.text.contains("user:de…@example.com lacks"),
                    "{}",
                    output.text
                );
            }
        }
    }

    #[test]
    fn the_project_flag_lists_one_project() {
        let fakes = InventoryFakes::two_projects();
        let output = ls_text(fakes.ports(false), Some(ISOLATED), false);
        assert!(!output.fails);
        assert!(
            output.text.starts_with("zcd ls: 1 project, "),
            "{}",
            output.text
        );
        assert!(output.text.contains("zcd-shop-7b1d2e  isolated  shop"));
        assert!(!output.text.contains(SHARED), "{}", output.text);
        assert_eq!(
            fakes.projects.calls(),
            [ProjectsCall::GetProject(project_id(ISOLATED))]
        );
    }

    #[test]
    fn nothing_read_exits_with_1_and_says_why() {
        let fakes = InventoryFakes::two_projects();
        fakes.projects.fail_next(
            |call| matches!(call, ProjectsCall::SearchByLabel { .. }),
            PortError::Unauthenticated {
                message: "run `gcloud auth application-default login`".into(),
            },
        );
        let output = ls_text(fakes.ports(false), None, false);
        assert!(output.fails);
        assert!(output.text.contains(
            "zcd projects: authentication failed: run `gcloud auth application-default login`"
        ));
        assert!(
            output
                .text
                .ends_with("Nothing could be read; see the warnings.\n")
        );

        let fakes = InventoryFakes::two_projects();
        fakes.projects.fail_next(
            |call| matches!(call, ProjectsCall::SearchByLabel { .. }),
            PortError::Unavailable {
                message: "503".into(),
            },
        );
        let output = ls_text(fakes.ports(false), None, true);
        assert!(output.fails, "JSON too");
        let value: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert_eq!(value["warnings"][0]["source"], "zcd projects");
    }

    #[test]
    fn no_zcd_project_is_an_empty_inventory_not_an_error() {
        let fakes = InventoryFakes::empty();
        let output = ls_text(fakes.ports(false), None, false);
        assert!(!output.fails);
        assert!(output.text.starts_with("zcd ls: 0 projects, "));
        assert!(
            output.text.contains("\nSERVICES\nnone\n"),
            "{}",
            output.text
        );
    }
}
