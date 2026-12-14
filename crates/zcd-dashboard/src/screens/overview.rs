//! Overview panels: spend this billing month with its chart, Cloud Run free-tier use of every
//! zcd project, Hosting egress and the kill switch of each project.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::audit::HOSTING_FREE_BYTES_PER_DAY;
use zcd_core::inventory::{CostView, Inventory, KillSwitchView, ProjectRow, SpendCapView};
use zcd_core::ks_state::{AckMode, HardStopMode, Timestamp, degraded_since};
use zcd_core::ports::RunMeter;

use crate::chart::spend_chart;
use crate::html::{esc, grouped, meter, mib, no_data, no_data_block, percent, table};
use crate::load::{Loaded, ProjectProbes, search_failure};

/// Cloud Run's free tier per billing account and month: requests, vCPU-seconds, GiB-seconds
/// (Google's free-tier page).
pub fn free_per_month(meter: RunMeter) -> u64 {
    match meter {
        RunMeter::Requests => 2_000_000,
        RunMeter::VcpuSeconds => 180_000,
        RunMeter::GibSeconds => 360_000,
    }
}

fn meter_name(meter: RunMeter) -> &'static str {
    match meter {
        RunMeter::Requests => "Requests",
        RunMeter::VcpuSeconds => "vCPU-seconds",
        RunMeter::GibSeconds => "GiB-seconds",
    }
}

/// The currency of a project's spend records (the last record that names one).
fn currency(row: &ProjectRow) -> &str {
    row.spend
        .iter()
        .rev()
        .find_map(|point| point.currency.as_deref())
        .unwrap_or("")
}

/// Why the read `source` of `project` failed, as the inventory recorded it.
fn failure<'a>(inventory: &'a Inventory, project: &str, source: &str) -> Option<&'a str> {
    inventory
        .warnings
        .iter()
        .find(|warning| warning.project.as_deref() == Some(project) && warning.source == source)
        .map(|warning| warning.message.as_str())
}

/// The inventory, or the "no data" block of an inventory without projects.
fn projects_of(inventory: &Loaded<Arc<Inventory>>) -> Result<&Inventory, String> {
    let inventory = inventory
        .as_deref()
        .map_err(|reason| no_data_block(reason))?;
    if inventory.projects.is_empty() {
        return Err(match search_failure(&inventory.warnings) {
            Some(reason) => no_data_block(&reason),
            None => "<p>No zcd project found.</p>\n".to_owned(),
        });
    }
    Ok(inventory)
}

/// Spend this billing month against 0, with the chart and the records of each project.
pub fn spend(inventory: &Loaded<Arc<Inventory>>, now: SystemTime) -> String {
    let inventory = match projects_of(inventory) {
        Ok(inventory) => inventory,
        Err(html) => return html,
    };
    let mut out = format!(
        "<p class=\"note\">Target: 0. The month started {} (midnight Pacific time). The highest \
         spend the budget reported, in the billing account's currency; Google's data lags hours \
         behind.</p>\n",
        esc(&inventory.billing_month_start)
    );
    let month_start = Timestamp::parse(&inventory.billing_month_start).ok();
    for row in &inventory.projects {
        let _ = writeln!(out, "<h3>{}</h3>", esc(&row.project));
        let currency = currency(row);
        let spend = match (row.cost, row.cost_this_month.as_deref()) {
            (CostView::Recorded, Some(amount)) => {
                format!("<strong>{}</strong>", esc(&format!("{amount} {currency}")))
            }
            (CostView::NoData, _) => no_data("no budget message this month yet"),
            (CostView::Recorded | CostView::Unreadable, _) => no_data(
                failure(inventory, &row.project, "spend history")
                    .unwrap_or("the spend history could not be read"),
            ),
        };
        let _ = writeln!(out, "<p>Spend: {spend} (target 0)</p>");
        if row.spend.is_empty() && row.tripwire_marks.is_empty() {
            continue;
        }
        if let Some(start) = &month_start {
            out.push_str(&spend_chart(
                &row.project,
                &row.spend,
                &row.tripwire_marks,
                start,
                now,
                currency,
            ));
        }
        let rows: Vec<Vec<String>> = row
            .spend
            .iter()
            .map(|point| {
                vec![
                    esc(point.at.as_str()),
                    esc(&format!(
                        "{} {}",
                        point.cost,
                        point.currency.as_deref().unwrap_or("")
                    )),
                ]
            })
            .collect();
        out.push_str(&table(&["Budget message (UTC)", "#Spend"], &rows));
    }
    out
}

/// The values of a probe panel, or its "no data" block.
fn probed(probes: &Loaded<Arc<ProjectProbes>>) -> Result<&ProjectProbes, String> {
    match probes {
        Ok(probes) if probes.is_empty() => Err("<p>No zcd project found.</p>\n".to_owned()),
        Ok(probes) => Ok(probes.as_ref()),
        Err(reason) => Err(no_data_block(reason)),
    }
}

/// Free-tier use of all zcd projects together (probes in [`RunMeter::ALL`] order).
pub fn free_tier(probes: &Loaded<Arc<ProjectProbes>>) -> String {
    let mut out = String::from(
        "<p class=\"note\">All zcd projects together, from Cloud Monitoring. The free tier \
         counts per billing account: projects outside zcd on the same account use it too.</p>\n",
    );
    let probes = match probed(probes) {
        Ok(probes) => probes,
        Err(html) => return out + &html,
    };
    let mut rows = Vec::new();
    let mut missing = Vec::new();
    for (index, meter_kind) in RunMeter::ALL.into_iter().enumerate() {
        let mut total = 0u64;
        let mut failed = 0;
        for (project, values) in probes {
            match values.get(index) {
                Some(Ok(value)) => total = total.saturating_add(*value),
                Some(Err(reason)) => {
                    failed += 1;
                    missing.push(format!("{} of {project}: {reason}", meter_name(meter_kind)));
                }
                None => failed += 1,
            }
        }
        let free = free_per_month(meter_kind);
        let used = if failed == probes.len() {
            no_data("see below")
        } else if failed > 0 {
            format!("at least {}", grouped(total))
        } else {
            grouped(total)
        };
        rows.push(vec![
            meter_name(meter_kind).to_owned(),
            used,
            grouped(free),
            format!("{} {}", meter(total, free), percent(total, free)),
        ]);
    }
    out.push_str(&table(
        &["Meter", "#Used", "#Free per month", "Share"],
        &rows,
    ));
    for line in missing {
        out.push_str(&no_data_block(&line));
    }
    out
}

/// Bytes Firebase Hosting sent per project in the last 24 h against the free day.
pub fn hosting(probes: &Loaded<Arc<ProjectProbes>>) -> String {
    let free = HOSTING_FREE_BYTES_PER_DAY;
    let mut out = format!(
        "<p class=\"note\">Free: {} per project and day; responses Hosting proxies from Cloud \
         Run count too.</p>\n",
        mib(free)
    );
    let probes = match probed(probes) {
        Ok(probes) => probes,
        Err(html) => return out + &html,
    };
    let rows: Vec<Vec<String>> = probes
        .iter()
        .map(|(project, values)| {
            let (sent, share) = match values.first() {
                Some(Ok(bytes)) => (
                    mib(*bytes),
                    format!("{} {}", meter(*bytes, free), percent(*bytes, free)),
                ),
                Some(Err(reason)) => (no_data(reason), String::new()),
                None => (no_data("not read"), String::new()),
            };
            vec![esc(project.as_str()), sent, share]
        })
        .collect();
    out.push_str(&table(
        &["Project", "#Sent", "Share of the free day"],
        &rows,
    ));
    out
}

/// Level, heartbeat, hard stop and a raised budget of each project's kill switch.
pub fn kill_switch(
    inventory: &Loaded<Arc<Inventory>>,
    heartbeat: &Loaded<Arc<ProjectProbes>>,
) -> String {
    let mut out = String::from(
        "<p class=\"note\">Level 50 closes every service of the project, 100 also unlinks \
         billing when the hard stop is on. The heartbeat counts the budget messages the kill \
         switch answered with success in the last 26 h; Google sends one every 20 minutes or so. On each \
         message the traffic tripwire estimates the spend per hour from Cloud Monitoring and \
         closes the project at 50 % when it reaches the threshold, hours before the budget \
         sees it.</p>\n",
    );
    let inventory = match projects_of(inventory) {
        Ok(inventory) => inventory,
        Err(html) => return out + &html,
    };
    let rows: Vec<Vec<String>> = inventory
        .projects
        .iter()
        .map(|row| {
            let level = match (row.kill_switch, row.kill_switch_level) {
                _ if row.kill_switch_degraded.is_some() => {
                    let since = row.kill_switch_degraded.as_deref().unwrap_or_default();
                    format!(
                        "<span class=\"sev-error\">degraded since {}: closed without a state \
                         record (run `zcd killswitch status`)</span>",
                        esc(&degraded_since(since)
                            .map_or_else(|| since.to_owned(), |at| at.to_string()))
                    )
                }
                (KillSwitchView::Ok, Some(0)) => "<span class=\"ok\">0 (armed)</span>".to_owned(),
                (KillSwitchView::Ok, Some(level))
                    if row
                        .state
                        .as_ref()
                        .is_some_and(|state| state.tripwire_trip().is_some()) =>
                {
                    format!(
                        "<span class=\"sev-error\">{level} (tripped by the traffic \
                         tripwire)</span>"
                    )
                }
                (KillSwitchView::Ok, Some(level)) => {
                    format!("<span class=\"sev-error\">{level} (tripped)</span>")
                }
                (KillSwitchView::Missing, _) => "not set up (run `zcd init`)".to_owned(),
                (KillSwitchView::Corrupt, _) => {
                    "state does not parse (run `zcd killswitch status`)".to_owned()
                }
                (KillSwitchView::Ok | KillSwitchView::Unreadable, _) => no_data(
                    failure(inventory, &row.project, "kill-switch state")
                        .unwrap_or("the state could not be read"),
                ),
            };
            let heartbeat = match heartbeat {
                Ok(heartbeat) => match heartbeat
                    .iter()
                    .find(|(project, _)| project.as_str() == row.project)
                    .and_then(|(_, values)| values.first())
                {
                    Some(Ok(0)) => {
                        "<span class=\"sev-warning\">silent: 0 messages in 26 h</span>".to_owned()
                    }
                    Some(Ok(count)) => format!("{} messages in 26 h", grouped(*count)),
                    Some(Err(reason)) => no_data(reason),
                    None => no_data("not read"),
                },
                Err(reason) => no_data(reason),
            };
            let tripwire = match &row.state {
                Some(state) => {
                    let percent = state.tripwire_percent();
                    let mut text = if percent == 0 {
                        "<span class=\"sev-warning\">off</span>".to_owned()
                    } else {
                        esc(&format!("{percent} % of the budget per hour"))
                    };
                    if state.fast_alerts() {
                        text.push_str(
                            "; <span class=\"sev-warning\">fast alerts on (paid once Google \
                             charges for alerting)</span>",
                        );
                    }
                    if let Some(trip) = state.tripwire_trip() {
                        let _ = write!(
                            text,
                            "; tripped {} by {}: {}",
                            esc(trip.at.as_str()),
                            esc(trip.source.describe()),
                            esc(&trip.detail)
                        );
                    }
                    text
                }
                None => no_data("no readable state"),
            };
            let (hard_stop, raised) = match &row.state {
                Some(state) => {
                    let hard_stop = match state.hard_stop.mode {
                        HardStopMode::On => "on: unlinks billing at 100 %",
                        HardStopMode::Off => "off",
                    }
                    .to_owned();
                    let raised = match &state.ack {
                        Some(ack) if ack.mode == AckMode::RaiseBudget => format!(
                            "yes: budget {} since {}; {}",
                            ack.budget_amount
                                .map_or_else(|| "above 1".to_owned(), |a| a.to_string()),
                            ack.raised_at
                                .as_ref()
                                .map_or("an unknown time", |at| at.as_str()),
                            zcd_core::reconcile::revive::raised_budget_stays(&row.project)
                        ),
                        _ => "no".to_owned(),
                    };
                    (hard_stop, esc(&raised))
                }
                None => (no_data("no readable state"), no_data("no readable state")),
            };
            vec![
                esc(&row.project),
                level,
                heartbeat,
                hard_stop,
                tripwire,
                raised,
            ]
        })
        .collect();
    out.push_str(&table(
        &[
            "Project",
            "Level",
            "Heartbeat",
            "Hard stop",
            "Traffic tripwire",
            "Budget raised",
        ],
        &rows,
    ));
    out
}

/// Apps in a paid project of their own: ceiling P, spend c, where the month is heading,
/// Google's spend cap, the stage of the move (maintenance mode) and a ceiling reached in alert
/// mode.
pub fn paid(inventory: &Loaded<Arc<Inventory>>) -> String {
    let mut out = String::from(
        "<p class=\"note\">A paid project runs one app with a monthly ceiling: list prices without \
         the free tier, in the billing account's currency. The forecast spreads this month's \
         spend beyond the fixed costs over the rest of the month. Google's spend cap stops \
         Cloud Run (503) at its amount; the guard in the app's old project stops the rest.</p>\n",
    );
    let inventory = match projects_of(inventory) {
        Ok(inventory) => inventory,
        Err(html) => return out + &html,
    };
    let rows: Vec<Vec<String>> = inventory
        .projects
        .iter()
        .filter_map(|row| {
            let graduate = row.graduate.as_ref()?;
            let missing = || no_data("no readable kill-switch state");
            let ceiling = graduate.ceiling.as_deref().map_or_else(missing, |ceiling| {
                format!(
                    "{} ({})",
                    esc(ceiling),
                    esc(graduate.on_ceiling.as_deref().unwrap_or("?"))
                )
            });
            let spent = match (row.cost, row.cost_this_month.as_deref()) {
                (CostView::Recorded, Some(cost)) => esc(cost),
                (CostView::NoData, _) => no_data("no budget message this month"),
                _ => no_data(
                    failure(inventory, &row.project, "spend history")
                        .unwrap_or("the spend history could not be read"),
                ),
            };
            let forecast = match &graduate.ceiling_alert {
                Some(alert) => format!(
                    "{}; <span class=\"sev-error\">ceiling reached ({} at {})</span>",
                    esc(graduate.forecast.as_deref().unwrap_or("-")),
                    esc(&alert.cost),
                    esc(&alert.at)
                ),
                None => graduate
                    .forecast
                    .as_deref()
                    .map_or_else(|| no_data("no spend recorded"), esc),
            };
            let cap = match graduate.spend_cap {
                SpendCapView::Configured => "<span class=\"ok\">configured</span>".to_owned(),
                SpendCapView::Enforced => {
                    "<span class=\"sev-error\">ENFORCED: Cloud Run answers 503</span>".to_owned()
                }
                SpendCapView::AwaitingNextPeriod => {
                    "<span class=\"sev-warning\">lifted until next month</span>".to_owned()
                }
                SpendCapView::Other => "<span class=\"sev-error\">unknown state</span>".to_owned(),
                SpendCapView::None => "none".to_owned(),
                SpendCapView::NotRead => no_data("not read"),
                SpendCapView::Unreadable => no_data(
                    failure(inventory, &row.project, "spend cap")
                        .unwrap_or("the budgets could not be read"),
                ),
            };
            let stage = graduate.move_progress.as_ref().map_or_else(
                || "-".to_owned(),
                |progress| {
                    let mut text = esc(&format!(
                        "{} {} (from {})",
                        progress.direction, progress.stage, progress.from_project
                    ));
                    if progress.maintenance {
                        let _ = write!(
                            text,
                            "; <span class=\"sev-warning\">maintenance mode since {}</span>",
                            esc(progress.maintenance_since.as_deref().unwrap_or("?"))
                        );
                    }
                    text
                },
            );
            Some(vec![
                esc(&row.project),
                esc(&graduate.app),
                ceiling,
                spent,
                forecast,
                cap,
                stage,
            ])
        })
        .collect();
    if rows.is_empty() {
        out.push_str("<p>No paid project.</p>\n");
        return out;
    }
    out.push_str(&table(
        &[
            "Project",
            "App",
            "Ceiling",
            "Spent",
            "Forecast",
            "Spend cap",
            "Move",
        ],
        &rows,
    ));
    out
}
