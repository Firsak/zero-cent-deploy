//! Data panels: Firestore databases, Compute Engine VMs (the e2-micro of a Postgres recipe)
//! and Neon projects, each with the services that can use it (for Neon: the apps whose database
//! secret names the project).

use std::sync::Arc;

use zcd_core::inventory::{DatabaseKind, DatabaseRow, Inventory, ServiceRole, SourceView, Warning};

use crate::html::{esc, failed_reads, no_data_block, or_dash, table};
use crate::load::{Loaded, search_failure};

/// The app services of `project` (the services a database or VM there can serve). zcd records
/// no binding of its own yet.
fn used_by(inventory: &Inventory, project: Option<&str>) -> String {
    let Some(project) = project else {
        return "-".to_owned();
    };
    let names: Vec<String> = inventory
        .services
        .iter()
        .filter(|row| row.project == project && row.role != ServiceRole::System)
        .map(|row| esc(&row.service))
        .collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// The zcd apps whose database secret names this Neon project (`zcd neon link`).
fn linked(row: &DatabaseRow) -> String {
    if row.linked_apps.is_empty() {
        return "none linked (`zcd neon link`)".to_owned();
    }
    row.linked_apps
        .iter()
        .map(|linked| {
            let branch = linked
                .branch
                .as_deref()
                .map(|branch| format!(", branch {}", esc(branch)))
                .unwrap_or_default();
            format!("{} ({}{branch})", esc(&linked.app), esc(&linked.project))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn rows_of(inventory: &Inventory, kind: DatabaseKind) -> Vec<&DatabaseRow> {
    inventory
        .databases
        .iter()
        .filter(|row| row.kind == kind)
        .collect()
}

/// The inventory, or the "no data" block of a failed one.
fn read(inventory: &Loaded<Arc<Inventory>>) -> Result<&Inventory, String> {
    inventory.as_deref().map_err(|reason| no_data_block(reason))
}

/// The failed reads of `source`s (and of the project search) as a table.
fn failed(inventory: &Inventory, sources: &[&str]) -> String {
    let warnings: Vec<Warning> = inventory
        .warnings
        .iter()
        .filter(|warning| {
            warning.source == "zcd projects"
                || sources
                    .iter()
                    .any(|source| warning.source.starts_with(source))
        })
        .cloned()
        .collect();
    failed_reads(&warnings)
}

/// Firestore databases.
pub fn firestore(inventory: &Loaded<Arc<Inventory>>) -> String {
    let inventory = match read(inventory) {
        Ok(inventory) => inventory,
        Err(html) => return html,
    };
    if inventory.sources.firestore == SourceView::NotSupported {
        return "<p class=\"nodata\">not supported: this version of zcd does not list Firestore \
                databases.</p>\n"
            .to_owned();
    }
    let rows: Vec<Vec<String>> = rows_of(inventory, DatabaseKind::Firestore)
        .into_iter()
        .map(|row| {
            vec![
                or_dash(row.project.as_deref()),
                esc(&row.name),
                or_dash(row.location.as_deref()),
                or_dash(row.detail.as_deref()),
                used_by(inventory, row.project.as_deref()),
            ]
        })
        .collect();
    let mut out = if rows.is_empty() {
        empty(inventory, "No Firestore database.")
    } else {
        table(
            &[
                "Project",
                "Database",
                "Location",
                "Type",
                "Services in the project",
            ],
            &rows,
        )
    };
    out.push_str(&failed(inventory, &["Firestore databases"]));
    out
}

/// Compute Engine VMs.
pub fn vms(inventory: &Loaded<Arc<Inventory>>) -> String {
    let inventory = match read(inventory) {
        Ok(inventory) => inventory,
        Err(html) => return html,
    };
    let mut out = String::from(
        "<p class=\"note\">Compute Engine instances; the free e2-micro runs only in us-west1, \
         us-central1 and us-east1.</p>\n",
    );
    let rows: Vec<Vec<String>> = rows_of(inventory, DatabaseKind::Vm)
        .into_iter()
        .map(|row| {
            let mut status = or_dash(row.detail.as_deref());
            for linked in &row.linked_apps {
                status.push_str(&format!(", database of app {}", esc(&linked.app)));
            }
            vec![
                or_dash(row.project.as_deref()),
                esc(&row.name),
                or_dash(row.location.as_deref()),
                status,
                used_by(inventory, row.project.as_deref()),
            ]
        })
        .collect();
    if rows.is_empty() {
        out.push_str(&empty(inventory, "No VM."));
    } else {
        out.push_str(&table(
            &[
                "Project",
                "Instance",
                "Zone",
                "Status",
                "Services in the project",
            ],
            &rows,
        ));
    }
    out.push_str(&failed(inventory, &["VM instances"]));
    out
}

/// Neon projects.
pub fn neon(inventory: &Loaded<Arc<Inventory>>) -> String {
    let inventory = match read(inventory) {
        Ok(inventory) => inventory,
        Err(html) => return html,
    };
    let mut out = String::from(
        "<p class=\"note\">Outside the kill switch's reach: its own free plan and limits \
         apply.</p>\n",
    );
    if inventory.sources.neon == SourceView::NotConfigured {
        out.push_str(
            "<p class=\"nodata\">not configured: run `zcd neon login` (or set NEON_API_KEY) \
             before `zcd dashboard` to list Neon projects.</p>\n",
        );
        return out;
    }
    let rows: Vec<Vec<String>> = rows_of(inventory, DatabaseKind::Neon)
        .into_iter()
        .map(|row| {
            vec![
                esc(&row.name),
                or_dash(row.id.as_deref()),
                or_dash(row.location.as_deref()),
                or_dash(row.detail.as_deref()),
                linked(row),
            ]
        })
        .collect();
    if rows.is_empty() {
        out.push_str("<p>No Neon project.</p>\n");
    } else {
        out.push_str(&table(
            &["Project", "ID", "Region", "Default branch", "Used by"],
            &rows,
        ));
    }
    // Neon reads name no Google project; the project search is not theirs.
    let warnings: Vec<Warning> = inventory
        .warnings
        .iter()
        .filter(|warning| {
            warning.project.is_none()
                && (warning.source == "Neon projects"
                    || warning.source.starts_with("branches of Neon project"))
        })
        .cloned()
        .collect();
    out.push_str(&failed_reads(&warnings));
    out
}

/// "No …" for an empty table, or the project search's failure when it found nothing.
fn empty(inventory: &Inventory, none: &str) -> String {
    match search_failure(&inventory.warnings) {
        Some(reason) if inventory.projects.is_empty() => no_data_block(&reason),
        _ => format!("<p>{}</p>\n", esc(none)),
    }
}
