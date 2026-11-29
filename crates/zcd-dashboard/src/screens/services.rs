//! The Services panel: every Cloud Run service of every zcd project with its URL, latest
//! revision, image size, cold start, instance bounds and requests in the last 30 days.

use zcd_core::inventory::{IngressView, ServiceRole};

use crate::html::{esc, failed_reads, grouped, no_data, no_data_block, or_dash, table};
use crate::load::{Loaded, ServiceRequests, search_failure};

fn role(role: ServiceRole) -> &'static str {
    match role {
        ServiceRole::App => "app",
        ServiceRole::Preview => "preview",
        ServiceRole::System => "system",
    }
}

fn ingress(view: IngressView) -> &'static str {
    match view {
        IngressView::All => "public",
        IngressView::Internal => "internal",
        IngressView::InternalAndCloudLoadBalancing => "internal + load balancer",
    }
}

/// A link for an `https://` URL; anything else stays text.
fn link(url: Option<&str>) -> String {
    match url {
        Some(url) if url.starts_with("https://") => {
            let url = esc(url);
            format!(r#"<a href="{url}" rel="noopener noreferrer">{url}</a>"#)
        }
        other => or_dash(other),
    }
}

/// The services table and the reads that failed.
pub fn services(data: &Loaded<ServiceRequests>) -> String {
    let mut out = String::from(
        "<p class=\"note\">Cold start: the deploy's local start of the container until its \
         first answer, a stand-in for Cloud Run's. Requests: Cloud Monitoring, last 30 days. A \
         request straight to a run.app URL pays for egress; through Hosting it stays free up to \
         the daily quota.</p>\n",
    );
    let data = match data {
        Ok(data) => data,
        Err(reason) => return out + &no_data_block(reason),
    };
    let inventory = &data.inventory;
    if inventory.services.is_empty() {
        match search_failure(&inventory.warnings) {
            Some(reason) => return out + &no_data_block(&reason),
            None => out.push_str("<p>No Cloud Run service found.</p>\n"),
        }
    } else {
        let rows: Vec<Vec<String>> = inventory
            .services
            .iter()
            .map(|row| {
                let bound =
                    |value: Option<u32>| value.map_or_else(|| "?".to_owned(), |n| n.to_string());
                let key = (row.project.clone(), row.region.clone(), row.service.clone());
                let requests = match data.requests.as_ref().map(|counts| counts.get(&key)) {
                    Ok(Some(Ok(count))) => grouped(*count),
                    Ok(Some(Err(reason))) | Err(reason) => no_data(reason),
                    Ok(None) => no_data("not read"),
                };
                vec![
                    esc(&row.project),
                    format!("<strong>{}</strong>", esc(&row.service)),
                    role(row.role).to_owned(),
                    esc(&row.region),
                    ingress(row.ingress).to_owned(),
                    link(row.url.as_deref()),
                    or_dash(row.latest_ready_revision.as_deref()),
                    row.image_mb
                        .map_or_else(|| "-".to_owned(), |mb| format!("{mb} MB")),
                    row.cold_start_ms
                        .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms")),
                    format!(
                        "{} / {}",
                        bound(row.min_instances),
                        bound(row.max_instances)
                    ),
                    requests,
                ]
            })
            .collect();
        out.push_str(&table(
            &[
                "Project",
                "Service",
                "Role",
                "Region",
                "Ingress",
                "URL",
                "Latest revision",
                "#Image",
                "#Cold start",
                "#Min / max",
                "#Requests (30 d)",
            ],
            &rows,
        ));
    }
    out.push_str(&failed_reads(&inventory.warnings));
    out
}
