//! The four screens and their panels. A screen's route answers at once with its shell: the
//! frame, a "loading…" slot per panel and the inline script that fetches every panel's
//! fragment route at once. Without JavaScript each slot links to its fragment, which then opens
//! as a page of its own.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::SystemTime;

use futures_util::future::join;
use jiff::tz::TimeZone;

use crate::html::{self, Screen, esc, page};
use crate::load::{ProbeSet, Reader, combined};

pub mod data;
pub mod overview;
pub mod services;
pub mod warnings;

/// Every panel of every screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelId {
    Spend,
    FreeTier,
    Hosting,
    KillSwitch,
    Paid,
    Services,
    Firestore,
    Vms,
    Neon,
    Findings,
    NotRun,
}

impl PanelId {
    /// Every panel, in page order.
    pub const ALL: [Self; 11] = [
        Self::Spend,
        Self::FreeTier,
        Self::Hosting,
        Self::KillSwitch,
        Self::Paid,
        Self::Services,
        Self::Firestore,
        Self::Vms,
        Self::Neon,
        Self::Findings,
        Self::NotRun,
    ];

    /// The screen the panel is on.
    pub fn screen(self) -> Screen {
        match self {
            Self::Spend | Self::FreeTier | Self::Hosting | Self::KillSwitch | Self::Paid => {
                Screen::Overview
            }
            Self::Services => Screen::Services,
            Self::Firestore | Self::Vms | Self::Neon => Screen::Data,
            Self::Findings | Self::NotRun => Screen::Warnings,
        }
    }

    /// The fragment route.
    pub fn path(self) -> &'static str {
        match self {
            Self::Spend => "/panel/overview/spend",
            Self::FreeTier => "/panel/overview/free-tier",
            Self::Hosting => "/panel/overview/hosting",
            Self::KillSwitch => "/panel/overview/kill-switch",
            Self::Paid => "/panel/overview/paid",
            Self::Services => "/panel/services/services",
            Self::Firestore => "/panel/data/firestore",
            Self::Vms => "/panel/data/vms",
            Self::Neon => "/panel/data/neon",
            Self::Findings => "/panel/warnings/findings",
            Self::NotRun => "/panel/warnings/not-run",
        }
    }

    /// The panel's heading.
    pub fn title(self) -> &'static str {
        match self {
            Self::Spend => "Spend this billing month",
            Self::FreeTier => "Cloud Run free tier this month",
            Self::Hosting => "Firebase Hosting egress, last 24 h",
            Self::KillSwitch => "Kill switch",
            Self::Paid => "Paid projects",
            Self::Services => "Cloud Run services",
            Self::Firestore => "Firestore",
            Self::Vms => "VMs",
            Self::Neon => "Neon",
            Self::Findings => "Audit findings",
            Self::NotRun => "Rules that did not run",
        }
    }
}

/// The shell of `screen`: no read at all.
pub fn shell(screen: Screen, now: SystemTime, zone: &TimeZone) -> String {
    let mut body = String::new();
    for panel in PanelId::ALL
        .into_iter()
        .filter(|panel| panel.screen() == screen)
    {
        let _ = write!(
            body,
            "<section>\n<h2>{title}</h2>\n<div class=\"panel\" data-panel=\"{path}\" \
             aria-live=\"polite\" aria-busy=\"true\"><p class=\"loading\">loading…</p>\
             <noscript><p><a href=\"{path}\">Show {title}</a> (JavaScript is off: the panel opens \
             as a page of its own).</p></noscript></div>\n</section>\n",
            title = esc(panel.title()),
            path = panel.path(),
        );
    }
    page(screen, now, zone, &body, true)
}

/// A fragment opened as a page of its own (without JavaScript).
pub fn standalone(panel: PanelId, now: SystemTime, zone: &TimeZone, fragment: &str) -> String {
    let screen = panel.screen();
    let body = format!(
        "<section>\n<h2>{}</h2>\n{fragment}</section>\n<p><a href=\"{}\">Back to {}</a></p>\n",
        esc(panel.title()),
        screen.path(),
        screen.title(),
    );
    page(screen, now, zone, &body, false)
}

/// The fragment of `panel`: its age line, then its data from the shared results, e-mails and
/// billing account IDs masked.
pub async fn fragment(reader: &Arc<Reader>, panel: PanelId) -> String {
    let now = reader.backend().now();
    let (body, freshness) = match panel {
        PanelId::Spend => {
            let shown = reader.inventory_panel().await;
            (overview::spend(&shown.data, now), shown.freshness)
        }
        PanelId::FreeTier => {
            let shown = reader.probes_panel(ProbeSet::FreeTier).await;
            (overview::free_tier(&shown.data), shown.freshness)
        }
        PanelId::Hosting => {
            let shown = reader.probes_panel(ProbeSet::Hosting).await;
            (overview::hosting(&shown.data), shown.freshness)
        }
        PanelId::KillSwitch => {
            let (inventory, heartbeat) = join(
                reader.inventory_panel(),
                reader.probes_panel(ProbeSet::Heartbeat),
            )
            .await;
            (
                overview::kill_switch(&inventory.data, &heartbeat.data),
                combined([&inventory.freshness, &heartbeat.freshness]),
            )
        }
        PanelId::Paid => {
            let shown = reader.inventory_panel().await;
            (overview::paid(&shown.data), shown.freshness)
        }
        PanelId::Services => {
            let shown = reader.services_panel().await;
            (services::services(&shown.data), shown.freshness)
        }
        PanelId::Firestore | PanelId::Vms | PanelId::Neon => {
            let shown = reader.inventory_panel().await;
            let body = match panel {
                PanelId::Firestore => data::firestore(&shown.data),
                PanelId::Vms => data::vms(&shown.data),
                _ => data::neon(&shown.data),
            };
            (body, shown.freshness)
        }
        PanelId::Findings | PanelId::NotRun => {
            let shown = reader.audits_panel().await;
            let body = if panel == PanelId::Findings {
                warnings::findings(&shown.data)
            } else {
                warnings::not_run(&shown.data)
            };
            (body, shown.freshness)
        }
    };
    // Findings and error texts may quote an e-mail or a billing account ID: masked, like all
    // zcd output (a screenshot of the page travels too).
    zcd_core::redact::text(
        &(html::freshness(freshness.as_ref(), &reader.backend().time_zone()) + &body),
    )
}
