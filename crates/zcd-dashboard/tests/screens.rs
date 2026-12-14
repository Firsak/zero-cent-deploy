//! The shells (no read at all) and each panel's fragment over the sample world: an HTML
//! snapshot each, and every field the panel promises is present. Paused clock: the ages on the
//! panels are exact.

mod common;

use axum::body::Body;
use axum::http::Request;
use common::{
    DATA, FakeBackend, HOST, OVERVIEW, SERVICES, SHELLS, WARNINGS, World, app, cookie, page,
    panels, send, text,
};
use zcd_testkit::inventory::{ISOLATED, SHARED};

fn assert_contains(body: &str, fields: &[&str]) {
    for field in fields {
        assert!(body.contains(field), "missing {field:?} in\n{body}");
    }
}

/// The snapshot name of a route: `/panel/overview/free-tier` → `overview__free-tier`.
fn name(route: &str) -> String {
    route.trim_start_matches("/panel/").replace('/', "__")
}

#[tokio::test(start_paused = true)]
async fn shells_read_nothing_and_have_a_slot_and_a_link_per_panel() {
    let backend = FakeBackend::new(World::sample());
    let world = std::sync::Arc::clone(&backend.world);
    let app = app(backend);
    for (shell, panels, snapshot) in [
        ("/", &OVERVIEW[..], "shell_overview"),
        ("/services", &SERVICES[..], "shell_services"),
        ("/data", &DATA[..], "shell_data"),
        ("/warnings", &WARNINGS[..], "shell_warnings"),
    ] {
        let (status, body, _) = page(&app, shell).await;
        assert_eq!(status, 200, "{shell}");
        assert_eq!(
            body.matches("data-panel=\"").count(),
            panels.len(),
            "{shell}"
        );
        assert_eq!(body.matches("loading…").count(), panels.len(), "{shell}");
        for panel in panels {
            assert!(body.contains(&format!("data-panel=\"{panel}\"")), "{panel}");
            assert!(
                body.contains(&format!("<noscript><p><a href=\"{panel}\">")),
                "{panel}"
            );
        }
        assert_eq!(body.matches("<script>").count(), 1);
        assert!(body.contains(zcd_dashboard::SCRIPT));
        insta::assert_snapshot!(snapshot, body);
    }
    assert_eq!(world.calls(), 0, "a shell reads nothing");
}

#[tokio::test(start_paused = true)]
async fn overview_panels_show_spend_free_tier_hosting_and_the_kill_switch() {
    let app = app(FakeBackend::new(World::sample()));
    let expected: [&[&str]; 4] = [
        // Spend this month against 0, with the chart from the spend history.
        &[
            "<strong>0.05 EUR</strong> (target 0)",
            "<svg class=\"chart\"",
            "2026-11-09T21:40:00Z: 0.05 EUR",
            // The isolated project has no budget message yet.
            "no data: no budget message this month yet",
        ],
        // Cloud Run free tier over both projects.
        &[
            "<td>Requests</td><td class=\"num\">13,000</td><td class=\"num\">2,000,000</td>",
            "<td>vCPU-seconds</td><td class=\"num\">1,234</td><td class=\"num\">180,000</td>",
            "<td>GiB-seconds</td><td class=\"num\">617</td><td class=\"num\">360,000</td>",
            "0.7 %",
        ],
        // Hosting egress.
        &["10.0 MiB", "2.8 %", "Free: 360.0 MiB per project and day"],
        // Kill switch: level, heartbeat, hard stop, traffic tripwire, budget raised.
        &[
            "<th>Level</th><th>Heartbeat</th><th>Hard stop</th><th>Traffic tripwire</th>\
             <th>Budget raised</th>",
            "0 (armed)",
            "72 messages in 26 h",
            "silent: 0 messages in 26 h",
            "<td>off</td><td>10 % of the budget per hour</td><td>no</td>",
        ],
    ];
    for (route, fields) in OVERVIEW.iter().zip(expected) {
        let (status, body, _) = page(&app, route).await;
        assert_eq!(status, 200, "{route}");
        assert_contains(&body, fields);
        assert!(!body.contains("no data: service unavailable"), "{body}");
        assert!(
            !body.contains("<html") && !body.contains("<script"),
            "a fragment"
        );
        insta::assert_snapshot!(name(route), body);
    }
}

#[tokio::test(start_paused = true)]
async fn the_kill_switch_panel_says_a_raised_budget_stays_until_zcd_init() {
    use zcd_core::ks_state::{Ack, AckMode, KsState, Timestamp, TripLevel, state_object};
    use zcd_testkit::inventory::{SHARED_NUMBER, fresh_state};
    let world = World::sample();
    let mut state = KsState::parse(&fresh_state(SHARED)).expect("state");
    state.ack = Some(Ack {
        mode: AckMode::RaiseBudget,
        acked_through_interval: None,
        tripped_level: TripLevel::L50,
        cost_at_ack: Default::default(),
        budget_amount: Some("3".parse().expect("amount")),
        raised_at: Some(Timestamp::parse("2026-11-09T18:00:00Z").expect("ts")),
    });
    world.inventory.objects.put(
        &state_object(SHARED_NUMBER),
        &state.to_canonical_bytes().expect("bytes"),
    );
    let app = app(FakeBackend::new(world));
    let (status, body, _) = page(&app, "/panel/overview/kill-switch").await;
    assert_eq!(status, 200);
    assert_contains(
        &body,
        &[&format!(
            "<td>yes: budget 3 since 2026-11-09T18:00:00Z; it stays raised until you run `zcd \
             init --project {SHARED}`, which returns it to 1; zcd never lowers it by itself</td>"
        )],
    );
}

#[tokio::test(start_paused = true)]
async fn the_kill_switch_panel_shows_a_degraded_kill_switch() {
    let world = World::sample();
    let name = zcd_core::ks_guard::killswitch_service(
        &zcd_core::ports::ProjectId::parse(SHARED).expect("project"),
    );
    let mut service = world.inventory.run.service(&name).expect("kill switch");
    service.labels.insert(
        zcd_core::ks_state::LABEL_KS_DEGRADED.to_owned(),
        "20261114t161500z".to_owned(),
    );
    world.inventory.run.insert_service(service);
    let app = app(FakeBackend::new(world));
    let (status, body, _) = page(&app, "/panel/overview/kill-switch").await;
    assert_eq!(status, 200);
    assert_contains(
        &body,
        &["degraded since 2026-11-14T16:15:00Z: closed without a state record"],
    );
    insta::assert_snapshot!("overview__kill-switch-degraded", body);
}

#[tokio::test(start_paused = true)]
async fn the_services_panel_shows_every_field_of_every_service() {
    let app = app(FakeBackend::new(World::sample()));
    let (status, body, _) = page(&app, SERVICES[0]).await;
    assert_eq!(status, 200);
    assert_contains(
        &body,
        &[
            "<th>Service</th>",
            "<th>URL</th>",
            "<th>Region</th>",
            "<th>Latest revision</th>",
            "<th class=\"num\">Image</th>",
            "<th class=\"num\">Cold start</th>",
            "<th class=\"num\">Min / max</th>",
            "<th class=\"num\">Requests (30 d)</th>",
            "<strong>blog</strong>",
            "europe-west1",
            "blog-00003-xyz",
            "48 MB",
            "812 ms",
            "0 / 2",
            "4,321",
            "<strong>zcd-killswitch</strong>",
            "<strong>shop</strong>",
        ],
    );
    // Every service of both projects is listed.
    assert_eq!(body.matches("<strong>").count(), 5, "{body}");
    assert!(body.contains(SHARED) && body.contains(ISOLATED));
    insta::assert_snapshot!(name(SERVICES[0]), body);
}

#[tokio::test(start_paused = true)]
async fn data_panels_show_firestore_vms_and_neon_with_their_services() {
    let app = app(FakeBackend::new(World::sample()));
    let expected: [&[&str]; 3] = [
        &["<td>(default)</td><td>eur3</td><td>FIRESTORE_NATIVE</td><td>blog, blog-preview</td>"],
        &["<td>pg-micro</td><td>us-central1-a</td><td>RUNNING</td><td>shop</td>"],
        &[
            "<td>shop-db</td><td>quiet-river-12345678</td><td>aws-eu-central-1</td><td>main</td>",
            "<th>Used by</th>",
            "<td>shop (zcd-shop-7b1d2e, branch br-main-1)</td>",
        ],
    ];
    for (route, fields) in DATA.iter().zip(expected) {
        let (status, body, _) = page(&app, route).await;
        assert_eq!(status, 200, "{route}");
        assert_contains(&body, fields);
        insta::assert_snapshot!(name(route), body);
    }
}

#[tokio::test(start_paused = true)]
async fn warnings_panels_show_findings_with_rule_severity_message_and_fix() {
    let app = app(FakeBackend::new(World::sample()));
    let (status, findings, _) = page(&app, WARNINGS[0]).await;
    assert_eq!(status, 200);
    assert_contains(
        &findings,
        &[
            "<th>Severity</th><th>Rule</th><th>Resource</th><th>Message</th><th>Fix</th>",
            // The isolated project has no kill switch: an error with its fix.
            "<td><span class=\"sev-error\">error</span></td><td><code>kill-switch</code></td>",
            "run `zcd init --project zcd-shop-7b1d2e`",
            "<span class=\"sev-warning\">warning</span></td><td><code>cost</code>",
        ],
    );
    let rules = zcd_core::audit::RuleId::ALL.len();
    for project in [SHARED, ISOLATED] {
        assert!(
            findings.contains(&format!("<td>{project}</td><td>{rules} rules: ")),
            "{findings}"
        );
    }
    insta::assert_snapshot!(name(WARNINGS[0]), findings);
    let (status, not_run, _) = page(&app, WARNINGS[1]).await;
    assert_eq!(status, 200);
    assert_contains(
        &not_run,
        &[
            "<th>Project</th><th>Rule</th><th>Status</th><th>Why</th>",
            "<code>heartbeat</code></td><td>skipped (n/a)</td>",
        ],
    );
    insta::assert_snapshot!(name(WARNINGS[1]), not_run);
}

#[tokio::test(start_paused = true)]
async fn without_javascript_a_panel_link_opens_a_whole_page() {
    let app = app(FakeBackend::new(World::sample()));
    let request = Request::get(OVERVIEW[0])
        .header("host", HOST)
        .header("cookie", cookie())
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .expect("request");
    let body = text(send(&app, request).await).await;
    assert!(body.starts_with("<!doctype html>"), "{body}");
    assert_contains(
        &body,
        &[
            "<h2>Spend this billing month</h2>",
            "<strong>0.05 EUR</strong>",
            "<a href=\"/\">Back to Overview</a>",
            "<nav>",
        ],
    );
    assert!(!body.contains("<script"), "nothing to load");
}

#[tokio::test(start_paused = true)]
async fn a_project_without_reads_is_marked_and_the_other_still_renders() {
    let mut backend = FakeBackend::new(World::sample());
    backend.broken_project = Some(ISOLATED);
    let app = app(backend);
    let (_, spend, _) = page(&app, OVERVIEW[0]).await;
    assert!(spend.contains("<strong>0.05 EUR</strong>"), "{spend}");
    let (_, free_tier, _) = page(&app, OVERVIEW[1]).await;
    assert!(
        free_tier.contains("no data: Requests of zcd-shop-7b1d2e: cannot set up the adapters"),
        "{free_tier}"
    );
    assert!(free_tier.contains("at least 12,345"), "{free_tier}");
    let (_, services, _) = page(&app, SERVICES[0]).await;
    assert!(services.contains("<strong>blog</strong>"));
    assert!(!services.contains("<strong>shop</strong>"));
    assert!(services.contains("no data: cannot set up the adapters"));
    let (_, findings, _) = page(&app, WARNINGS[0]).await;
    assert!(
        findings.contains(&format!(
            "<td>{ISOLATED}</td><td><span class=\"nodata\">no data: cannot set up the adapters"
        )),
        "{findings}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_project_search_says_why_in_every_panel() {
    let world = World::sample();
    world.inventory.projects.fail_next(
        |call| matches!(call, zcd_testkit::ProjectsCall::SearchByLabel { .. }),
        zcd_core::ports::PortError::Unauthenticated {
            message: "run `gcloud auth application-default login`".to_owned(),
        },
    );
    let app = app(FakeBackend::new(world));
    let reason = "no data: zcd projects: authentication failed: run `gcloud auth \
                  application-default login`";
    for route in panels() {
        if route == DATA[2] {
            // Neon is not a Google read: it lists its projects anyway.
            continue;
        }
        let (status, body, _) = page(&app, route).await;
        assert_eq!(status, 200, "{route}");
        assert!(body.contains(reason), "{route}:\n{body}");
    }
    for shell in SHELLS {
        assert_eq!(page(&app, shell).await.0, 200);
    }
}

#[tokio::test(start_paused = true)]
async fn an_email_or_billing_account_in_an_api_error_is_masked_in_every_panel() {
    let world = World::sample();
    world.inventory.projects.fail_next(
        |call| matches!(call, zcd_testkit::ProjectsCall::SearchByLabel { .. }),
        zcd_core::ports::PortError::PermissionDenied {
            message: "user:dev@example.com lacks billing.accounts.get on \
                      billingAccounts/111111-222222-333333"
                .to_owned(),
        },
    );
    let app = app(FakeBackend::new(world));
    for route in panels() {
        if route == DATA[2] {
            continue;
        }
        let (status, body, _) = page(&app, route).await;
        assert_eq!(status, 200, "{route}");
        assert!(
            body.contains(
                "user:de…@example.com lacks billing.accounts.get on billingAccounts/…-3333"
            ),
            "{route}:\n{body}"
        );
        assert!(!body.contains("dev@example.com"), "{route}:\n{body}");
        assert!(!body.contains("111111-222222-333333"), "{route}:\n{body}");
    }
}

#[tokio::test(start_paused = true)]
async fn values_from_the_apis_are_escaped_in_fragments() {
    let mut world = World::sample();
    world.inventory.neon = std::mem::take(&mut world.inventory.neon).with_project(
        zcd_core::ports::NeonProject {
            id: "evil-1".to_owned(),
            name: "<script>alert(1)</script>".to_owned(),
            region_id: "\"><img src=x>".to_owned(),
        },
        Vec::new(),
    );
    let app = app(FakeBackend::new(world));
    let (_, body, _) = page(&app, DATA[2]).await;
    assert!(!body.contains("<script>alert(1)"), "{body}");
    assert!(!body.contains("<img src=x>"), "{body}");
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(body.contains("&quot;&gt;&lt;img src=x&gt;"));
}

#[tokio::test(start_paused = true)]
async fn a_tripwire_trip_is_named_on_the_kill_switch_panel_and_marked_on_the_chart() {
    use zcd_core::ks_state::state_object;
    use zcd_testkit::inventory::{INTERVAL, SHARED_NUMBER, history_line_at, history_object};

    // The kill switch's own golden state of a metrics trip (written by its Python tests).
    const TRIPPED: &[u8] =
        include_bytes!("../../../killswitch/tests/fixtures/state/tripped50_tripwire.json");
    let world = World::sample();
    world
        .inventory
        .objects
        .put(&state_object(SHARED_NUMBER), TRIPPED);
    let tripwire = format!(
        "{{\"detail\":\"per hour: Hosting 2.000 GiB\",\"interval\":\"{INTERVAL}\",\
         \"key\":\"{INTERVAL}|tripwire|2026-11-09T21:40:00Z\",\"level\":50,\
         \"publish_time\":\"2026-11-09T21:40:00Z\",\"rate\":\"0.2675\",\
         \"recorded_at\":\"2026-11-09T21:40:00Z\",\"source\":\"tripwire\",\"test\":false,\
         \"threshold\":\"0.1\",\"trigger\":\"metrics\"}}\n"
    );
    world.inventory.objects.put(
        &history_object(SHARED_NUMBER),
        format!(
            "{}{tripwire}",
            history_line_at("0", false, "2026-11-01T08:10:00Z")
        )
        .as_bytes(),
    );
    let app = app(FakeBackend::new(world));
    let (_, panel, _) = page(&app, OVERVIEW[3]).await;
    assert_contains(
        &panel,
        &[
            "50 (tripped by the traffic tripwire)",
            "10 % of the budget per hour; tripped 2026-11-20T10:02:11Z by traffic tripwire \
             (Cloud Monitoring metrics): per hour: Hosting 2.000 GiB",
        ],
    );
    let (_, spend, _) = page(&app, OVERVIEW[0]).await;
    assert_eq!(spend.matches("<line class=\"mark\"").count(), 1, "{spend}");
    assert!(
        spend.contains(
            "2026-11-09T21:40:00Z: traffic tripwire (Cloud Monitoring metrics): per hour: \
             Hosting 2.000 GiB"
        ),
        "{spend}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_paid_projects_panel_shows_ceiling_spend_forecast_cap_and_alert() {
    use zcd_core::ks_state::{
        Amount, CeilingAlert, GraduateState, HardStop, HardStopMode, KsState, OnCeiling, Timestamp,
        state_object,
    };
    use zcd_testkit::FakeProjects;
    use zcd_testkit::inventory::{ISOLATED, ISOLATED_NUMBER, project_id};
    let mut world = World::sample();
    // No paid project: the panel says so.
    let app_before = app(FakeBackend::new(World::sample()));
    let (status, body, _) = page(&app_before, "/panel/overview/paid").await;
    assert_eq!(status, 200);
    assert_contains(&body, &["No paid project."]);

    let paid = project_id(ISOLATED);
    let mut isolated = world.inventory.projects.project(&paid).expect("isolated");
    isolated.labels.insert("zcd-graduate".into(), "shop".into());
    let shared = world
        .inventory
        .projects
        .project(&project_id(SHARED))
        .expect("shared");
    world.inventory.projects = FakeProjects::new()
        .with_project(shared)
        .with_project(isolated);
    let ts = |text: &str| Timestamp::parse(text).expect("timestamp");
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
            on_ceiling: OnCeiling::Alert,
            budget_id: "b2".into(),
            prices_sha256: "ab".repeat(32),
            ceiling_alert: Some(CeilingAlert {
                interval: ts("2026-11-01T07:00:00Z"),
                cost: "21".parse().expect("cost"),
                at: ts("2026-11-11T10:00:00Z"),
            }),
        },
    );
    world.inventory.objects.put(
        &state_object(ISOLATED_NUMBER),
        &state.to_canonical_bytes().expect("state"),
    );
    // Its Cloud SQL instance, its disk 90 % full: the dashboard reads it like `zcd audit`.
    world.cloudsql = zcd_testkit::FakeCloudSql::new().with_instance(
        zcd_core::ports::SqlInstance {
            name: zcd_core::ports::SqlInstanceName {
                project: paid.clone(),
                instance: "zcd-shop".into(),
            },
            state: zcd_core::ports::SqlInstanceState::Runnable,
            connection_name: format!("{ISOLATED}:europe-west1:zcd-shop"),
            database_version: "POSTGRES_17".into(),
            tier: "db-f1-micro".into(),
            disk_kind: zcd_core::ports::SqlDiskKind::Hdd,
            disk_gb: 10,
            disk_used_bytes: Some(9 * 1024 * 1024 * 1024),
            service_account_email: "p1@gcp-sa-cloud-sql.iam.gserviceaccount.com".into(),
            deletion_protection: true,
            backups: false,
            storage_auto_resize: false,
        },
        &["app"],
    );
    let app = app(FakeBackend::new(world));
    let (status, findings, _) = page(&app, WARNINGS[0]).await;
    assert_eq!(status, 200);
    assert_contains(
        &findings,
        &["<code>cloud-sql-disk</code>", "the disk is 90% full"],
    );
    let (status, body, _) = page(&app, "/panel/overview/paid").await;
    assert_eq!(status, 200);
    assert_contains(
        &body,
        &[
            "<th>Ceiling</th><th>Spent</th><th>Forecast</th><th>Spend cap</th><th>Move</th>",
            &format!("<td>{ISOLATED}</td><td>shop</td><td>20.00 EUR (alert)</td>"),
            "ceiling reached (21.00 EUR at 2026-11-11T10:00:00Z)",
            "<td>none</td>",
        ],
    );
}
