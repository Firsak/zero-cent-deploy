//! The kept results across panels and page loads.
//!
//! * The prefetch reads everything once when the dashboard starts, before any request.
//! * A load within 30 s of the last read reads nothing.
//! * A load after 30 s answers at once from the kept result, marked "refreshing…", and starts
//!   one refresh, however many panels and pages ask; the next load shows the new data.
//! * A refresh that fails, or brings back part of the data, keeps the good result and says why.
//! * A result 10 minutes old is not served without waiting for the refresh; if that fails, the
//!   old result is served, marked stale.
//!
//! Every test runs on tokio's paused clock: a 300 ms call takes 300 ms of virtual time and the
//! ages on the pages are exact.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{DATA, DOWN, FakeBackend, OVERVIEW, World, all, app, dashboard, page, panels};
use zcd_core::ports::PortError;
use zcd_testkit::inventory::{ISOLATED, SHARED, project_id};
use zcd_testkit::{MonitoringCall, ProjectsCall, RunCall};

fn slow_backend() -> FakeBackend {
    let mut backend = FakeBackend::new(World::with_services(10));
    backend.latency = Duration::from_millis(300);
    backend
}

fn searches(world: &World) -> usize {
    world
        .inventory
        .projects
        .calls()
        .iter()
        .filter(|call| matches!(call, ProjectsCall::SearchByLabel { .. }))
        .count()
}

fn listings(world: &World, project: &str) -> usize {
    world
        .inventory
        .run
        .calls()
        .iter()
        .filter(|call| matches!(call, RunCall::ListServices(p) if p.as_str() == project))
        .count()
}

fn usage_reads(world: &World) -> usize {
    world
        .monitoring
        .calls()
        .iter()
        .filter(|call| matches!(call, MonitoringCall::RunUsage { .. }))
        .count()
}

fn audits(world: &World, project: &str) -> usize {
    let id = project_id(project);
    world
        .inventory
        .projects
        .calls()
        .iter()
        .filter(|call| **call == ProjectsCall::GetProject(id.clone()))
        .count()
}

fn assert_all(answers: &[(u16, String, Duration)], what: impl Fn(&str, Duration) -> bool) {
    for (status, body, took) in answers {
        assert_eq!(*status, 200, "{body}");
        assert!(what(body, *took), "took {took:?}:\n{body}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_prefetch_reads_everything_before_any_request() {
    let backend = slow_backend();
    let world = Arc::clone(&backend.world);
    let dashboard = dashboard(backend);
    let prefetch = dashboard.prefetch();
    // No request at all.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(prefetch.is_finished());
    // The project search, the inventory (one listing per project), the audit of each project
    // (it searches and lists again) and Cloud Monitoring.
    assert_eq!(searches(&world), 3);
    assert_eq!(
        (listings(&world, SHARED), listings(&world, ISOLATED)),
        (2, 2)
    );
    assert_eq!((audits(&world, SHARED), audits(&world, ISOLATED)), (1, 1));
    assert_eq!(usage_reads(&world), 6, "three meters of two projects");

    // Then every panel answers at once from what was read, without reading.
    let calls = world.calls();
    let app = dashboard.router();
    let answers = all(&app, &panels()).await;
    assert_all(&answers, |body, took| {
        took == Duration::ZERO && body.starts_with("<p class=\"asof\">as of 12:00:00, ")
    });
    assert_eq!(world.calls(), calls);
}

#[tokio::test(start_paused = true)]
async fn a_second_load_within_30_s_reads_nothing() {
    let backend = slow_backend();
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    all(&app, &panels()).await;
    let calls = world.calls();
    // The oldest result (the project search) is a few seconds older than the end of the load.
    tokio::time::advance(Duration::from_secs(25)).await;
    let answers = all(&app, &panels()).await;
    assert_all(&answers, |body, took| {
        took == Duration::ZERO && body.contains(" s ago</p>") && !body.contains("refreshing")
    });
    assert_eq!(world.calls(), calls);
}

#[tokio::test(start_paused = true)]
async fn a_load_after_30_s_answers_at_once_and_starts_one_refresh() {
    let backend = slow_backend();
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    all(&app, &DATA).await;
    assert_eq!(searches(&world), 1);
    assert_eq!(
        (listings(&world, SHARED), listings(&world, ISOLATED)),
        (1, 1)
    );

    tokio::time::advance(Duration::from_secs(45)).await;
    let answers = all(&app, &DATA).await;
    assert_all(&answers, |body, took| {
        took == Duration::ZERO
            && body.starts_with("<p class=\"asof\">as of 12:00:00, 45 s ago · refreshing…</p>")
    });

    // One refresh for the three panels: one search, one listing per project.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(searches(&world), 2);
    assert_eq!(
        (listings(&world, SHARED), listings(&world, ISOLATED)),
        (2, 2)
    );

    // The next load shows the new result.
    let calls = world.calls();
    let answers = all(&app, &DATA).await;
    assert_all(&answers, |body, took| {
        took == Duration::ZERO && !body.contains("refreshing") && !body.contains("45 s ago")
    });
    assert_eq!(world.calls(), calls);
}

#[tokio::test(start_paused = true)]
async fn concurrent_loads_start_one_refresh() {
    let backend = slow_backend();
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    all(&app, &panels()).await;
    let before = (
        searches(&world),
        listings(&world, SHARED),
        usage_reads(&world),
        audits(&world, SHARED),
    );

    tokio::time::advance(Duration::from_secs(31)).await;
    let routes = panels();
    let loads = futures_util::future::join_all((0..5).map(|_| all(&app, &routes))).await;
    for answers in &loads {
        assert_all(answers, |body, took| {
            took == Duration::ZERO && body.contains("refreshing…")
        });
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    // Five loads of every panel: the project search once, plus one per audit; the inventory
    // and each audit list the services once each; the free tier once.
    assert_eq!(
        (
            searches(&world),
            listings(&world, SHARED),
            usage_reads(&world),
            audits(&world, SHARED),
        ),
        (before.0 + 3, before.1 + 2, before.2 + 6, before.3 + 1)
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_or_partial_refresh_keeps_the_good_result_and_says_why() {
    let backend = FakeBackend::new(World::sample());
    let world = Arc::clone(&backend.world);
    let down = Arc::clone(&backend.down);
    let app = app(backend);
    let (_, first, _) = page(&app, OVERVIEW[0]).await;
    assert!(first.contains("<strong>0.05 EUR</strong>"), "{first}");
    assert!(!first.contains("failed"), "{first}");

    // Google does not answer: the refresh fails, the good result stays with a note.
    down.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(31)).await;
    let (_, during, _) = page(&app, OVERVIEW[0]).await;
    assert!(during.contains("<strong>0.05 EUR</strong>"), "{during}");
    assert!(during.contains("refreshing…"), "{during}");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (_, after, _) = page(&app, OVERVIEW[0]).await;
    assert!(after.contains("<strong>0.05 EUR</strong>"), "{after}");
    assert!(
        after.contains(&format!(
            "<p class=\"asof failed\">last refresh failed at 12:00:00: {DOWN}</p>"
        )),
        "{after}"
    );
    assert!(!after.contains("refreshing"), "{after}");

    // One listing fails: a partial inventory does not replace the good one either.
    down.store(false, Ordering::SeqCst);
    world.inventory.run.fail_next(
        |call| matches!(call, RunCall::ListServices(p) if p.as_str() == SHARED),
        PortError::Unavailable {
            message: "backend error".to_owned(),
        },
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    page(&app, DATA[1]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (_, vms, _) = page(&app, DATA[1]).await;
    assert!(
        vms.contains("last refresh failed at 12:00:00: ") && vms.contains("backend error"),
        "{vms}"
    );
    assert!(
        !vms.contains(DOWN),
        "the newer failure replaces the older note: {vms}"
    );
    // Every panel of the inventory shows the good result and the note.
    let (_, spend, _) = page(&app, OVERVIEW[0]).await;
    assert!(spend.contains("<strong>0.05 EUR</strong>"), "{spend}");
    assert!(spend.contains("backend error</p>"), "{spend}");
    assert!(!spend.contains("no data: service unavailable"), "{spend}");
}

#[tokio::test(start_paused = true)]
async fn a_result_ten_minutes_old_waits_for_the_refresh_and_falls_back_to_stale() {
    let backend = slow_backend();
    let down = Arc::clone(&backend.down);
    let app = app(backend);
    page(&app, OVERVIEW[0]).await;

    tokio::time::advance(Duration::from_secs(601)).await;
    let (_, body, took) = page(&app, OVERVIEW[0]).await;
    assert!(
        took >= Duration::from_millis(600),
        "waited for the refresh: {took:?}"
    );
    assert!(took <= Duration::from_secs(3), "{took:?}");
    assert!(
        body.starts_with("<p class=\"asof\">as of 12:00:00, 0 s ago</p>"),
        "{body}"
    );

    // The refresh fails: the old result, marked stale, with the reason.
    down.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(1200)).await;
    let (_, body, _) = page(&app, OVERVIEW[0]).await;
    assert!(body.contains("<strong>0.05 EUR</strong>"), "{body}");
    assert!(
        body.contains("as of 12:00:00, 20 min ago · stale: older than 10 min"),
        "{body}"
    );
    assert!(
        body.contains(&format!("last refresh failed at 12:00:00: {DOWN}")),
        "{body}"
    );
}
