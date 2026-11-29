//! The time shells and panels take.
//!
//! * A shell answers at once: it reads nothing.
//! * The first load (nothing kept yet): with 10 services and 300 ms per call, every panel of a
//!   screen, fetched at once as the shell's script does, is there within 3 s with all its data.
//! * A call that never answers costs its own panel ("no data" at the 20 s deadline); the other
//!   panels do not wait for it.
//! * With everything kept (after the prefetch), every panel answers in under 50 ms.
//!
//! The first-load tests run on tokio's paused clock: a 300 ms call takes 300 ms of virtual time,
//! so the measured times are the length of the longest chain of calls, independent of machine
//! load. The kept-results test runs on the wall clock.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    DATA, FakeBackend, OVERVIEW, SERVICES, SHELLS, WARNINGS, World, all, app, dashboard, page,
    panels,
};

/// The first load's budget per panel.
const PANEL_BUDGET: Duration = Duration::from_secs(3);
const TIMED_OUT: &str = "no answer within 20 s";

fn slow_backend() -> FakeBackend {
    let mut backend = FakeBackend::new(World::with_services(10));
    backend.latency = Duration::from_millis(300);
    backend
}

#[tokio::test]
async fn shells_answer_within_300_ms_even_with_slow_apis() {
    let app = app(slow_backend());
    for shell in SHELLS {
        // Wall-clock time: nothing to wait for.
        let started = Instant::now();
        let (status, _, _) = page(&app, shell).await;
        assert_eq!(status, 200);
        assert!(
            started.elapsed() <= Duration::from_millis(300),
            "{shell} took {:?}",
            started.elapsed()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ten_services_at_300_ms_per_call_fill_every_panel_within_3_s() {
    for screen in [&OVERVIEW[..], &SERVICES[..], &DATA[..], &WARNINGS[..]] {
        // A new dashboard per screen: nothing kept.
        let app = app(slow_backend());
        for ((status, body, took), route) in all(&app, screen).await.into_iter().zip(screen) {
            assert_eq!(status, 200, "{route}");
            assert!(took <= PANEL_BUDGET, "{route} took {took:?}");
            // The latency is real: a panel needs more than one round of calls.
            assert!(took >= Duration::from_millis(600), "{route} took {took:?}");
            assert!(!body.contains(TIMED_OUT), "{route}:\n{body}");
            assert!(!body.contains("no data: service"), "{route}:\n{body}");
        }
    }
    let app = app(slow_backend());
    let (_, services, _) = page(&app, SERVICES[0]).await;
    assert_eq!(services.matches("<strong>").count(), 10, "{services}");
}

#[tokio::test(start_paused = true)]
async fn a_call_that_never_answers_costs_only_its_own_panel() {
    let mut backend = slow_backend();
    backend.hang_hosting = true;
    let app = app(backend);
    let answers = all(&app, &OVERVIEW).await;
    for ((status, body, took), route) in answers.iter().zip(OVERVIEW) {
        assert_eq!(*status, 200, "{route}");
        if route.ends_with("/hosting") {
            // No data after its deadline, with the reason, per project.
            assert!(*took >= Duration::from_secs(20), "{route} took {took:?}");
            assert!(*took <= Duration::from_secs(21), "{route} took {took:?}");
            assert_eq!(
                body.matches(&format!("no data: service unavailable: {TIMED_OUT}"))
                    .count(),
                2,
                "{body}"
            );
        } else {
            assert!(*took <= PANEL_BUDGET, "{route} took {took:?}");
            assert!(!body.contains("no data: service"), "{route}:\n{body}");
        }
    }
    let spend = &answers[0].1;
    assert!(spend.contains("<strong>0.05 EUR</strong>"), "{spend}");
    let kill_switch = &answers[3].1;
    assert!(kill_switch.contains("72 messages in 26 h"), "{kill_switch}");
}

#[tokio::test]
async fn with_everything_kept_every_panel_answers_within_50_ms() {
    // Real time: the prefetch at 300 ms per call, then each panel on the wall clock.
    let backend = slow_backend();
    let world = Arc::clone(&backend.world);
    let dashboard = dashboard(backend);
    dashboard.prefetch().await.expect("the prefetch ends");
    let app = dashboard.router();
    let calls = world.calls();
    for route in panels() {
        let started = Instant::now();
        let (status, body, _) = page(&app, route).await;
        let took = started.elapsed();
        assert_eq!(status, 200, "{route}");
        assert!(took < Duration::from_millis(50), "{route} took {took:?}");
        assert!(
            body.starts_with("<p class=\"asof\">as of 12:00:00, "),
            "{route}:\n{body}"
        );
        assert!(!body.contains("refreshing"), "{route}:\n{body}");
        assert!(!body.contains(TIMED_OUT), "{route}:\n{body}");
    }
    assert_eq!(
        world.calls(),
        calls,
        "every panel answered from the kept results"
    );
}
