"""Regression tests for the bugs found in review of the reconciler.

Each test reproduces a bug found in review and failed before the fix.
"""

from __future__ import annotations

import time
from decimal import Decimal

from zcd_killswitch import state as st
from zcd_killswitch.ports import RELEASE_SITE_DISABLE, PortError, Release
from zcd_killswitch.reconcile import DEADLINE_S

from .fakes import (
    ALL_OPEN,
    BILLING,
    COMPUTE_SA,
    DEC,
    EXPOSED,
    NOTES,
    NOV,
    OCT,
    OWN,
    PG,
    PROMPT,
    Cli,
    SiteRec,
    World,
    gcs_down_while_unlinked,
    ts,
    unlink_with_done_lost,
)


def history_fails_while_unlinked(w: World) -> None:
    """The review's model: without billing, GCS answers 403 to history writes."""
    gcs_down_while_unlinked(w, st.HISTORY_PREFIX)


def first_index(w: World, op: str, prefix: str = "") -> int:
    return next(i for i, (a, o, t, _) in enumerate(w.timeline)
                if a == "ks" and o == op and t.startswith(prefix))


# ---------------------------------------------------------------------------------------------
# History before enforcement and unlink
# ---------------------------------------------------------------------------------------------


def test_history_is_written_before_enforcement_and_unlink(world: World) -> None:
    world.send("1.05")
    history = first_index(world, "store", st.HISTORY_PREFIX)
    assert history < first_index(world, "set-ingress")
    assert history < first_index(world, "unlink-billing")


def test_revive_acks_the_spend_that_unlinked(world: World, cli: Cli) -> None:
    """A: 0.55 (50 %) → 1.05 (100 %, unlink) → revive → the same 1.05 again closes nothing."""
    world.send("0.55")
    history_fails_while_unlinked(world)
    world.clock.advance(hours=1)
    world.send("1.05")
    assert world.billing.unlinks == 1
    assert [e["cost"] for e in world.history()] == ["0.55", "1.05"]
    world.store.write_error = None
    world.clock.advance(hours=1)
    cli.revive()
    assert world.state().ack.cost_at_ack == {NOV: Decimal("1.05")}
    world.clock.advance(minutes=30)
    out = world.send("1.05")
    assert (out.level, out.rule, out.trip_level) == (0, "rearm-relative", 0)
    assert world.open_services() == ALL_OPEN and world.billing.unlinks == 1


def test_jump_to_100_then_revive_does_not_unlink_again(world: World,
                                                                  cli: Cli) -> None:
    """0 → 1.05 in one message (unlink), revive, the same 1.05 again: no second unlink."""
    history_fails_while_unlinked(world)
    world.send("1.05")
    world.store.write_error = None
    assert [e["cost"] for e in world.history()] == ["1.05"]
    world.clock.advance(hours=1)
    cli.revive()
    world.clock.advance(minutes=30)
    out = world.send("1.05")
    assert out.trip_level == 0 and world.billing.unlinks == 1
    assert world.open_services() == ALL_OPEN and world.billing.account == BILLING


def test_whole_bucket_unavailable_after_unlink_keeps_the_trigger_record(world: World,
                                                                        cli: Cli) -> None:
    """Stricter than A: every GCS write fails once billing is gone. The history record and the
    `unlinking` intent landed before the unlink; only the best-effort `done` is lost."""
    gcs_down_while_unlinked(world)
    out = world.send("1.05")
    assert out.status == 200 and world.billing.unlinks == 1
    assert [e["cost"] for e in world.history()] == ["1.05"]
    assert world.state().intent.status == st.STATUS_UNLINKING
    assert world.logger.find("intent-done", "error")
    cli.revive()  # links billing first, so its writes go through
    assert world.state().ack.cost_at_ack == {NOV: Decimal("1.05")}


# ---------------------------------------------------------------------------------------------
# No second unlink in the same trip interval
# ---------------------------------------------------------------------------------------------


def test_backlog_after_relink_does_not_unlink_again(world: World, cli: Cli) -> None:
    """B: revive step 1 re-linked billing, its ack is not written yet, a queued message of the
    same interval arrives. Reversible stops continue; the unlink does not repeat."""
    world.send("0.55")
    world.clock.advance(hours=1)
    world.send("1.05")
    assert world.billing.unlinks == 1 and world.state().intent.status == st.STATUS_DONE
    world.billing.link(BILLING)  # revive step 1 done, ack not yet written
    cli.open_manually(EXPOSED)
    out = world.send("1.05")  # backlog message, same interval
    assert (out.status, out.result, out.trip_level) == (200, "ok", 100)
    assert world.billing.unlinks == 1 and world.billing.account == BILLING
    alert = world.logger.find("billing-relinked-after-hard-stop", "alert")
    assert alert and alert[0]["severity"] == "ALERT"
    assert not world.open_services()  # step 7 still closes what was opened


def test_new_interval_at_100_after_relink_unlinks_again(world: World) -> None:
    world.send("1.05")
    world.billing.link(BILLING)  # re-linked by hand, no revive
    world.send("1.05")
    assert world.billing.unlinks == 1
    world.clock.current = ts("2026-12-02T10:00:00Z")
    world.send("0.2", interval=DEC)  # new month, below the threshold: no unlink
    assert world.billing.unlinks == 1 and world.state().intent.status == st.STATUS_DONE
    world.send("1.0", interval=DEC)  # 100 % in the new interval: status reset, unlink again
    s = world.state()
    assert world.billing.unlinks == 2
    assert (s.trip_interval, s.intent.status) == (DEC, st.STATUS_DONE)


# ---------------------------------------------------------------------------------------------
# Races with a concurrent revive
# ---------------------------------------------------------------------------------------------


def test_service_opened_by_revive_after_the_trip_is_closed() -> None:
    """The step-5 listing still saw the service closed; a revive (which checked trip_level before
    our CAS) opens it while we set the mirror. Enforcement uses a listing taken after the CAS and
    the mirror, so it closes it. (The Rust revive re-checks after each opening as well.)"""
    w = World.standard(hard_stop="off")
    cli = Cli(w)
    w.send("0.55")
    cli.revive_begin()  # ack written, nothing restored yet
    prior = w.state().restore_pending.services[EXPOSED]

    def revive_restores_exposed() -> None:
        with w.acting_as("revive"):
            w.run.set_ingress(EXPOSED, prior)

    w.mirror.on_set = revive_restores_exposed  # after the trip CAS, before enforcement
    w.clock.advance(minutes=20)
    out = w.send("1.10")  # spend grew: trips again while the revive restores
    assert (out.status, out.trip_level) == (200, 100)
    assert EXPOSED not in w.open_services()
    assert w.state().intent.services[EXPOSED] == st.INGRESS_ALL


def test_revive_during_listing_after_a_state_write_closes_nothing() -> None:
    """This attempt wrote state first (newer interval), so only the re-check right before
    enforcement can notice a revive that landed during the listing and changed nothing in our
    intent. Without it the stale snapshot would close everything the revive just opened."""
    w = World.standard(now="2026-10-30T12:00:00Z")
    w.send("0.6", interval=OCT)
    w.clock.current = ts("2026-11-01T09:00:00Z")
    w.run.on_list = lambda: Cli(w).revive()
    out = w.send("0", interval=NOV)
    assert (out.status, out.trip_level) == (200, 0)
    assert w.open_services() == ALL_OPEN and w.open_sites() == {"zcd-home"}
    assert w.running_vms() == {PG}
    assert w.logger.find("state-cas", "conflict")


# ---------------------------------------------------------------------------------------------
# Permanent refusals are ALERTs, not endless redelivery
# ---------------------------------------------------------------------------------------------


def test_service_on_a_foreign_runtime_sa_is_an_alert_and_the_rest_closes(world: World,
                                                                       cli: Cli) -> None:
    foreign = cli.deploy("hand-made", service_account=COMPUTE_SA)  # made outside zcd
    out = world.send("0.55")
    # Acked, but labelled `refused` (not `ok`) and the final log is an ALERT.
    assert (out.status, out.result, out.errors) == (200, "refused", [])
    assert len(out.refused) == 1 and out.refused[0].startswith(f"close-service {foreign}: 403")
    final = world.logger.find("message")[-1]
    assert (final["result"], final["severity"], final["refused"]) == \
        ("refused", "ALERT", out.refused)
    assert world.open_services() == {foreign}
    assert not world.open_sites() and not world.running_vms()
    alert = world.logger.find("close-service", "refused")
    assert len(alert) == 1 and alert[0]["severity"] == "ALERT"
    assert (alert[0]["target"], alert[0]["service_account"], alert[0]["http_status"]) == \
        (foreign, COMPUTE_SA, 403)
    assert "actAs" in alert[0]["error"]
    assert world.state().intent.services[foreign] == st.INGRESS_ALL  # still recorded


def test_gone_resources_are_refusals_other_site_and_vm_4xx_retry(world: World) -> None:
    """For sites and VMs only 404 (gone) is a refusal for good; a 400/403 there is
    transient, like 429, 5xx and timeouts."""
    world.hosting.disable_errors["zcd-home"] = PortError("403 hosting", status=403)
    world.compute.stop_errors[PG] = PortError("404 instance gone", status=404)
    out = world.send("0.55")
    assert (out.status, out.result) == (500, "partial") and not world.open_services()
    assert out.errors == ["disable-site zcd-home: 403 hosting"]
    assert out.refused == [f"stop-vm {PG}: 404 instance gone"]
    assert [e["action"] for e in world.logger.events if e["result"] == "refused"] == ["stop-vm"]
    del world.hosting.disable_errors["zcd-home"]
    out = world.send("0.55")
    assert (out.status, out.result) == (200, "refused") and not world.open_sites()
    for transient in (PortError("400 bad", status=400), PortError("403 denied", status=403),
                      PortError("429 quota", status=429), PortError("503", status=503),
                      PortError("read timeout")):
        world.compute.stop_errors[PG] = transient
        out = world.send("0.55")
        assert (out.status, out.result, out.refused) == (500, "partial", []), transient
    del world.compute.stop_errors[PG]
    out = world.send("0.55")
    assert (out.status, out.result) == (200, "ok") and not world.running_vms()


# ---------------------------------------------------------------------------------------------
# Per-message deadline
# ---------------------------------------------------------------------------------------------


def test_deadline_exceeded_between_steps_answers_retry_and_touches_nothing(world: World) -> None:
    world.run.on_list = lambda: world.clock.burn(DEADLINE_S)  # the listing "takes" 480 s
    out = world.send("0.55")
    assert (out.status, out.result) == (503, "retry")
    assert out.errors[-1] == f"deadline of {DEADLINE_S:g} s exceeded before intent write"
    assert world.open_services() == ALL_OPEN and world.state().trip_level == 0
    assert world.logger.find("deadline", "exceeded")
    out = world.send("0.55")  # redelivery: a new message, a new deadline
    assert (out.status, out.trip_level) == (200, 50) and not world.open_services()


def test_remaining_deadline_caps_every_lro_wait() -> None:
    w = World.standard()
    w.reconciler(deadline_s=100)
    w.run.on_list = lambda: w.clock.burn(60)
    out = w.send("0.55")
    assert out.status == 200 and not w.open_services()
    assert w.run.timeouts and all(t is not None and 0 < t <= 40 for t in w.run.timeouts)


def test_jobs_after_the_deadline_are_not_started_and_reported() -> None:
    w = World.standard()
    w.reconciler(max_workers=1, deadline_s=100)
    w.run.on_patch = lambda name: w.clock.burn(200)
    out = w.send("0.55")
    assert (out.status, out.result) == (500, "partial")
    assert sum("deadline exceeded, not started" in e for e in out.errors) == 4
    assert w.open_services() == {PROMPT, NOTES}  # only the first job ran


def test_deadline_before_unlink_defers_it_to_the_redelivery() -> None:
    w = World.standard()
    w.reconciler(deadline_s=100, unlink_deadline_s=150)
    w.run.on_patch = lambda name: w.clock.burn(200)
    out = w.send("1.05")
    assert (out.status, out.result) == (503, "retry") and w.billing.unlinks == 0
    assert out.errors[-1] == "deadline of 150 s exceeded before unlink"
    assert w.state().intent.status == st.STATUS_ACTING
    w.run.on_patch = None
    assert w.send("1.05").status == 200 and w.billing.unlinks == 1


def test_site_releases_are_read_in_parallel() -> None:
    w = World.standard()
    for i in range(6):
        w.hosting.sites[f"blog-{i}"] = SiteRec(Release("DEPLOY", f"sites/blog-{i}/versions/v1"))
    w.hosting.release_delay = 0.3
    started = time.monotonic()
    out = w.send("0.55")
    elapsed = time.monotonic() - started
    assert out.status == 200 and not w.open_sites()
    # Two listings (step 5 and step 7) of 7 sites: 4.2 s one by one, ~0.6 s in parallel.
    assert elapsed < 1.2


# ---------------------------------------------------------------------------------------------
# Errors per source and per site
# ---------------------------------------------------------------------------------------------


def test_one_unreadable_site_does_not_drop_the_others(world: World) -> None:
    world.hosting.sites["other"] = SiteRec(Release("DEPLOY", "sites/other/versions/v1"))
    world.hosting.release_errors["other"] = PortError("503 hosting", status=503)
    out = world.send("0.55")
    assert out.status == 500 and any("site other" in e for e in out.errors)
    assert world.open_sites() == {"other"}  # zcd-home disabled anyway
    assert "zcd-home" in world.state().intent.sites
    del world.hosting.release_errors["other"]
    assert world.send("0.55").status == 200 and not world.open_sites()


def test_rebuild_counts_readable_sites_and_a_valid_0_mirror_does_not_hide_evidence() -> None:
    """One site unreadable, the other SITE_DISABLE; the mirror says 0 (its update failed
    before the object was lost). Closed resources win: level 50."""
    w = World.standard(with_state=False)
    w.hosting.sites["zcd-home"].release = Release(RELEASE_SITE_DISABLE, None)
    w.hosting.sites["other"] = SiteRec(Release("DEPLOY", "sites/other/versions/v1"))
    w.hosting.release_errors["other"] = PortError("403 hosting", status=403)
    assert w.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "0"
    w.send("0.1")
    rebuilt = st.loads(next(d for n, _, d in w.store.writes if n == st.STATE_OBJECT))
    assert rebuilt.rebuilt and rebuilt.trip_level == 50
    assert set(rebuilt.intent.sites) == {"zcd-home"}
    assert not w.open_services()


# ---------------------------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------------------------


def test_unlink_refused_when_the_consent_names_another_project(world: World) -> None:
    s = world.state()
    s.hard_stop.project_id = "zcd-other-9b1d2e"
    world.store.put(st.STATE_OBJECT, st.dumps(s))
    out = world.send("1.05")
    assert (out.status, out.trip_level) == (200, 100) and world.billing.unlinks == 0
    alert = world.logger.find("unlink-billing", "refused-foreign-consent")
    assert alert and alert[0]["severity"] == "ALERT"
    assert not world.open_services()


def test_state_write_error_answers_503_with_a_clear_reason(world: World) -> None:
    # Refused for good (403): degraded mode closes everything without the intent, then 503.
    def gcs_denied(name: str, data: bytes) -> Exception | None:
        return PortError("403 bucket", status=403) if name == st.STATE_OBJECT else None

    world.store.write_error = gcs_denied
    out = world.send("0.55")
    assert (out.status, out.result, out.errors) == (503, "retry", ["state write: 403 bucket"])
    assert not world.open_services()
    assert world.logger.find("state-write", "refused")
    assert not [e for e in world.logger.find("message") if "unexpected" in str(e.get("errors"))]


def test_transient_state_write_error_still_answers_503_and_closes_nothing(world: World) -> None:
    def gcs_down(name: str, data: bytes) -> Exception | None:
        return PortError("503 gcs", status=503) if name == st.STATE_OBJECT else None

    world.store.write_error = gcs_down
    out = world.send("0.55")
    assert (out.status, out.result, out.errors) == (503, "retry", ["state write: 503 gcs"])
    assert world.open_services() == ALL_OPEN
    assert world.logger.find("state-io", "error")


def test_state_reread_error_before_enforcement_answers_503(world: World) -> None:
    world.send("0.55")
    cli = Cli(world)
    cli.open_manually(EXPOSED)
    reads = {"n": 0}
    real_read = world.store.read

    def flaky_read(name: str) -> object:
        if name == st.STATE_OBJECT:
            reads["n"] += 1
            if reads["n"] == 2:  # the re-check after the listing
                raise PortError("503 gcs", status=503)
        return real_read(name)

    world.store.read = flaky_read  # type: ignore[method-assign]
    out = world.send("0.55")
    assert (out.status, out.result) == (503, "retry")
    assert out.errors[0].startswith("state read: ")
    assert EXPOSED in world.open_services()  # nothing touched without a fresh state


def test_label_mirror_failure_after_the_close_is_only_a_warning(world: World) -> None:
    """Ingress first; a failing `zcd-prev-ingress` write afterwards changes nothing."""
    real_set_labels = world.run.set_labels

    def flaky_set_labels(name: str, labels: object, **kw: object) -> None:
        if name == EXPOSED:
            raise PortError("503 labels", status=503)
        real_set_labels(name, labels, **kw)  # type: ignore[arg-type]

    world.run.set_labels = flaky_set_labels  # type: ignore[method-assign]
    out = world.send("0.55")
    assert (out.status, out.result) == (200, "ok") and not world.open_services()
    assert st.LABEL_PREV_INGRESS not in world.run.services[EXPOSED].labels
    assert world.run.services[PROMPT].labels[st.LABEL_PREV_INGRESS] == "all"
    assert world.logger.find("mirror-prev-ingress", "error")[0]["target"] == EXPOSED


def test_unexpected_exception_in_a_job_is_transient(world: World) -> None:
    world.compute.stop_errors[PG] = RuntimeError("bug in an adapter")  # type: ignore[assignment]
    out = world.send("0.55")
    assert (out.status, out.result) == (500, "partial")
    assert any("bug in an adapter" in e for e in out.errors)
    assert not world.open_services() and not world.open_sites()


# ---------------------------------------------------------------------------------------------
# A lost `done`: `intent.unlink_requested_at` and the 30-minute retry window
# ---------------------------------------------------------------------------------------------


def test_backlog_with_lost_done_does_not_unlink_again_after_the_window(world: World,
                                                                          cli: Cli) -> None:
    unlink_with_done_lost(world)
    world.clock.advance(minutes=40)
    world.billing.link(BILLING)  # revive step 1, ack not written yet
    cli.open_manually(EXPOSED)
    out = world.send("1.05")  # backlog message of the same interval
    assert (out.status, out.result) == (200, "ok")
    assert world.billing.unlinks == 1 and world.billing.account == BILLING
    alert = world.logger.find("billing-relinked-after-hard-stop", "alert")
    assert alert and alert[0]["status"] == st.STATUS_UNLINKING
    assert not world.open_services()  # reversible stops continue


def test_unlinking_inside_the_window_is_retried(world: World) -> None:
    """Inside 30 minutes `unlinking` + billing on reads as "the unlink did not happen": retry.
    That is the path after an unconfirmed failed call, and also what a re-link within 30 minutes
    of a successful unlink with a lost `done` gets (accepted trade-off)."""
    unlink_with_done_lost(world)
    world.clock.advance(minutes=10)
    world.billing.link(BILLING)
    out = world.send("1.05")
    assert out.status == 200 and world.billing.unlinks == 2
    assert not world.logger.find("billing-relinked-after-hard-stop")
    intent = world.state().intent
    assert (intent.status, intent.unlink_requested_at) == \
        (st.STATUS_DONE, st.format_ts(world.clock.now()))


def test_unconfirmed_failed_unlink_retried_inside_the_window_refreshes_the_timestamp(
        world: World) -> None:
    """The unlink fails and the getBillingInfo after it fails too (Billing API down): nothing
    confirms the failure, so the timestamp stays and the window decides."""

    def billing_api_down() -> None:
        world.billing.info_error = PortError("503 getBillingInfo", status=503)

    world.billing.unlink_error = PortError("503", status=503)
    world.billing.on_unlink = billing_api_down
    assert world.send("1.2").status == 500
    first = world.state().intent.unlink_requested_at
    assert first == st.format_ts(world.clock.now())
    assert world.logger.find("unlink-billing", "unconfirmed")
    world.billing.info_error = None
    world.clock.advance(minutes=25)
    assert world.send("1.2").status == 500  # still failing, inside the 30 min window: retried
    assert world.state().intent.unlink_requested_at == st.format_ts(world.clock.now()) != first
    world.billing.info_error = world.billing.unlink_error = None
    world.billing.on_unlink = None
    world.clock.advance(minutes=25)  # 50 min after the first request, 25 after the last one
    assert world.send("1.2").status == 200 and world.billing.unlinks == 1


def test_unlinking_without_a_timestamp_is_retried_conservatively(world: World) -> None:
    """An object from before the field (or hand-made) has `unlinking` with null: retry."""
    world.send("1.05")
    world.billing.link(BILLING)
    s = world.state()
    s.intent.status, s.intent.unlink_requested_at = st.STATUS_UNLINKING, None
    world.store.put(st.STATE_OBJECT, st.dumps(s))
    world.clock.advance(hours=3)
    world.send("1.05")
    assert world.billing.unlinks == 2


def test_new_interval_at_100_resets_status_and_timestamp(world: World) -> None:
    unlink_with_done_lost(world)
    world.billing.link(BILLING)  # by hand, no revive
    world.clock.current = ts("2026-12-02T10:00:00Z")
    world.send("1.0", interval=DEC)
    writes = [x for x in world.store.state_writes() if x.trip_interval == DEC]
    moved = writes[0]
    assert (moved.intent.status, moved.intent.unlink_requested_at) == (st.STATUS_ACTING, None)
    s = world.state()
    assert world.billing.unlinks == 2
    assert (s.intent.status, s.intent.unlink_requested_at) == \
        (st.STATUS_DONE, "2026-12-02T10:00:00Z")
