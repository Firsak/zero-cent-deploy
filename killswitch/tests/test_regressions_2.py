"""Regression tests for the second review of the reconciler.

Each test reproduces a bug found in review and failed before the fix.
"""

from __future__ import annotations

import json
from datetime import timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from zcd_killswitch import state as st
from zcd_killswitch.ports import PortError, Release
from zcd_killswitch.reconcile import (
    DEADLINE_S,
    UNLINK_DEADLINE_S,
    UNLINK_RETRY_WINDOW,
    app_account_id,
)

from .fakes import (
    ALL_OPEN,
    BILLING,
    EXPOSED,
    KS_SA,
    NOV,
    OCT,
    PREVIEW_SA,
    PROJECT,
    RUN_SA,
    Cli,
    ReviveRefused,
    SiteRec,
    World,
    ack_costs,
    merge_ack,
    trip_threshold,
    ts,
    unlink_with_done_lost,
)
from .golden import history_lost_world

# `retryPolicy.maximumBackoff` of the push subscription made by `zcd init` (`init.rs`).
PUSH_RETRY_MAX_BACKOFF = timedelta(seconds=600)

UNLINK_FAILURES = [
    PortError("503 billing api", status=503),
    PortError("read timeout"),
    PortError("updateBillingInfo answered billingEnabled=true after unlink"),
]


# ---------------------------------------------------------------------------------------------
# A failed unlink must never later read as "unlinked, then re-linked by a human"
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("error", UNLINK_FAILURES, ids=["503", "timeout", "billing-enabled"])
@pytest.mark.parametrize("minutes", [16, 45, 180])
def test_failed_unlink_is_retried_however_late_the_next_attempt(world: World,
                                                                   error: PortError,
                                                                   minutes: int) -> None:
    """The unlink call fails, Billing recovers, the next attempt reaching step 8 comes after
    Pub/Sub's backoff (16 min in the review, longer here). It must unlink, not raise the
    `billing-relinked-after-hard-stop` ALERT."""
    world.billing.unlink_error = error
    out = world.send("1.2")
    assert (out.status, out.result) == (500, "partial") and world.billing.unlinks == 0
    intent = world.state().intent
    # getBillingInfo right after the failure still showed billing on: the request is cleared.
    assert (intent.status, intent.unlink_requested_at) == (st.STATUS_UNLINKING, None)
    world.billing.unlink_error = None
    world.clock.advance(minutes=minutes)
    out = world.send("1.2")
    assert (out.status, out.result) == (200, "ok")
    assert world.billing.unlinks == 1 and world.billing.account is None
    assert world.state().intent.status == st.STATUS_DONE
    assert not world.logger.find("billing-relinked-after-hard-stop")


def test_failed_unlink_then_a_long_state_outage_still_unlinks(world: World) -> None:
    """The unlink times out, then GCS answers 503 to every state read for 20 min."""
    world.billing.unlink_error = PortError("read timeout")
    assert world.send("1.2").status == 500
    world.billing.unlink_error = None
    world.store.read_error = PortError("503 gcs", status=503)
    for _ in range(4):
        world.clock.advance(minutes=5)
        assert world.send("1.2").status == 503
    world.store.read_error = None
    world.clock.advance(minutes=1)
    assert world.send("1.2").status == 200
    assert world.billing.unlinks == 1 and world.billing.account is None


def test_failed_call_whose_unlink_landed_is_marked_done(world: World) -> None:
    """The PUT times out on our side, but Google applied it: getBillingInfo says unlinked, so
    the unlink is done and the message is acked."""

    def applied_then_timeout() -> None:
        world.billing.account = None

    world.billing.on_unlink = applied_then_timeout
    world.billing.unlink_error = PortError("read timeout")
    out = world.send("1.2")
    assert (out.status, out.result, out.errors) == (200, "ok", [])
    assert world.billing.account is None and world.state().intent.status == st.STATUS_DONE
    confirmed = world.logger.find("unlink-billing", "ok")
    assert confirmed and confirmed[0]["confirmed_by"] == "getBillingInfo"
    assert confirmed[0]["severity"] == "ALERT" and "read timeout" in confirmed[0]["error"]


def test_clearing_the_request_is_best_effort(world: World) -> None:
    """If the CAS that clears `unlink_requested_at` fails, the timestamp stays and the window
    decides (as for an unconfirmed failure); the message still answers 500."""
    world.billing.unlink_error = PortError("503", status=503)
    real_unlink = world.billing.unlink

    def unlink_then_gcs_down() -> None:
        world.store.write_error = lambda name, data: PortError("503 gcs", status=503)
        real_unlink()

    world.billing.unlink = unlink_then_gcs_down  # type: ignore[method-assign]
    out = world.send("1.2")
    assert out.status == 500
    world.store.write_error = None
    assert world.state().intent.unlink_requested_at == st.format_ts(world.clock.now())
    assert world.logger.find("intent-unlink-failed", "error")


def test_clearing_does_not_touch_a_request_written_by_someone_else(world: World) -> None:
    """The clear is a compare-and-clear on the timestamp it wrote: if the intent changed
    meanwhile (another writer, a revive), it leaves it alone."""
    world.billing.unlink_error = PortError("503", status=503)

    def other_writer_moves_the_request() -> None:
        s = world.state()
        s.intent.unlink_requested_at = "2026-11-20T09:59:00Z"
        world.store.put(st.STATE_OBJECT, st.dumps(s))

    world.billing.on_unlink = other_writer_moves_the_request
    assert world.send("1.2").status == 500
    assert world.state().intent.unlink_requested_at == "2026-11-20T09:59:00Z"


def test_unlink_retry_window_is_pinned() -> None:
    """The window must exceed the worst gap between two attempts that reach the unlink: Pub/Sub's
    max backoff + the unlink deadline of the next attempt + ~2 min for the PUT and the answer."""
    assert UNLINK_RETRY_WINDOW == timedelta(minutes=30)
    assert PUSH_RETRY_MAX_BACKOFF == timedelta(seconds=600)  # init.rs `retryPolicy`
    assert UNLINK_RETRY_WINDOW > (PUSH_RETRY_MAX_BACKOFF + timedelta(seconds=UNLINK_DEADLINE_S)
                                  + timedelta(seconds=120))


@pytest.mark.parametrize(("minutes", "unlinks"), [(29, 2), (31, 1)])
def test_relink_after_a_successful_unlink_with_lost_done(world: World, cli: Cli, minutes: int,
                                                         unlinks: int) -> None:
    """A human re-links after a SUCCESSFUL unlink whose `done` was lost: past the window it is an
    ALERT and no second unlink; inside it a retry (the accepted trade-off)."""
    unlink_with_done_lost(world)
    world.clock.advance(minutes=minutes)
    world.billing.link(BILLING)
    cli.open_manually(EXPOSED)
    out = world.send("1.05")
    assert out.status == 200 and world.billing.unlinks == unlinks
    alert = world.logger.find("billing-relinked-after-hard-stop", "alert")
    if unlinks == 1:
        assert world.billing.account == BILLING and alert
        assert "assumed re-linked by a human" in alert[0]["hint"]
        assert alert[0]["status"] == st.STATUS_UNLINKING
    else:
        assert world.billing.account is None and not alert
    assert not world.open_services()  # reversible stops continue either way


# ---------------------------------------------------------------------------------------------
# A second revive in the same interval never weakens the ack
# ---------------------------------------------------------------------------------------------


def test_second_revive_keeps_the_hard_threshold_relative(world: World, cli: Cli) -> None:
    """The review's reproduction: 100 % → revive → relative 50 % at 1.6 → revive → the same 1.6
    again must close nothing (it unlinked billing a second time before the fix)."""
    world.send("0.55")
    world.clock.advance(hours=1)
    world.send("1.05")
    assert world.billing.unlinks == 1
    world.clock.advance(hours=1)
    cli.revive()
    assert (world.state().ack.tripped_level, world.state().ack.cost_at_ack) == \
        (100, {NOV: Decimal("1.05")})
    world.clock.advance(hours=1)
    out = world.send("1.6")
    assert (out.level, out.rule, out.trip_level) == (50, "rearm-relative", 50)
    world.clock.advance(hours=1)
    cli.revive()
    ack = world.state().ack
    assert (ack.tripped_level, ack.cost_at_ack) == (100, {NOV: Decimal("1.6")})
    world.clock.advance(minutes=30)
    out = world.send("1.6")
    assert (out.level, out.rule, out.trip_level) == (0, "rearm-relative", 0)
    assert world.billing.unlinks == 1 and world.billing.account == BILLING
    assert world.open_services() == ALL_OPEN
    # Real growth over the acked 1.6 still re-trips: 50 % at +0.5·B, 100 % (unlink) at +1·B.
    world.clock.advance(minutes=30)
    assert world.send("2.1").trip_level == 50 and world.billing.unlinks == 1
    world.clock.advance(minutes=30)
    assert world.send("2.6").trip_level == 100 and world.billing.unlinks == 2


def test_merge_ack_keeps_the_maximum_within_one_interval() -> None:
    old = st.Ack(mode=st.MODE_REARM, acked_through_interval=NOV, tripped_level=100,
                 cost_at_ack={NOV: Decimal("1.05"), OCT: Decimal("0.3")})
    new = st.Ack(mode=st.MODE_RAISE_BUDGET, acked_through_interval="2026-11-01T07:00:00.000Z",
                 tripped_level=50, cost_at_ack={"2026-11-01T07:00:00.000Z": Decimal("0.9")},
                 budget_amount=Decimal("3"), raised_at="2026-11-20T10:00:00Z")
    merged = merge_ack(old, new)
    assert merged.tripped_level == 100
    assert merged.cost_at_ack == {"2026-11-01T07:00:00.000Z": Decimal("1.05"),
                                  OCT: Decimal("0.3")}
    assert (merged.mode, merged.budget_amount) == (st.MODE_RAISE_BUDGET, Decimal("3"))


def test_merge_ack_replaces_the_ack_of_another_interval() -> None:
    old = st.Ack(acked_through_interval=OCT, tripped_level=100,
                 cost_at_ack={OCT: Decimal("1.05")})
    new = st.Ack(acked_through_interval=NOV, tripped_level=50, cost_at_ack={NOV: Decimal("0.6")})
    assert merge_ack(old, new) is new and new.tripped_level == 50
    assert merge_ack(None, new) is new


# ---------------------------------------------------------------------------------------------
# Only a refusal redelivery cannot change is acked
# ---------------------------------------------------------------------------------------------


def test_actas_on_zcd_run_not_effective_yet_is_retried() -> None:
    """The review's `scen_perm.py`: right after `zcd init` the actAs binding on `zcd-run@` has
    not propagated. Every service answers 403; that is transient (500), not three ALERTs + 200."""
    w = World.standard(hard_stop="off")
    w.run.act_as = {KS_SA}
    out = w.send("0.6")
    assert (out.status, out.result, out.refused) == (500, "partial", [])
    assert sorted(e.split(":")[0] for e in out.errors) == \
        sorted(f"close-service {name}" for name in ALL_OPEN)
    assert w.open_services() == ALL_OPEN and out.trip_level == 50
    assert not w.logger.find("close-service", "refused")
    final = w.logger.find("message")[-1]
    assert (final["result"], final["severity"]) == ("partial", "ERROR")
    assert {e["http_status"] for e in w.logger.find("close-service", "error")} == {403}
    w.run.act_as = {RUN_SA, KS_SA}  # propagated: the redelivery closes everything
    out = w.send("0.6")
    assert (out.status, out.result) == (200, "ok") and not w.open_services()


def test_preview_running_as_zcd_run_preview_is_closed(world: World, cli: Cli) -> None:
    """Previews run as `zcd-run-preview@`; the kill switch has actAs on it and closes them."""
    preview = cli.deploy("blog-preview", service_account=PREVIEW_SA)
    out = world.send("0.6")
    assert (out.status, out.result, out.refused, out.errors) == (200, "ok", [], [])
    assert preview not in world.open_services()


def test_actas_on_zcd_run_preview_not_effective_yet_is_retried(world: World,
                                                               cli: Cli) -> None:
    """Right after `zcd init` the actAs binding on `zcd-run-preview@` may not have propagated: a
    403 on a preview is transient (500, redelivery), not a refusal for good; the redelivery after
    propagation closes it."""
    preview = cli.deploy("blog-preview", service_account=PREVIEW_SA)
    world.run.act_as = {RUN_SA, KS_SA}
    out = world.send("0.6")
    assert (out.status, out.result, out.refused) == (500, "partial", [])
    assert [e.split(":")[0] for e in out.errors] == [f"close-service {preview}"]
    assert not world.logger.find("close-service", "refused")
    world.run.act_as = {RUN_SA, PREVIEW_SA, KS_SA}
    out = world.send("0.6")
    assert (out.status, out.result) == (200, "ok") and preview not in world.open_services()


def test_service_running_as_the_kill_switch_sa_is_transient_too(world: World,
                                                                cli: Cli) -> None:
    own_sa_service = cli.deploy("ks-helper", service_account=KS_SA)

    def denied(name: str) -> None:
        if name == own_sa_service:
            raise PortError("403 PERMISSION_DENIED: iam.serviceaccounts.actAs", status=403)

    world.run.on_patch = denied
    out = world.send("0.6")
    assert (out.status, out.result, out.refused) == (500, "partial", [])
    assert [e.split(":")[0] for e in out.errors] == [f"close-service {own_sa_service}"]


def test_actas_on_an_apps_own_account_not_effective_yet_is_retried(world: World,
                                                                   cli: Cli) -> None:
    """An api-neon app runs as its own `zcd-run-<hash>@`; `zcd neon link` gives the kill switch
    actAs on it. A 403 right after that is propagation (500, redelivery), and the redelivery
    closes the service."""
    own = f"{app_account_id('todo')}@{PROJECT}.iam.gserviceaccount.com"
    service = cli.deploy("todo", service_account=own)
    world.run.services[service].labels["zcd-project"] = "todo"
    world.run.act_as = {RUN_SA, PREVIEW_SA, KS_SA}
    out = world.send("0.6")
    assert (out.status, out.result, out.refused) == (500, "partial", [])
    assert [e.split(":")[0] for e in out.errors] == [f"close-service {service}"]
    world.run.act_as = {RUN_SA, PREVIEW_SA, KS_SA, own}
    out = world.send("0.6")
    assert (out.status, out.result) == (200, "ok") and service not in world.open_services()


def test_another_apps_own_account_is_not_this_services(world: World, cli: Cli) -> None:
    """The hash names one app: a service of `blog` running as the account of `todo` was not
    made by zcd, so a 403 on it is a refusal for good."""
    other = f"{app_account_id('todo')}@{PROJECT}.iam.gserviceaccount.com"
    service = cli.deploy("blog-hand", service_account=other)
    world.run.services[service].labels["zcd-project"] = "blog"
    out = world.send("0.6")
    assert (out.status, out.result, out.errors) == (200, "refused", [])


def test_app_account_ids_match_the_shared_vectors() -> None:
    """The same vectors pin the Rust function, so both sides name the same account."""
    path = Path(__file__).parent / "fixtures" / "app_accounts.json"
    vectors = json.loads(path.read_text(encoding="utf-8"))["vectors"]
    assert vectors
    for vector in vectors:
        assert app_account_id(vector["app"]) == vector["account_id"]
        assert len(vector["account_id"]) <= 30


@pytest.mark.parametrize("account", [
    None,  # Cloud Run named none: the default compute SA, never zcd's
    "zcd-run@zcd-other-9b1d2e.iam.gserviceaccount.com",  # zcd's name, another project
    "zcd-run-preview@zcd-other-9b1d2e.iam.gserviceaccount.com",
    "zcd-run-preview2@zcd-home-4f2a1c.iam.gserviceaccount.com",  # a look-alike, not zcd's
    "zcd-run-602fae580f5863abfb31bf@zcd-other-9b1d2e.iam.gserviceaccount.com",  # elsewhere
    "zcd-run-602fae580f@zcd-home-4f2a1c.iam.gserviceaccount.com",  # 10 hex: not an app account
])
def test_400_or_403_on_a_service_that_is_not_zcds_is_refused(world: World, cli: Cli,
                                                             account: str | None) -> None:
    foreign = cli.deploy("hand-made", service_account=account)
    out = world.send("0.6")
    assert (out.status, out.result, out.errors) == (200, "refused", [])
    assert [r.split(":")[0] for r in out.refused] == [f"close-service {foreign}"]
    assert world.open_services() == {foreign}


def test_zcd_service_account_match_ignores_case(world: World, cli: Cli) -> None:
    upper = cli.deploy("upper", service_account=RUN_SA.upper())
    world.run.act_as = {RUN_SA, KS_SA}  # the fake compares exactly: the patch is denied
    out = world.send("0.6")
    assert (out.status, out.refused) == (500, [])
    assert [e.split(":")[0] for e in out.errors] == [f"close-service {upper}"]


def test_service_gone_between_listing_and_patch_is_a_refusal(world: World) -> None:
    def deleted(name: str) -> None:
        if name == EXPOSED:
            raise PortError(f"404 {name} not found", status=404)

    world.run.on_patch = deleted
    out = world.send("0.6")
    assert (out.status, out.result, out.errors) == (200, "refused", [])
    assert out.refused == [f"close-service {EXPOSED}: 404 {EXPOSED} not found"]
    alert = world.logger.find("close-service", "refused")
    assert alert[0]["hint"] == "the resource is gone, not retried"


# ---------------------------------------------------------------------------------------------
# The unlink has its own, later deadline
# ---------------------------------------------------------------------------------------------


def slow_vm_stop(w: World, seconds: float) -> None:
    """The VM stop (the last enforcement job) "takes" `seconds`."""
    real_stop = w.compute.stop_instance

    def slow(name: str) -> None:
        w.clock.burn(seconds)
        real_stop(name)

    w.compute.stop_instance = slow  # type: ignore[method-assign]


def test_unlink_deadlines() -> None:
    assert (DEADLINE_S, UNLINK_DEADLINE_S) == (480.0, 540.0)


def test_unlink_still_runs_after_the_soft_deadline() -> None:
    """Enforcement ends 500 s into the message: past the 480 s deadline, before 540 s."""
    w = World.standard()
    w.reconciler(max_workers=1)  # jobs in order: the VM stop is the last one
    slow_vm_stop(w, 500)
    out = w.send("1.05")
    assert (out.status, out.result, out.errors) == (200, "ok", [])
    assert w.billing.unlinks == 1 and w.state().intent.status == st.STATUS_DONE
    assert not w.open_services() and not w.running_vms()


def test_unlink_waits_for_the_redelivery_after_the_unlink_deadline() -> None:
    w = World.standard()
    w.reconciler(max_workers=1)
    slow_vm_stop(w, 545)
    out = w.send("1.05")
    assert (out.status, out.result) == (503, "retry") and w.billing.unlinks == 0
    assert out.errors[-1] == "deadline of 540 s exceeded before unlink"
    assert w.state().intent.status == st.STATUS_ACTING
    assert w.send("1.05").status == 200 and w.billing.unlinks == 1


# ---------------------------------------------------------------------------------------------
# A refused listing is retried for 30 minutes in a row, then acked as `refused`
# ---------------------------------------------------------------------------------------------


def tripped_with_list_sites_refused(world: World, status: int = 403) -> None:
    world.send("0.55")  # trip 50: everything closed
    world.hosting.list_error = PortError(f"{status} hosting refused", status=status)
    Cli(world).open_manually(EXPOSED)  # still closed again: the other listings work


@pytest.mark.parametrize("status", [400, 403, 404])
def test_refused_listing_is_retried_for_30_minutes_then_acked(world: World, status: int) -> None:
    tripped_with_list_sites_refused(world, status)
    text = f"list sites: {status} hosting refused"
    out = world.send("0.55")
    assert (out.status, out.result, out.errors, out.refused) == (500, "partial", [text], [])
    assert not world.open_services()
    alert = world.logger.find("inventory", "refused")[-1]
    assert (alert["severity"], alert["retried"], alert["refused_since"]) == \
        ("ALERT", True, st.format_ts(world.clock.now()))
    world.clock.advance(minutes=29)
    assert world.send("0.55").status == 500
    world.clock.advance(minutes=2)
    out = world.send("0.55")
    assert (out.status, out.result, out.errors, out.refused) == (200, "refused", [], [text])
    assert world.logger.find("inventory", "refused")[-1]["retried"] is False
    assert world.logger.find("message")[-1]["severity"] == "ALERT"
    world.hosting.list_error = None
    assert (world.send("0.55").result, world.open_sites()) == ("ok", set())


def test_listing_refusal_clock_restarts_after_a_success_or_another_reason(world: World) -> None:
    tripped_with_list_sites_refused(world)
    assert world.send("0.55").status == 500
    world.clock.advance(minutes=10)
    world.hosting.list_error = None
    assert world.send("0.55").status == 200  # the streak is broken
    world.clock.advance(minutes=25)
    world.hosting.list_error = PortError("403 hosting refused", status=403)
    assert world.send("0.55").status == 500  # 35 min after the first one, but a new streak
    world.clock.advance(minutes=31)
    world.hosting.list_error = PortError("400 bad request", status=400)
    out = world.send("0.55")
    assert (out.status, out.errors) == (500, ["list sites: 400 bad request"])  # another reason


def test_listing_refusal_clock_restarts_with_a_new_trip(world: World, cli: Cli) -> None:
    tripped_with_list_sites_refused(world)
    assert world.send("0.55").status == 500
    world.clock.advance(minutes=10)
    cli.revive()
    world.clock.advance(minutes=30)
    out = world.send("1.06")  # trips again (absolute 100 %), 40 min after the first refusal
    assert (out.trip_level, out.status, out.refused) == (100, 500, [])


def test_transient_listing_errors_are_never_acked(world: World) -> None:
    world.send("0.55")
    world.compute.list_running_instances = lambda: (_ for _ in ()).throw(  # type: ignore
        PortError("503 compute", status=503))
    for _ in range(5):
        world.clock.advance(minutes=10)
        out = world.send("0.55")
        assert (out.status, out.refused) == (500, [])
    assert not world.logger.find("inventory", "refused")


def test_refused_site_release_read_follows_the_same_rule(world: World) -> None:
    world.send("0.55")
    world.hosting.sites["other"] = SiteRec(Release("DEPLOY", "sites/other/versions/v1"))
    world.hosting.release_errors["other"] = PortError("403 hosting", status=403)
    assert world.send("0.55").status == 500
    world.clock.advance(minutes=31)
    out = world.send("0.55")
    assert (out.status, out.refused) == (200, ["release of site other: 403 hosting"])
    assert world.open_sites() == {"other"}  # unreadable, so not closable: the ALERT says so


# ---------------------------------------------------------------------------------------------
# The test-side revive writes the cost floor, like the Rust revive
# ---------------------------------------------------------------------------------------------


def rec(cost: str, *, budget: str | None = "1", level: int = 100, test: bool = False,
        interval: str = NOV) -> dict[str, object]:
    return {"key": f"{interval}|{cost}|{test}", "interval": interval, "cost": cost,
            "budget": budget, "level": level, "test": test}


def tripped(level: int = 100, *, ack: st.Ack | None = None,
            trip_interval: str = NOV) -> st.KillSwitchState:
    s = st.fresh_state(PROJECT)
    s.trip_level, s.trip_interval, s.last_interval_seen, s.ack = level, trip_interval, NOV, ack
    return s


def test_revive_after_a_lost_trigger_record_acks_the_floor() -> None:
    """The golden `revived_floor` scenario continued: the same 1.05 again closes nothing."""
    w = history_lost_world()
    w.clock.current = ts("2026-11-21T09:00:00Z")
    Cli(w).revive()
    assert w.state().ack.cost_at_ack == {NOV: Decimal("1")}
    w.clock.advance(minutes=30)
    out = w.send("1.05")
    assert (out.level, out.trip_level, w.billing.unlinks) == (0, 0, 1)
    assert w.send("1.5").trip_level == 50  # growth of 0.5·B over the floor still trips


@pytest.mark.parametrize(("history", "expected"), [
    ([], "1"),  # no record at all: 1.00·B
    ([rec("0.4", level=0)], "1"),  # a lower record only
    ([rec("1.05")], "1.05"),  # the trigger record is there: plain history, no floor
    ([rec("1.05", budget="2", level=50)], "1.05"),  # below its own threshold: max(history, 1)
    ([rec("1.2", budget=None)], "1.2"),  # no usable budget, reaches 1·B: history
    ([rec("5", test=True, level=100)], "0"),  # a test at the trip level: no floor
    ([rec("0.6", test=True, level=50)], "1"),  # a 50 % test does not free a real 100 %
])
def test_floor_needs_a_missing_trigger_record(history: list[dict[str, object]],
                                              expected: str) -> None:
    assert ack_costs(tripped(), history, [], Decimal("1")) == {NOV: Decimal(expected)}


def test_floor_budget_comes_from_budgets_api_then_record_then_raise_then_one() -> None:
    no_budget = [rec("0.1", budget=None, level=0)]
    assert ack_costs(tripped(50), no_budget, [], Decimal("4"))[NOV] == Decimal("2")
    newest = [rec("0.1", budget="6", level=0), rec("0.2", budget="8", level=0)]
    assert ack_costs(tripped(50), newest, [], None)[NOV] == Decimal("4")
    raise_ack = st.Ack(mode=st.MODE_RAISE_BUDGET, acked_through_interval=OCT,
                       tripped_level=50, cost_at_ack={}, budget_amount=Decimal("10"),
                       raised_at="2026-10-20T10:00:00Z")
    assert ack_costs(tripped(50, ack=raise_ack), no_budget, [], None)[NOV] == Decimal("5")
    assert ack_costs(tripped(50), no_budget, [], None)[NOV] == Decimal("0.5")


def test_floor_follows_the_ack_in_effect_before_the_trip() -> None:
    def ack(mode: str, tripped_level: int) -> st.Ack:
        raised = (Decimal("3"), "2026-11-20T10:00:00Z") if mode == st.MODE_RAISE_BUDGET \
            else (None, None)
        return st.Ack(mode=mode, acked_through_interval=NOV, tripped_level=tripped_level,
                      cost_at_ack={NOV: Decimal("0.4")}, budget_amount=raised[0],
                      raised_at=raised[1])

    def floor(level: int, prior: st.Ack) -> Decimal:
        return ack_costs(tripped(level, ack=prior), [], [], Decimal("1"))[NOV]

    assert floor(100, ack(st.MODE_REARM, 100)) == Decimal("1.4")  # relative: c0 + 1·B
    assert floor(50, ack(st.MODE_REARM, 50)) == Decimal("0.9")  # relative: c0 + 0.5·B
    assert floor(100, ack(st.MODE_REARM, 50)) == Decimal("1")  # 50 → 100 stays absolute
    assert floor(50, ack(st.MODE_RAISE_BUDGET, 50)) == Decimal("0.5")  # max(0.5·B, c0)
    assert trip_threshold(50, Decimal("0.6"), ack(st.MODE_RAISE_BUDGET, 50), NOV) == \
        Decimal("0.4")


def test_no_floor_without_a_trip_in_the_current_interval() -> None:
    assert ack_costs(tripped(100, trip_interval=OCT), [], [], Decimal("1")) == \
        {NOV: Decimal("0")}
    assert ack_costs(tripped(0), [], [], Decimal("1")) == {NOV: Decimal("0")}
    previous = [rec("0.3", interval=OCT)]
    assert ack_costs(tripped(0), [], previous, Decimal("1")) == \
        {NOV: Decimal("0"), OCT: Decimal("0.3")}


# ---------------------------------------------------------------------------------------------
# Raise → raise in one interval (same rule as the Rust revive)
# ---------------------------------------------------------------------------------------------


def test_second_raise_in_an_interval_keeps_the_larger_amount_and_refuses_a_lower_one(
        world: World, cli: Cli) -> None:
    world.send("0.55")
    world.clock.advance(hours=1)
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="5")
    world.clock.advance(hours=2)
    assert world.send("2.6").trip_level == 50  # 0.5·5 with growth
    before, budget = world.state(), world.budget
    with pytest.raises(ReviveRefused):
        cli.revive(mode=st.MODE_RAISE_BUDGET, amount="4")
    assert world.state() == before and world.budget == budget  # nothing written
    world.clock.advance(minutes=5)
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="6")
    ack = world.state().ack
    assert (ack.budget_amount, ack.raised_at, ack.tripped_level) == \
        (Decimal("6"), st.format_ts(world.clock.now()), 50)
    assert ack.cost_at_ack == {NOV: Decimal("2.6")}


def test_rearm_after_raise_in_an_interval_clears_the_amount_and_merges_the_rest() -> None:
    old = st.Ack(mode=st.MODE_RAISE_BUDGET, acked_through_interval=NOV, tripped_level=100,
                 cost_at_ack={NOV: Decimal("1.2")}, budget_amount=Decimal("5"),
                 raised_at="2026-11-20T10:00:00Z")
    merged = merge_ack(old, st.Ack(acked_through_interval=NOV, tripped_level=50,
                                   cost_at_ack={NOV: Decimal("0.9")}))
    assert (merged.mode, merged.budget_amount, merged.raised_at) == (st.MODE_REARM, None, None)
    # The level is the new ack's (the trip level now), the spend still the maximum.
    assert (merged.tripped_level, merged.cost_at_ack) == (50, {NOV: Decimal("1.2")})
