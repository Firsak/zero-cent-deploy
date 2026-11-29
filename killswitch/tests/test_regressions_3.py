"""Regression tests for the verification of the second review's fixes.

1. An outage of the whole Cloud Billing API (the unlink and `getBillingInfo` fail together)
longer than `UNLINK_RETRY_WINDOW` read as "unlinked, then re-linked by a human" once the API came
back, and the unlink was never retried.
2. 100 % → `revive --raise-budget` → 50 % → `revive` (rearm) inherited `tripped_level=100` from
the raised ack, so the hard 100 % stayed relative to the acked spend instead of 1.0·B.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from zcd_killswitch import state as st
from zcd_killswitch.ports import PortError

from .fakes import (
    BILLING,
    EXPOSED,
    NOV,
    Cli,
    World,
    gcs_down_while_unlinked,
    merge_ack,
    push,
    unlink_with_done_lost,
)

BILLING_DOWN = PortError("503 billing api", status=503)


# ---------------------------------------------------------------------------------------------
# The retry window counts from the last attempt that could not read billing
# ---------------------------------------------------------------------------------------------


def _billing_api_down_from_the_unlink(world: World) -> None:
    """The unlink answers 503 and the whole Billing API is down from that moment on."""

    def outage_starts() -> None:
        world.billing.info_error = BILLING_DOWN

    world.billing.on_unlink = outage_starts
    world.billing.unlink_error = BILLING_DOWN


def _billing_api_back(world: World) -> None:
    world.billing.info_error = None
    world.billing.unlink_error = None
    world.billing.on_unlink = None


@pytest.mark.parametrize("outage", [40, 180])
def test_billing_api_outage_longer_than_the_window_still_unlinks(world: World,
                                                                 outage: int) -> None:
    """The verifier's reproduction: before the fix the first attempt after a 40 min outage wrote
    the `billing-relinked-after-hard-stop` ALERT and billing stayed linked for the interval."""
    _billing_api_down_from_the_unlink(world)
    out = world.send("1.2")
    assert (out.status, out.result) == (500, "partial") and world.billing.unlinks == 0
    intent = world.state().intent
    assert (intent.status, intent.unlink_requested_at) == \
        (st.STATUS_UNLINKING, st.format_ts(world.clock.now()))
    for _ in range(outage // 10):
        world.clock.advance(minutes=10)
        out = world.send("1.2")
        assert out.status == 500 and any("getBillingInfo" in e for e in out.errors)
        # Each attempt that cannot read billing restarts the window.
        assert world.state().intent.unlink_requested_at == st.format_ts(world.clock.now())
    _billing_api_back(world)
    world.clock.advance(minutes=1)
    out = world.send("1.2")
    assert (out.status, out.result) == (200, "ok")
    assert world.billing.unlinks == 1 and world.billing.account is None
    assert world.state().intent.status == st.STATUS_DONE
    assert not world.logger.find("billing-relinked-after-hard-stop")
    world.clock.advance(hours=3)
    assert world.send("1.9").status == 200 and world.billing.unlinks == 1


def test_unreadable_billing_after_a_failed_unlink_restarts_the_window(world: World) -> None:
    """`_after_failed_unlink`: the PUT took two minutes and failed, then getBillingInfo failed
    too; the request time moves to the end of that attempt."""
    _billing_api_down_from_the_unlink(world)
    started = st.format_ts(world.clock.now())

    def slow_unlink_then_outage() -> None:
        world.clock.advance(minutes=2)
        world.billing.info_error = BILLING_DOWN

    world.billing.on_unlink = slow_unlink_then_outage
    out = world.send("1.2")
    assert out.status == 500
    unconfirmed = world.logger.find("unlink-billing", "unconfirmed")
    assert unconfirmed and "getBillingInfo after the failed unlink" in unconfirmed[0]["error"]
    intent = world.state().intent
    assert intent.status == st.STATUS_UNLINKING
    assert intent.unlink_requested_at == st.format_ts(world.clock.now()) != started


def test_a_known_failed_unlink_stays_a_plain_retry_through_an_outage(world: World) -> None:
    """The call failed and getBillingInfo right after it said billing on: no timestamp. A later
    outage must not put one back (the next attempt is a plain retry however late it comes)."""
    world.billing.unlink_error = BILLING_DOWN
    assert world.send("1.2").status == 500
    assert world.state().intent.unlink_requested_at is None
    world.billing.info_error = BILLING_DOWN
    for _ in range(4):
        world.clock.advance(minutes=10)
        assert world.send("1.2").status == 500
        assert world.state().intent.unlink_requested_at is None
    _billing_api_back(world)
    world.clock.advance(minutes=10)
    assert world.send("1.2").status == 200
    assert world.billing.unlinks == 1 and world.billing.account is None
    assert not world.logger.find("billing-relinked-after-hard-stop")


def test_unreadable_billing_before_any_unlink_writes_no_request(world: World) -> None:
    """The first attempt cannot read billing: the intent is not `unlinking` yet, nothing to
    refresh, the next attempt unlinks."""
    world.billing.info_error = BILLING_DOWN
    assert world.send("1.2").status == 500
    intent = world.state().intent
    assert intent.status != st.STATUS_UNLINKING and intent.unlink_requested_at is None
    world.billing.info_error = None
    world.clock.advance(minutes=10)
    assert world.send("1.2").status == 200 and world.billing.unlinks == 1


def test_relink_after_lost_done_and_a_billing_api_outage_still_alerts(world: World,
                                                                      cli: Cli) -> None:
    """The case the window exists for still holds: the unlink went through, `done` was lost, the
    Billing API is down for a while, then a human re-links billing. Without billing GCS refuses
    every write, so the refresh cannot land and the window counts from the real unlink: ALERT,
    no second unlink."""
    unlink_with_done_lost(world)
    requested = world.state().intent.unlink_requested_at
    gcs_down_while_unlinked(world)
    world.billing.info_error = BILLING_DOWN
    for _ in range(4):
        world.clock.advance(minutes=10)
        assert world.send("1.05").status >= 500
    assert world.state().intent.unlink_requested_at == requested
    assert world.logger.find("intent-unlink-unconfirmed", "error")
    world.billing.info_error = None
    world.billing.link(BILLING)  # a human, 40 min after the unlink
    cli.open_manually(EXPOSED)
    out = world.send("1.05")
    assert out.status == 200 and world.billing.unlinks == 1
    assert world.billing.account == BILLING
    alert = world.logger.find("billing-relinked-after-hard-stop", "alert")
    assert alert and alert[0]["unlink_requested_at"] == requested
    assert not world.open_services()  # the reversible stops continue


# ---------------------------------------------------------------------------------------------
# A rearm after a raise of the same interval takes the trip level now
# ---------------------------------------------------------------------------------------------


def test_rearm_after_raise_keeps_the_hard_threshold_absolute(world: World, cli: Cli) -> None:
    """100 % → revive --raise-budget 5 → 50 % at 2.6 → revive (rearm): with B=5 the hard 100 %
    is absolute again (unlink at 5.0 = 1.0·B); the 50 % stays relative
    to the acked 2.6. Before the fix the ack kept 100 from the raise and 5.0 closed nothing."""
    world.send("1.05")
    assert world.billing.unlinks == 1
    world.clock.advance(hours=1)
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="5")
    assert world.state().ack.tripped_level == 100
    world.clock.advance(hours=2)
    out = world.send("2.6")
    assert (out.level, out.rule, out.trip_level) == (50, "raise-budget", 50)
    assert world.billing.unlinks == 1
    world.clock.advance(hours=1)
    cli.revive()
    ack = world.state().ack
    assert (ack.mode, ack.tripped_level, ack.cost_at_ack) == \
        (st.MODE_REARM, 50, {NOV: Decimal("2.6")})
    assert (ack.budget_amount, ack.raised_at) == (None, None)
    assert world.budget == Decimal("5")
    world.clock.advance(minutes=30)
    out = world.send("2.6")
    assert (out.level, out.rule, out.trip_level) == (0, "rearm-relative", 0)
    world.clock.advance(minutes=30)
    out = world.send("4.9")
    assert (out.level, out.rule, out.trip_level) == (0, "rearm-relative", 0)
    world.clock.advance(minutes=30)
    out = world.send("5.0")
    assert (out.level, out.rule, out.trip_level) == (100, "rearm-absolute-100", 100)
    assert world.billing.unlinks == 2 and world.billing.account is None


def test_rearm_after_raise_relative_50_still_needs_growth(world: World, cli: Cli) -> None:
    """Same path, the 50 % of the rearmed ack is relative: 2.6 + 0.5·5 = 5.1 is above the hard
    5.0, so between 2.6 and 5.0 nothing closes."""
    world.send("1.05")
    world.clock.advance(hours=1)
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="5")
    world.clock.advance(hours=2)
    world.send("2.6")
    world.clock.advance(hours=1)
    cli.revive()
    world.clock.advance(minutes=30)
    out = world.send("3.5")
    assert (out.level, out.trip_level) == (0, 0) and world.open_services()


def test_rearm_after_raise_a_late_old_budget_message_unlinks_again(world: World,
                                                                  cli: Cli) -> None:
    """The accepted cost of fix 2 above: after raise → 50 % → rearm, a late copy of the 100 % message
    from before the raise still carries budget 1. Its spend reaches 1.0·B of that budget, so the
    absolute 100 % unlinks again without new spend. The kill switch cannot tell it from a fresh
    message after a budget reset (`zcd init`), which must unlink (stateful invariant 5). It errs
    toward the safe side; only availability suffers, `zcd revive` restores it."""
    world.send("1.05")
    late_copy = push("1.05", budget="1", publish_time=st.format_ts(world.clock.now()))
    world.clock.advance(hours=1)
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="5")
    world.clock.advance(minutes=20)
    world.send("2.6")
    world.clock.advance(minutes=20)
    cli.revive()
    world.clock.advance(minutes=10)
    out = world.deliver(late_copy)
    assert (out.level, out.rule, out.trip_level) == (100, "rearm-absolute-100", 100)
    assert world.billing.unlinks == 2


def test_merge_ack_rearm_after_raise_takes_the_new_level() -> None:
    old = st.Ack(mode=st.MODE_RAISE_BUDGET, acked_through_interval=NOV, tripped_level=100,
                 cost_at_ack={NOV: Decimal("1.05")}, budget_amount=Decimal("5"),
                 raised_at="2026-11-20T11:00:00Z")
    new = st.Ack(mode=st.MODE_REARM, acked_through_interval=NOV, tripped_level=50,
                 cost_at_ack={NOV: Decimal("2.6")})
    merged = merge_ack(old, new)
    assert (merged.mode, merged.tripped_level) == (st.MODE_REARM, 50)
    assert merged.cost_at_ack == {NOV: Decimal("2.6")}
    assert (merged.budget_amount, merged.raised_at) == (None, None)
    # The spend still keeps the maximum per interval.
    low = st.Ack(mode=st.MODE_REARM, acked_through_interval=NOV, tripped_level=50,
                 cost_at_ack={NOV: Decimal("0.9")})
    assert merge_ack(old, low).cost_at_ack == {NOV: Decimal("1.05")}


@pytest.mark.parametrize(("old_mode", "new_mode"), [
    (st.MODE_REARM, st.MODE_REARM),
    (st.MODE_REARM, st.MODE_RAISE_BUDGET),
    (st.MODE_RAISE_BUDGET, st.MODE_RAISE_BUDGET),
])
def test_merge_ack_other_mode_pairs_keep_the_higher_level(old_mode: str, new_mode: str) -> None:
    raise_fields = {"budget_amount": Decimal("5"), "raised_at": "2026-11-20T11:00:00Z"}
    old = st.Ack(mode=old_mode, acked_through_interval=NOV, tripped_level=100,
                 cost_at_ack={NOV: Decimal("1.05")},
                 **(raise_fields if old_mode == st.MODE_RAISE_BUDGET else {}))
    new = st.Ack(mode=new_mode, acked_through_interval=NOV, tripped_level=50,
                 cost_at_ack={NOV: Decimal("2.6")},
                 **(raise_fields if new_mode == st.MODE_RAISE_BUDGET else {}))
    assert merge_ack(old, new).tripped_level == 100
