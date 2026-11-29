"""`level(msg)` with ack, and push envelope parsing."""

from __future__ import annotations

import base64
import json
from decimal import Decimal

import pytest

from zcd_killswitch import state as st
from zcd_killswitch.reconcile import MalformedMessage, base_level, level, parse_push

from .fakes import NOV, OCT, envelope, push


def msg(cost: str, budget: str = "1", interval: str = NOV, threshold: object = True,
        publish_time: str = "2026-11-20T10:00:00.000Z"):
    return parse_push(push(cost, budget=budget, interval=interval, threshold=threshold,
                           publish_time=publish_time))


def rearm(tripped: int, costs: dict[str, str], through: str = NOV) -> st.Ack:
    return st.Ack(mode=st.MODE_REARM, acked_through_interval=through, tripped_level=tripped,
                  cost_at_ack={k: Decimal(v) for k, v in costs.items()})


@pytest.mark.parametrize(("cost", "threshold", "expected"), [
    ("0", True, 0), ("0.49", True, 0), ("0.5", True, 50), ("0.99", True, 50), ("1", True, 100),
    ("3.2", True, 100),
    # alertThresholdExceeded alone is enough (it is absent until crossed).
    ("0.1", "0.5", 50), ("0.1", "1", 100), ("0.6", None, 50),
])
def test_base_level_0_50_100(cost: str, threshold: object, expected: int) -> None:
    assert base_level(msg(cost, threshold=threshold)).level == expected


@pytest.mark.parametrize("budget", ["0", "-1"])
def test_invalid_budget_never_trips(budget: str) -> None:
    m = msg("5", budget=budget, threshold="1")
    assert base_level(m).rule == "invalid-budget"
    assert level(m, None).level == 0
    assert level(m, rearm(100, {NOV: "0"})).level == 0


def test_rearm_after_50_relative_50_absolute_100() -> None:
    ack = rearm(50, {NOV: "0.55"})
    assert level(msg("0.80"), ack).level == 0  # threshold 0.5 still in the message: ignored
    assert level(msg("1.05"), ack).level == 100  # absolute 1.0·B is not relative
    assert level(msg("1.00"), ack).rule == "rearm-absolute-100"
    ack_low = rearm(50, {NOV: "0.10"})
    assert level(msg("0.60", threshold=None), ack_low).level == 50  # 0.10 + 0.5


def test_rearm_after_100_both_relative() -> None:
    ack = rearm(100, {NOV: "1.05"})
    assert level(msg("1.50"), ack).level == 0
    assert level(msg("1.55"), ack).level == 50
    assert level(msg("2.05"), ack).level == 100


def test_rearm_new_interval_uses_base_level() -> None:
    ack = rearm(100, {NOV: "1.05"})
    assert level(msg("0.5", interval="2026-12-01T08:00:00Z"), ack).rule == "base"


def test_rearm_interval_older_than_earliest_key_is_log_only() -> None:
    ack = rearm(100, {NOV: "1.05"})
    out = level(msg("5", interval="2026-09-01T07:00:00Z"), ack)
    assert (out.level, out.rule) == (0, "acked-old-interval")


def test_rearm_previous_interval_uses_its_own_cost() -> None:
    ack = rearm(100, {OCT: "1.0", NOV: "0.05"})
    assert level(msg("1.0", interval=OCT), ack).level == 0
    assert level(msg("1.6", interval=OCT), ack).level == 50


def test_rearm_acked_interval_without_cost_fails_closed() -> None:
    ack = rearm(50, {OCT: "0.1"}, through=NOV)  # hand-edited ack without the current interval
    assert level(msg("0.6"), ack).rule == "acked-interval-without-cost"
    assert level(msg("0.6"), ack).level == 50
    assert level(msg("0.6"), rearm(0, {NOV: "0.6"})).level == 50  # nothing had fired


def test_raise_budget_grace_hour_uses_larger_budget() -> None:
    ack = st.Ack(mode=st.MODE_RAISE_BUDGET, acked_through_interval=NOV, tripped_level=50,
                 cost_at_ack={NOV: Decimal("0.55")}, budget_amount=Decimal("3"),
                 raised_at="2026-11-20T12:00:00Z")
    late = "2026-11-20T12:30:00.000Z"
    assert level(msg("0.6", budget="1", publish_time=late), ack).level == 0
    assert level(msg("1.5", budget="1", publish_time=late), ack).level == 50
    after = "2026-11-20T13:00:01.000Z"
    # After the grace hour the message's own budgetAmount applies (a reset takes effect).
    assert level(msg("0.6", budget="1", publish_time=after), ack).level == 50
    assert level(msg("2.9", budget="3", publish_time=after), ack).level == 50
    assert level(msg("3", budget="3", publish_time=after), ack).level == 100


# ---------------------------------------------------------------------------------------------
# Envelope parsing
# ---------------------------------------------------------------------------------------------


def _b64(obj: object) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


GOOD = {"costAmount": 0.1, "budgetAmount": 1, "costIntervalStart": NOV}


@pytest.mark.parametrize("body", [
    b"", b"not json", b"[]", b'{"message": 1}', b'{"message": {}}',
    json.dumps({"message": {"messageId": "1", "publishTime": "x", "data": _b64(GOOD)}}).encode(),
    json.dumps({"message": {"messageId": "1", "publishTime": "2026-11-20T10:00:00Z",
                            "data": "%%%"}}).encode(),
    json.dumps({"message": {"messageId": "1", "publishTime": "2026-11-20T10:00:00Z",
                            "data": _b64([1])}}).encode(),
    json.dumps({"message": {"messageId": "1", "publishTime": "2026-11-20T10:00:00Z",
                            "attributes": [], "data": _b64(GOOD)}}).encode(),
    envelope({**GOOD, "costAmount": "0.1"}),
    envelope({k: v for k, v in GOOD.items() if k != "budgetAmount"}),
    envelope({**GOOD, "costIntervalStart": "november"}),
    envelope(b'{"costAmount": NaN, "budgetAmount": 1, '
             b'"costIntervalStart": "2026-11-01T07:00:00Z"}'),
    envelope({**GOOD, "costAmount": True}),
])
def test_malformed_envelopes_are_rejected(body: bytes) -> None:
    with pytest.raises(MalformedMessage):
        parse_push(body)


def test_snake_case_envelope_fields_and_test_attribute() -> None:
    body = json.dumps({"message": {"message_id": "7", "publish_time": "2026-11-08T12:29:12.330Z",
                                   "attributes": {"zcd_test": "1"}, "data": _b64(GOOD)}}).encode()
    m = parse_push(body)
    assert (m.message_id, m.is_test, m.cost, m.threshold) == ("7", True, Decimal("0.1"), None)
