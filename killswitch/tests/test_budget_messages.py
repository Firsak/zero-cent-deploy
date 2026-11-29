"""Real budget notifications captured from a real budget (scrubbed), replayed through the reconciler."""

from __future__ import annotations

import base64
import json
from decimal import Decimal
from pathlib import Path

import pytest

from zcd_killswitch import state as st
from zcd_killswitch.reconcile import base_level, parse_push

from .fakes import BILLING, World

FIXTURES = Path(__file__).parent / "fixtures" / "budget_messages"


def real_sequence() -> list[bytes]:
    """`sequence_2026-11-08_10.jsonl` rows as Pub/Sub push envelopes, in arrival order."""
    bodies = []
    for line in (FIXTURES / "sequence_2026-11-08_10.jsonl").read_text().splitlines():
        row = json.loads(line)
        bodies.append(json.dumps({
            "message": {
                "attributes": {"billingAccountId": "000000-000000-000000", "schemaVersion": "1.0"},
                "data": base64.b64encode(json.dumps(row["data"]).encode()).decode(),
                "messageId": row["messageId"],
                "publishTime": row["publishTime"],
            },
            "subscription": "projects/zcd-ks-test-000000/subscriptions/zcd-ks-budget-push",
        }).encode())
    return bodies


@pytest.mark.parametrize(("fixture", "level", "rule"), [
    ("push_cost0.json", 0, "base"),
    ("push_cost0_budget0_nanos_bug.json", 0, "invalid-budget"),
    ("push_over100_first.json", 100, "base"),
    ("push_over100_repeat.json", 100, "base"),
    ("push_manual_zcd_test.json", 0, "base"),
])
def test_real_envelopes_levels(fixture: str, level: int, rule: str) -> None:
    m = parse_push((FIXTURES / fixture).read_bytes())
    assert (base_level(m).level, base_level(m).rule) == (level, rule)
    assert m.interval_raw == "2026-11-01T07:00:00Z"


def test_manual_test_message_is_flagged_and_processed() -> None:
    w = World.standard()
    out = w.deliver((FIXTURES / "push_manual_zcd_test.json").read_bytes())
    assert out.status == 200 and out.level == 0
    entry = w.history()[0]
    assert entry["test"] is True and entry["cost"] == "0"


def test_replay_whole_real_sequence_trips_once_at_first_0_02() -> None:
    w = World.standard(hard_stop="on", now="2026-11-08T12:40:50Z")
    bodies = real_sequence()
    levels = []
    for i, body in enumerate(bodies):
        row = json.loads(base64.b64decode(json.loads(body)["message"]["data"]))
        w.clock.current = st.parse_ts(json.loads(body)["message"]["publishTime"])
        before = len(w.store.state_writes())
        out = w.deliver(body)
        assert out.status == 200, (i, out)
        levels.append(w.state().trip_level)
        if i == 0:
            assert out.rule == "invalid-budget"  # budgetAmount 0 (nanos=1 bug): never trips
        if row["costAmount"] < 0.02:
            assert w.state().trip_level == 0, i
        if i > 21:
            assert len(w.store.state_writes()) == before, f"message {i} wrote state again"

    first_trip = levels.index(100)
    assert first_trip == 21  # first message with costAmount 0.02 (2026-11-08T21:40:21Z)
    assert levels[first_trip:] == [100] * (len(levels) - first_trip)
    assert w.billing.unlinks == 1
    s = w.state()
    assert s.intent is not None and s.intent.billing_account == BILLING
    assert s.intent.status == st.STATUS_DONE
    assert len([e for e in w.logger.events if e["action"] == "trip"]) == 1
    # History: one record per distinct spend value: 0, 0.02, 0.03.
    assert [e["cost"] for e in w.history()] == ["0", "0.02", "0.03"]
    assert not w.open_services() and not w.open_sites() and not w.running_vms()


def test_replay_is_idempotent_when_redelivered_in_reverse() -> None:
    w = World.standard(hard_stop="off")
    bodies = real_sequence()
    for body in bodies:
        w.deliver(body)
    snapshot = w.store.objects[st.STATE_OBJECT].data
    history = w.store.objects["history/2026-11.jsonl"].data
    ops = len(w.ks_ops())
    for body in reversed(bodies):
        assert w.deliver(body).status == 200
    assert w.store.objects[st.STATE_OBJECT].data == snapshot
    assert w.store.objects["history/2026-11.jsonl"].data == history
    assert len(w.ks_ops()) == ops  # nothing left to close, no label rewrites
    assert w.billing.unlinks == 0 and w.state().trip_level == 100
    assert Decimal(w.history()[-1]["cost"]) == Decimal("0.03")
