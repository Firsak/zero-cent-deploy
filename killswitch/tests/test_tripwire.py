"""Traffic tripwire: the spend-rate estimate and its threshold (`tripwire.py`), the reconciler's
metrics reading on budget messages, alert policy incidents on the same push endpoint, the
Monitoring adapter, and the state contract of `tripwire`. No sockets."""

from __future__ import annotations

import json
from datetime import timedelta
from decimal import Decimal

import pytest

from zcd_killswitch import actions
from zcd_killswitch import state as st
from zcd_killswitch import tripwire as tw
from zcd_killswitch.ports import MetricsPort, PortError, TrafficSample
from zcd_killswitch.reconcile import IncidentMessage, MalformedMessage, Outcome, parse_push

from .fakes import (
    ALL_OPEN,
    DEC,
    NOV,
    OCT,
    PROJECT,
    Cli,
    World,
    envelope,
    incident_json,
    incident_push,
    push,
    ts,
)
from .rest_fakes import FakeSession, api_error, resp

GIB = 1024**3
MIB = 1024**2
HEAVY = TrafficSample(hosting_bytes=2 * GIB)  # about 0.27 per hour
LIGHT = TrafficSample(hosting_bytes=50 * MIB, run_requests=2_000)  # a quiet blog: 0.0047/h


def heavy_world(**kw: object) -> World:
    w = World.standard(**kw)  # type: ignore[arg-type]
    w.metrics.sample = HEAVY
    return w


def tripwire_lines(w: World, interval: str = NOV) -> list[dict[str, object]]:
    return [e for e in w.history(interval) if e.get("source") == "tripwire"]


# ---------------------------------------------------------------------------------------------
# Estimate, threshold, window
# ---------------------------------------------------------------------------------------------


def test_threshold_is_a_share_of_the_budget_per_hour_with_a_floor() -> None:
    assert tw.threshold(Decimal("1"), 10) == Decimal("0.1")
    assert tw.threshold(Decimal("3"), 10) == Decimal("0.3")
    assert tw.threshold(Decimal("1"), 100) == Decimal("1")
    # A tiny test budget never makes a few page views a trip.
    assert tw.threshold(Decimal("0.02"), 10) == tw.MIN_THRESHOLD_PER_HOUR
    assert tw.threshold(Decimal("0"), 10) == tw.MIN_THRESHOLD_PER_HOUR
    assert tw.threshold(Decimal("-1"), 10) == tw.MIN_THRESHOLD_PER_HOUR


def test_free_allowances_are_subtracted_per_hour_only() -> None:
    hour = 3600
    # Hosting: 360 MiB a day are free, 15 MiB of them per hour.
    assert tw.estimate(TrafficSample(hosting_bytes=15 * MIB), hour).rate == 0
    one_gib = tw.estimate(TrafficSample(hosting_bytes=GIB), hour).rate
    assert one_gib == ((Decimal(GIB) - 15 * tw.MIB) / tw.GIB * tw.HOSTING_PER_GIB).quantize(
        Decimal("0.0001"), rounding="ROUND_UP")
    # run.app egress: no free tier.
    assert tw.estimate(TrafficSample(run_internet_bytes=GIB), hour).rate == Decimal("0.108")
    # Cloud Run instance time and requests: the monthly free tier spread over 730 hours.
    free_cpu = tw.RUN_FREE_VCPU_SECONDS / tw.HOURS_PER_MONTH
    assert tw.estimate(TrafficSample(run_vcpu_seconds=free_cpu), hour).rate == 0
    busy = tw.estimate(TrafficSample(run_vcpu_seconds=Decimal(3600),
                                     run_gib_seconds=Decimal(1800)), hour)
    expected = ((Decimal(3600) - free_cpu) * tw.RUN_PER_VCPU_SECOND
                + (Decimal(1800) - tw.RUN_FREE_GIB_SECONDS / tw.HOURS_PER_MONTH)
                * tw.RUN_PER_GIB_SECOND)
    assert busy.rate == expected.quantize(Decimal("0.0001"), rounding="ROUND_UP")
    assert tw.estimate(TrafficSample(run_requests=2_739), hour).rate == 0
    assert tw.estimate(TrafficSample(run_requests=10_000_000), hour).rate == Decimal("3.9990")


def test_a_shorter_window_is_scaled_to_an_hour() -> None:
    sample = TrafficSample(run_internet_bytes=GIB)
    assert tw.estimate(sample, 1800).rate == Decimal("0.216")
    detail = tw.estimate(sample, 1800).detail
    assert "run.app 2.000 GiB" in detail and "over 30 min" in detail
    assert len(tw.estimate(TrafficSample(10**15, 10**15, Decimal(10**9), Decimal(10**9), 10**12),
                           600).detail) <= st.MAX_DETAIL_CHARS


def test_quiet_traffic_stays_far_below_the_default_threshold() -> None:
    assert tw.estimate(LIGHT, 3600).rate < tw.threshold(Decimal(1), st.DEFAULT_TRIPWIRE_PERCENT)
    assert tw.estimate(HEAVY, 3600).rate == Decimal("0.2675")


def test_window_is_aligned_delayed_and_starts_after_a_revive() -> None:
    now = ts("2026-11-20T10:02:41Z")
    assert tw.window(now, None) == (ts("2026-11-20T09:00:00Z"), ts("2026-11-20T10:00:00Z"))
    # After a revive only the traffic since then counts (rounded up to the next minute).
    assert tw.window(now, ts("2026-11-20T09:31:10Z")) == (ts("2026-11-20T09:32:00Z"),
                                                          ts("2026-11-20T10:00:00Z"))
    assert tw.window(now, ts("2026-11-20T09:20:00Z"))[0] == ts("2026-11-20T09:20:00Z")
    assert tw.window(now, ts("2026-11-20T08:00:00Z"))[0] == ts("2026-11-20T09:00:00Z")
    # Less than 10 minutes since the revive: nothing to judge yet.
    assert tw.window(now, ts("2026-11-20T09:55:00Z")) is None


# ---------------------------------------------------------------------------------------------
# Reconciler: the metrics reading on budget messages
# ---------------------------------------------------------------------------------------------


def test_heavy_traffic_trips_at_50_with_the_tripwire_as_source() -> None:
    w = heavy_world()
    out = w.send("0.01")
    assert (out.status, out.result, out.trip_level, out.rule) == (200, "ok", 50,
                                                                   "traffic-tripwire")
    assert out.level == 0  # the budget level of the message itself
    s = w.state()
    assert s.trip_level == 50 and s.trip_key == f"{NOV}/50" and s.trip_interval == NOV
    assert s.tripwire is not None and s.tripwire.tripped is not None
    trip = s.tripwire.tripped
    assert (trip.source, trip.rate, trip.threshold) == (st.TRIPWIRE_METRICS, Decimal("0.2675"),
                                                        Decimal("0.1"))
    assert trip.at == s.tripped_at
    assert s.tripped_by_tripwire()
    # The same reversible stop as a budget trip.
    assert w.open_services() == set() and w.open_sites() == set() and w.running_vms() == set()
    assert all(st.LABEL_PREV_INGRESS in w.run.services[name].labels for name in ALL_OPEN)
    assert w.mirror.get_ks_level() == "50"
    # Never an unlink: the hard stop is the budget's alone.
    assert w.billing.unlinks == 0
    # One read of the last hour, aligned, within the tripwire's own time budget.
    [(start, end, timeout)] = w.metrics.reads
    assert (start, end) == (ts("2026-11-20T08:58:00Z"), ts("2026-11-20T09:58:00Z"))
    assert timeout == pytest.approx(30.0)
    # History: the budget record and one tripwire line, which carries no cost.
    [line] = tripwire_lines(w)
    assert line["trigger"] == "metrics" and line["rate"] == "0.2675" and "cost" not in line
    assert line["level"] == 50 and line["test"] is False
    assert st.max_cost(w.history(), NOV) == Decimal("0.01")
    [trip_log] = w.logger.find("trip", "raised")
    assert trip_log["source"] == "metrics" and trip_log["severity"] == "ALERT"


def test_trip_is_idempotent_and_never_reads_again_while_tripped() -> None:
    w = heavy_world()
    w.send("0.01")
    before = w.state()
    for _ in range(3):
        w.clock.advance(minutes=20)
        out = w.send("0.01")
        assert out.trip_level == 50 and out.rule == "base"
    assert len(w.metrics.reads) == 1
    assert w.state().tripwire == before.tripwire and w.state().tripped_at == before.tripped_at
    assert len(tripwire_lines(w)) == 1


def test_below_the_threshold_nothing_changes() -> None:
    quiet, without = World.standard(), World.standard()
    quiet.metrics.sample = LIGHT
    without.metrics = None  # type: ignore[assignment] - no metrics port at all
    a, b = quiet.send("0.01"), without.send("0.01")
    assert (a.status, a.trip_level) == (b.status, b.trip_level) == (200, 0)
    assert quiet.store.objects[st.STATE_OBJECT].data == \
        without.store.objects[st.STATE_OBJECT].data
    assert quiet.state().tripwire is None
    [checked] = quiet.logger.find("tripwire", "below-threshold")
    assert checked["rate"] == "0.0047" and checked["threshold"] == "0.1"


def test_a_monitoring_failure_is_a_warning_and_never_fails_the_message() -> None:
    w = World.standard()
    w.metrics.error = PortError("GET /v3/projects/p/timeSeries -> HTTP 403", status=403)
    out = w.send("0.01")
    assert (out.status, out.result, out.trip_level) == (200, "ok", 0)
    [warning] = w.logger.find("tripwire", "unreadable")
    assert warning["severity"] == "WARNING" and "monitoring.timeSeries.list" in warning["hint"]
    # The budget still trips as always.
    out = w.send("0.55")
    assert (out.status, out.trip_level, out.rule) == (200, 50, "base")
    assert w.state().tripwire is None


def _handled_as_without_the_tripwire(w: World, got: Outcome) -> None:
    """`w` answered "0.01" with `got` exactly as a world without a metrics port does: same outcome, same
    state and history bytes; and the next budget message still trips as always."""
    plain = World.standard()
    plain.metrics = None  # type: ignore[assignment] - no metrics port at all
    expected = plain.send("0.01")
    assert (got.status, got.result, got.level, got.trip_level, got.rule, got.errors,
            got.refused) == (expected.status, expected.result, expected.level,
                             expected.trip_level, expected.rule, expected.errors,
                             expected.refused) == (200, "ok", 0, 0, "base", [], [])
    assert w.store.objects[st.STATE_OBJECT].data == plain.store.objects[st.STATE_OBJECT].data
    # Message ids count up across worlds; everything else of the budget record is the same.
    assert [{k: v for k, v in e.items() if k != "message_id"} for e in w.history()] == \
        [{k: v for k, v in e.items() if k != "message_id"} for e in plain.history()]
    out = w.send("0.55")
    assert (out.status, out.trip_level, out.rule) == (200, 50, "base")
    assert w.state().tripwire is None


def test_an_estimate_that_raises_is_a_warning_and_the_budget_message_goes_on(
        monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(sample: TrafficSample, seconds: int) -> tw.Estimate:
        raise ValueError("estimate exploded")

    monkeypatch.setattr(tw, "estimate", broken)
    w = heavy_world()
    out = w.send("0.01")
    [warning] = w.logger.find("tripwire", "error")
    assert warning["severity"] == "WARNING"
    assert warning["error"] == "ValueError: estimate exploded"
    _handled_as_without_the_tripwire(w, out)


@pytest.mark.parametrize(("attribute", "value", "result", "error"), [
    # The adapter itself fails on an answer it did not expect: a failed reading.
    ("error", KeyError("timeSeries"), "unreadable", "KeyError: 'timeSeries'"),
    # The adapter hands on values that are not numbers: the estimate fails on them.
    ("sample", TrafficSample(hosting_bytes="lots"),  # type: ignore[arg-type]
     "error", "InvalidOperation: "),
])
def test_a_malformed_metrics_answer_is_a_warning_and_the_budget_message_goes_on(
        attribute: str, value: object, result: str, error: str) -> None:
    w = World.standard()
    setattr(w.metrics, attribute, value)
    out = w.send("0.01")
    [warning] = w.logger.find("tripwire")
    assert (warning["result"], warning["severity"]) == (result, "WARNING")
    assert warning["error"].startswith(error), warning
    _handled_as_without_the_tripwire(w, out)


def test_a_failed_tripwire_history_line_never_blocks_the_enforcement(
        monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: object, **kwargs: object) -> bytes:
        raise TypeError("cannot encode")

    monkeypatch.setattr(st, "tripwire_line", broken)
    w = heavy_world()
    out = w.send("0.01")
    assert (out.status, out.trip_level, out.rule) == (200, 50, "traffic-tripwire")
    assert w.state().tripped_by_tripwire()
    assert w.open_services() == set() and w.mirror.get_ks_level() == "50"
    [warning] = [e for e in w.logger.find("history", "error") if e.get("source") == "tripwire"]
    assert warning["severity"] == "WARNING" and warning["error"] == "TypeError: cannot encode"
    assert tripwire_lines(w) == []


def test_an_incident_trips_even_when_its_history_line_fails(
        monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: object, **kwargs: object) -> bytes:
        raise ValueError("bad line")

    monkeypatch.setattr(st, "tripwire_line", broken)
    w = World.standard()
    out = w.deliver(incident_push(state="open"))
    assert (out.status, out.trip_level) == (200, 50)
    assert w.open_services() == set()
    assert any(e.get("source") == "tripwire" for e in w.logger.find("history", "error"))


def test_the_reading_is_made_once_per_message_even_after_a_cas_conflict() -> None:
    w = heavy_world()
    racer = Cli(w)
    fired: list[str] = []

    def conflict(name: str) -> None:
        fired.append(name)
        racer.budget_reset()  # someone else writes first: 412 on the kill switch's CAS

    w.store.before_next_write = conflict
    out = w.send("0.01")
    assert out.trip_level == 50 and fired == [st.STATE_OBJECT]
    assert w.logger.find("state-cas", "conflict")
    assert len(w.metrics.reads) == 1


def test_a_budget_trip_is_never_delayed_by_the_reading() -> None:
    w = heavy_world()
    out = w.send("0.55")
    assert (out.trip_level, out.rule) == (50, "base")
    assert w.metrics.reads == []  # the budget raised the level itself: no reading
    assert w.state().tripwire is None


def test_the_budget_takes_over_at_100_and_the_hard_stop_works_as_before() -> None:
    w = heavy_world()
    w.send("0.01")
    assert w.state().tripped_by_tripwire()
    out = w.send("1.05")
    assert out.trip_level == 100
    s = w.state()
    assert s.tripwire is not None and s.tripwire.tripped is None  # the trip is the budget's now
    assert not s.tripped_by_tripwire()
    assert w.billing.unlinks == 1 and s.intent is not None and s.intent.status == st.STATUS_DONE


def test_the_tripwire_stays_at_50_even_with_the_hard_stop_on() -> None:
    w = heavy_world(hard_stop="on")
    w.metrics.sample = TrafficSample(hosting_bytes=500 * GIB)  # ~67 per hour
    w.send("0.01")
    w.clock.advance(minutes=20)
    w.send("0.02")
    assert w.state().trip_level == 50 and w.billing.unlinks == 0


def test_off_means_no_reading() -> None:
    w = heavy_world()
    w.init_state(tripwire=st.Tripwire(0, False))
    out = w.send("0.01")
    assert out.trip_level == 0 and w.metrics.reads == []


def test_the_configured_percent_sets_the_threshold() -> None:
    w = heavy_world()
    w.init_state(tripwire=st.Tripwire(50, False))  # 0.5 per hour: 2 GiB/h stays below
    assert w.send("0.01").trip_level == 0
    w.init_state(tripwire=st.Tripwire(25, False))  # 0.25 per hour: tripped
    w.clock.advance(minutes=20)
    assert w.send("0.01").trip_level == 50
    assert w.state().tripwire.tripped.threshold == Decimal("0.25")


def test_revive_acknowledges_the_traffic_so_far_and_no_floor_applies() -> None:
    w = heavy_world()
    w.send("0.01")
    w.clock.current = ts("2026-11-20T10:40:00Z")
    Cli(w).revive()
    s = w.state()
    assert s.trip_level == 0 and s.tripwire.acked_at == "2026-11-20T10:40:00Z"
    # No cost floor: the next budget 50 % stop stays at 0.01 + 0.5, not 1.0.
    assert s.ack is not None and s.ack.cost_at_ack == {NOV: Decimal("0.01")}
    assert set().union(w.open_services()) == ALL_OPEN
    # Right after the revive less than 10 minutes of traffic exist: no reading.
    w.clock.current = ts("2026-11-20T10:45:00Z")
    assert w.send("0.01").trip_level == 0
    assert len(w.metrics.reads) == 1
    [skipped] = w.logger.find("tripwire", "skipped")
    assert "since the last revive" in skipped["reason"]
    # Later only the traffic after the revive is read; it still runs hot: trips again.
    w.clock.current = ts("2026-11-20T11:05:00Z")
    assert w.send("0.01").trip_level == 50
    assert w.metrics.reads[-1][:2] == (ts("2026-11-20T10:40:00Z"), ts("2026-11-20T11:03:00Z"))
    assert len(tripwire_lines(w)) == 2
    # The budget's 50 % threshold is relative to the acked spend.
    w.clock.current = ts("2026-11-20T12:00:00Z")
    Cli(w).revive()
    w.metrics.sample = TrafficSample()
    w.clock.current = ts("2026-11-20T13:00:00Z")
    assert w.send("0.5").trip_level == 0
    assert w.send("0.51").trip_level == 50


def test_late_messages_of_an_older_interval_do_not_read_metrics() -> None:
    w = heavy_world(now="2026-12-02T10:00:00Z")
    w.send("0.01", interval=DEC)
    reads = len(w.metrics.reads)
    w.send("0.01", interval=NOV)  # late: November after December was seen
    assert len(w.metrics.reads) == reads


def test_too_little_deadline_left_skips_the_reading() -> None:
    w = heavy_world()
    reconciler = w.reconciler(deadline_s=100.0)
    with w.acting_as("ks"):
        out = reconciler.handle(push("0.01", publish_time="2026-11-20T10:00:00Z"))
    assert out.trip_level == 0 and w.metrics.reads == []
    [skipped] = w.logger.find("tripwire", "skipped")
    assert skipped["severity"] == "WARNING"


def test_a_test_message_trips_on_real_traffic_and_is_marked_test() -> None:
    w = heavy_world()
    w.deliver(push("0.01", attributes={"zcd_test": "1"},
                   publish_time="2026-11-20T10:00:00Z"))
    assert w.state().trip_level == 50
    [line] = tripwire_lines(w)
    assert line["test"] is True


def test_rebuild_reads_the_tripwire_mirrors() -> None:
    cases = [({}, None), ({st.LABEL_TRIPWIRE: "off"}, st.Tripwire(0, False)),
             ({st.LABEL_TRIPWIRE: "25", st.LABEL_FAST_ALERTS: "on"}, st.Tripwire(25, True)),
             ({st.LABEL_TRIPWIRE: "250"}, None), ({st.LABEL_TRIPWIRE: "07"}, None),
             ({st.LABEL_FAST_ALERTS: "on"}, st.Tripwire(None, True))]
    for labels, expected in cases:
        w = World.standard(with_state=False)
        w.mirror.project_labels.update(labels)
        w.send("0.01")
        assert w.state().rebuilt and w.state().tripwire == expected, labels
    # Mirrors that cannot be read: the defaults (tripwire on).
    w = World.standard(with_state=False)
    w.mirror.hard_stop_error = PortError("503")
    w.send("0.01")
    assert w.state().tripwire is None
    assert any("tripwire labels" in e["error"] for e in w.logger.find("rebuild-evidence"))


def test_label_codec() -> None:
    assert [st.encode_tripwire_label(p) for p in (0, 10, 100)] == ["off", "10", "100"]
    assert [st.decode_tripwire_label(v) for v in ("off", "1", "100", "101", "0", "", None,
                                                  "ten")] == [0, 1, 100, None, None, None,
                                                              None, None]


# ---------------------------------------------------------------------------------------------
# Alert policy incidents (variant 2)
# ---------------------------------------------------------------------------------------------


def test_messages_are_told_apart_by_payload() -> None:
    assert isinstance(parse_push(incident_push("open")), IncidentMessage)
    budget = parse_push(push("0.01"))
    assert not isinstance(budget, IncidentMessage) and budget.cost == Decimal("0.01")
    with pytest.raises(MalformedMessage, match="incident"):
        parse_push(envelope({"incident": {"state": "open"}, "version": "1.2"}))
    with pytest.raises(MalformedMessage, match="not open or closed"):
        parse_push(envelope({"incident": {"incident_id": "x", "state": "acknowledged"}}))


def test_an_opened_incident_trips_at_50_and_a_closed_one_does_nothing() -> None:
    w = World.standard()
    w.send("0.01")
    w.clock.current = ts("2026-11-20T10:07:30Z")
    out = w.deliver(incident_push("open"))
    assert (out.status, out.result, out.trip_level, out.rule) == (200, "ok", 50,
                                                                   "traffic-tripwire")
    s = w.state()
    assert s.tripwire.tripped.source == st.TRIPWIRE_ALERT
    assert s.tripwire.tripped.rate is None and "zcd traffic tripwire" in s.tripwire.tripped.detail
    assert (s.trip_interval, s.tripped_at) == (NOV, "2026-11-20T10:07:30Z")
    assert w.open_services() == set() and w.billing.unlinks == 0
    [line] = tripwire_lines(w)
    assert line["trigger"] == "alert" and line["rate"] is None
    # Repeated or renotified: the level stays, no second record; enforcement runs again.
    w.run.services[next(iter(sorted(ALL_OPEN)))].ingress = st.INGRESS_ALL
    out = w.deliver(incident_push("open"))
    assert (out.trip_level, out.rule) == (50, "incident-open")
    assert w.open_services() == set() and len(tripwire_lines(w)) == 1
    # Closed: nothing happens, no state write.
    writes = len(w.store.writes)
    out = w.deliver(incident_push("closed"))
    assert (out.status, out.result, out.rule, out.trip_level) == (200, "ok", "incident-closed", 50)
    assert len(w.store.writes) == writes


def test_a_closed_incident_before_any_trip_changes_nothing() -> None:
    w = World.standard()
    out = w.deliver(incident_push("closed"))
    assert (out.status, out.trip_level) == (200, 0)
    assert w.state().tripwire is None and w.ks_ops() == []


def test_an_incident_of_another_policy_or_project_is_rejected() -> None:
    for body in (incident_push("open", zcd=False), incident_push("open", project="other-proj")):
        w = World.standard()
        out = w.deliver(body)
        assert (out.status, out.result) == (200, "rejected")
        assert w.state().trip_level == 0 and w.open_services() == ALL_OPEN
        assert any(n.startswith(st.REJECTED_PREFIX) for n in w.store.objects)


def test_an_incident_never_unlinks_and_a_budget_100_still_does() -> None:
    w = World.standard(hard_stop="on")
    w.send("0.01")
    w.deliver(incident_push("open"))
    assert w.billing.unlinks == 0
    out = w.send("1.05")
    assert out.trip_level == 100 and w.billing.unlinks == 1


def test_an_incident_in_a_new_month_names_the_month_of_the_clock() -> None:
    w = World.standard(now="2026-12-01T09:00:00Z")
    w.send("0.01", interval=NOV)  # the last message seen is of November
    out = w.deliver(incident_push("open"))
    assert out.trip_level == 50
    assert w.state().trip_interval == DEC
    assert len(tripwire_lines(w, DEC)) == 1


def test_an_incident_on_a_fresh_project_uses_the_computed_interval() -> None:
    w = World.standard(now="2026-10-15T09:00:00Z")
    w.deliver(incident_push("open"))
    assert w.state().trip_interval == OCT


def test_an_incident_is_detected_without_attributes_and_with_extra_fields() -> None:
    payload = incident_json("open")
    payload["incident"]["documentation"] = {"content": "x", "mime_type": "text/markdown"}
    payload["incident"]["policy_user_labels"]["other"] = "kept"
    msg = parse_push(envelope(payload, attributes={}))
    assert isinstance(msg, IncidentMessage) and msg.incident.zcd
    assert msg.incident.project == PROJECT


# ---------------------------------------------------------------------------------------------
# Adapter: Cloud Monitoring timeSeries.list
# ---------------------------------------------------------------------------------------------


def series(value: dict[str, object]) -> dict[str, object]:
    return {"timeSeries": [{"points": [{"value": value}, {"value": value}]}]}


def test_monitoring_adapter_reads_five_series_and_firestore_only_when_asked() -> None:
    session = FakeSession()
    path = f"/v3/projects/{PROJECT}/timeSeries"
    answers = {
        "firebasehosting": resp(200, series({"int64Value": "1000"})),
        "network/sent_bytes_count": resp(200, {}),
        "cpu/allocation_time": resp(200, series({"doubleValue": 1.5})),
        "memory/allocation_time": resp(200, series({"doubleValue": 0.25})),
        "run.googleapis.com/request_count": resp(200, series({"int64Value": "7"})),
        "document/read_ops_count": resp(200, series({"int64Value": "40"})),
        "document/write_ops_count": resp(200, series({"int64Value": "3"})),
        "document/delete_ops_count": resp(200, {}),
    }

    def answer(call: object) -> object:
        for key, value in answers.items():
            if key in call.params["filter"]:  # type: ignore[attr-defined]
                return value
        raise AssertionError(call)

    session.on("GET", path, answer)
    adapter = actions.CloudMonitoring(session, PROJECT, sleep=lambda s: None)
    assert isinstance(adapter, MetricsPort)
    start, end = ts("2026-11-20T09:00:00Z"), ts("2026-11-20T10:00:00Z")
    sample = adapter.traffic(start, end, timeout=30.0)
    assert sample == TrafficSample(2000, 0, Decimal("3.0"), Decimal("0.5"), 14)
    assert len(session.calls) == 5
    assert not any("firestore" in c.params["filter"] for c in session.calls)
    graduated = adapter.traffic(start, end, timeout=30.0, firestore=True)
    assert graduated == TrafficSample(2000, 0, Decimal("3.0"), Decimal("0.5"), 14, 80, 6, 0)
    assert len(session.calls) == 13
    for call in session.calls:
        assert call.host == "monitoring.googleapis.com"
        assert call.params["interval.startTime"] == "2026-11-20T09:00:00Z"
        assert call.params["interval.endTime"] == "2026-11-20T10:00:00Z"
        assert call.params["aggregation.alignmentPeriod"] == "3600s"
        assert call.params["aggregation.perSeriesAligner"] == "ALIGN_SUM"
        assert call.params["aggregation.crossSeriesReducer"] == "REDUCE_SUM"
        assert call.timeout == (3.0, 10.0)  # two tries fit the 30 s
    filters = sorted(c.params["filter"] for c in session.calls)
    assert any('metric.labels.kind = "internet"' in f for f in filters)
    assert sum("firestore.googleapis.com/document/" in f and "_ops_count" in f
               for f in filters) == 3


def test_monitoring_adapter_failures_fail_the_whole_reading() -> None:
    session = FakeSession()
    session.on("GET", f"/v3/projects/{PROJECT}/timeSeries", api_error(403, "denied"))
    adapter = actions.CloudMonitoring(session, PROJECT, sleep=lambda s: None)
    start, end = ts("2026-11-20T09:00:00Z"), ts("2026-11-20T10:00:00Z")
    with pytest.raises(PortError, match="403"):
        adapter.traffic(start, end)
    bad = FakeSession()
    bad.on("GET", f"/v3/projects/{PROJECT}/timeSeries", resp(200, series({"stringValue": "x"})))
    with pytest.raises(PortError, match="no usable value"):
        actions.CloudMonitoring(bad, PROJECT).traffic(start, end)
    negative = FakeSession()
    negative.on("GET", f"/v3/projects/{PROJECT}/timeSeries",
                resp(200, series({"int64Value": "-5"})))
    with pytest.raises(PortError, match="no usable value"):
        actions.CloudMonitoring(negative, PROJECT).traffic(start, end)
    with pytest.raises(PortError, match="60 s"):
        adapter.traffic(start, start + timedelta(seconds=30))
    with pytest.raises(PortError, match="malformed"):
        actions.CloudMonitoring(session, "../other", sleep=lambda s: None)


def test_monitoring_timeouts_shrink_with_the_callers_budget() -> None:
    session = FakeSession()
    session.on("GET", f"/v3/projects/{PROJECT}/timeSeries", resp(200, {}))
    adapter = actions.CloudMonitoring(session, PROJECT, sleep=lambda s: None)
    adapter.traffic(ts("2026-11-20T09:00:00Z"), ts("2026-11-20T10:00:00Z"), timeout=4.0)
    assert {c.timeout for c in session.calls} == {(2.0, 2.0)}
    session.calls.clear()
    adapter.traffic(ts("2026-11-20T09:00:00Z"), ts("2026-11-20T10:00:00Z"))
    assert {c.timeout for c in session.calls} == {(3.0, 10.0)}


def test_label_mirror_reads_the_tripwire_labels() -> None:
    session = FakeSession()
    session.on("GET", f"/v3/projects/{PROJECT}",
               resp(200, {"labels": {st.LABEL_TRIPWIRE: "25", st.LABEL_FAST_ALERTS: "on"}}))
    http = actions.HttpClient(session, sleep=lambda s: None)
    mirror = actions.LabelMirror(http, actions.CloudRun(http, PROJECT), PROJECT, "x")
    assert mirror.get_tripwire_labels() == ("25", "on")


# ---------------------------------------------------------------------------------------------
# State contract of `tripwire`
# ---------------------------------------------------------------------------------------------


def _fresh_dict() -> dict[str, object]:
    return json.loads(st.dumps(st.fresh_state(PROJECT)))


def _with_tripwire(body: object) -> bytes:
    d = _fresh_dict()
    d["tripwire"] = body
    return json.dumps(d).encode()


GOOD = {"percent_per_hour": 10, "fast_alerts": False, "acked_at": None,
        "tripped": {"source": "metrics", "at": "2026-11-20T10:00:00Z", "rate": "0.3",
                    "threshold": "0.1", "detail": "x"}}


def test_tripwire_is_written_only_when_set_and_null_reads_as_missing() -> None:
    assert b"tripwire" not in st.dumps(st.fresh_state(PROJECT))
    assert st.loads(_with_tripwire(None)).tripwire is None
    loaded = st.loads(_with_tripwire(GOOD))
    assert loaded.tripwire is not None and loaded.tripwire.tripped.rate == Decimal("0.3")
    assert st.loads(st.dumps(loaded)) == loaded


@pytest.mark.parametrize("mutate", [
    lambda t: t.update(percent_per_hour=101),
    lambda t: t.update(percent_per_hour=-1),
    lambda t: t.update(percent_per_hour=True),
    lambda t: t.update(percent_per_hour="10"),
    lambda t: t.update(fast_alerts="yes"),
    lambda t: t.update(acked_at="soon"),
    lambda t: t.pop("tripped"),
    lambda t: t.update(extra=1),
    lambda t: t["tripped"].update(source="budget"),
    lambda t: t["tripped"].update(at=None),
    lambda t: t["tripped"].update(rate=0.3),
    lambda t: t["tripped"].update(threshold="0.10"),
    lambda t: t["tripped"].update(detail=""),
    lambda t: t["tripped"].update(detail="x" * 301),
    lambda t: t["tripped"].pop("detail"),
])
def test_bad_tripwire_bodies_are_corrupt(mutate: object) -> None:
    body = json.loads(json.dumps(GOOD))
    mutate(body)  # type: ignore[operator]
    with pytest.raises(st.StateCorrupt):
        st.loads(_with_tripwire(body))
    with pytest.raises(st.StateCorrupt):
        st.loads(_with_tripwire([]))


def test_the_tripwire_percent_defaults() -> None:
    assert st.fresh_state(PROJECT).tripwire_percent() == st.DEFAULT_TRIPWIRE_PERCENT
    assert st.Tripwire(None).percent() == 10 and st.Tripwire(0).percent() == 0
