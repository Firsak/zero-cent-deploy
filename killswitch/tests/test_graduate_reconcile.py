"""The kill switch in the paid project of a graduated app (state schema 2): the guard budget
filter, the ceiling threshold, the fail-closed fallbacks, `on_ceiling = alert` and the traffic
tripwire at list prices."""

from __future__ import annotations

import dataclasses
from datetime import timedelta
from decimal import Decimal
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as hs

from zcd_killswitch import actions
from zcd_killswitch import prices as pr
from zcd_killswitch import state as st
from zcd_killswitch.ports import PortError, TrafficSample
from zcd_killswitch.reconcile import (
    BudgetMessage,
    Ceiling,
    ceiling_fallback_level,
    ceiling_level,
    level,
)

from .fakes import NOV, PROJECT, Cli, World, budget_json, envelope, incident_push, ts
from .golden import GRADUATE_BUDGET_ID, graduate_world, prices_eur, prices_usd_full
from .rest_fakes import FakeSession, resp

GIB = 1024**3
OWN_BUDGET = {"billingAccountId": "000000-000000-000000", "budgetId": GRADUATE_BUDGET_ID,
              "schemaVersion": "1.0"}
STATE_DIR = Path(__file__).parent / "fixtures" / "state"


def grad(on_ceiling: str = st.ON_CEILING_STOP, *, fixed: str = "0", prices: bool = True,
         now: str = "2026-11-20T10:00:00Z") -> World:
    """`my-blog` graduated: ceiling 10 EUR, the prices object `zcd graduate` wrote."""
    w = graduate_world(on_ceiling, now=now, fixed=fixed)
    if prices:
        w.store.put(pr.PRICES_OBJECT, prices_eur())
    return w


def send(w: World, cost: str, **kw: object) -> object:
    kw.setdefault("attributes", OWN_BUDGET)
    return w.send(cost, **kw)


def state_bytes(w: World) -> bytes:
    return w.store.objects[st.STATE_OBJECT].data


def closing_ops(w: World) -> list[tuple[str, str, object]]:
    return [op for op in w.ks_ops() if op[0] != "store"]


# ---------------------------------------------------------------------------------------------
# The guard budget filter
# ---------------------------------------------------------------------------------------------


def test_a_message_of_another_budget_changes_nothing() -> None:
    w = grad()
    before, writes = state_bytes(w), len(w.store.writes)
    out = send(w, "10.5", attributes={**OWN_BUDGET, "budgetId": "another-budget"})
    assert (out.status, out.result, out.rule) == (200, "ok", "foreign-budget")
    assert state_bytes(w) == before and len(w.store.writes) == writes
    assert closing_ops(w) == [] and w.history() == []
    assert w.logger.find("foreign-budget", "ignored")[0]["budget_id"] == "another-budget"


def test_the_budget_id_matches_in_either_form_and_case() -> None:
    path = f"billingAccounts/000000-000000-000000/budgets/{GRADUATE_BUDGET_ID.upper()}"
    for attribute in (path, GRADUATE_BUDGET_ID.upper()):
        w = grad()
        out = send(w, "10.5", attributes={**OWN_BUDGET, "budgetId": attribute})
        assert out.trip_level == 100 and out.rule == "graduate", attribute
    # The state may name the budget by its resource path too.
    w = grad()
    s = w.state()
    assert s.graduate is not None
    s.graduate.budget_id = f"billingAccounts/000000-000000-000000/budgets/{GRADUATE_BUDGET_ID}"
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    assert send(w, "10.5").trip_level == 100
    w = grad()
    other = "billingAccounts/000000-000000-000000/budgets/another-budget"
    assert send(w, "10.5", attributes={**OWN_BUDGET, "budgetId": other}).rule == "foreign-budget"


def test_a_message_without_the_attribute_counts_as_its_own() -> None:
    w = grad()
    out = send(w, "10.5", attributes={"billingAccountId": "000000-000000-000000"})
    assert out.trip_level == 100 and out.rule == "graduate"
    assert w.open_services() == set() and w.open_sites() == set()


def test_without_graduate_the_attribute_is_not_checked() -> None:
    w = World.standard(hard_stop="off")
    out = w.send("0.6", attributes={**OWN_BUDGET, "budgetId": "any"})
    assert out.trip_level == 50 and out.rule == "base"


# ---------------------------------------------------------------------------------------------
# The ceiling threshold
# ---------------------------------------------------------------------------------------------


def test_half_of_the_ceiling_does_not_stop_with_nothing_else_due() -> None:
    w = grad()
    out = send(w, "6")
    assert (out.trip_level, out.rule) == (0, "graduate")
    assert closing_ops(w) == []
    assert w.logger.find("graduate-prices-missing") == []


def test_the_fixed_cost_still_due_stops_at_50() -> None:
    w = grad(fixed="8")
    out = send(w, "9")
    assert (out.trip_level, out.rule) == (50, "graduate")
    assert w.open_services() == set() and w.billing.unlinks == 0
    # Nothing read the metrics: the spend and the fixed cost decided.
    assert w.metrics.reads == []


def test_fourteen_hours_of_the_spend_rate_count() -> None:
    w = grad()
    w.metrics.sample = TrafficSample(hosting_bytes=3 * GIB)  # 0.4041 EUR per hour
    out = send(w, "6")  # 6 + 14 · 0.4041 = 11.66 ≥ 10, the rate stays below 1 per hour
    assert (out.trip_level, out.rule) == (50, "graduate")
    assert len(w.metrics.reads) == 1  # one reading for the level and the tripwire
    assert w.state().tripwire is None or w.state().tripwire.tripped is None
    w2 = grad()
    w2.metrics.sample = TrafficSample(hosting_bytes=2 * GIB)  # 6 + 14 · 0.2694 = 9.77
    assert send(w2, "6").trip_level == 0


def test_the_history_records_the_spend_rate_the_threshold_used() -> None:
    w = grad()
    w.metrics.sample = TrafficSample(hosting_bytes=3 * GIB)
    assert send(w, "6").trip_level == 50
    [line] = w.history()
    assert Decimal(line["rate"]) == Decimal("0.4041")
    # The spend and the fixed cost decided alone: no rate was estimated, none is recorded.
    w = grad(fixed="8")
    assert send(w, "9").trip_level == 50
    assert "rate" not in w.history()[0]
    # A schema 1 project never records one.
    w = World.standard(hard_stop="off")
    w.send("0.01")
    assert "rate" not in w.history()[0]


def test_the_ceiling_reached_is_100_and_unlinks_with_unlink() -> None:
    w = grad(st.ON_CEILING_UNLINK)
    out = send(w, "10")
    assert out.trip_level == 100 and w.billing.unlinks == 1
    w = grad()
    assert send(w, "10").trip_level == 100 and w.billing.unlinks == 0


def test_the_budget_amount_is_not_the_ceiling() -> None:
    w = grad()
    out = send(w, "6", budget="11")  # 6 ≥ 11/2 would close under the budget rule
    assert out.trip_level == 0
    event = w.logger.find("graduate-budget", "mismatch")[0]
    assert (event["budget"], event["ceiling"], event["severity"]) == ("11", "10", "WARNING")
    w = grad()
    send(w, "6", budget="10.1")  # within 1 %
    assert w.logger.find("graduate-budget") == []


def test_a_message_in_another_currency_stops_at_50() -> None:
    w = grad()
    data = budget_json("0.01", budget="10")
    data["currencyCode"] = "USD"
    out = w.deliver(envelope(data, attributes=OWN_BUDGET,
                             publish_time=st.format_ts(w.clock.now())))
    assert (out.trip_level, out.rule) == (50, "graduate-currency")
    assert w.logger.find("graduate-currency", "mismatch")[0]["severity"] == "ALERT"


def test_a_test_message_keeps_the_base_level() -> None:
    w = grad()
    out = send(w, "5", budget="10", attributes={**OWN_BUDGET, "zcd_test": "1"})
    assert (out.trip_level, out.rule) == (50, "base")
    assert [e["test"] for e in w.history()] == [True]
    # Another budget's test message is still filtered.
    w = grad()
    out = send(w, "5", attributes={**OWN_BUDGET, "budgetId": "x", "zcd_test": "1"})
    assert out.rule == "foreign-budget" and w.state().trip_level == 0


# ---------------------------------------------------------------------------------------------
# Fail closed: no prices, no rate
# ---------------------------------------------------------------------------------------------


def _fallback_alerts(w: World) -> list[str]:
    return [e["action"] for e in w.logger.events
            if e["action"] in ("graduate-prices-missing", "graduate-rate")]


def test_without_the_prices_object_half_of_the_ceiling_closes() -> None:
    w = grad(prices=False)
    w.metrics.sample = TrafficSample(hosting_bytes=500 * GIB)
    out = send(w, "5")
    assert out.trip_level == 50 and out.rule == "base"
    assert _fallback_alerts(w) == ["graduate-prices-missing"]
    assert w.state().tripwire is None or w.state().tripwire.tripped is None
    w = grad(prices=False)
    assert send(w, "4.99").trip_level == 0


def test_prices_with_another_hash_or_currency_are_not_used() -> None:
    w = grad(prices=False)
    w.store.put(pr.PRICES_OBJECT, prices_eur() + b" ")
    assert send(w, "5").trip_level == 50
    w = grad(prices=False)
    w.store.put(pr.PRICES_OBJECT, prices_usd_full())
    s = w.state()
    assert s.graduate is not None
    s.graduate.prices_sha256 = pr.sha256(prices_usd_full())
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    assert send(w, "5").trip_level == 50
    assert "USD" in w.logger.find("graduate-prices-missing")[0]["error"]


def test_an_unreadable_prices_object_closes_at_half() -> None:
    w = grad()

    def failing_read(name: str) -> object:
        if name == pr.PRICES_OBJECT:
            raise PortError("503 from GCS", status=503)
        return w.store.objects.get(name)

    w.store.read = failing_read  # type: ignore[method-assign]
    assert send(w, "5").trip_level == 50


def test_an_unknown_rate_closes_at_half() -> None:
    w = grad()
    w.metrics.error = PortError("403 monitoring.timeSeries.list", status=403)
    out = send(w, "5")
    assert out.trip_level == 50
    assert w.logger.find("graduate-rate", "unknown")[0]["severity"] == "ALERT"
    w = grad()
    w.metrics.error = PortError("503", status=503)
    assert send(w, "4.99").trip_level == 0
    # No metrics port at all: the same.
    w = grad()
    w.metrics = None  # type: ignore[assignment]
    assert send(w, "5").trip_level == 50


def test_firestore_operations_without_their_price_close_at_half() -> None:
    w = grad()
    w.metrics.sample = TrafficSample(firestore_reads=1000)
    assert send(w, "5").trip_level == 50
    assert "firestore-reads" in w.logger.find("graduate-prices-missing")[0]["error"]


def test_firestore_operations_are_priced_when_the_object_has_them() -> None:
    w = grad(prices=False)
    w.store.put(pr.PRICES_OBJECT, prices_usd_full())
    s = w.state()
    assert s.graduate is not None
    s.graduate.prices_sha256, s.graduate.currency = pr.sha256(prices_usd_full()), "USD"
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    data = budget_json("1", budget="10")
    data["currencyCode"] = "USD"
    # 1.5 million reads an hour at 0.0000003: 0.45 USD per hour, 1 + 14 · 0.45 = 7.3 < 10.
    w.metrics.sample = TrafficSample(firestore_reads=1_500_000)
    out = w.deliver(envelope(data, attributes=OWN_BUDGET,
                             publish_time=st.format_ts(w.clock.now())))
    assert out.trip_level == 0
    w.clock.advance(minutes=20)
    w.metrics.sample = TrafficSample(firestore_reads=1_500_000, firestore_writes=1_000_000)
    out = w.deliver(envelope(data, attributes=OWN_BUDGET,
                             publish_time=st.format_ts(w.clock.now())))
    assert (out.trip_level, out.rule) == (50, "graduate")  # + 0.9 per hour: 1 + 14 · 1.35


def test_right_after_a_revive_the_rate_is_zero() -> None:
    w = grad()
    w.metrics.sample = TrafficSample(hosting_bytes=3 * GIB)
    assert send(w, "6").trip_level == 50
    w.metrics.sample = TrafficSample()
    Cli(w).revive_begin()
    w.clock.advance(minutes=5)
    out = send(w, "6")
    assert (out.trip_level, out.rule) == (0, "graduate-rearm")
    assert w.logger.find("tripwire", "skipped") and w.logger.find("graduate-rate") == []


def test_a_wrong_unit_in_the_prices_object_is_no_price() -> None:
    w = grad(prices=False)
    doc = pr.loads(prices_eur())
    doc.items["0000-0000-0006"] = pr.PriceItem(pr.KIND_HOSTING_EGRESS, "MiBy", Decimal("0.1"))
    data = pr.dumps(doc)
    w.store.put(pr.PRICES_OBJECT, data)
    s = w.state()
    assert s.graduate is not None
    s.graduate.prices_sha256 = pr.sha256(data)
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    assert send(w, "5").trip_level == 50
    assert "MiBy" in w.logger.find("graduate-prices-missing")[0]["error"]


def test_a_prices_object_without_a_cloud_run_price_is_no_price() -> None:
    w = grad(prices=False)
    doc = pr.loads(prices_eur())
    del doc.items["0000-0000-0005"]  # requests
    data = pr.dumps(doc)
    w.store.put(pr.PRICES_OBJECT, data)
    s = w.state()
    assert s.graduate is not None
    s.graduate.prices_sha256 = pr.sha256(data)
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    assert send(w, "5").trip_level == 50


# ---------------------------------------------------------------------------------------------
# The traffic tripwire at list prices
# ---------------------------------------------------------------------------------------------


def test_the_tripwire_compares_list_prices_with_a_share_of_the_ceiling() -> None:
    w = grad()
    s = w.state()
    s.tripwire = st.Tripwire(5, False)  # 0.5 EUR per hour
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    w.metrics.sample = TrafficSample(hosting_bytes=5 * GIB)  # 0.6735 per hour, no free tier
    out = send(w, "0.5")  # 0.5 + 14 · 0.6735 = 9.93 < 10: only the tripwire trips
    assert (out.trip_level, out.rule) == (50, "traffic-tripwire")
    tripped = w.state().tripwire.tripped
    assert (tripped.rate, tripped.threshold) == (Decimal("0.6735"), Decimal("0.5"))
    assert "EUR per hour at list prices" in tripped.detail


def test_the_tripwire_off_still_reads_the_rate() -> None:
    w = grad()
    s = w.state()
    s.tripwire = st.Tripwire(0, False)
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    w.metrics.sample = TrafficSample(hosting_bytes=3 * GIB)
    assert send(w, "6").trip_level == 50 and len(w.metrics.reads) == 1


def test_without_prices_the_tripwire_does_not_trip() -> None:
    w = grad(prices=False)
    w.metrics.sample = TrafficSample(hosting_bytes=500 * GIB)
    assert send(w, "0.01").trip_level == 0


# ---------------------------------------------------------------------------------------------
# on_ceiling = alert
# ---------------------------------------------------------------------------------------------


def test_alert_closes_nothing_and_records_the_ceiling_once() -> None:
    w = grad(st.ON_CEILING_ALERT)
    w.metrics.sample = TrafficSample(hosting_bytes=500 * GIB)  # the tripwire stays quiet too
    out = send(w, "10.5")
    assert (out.trip_level, out.level) == (0, 100)
    assert closing_ops(w) == [] and w.billing.unlinks == 0
    g = w.state().graduate
    assert g is not None and g.ceiling_alert == st.CeilingAlert(
        NOV, Decimal("10.5"), "2026-11-20T10:00:00Z")
    writes = len(w.store.state_writes())
    w.clock.advance(minutes=20)
    send(w, "10.5")  # the same spend again: no write
    assert len(w.store.state_writes()) == writes
    send(w, "11")
    g = w.state().graduate
    assert g is not None and g.ceiling_alert is not None
    assert (g.ceiling_alert.cost, g.ceiling_alert.at) == (Decimal("11"), "2026-11-20T10:20:00Z")
    assert w.state().trip_level == 0 and closing_ops(w) == []
    assert w.logger.find("ceiling", "alert-only")


def test_alert_below_the_ceiling_records_nothing() -> None:
    w = grad(st.ON_CEILING_ALERT)
    out = send(w, "1")
    s = w.state()
    assert (out.trip_level, out.level) == (0, 0)
    assert s.graduate is not None and s.graduate.ceiling_alert is None
    assert s.last_interval_seen == NOV and w.logger.find("ceiling") == []


def test_alert_ignores_test_messages_incidents_and_other_currencies() -> None:
    w = grad(st.ON_CEILING_ALERT)
    send(w, "5", attributes={**OWN_BUDGET, "zcd_test": "1"})
    data = budget_json("50", budget="10")
    data["currencyCode"] = "USD"
    w.deliver(envelope(data, attributes=OWN_BUDGET, publish_time=st.format_ts(w.clock.now())))
    out = w.deliver(incident_push())
    assert out.rule == "ceiling-alert-only"
    s = w.state()
    assert s.trip_level == 0 and s.graduate is not None and s.graduate.ceiling_alert is None
    assert closing_ops(w) == []


def test_a_closed_incident_changes_nothing_for_a_graduated_app() -> None:
    w = grad()
    assert w.deliver(incident_push("closed")).rule == "incident-closed"
    assert w.deliver(incident_push()).trip_level == 50  # stop: an open incident trips


# ---------------------------------------------------------------------------------------------
# The goldens of schema 2 pass level()
# ---------------------------------------------------------------------------------------------


def _golden(name: str) -> st.KillSwitchState:
    return st.loads((STATE_DIR / f"{name}.json").read_bytes())


def _message(cost: str, at: str) -> BudgetMessage:
    return BudgetMessage("1", ts(at), at, NOV, st.parse_ts(NOV), Decimal(cost), Decimal(10),
                         None, "EUR", False, GRADUATE_BUDGET_ID)


def _ceiling(s: st.KillSwitchState) -> Ceiling:
    assert s.graduate is not None
    return Ceiling(s.graduate.ceiling, s.graduate.fixed_monthly, Decimal(0))


def test_graduate_goldens_agree_with_level() -> None:
    tripped = _golden("graduate_tripped50")
    assert tripped.tripped_at is not None
    assert level(_message("9", tripped.tripped_at), tripped.ack, _ceiling(tripped)).level == \
        tripped.trip_level == 50
    unlink = _golden("graduate_unlink")
    assert unlink.tripped_at is not None
    assert level(_message("10.5", unlink.tripped_at), unlink.ack, _ceiling(unlink)).level == \
        unlink.trip_level == 100
    alert = _golden("graduate_alert")
    assert alert.graduate is not None and alert.graduate.ceiling_alert is not None
    recorded = alert.graduate.ceiling_alert
    assert level(_message(st.money_str(recorded.cost), recorded.at), alert.ack,
                 _ceiling(alert)).level >= 50 and alert.trip_level == 0
    fresh = _golden("graduate_fresh")
    assert level(_message("0", "2026-11-20T10:00:00Z"), fresh.ack, _ceiling(fresh)).level == 0


# ---------------------------------------------------------------------------------------------
# Property: without trusted graduate settings, half of the ceiling always closes
# ---------------------------------------------------------------------------------------------

FAILURES = ("state-lost", "prices-missing", "prices-other", "metrics-error", "no-metrics",
            "firestore-unpriced")


def _break(w: World, failure: str) -> None:
    if failure == "state-lost":  # no state object, no mirrors of the ceiling: rebuilt as schema 1
        del w.store.objects[st.STATE_OBJECT]
    elif failure == "prices-missing":
        del w.store.objects[pr.PRICES_OBJECT]
    elif failure == "prices-other":
        w.store.put(pr.PRICES_OBJECT, prices_usd_full())
    elif failure == "metrics-error":
        w.metrics.error = PortError("503 from Monitoring", status=503)
    elif failure == "no-metrics":
        w.metrics = None  # type: ignore[assignment]
    else:
        w.metrics.sample = TrafficSample(firestore_deletes=1)


@settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(failure=hs.sampled_from(FAILURES),
       share=hs.decimals(min_value="0.5", max_value="2", places=3),
       fixed=hs.sampled_from(["0", "3", "9.99"]),
       day=hs.integers(min_value=1, max_value=29),
       on_ceiling=hs.sampled_from([st.ON_CEILING_STOP, st.ON_CEILING_UNLINK]))
def test_half_of_the_ceiling_closes_without_trusted_settings(
        failure: str, share: Decimal, fixed: str, day: int, on_ceiling: str) -> None:
    noon = st.parse_ts(NOV) + timedelta(days=day - 1, hours=5)
    w = grad(on_ceiling, fixed=fixed, now=st.format_ts(noon))
    _break(w, failure)
    cost = st.money_str(Decimal(10) * share)
    out = send(w, cost)
    assert out.trip_level is not None and out.trip_level >= 50, (failure, cost, out)
    assert w.open_services() == set()


def test_without_prices_the_fixed_cost_still_due_closes() -> None:
    """3 of the ceiling 10 spent on Nov 3, 8 of fixed cost still to come: the ceiling threshold
    is reached without any spend rate, and a missing prices object must not hide it."""
    for prices in (True, False):
        w = grad(fixed="8", prices=prices, now="2026-11-03T10:00:00Z")
        out = send(w, "3")
        assert (out.trip_level, out.rule) == (50, "graduate"), prices
        assert w.open_services() == set()


@settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(failure=hs.sampled_from([f for f in FAILURES if f != "state-lost"]),
       cost=hs.decimals(min_value=0, max_value="9.99", places=2),
       fixed=hs.sampled_from(["0", "3", "8", "9.99"]),
       day=hs.integers(min_value=1, max_value=29))
def test_without_a_spend_rate_the_level_is_never_below_the_threshold_at_rate_zero(
        failure: str, cost: Decimal, fixed: str, day: int) -> None:
    noon = st.parse_ts(NOV) + timedelta(days=day - 1, hours=5)
    w = grad(fixed=fixed, now=st.format_ts(noon))
    _break(w, failure)
    out = send(w, st.money_str(cost))
    floor = ceiling_level(cost, Decimal(fixed), st.parse_ts(NOV), noon, Decimal(0),
                          Decimal(10))
    assert out.trip_level is not None and out.trip_level >= floor, (failure, cost, out)


_money = hs.decimals(min_value=0, max_value=100, places=2)


@settings(max_examples=400, deadline=None)
@given(cost=_money, budget=_money, fixed=_money,
       ceiling=hs.decimals(min_value="0.01", max_value=100, places=2),
       seconds=hs.integers(min_value=-86400, max_value=31 * 86400),
       acked=hs.sampled_from([None, "0", "5", "50"]))
def test_the_fallback_level_is_never_below_the_ceiling_level_at_rate_zero(
        cost: Decimal, budget: Decimal, fixed: Decimal, ceiling: Decimal, seconds: int,
        acked: str | None) -> None:
    at = st.parse_ts(NOV) + timedelta(seconds=seconds)
    msg = _message(st.money_str(cost), st.format_ts(at))
    msg = dataclasses.replace(msg, budget=budget)
    ack = None if acked is None else st.Ack(
        mode=st.MODE_REARM, acked_through_interval=NOV, tripped_level=50,
        cost_at_ack={NOV: Decimal(acked)})
    got = ceiling_fallback_level(msg, ack, ceiling, fixed)
    assert got.level >= level(msg, ack, Ceiling(ceiling, fixed, Decimal(0))).level
    smaller = min(budget, ceiling) if budget > 0 else ceiling
    budget_rule = level(dataclasses.replace(msg, budget=smaller), ack)
    assert got.level >= budget_rule.level


def test_a_refused_state_write_records_the_ceiling_level_in_the_history() -> None:
    w = grad(fixed="8")

    def refused(name: str, data: bytes) -> Exception | None:
        if name == st.STATE_OBJECT:
            return PortError("403 retention policy", status=403)
        return None

    w.store.write_error = refused
    out = send(w, "9")  # 9 + the fixed cost still due: level 50, closed without a record
    assert out.level == 50 and out.rule == "graduate" and w.open_services() == set()
    w.clock.advance(minutes=20)
    w.store.write_error = refused
    out = send(w, "6")  # 6 + 2.7 < 10: 0 under the ceiling (3 under the budget rule)
    assert out.level == 0 and out.rule == "graduate"
    assert [e["level"] for e in w.history()] == [50, 0]


def _monitoring(w: World) -> FakeSession:
    """The real Cloud Monitoring adapter over a fake session that sees no traffic."""
    session = FakeSession()
    session.on("GET", f"/v3/projects/{PROJECT}/timeSeries", resp(200, {}))
    adapter = actions.CloudMonitoring(session, PROJECT, sleep=lambda s: None)
    w.metrics = adapter  # type: ignore[assignment]
    return session


def test_a_schema_1_project_reads_only_the_five_original_series() -> None:
    w = World.standard(hard_stop="off")
    session = _monitoring(w)
    assert w.send("0.01").trip_level == 0
    filters = sorted(call.params["filter"] for call in session.calls)
    assert filters == sorted(actions.TRAFFIC_FILTERS.values())
    assert not any("firestore" in f for f in filters)


def test_a_graduated_project_also_reads_the_firestore_operations() -> None:
    w = grad()
    session = _monitoring(w)
    assert send(w, "6").trip_level == 0
    filters = sorted(call.params["filter"] for call in session.calls)
    assert filters == sorted([*actions.TRAFFIC_FILTERS.values(),
                              *actions.FIRESTORE_FILTERS.values()])
    assert all("_ops_count" in f for f in actions.FIRESTORE_FILTERS.values())
