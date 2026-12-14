"""The ceiling threshold of a graduated app: the formulas, the cases shared with the Rust CLI
(`fixtures/graduate_levels.json`, read by `crates/zcd-core/tests/graduate_levels.rs`), and the
fail-closed properties of `level`.

Regenerate the shared cases after an intended change with
`ZCD_UPDATE_GOLDEN=1 python -m pytest tests/test_graduate_levels.py --no-cov`.
"""

from __future__ import annotations

import json
import os
import random
from datetime import timedelta
from decimal import Decimal
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as hs

from zcd_killswitch import state as st
from zcd_killswitch.reconcile import (
    BudgetMessage,
    Ceiling,
    Level,
    base_level,
    ceiling_level,
    graduate_level,
    level,
    projected_spend,
    stop_threshold,
)

from .fakes import DEC, NOV, ts

CASES = Path(__file__).parent / "fixtures" / "graduate_levels.json"

# Billing months of the cases: a 30-day month in daylight time, one that ends in standard
# time, a 31-day winter month, February, the month the clocks go forward, and an interval
# written with an offset.
INTERVALS = (NOV, DEC, "2027-01-01T08:00:00Z", "2027-02-01T08:00:00Z", "2027-03-01T08:00:00Z",
             "2026-11-01T00:00:00-07:00")


def _money(value: Decimal) -> str:
    return st.money_str(value)


def _case(cost: str, fixed: str, interval: str, at: str, rate: str, ceiling: str) -> dict:
    c, f, r, p = Decimal(cost), Decimal(fixed), Decimal(rate), Decimal(ceiling)
    i, t = st.parse_ts(interval), st.parse_ts(at)
    projected = projected_spend(c, f, i, t, r)
    return {
        "cost": cost, "fixed": fixed, "interval": interval, "at": at, "rate": rate,
        "ceiling": ceiling,
        "projected": None if projected is None else _money(projected),
        "threshold": stop_threshold(c, f, i, t, r, p),
        "level": ceiling_level(c, f, i, t, r, p),
    }


def _random_amount(rng: random.Random, digits: int, high: int) -> str:
    return _money(Decimal(rng.randint(0, high * 10**digits)) / Decimal(10) ** digits)


def shared_cases() -> list[dict]:
    """Hand-picked edges, then a seeded grid around the threshold."""
    cases = [
        # F = 7.3 is 0.01 an hour. 346 hours before the end of November plus the 14 hours of
        # billing delay: 360 hours, 3.6 of F still due, 8 in all.
        _case("4.4", "7.3", NOV, "2026-11-16T22:00:00Z", "0", "8"),
        _case("4.4", "7.3", NOV, "2026-11-16T22:00:00Z", "0", "8.000000000000000001"),
        # One second later the share is just under 3.6.
        _case("4.4", "7.3", NOV, "2026-11-16T22:00:01Z", "0", "8"),
        # A fraction of a second counts as the whole second before it.
        _case("4.4", "7.3", NOV, "2026-11-16T22:00:00.999Z", "0", "8"),
        # Before the month the whole month counts: 721 hours of November, 7.21.
        _case("1", "7.3", NOV, "2026-10-20T00:00:00Z", "0", "8.21"),
        _case("1", "7.3", NOV, "2026-10-20T00:00:00Z", "0", "8.210000000000000001"),
        # At the end of the month 14 hours are still due, from 14 hours after it none.
        _case("8.99", "8", NOV, "2026-12-01T08:00:00Z", "0", "9"),
        _case("8.99", "8", NOV, "2026-12-01T22:00:00Z", "0", "9"),
        _case("8.99", "8", NOV, "2027-01-15T00:00:00Z", "0", "9"),
        # 14 hours of the rate.
        _case("6", "0", NOV, "2026-11-20T10:00:00Z", "0.25", "9.5"),
        _case("6", "0", NOV, "2026-11-20T10:00:00Z", "0.25", "9.500000000000000001"),
        # The cost alone: 100 at the ceiling, never below.
        _case("10", "0", NOV, "2026-11-20T10:00:00Z", "0", "10"),
        _case("9.999999999999999999", "0", NOV, "2026-11-20T10:00:00Z", "0", "10"),
        _case("0", "0", NOV, "2026-11-20T10:00:00Z", "0", "0.01"),
        # Currencies without and with three minor digits.
        _case("1200", "800", DEC, "2026-12-10T00:00:00Z", "12", "2000"),
        _case("12.345", "3.5", DEC, "2026-12-30T23:59:59+09:00", "0.001", "15"),
        # The share of F is rounded up to 10^-18.
        _case("0", "1", NOV, "2026-11-20T10:00:00Z", "0", "0.4"),
        _case("0", "0.000000000000000001", NOV, "2026-11-30T00:00:00Z", "0",
              "0.000000000000000001"),
        # A share of F beyond the CLI's 128-bit arithmetic counts as the threshold reached.
        _case("1", "99999999999999999999", NOV, "2026-11-02T00:00:00Z", "0",
              "99999999999999999999.999999999999999999"),
        # The offset form of an interval is the same month.
        _case("4.4", "7.3", "2026-11-01T00:00:00-07:00", "2026-11-16T22:00:00Z", "0", "8"),
    ]
    rng = random.Random(20261213)
    for _ in range(240):
        interval = rng.choice(INTERVALS)
        start = st.parse_ts(interval)
        at = start + timedelta(seconds=rng.randint(-3 * 86400, 34 * 86400),
                               microseconds=rng.choice([0, 0, 1, 500_000, 999_999]))
        at_text = at.strftime("%Y-%m-%dT%H:%M:%S") + (
            f".{at.microsecond:06d}Z" if at.microsecond else "Z")
        digits = rng.choice([0, 2, 2, 3, 6, 18])
        cost = _random_amount(rng, digits, 50)
        fixed = rng.choice(["0", _random_amount(rng, digits, 40)])
        rate = rng.choice(["0", _random_amount(rng, min(digits + 2, 18), 3)])
        projected = projected_spend(Decimal(cost), Decimal(fixed), start, at, Decimal(rate))
        assert projected is not None
        # Ceilings at, just above and just below the projected spend, and anywhere.
        step = Decimal(10) ** -18
        ceiling = rng.choice([projected, projected + step, projected - step,
                              Decimal(rng.randint(1, 100))])
        if ceiling <= 0:
            ceiling = Decimal(1)
        cases.append(_case(cost, fixed, interval, at_text, rate, _money(ceiling)))
    return cases


def test_shared_cases_are_reproduced() -> None:
    produced = (json.dumps(shared_cases(), indent=2, sort_keys=True) + "\n").encode()
    if os.environ.get("ZCD_UPDATE_GOLDEN") == "1":
        CASES.write_bytes(produced)
    assert produced == CASES.read_bytes()


def test_shared_cases_cover_every_level_and_the_overflow() -> None:
    cases = json.loads(CASES.read_bytes())
    assert {case["level"] for case in cases} == {0, 50, 100}
    assert any(case["projected"] is None and case["level"] == 50 for case in cases)
    # Some cases sit exactly on the threshold, some one step below it.
    assert any(case["projected"] == case["ceiling"] for case in cases)
    assert sum(case["threshold"] is False for case in cases) >= 30


# ---------------------------------------------------------------------------------------------
# The formulas against hand-computed values
# ---------------------------------------------------------------------------------------------


def test_projection_counts_the_rest_of_the_month_and_fourteen_hours() -> None:
    nov = st.parse_ts(NOV)
    # F is a cost per 730 hours. The November 2026 billing month lasts 721 hours (the clocks go
    # back on Nov 1): at its start 721/730 of F counts, rounded up.
    assert projected_spend(Decimal(0), Decimal(30), nov, nov, Decimal(0)) == \
        Decimal("29.630136986301369864")
    assert Decimal("29.630136986301369863") < Decimal(30 * 721) / Decimal(730) \
        < Decimal("29.630136986301369864")
    # 346 hours before its end, plus the 14 hours of billing delay: 360/730 of F.
    assert projected_spend(Decimal(0), Decimal(30), nov, ts("2026-11-16T22:00:00Z"),
                           Decimal(0)) == Decimal("14.794520547945205480")
    assert Decimal("14.794520547945205479") < Decimal(30 * 360) / Decimal(730) \
        < Decimal("14.794520547945205480")
    assert projected_spend(Decimal(2), Decimal(0), nov, nov, Decimal("0.5")) == Decimal(9)
    # December ends in standard time: 24 hours before its end, 38 hours of F still count.
    dec = st.parse_ts(DEC)
    assert projected_spend(Decimal(0), Decimal(73), dec, ts("2026-12-31T08:00:00Z"),
                           Decimal(0)) == Decimal("3.8")
    # 14 hours after the end nothing is due any more; one second before, one second of F.
    assert projected_spend(Decimal(1), Decimal(73), dec, ts("2027-01-01T22:00:00Z"),
                           Decimal(0)) == Decimal(1)
    assert projected_spend(Decimal(1), Decimal("2628"), dec, ts("2027-01-01T21:59:59Z"),
                           Decimal(0)) == Decimal("1.001")


def test_ceiling_level_uses_the_cost_for_100_and_the_projection_for_50() -> None:
    nov, at = st.parse_ts(NOV), ts("2026-11-20T10:00:00Z")
    assert ceiling_level(Decimal(10), Decimal(0), nov, at, Decimal(0), Decimal(10)) == 100
    assert ceiling_level(Decimal(9), Decimal(8), nov, at, Decimal(0), Decimal(10)) == 50
    assert ceiling_level(Decimal(6), Decimal(0), nov, at, Decimal(0), Decimal(10)) == 0
    assert ceiling_level(Decimal(6), Decimal(0), nov, at, Decimal("0.3"), Decimal(10)) == 50


# ---------------------------------------------------------------------------------------------
# level() with a ceiling
# ---------------------------------------------------------------------------------------------


def _msg(cost: str, *, budget: str = "10", interval: str = NOV,
         at: str = "2026-11-20T10:00:00Z", threshold: str | None = None) -> BudgetMessage:
    return BudgetMessage(
        message_id="1", publish_time=st.parse_ts(at), publish_time_raw=at,
        interval_raw=interval, interval=st.parse_ts(interval), cost=Decimal(cost),
        budget=Decimal(budget), threshold=None if threshold is None else Decimal(threshold),
        currency="EUR", is_test=False)


CEILING = Ceiling(Decimal(10), Decimal(0), Decimal(0))


def test_only_the_base_level_changes() -> None:
    # Half of the budget closes in the base rule, not under a ceiling with nothing else due.
    assert level(_msg("6"), None) == base_level(_msg("6"))
    assert level(_msg("6"), None, CEILING) == graduate_level(_msg("6"), CEILING)
    assert level(_msg("6"), None, CEILING).level == 0
    assert level(_msg("10"), None, CEILING).level == 100
    # `alertThresholdExceeded` · budgetAmount counts as spend when it is higher.
    assert level(_msg("6", threshold="1"), None, CEILING).level == 100
    # budgetAmount 0 does not stop a graduated app: the ceiling comes from the state.
    assert level(_msg("10", budget="0"), None, CEILING).level == 100


def test_acknowledged_intervals_keep_their_rules() -> None:
    oct_ = st.previous_interval_start(NOV)
    rearm = st.Ack(mode=st.MODE_REARM, acked_through_interval=NOV, tripped_level=50,
                   cost_at_ack={NOV: Decimal(6), oct_: Decimal(9)})
    # Current interval: the ceiling threshold of the current spend.
    assert level(_msg("6"), rearm, CEILING) == Level(0, "graduate-rearm")
    assert level(_msg("10"), rearm, CEILING) == Level(100, "graduate-rearm")
    # A late October message without growth never closes; with growth it is judged.
    assert level(_msg("9", interval=oct_), rearm, CEILING) == Level(0, "rearm-prior-no-growth")
    assert level(_msg("10", interval=oct_), rearm, CEILING).level == 100
    # Older than every recorded cost: logged only.
    old = "2026-09-01T07:00:00Z"
    assert level(_msg("50", interval=old), rearm, CEILING) == Level(0, "acked-old-interval")
    # An acknowledged interval without a recorded cost: the ceiling threshold.
    bare = st.Ack(mode=st.MODE_REARM, acked_through_interval=NOV, tripped_level=50)
    assert level(_msg("10"), bare, CEILING) == Level(100, "acked-interval-without-cost")
    # A newer interval than the ack: plain ceiling threshold.
    assert level(_msg("10", interval=DEC, at="2026-12-02T00:00:00Z"), rearm,
                 CEILING) == Level(100, "graduate")
    raised = st.Ack(mode=st.MODE_RAISE_BUDGET, acked_through_interval=NOV, tripped_level=100,
                    cost_at_ack={NOV: Decimal(12)}, budget_amount=Decimal(20),
                    raised_at="2026-11-20T09:00:00Z")
    assert level(_msg("12"), raised, CEILING) == Level(0, "raise-budget-no-growth")
    assert level(_msg("12.5"), raised, CEILING) == Level(100, "raise-budget")


_amounts = hs.decimals(min_value=0, max_value=1000, places=2, allow_nan=False,
                       allow_infinity=False)


@settings(max_examples=300, deadline=None)
@given(cost=_amounts, fixed=_amounts, rate=hs.decimals(min_value=0, max_value=10, places=4),
       ceiling=hs.decimals(min_value="0.01", max_value=1000, places=2),
       seconds=hs.integers(min_value=-86400, max_value=31 * 86400), more=_amounts)
def test_the_ceiling_level_is_monotone(cost: Decimal, fixed: Decimal, rate: Decimal,
                                       ceiling: Decimal, seconds: int, more: Decimal) -> None:
    nov = st.parse_ts(NOV)
    at = nov + timedelta(seconds=seconds)

    def lvl(c: Decimal = cost, f: Decimal = fixed, r: Decimal = rate,
            t: timedelta = timedelta(0)) -> int:
        return ceiling_level(c, f, nov, at + t, r, ceiling)

    base = lvl()
    assert lvl(c=cost + more) >= base
    assert lvl(f=fixed + more) >= base
    assert lvl(r=rate + more) >= base
    # Later in the month less of F is still due.
    assert lvl(t=timedelta(hours=1)) <= base or cost >= ceiling
    # At or above the ceiling the level is the base rule's 100.
    if cost >= ceiling:
        assert base == 100


@settings(max_examples=300, deadline=None)
@given(ceiling=hs.decimals(min_value="0.02", max_value=1000, places=2),
       share=hs.decimals(min_value="0.5", max_value=3, places=3),
       seconds=hs.integers(min_value=0, max_value=30 * 86400))
def test_without_a_ceiling_half_of_the_budget_closes(ceiling: Decimal, share: Decimal,
                                                     seconds: int) -> None:
    """No graduate settings (the state was rebuilt without them): the base rule of the
    budget, whose amount is the ceiling, closes at half of it."""
    at = st.format_ts(st.parse_ts(NOV) + timedelta(seconds=seconds))
    msg = _msg(st.money_str(ceiling * share), budget=st.money_str(ceiling), at=at)
    assert level(msg, None).level >= 50
    assert level(msg, None, Ceiling(ceiling, Decimal(0), Decimal(0))).level >= \
        (100 if share >= 1 else 0)
