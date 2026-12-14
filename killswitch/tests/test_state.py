"""State contract (Python side): schema, golden files, canonical JSON, corruption, rebuild,
history helpers."""

from __future__ import annotations

import json
import random
import re
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as hs
from jsonschema import Draft202012Validator

from zcd_killswitch import state as st

from .golden import (
    BREAKAGES,
    CORRUPT_PREFIX,
    CORRUPT_SCENARIOS,
    GOLDEN_DIR,
    GRADUATE_CORPUS,
    SCENARIOS,
)

SCHEMA_PATH = Path(__file__).parent.parent / "schema" / "state.schema.json"
GOLDEN_NAMES = sorted(SCENARIOS)
CORRUPT_NAMES = sorted(CORRUPT_SCENARIOS)


@pytest.fixture(scope="module")
def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def test_every_golden_file_has_a_scenario() -> None:
    assert sorted(p.stem for p in GOLDEN_DIR.glob("*.json")) == sorted(GOLDEN_NAMES
                                                                       + CORRUPT_NAMES)
    assert all(n.startswith(CORRUPT_PREFIX) for n in CORRUPT_NAMES)
    assert not any(n.startswith(CORRUPT_PREFIX) for n in GOLDEN_NAMES)


@pytest.mark.parametrize("name", CORRUPT_NAMES)
def test_corrupt_golden_is_refused_by_reader_and_schema(validator: Draft202012Validator,
                                                         name: str) -> None:
    raw = (GOLDEN_DIR / f"{name}.json").read_bytes()
    assert list(validator.iter_errors(json.loads(raw)))
    with pytest.raises(st.StateCorrupt, match="schema"):
        st.loads(raw)


@pytest.mark.parametrize("name", GOLDEN_NAMES)
def test_golden_validates_against_schema(validator: Draft202012Validator, name: str) -> None:
    data = json.loads((GOLDEN_DIR / f"{name}.json").read_text())
    errors = sorted(validator.iter_errors(data), key=str)
    assert not errors, [e.message for e in errors]


@pytest.mark.parametrize("name", GOLDEN_NAMES)
def test_golden_round_trips_canonically(name: str) -> None:
    raw = (GOLDEN_DIR / f"{name}.json").read_bytes()
    assert st.dumps(st.loads(raw)) == raw
    assert raw.endswith(b"}\n") and b"\n  \"ack\"" in raw  # sorted keys, 2-space indent


def test_python_validation_agrees_with_schema_on_bad_states(
        validator: Draft202012Validator) -> None:
    base = json.loads((GOLDEN_DIR / "tripped50.json").read_text())
    mutations = [
        lambda d: d.update(trip_level=75),
        lambda d: d.update(schema=2),
        lambda d: d.update(extra=1),
        lambda d: d.update(intent=None),  # level 50 needs an intent
        lambda d: d["intent"]["services"].update(x="INGRESS_TRAFFIC_INTERNAL_ONLY"),
        lambda d: d["intent"].update(status="weird"),
        lambda d: d["intent"].update(unlink_requested_at="soon"),
        lambda d: d["intent"].update(unlink_requested_at=""),
        lambda d: d["intent"].pop("unlink_requested_at"),
        lambda d: d.update(ack={"mode": "rearm", "acked_through_interval": None,
                                "tripped_level": 50, "cost_at_ack": {"2026-11-01T07:00:00Z": 0.5},
                                "budget_amount": None, "raised_at": None}),
        lambda d: d.update(ack={"mode": "raise_budget", "acked_through_interval": None,
                                "tripped_level": 50, "cost_at_ack": {}, "budget_amount": None,
                                "raised_at": None}),
        lambda d: d["hard_stop"].update(mode="maybe"),
        lambda d: d.update(tripped_at="yesterday"),
        lambda d: d.update(rebuilt="no"),
    ]
    for mutate in mutations:
        doc = json.loads(json.dumps(base))
        mutate(doc)
        assert list(validator.iter_errors(doc)), doc
        with pytest.raises(st.StateCorrupt):
            st.from_dict(doc)


@pytest.mark.parametrize("data", [
    b"", b"{", b"\xff\xfe", b"[]", b"null", b'{"schema": 1}',
    b'{"trip_level": NaN}',
])
def test_unparseable_state_is_corrupt(data: bytes) -> None:
    with pytest.raises(st.StateCorrupt):
        st.loads(data)


@pytest.mark.parametrize(("value", "text"), [
    (Decimal("0"), "0"), (Decimal("-0"), "0"), (Decimal("0.550"), "0.55"), (Decimal("1.00"), "1"),
    (Decimal("1E+2"), "100"), (Decimal("0.02"), "0.02"), (Decimal("-0.5"), "-0.5"),
])
def test_money_is_canonical_decimal_string(value: Decimal, text: str) -> None:
    assert st.money_str(value) == text
    assert st.parse_money(text) == value


@pytest.mark.parametrize("bad", ["0.50", "1e2", "01", "-0", ".5", "", "1\n", "0.5\n", 0.5, None])
def test_non_canonical_money_is_rejected(bad: object) -> None:
    with pytest.raises(st.StateCorrupt):
        st.parse_money(bad)


def test_money_rejects_non_finite() -> None:
    with pytest.raises(ValueError):
        st.money_str(Decimal("NaN"))


def test_billing_month_uses_pacific_time() -> None:
    assert st.billing_month("2026-11-01T07:00:00Z") == "2026-11"  # interval start of real budget messages
    assert st.billing_month("2026-12-01T08:00:00Z") == "2026-12"  # PST
    assert st.billing_month("2026-11-01T06:59:59Z") == "2026-10"
    assert st.history_object_name("2026-11-01T07:00:00Z") == "history/2026-11.jsonl"


def test_billing_interval_start_of_a_moment() -> None:
    start = st.billing_interval_start(st.parse_ts("2026-11-20T10:00:00Z"))
    assert st.format_ts(start) == "2026-11-01T07:00:00Z"
    start = st.billing_interval_start(st.parse_ts("2026-12-01T07:30:00Z"))  # 23:30 PST, Nov 30
    assert st.format_ts(start) == "2026-11-01T07:00:00Z"


def test_previous_interval_start_crosses_dst_and_year() -> None:
    assert st.previous_interval_start("2026-11-01T07:00:00Z") == "2026-10-01T07:00:00Z"
    assert st.previous_interval_start("2026-12-01T08:00:00Z") == "2026-11-01T07:00:00Z"
    assert st.previous_interval_start("2027-01-01T08:00:00Z") == "2026-12-01T08:00:00Z"


def test_parse_ts_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        st.parse_ts("2026-11-01")
    with pytest.raises(ValueError):
        st.parse_ts(None)  # type: ignore[arg-type]


def test_rebuild_without_mirror_but_with_closed_evidence_is_50() -> None:
    s = st.rebuild_state(project_id="p", ks_level_label=None, hard_stop_label=None,
                         prev_ingress_labels={"svc": "all", "bad": "internal", "junk": "zzz"},
                         disabled_sites=[])
    assert (s.trip_level, s.rebuilt, s.hard_stop.mode) == (50, True, "off")
    assert s.intent is not None and s.intent.services == {"svc": st.INGRESS_ALL}
    assert s.intent.billing_account is None  # unlink needs a fresh intent record


def test_rebuild_with_nothing_is_level_0_without_intent() -> None:
    s = st.rebuild_state(project_id="p", ks_level_label="garbage", hard_stop_label="on",
                         prev_ingress_labels={}, disabled_sites=[])
    assert (s.trip_level, s.intent, s.hard_stop.mode) == (0, None, "on")
    st.loads(st.dumps(s))


def test_history_append_dedups_by_content_and_keeps_bad_lines() -> None:
    rec = st.HistoryRecord("2026-11-01T07:00:00Z", Decimal("0.02"), Decimal("0.01"),
                           Decimal("1"), "EUR", "1", "2026-11-08T21:40:21.556Z", 100, False,
                           "2026-11-08T21:40:22Z")
    first = st.history_append(b"not json\n", rec)
    assert first is not None and first.startswith(b"not json\n")
    assert st.history_append(first, rec) is None
    other = st.HistoryRecord(**{**rec.__dict__, "cost": Decimal("0.03")})
    assert st.history_append(first.rstrip(b"\n"), other) is not None
    assert st.max_cost(st.history_entries(first), "2026-11-01T07:00:00Z") == Decimal("0.02")
    assert st.max_cost([{"interval": "x"}], "2026-11-01T07:00:00Z") is None


def test_ingress_label_codec_matches_rust() -> None:
    assert st.encode_ingress_label(st.INGRESS_ALL) == "all"
    assert st.encode_ingress_label(st.INGRESS_INTERNAL_LB) == "internal-and-cloud-load-balancing"
    assert st.encode_ingress_label("INGRESS_TRAFFIC_UNSPECIFIED") == "all"
    assert st.decode_ingress_label("internal") == st.INGRESS_INTERNAL
    assert st.decode_ingress_label(None) is None
    assert st.normalize_prior_ingress("INGRESS_TRAFFIC_UNSPECIFIED") == st.INGRESS_ALL


def test_max_cost_ignores_synthetic_test_records() -> None:
    """`zcd killswitch test` costs are made up: they never feed `cost_at_ack`."""
    interval = "2026-11-01T07:00:00Z"
    real = st.HistoryRecord(interval, Decimal("0.10"), Decimal("1"), None, "EUR", "m1",
                            "2026-11-02T00:00:00Z", 0, False, "2026-11-02T00:00:01Z")
    fake = st.HistoryRecord(interval, Decimal("0.50"), Decimal("1"), Decimal("0.5"), "EUR", "m2",
                            "2026-11-02T01:00:00Z", 50, True, "2026-11-02T01:00:01Z")
    entries = st.history_entries(real.to_line() + fake.to_line())
    assert st.max_cost(entries, interval) == Decimal("0.10")
    only_fake = st.history_entries(fake.to_line())
    assert st.max_cost(only_fake, interval) is None


def test_test_record_does_not_hide_a_real_record_with_the_same_cost() -> None:
    interval = "2026-11-01T07:00:00Z"
    fake = st.HistoryRecord(interval, Decimal("0.50"), Decimal("1"), Decimal("0.5"), "EUR", "m2",
                            "2026-11-02T01:00:00Z", 50, True, "2026-11-02T01:00:01Z")
    real = st.HistoryRecord(**{**fake.__dict__, "test": False, "message_id": "m3"})
    assert fake.key != real.key
    grown = st.history_append(fake.to_line(), real)
    assert grown is not None
    assert st.max_cost(st.history_entries(grown), interval) == Decimal("0.50")


def test_schema_must_be_the_integer_1_like_rust() -> None:
    """`1.0` (and `true`) are not schema 1; the Rust reader refuses them too."""
    doc = json.loads((GOLDEN_DIR / "fresh.json").read_text())
    assert st.from_dict(doc).schema == 1
    for bad in (1.0, True, "1"):
        doc["schema"] = bad
        with pytest.raises(st.StateCorrupt, match="schema"):
            st.from_dict(doc)
    raw = (GOLDEN_DIR / "fresh.json").read_bytes().replace(b'"schema": 1,', b'"schema": 1.0,')
    with pytest.raises(st.StateCorrupt):
        st.loads(raw)


@pytest.mark.parametrize(("label", "level"), [("0", 50), ("50", 50), ("100", 100), (None, 50)])
def test_rebuild_evidence_wins_over_a_lower_mirror(label: str | None, level: int) -> None:
    """Level = max(valid mirror, 50 if anything is still closed)."""
    s = st.rebuild_state(project_id="p", ks_level_label=label, hard_stop_label=None,
                         prev_ingress_labels={}, disabled_sites=["zcd-home"])
    assert s.trip_level == level and s.intent is not None
    assert set(s.intent.sites) == {"zcd-home"}


def test_rebuild_trusts_a_valid_mirror_without_evidence() -> None:
    s = st.rebuild_state(project_id="p", ks_level_label="100", hard_stop_label=None,
                         prev_ingress_labels={}, disabled_sites=[])
    assert s.trip_level == 100 and s.intent is not None and not s.intent.services


PACIFIC_FIXTURE = Path(__file__).parent / "fixtures" / "pacific_month_starts.txt"


def test_billing_month_starts_match_the_shared_fixture() -> None:
    """`pacific_month_starts.txt` (1970–2100) is shared with the Rust revive: every
    line must be reproduced by the Python billing-month functions."""
    rows = [line.split() for line in PACIFIC_FIXTURE.read_text().splitlines()
            if line and not line.startswith("#")]
    assert len(rows) == (2100 - 1970 + 1) * 12
    assert rows[0][0] == "1970-01" and rows[-1][0] == "2100-12"
    previous: str | None = None
    for month, start in rows:
        moment = st.parse_ts(start)
        assert st.format_ts(st.billing_interval_start(moment)) == start, month
        assert st.billing_month(start) == month
        assert st.history_object_name(start) == f"history/{month}.jsonl"
        if previous is not None:
            # The second before a month starts belongs to the previous month.
            last_second = moment - timedelta(seconds=1)
            assert st.format_ts(st.billing_interval_start(last_second)) == previous, month
            assert st.previous_interval_start(start) == previous, month
        previous = start


# ---------------------------------------------------------------------------------------------
# Schema 2 (graduated app)
# ---------------------------------------------------------------------------------------------


def test_schema_follows_graduate_on_write() -> None:
    state = st.loads((GOLDEN_DIR / "graduate_fresh.json").read_bytes())
    assert state.schema == st.SCHEMA_GRADUATE and state.graduate is not None
    assert state.graduate.on_ceiling == st.ON_CEILING_STOP
    state.graduate = None  # `zcd downgrade` removes it: back to schema 1
    assert json.loads(st.dumps(state))["schema"] == st.SCHEMA_VERSION
    assert "graduate" not in json.loads(st.dumps(state))
    assert st.dumps(state) == (GOLDEN_DIR / "fresh.json").read_bytes().replace(
        b'"mode": "on"', b'"mode": "off"').replace(
        b'"consented_at": "2026-11-07T10:00:00Z"', b'"consented_at": null').replace(
        b'"consented_by": "owner@example.com"', b'"consented_by": null')


def test_dumps_refuses_a_state_the_reader_rejects() -> None:
    state = st.loads((GOLDEN_DIR / "graduate_fresh.json").read_bytes())
    assert state.graduate is not None and state.graduate.on_ceiling == st.ON_CEILING_STOP
    state.hard_stop.mode = "on"  # the hard stop goes with `unlink` only
    with pytest.raises(st.StateCorrupt, match="does not match graduate.on_ceiling"):
        st.dumps(state)
    state.hard_stop.mode = "off"
    state.trip_level = 50  # no intent recorded
    with pytest.raises(st.StateCorrupt, match="without an intent"):
        st.dumps(state)


def test_graduate_null_in_schema_1_is_absent() -> None:
    doc = json.loads((GOLDEN_DIR / "fresh.json").read_text())
    doc["graduate"] = None
    state = st.from_dict(doc)
    assert state.graduate is None and state.schema == 1


def test_fresh_state_with_graduate_is_schema_2() -> None:
    graduate = st.loads((GOLDEN_DIR / "graduate_fresh.json").read_bytes()).graduate
    state = st.fresh_state("zcd-home-4f2a1c", graduate=graduate)
    assert st.dumps(state) == (GOLDEN_DIR / "graduate_fresh.json").read_bytes()


def test_hard_stop_on_exactly_with_unlink(validator: Draft202012Validator) -> None:
    base = json.loads((GOLDEN_DIR / "graduate_fresh.json").read_text())
    for on_ceiling in st.ON_CEILING_VALUES:
        for mode in ("on", "off"):
            doc = json.loads(json.dumps(base))
            doc["graduate"]["on_ceiling"] = on_ceiling
            doc["hard_stop"]["mode"] = mode
            consistent = (mode == "on") == (on_ceiling == st.ON_CEILING_UNLINK)
            assert (not list(validator.iter_errors(doc))) is consistent, (on_ceiling, mode)
            if consistent:
                graduate = st.from_dict(doc).graduate
                assert graduate is not None and graduate.on_ceiling == on_ceiling
            else:
                with pytest.raises(st.StateCorrupt, match="hard_stop"):
                    st.from_dict(doc)


def _float_schema(doc: dict) -> bool:
    """`"schema": 2.0`: JSON Schema compares numbers by value, so only the readers refuse it."""
    return isinstance(doc.get("schema"), float)


def _corpus() -> list[dict]:
    return [json.loads(line) for line in GRADUATE_CORPUS.read_text().splitlines()]


def test_corpus_has_valid_and_broken_states() -> None:
    lines = _corpus()
    assert sum(line["ok"] for line in lines) == sum(not line["ok"] for line in lines) > 50


def test_reader_and_schema_agree_on_the_graduate_corpus(
        validator: Draft202012Validator) -> None:
    """The Rust test reads the same file: all three readers accept and refuse the same
    objects, and the accepted ones are written back byte for byte."""
    for line in _corpus():
        data = line["text"].encode()
        doc = json.loads(data)
        if not _float_schema(doc):
            assert (not list(validator.iter_errors(doc))) is line["ok"], line["text"]
        if line["ok"]:
            assert st.dumps(st.loads(data)) == data
        else:
            with pytest.raises(st.StateCorrupt):
                st.loads(data)


_money = hs.builds(lambda n, scale: st.money_str(Decimal(n) / Decimal(10) ** scale),
                   hs.integers(1, 10**12), hs.integers(0, 9))
_ts = hs.datetimes(min_value=datetime(2020, 1, 1), max_value=datetime(2040, 1, 1)).map(
    lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ"))
_graduate = hs.builds(
    st.GraduateState,
    app=hs.text(min_size=1, max_size=30).filter(lambda s: "\x00" not in s),
    ceiling=_money.map(Decimal),
    currency=hs.text("ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=3, max_size=3),
    fixed_monthly=hs.one_of(hs.just(Decimal(0)), _money.map(Decimal)),
    on_ceiling=hs.sampled_from(st.ON_CEILING_VALUES),
    budget_id=hs.text(min_size=1, max_size=40),
    prices_sha256=hs.text("0123456789abcdef", min_size=64, max_size=64),
    ceiling_alert=hs.one_of(hs.none(), hs.builds(st.CeilingAlert, interval=_ts,
                                                 cost=_money.map(Decimal), at=_ts)),
)


@settings(max_examples=200, deadline=None)
@given(graduate=_graduate, base=hs.sampled_from(GOLDEN_NAMES), breakage=hs.integers(0, 10**6))
def test_any_graduate_state_round_trips_and_breakages_are_refused(
        graduate: st.GraduateState, base: str, breakage: int) -> None:
    schema = Draft202012Validator(json.loads(SCHEMA_PATH.read_text()))
    state = st.loads((GOLDEN_DIR / f"{base}.json").read_bytes())
    state.graduate = graduate
    state.hard_stop.mode = "on" if graduate.on_ceiling == st.ON_CEILING_UNLINK else "off"
    data = st.dumps(state)
    assert st.loads(data) == state and st.dumps(st.loads(data)) == data
    doc = json.loads(data)
    assert doc["schema"] == st.SCHEMA_GRADUATE
    assert not list(schema.iter_errors(doc))
    BREAKAGES[breakage % len(BREAKAGES)](doc, random.Random(breakage))
    assert _float_schema(doc) or list(schema.iter_errors(doc))
    with pytest.raises(st.StateCorrupt):
        st.from_dict(doc)


def test_graduate_field_errors() -> None:
    base = json.loads((GOLDEN_DIR / "graduate_alert.json").read_text())
    for change, match in [
        (lambda g: g.update(ceiling="0"), "ceiling"),
        (lambda g: g.update(fixed_monthly="-1"), "fixed_monthly"),
        (lambda g: g.update(currency="eu"), "currency"),
        (lambda g: g.update(on_ceiling="pause"), "on_ceiling"),
        (lambda g: g.update(prices_sha256=None), "prices_sha256"),
        (lambda g: g.update(app=""), "app"),
        (lambda g: g["ceiling_alert"].update(at=None), "ceiling_alert"),
    ]:
        doc = json.loads(json.dumps(base))
        change(doc["graduate"])
        with pytest.raises(st.StateCorrupt, match=match):
            st.from_dict(doc)


RUST_LABELS = (Path(__file__).parent.parent.parent / "crates" / "zcd-core" / "src" / "reconcile"
               / "graduate" / "labels.rs")


def test_graduate_labels_match_the_rust_constants() -> None:
    """Same names on both sides (the Rust test checks the other direction)."""
    rust = dict(re.findall(r'pub const (LABEL_\w+|MAINTENANCE_ON): &str = "([^"]+)";',
                           RUST_LABELS.read_text()))
    assert len(rust) == 11
    for name, value in rust.items():
        assert getattr(st, name) == value, name
    assert set(st.GRADUATE_MIRROR_LABELS) == {v for k, v in rust.items()
                                              if k.startswith("LABEL_GRAD_")}
