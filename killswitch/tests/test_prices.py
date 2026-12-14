"""Prices object of a graduated app (Python side): schema, golden files, canonical JSON, the
checks a reader makes before it trusts the prices."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as hs
from jsonschema import Draft202012Validator

from zcd_killswitch import prices as pr
from zcd_killswitch import state as st

from .golden import CORRUPT_PREFIX, CORRUPT_PRICES, PRICES_DIR, PRICES_SCENARIOS, PRICES_SUMS

SCHEMA_PATH = Path(__file__).parent.parent / "schema" / "graduate-prices.schema.json"
VALID = sorted(PRICES_SCENARIOS)
CORRUPT = sorted(CORRUPT_PRICES)


@pytest.fixture(scope="module")
def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def test_every_prices_golden_has_a_scenario() -> None:
    assert sorted(p.stem for p in PRICES_DIR.glob("*.json")) == sorted(VALID + CORRUPT)
    assert all(name.startswith(CORRUPT_PREFIX) for name in CORRUPT)


@pytest.mark.parametrize("name", VALID)
def test_valid_golden_validates_and_round_trips(validator: Draft202012Validator,
                                                name: str) -> None:
    raw = (PRICES_DIR / f"{name}.json").read_bytes()
    assert not list(validator.iter_errors(json.loads(raw)))
    prices = pr.loads(raw)
    assert pr.dumps(prices) == raw
    assert pr.prices_sha256(prices) == pr.sha256(raw)
    assert f"{pr.sha256(raw)}  {name}.json\n" in PRICES_SUMS.read_text()


@pytest.mark.parametrize("name", CORRUPT)
def test_corrupt_golden_is_refused_by_reader_and_schema(validator: Draft202012Validator,
                                                         name: str) -> None:
    raw = (PRICES_DIR / f"{name}.json").read_bytes()
    with pytest.raises(pr.PricesInvalid):
        pr.loads(raw)
    if name != "corrupt_duplicate_kind":  # uniqueness of kinds: only the readers check it
        assert list(validator.iter_errors(json.loads(raw)))


def test_price_of_finds_the_item_of_a_kind() -> None:
    prices = pr.loads((PRICES_DIR / "eur.json").read_bytes())
    item = prices.price_of(pr.KIND_HOSTING_EGRESS)
    assert item is not None and item.price == Decimal("0.1347") and item.unit == "GiBy"
    assert prices.price_of(pr.KIND_SQL_INSTANCE) is None
    full = pr.loads((PRICES_DIR / "usd_full.json").read_bytes())
    assert {item.kind for item in full.items.values()} == set(pr.KINDS)


def test_checked_trusts_only_the_object_the_state_names() -> None:
    raw = (PRICES_DIR / "eur.json").read_bytes()
    digest = pr.sha256(raw)
    assert pr.checked(raw, expected_sha256=digest, currency="EUR").currency == "EUR"
    with pytest.raises(pr.PricesInvalid, match="missing"):
        pr.checked(None, expected_sha256=digest, currency="EUR")
    with pytest.raises(pr.PricesInvalid, match="sha256"):
        pr.checked(raw + b" ", expected_sha256=digest, currency="EUR")
    with pytest.raises(pr.PricesInvalid, match="64 hex"):
        pr.checked(raw, expected_sha256=digest.upper(), currency="EUR")
    with pytest.raises(pr.PricesInvalid, match="is in EUR"):
        pr.checked(raw, expected_sha256=digest, currency="USD")
    broken = b"{" + raw
    with pytest.raises(pr.PricesInvalid, match="JSON"):
        pr.checked(broken, expected_sha256=pr.sha256(broken), currency="EUR")


def test_state_goldens_name_the_eur_prices_golden() -> None:
    digest = pr.sha256((PRICES_DIR / "eur.json").read_bytes())
    state_dir = PRICES_DIR.parent / "state"
    for path in sorted(state_dir.glob("graduate_*.json")):
        graduate = st.loads(path.read_bytes()).graduate
        assert graduate is not None and graduate.prices_sha256 == digest, path.name


@pytest.mark.parametrize(("change", "match"), [
    (lambda d: d.update(extra=1), "keys"),
    (lambda d: d.update(schema=True), "schema"),
    (lambda d: d.update(fetched_at="today"), "fetched_at"),
    (lambda d: d.update(fetched_at=None), "fetched_at"),
    (lambda d: d.update(reserve_min="-1"), "reserve_min"),
    (lambda d: d.update(reserve_min=1), "reserve_min"),
    (lambda d: d.update(reserve_min="1.0"), "reserve_min"),
    (lambda d: d.update(items={}), "non-empty"),
    (lambda d: d.update(items=[]), "non-empty"),
    (lambda d: d["items"].update({"bad/sku": d["items"]["0000-0000-0001"]}), "SKU"),
    (lambda d: d["items"]["0000-0000-0001"].update(kind="gpu"), "kind"),
    (lambda d: d["items"]["0000-0000-0001"].update(unit=""), "unit"),
    (lambda d: d["items"]["0000-0000-0001"].update(price="1.50"), "price"),
    (lambda d: d["items"]["0000-0000-0001"].pop("unit"), "keys"),
])
def test_bad_prices_are_refused(change: object, match: str) -> None:
    doc = json.loads((PRICES_DIR / "eur.json").read_text())
    change(doc)  # type: ignore[operator]
    with pytest.raises(pr.PricesInvalid, match=match):
        pr.from_dict(doc)


@pytest.mark.parametrize("data", [b"", b"\xff", b"[]", b'{"schema": 1}',
                                  b'{"schema": NaN}'])
def test_unparseable_prices_are_invalid(data: bytes) -> None:
    with pytest.raises(pr.PricesInvalid):
        pr.loads(data)


_price = hs.builds(lambda n, scale: Decimal(n) / Decimal(10) ** scale,
                   hs.integers(0, 10**12), hs.integers(0, 12))


@settings(max_examples=200, deadline=None)
@given(
    currency=hs.text("ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=3, max_size=3),
    reserve_min=_price.filter(lambda price: price > 0),
    items=hs.dictionaries(
        hs.from_regex(r"[0-9A-Za-z][0-9A-Za-z-]{0,20}", fullmatch=True),
        hs.tuples(hs.text(min_size=1, max_size=10), _price),
        min_size=1, max_size=len(pr.KINDS)),
)
def test_any_prices_object_round_trips(currency: str, reserve_min: Decimal,
                                       items: dict[str, tuple[str, Decimal]]) -> None:
    schema = Draft202012Validator(json.loads(SCHEMA_PATH.read_text()))
    prices = pr.GraduatePrices(currency, "2026-12-11T09:00:00Z", reserve_min, {
        sku: pr.PriceItem(kind, unit, price)
        for (sku, (unit, price)), kind in zip(sorted(items.items()), pr.KINDS, strict=False)
    })
    data = pr.dumps(prices)
    assert pr.loads(data) == prices and pr.dumps(pr.loads(data)) == data
    assert not list(schema.iter_errors(json.loads(data)))
    assert pr.checked(data, expected_sha256=pr.prices_sha256(prices), currency=currency) == prices
