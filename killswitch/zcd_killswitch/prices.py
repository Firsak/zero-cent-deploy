"""Prices object of a graduated app, `gs://zcd-state-<projnum>/killswitch/graduate-prices.json`.

The CLI writes it in the paid project (`zcd graduate`, create stage) with list prices from the
Cloud Billing Catalog API in the billing account's currency, without free tier; the traffic
tripwire reads it. It is a separate object so that it survives a corrupt `state.json`.
`state.json` records the sha256 of its bytes (`graduate.prices_sha256`); a reader trusts the
object only when that hash and the currency match (`checked`).

Pure: model, canonical JSON (`killswitch/schema/graduate-prices.schema.json`, the same encoding
as the state object, shared with the Rust CLI byte for byte), sha256. No I/O.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from .state import canonical_json, money_str, parse_money, parse_ts

# 2: `reserve_min` added. A reader refuses any other version, schema 1 included.
SCHEMA_VERSION = 2
PRICES_OBJECT = "killswitch/graduate-prices.json"

# What a SKU prices (`item.kind`). Each kind appears at most once in an object.
KIND_RUN_CPU_ACTIVE = "run-cpu-active"
KIND_RUN_MEMORY_ACTIVE = "run-memory-active"
KIND_RUN_CPU_IDLE = "run-cpu-idle"
KIND_RUN_MEMORY_IDLE = "run-memory-idle"
KIND_RUN_REQUESTS = "run-requests"
KIND_HOSTING_EGRESS = "hosting-egress"
KIND_FIRESTORE_READS = "firestore-reads"
KIND_FIRESTORE_WRITES = "firestore-writes"
KIND_FIRESTORE_DELETES = "firestore-deletes"
KIND_FIRESTORE_STORAGE = "firestore-storage"
KIND_SQL_INSTANCE = "sql-instance"
KIND_SQL_STORAGE = "sql-storage"
KIND_SQL_BACKUP = "sql-backup"
KINDS = (
    KIND_RUN_CPU_ACTIVE, KIND_RUN_MEMORY_ACTIVE, KIND_RUN_CPU_IDLE, KIND_RUN_MEMORY_IDLE,
    KIND_RUN_REQUESTS, KIND_HOSTING_EGRESS, KIND_FIRESTORE_READS, KIND_FIRESTORE_WRITES,
    KIND_FIRESTORE_DELETES, KIND_FIRESTORE_STORAGE, KIND_SQL_INSTANCE, KIND_SQL_STORAGE,
    KIND_SQL_BACKUP,
)

_CURRENCY_RE = re.compile(r"[A-Z]{3}")
_SKU_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z-]*")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class PricesInvalid(ValueError):
    """The prices object is missing, not valid, or does not match the state."""


@dataclass(frozen=True)
class PriceItem:
    kind: str
    unit: str
    price: Decimal


@dataclass
class GraduatePrices:
    currency: str
    fetched_at: str
    # The smallest reserve of the ceiling for spend outside Cloud Run: 1 EUR in `currency`,
    # from the ratio of one Cloud Run SKU priced in EUR and in `currency` (> 0).
    reserve_min: Decimal
    items: dict[str, PriceItem] = field(default_factory=dict)  # SKU ID → price

    def price_of(self, kind: str) -> PriceItem | None:
        """The item of `kind`, `None` if the object has none."""
        return next((item for item in self.items.values() if item.kind == kind), None)


def to_dict(prices: GraduatePrices) -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "currency": prices.currency,
        "fetched_at": prices.fetched_at,
        "reserve_min": money_str(prices.reserve_min),
        "items": {
            sku: {"kind": item.kind, "unit": item.unit, "price": money_str(item.price)}
            for sku, item in sorted(prices.items.items())
        },
    }


def dumps(prices: GraduatePrices) -> bytes:
    return canonical_json(to_dict(prices))


def sha256(data: bytes) -> str:
    """Lower-case hex sha256 of the object bytes (`graduate.prices_sha256`)."""
    return hashlib.sha256(data).hexdigest()


def prices_sha256(prices: GraduatePrices) -> str:
    """sha256 of the canonical bytes of `prices`."""
    return sha256(dumps(prices))


def _keys(value: Any, keys: tuple[str, ...], what: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise PricesInvalid(f"{what}: expected exactly the keys {sorted(keys)}")
    return value


def from_dict(raw: Any) -> GraduatePrices:
    top = _keys(raw, ("schema", "currency", "fetched_at", "reserve_min", "items"), "prices")
    # Integer 2 only, like the Rust reader.
    if type(top["schema"]) is not int or top["schema"] != SCHEMA_VERSION:
        raise PricesInvalid(f"prices.schema: unsupported version {top['schema']!r}")
    currency = top["currency"]
    if not isinstance(currency, str) or not _CURRENCY_RE.fullmatch(currency):
        raise PricesInvalid(f"prices.currency: expected an upper-case ISO 4217 code, got "
                            f"{currency!r}")
    try:
        parse_ts(top["fetched_at"])
    except ValueError as exc:
        raise PricesInvalid(f"prices.fetched_at: {exc}") from exc
    try:
        reserve_min = parse_money(top["reserve_min"], "prices.reserve_min")
    except ValueError as exc:  # StateCorrupt is a ValueError
        raise PricesInvalid(str(exc)) from exc
    if reserve_min <= 0:
        raise PricesInvalid("prices.reserve_min: must be greater than 0")
    items_raw = top["items"]
    if not isinstance(items_raw, dict) or not items_raw:
        raise PricesInvalid("prices.items: expected a non-empty object")
    items: dict[str, PriceItem] = {}
    for sku, body in items_raw.items():
        if not _SKU_RE.fullmatch(sku):
            raise PricesInvalid(f"prices.items: bad SKU ID {sku!r}")
        body = _keys(body, ("kind", "unit", "price"), f"prices.items.{sku}")
        if body["kind"] not in KINDS:
            raise PricesInvalid(f"prices.items.{sku}.kind: unknown value {body['kind']!r}")
        if not isinstance(body["unit"], str) or not body["unit"]:
            raise PricesInvalid(f"prices.items.{sku}.unit: expected a non-empty string")
        try:
            price = parse_money(body["price"], f"prices.items.{sku}.price")
        except ValueError as exc:  # StateCorrupt is a ValueError
            raise PricesInvalid(str(exc)) from exc
        if price < 0:
            raise PricesInvalid(f"prices.items.{sku}.price: negative")
        items[sku] = PriceItem(body["kind"], body["unit"], price)
    kinds = [item.kind for item in items.values()]
    if len(set(kinds)) != len(kinds):
        raise PricesInvalid("prices.items: a kind appears more than once")
    return GraduatePrices(currency, top["fetched_at"], reserve_min, items)


def loads(data: bytes) -> GraduatePrices:
    """Parses and validates a prices object; anything unexpected raises `PricesInvalid`."""
    try:
        raw = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except ValueError as exc:  # UnicodeDecodeError and JSONDecodeError included
        raise PricesInvalid(f"prices object is not valid JSON: {exc}") from exc
    return from_dict(raw)


def _reject_constant(text: str) -> Any:
    raise ValueError(f"non-finite number in prices: {text}")


def checked(data: bytes | None, *, expected_sha256: str, currency: str) -> GraduatePrices:
    """The prices object the state names, or `PricesInvalid` with the reason: no object, its
    bytes do not hash to `expected_sha256` (`graduate.prices_sha256`), it does not parse, or its
    currency is not the state's. A caller that gets `PricesInvalid` must not estimate spend from
    prices (fail closed)."""
    if data is None:
        raise PricesInvalid(f"{PRICES_OBJECT} is missing")
    if not _SHA256_RE.fullmatch(expected_sha256):
        raise PricesInvalid(f"expected sha256 {expected_sha256!r} is not 64 hex digits")
    actual = sha256(data)
    if actual != expected_sha256:
        raise PricesInvalid(f"{PRICES_OBJECT} has sha256 {actual}, the state names "
                            f"{expected_sha256}")
    prices = loads(data)
    if prices.currency != currency:
        raise PricesInvalid(f"{PRICES_OBJECT} is in {prices.currency}, the state in {currency}")
    return prices
