"""Mirrors of a graduated app's ceiling settings on its paid project's labels.

`zcd graduate` writes them (`zcd-grad-*`, `state.GRADUATE_MIRROR_LABELS`) next to
`zcd-graduate=<app>`; when the state object is lost or corrupt, the kill switch rebuilds
`graduate` from them and from the prices object, whose hash they pin. The rules are those of
the Rust CLI (`crates/zcd-core/src/reconcile/graduate/mirrors.rs` and the ISO 4217 table of
`ceiling.rs`); both sides check the cases of `tests/fixtures/graduate_mirrors.json`.

Label values allow only lower-case letters, digits, `_` and `-`, so amounts are whole numbers
of minor units of the currency (`zcd-grad-ceiling=2000` for 20.00 EUR), the currency is its
ISO 4217 code in lower case and the prices are the first 12 hex digits of their sha256.
Anything that does not parse reads as no mirrors at all: the kill switch then falls back to its
base levels and alerts (fail closed). Pure: no I/O.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal

from . import prices as pr
from . import state as st

# Hex digits of the prices hash a mirror keeps.
PRICES_PREFIX_LEN = 12
# Longest label value Google accepts.
MAX_LABEL_VALUE = 63
# Largest minor-unit count a mirror holds (the Rust side reads it as an unsigned 64-bit number).
MAX_MINOR = 2**64 - 1

# ISO 4217 currencies with a minor unit, and the number of its decimal digits. Codes without a
# minor unit (precious metals, special drawing rights, test codes) are absent.
MINOR_UNITS: dict[str, int] = {
    "AED": 2, "AFN": 2, "ALL": 2, "AMD": 2, "ANG": 2, "AOA": 2, "ARS": 2, "AUD": 2,
    "AWG": 2, "AZN": 2, "BAM": 2, "BBD": 2, "BDT": 2, "BGN": 2, "BHD": 3, "BIF": 0,
    "BMD": 2, "BND": 2, "BOB": 2, "BOV": 2, "BRL": 2, "BSD": 2, "BTN": 2, "BWP": 2,
    "BYN": 2, "BZD": 2, "CAD": 2, "CDF": 2, "CHE": 2, "CHF": 2, "CHW": 2, "CLF": 4,
    "CLP": 0, "CNY": 2, "COP": 2, "COU": 2, "CRC": 2, "CUP": 2, "CVE": 2, "CZK": 2,
    "DJF": 0, "DKK": 2, "DOP": 2, "DZD": 2, "EGP": 2, "ERN": 2, "ETB": 2, "EUR": 2,
    "FJD": 2, "FKP": 2, "GBP": 2, "GEL": 2, "GHS": 2, "GIP": 2, "GMD": 2, "GNF": 0,
    "GTQ": 2, "GYD": 2, "HKD": 2, "HNL": 2, "HTG": 2, "HUF": 2, "IDR": 2, "ILS": 2,
    "INR": 2, "IQD": 3, "IRR": 2, "ISK": 0, "JMD": 2, "JOD": 3, "JPY": 0, "KES": 2,
    "KGS": 2, "KHR": 2, "KMF": 0, "KPW": 2, "KRW": 0, "KWD": 3, "KYD": 2, "KZT": 2,
    "LAK": 2, "LBP": 2, "LKR": 2, "LRD": 2, "LSL": 2, "LYD": 3, "MAD": 2, "MDL": 2,
    "MGA": 2, "MKD": 2, "MMK": 2, "MNT": 2, "MOP": 2, "MRU": 2, "MUR": 2, "MVR": 2,
    "MWK": 2, "MXN": 2, "MXV": 2, "MYR": 2, "MZN": 2, "NAD": 2, "NGN": 2, "NIO": 2,
    "NOK": 2, "NPR": 2, "NZD": 2, "OMR": 3, "PAB": 2, "PEN": 2, "PGK": 2, "PHP": 2,
    "PKR": 2, "PLN": 2, "PYG": 0, "QAR": 2, "RON": 2, "RSD": 2, "RUB": 2, "RWF": 0,
    "SAR": 2, "SBD": 2, "SCR": 2, "SDG": 2, "SEK": 2, "SGD": 2, "SHP": 2, "SLE": 2,
    "SOS": 2, "SRD": 2, "SSP": 2, "STN": 2, "SVC": 2, "SYP": 2, "SZL": 2, "THB": 2,
    "TJS": 2, "TMT": 2, "TND": 3, "TOP": 2, "TRY": 2, "TTD": 2, "TWD": 2, "TZS": 2,
    "UAH": 2, "UGX": 0, "USD": 2, "USN": 2, "UYI": 0, "UYU": 2, "UYW": 4, "UZS": 2,
    "VED": 2, "VES": 2, "VND": 0, "VUV": 0, "WST": 2, "XAF": 0, "XCD": 2, "XCG": 2,
    "XOF": 0, "XPF": 0, "YER": 2, "ZAR": 2, "ZMW": 2, "ZWG": 2,
}

_MINOR_RE = re.compile(r"0|[1-9][0-9]*")
_LABEL_VALUE_RE = re.compile(r"[a-z0-9_-]{1,%d}" % MAX_LABEL_VALUE)
_PREFIX_RE = re.compile(r"[0-9a-f]{%d}" % PRICES_PREFIX_LEN)
_CURRENCY_LABEL_RE = re.compile(r"[a-z]{3}")


def minor_units(currency: str) -> int | None:
    """Decimal digits of the minor unit of an upper-case ISO 4217 code (EUR 2, JPY 0, KWD 3);
    `None` for an unknown code or one without a minor unit."""
    return MINOR_UNITS.get(currency)


@dataclass(frozen=True)
class Mirrors:
    """The mirrored ceiling settings. Built only from valid labels."""

    ceiling_minor: int
    fixed_minor: int
    currency: str  # ISO 4217, upper case
    on_ceiling: str
    budget_id: str
    prices_prefix: str

    def _amount(self, minor: int) -> Decimal:
        digits = MINOR_UNITS[self.currency]
        return Decimal(minor).scaleb(-digits)

    @property
    def ceiling(self) -> Decimal:
        """The ceiling, P."""
        return self._amount(self.ceiling_minor)

    @property
    def fixed_monthly(self) -> Decimal:
        """The fixed monthly cost, F."""
        return self._amount(self.fixed_minor)


def _minor(value: str | None) -> int | None:
    """A whole number of minor units: decimal digits, no sign, no leading zero (except `0`)."""
    if value is None or not _MINOR_RE.fullmatch(value):
        return None
    number = int(value)
    return number if number <= MAX_MINOR else None


def parse_mirrors(labels: Mapping[str, str]) -> Mirrors | None:
    """The mirrors on a project's labels; `None` when one is missing or does not parse."""
    currency = labels.get(st.LABEL_GRAD_CURRENCY)
    if currency is None or not _CURRENCY_LABEL_RE.fullmatch(currency):
        return None
    ceiling = _minor(labels.get(st.LABEL_GRAD_CEILING))
    fixed = _minor(labels.get(st.LABEL_GRAD_FIXED))
    on_ceiling = labels.get(st.LABEL_GRAD_ON_CEILING)
    budget_id = labels.get(st.LABEL_GRAD_BUDGET)
    prefix = labels.get(st.LABEL_GRAD_PRICES)
    if ceiling is None or fixed is None or on_ceiling not in st.ON_CEILING_VALUES \
            or budget_id is None or prefix is None:
        return None
    mirrors = Mirrors(ceiling, fixed, currency.upper(), on_ceiling, budget_id, prefix)
    return mirrors if _valid(mirrors) else None


def _valid(m: Mirrors) -> bool:
    return (m.ceiling_minor > 0
            and minor_units(m.currency) is not None
            and _LABEL_VALUE_RE.fullmatch(m.budget_id) is not None
            and _PREFIX_RE.fullmatch(m.prices_prefix) is not None)


def rebuild_graduate(mirrors: Mirrors, app: str,
                     prices: pr.GraduatePrices) -> st.GraduateState | None:
    """`graduate` of the kill switch state, rebuilt for `app` with the prices object found in
    the state bucket. `None` (fail closed) when `app` is empty or the prices are in another
    currency or not the ones the mirrors pin (by the hash of their canonical bytes).
    `ceiling_alert` starts empty."""
    if not app or prices.currency != mirrors.currency:
        return None
    digest = pr.prices_sha256(prices)
    if not digest.startswith(mirrors.prices_prefix):
        return None
    return st.GraduateState(app=app, ceiling=mirrors.ceiling, currency=mirrors.currency,
                            fixed_monthly=mirrors.fixed_monthly, on_ceiling=mirrors.on_ceiling,
                            budget_id=mirrors.budget_id, prices_sha256=digest)
