"""The ceiling mirrors of a graduated app (`mirrors.py`): label parsing and the rebuild of
`graduate`, on cases shared with the Rust CLI (`fixtures/graduate_mirrors.json`, read by
`crates/zcd-core/tests/graduate_mirrors.rs`), and the ISO 4217 minor-unit table, compared over
every three-letter code on both sides.

Regenerate the shared cases after an intended change with
`ZCD_UPDATE_GOLDEN=1 python -m pytest tests/test_graduate_mirrors.py --no-cov`.
"""

from __future__ import annotations

import itertools
import json
import os
import string
from decimal import Decimal
from pathlib import Path
from typing import Any

from zcd_killswitch import mirrors as mr
from zcd_killswitch import prices as pr
from zcd_killswitch import state as st

from .golden import GRADUATE_BUDGET_ID, prices_eur, prices_usd_full

CASES = Path(__file__).parent / "fixtures" / "graduate_mirrors.json"
PRICES_DIR = Path(__file__).parent / "fixtures" / "prices"


def prices_in(currency: str) -> bytes:
    return pr.dumps(pr.GraduatePrices(currency, "2026-12-11T09:00:00Z", Decimal(1), {
        "0000-0000-0001": pr.PriceItem(pr.KIND_RUN_CPU_ACTIVE, "s", Decimal("2")),
        "0000-0000-0006": pr.PriceItem(pr.KIND_HOSTING_EGRESS, "GiBy", Decimal("15")),
    }))


def labels(pinned: bytes | None = None, **change: str | None) -> dict[str, str]:
    """Valid mirrors of `my-blog` (ceiling 10.00 EUR, fixed 8.00 EUR, stop) with `change`
    applied (`None` removes a label; keyword names drop the `zcd-grad-` prefix). The prices
    mirror pins `pinned` (the EUR golden by default)."""
    data = pinned if pinned is not None else prices_eur()
    base = {
        st.LABEL_GRADUATE: "my-blog",
        st.LABEL_GRAD_CEILING: "1000",
        st.LABEL_GRAD_FIXED: "800",
        st.LABEL_GRAD_CURRENCY: "eur",
        st.LABEL_GRAD_ON_CEILING: st.ON_CEILING_STOP,
        st.LABEL_GRAD_BUDGET: GRADUATE_BUDGET_ID,
        st.LABEL_GRAD_PRICES: pr.prices_sha256(pr.loads(data))[:mr.PRICES_PREFIX_LEN],
        "zcd-purpose": "app",
    }
    for key, value in change.items():
        name = st.LABEL_GRADUATE if key == "graduate" else f"zcd-grad-{key.replace('_', '-')}"
        if value is None:
            base.pop(name, None)
        else:
            base[name] = value
    return base


def expected(case_labels: dict[str, str], prices: str | None) -> dict[str, Any]:
    parsed = mr.parse_mirrors(case_labels)
    graduate = None
    if parsed is not None and prices is not None:
        try:
            loaded = pr.loads(prices.encode())
        except pr.PricesInvalid:
            loaded = None
        if loaded is not None:
            graduate = mr.rebuild_graduate(parsed, case_labels.get(st.LABEL_GRADUATE, ""),
                                           loaded)
    return {
        "mirrors": None if parsed is None else {
            "ceiling": st.money_str(parsed.ceiling),
            "fixed_monthly": st.money_str(parsed.fixed_monthly),
            "currency": parsed.currency,
            "on_ceiling": parsed.on_ceiling,
            "budget_id": parsed.budget_id,
            "prices_prefix": parsed.prices_prefix,
        },
        "graduate": None if graduate is None else st._graduate_body(graduate),
    }


def _case(name: str, case_labels: dict[str, str], prices: bytes | str | None) -> dict[str, Any]:
    text = prices.decode() if isinstance(prices, bytes) else prices
    return {"name": name, "labels": case_labels, "prices": text, **expected(case_labels, text)}


def shared_cases() -> list[dict[str, Any]]:
    eur = prices_eur()
    jpy, kwd, clf = prices_in("JPY"), prices_in("KWD"), prices_in("CLF")
    pretty = (PRICES_DIR / "eur.json").read_bytes()  # not canonical: the hash is of canonical
    cases = [
        _case("valid", labels(), eur),
        _case("unlink", labels(on_ceiling="unlink"), eur),
        _case("alert", labels(on_ceiling="alert"), eur),
        _case("no fixed cost", labels(fixed="0"), eur),
        _case("fixed above the ceiling", labels(fixed="5000"), eur),
        _case("one minor unit", labels(ceiling="1"), eur),
        _case("pretty-printed prices", labels(), pretty),
        _case("yen, no minor unit digits", labels(jpy, ceiling="1500", fixed="7",
                                                  currency="jpy"), jpy),
        _case("dinar, three digits", labels(kwd, ceiling="10001", fixed="1", currency="kwd"),
              kwd),
        _case("unidad de fomento, four digits", labels(clf, ceiling="12345", currency="clf"),
              clf),
        _case("largest count", labels(jpy, ceiling="18446744073709551615",
                                      fixed="18446744073709551615", currency="jpy"), jpy),
        _case("count over 64 bits", labels(jpy, ceiling="18446744073709551616",
                                           currency="jpy"), jpy),
        _case("zero ceiling", labels(ceiling="0"), eur),
        _case("other labels only", {"zcd-purpose": "app"}, eur),
        _case("no app label", labels(graduate=None), eur),
        _case("empty app label", labels(graduate=""), eur),
        _case("no prices object", labels(), None),
        _case("prices not json", labels(), "{"),
        _case("prices of another schema", labels(),
              (PRICES_DIR / "corrupt_schema_3.json").read_text()),
        _case("prices in another currency", labels(prices_usd_full()), prices_usd_full()),
        _case("prices of another hash", labels(prices_usd_full()), eur),
        _case("budget id of 63 characters", labels(budget="a" * 62 + "_"), eur),
        _case("budget id of 64 characters", labels(budget="a" * 64), eur),
    ]
    for key in ("ceiling", "fixed", "currency", "on_ceiling", "budget", "prices"):
        cases.append(_case(f"no {key}", labels(**{key: None}), eur))
    for value in ("01000", "-1000", "+1000", "10.00", "1e3", " 1000", "1000 ", "", "1_000",
                  "١٠٠٠"):
        cases.append(_case(f"ceiling {value!r}", labels(ceiling=value), eur))
        cases.append(_case(f"fixed {value!r}", labels(fixed=value), eur))
    for value in ("EUR", "Eur", "eu", "euro", "xau", "xxx", "xdr", "zzz", "éur"):
        cases.append(_case(f"currency {value!r}", labels(currency=value), eur))
    for value in ("STOP", "pause", "", "stop "):
        cases.append(_case(f"on_ceiling {value!r}", labels(on_ceiling=value), eur))
    for value in ("", "Budget", "budget.id", "büdget"):
        cases.append(_case(f"budget {value!r}", labels(budget=value), eur))
    prefix = labels()[st.LABEL_GRAD_PRICES]
    for value in (prefix[:11], prefix + "0", prefix.upper(), "g" * 12, ""):
        cases.append(_case(f"prices {value!r}", labels(prices=value), eur))
    return cases


def all_codes() -> list[str]:
    return ["".join(code) for code in itertools.product(string.ascii_uppercase, repeat=3)]


def shared() -> dict[str, Any]:
    return {"minor_units": dict(sorted(mr.MINOR_UNITS.items())), "cases": shared_cases()}


def test_the_shared_cases_are_current() -> None:
    fresh = shared()
    if os.environ.get("ZCD_UPDATE_GOLDEN") == "1":
        CASES.write_text(json.dumps(fresh, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    assert json.loads(CASES.read_text()) == fresh


def test_the_cases_cover_both_outcomes() -> None:
    cases = json.loads(CASES.read_text())["cases"]
    assert sum(c["graduate"] is not None for c in cases) >= 10
    assert sum(c["mirrors"] is None for c in cases) >= 40
    assert sum(c["mirrors"] is not None and c["graduate"] is None for c in cases) >= 6


def test_the_minor_unit_table_answers_every_code() -> None:
    table = json.loads(CASES.read_text())["minor_units"]
    assert len(table) == len(mr.MINOR_UNITS) == 166
    for code in all_codes():
        assert mr.minor_units(code) == table.get(code), code
    assert mr.minor_units("eur") is None


def test_amounts_come_back_in_currency_units() -> None:
    m = mr.parse_mirrors(labels(fixed="5"))
    assert m is not None
    assert (m.ceiling, m.fixed_monthly) == (Decimal(10), Decimal("0.05"))
    g = mr.rebuild_graduate(m, "my-blog", pr.loads(prices_eur()))
    assert g is not None and g.prices_sha256 == pr.sha256(prices_eur())
    assert st.money_str(g.fixed_monthly) == "0.05" and g.ceiling_alert is None
