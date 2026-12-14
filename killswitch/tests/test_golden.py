"""The real reconciler plus the test-side revive reproduce every golden state byte for byte.

A Rust agent round-trips the same files, so they pin the shared contract. The same holds for
the prices objects of a graduated app (`fixtures/prices/`) and their `SHA256SUMS`."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

from zcd_killswitch import prices as pr

from .golden import (
    CORRUPT_PRICES,
    CORRUPT_SCENARIOS,
    GOLDEN_DIR,
    GRADUATE_CORPUS,
    PRICES_DIR,
    PRICES_SCENARIOS,
    PRICES_SUMS,
    SCENARIOS,
    graduate_corpus,
)


def _check(path: Path, produced: bytes) -> None:
    if os.environ.get("ZCD_UPDATE_GOLDEN") == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(produced)
    assert produced == path.read_bytes()


def _names(*tables: dict[str, Callable[[], bytes]]) -> list[str]:
    return sorted(name for table in tables for name in table)


@pytest.mark.parametrize("name", _names(SCENARIOS, CORRUPT_SCENARIOS))
def test_scenario_reproduces_golden(name: str) -> None:
    produce = SCENARIOS.get(name) or CORRUPT_SCENARIOS[name]
    _check(GOLDEN_DIR / f"{name}.json", produce())


@pytest.mark.parametrize("name", _names(PRICES_SCENARIOS, CORRUPT_PRICES))
def test_prices_scenario_reproduces_golden(name: str) -> None:
    produce = PRICES_SCENARIOS.get(name) or CORRUPT_PRICES[name]
    _check(PRICES_DIR / f"{name}.json", produce())


def test_prices_sums_list_every_valid_prices_golden() -> None:
    lines = "".join(f"{pr.sha256(PRICES_SCENARIOS[name]())}  {name}.json\n"
                    for name in sorted(PRICES_SCENARIOS))
    _check(PRICES_SUMS, lines.encode())


def test_graduate_corpus_is_reproduced() -> None:
    _check(GRADUATE_CORPUS, graduate_corpus())
