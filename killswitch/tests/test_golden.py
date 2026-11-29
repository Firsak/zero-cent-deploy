"""The real reconciler plus the test-side revive reproduce every golden state byte for byte.

A Rust agent round-trips the same files, so they pin the shared contract."""

from __future__ import annotations

import os

import pytest

from .golden import GOLDEN_DIR, SCENARIOS


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_reproduces_golden(name: str) -> None:
    produced = SCENARIOS[name]()
    path = GOLDEN_DIR / f"{name}.json"
    if os.environ.get("ZCD_UPDATE_GOLDEN") == "1":
        path.write_bytes(produced)
    assert produced == path.read_bytes()
