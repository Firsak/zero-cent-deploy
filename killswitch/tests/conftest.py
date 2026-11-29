from __future__ import annotations

import pytest

from .fakes import Cli, World


@pytest.fixture
def world() -> World:
    return World.standard()


@pytest.fixture
def cli(world: World) -> Cli:
    return Cli(world)
