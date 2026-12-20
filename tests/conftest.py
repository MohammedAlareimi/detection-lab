"""Shared pytest setup for tests that need the Kusto emulator.

These tests run only when KUSTO_URI is set (CI starts the emulator and sets it).
Locally, without the emulator, they are skipped and everything else still runs.

KUSTO_DATA_HOST: folder on this machine shared with the emulator container
KUSTO_DATA_CONTAINER: the same folder as the container sees it
"""

import os
from pathlib import Path

import pytest

from lab.kusto import Emulator


@pytest.fixture(scope="session")
def engine():
    uri = os.environ.get("KUSTO_URI")
    if not uri:
        pytest.skip("KUSTO_URI not set: Kusto emulator tests run in CI")
    emulator = Emulator(uri)
    emulator.wait_until_ready()
    return emulator


@pytest.fixture(scope="session")
def load(engine):
    """Load a fixture into the engine once per session; returns its table name."""
    host = Path(os.environ.get("KUSTO_DATA_HOST", ".kusto")).resolve()
    container = os.environ.get("KUSTO_DATA_CONTAINER", "/kustodata")
    loaded: dict[Path, str] = {}

    def _load(fixture: Path) -> str:
        if fixture not in loaded:
            loaded[fixture] = engine.load_fixture(fixture, host, container)
        return loaded[fixture]

    return _load
