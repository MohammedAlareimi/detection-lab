"""Run every detection against its fixtures in the Kusto emulator (CI).

One test per entry in each detection's `tests:` block. An attack test must find
the attack; a benign test must return nothing.

Every test runs twice: once with events arriving at once, and once with every event
arriving nine minutes late, slower than the seven minutes measured in the live run.
The results must be the same, which proves late events are not missed.
"""

from datetime import timedelta

import pytest

from lab.harness import collect

CASES = collect()
DELAYS = {"on time": timedelta(0), "nine minutes late": timedelta(minutes=9)}


@pytest.mark.parametrize("delay", DELAYS.values(), ids=DELAYS.keys())
@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_detection(engine, load, case, delay):
    assert case.scheduled, f"{case.detection}: the query must use now() to pick the hour it reports"
    table = load(case.fixture)
    count = sum(engine.count(table, case.query, run, case.period, case.table, delay)
                for run in case.run_times())
    ok, message = case.check(count)
    assert ok, f"{case.detection} / {case.name}: {message}"
