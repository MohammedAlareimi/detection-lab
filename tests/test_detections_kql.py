"""Run every detection against its fixtures in the Kusto emulator (CI).

One test per entry in each detection's `tests:` block. An attack test must find
the attack; a benign test must return nothing.
"""

import pytest

from lab.harness import collect

CASES = collect()


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_detection(engine, load, case):
    table = load(case.fixture)
    if case.scheduled:
        count = sum(engine.count(table, case.query, run, case.period, case.table)
                    for run in case.run_times())
    else:
        count = engine.count(table, case.query, source_table=case.table)
    ok, message = case.check(count)
    assert ok, f"{case.detection} / {case.name}: {message}"
