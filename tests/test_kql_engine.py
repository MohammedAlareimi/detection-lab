"""Sanity checks on the emulator setup itself (run in CI).

Before trusting a detection result, prove the plumbing: every fixture row
arrives, columns have the right types, and EventData is queryable as dynamic.
"""

import json
from pathlib import Path

import pytest

from lab.kusto import fixture_table

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
FILES = sorted(FIXTURES.glob("*/*.json"))
FILES = [f for f in FILES if f.name != "schema.json" and f.parent.name != "tables"]
WINDOWS_FILES = [f for f in FILES if fixture_table(f) == "LabWinEvent_CL"]


@pytest.mark.parametrize("fixture", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_every_row_is_ingested(engine, load, fixture):
    table = load(fixture)
    expected = len(json.loads(fixture.read_text()))
    source = fixture_table(fixture)
    assert engine.count(table, source, source_table=source) == expected


@pytest.mark.parametrize("fixture", WINDOWS_FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_types_and_dynamic_eventdata(engine, load, fixture):
    table = load(fixture)
    rows = json.loads(fixture.read_text())
    eid10 = sum(1 for r in rows if r["EventID"] == 10)
    # EventID is an int, so numeric comparison must work
    assert engine.count(table, "LabWinEvent_CL | where EventID == 10") == eid10
    # TimeGenerated is a datetime: every row falls between the fixture's own first and last timestamps
    first, last = min(r["TimeGenerated"] for r in rows), max(r["TimeGenerated"] for r in rows)
    window = f"LabWinEvent_CL | where TimeGenerated between (datetime({first}) .. datetime({last}))"
    assert engine.count(table, window) == len(rows)
    # EventData is dynamic: a field read from it must agree with the promoted column
    same = "LabWinEvent_CL | where EventID == 10 | where tostring(EventData.GrantedAccess) == GrantedAccess"
    assert engine.count(table, same) == eid10
