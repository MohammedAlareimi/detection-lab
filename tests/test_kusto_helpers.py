"""Unit tests for the emulator helpers that don't need the engine."""

import json
from pathlib import Path

from lab import kusto
from lab.harness import Case, collect
from lab.parse import COLUMNS


def test_table_name_is_safe():
    assert kusto.table_name(Path("fixtures/T1003.001/attack.json")) == "Fixture_T1003_001_attack"


def test_create_table_has_every_column_and_type():
    cmd = kusto.create_table_command("X")
    for col, kql_type in COLUMNS:
        assert f"['{col}']:{kql_type}" in cmd
    assert "['EventData']:dynamic" in cmd and "['TimeGenerated']:datetime" in cmd


def test_mapping_covers_every_column():
    mapping = json.loads(kusto.ingestion_mapping())
    assert [m["column"] for m in mapping] == [c for c, _ in COLUMNS]
    # The mapping is embedded in a single-quoted KQL string, so it must contain no single quotes.
    assert "'" not in kusto.ingestion_mapping()


def test_ingest_commands_are_well_quoted():
    for cmd in (kusto.ingest_command("T", "/kustodata/T.jsonl"), kusto.ingest_inline_command("T", "{}\n")):
        head = cmd.split("<|")[0]
        assert head.count("'") % 2 == 0, head


def test_json_lines_round_trip(tmp_path):
    fixture = tmp_path / "T9999" / "attack.json"
    fixture.parent.mkdir()
    rows = [{"EventID": 1, "CommandLine": "a\nb \"q\""}, {"EventID": 2, "CommandLine": ""}]
    fixture.write_text(json.dumps(rows))
    out = kusto.write_json_lines(fixture, tmp_path / "out")
    assert [json.loads(line) for line in out.read_text().splitlines()] == rows


def test_wrap_query_points_at_fixture_and_counts():
    q = kusto.wrap_query("Fixture_A", "LabWinEvent_CL\n| where EventID == 10\n")
    assert q.startswith("let LabWinEvent_CL = ['Fixture_A'];") and q.endswith("| count")


def test_case_check():
    attack = Case("d", "n", "attack", Path("f"), "q", {"min": 1})
    benign = Case("d", "n", "benign", Path("f"), "q", {"count": 0})
    assert attack.check(3)[0] and not attack.check(0)[0]
    assert benign.check(0)[0] and not benign.check(1)[0]


def test_collect_skips_template():
    assert all(c.detection != "_template" for c in collect())
