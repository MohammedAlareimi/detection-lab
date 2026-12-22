"""Checks on the committed fixture files themselves.

If someone hand-edits a fixture or the parser changes shape, these fail before
any detection test runs on bad data.
"""

import json
from pathlib import Path

import pytest

from lab import cloud, parse
from lab.kusto import fixture_table

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SCHEMA = json.loads((FIXTURES / "schema.json").read_text())
FILES = sorted(p for p in FIXTURES.glob("*/*.json") if p.parent.name != "tables")
ATTACK_PATHS = ("\\atomicredteam\\", "\\appdata\\local\\temp\\")
ATTACK_AGENTS = ("stratus-red-team", "atomic", "pacu")


def test_schema_file_matches_parser():
    assert [(c["name"], c["type"]) for c in SCHEMA["columns"]] == parse.COLUMNS


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_fixture_rows_match_schema(path):
    rows = json.loads(path.read_text())
    assert rows, "fixture is empty"
    table = fixture_table(path)
    names = [name for name, _ in cloud.columns(table)]
    for row in rows:
        assert list(row) == names
        if table == cloud.WINDOWS_TABLE:
            assert isinstance(row["EventID"], int) and isinstance(row["EventData"], dict)
        else:
            assert row["TimeGenerated"].endswith("Z") and row["Dataset"].startswith("splunk-attack-data/")


def test_cloud_table_files_are_well_formed():
    for spec in sorted((FIXTURES / "tables").glob("*.json")):
        data = json.loads(spec.read_text())
        assert data["table"] == spec.stem
        assert data["columns"][0] == {"name": "TimeGenerated", "type": "datetime"}


@pytest.mark.parametrize("path", [p for p in FILES if p.name == "benign.json"], ids=lambda p: p.parent.name)
def test_benign_fixtures_contain_no_attack_tooling(path):
    for row in json.loads(path.read_text()):
        if fixture_table(path) == cloud.WINDOWS_TABLE:
            for field in ("Image", "SourceImage", "TargetImage", "CommandLine"):
                assert not any(a in row[field].lower() for a in ATTACK_PATHS), row[field]
        else:
            assert not any(a in row.get("UserAgent", "").lower() for a in ATTACK_AGENTS), row["UserAgent"]


def test_every_fixture_source_has_a_checksum():
    """fetch_datasets.py can only verify files listed in fixtures/sources.sha256."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location("fetch_datasets", root / "scripts" / "fetch_datasets.py")
    fetch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch)
    missing = [s for s in fetch.sources() if s not in fetch.expected_checksums()]
    assert not missing, f"no checksum for: {missing}"
