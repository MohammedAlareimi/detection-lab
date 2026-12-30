"""Unit tests for the detection validator.

Each test copies the template, breaks one thing, and checks the validator
catches it. If the validator stops catching a mistake, CI goes red.
"""

from pathlib import Path

import pytest
import yaml

from lab import validate

TEMPLATE = validate.DETECTIONS_DIR / "_template" / "detection.yaml"


def write_detection(tmp_path: Path, folder: str, changes: dict | None = None, fixtures: bool = True) -> Path:
    doc = yaml.safe_load(TEMPLATE.read_text())
    doc["status"] = "experimental"
    for dotted, value in (changes or {}).items():
        target = doc
        *parents, last = dotted.split(".")
        for key in parents:
            target = target[key]
        target[last] = value
    path = tmp_path / "detections" / folder / "detection.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    if fixtures:
        for t in doc["tests"]:
            f = tmp_path / t["fixture"]
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("[]")
    return path


def errors_for(tmp_path, folder="T1003.001-test", changes=None, fixtures=True):
    path = write_detection(tmp_path, folder, changes, fixtures)
    return validate.validate_file(path, repo_root=tmp_path).errors


def test_template_is_schema_valid():
    result = validate.validate_file(TEMPLATE)
    assert result.ok, result.errors


def test_valid_detection_passes(tmp_path):
    assert errors_for(tmp_path) == []


@pytest.mark.parametrize("changes, expected", [
    ({"id": "1234"}, "schema: id"),
    ({"severity": "Critical"}, "schema: severity"),
    ({"attack.techniques": ["T1003.1"]}, "schema: attack/techniques/0"),
    ({"attack.tactics": ["Execution"]}, "belongs to ['CredentialAccess']"),
    ({"queries.sentinel.frequency": "hourly"}, "schema: queries/sentinel"),
])
def test_schema_and_attack_mistakes_are_caught(tmp_path, changes, expected):
    assert any(expected in e for e in errors_for(tmp_path, changes=changes))


def test_folder_must_match_technique(tmp_path):
    assert any("should start with" in e for e in errors_for(tmp_path, folder="lsass-thing"))


def test_needs_attack_and_benign_tests(tmp_path):
    only_attack = [{"name": "a", "kind": "attack", "fixture": "fixtures/x/a.json", "expect": {"min": 1}},
                   {"name": "b", "kind": "attack", "fixture": "fixtures/x/b.json", "expect": {"min": 1}}]
    assert any("'benign' test" in e for e in errors_for(tmp_path, changes={"tests": only_attack}))


def test_benign_test_must_expect_zero(tmp_path):
    tests = yaml.safe_load(TEMPLATE.read_text())["tests"]
    tests[1]["expect"] = {"min": 1}
    assert any("should expect count: 0" in e for e in errors_for(tmp_path, changes={"tests": tests}))


def test_missing_fixture_is_error_unless_draft(tmp_path):
    assert any("fixture not found" in e for e in errors_for(tmp_path, fixtures=False))
    path = write_detection(tmp_path / "d", "T1003.001-test", {"status": "draft"}, fixtures=False)
    result = validate.validate_file(path, repo_root=tmp_path / "d")
    assert result.ok and any("fixture not found" in w for w in result.warnings)


def test_changelog_newest_first(tmp_path):
    log = [{"date": "2026-12-01", "change": "old"}, {"date": "2026-12-20", "change": "new"}]
    assert any("newest first" in e for e in errors_for(tmp_path, changes={"changelog": log}))


def test_duplicate_ids_are_caught(tmp_path):
    a = write_detection(tmp_path, "T1003.001-a", {"id": "DL-0001"})
    b = write_detection(tmp_path, "T1003.001-b", {"id": "DL-0001"}, fixtures=False)
    results = [validate.validate_file(p, repo_root=tmp_path) for p in (a, b)]
    validate.check_unique_ids(results)
    assert any("already used" in e for e in results[1].errors)


def test_a_look_back_no_longer_than_the_schedule_is_rejected(tmp_path):
    errors = errors_for(tmp_path, changes={"queries.sentinel.period": "1h"})
    assert any("arrive late" in e for e in errors), errors


def test_a_query_that_does_not_pick_its_hour_is_rejected(tmp_path):
    errors = errors_for(tmp_path, changes={"queries.sentinel.query": "LabWinEvent_CL | where EventID == 10"})
    assert any("alert twice" in e for e in errors), errors
