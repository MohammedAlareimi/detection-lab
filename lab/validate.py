"""Validate detection files.

Two layers, like professional detection repos:
1. JSON Schema (schemas/detection.schema.json): structure, types, allowed values.
2. Python checks the schema can't express: folder naming, unique IDs, ATT&CK
   technique/tactic pairing, test coverage, fixture files, changelog order.

Problems are errors (CI fails) or warnings (printed, CI passes).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from lab.attack import TECHNIQUE_TACTICS

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schemas" / "detection.schema.json"
DETECTIONS_DIR = REPO_ROOT / "detections"

# Columns every row in LabWinEvent_CL has, so entity mappings can use them
# even if the query never names them explicitly.
BASE_COLUMNS = {"TimeGenerated", "OriginalTime", "Computer", "Channel", "EventID", "Provider", "EventData"}


# How late an event may reach Sentinel and still be checked. About seven minutes was
# measured in the live run.
LATE_EVENT_MINUTES = 10


@dataclass
class Result:
    path: Path
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def load_yaml(path: Path) -> dict:
    """Load YAML and turn dates into ISO strings so the JSON Schema sees text."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return json.loads(json.dumps(raw, default=str))


def _schema_validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_file(path: Path, repo_root: Path = REPO_ROOT) -> Result:
    result = Result(path)
    try:
        doc = load_yaml(path)
    except yaml.YAMLError as exc:
        result.errors.append(f"YAML does not parse: {exc}")
        return result

    for err in sorted(_schema_validator().iter_errors(doc), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in err.path) or "(top level)"
        result.errors.append(f"schema: {where}: {err.message}")
    if result.errors:
        return result  # later checks assume a valid shape

    _check_folder_name(path, doc, result)
    _check_attack(doc, result)
    _check_tests(doc, result, repo_root)
    _check_dates(doc, result)
    _check_entities(doc, result)
    _check_schedule(doc, result)
    return result


def _check_folder_name(path: Path, doc: dict, result: Result) -> None:
    folder = path.parent.name
    if folder.startswith("_"):
        return  # templates
    first = doc["attack"]["techniques"][0]
    if not folder.startswith(f"{first}-"):
        result.errors.append(f"folder '{folder}' should start with the first technique, e.g. '{first}-short-name'")


def _check_attack(doc: dict, result: Result) -> None:
    tactics = set(doc["attack"]["tactics"])
    for technique in doc["attack"]["techniques"]:
        allowed = TECHNIQUE_TACTICS.get(technique)
        if allowed is None:
            result.warnings.append(f"{technique} is not in lab/attack.py; tactic pairing not checked")
        elif not tactics & allowed:
            result.errors.append(
                f"{technique} belongs to {sorted(allowed)} in ATT&CK, but tactics are {sorted(tactics)}")


def _check_tests(doc: dict, result: Result, repo_root: Path) -> None:
    kinds = {t["kind"] for t in doc["tests"]}
    for needed in ("attack", "benign"):
        if needed not in kinds:
            result.errors.append(f"needs at least one '{needed}' test")
    for t in doc["tests"]:
        if t["kind"] == "benign" and t["expect"] != {"count": 0}:
            result.errors.append(f"benign test '{t['name']}' should expect count: 0")
        if t["kind"] == "attack" and t["expect"].get("count") == 0:
            result.errors.append(f"attack test '{t['name']}' expects 0 results, so it proves nothing")
        if not (repo_root / t["fixture"]).is_file():
            message = f"fixture not found: {t['fixture']}"
            (result.warnings if doc["status"] in ("draft", "rejected") else result.errors).append(message)


def _check_dates(doc: dict, result: Result) -> None:
    created, modified = date.fromisoformat(doc["created"]), date.fromisoformat(doc["modified"])
    if modified < created:
        result.errors.append("modified is before created")
    log_dates = [date.fromisoformat(c["date"]) for c in doc["changelog"]]
    if log_dates != sorted(log_dates, reverse=True):
        result.errors.append("changelog must be newest first")
    if log_dates and log_dates[0] != modified:
        result.warnings.append("modified date doesn't match the newest changelog entry")


def _check_entities(doc: dict, result: Result) -> None:
    sentinel = doc["queries"].get("sentinel")
    if not sentinel:
        if doc["status"] in ("experimental", "production"):
            result.errors.append("experimental/production detections need a Sentinel query")
        return
    for entity in sentinel.get("entities", []):
        column = entity["column"]
        if column not in BASE_COLUMNS and column not in sentinel["query"]:
            result.warnings.append(f"entity column '{column}' doesn't appear in the query")


def _minutes(value: str) -> int:
    return int(value[:-1]) * {"m": 1, "h": 60, "d": 1440}[value[-1]]


def _check_schedule(doc: dict, result: Result) -> None:
    """A rule that looks back only as far as it runs misses events that arrive late."""
    sentinel = doc["queries"].get("sentinel")
    if not sentinel or doc["status"] in ("draft", "rejected"):
        return
    if _minutes(sentinel["period"]) < _minutes(sentinel["frequency"]) + LATE_EVENT_MINUTES:
        result.errors.append(
            f"period {sentinel['period']} must be at least {LATE_EVENT_MINUTES} minutes longer than "
            f"frequency {sentinel['frequency']}, or events that arrive late are never checked")
    if "now()" not in sentinel["query"]:
        result.errors.append("the query must use now() to pick the hour it reports, or overlapping runs alert twice")


def find_detection_files(root: Path = DETECTIONS_DIR, include_templates: bool = False) -> list[Path]:
    files = sorted(root.glob("*/detection.yaml"))
    return [p for p in files if include_templates or not p.parent.name.startswith("_")]


def check_unique_ids(results: list[Result]) -> None:
    seen: dict[str, Path] = {}
    for r in results:
        try:
            doc_id = load_yaml(r.path).get("id")
        except yaml.YAMLError:
            continue
        if doc_id in seen and doc_id != "DL-0000":
            r.errors.append(f"id {doc_id} already used by {seen[doc_id].parent.name}")
        seen.setdefault(doc_id, r.path)
