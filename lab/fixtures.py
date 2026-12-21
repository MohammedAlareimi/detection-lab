"""Build test fixtures from the raw datasets, reproducibly.

Each fixtures/<technique>/manifest.yaml says which raw file to read and which
events count as attack, benign or excluded, with a reason for each. Anyone with
the datasets can rebuild the exact same fixture files:

    python3 -m lab fixtures build T1003.001

Attack and benign are chosen by what happened in the dataset (which process,
which test), never by copying the detection's own logic. Otherwise the tests
would only prove the query agrees with itself.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import yaml

from lab import cloud, parse
from lab.select import every_nth, select

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"


def datasets_dir() -> Path:
    """Raw data lives outside the repo: $LAB_DATASETS or ../datasets/splunk-attack-data."""
    env = os.environ.get("LAB_DATASETS")
    return Path(env) if env else REPO_ROOT.parent / "datasets" / "splunk-attack-data"


def build(technique: str) -> dict[str, int]:
    folder = FIXTURES_DIR / technique
    manifest = yaml.safe_load((folder / "manifest.yaml").read_text(encoding="utf-8"))
    # `source` is one file or a list of files under the datasets folder.
    sources = manifest["source"] if isinstance(manifest["source"], list) else [manifest["source"]]
    # Windows fixtures go to LabWinEvent_CL; cloud fixtures name the Sentinel table they mimic.
    table = manifest.get("table", cloud.WINDOWS_TABLE)
    rows = []
    for source in sources:
        dataset = f"splunk-attack-data/{source}"
        if table == cloud.WINDOWS_TABLE:
            rows.extend(parse.iter_events(datasets_dir() / source, dataset=dataset))
        else:
            rows.extend(cloud.iter_rows(table, datasets_dir() / source, dataset=dataset))

    excluded = select(rows, manifest.get("exclude", {}).get("rules", []))
    excluded_ids = {id(r) for r in excluded}
    attack = [r for r in select(rows, manifest["attack"]["rules"]) if id(r) not in excluded_ids]
    attack_ids = {id(r) for r in attack}

    benign: list[dict] = []
    for group in manifest["benign"]["groups"]:
        unless = select(rows, group.get("unless", []))
        unless_ids = {id(r) for r in unless}
        picked = [r for r in select(rows, group["rules"])
                  if id(r) not in attack_ids | excluded_ids | unless_ids and r not in benign]
        benign.extend(every_nth(picked, group.get("limit", 0)))

    counts = {
        "source_events": len(rows),
        "attack": parse.write_json(attack, folder / "attack.json"),
        "benign": parse.write_json(benign, folder / "benign.json"),
        "excluded": len(excluded),
    }
    return counts


def write_table_schema(out: Path = FIXTURES_DIR / "schema.json") -> None:
    """Column list for LabWinEvent_CL, used by the emulator and by Bicep."""
    schema = {"table": "LabWinEvent_CL",
              "columns": [{"name": n, "type": t} for n, t in parse.COLUMNS]}
    out.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
