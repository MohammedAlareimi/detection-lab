"""Collect detection test cases from detection.yaml files.

Each case is one entry in a detection's `tests:` block: run the detection's
Sentinel query against a fixture and compare the number of results with
`expect` (exact `count`, or a `min`).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from lab import validate


@dataclass(frozen=True)
class Case:
    detection: str     # folder name, e.g. T1003.001-lsass-access
    name: str          # test name from the YAML
    kind: str          # attack | benign
    fixture: Path
    query: str
    expect: dict

    @property
    def id(self) -> str:
        return f"{self.detection}::{self.kind}::{self.name}"

    def check(self, count: int) -> tuple[bool, str]:
        if "count" in self.expect:
            ok = count == self.expect["count"]
            return ok, f"expected exactly {self.expect['count']}, got {count}"
        ok = count >= self.expect["min"]
        return ok, f"expected at least {self.expect['min']}, got {count}"


def collect(detections_dir: Path = validate.DETECTIONS_DIR, repo_root: Path = validate.REPO_ROOT) -> list[Case]:
    cases: list[Case] = []
    for path in validate.find_detection_files(detections_dir):
        doc = validate.load_yaml(path)
        sentinel = (doc.get("queries") or {}).get("sentinel")
        if not sentinel or doc.get("status") == "rejected":
            continue
        for t in doc.get("tests", []):
            cases.append(Case(path.parent.name, t["name"], t["kind"], repo_root / t["fixture"],
                              sentinel["query"], t["expect"]))
    return cases
