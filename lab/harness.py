"""Collect detection test cases from detection.yaml files.

Each case is one entry in a detection's `tests:` block: run the detection's
Sentinel query against a fixture and compare the number of results with
`expect` (exact `count`, or a `min`).

A query that uses now() depends on when Sentinel runs it, so its tests replay the
rule's schedule instead: every run whose look-back window holds a fixture event is
executed with now() set to that run's start time, and the results of all runs are
added up. An exact count then proves each alert is raised once, not once per run.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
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
    frequency: timedelta = timedelta(hours=1)
    period: timedelta = timedelta(hours=1)
    table: str = "LabWinEvent_CL"   # the table the query reads

    @property
    def scheduled(self) -> bool:
        """True when the result depends on the run time, so the schedule must be replayed."""
        return "now()" in self.query

    def run_times(self) -> list[datetime]:
        """Start times of every scheduled run whose look-back window holds a fixture event.

        Runs fall on a fixed grid, every `frequency` from the Unix epoch, as they would on
        any one day in Sentinel.
        """
        rows = json.loads(self.fixture.read_text(encoding="utf-8"))
        step = self.frequency.total_seconds()
        runs: set[datetime] = set()
        for row in rows:
            t = datetime.fromisoformat(row["TimeGenerated"].replace("Z", "+00:00")).timestamp()
            first = math.ceil(t / step) * step  # first run at or after the event
            n = first
            while n < t + self.period.total_seconds():
                runs.add(datetime.fromtimestamp(n, tz=timezone.utc))
                n += step
        return sorted(runs)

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
        table = (doc.get("data_sources") or [{}])[0].get("table", "LabWinEvent_CL")
        frequency = _duration(sentinel.get("frequency", "1h"))
        period = _duration(sentinel.get("period", "1h"))
        for t in doc.get("tests", []):
            cases.append(Case(path.parent.name, t["name"], t["kind"], repo_root / t["fixture"],
                              sentinel["query"], t["expect"], frequency, period, table))
    return cases


def _duration(value: str) -> timedelta:
    """'10m', '1h', '2d' -> timedelta."""
    unit = {"m": "minutes", "h": "hours", "d": "days"}[value[-1]]
    return timedelta(**{unit: int(value[:-1])})
