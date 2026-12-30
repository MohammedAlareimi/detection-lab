"""Replay fixture events into Microsoft Sentinel through the Logs Ingestion API.

    python -m lab ingest T1003.001 --endpoint <url> --rule <immutable id> [--benign] [--dry-run]

Azure rejects events whose TimeGenerated is more than two days old, and an analytics rule
only looks back over its query period (two or three hours for these rules). So timestamps are
moved to just before now:

- Events are split into bursts wherever there is a gap of more than 30 minutes.
- Inside a burst the real gaps are kept (capped at 2 minutes), so the order of events and
  short sequences such as "account created, then added to Administrators" are preserved.
- Bursts are laid end to end, 10 seconds apart, finishing a minute ago. Every fixture then
  fits inside ten minutes or so, which the rules' look-back windows cover.

Because bursts are packed together, rules that count events per ten-minute window (the
password spray rule) can merge several runs into one alert. That is expected: exact alert
counts are proven in CI against the original timestamps; the replay proves the rules
deploy, run on real Sentinel and raise incidents. Replay first, then deploy the rules:
Sentinel runs a new rule straight away. Each run only reports the hour that ended ten
minutes earlier, so replayed events may wait for the next hourly run.
"""

from __future__ import annotations

import gzip
import json
import shutil
import subprocess
import urllib.request
from datetime import datetime, timedelta, timezone

from lab import fixtures

BURST_GAP = timedelta(minutes=30)
MAX_STEP = timedelta(minutes=2)
BETWEEN_BURSTS = timedelta(seconds=10)
MAX_BATCH_BYTES = 900_000  # the API takes up to 1 MB per call
API_VERSION = "2023-01-01"


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _format(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def retime(rows: list[dict], now: datetime | None = None) -> list[dict]:
    """Return copies of rows with TimeGenerated moved to just before `now` (see module doc)."""
    if not rows:
        return []
    now = now or datetime.now(timezone.utc)
    ordered = sorted(rows, key=lambda r: r["TimeGenerated"])
    offsets: list[timedelta] = []
    position = timedelta(0)
    previous = _parse(ordered[0]["TimeGenerated"])
    for row in ordered:
        current = _parse(row["TimeGenerated"])
        gap = current - previous
        position += BETWEEN_BURSTS if gap > BURST_GAP else min(gap, MAX_STEP)
        offsets.append(position)
        previous = current
    end = offsets[-1]
    finish = now - timedelta(minutes=1)
    out = []
    for row, offset in zip(ordered, offsets):
        copy = dict(row)
        copy["OriginalTime"] = row.get("OriginalTime") or row["TimeGenerated"]
        copy["TimeGenerated"] = _format(finish - (end - offset))
        out.append(copy)
    return out


def batches(rows: list[dict], limit: int = MAX_BATCH_BYTES):
    batch: list[dict] = []
    size = 2
    for row in rows:
        encoded = len(json.dumps(row).encode()) + 1
        if batch and size + encoded > limit:
            yield batch
            batch, size = [], 2
        batch.append(row)
        size += encoded
    if batch:
        yield batch


def access_token() -> str:
    """Token for the Logs Ingestion API from the signed-in Azure CLI user."""
    az = shutil.which("az")
    if not az:
        raise SystemExit("Azure CLI (az) not found. Run this on the machine where you ran az login.")
    result = subprocess.run(
        [az, "account", "get-access-token", "--resource", "https://monitor.azure.com", "--query", "accessToken", "-o", "tsv"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"Could not get a token (try az login): {result.stderr.strip()}")
    return result.stdout.strip()


def send(rows: list[dict], endpoint: str, rule_id: str, stream: str, token: str) -> None:
    url = f"{endpoint.rstrip('/')}/dataCollectionRules/{rule_id}/streams/{stream}?api-version={API_VERSION}"
    body = gzip.compress(json.dumps(rows).encode())
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
    })
    with urllib.request.urlopen(request) as response:
        if response.status not in (200, 204):
            raise SystemExit(f"Ingestion failed with HTTP {response.status}")


def load(technique: str, include_benign: bool) -> list[dict]:
    folder = fixtures.FIXTURES_DIR / technique
    rows = json.loads((folder / "attack.json").read_text(encoding="utf-8"))
    if include_benign:
        rows += json.loads((folder / "benign.json").read_text(encoding="utf-8"))
    return rows


def run(technique: str, endpoint: str, rule_id: str, stream: str, include_benign: bool, dry_run: bool) -> int:
    rows = retime(load(technique, include_benign))
    parts = list(batches(rows))
    print(f"{technique}: {len(rows)} event(s) in {len(parts)} batch(es), "
          f"TimeGenerated {rows[0]['TimeGenerated']} to {rows[-1]['TimeGenerated']}")
    if dry_run:
        print("dry run: nothing sent")
        return 0
    token = access_token()
    for i, part in enumerate(parts, 1):
        send(part, endpoint, rule_id, stream, token)
        print(f"  sent batch {i}/{len(parts)} ({len(part)} events)")
    print("done. Events usually appear in the table within 5 minutes; rules run on their own schedule.")
    return 0
