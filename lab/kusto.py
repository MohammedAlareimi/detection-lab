"""Minimal client for the Kusto emulator, used to run detection KQL in tests.

The emulator is Microsoft's free Docker image of the Kusto query engine (the same
query language Sentinel uses). It needs no Azure account and no credentials, so
detection tests run in GitHub Actions on every pull request.

Only the standard library is used: two REST endpoints are enough.
  POST /v1/rest/mgmt   control commands (create table, ingest)
  POST /v1/rest/query  queries
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from lab import cloud

DEFAULT_DB = "NetDefaultDB"  # the database the emulator starts with


class KustoError(RuntimeError):
    """The engine rejected a command or query."""


def table_name(fixture: Path) -> str:
    """fixtures/T1003.001/attack.json -> Fixture_T1003_001_attack"""
    return "Fixture_" + re.sub(r"[^A-Za-z0-9]", "_", f"{fixture.parent.name}_{fixture.stem}")


def fixture_table(fixture: Path) -> str:
    """The Sentinel table a fixture stands in for, from the manifest next to it."""
    manifest = fixture.parent / "manifest.yaml"
    if manifest.exists():
        return yaml.safe_load(manifest.read_text(encoding="utf-8")).get("table", cloud.WINDOWS_TABLE)
    return cloud.WINDOWS_TABLE


def create_table_command(name: str, table: str = cloud.WINDOWS_TABLE) -> str:
    cols = ", ".join(f"['{col}']:{kql_type}" for col, kql_type in cloud.columns(table))
    return f".create table ['{name}'] ({cols})"


def ingestion_mapping(table: str = cloud.WINDOWS_TABLE) -> str:
    """JSON mapping: every column is read from the property with the same name."""
    # Column names are plain identifiers, so dot paths ($.Name) are safe, and the
    # mapping contains no single quotes (it sits inside a single-quoted KQL string).
    mapping = [{"column": col, "Properties": {"Path": f"$.{col}"}} for col, _ in cloud.columns(table)]
    return json.dumps(mapping, separators=(",", ":"))


def ingest_command(name: str, container_path: str, table: str = cloud.WINDOWS_TABLE) -> str:
    return (f".ingest into table ['{name}'] (@'{container_path}') "
            f"with (format='json', ingestionMapping='{ingestion_mapping(table)}')")


def ingest_inline_command(name: str, jsonl_text: str, table: str = cloud.WINDOWS_TABLE) -> str:
    return (f".ingest inline into table ['{name}'] "
            f"with (format='json', ingestionMapping='{ingestion_mapping(table)}') <|\n{jsonl_text}")


def write_json_lines(fixture: Path, out_dir: Path) -> Path:
    """The engine ingests one JSON object per line; fixtures are JSON arrays."""
    rows = json.loads(fixture.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{table_name(fixture)}.jsonl"
    out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    return out


def _kql_datetime(value: datetime) -> str:
    return "datetime(" + value.strftime("%Y-%m-%dT%H:%M:%S.%fZ") + ")"


def wrap_query(table: str, detection_query: str, run_time: datetime | None = None,
               period: timedelta | None = None, source_table: str = cloud.WINDOWS_TABLE,
               delay: timedelta = timedelta(0)) -> str:
    """Point the detection at a fixture table instead of the real table, and count results.

    `source_table` is the table the query reads (LabWinEvent_CL, AWSCloudTrail, SigninLogs).

    With `run_time` and `period`, behave like one scheduled run in Sentinel: the table only
    holds events from the rule's look-back window, and now() is that run's start time.
    `delay` is how long every event took to reach the table: events that had not arrived
    when the run started are hidden from it.
    """
    query = detection_query.rstrip().rstrip(";")
    source = f"['{table}']"
    if run_time is not None:
        start = run_time - period
        source += (f" | where TimeGenerated > {_kql_datetime(start)}"
                   f" and TimeGenerated <= {_kql_datetime(run_time - delay)}")
        query = query.replace("now()", _kql_datetime(run_time))
    return f"let {source_table} = {source};\n{query}\n| count"


class Emulator:
    def __init__(self, uri: str, database: str = DEFAULT_DB, timeout: float = 120):
        self.uri = uri.rstrip("/")
        self.database = database
        self.timeout = timeout

    def _post(self, path: str, csl: str) -> dict:
        body = json.dumps({"db": self.database, "csl": csl}).encode()
        req = urllib.request.Request(f"{self.uri}{path}", data=body,
                                     headers={"Content-Type": "application/json; charset=utf-8"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            raise KustoError(f"{exc.code} from engine:\n{detail[:2000]}\n--- command ---\n{csl[:1500]}") from exc

    def mgmt(self, csl: str) -> list[list]:
        return self._post("/v1/rest/mgmt", csl)["Tables"][0]["Rows"]

    def query(self, csl: str) -> list[list]:
        return self._post("/v1/rest/query", csl)["Tables"][0]["Rows"]

    def wait_until_ready(self, seconds: float = 300) -> None:
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                self.mgmt(".show databases")
                return
            except (urllib.error.URLError, ConnectionError, KustoError, OSError) as exc:
                last = exc
                time.sleep(3)
        raise TimeoutError(f"Kusto emulator not ready after {seconds}s: {last}")

    def load_fixture(self, fixture: Path, host_dir: Path, container_dir: str) -> str:
        """Create a table for the fixture and ingest it. Returns the table name."""
        name = table_name(fixture)
        jsonl = write_json_lines(fixture, host_dir)
        self.mgmt(f".drop table ['{name}'] ifexists")
        table = fixture_table(fixture)
        self.mgmt(create_table_command(name, table))
        try:
            # Preferred: the engine reads the file from the shared folder.
            self.mgmt(ingest_command(name, f"{container_dir.rstrip('/')}/{jsonl.name}", table))
        except KustoError as file_error:
            # Fallback: send the rows in the command itself.
            try:
                self.mgmt(ingest_inline_command(name, jsonl.read_text(encoding="utf-8"), table))
            except KustoError as inline_error:
                raise KustoError(f"file ingest failed:\n{file_error}\n\ninline ingest failed:\n{inline_error}") from inline_error
        return name

    def load_inline(self, name: str, rows: list[dict], table: str = cloud.WINDOWS_TABLE) -> str:
        """Create a table from a few rows, sent in the command itself. Returns the table name."""
        self.mgmt(f".drop table ['{name}'] ifexists")
        self.mgmt(create_table_command(name, table))
        lines = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
        self.mgmt(ingest_inline_command(name, lines, table))
        return name

    def count(self, table: str, detection_query: str, run_time: datetime | None = None,
              period: timedelta | None = None, source_table: str = cloud.WINDOWS_TABLE,
              delay: timedelta = timedelta(0)) -> int:
        rows = self.query(wrap_query(table, detection_query, run_time, period, source_table, delay))
        return int(rows[0][0])
