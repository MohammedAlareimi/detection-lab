"""Turn raw Windows event logs into rows for the LabWinEvent_CL table.

Input: Windows XML events, one per line (how Splunk Attack Data stores Sysmon and
Security logs). Output: flat dictionaries, one per event, matching
fixtures/schema.json. The same rows are used by the tests (Kusto emulator) and
sent to Microsoft Sentinel by the ingestion script, so detections see identical
data in both places.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from pathlib import Path

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Fields promoted from EventData to top-level columns because detections use
# them constantly. Everything else stays in the EventData dynamic column.
PROMOTED = [
    "Image", "CommandLine", "ParentImage", "ParentCommandLine", "User",
    "SourceImage", "TargetImage", "GrantedAccess", "CallTrace",
    "TargetObject", "TargetFilename",
    "SubjectUserName", "TargetUserName", "LogonType", "IpAddress",
]

COLUMNS = [
    ("TimeGenerated", "datetime"), ("OriginalTime", "datetime"), ("Computer", "string"),
    ("Channel", "string"), ("Provider", "string"), ("EventID", "int"), ("EventRecordID", "long"),
    ("Dataset", "string"),
    *[(name, "string") for name in PROMOTED],
    ("EventData", "dynamic"),
]


class ParseError(ValueError):
    """A line that looks like an event but can't be parsed."""


def parse_xml_event(line: str, dataset: str = "") -> dict:
    """Parse one Windows XML event into a LabWinEvent_CL row."""
    try:
        root = ET.fromstring(line)
    except ET.ParseError as exc:
        raise ParseError(f"not valid XML: {exc}") from exc

    system = root.find("e:System", NS)
    if system is None:
        raise ParseError("no <System> element")

    def text(tag: str) -> str:
        el = system.find(f"e:{tag}", NS)
        return (el.text or "").strip() if el is not None else ""

    provider = system.find("e:Provider", NS)
    created = system.find("e:TimeCreated", NS)
    timestamp = _iso(created.get("SystemTime", "") if created is not None else "")
    if not timestamp:
        raise ParseError("no TimeCreated/SystemTime")

    event_data: dict[str, str] = {}
    for data in root.findall("e:EventData/e:Data", NS):
        name = data.get("Name")
        if name:
            event_data[name] = (data.text or "").strip()

    row = {
        "TimeGenerated": timestamp,
        "OriginalTime": timestamp,
        "Computer": text("Computer"),
        "Channel": text("Channel"),
        "Provider": provider.get("Name", "") if provider is not None else "",
        "EventID": int(text("EventID") or 0),
        "EventRecordID": int(text("EventRecordID") or 0),
        "Dataset": dataset,
    }
    for name in PROMOTED:
        row[name] = event_data.get(name, "")
    row["EventData"] = event_data
    return row


def _iso(system_time: str) -> str:
    """Windows gives 7 fractional digits (100 ns); trim to microseconds for KQL."""
    if not system_time:
        return ""
    value = system_time.rstrip("Z")
    if "." in value:
        whole, frac = value.split(".", 1)
        value = f"{whole}.{frac[:6]}"
    return value + "Z"


def iter_events(path: Path, dataset: str = "") -> Iterator[dict]:
    """Yield rows from a file of Windows XML events.

    Usually one event per line, but a command line containing newlines (common
    with PowerShell) splits an event over several lines, so lines are joined
    until the closing </Event> tag.
    """
    buffer: list[str] = []
    start = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not buffer:
                if not line.strip():
                    continue
                if not line.lstrip().startswith("<Event"):
                    raise ParseError(f"{path.name}:{lineno}: not an XML event; only XmlWinEventLog files are supported")
                start = lineno
            buffer.append(line)
            if line.rstrip().endswith("</Event>"):
                try:
                    yield parse_xml_event("\n".join(buffer).strip(), dataset)
                except ParseError as exc:
                    raise ParseError(f"{path.name}:{start}: {exc}") from exc
                buffer = []
    if buffer:
        raise ParseError(f"{path.name}:{start}: event never closed (truncated file?)")


def write_json(rows: Iterable[dict], out: Path) -> int:
    rows = list(rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    # One event per line: compact, and pull-request diffs stay readable.
    body = ",\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows)
    out.write_text(f"[\n{body}\n]\n" if rows else "[]\n", encoding="utf-8")
    return len(rows)
