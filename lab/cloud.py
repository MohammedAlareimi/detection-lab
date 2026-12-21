"""Turn raw cloud logs into rows shaped like Microsoft Sentinel's own tables.

The Windows detections use the lab's custom table, LabWinEvent_CL. Cloud and identity
detections are written against the tables Sentinel fills from its built-in connectors,
so the queries work unchanged in a real workspace:

- AWSCloudTrail, from the Amazon Web Services connector (CloudTrail JSON records)
- SigninLogs, from the Microsoft Entra ID connector (Entra sign-in log records)

Only the columns the detections need are kept. Names and types follow Sentinel's
schema for each table; `Dataset` is added so every row says which public file it
came from. Column lists live in fixtures/tables/<table>.json.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from lab import parse

TABLES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "tables"
WINDOWS_TABLE = "LabWinEvent_CL"


def columns(table: str) -> list[tuple[str, str]]:
    """(name, KQL type) for every column of a fixture table."""
    if table == WINDOWS_TABLE:
        return list(parse.COLUMNS)
    spec = json.loads((TABLES_DIR / f"{table}.json").read_text(encoding="utf-8"))
    return [(c["name"], c["type"]) for c in spec["columns"]]


def _iso(value: str) -> str:
    """Normalise a timestamp to the lab's format, microseconds and Z."""
    value = value.replace("Z", "").split("+")[0]
    if "." in value:
        whole, frac = value.split(".")
        value = f"{whole}.{(frac + '000000')[:6]}"
    else:
        value += ".000000"
    return value + "Z"


def _text(value) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"), sort_keys=True)


def cloudtrail_row(record: dict, dataset: str) -> dict:
    identity = record.get("userIdentity") or {}
    return {
        "TimeGenerated": _iso(record["eventTime"]),
        "EventName": record.get("eventName", ""),
        "EventSource": record.get("eventSource", ""),
        "AWSRegion": record.get("awsRegion", ""),
        "SourceIpAddress": record.get("sourceIPAddress", ""),
        "UserAgent": record.get("userAgent", ""),
        "UserIdentityType": identity.get("type", ""),
        "UserIdentityArn": identity.get("arn", ""),
        "UserIdentityUserName": identity.get("userName", ""),
        "RecipientAccountId": record.get("recipientAccountId", ""),
        "ErrorCode": record.get("errorCode") or "",
        "ErrorMessage": record.get("errorMessage") or "",
        # Sentinel stores request parameters as a JSON string; queries use parse_json().
        "RequestParameters": _text(record.get("requestParameters")),
        "Dataset": dataset,
    }


def signin_row(record: dict, dataset: str) -> dict:
    props = record.get("properties") or {}
    location = props.get("location") or {}
    return {
        "TimeGenerated": _iso(record["time"]),
        "UserPrincipalName": props.get("userPrincipalName", ""),
        "UserDisplayName": props.get("userDisplayName", ""),
        "IPAddress": props.get("ipAddress") or record.get("callerIpAddress", ""),
        "Location": location.get("countryOrRegion", "") if isinstance(location, dict) else str(location),
        "ResultType": str(record.get("resultType", "")),
        "ResultDescription": record.get("resultDescription", ""),
        "AppDisplayName": props.get("appDisplayName", ""),
        "ClientAppUsed": props.get("clientAppUsed", ""),
        "UserAgent": props.get("userAgent", ""),
        "ConditionalAccessStatus": props.get("conditionalAccessStatus", ""),
        "IsInteractive": bool(props.get("isInteractive", False)),
        "Dataset": dataset,
    }


CONVERTERS = {"AWSCloudTrail": cloudtrail_row, "SigninLogs": signin_row}


def iter_rows(table: str, path: Path, dataset: str = "") -> Iterator[dict]:
    """One row per JSON record (one record per line) in a raw cloud log file."""
    convert = CONVERTERS[table]
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield convert(json.loads(line), dataset)
