"""Turn detection.yaml files into Microsoft Sentinel analytics rules.

`python -m lab rules build` writes infra/sentinel/rules.generated.json. The Bicep module
infra/sentinel/modules/rules.bicep reads that file and deploys one scheduled analytics
rule per detection, so the YAML stays the only place a rule is written.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from lab import validate

OUTPUT = validate.REPO_ROOT / "infra" / "sentinel" / "rules.generated.json"

# Sentinel entity types and the identifier each of our columns fills.
ENTITY_IDENTIFIER = {
    "Account": "FullName",
    "Host": "FullName",
    "IP": "Address",
    "Process": "CommandLine",
    "File": "Name",
    "URL": "Url",
    "DNS": "DomainName",
    "RegistryKey": "Key",
    "RegistryValue": "Name",
}

OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}


def iso_duration(value: str) -> str:
    """'10m' -> 'PT10M', '1h' -> 'PT1H', '1d' -> 'P1D'."""
    m = re.fullmatch(r"(\d+)([mhd])", value)
    if not m:
        raise ValueError(f"unsupported duration {value!r}; use e.g. 10m, 1h, 1d")
    n, unit = m.groups()
    return f"P{n}D" if unit == "d" else f"PT{n}{unit.upper()}"


def rule_from_detection(doc: dict) -> dict:
    s = doc["queries"]["sentinel"]
    techniques = doc["attack"]["techniques"]
    parents = sorted({t.split(".")[0] for t in techniques})
    subs = sorted(t for t in techniques if "." in t)
    return {
        "id": doc["id"],
        "displayName": f"{doc['id']} {doc['name']}"[:255],
        "description": " ".join(doc["description"].split()),
        "severity": doc["severity"],
        "query": s["query"],
        "queryFrequency": iso_duration(s["frequency"]),
        "queryPeriod": iso_duration(s["period"]),
        "triggerOperator": OPERATORS[s["trigger"]["operator"]],
        "triggerThreshold": s["trigger"]["threshold"],
        "tactics": doc["attack"]["tactics"],
        "techniques": parents,
        "subTechniques": subs,
        "entityMappings": [
            {
                "entityType": e["type"],
                "fieldMappings": [{"identifier": ENTITY_IDENTIFIER[e["type"]], "columnName": e["column"]}],
            }
            for e in s.get("entities", [])
        ],
        "enabled": doc["status"] in ("experimental", "production"),
    }


def build_rules() -> list[dict]:
    rules = []
    for path in validate.find_detection_files():
        doc = validate.load_yaml(path)
        if doc.get("status") == "rejected" or not (doc.get("queries") or {}).get("sentinel"):
            continue
        rules.append(rule_from_detection(doc))
    return sorted(rules, key=lambda r: r["id"])


def render(rules: list[dict]) -> str:
    return json.dumps(rules, indent=2, ensure_ascii=False) + "\n"


def write(out: Path = OUTPUT) -> int:
    rules = build_rules()
    out.write_text(render(rules), encoding="utf-8")
    return len(rules)


def is_up_to_date(out: Path = OUTPUT) -> bool:
    return out.exists() and out.read_text(encoding="utf-8") == render(build_rules())
