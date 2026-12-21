"""Turn detection.yaml files into Microsoft Sentinel analytics rules.

`python -m lab rules build` writes infra/sentinel/rules.generated.json and the
playbook's triage notes, infra/sentinel/playbooks/triage.generated.json. The Bicep module
infra/sentinel/modules/rules.bicep reads that file and deploys one scheduled analytics
rule per detection, so the YAML stays the only place a rule is written.
"""

from __future__ import annotations

import html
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


# Tables the lab's own workspace has. Detections on Sentinel's connector tables
# (AWSCloudTrail, SigninLogs) are tested in CI but not deployed: the lab workspace has no
# AWS or Entra connector, and Sentinel refuses a rule whose table does not exist.
LAB_WORKSPACE_TABLES = {"LabWinEvent_CL"}


def detection_table(doc: dict) -> str:
    return (doc.get("data_sources") or [{}])[0].get("table", "LabWinEvent_CL")


def build_rules(tables: set[str] = LAB_WORKSPACE_TABLES) -> list[dict]:
    rules = []
    for path in validate.find_detection_files():
        doc = validate.load_yaml(path)
        if doc.get("status") == "rejected" or not (doc.get("queries") or {}).get("sentinel"):
            continue
        if detection_table(doc) not in tables:
            continue
        rules.append(rule_from_detection(doc))
    return sorted(rules, key=lambda r: r["id"])


REPO_URL = "https://github.com/MohammedAlareimi/detection-lab/blob/main"
TRIAGE_OUTPUT = validate.REPO_ROOT / "infra" / "sentinel" / "playbooks" / "triage.generated.json"


def _inline(text: str) -> str:
    """Escape HTML, then turn `code` spans into <code> (Sentinel comments render HTML)."""
    text = html.escape(text, quote=False)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", text)


def response_steps(readme: Path) -> list[str]:
    """The numbered steps under '## Response' in a detection's write-up."""
    steps, inside = [], False
    for line in readme.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            inside = line.strip() == "## Response"
            continue
        m = re.match(r"\d+\.\s+(.*)", line) if inside else None
        if m:
            steps.append(m.group(1).strip())
        elif inside and steps and line.startswith("   ") and line.strip():
            steps[-1] += " " + line.strip()
    return steps


def attack_url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def triage_from_detection(path: Path, doc: dict) -> dict:
    """What the SOAR playbook adds to an incident raised by this detection."""
    folder = path.parent.relative_to(validate.REPO_ROOT).as_posix()
    steps = response_steps(path.parent / "README.md")
    if not steps:
        raise ValueError(f"{folder}/README.md has no numbered steps under '## Response'")
    techniques = ", ".join(
        f'<a href="{attack_url(t)}">{t}</a>' for t in doc["attack"]["techniques"]
    )
    message = (
        f"<p><b>{html.escape(doc['id'])} triage</b> (added automatically)</p>"
        f"<p>MITRE ATT&CK: {techniques}. Severity: {html.escape(doc['severity'])}.</p>"
        "<p>First steps:</p><ol>"
        + "".join(f"<li>{_inline(s)}</li>" for s in steps)
        + "</ol>"
        f'<p>Full write-up: <a href="{REPO_URL}/{folder}/README.md">{folder}</a></p>'
    )
    labels = [{"labelName": t, "labelType": "User"} for t in doc["attack"]["techniques"]]
    labels.append({"labelName": "auto-triaged", "labelType": "User"})
    return {"message": message, "labels": labels}


def build_triage() -> dict:
    triage = {}
    for path in validate.find_detection_files():
        doc = validate.load_yaml(path)
        if doc.get("status") == "rejected" or not (doc.get("queries") or {}).get("sentinel"):
            continue
        triage[doc["id"]] = triage_from_detection(path, doc)
    return dict(sorted(triage.items()))


def render(data) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def write(out: Path = OUTPUT, triage_out: Path = TRIAGE_OUTPUT) -> int:
    rules = build_rules()
    out.write_text(render(rules), encoding="utf-8")
    triage_out.parent.mkdir(parents=True, exist_ok=True)
    triage_out.write_text(render(build_triage()), encoding="utf-8")
    return len(rules)


def is_up_to_date(out: Path = OUTPUT, triage_out: Path = TRIAGE_OUTPUT) -> bool:
    return (
        out.exists()
        and out.read_text(encoding="utf-8") == render(build_rules())
        and triage_out.exists()
        and triage_out.read_text(encoding="utf-8") == render(build_triage())
    )
