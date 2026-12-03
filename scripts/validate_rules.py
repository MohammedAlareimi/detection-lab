"""Check every rule in rules/sentinel/ has the required fields filled in."""
import sys
from pathlib import Path

import yaml

REQUIRED = ["name", "description", "severity", "tactics", "techniques", "query"]
SEVERITIES = {"Informational", "Low", "Medium", "High"}

rules = sorted(Path("rules/sentinel").glob("*.yaml"))
errors = []
for path in rules:
    rule = yaml.safe_load(path.read_text()) or {}
    for field in REQUIRED:
        if not rule.get(field):
            errors.append(f"{path}: missing '{field}'")
    if rule.get("severity") and rule["severity"] not in SEVERITIES:
        errors.append(f"{path}: severity must be one of {sorted(SEVERITIES)}")

print(f"Checked {len(rules)} rule(s).")
for e in errors:
    print("ERROR", e)
sys.exit(1 if errors else 0)
