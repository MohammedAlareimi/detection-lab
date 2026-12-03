# detection-lab

ATT&CK-mapped detections as code, tested in CI and deployed to Microsoft Sentinel, then Splunk, then Elastic.

**Status:** Phase 0 (setup). Private until Phase 1 is finished.

## Layout

| Path | What lives there |
|---|---|
| `rules/sentinel/` | Sentinel scheduled analytics rules, one YAML file per rule |
| `rules/_template.yaml` | Copy this to start a new rule |
| `tests/` | Test cases per rule (added in Phase 1) |
| `scripts/validate_rules.py` | Checks every rule has the required fields |
| `docs/techniques.md` | The 8 ATT&CK techniques in scope |

Datasets are kept outside the repo (see `.gitignore`).

## Adding a rule

1. Copy `rules/_template.yaml` to `rules/sentinel/<technique>-<short-name>.yaml`.
2. Fill in every field.
3. Run `python3 scripts/validate_rules.py` before pushing. CI runs it too.
