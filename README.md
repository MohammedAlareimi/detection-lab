# detection-lab

SIEM engineering lab: ATT&CK-mapped detections as code, each tested automatically against real public attack data, deployed to Microsoft Sentinel with Bicep and GitHub Actions, then taken through Splunk and Elastic from the same files.

**Status:** building Phase 1 (Sentinel). The full README, architecture diagram and results table arrive with the first complete detection.

## Layout

| Path | What lives there |
|---|---|
| `detections/` | One folder per detection: `detection.yaml`, Sigma version, write-up |
| `fixtures/` | Small attack and normal-activity samples the tests run against |
| `lab/` | Python tooling: `validate`, `parse` (Windows XML to table rows), `fixtures build` |
| `schemas/` | JSON Schema for detection files |
| `tests/` | Unit tests for the tooling, and detection tests |
| `infra/sentinel/` | Bicep for the Sentinel environment |
| `docs/` | Detection format, how testing works, techniques in scope |

## Run the checks

```
python3 -m pip install -r requirements.txt
python3 -m lab validate
python3 -m pytest -q
```

CI runs the same checks on every pull request, then runs every detection against attack and normal-activity samples in Microsoft's Kusto emulator. See [docs/testing.md](docs/testing.md).

## Ground rules
- Public datasets only. Nothing from any employer, ever.
- Every claim in this repo links to a test, a pull request or evidence.
