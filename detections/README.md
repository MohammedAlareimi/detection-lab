# Detections

One folder per detection, named `<first ATT&CK technique>-<short-name>`, for example `T1003.001-lsass-access`.

Each folder holds:

| File | What it is |
|---|---|
| `detection.yaml` | The detection: metadata, ATT&CK mapping, a query per SIEM, tests, false positives, blind spots, changelog |
| `sigma.yml` | A portable Sigma version, used to score robustness with MITRE's Detection Coverage Calculator |
| `README.md` | The write-up (Alerting and Detection Strategy format): goal, strategy, blind spots, validation, response |

To start a new one, copy `_template/`, rename the folder, and run `python3 -m lab validate`.
