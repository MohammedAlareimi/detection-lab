# detection-lab

SIEM engineering, done the way a production team would do it. This lab has eight MITRE ATT&CK detections written as code. Every pull request tests each one against public attack data and normal activity. Bicep deploys them to Microsoft Sentinel, where they have fired on replayed attacks, and a SOAR playbook triages every incident they raise.

**Status:** Phase 1 (Microsoft Sentinel) is working end to end. Splunk and Elastic versions of the same detections come next.

| | |
|---|---|
| Detections | 8, covering credential access, execution, persistence, privilege escalation and lateral movement ([coverage](docs/techniques.md)) |
| Tests | Every detection is checked for exact attack counts and zero hits on normal activity, in Microsoft's KQL engine, on every pull request |
| Live in Sentinel | 8 of 8 rules raised incidents on replayed attack data ([evidence](docs/evidence/README.md)) |
| Automation | A Logic App comments on, tags and prioritises every incident within about 15 seconds ([playbook](infra/sentinel/playbooks/README.md)) |
| Cost | £0 so far. The workspace has a daily cap and the subscription has a budget alert |

## How it fits together

```mermaid
flowchart LR
  subgraph repo[GitHub repository]
    Y[detection.yaml<br>query, ATT&CK, tests] --> V[CI: validate,<br>unit tests]
    Y --> K[CI: run each query in<br>the Kusto emulator<br>against fixtures]
    W[Write-up<br>ADS format] --> T[Triage notes]
    Y --> R[Generated<br>analytics rules]
  end
  D[(Public attack data<br>Splunk attack_data)] -->|fetch and checksum| F[Fixtures<br>attack + normal]
  F --> K
  R -->|Bicep| S[Microsoft Sentinel]
  F -->|replay via<br>Logs Ingestion API| S
  S -->|incident| A[Automation rule]
  A --> P[Logic App playbook]
  T -->|Bicep| P
  P -->|comment, tags,<br>status| S
```

Each detection is written once. Its `detection.yaml` holds the query, schedule, ATT&CK mapping, entity mapping and tests. From that file the lab generates the Sentinel analytics rule, and from its write-up the lab generates the playbook's triage note. CI fails if either generated file is out of date, so the code, the deployed rule and the response guidance cannot drift apart.

## The detections

| ID | Technique | What it catches | Attack caught | Normal flagged |
|---|---|---|---|---|
| [DL-0001](detections/T1003.001-lsass-access/) | T1003.001 LSASS Memory | LSASS opened from an odd location, or read through a dump DLL or unbacked code | 52 / 52 | 0 / 225 |
| [DL-0002](detections/T1059.001-suspicious-powershell/) | T1059.001 PowerShell | Downloads, encoded or hidden code, version 2 downgrade, known attack tools | 97 / 97 | 0 / 166 |
| [DL-0003](detections/T1053.005-suspicious-scheduled-task/) | T1053.005 Scheduled Task | New task running a script host, a program in a writable folder, or a program with no path | 4 / 4 | 0 / 13 |
| [DL-0004](detections/T1547.001-autostart-registry/) | T1547.001 Run Keys | Autostart value set by or pointing at a script host, or a boot-critical key changed | 23 / 23 | 0 / 100 |
| [DL-0005](detections/T1110.003-password-spray/) | T1110.003 Password Spraying | Ten or more accounts failing on one machine within ten minutes | 7 / 7 sprays | 0 alerts |
| [DL-0006](detections/T1136.001-account-created/) | T1136.001, T1136.002 Create Account | Local account created, or a new account made privileged within an hour | 3 / 3 | 0 / 3 |
| [DL-0007](detections/T1021.002-admin-share-remote-exec/) | T1021.002 SMB Admin Shares | PsExec and Impacket remote execution over ADMIN$ and C$ | 20 / 20 | 0 / 37 |
| [DL-0008](detections/T1098-account-manipulation/) | T1098 Account Manipulation | Privileged group addition, DSRM backdoor, SPN added to a user | 7 / 7 | 0 / 43 |

Every detection has a write-up in the [Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format: the goal, the technical context, blind spots, false positives, how it was validated and how to respond. There is also a Sigma version for portability.

## What makes it more than a rule list

- **Detections are tested like code.** CI starts Microsoft's Kusto emulator, loads the fixtures and runs every query. A change that drops a single attack event or flags a single normal one fails the build. See [docs/testing.md](docs/testing.md).
- **The test data is reproducible.** Fixtures are cut from public datasets by a checked-in manifest, and `scripts/fetch_datasets.py` verifies each source against a SHA-256 checksum. Rebuilding from a fresh download gives byte-identical files.
- **The infrastructure is code.** One Bicep template creates the custom table, the ingestion endpoint and collection rule, the analytics rules, the playbook, its permissions and the automation rule. Every role is scoped as narrowly as Azure allows: the sender role to the one collection rule, the playbook role to the one workspace.
- **It was run in the real product, which changed things.** Running live showed events arriving about seven minutes late, so the password spray rule was rescheduled. It also showed that redeploying a rule makes Sentinel run it at once, so playbook deployments now leave the rules alone. Both are written up in the [evidence](docs/evidence/README.md).
- **Response is automated, not just detection.** The playbook uses a managed identity, holds one least-privilege role and never overwrites an analyst's change.

## Honest limits

- **Lab data, not an estate.** The fixtures come from public attack simulations (Splunk's attack_data, built with Atomic Red Team and similar tools). Passing tests show the logic works on that data. They do not prove it catches every variant, or stays quiet on every real network.
- **Some normal samples are small.** DL-0006 has 3 normal events and DL-0003 has 13. Those zero false positive results are weaker evidence than DL-0001's 225, and more normal data from a real estate would be needed to trust them in production.
- **Replayed timestamps.** Azure only accepts recent events, so the replay moves timestamps to just before now. That proves the rules run and raise incidents in Sentinel, but exact alert counts are checked in CI on the original timestamps, not in the live run.
- **Windows only, so far.** Identity, cloud and Linux techniques are not covered yet.

## Run it yourself

```
python3 -m pip install -r requirements.txt
python3 -m lab validate        # check every detection against the schema
python3 -m pytest -q           # unit tests (KQL tests need Docker on x86-64, or run in CI)
python3 -m lab rules check     # generated rules and triage notes are current
```

To deploy to your own Sentinel workspace, see [infra/sentinel/README.md](infra/sentinel/README.md).

## Layout

| Path | What lives there |
|---|---|
| `detections/` | One folder per detection: `detection.yaml`, `sigma.yml`, write-up |
| `fixtures/` | Attack and normal samples, the manifests that cut them, and source checksums |
| `lab/` | Python tooling: validation, Windows XML parsing, fixture building, rule generation, replay |
| `infra/sentinel/` | Bicep for the workspace pieces, rules and playbook; the playbook definition |
| `tests/` | Unit tests and the per-detection KQL tests |
| `docs/` | Detection format, testing, coverage, evidence |

## Roadmap

1. **Sentinel** (done): detections, CI tests, live deployment, SOAR playbook. Still to come: a health workbook and deployment from GitHub Actions.
2. **Splunk:** the same eight detections in SPL, tested against the same fixtures.
3. **Elastic:** the same eight detections in ES|QL.

## Ground rules

- Public datasets only. Nothing from any employer, ever.
- Every claim in this README links to a test, a pull request or evidence.
