# Sentinel infrastructure (Bicep)

Everything the detections need in Microsoft Sentinel, as code. Tenant and subscription IDs are never in this repo; they come from whoever runs the deployment.

## What gets deployed

| Resource | Name | What it is for |
|---|---|---|
| Custom table | `LabWinEvent_CL` | Where the replayed Windows and Sysmon events land. Columns come from [`fixtures/schema.json`](../../fixtures/schema.json), the same schema the CI tests use, so the table, the ingestion stream and the tests can never drift apart. |
| Data collection endpoint | `dce-sentinel-lab` | The HTTPS address the Logs Ingestion API accepts data on. |
| Data collection rule | `dcr-labwinevent` | Declares the incoming stream (`Custom-LabWinEvent`) and routes it into the table. |
| Role assignment | Monitoring Metrics Publisher on the collection rule | Lets one named identity send data, and nothing else. |
| Analytics rules | one per detection | Scheduled rules generated from `detections/*/detection.yaml` (see below). |
| SOAR playbook | `pb-dl-triage` (optional, `deployPlaybook=true`) | Logic App that comments on, tags and prioritises every new lab incident. See [`playbooks/`](playbooks/README.md). |
| Workspace and Sentinel | optional (`createWorkspace=true`) | For a fresh environment. By default the existing workspace is used. |

## Rules are generated, not hand-written
`python -m lab rules build` turns every `detection.yaml` into [`rules.generated.json`](rules.generated.json): query, schedule, threshold, severity, ATT&CK tactics, techniques and sub-techniques, and entity mappings. [`modules/rules.bicep`](modules/rules.bicep) deploys one scheduled rule per entry, named from the detection ID so redeploying updates rather than duplicates. CI fails if the generated file is out of date, and compiles the Bicep on every pull request.

The rules module uses a preview API version deliberately: the generally available versions only accept parent techniques (`T1003`), and these detections are mapped to sub-techniques (`T1003.001`).

## Getting events in: replay
There is no Windows estate here, so events reach Sentinel by replaying the test fixtures through the Logs Ingestion API (`python -m lab ingest`). Azure rejects events more than two days old, so timestamps are moved to just before now, keeping the order and the short gaps inside each burst of activity; the real time stays in `OriginalTime`. Exact alert counts are proven in CI on the original timestamps. The replay proves the rules deploy, run on real Sentinel and raise incidents.

## Order of operations
1. **What-if.** `az deployment group what-if` shows exactly what would be created or changed. Nothing is created.
2. **Deploy infrastructure** (`deployRules=false`): table, endpoint, collection rule, role assignment.
3. **Replay** the attack samples into the table.
4. **Deploy the analytics rules** (`deployRules=true`). Sentinel runs a new rule straight away, but each run only reports the hour that ended ten minutes earlier, so replayed events can take until the next hourly run to raise an incident.

```
az deployment group what-if -g <resource-group> -f infra/sentinel/main.bicep -p ingestionPrincipalId=<object id>
az deployment group create  -g <resource-group> -f infra/sentinel/main.bicep -p ingestionPrincipalId=<object id> deployRules=false
python -m lab ingest --endpoint <ingestionEndpoint output> --rule <collectionRuleImmutableId output>
az deployment group create  -g <resource-group> -f infra/sentinel/main.bicep -p ingestionPrincipalId=<object id> deployRules=true
```

## Cost
The endpoint, collection rule, table definition and analytics rules cost nothing on their own. Ingestion is billed per GB; the eight Windows attack samples together come to about 0.9 MB. The workspace has a 0.1 GB daily cap. The playbook runs on the Logic Apps Consumption plan, whose monthly free allowance covers the lab's use.
