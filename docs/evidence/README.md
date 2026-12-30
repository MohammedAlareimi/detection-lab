# Evidence: the detections running in Microsoft Sentinel

## 21 December 2026: first live run

All eight detections were deployed to a Microsoft Sentinel workspace from [`infra/sentinel/main.bicep`](../../infra/sentinel/main.bicep), the attack samples were replayed through the Logs Ingestion API, and every rule raised an alert and an incident on its first run.

| Step | Time (UTC) | Result |
|---|---|---|
| Infrastructure deployed (table, collection endpoint and rule, sender role) | 21:05 | Succeeded |
| 545 attack events replayed, eight techniques | 21:07 | All accepted |
| Events visible in `LabWinEvent_CL` | 21:14 | 545 rows, about 7 minutes after sending |
| Eight analytics rules deployed | 21:18 | Succeeded |
| Alerts raised | 21:18 to 21:19 | 8 of 8 rules, one alert each |
| Incidents created | 21:19 | 8 incidents, one per rule |

**Incidents** (`SecurityIncident` table), each with its alert:

![Eight Sentinel incidents, one per detection](sentinel-incidents-2026-12-21.png)

## What the live run changed
The replay showed events taking about seven minutes to arrive. DL-0005 (password spray) had been scheduled every ten minutes over the last ten minutes, which means late events can fall between two runs and never be checked. It was changed that evening to run hourly over the last hour, still counting in ten-minute buckets. That made the gap smaller but did not close it (see 30 December below). The offline tests could not have shown this, because the emulator has no ingestion delay (CI now simulates one). That is the reason to run detections in the real product as well as in CI.

## 21 December 2026: SOAR playbook live
The [triage playbook](../../infra/sentinel/playbooks/README.md) was deployed at 22:04, and the next batch of eight incidents (numbers 51 to 58, created at 22:05) ran through it automatically.

| Check | Result |
|---|---|
| Incidents triaged | 8 of 8, each within about 15 seconds of creation |
| Triage comment | Added to every incident: ATT&CK links, severity, numbered first steps, link to the write-up |
| Tags | Technique IDs (DL-0006 gets both `T1136.001` and `T1136.002`) plus `auto-triaged` |
| Status | The three High severity incidents (DL-0001, DL-0007, DL-0008) moved to Active; the five Medium stayed New |

![Incidents 51 to 58 with the tags and status the playbook set, and the start of each triage comment](sentinel-playbook-2026-12-21.png)

The query shows only the first line of each comment; the full comment has the numbered steps and the link to the write-up.

The same run showed that redeploying a scheduled rule makes Sentinel run it at once. The playbook launcher redeployed the rules, so it raised a duplicate batch of incidents for events still inside the look-back window. Playbook deployments now leave the rules untouched (`deployRules=false`).

## 21 December 2026: a duplicate alert, predicted and then seen
DL-0006 looked back two hours but ran every hour, so the review on 21 December predicted it would check the same account creations twice. At 23:05 its next scheduled run did exactly that: incident 59 repeated an account already reported in incident 38, from events replayed at 21:06. No other rule raised anything, because their look-back matches their schedule.

The fix gives each run its own hour to report on, ending ten minutes before the run starts, and CI now replays Sentinel's hourly schedule to prove each account is reported once. The [DL-0006 write-up](../../detections/T1136.001-account-created/README.md) explains the design.

## 22 December 2026: workspace taken down
With the live runs recorded above, the workspace was permanently deleted. Nothing in the repo depended on it: the detections are tested in CI on every pull request, and [infra/sentinel](../../infra/sentinel/README.md) rebuilds the table, ingestion, rules, playbook and automation rule from scratch.

## 30 December 2026: the late-event fix, corrected
A review of every rule found that the change made to DL-0005 on 21 December was not enough, and that seven other rules had the same gap. Sentinel starts a scheduled run five minutes after its scheduled time. The replay measured about seven minutes of delay, so an event from the last minutes of an hour could arrive after its run had finished, and the next run started its look-back too late to see it.

Every rule now looks back at least two hours and reports only the hour that ended ten minutes before it started, the design DL-0006 and DL-0010 already used. CI replays the schedule with every event arriving nine minutes late and checks that the counts do not change.

These corrected versions are tested in CI only. The workspace had already been taken down, so the live results above are for the earlier versions.

## What this does and does not prove
- **Proves:** the Bicep deploys cleanly, the custom table and ingestion pipeline work end to end, each rule's KQL runs in Sentinel itself (not only in the emulator), entity mapping and ATT&CK mapping are accepted, and each rule raises an incident on attack data.
- **Does not prove:** exact alert counts. Replayed timestamps are packed close together (see [`lab/ingest.py`](../../lab/ingest.py)), so rules that count per time window can merge separate attacks into one alert. Exact counts are checked in CI against the original timestamps.

The screenshot is cropped to the query results; no tenant, subscription or account details are shown.
