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
The replay showed events taking about seven minutes to arrive. DL-0005 (password spray) had been scheduled every ten minutes over the last ten minutes, which means late events can fall between two runs and never be checked. It now runs hourly over the last hour, still counting in ten-minute buckets. The offline tests could not have shown this, because the emulator has no ingestion delay. That is the reason to run detections in the real product as well as in CI.

## What this does and does not prove
- **Proves:** the Bicep deploys cleanly, the custom table and ingestion pipeline work end to end, each rule's KQL runs in Sentinel itself (not only in the emulator), entity mapping and ATT&CK mapping are accepted, and each rule raises an incident on attack data.
- **Does not prove:** exact alert counts. Replayed timestamps are packed close together (see [`lab/ingest.py`](../../lab/ingest.py)), so rules that count per time window can merge separate attacks into one alert. Exact counts are checked in CI against the original timestamps.

The screenshot is cropped to the query results; no tenant, subscription or account details are shown.
