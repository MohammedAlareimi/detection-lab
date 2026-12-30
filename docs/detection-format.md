# Detection format

Every detection is one `detection.yaml`, checked against [`schemas/detection.schema.json`](../schemas/detection.schema.json) on every pull request.

## Why one file per detection
The same detection is taken through Microsoft Sentinel, then Splunk, then Elastic. Metadata, ATT&CK mapping, tests and documentation are written once. Only the query changes per SIEM (`queries.sentinel`, `queries.splunk`, `queries.elastic`).

## Fields
| Field | Meaning |
|---|---|
| `id` | Stable ID (`DL-0001`). Never reused, even if a detection is deleted. |
| `status` | `draft`, `experimental`, `production` or `rejected`. Rejected detections stay in the repo with the reason, because knowing what didn't work is part of the job. |
| `attack` | ATT&CK tactics and techniques. The validator checks the technique really belongs to the tactic. |
| `data_sources` | Table and event types the query needs. |
| `queries` | One block per SIEM. Sentinel blocks include schedule, trigger and entity mapping. |
| `tests` | At least one `attack` test (must return results) and one `benign` test (must return nothing), each pointing at a file in `fixtures/`. |
| `false_positives`, `blind_spots` | Written honestly. These become part of the write-up. |
| `changelog` | Newest first. `modified` should match the newest entry. |

## What the validator checks beyond the schema
- Folder name starts with the first technique ID.
- IDs are unique.
- Technique and tactic pairing is correct.
- Attack and benign tests both exist; benign tests expect exactly zero results.
- Fixture files exist (a warning while `draft`, an error after).
- Dates make sense and the changelog is in order.
- Entity mapping columns appear in the query.
- The look-back is at least ten minutes longer than the schedule, and the query uses `now()` to pick the hour it reports, so late events are checked and no event is reported twice.
