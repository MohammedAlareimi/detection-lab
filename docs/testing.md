# How detections are tested

Every pull request runs two jobs in GitHub Actions.

## 1. Validate and unit test (seconds)
- `python3 -m lab validate` checks every `detection.yaml` against the schema and the lab's rules.
- `pytest` runs unit tests for the tooling (parser, fixture selection, validator, helpers).

## 2. Detection tests in the Kusto emulator (a few minutes)
The [Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview) is Microsoft's free Docker image of the KQL engine. CI starts it, then:

1. **Loads each fixture** (`fixtures/<technique>/attack.json`, `benign.json`) into its own table, with the columns of the table it stands in for: `LabWinEvent_CL` for Windows, or Sentinel's `AWSCloudTrail` and `SigninLogs` for the cloud detections.
2. **Checks the plumbing first** (`tests/test_kql_engine.py`): every row arrived, `EventID` is numeric, `TimeGenerated` is a datetime, and `EventData` can be queried as dynamic. If these fail, detection results can't be trusted.
3. **Runs each detection** (`tests/test_detections_kql.py`): the detection's Sentinel query is pointed at the fixture table (`let <table the query reads> = <fixture table>;`) and the results are counted.
   - An `attack` test must return the expected number of results: an exact count where the fixture is fully understood (every detection uses one), or a minimum.
   - A `benign` test must return exactly zero.

   Every query uses `now()` to pick the hour it reports, so its result depends on when Sentinel runs it. The harness replays the rule's schedule: it runs the query once for every scheduled run whose look-back window contains a fixture event, with the table cut to that window and `now()` set to the run's start time, then adds up the results. An exact count across all runs proves each alert is raised once rather than once per overlapping run.

   Each test then runs again with every event arriving nine minutes late, hidden from any run that started before it arrived. The live run measured about seven minutes, so the counts must not change. The validator also rejects a rule whose look-back is not at least ten minutes longer than its schedule.

4. **Checks edge cases** (`tests/test_edge_cases_kql.py`). Some cases a rule must get right are not in the public data, such as Microsoft Defender opening LSASS, or a local account on a machine with a long name. These use a few hand-written events, labelled as such, and are kept apart from the fixtures and out of the attack and normal counts.

No Azure account, credentials or secrets are involved, so these tests keep working whether or not a Sentinel workspace exists.

## What this does not prove
- The emulator runs the Kusto engine, not Sentinel itself. A few Sentinel-only features (for example some built-in functions and watchlists) aren't available, so detections are also deployed to a real Sentinel workspace and checked there.
- Fixtures are samples from one lab environment. Passing tests show the logic behaves as intended on that data, not that it catches every variant of the technique. Each detection's write-up lists its blind spots.

## Running locally
The emulator image only runs on x86-64 processors, so on Apple Silicon the KQL tests are skipped and run in CI. Everything else runs locally:

```
python3 -m lab validate
python3 -m pytest -q
```
