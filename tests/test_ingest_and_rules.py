"""Unit tests for the Sentinel replay timing and the rule generator."""

from datetime import datetime, timedelta, timezone

from lab import ingest, sentinel


def _row(ts):
    return {"TimeGenerated": ts, "OriginalTime": ts}


def _t(row):
    return datetime.fromisoformat(row["TimeGenerated"].replace("Z", "+00:00"))


NOW = datetime(2026, 12, 21, 21, 0, tzinfo=timezone.utc)


def test_retime_ends_a_minute_before_now_and_keeps_original_time():
    rows = ingest.retime([_row("2020-11-03T15:51:16.000000Z"), _row("2020-11-03T15:52:16.000000Z")], NOW)
    assert _t(rows[-1]) == NOW - timedelta(minutes=1)
    assert rows[0]["OriginalTime"] == "2020-11-03T15:51:16.000000Z"


def test_retime_keeps_short_gaps_and_squeezes_long_ones():
    rows = ingest.retime([
        _row("2022-09-08T17:00:00.000000Z"),
        _row("2022-09-08T17:00:30.000000Z"),   # 30 s later: kept
        _row("2022-09-08T19:00:00.000000Z"),   # 2 h later: new burst, 1 minute apart
    ], NOW)
    assert _t(rows[1]) - _t(rows[0]) == timedelta(seconds=30)
    assert _t(rows[2]) - _t(rows[1]) == ingest.BETWEEN_BURSTS


def test_retime_stays_inside_two_days_for_every_fixture():
    for technique in ["T1003.001", "T1059.001", "T1053.005", "T1547.001", "T1110.003", "T1136.001", "T1021.002", "T1098"]:
        rows = ingest.retime(ingest.load(technique, include_benign=True), NOW)
        assert NOW - _t(rows[0]) < timedelta(days=2), technique


def test_batches_respect_the_size_limit():
    rows = [{"x": "a" * 100} for _ in range(50)]
    parts = list(ingest.batches(rows, limit=1000))
    assert sum(len(p) for p in parts) == 50
    assert all(len(str(p)) < 1200 for p in parts)


def test_iso_durations():
    assert sentinel.iso_duration("10m") == "PT10M"
    assert sentinel.iso_duration("1h") == "PT1H"
    assert sentinel.iso_duration("1d") == "P1D"


def test_generated_rules_file_is_up_to_date():
    """infra/sentinel/rules.generated.json must be rebuilt whenever a detection changes."""
    assert sentinel.is_up_to_date(), "run: python -m lab rules build"


def test_only_rules_for_tables_in_the_lab_workspace_are_deployed():
    deployed = {r["id"] for r in sentinel.build_rules()}
    everything = {r["id"] for r in sentinel.build_rules(tables={"LabWinEvent_CL", "AWSCloudTrail", "SigninLogs"})}
    assert "DL-0009" not in deployed and "DL-0010" not in deployed
    assert {"DL-0009", "DL-0010"} <= everything
