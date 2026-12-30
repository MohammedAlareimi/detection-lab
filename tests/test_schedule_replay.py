"""The schedule replay used for detections whose query depends on now()."""

import json
from datetime import datetime, timedelta, timezone

from lab.harness import Case
from lab.kusto import wrap_query

UTC = timezone.utc


def _case(tmp_path, times, query="T | where TimeGenerated > now() - 1h", period="3h"):
    fixture = tmp_path / "f.json"
    fixture.write_text(json.dumps([{"TimeGenerated": t} for t in times]))
    hours = int(period[:-1])
    return Case("d", "n", "attack", fixture, query, {"count": 1}, timedelta(hours=1), timedelta(hours=hours))


def test_every_run_that_can_see_an_event_is_replayed(tmp_path):
    case = _case(tmp_path, ["2024-02-01T21:10:07.000000Z"])
    assert case.run_times() == [
        datetime(2024, 2, 1, 22, tzinfo=UTC),
        datetime(2024, 2, 1, 23, tzinfo=UTC),
        datetime(2024, 2, 2, 0, tzinfo=UTC),
    ]


def test_an_event_exactly_on_a_run_is_seen_by_that_run(tmp_path):
    case = _case(tmp_path, ["2024-02-01T22:00:00.000000Z"], period="1h")
    assert case.run_times() == [datetime(2024, 2, 1, 22, tzinfo=UTC)]


def test_runs_shared_by_nearby_events_are_not_repeated(tmp_path):
    case = _case(tmp_path, ["2024-02-01T21:10:07.000000Z", "2024-02-01T21:10:53.000000Z"])
    assert len(case.run_times()) == 3


def test_only_queries_using_now_are_replayed(tmp_path):
    assert _case(tmp_path, ["2024-02-01T21:10:07.000000Z"]).scheduled
    assert not _case(tmp_path, ["2024-02-01T21:10:07.000000Z"], query="T | take 1").scheduled


def test_scheduled_wrap_limits_the_window_and_fixes_now():
    q = wrap_query("fx", "LabWinEvent_CL | where TimeGenerated > now() - 70m",
                   datetime(2024, 2, 1, 22, tzinfo=UTC), timedelta(hours=3))
    assert "where TimeGenerated > datetime(2024-02-01T19:00:00.000000Z)" in q
    assert "TimeGenerated <= datetime(2024-02-01T22:00:00.000000Z)" in q
    assert "now()" not in q
    assert q.rstrip().endswith("| count")


def test_plain_wrap_is_unchanged():
    assert wrap_query("fx", "LabWinEvent_CL | take 1;") == "let LabWinEvent_CL = ['fx'];\nLabWinEvent_CL | take 1\n| count"


def test_events_that_have_not_arrived_are_hidden_from_a_run():
    q = wrap_query("fx", "LabWinEvent_CL", datetime(2024, 2, 1, 22, tzinfo=UTC), timedelta(hours=2),
                   delay=timedelta(minutes=9))
    assert "TimeGenerated <= datetime(2024-02-01T21:51:00.000000Z)" in q
