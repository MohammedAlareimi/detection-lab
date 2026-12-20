"""Unit tests for the parser and the fixture selection rules.

Uses small hand-written events, not the datasets, so the tests run anywhere.
"""

import json

import pytest

from lab import parse
from lab.select import every_nth, row_matches, select

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event(event_id=10, data=None, time="2020-11-03T15:50:18.6543210Z", computer="host1"):
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in (data or {}).items())
    return (f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
            f"<EventID>{event_id}</EventID><TimeCreated SystemTime='{time}'/>"
            f"<EventRecordID>42</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
            f"<Computer>{computer}</Computer></System><EventData>{fields}</EventData></Event>")


def test_parses_system_fields_and_promotes_eventdata():
    row = parse.parse_xml_event(event(data={"SourceImage": r"C:\x\procdump.exe",
                                            "TargetImage": r"C:\Windows\system32\lsass.exe",
                                            "GrantedAccess": "0x1fffff", "RuleName": "-"}), "ds")
    assert row["EventID"] == 10 and row["EventRecordID"] == 42
    assert row["Computer"] == "host1" and row["Provider"] == "Microsoft-Windows-Sysmon"
    assert row["TargetImage"].endswith("lsass.exe") and row["GrantedAccess"] == "0x1fffff"
    assert row["EventData"]["RuleName"] == "-"          # unpromoted fields kept
    assert row["CommandLine"] == ""                     # promoted but absent -> empty
    assert row["Dataset"] == "ds"


def test_timestamp_trimmed_to_microseconds():
    row = parse.parse_xml_event(event(time="2020-11-03T15:50:18.6543210Z"))
    assert row["TimeGenerated"] == row["OriginalTime"] == "2020-11-03T15:50:18.654321Z"


def test_row_has_every_schema_column():
    row = parse.parse_xml_event(event())
    assert list(row) == [name for name, _ in parse.COLUMNS]


def test_invalid_xml_raises():
    with pytest.raises(parse.ParseError):
        parse.parse_xml_event("<Event><broken")


def test_multiline_event_is_joined(tmp_path):
    cmd = "powershell.exe -c IEX(\nGet-Thing\n)"
    log = tmp_path / "sysmon.log"
    log.write_text(event(1) + "\n" + event(1, {"CommandLine": cmd}) + "\n\n" + event(10) + "\n")
    rows = list(parse.iter_events(log))
    assert [r["EventID"] for r in rows] == [1, 1, 10]
    assert rows[1]["CommandLine"] == cmd


def test_non_xml_file_is_rejected(tmp_path):
    log = tmp_path / "security.log"
    log.write_text("03/23/2021 01:40:45 PM\nLogName=Security\n")
    with pytest.raises(parse.ParseError, match="only XmlWinEventLog"):
        list(parse.iter_events(log))


def test_write_json_one_row_per_line(tmp_path):
    out = tmp_path / "rows.json"
    parse.write_json([{"a": 1}, {"a": 2}], out)
    assert json.loads(out.read_text()) == [{"a": 1}, {"a": 2}]
    assert out.read_text().count("\n") == 4


ROW = {"EventID": 10, "SourceImage": r"C:\Tools\ProcDump64.exe", "TargetImage": r"C:\Windows\System32\lsass.exe",
       "EventData": {"CallTrace": "UNKNOWN(...)"}}


@pytest.mark.parametrize("rule, expected", [
    ({"EventID": 10}, True),
    ({"EventID": 1}, False),
    ({"TargetImage|endswith": r"\LSASS.EXE"}, True),              # case-insensitive
    ({"SourceImage|endswith": [r"\rundll32.exe", r"\procdump64.exe"]}, True),  # any of a list
    ({"SourceImage|startswith": "C:\\Windows\\"}, False),
    ({"CallTrace|contains": "unknown"}, True),                      # falls back to EventData
    ({"EventID": 10, "SourceImage|contains": "rundll32"}, False),   # all conditions must match
])
def test_row_matches(rule, expected):
    assert row_matches(ROW, rule) is expected


def test_select_any_rule_and_every_nth_is_deterministic():
    rows = [{"EventID": i % 3} for i in range(30)]
    assert len(select(rows, [{"EventID": 0}, {"EventID": 1}])) == 20
    sample = every_nth(list(range(100)), 10)
    assert sample == list(range(0, 100, 10)) and sample == every_nth(list(range(100)), 10)
