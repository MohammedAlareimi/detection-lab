"""Cases each rule must get right that the public data does not contain (run in CI).

These events are written by hand. They are not evidence that a rule catches a real
attack; the fixtures are. Each one pins down a mistake found in review, so it cannot
come back. They are not included in the attack and normal counts in the README.
"""

import json

import pytest

from lab import validate
from lab.harness import collect

WHEN = "2026-01-15T10:20:00.000000Z"
QUERIES = {c.detection: c for c in collect()}


def _event(event_id, computer="ws01.corp.example", data=None, **columns):
    return {"TimeGenerated": WHEN, "OriginalTime": WHEN, "Computer": computer,
            "EventID": event_id, "EventData": data or {}, **columns}


def _lsass(source, trace=r"C:\Windows\SYSTEM32\ntdll.dll+9d4c4"):
    return _event(10, SourceImage=source, TargetImage=r"C:\Windows\system32\lsass.exe",
                  GrantedAccess="0x1010", CallTrace=trace)


def _registry(target, details, image):
    return _event(13, Image=image, TargetObject=target, data={"Details": details})


def _spn(operation):
    return _event(5136, computer="dc01.corp.example",
                  data={"OperationType": operation, "AttributeLDAPDisplayName": "servicePrincipalName",
                        "ObjectClass": "user", "AttributeValue": "http/app01", "SubjectUserName": "someone"})


def _new_account(computer, domain):
    return _event(4720, computer=computer,
                  data={"TargetUserName": "helper", "TargetDomainName": domain,
                        "TargetSid": "S-1-5-21-1-2-3-1105", "SubjectUserName": "someone", "SubjectDomainName": domain})


DEFENDER = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0"
WINLOGON = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

CASES = [
    ("T1003.001-lsass-access", "Defender's engine in its own folder", _lsass(DEFENDER + r"\MsMpEng.exe"), 0),
    ("T1003.001-lsass-access", "another program in Defender's folder", _lsass(DEFENDER + r"\tool.exe"), 1),
    ("T1003.001-lsass-access", "a program named like Defender elsewhere", _lsass(r"C:\ProgramData\MsMpEng.exe"), 1),
    ("T1547.001-autostart-registry", "Winlogon Shell changed",
     _registry(WINLOGON + r"\Shell", "explorer.exe, bad.exe", r"C:\Tools\setup.exe"), 1),
    ("T1547.001-autostart-registry", "Winlogon Userinit changed",
     _registry(WINLOGON + r"\Userinit", r"C:\Windows\system32\userinit.exe,bad.exe", r"C:\Tools\setup.exe"), 1),
    ("T1547.001-autostart-registry", "an installer adding a Program Files updater",
     _registry(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater", r"C:\Program Files\Vendor\update.exe",
               r"C:\Program Files\Vendor\setup.exe"), 0),
    ("T1136.001-account-created", "local account, host name over 15 characters",
     _new_account("finance-reporting-01.corp.example", "FINANCE-REPORTI"), 1),
    ("T1136.001-account-created", "local account, short host name", _new_account("ws01.corp.example", "WS01"), 1),
    ("T1136.001-account-created", "ordinary domain account", _new_account("dc01.corp.example", "CORP"), 0),
    ("T1021.002-admin-share-remote-exec", "newer smbexec, output addressed by computer name",
     _event(1, CommandLine=r"C:\Windows\system32\cmd.exe /Q /c echo cd  ^> \\WS01\C$\__output_AbCdEfGh 2^>^&1 > C:\Windows\xYz.bat"), 1),
    ("T1021.002-admin-share-remote-exec", "a log copied to a file server",
     _event(1, CommandLine=r"cmd.exe /c type C:\logs\app.log > \\files01\reports\app.log"), 0),
    ("T1098-account-manipulation", "SPN added to a user", _spn("%%14674"), 1),
    ("T1098-account-manipulation", "SPN removed from a user", _spn("%%14675"), 0),
]


def test_cases_name_real_detections():
    assert {c[0] for c in CASES} <= {p.parent.name for p in validate.find_detection_files()}


@pytest.mark.parametrize("detection, name, event, expected", CASES, ids=[f"{c[0]}::{c[1]}" for c in CASES])
def test_edge_case(engine, tmp_path, detection, name, event, expected):
    case = QUERIES[detection]
    folder = tmp_path / "edge"
    folder.mkdir()
    fixture = folder / "case.json"
    fixture.write_text(json.dumps([event]))
    # Sent inline: the engine's container cannot see this test's temporary folder.
    table = engine.load_inline("Edge_case", [event])
    run_case = type(case)(case.detection, name, case.kind, fixture, case.query, {"count": expected},
                          case.frequency, case.period, case.table)
    count = sum(engine.count(table, case.query, run, case.period, case.table) for run in run_case.run_times())
    assert count == expected, f"{detection} / {name}: expected {expected}, got {count}"
