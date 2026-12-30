# DL-0004: Autostart registry persistence (T1547.001)

**Status:** experimental · **Severity:** Medium · **Tested:** 23 of 23 attack writes caught, 0 of 100 other registry events flagged

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot a program being set to start automatically at logon or boot through the registry, in the ways attackers do it rather than the way installers do.

## Categorisation
MITRE ATT&CK: Persistence (TA0003) and Privilege Escalation (TA0004), [Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (T1547.001)](https://attack.mitre.org/techniques/T1547/001/), which includes BootExecute, and [Winlogon Helper DLL (T1547.004)](https://attack.mitre.org/techniques/T1547/004/) for the Winlogon Shell and Userinit values.

## Strategy abstract
Sysmon Event ID 13 records every registry value that is set, which program set it, and the new value. The rule looks only at the places Windows reads programs to start from:

| Location | When it runs |
|---|---|
| `...\CurrentVersion\Run`, `RunOnce`, `RunOnceEx`, `RunServices`, `Policies\Explorer\Run` (machine and per-user) | At logon (RunOnce entries are deleted after one run) |
| `...\Winlogon\Shell`, `...\Winlogon\Userinit` | At logon, as part of building the desktop |
| `...\Session Manager\BootExecute` | At boot, before Windows services start |

It raises an alert if any of these is true:
1. **Critical key changed.** Winlogon Shell, Winlogon Userinit or BootExecute. Normal software almost never edits these.
2. **Script writer.** The value was written by `reg.exe`, PowerShell, cmd, or another script host. Installers write through their own setup program, not a command line.
3. **Suspicious value.** The program being started is a script host, a URL, or something in Temp, AppData, Downloads, Public or ProgramData.

## Technical context
**Why this is so common.** Adding a Run value needs no special tools and, for the per-user key, no admin rights. One line (`reg add HKCU\...\Run /v Updater /d C:\Users\Public\bad.exe`) gives the attacker their program back every time the user logs on. It is one of the first things incident responders check.

**Why not alert on every Run key write.** Plenty of software adds itself to Run: chat apps, cloud sync, printer utilities, GPU control panels. A rule on every write is a rule nobody reads after a week. What differs is *how*: installers use their own setup process and point at Program Files. Attackers usually reach for `reg.exe` or PowerShell, and point at somewhere they can write without admin rights.

**The three keys that get special treatment.** Winlogon Shell is normally `explorer.exe` and Userinit is normally `userinit.exe,`. Anything added to them runs as part of every logon. BootExecute normally holds `autocheck autochk *` (the disk check) and runs before almost everything else, which made it popular with bootkits and with ransomware that wants to run before security tools load. Changes to these are rare enough to alert every time.

**A detail from the data.** BootExecute is a multi-string value. Sysmon only records the actual content for some value types and shows multi-string writes as `Binary Data`. So for BootExecute the rule cannot see *what* was added, only that something changed, which is why it alerts on any change there.

**The query, piece by piece.**
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `RunKey` uses `\\CurrentVersion\\(Run|...)\\` with a backslash at each end, so it matches values *inside* the Run key but not a key that merely starts with "Run" (such as `RunMRU`, the Run dialog's history).
- `CriticalKey` ends with `$`, so `\Winlogon\Shell` matches but `\Winlogon\GPExtensions\...` does not. The normal data contains exactly such a Group Policy write under Winlogon, and this is what keeps it quiet.
- `ScriptWriter` checks `Image`, the program that set the value. `SuspiciousValue` checks `Details`, the value itself.
- `Reason` lists which checks fired.

## Blind spots and assumptions
- **Legitimate-looking programs.** An attacker who installs a real remote access tool through its own installer gets a Run value written by an installer, pointing at Program Files. Nothing here fires. Watching for new software installs is a different detection.
- **Other autostart locations.** The Startup folder, services, scheduled tasks (see DL-0003), WMI event subscriptions, AppInit_DLLs and Image File Execution Options are not covered.
- **BootExecute content** can't be read from Sysmon, as above.
- **Sysmon configuration.** The rule needs Event ID 13 logged for these keys. Most public Sysmon configurations include them.

## False positives
- **Admin and deployment scripts** that add startup entries with `reg.exe` or PowerShell. Allow by value name and deploying account once checked.
- **Per-user applications installed in AppData** (Teams, Zoom, Slack and OneDrive have all done this). Allow the specific value name and path, never AppData as a whole.
- **Disk check, backup and encryption tools** that change BootExecute. Rare; confirm each one.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Atomic Red Team T1547.001](../../fixtures/T1547.001/manifest.yaml): `reg.exe` adding a per-user Run value and a RunOnceEx DLL, PowerShell adding a RunOnce value that downloads and runs a script, and 20 BootExecute changes | 23 | 23 |
| Normal | 100 other registry events on the same hosts: performance counters, WMI, network profiles, a driver, PowerShell resizing the Sysmon log, and a Group Policy write under the Winlogon key | 0 | 0 |

The public data has no Winlogon Shell or Userinit change, so those are checked with hand-written events in [`tests/test_edge_cases_kql.py`](../../tests/test_edge_cases_kql.py) instead.

**Honest limit of this test:** the public data has no legitimate software adding a Run value, so the claim that installers stay quiet is reasoned from how they behave, not proven by this data set. It is the first thing to check when tuning in a real estate.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0).

**To trigger it yourself in a lab** (never on a production machine): `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /d "C:\Users\Public\test.exe"`, then remove it with `reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /f`.

## Priority
Medium. High for any Winlogon or BootExecute change, and for machine-wide (HKLM) Run values, which need admin rights to write.

## Response
1. Read `TargetObject`, `Details` and `Reason`. What will run, and from where?
2. Check `Image` and `User`. A deployment tool or an admin's change window may explain it.
3. Look at the program or command in `Details`: is the file there, is it signed, when did it appear?
4. If malicious, export the key (`reg export`) for evidence, remove the value, and find the program and how it got there. For BootExecute or Winlogon changes, check the machine boots cleanly before returning it to the user.

## Additional resources
- [MITRE ATT&CK: T1547.001](https://attack.mitre.org/techniques/T1547/001/) and [T1547.004](https://attack.mitre.org/techniques/T1547/004/)
- [Microsoft Sysinternals: Sysmon (event types)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Atomic Red Team T1547.001 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.001/T1547.001.md)
- SigmaHQ rules: [autostart key changes](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentversion.yml), [Run key pointing at a suspicious folder](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_susp_run_key_img_folder.yml)
- Sigma version of this rule: [`sigma.yml`](sigma.yml)
