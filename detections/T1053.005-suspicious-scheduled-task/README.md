# DL-0003: Suspicious scheduled task created (T1053.005)

**Status:** experimental · **Severity:** Medium · **Tested:** 4 of 4 attack tasks caught, 0 of 13 real software tasks flagged

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot a scheduled task created to run an attacker's code, while staying quiet on the many tasks normal software creates.

## Categorisation
MITRE ATT&CK: Persistence (TA0003), Privilege Escalation (TA0004) and Execution (TA0002), [Scheduled Task/Job: Scheduled Task (T1053.005)](https://attack.mitre.org/techniques/T1053/005/).

## Strategy abstract
Windows writes Security Event ID 4698 whenever a scheduled task is created, and the event contains the task's whole definition as XML. The rule pulls out the program the task will run (`<Command>`) and raises an alert if any of these is true:

1. **Script host or abused built-in tool.** The program is PowerShell, cmd, wscript, cscript, mshta, rundll32, regsvr32, certutil, bitsadmin, msbuild or installutil.
2. **User-writable folder.** The program sits in Temp, AppData, Downloads, `C:\Users\Public`, `C:\ProgramData` or `C:\PerfLogs`, places any user (or malware running as one) can drop a file.
3. **No folder at all.** The program is given by bare name, such as `calc.exe`, and Windows has to search for it.

## Technical context
**Why attackers use scheduled tasks.** A task can run a program at every logon, at every boot, on a timer, and as SYSTEM. That gives an attacker a way back in after a reboot (persistence), a way to go from admin to SYSTEM (privilege escalation), and a way to run code on another machine (`schtasks /create /s <host>`). It is one of the most common techniques in real intrusions.

**Why 4698 and not schtasks.exe.** The obvious rule watches for `schtasks.exe /create` in process logs. That misses every task made another way: PowerShell's `Register-ScheduledTask`, the COM API, WMI, or a remote tool. Event 4698 is written by the Task Scheduler itself, so it sees all of them. In this data, two of the four attack tasks were made through PowerShell, not schtasks.

**Why not just alert on every new task.** The normal data shows why. In the same weeks, these hosts created 13 tasks for the Edge updater, Firefox's browser agent, Visual Studio, the Npcap packet capture driver, a security agent's updates and Explorer itself. Real software creates tasks all the time. What it almost never does is run PowerShell directly, run something from Temp, or leave out the folder. Installers write full paths under Program Files or Windows because they know exactly where they installed.

**Things the rule deliberately does not use.**
- *Hidden tasks.* Hiding a task from the Task Scheduler window sounds suspicious, but the Visual Studio updater in the normal data is hidden. On its own it would be a false positive.
- *`.bat` files.* The Npcap watchdog runs a batch file, from Program Files. The location matters more than the file type.

**The query, piece by piece.**
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `EventData.TaskContent` holds the XML. `extract(@"<Command>([^<]*)</Command>", 1, TaskContent)` takes the text between the Command tags. A full XML parse (`parse_xml`) would also work, but a task can have several actions, which makes the parsed shape change from one task to the next; the regex is simpler and handles that.
- `replace_string(..., '"', '')` removes quotes that sometimes wrap the path.
- `extract(@"([^\\]+)$", 1, Command)` keeps everything after the last backslash: the program name.
- `ScriptHost` uses `^...$` so it matches the whole name: `powershell.exe` matches, `notpowershell.exe` does not.
- Each check is its own column and `Reason` lists which fired.

## Blind spots and assumptions
- **Signed program, bad arguments.** A task that runs a legitimate tool from Program Files (a remote access tool, for example) with malicious arguments passes all three checks. The `Arguments` column is in the alert for the analyst, but the rule does not score it.
- **Changing an existing task.** Event 4702 (task updated) is not covered. Attackers sometimes take over a disabled built-in task rather than creating a new one, precisely because new tasks get watched. Applying the same logic to 4702 is the next step.
- **COM handler tasks** have no Command and are ignored.
- **Audit policy.** Windows only writes 4698 when "Audit Other Object Access Events" is on. On many builds it is off by default.

## False positives
- **Administrators' own maintenance scripts** run through PowerShell or cmd. Worth knowing about; allow by task name and creator once reviewed.
- **Management agents** (SCCM, Intune, RMM tools) that schedule PowerShell. Allow by creating account and task folder, not by removing the script host check.
- **Per-user apps** that keep their updater in AppData or ProgramData (Teams and Zoom have done this). Allow the specific path.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Atomic Red Team T1053.005 tasks](../../fixtures/T1053.005/manifest.yaml): `atomic.exe` from `C:\Windows\Temp`, `calc.exe` by bare name, and PowerShell on a domain controller and a workstation | 4 | 4 |
| Normal | Every other task created on the same hosts: Edge updater (x2), Firefox agent (x2), Visual Studio (hidden), Npcap watchdog (x2, `.bat`), security agent updates (x2), Explorer (x4) | 0 | 0 |

**Honest limit of this test:** four attack tasks is a small sample. It covers all three checks, and the normal data is real software rather than invented examples, but a real estate would bring more varied tasks to tune against.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0).

**To trigger it yourself in a lab** (never on a production machine): `schtasks /create /tn test /tr "powershell.exe -c Get-Date" /sc once /st 23:59`, then delete it with `schtasks /delete /tn test /f`.

## Priority
Medium. Raise to High when the task runs as SYSTEM, was created remotely (the creator is from another machine), or the same host has fired other detections.

## Response
1. Read `Command`, `Arguments` and `Reason`. Look at the program or script the task points to: who made it, is it signed, what does it do?
2. Check `CreatedBy`. An administrator's account at a normal time, or a management service, may explain it.
3. Look at the trigger in the full `TaskContent` (logon, boot, timer) and the account it runs as.
4. If malicious, disable and export the task (`schtasks /query /tn <name> /xml`) before deleting it, so the evidence is kept. Then find how the attacker got the rights to create it.

## Additional resources
- [MITRE ATT&CK: T1053.005](https://attack.mitre.org/techniques/T1053/005/)
- [Microsoft: Event 4698, a scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [Red Canary Threat Detection Report: Scheduled Task](https://redcanary.com/threat-detection-report/techniques/scheduled-task/)
- [Atomic Red Team T1053.005 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1053.005/T1053.005.md)
- [SigmaHQ: suspicious scheduled task creation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_scheduled_task_creation.yml)
- Sigma version of this rule: [`sigma.yml`](sigma.yml)
