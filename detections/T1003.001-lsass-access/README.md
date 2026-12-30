# DL-0001: LSASS memory access (T1003.001)

**Status:** experimental · **Severity:** High · **Tested:** 52 of 52 attack events caught, 0 of 225 normal events flagged

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot a process reading the memory of `lsass.exe` to steal credentials.

## Categorisation
MITRE ATT&CK: Credential Access (TA0006), [OS Credential Dumping: LSASS Memory (T1003.001)](https://attack.mitre.org/techniques/T1003/001/).

## Strategy abstract
Sysmon logs Event ID 10 every time one process opens another. The rule takes the events where the target is `lsass.exe` and raises an alert if either of these is true:

1. **Unusual location.** The process opening LSASS runs from outside `C:\Windows\System32`, `C:\Windows\SysWOW64` and `C:\Program Files`. The one exception is Microsoft Defender's engine, which runs from its own folder under `C:\ProgramData`.
2. **Dump call stack.** The call stack shows LSASS being read through `dbghelp.dll`, `dbgcore.dll` or `comsvcs.dll`, or from code with no file on disk behind it (`UNKNOWN`).

## Technical context
**Why attackers want LSASS.** The Local Security Authority Subsystem Service handles Windows logons, so its memory holds password hashes, Kerberos tickets and sometimes plain text passwords for everyone who has logged on. Dump that memory and you can move to other machines as those users. Mimikatz, ProcDump, `comsvcs.dll` MiniDump and many custom tools all do this.

**Why the obvious rule doesn't work.** The first idea most people have is to alert when something asks LSASS for full access (`0x1FFFFF`). In the normal data used here, Windows itself (`csrss.exe`, `wininit.exe`) asks for exactly that. And some dumping methods ask for much less: the `comsvcs.dll` attack in the test data uses `0x1410`. The access mask cannot tell good from bad, so this rule does not filter on it.

**What does separate them.**

*Where the process lives.* In the normal data, every process that touches LSASS runs from System32. In the attack data, the tools run from a user's Temp folder (a randomly named `.exe`, a classic sign of a dropped tool) and from `C:\AtomicRedTeam\...`. Layer 1 catches 49 of the 52 attack events this way.

*How it reads the memory.* The three events layer 1 misses come from `rundll32.exe` and `powershell.exe`, both genuine Windows programs in System32. Attackers use built-in programs like these on purpose ("living off the land") so that location checks trust them. What gives them away is the `CallTrace` field, the list of code each call passed through:
- `rundll32.exe` loads `comsvcs.dll` and calls its MiniDump function, so `comsvcs.dll` and `dbgcore.dll` appear in the stack.
- The PowerShell event shows `UNKNOWN` in the stack, meaning the code doing the reading was loaded straight into memory rather than from a file. That is typical of in-memory tools such as Invoke-Mimikatz.

Normal processes in the test data never have either of these in their stack. Layer 2 catches all three.

**The query, line by line.**
```kusto
LabWinEvent_CL
| where TimeGenerated > now() - 70m and TimeGenerated <= now() - 10m   // this run's own hour
| where EventID == 10                                    // Sysmon: one process opened another
| where TargetImage endswith @"\lsass.exe"               // ...and the one being opened is LSASS
| extend OddLocation = not(SourceImage startswith @"C:\Windows\System32\"
    or SourceImage startswith @"C:\Windows\SysWOW64\"
    or SourceImage startswith @"C:\Program Files"
    or (SourceImage startswith @"C:\ProgramData\Microsoft\Windows Defender\Platform\"
        and SourceImage endswith @"\MsMpEng.exe"))       // Layer 1: true if it runs from anywhere else
| extend DumpCallTrace = CallTrace has_any ("dbghelp.dll", "dbgcore.dll", "comsvcs.dll")
    or CallTrace contains "UNKNOWN"                      // Layer 2: dump DLL or fileless code in the stack
| where OddLocation or DumpCallTrace                     // alert on either
| extend Reason = case(...)                              // tell the analyst which layer fired
| project TimeGenerated, Computer, SourceImage, TargetImage, GrantedAccess, CallTrace, Reason
```
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `@"..."` is a verbatim string, so backslashes don't need escaping.
- `startswith`, `endswith`, `has_any` and `contains` ignore case in KQL. Windows paths are not case sensitive (the normal data has `system32`, the attack data `System32`), so this matters.
- `has_any` matches whole terms, which is faster than `contains` on large tables. `contains` is used for `UNKNOWN` because it appears inside longer text such as `UNKNOWN(00007FF...)`.
- `Reason` saves the analyst from working out which layer fired.

## Blind spots and assumptions
- **No security agent in the test data.** The 225 normal events come from Windows system processes only, so how quiet the rule is next to an EDR agent is reasoned, not measured. .NET programs can also show `UNKNOWN` in the call stack, because their code is compiled in memory. Expect some tuning on a real estate.
- **A tool in a trusted folder that avoids the dump DLLs.** If an attacker copies their tool into Program Files and reads memory with direct system calls, neither layer fires. The fix is an allowlist of the processes that normally open LSASS in a given estate, alerting on anything else that asks for read access. That list depends on the environment (which EDR, which backup agent), so it is the documented next step, not something guessed here.
- **Telemetry.** The rule needs Sysmon Event ID 10 configured to log access to `lsass.exe`, including `CallTrace`. No event, no alert.
- **Other ways to get credentials.** Copying an existing dump file, stealing the SAM hive or `NTDS.dit`, or using the Windows credential APIs never opens LSASS. Those are separate techniques (T1003.002, T1003.003, T1555) and need their own rules.
- **Protection controls.** Running LSASS as a protected process (RunAsPPL) and Credential Guard stop many of these tools from working. The rule still records the attempt, but it does not replace those controls.

## False positives
- **Microsoft Defender.** Its engine, `MsMpEng.exe`, opens LSASS and runs from `C:\ProgramData\Microsoft\Windows Defender\Platform`, so a rule that only trusts Program Files flags it on ordinary Windows machines. This rule trusts that one file name in that one folder, and nothing else under ProgramData.
- **Other security and backup agents** (EDR, antivirus, backup software) open LSASS as part of their job. Most install under Program Files, so layer 1 ignores them. If one lives elsewhere, or deliberately dumps LSASS, exclude it by full path and code-signing publisher. Never exclude by file name alone: an attacker can name their tool anything.
- **Crash dumps.** An administrator debugging a crash, or Windows Error Reporting, can dump LSASS with `dbghelp.dll`. Rare, and worth a look when it happens.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query:

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Atomic Red Team T1003.001 run](../../fixtures/T1003.001/manifest.yaml), 52 LSASS access events from ProcDump, Dumpert, a dropped Temp tool, `comsvcs.dll` via rundll32 and PowerShell | 52 | 52 |
| Normal | 225 process access events from Windows system processes on the same host | 0 | 0 |

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0), recorded from a real Atomic Red Team run, so no attacks were run for this repo.

**To trigger it yourself in a lab** (never on a production machine), run Atomic Red Team test T1003.001 #2 (`comsvcs.dll` MiniDump) from an elevated prompt.

## Priority
High. Successful LSASS dumping usually means the attacker already has admin rights on the host and is about to move laterally with the stolen credentials.

## Response
1. Check `Reason` and `SourceImage`. Is this a known security or backup agent? If yes, confirm the path and signer and tune it out.
2. If not, isolate the host. Every account that has logged on to it since the last reboot should be treated as compromised.
3. Look for the dump file (often `.dmp` in Temp or the tool's folder) and for how it left the machine.
4. Reset the affected accounts' passwords. If a domain admin had logged on, reset `krbtgt` twice.
5. Find how the attacker got admin rights in the first place.

## Additional resources
- [MITRE ATT&CK: T1003.001](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [Red Canary Threat Detection Report: LSASS Memory](https://redcanary.com/threat-detection-report/techniques/lsass-memory/)
- [Atomic Red Team T1003.001 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md)
- [SigmaHQ: LSASS dump via comsvcs.dll](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_dump_comsvcs_dll.yml)
- Sigma version of this rule: [`sigma.yml`](sigma.yml)
