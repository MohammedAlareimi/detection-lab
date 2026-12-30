# DL-0002: Suspicious PowerShell command lines (T1059.001)

**Status:** experimental · **Severity:** Medium · **Tested:** 97 of 97 attack launches caught, 0 of 166 normal launches flagged

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot PowerShell being used to download, hide or run attack code, without alerting every time an administrator opens PowerShell.

## Categorisation
MITRE ATT&CK: Execution (TA0002), [Command and Scripting Interpreter: PowerShell (T1059.001)](https://attack.mitre.org/techniques/T1059/001/).

## Strategy abstract
Sysmon logs Event ID 1 for every new process, including its full command line. The rule takes new PowerShell processes (also renamed copies, found through the file's own `OriginalFileName`) and checks the command line for seven behaviours. Any one of them raises an alert, and the alert lists every behaviour it found.

| Behaviour | What it looks like | Why attackers do it |
|---|---|---|
| Download | `Net.WebClient`, `DownloadString`, `Invoke-WebRequest`, `MsXml2.ServerXmlHttp`, `$xml.Load('https://...')` | Pull the next stage straight into memory, so nothing is written to disk for antivirus to scan |
| Encoded command | `-e`, `-enc`, `-EncodedCommand`, `/ec` ... followed by a long Base64 string | Hide the real command from anyone reading the logs |
| Base64 decoding | `[Convert]::FromBase64String(...)` | Same idea, done inside the command; often reads the payload from somewhere else, such as the registry |
| Alternate data stream | `Get-Content -Stream ... ` then `Invoke-Expression` | Hide a script inside a file's hidden NTFS stream |
| Reverse shell | `Net.Sockets.TCPClient` | Give a remote attacker an interactive prompt |
| Version 2 downgrade | `-version 2`, `-v 2` | PowerShell 2.0 has no script block logging and no AMSI, so newer defences are blind |
| Known attack tool | `Invoke-Mimikatz`, `SharpHound`, `PowerView`, `Invoke-Kerberoast` ... | Cheap extra signal: these names are rarely legitimate |

## Technical context
**Why "PowerShell ran" is not a detection.** Windows and its management tools start PowerShell constantly. In the normal data here, the Splunk forwarder alone launches `splunk-powershell.exe` every minute, and an administrator opening a PowerShell window looks exactly like an attacker opening one. The rule has to look at what PowerShell was asked to do.

**The encoded command trick, and why the rule uses a pattern instead of a list.** PowerShell accepts any unambiguous abbreviation of a parameter name. The Atomic test in this data proves it by running the same command with `-E`, `-Ec`, `-En`, `-Enc`, `-Enco` and so on up to `-EncodedCommand`, with both `-` and `/`, 30 variations in all. A rule that lists `-enc` and `-EncodedCommand` misses most of them. So the check is a regular expression:

```
\s[-/]e[a-z]*\s+[a-z0-9+/]{20,}={0,2}
```
Read it as: a space, then `-` or `/`, then any switch starting with `e`, then a space, then at least 20 Base64 characters. It catches every abbreviation, but not `-ExecutionPolicy Bypass` or `-ErrorAction Stop`, because what follows those is a short word, not a Base64 blob.

**Why the PowerShell v2 check matters.** Since PowerShell 5, Windows records the code PowerShell actually runs (Script Block Logging) and lets antivirus inspect it (AMSI). Version 2 has neither. If the old engine is still installed, `powershell -version 2` switches both off for that session, which is why attackers try it and why a defender should care even when the command itself looks harmless.

**The query, piece by piece.**
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `extend OriginalFileName = tostring(EventData.OriginalFileName)` reads a field from the full event. Renaming `powershell.exe` to `notepad.exe` changes `Image` but not `OriginalFileName`, which comes from inside the file.
- `matches regex` uses RE2 syntax. `(?i)` makes it ignore case, `(?is)` also lets `.` cross line breaks (multi-line commands are common in PowerShell).
- Each behaviour becomes its own true/false column. Keeping them separate makes the rule easy to tune (switch one off) and easy to test.
- `strcat(iff(...))` builds the `Behaviours` text, and `where isnotempty(Behaviours)` keeps only processes with at least one.

## Blind spots and assumptions
- **Only the command line is checked.** Code typed into an interactive window, or run from a `.ps1` file, never appears in the command line. PowerShell Script Block Logging (Event ID 4104) records the actual code, after decoding, and is the right second layer for this rule.
- **Obfuscation.** Every keyword here can be hidden by building it from pieces at run time (`'Down'+'loadString'`). The encoded-command check still catches the usual way such code is delivered, but string-building inside a script file is invisible to it.
- **PowerShell without powershell.exe.** Tools can load the PowerShell engine (`System.Management.Automation.dll`) into another process. No PowerShell process is created, so this rule sees nothing. Sysmon Event ID 7 for that DLL being loaded by an unusual program would cover it.
- **The tool list is short on purpose.** Renaming a function defeats it. It adds a little, cheaply; the behaviour checks do the real work.

## False positives
- **Management agents** (SCCM, Intune, RMM tools) often launch PowerShell with `-EncodedCommand` to avoid quoting problems. Exclude the specific agent by parent process and signer. Do not remove the encoded check.
- **Installers** that download and run a script (Chocolatey's installer is the classic example). Allow the specific URL or domain, not downloading in general.
- **Red team and penetration tests**, which is the point.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Atomic Red Team T1059.001 run](../../fixtures/T1059.001/manifest.yaml), 97 PowerShell launches: download cradles, Mimikatz and SharpHound loaders, 64 encoded commands and arguments, registry Base64 payload, alternate data stream, v2 downgrade, two reverse shells | 97 | 97 |
| Normal | 166 launches on the same hosts: plain `-Command Write-Host` in every abbreviation, an interactive PowerShell window, and the Splunk forwarder's own PowerShell host and collectors | 0 | 0 |

How each launch was labelled, and what was left out and why, is written down in the [fixture manifest](../../fixtures/T1059.001/manifest.yaml). The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0), recorded from a real Atomic Red Team run.

**Honest limit of this test:** the normal data contains little real administrative PowerShell. The false positives listed above (management agents, installers) are from experience of how these tools behave, not from this data set, and would need tuning in a real estate.

**To trigger it yourself in a lab** (never on a production machine), run Atomic Red Team T1059.001 test #1 (Mimikatz download cradle) or any of the encoded command tests.

## Priority
Medium on its own. Raise to High when the same host also fires a credential access or persistence detection, or when the parent process is Office, a browser or `WmiPrvSE.exe` (remote execution through WMI).

## Response
1. Read `Behaviours` and the `CommandLine`. For an encoded command, decode it: `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<blob>'))`.
2. Check `ParentImage`. A management agent or installer suggests a false positive; Office, a browser, `cmd.exe` spawned by something unusual, or `WmiPrvSE.exe` does not.
3. For downloads, find the URL and check whether anything else on the estate contacted it.
4. Look at what the process did next: child processes, network connections, files written.
5. If malicious, isolate the host and follow the matching playbook (credential theft, ransomware, and so on).

## Additional resources
- [MITRE ATT&CK: T1059.001](https://attack.mitre.org/techniques/T1059/001/)
- [Red Canary Threat Detection Report: PowerShell](https://redcanary.com/threat-detection-report/techniques/powershell/)
- [Microsoft: about_PowerShell_exe (command-line parameters)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)
- [Atomic Red Team T1059.001 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1059.001/T1059.001.md)
- SigmaHQ rules: [Base64 encoded command](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml), [download and IEX](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_download_iex.yml), [PowerShell downgrade](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_downgrade_attack.yml)
- Sigma version of this rule: [`sigma.yml`](sigma.yml)
