# DL-0007: Remote execution over SMB admin shares (T1021.002)

**Status:** experimental · **Severity:** High · **Tested:** 20 of 20 attack events caught, 0 of 37 normal share events flagged

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot an attacker running commands on another machine through its hidden admin shares, using PsExec or Impacket, the two tools behind most of this activity in real intrusions.

## Categorisation
MITRE ATT&CK: Lateral Movement (TA0008), [Remote Services: SMB/Windows Admin Shares (T1021.002)](https://attack.mitre.org/techniques/T1021/002/).

## Strategy abstract
Every Windows machine has hidden shares: `ADMIN$` (the Windows folder), `C$` (the C: drive) and `IPC$` (for named pipes). An administrator can reach them over the network. Remote execution tools use them in a recognisable way, and the rule watches the **target** machine for four traces:

| Check | Event | What it looks like |
|---|---|---|
| 1. File written to an admin share | Security 5145 | Write access (`%%4417`, WriteData) to `ADMIN$` or `C$` |
| 2. PsExec-style pipe | Security 5145 | A pipe on `IPC$` named `PSEXESVC`, `RemCom`, `PAExec` or `csexec` |
| 3. Impacket output file | Sysmon 1 | A command writing its output to a file starting with `__` on `ADMIN$` or `C$`, such as `\\127.0.0.1\ADMIN$\__<number>` |
| 4. Impacket service | Sysmon 13 | A service `ImagePath` that is a `cmd.exe /Q /c ...` command line |

## Technical context
**How PsExec works, step by step, as the target sees it.** The test data shows the whole sequence on one machine:
1. Write `PSEXESVC.exe` to `ADMIN$` (that is, to `C:\Windows`).
2. Create and start a service that runs it.
3. Open named pipes on `IPC$` (`PSEXESVC-<host>-<pid>-stdin`, `-stdout`, `-stderr`) to send commands and read the results.
4. With `-c`, also copy the program to run (`cmd.exe` here) to `ADMIN$`.

Each of those writes and pipe opens is a 5145 event.

**How Impacket does it differently.** Impacket's `smbexec` doesn't copy a program. It creates a service whose "program" is a command line, `%COMSPEC% /Q /c echo <command> ^> \\127.0.0.1\C$\__output ...`, so each command you type becomes a new service. `wmiexec` starts commands through WMI instead but returns the output the same way: `cmd.exe /Q /c <command> 1> \\127.0.0.1\ADMIN$\__<timestamp> 2>&1`. The attacker's machine then reads that file over SMB.

**Why the output path is such a good tell.** The command runs *on* the target, so to write into its own admin share it has to address itself over the network. Ordinary software has no reason to write files to its own machine that way. `wmiexec`, and the `smbexec` in the test data, use `127.0.0.1`. Current versions of `smbexec` use the computer's own name instead (`\\<computer>\C$\__output_<random letters>`), so the rule matches any host name, and relies on the redirect (`>`), the admin share and the leading `__`. This one pattern catches both Impacket modes, old and new.

**Why IPC$ writes are not flagged on their own.** Named pipes are opened read-write, so ordinary IPC$ traffic shows write access too. In the normal data, the domain controller's own machine account opens the `lsarpc` pipe twelve times with write rights. Only pipe *names* used by remote execution tools are flagged.

**Reading the access list.** Event 5145 lists the rights requested. Microsoft's reference gives `%%4417` as the code for WriteData, which for a file is the right to write to it and for a folder the right to create a file in it. That is the one the rule checks.

**The query, piece by piece.**
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `ShareName matches regex @"(?i)\\(admin|[a-z])\$$"` matches `\\*\ADMIN$` and any single-letter drive share like `\\*\C$`, but not `IPC$` or `SYSVOL`.
- Four true/false columns, one per check, then `where` any of them.
- `case(...)` writes a `Reason` an analyst can read without knowing the rule, including the file name written.
- `Who` takes the account from the share event or from the process event, whichever applies, so one entity mapping works for both.

## Blind spots and assumptions
- **Event 5145 is often not collected.** It is very noisy, so many organisations turn it off or limit it. Without it, checks 1 and 2 see nothing, and only the Impacket checks remain.
- **Renamed tools.** PsExec can be told to use a different service and pipe name (`-r`). The admin share write still fires; the pipe check does not.
- **Edited Impacket.** Anyone can change the output path in the script. Checks 3 and 4 catch the defaults, which is what most attackers run.
- **Target side only.** Finding the machine the attacker came from needs the matching network logon (4624, logon type 3, same account) on the target, or network data. `SourceIp` from 5145 is the starting point.
- **Other remote execution.** WinRM, RDP, scheduled tasks created remotely (see DL-0003) and WMI without the output file are not covered here.

## False positives
- **Software deployment tools** (SCCM, PDQ Deploy, some RMM agents) copy installers to `ADMIN$` and run them as services. Allow by deploying account and source server.
- **Administrators using PsExec** for genuine support. Worth knowing; many organisations only allow it from a jump host.
- **Backup or copy jobs** writing to `C$`. Allow by account and source.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [PsExec and Impacket](../../fixtures/T1021.002/manifest.yaml): 8 writes to `ADMIN$` (`PSEXESVC.exe`, key file, `cmd.exe`, output file), 4 PsExec pipes on `IPC$`, 7 Impacket commands with output to `\\127.0.0.1\...\__`, 1 smbexec service | 20 | 20 |
| Normal | 37 share events from the domain controller's machine account: Group Policy reads from `SYSVOL`, and the `lsarpc` pipe on `IPC$` with write access | 0 | 0 |

The public data has no run of the newer `smbexec`, so that form is checked with a hand-written event in [`tests/test_edge_cases_kql.py`](../../tests/test_edge_cases_kql.py).

**Honest limit of this test:** the normal data has no software deployment tool writing to `ADMIN$`, which is the main false positive in a real estate. That is reasoned in the section above, not proven here.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0).

**To trigger it yourself in a lab** (never on a production machine): `PsExec.exe \\<lab-host> -accepteula cmd /c whoami`, with "Audit Detailed File Share" enabled on the target.

## Priority
High. Remote execution as an administrator usually means the attacker already has admin credentials and is spreading.

## Response
1. Read `Reason`, `Who` and `SourceIp`. Is this a known admin or deployment server?
2. On the target, find what was run: the service created (System event 7045 or the registry), the program written, and Sysmon process events after it.
3. Find the source machine from `SourceIp` and the matching logon (4624 type 3), and treat it as compromised too.
4. Reset the account used. If it is a domain admin, assume every machine it can reach may be affected.

## Additional resources
- [MITRE ATT&CK: T1021.002](https://attack.mitre.org/techniques/T1021/002/)
- [Microsoft: Event 5145, network share object checked](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- [Red Canary Threat Detection Report: SMB/Windows Admin Shares](https://redcanary.com/threat-detection-report/techniques/windows-admin-shares/)
- [Atomic Red Team T1021.002 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1021.002/T1021.002.md)
- [Impacket](https://github.com/fortra/impacket)
- Sigma versions of this rule (share events and process events): [`sigma.yml`](sigma.yml)
