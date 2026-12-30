# Coverage

Ten detections, each tested against public attack data and normal activity on every pull request. Eight read Windows logs and raised incidents in a live Sentinel workspace in December 2026 (since taken down, see the [evidence](evidence/README.md)); two read cloud logs (AWS CloudTrail, Entra ID sign-ins) and are tested in CI against Sentinel's own table shapes. Technique IDs follow ATT&CK Enterprise v20 (October 2026). The April 2026 release, v19, split Defense Evasion into Stealth and Defense Impairment, which is why DL-0009 moved from T1562.008 to T1685.002.

| ID | ATT&CK | Tactic | Detection | Data | Attack caught | Normal flagged |
|---|---|---|---|---|---|---|
| [DL-0001](../detections/T1003.001-lsass-access/) | T1003.001 LSASS Memory | Credential Access | Process opening LSASS from an odd location, or with dump DLLs or unbacked code in the call stack | Sysmon 10 | 52 / 52 | 0 / 225 |
| [DL-0002](../detections/T1059.001-suspicious-powershell/) | T1059.001 PowerShell | Execution | PowerShell command line that downloads, hides code, downgrades or names an attack tool | Sysmon 1 | 97 / 97 | 0 / 166 |
| [DL-0003](../detections/T1053.005-suspicious-scheduled-task/) | T1053.005 Scheduled Task | Persistence, Privilege Escalation, Execution | New task running a script host, a writable-folder program, or a program with no path | Security 4698 | 4 / 4 | 0 / 13 |
| [DL-0004](../detections/T1547.001-autostart-registry/) | T1547.001 Registry Run Keys, T1547.004 Winlogon Helper DLL | Persistence, Privilege Escalation | Run, RunOnce, Winlogon or BootExecute value set by a script host or pointing at one | Sysmon 13 | 23 / 23 | 0 / 100 |
| [DL-0005](../detections/T1110.003-password-spray/) | T1110.003 Password Spraying | Credential Access | Ten or more accounts failing on one machine in ten minutes | Security 4625, 4771 | 7 / 7 sprays | 0 alerts / 228 |
| [DL-0006](../detections/T1136.001-account-created/) | T1136.001, T1136.002 Create Account | Persistence | Local account created, or new account made privileged within an hour | Security 4720, 4728, 4732, 4756 | 3 / 3 | 0 / 3 |
| [DL-0007](../detections/T1021.002-admin-share-remote-exec/) | T1021.002 SMB/Windows Admin Shares | Lateral Movement | Writes to ADMIN$ or C$, PsExec pipes, Impacket output and service patterns | Security 5145, Sysmon 1, 13 | 20 / 20 | 0 / 37 |
| [DL-0008](../detections/T1098-account-manipulation/) | T1098 Account Manipulation, T1098.007 Additional Local or Domain Groups | Persistence, Privilege Escalation | Privileged group addition, DSRM backdoor, SPN added to a user | Security 4728, 4732, 4756, 4657, 4794, 5136 | 7 / 7 | 0 / 43 |
| [DL-0009](../detections/T1685.002-cloudtrail-logging-stopped/) | T1685.002 Disable or Modify Cloud Log (T1562.008 before ATT&CK v19) | Defense Impairment | CloudTrail trail stopped or deleted (StopLogging, DeleteTrail), allowed or refused | AWSCloudTrail | 4 / 4 | 0 / 5 |
| [DL-0010](../detections/T1110.003-entra-password-spray/) | T1110.003 Password Spraying | Credential Access | Ten or more Entra ID accounts failing from one address, or from one tool across five or more addresses, in an hour | SigninLogs | 2 / 2 sprays | 0 alerts / 45 |

Every detection's README explains the logic in plain English, what it misses, and where the honest limits of its test data are.

## ATT&CK Navigator layer

[`coverage/attack-layer.json`](coverage/attack-layer.json) is the same coverage as a layer for the [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). To view it, open the Navigator, choose **Open Existing Layer**, then **Upload from local** and pick the file. Each covered technique is highlighted, its score is the number of detections that cover it (T1110.003 has two: one for Windows, one for Entra ID), and its comment and links name those detections.

The layer is generated from each `detection.yaml` by `python -m lab rules build`, and CI fails if it is out of date, so the map always matches the detections in the repo.
