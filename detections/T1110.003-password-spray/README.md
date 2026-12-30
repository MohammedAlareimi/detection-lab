# DL-0005: Password spray (T1110.003)

**Status:** experimental · **Severity:** Medium · **Tested:** 7 of 7 sprays alerted (337 failed logons), 0 alerts on normal logon activity

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot someone trying a password against many accounts on the same machine, the pattern that slips under account lockout.

## Categorisation
MITRE ATT&CK: Credential Access (TA0006), [Brute Force: Password Spraying (T1110.003)](https://attack.mitre.org/techniques/T1110/003/).

## Strategy abstract
Every failed Windows logon writes Security Event ID 4625. When the logon uses Kerberos against a domain controller, the failure is written as Event ID 4771 instead. The rule takes both, groups them by the machine they happened on in ten-minute windows, and raises an alert when ten or more *different* accounts failed. The alert lists the accounts, the source addresses and workstation names seen, the failure codes, and the time range.

## Technical context
**Brute force versus spray.** Classic brute force tries thousands of passwords against one account. Account lockout policies (typically five to ten bad attempts) stop that quickly. A spray turns it round: try `Winter2026!` against every account, wait for the lockout counter to reset, try the next password. Each account only sees one or two failures, so nothing locks, and in a large organisation a common password usually works for someone. That is why the useful signal is *many accounts*, not *many attempts*.

**Why this rule groups by target machine, not by attacker.** The obvious design is "one source, many accounts". It breaks in two ways that both show up in the test data:
- In the local sprays, the failed logons have no source IP at all (`-`), because the spray ran on the machine itself.
- In the generic spray, the attacker changed the workstation name on every attempt (`ATTACKER`, `ATTACKER_1`, `ATTACKER_2` ...), so grouping by workstation name splits one attack into ten harmless-looking pieces.

The machine being attacked doesn't change, so that is what the rule counts on. The sources are still listed in the alert for the analyst.

**Why Kerberos matters.** A spray over Kerberos never produces a 4625 on the domain controller. It produces 4771, "Kerberos pre-authentication failed". One of the test runs only shows up on the domain controller as 4771; a rule on 4625 alone would miss it there.

**Reading the failure code.** Microsoft's reference for 4625 describes sub-status `0xC000006A` as a bad password and `0xC0000064` as a misspelled or non-existent user name, and points out that a run of these in a row deserves attention. A spray using a list of real user names shows mostly `0xC000006A`; a spray that is guessing user names shows `0xC0000064`. Both are in the test data, and the alert's `FailureCodes` column shows which kind you are looking at.

**The query, piece by piece.**
- `trim_start(@"::ffff:", ...)` removes the IPv6 prefix Windows sometimes puts on IPv4 addresses in Kerberos events, so `::ffff:10.0.1.15` and `10.0.1.15` count as the same source.
- `dcount(TargetUser)` counts *distinct* accounts. This is the heart of the rule.
- `make_set(..., 10)` keeps up to ten examples of each so the alert is readable without running another query.
- `bin(TimeGenerated, 10m)` puts each event into a fixed ten-minute window.
- **Each window is judged once, whole, and late.** The rule runs every hour over the last two hours. Each run reports only the ten-minute windows that ended between 70 and 10 minutes before it started. Those tile the timeline, so no spray is reported twice and events have ten minutes to arrive.
- This took two attempts. The rule first ran every ten minutes over ten minutes, and the first live replay showed events taking about seven minutes to arrive, so events from the last minutes of a window could be missed. Moving to hourly over an hour made the gap smaller but did not close it: Sentinel starts a run five minutes after its scheduled time, so anything slower than that near the end of the hour was still skipped. CI now replays the schedule with every event arriving nine minutes late and checks that all seven sprays are still found.

## Blind spots and assumptions
- **Slow sprays.** An attacker who tries five accounts every ten minutes never reaches ten in a window. A second copy of this rule over 24 hours with a higher threshold catches the slow version.
- **Spreading the spray.** A few accounts against each of many machines stays under the threshold everywhere. Counting accounts per source IP across the whole estate is the complement, when the source address is visible.
- **Other failures on domain controllers.** NTLM checks (4776) and Kerberos requests for user names that don't exist (4768, result `0x6`) are not counted. The first would show a spray spread across many member machines in one place; the second shows an attacker guessing names. Both are worth adding, but the public data has no example to test them with.
- **Cloud identity.** Sprays against Entra ID, Okta or Microsoft 365 never touch Windows logs. [DL-0010](../T1110.003-entra-password-spray/) covers Entra ID sign-ins.
- **Window edges.** The ten-minute buckets are fixed, so a spray that straddles two buckets is split into two halves. The test sprays were short enough not to.
- **Alert delay.** A spray can take up to about 70 minutes to alert: up to an hour for the next run, plus the ten minutes left for late events. Running more often would shorten that, and is the first thing to change if this were a high-severity rule.
- **Threshold not tuned against real noise.** See Validation.

## False positives
- **Busy domain controllers and remote access gateways** (VPN, RDS, Citrix) can see ten users mistype passwords in ten minutes, especially on a Monday morning or the day passwords expire. Raise the threshold for those machines, or add a condition that most failures share one source.
- **A service or script with an out-of-date password** running under many accounts.
- **Vulnerability scanners and authorised penetration tests.**

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Six spray runs](../../fixtures/T1110.003/manifest.yaml): PurpleSharp against valid and invalid users locally over NTLM, against a domain controller over the network, over Kerberos (seen as 4625 on the host and 4771 on the domain controller), plus a spray that changed its workstation name every attempt. 337 failed logons | 7 alerts | 7 |
| Normal | 228 events from the same hosts: successful logons, logoffs, privileged logons, and process launches that are not the spray tool | 0 | 0 |

**Honest limit of this test:** public attack data contains no everyday failed logons (typos, expired passwords), only attack ones. So the normal test proves the rule ignores successful activity; it cannot prove that ten is the right threshold for a real estate. Ten distinct accounts in ten minutes is a common starting point, and the false positive section says where to adjust it.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0), recorded with [PurpleSharp](https://github.com/mvelazc0/PurpleSharp) and a generic spray tool.

**To trigger it yourself in a lab** (never against real accounts): Atomic Red Team T1110.003 includes spray tests; PurpleSharp can also simulate it.

## Priority
Medium. High if any of the sprayed accounts then logs on successfully from the same source (check 4624 for the accounts in `SampleAccounts` after `LastSeen`).

## Response
1. Check `SourceIps` and `SourceWorkstations`. Internal, external, a known scanner?
2. Look for a successful logon (4624) for any sprayed account after the spray started. That is the account to act on first.
3. Read `FailureCodes`: mostly bad passwords means the attacker has a valid user list (worth asking where it came from).
4. Block the source if it is external, reset any account that logged on successfully, and check those accounts' activity since.
5. If it keeps happening, consider stronger password rules (ban common seasonal passwords) and MFA on every remote entry point.

## Additional resources
- [MITRE ATT&CK: T1110.003](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft: Event 4625, an account failed to log on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft: Event 4771, Kerberos pre-authentication failed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771)
- [Atomic Red Team T1110.003 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1110.003/T1110.003.md)
- [PurpleSharp (the simulation tool used for most of the test data)](https://github.com/mvelazc0/PurpleSharp)
- Sigma version of this rule, with a correlation block: [`sigma.yml`](sigma.yml)
