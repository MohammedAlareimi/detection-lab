# DL-0006: New account created for persistence (T1136.001, T1136.002)

**Status:** experimental · **Severity:** Medium · **Tested:** 3 of 3 attack account creations caught, 0 alerts on building a domain and joining a machine to it

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot an attacker creating their own account to keep access, without alerting on the routine account creation every organisation does.

## Categorisation
MITRE ATT&CK: Persistence (TA0003), [Create Account: Local Account (T1136.001)](https://attack.mitre.org/techniques/T1136/001/) and [Domain Account (T1136.002)](https://attack.mitre.org/techniques/T1136/002/).

## Strategy abstract
Windows writes Security Event ID 4720 when a user account is created, and 4728, 4732 or 4756 when someone is added to a security group. The rule raises an alert in two cases:

1. **A local account is created.** The account belongs to the machine itself, not the domain. Organisations manage people through the domain, so a new local account on a server or workstation is unusual.
2. **Any new account becomes privileged within an hour.** It is added to Administrators, Domain Admins, Remote Desktop Users or another powerful group soon after it was created.

## Technical context
**Why attackers create accounts.** A stolen password can be changed. An account the attacker made themselves can't be taken away unless someone notices it. A new account added to Administrators or Remote Desktop Users is a reliable back door, and after some Exchange server exploits the first thing seen is often a new local account called something like `admin`.

**Local versus domain, and how the rule tells them apart.** A local account exists only in one machine's own user database. In event 4720, the `TargetDomainName` of a local account is the machine's own name (`EXCHANGE01\admin` on `exchange01`), while a domain account shows the domain (`ATTACKRANGE\test`). The rule compares the two, taking the short machine name from its full name and cutting it to 15 characters. That cut matters: Windows records the older NetBIOS form of the name there, which stops at 15, so on `finance-reporting-01` the event says `FINANCE-REPORTI`. Without it, a local account on any machine with a long name would be missed.

**Why domain accounts need the second check.** On a domain controller, accounts are created all the time: new starters, service accounts, test users. Alerting on each would be noise. What makes an attacker's domain account stand out is the hurry: they need it to be powerful, so it goes into an admin group straight away. One hour is a generous window for that.

**Two things the normal data proves the rule ignores.**
- When the test domain was built, the domain controller created `krbtgt`, the Kerberos service account every domain has. A new domain account, created by `ANONYMOUS LOGON`, which sounds alarming but is how Windows does it during domain set-up.
- When machines joined the domain, `Domain Admins` was added to each one's local Administrators group. A privileged group change, but not for a new account.

**The query, piece by piece.**
- `let` defines two intermediate tables: `Created` (the 4720 events) and `AddedToPrivilegedGroup` (group additions to the watched groups).
- `join kind=leftouter ... on $left.NewAccountSid == $right.MemberSid` links each new account to any group additions for the same account. `leftouter` keeps accounts with no group change at all (needed for the local-account case).
- `make_set_if(Group, AddedTime between (CreatedTime .. (CreatedTime + 1h)))` keeps only the groups added within the hour.
- **Each account is reported once.** The rule runs every hour over the last three hours, but each run only reports accounts whose outcome was decided in the hour ending ten minutes before it started: a local account when it is created, a domain account when it is first added to a privileged group. Those hours tile the timeline, so every account falls into exactly one run. The ten-minute offset leaves time for late events (about seven minutes in the live run), and the three-hour look-back means the full hour after a creation is always visible.
- An earlier version looked back two hours while running every hour, so each account was checked by two runs and could raise two incidents. CI now replays Sentinel's hourly schedule over the fixtures and checks the total: three alerts for three accounts, not six.

## Blind spots and assumptions
- **Patient attackers.** A domain account added to a group after more than an hour, or to a group not on the list, passes the second check. Group changes on their own are covered by DL-0008.
- **Re-using accounts.** Enabling a disabled account (the built-in Guest, or a leaver's account) or renaming one creates no 4720. Event 4722 (account enabled) is the next thing to add.
- **Other identity systems.** Entra ID (cloud) and Linux accounts never write these events.
- **The join needs both SIDs.** It matches the new account's SID to the group member's SID. Windows writes both, but a forwarder that drops one breaks the second check.
- **Audit policy.** Needs "Audit User Account Management" and "Audit Security Group Management".

## False positives
- **Build and imaging processes** that create a local support or admin account on new machines. Allow by account name and the build tool's identity.
- **Helpdesk creating an admin account** and adding it to Domain Admins the same day. That is a real privileged change that should have a ticket, so the alert is not wasted.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Three account creations](../../fixtures/T1136.001/manifest.yaml): local `admin` on an Exchange server (made by the machine itself), local `new_user_test` added to Administrators on a workstation, domain `test` added to Administrators on a domain controller | 3 | 3 |
| Normal | Creating the domain (`krbtgt` made by `ANONYMOUS LOGON`) and joining machines to it (`Domain Admins` added to local Administrators twice) | 0 | 0 |

**Honest limit of this test:** eight events in total. They cover both checks and the two most likely false positives, but a real directory would bring many more account creations to tune against.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0).

**To trigger it yourself in a lab** (never on a production machine): `net user labtest P@ssw0rd123! /add` then `net localgroup Administrators labtest /add`. Remove it with `net user labtest /delete`.

## Priority
Medium for a local account. High when the account is added to Administrators, Domain Admins or Remote Desktop Users, or when it was created by a machine account or an account that normally never creates users.

## Response
1. Check `CreatedBy`. Is that person or service expected to create accounts? A machine account (ending in `$`) creating a user usually means code running as SYSTEM did it.
2. Look for a change ticket or a build in progress.
3. If unexplained, disable the account (don't delete it yet, it's evidence) and check where it has logged on since it was created.
4. Investigate how `CreatedBy` was used: that account, or the machine, is the real compromise.

## Additional resources
- [MITRE ATT&CK: T1136.001](https://attack.mitre.org/techniques/T1136/001/) and [T1136.002](https://attack.mitre.org/techniques/T1136/002/)
- [Microsoft: Event 4720, a user account was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720)
- [Microsoft: Event 4732, a member was added to a security-enabled local group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732)
- [Atomic Red Team T1136.001 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1136.001/T1136.001.md)
- Sigma version of the local-account part: [`sigma.yml`](sigma.yml)
