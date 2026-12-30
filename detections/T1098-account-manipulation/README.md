# DL-0008: Account manipulation for power and persistence (T1098)

**Status:** experimental · **Severity:** High · **Tested:** 7 of 7 attack changes caught, 0 of 43 normal group and permission changes flagged

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot an account being given administrator power or a hidden way back in, especially on domain controllers where one change can hand over the whole domain.

## Categorisation
MITRE ATT&CK: Persistence (TA0003) and Privilege Escalation (TA0004), [Account Manipulation (T1098)](https://attack.mitre.org/techniques/T1098/). The service principal name check is set-up for [Kerberoasting (T1558.003)](https://attack.mitre.org/techniques/T1558/003/).

## Strategy abstract
The rule raises an alert for three kinds of change:

| Check | Events | What it means |
|---|---|---|
| 1. Added to a privileged group | 4728, 4732, 4756 | Someone joined Domain Admins, Administrators, Remote Desktop Users or another powerful group. Called out separately if the account **added itself**. |
| 2. DSRM backdoor | 4657, 4794 | The domain controller's restore-mode administrator was allowed to log on over the network, or had its password set |
| 3. SPN on a user account | 5136 | A user account was given a service principal name, so its password can be cracked offline |

## Technical context
**1. Privileged groups.** Adding an account to Domain Admins is the most direct way to own a domain, and the most direct thing to watch. In the test data three accounts are added to Domain Admins. One of them, `unpriv2`, adds *itself*, which should be impossible for a normal account; it means the account already had rights over the group (through a delegation or a misconfigured permission). The alert's `Reason` says "account added itself" for that case.

The exception matters as much as the rule. When a machine joins a domain, Windows adds the domain's `Domain Admins` group to the machine's local `Administrators` group. That is a privileged group gaining a member on every machine you ever build, and the normal data has two of them. The rule ignores members that *are* Domain Admins or Enterprise Admins (well-known RIDs 512 and 519), because that is Windows nesting groups, not a person being promoted.

**2. The DSRM backdoor.** Every domain controller has a local recovery administrator for Directory Services Restore Mode, used when Active Directory itself is broken. Its password is set when the domain controller is built and usually forgotten. Normally it can only be used after rebooting into restore mode. Setting the registry value `DsrmAdminLogonBehavior` to `2` lets it log on while the domain controller is running, including over the network, which makes it a local admin account on the domain controller that no domain password reset touches. Microsoft's reference for event 4794 (DSRM password set) recommends alerting every time it happens. The test data has both the registry change (to `2`) and the password reset.

**3. SPN on a user account.** A service principal name tells Kerberos which account runs a service. Anyone in the domain can ask for a ticket for any SPN, and the ticket is encrypted with that account's password hash. If the account is a person's (with a person's password), the ticket can be cracked offline. An attacker with write access to a user object can add an SPN to it on purpose, request a ticket, crack it, then remove the SPN. The test data shows `adm/srv1.attackrange.local` being added to a user. Computer accounts get SPNs automatically, so the rule only looks at objects of class `user`. Event 5136 is written when a value is added and when one is removed, so the rule also checks the operation (`%%14674`, value added). Otherwise it would alert on the clean-up as well as the attack.

**The query, piece by piece.**
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `let PrivilegedGroups = dynamic([...])` keeps the list in one place, easy to extend with an organisation's own admin groups.
- `Group in~ (PrivilegedGroups)` compares without case.
- `not(MemberSid matches regex @"(?i)(\\(domain|enterprise) admins$|-51[29]$)")` drops Domain Admins and Enterprise Admins as *members*, whether Windows recorded the SID (`...-512`) or the name.
- `SelfAdd = ... MemberSid =~ ActorSid` compares the account added with the account doing the adding.
- `case(...)` builds a readable `Reason`, and `Target` shows who or what was changed.

## Blind spots and assumptions
- **Power without groups.** Delegated rights on an OU, Group Policy edits and changes to AdminSDHolder give control without any group event. Each needs its own 5136 rule.
- **Organisation-specific admin groups** ("Server Admins", "Tier 0 Operators") are not on the list until added.
- **DSRM registry auditing.** Windows only writes 4657 for `DsrmAdminLogonBehavior` if auditing is set on the `Lsa` registry key. Sysmon registry events (Event ID 13) are an alternative source.
- **Cloud roles.** Entra ID and Microsoft 365 role assignments never write these events.

## False positives
- **Planned promotions** of new administrators. These should have a change record; the alert is the check.
- **Identity management and PAM tools** that add and remove group members automatically. Allow by their service account.
- **New service accounts** given an SPN when an application is installed, usually once and with a change record.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator (the same query engine Sentinel uses) and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Seven changes](../../fixtures/T1098/manifest.yaml): three accounts added to Domain Admins (one adding itself), a new account added to a domain controller's Administrators, `DsrmAdminLogonBehavior` set to 2, the DSRM password set, an SPN added to a user | 7 | 7 |
| Normal | 43 events: Domain Admins nested into local Administrators at domain join (x2), a new local account placed in the default `None` group, and 40 Windows token permission changes | 0 | 0 |

A run of 21 accounts and 220 groups named `RandomUser_*` and `RandomGroup_*` in the source data was left out of both files: it looks like generated test data, and labelling it either way would be a guess. The [fixture manifest](../../fixtures/T1098/manifest.yaml) explains every choice.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0).

**To trigger it yourself in a lab** (never on a production domain): `net group "Domain Admins" labuser /add /domain`, then remove it with `net group "Domain Admins" labuser /delete /domain`.

## Priority
High. Critical when an account adds itself to a group, and for any DSRM change.

## Response
1. Read `Reason`, `Actor` and `Target`. Is there a change record?
2. For a group addition: check where `Target` has logged on since, and what `Actor` has done in the last day. A self-add means the account already had rights it shouldn't have; find out how.
3. For DSRM: set `DsrmAdminLogonBehavior` back to `1` or remove it, reset the DSRM password on every domain controller, and treat the domain as compromised.
4. For an SPN on a user: remove it, reset that user's password to something long, and look for Kerberos service ticket requests (4769) for the SPN since it was added.

## Additional resources
- [MITRE ATT&CK: T1098](https://attack.mitre.org/techniques/T1098/), [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) and [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [Microsoft: Event 4794, DSRM administrator password set](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4794)
- [Microsoft: Event 5136, directory service object modified](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
- [Microsoft: Event 4732, member added to a local group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732)
- [AD Security: DSRM persistence](https://adsecurity.org/?p=1785)
- [Atomic Red Team T1098 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1098/T1098.md)
- Sigma versions of this rule: [`sigma.yml`](sigma.yml)
