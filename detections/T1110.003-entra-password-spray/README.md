# DL-0010: Entra ID password spray (T1110.003)

**Status:** experimental · **Severity:** Medium · **Tested:** 2 of 2 sprays alerted (62 failed sign-ins), 0 alerts on brute force against one account and on normal sign-ins

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot a password spray against cloud accounts in Microsoft Entra ID, including the careful kind that spreads its attempts across many IP addresses so that no single address looks busy.

## Categorisation
MITRE ATT&CK: Credential Access (TA0006), [Brute Force: Password Spraying (T1110.003)](https://attack.mitre.org/techniques/T1110/003/). This is the cloud counterpart of [DL-0005](../T1110.003-password-spray/), which watches Windows logons on premises.

## Strategy abstract
Entra ID records every sign-in in `SigninLogs`, with a result code for each failure. The rule takes the failures a spray produces (bad password, account locked, password expired) and counts them by clock hour in two ways:
1. **By address.** Ten or more different accounts failing from one IP address.
2. **By tool.** Ten or more different accounts failing from five or more addresses, all with the same application and the same client string (user agent).

Either one raises an alert that says which shape it was, how many accounts and addresses were involved, and gives examples of each.

## Technical context
**Two shapes of spray, both in the test data.** The first simulation sends all 31 attempts from one address in about two minutes, which is what most quick spray scripts do. The second sends attempts for the same 31 accounts from 30 different addresses over half an hour. Grouping by address, the obvious design and the one DL-0005 can't use on Windows, sees at most two accounts per address there and stays silent. What the second spray cannot hide is that every attempt came from the same tool: the same application (Azure Active Directory PowerShell) and the same PowerShell user agent string. Grouping by those finds all 31 accounts in one group.

**Why five addresses for the second shape.** Without it, a single address spraying would be counted twice, once by each shape. Requiring several addresses keeps shape 2 for the spread-out case.

**Why many failures for one account do not alert.** Thirty bad passwords against one account is brute force (T1110.001), a different technique with a different response (protect that one account). Entra's Smart Lockout already handles most of it. The rule counts *distinct* accounts, so brute force on one account never reaches the threshold, and the test data includes exactly that case to prove it.

**The result codes.** Entra's documented codes: `50126` invalid username or password, `50053` account locked by Smart Lockout (often caused by the spray itself) or the address blocked as malicious, `50055` password expired. Codes for attempts blocked before the password is checked, such as Conditional Access or legacy authentication blocks, are left out on purpose; see blind spots.

**Each hour is judged once, after late sign-ins arrive.** Sentinel runs the rule every hour over the last three hours. Each run only reports the clock hour that ended between 70 and 10 minutes before it started. Those hours tile the timeline, so every hour is reported by exactly one run. The ten minutes leave time for sign-in records that arrive late, and the three-hour look-back always covers the whole hour being judged. CI replays this schedule over the test data and checks for exactly two alerts in total, which proves no spray is reported twice. The same approach fixed duplicate alerts in [DL-0006](../T1136.001-account-created/).

**Sentinel's table.** The query is written against `SigninLogs`, the table Sentinel's Microsoft Entra ID connector fills, so it runs unchanged in a workspace with that connector. The lab's own workspace has no Entra connector, so this rule is tested in CI but not deployed there. The fixture rows use Sentinel's column names, converted from the raw Entra sign-in records by [`lab/cloud.py`](../../lab/cloud.py).

## Blind spots and assumptions
- **A tool that changes its fingerprint.** A spray that rotates user agents or applications breaks the second shape's grouping. Counting failures per hour across the whole tenant would catch it, at the cost of more noise on large tenants.
- **Slow sprays.** A few accounts an hour over days never reaches ten in an hour. A daily copy with a higher threshold covers it.
- **Hour edges.** A spray straddling an hour boundary can split into two halves below the threshold. Each test spray fell inside one hour.
- **Blocked attempts.** Attempts stopped by Conditional Access or a legacy authentication block have other result codes and are not counted, so a spray that is mostly blocked may stay under the threshold. Smart Lockout is counted, because it returns `50053`.
- **Other sign-in tables.** Non-interactive and service principal sign-ins live in `AADNonInteractiveUserSignInLogs` and `AADServicePrincipalSignInLogs`, which this rule does not read.
- **Thresholds not tuned against real noise.** See Validation.

## False positives
- **A shared egress address** (corporate proxy, VPN, a university network) where ten people mistype a password in an hour, often right after a password change policy. That fires shape 1. Look at timing: people's mistakes spread across the hour; a tool's attempts arrive seconds apart.
- **An application with stale credentials** for many accounts.
- **Authorised penetration tests** and phishing simulations.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator as a `SigninLogs` table and replays Sentinel's hourly schedule over them, running this exact query once per scheduled run.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Two sprays](../../fixtures/T1110.003-entra/manifest.yaml): 31 accounts from one address in two minutes, and 31 accounts from 30 addresses over half an hour. 62 failed sign-ins | 2 alerts | 2 |
| Normal | 45 sign-ins that are not a spray: 30 bad passwords against one account from one address (brute force), and one user's ordinary sign-ins from two addresses, including successes and MFA prompts | 0 | 0 |

**Honest limit of this test:** public data has no tenant-wide everyday sign-in noise. The normal test proves the rule tells a spray apart from brute force and from one user's normal day. It cannot prove the thresholds suit a real tenant, where a few hundred users sharing a proxy address is normal.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0).

**To trigger it yourself** in a test tenant you own (never a real organisation's): tools such as MSOLSpray or Spray365 run the single-address shape; running them through several proxies produces the spread-out shape.

## Priority
Medium. High if any sprayed account then signs in successfully (result code `0`) from one of the spraying addresses, or with the same user agent.

## Response
1. Read `Shape`, `SampleAddresses` and `Apps`. Known scanner, proxy, or partner?
2. Search `SigninLogs` for successful sign-ins (`ResultType == "0"`) by any sprayed account after `FirstSeen`, from the same addresses or user agent. Those accounts come first.
3. For any account that signed in: revoke its sessions, reset the password, check MFA methods and app consents added since, and review mailbox rules.
4. Block the addresses with a Conditional Access named location if they are not needed, and confirm legacy authentication is blocked tenant-wide.

## Additional resources
- [MITRE ATT&CK: T1110.003](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft: Entra authentication and authorisation error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)
- [Microsoft: SigninLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft: Entra Smart Lockout](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout)
