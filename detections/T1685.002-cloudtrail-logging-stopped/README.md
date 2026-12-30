# DL-0009: AWS CloudTrail logging stopped or a trail deleted (T1685.002)

**Status:** experimental · **Severity:** High · **Tested:** 4 of 4 attack events, 0 alerts on trail set-up and a widening update

Written in the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) format.

## Goal
Spot someone switching off an AWS account's audit log, usually the first thing an attacker does after getting in, so that nothing they do next is recorded.

## Categorisation
MITRE ATT&CK: Defense Impairment (TA0112), [Disable or Modify Tools: Disable or Modify Cloud Log (T1685.002)](https://attack.mitre.org/techniques/T1685/002/).

Before ATT&CK v19 (April 2026) this was Defense Evasion, [Impair Defenses: Disable or Modify Cloud Logs (T1562.008)](https://attack.mitre.org/techniques/T1562/008/). v19 split Defense Evasion into Stealth and Defense Impairment and revoked T1562.008 in favour of T1685.002, so older rules, reports and tools may still use the old ID.

## Strategy abstract
CloudTrail records every AWS API call, including calls to CloudTrail itself. Two calls switch a trail off outright: `StopLogging` pauses it and `DeleteTrail` removes it. The rule alerts on either, whether AWS allowed it or refused it, and shows who made the call, from where, with which tool, and against which trail.

## Technical context
**Why the attacker's own call is still recorded.** Stopping a trail is itself an API call, and CloudTrail records it before it stops. So the event this rule needs is always the last thing the trail writes. That is also why the alert matters so much: after it, there may be nothing else to look at.

**Why refused attempts alert too.** If `ErrorCode` is set (for example `AccessDenied`), the call failed. It still means someone holding credentials for the account tried to blind it, which is worth knowing as soon as possible. The `Outcome` column says which happened.

**Why the rule does not alert on UpdateTrail.** UpdateTrail changes a trail's settings. An attacker can use it to narrow logging, for example by switching off multi-region recording. Administrators also use it all the time, including to widen logging, which is what the test data's UpdateTrail call does (it turns multi-region and global service events *on*). Alerting on every UpdateTrail would be noise. Catching the harmful ones means reading what changed in `RequestParameters`, which is listed under blind spots because the public data has no harmful example to test against.

**Sentinel's table.** This query is written against `AWSCloudTrail`, the table Microsoft Sentinel's Amazon Web Services connector fills, so it runs unchanged in a workspace that has the connector. The lab's own workspace has no AWS connector, so this rule is tested in CI but not deployed there. The fixture rows use Sentinel's column names (`EventName`, `UserIdentityArn`, `RequestParameters` stored as a JSON string, and so on), converted from the raw CloudTrail records by [`lab/cloud.py`](../../lab/cloud.py).

**The query, piece by piece.**
- `now() - 70m` to `now() - 10m` gives each hourly run its own hour, ending ten minutes before the run starts. Those hours tile the timeline, so an event that takes a few minutes to reach Sentinel is still checked, and checked once.
- `EventSource == "cloudtrail.amazonaws.com"` keeps only calls to the CloudTrail service, so a same-named API elsewhere can never match.
- `parse_json(RequestParameters).name` reads the trail's name out of the request, because Sentinel stores the parameters as text.
- `iff(isempty(ErrorCode), ...)` turns the error code into a plain outcome for the analyst.

## Blind spots and assumptions
- **Weakening instead of stopping.** `UpdateTrail` (turning off multi-region or global service events) and `PutEventSelectors` (no longer recording management events) leave the trail running but blind to what matters. A second rule that reads the request parameters would cover this; there is no public example to test it with yet.
- **Destroying the logs, not the trail.** Deleting or emptying the S3 bucket the trail writes to, shortening its lifecycle, or removing CloudTrail's permission to write there. The test data does delete a log bucket. It is left out of both fixtures because it is a different behaviour that needs its own rule.
- **Nothing after the alert.** If the only trail is stopped, later activity is not recorded. The rule still fires on the stop itself, but the real fix is an organisation trail that member accounts cannot change.
- **Connector coverage.** Sentinel only sees accounts and regions the AWS connector collects from.

## False positives
- **Infrastructure as code** (Terraform, CloudFormation) deleting a trail it manages during a planned rebuild. Allow the deployment role by ARN once confirmed; never exclude the API call itself.
- **Moving to an organisation trail**, when old per-account trails are removed on purpose. There should be a change record.

## Validation
Tested automatically on every pull request. CI loads the fixtures into the Kusto emulator as an `AWSCloudTrail` table and runs this exact query.

| Test | Data | Expected | Result |
|---|---|---|---|
| Attack | [Four CloudTrail records](../../fixtures/T1685.002/manifest.yaml): Stratus Red Team stopping a trail, Atomic Red Team deleting a trail twice, and a trail deleted at the end of a second simulation | 4 | 4 |
| Normal | Five records from setting a trail up: creating its bucket and bucket policy, creating the trail, starting logging, and an UpdateTrail call that widens logging | 0 | 0 |

**Honest limit of this test:** nine events is a small sample, and the normal data is the set-up of one trail, not a real account's everyday activity. It proves the rule picks out the two calls that switch logging off and ignores the calls around them, including the near miss of UpdateTrail. Because the rule matches two specific API names, a larger sample would not change its logic, but it would show how often legitimate teardown happens in a given organisation.

The data comes from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0), recorded with [Stratus Red Team](https://stratus-red-team.cloud/) and [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).

**To trigger it yourself** in a test AWS account you own: Stratus Red Team's `aws.defense-evasion.cloudtrail-stop` technique creates a trail, stops it and cleans up after itself.

## Priority
High. Turning off the audit log is rarely done by accident and nearly always comes before something the attacker does not want recorded.

## Response
1. Read `UserIdentityArn`, `SourceIpAddress` and `UserAgent`. Is this a known deployment role running from your pipeline, with a change record?
2. If not, turn the trail back on (`StartLogging`) or recreate it straight away, and check for an organisation trail that may still be recording.
3. Treat the credentials as compromised: disable the access key or session, and look at everything that identity did in the hour before the call, while it was still being recorded.
4. Check for the other ways to hide: S3 bucket deletion or policy changes on the log bucket, GuardDuty or Config being disabled, new IAM users or access keys.

## Additional resources
- [MITRE ATT&CK: T1685.002](https://attack.mitre.org/techniques/T1685/002/) (formerly [T1562.008](https://attack.mitre.org/techniques/T1562/008/))
- [AWS: StopLogging API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html) and [DeleteTrail API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteTrail.html)
- [Stratus Red Team: Stop CloudTrail trail](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop/)
- [Atomic Red Team tests for T1685.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1685.002/T1685.002.md)
