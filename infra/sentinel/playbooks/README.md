# SOAR playbook: automated triage

When one of the lab detections raises an incident, Microsoft Sentinel runs this playbook straight away. By the time an analyst opens the incident it already carries:

1. **A triage comment.** It covers the ATT&CK techniques (linked), the severity, and the numbered first steps from the detection's own write-up, with a link to the full write-up.
2. **Tags.** Each ATT&CK technique ID becomes a tag (for example `T1003.001`), plus `auto-triaged`, so incidents can be filtered and counted by technique.
3. **A status change for High severity.** High severity incidents move from New to Active, so they stand out in the queue as already being worked on.

## How it is built

| Piece | File | What it does |
|---|---|---|
| Workflow definition | [`triage.workflow.json`](triage.workflow.json) | The Logic App itself, kept as reviewable JSON rather than built by clicking in the designer. |
| Triage notes | [`triage.generated.json`](triage.generated.json) | One comment and tag set per detection, generated from the `## Response` section of each `detections/*/README.md` by `python -m lab rules build`. CI fails if it is out of date. |
| Infrastructure | [`../modules/playbook.bicep`](../modules/playbook.bicep) | The Logic App, its Sentinel connection, its role, and the automation rule that runs it. |

The response steps are written once, in the detection's write-up, and the playbook reuses them. There is no second copy to drift out of date.

## Flow

```
Incident created (title starts "DL-")
  -> automation rule runs the playbook
  -> Detection_id      first word of the title, e.g. DL-0001
  -> Is_a_lab_detection
       yes: Add_triage_comment  (PUT .../incidents/{id}/comments/{new id})
            Get_incident        (GET, for the current etag and properties)
            Tag_and_set_status  (PUT the incident with tags added and, if High, status Active)
       no:  stop, nothing changed
```

The trigger comes through the Sentinel connector. Every other step is a built-in HTTP action calling the Sentinel REST API. That keeps the logic visible in the JSON. Built-in actions also fall inside the Consumption plan's monthly free allowance.

## Security

- **No secrets.** The Logic App has a system-assigned managed identity. Both the connector and the HTTP actions sign in with it.
- **Least privilege.** That identity holds one role: Microsoft Sentinel Responder on this workspace. It can comment on and update incidents, but it cannot change rules, read other resources or delete anything.
- **Sentinel's own permission.** Sentinel starts playbooks through its "Azure Security Insights" service principal. That principal gets Microsoft Sentinel Automation Contributor on this resource group only. The Bicep takes its object ID as a parameter, because the ID differs in every tenant.
- **Optimistic concurrency.** The update sends back the incident's `etag`. If an analyst changed the incident between the read and the write, the write fails rather than overwriting their change.

## Cost

The Consumption plan bills per action run, and each subscription gets 4,000 built-in actions free every month. One incident uses about six actions plus one connector call. A full replay of the eight Windows detections uses under 50 actions, so in practice the cost is nothing. An idle playbook costs nothing at all.

## Deploying

```
az deployment group create -g <resource-group> -f infra/sentinel/main.bicep \
  -p ingestionPrincipalId=<object id> deployRules=false deployPlaybook=true \
     sentinelPrincipalId=$(az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv)
```

`98785600-1bb7-4fb9-b9fa-19afe2c8a360` is the application ID of Azure Security Insights, the same in every tenant. The command looks up its object ID in yours.

Use `deployRules=false` here. Deployments are incremental, so the rules already in place stay as they are. Redeploying a scheduled rule makes Sentinel run it straight away, though, and that raises a fresh set of incidents for any events still inside the rule's look-back window. The first live run found this: two playbook deployments produced two duplicate batches of incidents.

## Proof it works

On 21 December 2026 the playbook was deployed after the first live run of the rules. The next batch of eight incidents, one per detection (numbers 51 to 58), went through it: it commented on and tagged all eight within about 15 seconds of creation, and moved the three High severity incidents to Active. See [`docs/evidence/`](../../../docs/evidence/README.md).

## Limits

- The incident update sends title, description, severity, status and tags. Fields the playbook does not touch, such as owner and classification, are not sent, so the playbook should run before anyone picks the incident up. That holds here, because it runs the moment the incident is created.
- Triage notes are static text from the write-ups. Live enrichment, such as other incidents on the same host or an IP reputation lookup, is the next step.
