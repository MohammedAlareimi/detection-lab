// One Microsoft Sentinel scheduled analytics rule per detection.
// The list comes from rules.generated.json, built from detections/*/detection.yaml by
// `python -m lab rules build`, so rules are never edited by hand here.

param workspaceName string
param rules array

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// Preview API version on purpose: the GA versions accept only parent techniques (T1003),
// and sub-techniques (T1003.001) are what the detections are mapped to.
resource rule 'Microsoft.SecurityInsights/alertRules@2025-07-01-preview' = [
  for r in rules: {
    scope: workspace
    // Stable name from the detection ID, so redeploying updates the same rule.
    name: guid(workspace.id, r.id)
    kind: 'Scheduled'
    properties: {
      displayName: r.displayName
      description: r.description
      severity: r.severity
      enabled: r.enabled
      query: r.query
      queryFrequency: r.queryFrequency
      queryPeriod: r.queryPeriod
      triggerOperator: r.triggerOperator
      triggerThreshold: r.triggerThreshold
      suppressionDuration: 'PT1H'
      suppressionEnabled: false
      tactics: r.tactics
      techniques: r.techniques
      subTechniques: r.subTechniques
      entityMappings: r.entityMappings
      eventGroupingSettings: {
        aggregationKind: 'SingleAlert'
      }
      incidentConfiguration: {
        createIncident: true
        groupingConfiguration: {
          enabled: false
          reopenClosedIncident: false
          lookbackDuration: 'PT5H'
          matchingMethod: 'AllEntities'
        }
      }
    }
  }
]
