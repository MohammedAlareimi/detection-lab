// A new Log Analytics workspace with a daily cap, and Microsoft Sentinel turned on.
// Only used for a fresh environment (createWorkspace=true in main.bicep).

param location string
param workspaceName string
@description('Daily ingestion cap in GB, as text so it can be a fraction (for example 0.1).')
param dailyQuotaGb string

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
    workspaceCapping: {
      dailyQuotaGb: json(dailyQuotaGb)
    }
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: workspace
  name: 'default'
  properties: {}
}

output workspaceId string = workspace.id
