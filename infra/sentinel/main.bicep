// Sentinel lab: custom table, ingestion (endpoint + collection rule) and analytics rules.
// Deploy into the resource group that holds the workspace. No tenant or subscription IDs here.
//
//   az deployment group what-if -g <resource-group> -f infra/sentinel/main.bicep
//   az deployment group create  -g <resource-group> -f infra/sentinel/main.bicep -p ingestionPrincipalId=<object id>

@description('Region for the workspace, endpoint and collection rule. Must match the workspace.')
param location string = 'germanywestcentral'

@description('Log Analytics workspace that Microsoft Sentinel runs on.')
param workspaceName string = 'law-sentinel-lab'

@description('Create the workspace and turn Sentinel on (true for a fresh environment). False uses the existing one.')
param createWorkspace bool = false

@description('Daily ingestion cap in GB, only used when createWorkspace is true.')
param dailyQuotaGb string = '0.1'

@description('Object ID of the user or identity allowed to send logs. Empty means no role assignment is made.')
param ingestionPrincipalId string = ''

@description('Type of that principal.')
@allowed(['User', 'ServicePrincipal', 'Group'])
param ingestionPrincipalType string = 'User'

@description('Deploy the analytics rules from rules.generated.json.')
param deployRules bool = true

@description('Deploy the SOAR triage playbook (Logic App, Consumption plan).')
param deployPlaybook bool = false

@description('Object ID of the "Azure Security Insights" service principal, so Sentinel can run the playbook. Empty skips the automation rule.')
param sentinelPrincipalId string = ''

var tableName = 'LabWinEvent_CL'
var streamName = 'Custom-LabWinEvent'
// One schema for the fixtures, the emulator tests, the table and the ingestion stream.
var columns = loadJsonContent('../../fixtures/schema.json').columns
var tableColumns = map(columns, c => { name: c.name, type: c.type == 'datetime' ? 'dateTime' : c.type })
// Built-in role "Monitoring Metrics Publisher": allows sending data through a collection rule.
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

module newWorkspace 'modules/workspace.bicep' = if (createWorkspace) {
  name: 'sentinel-workspace'
  params: {
    location: location
    workspaceName: workspaceName
    dailyQuotaGb: dailyQuotaGb
  }
}

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    plan: 'Analytics'
    schema: {
      name: tableName
      columns: tableColumns
    }
  }
  dependsOn: [newWorkspace]
}

resource endpoint 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: 'dce-sentinel-lab'
  location: location
  properties: {
    networkAcls: {
      publicNetworkAccess: 'Enabled'
    }
  }
}

resource collectionRule 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-labwinevent'
  location: location
  properties: {
    dataCollectionEndpointId: endpoint.id
    streamDeclarations: {
      '${streamName}': {
        columns: columns
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinelWorkspace'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [streamName]
        destinations: ['sentinelWorkspace']
        transformKql: 'source'
        outputStream: 'Custom-${tableName}'
      }
    ]
  }
  dependsOn: [table]
}

resource canSendLogs 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(ingestionPrincipalId)) {
  name: guid(collectionRule.id, ingestionPrincipalId, monitoringMetricsPublisher)
  scope: collectionRule
  properties: {
    principalId: ingestionPrincipalId
    principalType: ingestionPrincipalType
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisher)
  }
}

module rules 'modules/rules.bicep' = if (deployRules) {
  name: 'sentinel-analytics-rules'
  params: {
    workspaceName: workspaceName
    rules: loadJsonContent('rules.generated.json')
  }
  dependsOn: [table]
}

module playbook 'modules/playbook.bicep' = if (deployPlaybook) {
  name: 'sentinel-triage-playbook'
  params: {
    location: location
    workspaceName: workspaceName
    sentinelPrincipalId: sentinelPrincipalId
  }
}

output ingestionEndpoint string = endpoint.properties.logsIngestion.endpoint
output collectionRuleImmutableId string = collectionRule.properties.immutableId
output streamName string = streamName
output tableName string = tableName
