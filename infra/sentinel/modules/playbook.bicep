// SOAR playbook: a Logic App (Consumption plan) that Microsoft Sentinel runs on every new
// lab incident. It adds a triage comment, tags the incident with its ATT&CK techniques and
// moves High severity incidents to Active. See infra/sentinel/playbooks/README.md.
//
// Identity: the Logic App has a system-assigned managed identity. No keys or passwords.
//   - Its Sentinel connection signs in with that identity.
//   - It calls the Sentinel REST API with that identity (built-in HTTP actions).
//   - It holds Microsoft Sentinel Responder on the workspace and nothing else.

param location string
param workspaceName string
param playbookName string = 'pb-dl-triage'

@description('Object ID of the "Azure Security Insights" service principal in this tenant. Sentinel uses it to start playbooks. Empty skips the automation rule.')
param sentinelPrincipalId string = ''

// Built-in roles.
var sentinelResponder = '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
var sentinelAutomationContributor = 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource connection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'azuresentinel-${playbookName}'
  location: location
  // 'kind' and 'parameterValueType' are missing from Bicep's type definitions for this
  // resource but are required for a managed identity connection, as in Microsoft's own
  // Sentinel playbook templates.
  #disable-next-line BCP187
  kind: 'V1'
  properties: {
    displayName: playbookName
    // "Alternative" means the connection authenticates with the Logic App's managed identity.
    #disable-next-line BCP037
    parameterValueType: 'Alternative'
    api: {
      id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
    }
  }
}

resource playbook 'Microsoft.Logic/workflows@2019-05-01' = {
  name: playbookName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Enabled'
    definition: loadJsonContent('../playbooks/triage.workflow.json')
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: connection.id
            connectionName: connection.name
            id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
              }
            }
          }
        }
      }
      // Generated from each detection's write-up by `python -m lab rules build`.
      triage: {
        value: loadJsonContent('../playbooks/triage.generated.json')
      }
    }
  }
}

resource playbookCanRespond 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, playbook.id, sentinelResponder)
  scope: workspace
  properties: {
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', sentinelResponder)
  }
}

// Sentinel needs this role on the resource group that holds a playbook before it can run it.
resource sentinelCanRunPlaybooks 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(sentinelPrincipalId)) {
  name: guid(resourceGroup().id, sentinelPrincipalId, sentinelAutomationContributor)
  properties: {
    principalId: sentinelPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', sentinelAutomationContributor)
  }
}

// Runs the playbook on every new incident whose title starts with a detection ID.
resource automationRule 'Microsoft.SecurityInsights/automationRules@2023-02-01' = if (!empty(sentinelPrincipalId)) {
  scope: workspace
  name: guid(workspace.id, 'dl-triage-playbook')
  properties: {
    displayName: 'Run the DL triage playbook on new lab incidents'
    order: 1
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'IncidentTitle'
            operator: 'StartsWith'
            propertyValues: ['DL-']
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: playbook.id
          tenantId: tenant().tenantId
        }
      }
    ]
  }
  dependsOn: [sentinelCanRunPlaybooks, playbookCanRespond]
}

output playbookName string = playbook.name
output playbookPrincipalId string = playbook.identity.principalId
