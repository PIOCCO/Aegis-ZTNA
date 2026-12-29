
locals {
  monitored_operations = {
    nsg_write       = "Microsoft.Network/networkSecurityGroups/write"
    nsg_rule_write  = "Microsoft.Network/networkSecurityGroups/securityRules/write"
    nsg_rule_delete = "Microsoft.Network/networkSecurityGroups/securityRules/delete"
    rt_write        = "Microsoft.Network/routeTables/write"
    vnet_write      = "Microsoft.Network/virtualNetworks/write"
    vm_write        = "Microsoft.Compute/virtualMachines/write"
  }
}

# 1. Azure Monitor Action Group for Forensic & Security Alert Routing
resource "azurerm_monitor_action_group" "audit_action_group" {
  name                = "aegisztna-${var.environment}-audit-ag"
  resource_group_name = var.resource_group_name
  short_name          = "aegisaudit"

  tags = {
    Component   = "ForensicAuditing"
    Environment = var.environment
  }
}

# 2. Azure Monitor Activity Log Alerts capturing infrastructure mutations in real-time
resource "azurerm_monitor_activity_log_alert" "infrastructure_change_alerts" {
  for_each = local.monitored_operations

  name                = "aegisztna-${var.environment}-alert-${replace(each.key, "_", "-")}"
  resource_group_name = var.resource_group_name
  scopes              = [var.resource_group_id]
  location            = "global"
  description         = "Detects ${each.value} changes for forensic audit recording"
  enabled             = true

  criteria {
    category       = "Administrative"
    operation_name = each.value
  }

  action {
    action_group_id = azurerm_monitor_action_group.audit_action_group.id
  }

  tags = {
    Component   = "ForensicAuditing"
    Environment = var.environment
  }
}

data "azurerm_subscription" "current" {}

resource "azurerm_eventgrid_system_topic" "rg_events_topic" {
  name                = "aegisztna-${var.environment}-infra-events"
  location            = "global"
  resource_group_name = var.resource_group_name
  source_resource_id  = data.azurerm_subscription.current.id
  topic_type          = "Microsoft.Resources.Subscriptions"

  tags = {
    Component   = "ForensicAuditing"
    Environment = var.environment
  }
}
