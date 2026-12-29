
# 1. User-Assigned Managed Identity for AegisZTNA Gateways (Workload Identity)
resource "azurerm_user_assigned_identity" "gateway_identity" {
  name                = "aegisztna-${var.environment}-gateway-mi"
  location            = var.location
  resource_group_name = var.resource_group_name

  tags = {
    Environment = var.environment
    Role        = "gateway"
    Security    = "ZeroTrust"
  }
}

# 2. User-Assigned Managed Identity for Forensic State Auditing Workloads
resource "azurerm_user_assigned_identity" "auditor_identity" {
  name                = "aegisztna-${var.environment}-auditor-mi"
  location            = var.location
  resource_group_name = var.resource_group_name

  tags = {
    Environment = var.environment
    Role        = "auditor"
    Security    = "ZeroTrust"
  }
}

# 3. Least-Privilege RBAC Role Assignments for AegisZTNA Gateways
# Read VNet & subnet configuration for health inspection
resource "azurerm_role_assignment" "gateway_vnet_reader" {
  scope                = var.vnet_id
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.gateway_identity.principal_id
}

# Publish gateway telemetry and metrics to Azure Monitor
resource "azurerm_role_assignment" "gateway_metrics_publisher" {
  scope                = var.resource_group_id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = azurerm_user_assigned_identity.gateway_identity.principal_id
}

# 4. Least-Privilege RBAC Role Assignments for Forensic State Recorder & Diff Engine
# Read infrastructure configurations and Activity Log events in the Resource Group
resource "azurerm_role_assignment" "auditor_rg_reader" {
  scope                = var.resource_group_id
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.auditor_identity.principal_id
}

# Write immutable JSON snapshots and diff reports strictly to the designated audit Blob container
resource "azurerm_role_assignment" "auditor_blob_writer" {
  scope                = var.audit_container_resource_manager_id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.auditor_identity.principal_id
}
