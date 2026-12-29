output "gateway_identity_id" {
  value       = azurerm_user_assigned_identity.gateway_identity.id
  description = "Resource ID of the gateway Managed Identity."
}

output "gateway_identity_principal_id" {
  value       = azurerm_user_assigned_identity.gateway_identity.principal_id
  description = "Principal ID of the gateway Managed Identity."
}

output "gateway_identity_client_id" {
  value       = azurerm_user_assigned_identity.gateway_identity.client_id
  description = "Client ID of the gateway Managed Identity."
}

output "auditor_identity_id" {
  value       = azurerm_user_assigned_identity.auditor_identity.id
  description = "Resource ID of the auditor Managed Identity."
}

output "auditor_identity_principal_id" {
  value       = azurerm_user_assigned_identity.auditor_identity.principal_id
  description = "Principal ID of the auditor Managed Identity."
}

output "gateway_role_assignment_ids" {
  value = [
    azurerm_role_assignment.gateway_vnet_reader.id,
    azurerm_role_assignment.gateway_metrics_publisher.id,
  ]
  description = "IDs of least-privilege RBAC assignments for the gateway identity."
}

output "auditor_role_assignment_ids" {
  value = [
    azurerm_role_assignment.auditor_rg_reader.id,
    azurerm_role_assignment.auditor_blob_writer.id,
  ]
  description = "IDs of least-privilege RBAC assignments for the forensic auditor identity."
}
