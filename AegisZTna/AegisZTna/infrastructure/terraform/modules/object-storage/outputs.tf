output "storage_account_id" {
  value       = azurerm_storage_account.audit_storage.id
  description = "Resource ID of the forensic audit Azure Storage Account."
}

output "storage_account_name" {
  value       = azurerm_storage_account.audit_storage.name
  description = "Name of the forensic audit Azure Storage Account."
}

output "container_name" {
  value       = azurerm_storage_container.audit_container.name
  description = "Name of the forensic snapshot Blob container."
}

output "container_resource_manager_id" {
  value = azurerm_storage_container.audit_container.id
  description = "ARM Resource ID of the forensic snapshot Blob container."
}
