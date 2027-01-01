output "forensic_vm_name" {
  value       = azurerm_linux_virtual_machine.forensic_vm.name
  description = "Name of the provisioned Azure Forensic VM."
}

output "forensic_private_ip" {
  value       = azurerm_network_interface.forensic_nic.private_ip_address
  description = "Private VNet IP of the Forensic API (used by ZTNA Gateway & protected hosts on TCP 8000)."
}

output "forensic_public_ip" {
  value       = var.enable_public_ip ? azurerm_public_ip.forensic_pip[0].ip_address : null
  description = "Public IP of the Forensic VM (HTTPS dashboard on port 443) if enable_public_ip=true."
}

output "forensic_internal_api_url" {
  value       = "http://${azurerm_network_interface.forensic_nic.private_ip_address}:8000"
  description = "Internal VNet API URL for ZTNA log bridge and Linux host agents."
}

output "forensic_dashboard_url" {
  value       = var.enable_public_ip ? "https://${azurerm_public_ip.forensic_pip[0].ip_address}" : "Use SSH tunnel: ssh -L 8000:127.0.0.1:8000 ..."
  description = "Investigator dashboard URL."
}

output "linked_audit_blob_account_url" {
  value       = "https://${data.azurerm_storage_account.audit_storage.name}.blob.core.windows.net"
  description = "Existing AegisZTNA WORM Storage Account URL linked via Managed Identity."
}

output "linked_auditor_identity_client_id" {
  value       = data.azurerm_user_assigned_identity.auditor_identity.client_id
  description = "Client ID of the attached User-Assigned Managed Identity (aegisztna-dev-auditor-mi)."
}
