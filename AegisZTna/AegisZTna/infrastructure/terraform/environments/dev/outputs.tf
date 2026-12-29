output "vnet_id" {
  value       = module.networking.vnet_id
  description = "Resource ID of the Dev VNet."
}

output "gateway_private_ip" {
  value       = module.gateway.private_ip
  description = "Private IP of the Dev AegisZTNA gateway node."
}

output "gateway_public_ip" {
  value       = module.ingress.public_ip_address
  description = "Public ingress IP of the Dev AegisZTNA Load Balancer."
}

output "audit_storage_account" {
  value       = module.object_storage.storage_account_name
  description = "Name of the Dev audit snapshot Azure Storage Account."
}

output "audit_container_name" {
  value       = module.object_storage.container_name
  description = "Name of the Dev audit snapshot Blob container."
}
