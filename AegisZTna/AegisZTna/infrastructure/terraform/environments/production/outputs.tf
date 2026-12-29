output "production_vnet_id" {
  value       = module.networking.vnet_id
  description = "Resource ID of the Production AegisZTNA Azure VNet."
}

output "production_gateway_ip" {
  value       = module.gateway.private_ip
  description = "Private IP of the Production gateway instance."
}

output "production_gateway_public_ip" {
  value       = module.ingress.public_ip_address
  description = "Public ingress IP of the Production AegisZTNA Load Balancer."
}

output "production_audit_storage_account" {
  value       = module.object_storage.storage_account_name
  description = "Production forensic audit Azure Storage Account."
}

output "production_audit_container" {
  value       = module.object_storage.container_name
  description = "Forensic audit Blob container."
}
