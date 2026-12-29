output "vnet_id" {
  value       = azurerm_virtual_network.aegis_vnet.id
  description = "Resource ID of the AegisZTNA Azure VNet."
}

output "vnet_name" {
  value       = azurerm_virtual_network.aegis_vnet.name
  description = "Name of the AegisZTNA Azure VNet."
}

output "public_subnet_id" {
  value       = azurerm_subnet.public_subnet.id
  description = "Resource ID of the public ingress subnet."
}

output "private_gateway_subnet_id" {
  value       = azurerm_subnet.private_gateway_subnet.id
  description = "Resource ID of the private AegisZTNA gateway subnet."
}

output "private_data_subnet_id" {
  value       = azurerm_subnet.private_data_subnet.id
  description = "Resource ID of the private data subnet."
}

output "nat_gateway_id" {
  value       = azurerm_nat_gateway.nat_gw.id
  description = "Resource ID of the Azure NAT Gateway."
}

output "nat_public_ip" {
  value       = azurerm_public_ip.nat_pip.ip_address
  description = "Static outbound public IP address of the NAT Gateway."
}
