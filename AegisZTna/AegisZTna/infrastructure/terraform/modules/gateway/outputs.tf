output "vm_id" {
  value       = azurerm_linux_virtual_machine.gateway_vm.id
  description = "Resource ID of the gateway Linux Virtual Machine."
}

output "private_ip" {
  value       = azurerm_network_interface.gateway_nic.private_ip_address
  description = "Private IP address of the gateway instance."
}

output "nsg_id" {
  value       = azurerm_network_security_group.gateway_nsg.id
  description = "Resource ID of the gateway Network Security Group."
}

output "nic_id" {
  value       = azurerm_network_interface.gateway_nic.id
  description = "Resource ID of the gateway Network Interface."
}

output "nic_ip_configuration_name" {
  value       = "primary"
  description = "Primary IP configuration name on the gateway Network Interface."
}
