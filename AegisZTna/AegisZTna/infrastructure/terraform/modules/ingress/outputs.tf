output "public_ip_address" {
  value       = azurerm_public_ip.ingress_pip.ip_address
  description = "Public IP address of the AegisZTNA Standard Load Balancer."
}

output "load_balancer_id" {
  value       = azurerm_lb.ingress_lb.id
  description = "Resource ID of the AegisZTNA Standard Load Balancer."
}
