
# 1. Public IP for Standard Azure Load Balancer (Control Plane + VPN Data Plane Ingress)
resource "azurerm_public_ip" "ingress_pip" {
  name                = "aegisztna-${var.environment}-ingress-pip"
  location            = var.location
  resource_group_name = var.resource_group_name
  allocation_method   = "Static"
  sku                 = "Standard"

  tags = {
    Environment = var.environment
    Component   = "Ingress"
    Security    = "ZeroTrust"
  }
}

# 2. Standard Load Balancer forwarding mTLS (TCP 8443) and AEAD UDP Tunnel (UDP 8444)
resource "azurerm_lb" "ingress_lb" {
  name                = "aegisztna-${var.environment}-ingress-lb"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "Standard"

  frontend_ip_configuration {
    name                 = "public-ingress"
    public_ip_address_id = azurerm_public_ip.ingress_pip.id
  }

  tags = {
    Environment = var.environment
    Component   = "Ingress"
    Security    = "ZeroTrust"
  }
}

resource "azurerm_lb_backend_address_pool" "gateway_pool" {
  loadbalancer_id = azurerm_lb.ingress_lb.id
  name            = "aegisztna-${var.environment}-gateway-pool"
}

resource "azurerm_network_interface_backend_address_pool_association" "gateway_nic_pool" {
  network_interface_id    = var.gateway_nic_id
  ip_configuration_name   = var.gateway_ip_configuration_name
  backend_address_pool_id = azurerm_lb_backend_address_pool.gateway_pool.id
}

# Health Probe on Control Plane mTLS port 8443
resource "azurerm_lb_probe" "gateway_mtls_probe" {
  loadbalancer_id     = azurerm_lb.ingress_lb.id
  name                = "mtls-tcp-8443-probe"
  protocol            = "Tcp"
  port                = 8443
  interval_in_seconds = 5
  number_of_probes    = 2
}

# Rule 1: mTLS Control Plane (TCP 8443)
resource "azurerm_lb_rule" "mtls_control_plane" {
  loadbalancer_id                = azurerm_lb.ingress_lb.id
  name                           = "mtls-control-plane-8443"
  protocol                       = "Tcp"
  frontend_port                  = 8443
  backend_port                   = 8443
  frontend_ip_configuration_name = "public-ingress"
  backend_address_pool_ids       = [azurerm_lb_backend_address_pool.gateway_pool.id]
  probe_id                       = azurerm_lb_probe.gateway_mtls_probe.id
  idle_timeout_in_minutes        = 10
}

# Rule 2: AEAD VPN Data Plane (UDP 8444)
resource "azurerm_lb_rule" "vpn_data_plane" {
  loadbalancer_id                = azurerm_lb.ingress_lb.id
  name                           = "vpn-data-plane-8444"
  protocol                       = "Udp"
  frontend_port                  = 8444
  backend_port                   = 8444
  frontend_ip_configuration_name = "public-ingress"
  backend_address_pool_ids       = [azurerm_lb_backend_address_pool.gateway_pool.id]
  probe_id                       = azurerm_lb_probe.gateway_mtls_probe.id
  idle_timeout_in_minutes        = 10
}

resource "azurerm_lb_nat_rule" "ssh" {
  count                          = var.enable_ssh_nat ? 1 : 0
  name                           = "ssh-2222"
  resource_group_name            = var.resource_group_name
  loadbalancer_id                = azurerm_lb.ingress_lb.id
  frontend_ip_configuration_name = "public-ingress"
  protocol                       = "Tcp"
  frontend_port                  = 2222
  backend_port                   = 22
}

resource "azurerm_network_interface_nat_rule_association" "ssh" {
  count                 = var.enable_ssh_nat ? 1 : 0
  network_interface_id  = var.gateway_nic_id
  ip_configuration_name = var.gateway_ip_configuration_name
  nat_rule_id           = azurerm_lb_nat_rule.ssh[0].id
}