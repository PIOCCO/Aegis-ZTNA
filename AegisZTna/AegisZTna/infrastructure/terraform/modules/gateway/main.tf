
# 1. Network Security Group (NSG) for Gateway
resource "azurerm_network_security_group" "gateway_nsg" {
  name                = "aegisztna-${var.environment}-gateway-nsg"
  location            = var.location
  resource_group_name = var.resource_group_name

  tags = {
    Environment = var.environment
    Role        = "gateway"
    Security    = "ZeroTrust"
  }
}

# NSG Rule: Inbound mTLS Control Plane (TCP 8443)
resource "azurerm_network_security_rule" "ingress_mtls" {
  name                        = "allow-mtls-control-plane"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "8443"
  source_address_prefix       = var.allowed_ingress_cidr
  destination_address_prefix  = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.gateway_nsg.name
  description                 = "Allow mTLS control-plane traffic on TCP 8443"
}

# NSG Rule: Allow Azure Load Balancer health probes on mTLS port 8443
resource "azurerm_network_security_rule" "ingress_lb_probe" {
  name                        = "allow-azure-lb-probe"
  priority                    = 105
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "8443"
  source_address_prefix       = "AzureLoadBalancer"
  destination_address_prefix  = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.gateway_nsg.name
  description                 = "Allow Azure Load Balancer health probes on TCP 8443"
}

# NSG Rule: Inbound AEAD VPN Data Plane (UDP 8444)
resource "azurerm_network_security_rule" "ingress_tunnel" {
  name                        = "allow-vpn-data-plane"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Udp"
  source_port_range           = "*"
  destination_port_range      = "8444"
  source_address_prefix       = var.allowed_ingress_cidr
  destination_address_prefix  = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.gateway_nsg.name
  description                 = "Allow AEAD-encrypted VPN datagram tunnel on UDP 8444"
}

# NSG Rule: Explicit Zero Trust Deny-All-Other Inbound (overrides Azure default AllowVnetInBound)
resource "azurerm_network_security_rule" "deny_all_inbound" {
  name                        = "deny-all-other-inbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.gateway_nsg.name
  description                 = "Zero Trust deny-by-default for all unauthorized inbound traffic"
}

# NSG Rule: Outbound HTTPS to Azure Services / External IdP via NAT
resource "azurerm_network_security_rule" "egress_https" {
  name                        = "allow-outbound-https"
  priority                    = 100
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.gateway_nsg.name
  description                 = "Outbound HTTPS for IdP token validation, Storage, and telemetry"
}

resource "azurerm_network_security_rule" "ssh_admin" {
  count                       = var.ssh_allowed_cidr == "" ? 0 : 1
  name                        = "allow-ssh-admin"
  priority                    = 120
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = var.ssh_allowed_cidr
  destination_address_prefix  = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.gateway_nsg.name
}

# 2. Private Network Interface (STRICT ZERO TRUST: No Public IP attached)
resource "azurerm_network_interface" "gateway_nic" {
  name                 = "aegisztna-${var.environment}-gateway-nic"
  location             = var.location
  resource_group_name  = var.resource_group_name
  ip_forwarding_enabled = var.enable_ip_forwarding

  ip_configuration {
    name                          = "primary"
    subnet_id                     = var.subnet_id
    private_ip_address_allocation = "Dynamic"
  }

  tags = {
    Role        = "gateway"
    Environment = var.environment
    Security    = "ZeroTrust"
  }
}

resource "azurerm_network_interface_security_group_association" "gateway_nic_nsg" {
  network_interface_id      = azurerm_network_interface.gateway_nic.id
  network_security_group_id = azurerm_network_security_group.gateway_nsg.id
}

# 3. Linux Virtual Machine running AegisZTNA Gateway
resource "azurerm_linux_virtual_machine" "gateway_vm" {
  name                            = "aegisztna-${var.environment}-gateway-node-01"
  resource_group_name             = var.resource_group_name
  location                        = var.location
  size                            = var.vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.gateway_nic.id]
  source_image_id                 = var.source_image_id != "" ? var.source_image_id : null

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.ssh_public_key
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [var.gateway_identity_id]
  }

  os_disk {
    name                 = "aegisztna-${var.environment}-gateway-osdisk"
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  dynamic "source_image_reference" {
    for_each = var.source_image_id == "" ? [1] : []
    content {
      publisher = var.image_publisher
      offer     = var.image_offer
      sku       = var.image_sku
      version   = var.image_version
    }
  }

  custom_data = base64encode(<<-EOF
    #!/bin/bash
    set -euo pipefail
    echo "Initializing AegisZTNA Gateway Instance..."
    modprobe tun || true
    cat <<SYSCTL > /etc/sysctl.d/99-aegisztna.conf
    net.ipv4.ip_forward = 1
    SYSCTL
    sysctl --system

    install -d -m 0700 /etc/aegisztna /var/lib/aegisztna

    cat <<UNIT > /etc/systemd/system/aegisztna-gateway.service
    [Unit]
    Description=AegisZTNA Zero Trust mTLS Control Plane & VPN Gateway
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    EnvironmentFile=-/etc/aegisztna/gateway.env
    ExecStart=/usr/local/bin/aegisztna-gateway -listen :8443 -tunnel :8444 -cert /etc/aegisztna/gateway.crt -key /etc/aegisztna/gateway.key -ca /etc/aegisztna/ca.crt -lease-key /var/lib/aegisztna/lease.key -policy-file /etc/aegisztna/policies.json
    Restart=on-failure
    RestartSec=5s
    LimitNOFILE=65536
    NoNewPrivileges=true
    AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
    CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

    [Install]
    WantedBy=multi-user.target
    UNIT

    systemctl daemon-reload
    if [ -x /usr/local/bin/aegisztna-gateway ] && [ -f /etc/aegisztna/gateway.crt ]; then
      systemctl enable --now aegisztna-gateway.service
    fi

    if command -v ufw >/dev/null 2>&1; then
      ufw allow 8443/tcp
      ufw allow 8444/udp
      ufw --force enable
    fi
  EOF
  )

  tags = {
    Role        = "gateway"
    Environment = var.environment
    Security    = "ZeroTrust"
  }
}
