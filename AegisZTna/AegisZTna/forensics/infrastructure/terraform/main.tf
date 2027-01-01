terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id     = var.subscription_id
  storage_use_azuread = true
}

# ---------------------------------------------------------------------------
# Read-only references to the existing AegisZTNA Azure deployment
# (Zero modification to ZTNA Terraform state, gateway VM, or binaries)
# ---------------------------------------------------------------------------
data "azurerm_resource_group" "aegis_rg" {
  name = var.resource_group_name
}

data "azurerm_virtual_network" "aegis_vnet" {
  name                = var.vnet_name
  resource_group_name = data.azurerm_resource_group.aegis_rg.name
}

data "azurerm_subnet" "private_data_subnet" {
  name                 = var.data_subnet_name
  virtual_network_name = data.azurerm_virtual_network.aegis_vnet.name
  resource_group_name  = data.azurerm_resource_group.aegis_rg.name
}

data "azurerm_storage_account" "audit_storage" {
  name                = var.audit_storage_account_name
  resource_group_name = data.azurerm_resource_group.aegis_rg.name
}

data "azurerm_user_assigned_identity" "auditor_identity" {
  name                = var.auditor_identity_name
  resource_group_name = data.azurerm_resource_group.aegis_rg.name
}

# ---------------------------------------------------------------------------
# Forensic-only Network Security Group (Zero Trust deny-by-default)
# ---------------------------------------------------------------------------
resource "azurerm_network_security_group" "forensic_nsg" {
  name                = "aegisztna-${var.environment}-forensic-nsg"
  location            = data.azurerm_resource_group.aegis_rg.location
  resource_group_name = data.azurerm_resource_group.aegis_rg.name

  tags = {
    Environment = var.environment
    Component   = "DigitalForensics"
    Security    = "ZeroTrust"
    ManagedBy   = "Terraform-Forensics"
  }
}

# Allow ZTNA Gateway & protected VMs inside the VNet to submit events privately
resource "azurerm_network_security_rule" "allow_vnet_forensic_api" {
  name                        = "allow-vnet-forensic-api"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "8000"
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "*"
  resource_group_name         = data.azurerm_resource_group.aegis_rg.name
  network_security_group_name = azurerm_network_security_group.forensic_nsg.name
  description                 = "Allow internal VNet hosts and ZTNA gateway to push forensic events on TCP 8000"
}

# Optional HTTPS dashboard/API access via Nginx TLS reverse proxy
resource "azurerm_network_security_rule" "allow_investigator_https" {
  count                       = var.enable_public_ip ? 1 : 0
  name                        = "allow-investigator-https"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  source_address_prefix       = var.allowed_investigator_cidr
  destination_address_prefix  = "*"
  resource_group_name         = data.azurerm_resource_group.aegis_rg.name
  network_security_group_name = azurerm_network_security_group.forensic_nsg.name
  description                 = "Allow investigator HTTPS access to Forensic dashboard and API"
}

# Optional SSH for deployment and administration
resource "azurerm_network_security_rule" "allow_investigator_ssh" {
  count                       = var.enable_public_ip ? 1 : 0
  name                        = "allow-investigator-ssh"
  priority                    = 120
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = var.allowed_investigator_cidr
  destination_address_prefix  = "*"
  resource_group_name         = data.azurerm_resource_group.aegis_rg.name
  network_security_group_name = azurerm_network_security_group.forensic_nsg.name
  description                 = "Allow SSH administration from authorized investigator CIDR"
}

resource "azurerm_network_security_rule" "allow_vnet_ssh" {
  name                        = "allow-vnet-ssh"
  priority                    = 125
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "*"
  resource_group_name         = data.azurerm_resource_group.aegis_rg.name
  network_security_group_name = azurerm_network_security_group.forensic_nsg.name
  description                 = "Allow internal VNet SSH administration"
}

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
  resource_group_name         = data.azurerm_resource_group.aegis_rg.name
  network_security_group_name = azurerm_network_security_group.forensic_nsg.name
  description                 = "Zero Trust deny-by-default for all unauthorized inbound traffic"
}

# ---------------------------------------------------------------------------
# Forensic Node Networking (placed in private_data_subnet -> whitelisted on WORM Storage!)
# ---------------------------------------------------------------------------
resource "azurerm_public_ip" "forensic_pip" {
  count               = var.enable_public_ip ? 1 : 0
  name                = "aegisztna-${var.environment}-forensic-pip"
  location            = data.azurerm_resource_group.aegis_rg.location
  resource_group_name = data.azurerm_resource_group.aegis_rg.name
  allocation_method   = "Static"
  sku                 = "Standard"

  tags = {
    Environment = var.environment
    Component   = "DigitalForensics"
    ManagedBy   = "Terraform-Forensics"
  }
}

resource "azurerm_network_interface" "forensic_nic" {
  name                = "aegisztna-${var.environment}-forensic-nic"
  location            = data.azurerm_resource_group.aegis_rg.location
  resource_group_name = data.azurerm_resource_group.aegis_rg.name

  ip_configuration {
    name                          = "primary"
    subnet_id                     = data.azurerm_subnet.private_data_subnet.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = var.enable_public_ip ? azurerm_public_ip.forensic_pip[0].id : null
  }

  tags = {
    Environment = var.environment
    Component   = "DigitalForensics"
    ManagedBy   = "Terraform-Forensics"
  }
}

resource "azurerm_network_interface_security_group_association" "forensic_nic_nsg" {
  network_interface_id      = azurerm_network_interface.forensic_nic.id
  network_security_group_id = azurerm_network_security_group.forensic_nsg.id
}

# ---------------------------------------------------------------------------
# Forensic Server VM (FastAPI + PostgreSQL + Nginx TLS + Auditor Managed Identity)
# ---------------------------------------------------------------------------
resource "azurerm_linux_virtual_machine" "forensic_vm" {
  name                            = "aegisztna-${var.environment}-forensic-node-01"
  resource_group_name             = data.azurerm_resource_group.aegis_rg.name
  location                        = data.azurerm_resource_group.aegis_rg.location
  size                            = var.vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.forensic_nic.id]

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.ssh_public_key
  }

  # Attach the existing auditor Managed Identity (already has Storage Blob Data Contributor on WORM container)
  identity {
    type         = "UserAssigned"
    identity_ids = [data.azurerm_user_assigned_identity.auditor_identity.id]
  }

  os_disk {
    name                 = "aegisztna-${var.environment}-forensic-osdisk"
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = "latest"
  }

  custom_data = base64encode(<<-EOF
    #!/bin/bash
    set -euo pipefail
    export DEBIAN_FRONTEND=noninteractive

    apt-get update
    apt-get install -y python3 python3-venv python3-pip postgresql nginx openssl

    # Dedicated unprivileged system account for Forensic API
    id -u aegisforensic >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin aegisforensic
    install -d -o aegisforensic -g aegisforensic -m 0750 /opt/aegis-forensics
    install -d -o aegisforensic -g aegisforensic -m 0700 /etc/aegis-forensics

    # Initialize local PostgreSQL (persistent OS disk, supports pg_advisory_xact_lock)
    systemctl enable --now postgresql
    DB_PASS="$(openssl rand -hex 24)"
    sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='aegis_forensic'" | grep -q 1 || \
      sudo -u postgres psql -c "CREATE USER aegis_forensic WITH PASSWORD '$DB_PASS';"
    sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='aegis_forensics'" | grep -q 1 || \
      sudo -u postgres psql -c "CREATE DATABASE aegis_forensics OWNER aegis_forensic;"

    # Generate 3 distinct API keys on the VM itself (never stored in Terraform state or Git)
    if [ ! -f /etc/aegis-forensics/forensics.env ]; then
      HOST_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')"
      ZTNA_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')"
      INV_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')"
      cat <<ENV > /etc/aegis-forensics/forensics.env
    FORENSIC_TENANT_ID=${var.forensic_tenant_id}
    DATABASE_URL=postgresql+psycopg://aegis_forensic:$DB_PASS@127.0.0.1:5432/aegis_forensics
    HOST_INGEST_KEY=$HOST_KEY
    ZTNA_INGEST_KEY=$ZTNA_KEY
    INVESTIGATOR_KEY=$INV_KEY
    API_URL=http://127.0.0.1:8000
    AZURE_BLOB_ACCOUNT_URL=https://${data.azurerm_storage_account.audit_storage.name}.blob.core.windows.net
    AZURE_BLOB_CONTAINER=${var.audit_container_name}
    AZURE_CLIENT_ID=${data.azurerm_user_assigned_identity.auditor_identity.client_id}
    ENV
      chown aegisforensic:aegisforensic /etc/aegis-forensics/forensics.env
      chmod 0600 /etc/aegis-forensics/forensics.env
    fi

    # Self-signed TLS certificate for Nginx HTTPS reverse proxy (port 443 -> 127.0.0.1:8000)
    install -d -m 0750 /etc/ssl/aegis-forensics
    if [ ! -f /etc/ssl/aegis-forensics/server.crt ]; then
      openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
        -keyout /etc/ssl/aegis-forensics/server.key \
        -out /etc/ssl/aegis-forensics/server.crt \
        -subj "/CN=aegis-forensics"
      chmod 0600 /etc/ssl/aegis-forensics/server.key
    fi

    cat <<'NGINX' > /etc/nginx/sites-available/aegis-forensics
    server {
        listen 443 ssl;
        server_name _;

        ssl_certificate /etc/ssl/aegis-forensics/server.crt;
        ssl_certificate_key /etc/ssl/aegis-forensics/server.key;
        ssl_protocols TLSv1.2 TLSv1.3;

        location / {
            proxy_pass http://127.0.0.1:8000;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
        }
    }
    NGINX
    rm -f /etc/nginx/sites-enabled/default
    ln -sf /etc/nginx/sites-available/aegis-forensics /etc/nginx/sites-enabled/aegis-forensics
    nginx -t && systemctl enable --now nginx

    # Systemd unit for Forensic FastAPI server
    cat <<'UNIT' > /etc/systemd/system/aegis-forensics-api.service
    [Unit]
    Description=AEGIS Digital Forensics Evidence API (FastAPI)
    After=network-online.target postgresql.service
    Wants=network-online.target

    [Service]
    Type=simple
    User=aegisforensic
    Group=aegisforensic
    WorkingDirectory=/opt/aegis-forensics
    EnvironmentFile=/etc/aegis-forensics/forensics.env
    ExecStart=/opt/aegis-forensics/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
    Restart=on-failure
    RestartSec=5s
    NoNewPrivileges=true

    [Install]
    WantedBy=multi-user.target
    UNIT

    # Systemd timer to retry any failed Azure Blob archive uploads every 5 minutes
    cat <<'RETRYSVC' > /etc/systemd/system/aegis-forensics-retry.service
    [Unit]
    Description=AEGIS Forensics Azure Blob Archive Retry Job
    After=network-online.target postgresql.service

    [Service]
    Type=oneshot
    User=aegisforensic
    Group=aegisforensic
    WorkingDirectory=/opt/aegis-forensics
    EnvironmentFile=/etc/aegis-forensics/forensics.env
    ExecStart=/opt/aegis-forensics/.venv/bin/python -m scripts.retry_archive
    RETRYSVC

    cat <<'RETRYTMR' > /etc/systemd/system/aegis-forensics-retry.timer
    [Unit]
    Description=Run AEGIS Forensics Azure Blob archive retry every 5 minutes

    [Timer]
    OnBootSec=2min
    OnUnitActiveSec=5min
    Unit=aegis-forensics-retry.service

    [Install]
    WantedBy=timers.target
    RETRYTMR

    systemctl daemon-reload
    systemctl enable aegis-forensics-retry.timer

    if command -v ufw >/dev/null 2>&1; then
      ufw allow 22/tcp
      ufw allow 443/tcp
      ufw allow from ${data.azurerm_virtual_network.aegis_vnet.address_space[0]} to any port 8000 proto tcp
      ufw --force enable
    fi
  EOF
  )

  tags = {
    Environment = var.environment
    Component   = "DigitalForensics"
    Security    = "ZeroTrust"
    ManagedBy   = "Terraform-Forensics"
  }
}
