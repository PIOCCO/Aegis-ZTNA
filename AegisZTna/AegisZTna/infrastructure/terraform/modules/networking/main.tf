
# 1. Azure Virtual Network (VNet)
resource "azurerm_virtual_network" "aegis_vnet" {
  name                = "aegisztna-${var.environment}-vnet"
  location            = var.location
  resource_group_name = var.resource_group_name
  address_space       = [var.vnet_cidr]

  tags = {
    Environment = var.environment
    Security    = "ZeroTrust"
    ManagedBy   = "Terraform"
  }
}

# 2. NAT Gateway for Controlled Outbound Internet Access from Private Subnets
resource "azurerm_public_ip" "nat_pip" {
  name                = "aegisztna-${var.environment}-nat-pip"
  location            = var.location
  resource_group_name = var.resource_group_name
  allocation_method   = "Static"
  sku                 = "Standard"

  tags = {
    Environment = var.environment
    Component   = "Networking"
  }
}

resource "azurerm_nat_gateway" "nat_gw" {
  name                    = "aegisztna-${var.environment}-nat"
  location                = var.location
  resource_group_name     = var.resource_group_name
  sku_name                = "Standard"
  idle_timeout_in_minutes = 10

  tags = {
    Environment = var.environment
    Component   = "Networking"
  }
}

resource "azurerm_nat_gateway_public_ip_association" "nat_pip_assoc" {
  nat_gateway_id       = azurerm_nat_gateway.nat_gw.id
  public_ip_address_id = azurerm_public_ip.nat_pip.id
}

# 3. Route Tables
# Public Route Table: Routes 0.0.0.0/0 directly to Internet for public ingress LB
resource "azurerm_route_table" "public_rt" {
  name                          = "aegisztna-${var.environment}-public-rt"
  location                      = var.location
  resource_group_name           = var.resource_group_name
  bgp_route_propagation_enabled = true

  route {
    name           = "default-internet"
    address_prefix = "0.0.0.0/0"
    next_hop_type  = "Internet"
  }

  tags = {
    Environment = var.environment
    Tier        = "Public"
  }
}

# Private Route Table: Disables BGP propagation for strict Zero Trust routing;
# outbound internet is handled via the attached NAT Gateway and Azure PaaS via Service Endpoints.
resource "azurerm_route_table" "private_rt" {
  name                          = "aegisztna-${var.environment}-private-rt"
  location                      = var.location
  resource_group_name           = var.resource_group_name
  bgp_route_propagation_enabled = false

  route {
    name           = "vnet-local"
    address_prefix = var.vnet_cidr
    next_hop_type  = "VnetLocal"
  }

  tags = {
    Environment = var.environment
    Tier        = "Private"
  }
}

# 4. Subnets
# Public Subnet (Load Balancer / Ingress TLS termination only)
resource "azurerm_subnet" "public_subnet" {
  name                 = "aegisztna-${var.environment}-public-subnet"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.aegis_vnet.name
  address_prefixes     = [var.public_subnet_cidr]
}

resource "azurerm_subnet_route_table_association" "public_rt_assoc" {
  subnet_id      = azurerm_subnet.public_subnet.id
  route_table_id = azurerm_route_table.public_rt.id
}

# Private Gateway Subnet (AegisZTNA Core Compute / mTLS Proxies)
resource "azurerm_subnet" "private_gateway_subnet" {
  name                 = "aegisztna-${var.environment}-gateway-subnet"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.aegis_vnet.name
  address_prefixes     = [var.private_gateway_subnet_cidr]
  service_endpoints    = ["Microsoft.Storage", "Microsoft.KeyVault"]
}

resource "azurerm_subnet_route_table_association" "gateway_rt_assoc" {
  subnet_id      = azurerm_subnet.private_gateway_subnet.id
  route_table_id = azurerm_route_table.private_rt.id
}

resource "azurerm_subnet_nat_gateway_association" "gateway_nat_assoc" {
  subnet_id      = azurerm_subnet.private_gateway_subnet.id
  nat_gateway_id = azurerm_nat_gateway.nat_gw.id
}

# Private Data Subnet (Databases, Redis, Key Vault Private Endpoints)
resource "azurerm_subnet" "private_data_subnet" {
  name                                      = "aegisztna-${var.environment}-data-subnet"
  resource_group_name                       = var.resource_group_name
  virtual_network_name                      = azurerm_virtual_network.aegis_vnet.name
  address_prefixes                          = [var.private_data_subnet_cidr]
  service_endpoints                         = ["Microsoft.Storage", "Microsoft.KeyVault"]
  private_endpoint_network_policies = "Enabled"
}

resource "azurerm_subnet_route_table_association" "data_rt_assoc" {
  subnet_id      = azurerm_subnet.private_data_subnet.id
  route_table_id = azurerm_route_table.private_rt.id
}

resource "azurerm_subnet_nat_gateway_association" "data_nat_assoc" {
  subnet_id      = azurerm_subnet.private_data_subnet.id
  nat_gateway_id = azurerm_nat_gateway.nat_gw.id
}
