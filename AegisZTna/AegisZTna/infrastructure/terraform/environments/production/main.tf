terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.100"
    }
  }

  # Use remote Azure Storage backend with state locking in production
  # backend "azurerm" {}
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

locals {
  environment = "production"
}

resource "azurerm_resource_group" "aegis_rg" {
  name     = var.resource_group_name
  location = var.location

  tags = {
    Environment = local.environment
    Project     = "AegisZTNA"
    Security    = "ZeroTrust"
  }
}

# 1. Production Networking Module (Isolated multi-tier CIDRs)
module "networking" {
  source                      = "../../modules/networking"
  resource_group_name         = azurerm_resource_group.aegis_rg.name
  location                    = azurerm_resource_group.aegis_rg.location
  environment                 = local.environment
  vnet_cidr                   = "10.200.0.0/16"
  public_subnet_cidr          = "10.200.1.0/24"
  private_gateway_subnet_cidr = "10.200.2.0/24"
  private_data_subnet_cidr    = "10.200.3.0/24"
}

# 2. Production Blob Storage with 7-Year Immutable WORM Forensic Retention
module "object_storage" {
  source                   = "../../modules/object-storage"
  resource_group_name      = azurerm_resource_group.aegis_rg.name
  location                 = azurerm_resource_group.aegis_rg.location
  environment              = local.environment
  name_suffix              = var.storage_name_suffix
  retention_days           = 2555 # 7 Years
  lock_immutability_policy = true
  replication_type         = "GRS"
  allowed_subnet_ids = [
    module.networking.private_gateway_subnet_id,
    module.networking.private_data_subnet_id,
  ]
}

# 3. Production Managed Identities & Least-Privilege RBAC
module "iam" {
  source                              = "../../modules/iam"
  resource_group_id                   = azurerm_resource_group.aegis_rg.id
  resource_group_name                 = azurerm_resource_group.aegis_rg.name
  location                            = azurerm_resource_group.aegis_rg.location
  environment                         = local.environment
  vnet_id                             = module.networking.vnet_id
  audit_container_resource_manager_id = module.object_storage.container_resource_manager_id
}

# 4. Production High-Capacity Gateway Node
module "gateway" {
  source               = "../../modules/gateway"
  resource_group_name  = azurerm_resource_group.aegis_rg.name
  location             = azurerm_resource_group.aegis_rg.location
  environment          = local.environment
  subnet_id            = module.networking.private_gateway_subnet_id
  gateway_identity_id  = module.iam.gateway_identity_id
  allowed_ingress_cidr = var.allowed_ingress_cidr
  vm_size              = "Standard_B2s_v2"
  ssh_public_key       = var.ssh_public_key
  source_image_id      = var.gateway_image_id
}

# 5. Production Public Load Balancer Ingress
module "ingress" {
  source                        = "../../modules/ingress"
  resource_group_name           = azurerm_resource_group.aegis_rg.name
  location                      = azurerm_resource_group.aegis_rg.location
  environment                   = local.environment
  gateway_nic_id                = module.gateway.nic_id
  gateway_ip_configuration_name = module.gateway.nic_ip_configuration_name
}

# 6. Production Real-time Audit & Activity Log / Event Grid Detection
module "audit" {
  source              = "../../modules/audit"
  resource_group_id   = azurerm_resource_group.aegis_rg.id
  resource_group_name = azurerm_resource_group.aegis_rg.name
  environment         = local.environment
}
