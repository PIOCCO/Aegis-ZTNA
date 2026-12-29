terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }

  # In production, use remote state backend (e.g. Azure Storage Account with state locking)
  # backend "azurerm" {}
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
  storage_use_azuread = true
  resource_provider_registrations = "none"   # azurerm 4.x; skips the failing list call

}

locals {
  environment = "dev"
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

# 1. Networking Module
module "networking" {
  source                      = "../../modules/networking"
  resource_group_name         = azurerm_resource_group.aegis_rg.name
  location                    = azurerm_resource_group.aegis_rg.location
  environment                 = local.environment
  vnet_cidr                   = "10.10.0.0/16"
  public_subnet_cidr          = "10.10.1.0/24"
  private_gateway_subnet_cidr = "10.10.2.0/24"
  private_data_subnet_cidr    = "10.10.3.0/24"
}

# 2. Blob Storage Module for Forensic Auditing
module "object_storage" {
  source                   = "../../modules/object-storage"
  resource_group_name      = azurerm_resource_group.aegis_rg.name
  location                 = azurerm_resource_group.aegis_rg.location
  environment              = local.environment
  name_suffix              = var.storage_name_suffix
  retention_days           = 90
  lock_immutability_policy = false
  replication_type         = "LRS"
  allowed_subnet_ids = [
    module.networking.private_gateway_subnet_id,
    module.networking.private_data_subnet_id,
  ]
}

# 3. Managed Identities & Least-Privilege RBAC Module
module "iam" {
  source                              = "../../modules/iam"
  resource_group_id                   = azurerm_resource_group.aegis_rg.id
  resource_group_name                 = azurerm_resource_group.aegis_rg.name
  location                            = azurerm_resource_group.aegis_rg.location
  environment                         = local.environment
  vnet_id                             = module.networking.vnet_id
  audit_container_resource_manager_id = module.object_storage.container_resource_manager_id
}

# 4. Gateway Compute Module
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
  ssh_allowed_cidr = var.ssh_allowed_cidr
}

# 5. Public Load Balancer Ingress Module
module "ingress" {
  source                        = "../../modules/ingress"
  resource_group_name           = azurerm_resource_group.aegis_rg.name
  location                      = azurerm_resource_group.aegis_rg.location
  environment                   = local.environment
  gateway_nic_id                = module.gateway.nic_id
  gateway_ip_configuration_name = module.gateway.nic_ip_configuration_name
  enable_ssh_nat = var.ssh_allowed_cidr != ""
}

# 6. Audit & Activity Log / Event Grid Module
module "audit" {
  source              = "../../modules/audit"
  resource_group_id   = azurerm_resource_group.aegis_rg.id
  resource_group_name = azurerm_resource_group.aegis_rg.name
  environment         = local.environment
}
