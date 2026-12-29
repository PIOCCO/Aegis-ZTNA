locals {
  # Azure Storage Account names must be 3-24 lowercase alphanumeric characters.
  env_short            = substr(lower(replace(var.environment, "/[^a-z0-9]/", "")), 0, 4)
  storage_account_name = substr(lower("aegis${local.env_short}audit${var.name_suffix}"), 0, 24)
}

# Immutable Audit & Forensic Snapshot Storage Account
resource "azurerm_storage_account" "audit_storage" {
  name                            = local.storage_account_name
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = var.replication_type
  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false # STRICT ZERO TRUST: Force Entra ID / Managed Identity RBAC

  blob_properties {
    versioning_enabled = true
  }

  network_rules {
    default_action             = "Deny"
    bypass                     = ["AzureServices"]
    virtual_network_subnet_ids = var.allowed_subnet_ids
  }

  tags = {
    SecurityLevel = "Confidential"
    Component     = "ForensicAuditing"
    Environment   = var.environment
  }
}

# Private Blob Container for Audit Snapshots
resource "azurerm_storage_container" "audit_container" {
  name                  = "aegisztna-${var.environment}-audit-snapshots"
  storage_account_id    = azurerm_storage_account.audit_storage.id
  container_access_type = "private"
}

# WORM Immutability Policy for Forensic Compliance
resource "azurerm_storage_container_immutability_policy" "audit_immutability" {
  storage_container_resource_manager_id = azurerm_storage_container.audit_container.id
  immutability_period_in_days           = var.retention_days
  locked                                = var.lock_immutability_policy
}
