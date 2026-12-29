variable "resource_group_id" {
  type        = string
  description = "Resource ID of the Azure Resource Group where RBAC policies are scoped."
}

variable "resource_group_name" {
  type        = string
  description = "Name of the Azure Resource Group for Managed Identities."
}

variable "location" {
  type        = string
  description = "Azure region for Managed Identities."
}

variable "environment" {
  type        = string
  description = "Target deployment environment."
}

variable "vnet_id" {
  type        = string
  description = "Resource ID of the AegisZTNA VNet for gateway read-only inspection."
}

variable "audit_container_resource_manager_id" {
  type        = string
  description = "ARM Resource ID of the audit snapshot Azure Blob container."
}
