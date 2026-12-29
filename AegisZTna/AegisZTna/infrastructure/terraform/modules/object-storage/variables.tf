variable "resource_group_name" {
  type        = string
  description = "Name of the Azure Resource Group where the audit storage account is created."
}

variable "location" {
  type        = string
  description = "Azure region for the audit storage account."
}

variable "environment" {
  type        = string
  description = "Deployment environment name."
}

variable "name_suffix" {
  type        = string
  default     = "01"
  description = "Alphanumeric suffix to ensure global uniqueness of the Azure Storage Account name."

  validation {
    condition     = can(regex("^[a-z0-9]+$", var.name_suffix))
    error_message = "name_suffix must contain only lowercase letters and digits."
  }
}

variable "retention_days" {
  type        = number
  default     = 365
  description = "Duration in days to lock audit snapshots under immutable WORM retention rules."
}

variable "lock_immutability_policy" {
  type        = bool
  default     = false
  description = "Whether to permanently lock the WORM immutability policy (recommended true in production)."
}

variable "replication_type" {
  type        = string
  default     = "LRS"
  description = "Azure Storage replication type (LRS, ZRS, GRS, GZRS)."
}

variable "allowed_subnet_ids" {
  type        = list(string)
  default     = []
  description = "List of VNet subnet resource IDs permitted through the Storage Account firewall."
}
