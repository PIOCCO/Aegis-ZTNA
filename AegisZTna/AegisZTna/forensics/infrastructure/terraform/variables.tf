variable "subscription_id" {
  type        = string
  description = "Azure Subscription ID where AegisZTNA is deployed."
}

variable "environment" {
  type        = string
  default     = "dev"
  description = "Deployment environment name (must match the existing AegisZTNA environment, e.g. dev)."
}

variable "resource_group_name" {
  type        = string
  default     = "aegisztna-dev-rg"
  description = "Name of the existing AegisZTNA Azure Resource Group."
}

variable "vnet_name" {
  type        = string
  default     = "aegisztna-dev-vnet"
  description = "Name of the existing AegisZTNA Virtual Network."
}

variable "data_subnet_name" {
  type        = string
  default     = "aegisztna-dev-data-subnet"
  description = "Name of the existing private data subnet (already whitelisted on the WORM Storage Account)."
}

variable "audit_storage_account_name" {
  type        = string
  default     = "aegisdevauditdev01"
  description = "Name of the existing AegisZTNA WORM Storage Account (from teammate's Terraform output audit_storage_account)."
}

variable "audit_container_name" {
  type        = string
  default     = "aegisztna-dev-audit-snapshots"
  description = "Name of the existing private WORM Blob container (from teammate's Terraform output audit_container_name)."
}

variable "auditor_identity_name" {
  type        = string
  default     = "aegisztna-dev-auditor-mi"
  description = "Name of the existing User-Assigned Managed Identity for forensic auditing."
}

variable "forensic_tenant_id" {
  type        = string
  default     = "tenant-corp"
  description = "Tenant ID stamped on all ingested forensic records."
}

variable "vm_size" {
  type        = string
  default     = "Standard_B2s_v2"
  description = "Azure VM size for the Forensic node (e.g. Standard_B1s or Standard_B2s_v2)."
}

variable "admin_username" {
  type        = string
  default     = "azureuser"
  description = "SSH admin username on the Forensic VM."
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key used to deploy code and administer the Forensic VM."
}

variable "enable_public_ip" {
  type        = bool
  default     = true
  description = "Attach a Static Public IP to the Forensic VM for investigator HTTPS dashboard access and SSH deployment."
}

variable "allowed_investigator_cidr" {
  type        = string
  default     = "0.0.0.0/0"
  description = "CIDR allowed to reach HTTPS (443) and SSH (22) on the Forensic VM when enable_public_ip=true. Restrict to your IP/32!"
}
