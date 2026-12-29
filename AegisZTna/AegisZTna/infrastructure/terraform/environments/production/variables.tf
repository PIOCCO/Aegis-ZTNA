variable "subscription_id" {
  type        = string
  description = "Azure Subscription ID for the production deployment."
}

variable "resource_group_name" {
  type        = string
  default     = "aegisztna-production-rg"
  description = "Name of the Azure Resource Group for production."
}

variable "location" {
  type        = string
  default     = "eastus"
  description = "Azure region identifier."
}

variable "storage_name_suffix" {
  type        = string
  default     = "prod01"
  description = "Unique lowercase alphanumeric suffix for the production Azure Storage Account."
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key for emergency gateway VM maintenance."
}

variable "gateway_image_id" {
  type        = string
  default     = ""
  description = "Optional custom Azure Compute Gallery / Managed Image ID for the gateway node."
}

variable "allowed_ingress_cidr" {
  type        = string
  default     = "0.0.0.0/0"
  description = "CIDR block allowed through the gateway NSG for mTLS (8443/tcp) and VPN (8444/udp) via the Load Balancer."
}
