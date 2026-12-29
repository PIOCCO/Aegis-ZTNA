variable "subscription_id" {
  type        = string
  description = "Azure Subscription ID for the development deployment."
}

variable "resource_group_name" {
  type        = string
  default     = "aegisztna-dev-rg"
  description = "Name of the Azure Resource Group for development."
}

variable "location" {
  type        = string
  default     = "eastus"
  description = "Azure region identifier."
}

variable "storage_name_suffix" {
  type        = string
  default     = "dev01"
  description = "Unique lowercase alphanumeric suffix for the Azure Storage Account."
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key for emergency gateway VM maintenance."
}

variable "gateway_image_id" {
  type        = string
  default     = ""
  description = "Optional custom Azure Managed Image ID for the gateway node (defaults to Ubuntu 22.04 LTS)."
}

variable "allowed_ingress_cidr" {
  type        = string
  default     = "0.0.0.0/0"
  description = "CIDR block allowed through the gateway NSG for mTLS (8443/tcp) and VPN (8444/udp) via the Load Balancer."
}

variable "ssh_allowed_cidr" {
  type    = string
  default = ""
}