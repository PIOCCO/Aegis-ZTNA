variable "resource_group_name" {
  type        = string
  description = "Name of the Azure Resource Group where networking resources will be created."
}

variable "location" {
  type        = string
  description = "Azure region where networking resources will be deployed."
}

variable "environment" {
  type        = string
  description = "Environment name (dev, staging, production)."
}

variable "vnet_cidr" {
  type        = string
  default     = "10.0.0.0/16"
  description = "Primary CIDR block for the Virtual Network (VNet)."
}

variable "public_subnet_cidr" {
  type        = string
  default     = "10.0.1.0/24"
  description = "CIDR block for the public ingress subnet."
}

variable "private_gateway_subnet_cidr" {
  type        = string
  default     = "10.0.2.0/24"
  description = "CIDR block for the private AegisZTNA gateway subnet."
}

variable "private_data_subnet_cidr" {
  type        = string
  default     = "10.0.3.0/24"
  description = "CIDR block for the private database and backend subnet."
}
