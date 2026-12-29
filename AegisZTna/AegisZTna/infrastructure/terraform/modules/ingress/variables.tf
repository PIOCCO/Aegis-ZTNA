variable "resource_group_name" {
  type        = string
  description = "Name of the Azure Resource Group for ingress resources."
}

variable "location" {
  type        = string
  description = "Azure region for the public Load Balancer."
}

variable "environment" {
  type        = string
  description = "Deployment environment name."
}

variable "gateway_nic_id" {
  type        = string
  description = "Resource ID of the private gateway NIC attached to the backend pool."
}

variable "gateway_ip_configuration_name" {
  type        = string
  default     = "primary"
  description = "IP configuration name on the gateway NIC."
}

variable "enable_ssh_nat" {
  type    = bool
  default = false
}