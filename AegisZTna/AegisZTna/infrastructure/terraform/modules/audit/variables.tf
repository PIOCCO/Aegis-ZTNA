variable "resource_group_id" {
  type        = string
  description = "Resource ID of the Azure Resource Group where audit alerts and events are captured."
}

variable "resource_group_name" {
  type        = string
  description = "Name of the Azure Resource Group."
}

variable "environment" {
  type        = string
  description = "Target deployment environment."
}
