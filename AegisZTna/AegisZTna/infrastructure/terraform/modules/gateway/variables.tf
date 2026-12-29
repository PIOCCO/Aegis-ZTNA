variable "resource_group_name" {
  type        = string
  description = "Name of the Azure Resource Group where gateway resources are deployed."
}

variable "location" {
  type        = string
  description = "Azure region for the gateway VM and NIC."
}

variable "environment" {
  type        = string
  description = "Deployment environment name."
}

variable "subnet_id" {
  type        = string
  description = "Resource ID of the private subnet for the gateway NIC."
}

variable "gateway_identity_id" {
  type        = string
  description = "Resource ID of the User-Assigned Managed Identity for the gateway VM."
}

variable "allowed_ingress_cidr" {
  type        = string
  default     = "10.0.0.0/16"
  description = "CIDR block permitted to reach gateway control (8443/tcp) and tunnel (8444/udp) ports."
}

variable "enable_ip_forwarding" {
  type        = bool
  default     = true
  description = "Enable Azure NIC IP forwarding so the Linux TUN gateway can route Layer-3 packets to protected subnets."
}

variable "vm_size" {
  type        = string
  default     = "Standard_B2s_v2"
  description = "Azure VM SKU size for the gateway node."
}

variable "admin_username" {
  type        = string
  default     = "aegisadmin"
  description = "Admin SSH username on the Linux gateway VM."
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key for emergency maintenance access (password auth is disabled)."
}

variable "source_image_id" {
  type        = string
  default     = ""
  description = "Optional custom Azure Compute Gallery / Managed Image ID. When empty, source_image_reference is used."
}

variable "image_publisher" {
  type        = string
  default     = "Canonical"
  description = "Azure Marketplace image publisher."
}

variable "image_offer" {
  type        = string
  default     = "0001-com-ubuntu-server-jammy"
  description = "Azure Marketplace image offer."
}

variable "image_sku" {
  type        = string
  default     = "22_04-lts-gen2"
  description = "Azure Marketplace image SKU."
}

variable "image_version" {
  type        = string
  default     = "latest"
  description = "Azure Marketplace image version."
}

variable "ssh_allowed_cidr" {
  type        = string
  default     = ""
  description = "Admin source CIDR allowed to SSH (22/tcp). Empty disables SSH."
}
