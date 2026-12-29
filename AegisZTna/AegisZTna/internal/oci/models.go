package oci

import "time"

// ResourceType identifies the cloud infrastructure entity.
type ResourceType string

const (
	ResourceTypeVCN          ResourceType = "VCN"
	ResourceTypeSubnet       ResourceType = "Subnet"
	ResourceTypeSecurityList ResourceType = "SecurityList"
	ResourceTypeNSG          ResourceType = "NetworkSecurityGroup"
	ResourceTypeFirewall     ResourceType = "NetworkFirewall"
	ResourceTypeCompute      ResourceType = "ComputeInstance"
)

// SecurityRule represents an ingress or egress firewall/security list rule.
type SecurityRule struct {
	Direction   string `json:"direction"` // INGRESS or EGRESS
	Protocol    string `json:"protocol"`  // 6 (TCP), 17 (UDP), 1 (ICMP), "all"
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	PortRange   string `json:"port_range,omitempty"`
	Description string `json:"description,omitempty"`
	IsStateless bool   `json:"is_stateless"`
}

// ResourceState captures the complete configuration of an OCI infrastructure resource.
type ResourceState struct {
	ResourceOCID    string                 `json:"resource_ocid"`
	ResourceType    ResourceType           `json:"resource_type"`
	CompartmentOCID string                 `json:"compartment_ocid"`
	DisplayName     string                 `json:"display_name"`
	LifecycleState  string                 `json:"lifecycle_state"`
	CIDRBlocks      []string               `json:"cidr_blocks,omitempty"`
	SecurityRules   []SecurityRule         `json:"security_rules,omitempty"`
	Attributes      map[string]interface{} `json:"attributes,omitempty"`
	CapturedAt      time.Time              `json:"captured_at"`
}
