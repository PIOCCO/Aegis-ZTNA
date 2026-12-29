package device

import (
	"errors"
	"time"
)

var (
	ErrDeviceNotFound    = errors.New("device not registered in tenant")
	ErrDeviceCompromised = errors.New("device is flagged as compromised")
	ErrUntrustedPosture  = errors.New("device posture does not satisfy minimum trust threshold")
)

// PostureTelemetry contains endpoint telemetry collected by an endpoint agent.
type PostureTelemetry struct {
	SerialNumber    string    `json:"serial_number"`
	OSType          string    `json:"os_type"`
	OSVersion       string    `json:"os_version"`
	MinOSVersion    string    `json:"min_os_version,omitempty"`
	DiskEncrypted   bool      `json:"disk_encrypted"`
	FirewallEnabled bool      `json:"firewall_enabled"`
	EDRActive       bool      `json:"edr_active"`
	Jailbroken      bool      `json:"jailbroken"` // root / jailbreak detection
	CapturedAt      time.Time `json:"captured_at"`
}

// PostureReport represents the evaluated posture state of a device.
type PostureReport struct {
	DeviceID         string    `json:"device_id"`
	TenantID         string    `json:"tenant_id"`
	TrustStatus      string    `json:"trust_status"` // TRUSTED, UNTRUSTED, COMPROMISED, PENDING
	TrustScore       int       `json:"trust_score"`  // 0 - 100
	ComplianceIssues []string  `json:"compliance_issues,omitempty"`
	EvaluatedAt      time.Time `json:"evaluated_at"`
}

// MinimumThresholds configures tenant-level posture requirements.
type MinimumThresholds struct {
	RequireDiskEncryption bool `json:"require_disk_encryption"`
	RequireFirewall       bool `json:"require_firewall"`
	RequireEDR            bool `json:"require_edr"`
	MinTrustScore         int  `json:"min_trust_score"`
}

// DefaultThresholds returns strict corporate security defaults.
func DefaultThresholds() MinimumThresholds {
	return MinimumThresholds{
		RequireDiskEncryption: true,
		RequireFirewall:       true,
		RequireEDR:            true,
		MinTrustScore:         75,
	}
}
