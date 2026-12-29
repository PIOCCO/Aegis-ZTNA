package policy

import (
	"errors"
	"time"
)

var (
	ErrInvalidPolicy   = errors.New("invalid policy structure")
	ErrPolicyNotFound  = errors.New("policy not found")
	ErrConditionFailed = errors.New("policy condition evaluation failed")
)

type Effect string

const (
	EffectAllow Effect = "ALLOW"
	EffectDeny  Effect = "DENY"
)

type Operator string

const (
	OpEquals             Operator = "EQUALS"
	OpNotEquals          Operator = "NOT_EQUALS"
	OpIn                 Operator = "IN"
	OpContains           Operator = "CONTAINS"
	OpGreaterThanOrEqual Operator = "GREATER_THAN_OR_EQUAL"
	OpLessThanOrEqual    Operator = "LESS_THAN_OR_EQUAL"
)

// Condition defines an attribute-based rule required for policy activation.
type Condition struct {
	Attribute string      `json:"attribute"` // e.g. "user.department", "device.trust_status", "device.disk_encrypted"
	Operator  Operator    `json:"operator"`  // EQUALS, IN, GREATER_THAN_OR_EQUAL, etc.
	Value     interface{} `json:"value"`
}

// Policy defines a structured, tenant-scoped Zero Trust access rule.
type Policy struct {
	ID               string        `json:"id"`
	TenantID         string        `json:"tenant_id"`
	Name             string        `json:"name"`
	Description      string        `json:"description,omitempty"`
	Subject          string        `json:"subject"`  // Pattern: "*", "user:alice", "group:IT", "role:Security Administrator"
	Resource         string        `json:"resource"` // Pattern: "*", "internal-dashboard", "vpn-control", "api/v1/*"
	Action           string        `json:"action"`   // Pattern: "*", "read", "write", "connect"
	Effect           Effect        `json:"effect"`   // ALLOW or DENY
	Conditions       []Condition   `json:"conditions,omitempty"`
	Priority         int           `json:"priority"`                    // Lower number = higher priority (e.g. 10 runs before 100)
	ValidityDuration time.Duration `json:"validity_duration,omitempty"` // Recommended lease duration (e.g. 15m)
	Version          int           `json:"version"`
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
}

// DeviceContext captures device attributes and posture signals.
type DeviceContext struct {
	DeviceID         string `json:"device_id"`
	TrustStatus      string `json:"trust_status"` // TRUSTED, UNTRUSTED, PENDING
	TrustScore       int    `json:"trust_score"`  // 0 - 100
	DiskEncrypted    bool   `json:"disk_encrypted"`
	FirewallEnabled  bool   `json:"firewall_enabled"`
	EDRActive        bool   `json:"edr_active"`
	CertificateValid bool   `json:"certificate_valid"`
}

// SubjectContext captures authenticated user and workload attributes.
type SubjectContext struct {
	UserID     string   `json:"user_id"`
	CommonName string   `json:"common_name"`
	Email      string   `json:"email"`
	Department string   `json:"department"`
	Groups     []string `json:"groups,omitempty"`
	Roles      []string `json:"roles,omitempty"`
}

// EvaluationContext contains all context attributes available to PDP during evaluation.
type EvaluationContext struct {
	TenantID    string            `json:"tenant_id"`
	Subject     SubjectContext    `json:"subject"`
	Device      DeviceContext     `json:"device"`
	Resource    string            `json:"resource"`
	Action      string            `json:"action"`
	ClientIP    string            `json:"client_ip"`
	Environment map[string]string `json:"environment,omitempty"`
	Time        time.Time         `json:"time"`
}

// EvaluationResult contains the outcome of a PDP decision.
type EvaluationResult struct {
	Allowed                bool          `json:"allowed"`
	Effect                 Effect        `json:"effect"`
	PolicyID               string        `json:"policy_id,omitempty"`
	Reason                 string        `json:"reason"`
	ValidityDuration       time.Duration `json:"validity_duration,omitempty"`
	EvaluatedPoliciesCount int           `json:"evaluated_policies_count"`
	EvaluatedAt            time.Time     `json:"evaluated_at"`
}
