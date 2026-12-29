package orchestration

import (
	"errors"
	"time"

	"aegisztna/internal/policy"
)

var (
	ErrNodeNotFound       = errors.New("gateway node not found")
	ErrNodeAlreadyExists  = errors.New("gateway node already registered")
	ErrNodeUnauthorized   = errors.New("gateway node certificate or identity unauthorized")
	ErrNoAvailableGateway = errors.New("no healthy gateway node available for tenant/region")
	ErrStalePolicyVersion = errors.New("gateway node is running a stale policy version")
	ErrBundleTampered     = errors.New("policy bundle integrity verification failed")
	ErrCapacityExceeded   = errors.New("gateway node capacity exceeded")
)

// NodeStatus represents the operational lifecycle state of a gateway node in the cluster.
type NodeStatus string

const (
	NodeStatusOnline    NodeStatus = "ONLINE"
	NodeStatusDraining  NodeStatus = "DRAINING"
	NodeStatusUnhealthy NodeStatus = "UNHEALTHY"
	NodeStatusOffline   NodeStatus = "OFFLINE"
)

// GatewayNode represents a registered distributed gateway instance.
type GatewayNode struct {
	ID                     string            `json:"id"`
	Name                   string            `json:"name"`
	Region                 string            `json:"region"`
	ControlEndpoint        string            `json:"control_endpoint"` // e.g. "https://10.0.1.10:8443"
	TunnelEndpoint         string            `json:"tunnel_endpoint"`  // UDP e.g. "198.51.100.10:8444"
	Status                 NodeStatus        `json:"status"`
	Capacity               int               `json:"capacity"` // Max concurrent sessions
	ActiveSessions         int               `json:"active_sessions"`
	AssignedTenants        []string          `json:"assigned_tenants,omitempty"` // Empty = all tenants
	CertificateFingerprint string            `json:"certificate_fingerprint"`    // SHA-256 leaf fingerprint
	PolicyBundleVersion    int               `json:"policy_bundle_version"`
	LastHeartbeat          time.Time         `json:"last_heartbeat"`
	RegisteredAt           time.Time         `json:"registered_at"`
	ServerVersion          string            `json:"server_version"`
	Metadata               map[string]string `json:"metadata,omitempty"`
}

// CanAcceptTraffic checks whether the node can take on additional sessions.
func (n *GatewayNode) CanAcceptTraffic(tenantID string) bool {
	if n.Status != NodeStatusOnline {
		return false
	}
	if n.Capacity > 0 && n.ActiveSessions >= n.Capacity {
		return false
	}
	if len(n.AssignedTenants) > 0 {
		tenantMatched := false
		for _, t := range n.AssignedTenants {
			if t == "*" || t == tenantID {
				tenantMatched = true
				break
			}
		}
		if !tenantMatched {
			return false
		}
	}
	return true
}

// HeartbeatReport represents liveness and telemetry sent periodically by gateway nodes.
type HeartbeatReport struct {
	NodeID              string             `json:"node_id"`
	ActiveSessions      int                `json:"active_sessions"`
	PolicyBundleVersion int                `json:"policy_bundle_version"`
	Metrics             map[string]float64 `json:"metrics,omitempty"`
	Timestamp           time.Time          `json:"timestamp"`
}

// HeartbeatResponse contains control-plane feedback returned to the gateway upon heartbeat.
type HeartbeatResponse struct {
	Status          NodeStatus `json:"status"`
	LatestBundleVer int        `json:"latest_bundle_version"`
	RequiresSync    bool       `json:"requires_policy_sync"`
	RevocationEpoch int64      `json:"revocation_epoch"`
	AcknowledgedAt  time.Time  `json:"acknowledged_at"`
}

// PolicyBundle represents an integrity-protected, versioned bundle of tenant policies.
type PolicyBundle struct {
	Version      int              `json:"version"`
	TenantID     string           `json:"tenant_id"`
	Policies     []*policy.Policy `json:"policies"`
	GeneratedAt  time.Time        `json:"generated_at"`
	SHA256Digest string           `json:"sha256_digest"`
	Signature    []byte           `json:"signature,omitempty"`
}
