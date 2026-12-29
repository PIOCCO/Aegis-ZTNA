package orchestration

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"aegisztna/internal/database"
)

// Registry manages gateway node membership, registration, and live telemetry.
type Registry struct {
	mu                  sync.RWMutex
	nodes               map[string]*GatewayNode
	desiredBundleVers   map[string]int // key: tenantID -> latest desired bundle version
	revocationEpochFunc func() int64
	store               database.Store
}

// RegistryConfig configures the gateway registry.
type RegistryConfig struct {
	Store               database.Store
	RevocationEpochFunc func() int64
}

// NewRegistry creates an initialized Gateway Registry.
func NewRegistry(cfg RegistryConfig) *Registry {
	return &Registry{
		nodes:               make(map[string]*GatewayNode),
		desiredBundleVers:   make(map[string]int),
		revocationEpochFunc: cfg.RevocationEpochFunc,
		store:               cfg.Store,
	}
}

// RegisterNode authenticates and registers a new gateway node instance.
// In accordance with Zero Trust requirements:
// - Gateway nodes must authenticate themselves via mTLS.
// - Certificate fingerprint is bound to the registration record.
func (r *Registry) RegisterNode(node *GatewayNode, presentedCertFingerprint string) error {
	if node == nil || node.ID == "" || node.ControlEndpoint == "" || node.TunnelEndpoint == "" {
		return errors.New("invalid gateway node registration parameters")
	}

	// Verify cryptographic mTLS certificate binding
	if presentedCertFingerprint != "" && node.CertificateFingerprint != "" {
		if !strings.EqualFold(node.CertificateFingerprint, presentedCertFingerprint) {
			return fmt.Errorf("%w: node claims fingerprint %s but presented %s",
				ErrNodeUnauthorized, node.CertificateFingerprint, presentedCertFingerprint)
		}
	} else if presentedCertFingerprint != "" && node.CertificateFingerprint == "" {
		node.CertificateFingerprint = presentedCertFingerprint
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	existing, exists := r.nodes[node.ID]
	if exists {
		// If existing node has different certificate fingerprint, reject takeover attempt
		if existing.CertificateFingerprint != "" &&
			!strings.EqualFold(existing.CertificateFingerprint, node.CertificateFingerprint) {
			return fmt.Errorf("%w: cannot overwrite registered node with different certificate", ErrNodeUnauthorized)
		}
	}

	now := time.Now().UTC()
	node.Status = NodeStatusOnline
	if node.LastHeartbeat.IsZero() {
		node.LastHeartbeat = now
	}
	if node.RegisteredAt.IsZero() {
		node.RegisteredAt = now
	}

	// Clone to prevent external mutation
	nodeCopy := *node
	r.nodes[node.ID] = &nodeCopy

	if r.store != nil {
		_ = r.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:  "SYSTEM",
			ActorID:   node.ID,
			EventType: "GATEWAY_REGISTER",
			Resource:  "gateway:" + node.ID,
			Action:    "register",
			Status:    "ONLINE",
			Reason:    fmt.Sprintf("region=%s, tunnel=%s", node.Region, node.TunnelEndpoint),
			Timestamp: now,
		})
	}

	return nil
}

// GetNode retrieves a gateway node by its ID.
func (r *Registry) GetNode(nodeID string) (*GatewayNode, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	node, exists := r.nodes[nodeID]
	if !exists {
		return nil, ErrNodeNotFound
	}
	nodeCopy := *node
	return &nodeCopy, nil
}

// ListNodes returns all registered gateway nodes matching the optional filter.
func (r *Registry) ListNodes(filter func(n *GatewayNode) bool) []*GatewayNode {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var result []*GatewayNode
	for _, n := range r.nodes {
		if filter == nil || filter(n) {
			nodeCopy := *n
			result = append(result, &nodeCopy)
		}
	}
	return result
}

// SetDesiredPolicyVersion updates the desired policy bundle version for a tenant.
func (r *Registry) SetDesiredPolicyVersion(tenantID string, version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.desiredBundleVers[tenantID] = version
}

// ProcessHeartbeat records gateway liveness, updates metrics, and verifies policy freshness.
func (r *Registry) ProcessHeartbeat(hb HeartbeatReport) (*HeartbeatResponse, error) {
	if hb.NodeID == "" {
		return nil, errors.New("node_id required in heartbeat")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	node, exists := r.nodes[hb.NodeID]
	if !exists {
		return nil, ErrNodeNotFound
	}

	now := time.Now().UTC()
	node.LastHeartbeat = now
	node.ActiveSessions = hb.ActiveSessions
	node.PolicyBundleVersion = hb.PolicyBundleVersion

	// If node was marked UNHEALTHY, a valid heartbeat restores it to ONLINE
	if node.Status == NodeStatusUnhealthy || node.Status == NodeStatusOffline {
		node.Status = NodeStatusOnline
	}

	// Check if gateway policy bundle is stale
	requiresSync := false
	latestVer := 1
	for _, t := range node.AssignedTenants {
		if desired, ok := r.desiredBundleVers[t]; ok && desired > latestVer {
			latestVer = desired
		}
	}
	if hb.PolicyBundleVersion < latestVer {
		requiresSync = true
	}

	var epoch int64 = 1
	if r.revocationEpochFunc != nil {
		epoch = r.revocationEpochFunc()
	}

	return &HeartbeatResponse{
		Status:          node.Status,
		LatestBundleVer: latestVer,
		RequiresSync:    requiresSync,
		RevocationEpoch: epoch,
		AcknowledgedAt:  now,
	}, nil
}

// SetNodeStatus updates a node's lifecycle state (e.g. DRAINING, UNHEALTHY, OFFLINE).
func (r *Registry) SetNodeStatus(nodeID string, status NodeStatus) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	node, exists := r.nodes[nodeID]
	if !exists {
		return ErrNodeNotFound
	}

	node.Status = status
	return nil
}

// DeregisterNode removes a gateway node from the registry.
func (r *Registry) DeregisterNode(nodeID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.nodes[nodeID]; !exists {
		return ErrNodeNotFound
	}
	delete(r.nodes, nodeID)
	return nil
}
