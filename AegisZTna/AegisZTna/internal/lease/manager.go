package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/identity"
	"aegisztna/pkg/leasetoken"
)

var (
	ErrLeaseNotFound   = errors.New("authorization lease not found")
	ErrLeaseRevoked    = errors.New("authorization lease has been revoked")
	ErrInvalidDuration = errors.New("lease duration must be positive")
)

// ManagerConfig holds configuration for the Session and Lease Manager.
type ManagerConfig struct {
	SignerKey            ed25519.PrivateKey
	DefaultLeaseTTL      time.Duration
	MaxRevocationLatency time.Duration
	Store                database.Store
}

// RevocationEntry captures a revoked lease or subject identity with timestamp and reason.
type RevocationEntry struct {
	TargetID  string    `json:"target_id"` // LeaseID, UserID, or TenantID
	Type      string    `json:"type"`      // "LEASE", "USER", "TENANT"
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
}

// Manager issues, verifies, tracks, and revokes authorization leases.
type Manager struct {
	mu                   sync.RWMutex
	privKey              ed25519.PrivateKey
	pubKey               ed25519.PublicKey
	defaultTTL           time.Duration
	maxRevocationLatency time.Duration
	store                database.Store

	activeLeases    map[string]*leasetoken.AuthorizationLease // key: leaseID
	leasesBySubject map[string]map[string]bool                // key: tenant:user -> set of leaseIDs
	revocations     map[string]RevocationEntry                // key: targetID -> RevocationEntry
	revocationEpoch int64                                     // Incremented on every revocation
}

// NewManager creates a new Session & Lease Manager instance.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	priv := cfg.SignerKey
	if len(priv) != ed25519.PrivateKeySize {
		// Generate an ephemeral signing key if not explicitly provided
		_, newPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate lease signing key: %w", err)
		}
		priv = newPriv
	}
	pub := priv.Public().(ed25519.PublicKey)

	defaultTTL := cfg.DefaultLeaseTTL
	if defaultTTL <= 0 {
		defaultTTL = 15 * time.Minute // Short-lived zero trust lease
	}

	maxRevLatency := cfg.MaxRevocationLatency
	if maxRevLatency <= 0 {
		maxRevLatency = leasetoken.DefaultMaxRevocationLatency
	}

	return &Manager{
		privKey:              priv,
		pubKey:               pub,
		defaultTTL:           defaultTTL,
		maxRevocationLatency: maxRevLatency,
		store:                cfg.Store,
		activeLeases:         make(map[string]*leasetoken.AuthorizationLease),
		leasesBySubject:      make(map[string]map[string]bool),
		revocations:          make(map[string]RevocationEntry),
		revocationEpoch:      1,
	}, nil
}

// PublicKey returns the Ed25519 public key used by gateways to verify leases.
func (m *Manager) PublicKey() ed25519.PublicKey {
	return m.pubKey
}

// IssueLease creates, signs, and records an authorization lease following a PDP grant.
func (m *Manager) IssueLease(
	id *identity.ClientIdentity,
	virtualIP string,
	gatewayID string,
	allowedResources []leasetoken.ResourceRule,
	policyID string,
	ttl time.Duration,
) (*leasetoken.AuthorizationLease, error) {
	if id == nil {
		return nil, errors.New("client identity is required to issue lease")
	}
	if virtualIP == "" {
		return nil, errors.New("virtual IP is required for lease")
	}
	if len(allowedResources) == 0 {
		return nil, errors.New("at least one allowed resource rule is required")
	}
	if ttl <= 0 {
		ttl = m.defaultTTL
	}
	if gatewayID == "" {
		gatewayID = "*"
	}

	now := time.Now().UTC()
	leaseID := leasetoken.GenerateLeaseID()

	lease := &leasetoken.AuthorizationLease{
		Version:               1,
		LeaseID:               leaseID,
		TenantID:              id.TenantID,
		UserID:                id.UserID,
		DeviceID:              id.DeviceID,
		VirtualIP:             virtualIP,
		GatewayID:             gatewayID,
		AllowedResources:      allowedResources,
		PolicyID:              policyID,
		IssuedAt:              now,
		ExpiresAt:             now.Add(ttl),
		MaxRevocationLatency:  m.maxRevocationLatency,
		ClientCertFingerprint: id.FingerprintSHA256,
	}

	if err := lease.Sign(m.privKey); err != nil {
		return nil, fmt.Errorf("sign authorization lease: %w", err)
	}

	m.mu.Lock()
	m.activeLeases[leaseID] = lease
	subjKey := id.TenantID + ":" + id.UserID
	if m.leasesBySubject[subjKey] == nil {
		m.leasesBySubject[subjKey] = make(map[string]bool)
	}
	m.leasesBySubject[subjKey][leaseID] = true
	m.mu.Unlock()

	// Persist lease to audit/session store if configured
	if m.store != nil && id.TenantID != "" {
		_ = m.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:                id.TenantID,
			ActorID:                 id.CanonicalID(),
			EventType:               "LEASE_ISSUED",
			Resource:                "lease:" + leaseID,
			Action:                  "issue",
			Status:                  "ALLOWED",
			Reason:                  fmt.Sprintf("policy=%s, ttl=%v", policyID, ttl),
			ClientCertificateSerial: id.SerialNumber,
			Timestamp:               now,
			Metadata: map[string]interface{}{
				"lease_id":   leaseID,
				"virtual_ip": virtualIP,
				"gateway_id": gatewayID,
				"policy_id":  policyID,
				"expires_at": lease.ExpiresAt.Format(time.RFC3339),
			},
		})
	}

	return lease, nil
}

// GetLease retrieves an active lease by its ID.
func (m *Manager) GetLease(leaseID string) (*leasetoken.AuthorizationLease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	l, exists := m.activeLeases[leaseID]
	if !exists {
		return nil, ErrLeaseNotFound
	}
	if _, revoked := m.revocations[leaseID]; revoked {
		return nil, ErrLeaseRevoked
	}
	if time.Now().After(l.ExpiresAt) {
		return nil, leasetoken.ErrLeaseExpired
	}
	return l, nil
}

// RevokeLease immediately revokes a specific lease.
func (m *Manager) RevokeLease(leaseID, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	l, exists := m.activeLeases[leaseID]
	if !exists {
		return ErrLeaseNotFound
	}

	m.revocations[leaseID] = RevocationEntry{
		TargetID:  leaseID,
		Type:      "LEASE",
		Reason:    reason,
		RevokedAt: time.Now().UTC(),
	}
	delete(m.activeLeases, leaseID)
	m.revocationEpoch++

	if m.store != nil && l.TenantID != "" {
		_ = m.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:  l.TenantID,
			ActorID:   l.UserID,
			EventType: "LEASE_REVOKED",
			Resource:  "lease:" + leaseID,
			Action:    "revoke",
			Status:    "SUCCESS",
			Reason:    reason,
			Timestamp: time.Now().UTC(),
		})
	}

	return nil
}

// RevokeSubjectLeases immediately revokes all active leases for a given tenant user.
func (m *Manager) RevokeSubjectLeases(tenantID, userID, reason string) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	subjKey := tenantID + ":" + userID
	leaseIDs := m.leasesBySubject[subjKey]
	count := 0
	now := time.Now().UTC()

	for lID := range leaseIDs {
		delete(m.activeLeases, lID)
		m.revocations[lID] = RevocationEntry{
			TargetID:  lID,
			Type:      "LEASE",
			Reason:    reason,
			RevokedAt: now,
		}
		count++
	}
	delete(m.leasesBySubject, subjKey)

	// Add subject-level revocation entry as well
	m.revocations[subjKey] = RevocationEntry{
		TargetID:  subjKey,
		Type:      "USER",
		Reason:    reason,
		RevokedAt: now,
	}
	m.revocationEpoch++

	return count
}

// GetRevocationDelta returns all revocations since a given epoch, enabling gateways
// to efficiently sync revocation state within their MaxRevocationLatency window.
func (m *Manager) GetRevocationDelta(sinceEpoch int64) (currentEpoch int64, entries []RevocationEntry) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	currentEpoch = m.revocationEpoch
	if sinceEpoch >= currentEpoch {
		return currentEpoch, nil
	}

	entries = make([]RevocationEntry, 0, len(m.revocations))
	for _, entry := range m.revocations {
		entries = append(entries, entry)
	}
	return currentEpoch, entries
}

// ReapExpired sweeps and removes expired leases from tracking.
func (m *Manager) ReapExpired() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	reaped := 0

	for id, lease := range m.activeLeases {
		if now.After(lease.ExpiresAt) {
			delete(m.activeLeases, id)
			subjKey := lease.TenantID + ":" + lease.UserID
			if m.leasesBySubject[subjKey] != nil {
				delete(m.leasesBySubject[subjKey], id)
			}
			reaped++
		}
	}

	return reaped
}

// ActiveCount returns current active tracked lease count.
func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.activeLeases)
}
