package cache

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"aegisztna/internal/lease"
	"aegisztna/pkg/leasetoken"
)

var (
	ErrNoActiveLease = errors.New("no active authorization lease found for virtual IP")
	ErrLeaseRevoked  = errors.New("authorization lease has been revoked")
	ErrLeaseExpired  = errors.New("authorization lease has expired (fail-closed)")
	ErrUnauthorized  = errors.New("access denied by authorization lease scope")
)

// LeaseCache provides high-performance, wire-speed local lease verification and caching
// on the gateway node without requiring synchronous calls to the central PDP.
type LeaseCache struct {
	mu            sync.RWMutex
	controlPub    ed25519.PublicKey
	leasesByID    map[string]*leasetoken.AuthorizationLease
	leasesByIP    map[string]*leasetoken.AuthorizationLease // key: virtual IP
	revocations   map[string]time.Time                      // key: targetID (leaseID, tenant:user) -> revokedAt
	lastSyncEpoch int64
}

// NewLeaseCache creates an initialized local lease cache backed by control-plane public key.
func NewLeaseCache(controlPlanePubKey ed25519.PublicKey) *LeaseCache {
	return &LeaseCache{
		controlPub:  controlPlanePubKey,
		leasesByID:  make(map[string]*leasetoken.AuthorizationLease),
		leasesByIP:  make(map[string]*leasetoken.AuthorizationLease),
		revocations: make(map[string]time.Time),
	}
}

// RegisterLease verifies the cryptographic signature of an authorization lease
// and inserts it into local gateway memory.
func (c *LeaseCache) RegisterLease(tokenStr, clientCertFingerprint string) (*leasetoken.AuthorizationLease, error) {
	if tokenStr == "" {
		return nil, errors.New("empty lease token")
	}

	lease, err := leasetoken.Decode(tokenStr)
	if err != nil {
		return nil, fmt.Errorf("decode lease: %w", err)
	}

	now := time.Now().UTC()
	// 1. Verify cryptographic Ed25519 signature and certificate fingerprint
	if err := lease.Verify(c.controlPub, clientCertFingerprint, now); err != nil {
		return nil, fmt.Errorf("cryptographic verification failed: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// 2. Check local revocation list
	if _, revoked := c.revocations[lease.LeaseID]; revoked {
		return nil, ErrLeaseRevoked
	}
	subjKey := lease.TenantID + ":" + lease.UserID
	if _, revoked := c.revocations[subjKey]; revoked {
		return nil, ErrLeaseRevoked
	}

	// 3. Store locally in gateway cache
	c.leasesByID[lease.LeaseID] = lease
	c.leasesByIP[lease.VirtualIP] = lease

	return lease, nil
}

// CheckAccess performs an instant, zero-network-latency local policy evaluation
// for a packet or session arriving with the given virtual IP.
func (c *LeaseCache) CheckAccess(virtualIP, resource, action string) (bool, *leasetoken.AuthorizationLease, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	lease, exists := c.leasesByIP[virtualIP]
	if !exists {
		return false, nil, ErrNoActiveLease
	}

	now := time.Now().UTC()

	// Fail-closed enforcement: reject expired leases immediately
	if now.After(lease.ExpiresAt) {
		return false, nil, ErrLeaseExpired
	}

	// Check local revocations
	if _, revoked := c.revocations[lease.LeaseID]; revoked {
		return false, nil, ErrLeaseRevoked
	}
	subjKey := lease.TenantID + ":" + lease.UserID
	if _, revoked := c.revocations[subjKey]; revoked {
		return false, nil, ErrLeaseRevoked
	}

	// Check resource scope
	if !lease.Allows(resource, action) {
		return false, lease, ErrUnauthorized
	}

	return true, lease, nil
}

// ApplyRevocationDelta updates local revocation cache from the control plane
// and instantly evicts all matching active leases.
func (c *LeaseCache) ApplyRevocationDelta(newEpoch int64, entries []lease.RevocationEntry) int {
	return len(c.ApplyRevocationDeltaWithLeases(newEpoch, entries))
}

// ApplyRevocationDeltaWithLeases updates local revocation cache from the control plane
// and returns every lease evicted from the local cache.
func (c *LeaseCache) ApplyRevocationDeltaWithLeases(newEpoch int64, entries []lease.RevocationEntry) []*leasetoken.AuthorizationLease {
	c.mu.Lock()
	defer c.mu.Unlock()

	if newEpoch > c.lastSyncEpoch {
		c.lastSyncEpoch = newEpoch
	}

	var evicted []*leasetoken.AuthorizationLease
	for _, entry := range entries {
		c.revocations[entry.TargetID] = entry.RevokedAt

		// Direct lease revocation
		if l, exists := c.leasesByID[entry.TargetID]; exists {
			delete(c.leasesByID, entry.TargetID)
			delete(c.leasesByIP, l.VirtualIP)
			evicted = append(evicted, l)
		}

		// Subject-level revocation (tenant:user)
		if strings.HasPrefix(entry.Type, "USER") {
			for id, l := range c.leasesByID {
				subjKey := l.TenantID + ":" + l.UserID
				if subjKey == entry.TargetID {
					delete(c.leasesByID, id)
					delete(c.leasesByIP, l.VirtualIP)
					evicted = append(evicted, l)
				}
			}
		}
	}

	return evicted
}

// LastSyncEpoch returns the latest synchronized revocation epoch.
func (c *LeaseCache) LastSyncEpoch() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastSyncEpoch
}

// EvictLease removes a lease explicitly upon session disconnect.
func (c *LeaseCache) EvictLease(leaseID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if l, exists := c.leasesByID[leaseID]; exists {
		delete(c.leasesByID, leaseID)
		delete(c.leasesByIP, l.VirtualIP)
	}
}

// ReapExpired sweeps expired leases from local memory.
func (c *LeaseCache) ReapExpired() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now().UTC()
	reaped := 0

	for id, l := range c.leasesByID {
		if now.After(l.ExpiresAt) {
			delete(c.leasesByID, id)
			delete(c.leasesByIP, l.VirtualIP)
			reaped++
		}
	}

	return reaped
}

// ActiveCount returns number of active cached leases.
func (c *LeaseCache) ActiveCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.leasesByID)
}
