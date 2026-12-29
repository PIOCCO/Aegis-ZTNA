package agent

import (
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"aegisztna/internal/gateway/cache"
	"aegisztna/internal/lease"
	"aegisztna/internal/session"
)

// ControlPlaneSync defines the interface for synchronizing state from the control plane.
type ControlPlaneSync interface {
	GetRevocationDelta(sinceEpoch int64) (currentEpoch int64, entries []lease.RevocationEntry)
}

// NodeAgent runs on the gateway node to synchronize revocations, manage local policy caches,
// and enforce fail-closed termination of revoked sessions within the explicit revocation latency window.
type NodeAgent struct {
	mu           sync.Mutex
	nodeID       string
	cache        *cache.LeaseCache
	sessionMgr   *session.SessionManager
	controlSync  ControlPlaneSync
	syncInterval time.Duration
	stopCh       chan struct{}
	wg           sync.WaitGroup
	running      bool
}

// Config holds configuration parameters for the NodeAgent.
type Config struct {
	NodeID       string
	Cache        *cache.LeaseCache
	SessionMgr   *session.SessionManager
	ControlSync  ControlPlaneSync
	SyncInterval time.Duration // Interval to poll for revocation deltas (e.g. 10s <= 30s max latency)
}

// NewNodeAgent creates an initialized gateway NodeAgent.
func NewNodeAgent(cfg Config) *NodeAgent {
	interval := cfg.SyncInterval
	if interval <= 0 {
		interval = 10 * time.Second // Poll well within 30-second revocation latency
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = "gw-node-default"
	}

	return &NodeAgent{
		nodeID:       nodeID,
		cache:        cfg.Cache,
		sessionMgr:   cfg.SessionMgr,
		controlSync:  cfg.ControlSync,
		syncInterval: interval,
		stopCh:       make(chan struct{}),
	}
}

// Start begins background synchronization workers.
func (a *NodeAgent) Start(ctx context.Context) {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return
	}
	a.running = true
	a.mu.Unlock()

	a.wg.Add(1)
	go a.syncLoop(ctx)
}

// Stop gracefully terminates the NodeAgent.
func (a *NodeAgent) Stop() {
	a.mu.Lock()
	if !a.running {
		a.mu.Unlock()
		return
	}
	a.running = false
	close(a.stopCh)
	a.mu.Unlock()

	a.wg.Wait()
}

// SyncOnce immediately pulls revocation updates and flushes affected sessions.
func (a *NodeAgent) SyncOnce() int {
	if a.controlSync == nil || a.cache == nil {
		return 0
	}

	lastEpoch := a.cache.LastSyncEpoch()
	newEpoch, entries := a.controlSync.GetRevocationDelta(lastEpoch)
	if len(entries) == 0 {
		return 0
	}

	// 1. Evict from local gateway lease cache
	evictedLeases := a.cache.ApplyRevocationDeltaWithLeases(newEpoch, entries)
	evicted := len(evictedLeases)

	// 2. Terminate matching active sessions in SessionManager
	if a.sessionMgr != nil {
		for _, evictedLease := range evictedLeases {
			if ip := net.ParseIP(evictedLease.VirtualIP); ip != nil {
				if sess, err := a.sessionMgr.GetSessionByIP(ip); err == nil {
					_ = a.sessionMgr.TerminateSession(sess.ID)
				}
			}
		}
		for _, entry := range entries {
			if entry.Type == "LEASE" {
				// Fallback when entry.TargetID matches SessionID directly
				_ = a.sessionMgr.TerminateSession(entry.TargetID)
			} else if entry.Type == "USER" {
				// Normalize "tenant:user" revocation key to CanonicalID "tenant/user"
				canonicalID := strings.Replace(entry.TargetID, ":", "/", 1)
				_ = a.sessionMgr.RevokeIdentitySessions(canonicalID)
			}
		}
	}

	// 3. Reap expired leases
	a.cache.ReapExpired()

	return evicted
}

func (a *NodeAgent) syncLoop(ctx context.Context) {
	defer a.wg.Done()
	ticker := time.NewTicker(a.syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stopCh:
			return
		case <-ticker.C:
			evicted := a.SyncOnce()
			if evicted > 0 {
				log.Printf("[NODE-AGENT] node=%s synced revocation delta: evicted %d leases", a.nodeID, evicted)
			}
		}
	}
}
