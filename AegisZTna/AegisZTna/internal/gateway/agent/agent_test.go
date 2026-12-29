package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"aegisztna/internal/gateway/cache"
	"aegisztna/internal/identity"
	"aegisztna/internal/lease"
	"aegisztna/internal/session"
	"aegisztna/pkg/leasetoken"
)

type mockControlSync struct {
	epoch   int64
	entries []lease.RevocationEntry
}

func (m *mockControlSync) GetRevocationDelta(sinceEpoch int64) (int64, []lease.RevocationEntry) {
	if sinceEpoch >= m.epoch {
		return m.epoch, nil
	}
	return m.epoch, m.entries
}

func TestNodeAgent_SyncRevocationAndTerminateSession(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	leaseCache := cache.NewLeaseCache(pub)
	ipam, _ := session.NewIPAllocator("10.8.0.0/24")
	sessionMgr := session.NewSessionManager(ipam, time.Hour)

	// Create an active session and matching lease
	id := &identity.ClientIdentity{
		TenantID:          "tenant-1",
		UserID:            "user-100",
		FingerprintSHA256: "fp100",
	}
	sess, err := sessionMgr.CreateSession(id, time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Register signed lease
	l := &leasetoken.AuthorizationLease{
		Version:               1,
		LeaseID:               sess.ID, // bound to session ID
		TenantID:              "tenant-1",
		UserID:                "user-100",
		VirtualIP:             sess.VirtualIP.String(),
		GatewayID:             "*",
		AllowedResources:      []leasetoken.ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-vpn",
		IssuedAt:              time.Now().UTC(),
		ExpiresAt:             time.Now().UTC().Add(15 * time.Minute),
		MaxRevocationLatency:  30 * time.Second,
		ClientCertFingerprint: "fp100",
	}
	_ = l.Sign(priv)
	tokenStr, _ := l.Encode()

	_, err = leaseCache.RegisterLease(tokenStr, "fp100")
	if err != nil {
		t.Fatalf("register lease: %v", err)
	}

	if sessionMgr.ActiveCount() != 1 || leaseCache.ActiveCount() != 1 {
		t.Fatalf("expected 1 active session and 1 cached lease before revocation")
	}

	// Mock control plane with revocation delta
	sync := &mockControlSync{
		epoch: 2,
		entries: []lease.RevocationEntry{
			{
				TargetID:  sess.ID,
				Type:      "LEASE",
				Reason:    "certificate revoked",
				RevokedAt: time.Now().UTC(),
			},
		},
	}

	agent := NewNodeAgent(Config{
		NodeID:       "gw-test-01",
		Cache:        leaseCache,
		SessionMgr:   sessionMgr,
		ControlSync:  sync,
		SyncInterval: 10 * time.Millisecond,
	})

	// Run SyncOnce
	evicted := agent.SyncOnce()
	if evicted != 1 {
		t.Fatalf("expected 1 evicted lease, got %d", evicted)
	}

	// Cache should be empty
	if leaseCache.ActiveCount() != 0 {
		t.Errorf("expected 0 cached leases after sync, got %d", leaseCache.ActiveCount())
	}

	// Session in session manager should be terminated
	if sessionMgr.ActiveCount() != 0 {
		t.Errorf("expected 0 active sessions after sync, got %d", sessionMgr.ActiveCount())
	}
}
