package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/identity"
	"aegisztna/pkg/leasetoken"
)

func TestManager_IssueAndVerifyLease(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	store := database.NewMemoryStore()
	mgr, err := NewManager(ManagerConfig{
		SignerKey:            priv,
		DefaultLeaseTTL:      10 * time.Minute,
		MaxRevocationLatency: 30 * time.Second,
		Store:                store,
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}

	id := &identity.ClientIdentity{
		TenantID:          "tenant-1",
		UserID:            "user-101",
		DeviceID:          "device-202",
		CommonName:        "user-101@tenant-1",
		FingerprintSHA256: "aabbccdd11223344",
		SerialNumber:      "1001",
	}

	rules := []leasetoken.ResourceRule{
		{Resource: "vpn-control", Action: "connect"},
	}

	lease, err := mgr.IssueLease(id, "10.8.0.5", "gw-node-1", rules, "pol-devops", 10*time.Minute)
	if err != nil {
		t.Fatalf("issue lease: %v", err)
	}

	if lease.LeaseID == "" || lease.TenantID != "tenant-1" || lease.VirtualIP != "10.8.0.5" {
		t.Fatalf("invalid lease fields: %+v", lease)
	}

	// Gateway verification using Manager's public key
	pub := mgr.PublicKey()
	if err := lease.Verify(pub, id.FingerprintSHA256, time.Now()); err != nil {
		t.Fatalf("gateway verification failed: %v", err)
	}

	// Verify retrieval from manager
	retrieved, err := mgr.GetLease(lease.LeaseID)
	if err != nil {
		t.Fatalf("get lease: %v", err)
	}
	if retrieved.LeaseID != lease.LeaseID {
		t.Fatalf("retrieved lease mismatch")
	}
}

func TestManager_RevokeLease(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}

	id := &identity.ClientIdentity{
		TenantID:          "tenant-1",
		UserID:            "user-101",
		FingerprintSHA256: "aabbcc",
	}

	lease, err := mgr.IssueLease(id, "10.8.0.2", "*", []leasetoken.ResourceRule{{Resource: "*", Action: "*"}}, "pol-1", 5*time.Minute)
	if err != nil {
		t.Fatalf("issue lease: %v", err)
	}

	// Revoke lease
	if err := mgr.RevokeLease(lease.LeaseID, "suspicious activity"); err != nil {
		t.Fatalf("revoke lease: %v", err)
	}

	// Should now fail retrieval
	_, err = mgr.GetLease(lease.LeaseID)
	if err != ErrLeaseRevoked && err != ErrLeaseNotFound {
		t.Fatalf("expected lease revoked or not found, got %v", err)
	}

	// Revocation delta should include this revocation
	epoch, entries := mgr.GetRevocationDelta(0)
	if epoch <= 1 || len(entries) != 1 {
		t.Fatalf("expected 1 revocation entry, got epoch %d, entries %d", epoch, len(entries))
	}
	if entries[0].TargetID != lease.LeaseID || entries[0].Reason != "suspicious activity" {
		t.Fatalf("unexpected revocation entry: %+v", entries[0])
	}
}

func TestManager_RevokeSubjectLeases(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}

	idUserA := &identity.ClientIdentity{TenantID: "tenant-1", UserID: "alice", FingerprintSHA256: "fpA"}
	idUserB := &identity.ClientIdentity{TenantID: "tenant-1", UserID: "bob", FingerprintSHA256: "fpB"}

	rules := []leasetoken.ResourceRule{{Resource: "vpn-control", Action: "connect"}}
	_, _ = mgr.IssueLease(idUserA, "10.8.0.2", "*", rules, "pol-1", 10*time.Minute)
	_, _ = mgr.IssueLease(idUserA, "10.8.0.3", "*", rules, "pol-1", 10*time.Minute)
	_, _ = mgr.IssueLease(idUserB, "10.8.0.4", "*", rules, "pol-1", 10*time.Minute)

	if mgr.ActiveCount() != 3 {
		t.Fatalf("expected 3 active leases, got %d", mgr.ActiveCount())
	}

	// Revoke all alice's leases
	revokedCount := mgr.RevokeSubjectLeases("tenant-1", "alice", "user terminated")
	if revokedCount != 2 {
		t.Fatalf("expected 2 revoked leases for alice, got %d", revokedCount)
	}

	// Only Bob's lease should remain active
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected 1 active lease remaining, got %d", mgr.ActiveCount())
	}
}
