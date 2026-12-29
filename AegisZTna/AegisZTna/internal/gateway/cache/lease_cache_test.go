package cache

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"aegisztna/internal/lease"
	"aegisztna/pkg/leasetoken"
)

func TestLeaseCache_RegisterAndCheckAccess(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	cache := NewLeaseCache(pub)

	now := time.Now().UTC()
	l := &leasetoken.AuthorizationLease{
		Version:               1,
		LeaseID:               leasetoken.GenerateLeaseID(),
		TenantID:              "tenant-cloud",
		UserID:                "user-dev",
		VirtualIP:             "10.8.0.22",
		GatewayID:             "*",
		AllowedResources:      []leasetoken.ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-allow-vpn",
		IssuedAt:              now,
		ExpiresAt:             now.Add(15 * time.Minute),
		MaxRevocationLatency:  30 * time.Second,
		ClientCertFingerprint: "fingerprint-cert-01",
	}

	if err := l.Sign(priv); err != nil {
		t.Fatalf("sign lease: %v", err)
	}

	tokenStr, err := l.Encode()
	if err != nil {
		t.Fatalf("encode lease: %v", err)
	}

	// Register in local gateway cache
	regLease, err := cache.RegisterLease(tokenStr, "fingerprint-cert-01")
	if err != nil {
		t.Fatalf("register lease in cache: %v", err)
	}
	if regLease.LeaseID != l.LeaseID {
		t.Fatalf("lease id mismatch")
	}

	// 1. Fast local check for allowed resource
	allowed, cachedLease, err := cache.CheckAccess("10.8.0.22", "vpn-control", "connect")
	if err != nil || !allowed {
		t.Fatalf("expected allowed access, got allowed=%v, err=%v", allowed, err)
	}
	if cachedLease.PolicyID != "pol-allow-vpn" {
		t.Errorf("expected policy pol-allow-vpn, got %s", cachedLease.PolicyID)
	}

	// 2. Fast local check for unauthorized resource -> reject
	allowedUnauthorized, _, err := cache.CheckAccess("10.8.0.22", "finance-vault", "read")
	if allowedUnauthorized || err != ErrUnauthorized {
		t.Fatalf("expected ErrUnauthorized for out-of-scope resource, got allowed=%v, err=%v", allowedUnauthorized, err)
	}
}

func TestLeaseCache_FailClosedOnExpired(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	cache := NewLeaseCache(pub)

	now := time.Now().UTC()
	l := &leasetoken.AuthorizationLease{
		Version:               1,
		LeaseID:               leasetoken.GenerateLeaseID(),
		TenantID:              "tenant-cloud",
		UserID:                "user-dev",
		VirtualIP:             "10.8.0.33",
		GatewayID:             "*",
		AllowedResources:      []leasetoken.ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-allow-vpn",
		IssuedAt:              now.Add(-20 * time.Minute),
		ExpiresAt:             now.Add(-1 * time.Second), // expired
		MaxRevocationLatency:  30 * time.Second,
		ClientCertFingerprint: "fp",
	}
	_ = l.Sign(priv)
	tokenStr, _ := l.Encode()

	// Should reject registration
	_, err = cache.RegisterLease(tokenStr, "fp")
	if err == nil {
		t.Fatalf("SECURITY VIOLATION: expired lease was accepted into local cache!")
	}
}

func TestLeaseCache_RevocationDeltaEviction(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	cache := NewLeaseCache(pub)

	now := time.Now().UTC()
	l := &leasetoken.AuthorizationLease{
		Version:               1,
		LeaseID:               "lease-to-revoke-123",
		TenantID:              "tenant-cloud",
		UserID:                "user-dev",
		VirtualIP:             "10.8.0.44",
		GatewayID:             "*",
		AllowedResources:      []leasetoken.ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-allow-vpn",
		IssuedAt:              now,
		ExpiresAt:             now.Add(15 * time.Minute),
		MaxRevocationLatency:  30 * time.Second,
		ClientCertFingerprint: "fp",
	}
	_ = l.Sign(priv)
	tokenStr, _ := l.Encode()

	_, err = cache.RegisterLease(tokenStr, "fp")
	if err != nil {
		t.Fatalf("register lease: %v", err)
	}

	// Verify active
	allowed, _, _ := cache.CheckAccess("10.8.0.44", "vpn-control", "connect")
	if !allowed {
		t.Fatal("expected lease to be active before revocation")
	}

	// Apply revocation delta
	evicted := cache.ApplyRevocationDelta(2, []lease.RevocationEntry{
		{
			TargetID:  "lease-to-revoke-123",
			Type:      "LEASE",
			Reason:    "device compromised",
			RevokedAt: now,
		},
	})
	if evicted != 1 {
		t.Fatalf("expected 1 evicted lease, got %d", evicted)
	}

	// Immediate local fail-closed check
	allowedAfter, _, err := cache.CheckAccess("10.8.0.44", "vpn-control", "connect")
	if allowedAfter || err != ErrNoActiveLease {
		t.Fatalf("SECURITY VIOLATION: revoked lease was not evicted from gateway cache! allowed=%v, err=%v", allowedAfter, err)
	}
}
