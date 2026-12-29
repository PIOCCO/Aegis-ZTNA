package identity_test

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"aegisztna/internal/crypto"
	"aegisztna/internal/identity"
)

func TestExtractIdentity_SPIFFE(t *testing.T) {
	ca, err := crypto.NewCA("Test Root CA", time.Hour)
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	clientKP, err := ca.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "alice",
		TenantID:   "tenant-omega",
		UserID:     "user-999",
		DeviceID:   "device-mac-42",
		Email:      "alice@tenant-omega.local",
	})
	if err != nil {
		t.Fatalf("failed to issue client cert: %v", err)
	}

	id, err := identity.ExtractIdentity(clientKP.Certificate)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if id.TenantID != "tenant-omega" {
		t.Errorf("expected tenant-omega, got %q", id.TenantID)
	}
	if id.UserID != "user-999" {
		t.Errorf("expected user-999, got %q", id.UserID)
	}
	if id.DeviceID != "device-mac-42" {
		t.Errorf("expected device-mac-42, got %q", id.DeviceID)
	}
	if id.CanonicalID() != "tenant-omega/user-999" {
		t.Errorf("expected tenant-omega/user-999, got %q", id.CanonicalID())
	}
	if id.CommonName != "alice" {
		t.Errorf("expected alice, got %q", id.CommonName)
	}
}

func TestRevocationStore(t *testing.T) {
	store := identity.NewRevocationStore()
	serial := big.NewInt(123456789)

	revoked, _ := store.IsRevoked(serial)
	if revoked {
		t.Fatal("expected serial to not be revoked")
	}

	if err := store.Revoke(serial, "key compromised", "admin"); err != nil {
		t.Fatalf("failed to revoke: %v", err)
	}

	revoked, rec := store.IsRevoked(serial)
	if !revoked {
		t.Fatal("expected serial to be revoked")
	}
	if rec.Reason != "key compromised" {
		t.Errorf("expected 'key compromised', got %q", rec.Reason)
	}

	fakeCert := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	if err := store.ValidateCertificate(fakeCert); err == nil {
		t.Fatal("expected certificate validation to fail on revoked cert")
	}
}
