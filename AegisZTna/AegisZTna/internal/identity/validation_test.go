package identity_test

import (
	"context"
	"testing"
	"time"

	"aegisztna/internal/identity"
)

func TestContextIdentityPropagation(t *testing.T) {
	ctx := context.Background()

	// Initially empty
	if _, ok := identity.FromContext(ctx); ok {
		t.Fatal("expected empty context to have no identity")
	}

	id := &identity.ClientIdentity{
		TenantID:          "tenant-xyz",
		UserID:            "user-1",
		CommonName:        "user-1@tenant-xyz",
		SerialNumber:      "1234abcd",
		FingerprintSHA256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
	}

	ctxWithID := identity.WithIdentity(ctx, id)
	retrieved, ok := identity.FromContext(ctxWithID)
	if !ok || retrieved == nil {
		t.Fatal("failed to retrieve identity from context")
	}
	if retrieved.CanonicalID() != "tenant-xyz/user-1" {
		t.Errorf("unexpected canonical ID: %s", retrieved.CanonicalID())
	}
}

func TestValidateIdentity(t *testing.T) {
	// Nil identity
	if err := identity.ValidateIdentity(nil); err == nil {
		t.Fatal("expected error for nil identity")
	}

	// Incomplete identity (missing serial number)
	incomplete := &identity.ClientIdentity{
		TenantID: "tenant-xyz",
		UserID:   "user-1",
	}
	if err := identity.ValidateIdentity(incomplete); err == nil {
		t.Fatal("expected error for incomplete identity")
	}

	// Expired identity
	expired := &identity.ClientIdentity{
		TenantID:          "tenant-xyz",
		UserID:            "user-1",
		SerialNumber:      "1234",
		FingerprintSHA256: "abcd",
		ExpiresAt:         time.Now().Add(-time.Hour),
	}
	if err := identity.ValidateIdentity(expired); err == nil {
		t.Fatal("expected error for expired identity")
	}

	// Untrusted SPIFFE URI
	untrustedSPIFFE := &identity.ClientIdentity{
		TenantID:          "tenant-xyz",
		UserID:            "user-1",
		SerialNumber:      "1234",
		FingerprintSHA256: "abcd",
		ExpiresAt:         time.Now().Add(time.Hour),
		SANURIs:           []string{"spiffe://attacker.com/user/1"},
	}
	if err := identity.ValidateIdentity(untrustedSPIFFE); err == nil {
		t.Fatal("expected error for untrusted SPIFFE URI domain")
	}

	// Valid identity
	valid := &identity.ClientIdentity{
		TenantID:          "tenant-xyz",
		UserID:            "user-1",
		SerialNumber:      "1234",
		FingerprintSHA256: "abcd",
		NotBefore:         time.Now().Add(-time.Minute),
		ExpiresAt:         time.Now().Add(time.Hour),
		SANURIs:           []string{"spiffe://aegisztna/tenants/tenant-xyz/users/user-1"},
	}
	if err := identity.ValidateIdentity(valid); err != nil {
		t.Fatalf("unexpected validation failure: %v", err)
	}
}
