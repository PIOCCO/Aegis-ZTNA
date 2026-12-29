package leasetoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestAuthorizationLease_SignAndVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	now := time.Now().UTC()
	lease := &AuthorizationLease{
		Version:   1,
		LeaseID:   GenerateLeaseID(),
		TenantID:  "tenant-acme",
		UserID:    "user-101",
		DeviceID:  "dev-mac-01",
		VirtualIP: "10.8.0.5",
		GatewayID: "gw-us-east-1",
		AllowedResources: []ResourceRule{
			{Resource: "vpn-control", Action: "connect"},
			{Resource: "internal-api/*", Action: "read"},
		},
		PolicyID:              "pol-allow-devops",
		IssuedAt:              now,
		ExpiresAt:             now.Add(15 * time.Minute),
		MaxRevocationLatency:  DefaultMaxRevocationLatency,
		ClientCertFingerprint: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
	}

	if err := lease.Sign(priv); err != nil {
		t.Fatalf("sign lease: %v", err)
	}

	if len(lease.Signature) != ed25519.SignatureSize {
		t.Fatalf("expected signature length %d, got %d", ed25519.SignatureSize, len(lease.Signature))
	}

	// Successful verification
	if err := lease.Verify(pub, lease.ClientCertFingerprint, now.Add(1*time.Minute)); err != nil {
		t.Fatalf("verify valid lease: %v", err)
	}

	// Verify allowed scopes
	if !lease.Allows("vpn-control", "connect") {
		t.Errorf("expected lease to allow vpn-control:connect")
	}
	if !lease.Allows("internal-api/users", "read") {
		t.Errorf("expected lease to allow internal-api/users:read")
	}
	if lease.Allows("internal-api/users", "write") {
		t.Errorf("expected lease to deny internal-api/users:write")
	}
	if lease.Allows("admin-portal", "access") {
		t.Errorf("expected lease to deny admin-portal:access")
	}
}

func TestAuthorizationLease_TamperingDetected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	now := time.Now().UTC()
	lease := &AuthorizationLease{
		Version:               1,
		LeaseID:               GenerateLeaseID(),
		TenantID:              "tenant-acme",
		UserID:                "user-101",
		VirtualIP:             "10.8.0.5",
		GatewayID:             "*",
		AllowedResources:      []ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-allow-devops",
		IssuedAt:              now,
		ExpiresAt:             now.Add(15 * time.Minute),
		MaxRevocationLatency:  DefaultMaxRevocationLatency,
		ClientCertFingerprint: "fingerprint-valid",
	}

	if err := lease.Sign(priv); err != nil {
		t.Fatalf("sign lease: %v", err)
	}

	// Tamper with VirtualIP
	lease.VirtualIP = "10.8.0.99"
	if err := lease.Verify(pub, "fingerprint-valid", now); err != ErrSignatureMismatch {
		t.Fatalf("expected ErrSignatureMismatch after payload tampering, got %v", err)
	}
}

func TestAuthorizationLease_Expiration(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	now := time.Now().UTC()
	lease := &AuthorizationLease{
		Version:               1,
		LeaseID:               GenerateLeaseID(),
		TenantID:              "tenant-acme",
		UserID:                "user-101",
		VirtualIP:             "10.8.0.5",
		GatewayID:             "*",
		AllowedResources:      []ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-allow-devops",
		IssuedAt:              now.Add(-30 * time.Minute),
		ExpiresAt:             now.Add(-5 * time.Minute), // expired
		MaxRevocationLatency:  DefaultMaxRevocationLatency,
		ClientCertFingerprint: "fingerprint-valid",
	}

	if err := lease.Sign(priv); err != nil {
		t.Fatalf("sign lease: %v", err)
	}

	if err := lease.Verify(pub, "fingerprint-valid", now); err != ErrLeaseExpired {
		t.Fatalf("expected ErrLeaseExpired, got %v", err)
	}
}

func TestAuthorizationLease_FingerprintMismatch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	now := time.Now().UTC()
	lease := &AuthorizationLease{
		Version:               1,
		LeaseID:               GenerateLeaseID(),
		TenantID:              "tenant-acme",
		UserID:                "user-101",
		VirtualIP:             "10.8.0.5",
		GatewayID:             "*",
		AllowedResources:      []ResourceRule{{Resource: "vpn-control", Action: "connect"}},
		PolicyID:              "pol-allow-devops",
		IssuedAt:              now,
		ExpiresAt:             now.Add(15 * time.Minute),
		MaxRevocationLatency:  DefaultMaxRevocationLatency,
		ClientCertFingerprint: "fingerprint-alice",
	}

	if err := lease.Sign(priv); err != nil {
		t.Fatalf("sign lease: %v", err)
	}

	// Presented certificate fingerprint differs from bound certificate
	err = lease.Verify(pub, "fingerprint-attacker", now)
	if err == nil {
		t.Fatalf("expected fingerprint mismatch error, got nil")
	}
}

func TestAuthorizationLease_EncodeDecode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	lease := &AuthorizationLease{
		Version:               1,
		LeaseID:               GenerateLeaseID(),
		TenantID:              "tenant-1",
		UserID:                "user-1",
		VirtualIP:             "10.8.0.2",
		GatewayID:             "gw-1",
		AllowedResources:      []ResourceRule{{Resource: "*", Action: "*"}},
		PolicyID:              "pol-1",
		IssuedAt:              now,
		ExpiresAt:             now.Add(10 * time.Minute),
		MaxRevocationLatency:  DefaultMaxRevocationLatency,
		ClientCertFingerprint: "fp123",
	}

	if err := lease.Sign(priv); err != nil {
		t.Fatalf("sign lease: %v", err)
	}

	encoded, err := lease.Encode()
	if err != nil {
		t.Fatalf("encode lease: %v", err)
	}

	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("decode lease: %v", err)
	}

	if decoded.LeaseID != lease.LeaseID || decoded.TenantID != lease.TenantID {
		t.Fatalf("decoded lease mismatch: %+v vs %+v", decoded, lease)
	}

	if err := decoded.Verify(pub, "fp123", now); err != nil {
		t.Fatalf("verify decoded lease: %v", err)
	}
}
