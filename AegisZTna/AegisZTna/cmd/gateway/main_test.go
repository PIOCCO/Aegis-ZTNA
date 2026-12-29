package main

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"aegisztna/internal/identity"
	"aegisztna/internal/policy"
)

func TestLoadOrCreateLeaseKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "lease.key")

	// Should fail in production mode (allowCreate=false) when key file is missing
	if _, err := loadOrCreateLeaseKey(keyPath, false); err == nil {
		t.Fatal("expected error when lease key file does not exist and allowCreate is false")
	}

	// Should create and persist key when allowCreate=true
	created, err := loadOrCreateLeaseKey(keyPath, true)
	if err != nil {
		t.Fatalf("create lease key: %v", err)
	}
	if len(created) != ed25519.PrivateKeySize {
		t.Fatalf("expected %d byte key, got %d", ed25519.PrivateKeySize, len(created))
	}

	// Reloading existing key in strict mode must succeed and return identical bytes
	loaded, err := loadOrCreateLeaseKey(keyPath, false)
	if err != nil {
		t.Fatalf("reload lease key: %v", err)
	}
	if !created.Equal(loaded) {
		t.Fatal("reloaded lease key does not match persisted key")
	}
}

func TestLoadPoliciesFromFile_DenyByDefaultAndAllow(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policies.json")
	content := `[
  {
    "id": "pol-vpn-allow",
    "tenant_id": "tenant-prod",
    "name": "Allow Prod VPN",
    "subject": "*",
    "resource": "vpn-control",
    "action": "connect",
    "effect": "ALLOW",
    "priority": 10
  }
]`
	if err := writeTestFile(polPath, content); err != nil {
		t.Fatalf("write policy file: %v", err)
	}

	pdp := policy.NewPDP()
	count, err := loadPoliciesFromFile(pdp, polPath)
	if err != nil {
		t.Fatalf("load policies: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 policy loaded, got %d", count)
	}

	pep := policy.NewPEP(pdp, nil)
	allowed, _, err := pep.EvaluateAccess(t.Context(), &identity.ClientIdentity{
		TenantID: "tenant-prod",
		UserID:   "alice",
	}, "vpn-control", "connect")
	if err != nil || !allowed {
		t.Fatalf("expected allowed=true for tenant-prod, got allowed=%v err=%v", allowed, err)
	}

	denied, _, err := pep.EvaluateAccess(t.Context(), &identity.ClientIdentity{
		TenantID: "tenant-other",
		UserID:   "mallory",
	}, "vpn-control", "connect")
	if err != nil || denied {
		t.Fatalf("expected deny-by-default for tenant-other, got allowed=%v err=%v", denied, err)
	}
}

func TestInitStoreValidation(t *testing.T) {
	if _, cleanup, err := initStore("", ""); err != nil {
		t.Fatalf("expected default MemoryStore to succeed, got %v", err)
	} else {
		cleanup()
	}

	if _, _, err := initStore("postgres", ""); err == nil {
		t.Fatal("expected error when db-driver is set without db-dsn")
	}
}
