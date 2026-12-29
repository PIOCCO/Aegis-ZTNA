package database_test

import (
	"testing"
	"time"

	"aegisztna/internal/database"
)

func TestStore_TenantIsolation(t *testing.T) {
	store := database.NewMemoryStore()

	// Create Tenant 1
	t1 := &database.Tenant{ID: "tenant-alpha", Name: "Alpha Corp", Status: "ACTIVE"}
	if err := store.CreateTenant(t1); err != nil {
		t.Fatalf("failed to create tenant 1: %v", err)
	}

	// Create Tenant 2
	t2 := &database.Tenant{ID: "tenant-beta", Name: "Beta LLC", Status: "ACTIVE"}
	if err := store.CreateTenant(t2); err != nil {
		t.Fatalf("failed to create tenant 2: %v", err)
	}

	// Create User in Tenant 1
	u1 := &database.User{ID: "u-101", Email: "alice@alpha.com", Username: "alice"}
	if err := store.CreateUser("tenant-alpha", u1); err != nil {
		t.Fatalf("failed to create user in alpha: %v", err)
	}

	// Verify Tenant 1 can read user
	gotU1, err := store.GetUser("tenant-alpha", "u-101")
	if err != nil || gotU1.Email != "alice@alpha.com" {
		t.Fatalf("expected to get alice in alpha, got: %v", err)
	}

	// Crucial Security Test: Tenant 2 MUST NOT be able to access Tenant 1's user
	_, err = store.GetUser("tenant-beta", "u-101")
	if err == nil {
		t.Fatal("SECURITY VIOLATION: tenant-beta was able to access tenant-alpha's user!")
	}

	// Crucial Security Test: Cross-tenant creation mismatch
	crossUser := &database.User{ID: "u-hack", TenantID: "tenant-alpha", Email: "hacker@beta.com"}
	err = store.CreateUser("tenant-beta", crossUser)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: allowed cross-tenant user creation mismatch!")
	}
}

func TestStore_DeviceAndPosture(t *testing.T) {
	store := database.NewMemoryStore()
	_ = store.CreateTenant(&database.Tenant{ID: "tenant-gamma", Name: "Gamma", Status: "ACTIVE"})

	dev := &database.Device{
		ID:           "dev-01",
		SerialNumber: "SN-987654",
		DeviceName:   "Work Laptop",
		OSType:       "Windows",
		OSVersion:    "11.0",
		TrustStatus:  "PENDING",
	}

	if err := store.RegisterDevice("tenant-gamma", dev); err != nil {
		t.Fatalf("register device failed: %v", err)
	}

	// Posture Update
	if err := store.UpdateDevicePosture("tenant-gamma", "dev-01", true, true, true, 95, "TRUSTED"); err != nil {
		t.Fatalf("posture update failed: %v", err)
	}

	updated, err := store.GetDevice("tenant-gamma", "dev-01")
	if err != nil {
		t.Fatalf("get device failed: %v", err)
	}
	if !updated.DiskEncrypted || updated.TrustScore != 95 || updated.TrustStatus != "TRUSTED" {
		t.Errorf("device posture fields mismatch: %+v", updated)
	}
}

func TestStore_AuditLogging(t *testing.T) {
	store := database.NewMemoryStore()
	ev := &database.AuditEvent{
		TenantID:  "tenant-audit",
		ActorID:   "admin-1",
		EventType: "ADMIN_CHANGE",
		Resource:  "policy:123",
		Action:    "create",
		Status:    "SUCCESS",
		Timestamp: time.Now().UTC(),
	}

	if err := store.RecordAuditEvent(ev); err != nil {
		t.Fatalf("record audit event failed: %v", err)
	}

	events, err := store.ListAuditEvents("tenant-audit", 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d (err: %v)", len(events), err)
	}
	if events[0].Resource != "policy:123" {
		t.Errorf("expected resource policy:123, got %s", events[0].Resource)
	}
}
