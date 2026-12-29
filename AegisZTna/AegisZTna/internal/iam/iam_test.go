package iam_test

import (
	"testing"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/iam"
)

func setupTestIAM(t *testing.T) (*iam.Service, *iam.SessionManager, database.Store) {
	store := database.NewMemoryStore()
	svc := iam.NewService(store)
	sessionMgr := iam.NewSessionManager(store, 2*time.Hour)

	tenant := &database.Tenant{ID: "tenant-acme", Name: "ACME Corp", Status: "ACTIVE"}
	admin := &database.User{ID: "admin-root", Email: "admin@acme.com", Username: "acme-admin", Status: "ACTIVE"}

	if err := svc.ProvisionTenant(tenant, admin); err != nil {
		t.Fatalf("provision tenant failed: %v", err)
	}

	return svc, sessionMgr, store
}

func TestIAM_ProvisionAndRBAC(t *testing.T) {
	svc, _, _ := setupTestIAM(t)

	// Admin should have PermUserCreate
	allowed, err := svc.AuthorizePermission("tenant-acme", "admin-root", iam.PermUserCreate)
	if err != nil || !allowed {
		t.Fatalf("expected admin to have user:create permission, got allowed=%v, err=%v", allowed, err)
	}

	// Create a standard user
	stdUser := &database.User{ID: "user-standard", Email: "bob@acme.com", Username: "bob", Status: "ACTIVE"}
	if err := svc.CreateUser("tenant-acme", "admin-root", stdUser); err != nil {
		t.Fatalf("create standard user failed: %v", err)
	}

	// Assign standard user role
	if err := svc.AssignRole("tenant-acme", "admin-root", "user-standard", "role-standard-user"); err != nil {
		t.Fatalf("assign standard role failed: %v", err)
	}

	// Standard user should have PermAppAccess
	canAccessApp, err := svc.AuthorizePermission("tenant-acme", "user-standard", iam.PermAppAccess)
	if err != nil || !canAccessApp {
		t.Errorf("expected standard user to have app:access, got %v", canAccessApp)
	}

	// Standard user must NOT have PermUserCreate
	canCreateUser, err := svc.AuthorizePermission("tenant-acme", "user-standard", iam.PermUserCreate)
	if err != nil || canCreateUser {
		t.Errorf("SECURITY VIOLATION: standard user unexpectedly has user:create permission!")
	}
}

func TestIAM_PreventPrivilegeEscalation(t *testing.T) {
	svc, _, _ := setupTestIAM(t)

	// Create security analyst user
	analyst := &database.User{ID: "user-analyst", Email: "analyst@acme.com", Username: "analyst", Status: "ACTIVE"}
	_ = svc.CreateUser("tenant-acme", "admin-root", analyst)
	_ = svc.AssignRole("tenant-acme", "admin-root", "user-analyst", "role-sec-analyst")

	// Create junior user
	junior := &database.User{ID: "user-junior", Email: "junior@acme.com", Username: "junior", Status: "ACTIVE"}
	_ = svc.CreateUser("tenant-acme", "admin-root", junior)

	// Analyst attempts to assign Tenant Administrator role to Junior -> MUST FAIL (no PermRoleAssign or privilege escalation)
	err := svc.AssignRole("tenant-acme", "user-analyst", "user-junior", "role-tenant-admin")
	if err == nil {
		t.Fatal("SECURITY VIOLATION: privilege escalation was allowed!")
	}
}

func TestIAM_DisabledUserAccess(t *testing.T) {
	svc, _, _ := setupTestIAM(t)

	user := &database.User{ID: "user-contractor", Email: "contractor@acme.com", Username: "contractor", Status: "ACTIVE"}
	_ = svc.CreateUser("tenant-acme", "admin-root", user)
	_ = svc.AssignRole("tenant-acme", "admin-root", "user-contractor", "role-standard-user")

	// Disable user
	if err := svc.DisableUser("tenant-acme", "admin-root", "user-contractor"); err != nil {
		t.Fatalf("disable user failed: %v", err)
	}

	// Permission check should now fail because account is disabled
	allowed, err := svc.AuthorizePermission("tenant-acme", "user-contractor", iam.PermAppAccess)
	if allowed || err == nil {
		t.Fatalf("expected permission check to fail for disabled user, got allowed=%v, err=%v", allowed, err)
	}
}

func TestSessionManager(t *testing.T) {
	_, sessionMgr, _ := setupTestIAM(t)

	sess, rawToken, err := sessionMgr.CreateSession("tenant-acme", "user-1", "device-1", "192.168.1.100", "01ab")
	if err != nil {
		t.Fatalf("create session failed: %v", err)
	}
	if rawToken == "" || sess.ID == "" {
		t.Fatal("expected non-empty tokens")
	}

	// Validate active session
	validated, err := sessionMgr.ValidateSession(rawToken)
	if err != nil {
		t.Fatalf("validate session failed: %v", err)
	}
	if validated.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", validated.UserID)
	}

	// Revoke session
	if err := sessionMgr.RevokeSession(rawToken, "user logged out"); err != nil {
		t.Fatalf("revoke session failed: %v", err)
	}

	// Validate revoked session -> must fail
	_, err = sessionMgr.ValidateSession(rawToken)
	if err == nil {
		t.Fatal("expected revoked session to fail validation")
	}
}
