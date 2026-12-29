package policy_test

import (
	"context"
	"testing"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/identity"
	"aegisztna/internal/policy"
)

func TestPDP_DefaultDeny(t *testing.T) {
	pdp := policy.NewPDP()

	evalCtx := policy.EvaluationContext{
		TenantID: "tenant-sec",
		Subject: policy.SubjectContext{
			UserID: "user-1",
		},
		Resource: "secret-vault",
		Action:   "read",
		Time:     time.Now(),
	}

	res := pdp.Evaluate(evalCtx)
	if res.Allowed {
		t.Fatal("SECURITY VIOLATION: expected default-deny, but request was allowed!")
	}
	if res.Effect != policy.EffectDeny {
		t.Errorf("expected EffectDeny, got %s", res.Effect)
	}
}

func TestPDP_ExplicitDenyPrecedence(t *testing.T) {
	pdp := policy.NewPDP()

	// Allow rule for all IT users on internal-dashboard
	allowPol := &policy.Policy{
		ID:       "pol-allow-it",
		TenantID: "tenant-sec",
		Name:     "Allow IT Dashboard Access",
		Subject:  "*",
		Resource: "internal-dashboard",
		Action:   "read",
		Effect:   policy.EffectAllow,
		Priority: 100,
		Conditions: []policy.Condition{
			{Attribute: "user.department", Operator: policy.OpEquals, Value: "IT"},
		},
	}
	_ = pdp.LoadPolicy(allowPol)

	// Explicit Deny rule for untrusted devices
	denyPol := &policy.Policy{
		ID:       "pol-deny-untrusted",
		TenantID: "tenant-sec",
		Name:     "Deny Untrusted Devices",
		Subject:  "*",
		Resource: "*",
		Action:   "*",
		Effect:   policy.EffectDeny,
		Priority: 50, // higher priority
		Conditions: []policy.Condition{
			{Attribute: "device.trust_status", Operator: policy.OpNotEquals, Value: "TRUSTED"},
		},
	}
	_ = pdp.LoadPolicy(denyPol)

	// Case 1: IT user on untrusted device -> explicit deny MUST win
	res1 := pdp.Evaluate(policy.EvaluationContext{
		TenantID: "tenant-sec",
		Subject:  policy.SubjectContext{UserID: "alice", Department: "IT"},
		Device:   policy.DeviceContext{DeviceID: "d-bad", TrustStatus: "UNTRUSTED"},
		Resource: "internal-dashboard",
		Action:   "read",
	})
	if res1.Allowed {
		t.Fatal("SECURITY VIOLATION: untrusted device was allowed access due to missing explicit deny precedence!")
	}
	if res1.PolicyID != "pol-deny-untrusted" {
		t.Errorf("expected denial from pol-deny-untrusted, got %s", res1.PolicyID)
	}

	// Case 2: IT user on trusted device -> ALLOW
	res2 := pdp.Evaluate(policy.EvaluationContext{
		TenantID: "tenant-sec",
		Subject:  policy.SubjectContext{UserID: "alice", Department: "IT"},
		Device:   policy.DeviceContext{DeviceID: "d-good", TrustStatus: "TRUSTED"},
		Resource: "internal-dashboard",
		Action:   "read",
	})
	if !res2.Allowed {
		t.Fatalf("expected allowed access for trusted IT user, but was denied: %s", res2.Reason)
	}
	if res2.PolicyID != "pol-allow-it" {
		t.Errorf("expected authorization from pol-allow-it, got %s", res2.PolicyID)
	}
}

func TestPDP_ContextAwareConditions(t *testing.T) {
	pdp := policy.NewPDP()

	pol := &policy.Policy{
		ID:       "pol-corp-app",
		TenantID: "tenant-corp",
		Name:     "Corporate App High-Security Access",
		Subject:  "*",
		Resource: "corp-app",
		Action:   "read",
		Effect:   policy.EffectAllow,
		Priority: 10,
		Conditions: []policy.Condition{
			{Attribute: "user.department", Operator: policy.OpEquals, Value: "Finance"},
			{Attribute: "device.disk_encrypted", Operator: policy.OpEquals, Value: true},
			{Attribute: "device.trust_score", Operator: policy.OpGreaterThanOrEqual, Value: 80},
		},
	}
	_ = pdp.LoadPolicy(pol)

	// User in Finance, encrypted disk, but trust score = 70 -> DENY
	resFail := pdp.Evaluate(policy.EvaluationContext{
		TenantID: "tenant-corp",
		Subject:  policy.SubjectContext{UserID: "bob", Department: "Finance"},
		Device: policy.DeviceContext{
			DeviceID:      "d-laptop",
			DiskEncrypted: true,
			TrustScore:    70,
		},
		Resource: "corp-app",
		Action:   "read",
	})
	if resFail.Allowed {
		t.Fatal("SECURITY VIOLATION: device with trust score < 80 was allowed!")
	}

	// User in Finance, encrypted disk, trust score = 85 -> ALLOW
	resPass := pdp.Evaluate(policy.EvaluationContext{
		TenantID: "tenant-corp",
		Subject:  policy.SubjectContext{UserID: "bob", Department: "Finance"},
		Device: policy.DeviceContext{
			DeviceID:      "d-laptop",
			DiskEncrypted: true,
			TrustScore:    85,
		},
		Resource: "corp-app",
		Action:   "read",
	})
	if !resPass.Allowed {
		t.Fatalf("expected pass for compliant device, got: %s", resPass.Reason)
	}
}

func TestPAP_VersioningAndHistory(t *testing.T) {
	pdp := policy.NewPDP()
	store := database.NewMemoryStore()
	pap := policy.NewPAP(pdp, store)

	pol := &policy.Policy{
		ID:       "pol-01",
		TenantID: "tenant-version",
		Name:     "Initial Policy",
		Subject:  "*",
		Resource: "api/*",
		Action:   "read",
		Effect:   policy.EffectAllow,
	}

	// Create Version 1
	if err := pap.CreatePolicy("tenant-version", "admin-1", pol); err != nil {
		t.Fatalf("create policy failed: %v", err)
	}

	// Update to Version 2
	polUpdated := *pol
	polUpdated.Name = "Updated Policy with Strict Checks"
	polUpdated.Effect = policy.EffectDeny

	if err := pap.UpdatePolicy("tenant-version", "admin-1", &polUpdated); err != nil {
		t.Fatalf("update policy failed: %v", err)
	}

	history, err := pap.GetPolicyHistory("tenant-version", "pol-01")
	if err != nil || len(history) != 2 {
		t.Fatalf("expected 2 historical versions, got %d (err: %v)", len(history), err)
	}

	if history[0].Version != 1 || history[0].Effect != policy.EffectAllow {
		t.Errorf("version 1 mismatch: %+v", history[0])
	}
	if history[1].Version != 2 || history[1].Effect != policy.EffectDeny {
		t.Errorf("version 2 mismatch: %+v", history[1])
	}
}

func TestPEP_GatewayIntegration(t *testing.T) {
	pdp := policy.NewPDP()
	store := database.NewMemoryStore()
	pep := policy.NewPEP(pdp, store)

	// Setup tenant and user in store
	_ = store.CreateTenant(&database.Tenant{ID: "tenant-pep", Status: "ACTIVE"})
	_ = store.CreateUser("tenant-pep", &database.User{
		ID:         "user-eng",
		Email:      "user-eng@pep.corp",
		Username:   "user-eng",
		Department: "Engineering",
		Status:     "ACTIVE",
	})
	_ = store.RegisterDevice("tenant-pep", &database.Device{
		ID:           "dev-eng-mac",
		SerialNumber: "SN-MAC-01",
		DeviceName:   "Engineering MacBook",
		OSType:       "macOS",
		OSVersion:    "14.0",
		TrustStatus:  "TRUSTED",
		TrustScore:   90,
	})

	// Policy allowing Engineering to connect to vpn-control
	_ = pdp.LoadPolicy(&policy.Policy{
		ID:       "pol-vpn",
		TenantID: "tenant-pep",
		Subject:  "*",
		Resource: "vpn-control",
		Action:   "connect",
		Effect:   policy.EffectAllow,
		Priority: 10,
		Conditions: []policy.Condition{
			{Attribute: "user.department", Operator: policy.OpEquals, Value: "Engineering"},
			{Attribute: "device.trust_status", Operator: policy.OpEquals, Value: "TRUSTED"},
		},
	})

	clientIdent := &identity.ClientIdentity{
		TenantID: "tenant-pep",
		UserID:   "user-eng",
		DeviceID: "dev-eng-mac",
	}

	allowed, reason, err := pep.EvaluateAccess(context.Background(), clientIdent, "vpn-control", "connect")
	if err != nil || !allowed {
		t.Fatalf("expected PEP to allow access, got allowed=%v, reason=%s", allowed, reason)
	}

	// Verify PEP generated an audit event
	auditEvents, err := store.ListAuditEvents("tenant-pep", 5)
	if err != nil || len(auditEvents) == 0 {
		t.Fatalf("expected audit event from PEP, found none")
	}
	if auditEvents[0].Status != "ALLOWED" || auditEvents[0].Action != "connect" {
		t.Errorf("audit event details mismatch: %+v", auditEvents[0])
	}
}

func TestPDP_StrictTenantIsolation(t *testing.T) {
	pdp := policy.NewPDP()

	// Policy only exists in tenant-alpha
	_ = pdp.LoadPolicy(&policy.Policy{
		ID:       "pol-alpha",
		TenantID: "tenant-alpha",
		Subject:  "*",
		Resource: "vpn-control",
		Action:   "connect",
		Effect:   policy.EffectAllow,
		Priority: 10,
	})

	// Request from tenant-beta MUST be denied (default deny)
	res := pdp.Evaluate(policy.EvaluationContext{
		TenantID: "tenant-beta",
		Subject:  policy.SubjectContext{UserID: "user-beta"},
		Resource: "vpn-control",
		Action:   "connect",
	})

	if res.Allowed {
		t.Fatalf("SECURITY VIOLATION: tenant-beta was granted access using tenant-alpha policy!")
	}
}

func TestPIP_ContextCollectionAndDisabledUser(t *testing.T) {
	store := database.NewMemoryStore()
	pip := policy.NewStorePIP(store)

	_ = store.CreateTenant(&database.Tenant{ID: "tenant-pip", Status: "ACTIVE"})
	_ = store.CreateUser("tenant-pip", &database.User{
		ID:         "user-disabled",
		Email:      "disabled@pip.corp",
		Username:   "user-disabled",
		Department: "Security",
		Status:     "DISABLED",
	})

	id := &identity.ClientIdentity{
		TenantID: "tenant-pip",
		UserID:   "user-disabled",
	}

	_, err := pip.CollectContext(context.Background(), id, "vpn-control", "connect")
	if err == nil {
		t.Fatalf("expected error when collecting context for disabled user, got nil")
	}
}

func TestPAP_DeleteAndListPolicies(t *testing.T) {
	pdp := policy.NewPDP()
	store := database.NewMemoryStore()
	pap := policy.NewPAP(pdp, store)

	_ = pap.CreatePolicy("tenant-pap", "admin", &policy.Policy{
		ID:       "pol-test-1",
		TenantID: "tenant-pap",
		Name:     "Test Policy 1",
		Subject:  "*",
		Resource: "api/*",
		Action:   "read",
		Effect:   policy.EffectAllow,
	})

	list, err := pap.ListPolicies("tenant-pap")
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 policy in list, got %d (err: %v)", len(list), err)
	}

	// Delete policy
	if err := pap.DeletePolicy("tenant-pap", "admin", "pol-test-1"); err != nil {
		t.Fatalf("delete policy: %v", err)
	}

	listAfter, err := pap.ListPolicies("tenant-pap")
	if err != nil || len(listAfter) != 0 {
		t.Fatalf("expected 0 policies after delete, got %d", len(listAfter))
	}
}
