package policy_test

import (
	"context"
	"testing"

	"aegisztna/internal/identity"
	"aegisztna/internal/policy"
)

func TestMemoryEngine_DenyByDefault(t *testing.T) {
	engine := policy.NewMemoryEngine()

	req := policy.Request{
		Identity: &identity.ClientIdentity{
			TenantID: "tenant-a",
			UserID:   "user-alice",
		},
		Resource: "vpn-control",
		Action:   "connect",
	}

	dec := engine.Evaluate(context.Background(), req)
	if dec.Allowed {
		t.Fatal("expected deny-by-default when no rules configured, got allowed")
	}
}

func TestMemoryEngine_AllowRule(t *testing.T) {
	engine := policy.NewMemoryEngine()
	engine.AddRule(&policy.Rule{
		ID:       "rule-allow-vpn",
		TenantID: "tenant-a",
		Subject:  "user:user-alice",
		Resource: "vpn-control",
		Action:   "connect",
		Effect:   policy.EffectAllow,
		Priority: 10,
	})

	req := policy.Request{
		Identity: &identity.ClientIdentity{
			TenantID: "tenant-a",
			UserID:   "user-alice",
		},
		Resource: "vpn-control",
		Action:   "connect",
	}

	dec := engine.Evaluate(context.Background(), req)
	if !dec.Allowed {
		t.Fatalf("expected allowed, got denied with reason: %s", dec.Reason)
	}
	if dec.PolicyID != "rule-allow-vpn" {
		t.Errorf("expected PolicyID rule-allow-vpn, got %s", dec.PolicyID)
	}
}

func TestMemoryEngine_ExplicitDenyPrecedence(t *testing.T) {
	engine := policy.NewMemoryEngine()

	// High priority allow rule (priority 5)
	engine.AddRule(&policy.Rule{
		ID:       "rule-allow-all",
		TenantID: "tenant-a",
		Subject:  "*",
		Resource: "vpn-control",
		Action:   "*",
		Effect:   policy.EffectAllow,
		Priority: 5,
	})

	// Lower priority deny rule (priority 20)
	engine.AddRule(&policy.Rule{
		ID:       "rule-deny-bad-actor",
		TenantID: "tenant-a",
		Subject:  "user:user-malicious",
		Resource: "vpn-control",
		Action:   "*",
		Effect:   policy.EffectDeny,
		Priority: 20,
	})

	// Request from malicious user
	req := policy.Request{
		Identity: &identity.ClientIdentity{
			TenantID: "tenant-a",
			UserID:   "user-malicious",
		},
		Resource: "vpn-control",
		Action:   "connect",
	}

	dec := engine.Evaluate(context.Background(), req)
	if dec.Allowed {
		t.Fatal("SECURITY VIOLATION: explicit deny rule did not take precedence over allow rule!")
	}
	if dec.PolicyID != "rule-deny-bad-actor" {
		t.Errorf("expected PolicyID rule-deny-bad-actor, got %s", dec.PolicyID)
	}
}

func TestMemoryEngine_TeamAndTenantIsolation(t *testing.T) {
	engine := policy.NewMemoryEngine()

	engine.AddRule(&policy.Rule{
		ID:       "rule-devops-vpn",
		TenantID: "tenant-b",
		Subject:  "team:devops",
		Resource: "prod-db",
		Action:   "access",
		Effect:   policy.EffectAllow,
		Priority: 10,
	})

	id := &identity.ClientIdentity{
		TenantID: "tenant-b",
		UserID:   "user-bob",
	}

	// Request with team:qa -> must deny
	decQA := engine.Evaluate(context.Background(), policy.Request{
		Identity: id,
		TenantID: "tenant-b",
		Team:     "qa",
		Resource: "prod-db",
		Action:   "access",
	})
	if decQA.Allowed {
		t.Fatal("expected deny for wrong team, got allowed")
	}

	// Request with team:devops -> must allow
	decDevOps := engine.Evaluate(context.Background(), policy.Request{
		Identity: id,
		TenantID: "tenant-b",
		Team:     "devops",
		Resource: "prod-db",
		Action:   "access",
	})
	if !decDevOps.Allowed {
		t.Fatal("expected allow for team:devops, got denied")
	}
}

func TestEngineAccessEvaluatorAdapter(t *testing.T) {
	engine := policy.NewMemoryEngine()
	engine.AddRule(&policy.Rule{
		ID:       "rule-allow",
		TenantID: "tenant-c",
		Subject:  "*",
		Resource: "vpn-control",
		Action:   "connect",
		Effect:   policy.EffectAllow,
		Priority: 10,
	})

	adapter := policy.NewAccessEvaluator(engine)

	allowed, reason, err := adapter.EvaluateAccess(context.Background(), &identity.ClientIdentity{
		TenantID: "tenant-c",
		UserID:   "user-c",
	}, "vpn-control", "connect")

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !allowed {
		t.Fatalf("expected allowed, got false: %s", reason)
	}
}
