package orchestration

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/policy"
)

func TestRegistry_RegistrationAndmTLSBinding(t *testing.T) {
	store := database.NewMemoryStore()
	reg := NewRegistry(RegistryConfig{Store: store})

	node := &GatewayNode{
		ID:                     "gw-east-01",
		Name:                   "East Coast Gateway 1",
		Region:                 "us-east-1",
		ControlEndpoint:        "https://10.0.1.10:8443",
		TunnelEndpoint:         "198.51.100.10:8444",
		Capacity:               1000,
		CertificateFingerprint: "fingerprint-valid-123",
	}

	// 1. Success when presented fingerprint matches
	err := reg.RegisterNode(node, "fingerprint-valid-123")
	if err != nil {
		t.Fatalf("register node failed: %v", err)
	}

	retrieved, err := reg.GetNode("gw-east-01")
	if err != nil || retrieved.Status != NodeStatusOnline {
		t.Fatalf("expected node ONLINE, got status=%v, err=%v", retrieved.Status, err)
	}

	// 2. Reject registration if presented fingerprint does not match node claims
	impostorNode := &GatewayNode{
		ID:                     "gw-east-02",
		ControlEndpoint:        "https://10.0.1.11:8443",
		TunnelEndpoint:         "198.51.100.11:8444",
		CertificateFingerprint: "fingerprint-legit",
	}
	err = reg.RegisterNode(impostorNode, "fingerprint-attacker")
	if err == nil {
		t.Fatal("SECURITY VIOLATION: mismatched mTLS certificate was allowed to register node!")
	}

	// 3. Reject takeover of existing node with different certificate
	takeoverNode := &GatewayNode{
		ID:                     "gw-east-01",
		ControlEndpoint:        "https://10.0.1.99:8443",
		TunnelEndpoint:         "198.51.100.99:8444",
		CertificateFingerprint: "fingerprint-attacker-takeover",
	}
	err = reg.RegisterNode(takeoverNode, "fingerprint-attacker-takeover")
	if err == nil {
		t.Fatal("SECURITY VIOLATION: attacker took over registered node with a new certificate!")
	}
}

func TestRegistry_HeartbeatAndStalePolicyDetection(t *testing.T) {
	reg := NewRegistry(RegistryConfig{
		RevocationEpochFunc: func() int64 { return 5 },
	})

	node := &GatewayNode{
		ID:              "gw-node-hb",
		ControlEndpoint: "https://10.0.1.10:8443",
		TunnelEndpoint:  "198.51.100.10:8444",
		AssignedTenants: []string{"tenant-finance"},
	}
	_ = reg.RegisterNode(node, "")

	// Set desired bundle version for tenant-finance to version 3
	reg.SetDesiredPolicyVersion("tenant-finance", 3)

	// Heartbeat reporting stale version 2 -> must return RequiresSync = true
	hbResp, err := reg.ProcessHeartbeat(HeartbeatReport{
		NodeID:              "gw-node-hb",
		ActiveSessions:      45,
		PolicyBundleVersion: 2,
		Timestamp:           time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("process heartbeat failed: %v", err)
	}

	if !hbResp.RequiresSync {
		t.Errorf("expected RequiresSync = true for stale version 2 < 3")
	}
	if hbResp.LatestBundleVer != 3 {
		t.Errorf("expected LatestBundleVer = 3, got %d", hbResp.LatestBundleVer)
	}
	if hbResp.RevocationEpoch != 5 {
		t.Errorf("expected RevocationEpoch = 5, got %d", hbResp.RevocationEpoch)
	}

	// Node reports version 3 -> RequiresSync = false
	hbRespCurrent, err := reg.ProcessHeartbeat(HeartbeatReport{
		NodeID:              "gw-node-hb",
		ActiveSessions:      45,
		PolicyBundleVersion: 3,
		Timestamp:           time.Now().UTC(),
	})
	if err != nil || hbRespCurrent.RequiresSync {
		t.Errorf("expected RequiresSync = false for up-to-date version 3")
	}
}

func TestScheduler_LeastLoaded(t *testing.T) {
	reg := NewRegistry(RegistryConfig{})
	scheduler := NewLeastLoadedScheduler(reg)

	// Node 1: us-east, 80% full (80/100)
	_ = reg.RegisterNode(&GatewayNode{
		ID:              "gw-east-busy",
		Region:          "us-east-1",
		ControlEndpoint: "https://10.0.1.1:8443",
		TunnelEndpoint:  "198.51.100.1:8444",
		Capacity:        100,
		ActiveSessions:  80,
	}, "")

	// Node 2: us-east, 20% full (20/100) -> BEST CANDIDATE
	_ = reg.RegisterNode(&GatewayNode{
		ID:              "gw-east-idle",
		Region:          "us-east-1",
		ControlEndpoint: "https://10.0.1.2:8443",
		TunnelEndpoint:  "198.51.100.2:8444",
		Capacity:        100,
		ActiveSessions:  20,
	}, "")

	// Node 3: us-east, DRAINING
	_ = reg.RegisterNode(&GatewayNode{
		ID:              "gw-east-draining",
		Region:          "us-east-1",
		ControlEndpoint: "https://10.0.1.3:8443",
		TunnelEndpoint:  "198.51.100.3:8444",
		Capacity:        100,
		ActiveSessions:  5,
	}, "")
	_ = reg.SetNodeStatus("gw-east-draining", NodeStatusDraining)

	// Schedule for us-east-1
	selected, err := scheduler.ScheduleGateway("tenant-any", "us-east-1")
	if err != nil {
		t.Fatalf("schedule gateway failed: %v", err)
	}

	if selected.ID != "gw-east-idle" {
		t.Fatalf("expected least-loaded node gw-east-idle, got %s", selected.ID)
	}

	// When all nodes are full or offline, scheduler returns ErrNoAvailableGateway
	_ = reg.SetNodeStatus("gw-east-busy", NodeStatusOffline)
	_ = reg.SetNodeStatus("gw-east-idle", NodeStatusOffline)

	_, err = scheduler.ScheduleGateway("tenant-any", "us-east-1")
	if err != ErrNoAvailableGateway {
		t.Fatalf("expected ErrNoAvailableGateway when all nodes down, got %v", err)
	}
}

func TestHealthMonitor_FailureDetection(t *testing.T) {
	reg := NewRegistry(RegistryConfig{})
	monitor := NewHealthMonitor(HealthMonitorConfig{
		Registry:         reg,
		HeartbeatTimeout: 50 * time.Millisecond,
		OfflineTimeout:   150 * time.Millisecond,
		CheckInterval:    10 * time.Millisecond,
	})

	now := time.Now().UTC()
	// Node with stale heartbeat (70ms old > 50ms timeout)
	_ = reg.RegisterNode(&GatewayNode{
		ID:              "gw-dying",
		ControlEndpoint: "https://10.0.1.5:8443",
		TunnelEndpoint:  "198.51.100.5:8444",
		LastHeartbeat:   now.Add(-70 * time.Millisecond),
	}, "")

	// Run failure detection pass
	changes := monitor.CheckNodesOnce()
	if changes != 1 {
		t.Fatalf("expected 1 status change, got %d", changes)
	}

	node, _ := reg.GetNode("gw-dying")
	if node.Status != NodeStatusUnhealthy {
		t.Fatalf("expected node to transition to UNHEALTHY, got %s", node.Status)
	}
}

func TestPolicyDistributor_SignAndVerifyBundle(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	pdp := policy.NewPDP()
	store := database.NewMemoryStore()
	pap := policy.NewPAP(pdp, store)

	// Add a policy to PAP
	_ = pap.CreatePolicy("tenant-dist", "admin", &policy.Policy{
		ID:       "pol-sec-01",
		TenantID: "tenant-dist",
		Name:     "Security Policy 1",
		Subject:  "*",
		Resource: "vpn-control",
		Action:   "connect",
		Effect:   policy.EffectAllow,
	})

	dist, err := NewPolicyDistributor(DistributorConfig{
		SignerKey: priv,
		PAP:       pap,
	})
	if err != nil {
		t.Fatalf("new distributor failed: %v", err)
	}

	bundle, err := dist.BuildBundle("tenant-dist")
	if err != nil {
		t.Fatalf("build bundle failed: %v", err)
	}

	if bundle.Version != 1 || len(bundle.Policies) != 1 {
		t.Fatalf("invalid bundle contents: %+v", bundle)
	}

	// Verification by gateway node with public key
	if err := VerifyBundle(pub, bundle); err != nil {
		t.Fatalf("verify bundle failed: %v", err)
	}

	// Tampered policy should fail verification
	bundle.Policies[0].Effect = policy.EffectDeny
	if err := VerifyBundle(pub, bundle); err == nil {
		t.Fatal("SECURITY VIOLATION: tampered policy bundle passed verification!")
	}
}

func TestReconciler_StateAudit(t *testing.T) {
	reg := NewRegistry(RegistryConfig{})
	reconciler := NewReconciler(ReconcilerConfig{
		Registry: reg,
	})

	_ = reg.RegisterNode(&GatewayNode{
		ID:              "gw-1",
		Region:          "us-east",
		ControlEndpoint: "https://10.0.1.1:8443",
		TunnelEndpoint:  "198.51.100.1:8444",
		Capacity:        500,
		ActiveSessions:  150,
	}, "")
	_ = reg.RegisterNode(&GatewayNode{
		ID:              "gw-2",
		Region:          "us-west",
		ControlEndpoint: "https://10.0.1.2:8443",
		TunnelEndpoint:  "198.51.100.2:8444",
		Capacity:        500,
		ActiveSessions:  50,
	}, "")

	metrics, err := reconciler.ReconcileOnce()
	if err != nil {
		t.Fatalf("reconcile once failed: %v", err)
	}

	if metrics.TotalNodes != 2 || metrics.OnlineNodes != 2 {
		t.Errorf("expected 2 online nodes, got %+v", metrics)
	}
	if metrics.TotalCapacity != 1000 || metrics.ActiveSessions != 200 {
		t.Errorf("capacity metrics mismatch: capacity=%d, active=%d", metrics.TotalCapacity, metrics.ActiveSessions)
	}
	if metrics.RegionSummary["us-east"] != 1 || metrics.RegionSummary["us-west"] != 1 {
		t.Errorf("region summary mismatch: %+v", metrics.RegionSummary)
	}
}
