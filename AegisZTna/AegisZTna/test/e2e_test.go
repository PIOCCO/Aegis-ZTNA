package test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"aegisztna/internal/crypto"
	"aegisztna/internal/database"
	"aegisztna/internal/device"
	"aegisztna/internal/gateway"
	"aegisztna/internal/iam"
	"aegisztna/internal/identity"
	"aegisztna/internal/policy"
)

func TestEndToEnd_ZeroTrustAccessWorkflow(t *testing.T) {
	// 1. Initialize CA and Infrastructure
	ca, err := crypto.NewCA("AegisZTNA Production Root CA", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	serverKP, err := ca.IssueServerCertificate(crypto.ServerOptions{
		CommonName: "127.0.0.1",
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		Validity:   30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}

	serverTLSCert, _ := tls.X509KeyPair(serverKP.CertPEM, serverKP.KeyPEM)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Certificate)

	revStore := identity.NewRevocationStore()
	store := database.NewMemoryStore()
	iamSvc := iam.NewService(store)
	deviceSvc := device.NewService(store, device.DefaultThresholds())
	pdp := policy.NewPDP()
	pep := policy.NewPEP(pdp, store)

	// 2. Provision Tenant "tenant-fintech"
	tenant := &database.Tenant{ID: "tenant-fintech", Name: "FinTech Global", Status: "ACTIVE"}
	adminUser := &database.User{ID: "usr-admin", Email: "admin@fintech.local", Username: "admin", Status: "ACTIVE"}
	if err := iamSvc.ProvisionTenant(tenant, adminUser); err != nil {
		t.Fatalf("provision tenant failed: %v", err)
	}

	// 3. Provision Finance Analyst User and Register Device
	analystUser := &database.User{
		ID:         "usr-analyst-1",
		TenantID:   "tenant-fintech",
		Email:      "carol@fintech.local",
		Username:   "carol",
		Department: "Treasury",
		Status:     "ACTIVE",
	}
	if err := iamSvc.CreateUser("tenant-fintech", "usr-admin", analystUser); err != nil {
		t.Fatalf("create user failed: %v", err)
	}

	dev := &database.Device{
		ID:           "dev-laptop-01",
		TenantID:     "tenant-fintech",
		UserID:       "usr-analyst-1",
		SerialNumber: "SN-FIN-456",
		DeviceName:   "Carol Secure ThinkPad",
		OSType:       "Windows",
		OSVersion:    "11.0",
		TrustStatus:  "PENDING",
	}
	if err := deviceSvc.RegisterDevice("tenant-fintech", dev); err != nil {
		t.Fatalf("register device failed: %v", err)
	}

	// Submit Compliant Posture Telemetry
	_, err = deviceSvc.AssessPosture("tenant-fintech", "dev-laptop-01", device.PostureTelemetry{
		DiskEncrypted:   true,
		FirewallEnabled: true,
		EDRActive:       true,
		CapturedAt:      time.Now(),
	})
	if err != nil {
		t.Fatalf("assess posture failed: %v", err)
	}

	// 4. Configure Access Policy: Allow Treasury users on TRUSTED devices with encrypted disks to access "ledger-api"
	_ = pdp.LoadPolicy(&policy.Policy{
		ID:       "pol-fin-ledger",
		TenantID: "tenant-fintech",
		Name:     "Allow Treasury Ledger Access",
		Subject:  "*",
		Resource: "ledger-api",
		Action:   "read",
		Effect:   policy.EffectAllow,
		Priority: 10,
		Conditions: []policy.Condition{
			{Attribute: "user.department", Operator: policy.OpEquals, Value: "Treasury"},
			{Attribute: "device.trust_status", Operator: policy.OpEquals, Value: "TRUSTED"},
			{Attribute: "device.disk_encrypted", Operator: policy.OpEquals, Value: true},
		},
	})

	// 5. Start Gateway
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()

	gwCfg := gateway.DefaultConfig()
	gwCfg.ListenAddress = addr
	gwCfg.ServerCertificates = []tls.Certificate{serverTLSCert}
	gwCfg.ClientCAs = clientCAs
	gwCfg.RevocationStore = revStore

	gwServer, err := gateway.NewServer(gwCfg)
	if err != nil {
		t.Fatalf("new gateway failed: %v", err)
	}
	gwServer.SetAccessEvaluator(pep)

	go func() {
		_ = gwServer.Start()
	}()
	time.Sleep(100 * time.Millisecond)
	t.Cleanup(func() { _ = gwServer.Close() })

	// 6. Issue Client mTLS Certificate with SPIFFE URIs
	clientKP, err := ca.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "carol@fintech.local",
		TenantID:   "tenant-fintech",
		UserID:     "usr-analyst-1",
		DeviceID:   "dev-laptop-01",
		Validity:   7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}
	clientTLSCert, _ := tls.X509KeyPair(clientKP.CertPEM, clientKP.KeyPEM)

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(ca.Certificate)

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{clientTLSCert},
				RootCAs:      rootCAs,
			},
		},
	}

	// ----------------------------------------------------
	// STEP A: Compliant access -> MUST SUCCEED (200 OK)
	// ----------------------------------------------------
	respA, err := httpClient.Get("https://" + addr + "/v1/session?resource=ledger-api&action=read")
	if err != nil {
		t.Fatalf("request A failed: %v", err)
	}
	defer respA.Body.Close()

	if respA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for compliant Zero Trust client, got %d", respA.StatusCode)
	}

	var bodyA gateway.SessionResponse
	_ = json.NewDecoder(respA.Body).Decode(&bodyA)
	if bodyA.Status != "authenticated" {
		t.Errorf("expected authenticated status, got %s", bodyA.Status)
	}

	// ----------------------------------------------------
	// STEP B: Continuous Posture Change: Device becomes untrusted -> MUST BE DENIED
	// ----------------------------------------------------
	_, _ = deviceSvc.AssessPosture("tenant-fintech", "dev-laptop-01", device.PostureTelemetry{
		DiskEncrypted:   false, // Disables BitLocker
		FirewallEnabled: true,
		EDRActive:       true,
		CapturedAt:      time.Now(),
	})

	respB, err := httpClient.Get("https://" + addr + "/v1/session?resource=ledger-api&action=read")
	if err != nil {
		t.Fatalf("request B failed: %v", err)
	}
	defer respB.Body.Close()

	if respB.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: non-compliant device with disabled encryption was allowed! Got %d", respB.StatusCode)
	}

	// ----------------------------------------------------
	// STEP C: Certificate Revocation -> TLS Handshake MUST FAIL
	// ----------------------------------------------------
	_ = revStore.Revoke(clientKP.Certificate.SerialNumber, "device lost", "admin")

	respC, err := httpClient.Get("https://" + addr + "/v1/session?resource=ledger-api&action=read")
	if err == nil {
		defer respC.Body.Close()
		if respC.StatusCode == http.StatusOK {
			t.Fatal("SECURITY VIOLATION: revoked certificate successfully connected to gateway!")
		}
	}

	// ----------------------------------------------------
	// STEP D: Verify Audit Trail Recorded
	// ----------------------------------------------------
	auditList, err := store.ListAuditEvents("tenant-fintech", 20)
	if err != nil || len(auditList) == 0 {
		t.Fatalf("expected audit trail in store, got %d events", len(auditList))
	}
}
