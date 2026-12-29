package handlers_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aegisztna/internal/api/handlers"
	"aegisztna/internal/identity"
	"aegisztna/internal/lease"
	"aegisztna/internal/session"
	"aegisztna/pkg/leasetoken"
)

type mockLifecycle struct {
	state             string
	canAcceptSessions bool
	uptime            time.Duration
	startedAt         time.Time
	stateChangeAt     time.Time
}

func (m *mockLifecycle) StateName() string        { return m.state }
func (m *mockLifecycle) CanAcceptSessions() bool  { return m.canAcceptSessions }
func (m *mockLifecycle) Uptime() time.Duration    { return m.uptime }
func (m *mockLifecycle) StartedAt() time.Time     { return m.startedAt }
func (m *mockLifecycle) StateChangeAt() time.Time { return m.stateChangeAt }

func TestHealthHandler(t *testing.T) {
	ml := &mockLifecycle{
		state:             "RUNNING",
		canAcceptSessions: true,
		uptime:            10 * time.Second,
		startedAt:         time.Now().Add(-10 * time.Second),
		stateChangeAt:     time.Now().Add(-10 * time.Second),
	}

	handler := handlers.NewHealthHandler(ml, "1.0.0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/health", nil)

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	var resp handlers.HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if resp.Status != "healthy" || resp.LifecycleState != "RUNNING" {
		t.Errorf("unexpected health response: %+v", resp)
	}

	// Test Failed state returns 503
	ml.state = "FAILED"
	recFail := httptest.NewRecorder()
	handler.ServeHTTP(recFail, req)

	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for failed gateway, got %d", recFail.Code)
	}
}

func TestStatusHandler(t *testing.T) {
	ml := &mockLifecycle{
		state:             "RUNNING",
		canAcceptSessions: true,
		uptime:            15 * time.Second,
		startedAt:         time.Now().Add(-15 * time.Second),
		stateChangeAt:     time.Now().Add(-15 * time.Second),
	}

	handler := handlers.NewStatusHandler(ml, "1.0.0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/gateway/status", nil)

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	var resp handlers.GatewayStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if resp.LifecycleState != "RUNNING" || !resp.CanAcceptSessions {
		t.Errorf("unexpected status response: %+v", resp)
	}
}

func TestSessionHandler_DrainingRejection(t *testing.T) {
	ml := &mockLifecycle{
		state:             "DRAINING",
		canAcceptSessions: false,
	}

	revStore := identity.NewRevocationStore()
	handler := handlers.NewSessionHandler(ml, revStore, nil, nil, "", "1.0.0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/session", nil)

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when DRAINING, got %d", rec.Code)
	}

	var resp handlers.SessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if resp.Status != "denied" {
		t.Errorf("expected denied status, got %s", resp.Status)
	}
}

func TestSessionHandler_MissingTLSCert(t *testing.T) {
	ml := &mockLifecycle{
		state:             "RUNNING",
		canAcceptSessions: true,
	}

	revStore := identity.NewRevocationStore()
	handler := handlers.NewSessionHandler(ml, revStore, nil, nil, "", "1.0.0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/session", nil)

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for missing cert, got %d", rec.Code)
	}
}

func TestSessionHandler_RevokedCertificate(t *testing.T) {
	ml := &mockLifecycle{
		state:             "RUNNING",
		canAcceptSessions: true,
	}

	revStore := identity.NewRevocationStore()
	serial := big.NewInt(99991)
	_ = revStore.Revoke(serial, "compromised", "admin")

	handler := handlers.NewSessionHandler(ml, revStore, nil, nil, "", "1.0.0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/session", nil)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{
				SerialNumber: serial,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			},
		},
	}

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for revoked cert, got %d", rec.Code)
	}
}

func TestSessionHandler_WithSessionManager(t *testing.T) {
	ml := &mockLifecycle{
		state:             "RUNNING",
		canAcceptSessions: true,
	}

	revStore := identity.NewRevocationStore()
	ipam, _ := session.NewIPAllocator("10.8.0.0/24")
	sm := session.NewSessionManager(ipam, time.Hour)

	handler := handlers.NewSessionHandler(ml, revStore, nil, sm, "127.0.0.1:8444", "1.0.0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/session", nil)
	serial := big.NewInt(12345)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{
				SerialNumber: serial,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			},
		},
	}
	req.TLS.PeerCertificates[0].Subject.CommonName = "alice@tenant-x"

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp handlers.SessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if resp.SessionID == "" || resp.VirtualIP == "" || resp.TunnelKeyHex == "" {
		t.Fatalf("expected tunnel session fields, got: %+v", resp)
	}
	if resp.TunnelEndpoint != "127.0.0.1:8444" {
		t.Errorf("expected endpoint 127.0.0.1:8444, got %s", resp.TunnelEndpoint)
	}
}

func TestSessionHandler_WithLeaseIssuer(t *testing.T) {
	ml := &mockLifecycle{
		state:             "RUNNING",
		canAcceptSessions: true,
	}

	revStore := identity.NewRevocationStore()
	ipam, _ := session.NewIPAllocator("10.8.0.0/24")
	sm := session.NewSessionManager(ipam, time.Hour)
	leaseMgr, err := lease.NewManager(lease.ManagerConfig{
		DefaultLeaseTTL:      15 * time.Minute,
		MaxRevocationLatency: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("create lease manager: %v", err)
	}

	handler := handlers.NewSessionHandlerWithConfig(handlers.SessionHandlerConfig{
		Lifecycle:       ml,
		RevocationStore: revStore,
		SessionManager:  sm,
		LeaseIssuer:     leaseMgr,
		TunnelEndpoint:  "127.0.0.1:8444",
		Version:         "1.0.0",
		GatewayID:       "gw-test-1",
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/session?resource=vpn-control&action=connect", nil)
	serial := big.NewInt(777)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{
				SerialNumber: serial,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			},
		},
	}
	req.TLS.PeerCertificates[0].Subject.CommonName = "bob@tenant-corp"

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp handlers.SessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if resp.LeaseToken == "" {
		t.Fatalf("expected signed authorization lease token, got empty")
	}

	parsedLease, err := leasetoken.Decode(resp.LeaseToken)
	if err != nil {
		t.Fatalf("decode lease token: %v", err)
	}

	if err := parsedLease.Verify(leaseMgr.PublicKey(), resp.Identity.FingerprintSHA256, time.Now()); err != nil {
		t.Fatalf("verify lease signature: %v", err)
	}

	if !parsedLease.Allows("vpn-control", "connect") {
		t.Errorf("expected lease to allow vpn-control:connect")
	}
	if parsedLease.MaxRevocationLatency != 30*time.Second {
		t.Errorf("expected 30s max revocation latency, got %v", parsedLease.MaxRevocationLatency)
	}
}
