package handlers_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"aegisztna/internal/api/handlers"
	"aegisztna/internal/identity"
)

type mockEvaluator struct {
	allow  bool
	reason string
}

func (m *mockEvaluator) EvaluateAccess(_ context.Context, _ *identity.ClientIdentity, resource, action string) (bool, string, error) {
	if m.allow {
		return true, "allowed by policy", nil
	}
	return false, m.reason, nil
}

type mockForensicRecorder struct {
	events []string
}

func (m *mockForensicRecorder) RecordGatewayEvent(_ context.Context, _, _, eventType string, _ map[string]interface{}) {
	m.events = append(m.events, eventType)
}

func testPeerCert(spiffeURI string) *x509.Certificate {
	u, _ := url.Parse(spiffeURI)
	return &x509.Certificate{
		URIs: []*url.URL{u},
	}
}

func TestSimulatedResourceHandler_AllowAndDeny(t *testing.T) {
	mux := http.NewServeMux()
	forensics := &mockForensicRecorder{}
	allowEval := &mockEvaluator{allow: true}

	mux.Handle("GET /v1/resources/{resource}/access", handlers.NewSimulatedResourceHandler(handlers.SimulatedResourceConfig{
		GetEvaluator: func() handlers.AccessEvaluator { return allowEval },
		Forensics:    forensics,
		GatewayID:    "gw-test",
	}))

	// 1. Allowed request
	req := httptest.NewRequest(http.MethodGet, "/v1/resources/finance-db/access?action=read", nil)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{testPeerCert("spiffe://aegisztna/tenants/tenant-corp/users/alice")},
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp handlers.SimulatedResourceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Status != "allowed" || !resp.Simulated || resp.Resource != "finance-db" || resp.Action != "read" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// 2. Denied request
	allowEval.allow = false
	allowEval.reason = "explicit deny on finance-db"
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req)

	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d: %s", rec2.Code, rec2.Body.String())
	}

	if len(forensics.events) != 2 || forensics.events[0] != "access.allowed" || forensics.events[1] != "access.denied" {
		t.Fatalf("expected [access.allowed access.denied], got %v", forensics.events)
	}
}
