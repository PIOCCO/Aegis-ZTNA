package gateway_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"aegisztna/internal/crypto"
	"aegisztna/internal/gateway"
	"aegisztna/internal/identity"
)

func setupTestGateway(t *testing.T) (*gateway.Server, string, *crypto.CertificateAuthority, *identity.RevocationStore) {
	ca, err := crypto.NewCA("AegisZTNA Test CA", time.Hour)
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	serverKP, err := ca.IssueServerCertificate(crypto.ServerOptions{
		CommonName: "127.0.0.1",
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		Validity:   time.Hour,
	})
	if err != nil {
		t.Fatalf("failed to issue server cert: %v", err)
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Certificate)

	revStore := identity.NewRevocationStore()

	// Find random free port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tlsCert, err := tls.X509KeyPair(serverKP.CertPEM, serverKP.KeyPEM)
	if err != nil {
		t.Fatalf("load cert failed: %v", err)
	}

	cfg := gateway.DefaultConfig()
	cfg.ListenAddress = addr
	cfg.ServerCertificates = []tls.Certificate{tlsCert}
	cfg.ClientCAs = clientCAs
	cfg.RevocationStore = revStore

	srv, err := gateway.NewServer(cfg)
	if err != nil {
		t.Fatalf("create server failed: %v", err)
	}

	go func() {
		_ = srv.Start()
	}()

	// Wait for server to start
	time.Sleep(150 * time.Millisecond)

	t.Cleanup(func() {
		_ = srv.Close()
	})

	return srv, addr, ca, revStore
}

func TestGateway_mTLS_Success(t *testing.T) {
	_, addr, ca, _ := setupTestGateway(t)

	clientKP, err := ca.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "bob@tenant-alpha",
		TenantID:   "tenant-alpha",
		UserID:     "user-bob",
		DeviceID:   "dev-bob-laptop",
	})
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}

	clientTLSCert, err := tls.X509KeyPair(clientKP.CertPEM, clientKP.KeyPEM)
	if err != nil {
		t.Fatalf("client cert load: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{clientTLSCert},
				RootCAs:      roots,
			},
		},
	}

	resp, err := client.Get("https://" + addr + "/v1/session")
	if err != nil {
		t.Fatalf("mTLS request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(body))
	}

	// Verify Security Headers
	if h := resp.Header.Get("Strict-Transport-Security"); h == "" {
		t.Errorf("missing Strict-Transport-Security header")
	}
	if h := resp.Header.Get("X-Content-Type-Options"); h != "nosniff" {
		t.Errorf("expected nosniff, got %q", h)
	}
	if h := resp.Header.Get("X-Frame-Options"); h != "DENY" {
		t.Errorf("expected DENY, got %q", h)
	}

	var sessionResp gateway.SessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sessionResp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if sessionResp.Status != "authenticated" {
		t.Errorf("expected status authenticated, got %s", sessionResp.Status)
	}
	if sessionResp.Identity == nil || sessionResp.Identity.TenantID != "tenant-alpha" {
		t.Errorf("expected tenant-alpha, got %+v", sessionResp.Identity)
	}
}

func TestGateway_mTLS_RevokedCertificate(t *testing.T) {
	_, addr, ca, revStore := setupTestGateway(t)

	clientKP, err := ca.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "revoked-user@tenant-alpha",
		TenantID:   "tenant-alpha",
		UserID:     "user-revoked",
	})
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}

	// Revoke the certificate
	if err := revStore.Revoke(clientKP.Certificate.SerialNumber, "key compromised", "sec-admin"); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}

	clientTLSCert, err := tls.X509KeyPair(clientKP.CertPEM, clientKP.KeyPEM)
	if err != nil {
		t.Fatalf("client cert load: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{clientTLSCert},
				RootCAs:      roots,
			},
		},
	}

	resp, err := client.Get("https://" + addr + "/v1/session")
	// Because of VerifyPeerCertificate, the TLS handshake or the HTTP response should fail
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("expected request to fail with revoked cert, got HTTP %d", resp.StatusCode)
		}
	}
}

func TestGateway_UntrustedCA(t *testing.T) {
	_, addr, _, _ := setupTestGateway(t)

	// Create an untrusted rogue CA
	rogueCA, err := crypto.NewCA("Rogue CA", time.Hour)
	if err != nil {
		t.Fatalf("create rogue CA: %v", err)
	}

	rogueClientKP, err := rogueCA.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "hacker@evil.com",
	})
	if err != nil {
		t.Fatalf("issue rogue cert: %v", err)
	}

	rogueTLSCert, err := tls.X509KeyPair(rogueClientKP.CertPEM, rogueClientKP.KeyPEM)
	if err != nil {
		t.Fatalf("load rogue cert: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // skip server verification to isolate client verification failure
				Certificates:       []tls.Certificate{rogueTLSCert},
			},
		},
	}

	_, err = client.Get("https://" + addr + "/v1/session")
	if err == nil {
		t.Fatalf("expected mTLS handshake to fail for untrusted client certificate, but it succeeded")
	}
}
