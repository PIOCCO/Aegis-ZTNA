//go:build !linux || privileged

// On Linux this test opens real kernel TUN interfaces (gateway and client), which
// requires CAP_NET_ADMIN, so it is part of the privileged suite:
//
//	go test -tags privileged -exec sudo ./test -run TestEndToEnd_ZTNA_mTLS_And_VPN_PacketTunnel
//
// On other platforms vpn.NewDevice is in-memory and the test always runs.

package test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"aegisztna/internal/api/handlers"
	"aegisztna/internal/crypto"
	"aegisztna/internal/gateway"
	"aegisztna/internal/lease"
	"aegisztna/internal/policy"
	"aegisztna/internal/vpn"
	"aegisztna/pkg/leasetoken"
)

func TestEndToEnd_ZTNA_mTLS_And_VPN_PacketTunnel(t *testing.T) {
	// 1. Generate Root CA and Server TLS Certificate
	ca, err := crypto.NewCA("AegisZTNA Test Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	serverKP, err := ca.IssueServerCertificate(crypto.ServerOptions{
		CommonName: "127.0.0.1",
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		Validity:   24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	serverTLSCert, _ := tls.X509KeyPair(serverKP.CertPEM, serverKP.KeyPEM)

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Certificate)

	// 2. Configure Dynamic Listeners
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	httpAddr := httpLn.Addr().String()
	_ = httpLn.Close()

	udpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	udpAddr := udpLn.LocalAddr().String()
	_ = udpLn.Close()

	// 3. Configure Policy Engine
	engine := policy.NewMemoryEngine()
	engine.AddRule(&policy.Rule{
		ID:       "pol-devops-vpn",
		TenantID: "tenant-cloud",
		Subject:  "*",
		Resource: "vpn-control",
		Action:   "connect",
		Effect:   policy.EffectAllow,
		Priority: 10,
	})
	evaluator := policy.NewAccessEvaluator(engine)

	// 4. Instantiate hardened Gateway with VPN Data Plane enabled
	gwCfg := gateway.DefaultConfig()
	gwCfg.ListenAddress = httpAddr
	gwCfg.ServerCertificates = []tls.Certificate{serverTLSCert}
	gwCfg.ClientCAs = clientCAs
	gwCfg.EnableVPNTunnel = true
	gwCfg.VPNTunnelEndpoint = udpAddr
	gwCfg.VPNCIDR = "10.8.0.0/24"
	gwCfg.VPNDeviceName = "aegis-gw-e2e"

	leaseMgr, err := lease.NewManager(lease.ManagerConfig{
		DefaultLeaseTTL:      15 * time.Minute,
		MaxRevocationLatency: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("create lease manager: %v", err)
	}
	gwCfg.LeaseManager = leaseMgr
	gwCfg.ControlPlanePublicKey = leaseMgr.PublicKey()
	gwCfg.GatewayID = "gw-e2e-node"

	gwServer, err := gateway.NewServer(gwCfg)
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	gwServer.SetAccessEvaluator(evaluator)

	go func() {
		_ = gwServer.Start()
	}()
	time.Sleep(100 * time.Millisecond)
	t.Cleanup(func() { _ = gwServer.Close() })

	// 5. Issue Client mTLS Certificate with SPIFFE SAN URI
	clientKP, err := ca.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "alice@tenant-cloud",
		TenantID:   "tenant-cloud",
		UserID:     "user-alice",
		DeviceID:   "dev-workstation-01",
		Validity:   12 * time.Hour,
	})
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}
	clientTLSCert, _ := tls.X509KeyPair(clientKP.CertPEM, clientKP.KeyPEM)

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(ca.Certificate)

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{clientTLSCert},
				RootCAs:      rootCAs,
			},
		},
	}

	// -----------------------------------------------------------------
	// STEP 1: Control-Plane Session Establishment via mTLS
	// -----------------------------------------------------------------
	sessionURL := "https://" + httpAddr + "/v1/session?resource=vpn-control&action=connect"
	resp, err := httpClient.Get(sessionURL)
	if err != nil {
		t.Fatalf("mTLS session request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(body))
	}

	var sessResp handlers.SessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sessResp); err != nil {
		t.Fatalf("decode session response: %v", err)
	}

	if sessResp.Status != "authenticated" {
		t.Fatalf("expected status authenticated, got %s", sessResp.Status)
	}
	if sessResp.Identity == nil || sessResp.Identity.UserID != "user-alice" {
		t.Fatalf("expected identity user-alice, got %+v", sessResp.Identity)
	}
	if sessResp.SessionID == "" || sessResp.VirtualIP == "" || sessResp.TunnelKeyHex == "" {
		t.Fatalf("missing tunnel credentials in session response: %+v", sessResp)
	}
	if sessResp.LeaseToken == "" {
		t.Fatalf("expected signed authorization lease in response, got empty")
	}
	decodedLease, err := leasetoken.Decode(sessResp.LeaseToken)
	if err != nil {
		t.Fatalf("decode lease token: %v", err)
	}
	if err := decodedLease.Verify(leaseMgr.PublicKey(), sessResp.Identity.FingerprintSHA256, time.Now()); err != nil {
		t.Fatalf("verify signed authorization lease: %v", err)
	}
	if !decodedLease.Allows("vpn-control", "connect") {
		t.Fatalf("expected lease to allow vpn-control:connect")
	}

	// -----------------------------------------------------------------
	// STEP 2: Establish Data-Plane UDP Packet Tunnel
	// -----------------------------------------------------------------
	clientKey, err := hex.DecodeString(sessResp.TunnelKeyHex)
	if err != nil || len(clientKey) != 32 {
		t.Fatalf("invalid tunnel key: %v", err)
	}

	clientVIP := net.ParseIP(sessResp.VirtualIP)
	gatewayVIP := net.ParseIP(sessResp.GatewayVirtualIP)

	clientDev, err := vpn.NewDevice(vpn.DefaultConfig("aegis-cli-e2e", clientVIP))
	if err != nil {
		t.Fatalf("create client TUN: %v", err)
	}
	defer clientDev.Close()

	clientTunnel, err := vpn.NewTunnelClient(
		clientDev,
		sessResp.SessionID,
		clientKey,
		clientVIP,
		sessResp.TunnelEndpoint,
	)
	if err != nil {
		t.Fatalf("create tunnel client: %v", err)
	}
	defer clientTunnel.Close()
	clientTunnel.Start()

	// -----------------------------------------------------------------
	// STEP 3: Transmit Real Encrypted IPv4 Packet Across Tunnel
	// -----------------------------------------------------------------
	pingPayload := []byte("ZERO-TRUST-ENCRYPTED-PACKET-PAYLOAD")
	clientPkt := vpn.BuildTestIPv4Packet(clientVIP, gatewayVIP, pingPayload)

	if err := clientTunnel.SendPacket(clientPkt); err != nil {
		t.Fatalf("send packet over tunnel failed: %v", err)
	}

	// Gateway SessionManager should show active session
	if gwServer.SessionManager().ActiveCount() != 1 {
		t.Fatalf("expected 1 active session in gateway, got %d", gwServer.SessionManager().ActiveCount())
	}

	// -----------------------------------------------------------------
	// STEP 4: Gateway Lifecycle - DRAINING State Rejects New Sessions
	// -----------------------------------------------------------------
	if err := gwServer.Drain(); err != nil {
		t.Fatalf("failed to drain gateway: %v", err)
	}

	respDraining, err := httpClient.Get(sessionURL)
	if err != nil {
		t.Fatalf("request during draining failed: %v", err)
	}
	defer respDraining.Body.Close()

	if respDraining.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when DRAINING, got %d", respDraining.StatusCode)
	}

	// -----------------------------------------------------------------
	// STEP 5: Local Gateway Lease Enforcement & Revocation Synchronization
	// -----------------------------------------------------------------
	_, err = gwServer.LeaseCache().RegisterLease(sessResp.LeaseToken, sessResp.Identity.FingerprintSHA256)
	if err != nil {
		t.Fatalf("register lease in local gateway cache: %v", err)
	}

	allowed, _, err := gwServer.LeaseCache().CheckAccess(sessResp.VirtualIP, "vpn-control", "connect")
	if err != nil || !allowed {
		t.Fatalf("expected local lease check to succeed, got %v", err)
	}

	// Centrally revoke lease in Lease Manager
	_ = leaseMgr.RevokeLease(decodedLease.LeaseID, "compliance violation")

	// Trigger NodeAgent sync
	evicted := gwServer.NodeAgent().SyncOnce()
	if evicted != 1 {
		t.Fatalf("expected NodeAgent to evict 1 lease, got %d", evicted)
	}

	// Local check MUST immediately fail-closed without network calls
	allowedAfter, _, _ := gwServer.LeaseCache().CheckAccess(sessResp.VirtualIP, "vpn-control", "connect")
	if allowedAfter {
		t.Fatalf("SECURITY VIOLATION: revoked lease was still authorized in gateway cache!")
	}

	// SessionManager must have flushed the session
	if gwServer.SessionManager().ActiveCount() != 0 {
		t.Fatalf("expected 0 active sessions after revocation sync, got %d", gwServer.SessionManager().ActiveCount())
	}
}
