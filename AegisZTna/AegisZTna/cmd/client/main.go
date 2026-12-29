// Command client connects to the AegisZTNA mTLS control-plane gateway and initiates the VPN data tunnel.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aegisztna/internal/identity"
	"aegisztna/internal/vpn"
)

type gatewayResponse struct {
	Status                  string                   `json:"status"`
	Identity                *identity.ClientIdentity `json:"identity,omitempty"`
	Message                 string                   `json:"message,omitempty"`
	EvaluatedAt             time.Time                `json:"evaluated_at,omitempty"`
	ServerVersion           string                   `json:"server_version,omitempty"`
	SessionID               string                   `json:"session_id,omitempty"`
	VirtualIP               string                   `json:"virtual_ip,omitempty"`
	GatewayVirtualIP        string                   `json:"gateway_virtual_ip,omitempty"`
	TunnelEndpoint          string                   `json:"tunnel_endpoint,omitempty"`
	TunnelKeyHex            string                   `json:"tunnel_key_hex,omitempty"`
	LeaseToken              string                   `json:"lease_token,omitempty"`
	LeaseExpiresAt          *time.Time               `json:"lease_expires_at,omitempty"`
	MaxRevocationLatencySec int64                    `json:"max_revocation_latency_sec,omitempty"`
}

func main() {
	url := flag.String("url", "https://127.0.0.1:8443/v1/session", "gateway session endpoint")
	certFile := flag.String("cert", "certs/client.crt", "client certificate")
	keyFile := flag.String("key", "certs/client.key", "client private key")
	caFile := flag.String("ca", "certs/ca.crt", "CA certificate used to verify gateway")
	connectTunnel := flag.Bool("tunnel", true, "automatically establish VPN data tunnel after mTLS session authorization")
	sendPing := flag.Bool("ping", true, "send test ICMP/UDP ping packet over tunnel once established")
	flag.Parse()

	clientCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load client certificate: %v", err)
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatalf("read server CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		log.Fatal("CA file contains no valid certificates")
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      roots,
	}
	httpClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}

	log.Printf("[INFO] Authenticating to AegisZTNA Control Plane via TLS 1.3 mTLS: %s", *url)
	resp, err := httpClient.Get(*url)
	if err != nil {
		log.Fatalf("connect to gateway: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatalf("read gateway response: %v", err)
	}

	var result gatewayResponse
	if err := json.Unmarshal(body, &result); err != nil {
		fmt.Printf("HTTP %s: %s\n", resp.Status, body)
		os.Exit(1)
	}

	fmt.Printf("\n=== AegisZTNA Session Authorization ===\n")
	fmt.Printf("HTTP Status:   %s\n", resp.Status)
	fmt.Printf("Auth Status:   %s\n", result.Status)
	fmt.Printf("Message:       %s\n", result.Message)
	if result.Identity != nil {
		fmt.Printf("Canonical ID:  %s\n", result.Identity.CanonicalID())
		fmt.Printf("Tenant ID:     %s\n", result.Identity.TenantID)
		fmt.Printf("User ID:       %s\n", result.Identity.UserID)
		fmt.Printf("Common Name:   %s\n", result.Identity.CommonName)
		fmt.Printf("Fingerprint:   %s\n", result.Identity.FingerprintSHA256)
	}
	if !result.EvaluatedAt.IsZero() {
		fmt.Printf("Evaluated At:  %s\n", result.EvaluatedAt.Format(time.RFC3339))
	}
	if result.LeaseToken != "" {
		fmt.Printf("Lease Token:   %s...\n", result.LeaseToken[:min(24, len(result.LeaseToken))])
		if result.LeaseExpiresAt != nil {
			fmt.Printf("Lease Expires: %s\n", result.LeaseExpiresAt.Format(time.RFC3339))
		}
		if result.MaxRevocationLatencySec > 0 {
			fmt.Printf("Max Revoc Lat: %ds\n", result.MaxRevocationLatencySec)
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		os.Exit(1)
	}

	// If tunnel credentials returned and tunneling enabled, establish Layer-3 tunnel
	if *connectTunnel && result.SessionID != "" && result.TunnelEndpoint != "" {
		fmt.Printf("\n=== Establishing Secure VPN Tunnel ===\n")
		fmt.Printf("Session ID:    %s\n", result.SessionID)
		fmt.Printf("Leased IP:     %s\n", result.VirtualIP)
		fmt.Printf("Gateway IP:    %s\n", result.GatewayVirtualIP)

		// The gateway advertises its UDP bind address (e.g. ":8444"), which has no
		// host. Fill it in from the control-plane host we just authenticated to.
		tunnelEndpoint, err := resolveTunnelEndpoint(result.TunnelEndpoint, *url)
		if err != nil {
			log.Fatalf("invalid tunnel endpoint %q from gateway: %v", result.TunnelEndpoint, err)
		}
		fmt.Printf("Tunnel Remote: %s\n", tunnelEndpoint)

		tunnelKey, err := hex.DecodeString(result.TunnelKeyHex)
		if err != nil || len(tunnelKey) != 32 {
			log.Fatalf("invalid tunnel key received from gateway: %v", err)
		}

		clientVIP := net.ParseIP(result.VirtualIP)
		gatewayVIP := net.ParseIP(result.GatewayVirtualIP)

		tunDev, err := vpn.NewDevice(vpn.DefaultConfig("aegis-tun", clientVIP))
		if err != nil {
			log.Fatalf("create TUN interface: %v", err)
		}
		defer tunDev.Close()

		tunnelClient, err := vpn.NewTunnelClient(
			tunDev,
			result.SessionID,
			tunnelKey,
			clientVIP,
			tunnelEndpoint,
		)
		if err != nil {
			log.Fatalf("create tunnel client: %v", err)
		}
		defer tunnelClient.Close()
		tunnelClient.Start()

		log.Printf("[INFO] VPN Tunnel Established! Routing traffic through %s (Virtual IP: %s)", tunDev.Name(), clientVIP)

		if *sendPing {
			pingPayload := []byte("AEGIS-ZTNA-PING")
			pkt := vpn.BuildTestIPv4Packet(clientVIP, gatewayVIP, pingPayload)
			if err := tunnelClient.SendPacket(pkt); err != nil {
				log.Printf("[WARN] Failed to send ping test packet: %v", err)
			} else {
				log.Printf("[INFO] Sent authenticated and encrypted IPv4 test packet to gateway (%s -> %s)", clientVIP, gatewayVIP)
			}
		}

		// Keep tunnel running until interrupted
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		log.Println("[INFO] Press Ctrl+C to terminate VPN tunnel session...")
		<-sigCh
		log.Println("[INFO] Disconnecting VPN tunnel and shutting down interface...")
	}
}

// resolveTunnelEndpoint returns a dialable host:port for the VPN data tunnel.
//
// A gateway behind a load balancer or NAT only knows its bind address, so it may
// advertise a port with no host (":8444") or an unspecified one ("0.0.0.0:8444").
// Neither can be used as a UDP destination (Windows rejects it; elsewhere it would
// silently target the local machine). In that case the host of the session URL is
// used: it is the endpoint the client has already verified over mTLS.
func resolveTunnelEndpoint(endpoint, sessionURL string) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", err
	}
	if port == "" {
		return "", fmt.Errorf("missing port")
	}
	if host != "" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsUnspecified() {
			return endpoint, nil
		}
	}
	u, err := neturl.Parse(sessionURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("cannot derive tunnel host from session URL %q", sessionURL)
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}
