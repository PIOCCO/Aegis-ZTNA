package gateway

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"

	"aegisztna/internal/api/handlers"
	"aegisztna/internal/identity"
)

// Config holds all parameters required to instantiate an AegisZTNA mTLS Gateway.
type Config struct {
	ListenAddress      string
	ServerCertificates []tls.Certificate
	ClientCAs          *x509.CertPool
	RevocationStore    *identity.RevocationStore
	ReadHeaderTimeout  time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
	RateLimitRequests  int
	RateLimitWindow    time.Duration

	// VPN Data Plane settings
	EnableVPNTunnel   bool
	VPNTunnelEndpoint string // UDP listen address for packet tunnel (e.g. ":8444")
	VPNCIDR           string // Virtual network CIDR (e.g. "10.8.0.0/24")
	VPNDeviceName     string // TUN interface name (e.g. "aegis0")

	// Control Plane & Lease Management
	GatewayID             string
	LeaseManager          handlers.LeaseIssuer
	ControlPlanePublicKey ed25519.PublicKey
	Scheduler             handlers.NodeScheduler

	// Forensic Ingestion
	ForensicIngestor interface {
		RegisterRoutes(mux *http.ServeMux)
	}
}

// DefaultConfig provides secure defaults aligned with Zero Trust principles.
func DefaultConfig() Config {
	return Config{
		ListenAddress:     ":8443",
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		RateLimitRequests: 100,
		RateLimitWindow:   1 * time.Minute,
		RevocationStore:   identity.NewRevocationStore(),

		// VPN Defaults
		EnableVPNTunnel:   false,
		VPNTunnelEndpoint: ":8444",
		VPNCIDR:           "10.8.0.0/24",
		VPNDeviceName:     "aegis0",
	}
}
