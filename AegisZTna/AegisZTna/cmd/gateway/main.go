// Command gateway starts the AegisZTNA mutual-TLS control plane and VPN data plane.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"aegisztna/internal/crypto"
	"aegisztna/internal/database"
	"aegisztna/internal/dataplane/p4"
	"aegisztna/internal/forensic"
	"aegisztna/internal/gateway"
	"aegisztna/internal/identity"
	"aegisztna/internal/lease"
	"aegisztna/internal/policy"
)

func main() {
	addr := flag.String("listen", ":8443", "HTTPS mTLS control plane listen address")
	tunnelAddr := flag.String("tunnel", ":8444", "UDP VPN data tunnel listen address")
	enableVPN := flag.Bool("enable-vpn", true, "enable Layer-3 UDP packet tunnel")
	cidr := flag.String("cidr", "10.8.0.0/24", "virtual network CIDR pool for client leases")
	tunName := flag.String("tun-name", "aegis0", "TUN interface name")
	certFile := flag.String("cert", "certs/gateway.crt", "gateway certificate")
	keyFile := flag.String("key", "certs/gateway.key", "gateway private key")
	caFile := flag.String("ca", "certs/ca.crt", "CA certificate used to verify clients")
	autoGen := flag.Bool("auto-certs", false, "automatically generate self-signed CA and server/client certs for testing if missing")
	gatewayID := flag.String("gateway-id", defaultGatewayID(), "unique gateway node identifier")
	leaseKeyPath := flag.String("lease-key", "", "path to hex-encoded Ed25519 private key for signing authorization leases")
	leaseTTL := flag.Duration("lease-ttl", 15*time.Minute, "authorization lease TTL")
	policyFile := flag.String("policy-file", "", "path to JSON file containing tenant access policies")
	devAllowVPN := flag.Bool("dev-allow-vpn", false, "seed a development allow policy for tenant-corp vpn-control:connect when no policy file is provided")
	enableForensics := flag.Bool("enable-forensics", true, "enable forensic evidence ingestion endpoints")
	forensicsAPIURL := flag.String("forensics-api-url", "", "optional external AEGIS Digital Forensics API URL (e.g. http://127.0.0.1:8000)")
	forensicsAPIKey := flag.String("forensics-api-key", "", "optional X-API-Key for external forensics API (or set AEGIS_FORENSICS_API_KEY)")
	dbDriver := flag.String("db-driver", "", "optional database/sql driver name (e.g. postgres)")
	dbDSN := flag.String("db-dsn", "", "optional database connection string")
	p4BridgeURL := flag.String("p4-bridge-url", "", "optional P4Runtime HTTP bridge URL for post-decryption PEP enforcement")
	p4DeviceID := flag.Uint64("p4-device-id", 0, "P4Runtime target device ID")
	p4IngressPort := flag.Uint("p4-ingress-port", 1, "P4 switch ingress port connected to gateway TUN")
	flag.Parse()

	if *autoGen {
		if err := ensureTestCertificates(*caFile, *certFile, *keyFile); err != nil {
			log.Fatalf("generate test certificates: %v", err)
		}
	}

	serverCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load gateway certificate: %v", err)
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatalf("read client CA: %v", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		log.Fatal("CA file contains no valid certificates")
	}

	store, dbCleanup, err := initStore(*dbDriver, *dbDSN)
	if err != nil {
		log.Fatalf("initialize data store: %v", err)
	}
	defer dbCleanup()

	pdp := policy.NewPDP()
	if *policyFile != "" {
		count, err := loadPoliciesFromFile(pdp, *policyFile)
		if err != nil {
			log.Fatalf("load policy file: %v", err)
		}
		log.Printf("[INFO] Loaded %d Zero Trust access policies from %s", count, *policyFile)
	} else if *devAllowVPN || *autoGen {
		log.Println("[WARN] Seeding development allow rule for tenant-corp (vpn-control:connect). Do not use -auto-certs/-dev-allow-vpn in production.")
		_ = pdp.LoadPolicy(&policy.Policy{
			ID:       "pol-dev-vpn-allow",
			TenantID: "tenant-corp",
			Name:     "Development VPN Control Access",
			Subject:  "*",
			Resource: "vpn-control",
			Action:   "connect",
			Effect:   policy.EffectAllow,
			Priority: 100,
		})
	} else {
		log.Println("[INFO] Deny-by-default policy engine active (no policy file loaded; all access denied until policies are configured)")
	}
	pep := policy.NewPEP(pdp, store)

	signerKey, err := loadOrCreateLeaseKey(*leaseKeyPath, *autoGen)
	if err != nil {
		log.Fatalf("initialize lease signing key: %v", err)
	}

	leaseMgr, err := lease.NewManager(lease.ManagerConfig{
		SignerKey:            signerKey,
		DefaultLeaseTTL:      *leaseTTL,
		MaxRevocationLatency: 30 * time.Second,
		Store:                store,
	})
	if err != nil {
		log.Fatalf("initialize lease manager: %v", err)
	}

	cfg := gateway.DefaultConfig()
	cfg.ListenAddress = *addr
	cfg.ServerCertificates = []tls.Certificate{serverCert}
	cfg.ClientCAs = clientCAs
	cfg.RevocationStore = identity.NewRevocationStore()
	cfg.EnableVPNTunnel = *enableVPN
	cfg.VPNTunnelEndpoint = *tunnelAddr
	cfg.VPNCIDR = *cidr
	cfg.VPNDeviceName = *tunName
	cfg.GatewayID = *gatewayID
	cfg.LeaseManager = leaseMgr
	cfg.ControlPlanePublicKey = leaseMgr.PublicKey()

	var extForwarder *forensic.ExternalForwarder
	var forensicIngestor *forensic.Ingestor
	if *enableForensics {
		evidenceStore := forensic.NewMemoryEvidenceStore()
		var forensicSigner *forensic.Signer
		if s, err := forensic.NewSigner(*gatewayID+"-forensic", signerKey); err == nil {
			forensicSigner = s
		}
		ingestor := forensic.NewIngestor(evidenceStore, forensicSigner)
		forensicIngestor = ingestor
		if *forensicsAPIURL != "" {
			apiKey := *forensicsAPIKey
			if apiKey == "" {
				apiKey = os.Getenv("AEGIS_FORENSICS_API_KEY")
			}
			fwd, err := forensic.NewExternalForwarder(forensic.ExternalForwarderConfig{
				Endpoint: *forensicsAPIURL,
				APIKey:   apiKey,
			})
			if err != nil {
				log.Printf("[WARN] Invalid -forensics-api-url (%s): %v", *forensicsAPIURL, err)
			} else {
				extForwarder = fwd
				ingestor.SetExternalForwarder(fwd)
				log.Printf("[INFO] External Digital Forensics forwarder enabled -> %s", *forensicsAPIURL)
			}
		}
		cfg.ForensicIngestor = ingestor
	}

	srv, err := gateway.NewServer(cfg)
	if err != nil {
		log.Fatalf("initialize gateway: %v", err)
	}
	srv.SetAccessEvaluator(pep)

	if sm := srv.SessionManager(); sm != nil && *p4BridgeURL != "" {
		p4Ctrl, err := p4.NewHTTPBridgeController(*p4BridgeURL, *p4DeviceID, 3*time.Second)
		if err != nil {
			log.Fatalf("initialize P4 bridge controller: %v", err)
		}
		sm.SetLifecycleHook(p4.NewPEPSync(p4Ctrl, uint16(*p4IngressPort)))
		log.Printf("[INFO] P4 data-plane PEP sync enabled (bridge=%s, device=%d, ingress_port=%d)", *p4BridgeURL, *p4DeviceID, *p4IngressPort)
	}

	// Setup graceful shutdown signal trap
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		log.Printf("[INFO] Received signal %v. Transitioning gateway to DRAINING...", sig)
		if forensicIngestor != nil {
			forensicIngestor.RecordGatewayEvent(context.Background(), "gateway-system", *gatewayID, "gateway.draining", map[string]interface{}{
				"signal":     sig.String(),
				"gateway_id": *gatewayID,
			})
		}
		_ = srv.Drain()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		log.Println("[INFO] Shutting down gateway listeners and tunnels...")
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("[WARN] Gateway shutdown error: %v", err)
		} else {
			log.Println("[INFO] Gateway terminated cleanly.")
		}
		if extForwarder != nil {
			extForwarder.Close(ctx)
		}
		os.Exit(0)
	}()

	log.Printf("[INFO] AegisZTNA Gateway (%s) mTLS Control Plane listening on HTTPS %s (TLS 1.3 mTLS)", *gatewayID, *addr)
	if *enableVPN {
		log.Printf("[INFO] AegisZTNA VPN Data Plane listening on UDP %s (Subnet %s)", *tunnelAddr, *cidr)
	}
	log.Printf("[INFO] Gateway lifecycle state: %s", srv.Lifecycle().State())

	if forensicIngestor != nil {
		forensicIngestor.RecordGatewayEvent(context.Background(), "gateway-system", *gatewayID, "gateway.started", map[string]interface{}{
			"gateway_id":  *gatewayID,
			"listen_addr": *addr,
			"tunnel_addr": *tunnelAddr,
			"vpn_enabled": *enableVPN,
			"cidr":        *cidr,
		})
	}

	if err := srv.Start(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func defaultGatewayID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "gw-local-01"
	}
	return host
}

func initStore(driver, dsn string) (database.Store, func(), error) {
	if driver == "" && dsn == "" {
		return database.NewMemoryStore(), func() {}, nil
	}
	if driver == "" || dsn == "" {
		return nil, nil, fmt.Errorf("both -db-driver and -db-dsn must be provided together")
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("open sql database: %w", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("ping sql database: %w", err)
	}
	return database.NewSQLStore(db), func() { _ = db.Close() }, nil
}

func loadPoliciesFromFile(pdp *policy.PDP, path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var policies []*policy.Policy
	if err := json.Unmarshal(data, &policies); err != nil {
		return 0, fmt.Errorf("parse policy JSON: %w", err)
	}
	for _, pol := range policies {
		if err := pdp.LoadPolicy(pol); err != nil {
			return 0, fmt.Errorf("load policy %q: %w", pol.ID, err)
		}
	}
	return len(policies), nil
}

func loadOrCreateLeaseKey(path string, allowCreate bool) (ed25519.PrivateKey, error) {
	if path == "" {
		if !allowCreate {
			log.Println("[WARN] No -lease-key provided; using an ephemeral Ed25519 lease signing key (leases will not survive restart)")
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	}

	raw, err := os.ReadFile(path)
	if err == nil {
		decoded, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(decoded) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(decoded), nil
		}
		if len(raw) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(raw), nil
		}
		return nil, fmt.Errorf("invalid Ed25519 lease key in %s", path)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if !allowCreate {
		return nil, fmt.Errorf("lease key file %s does not exist (pass -auto-certs to generate in dev)", path)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(priv)), 0600); err != nil {
		return nil, err
	}
	return priv, nil
}

func ensureTestCertificates(caPath, certPath, keyPath string) error {
	if fileExists(caPath) && fileExists(certPath) && fileExists(keyPath) {
		return nil
	}

	_ = os.MkdirAll(filepath.Dir(caPath), 0700)
	_ = os.MkdirAll(filepath.Dir(certPath), 0700)

	log.Println("[INFO] Generating ephemeral test CA and server certificates...")
	ca, err := crypto.NewCA("AegisZTNA Root CA", 365*24*time.Hour)
	if err != nil {
		return err
	}
	if err := os.WriteFile(caPath, ca.CertPEM, 0644); err != nil {
		return err
	}

	serverKP, err := ca.IssueServerCertificate(crypto.ServerOptions{
		CommonName: "localhost",
		DNSNames:   []string{"localhost", "127.0.0.1"},
		Validity:   90 * 24 * time.Hour,
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, serverKP.CertPEM, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, serverKP.KeyPEM, 0600); err != nil {
		return err
	}

	clientDir := filepath.Dir(certPath)
	clientKP, err := ca.IssueClientCertificate(crypto.ClientOptions{
		CommonName: "dev-operator@tenant-corp",
		TenantID:   "tenant-corp",
		UserID:     "user-101",
		DeviceID:   "dev-mac-01",
		Validity:   30 * 24 * time.Hour,
	})
	if err == nil {
		_ = os.WriteFile(filepath.Join(clientDir, "client.crt"), clientKP.CertPEM, 0644)
		_ = os.WriteFile(filepath.Join(clientDir, "client.key"), clientKP.KeyPEM, 0600)
	}

	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
