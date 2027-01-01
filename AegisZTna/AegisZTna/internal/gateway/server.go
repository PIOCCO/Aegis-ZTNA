package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"aegisztna/internal/api/handlers"
	"aegisztna/internal/gateway/agent"
	"aegisztna/internal/gateway/cache"
	"aegisztna/internal/identity"
	"aegisztna/internal/session"
	"aegisztna/internal/vpn"
)

// Version represents the AegisZTNA server build version.
const Version = "1.0.0"

// SessionResponse aliases handlers.SessionResponse for backward compatibility.
type SessionResponse = handlers.SessionResponse

// AccessEvaluator aliases handlers.AccessEvaluator for backward compatibility.
type AccessEvaluator = handlers.AccessEvaluator

// Server represents the hardened AegisZTNA mTLS Gateway.
type Server struct {
	cfg            Config
	httpSrv        *http.Server
	mux            *http.ServeMux
	lifecycle      *LifecycleManager
	sessionManager *session.SessionManager
	tunnelServer   *vpn.TunnelServer
	tunDevice      vpn.Device
	leaseCache     *cache.LeaseCache
	nodeAgent      *agent.NodeAgent
	evaluator      AccessEvaluator
	mu             sync.RWMutex
}

// NewServer initializes a hardened AegisZTNA mTLS Gateway.
func NewServer(cfg Config) (*Server, error) {
	if len(cfg.ServerCertificates) == 0 {
		return nil, errors.New("at least one server certificate is required")
	}
	if cfg.ClientCAs == nil {
		return nil, errors.New("client CA pool is required for mTLS")
	}
	if cfg.RevocationStore == nil {
		cfg.RevocationStore = identity.NewRevocationStore()
	}

	lm := NewLifecycleManager()
	mux := http.NewServeMux()
	s := &Server{
		cfg:       cfg,
		mux:       mux,
		lifecycle: lm,
	}

	// Initialize local lease cache if control plane public key is provided
	if len(cfg.ControlPlanePublicKey) > 0 {
		s.leaseCache = cache.NewLeaseCache(cfg.ControlPlanePublicKey)
	}

	// Initialize VPN Data Plane if requested
	if cfg.EnableVPNTunnel {
		ipam, err := session.NewIPAllocator(cfg.VPNCIDR)
		if err != nil {
			return nil, fmt.Errorf("initialize IPAM: %w", err)
		}
		s.sessionManager = session.NewSessionManager(ipam, 24*time.Hour)

		devCfg := vpn.DefaultConfig(cfg.VPNDeviceName, ipam.GatewayIP())
		tunDev, err := vpn.NewDevice(devCfg)
		if err != nil {
			return nil, fmt.Errorf("create TUN device: %w", err)
		}
		s.tunDevice = tunDev

		tunSrv, err := vpn.NewTunnelServer(tunDev, s.sessionManager, cfg.VPNTunnelEndpoint)
		if err != nil {
			_ = tunDev.Close()
			return nil, fmt.Errorf("create VPN tunnel server: %w", err)
		}
		s.tunnelServer = tunSrv
	}

	// Initialize NodeAgent if synchronization provider is available
	if syncProvider, ok := cfg.LeaseManager.(agent.ControlPlaneSync); ok && s.leaseCache != nil {
		s.nodeAgent = agent.NewNodeAgent(agent.Config{
			NodeID:      cfg.GatewayID,
			Cache:       s.leaseCache,
			SessionMgr:  s.sessionManager,
			ControlSync: syncProvider,
		})
	}

	s.registerRoutes()

	rateLimiter := NewRateLimiter(cfg.RateLimitRequests, cfg.RateLimitWindow)
	handler := CorrelationID(RecoveryMiddleware(rateLimiter.Middleware(RequestLogger(SecurityHeaders(mux)))))

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: cfg.ServerCertificates,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    cfg.ClientCAs,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("no verified certificate chain presented")
			}
			leaf := verifiedChains[0][0]
			return cfg.RevocationStore.ValidateCertificate(leaf)
		},
	}

	s.httpSrv = &http.Server{
		Addr:              cfg.ListenAddress,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	return s, nil
}

// Lifecycle returns the gateway's lifecycle manager.
func (s *Server) Lifecycle() *LifecycleManager {
	return s.lifecycle
}

// SessionManager returns the session manager instance, if VPN data-plane is enabled.
func (s *Server) SessionManager() *session.SessionManager {
	return s.sessionManager
}

// TunnelServer returns the VPN tunnel server instance, if enabled.
func (s *Server) TunnelServer() *vpn.TunnelServer {
	return s.tunnelServer
}

// LeaseCache returns the local authorization lease cache if configured.
func (s *Server) LeaseCache() *cache.LeaseCache {
	return s.leaseCache
}

// NodeAgent returns the background node synchronization agent if running.
func (s *Server) NodeAgent() *agent.NodeAgent {
	return s.nodeAgent
}

// SetAccessEvaluator configures the policy decision hook for the gateway.
func (s *Server) SetAccessEvaluator(eval AccessEvaluator) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evaluator = eval
}

func (s *Server) getEvaluator() AccessEvaluator {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.evaluator
}

func (s *Server) registerRoutes() {
	s.mux.Handle("GET /v1/health", handlers.NewHealthHandler(s.lifecycle, Version))
	s.mux.Handle("GET /v1/gateway/status", handlers.NewStatusHandler(s.lifecycle, Version))

	var forensicRec handlers.ForensicRecorder
	if rec, ok := s.cfg.ForensicIngestor.(handlers.ForensicRecorder); ok {
		forensicRec = rec
	}

	if s.tunnelServer != nil && forensicRec != nil {
		gwID := s.cfg.GatewayID
		s.tunnelServer.SetSecurityEventHook(func(tenantID, eventType string, details map[string]interface{}) {
			forensicRec.RecordGatewayEvent(context.Background(), tenantID, gwID, eventType, details)
		})
	}

	sessionHandler := handlers.NewSessionHandlerWithConfig(handlers.SessionHandlerConfig{
		Lifecycle:       s.lifecycle,
		RevocationStore: s.cfg.RevocationStore,
		GetEvaluator:    s.getEvaluator,
		SessionManager:  s.sessionManager,
		LeaseIssuer:     s.cfg.LeaseManager,
		Scheduler:       s.cfg.Scheduler,
		Forensics:       forensicRec,
		TunnelEndpoint:  s.cfg.VPNTunnelEndpoint,
		Version:         Version,
		GatewayID:       s.cfg.GatewayID,
	})

	s.mux.Handle("GET /v1/session", sessionHandler)
	s.mux.Handle("POST /v1/session", sessionHandler)

	simResourceHandler := handlers.NewSimulatedResourceHandler(handlers.SimulatedResourceConfig{
		RevocationStore: s.cfg.RevocationStore,
		GetEvaluator:    s.getEvaluator,
		Forensics:       forensicRec,
		GatewayID:       s.cfg.GatewayID,
	})
	s.mux.Handle("GET /v1/resources/{resource}/access", simResourceHandler)
	s.mux.Handle("POST /v1/resources/{resource}/access", simResourceHandler)

	if s.cfg.ForensicIngestor != nil {
		s.cfg.ForensicIngestor.RegisterRoutes(s.mux)
	}
}

// Start begins listening on the configured TLS address and starts the data tunnel if enabled.
func (s *Server) Start() error {
	if err := s.lifecycle.Transition(StateRunning, "server listening"); err != nil {
		return err
	}

	if s.nodeAgent != nil {
		s.nodeAgent.Start(context.Background())
	}

	if s.tunnelServer != nil {
		s.tunnelServer.Start()
	}

	err := s.httpSrv.ListenAndServeTLS("", "")
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		_ = s.lifecycle.Transition(StateFailed, err.Error())
		return err
	}
	return nil
}

// Drain transitions the gateway to DRAINING state to prevent new sessions.
func (s *Server) Drain() error {
	return s.lifecycle.Transition(StateDraining, "draining active connections")
}

// Shutdown gracefully stops the gateway server and transitions lifecycle to TERMINATED.
func (s *Server) Shutdown(ctx context.Context) error {
	_ = s.lifecycle.Transition(StateTerminating, "graceful shutdown initiated")
	if s.nodeAgent != nil {
		s.nodeAgent.Stop()
	}
	if s.tunnelServer != nil {
		_ = s.tunnelServer.Close()
	}
	err := s.httpSrv.Shutdown(ctx)
	_ = s.lifecycle.Transition(StateTerminated, "server halted")
	return err
}

// Close immediately closes the gateway server and transitions lifecycle to TERMINATED.
func (s *Server) Close() error {
	_ = s.lifecycle.Transition(StateTerminating, "forced close initiated")
	if s.nodeAgent != nil {
		s.nodeAgent.Stop()
	}
	if s.tunnelServer != nil {
		_ = s.tunnelServer.Close()
	}
	err := s.httpSrv.Close()
	_ = s.lifecycle.Transition(StateTerminated, "server closed")
	return err
}
