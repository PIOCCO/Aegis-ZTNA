package handlers

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"aegisztna/internal/api/response"
	"aegisztna/internal/identity"
	"aegisztna/internal/orchestration"
	"aegisztna/internal/session"
	"aegisztna/pkg/leasetoken"
)

// LifecycleChecker defines methods needed to evaluate whether the gateway can accept client sessions.
type LifecycleChecker interface {
	CanAcceptSessions() bool
	StateName() string
}

// LeaseIssuer defines the contract for issuing cryptographically signed authorization leases.
type LeaseIssuer interface {
	IssueLease(
		id *identity.ClientIdentity,
		virtualIP string,
		gatewayID string,
		allowedResources []leasetoken.ResourceRule,
		policyID string,
		ttl time.Duration,
	) (*leasetoken.AuthorizationLease, error)
}

// NodeScheduler schedules an optimal gateway node for an authorized session.
type NodeScheduler interface {
	ScheduleGateway(tenantID, preferredRegion string) (*orchestration.GatewayNode, error)
}

// SessionResponse defines the structured response returned upon session establishment.
type SessionResponse struct {
	Status                  string                   `json:"status"`
	Identity                *identity.ClientIdentity `json:"identity,omitempty"`
	Message                 string                   `json:"message,omitempty"`
	EvaluatedAt             time.Time                `json:"evaluated_at"`
	ServerVersion           string                   `json:"server_version"`
	SessionID               string                   `json:"session_id,omitempty"`
	VirtualIP               string                   `json:"virtual_ip,omitempty"`
	GatewayVirtualIP        string                   `json:"gateway_virtual_ip,omitempty"`
	TunnelEndpoint          string                   `json:"tunnel_endpoint,omitempty"`
	TunnelKeyHex            string                   `json:"tunnel_key_hex,omitempty"`
	LeaseToken              string                   `json:"lease_token,omitempty"`
	LeaseExpiresAt          *time.Time               `json:"lease_expires_at,omitempty"`
	MaxRevocationLatencySec int64                    `json:"max_revocation_latency_sec,omitempty"`
}

// AccessEvaluator evaluates whether an authenticated client identity is allowed access to a resource and action.
type AccessEvaluator interface {
	EvaluateAccess(ctx context.Context, id *identity.ClientIdentity, resource, action string) (allowed bool, reason string, err error)
}

// ForensicRecorder records structured gateway security events into the forensic pipeline.
type ForensicRecorder interface {
	RecordGatewayEvent(ctx context.Context, tenantID, sourceID, eventType string, payload map[string]interface{})
}

// SessionHandlerConfig holds configuration options for the session handler.
type SessionHandlerConfig struct {
	Lifecycle       LifecycleChecker
	RevocationStore *identity.RevocationStore
	GetEvaluator    func() AccessEvaluator
	SessionManager  *session.SessionManager
	LeaseIssuer     LeaseIssuer
	Scheduler       NodeScheduler
	Forensics       ForensicRecorder
	TunnelEndpoint  string
	Version         string
	GatewayID       string
}

// NewSessionHandler creates the HTTP handler for client session negotiation (backward-compatible signature).
func NewSessionHandler(
	lm LifecycleChecker,
	revStore *identity.RevocationStore,
	getEvaluator func() AccessEvaluator,
	sm *session.SessionManager,
	tunnelEndpoint string,
	version string,
) http.HandlerFunc {
	return NewSessionHandlerWithConfig(SessionHandlerConfig{
		Lifecycle:       lm,
		RevocationStore: revStore,
		GetEvaluator:    getEvaluator,
		SessionManager:  sm,
		TunnelEndpoint:  tunnelEndpoint,
		Version:         version,
	})
}

// NewSessionHandlerWithConfig creates the HTTP handler with full lease issuance configuration.
func NewSessionHandlerWithConfig(cfg SessionHandlerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Enforce gateway lifecycle state before accepting new sessions
		if cfg.Lifecycle != nil && !cfg.Lifecycle.CanAcceptSessions() {
			response.JSON(w, http.StatusServiceUnavailable, SessionResponse{
				Status:      "denied",
				Message:     fmt.Sprintf("gateway is in %s state and not accepting new sessions", cfg.Lifecycle.StateName()),
				EvaluatedAt: time.Now().UTC(),
			})
			return
		}

		// 2. Validate mTLS client certificate presence
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			response.JSON(w, http.StatusUnauthorized, SessionResponse{
				Status:      "denied",
				Message:     "mTLS client certificate required",
				EvaluatedAt: time.Now().UTC(),
			})
			return
		}

		peerCert := r.TLS.PeerCertificates[0]

		// 3. Real-time verification against revocation store and certificate validity window
		if cfg.RevocationStore != nil {
			if err := cfg.RevocationStore.ValidateCertificate(peerCert); err != nil {
				response.JSON(w, http.StatusForbidden, SessionResponse{
					Status:      "denied",
					Message:     fmt.Sprintf("certificate validation failed: %v", err),
					EvaluatedAt: time.Now().UTC(),
				})
				return
			}
		}

		// 4. Cryptographic identity extraction from verified certificate (never from client headers)
		clientID, err := identity.ExtractIdentity(peerCert)
		if err != nil {
			response.JSON(w, http.StatusUnauthorized, SessionResponse{
				Status:      "denied",
				Message:     fmt.Sprintf("identity extraction failed: %v", err),
				EvaluatedAt: time.Now().UTC(),
			})
			return
		}

		resource := r.URL.Query().Get("resource")
		if resource == "" {
			resource = "vpn-control"
		}
		action := r.URL.Query().Get("action")
		if action == "" {
			action = "connect"
		}

		var eval AccessEvaluator
		if cfg.GetEvaluator != nil {
			eval = cfg.GetEvaluator()
		}

		policyID := "pol-default-grant"
		if eval != nil {
			allowed, reason, evalErr := eval.EvaluateAccess(r.Context(), clientID, resource, action)
			if evalErr != nil || !allowed {
				if cfg.Forensics != nil {
					cfg.Forensics.RecordGatewayEvent(r.Context(), clientID.TenantID, cfg.GatewayID, "access.denied", map[string]interface{}{
						"user_id":     clientID.UserID,
						"resource_id": resource,
						"action":      action,
						"reason":      reason,
					})
				}
				response.JSON(w, http.StatusForbidden, SessionResponse{
					Status:      "denied",
					Identity:    clientID,
					Message:     reason,
					EvaluatedAt: time.Now().UTC(),
				})
				return
			}
		}

		// 5. Select target gateway endpoint via Scheduler if available
		targetEndpoint := cfg.TunnelEndpoint
		targetGatewayID := cfg.GatewayID
		if cfg.Scheduler != nil {
			region := r.URL.Query().Get("region")
			node, err := cfg.Scheduler.ScheduleGateway(clientID.TenantID, region)
			if err != nil {
				response.JSON(w, http.StatusServiceUnavailable, SessionResponse{
					Status:      "denied",
					Identity:    clientID,
					Message:     fmt.Sprintf("gateway scheduling failed: %v", err),
					EvaluatedAt: time.Now().UTC(),
				})
				return
			}
			targetEndpoint = node.TunnelEndpoint
			targetGatewayID = node.ID
		}

		resp := SessionResponse{
			Status:        "authenticated",
			Identity:      clientID,
			Message:       "mTLS identity verified and session authorized",
			EvaluatedAt:   time.Now().UTC(),
			ServerVersion: cfg.Version,
		}

		// 6. Allocate Virtual IP and Session credentials if SessionManager is present
		if cfg.SessionManager != nil {
			sess, err := cfg.SessionManager.CreateSession(clientID, time.Hour)
			if err != nil {
				response.JSON(w, http.StatusInternalServerError, SessionResponse{
					Status:      "error",
					Message:     fmt.Sprintf("failed to allocate virtual IP / session: %v", err),
					EvaluatedAt: time.Now().UTC(),
				})
				return
			}
			resp.SessionID = sess.ID
			resp.VirtualIP = sess.VirtualIP.String()
			resp.GatewayVirtualIP = cfg.SessionManager.GatewayIP().String()
			resp.TunnelEndpoint = targetEndpoint
			resp.TunnelKeyHex = hex.EncodeToString(sess.TunnelKey)

			// 7. Issue cryptographically signed authorization lease if LeaseIssuer configured
			if cfg.LeaseIssuer != nil {
				allowedRules := []leasetoken.ResourceRule{
					{Resource: resource, Action: action},
				}
				if targetGatewayID == "" {
					targetGatewayID = "*"
				}
				lease, err := cfg.LeaseIssuer.IssueLease(
					clientID,
					sess.VirtualIP.String(),
					targetGatewayID,
					allowedRules,
					policyID,
					15*time.Minute,
				)
				if err != nil || lease == nil {
					response.JSON(w, http.StatusInternalServerError, SessionResponse{
						Status:      "error",
						Message:     fmt.Sprintf("failed to issue authorization lease: %v", err),
						EvaluatedAt: time.Now().UTC(),
					})
					return
				}
				encodedToken, err := lease.Encode()
				if err != nil {
					response.JSON(w, http.StatusInternalServerError, SessionResponse{
						Status:      "error",
						Message:     fmt.Sprintf("failed to encode authorization lease: %v", err),
						EvaluatedAt: time.Now().UTC(),
					})
					return
				}
				resp.LeaseToken = encodedToken
				resp.LeaseExpiresAt = &lease.ExpiresAt
				resp.MaxRevocationLatencySec = int64(lease.MaxRevocationLatency / time.Second)
			}
		}

		if cfg.Forensics != nil {
			cfg.Forensics.RecordGatewayEvent(r.Context(), clientID.TenantID, cfg.GatewayID, "session.started", map[string]interface{}{
				"user_id":     clientID.UserID,
				"session_id":  resp.SessionID,
				"resource_id": resource,
				"action":      action,
				"virtual_ip":  resp.VirtualIP,
			})
		}

		response.JSON(w, http.StatusOK, resp)
	}
}
