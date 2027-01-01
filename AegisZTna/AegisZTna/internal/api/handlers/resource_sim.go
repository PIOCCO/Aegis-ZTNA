package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"aegisztna/internal/api/response"
	"aegisztna/internal/identity"
)

// SimulatedResourceConfig configures the simulated resource policy-verification handler.
type SimulatedResourceConfig struct {
	RevocationStore *identity.RevocationStore
	GetEvaluator    func() AccessEvaluator
	Forensics       ForensicRecorder
	GatewayID       string
}

// SimulatedResourceResponse represents the result of attempting to access a simulated resource.
type SimulatedResourceResponse struct {
	Status      string                   `json:"status"`
	Resource    string                   `json:"resource"`
	Action      string                   `json:"action"`
	Identity    *identity.ClientIdentity `json:"identity,omitempty"`
	Message     string                   `json:"message"`
	EvaluatedAt time.Time                `json:"evaluated_at"`
	Simulated   bool                     `json:"simulated"`
	Data        map[string]interface{}   `json:"data,omitempty"`
}

// NewSimulatedResourceHandler handles GET/POST /v1/resources/{resource}/access
// so operators can simulate protected resources inside the VM and verify Zero Trust policies.
func NewSimulatedResourceHandler(cfg SimulatedResourceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resource := r.PathValue("resource")
		if resource == "" {
			response.JSON(w, http.StatusBadRequest, SimulatedResourceResponse{
				Status:      "error",
				Message:     "resource path parameter is required",
				EvaluatedAt: time.Now().UTC(),
				Simulated:   true,
			})
			return
		}

		action := r.URL.Query().Get("action")
		if action == "" && r.Method == http.MethodPost && r.Body != nil {
			var body struct {
				Action string `json:"action"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			action = body.Action
		}
		if action == "" {
			if r.Method == http.MethodPost {
				action = "write"
			} else {
				action = "read"
			}
		}

		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			response.JSON(w, http.StatusUnauthorized, SimulatedResourceResponse{
				Status:      "denied",
				Resource:    resource,
				Action:      action,
				Message:     "missing client mTLS certificate",
				EvaluatedAt: time.Now().UTC(),
				Simulated:   true,
			})
			return
		}

		peerCert := r.TLS.PeerCertificates[0]
		if cfg.RevocationStore != nil {
			if err := cfg.RevocationStore.ValidateCertificate(peerCert); err != nil {
				response.JSON(w, http.StatusForbidden, SimulatedResourceResponse{
					Status:      "denied",
					Resource:    resource,
					Action:      action,
					Message:     fmt.Sprintf("certificate validation failed: %v", err),
					EvaluatedAt: time.Now().UTC(),
					Simulated:   true,
				})
				return
			}
		}

		clientID, err := identity.ExtractIdentity(peerCert)
		if err != nil {
			response.JSON(w, http.StatusUnauthorized, SimulatedResourceResponse{
				Status:      "denied",
				Resource:    resource,
				Action:      action,
				Message:     fmt.Sprintf("identity extraction failed: %v", err),
				EvaluatedAt: time.Now().UTC(),
				Simulated:   true,
			})
			return
		}

		var eval AccessEvaluator
		if cfg.GetEvaluator != nil {
			eval = cfg.GetEvaluator()
		}

		if eval != nil {
			allowed, reason, evalErr := eval.EvaluateAccess(r.Context(), clientID, resource, action)
			if evalErr != nil || !allowed {
				if cfg.Forensics != nil {
					cfg.Forensics.RecordGatewayEvent(r.Context(), clientID.TenantID, cfg.GatewayID, "access.denied", map[string]interface{}{
						"user_id":            clientID.UserID,
						"resource_id":        resource,
						"action":             action,
						"reason":             reason,
						"simulated_resource": true,
					})
				}
				response.JSON(w, http.StatusForbidden, SimulatedResourceResponse{
					Status:      "denied",
					Resource:    resource,
					Action:      action,
					Identity:    clientID,
					Message:     reason,
					EvaluatedAt: time.Now().UTC(),
					Simulated:   true,
				})
				return
			}
		}

		if cfg.Forensics != nil {
			cfg.Forensics.RecordGatewayEvent(r.Context(), clientID.TenantID, cfg.GatewayID, "access.allowed", map[string]interface{}{
				"user_id":            clientID.UserID,
				"resource_id":        resource,
				"action":             action,
				"simulated_resource": true,
			})
		}

		response.JSON(w, http.StatusOK, SimulatedResourceResponse{
			Status:      "allowed",
			Resource:    resource,
			Action:      action,
			Identity:    clientID,
			Message:     fmt.Sprintf("Access granted to simulated resource %q (%s)", resource, action),
			EvaluatedAt: time.Now().UTC(),
			Simulated:   true,
			Data: map[string]interface{}{
				"resource_id": resource,
				"gateway_id":  cfg.GatewayID,
				"tenant_id":   clientID.TenantID,
				"served_at":   time.Now().UTC().Format(time.RFC3339),
			},
		})
	}
}
