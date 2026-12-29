package handlers

import (
	"net/http"
	"time"

	"aegisztna/internal/api/response"
)

// GatewayStatusResponse provides detailed operational telemetry for monitoring and control planes.
type GatewayStatusResponse struct {
	LifecycleState    string    `json:"lifecycle_state"`
	CanAcceptSessions bool      `json:"can_accept_sessions"`
	StartedAt         time.Time `json:"started_at"`
	StateChangedAt    time.Time `json:"state_changed_at"`
	UptimeSeconds     float64   `json:"uptime_seconds"`
	Version           string    `json:"version"`
	Timestamp         time.Time `json:"timestamp"`
}

// NewStatusHandler creates an HTTP handler exposing gateway status and lifecycle telemetry.
func NewStatusHandler(lm LifecycleProvider, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if lm == nil {
			response.Error(w, http.StatusInternalServerError, "lifecycle manager unavailable")
			return
		}

		response.JSON(w, http.StatusOK, GatewayStatusResponse{
			LifecycleState:    lm.StateName(),
			CanAcceptSessions: lm.CanAcceptSessions(),
			StartedAt:         lm.StartedAt(),
			StateChangedAt:    lm.StateChangeAt(),
			UptimeSeconds:     lm.Uptime().Seconds(),
			Version:           version,
			Timestamp:         time.Now().UTC(),
		})
	}
}
