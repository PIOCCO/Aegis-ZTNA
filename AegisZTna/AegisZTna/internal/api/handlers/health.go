package handlers

import (
	"net/http"
	"time"

	"aegisztna/internal/api/response"
)

// LifecycleProvider defines the interface required by API handlers to inspect gateway state.
type LifecycleProvider interface {
	StateName() string
	CanAcceptSessions() bool
	Uptime() time.Duration
	StartedAt() time.Time
	StateChangeAt() time.Time
}

// HealthResponse represents structured health telemetry.
type HealthResponse struct {
	Status         string    `json:"status"`
	LifecycleState string    `json:"lifecycle_state"`
	UptimeSeconds  float64   `json:"uptime_seconds"`
	Timestamp      time.Time `json:"timestamp"`
	Version        string    `json:"version"`
	Service        string    `json:"service"`
}

// NewHealthHandler returns an HTTP handler for health and readiness checks.
func NewHealthHandler(lm LifecycleProvider, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state := "RUNNING"
		uptime := 0.0
		if lm != nil {
			state = lm.StateName()
			uptime = lm.Uptime().Seconds()
		}

		status := "healthy"
		httpStatus := http.StatusOK
		if state == "FAILED" || state == "TERMINATED" {
			status = "unhealthy"
			httpStatus = http.StatusServiceUnavailable
		} else if state == "DRAINING" {
			status = "draining"
		}

		response.JSON(w, httpStatus, HealthResponse{
			Status:         status,
			LifecycleState: state,
			UptimeSeconds:  uptime,
			Timestamp:      time.Now().UTC(),
			Version:        version,
			Service:        "aegis-ztna-gateway",
		})
	}
}
