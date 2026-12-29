package connector

import (
	"errors"
	"time"
)

var (
	ErrResourceNotFound          = errors.New("protected resource not found")
	ErrCrossTenantResourceAccess = errors.New("cross-tenant resource access violation")
	ErrResourceUnhealthy         = errors.New("protected resource is unhealthy")
	ErrBackendUnavailable        = errors.New("backend resource unreachable")
	ErrInvalidResourceConfig     = errors.New("invalid protected resource configuration")
)

// ResourceType classifies private enterprise resources accessed through the connector.
type ResourceType string

const (
	ResourceTypeHTTPApp     ResourceType = "HTTP_APPLICATION"
	ResourceTypeDatabase    ResourceType = "DATABASE"
	ResourceTypeSSHServer   ResourceType = "SSH_SERVER"
	ResourceTypeInternalAPI ResourceType = "INTERNAL_API"
)

// HealthStatus indicates the real-time reachability of a private backend resource.
type HealthStatus string

const (
	HealthStatusHealthy   HealthStatus = "HEALTHY"
	HealthStatusUnhealthy HealthStatus = "UNHEALTHY"
	HealthStatusUnknown   HealthStatus = "UNKNOWN"
)

// ProtectedResource defines an internal private service exposed via the ZTNA connector.
type ProtectedResource struct {
	ID              string       `json:"id"`
	TenantID        string       `json:"tenant_id"`
	Name            string       `json:"name"`
	Type            ResourceType `json:"type"`
	VirtualAddress  string       `json:"virtual_address"` // Address visible inside ZTNA network (e.g. 10.8.0.50:5432 or db.corp:5432)
	BackendAddress  string       `json:"backend_address"` // Real internal private IP/port (e.g. 10.0.1.25:5432)
	AllowedRoles    []string     `json:"allowed_roles,omitempty"`
	HealthCheckURL  string       `json:"health_check_url,omitempty"`
	HealthStatus    HealthStatus `json:"health_status"`
	LastHealthCheck time.Time    `json:"last_health_check"`
}

// Config holds runtime parameters for the Resource Connector.
type Config struct {
	ConnectorID         string
	TenantID            string
	ListenAddress       string
	HealthCheckInterval time.Duration
	ConnectTimeout      time.Duration
}

// DefaultConfig provides recommended defaults for the private connector.
func DefaultConfig(tenantID string) Config {
	return Config{
		ConnectorID:         "connector-local-01",
		TenantID:            tenantID,
		HealthCheckInterval: 15 * time.Second,
		ConnectTimeout:      5 * time.Second,
	}
}
