package database

import (
	"errors"
	"time"
)

var (
	ErrNotFound           = errors.New("record not found")
	ErrAlreadyExists      = errors.New("record already exists")
	ErrCrossTenantAccess  = errors.New("cross-tenant data access violation")
	ErrUnauthorizedAction = errors.New("unauthorized action for tenant")
	ErrInvalidInput       = errors.New("invalid entity input")
)

type Tenant struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Status      string    `json:"status"` // ACTIVE, SUSPENDED, DELETED
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type User struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	Username   string    `json:"username"`
	Email      string    `json:"email"`
	FullName   string    `json:"full_name,omitempty"`
	Department string    `json:"department,omitempty"`
	Status     string    `json:"status"` // ACTIVE, DISABLED, LOCKED
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type Group struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type Permission struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description,omitempty"`
}

type Role struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	Name         string    `json:"name"`
	Description  string    `json:"description,omitempty"`
	IsSystemRole bool      `json:"is_system_role"`
	Permissions  []string  `json:"permissions,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type Device struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	UserID           string    `json:"user_id,omitempty"`
	SerialNumber     string    `json:"serial_number"`
	DeviceName       string    `json:"device_name"`
	OSType           string    `json:"os_type"`
	OSVersion        string    `json:"os_version"`
	DiskEncrypted    bool      `json:"disk_encrypted"`
	FirewallEnabled  bool      `json:"firewall_enabled"`
	EDRActive        bool      `json:"edr_active"`
	TrustScore       int       `json:"trust_score"`
	TrustStatus      string    `json:"trust_status"` // TRUSTED, UNTRUSTED, PENDING, COMPROMISED
	LastPostureCheck time.Time `json:"last_posture_check"`
	RegisteredAt     time.Time `json:"registered_at"`
}

type Application struct {
	ID                 string    `json:"id"`
	TenantID           string    `json:"tenant_id"`
	Name               string    `json:"name"`
	EndpointURL        string    `json:"endpoint_url"`
	RequiredTrustLevel string    `json:"required_trust_level"` // LOW, MEDIUM, HIGH
	Status             string    `json:"status"`
	CreatedAt          time.Time `json:"created_at"`
}

type Session struct {
	ID                string    `json:"id"`
	TenantID          string    `json:"tenant_id"`
	UserID            string    `json:"user_id"`
	DeviceID          string    `json:"device_id,omitempty"`
	ClientIP          string    `json:"client_ip"`
	CertificateSerial string    `json:"certificate_serial,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	Revoked           bool      `json:"revoked"`
	RevocationReason  string    `json:"revocation_reason,omitempty"`
}

func (s *Session) IsValid() bool {
	return !s.Revoked && time.Now().Before(s.ExpiresAt)
}

type AuditEvent struct {
	ID                      string                 `json:"id"`
	TenantID                string                 `json:"tenant_id"`
	ActorID                 string                 `json:"actor_id"`
	EventType               string                 `json:"event_type"` // AUTHENTICATION, AUTHORIZATION, ADMIN_CHANGE
	Resource                string                 `json:"resource"`
	Action                  string                 `json:"action"`
	Status                  string                 `json:"status"` // ALLOWED, DENIED, SUCCESS, FAILURE
	Reason                  string                 `json:"reason,omitempty"`
	IPAddress               string                 `json:"ip_address,omitempty"`
	ClientCertificateSerial string                 `json:"client_certificate_serial,omitempty"`
	Metadata                map[string]interface{} `json:"metadata,omitempty"`
	Timestamp               time.Time              `json:"timestamp"`
}
