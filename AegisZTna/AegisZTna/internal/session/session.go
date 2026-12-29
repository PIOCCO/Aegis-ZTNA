package session

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"time"

	"aegisztna/internal/identity"
)

// SessionState represents the operational status of a client tunnel session.
type SessionState string

const (
	// SessionActive indicates the session is live and authorized to transmit data packets.
	SessionActive SessionState = "ACTIVE"
	// SessionDraining indicates the session is flushing remaining packets before disconnect.
	SessionDraining SessionState = "DRAINING"
	// SessionExpired indicates the session TTL has lapsed without renewal.
	SessionExpired SessionState = "EXPIRED"
	// SessionRevoked indicates the client certificate or access was revoked immediately.
	SessionRevoked SessionState = "REVOKED"
	// SessionTerminated indicates the session was explicitly closed by client or gateway.
	SessionTerminated SessionState = "TERMINATED"
)

// Session represents an authenticated and authorized client tunnel session.
type Session struct {
	mu           sync.RWMutex
	ID           string                   `json:"id"`
	Identity     *identity.ClientIdentity `json:"identity"`
	VirtualIP    net.IP                   `json:"virtual_ip"`
	TunnelKey    []byte                   `json:"-"` // Ephemeral symmetric AEAD key (not exposed in JSON)
	CreatedAt    time.Time                `json:"created_at"`
	ExpiresAt    time.Time                `json:"expires_at"`
	LastActivity time.Time                `json:"last_activity"`
	State        SessionState             `json:"state"`
}

// IsActive returns true if the session is currently active and not expired.
func (s *Session) IsActive() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.State == SessionActive && time.Now().Before(s.ExpiresAt)
}

// Touch updates the last activity timestamp.
func (s *Session) Touch() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastActivity = time.Now().UTC()
}

// SetState updates the session state.
func (s *Session) SetState(state SessionState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.State = state
}

// GenerateRandomKey generates a cryptographically secure key of the given byte size.
func GenerateRandomKey(bytes int) ([]byte, error) {
	if bytes <= 0 {
		return nil, errors.New("key length must be greater than zero")
	}
	k := make([]byte, bytes)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// GenerateSessionID creates a unique, cryptographically random 32-byte hex string.
func GenerateSessionID() (string, error) {
	b, err := GenerateRandomKey(32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
