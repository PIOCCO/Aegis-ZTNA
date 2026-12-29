package iam

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"aegisztna/internal/database"
)

var (
	ErrSessionExpired = errors.New("session has expired")
	ErrSessionRevoked = errors.New("session has been revoked")
	ErrSessionInvalid = errors.New("invalid session")
)

// SessionManager manages secure user and device sessions.
type SessionManager struct {
	store      database.Store
	defaultTTL time.Duration
}

// NewSessionManager creates a SessionManager.
func NewSessionManager(store database.Store, defaultTTL time.Duration) *SessionManager {
	if defaultTTL <= 0 {
		defaultTTL = 8 * time.Hour
	}
	return &SessionManager{
		store:      store,
		defaultTTL: defaultTTL,
	}
}

// CreateSession generates a cryptographically random session token and stores the session record.
func (sm *SessionManager) CreateSession(tenantID, userID, deviceID, clientIP, certSerial string) (*database.Session, string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, "", fmt.Errorf("failed to generate random token: %w", err)
	}

	rawToken := hex.EncodeToString(tokenBytes)
	hash := sha256.Sum256([]byte(rawToken))
	tokenID := hex.EncodeToString(hash[:])

	session := &database.Session{
		ID:                tokenID,
		TenantID:          tenantID,
		UserID:            userID,
		DeviceID:          deviceID,
		ClientIP:          clientIP,
		CertificateSerial: certSerial,
		CreatedAt:         time.Now().UTC(),
		ExpiresAt:         time.Now().UTC().Add(sm.defaultTTL),
		Revoked:           false,
	}

	if err := sm.store.CreateSession(session); err != nil {
		return nil, "", fmt.Errorf("store session: %w", err)
	}

	_ = sm.store.RecordAuditEvent(&database.AuditEvent{
		TenantID:                tenantID,
		ActorID:                 userID,
		EventType:               "AUTHENTICATION",
		Resource:                "session",
		Action:                  "create",
		Status:                  "SUCCESS",
		IPAddress:               clientIP,
		ClientCertificateSerial: certSerial,
		Timestamp:               time.Now().UTC(),
	})

	return session, rawToken, nil
}

// ValidateSession verifies that a raw session token is active, not revoked, and not expired.
func (sm *SessionManager) ValidateSession(rawToken string) (*database.Session, error) {
	hash := sha256.Sum256([]byte(rawToken))
	tokenID := hex.EncodeToString(hash[:])

	session, err := sm.store.GetSession(tokenID)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	if session.Revoked {
		return nil, fmt.Errorf("%w: %s", ErrSessionRevoked, session.RevocationReason)
	}

	if time.Now().After(session.ExpiresAt) {
		return nil, ErrSessionExpired
	}

	return session, nil
}

// RevokeSession immediately revokes an active session.
func (sm *SessionManager) RevokeSession(rawToken, reason string) error {
	hash := sha256.Sum256([]byte(rawToken))
	tokenID := hex.EncodeToString(hash[:])

	session, err := sm.store.GetSession(tokenID)
	if err != nil {
		return ErrNotFound(err)
	}

	if err := sm.store.RevokeSession(tokenID, reason); err != nil {
		return err
	}

	_ = sm.store.RecordAuditEvent(&database.AuditEvent{
		TenantID:  session.TenantID,
		ActorID:   session.UserID,
		EventType: "AUTHENTICATION",
		Resource:  "session:" + tokenID[:8],
		Action:    "revoke",
		Status:    "SUCCESS",
		Reason:    reason,
		Timestamp: time.Now().UTC(),
	})

	return nil
}

func ErrNotFound(err error) error {
	return fmt.Errorf("session not found: %w", err)
}
