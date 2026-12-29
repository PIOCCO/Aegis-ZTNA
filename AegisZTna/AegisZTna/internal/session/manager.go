package session

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"aegisztna/internal/identity"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionInactive = errors.New("session is not active")
)

// LifecycleHook receives notifications when sessions are created or ended,
// enabling data-plane controllers (such as P4 PEP tables) to stay in sync.
type LifecycleHook interface {
	OnSessionCreated(sess *Session)
	OnSessionEnded(sess *Session, reason string)
}

// SessionManager manages active client sessions, virtual IP leases, and lifetime state.
type SessionManager struct {
	mu            sync.RWMutex
	ipam          *IPAllocator
	sessionsByID  map[string]*Session
	sessionsByIP  map[string]*Session
	defaultTTL    time.Duration
	lifecycleHook LifecycleHook
}

// SetLifecycleHook registers an optional hook notified on session creation and termination.
func (sm *SessionManager) SetLifecycleHook(hook LifecycleHook) {
	sm.mu.Lock()
	sm.lifecycleHook = hook
	sm.mu.Unlock()
}

// NewSessionManager creates a SessionManager backed by the specified IPAllocator.
func NewSessionManager(ipam *IPAllocator, defaultTTL time.Duration) *SessionManager {
	if defaultTTL <= 0 {
		defaultTTL = 24 * time.Hour
	}
	return &SessionManager{
		ipam:         ipam,
		sessionsByID: make(map[string]*Session),
		sessionsByIP: make(map[string]*Session),
		defaultTTL:   defaultTTL,
	}
}

// CreateSession allocates a virtual IP, creates an ephemeral tunnel key, and registers a new session.
func (sm *SessionManager) CreateSession(id *identity.ClientIdentity, ttl time.Duration) (*Session, error) {
	if id == nil {
		return nil, errors.New("cannot create session without client identity")
	}

	if ttl <= 0 {
		ttl = sm.defaultTTL
	}

	virtualIP, err := sm.ipam.Allocate()
	if err != nil {
		return nil, fmt.Errorf("allocate virtual IP: %w", err)
	}

	sessionID, err := GenerateSessionID()
	if err != nil {
		_ = sm.ipam.Release(virtualIP)
		return nil, fmt.Errorf("generate session id: %w", err)
	}

	// Generate 32-byte symmetric AEAD tunnel key
	tunnelKey, err := GenerateRandomKey(32)
	if err != nil {
		_ = sm.ipam.Release(virtualIP)
		return nil, fmt.Errorf("generate tunnel key: %w", err)
	}

	now := time.Now().UTC()
	sess := &Session{
		ID:           sessionID,
		Identity:     id,
		VirtualIP:    virtualIP,
		TunnelKey:    tunnelKey,
		CreatedAt:    now,
		ExpiresAt:    now.Add(ttl),
		LastActivity: now,
		State:        SessionActive,
	}

	sm.mu.Lock()
	sm.sessionsByID[sessionID] = sess
	sm.sessionsByIP[virtualIP.String()] = sess
	hook := sm.lifecycleHook
	sm.mu.Unlock()

	if hook != nil {
		hook.OnSessionCreated(sess)
	}

	return sess, nil
}

// GetSession retrieves a session by its unique ID.
func (sm *SessionManager) GetSession(sessionID string) (*Session, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	sess, exists := sm.sessionsByID[sessionID]
	if !exists {
		return nil, ErrSessionNotFound
	}
	return sess, nil
}

// GetSessionByIP retrieves an active session by its allocated virtual IP.
func (sm *SessionManager) GetSessionByIP(ip net.IP) (*Session, error) {
	if ip == nil {
		return nil, errors.New("nil ip address")
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("ipv4 address required")
	}

	sm.mu.RLock()
	defer sm.mu.RUnlock()

	sess, exists := sm.sessionsByIP[ip4.String()]
	if !exists {
		return nil, ErrSessionNotFound
	}
	return sess, nil
}

// Heartbeat refreshes the last activity timestamp of an active session.
func (sm *SessionManager) Heartbeat(sessionID string) error {
	sess, err := sm.GetSession(sessionID)
	if err != nil {
		return err
	}
	if !sess.IsActive() {
		return ErrSessionInactive
	}
	sess.Touch()
	return nil
}

// TerminateSession closes a session, releases its virtual IP, and sets state to TERMINATED.
func (sm *SessionManager) TerminateSession(sessionID string) error {
	sm.mu.Lock()
	sess, exists := sm.sessionsByID[sessionID]
	if !exists {
		sm.mu.Unlock()
		return ErrSessionNotFound
	}

	delete(sm.sessionsByID, sessionID)
	delete(sm.sessionsByIP, sess.VirtualIP.String())
	hook := sm.lifecycleHook
	sm.mu.Unlock()

	sess.SetState(SessionTerminated)
	_ = sm.ipam.Release(sess.VirtualIP)
	if hook != nil {
		hook.OnSessionEnded(sess, "terminated")
	}
	return nil
}

// RevokeIdentitySessions immediately terminates all active sessions associated with a canonical identity.
func (sm *SessionManager) RevokeIdentitySessions(canonicalID string) int {
	sm.mu.Lock()
	var toRevoke []*Session
	for _, sess := range sm.sessionsByID {
		if sess.Identity != nil && sess.Identity.CanonicalID() == canonicalID {
			toRevoke = append(toRevoke, sess)
			delete(sm.sessionsByID, sess.ID)
			delete(sm.sessionsByIP, sess.VirtualIP.String())
		}
	}
	hook := sm.lifecycleHook
	sm.mu.Unlock()

	for _, sess := range toRevoke {
		sess.SetState(SessionRevoked)
		_ = sm.ipam.Release(sess.VirtualIP)
		if hook != nil {
			hook.OnSessionEnded(sess, "revoked")
		}
	}

	return len(toRevoke)
}

// ReapExpired sweeps for expired sessions, terminates them, and reclaims their virtual IPs.
func (sm *SessionManager) ReapExpired() int {
	now := time.Now()
	sm.mu.Lock()
	var expired []*Session
	for _, sess := range sm.sessionsByID {
		if now.After(sess.ExpiresAt) {
			expired = append(expired, sess)
			delete(sm.sessionsByID, sess.ID)
			delete(sm.sessionsByIP, sess.VirtualIP.String())
		}
	}
	hook := sm.lifecycleHook
	sm.mu.Unlock()

	for _, sess := range expired {
		sess.SetState(SessionExpired)
		_ = sm.ipam.Release(sess.VirtualIP)
		if hook != nil {
			hook.OnSessionEnded(sess, "expired")
		}
	}

	return len(expired)
}

// ActiveCount returns the number of currently tracked sessions.
func (sm *SessionManager) ActiveCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessionsByID)
}

// GatewayIP returns the gateway's own virtual IP.
func (sm *SessionManager) GatewayIP() net.IP {
	return sm.ipam.GatewayIP()
}
