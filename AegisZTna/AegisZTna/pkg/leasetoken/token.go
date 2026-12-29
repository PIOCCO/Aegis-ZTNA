package leasetoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

var (
	ErrInvalidLease        = errors.New("invalid authorization lease")
	ErrLeaseExpired        = errors.New("authorization lease has expired")
	ErrLeaseNotYetValid    = errors.New("authorization lease is not yet valid")
	ErrSignatureMismatch   = errors.New("cryptographic lease signature verification failed")
	ErrFingerprintMismatch = errors.New("client certificate fingerprint does not match lease binding")
	ErrScopeUnauthorized   = errors.New("requested resource/action is not authorized by this lease")
)

// DefaultMaxRevocationLatency is the maximum duration a gateway may enforce a lease
// without checking or syncing local revocation lists (30 seconds).
const DefaultMaxRevocationLatency = 30 * time.Second

// ResourceRule specifies an allowed target resource and action pattern.
type ResourceRule struct {
	Resource string `json:"resource"` // Glob or exact match, e.g. "vpn-control", "internal-app/*"
	Action   string `json:"action"`   // Glob or exact match, e.g. "connect", "read", "*"
}

// AuthorizationLease represents a cryptographically signed authorization decision
// issued by the central PDP / Lease Manager to a client and verified locally by gateways.
type AuthorizationLease struct {
	Version               int            `json:"version"`
	LeaseID               string         `json:"lease_id"`
	TenantID              string         `json:"tenant_id"`
	UserID                string         `json:"user_id"`
	DeviceID              string         `json:"device_id,omitempty"`
	VirtualIP             string         `json:"virtual_ip"`
	GatewayID             string         `json:"gateway_id"` // Target gateway node ID, or "*"
	AllowedResources      []ResourceRule `json:"allowed_resources"`
	PolicyID              string         `json:"policy_id"`
	IssuedAt              time.Time      `json:"issued_at"`
	ExpiresAt             time.Time      `json:"expires_at"`
	MaxRevocationLatency  time.Duration  `json:"max_revocation_latency"`
	ClientCertFingerprint string         `json:"client_cert_fingerprint"` // SHA-256 of mTLS client cert
	Signature             []byte         `json:"signature,omitempty"`
}

// canonicalPayload is used for deterministic signature calculation.
type canonicalPayload struct {
	Version               int            `json:"version"`
	LeaseID               string         `json:"lease_id"`
	TenantID              string         `json:"tenant_id"`
	UserID                string         `json:"user_id"`
	DeviceID              string         `json:"device_id,omitempty"`
	VirtualIP             string         `json:"virtual_ip"`
	GatewayID             string         `json:"gateway_id"`
	AllowedResources      []ResourceRule `json:"allowed_resources"`
	PolicyID              string         `json:"policy_id"`
	IssuedAtUnix          int64          `json:"issued_at_unix"`
	ExpiresAtUnix         int64          `json:"expires_at_unix"`
	MaxRevocLatencySec    int64          `json:"max_revocation_latency_sec"`
	ClientCertFingerprint string         `json:"client_cert_fingerprint"`
}

func (l *AuthorizationLease) toCanonicalPayload() canonicalPayload {
	return canonicalPayload{
		Version:               l.Version,
		LeaseID:               l.LeaseID,
		TenantID:              l.TenantID,
		UserID:                l.UserID,
		DeviceID:              l.DeviceID,
		VirtualIP:             l.VirtualIP,
		GatewayID:             l.GatewayID,
		AllowedResources:      l.AllowedResources,
		PolicyID:              l.PolicyID,
		IssuedAtUnix:          l.IssuedAt.Unix(),
		ExpiresAtUnix:         l.ExpiresAt.Unix(),
		MaxRevocLatencySec:    int64(l.MaxRevocationLatency / time.Second),
		ClientCertFingerprint: strings.ToLower(l.ClientCertFingerprint),
	}
}

// Digest computes the deterministic SHA-256 digest of the canonical lease payload.
func (l *AuthorizationLease) Digest() ([]byte, error) {
	payload := l.toCanonicalPayload()
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical payload: %w", err)
	}
	hash := sha256.Sum256(data)
	return hash[:], nil
}

// Sign signs the authorization lease using an Ed25519 private key.
func (l *AuthorizationLease) Sign(privKey ed25519.PrivateKey) error {
	if len(privKey) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 private key size")
	}
	digest, err := l.Digest()
	if err != nil {
		return err
	}
	l.Signature = ed25519.Sign(privKey, digest)
	return nil
}

// Verify verifies the cryptographic signature, validity window, and certificate binding.
func (l *AuthorizationLease) Verify(pubKey ed25519.PublicKey, clientCertFingerprint string, now time.Time) error {
	if l == nil {
		return ErrInvalidLease
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key size")
	}
	if len(l.Signature) != ed25519.SignatureSize {
		return ErrSignatureMismatch
	}

	// 1. Verify cryptographic signature
	digest, err := l.Digest()
	if err != nil {
		return fmt.Errorf("compute digest: %w", err)
	}
	if !ed25519.Verify(pubKey, digest, l.Signature) {
		return ErrSignatureMismatch
	}

	// 2. Validate time boundaries
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Before(l.IssuedAt.Add(-1 * time.Minute)) { // Allow 1 min clock skew
		return ErrLeaseNotYetValid
	}
	if now.After(l.ExpiresAt) {
		return ErrLeaseExpired
	}

	// 3. Verify mTLS certificate binding
	if clientCertFingerprint != "" {
		if !strings.EqualFold(l.ClientCertFingerprint, clientCertFingerprint) {
			return fmt.Errorf("%w: lease bound to %s, client presented %s",
				ErrFingerprintMismatch, l.ClientCertFingerprint, clientCertFingerprint)
		}
	}

	return nil
}

// Allows checks whether the lease authorizes access to a specific resource and action.
func (l *AuthorizationLease) Allows(resource, action string) bool {
	for _, rule := range l.AllowedResources {
		if matchPattern(rule.Resource, resource) && matchPattern(rule.Action, action) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, target string) bool {
	if pattern == "*" || pattern == target {
		return true
	}
	matched, err := path.Match(pattern, target)
	return err == nil && matched
}

// Encode serializes the signed lease to a URL-safe Base64 string.
func (l *AuthorizationLease) Encode() (string, error) {
	data, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("marshal lease: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// Decode deserializes an authorization lease from a URL-safe Base64 string.
func Decode(tokenStr string) (*AuthorizationLease, error) {
	data, err := base64.RawURLEncoding.DecodeString(tokenStr)
	if err != nil {
		return nil, fmt.Errorf("%w: decode base64: %v", ErrInvalidLease, err)
	}
	var lease AuthorizationLease
	if err := json.Unmarshal(data, &lease); err != nil {
		return nil, fmt.Errorf("%w: unmarshal json: %v", ErrInvalidLease, err)
	}
	return &lease, nil
}

// GenerateLeaseID creates a cryptographically secure unique lease identifier.
func GenerateLeaseID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "lease-" + hex.EncodeToString(b)
}
