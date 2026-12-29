package orchestration

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"aegisztna/internal/policy"
)

// PolicyDistributor creates, signs, versions, and validates policy bundles
// distributed from the control plane to gateway nodes.
type PolicyDistributor struct {
	mu             sync.RWMutex
	privKey        ed25519.PrivateKey
	pubKey         ed25519.PublicKey
	pap            *policy.PAP
	registry       *Registry
	tenantVersions map[string]int // key: tenantID -> latest bundle version
}

// DistributorConfig configures the PolicyDistributor.
type DistributorConfig struct {
	SignerKey ed25519.PrivateKey
	PAP       *policy.PAP
	Registry  *Registry
}

// NewPolicyDistributor creates an initialized policy distributor.
func NewPolicyDistributor(cfg DistributorConfig) (*PolicyDistributor, error) {
	if len(cfg.SignerKey) != ed25519.PrivateKeySize {
		return nil, errors.New("valid Ed25519 private key required for policy distributor")
	}
	pub := cfg.SignerKey.Public().(ed25519.PublicKey)

	return &PolicyDistributor{
		privKey:        cfg.SignerKey,
		pubKey:         pub,
		pap:            cfg.PAP,
		registry:       cfg.Registry,
		tenantVersions: make(map[string]int),
	}, nil
}

// PublicKey returns the Ed25519 public key used by gateways to verify policy bundle signatures.
func (d *PolicyDistributor) PublicKey() ed25519.PublicKey {
	return d.pubKey
}

// BuildBundle gathers active tenant policies, calculates an integrity digest, signs it,
// and increments the tenant bundle version.
func (d *PolicyDistributor) BuildBundle(tenantID string) (*PolicyBundle, error) {
	if tenantID == "" {
		return nil, errors.New("tenantID required to build policy bundle")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	var policies []*policy.Policy
	if d.pap != nil {
		pols, err := d.pap.ListPolicies(tenantID)
		if err != nil {
			return nil, fmt.Errorf("list policies from PAP: %w", err)
		}
		policies = pols
	}

	d.tenantVersions[tenantID]++
	version := d.tenantVersions[tenantID]

	now := time.Now().UTC()

	// Calculate deterministic SHA-256 digest over policies
	pBytes, err := json.Marshal(policies)
	if err != nil {
		return nil, fmt.Errorf("serialize policies: %w", err)
	}
	hash := sha256.Sum256(pBytes)
	digestHex := hex.EncodeToString(hash[:])

	// Sign the digest with control plane Ed25519 private key
	signature := ed25519.Sign(d.privKey, hash[:])

	bundle := &PolicyBundle{
		Version:      version,
		TenantID:     tenantID,
		Policies:     policies,
		GeneratedAt:  now,
		SHA256Digest: digestHex,
		Signature:    signature,
	}

	// Notify registry of new desired policy version
	if d.registry != nil {
		d.registry.SetDesiredPolicyVersion(tenantID, version)
	}

	return bundle, nil
}

// VerifyBundle verifies the cryptographic signature and SHA-256 digest of a received bundle.
// Gateway nodes execute this locally before applying policies into memory.
func VerifyBundle(pubKey ed25519.PublicKey, bundle *PolicyBundle) error {
	if bundle == nil || bundle.TenantID == "" {
		return errors.New("nil or empty policy bundle")
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return errors.New("invalid public key size")
	}
	if len(bundle.Signature) != ed25519.SignatureSize {
		return ErrBundleTampered
	}

	// 1. Recompute SHA-256 digest
	pBytes, err := json.Marshal(bundle.Policies)
	if err != nil {
		return fmt.Errorf("marshal bundle policies: %w", err)
	}
	computedHash := sha256.Sum256(pBytes)
	computedDigest := hex.EncodeToString(computedHash[:])

	if computedDigest != bundle.SHA256Digest {
		return fmt.Errorf("%w: digest mismatch (%s vs %s)", ErrBundleTampered, computedDigest, bundle.SHA256Digest)
	}

	// 2. Verify Ed25519 digital signature
	if !ed25519.Verify(pubKey, computedHash[:], bundle.Signature) {
		return fmt.Errorf("%w: digital signature invalid", ErrBundleTampered)
	}

	return nil
}

// GetTenantVersion returns current active bundle version for a tenant.
func (d *PolicyDistributor) GetTenantVersion(tenantID string) int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.tenantVersions[tenantID]
}
