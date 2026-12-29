package iam

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidOIDCToken = errors.New("invalid or unverified OIDC identity token")
	ErrUntrustedIssuer  = errors.New("untrusted OIDC identity provider issuer")
	ErrTokenExpired     = errors.New("OIDC identity token has expired")
)

// OIDCClaims represents the verified claims extracted from an external IdP ID token.
type OIDCClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"`
	Audience          []string `json:"aud"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	PreferredUsername string   `json:"preferred_username"`
	TenantClaim       string   `json:"tenant_id,omitempty"`
	Groups            []string `json:"groups,omitempty"`
	Roles             []string `json:"roles,omitempty"`
	ExpiresAt         int64    `json:"exp"`
	IssuedAt          int64    `json:"iat"`
}

// OIDCProviderConfig configures trust parameters for an external Identity Provider (e.g., OCI IAM Identity Domains).
type OIDCProviderConfig struct {
	IssuerURL      string
	ClientID       string
	AllowedTenants []string
	PublicKey      *rsa.PublicKey
}

// VerifiableCredential represents a W3C Verifiable Credential used for decentralized identity verification.
type VerifiableCredential struct {
	Context           []string               `json:"@context"`
	ID                string                 `json:"id"`
	Type              []string               `json:"type"`
	Issuer            string                 `json:"issuer"` // DID (e.g. did:key:... or did:ion:...)
	IssuanceDate      time.Time              `json:"issuanceDate"`
	ExpirationDate    *time.Time             `json:"expirationDate,omitempty"`
	CredentialSubject map[string]interface{} `json:"credentialSubject"`
	Proof             map[string]interface{} `json:"proof"`
}

// DecentralizedIdentityResolver validates decentralized identity claims (DIDs and VCs)
// as an additional source of verifiable attributes, without replacing server-side authorization.
type DecentralizedIdentityResolver interface {
	ResolveDID(did string) (valid bool, err error)
	VerifyVerifiablePresentation(vpJSON []byte, expectedIssuer string) (*VerifiableCredential, error)
}

// OIDCVerifier provides validation of external OIDC ID tokens.
type OIDCVerifier struct {
	cfg OIDCProviderConfig
}

// NewOIDCVerifier initializes an external IdP validator.
func NewOIDCVerifier(cfg OIDCProviderConfig) *OIDCVerifier {
	return &OIDCVerifier{cfg: cfg}
}

// ValidateClaims validates the parsed claims against provider requirements.
func (v *OIDCVerifier) ValidateClaims(claims *OIDCClaims) error {
	if claims == nil {
		return ErrInvalidOIDCToken
	}

	if claims.Issuer != v.cfg.IssuerURL {
		return fmt.Errorf("%w: got %s, expected %s", ErrUntrustedIssuer, claims.Issuer, v.cfg.IssuerURL)
	}

	if time.Now().Unix() > claims.ExpiresAt {
		return ErrTokenExpired
	}

	// Validate audience
	audFound := false
	for _, aud := range claims.Audience {
		if aud == v.cfg.ClientID {
			audFound = true
			break
		}
	}
	if !audFound && v.cfg.ClientID != "" {
		return fmt.Errorf("%w: client_id %s not in audience", ErrInvalidOIDCToken, v.cfg.ClientID)
	}

	// Restrict to allowed tenants if configured
	if len(v.cfg.AllowedTenants) > 0 && claims.TenantClaim != "" {
		tenantAllowed := false
		for _, allowed := range v.cfg.AllowedTenants {
			if strings.EqualFold(allowed, claims.TenantClaim) {
				tenantAllowed = true
				break
			}
		}
		if !tenantAllowed {
			return fmt.Errorf("tenant %s is not permitted on this gateway", claims.TenantClaim)
		}
	}

	return nil
}
