package identity

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrIdentityNil         = errors.New("client identity is nil")
	ErrIdentityIncomplete  = errors.New("client identity missing required fields")
	ErrIdentityExpired     = errors.New("client identity certificate has expired")
	ErrIdentityNotYetValid = errors.New("client identity certificate is not yet valid")
	ErrInvalidSPIFFEURI    = errors.New("malformed or untrusted SPIFFE URI")
)

// ValidateIdentity enforces security checks on an extracted ClientIdentity.
func ValidateIdentity(id *ClientIdentity) error {
	if id == nil {
		return ErrIdentityNil
	}

	if id.CanonicalID() == "" {
		return fmt.Errorf("%w: missing canonical identity", ErrIdentityIncomplete)
	}
	if id.SerialNumber == "" {
		return fmt.Errorf("%w: missing serial number", ErrIdentityIncomplete)
	}
	if id.FingerprintSHA256 == "" {
		return fmt.Errorf("%w: missing SHA-256 fingerprint", ErrIdentityIncomplete)
	}

	now := time.Now()
	if !id.NotBefore.IsZero() && now.Before(id.NotBefore) {
		return fmt.Errorf("%w: valid after %s", ErrIdentityNotYetValid, id.NotBefore.Format(time.RFC3339))
	}
	if !id.ExpiresAt.IsZero() && now.After(id.ExpiresAt) {
		return fmt.Errorf("%w: expired on %s", ErrIdentityExpired, id.ExpiresAt.Format(time.RFC3339))
	}

	// Validate SPIFFE URIs if present
	for _, uriStr := range id.SANURIs {
		if strings.HasPrefix(uriStr, "spiffe://") {
			if !strings.HasPrefix(uriStr, "spiffe://aegisztna/") {
				return fmt.Errorf("%w: untrusted trust domain in %q", ErrInvalidSPIFFEURI, uriStr)
			}
		}
	}

	return nil
}
