package identity

import (
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

var (
	ErrCertificateRevoked = errors.New("certificate has been revoked")
	ErrCertificateExpired = errors.New("certificate is expired or not yet valid")
)

// RevocationRecord stores metadata about a revoked certificate.
type RevocationRecord struct {
	SerialNumber *big.Int  `json:"serial_number"`
	RevokedAt    time.Time `json:"revoked_at"`
	Reason       string    `json:"reason"`
	RevokedBy    string    `json:"revoked_by"`
}

// RevocationStore provides thread-safe certificate revocation checking.
type RevocationStore struct {
	mu      sync.RWMutex
	revoked map[string]RevocationRecord // key: hex serial number
}

// NewRevocationStore creates an initialized RevocationStore.
func NewRevocationStore() *RevocationStore {
	return &RevocationStore{
		revoked: make(map[string]RevocationRecord),
	}
}

// Revoke adds a certificate serial number to the revocation store.
func (rs *RevocationStore) Revoke(serial *big.Int, reason, revokedBy string) error {
	if serial == nil {
		return errors.New("serial number is required")
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()

	key := fmt.Sprintf("%x", serial)
	rs.revoked[key] = RevocationRecord{
		SerialNumber: new(big.Int).Set(serial),
		RevokedAt:    time.Now().UTC(),
		Reason:       reason,
		RevokedBy:    revokedBy,
	}
	return nil
}

// IsRevoked checks whether the given certificate serial number is revoked.
func (rs *RevocationStore) IsRevoked(serial *big.Int) (bool, *RevocationRecord) {
	if serial == nil {
		return false, nil
	}
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	key := fmt.Sprintf("%x", serial)
	rec, exists := rs.revoked[key]
	if !exists {
		return false, nil
	}
	return true, &rec
}

// ValidateCertificate checks validity period and revocation status.
func (rs *RevocationStore) ValidateCertificate(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("missing certificate")
	}

	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("%w: valid between %s and %s", ErrCertificateExpired, cert.NotBefore, cert.NotAfter)
	}

	if rs != nil {
		revoked, rec := rs.IsRevoked(cert.SerialNumber)
		if revoked {
			return fmt.Errorf("%w: serial=%x revoked on %s (reason: %s)",
				ErrCertificateRevoked, cert.SerialNumber, rec.RevokedAt.Format(time.RFC3339), rec.Reason)
		}
	}

	return nil
}
