package identity

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ClientIdentity represents the strongly verified identity attributes extracted
// from an mTLS client certificate.
type ClientIdentity struct {
	TenantID          string    `json:"tenant_id"`
	UserID            string    `json:"user_id"`
	DeviceID          string    `json:"device_id,omitempty"`
	CommonName        string    `json:"common_name"`
	Email             string    `json:"email,omitempty"`
	SerialNumber      string    `json:"serial_number"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	Issuer            string    `json:"issuer"`
	NotBefore         time.Time `json:"not_before"`
	ExpiresAt         time.Time `json:"expires_at"`
	SANURIs           []string  `json:"san_uris,omitempty"`
	SANDNS            []string  `json:"san_dns,omitempty"`
}

// CanonicalID returns the authoritative identity identifier.
func (c *ClientIdentity) CanonicalID() string {
	if c.TenantID != "" && c.UserID != "" {
		return fmt.Sprintf("%s/%s", c.TenantID, c.UserID)
	}
	if c.UserID != "" {
		return c.UserID
	}
	if c.CommonName != "" {
		return c.CommonName
	}
	return c.FingerprintSHA256
}

// ExtractIdentity parses an x509 client certificate and derives structured
// tenant, user, and device identities from verified cryptographic fields (SANs, Subject).
func ExtractIdentity(cert *x509.Certificate) (*ClientIdentity, error) {
	if cert == nil {
		return nil, errors.New("missing client certificate")
	}

	hash := sha256.Sum256(cert.Raw)
	id := &ClientIdentity{
		CommonName:        strings.TrimSpace(cert.Subject.CommonName),
		SerialNumber:      fmt.Sprintf("%x", cert.SerialNumber),
		FingerprintSHA256: hex.EncodeToString(hash[:]),
		Issuer:            cert.Issuer.CommonName,
		NotBefore:         cert.NotBefore,
		ExpiresAt:         cert.NotAfter,
		SANDNS:            cert.DNSNames,
	}

	if len(cert.EmailAddresses) > 0 {
		id.Email = cert.EmailAddresses[0]
	}

	for _, u := range cert.URIs {
		id.SANURIs = append(id.SANURIs, u.String())
		parseSPIFFEURI(u, id)
	}

	// Fallback derivation if SAN URIs are not present
	if id.UserID == "" {
		if id.Email != "" {
			id.UserID = id.Email
		} else if id.CommonName != "" {
			id.UserID = id.CommonName
		}
	}

	// Check Organization Unit for tenant if not yet resolved
	if id.TenantID == "" {
		if len(cert.Subject.OrganizationalUnit) > 0 {
			id.TenantID = cert.Subject.OrganizationalUnit[0]
		} else if strings.Contains(id.CommonName, "@") {
			parts := strings.Split(id.CommonName, "@")
			if len(parts) == 2 {
				id.TenantID = parts[1]
			}
		}
	}

	if id.CanonicalID() == "" {
		return nil, errors.New("certificate contains no resolvable identity")
	}

	return id, nil
}

// parseSPIFFEURI extracts tenant, user, and device identities from URIs matching:
// spiffe://aegisztna/tenants/{tenantID}/users/{userID}
// spiffe://aegisztna/tenants/{tenantID}/devices/{deviceID}
func parseSPIFFEURI(u *url.URL, id *ClientIdentity) {
	if u == nil || u.Scheme != "spiffe" {
		return
	}
	path := strings.Trim(u.Path, "/")
	parts := strings.Split(path, "/")
	// Expected parts: ["tenants", "{tenantID}", "users"|"devices", "{id}"]
	if len(parts) >= 4 && parts[0] == "tenants" {
		if id.TenantID == "" {
			id.TenantID = parts[1]
		}
		if parts[2] == "users" && id.UserID == "" {
			id.UserID = parts[3]
		} else if parts[2] == "devices" && id.DeviceID == "" {
			id.DeviceID = parts[3]
		}
	}
}

// FromCertificate provides backwards compatibility with earlier prototypes
// by returning the canonical identity string.
func FromCertificate(cert *x509.Certificate) (string, error) {
	id, err := ExtractIdentity(cert)
	if err != nil {
		return "", err
	}
	return id.CanonicalID(), nil
}
