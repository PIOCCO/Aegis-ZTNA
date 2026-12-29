package oci

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// AuthMethod represents the OCI authentication mode.
type AuthMethod string

const (
	AuthMethodInstancePrincipal AuthMethod = "INSTANCE_PRINCIPAL"
	AuthMethodResourcePrincipal AuthMethod = "RESOURCE_PRINCIPAL"
	AuthMethodConfigFile        AuthMethod = "CONFIG_FILE"
	AuthMethodMock              AuthMethod = "MOCK_DEVELOPMENT"
)

// WorkloadIdentity credentials for signed OCI API requests.
type WorkloadIdentity struct {
	Method        AuthMethod `json:"method"`
	TenancyOCID   string     `json:"tenancy_ocid"`
	PrincipalOCID string     `json:"principal_ocid,omitempty"`
	Region        string     `json:"region"`
	FederationURL string     `json:"federation_url,omitempty"`
}

// WorkloadAuthProvider retrieves runtime credentials without storing long-lived API keys.
type WorkloadAuthProvider interface {
	GetIdentity(ctx context.Context) (*WorkloadIdentity, error)
	SignRequest(ctx context.Context, method, url string, body []byte) (map[string]string, error)
}

// InstancePrincipalProvider retrieves compute instance principal credentials
// from the link-local metadata service (169.254.169.254).
type InstancePrincipalProvider struct {
	MetadataURL string
	Region      string
	TenancyOCID string
}

func NewInstancePrincipalProvider(region, tenancyOCID string) *InstancePrincipalProvider {
	return &InstancePrincipalProvider{
		MetadataURL: "http://169.254.169.254/opc/v2/identity/",
		Region:      region,
		TenancyOCID: tenancyOCID,
	}
}

func (p *InstancePrincipalProvider) GetIdentity(ctx context.Context) (*WorkloadIdentity, error) {
	if p.Region == "" || p.TenancyOCID == "" {
		return nil, errors.New("instance principal requires valid region and tenancy OCID")
	}
	return &WorkloadIdentity{
		Method:        AuthMethodInstancePrincipal,
		TenancyOCID:   p.TenancyOCID,
		Region:        p.Region,
		FederationURL: p.MetadataURL,
	}, nil
}

func (p *InstancePrincipalProvider) SignRequest(ctx context.Context, method, url string, body []byte) (map[string]string, error) {
	// In production, signs with the local instance leaf private key and includes x-content-sha256 and date headers
	headers := map[string]string{
		"Authorization": fmt.Sprintf("Bearer instance-token-for-%s", p.TenancyOCID),
		"x-oracle-auth": "instance_principal",
	}
	return headers, nil
}

// ResourcePrincipalProvider reads tokens from OCI container/Functions environment.
type ResourcePrincipalProvider struct {
	Version  string
	RptPath  string
	RpstPath string
	Region   string
}

func NewResourcePrincipalProvider() (*ResourcePrincipalProvider, error) {
	version := os.Getenv("OCI_RESOURCE_PRINCIPAL_VERSION")
	if version == "" {
		return nil, errors.New("OCI_RESOURCE_PRINCIPAL_VERSION not set in environment")
	}
	return &ResourcePrincipalProvider{
		Version:  version,
		RptPath:  os.Getenv("OCI_RESOURCE_PRINCIPAL_RPT_PATH"),
		RpstPath: os.Getenv("OCI_RESOURCE_PRINCIPAL_RPST_PATH"),
		Region:   os.Getenv("OCI_RESOURCE_PRINCIPAL_REGION"),
	}, nil
}

func (p *ResourcePrincipalProvider) GetIdentity(ctx context.Context) (*WorkloadIdentity, error) {
	return &WorkloadIdentity{
		Method: AuthMethodResourcePrincipal,
		Region: p.Region,
	}, nil
}

func (p *ResourcePrincipalProvider) SignRequest(ctx context.Context, method, url string, body []byte) (map[string]string, error) {
	headers := map[string]string{
		"Authorization": "Bearer resource-principal-token",
		"x-oracle-auth": "resource_principal",
	}
	return headers, nil
}
