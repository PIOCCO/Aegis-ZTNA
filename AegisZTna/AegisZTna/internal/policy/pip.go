package policy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/identity"
)

var (
	ErrContextCollectionFailed = errors.New("failed to collect evaluation context from PIP")
)

// PIP (Policy Information Point) collects trusted context attributes from
// IAM directories, device registries, and session tracking to supply to the PDP.
type PIP interface {
	CollectContext(ctx context.Context, id *identity.ClientIdentity, resource, action string) (*EvaluationContext, error)
}

// StorePIP implements PIP backed by the tenant database store.
type StorePIP struct {
	store database.Store
}

// NewStorePIP creates a PIP backed by the specified database store.
func NewStorePIP(store database.Store) *StorePIP {
	return &StorePIP{store: store}
}

// CollectContext enriches client cryptographic identity with user, role, group,
// and device posture information from the authoritative store.
func (pip *StorePIP) CollectContext(ctx context.Context, id *identity.ClientIdentity, resource, action string) (*EvaluationContext, error) {
	if id == nil {
		return nil, errors.New("cannot collect context without client identity")
	}

	evalCtx := &EvaluationContext{
		TenantID: id.TenantID,
		Subject: SubjectContext{
			UserID:     id.UserID,
			CommonName: id.CommonName,
			Email:      id.Email,
		},
		Device: DeviceContext{
			DeviceID:         id.DeviceID,
			CertificateValid: true, // Verified during mTLS handshake and revocation checks
			TrustStatus:      "PENDING",
			TrustScore:       50,
		},
		Resource: resource,
		Action:   action,
		Time:     time.Now().UTC(),
	}

	if pip.store == nil || id.TenantID == "" {
		return evalCtx, nil
	}

	// 1. Enrich Subject (User status, department, roles, groups)
	if id.UserID != "" {
		u, err := pip.store.GetUser(id.TenantID, id.UserID)
		if err == nil && u != nil {
			evalCtx.Subject.Department = u.Department
			if u.Status != "ACTIVE" {
				return nil, fmt.Errorf("subject user %s is %s", u.ID, u.Status)
			}
		}

		roles, err := pip.store.GetUserRoles(id.TenantID, id.UserID)
		if err == nil {
			for _, r := range roles {
				evalCtx.Subject.Roles = append(evalCtx.Subject.Roles, r.Name)
			}
		}

		groups, err := pip.store.GetUserGroups(id.TenantID, id.UserID)
		if err == nil {
			for _, g := range groups {
				evalCtx.Subject.Groups = append(evalCtx.Subject.Groups, g.Name)
			}
		}
	}

	// 2. Enrich Device Posture
	if id.DeviceID != "" {
		dev, err := pip.store.GetDevice(id.TenantID, id.DeviceID)
		if err == nil && dev != nil {
			evalCtx.Device.TrustStatus = dev.TrustStatus
			evalCtx.Device.TrustScore = dev.TrustScore
			evalCtx.Device.DiskEncrypted = dev.DiskEncrypted
			evalCtx.Device.FirewallEnabled = dev.FirewallEnabled
			evalCtx.Device.EDRActive = dev.EDRActive
		}
	}

	return evalCtx, nil
}
