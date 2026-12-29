package policy

import (
	"context"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/identity"
)

// PEP (Policy Enforcement Point) mediates gateway access requests, enriches
// context from the PIP (Policy Information Point), queries PDP, and records audit decisions.
type PEP struct {
	pdp   *PDP
	pip   PIP
	store database.Store
}

// NewPEP creates a Policy Enforcement Point backed by PDP and database store.
func NewPEP(pdp *PDP, store database.Store) *PEP {
	return &PEP{
		pdp:   pdp,
		pip:   NewStorePIP(store),
		store: store,
	}
}

// SetPIP allows configuring a custom Policy Information Point.
func (pep *PEP) SetPIP(pip PIP) {
	pep.pip = pip
}

// EvaluateAccess satisfies gateway.AccessEvaluator interface.
func (pep *PEP) EvaluateAccess(ctx context.Context, id *identity.ClientIdentity, resource, action string) (bool, string, error) {
	if id == nil {
		return false, "missing client identity", nil
	}

	// 1. Collect trusted context from Policy Information Point (PIP)
	var evalCtx *EvaluationContext
	var err error
	if pep.pip != nil {
		evalCtx, err = pep.pip.CollectContext(ctx, id, resource, action)
		if err != nil {
			return false, err.Error(), nil
		}
	} else {
		evalCtx = &EvaluationContext{
			TenantID: id.TenantID,
			Subject: SubjectContext{
				UserID:     id.UserID,
				CommonName: id.CommonName,
				Email:      id.Email,
			},
			Device: DeviceContext{
				DeviceID:         id.DeviceID,
				CertificateValid: true,
			},
			Resource: resource,
			Action:   action,
			Time:     time.Now().UTC(),
		}
	}

	// 2. Query Policy Decision Point (PDP)
	res := pep.pdp.Evaluate(*evalCtx)

	// 3. Record authorization decision in audit log
	if pep.store != nil && id.TenantID != "" {
		statusStr := "DENIED"
		if res.Allowed {
			statusStr = "ALLOWED"
		}
		_ = pep.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:                id.TenantID,
			ActorID:                 id.CanonicalID(),
			EventType:               "AUTHORIZATION",
			Resource:                resource,
			Action:                  action,
			Status:                  statusStr,
			Reason:                  res.Reason,
			ClientCertificateSerial: id.SerialNumber,
			Metadata: map[string]interface{}{
				"policy_id":           res.PolicyID,
				"policies_evaluated":  res.EvaluatedPoliciesCount,
				"device_id":           id.DeviceID,
				"device_trust_status": evalCtx.Device.TrustStatus,
				"validity_duration":   res.ValidityDuration.String(),
			},
			Timestamp: time.Now().UTC(),
		})
	}

	return res.Allowed, res.Reason, nil
}
