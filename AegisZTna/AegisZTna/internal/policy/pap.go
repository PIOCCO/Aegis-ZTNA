package policy

import (
	"fmt"
	"sync"
	"time"

	"aegisztna/internal/database"
)

// PAP (Policy Administration Point) handles policy authoring, validation, and versioning.
type PAP struct {
	mu            sync.RWMutex
	pdp           *PDP
	store         database.Store
	policyHistory map[string][]*Policy // key: tenantID:policyID -> list of historical versions
}

// NewPAP creates a Policy Administration Point.
func NewPAP(pdp *PDP, store database.Store) *PAP {
	return &PAP{
		pdp:           pdp,
		store:         store,
		policyHistory: make(map[string][]*Policy),
	}
}

// CreatePolicy validates and registers a new access policy with version 1.
func (pap *PAP) CreatePolicy(actorTenantID, actorUserID string, pol *Policy) error {
	if pol == nil || pol.ID == "" || pol.TenantID == "" {
		return ErrInvalidPolicy
	}
	if actorTenantID != pol.TenantID {
		return database.ErrCrossTenantAccess
	}
	if pol.Effect != EffectAllow && pol.Effect != EffectDeny {
		return fmt.Errorf("%w: effect must be ALLOW or DENY", ErrInvalidPolicy)
	}
	if pol.Priority <= 0 {
		pol.Priority = 100 // default priority
	}

	pap.mu.Lock()
	defer pap.mu.Unlock()

	histKey := pol.TenantID + ":" + pol.ID
	if len(pap.policyHistory[histKey]) > 0 {
		return fmt.Errorf("%w: policy %s already exists", database.ErrAlreadyExists, pol.ID)
	}

	now := time.Now().UTC()
	pol.Version = 1
	pol.CreatedAt = now
	pol.UpdatedAt = now

	// Save in history
	clone := *pol
	pap.policyHistory[histKey] = []*Policy{&clone}

	// Load into active PDP
	if err := pap.pdp.LoadPolicy(pol); err != nil {
		return err
	}

	if pap.store != nil {
		_ = pap.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:  pol.TenantID,
			ActorID:   actorUserID,
			EventType: "POLICY_CHANGE",
			Resource:  "policy:" + pol.ID,
			Action:    "create",
			Status:    "SUCCESS",
			Reason:    fmt.Sprintf("version 1, effect=%s, priority=%d", pol.Effect, pol.Priority),
			Timestamp: now,
		})
	}

	return nil
}

// UpdatePolicy updates an existing policy, incrementing its version.
func (pap *PAP) UpdatePolicy(actorTenantID, actorUserID string, updated *Policy) error {
	if updated == nil || updated.ID == "" || updated.TenantID == "" {
		return ErrInvalidPolicy
	}
	if actorTenantID != updated.TenantID {
		return database.ErrCrossTenantAccess
	}

	pap.mu.Lock()
	defer pap.mu.Unlock()

	histKey := updated.TenantID + ":" + updated.ID
	history := pap.policyHistory[histKey]
	if len(history) == 0 {
		return ErrPolicyNotFound
	}

	latest := history[len(history)-1]
	now := time.Now().UTC()
	updated.Version = latest.Version + 1
	updated.CreatedAt = latest.CreatedAt
	updated.UpdatedAt = now

	clone := *updated
	pap.policyHistory[histKey] = append(pap.policyHistory[histKey], &clone)

	if err := pap.pdp.LoadPolicy(updated); err != nil {
		return err
	}

	if pap.store != nil {
		_ = pap.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:  updated.TenantID,
			ActorID:   actorUserID,
			EventType: "POLICY_CHANGE",
			Resource:  "policy:" + updated.ID,
			Action:    "update",
			Status:    "SUCCESS",
			Reason:    fmt.Sprintf("bumped to version %d", updated.Version),
			Timestamp: now,
		})
	}

	return nil
}

// GetPolicyHistory retrieves all historical versions of a policy.
func (pap *PAP) GetPolicyHistory(tenantID, policyID string) ([]*Policy, error) {
	pap.mu.RLock()
	defer pap.mu.RUnlock()

	histKey := tenantID + ":" + policyID
	history, exists := pap.policyHistory[histKey]
	if !exists {
		return nil, ErrPolicyNotFound
	}

	res := make([]*Policy, len(history))
	copy(res, history)
	return res, nil
}

// GetPolicy retrieves the latest version of a policy.
func (pap *PAP) GetPolicy(tenantID, policyID string) (*Policy, error) {
	pap.mu.RLock()
	defer pap.mu.RUnlock()

	histKey := tenantID + ":" + policyID
	history, exists := pap.policyHistory[histKey]
	if !exists || len(history) == 0 {
		return nil, ErrPolicyNotFound
	}
	latest := *history[len(history)-1]
	return &latest, nil
}

// ListPolicies returns all active policies for a specific tenant.
func (pap *PAP) ListPolicies(tenantID string) ([]*Policy, error) {
	if tenantID == "" {
		return nil, database.ErrInvalidInput
	}
	pap.mu.RLock()
	defer pap.mu.RUnlock()

	var result []*Policy
	prefix := tenantID + ":"
	for k, history := range pap.policyHistory {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && len(history) > 0 {
			latest := *history[len(history)-1]
			result = append(result, &latest)
		}
	}
	return result, nil
}

// DeletePolicy removes a policy from active PDP and records audit event.
func (pap *PAP) DeletePolicy(actorTenantID, actorUserID, policyID string) error {
	if actorTenantID == "" || policyID == "" {
		return database.ErrInvalidInput
	}

	pap.mu.Lock()
	defer pap.mu.Unlock()

	histKey := actorTenantID + ":" + policyID
	if _, exists := pap.policyHistory[histKey]; !exists {
		return ErrPolicyNotFound
	}

	delete(pap.policyHistory, histKey)
	pap.pdp.RemovePolicy(actorTenantID, policyID)

	if pap.store != nil {
		_ = pap.store.RecordAuditEvent(&database.AuditEvent{
			TenantID:  actorTenantID,
			ActorID:   actorUserID,
			EventType: "POLICY_CHANGE",
			Resource:  "policy:" + policyID,
			Action:    "delete",
			Status:    "SUCCESS",
			Reason:    "policy deleted by administrator",
			Timestamp: time.Now().UTC(),
		})
	}

	return nil
}
