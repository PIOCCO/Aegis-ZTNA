package intelligence

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrRecommendationNotFound = errors.New("recommendation not found")
	ErrAlreadyReviewed        = errors.New("recommendation has already been reviewed")
	ErrUnauthorizedReviewer   = errors.New("reviewer identity cannot be empty")
)

// RemediationExecutor defines the interface for executing human-approved remediation actions.
type RemediationExecutor interface {
	// ExecuteApprovedRemediation carries out an administrator-approved action.
	ExecuteApprovedRemediation(ctx context.Context, rec *SecurityRecommendation) error
}

// RecommendationEngine synthesizes security recommendations and enforces human approval workflows.
type RecommendationEngine struct {
	mu              sync.RWMutex
	recommendations map[string]*SecurityRecommendation // id -> recommendation
	executor        RemediationExecutor
}

// NewRecommendationEngine initializes a recommendation engine with an optional execution delegate.
func NewRecommendationEngine(executor RemediationExecutor) *RecommendationEngine {
	return &RecommendationEngine{
		recommendations: make(map[string]*SecurityRecommendation),
		executor:        executor,
	}
}

// SynthesizeRecommendations analyzes detected anomalies and creates pending security proposals.
func (e *RecommendationEngine) SynthesizeRecommendations(anomalies []*DetectedAnomaly) []*SecurityRecommendation {
	var created []*SecurityRecommendation

	for _, a := range anomalies {
		rec := e.createRecommendationForAnomaly(a)
		if rec == nil {
			continue
		}

		e.mu.Lock()
		e.recommendations[rec.RecommendationID] = rec
		e.mu.Unlock()

		created = append(created, rec)
	}

	return created
}

func (e *RecommendationEngine) createRecommendationForAnomaly(a *DetectedAnomaly) *SecurityRecommendation {
	now := time.Now().UTC()
	recID := fmt.Sprintf("rec-%s-%d", a.TenantID, now.UnixNano())

	switch a.Type {
	case AnomalyReplayFlood:
		return &SecurityRecommendation{
			RecommendationID: recID,
			TenantID:         a.TenantID,
			AnomalyID:        a.AnomalyID,
			Severity:         a.Severity,
			Title:            fmt.Sprintf("Quarantine Replay Attack Session %s", a.TargetIdentity),
			Justification:    fmt.Sprintf("Detected %s with %d packet sequence violations.", a.Title, a.Details["rejected_count"]),
			ActionType:       ActionProposeSessionRevocation,
			ActionDetails: map[string]interface{}{
				"session_id": a.TargetIdentity,
				"reason":     "Packet replay attack flood detected by anti-replay sliding window",
			},
			Status:    StatusPendingReview,
			CreatedAt: now,
		}

	case AnomalyImpossibleTravel:
		return &SecurityRecommendation{
			RecommendationID: recID,
			TenantID:         a.TenantID,
			AnomalyID:        a.AnomalyID,
			Severity:         a.Severity,
			Title:            fmt.Sprintf("Revoke Sessions & Force MFA for %s", a.TargetIdentity),
			Justification:    fmt.Sprintf("Impossible travel velocity: Logins from %s and %s in under %s.", a.Details["ip_1"], a.Details["ip_2"], a.Details["time_interval"]),
			ActionType:       ActionProposeMFAElevation,
			ActionDetails: map[string]interface{}{
				"user_id":    a.TargetIdentity,
				"action":     "REQUIRE_STEP_UP_MFA",
				"revoke_all": true,
			},
			Status:    StatusPendingReview,
			CreatedAt: now,
		}

	case AnomalyPolicyDenialSpike:
		return &SecurityRecommendation{
			RecommendationID: recID,
			TenantID:         a.TenantID,
			AnomalyID:        a.AnomalyID,
			Severity:         a.Severity,
			Title:            fmt.Sprintf("Enforce Rate Limiting & Temporary Lockout on %s", a.TargetIdentity),
			Justification:    fmt.Sprintf("High policy denial volume (%d access denials). Possible credential abuse or permission probing.", a.Details["denial_count"]),
			ActionType:       ActionProposePolicyRule,
			ActionDetails: map[string]interface{}{
				"user_id": a.TargetIdentity,
				"rule":    "DENY_ALL_TEMPORARY_30M",
			},
			Status:    StatusPendingReview,
			CreatedAt: now,
		}

	case AnomalyRevokedLeaseReuse:
		return &SecurityRecommendation{
			RecommendationID: recID,
			TenantID:         a.TenantID,
			AnomalyID:        a.AnomalyID,
			Severity:         a.Severity,
			Title:            fmt.Sprintf("Quarantine Device Associated with Identity %s", a.TargetIdentity),
			Justification:    fmt.Sprintf("Repeated attempts to bypass PEP using revoked/expired authorization leases on resource %s.", a.TargetResource),
			ActionType:       ActionProposeDeviceQuarantine,
			ActionDetails: map[string]interface{}{
				"user_id":     a.TargetIdentity,
				"resource":    a.TargetResource,
				"trust_score": 0,
			},
			Status:    StatusPendingReview,
			CreatedAt: now,
		}

	default:
		return nil
	}
}

// ReviewRecommendation processes an administrator's explicit approval or rejection of a proposal.
// Invariant: The intelligence layer cannot self-execute. Only authenticated administrator action triggers execution.
func (e *RecommendationEngine) ReviewRecommendation(ctx context.Context, tenantID, recommendationID, adminID string, approve bool, notes string) (*SecurityRecommendation, error) {
	if adminID == "" {
		return nil, ErrUnauthorizedReviewer
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	rec, ok := e.recommendations[recommendationID]
	if !ok || rec.TenantID != tenantID {
		return nil, ErrRecommendationNotFound
	}

	if rec.Status != StatusPendingReview {
		return nil, fmt.Errorf("%w: current status is %s", ErrAlreadyReviewed, rec.Status)
	}

	now := time.Now().UTC()
	rec.ReviewedBy = adminID
	rec.ReviewedAt = now
	rec.ReviewNotes = notes

	if approve {
		rec.Status = StatusApproved

		// If an execution delegate is registered, execute the administrator's directive
		if e.executor != nil {
			if err := e.executor.ExecuteApprovedRemediation(ctx, rec); err != nil {
				return nil, fmt.Errorf("execute remediation: %w", err)
			}
			rec.Status = StatusExecuted
		}
	} else {
		rec.Status = StatusRejected
	}

	recCopy := *rec
	return &recCopy, nil
}

// ListRecommendations returns recommendations filtered by tenant and status.
func (e *RecommendationEngine) ListRecommendations(tenantID string, status RecommendationStatus) []*SecurityRecommendation {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var out []*SecurityRecommendation
	for _, rec := range e.recommendations {
		if rec.TenantID != tenantID {
			continue
		}
		if status != "" && rec.Status != status {
			continue
		}
		recCopy := *rec
		out = append(out, &recCopy)
	}
	return out
}
