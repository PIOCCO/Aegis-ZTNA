package intelligence

import (
	"time"
)

// AnomalyType categorizes security anomalies identified by behavioral analysis.
type AnomalyType string

const (
	AnomalyReplayFlood           AnomalyType = "REPLAY_ATTACK_FLOOD"
	AnomalyPolicyDenialSpike     AnomalyType = "POLICY_DENIAL_SPIKE"
	AnomalyImpossibleTravel      AnomalyType = "IMPOSSIBLE_TRAVEL"
	AnomalyRevokedLeaseReuse     AnomalyType = "REVOKED_LEASE_REUSE"
	AnomalyUnusualResourceAccess AnomalyType = "UNUSUAL_RESOURCE_ACCESS"
)

// Severity indicates the threat level of an anomaly or recommendation.
type Severity string

const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// DetectedAnomaly represents a security anomaly discovered during forensic event stream analysis.
type DetectedAnomaly struct {
	AnomalyID               string                 `json:"anomaly_id"`
	TenantID                string                 `json:"tenant_id"`
	Type                    AnomalyType            `json:"type"`
	Severity                Severity               `json:"severity"`
	Title                   string                 `json:"title"`
	Description             string                 `json:"description"`
	TargetIdentity          string                 `json:"target_identity,omitempty"`
	TargetResource          string                 `json:"target_resource,omitempty"`
	SourceGateway           string                 `json:"source_gateway,omitempty"`
	DetectedAt              time.Time              `json:"detected_at"`
	EvidenceRecordSequences []uint64               `json:"evidence_record_sequences"`
	Details                 map[string]interface{} `json:"details,omitempty"`
}

// ActionType defines the proposed remediation action.
type ActionType string

const (
	ActionProposePolicyRule        ActionType = "PROPOSE_POLICY_RULE"
	ActionProposeSessionRevocation ActionType = "PROPOSE_SESSION_REVOCATION"
	ActionProposeMFAElevation      ActionType = "PROPOSE_MFA_ELEVATION"
	ActionProposeDeviceQuarantine  ActionType = "PROPOSE_DEVICE_QUARANTINE"
)

// RecommendationStatus enforces human-in-the-loop approval lifecycle.
type RecommendationStatus string

const (
	StatusPendingReview RecommendationStatus = "PENDING_ADMIN_REVIEW"
	StatusApproved      RecommendationStatus = "APPROVED"
	StatusRejected      RecommendationStatus = "REJECTED"
	StatusExecuted      RecommendationStatus = "EXECUTED"
)

// SecurityRecommendation represents an AI/heuristics generated remediation proposal.
// Architectural Invariant: The intelligence layer has read-only access.
// Recommendations CANNOT take autonomous action and strictly require human administrator approval.
type SecurityRecommendation struct {
	RecommendationID string                 `json:"recommendation_id"`
	TenantID         string                 `json:"tenant_id"`
	AnomalyID        string                 `json:"anomaly_id"`
	Severity         Severity               `json:"severity"`
	Title            string                 `json:"title"`
	Justification    string                 `json:"justification"`
	ActionType       ActionType             `json:"action_type"`
	ActionDetails    map[string]interface{} `json:"action_details"`
	Status           RecommendationStatus   `json:"status"`
	CreatedAt        time.Time              `json:"created_at"`
	ReviewedBy       string                 `json:"reviewed_by,omitempty"`
	ReviewedAt       time.Time              `json:"reviewed_at,omitempty"`
	ReviewNotes      string                 `json:"review_notes,omitempty"`
}

// InvestigationReport provides an aggregated forensic and behavioral audit dossier.
type InvestigationReport struct {
	ReportID        string                    `json:"report_id"`
	TenantID        string                    `json:"tenant_id"`
	TargetID        string                    `json:"target_id"` // UserID, SessionID, or Resource
	GeneratedAt     time.Time                 `json:"generated_at"`
	RiskScore       int                       `json:"risk_score"` // 0 to 100
	OverallSeverity Severity                  `json:"overall_severity"`
	Summary         string                    `json:"summary"`
	Anomalies       []*DetectedAnomaly        `json:"anomalies"`
	Recommendations []*SecurityRecommendation `json:"recommendations"`
	EventCount      int                       `json:"event_count"`
	TimeRangeStart  time.Time                 `json:"time_range_start"`
	TimeRangeEnd    time.Time                 `json:"time_range_end"`
}
