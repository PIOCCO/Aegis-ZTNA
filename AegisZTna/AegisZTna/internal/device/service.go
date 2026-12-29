package device

import (
	"fmt"
	"time"

	"aegisztna/internal/database"
)

// Service provides device identity management and posture assessment.
type Service struct {
	store      database.Store
	thresholds MinimumThresholds
}

// NewService creates a Device Service instance.
func NewService(store database.Store, thresholds MinimumThresholds) *Service {
	return &Service{
		store:      store,
		thresholds: thresholds,
	}
}

// RegisterDevice registers a new endpoint within a tenant.
func (s *Service) RegisterDevice(tenantID string, dev *database.Device) error {
	if dev.TrustStatus == "" {
		dev.TrustStatus = "PENDING"
	}
	if dev.TrustScore == 0 {
		dev.TrustScore = 50
	}
	return s.store.RegisterDevice(tenantID, dev)
}

// AssessPosture evaluates telemetry against security thresholds and updates device trust.
func (s *Service) AssessPosture(tenantID, deviceID string, telemetry PostureTelemetry) (*PostureReport, error) {
	dev, err := s.store.GetDevice(tenantID, deviceID)
	if err != nil {
		return nil, ErrDeviceNotFound
	}

	score, status, issues := s.computeScoreAndStatus(telemetry)

	// Persist posture updates into tenant database
	if err := s.store.UpdateDevicePosture(
		tenantID,
		deviceID,
		telemetry.DiskEncrypted,
		telemetry.FirewallEnabled,
		telemetry.EDRActive,
		score,
		status,
	); err != nil {
		return nil, fmt.Errorf("failed to persist device posture: %w", err)
	}

	// Audit posture evaluation
	_ = s.store.RecordAuditEvent(&database.AuditEvent{
		TenantID:  tenantID,
		ActorID:   dev.UserID,
		EventType: "POSTURE_CHANGE",
		Resource:  "device:" + deviceID,
		Action:    "assess",
		Status:    status,
		Reason:    fmt.Sprintf("trust_score=%d, issues=%d", score, len(issues)),
		Timestamp: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"device_id":   deviceID,
			"trust_score": score,
			"issues":      issues,
		},
	})

	return &PostureReport{
		DeviceID:         deviceID,
		TenantID:         tenantID,
		TrustStatus:      status,
		TrustScore:       score,
		ComplianceIssues: issues,
		EvaluatedAt:      time.Now().UTC(),
	}, nil
}

func (s *Service) computeScoreAndStatus(t PostureTelemetry) (int, string, []string) {
	var issues []string

	if t.Jailbroken {
		issues = append(issues, "critical: endpoint is rooted or jailbroken")
		return 0, "COMPROMISED", issues
	}

	score := 100

	if !t.DiskEncrypted {
		score -= 30
		issues = append(issues, "disk encryption is disabled")
	}

	if !t.FirewallEnabled {
		score -= 20
		issues = append(issues, "host firewall is disabled")
	}

	if !t.EDRActive {
		score -= 30
		issues = append(issues, "endpoint detection and response (EDR) agent is inactive")
	}

	if !t.CapturedAt.IsZero() && time.Since(t.CapturedAt) > 24*time.Hour {
		score -= 25
		issues = append(issues, "posture telemetry is older than 24 hours")
	}

	if score < 0 {
		score = 0
	}

	// Determine status against thresholds
	status := "TRUSTED"
	if s.thresholds.RequireDiskEncryption && !t.DiskEncrypted {
		status = "UNTRUSTED"
	} else if s.thresholds.RequireFirewall && !t.FirewallEnabled {
		status = "UNTRUSTED"
	} else if s.thresholds.RequireEDR && !t.EDRActive {
		status = "UNTRUSTED"
	} else if score < s.thresholds.MinTrustScore {
		status = "UNTRUSTED"
	}

	return score, status, issues
}
