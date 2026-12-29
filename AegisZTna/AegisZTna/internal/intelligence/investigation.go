package intelligence

import (
	"context"
	"fmt"
	"strings"
	"time"

	"aegisztna/internal/forensic"
)

// InvestigationService orchestrates read-only forensic investigations and reporting.
type InvestigationService struct {
	store      forensic.EvidenceStore
	detector   *AnomalyDetector
	advisor    *RecommendationEngine
	correlator *forensic.EventCorrelator
}

// NewInvestigationService initializes the forensic investigation service.
func NewInvestigationService(store forensic.EvidenceStore, detector *AnomalyDetector, advisor *RecommendationEngine) *InvestigationService {
	return &InvestigationService{
		store:      store,
		detector:   detector,
		advisor:    advisor,
		correlator: forensic.NewEventCorrelator(store),
	}
}

// GenerateIncidentReport builds an exhaustive investigation report for a user, session, or resource.
func (s *InvestigationService) GenerateIncidentReport(ctx context.Context, tenantID, targetID string, window time.Duration) (*InvestigationReport, error) {
	if tenantID == "" || targetID == "" {
		return nil, fmt.Errorf("tenantID and targetID are required")
	}

	// 1. Detect anomalies across tenant
	anomalies, err := s.detector.AnalyzeTenant(ctx, tenantID, window)
	if err != nil {
		return nil, fmt.Errorf("analyze anomalies: %w", err)
	}

	// Filter anomalies matching target
	var targetAnomalies []*DetectedAnomaly
	for _, a := range anomalies {
		if a.TargetIdentity == targetID || a.TargetResource == targetID || strings.Contains(a.Description, targetID) {
			targetAnomalies = append(targetAnomalies, a)
		}
	}

	// 2. Synthesize proposals (strictly pending admin review)
	recommendations := s.advisor.SynthesizeRecommendations(targetAnomalies)

	// 3. Correlate timeline events
	incident, err := s.correlator.CorrelateByActor(ctx, tenantID, targetID, window)
	if err != nil || incident.Summary.TotalEvents == 0 {
		// Fallback correlate by session
		incident, _ = s.correlator.CorrelateBySession(ctx, tenantID, targetID)
	}

	// 4. Calculate Risk Score (0-100)
	score := 0
	highestSeverity := SeverityLow
	for _, a := range targetAnomalies {
		switch a.Severity {
		case SeverityCritical:
			score += 40
			highestSeverity = SeverityCritical
		case SeverityHigh:
			score += 25
			if highestSeverity != SeverityCritical {
				highestSeverity = SeverityHigh
			}
		case SeverityMedium:
			score += 15
			if highestSeverity != SeverityCritical && highestSeverity != SeverityHigh {
				highestSeverity = SeverityMedium
			}
		case SeverityLow:
			score += 5
		}
	}
	if score > 100 {
		score = 100
	}

	eventCount := 0
	startTime := time.Now().UTC()
	endTime := startTime
	if incident != nil {
		eventCount = incident.Summary.TotalEvents
		if !incident.StartTime.IsZero() {
			startTime = incident.StartTime
		}
		if !incident.EndTime.IsZero() {
			endTime = incident.EndTime
		}
	}

	report := &InvestigationReport{
		ReportID:        fmt.Sprintf("rep-%s-%d", tenantID, time.Now().UnixNano()),
		TenantID:        tenantID,
		TargetID:        targetID,
		GeneratedAt:     time.Now().UTC(),
		RiskScore:       score,
		OverallSeverity: highestSeverity,
		Summary:         fmt.Sprintf("Investigation for %s in tenant %s identified %d anomalies across %d forensic events. Risk Score: %d/100 (%s).", targetID, tenantID, len(targetAnomalies), eventCount, score, highestSeverity),
		Anomalies:       targetAnomalies,
		Recommendations: recommendations,
		EventCount:      eventCount,
		TimeRangeStart:  startTime,
		TimeRangeEnd:    endTime,
	}

	return report, nil
}

// RenderMarkdown creates a formatted markdown incident summary for executive review.
func (r *InvestigationReport) RenderMarkdown() string {
	var b strings.Builder

	b.WriteString(fmt.Sprintf("# AegisZTNA Forensic Incident Report: %s\n\n", r.TargetID))
	b.WriteString(fmt.Sprintf("- **Tenant**: `%s`\n", r.TenantID))
	b.WriteString(fmt.Sprintf("- **Generated At**: `%s`\n", r.GeneratedAt.Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("- **Risk Score**: `%d / 100` (**%s**)\n", r.RiskScore, r.OverallSeverity))
	b.WriteString(fmt.Sprintf("- **Forensic Events Audited**: `%d`\n\n", r.EventCount))

	b.WriteString("## Executive Summary\n\n")
	b.WriteString(r.Summary + "\n\n")

	b.WriteString("## Detected Security Anomalies\n\n")
	if len(r.Anomalies) == 0 {
		b.WriteString("No behavioral anomalies detected during observation window.\n\n")
	} else {
		for _, a := range r.Anomalies {
			b.WriteString(fmt.Sprintf("### [%s] %s\n", a.Severity, a.Title))
			b.WriteString(fmt.Sprintf("- **Anomaly ID**: `%s`\n", a.AnomalyID))
			b.WriteString(fmt.Sprintf("- **Type**: `%s`\n", a.Type))
			b.WriteString(fmt.Sprintf("- **Description**: %s\n\n", a.Description))
		}
	}

	b.WriteString("## Recommended Remediation Actions (Human Approval Required)\n\n")
	if len(r.Recommendations) == 0 {
		b.WriteString("No immediate remediation actions proposed.\n\n")
	} else {
		for _, rec := range r.Recommendations {
			b.WriteString(fmt.Sprintf("### Proposal: %s\n", rec.Title))
			b.WriteString(fmt.Sprintf("- **Recommendation ID**: `%s`\n", rec.RecommendationID))
			b.WriteString(fmt.Sprintf("- **Severity**: `%s`\n", rec.Severity))
			b.WriteString(fmt.Sprintf("- **Action Type**: `%s`\n", rec.ActionType))
			b.WriteString(fmt.Sprintf("- **Status**: `%s` (Requires Admin Review)\n", rec.Status))
			b.WriteString(fmt.Sprintf("- **Justification**: %s\n\n", rec.Justification))
		}
	}

	return b.String()
}
