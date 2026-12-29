package intelligence

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"aegisztna/internal/forensic"
)

// AnomalyDetector analyzes forensic event streams for security anomalies.
type AnomalyDetector struct {
	store forensic.EvidenceStore
}

// NewAnomalyDetector initializes an anomaly detector backed by an evidence store.
func NewAnomalyDetector(store forensic.EvidenceStore) *AnomalyDetector {
	return &AnomalyDetector{store: store}
}

// AnalyzeTenant analyzes recent events for a tenant within a given time window.
func (d *AnomalyDetector) AnalyzeTenant(ctx context.Context, tenantID string, window time.Duration) ([]*DetectedAnomaly, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("tenant ID required")
	}

	filter := forensic.TimelineFilter{
		TenantID:   tenantID,
		Descending: false,
	}
	if window > 0 {
		filter.StartTime = time.Now().UTC().Add(-window)
	}

	records, err := d.store.QueryTimeline(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("query forensic timeline: %w", err)
	}

	var anomalies []*DetectedAnomaly

	// Run specialized anomaly detection algorithms
	anomalies = append(anomalies, d.detectReplayFloods(tenantID, records)...)
	anomalies = append(anomalies, d.detectPolicyDenialSpikes(tenantID, records)...)
	anomalies = append(anomalies, d.detectImpossibleTravel(tenantID, records)...)
	anomalies = append(anomalies, d.detectRevokedLeaseReuse(tenantID, records)...)

	return anomalies, nil
}

// detectReplayFloods detects clusters of anti-replay sliding window rejections.
func (d *AnomalyDetector) detectReplayFloods(tenantID string, records []*forensic.ForensicRecord) []*DetectedAnomaly {
	type replayTracker struct {
		count     int
		sequences []uint64
		gateway   string
		sessionID string
	}

	trackers := make(map[string]*replayTracker) // sessionID -> tracker

	for _, rec := range records {
		if rec.EventType != forensic.EventTypeTunnel {
			continue
		}

		var p forensic.TunnelEventPayload
		if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err != nil {
			continue
		}

		if p.EventType == "REPLAY_ATTACK_DETECTED" {
			key := p.SessionID
			if key == "" {
				key = rec.SourceID
			}
			t, ok := trackers[key]
			if !ok {
				t = &replayTracker{gateway: p.GatewayID, sessionID: p.SessionID}
				trackers[key] = t
			}
			t.count++
			t.sequences = append(t.sequences, rec.Sequence)
		}
	}

	var anomalies []*DetectedAnomaly
	for sessID, t := range trackers {
		if t.count >= 2 { // Threshold: 2 or more replay events detected
			severity := SeverityHigh
			if t.count >= 5 {
				severity = SeverityCritical
			}

			anomalies = append(anomalies, &DetectedAnomaly{
				AnomalyID:               fmt.Sprintf("anom-replay-%s-%d", sessID, time.Now().UnixNano()),
				TenantID:                tenantID,
				Type:                    AnomalyReplayFlood,
				Severity:                severity,
				Title:                   "Packet Replay Attack Flood Detected",
				Description:             fmt.Sprintf("Anti-replay sliding window rejected %d sequenced packets for session %s at gateway %s.", t.count, sessID, t.gateway),
				TargetIdentity:          sessID,
				SourceGateway:           t.gateway,
				DetectedAt:              time.Now().UTC(),
				EvidenceRecordSequences: t.sequences,
				Details: map[string]interface{}{
					"session_id":     sessID,
					"rejected_count": t.count,
					"gateway_id":     t.gateway,
				},
			})
		}
	}

	return anomalies
}

// detectPolicyDenialSpikes detects sudden clusters of PEP DENY events for a user or against a resource.
func (d *AnomalyDetector) detectPolicyDenialSpikes(tenantID string, records []*forensic.ForensicRecord) []*DetectedAnomaly {
	type denialTracker struct {
		userDenials     map[string]int      // user -> count
		userSequences   map[string][]uint64 // user -> sequences
		resourceDenials map[string]int      // resource -> count
	}

	tracker := denialTracker{
		userDenials:     make(map[string]int),
		userSequences:   make(map[string][]uint64),
		resourceDenials: make(map[string]int),
	}

	for _, rec := range records {
		if rec.EventType != forensic.EventTypePEPEnforce {
			continue
		}

		var p forensic.PEPEnforcementPayload
		if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err != nil {
			continue
		}

		if p.Decision == "DENY" {
			if p.UserID != "" {
				tracker.userDenials[p.UserID]++
				tracker.userSequences[p.UserID] = append(tracker.userSequences[p.UserID], rec.Sequence)
			}
			if p.Resource != "" {
				tracker.resourceDenials[p.Resource]++
			}
		}
	}

	var anomalies []*DetectedAnomaly
	for user, count := range tracker.userDenials {
		if count >= 3 { // Threshold: 3 or more access denials
			severity := SeverityMedium
			if count >= 10 {
				severity = SeverityHigh
			}

			anomalies = append(anomalies, &DetectedAnomaly{
				AnomalyID:               fmt.Sprintf("anom-deny-%s-%d", user, time.Now().UnixNano()),
				TenantID:                tenantID,
				Type:                    AnomalyPolicyDenialSpike,
				Severity:                severity,
				Title:                   "High Rate of Policy Access Denials",
				Description:             fmt.Sprintf("Identity %s generated %d policy access denials across protected resources.", user, count),
				TargetIdentity:          user,
				DetectedAt:              time.Now().UTC(),
				EvidenceRecordSequences: tracker.userSequences[user],
				Details: map[string]interface{}{
					"user_id":      user,
					"denial_count": count,
				},
			})
		}
	}

	return anomalies
}

// detectImpossibleTravel detects logins/sessions for the same identity originating from different IP networks in rapid succession.
func (d *AnomalyDetector) detectImpossibleTravel(tenantID string, records []*forensic.ForensicRecord) []*DetectedAnomaly {
	type userLogin struct {
		ip        string
		timestamp time.Time
		sequence  uint64
	}

	logins := make(map[string][]userLogin) // user -> logins

	for _, rec := range records {
		if rec.EventType != forensic.EventTypeAuth {
			continue
		}

		var p forensic.AuthEventPayload
		if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err != nil {
			continue
		}

		if p.Action == "LOGIN" && p.Status == "SUCCESS" && p.UserID != "" && p.ClientIP != "" {
			logins[p.UserID] = append(logins[p.UserID], userLogin{
				ip:        p.ClientIP,
				timestamp: rec.Timestamp,
				sequence:  rec.Sequence,
			})
		}
	}

	var anomalies []*DetectedAnomaly
	for user, userLogs := range logins {
		if len(userLogs) < 2 {
			continue
		}

		for i := 1; i < len(userLogs); i++ {
			prev := userLogs[i-1]
			curr := userLogs[i]

			// If IPs differ and occurred within 15 minutes
			if prev.ip != curr.ip && curr.timestamp.Sub(prev.timestamp) < 15*time.Minute {
				// Simple subnet check: if first two octets differ, considered disparate network
				prevOctets := strings.Split(prev.ip, ".")
				currOctets := strings.Split(curr.ip, ".")
				if len(prevOctets) >= 2 && len(currOctets) >= 2 && (prevOctets[0] != currOctets[0] || prevOctets[1] != currOctets[1]) {
					anomalies = append(anomalies, &DetectedAnomaly{
						AnomalyID:               fmt.Sprintf("anom-travel-%s-%d", user, time.Now().UnixNano()),
						TenantID:                tenantID,
						Type:                    AnomalyImpossibleTravel,
						Severity:                SeverityHigh,
						Title:                   "Impossible Travel Velocity Detected",
						Description:             fmt.Sprintf("Identity %s authenticated from disparate IPs %s and %s within %v.", user, prev.ip, curr.ip, curr.timestamp.Sub(prev.timestamp).Round(time.Second)),
						TargetIdentity:          user,
						DetectedAt:              time.Now().UTC(),
						EvidenceRecordSequences: []uint64{prev.sequence, curr.sequence},
						Details: map[string]interface{}{
							"user_id":       user,
							"ip_1":          prev.ip,
							"ip_2":          curr.ip,
							"time_interval": curr.timestamp.Sub(prev.timestamp).String(),
						},
					})
					break
				}
			}
		}
	}

	return anomalies
}

// detectRevokedLeaseReuse detects attempts to present revoked or expired authorization leases.
func (d *AnomalyDetector) detectRevokedLeaseReuse(tenantID string, records []*forensic.ForensicRecord) []*DetectedAnomaly {
	var anomalies []*DetectedAnomaly

	for _, rec := range records {
		if rec.EventType != forensic.EventTypePEPEnforce {
			continue
		}

		var p forensic.PEPEnforcementPayload
		if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err != nil {
			continue
		}

		if p.Decision == "DENY" && (strings.Contains(strings.ToLower(p.DenialReason), "revoked") || strings.Contains(strings.ToLower(p.DenialReason), "expired")) {
			anomalies = append(anomalies, &DetectedAnomaly{
				AnomalyID:               fmt.Sprintf("anom-lease-reuse-%s-%d", p.SessionID, time.Now().UnixNano()),
				TenantID:                tenantID,
				Type:                    AnomalyRevokedLeaseReuse,
				Severity:                SeverityHigh,
				Title:                   "Attempted Use of Revoked or Expired Lease",
				Description:             fmt.Sprintf("Gateway %s rejected request for resource %s: %s.", p.GatewayID, p.Resource, p.DenialReason),
				TargetIdentity:          p.UserID,
				TargetResource:          p.Resource,
				SourceGateway:           p.GatewayID,
				DetectedAt:              time.Now().UTC(),
				EvidenceRecordSequences: []uint64{rec.Sequence},
				Details: map[string]interface{}{
					"session_id":    p.SessionID,
					"user_id":       p.UserID,
					"resource":      p.Resource,
					"denial_reason": p.DenialReason,
				},
			})
		}
	}

	return anomalies
}
