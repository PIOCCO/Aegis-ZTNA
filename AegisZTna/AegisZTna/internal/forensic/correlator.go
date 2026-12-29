package forensic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// IncidentSummary aggregates key metrics of an incident.
type IncidentSummary struct {
	TotalEvents         int      `json:"total_events"`
	AuthAttempts        int      `json:"auth_attempts"`
	PermittedRequests   int      `json:"permitted_requests"`
	DeniedRequests      int      `json:"denied_requests"`
	ReplayAttacks       int      `json:"replay_attacks"`
	HostTelemetryAlerts int      `json:"host_telemetry_alerts"`
	AccessedResources   []string `json:"accessed_resources"`
	GatewaysInvolved    []string `json:"gateways_involved"`
}

// CorrelatedIncident represents a unified, chronologically correlated forensic incident.
type CorrelatedIncident struct {
	IncidentID string            `json:"incident_id"`
	TenantID   string            `json:"tenant_id"`
	Target     string            `json:"target"` // SessionID, ActorID, or Resource
	StartTime  time.Time         `json:"start_time"`
	EndTime    time.Time         `json:"end_time"`
	Summary    IncidentSummary   `json:"summary"`
	Timeline   []*ForensicRecord `json:"timeline"`
}

// EventCorrelator analyzes forensic records to build incident chronologies.
type EventCorrelator struct {
	store EvidenceStore
}

// NewEventCorrelator initializes a new forensic event correlator.
func NewEventCorrelator(store EvidenceStore) *EventCorrelator {
	return &EventCorrelator{store: store}
}

// CorrelateBySession builds an incident timeline for all events tagged with a specific session ID.
func (c *EventCorrelator) CorrelateBySession(ctx context.Context, tenantID, sessionID string) (*CorrelatedIncident, error) {
	if tenantID == "" || sessionID == "" {
		return nil, ErrTenantMismatch
	}

	records, err := c.store.QueryTimeline(ctx, TimelineFilter{
		TenantID:   tenantID,
		Descending: false,
	})
	if err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}

	incident := &CorrelatedIncident{
		IncidentID: fmt.Sprintf("inc-sess-%s", sessionID),
		TenantID:   tenantID,
		Target:     sessionID,
		Timeline:   make([]*ForensicRecord, 0),
	}

	resMap := make(map[string]struct{})
	gwMap := make(map[string]struct{})

	for _, rec := range records {
		matched := false

		switch rec.EventType {
		case EventTypeAuth:
			var p AuthEventPayload
			if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err == nil && p.SessionID == sessionID {
				matched = true
				incident.Summary.AuthAttempts++
			}
		case EventTypePEPEnforce:
			var p PEPEnforcementPayload
			if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err == nil && p.SessionID == sessionID {
				matched = true
				if p.Decision == "PERMIT" {
					incident.Summary.PermittedRequests++
				} else {
					incident.Summary.DeniedRequests++
				}
				if p.Resource != "" {
					resMap[p.Resource] = struct{}{}
				}
				if p.GatewayID != "" {
					gwMap[p.GatewayID] = struct{}{}
				}
			}
		case EventTypeTunnel:
			var p TunnelEventPayload
			if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err == nil && p.SessionID == sessionID {
				matched = true
				if p.EventType == "REPLAY_ATTACK_DETECTED" {
					incident.Summary.ReplayAttacks++
				}
				if p.GatewayID != "" {
					gwMap[p.GatewayID] = struct{}{}
				}
			}
		default:
			// Fallback string matching in payload
			if strings.Contains(rec.PayloadJSON, sessionID) {
				matched = true
			}
		}

		if matched {
			incident.Timeline = append(incident.Timeline, rec)
			if incident.StartTime.IsZero() || rec.Timestamp.Before(incident.StartTime) {
				incident.StartTime = rec.Timestamp
			}
			if rec.Timestamp.After(incident.EndTime) {
				incident.EndTime = rec.Timestamp
			}
		}
	}

	incident.Summary.TotalEvents = len(incident.Timeline)
	for r := range resMap {
		incident.Summary.AccessedResources = append(incident.Summary.AccessedResources, r)
	}
	for g := range gwMap {
		incident.Summary.GatewaysInvolved = append(incident.Summary.GatewaysInvolved, g)
	}

	return incident, nil
}

// CorrelateByActor builds an incident timeline for all events associated with a specific user/actor.
func (c *EventCorrelator) CorrelateByActor(ctx context.Context, tenantID, actorID string, window time.Duration) (*CorrelatedIncident, error) {
	if tenantID == "" || actorID == "" {
		return nil, ErrTenantMismatch
	}

	filter := TimelineFilter{
		TenantID:   tenantID,
		Descending: false,
	}
	if window > 0 {
		filter.StartTime = time.Now().UTC().Add(-window)
	}

	records, err := c.store.QueryTimeline(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}

	incident := &CorrelatedIncident{
		IncidentID: fmt.Sprintf("inc-actor-%s", actorID),
		TenantID:   tenantID,
		Target:     actorID,
		Timeline:   make([]*ForensicRecord, 0),
	}

	resMap := make(map[string]struct{})
	gwMap := make(map[string]struct{})

	for _, rec := range records {
		matched := false

		switch rec.EventType {
		case EventTypeAuth:
			var p AuthEventPayload
			if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err == nil && p.UserID == actorID {
				matched = true
				incident.Summary.AuthAttempts++
			}
		case EventTypePEPEnforce:
			var p PEPEnforcementPayload
			if err := json.Unmarshal([]byte(rec.PayloadJSON), &p); err == nil && p.UserID == actorID {
				matched = true
				if p.Decision == "PERMIT" {
					incident.Summary.PermittedRequests++
				} else {
					incident.Summary.DeniedRequests++
				}
				if p.Resource != "" {
					resMap[p.Resource] = struct{}{}
				}
				if p.GatewayID != "" {
					gwMap[p.GatewayID] = struct{}{}
				}
			}
		default:
			if strings.Contains(rec.PayloadJSON, actorID) {
				matched = true
			}
		}

		if matched {
			incident.Timeline = append(incident.Timeline, rec)
			if incident.StartTime.IsZero() || rec.Timestamp.Before(incident.StartTime) {
				incident.StartTime = rec.Timestamp
			}
			if rec.Timestamp.After(incident.EndTime) {
				incident.EndTime = rec.Timestamp
			}
		}
	}

	incident.Summary.TotalEvents = len(incident.Timeline)
	for r := range resMap {
		incident.Summary.AccessedResources = append(incident.Summary.AccessedResources, r)
	}
	for g := range gwMap {
		incident.Summary.GatewaysInvolved = append(incident.Summary.GatewaysInvolved, g)
	}

	return incident, nil
}
