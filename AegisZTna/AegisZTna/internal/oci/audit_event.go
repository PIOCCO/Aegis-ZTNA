package oci

import (
	"encoding/json"
	"errors"
	"time"
)

// AuditEvent represents an Oracle Cloud Infrastructure Audit event (CloudEvents format).
type AuditEvent struct {
	EventType          string         `json:"eventType"`
	CloudEventsVersion string         `json:"cloudEventsVersion"`
	EventID            string         `json:"eventID"`
	Source             string         `json:"source"` // e.g. "VirtualNetwork", "ComputeApi", "Identity"
	EventTime          time.Time      `json:"eventTime"`
	ContentType        string         `json:"contentType"`
	Data               AuditEventData `json:"data"`
}

type AuditEventData struct {
	CompartmentID   string                 `json:"compartmentId"`
	CompartmentName string                 `json:"compartmentName,omitempty"`
	ResourceID      string                 `json:"resourceId"`
	ResourceName    string                 `json:"resourceName,omitempty"`
	Identity        AuditIdentity          `json:"identity"`
	Request         map[string]interface{} `json:"request,omitempty"`
	Response        map[string]interface{} `json:"response,omitempty"`
	StateChange     *AuditStateChange      `json:"stateChange,omitempty"`
	AdditionalData  map[string]interface{} `json:"additionalData,omitempty"`
}

type AuditIdentity struct {
	PrincipalID   string `json:"principalId"`
	PrincipalName string `json:"principalName"`
	IPAddress     string `json:"ipAddress,omitempty"`
	UserAgent     string `json:"userAgent,omitempty"`
	AuthType      string `json:"authType,omitempty"`
}

type AuditStateChange struct {
	Previous map[string]interface{} `json:"previous,omitempty"`
	Current  map[string]interface{} `json:"current,omitempty"`
}

// ParseAuditEvent parses raw JSON into a structured OCI AuditEvent.
func ParseAuditEvent(rawJSON []byte) (*AuditEvent, error) {
	if len(rawJSON) == 0 {
		return nil, errors.New("empty audit event payload")
	}
	var ev AuditEvent
	if err := json.Unmarshal(rawJSON, &ev); err != nil {
		return nil, err
	}
	if ev.EventType == "" || ev.Data.ResourceID == "" {
		return nil, errors.New("invalid OCI audit event: missing eventType or resourceId")
	}
	return &ev, nil
}
