package forensic

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ExternalForwarderConfig configures asynchronous forwarding of forensic records
// to an external AEGIS Digital Forensics FastAPI service (POST /api/v1/events).
type ExternalForwarderConfig struct {
	Endpoint  string
	APIKey    string
	QueueSize int
	Timeout   time.Duration
}

// ExternalForwarder asynchronously ships committed ForensicRecords to the Python
// forensics API without ever blocking or failing gateway operations.
type ExternalForwarder struct {
	endpoint string
	apiKey   string
	client   *http.Client
	queue    chan *ForensicRecord
	stopOnce sync.Once
	done     chan struct{}
}

type externalForensicEvent struct {
	EventID    string                 `json:"event_id"`
	SourceType string                 `json:"source_type"`
	SourceID   string                 `json:"source_id"`
	EventType  string                 `json:"event_type"`
	EventTime  string                 `json:"event_time"`
	UserID     string                 `json:"user_id,omitempty"`
	SessionID  string                 `json:"session_id,omitempty"`
	ResourceID string                 `json:"resource_id,omitempty"`
	Simulated  bool                   `json:"simulated"`
	Details    map[string]interface{} `json:"details"`
}

// NewExternalForwarder starts a background worker that forwards forensic records
// to the configured endpoint (e.g. "http://127.0.0.1:8000" or ".../api/v1/events").
func NewExternalForwarder(cfg ExternalForwarderConfig) (*ExternalForwarder, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("forensics endpoint cannot be empty")
	}
	if !strings.HasSuffix(endpoint, "/api/v1/events") {
		endpoint = strings.TrimRight(endpoint, "/") + "/api/v1/events"
	}

	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = 256
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	f := &ExternalForwarder{
		endpoint: endpoint,
		apiKey:   cfg.APIKey,
		client:   &http.Client{Timeout: timeout},
		queue:    make(chan *ForensicRecord, qSize),
		done:     make(chan struct{}),
	}
	go f.worker()
	return f, nil
}

// Enqueue schedules a record for asynchronous delivery. If the queue is full or
// the forwarder is closed, the record is dropped so the gateway is never blocked.
func (f *ExternalForwarder) Enqueue(rec *ForensicRecord) {
	if f == nil || rec == nil {
		return
	}
	select {
	case f.queue <- rec:
	default:
		// Drop rather than block the ZTNA data/control plane.
	}
}

// Close flushes queued events and stops the background worker.
func (f *ExternalForwarder) Close(ctx context.Context) {
	if f == nil {
		return
	}
	f.stopOnce.Do(func() {
		close(f.queue)
	})
	select {
	case <-f.done:
	case <-ctx.Done():
	}
}

func (f *ExternalForwarder) worker() {
	defer close(f.done)
	for rec := range f.queue {
		if err := f.sendRecord(rec); err != nil {
			log.Printf("[WARN] forensics forwarder drop (seq=%d): %v", rec.Sequence, err)
		}
	}
}

func (f *ExternalForwarder) sendRecord(rec *ForensicRecord) error {
	payload := buildExternalEvent(rec)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, f.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if f.apiKey != "" {
		req.Header.Set("X-API-Key", f.apiKey)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func buildExternalEvent(rec *ForensicRecord) externalForensicEvent {
	details := make(map[string]interface{})
	if rec.PayloadJSON != "" {
		_ = json.Unmarshal([]byte(rec.PayloadJSON), &details)
	}
	details["tenant_id"] = rec.TenantID
	details["sequence"] = rec.Sequence
	details["record_hash"] = rec.RecordHash

	ts := rec.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	sourceID := rec.SourceID
	if sourceID == "" {
		sourceID = "aegisztna-gateway"
	}

	evt := externalForensicEvent{
		EventID:    newUUIDv4(),
		SourceType: "ztna-gateway",
		SourceID:   truncateStr(sourceID, 120),
		EventType:  truncateStr(string(rec.EventType), 120),
		EventTime:  ts.UTC().Format(time.RFC3339Nano),
		UserID:     truncateStr(firstString(details, "user_id", "subject", "actor_id"), 120),
		SessionID:  truncateStr(firstString(details, "session_id"), 120),
		ResourceID: truncateStr(firstString(details, "resource_id", "resource", "target_resource"), 120),
		Simulated:  false,
		Details:    details,
	}
	return evt
}

func firstString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
