package forensic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestExternalForwarder(t *testing.T) {
	var (
		mu       sync.Mutex
		received []externalForensicEvent
		gotKey   string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/events" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		gotKey = r.Header.Get("X-API-Key")
		var evt externalForensicEvent
		if err := json.NewDecoder(r.Body).Decode(&evt); err == nil {
			received = append(received, evt)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	fwd, err := NewExternalForwarder(ExternalForwarderConfig{
		Endpoint: srv.URL,
		APIKey:   "test-ingest-key",
	})
	if err != nil {
		t.Fatalf("NewExternalForwarder: %v", err)
	}

	store := NewMemoryEvidenceStore()
	ing := NewIngestor(store, nil)
	ing.SetExternalForwarder(fwd)

	_, err = ing.IngestBatch(context.Background(), IngestRequest{
		TenantID: "tenant-corp",
		SourceID: "gw-01",
		Events: []IngestEvent{
			{
				EventType: string(EventTypePEPEnforce),
				Payload:   json.RawMessage(`{"user_id":"alice","session_id":"sess-1","resource_id":"db-prod"}`),
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	fwd.Close(ctx)

	mu.Lock()
	defer mu.Unlock()
	if gotKey != "test-ingest-key" {
		t.Fatalf("expected X-API-Key test-ingest-key, got %q", gotKey)
	}
	if len(received) != 1 {
		t.Fatalf("expected 1 forwarded event, got %d", len(received))
	}
	if received[0].SourceType != "ztna-gateway" || received[0].Simulated {
		t.Fatalf("unexpected event metadata: %+v", received[0])
	}
	if received[0].UserID != "alice" || received[0].SessionID != "sess-1" || received[0].ResourceID != "db-prod" {
		t.Fatalf("unexpected extracted IDs: %+v", received[0])
	}
}
