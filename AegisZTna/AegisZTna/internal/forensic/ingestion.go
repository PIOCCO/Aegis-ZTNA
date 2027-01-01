package forensic

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// IngestRequest represents a batch of forensic events submitted by a gateway or agent.
type IngestRequest struct {
	TenantID string        `json:"tenant_id"`
	SourceID string        `json:"source_id"` // Node ID or Gateway ID
	Events   []IngestEvent `json:"events"`
}

// IngestEvent represents a single event submitted for ingestion.
type IngestEvent struct {
	EventType string          `json:"event_type"`
	Payload   json.RawMessage `json:"payload"`
}

// IngestResponse returns the ingestion result with committed sequence numbers.
type IngestResponse struct {
	TenantID        string   `json:"tenant_id"`
	CommittedCount  int      `json:"committed_count"`
	FirstSequence   uint64   `json:"first_sequence"`
	LastSequence    uint64   `json:"last_sequence"`
	LatestChainHash string   `json:"latest_chain_hash"`
	RecordHashes    []string `json:"record_hashes"`
}

// Ingestor coordinates multi-tenant evidence ingestion, chain management, and API handling.
type Ingestor struct {
	mu        sync.RWMutex
	store     EvidenceStore
	signer    *Signer
	verifier  *ChainVerifier
	chains    map[string]*EvidenceChain // tenantID -> chain
	forwarder *ExternalForwarder
}

// SetExternalForwarder attaches an optional asynchronous HTTP forwarder for external forensic APIs.
func (ing *Ingestor) SetExternalForwarder(f *ExternalForwarder) {
	ing.mu.Lock()
	defer ing.mu.Unlock()
	ing.forwarder = f
}

// RecordGatewayEvent is a convenience helper for gateway handlers to record a single
// structured forensic event without needing to construct an IngestRequest.
func (ing *Ingestor) RecordGatewayEvent(ctx context.Context, tenantID, sourceID, eventType string, payload map[string]interface{}) {
	if ing == nil || tenantID == "" || eventType == "" {
		return
	}
	if sourceID == "" {
		sourceID = "aegisztna-gateway"
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = ing.IngestBatch(ctx, IngestRequest{
		TenantID: tenantID,
		SourceID: sourceID,
		Events: []IngestEvent{
			{
				EventType: eventType,
				Payload:   raw,
			},
		},
	})
}

// NewIngestor creates an initialized Ingestor.
func NewIngestor(store EvidenceStore, signer *Signer) *Ingestor {
	var verifier *ChainVerifier
	if signer != nil {
		keys := map[string]ed25519.PublicKey{
			signer.KeyID(): signer.PublicKey(),
		}
		verifier = NewChainVerifier(NewVerifier(keys))
	} else {
		verifier = NewChainVerifier(NewVerifier(nil))
	}

	return &Ingestor{
		store:    store,
		signer:   signer,
		verifier: verifier,
		chains:   make(map[string]*EvidenceChain),
	}
}

// GetOrCreateChain returns the thread-safe chain coordinator for a tenant.
func (ing *Ingestor) GetOrCreateChain(tenantID string) (*EvidenceChain, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	ing.mu.Lock()
	defer ing.mu.Unlock()

	if chain, ok := ing.chains[tenantID]; ok {
		return chain, nil
	}

	chain, err := NewEvidenceChain(tenantID, ing.store, ing.signer)
	if err != nil {
		return nil, err
	}
	ing.chains[tenantID] = chain
	return chain, nil
}

// IngestBatch ingests a slice of events into a tenant's evidence chain.
func (ing *Ingestor) IngestBatch(ctx context.Context, req IngestRequest) (*IngestResponse, error) {
	if req.TenantID == "" {
		return nil, ErrTenantMismatch
	}
	if req.SourceID == "" {
		return nil, errors.New("source_id is required")
	}
	if len(req.Events) == 0 {
		return nil, errors.New("events list cannot be empty")
	}

	chain, err := ing.GetOrCreateChain(req.TenantID)
	if err != nil {
		return nil, err
	}

	resp := &IngestResponse{
		TenantID:     req.TenantID,
		RecordHashes: make([]string, 0, len(req.Events)),
	}

	for _, evt := range req.Events {
		if evt.EventType == "" {
			return nil, errors.New("event_type cannot be empty")
		}

		rec, err := chain.Append(ctx, req.SourceID, evt.EventType, evt.Payload)
		if err != nil {
			return nil, fmt.Errorf("append event (%s): %w", evt.EventType, err)
		}

		ing.mu.RLock()
		fwd := ing.forwarder
		ing.mu.RUnlock()
		if fwd != nil {
			fwd.Enqueue(rec)
		}

		if resp.FirstSequence == 0 {
			resp.FirstSequence = rec.Sequence
		}
		resp.LastSequence = rec.Sequence
		resp.RecordHashes = append(resp.RecordHashes, rec.RecordHash)
		resp.LatestChainHash = rec.RecordHash
		resp.CommittedCount++
	}

	return resp, nil
}

// RegisterRoutes attaches forensic evidence API routes to an http.ServeMux.
func (ing *Ingestor) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/forensics/ingest", ing.handleIngest)
	mux.HandleFunc("GET /v1/forensics/timeline", ing.handleTimeline)
	mux.HandleFunc("GET /v1/forensics/verify", ing.handleVerify)
	mux.HandleFunc("POST /v1/forensics/checkpoints", ing.handleCreateCheckpoint)
	mux.HandleFunc("GET /v1/forensics/checkpoints", ing.handleListCheckpoints)
	mux.HandleFunc("GET /v1/forensics/incident", ing.handleGetIncident)
}

func (ing *Ingestor) handleIngest(w http.ResponseWriter, r *http.Request) {
	var req IngestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	resp, err := ing.IngestBatch(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

func (ing *Ingestor) handleTimeline(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		http.Error(w, "tenant_id parameter required", http.StatusBadRequest)
		return
	}

	filter := TimelineFilter{
		TenantID:  tenantID,
		SourceID:  r.URL.Query().Get("source_id"),
		EventType: r.URL.Query().Get("event_type"),
	}

	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if limit, err := strconv.Atoi(limitStr); err == nil && limit > 0 {
			filter.Limit = limit
		}
	}
	if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
		if offset, err := strconv.Atoi(offsetStr); err == nil && offset >= 0 {
			filter.Offset = offset
		}
	}
	if r.URL.Query().Get("desc") == "true" {
		filter.Descending = true
	}

	records, err := ing.store.QueryTimeline(r.Context(), filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"tenant_id": tenantID,
		"records":   records,
		"count":     len(records),
	})
}

func (ing *Ingestor) handleVerify(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		http.Error(w, "tenant_id parameter required", http.StatusBadRequest)
		return
	}

	var pubKey ed25519.PublicKey
	if ing.signer != nil {
		pubKey = ing.signer.PublicKey()
	}

	report, err := ing.verifier.VerifyTenantChain(r.Context(), tenantID, ing.store, pubKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func (ing *Ingestor) handleCreateCheckpoint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID      string `json:"tenant_id"`
		CheckpointID  string `json:"checkpoint_id"`
		StartSequence uint64 `json:"start_sequence"`
		EndSequence   uint64 `json:"end_sequence"`
	}

	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	chain, err := ing.GetOrCreateChain(body.TenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	cp, err := chain.CreateCheckpoint(r.Context(), body.CheckpointID, body.StartSequence, body.EndSequence)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(cp)
}

func (ing *Ingestor) handleListCheckpoints(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		http.Error(w, "tenant_id parameter required", http.StatusBadRequest)
		return
	}

	checkpoints, err := ing.store.GetCheckpoints(r.Context(), tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"tenant_id":   tenantID,
		"checkpoints": checkpoints,
		"count":       len(checkpoints),
	})
}

func (ing *Ingestor) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	sessionID := r.URL.Query().Get("session_id")
	actorID := r.URL.Query().Get("actor_id")

	if tenantID == "" {
		http.Error(w, "tenant_id parameter required", http.StatusBadRequest)
		return
	}

	correlator := NewEventCorrelator(ing.store)
	var incident *CorrelatedIncident
	var err error

	if sessionID != "" {
		incident, err = correlator.CorrelateBySession(r.Context(), tenantID, sessionID)
	} else if actorID != "" {
		incident, err = correlator.CorrelateByActor(r.Context(), tenantID, actorID, 24*time.Hour)
	} else {
		http.Error(w, "either session_id or actor_id parameter required", http.StatusBadRequest)
		return
	}

	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(incident)
}
