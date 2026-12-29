package forensic_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aegisztna/internal/forensic"
)

func TestForensicChain_AppendAndVerify(t *testing.T) {
	ctx := context.Background()
	store := forensic.NewMemoryEvidenceStore()
	signer, err := forensic.GenerateSigner("test-key-1")
	if err != nil {
		t.Fatalf("generate signer: %v", err)
	}

	chain, err := forensic.NewEvidenceChain("tenant-alpha", store, signer)
	if err != nil {
		t.Fatalf("new evidence chain: %v", err)
	}

	// 1. Append Auth event
	authPayload := forensic.AuthEventPayload{
		SessionID: "sess-001",
		UserID:    "alice",
		ClientIP:  "192.168.1.50",
		Action:    "LOGIN",
		Status:    "SUCCESS",
		Timestamp: time.Now().UTC(),
	}
	rec1, err := chain.Append(ctx, "gw-node-1", forensic.EventTypeAuth, authPayload)
	if err != nil {
		t.Fatalf("append rec1: %v", err)
	}

	if rec1.Sequence != 1 {
		t.Errorf("expected sequence 1, got %d", rec1.Sequence)
	}
	if rec1.PrevHash != forensic.GenesisHash {
		t.Errorf("expected GenesisHash for record 1, got %s", rec1.PrevHash)
	}
	if rec1.Signature == "" {
		t.Errorf("expected non-empty signature on record 1")
	}

	// 2. Append PEP enforcement event
	pepPayload := forensic.PEPEnforcementPayload{
		GatewayID: "gw-node-1",
		SessionID: "sess-001",
		UserID:    "alice",
		Resource:  "app-finance",
		Action:    "CONNECT",
		Decision:  "PERMIT",
		Timestamp: time.Now().UTC(),
	}
	rec2, err := chain.Append(ctx, "gw-node-1", forensic.EventTypePEPEnforce, pepPayload)
	if err != nil {
		t.Fatalf("append rec2: %v", err)
	}

	if rec2.Sequence != 2 {
		t.Errorf("expected sequence 2, got %d", rec2.Sequence)
	}
	if rec2.PrevHash != rec1.RecordHash {
		t.Errorf("expected rec2.PrevHash == rec1.RecordHash, got %s != %s", rec2.PrevHash, rec1.RecordHash)
	}

	// 3. Append Tunnel event
	tunPayload := forensic.TunnelEventPayload{
		GatewayID: "gw-node-1",
		SessionID: "sess-001",
		VirtualIP: "10.100.0.2",
		EventType: "CONNECTED",
		Timestamp: time.Now().UTC(),
	}
	rec3, err := chain.Append(ctx, "gw-node-1", forensic.EventTypeTunnel, tunPayload)
	if err != nil {
		t.Fatalf("append rec3: %v", err)
	}

	if rec3.Sequence != 3 {
		t.Errorf("expected sequence 3, got %d", rec3.Sequence)
	}
	if rec3.PrevHash != rec2.RecordHash {
		t.Errorf("expected rec3.PrevHash == rec2.RecordHash, got %s != %s", rec3.PrevHash, rec2.RecordHash)
	}

	// 4. Verify entire chain
	v := forensic.NewVerifier(nil)
	_ = v.AddKey(signer.KeyID(), signer.PublicKey())
	chainVerifier := forensic.NewChainVerifier(v)

	report, err := chainVerifier.VerifyTenantChain(ctx, "tenant-alpha", store, signer.PublicKey())
	if err != nil {
		t.Fatalf("verify tenant chain: %v", err)
	}

	if !report.IsValid {
		t.Fatalf("expected chain to be valid, got invalid: %s", report.FailureReason)
	}
	if report.TotalRecords != 3 {
		t.Errorf("expected 3 total records, got %d", report.TotalRecords)
	}
	if !report.GenesisHashValid || !report.ChainIntact || !report.SignaturesValid {
		t.Errorf("unexpected report flags: %+v", report)
	}
}

func TestForensicChain_TamperDetection_PayloadModified(t *testing.T) {
	ctx := context.Background()
	store := forensic.NewMemoryEvidenceStore()
	signer, _ := forensic.GenerateSigner("test-key-1")
	chain, _ := forensic.NewEvidenceChain("tenant-victim", store, signer)

	_, _ = chain.Append(ctx, "gw-1", forensic.EventTypeAuth, map[string]string{"user": "alice", "action": "LOGIN"})
	_, _ = chain.Append(ctx, "gw-1", forensic.EventTypePEPEnforce, map[string]string{"user": "alice", "decision": "DENY"})

	v := forensic.NewVerifier(nil)
	_ = v.AddKey(signer.KeyID(), signer.PublicKey())
	chainVerifier := forensic.NewChainVerifier(v)

	// Verify valid initially
	rep1, _ := chainVerifier.VerifyTenantChain(ctx, "tenant-victim", store, signer.PublicKey())
	if !rep1.IsValid {
		t.Fatalf("expected valid before tampering")
	}

	// Tamper with record 2 payload directly in store
	rec2, err := store.GetRecord(ctx, "tenant-victim", 2)
	if err != nil {
		t.Fatalf("get rec2: %v", err)
	}

	// Mutate payload (e.g. attacker changes decision from DENY to PERMIT)
	tamperedRec := *rec2
	tamperedRec.PayloadJSON = `{"user":"alice","decision":"PERMIT"}`

	// Create a new memory store with tampered record
	tamperedStore := forensic.NewMemoryEvidenceStore()
	rec1, _ := store.GetRecord(ctx, "tenant-victim", 1)
	_ = tamperedStore.AppendRecord(ctx, rec1)

	// Append tampered rec2
	err = tamperedStore.AppendRecord(ctx, &tamperedRec)
	if err != nil {
		t.Fatalf("append tampered: %v", err)
	}

	rep2, err := chainVerifier.VerifyTenantChain(ctx, "tenant-victim", tamperedStore, signer.PublicKey())
	if err != nil {
		t.Fatalf("verify failed with error: %v", err)
	}

	if rep2.IsValid {
		t.Fatalf("expected audit to detect tampered payload, but reported valid")
	}
	if rep2.BrokenSequence != 2 {
		t.Errorf("expected broken sequence 2, got %d", rep2.BrokenSequence)
	}
}

func TestForensicChain_TamperDetection_BrokenHashPointer(t *testing.T) {
	ctx := context.Background()
	store := forensic.NewMemoryEvidenceStore()
	signer, _ := forensic.GenerateSigner("test-key-1")
	chain, _ := forensic.NewEvidenceChain("tenant-victim", store, signer)

	rec1, _ := chain.Append(ctx, "gw-1", forensic.EventTypeAuth, map[string]string{"user": "alice"})
	rec2, _ := chain.Append(ctx, "gw-1", forensic.EventTypePEPEnforce, map[string]string{"user": "alice"})

	// Corrupt rec1's hash in a new store
	tamperedStore := forensic.NewMemoryEvidenceStore()
	forgedRec1 := *rec1
	forgedRec1.RecordHash = "deadbeefcafebabe000000000000000000000000000000000000000000000000"
	_ = tamperedStore.AppendRecord(ctx, &forgedRec1)

	// Now rec2 has rec1's genuine hash as PrevHash, but stored rec1 has forged hash
	// So appending rec2 will fail hash pointer check in memory store or verifier
	v := forensic.NewVerifier(nil)
	_ = v.AddKey(signer.KeyID(), signer.PublicKey())
	chainVerifier := forensic.NewChainVerifier(v)

	rep, _ := chainVerifier.VerifyTenantChain(ctx, "tenant-victim", tamperedStore, signer.PublicKey())
	if rep.IsValid {
		t.Fatalf("expected failure on broken record hash")
	}
	_ = rec2
}

func TestForensicChain_Checkpoints(t *testing.T) {
	ctx := context.Background()
	store := forensic.NewMemoryEvidenceStore()
	signer, _ := forensic.GenerateSigner("signer-alpha")
	chain, _ := forensic.NewEvidenceChain("tenant-alpha", store, signer)

	for i := 1; i <= 5; i++ {
		_, err := chain.Append(ctx, "gw-1", forensic.EventTypePEPEnforce, map[string]int{"packet_index": i})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	cp, err := chain.CreateCheckpoint(ctx, "cp-001", 1, 5)
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}

	if cp.RecordCount != 5 {
		t.Errorf("expected 5 records in checkpoint, got %d", cp.RecordCount)
	}
	if cp.Signature == "" {
		t.Errorf("expected signature on checkpoint")
	}

	// Verify checkpoint signature
	if !cp.Verify(signer.PublicKey()) {
		t.Errorf("checkpoint signature verification failed")
	}

	// List checkpoints
	cps, err := store.GetCheckpoints(ctx, "tenant-alpha")
	if err != nil || len(cps) != 1 {
		t.Fatalf("expected 1 checkpoint in store, got %d (err: %v)", len(cps), err)
	}
}

func TestForensicChain_MultiTenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := forensic.NewMemoryEvidenceStore()
	signer, _ := forensic.GenerateSigner("signer-root")

	chainA, _ := forensic.NewEvidenceChain("tenant-A", store, signer)
	chainB, _ := forensic.NewEvidenceChain("tenant-B", store, signer)

	recA1, _ := chainA.Append(ctx, "gw-A", forensic.EventTypeAuth, map[string]string{"user": "alice-tenant-A"})
	recA2, _ := chainA.Append(ctx, "gw-A", forensic.EventTypePEPEnforce, map[string]string{"user": "alice-tenant-A"})

	recB1, _ := chainB.Append(ctx, "gw-B", forensic.EventTypeAuth, map[string]string{"user": "bob-tenant-B"})

	// Check sequences
	if recA1.Sequence != 1 || recA2.Sequence != 2 {
		t.Errorf("tenant A sequences wrong: %d, %d", recA1.Sequence, recA2.Sequence)
	}
	if recB1.Sequence != 1 {
		t.Errorf("tenant B sequence should start at 1, got %d", recB1.Sequence)
	}

	// Query timelines independently
	timelineA, _ := store.QueryTimeline(ctx, forensic.TimelineFilter{TenantID: "tenant-A"})
	timelineB, _ := store.QueryTimeline(ctx, forensic.TimelineFilter{TenantID: "tenant-B"})

	if len(timelineA) != 2 {
		t.Errorf("expected 2 records for tenant A, got %d", len(timelineA))
	}
	if len(timelineB) != 1 {
		t.Errorf("expected 1 record for tenant B, got %d", len(timelineB))
	}

	// Verify Tenant A records are not in Tenant B
	for _, r := range timelineA {
		if r.TenantID != "tenant-A" {
			t.Errorf("leak detected: record with tenant %s in tenant-A timeline", r.TenantID)
		}
	}
}

func TestForensic_EventCorrelator(t *testing.T) {
	ctx := context.Background()
	store := forensic.NewMemoryEvidenceStore()
	signer, _ := forensic.GenerateSigner("signer-1")
	chain, _ := forensic.NewEvidenceChain("tenant-prod", store, signer)

	sessionID := "sess-xyz-999"
	actorID := "charlie"

	// 1. Auth event
	_, _ = chain.Append(ctx, "gw-node-east", forensic.EventTypeAuth, forensic.AuthEventPayload{
		SessionID: sessionID,
		UserID:    actorID,
		Action:    "LOGIN",
		Status:    "SUCCESS",
		Timestamp: time.Now().UTC(),
	})

	// 2. PEP Permit event
	_, _ = chain.Append(ctx, "gw-node-east", forensic.EventTypePEPEnforce, forensic.PEPEnforcementPayload{
		GatewayID: "gw-node-east",
		SessionID: sessionID,
		UserID:    actorID,
		Resource:  "db-primary",
		Decision:  "PERMIT",
		Timestamp: time.Now().UTC(),
	})

	// 3. PEP Deny event
	_, _ = chain.Append(ctx, "gw-node-east", forensic.EventTypePEPEnforce, forensic.PEPEnforcementPayload{
		GatewayID: "gw-node-east",
		SessionID: sessionID,
		UserID:    actorID,
		Resource:  "admin-ssh",
		Decision:  "DENY",
		Timestamp: time.Now().UTC(),
	})

	// 4. Replay attack event
	_, _ = chain.Append(ctx, "gw-node-east", forensic.EventTypeTunnel, forensic.TunnelEventPayload{
		GatewayID: "gw-node-east",
		SessionID: sessionID,
		EventType: "REPLAY_ATTACK_DETECTED",
		Timestamp: time.Now().UTC(),
	})

	correlator := forensic.NewEventCorrelator(store)

	// Correlate by Session
	incident, err := correlator.CorrelateBySession(ctx, "tenant-prod", sessionID)
	if err != nil {
		t.Fatalf("correlate by session: %v", err)
	}

	if incident.Summary.TotalEvents != 4 {
		t.Errorf("expected 4 total events, got %d", incident.Summary.TotalEvents)
	}
	if incident.Summary.AuthAttempts != 1 {
		t.Errorf("expected 1 auth attempt, got %d", incident.Summary.AuthAttempts)
	}
	if incident.Summary.PermittedRequests != 1 {
		t.Errorf("expected 1 permit, got %d", incident.Summary.PermittedRequests)
	}
	if incident.Summary.DeniedRequests != 1 {
		t.Errorf("expected 1 deny, got %d", incident.Summary.DeniedRequests)
	}
	if incident.Summary.ReplayAttacks != 1 {
		t.Errorf("expected 1 replay attack, got %d", incident.Summary.ReplayAttacks)
	}

	// Correlate by Actor
	actorIncident, err := correlator.CorrelateByActor(ctx, "tenant-prod", actorID, 1*time.Hour)
	if err != nil {
		t.Fatalf("correlate by actor: %v", err)
	}
	if actorIncident.Summary.TotalEvents != 3 { // Auth + 2 PEP
		t.Errorf("expected 3 events for actor, got %d", actorIncident.Summary.TotalEvents)
	}
}

func TestForensic_IngestorHTTP(t *testing.T) {
	store := forensic.NewMemoryEvidenceStore()
	signer, _ := forensic.GenerateSigner("ingest-signer")
	ingestor := forensic.NewIngestor(store, signer)

	mux := http.NewServeMux()
	ingestor.RegisterRoutes(mux)

	// 1. Ingest batch
	ingestReq := forensic.IngestRequest{
		TenantID: "tenant-api",
		SourceID: "gw-edge-1",
		Events: []forensic.IngestEvent{
			{
				EventType: forensic.EventTypePEPEnforce,
				Payload:   json.RawMessage(`{"resource":"crm","decision":"PERMIT"}`),
			},
			{
				EventType: forensic.EventTypePEPEnforce,
				Payload:   json.RawMessage(`{"resource":"vault","decision":"DENY"}`),
			},
		},
	}
	reqBody, _ := json.Marshal(ingestReq)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/forensics/ingest", bytes.NewReader(reqBody))
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rec.Code, rec.Body.String())
	}

	var ingestResp forensic.IngestResponse
	if err := json.NewDecoder(rec.Body).Decode(&ingestResp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if ingestResp.CommittedCount != 2 {
		t.Errorf("expected 2 committed records, got %d", ingestResp.CommittedCount)
	}
	if ingestResp.FirstSequence != 1 || ingestResp.LastSequence != 2 {
		t.Errorf("unexpected sequences: %d to %d", ingestResp.FirstSequence, ingestResp.LastSequence)
	}

	// 2. Query timeline
	recTimeline := httptest.NewRecorder()
	reqTimeline := httptest.NewRequest("GET", "/v1/forensics/timeline?tenant_id=tenant-api", nil)
	mux.ServeHTTP(recTimeline, reqTimeline)

	if recTimeline.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on timeline, got %d", recTimeline.Code)
	}

	// 3. Verify integrity via API
	recVerify := httptest.NewRecorder()
	reqVerify := httptest.NewRequest("GET", "/v1/forensics/verify?tenant_id=tenant-api", nil)
	mux.ServeHTTP(recVerify, reqVerify)

	if recVerify.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on verify, got %d", recVerify.Code)
	}

	var rep forensic.VerificationReport
	if err := json.NewDecoder(recVerify.Body).Decode(&rep); err != nil {
		t.Fatalf("decode verification report: %v", err)
	}
	if !rep.IsValid || rep.TotalRecords != 2 {
		t.Errorf("expected valid report for 2 records, got: %+v", rep)
	}
}
