package intelligence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aegisztna/internal/forensic"
	"aegisztna/internal/intelligence"
)

type mockExecutor struct {
	executed []*intelligence.SecurityRecommendation
}

func (m *mockExecutor) ExecuteApprovedRemediation(ctx context.Context, rec *intelligence.SecurityRecommendation) error {
	m.executed = append(m.executed, rec)
	return nil
}

func setupTestIntelligence(t *testing.T) (forensic.EvidenceStore, *forensic.EvidenceChain, *intelligence.AnomalyDetector, *intelligence.RecommendationEngine, *mockExecutor) {
	store := forensic.NewMemoryEvidenceStore()
	signer, err := forensic.GenerateSigner("intel-test-key")
	if err != nil {
		t.Fatalf("generate signer: %v", err)
	}

	chain, err := forensic.NewEvidenceChain("tenant-test", store, signer)
	if err != nil {
		t.Fatalf("new chain: %v", err)
	}

	detector := intelligence.NewAnomalyDetector(store)
	executor := &mockExecutor{}
	advisor := intelligence.NewRecommendationEngine(executor)

	return store, chain, detector, advisor, executor
}

func TestIntelligence_DetectReplayFlood(t *testing.T) {
	ctx := context.Background()
	_, chain, detector, advisor, _ := setupTestIntelligence(t)

	sessionID := "sess-replay-target"

	// Simulate 3 packet replay attack events
	for i := 1; i <= 3; i++ {
		_, err := chain.Append(ctx, "gw-node-1", forensic.EventTypeTunnel, forensic.TunnelEventPayload{
			GatewayID:      "gw-node-1",
			SessionID:      sessionID,
			EventType:      "REPLAY_ATTACK_DETECTED",
			ReplaySequence: uint64(100 + i),
			Timestamp:      time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("append replay event: %v", err)
		}
	}

	anomalies, err := detector.AnalyzeTenant(ctx, "tenant-test", 1*time.Hour)
	if err != nil {
		t.Fatalf("analyze tenant: %v", err)
	}

	if len(anomalies) != 1 {
		t.Fatalf("expected 1 anomaly detected, got %d", len(anomalies))
	}

	a := anomalies[0]
	if a.Type != intelligence.AnomalyReplayFlood {
		t.Errorf("expected AnomalyReplayFlood, got %s", a.Type)
	}
	if a.Severity != intelligence.SeverityHigh {
		t.Errorf("expected SeverityHigh, got %s", a.Severity)
	}
	if len(a.EvidenceRecordSequences) != 3 {
		t.Errorf("expected 3 evidence records, got %d", len(a.EvidenceRecordSequences))
	}

	// Synthesize recommendations
	recs := advisor.SynthesizeRecommendations(anomalies)
	if len(recs) != 1 {
		t.Fatalf("expected 1 recommendation, got %d", len(recs))
	}

	rec := recs[0]
	if rec.Status != intelligence.StatusPendingReview {
		t.Errorf("expected recommendation to be in PENDING_ADMIN_REVIEW, got %s", rec.Status)
	}
	if rec.ActionType != intelligence.ActionProposeSessionRevocation {
		t.Errorf("expected ActionProposeSessionRevocation, got %s", rec.ActionType)
	}
}

func TestIntelligence_DetectImpossibleTravel(t *testing.T) {
	ctx := context.Background()
	_, chain, detector, advisor, _ := setupTestIntelligence(t)

	user := "alice-global"

	// Login 1: US IP at T=0
	t0 := time.Now().UTC().Add(-5 * time.Minute)
	_, _ = chain.Append(ctx, "gw-us", forensic.EventTypeAuth, forensic.AuthEventPayload{
		UserID:    user,
		ClientIP:  "52.14.80.12", // AWS US-East
		Action:    "LOGIN",
		Status:    "SUCCESS",
		Timestamp: t0,
	})

	// Login 2: EU IP at T+3 minutes (impossible speed)
	t1 := t0.Add(3 * time.Minute)
	_, _ = chain.Append(ctx, "gw-eu", forensic.EventTypeAuth, forensic.AuthEventPayload{
		UserID:    user,
		ClientIP:  "185.12.64.9", // European IP
		Action:    "LOGIN",
		Status:    "SUCCESS",
		Timestamp: t1,
	})

	anomalies, err := detector.AnalyzeTenant(ctx, "tenant-test", 1*time.Hour)
	if err != nil {
		t.Fatalf("analyze tenant: %v", err)
	}

	var travelAnomaly *intelligence.DetectedAnomaly
	for _, a := range anomalies {
		if a.Type == intelligence.AnomalyImpossibleTravel {
			travelAnomaly = a
			break
		}
	}

	if travelAnomaly == nil {
		t.Fatalf("expected AnomalyImpossibleTravel to be detected")
	}

	if travelAnomaly.TargetIdentity != user {
		t.Errorf("expected target %s, got %s", user, travelAnomaly.TargetIdentity)
	}

	// Synthesize recommendation
	recs := advisor.SynthesizeRecommendations([]*intelligence.DetectedAnomaly{travelAnomaly})
	if len(recs) != 1 {
		t.Fatalf("expected 1 recommendation, got %d", len(recs))
	}
	if recs[0].ActionType != intelligence.ActionProposeMFAElevation {
		t.Errorf("expected ActionProposeMFAElevation, got %s", recs[0].ActionType)
	}
}

func TestIntelligence_HumanInTheLoopReview(t *testing.T) {
	ctx := context.Background()
	_, _, _, advisor, executor := setupTestIntelligence(t)

	// Create test anomaly & recommendation
	anomaly := &intelligence.DetectedAnomaly{
		AnomalyID:      "anom-test-01",
		TenantID:       "tenant-test",
		Type:           intelligence.AnomalyPolicyDenialSpike,
		Severity:       intelligence.SeverityMedium,
		Title:          "Policy Denial Burst",
		Description:    "User bob triggered 8 denied access attempts",
		TargetIdentity: "bob",
		Details:        map[string]interface{}{"denial_count": 8},
	}

	recs := advisor.SynthesizeRecommendations([]*intelligence.DetectedAnomaly{anomaly})
	if len(recs) != 1 {
		t.Fatalf("expected 1 recommendation")
	}
	recID := recs[0].RecommendationID

	// 1. Invariant: AI CANNOT execute on its own. It is pending review.
	if len(executor.executed) != 0 {
		t.Fatalf("expected executor to have 0 executions before human review")
	}

	// 2. Administrator explicitly approves
	adminID := "admin-charlie"
	reviewed, err := advisor.ReviewRecommendation(ctx, "tenant-test", recID, adminID, true, "Confirmed brute force attempt. Approved temporary lockout.")
	if err != nil {
		t.Fatalf("review recommendation: %v", err)
	}

	if reviewed.Status != intelligence.StatusExecuted {
		t.Errorf("expected status EXECUTED after approval with executor, got %s", reviewed.Status)
	}
	if reviewed.ReviewedBy != adminID {
		t.Errorf("expected reviewed by %s, got %s", adminID, reviewed.ReviewedBy)
	}
	if len(executor.executed) != 1 {
		t.Errorf("expected executor to have run approved action")
	}

	// 3. Attempting to review again fails
	_, err = advisor.ReviewRecommendation(ctx, "tenant-test", recID, adminID, false, "Second attempt")
	if err == nil {
		t.Fatalf("expected error on re-reviewing already reviewed proposal")
	}
}

func TestIntelligence_InvestigationServiceAndMarkdown(t *testing.T) {
	ctx := context.Background()
	store, chain, detector, advisor, _ := setupTestIntelligence(t)

	// Ingest events for "dave"
	sessionID := "sess-dave-01"
	_, _ = chain.Append(ctx, "gw-1", forensic.EventTypeAuth, forensic.AuthEventPayload{
		SessionID: sessionID,
		UserID:    "dave",
		Action:    "LOGIN",
		Status:    "SUCCESS",
		Timestamp: time.Now().UTC(),
	})
	for i := 0; i < 4; i++ {
		_, _ = chain.Append(ctx, "gw-1", forensic.EventTypePEPEnforce, forensic.PEPEnforcementPayload{
			GatewayID: "gw-1",
			SessionID: sessionID,
			UserID:    "dave",
			Resource:  "secret-vault",
			Decision:  "DENY",
			Timestamp: time.Now().UTC(),
		})
	}

	service := intelligence.NewInvestigationService(store, detector, advisor)
	report, err := service.GenerateIncidentReport(ctx, "tenant-test", "dave", 1*time.Hour)
	if err != nil {
		t.Fatalf("generate incident report: %v", err)
	}

	if report.RiskScore <= 0 {
		t.Errorf("expected non-zero risk score, got %d", report.RiskScore)
	}
	if len(report.Anomalies) != 1 {
		t.Errorf("expected 1 anomaly for dave, got %d", len(report.Anomalies))
	}

	md := report.RenderMarkdown()
	if !strings.Contains(md, "# AegisZTNA Forensic Incident Report: dave") {
		t.Errorf("markdown header missing: %s", md)
	}
	if !strings.Contains(md, "Risk Score") {
		t.Errorf("markdown risk score missing")
	}
}

func TestIntelligence_HTTPAPI(t *testing.T) {
	store, chain, detector, advisor, _ := setupTestIntelligence(t)
	service := intelligence.NewInvestigationService(store, detector, advisor)
	api := intelligence.NewAPI(detector, advisor, service)

	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// Add test anomaly
	_, _ = chain.Append(ctxBackground(), "gw-1", forensic.EventTypeTunnel, forensic.TunnelEventPayload{
		GatewayID: "gw-1",
		SessionID: "sess-flood",
		EventType: "REPLAY_ATTACK_DETECTED",
		Timestamp: time.Now().UTC(),
	})
	_, _ = chain.Append(ctxBackground(), "gw-1", forensic.EventTypeTunnel, forensic.TunnelEventPayload{
		GatewayID: "gw-1",
		SessionID: "sess-flood",
		EventType: "REPLAY_ATTACK_DETECTED",
		Timestamp: time.Now().UTC(),
	})

	// 1. GET /v1/intelligence/anomalies
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/intelligence/anomalies?tenant_id=tenant-test", nil)
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on anomalies, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Synthesize recommendations via advisor
	anomalies, _ := detector.AnalyzeTenant(ctxBackground(), "tenant-test", 1*time.Hour)
	recs := advisor.SynthesizeRecommendations(anomalies)
	if len(recs) == 0 {
		t.Fatalf("expected at least 1 recommendation")
	}
	recID := recs[0].RecommendationID

	// 3. POST /v1/intelligence/recommendations/{id}/review
	reviewBody := map[string]interface{}{
		"tenant_id": "tenant-test",
		"admin_id":  "sec-ops-lead",
		"approve":   true,
		"notes":     "Approved after SOC confirmation",
	}
	bodyBytes, _ := json.Marshal(reviewBody)
	recReview := httptest.NewRecorder()
	reqReview := httptest.NewRequest("POST", "/v1/intelligence/recommendations/"+recID+"/review", bytes.NewReader(bodyBytes))
	mux.ServeHTTP(recReview, reqReview)

	if recReview.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on review, got %d: %s", recReview.Code, recReview.Body.String())
	}

	// 4. GET /v1/intelligence/reports/{targetID}?format=markdown
	recReport := httptest.NewRecorder()
	reqReport := httptest.NewRequest("GET", "/v1/intelligence/reports/sess-flood?tenant_id=tenant-test&format=markdown", nil)
	mux.ServeHTTP(recReport, reqReport)

	if recReport.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on report, got %d", recReport.Code)
	}
	if !strings.Contains(recReport.Body.String(), "# AegisZTNA Forensic Incident Report") {
		t.Errorf("expected markdown report output, got: %s", recReport.Body.String())
	}
}

func ctxBackground() context.Context {
	return context.Background()
}
