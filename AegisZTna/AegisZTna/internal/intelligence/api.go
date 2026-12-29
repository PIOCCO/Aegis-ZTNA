package intelligence

import (
	"encoding/json"
	"net/http"
	"time"
)

// API provides the HTTP handlers for the Intelligence and Investigation layer.
type API struct {
	detector *AnomalyDetector
	advisor  *RecommendationEngine
	service  *InvestigationService
}

// NewAPI initializes the intelligence API controller.
func NewAPI(detector *AnomalyDetector, advisor *RecommendationEngine, service *InvestigationService) *API {
	return &API{
		detector: detector,
		advisor:  advisor,
		service:  service,
	}
}

// RegisterRoutes registers intelligence routes on an http.ServeMux.
func (a *API) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/intelligence/anomalies", a.handleListAnomalies)
	mux.HandleFunc("GET /v1/intelligence/recommendations", a.handleListRecommendations)
	mux.HandleFunc("POST /v1/intelligence/recommendations/{id}/review", a.handleReviewRecommendation)
	mux.HandleFunc("GET /v1/intelligence/reports/{targetID}", a.handleGenerateReport)
}

func (a *API) handleListAnomalies(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		http.Error(w, "tenant_id parameter required", http.StatusBadRequest)
		return
	}

	window := 24 * time.Hour
	if winStr := r.URL.Query().Get("window"); winStr != "" {
		if d, err := time.ParseDuration(winStr); err == nil && d > 0 {
			window = d
		}
	}

	anomalies, err := a.detector.AnalyzeTenant(r.Context(), tenantID, window)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"tenant_id": tenantID,
		"anomalies": anomalies,
		"count":     len(anomalies),
	})
}

func (a *API) handleListRecommendations(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		http.Error(w, "tenant_id parameter required", http.StatusBadRequest)
		return
	}

	status := RecommendationStatus(r.URL.Query().Get("status"))
	recs := a.advisor.ListRecommendations(tenantID, status)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"tenant_id":       tenantID,
		"recommendations": recs,
		"count":           len(recs),
	})
}

func (a *API) handleReviewRecommendation(w http.ResponseWriter, r *http.Request) {
	recID := r.PathValue("id")
	if recID == "" {
		http.Error(w, "recommendation id required", http.StatusBadRequest)
		return
	}

	var body struct {
		TenantID string `json:"tenant_id"`
		AdminID  string `json:"admin_id"`
		Approve  bool   `json:"approve"`
		Notes    string `json:"notes"`
	}

	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	rec, err := a.advisor.ReviewRecommendation(r.Context(), body.TenantID, recID, body.AdminID, body.Approve, body.Notes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rec)
}

func (a *API) handleGenerateReport(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("targetID")
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" || targetID == "" {
		http.Error(w, "tenant_id and targetID required", http.StatusBadRequest)
		return
	}

	report, err := a.service.GenerateIncidentReport(r.Context(), tenantID, targetID, 24*time.Hour)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	format := r.URL.Query().Get("format")
	if format == "markdown" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(report.RenderMarkdown()))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}
