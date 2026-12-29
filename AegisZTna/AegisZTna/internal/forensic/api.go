package forensic

import (
	"encoding/json"
	"net/http"
	"strings"

	"aegisztna/internal/database"
)

// API provides the forensic HTTP handlers.
type API struct {
	recorder *Recorder
	store    database.Store
}

// NewAPI initializes the forensic API controller.
func NewAPI(recorder *Recorder, store database.Store) *API {
	return &API{
		recorder: recorder,
		store:    store,
	}
}

// RegisterRoutes binds forensic endpoints to an http.ServeMux.
func (a *API) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/audit/resources/{resourceID}/history", a.handleResourceHistory)
	mux.HandleFunc("GET /v1/audit/resources/{resourceID}/compare", a.handleCompareSnapshots)
	mux.HandleFunc("GET /v1/audit/events", a.handleListAuditEvents)
	mux.HandleFunc("GET /v1/audit/reports/{reportID}", a.handleGetReport)
}

func (a *API) handleResourceHistory(w http.ResponseWriter, r *http.Request) {
	tenantID := getTenantFromHeaderOrContext(r)
	if tenantID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated tenant"})
		return
	}

	resID := r.PathValue("resourceID")
	if resID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "resourceID is required"})
		return
	}

	history, err := a.recorder.GetResourceHistory(tenantID, resID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tenant_id":     tenantID,
		"resource_ocid": resID,
		"snapshots":     history,
		"total_count":   len(history),
	})
}

func (a *API) handleCompareSnapshots(w http.ResponseWriter, r *http.Request) {
	tenantID := getTenantFromHeaderOrContext(r)
	if tenantID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated tenant"})
		return
	}

	beforeID := r.URL.Query().Get("before")
	afterID := r.URL.Query().Get("after")
	if beforeID == "" || afterID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "both 'before' and 'after' query parameters are required"})
		return
	}

	diffs, err := a.recorder.CompareSnapshots(tenantID, beforeID, afterID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tenant_id":          tenantID,
		"before_snapshot_id": beforeID,
		"after_snapshot_id":  afterID,
		"diffs":              diffs,
		"diff_count":         len(diffs),
	})
}

func (a *API) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	tenantID := getTenantFromHeaderOrContext(r)
	if tenantID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated tenant"})
		return
	}

	if a.store == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"events": []interface{}{}})
		return
	}

	events, err := a.store.ListAuditEvents(tenantID, 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tenant_id": tenantID,
		"events":    events,
		"count":     len(events),
	})
}

func (a *API) handleGetReport(w http.ResponseWriter, r *http.Request) {
	tenantID := getTenantFromHeaderOrContext(r)
	if tenantID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated tenant"})
		return
	}

	reportID := r.PathValue("reportID")
	report, err := a.recorder.GetChangeReport(tenantID, reportID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, report)
}

func getTenantFromHeaderOrContext(r *http.Request) string {
	// On TLS/mTLS connections, derive tenant exclusively from the verified client certificate.
	// Never trust raw headers when TLS is active.
	if r.TLS != nil {
		if len(r.TLS.PeerCertificates) > 0 {
			for _, u := range r.TLS.PeerCertificates[0].URIs {
				if u.Scheme == "spiffe" && strings.HasPrefix(u.Path, "/tenants/") {
					parts := strings.Split(strings.Trim(u.Path, "/"), "/")
					if len(parts) >= 2 {
						return parts[1]
					}
				}
			}
		}
		return ""
	}
	return r.Header.Get("X-Aegis-Tenant-ID")
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
