package response_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"aegisztna/internal/api/response"
)

func TestResponse_JSON(t *testing.T) {
	rec := httptest.NewRecorder()
	payload := map[string]string{"message": "hello"}

	response.JSON(rec, http.StatusOK, payload)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("expected Content-Type application/json; charset=utf-8, got %q", ct)
	}

	var result map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if result["message"] != "hello" {
		t.Errorf("expected 'hello', got %q", result["message"])
	}
}

func TestResponse_Error(t *testing.T) {
	rec := httptest.NewRecorder()
	response.Error(rec, http.StatusForbidden, "access denied")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}

	var result map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if result["status"] != "error" || result["message"] != "access denied" {
		t.Errorf("unexpected error body: %+v", result)
	}
}

func TestResponse_Problem(t *testing.T) {
	rec := httptest.NewRecorder()
	response.Problem(rec, http.StatusUnauthorized, "Missing Certificate", "mTLS client certificate is required", "CERT_MISSING", "/v1/session")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json; charset=utf-8" {
		t.Errorf("expected application/problem+json, got %q", ct)
	}

	var prob response.ProblemDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &prob); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if prob.Title != "Missing Certificate" || prob.Code != "CERT_MISSING" {
		t.Errorf("unexpected problem details: %+v", prob)
	}
}
