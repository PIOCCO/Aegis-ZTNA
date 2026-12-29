// Package response provides standardized JSON response utilities and RFC 7807 problem details formatting.
package response

import (
	"encoding/json"
	"net/http"
)

// ProblemDetails represents an RFC 7807 problem detail response.
type ProblemDetails struct {
	Type     string `json:"type,omitempty"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Code     string `json:"code,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// JSON serializes the given data as JSON with the specified HTTP status code.
func JSON(w http.ResponseWriter, statusCode int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(data)
}

// Error writes a standardized JSON error response.
func Error(w http.ResponseWriter, statusCode int, message string) {
	JSON(w, statusCode, map[string]interface{}{
		"status":  "error",
		"message": message,
		"code":    statusCode,
	})
}

// Problem writes an RFC 7807 ProblemDetails payload.
func Problem(w http.ResponseWriter, statusCode int, title, detail, code, instance string) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(ProblemDetails{
		Title:    title,
		Status:   statusCode,
		Detail:   detail,
		Code:     code,
		Instance: instance,
	})
}
