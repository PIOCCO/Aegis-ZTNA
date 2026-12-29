package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

type contextKey string

const (
	// CorrelationIDKey is the request context key for request correlation tracking.
	CorrelationIDKey contextKey = "aegis_correlation_id"
	// CorrelationIDHeader is the HTTP header used to propagate request IDs.
	CorrelationIDHeader = "X-Correlation-ID"
)

// responseWriterInterceptor captures the HTTP status code.
type responseWriterInterceptor struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriterInterceptor) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// CorrelationID extracts or generates an immutable request correlation ID,
// attaching it to context and response headers for distributed tracing.
func CorrelationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get(CorrelationIDHeader)
		if reqID == "" {
			b := make([]byte, 12)
			_, _ = rand.Read(b)
			reqID = "req-" + hex.EncodeToString(b)
		}

		ctx := context.WithValue(r.Context(), CorrelationIDKey, reqID)
		w.Header().Set(CorrelationIDHeader, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GetCorrelationID retrieves the correlation ID from context if present.
func GetCorrelationID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val, ok := ctx.Value(CorrelationIDKey).(string); ok {
		return val
	}
	return ""
}

// SecurityHeaders applies strict HTTP security headers to every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		next.ServeHTTP(w, r)
	})
}

// RequestLogger logs incoming requests with latency, status, remote address, TLS details, and correlation ID.
func RequestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		interceptor := &responseWriterInterceptor{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(interceptor, r)

		duration := time.Since(start)
		tlsInfo := "none"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			tlsInfo = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		corrID := GetCorrelationID(r.Context())

		log.Printf("[AUDIT] id=%s method=%s path=%s client_ip=%s mtls_subject=%q status=%d duration=%s",
			corrID, r.Method, r.URL.Path, r.RemoteAddr, tlsInfo, interceptor.statusCode, duration)
	})
}

// RecoveryMiddleware catches panics and returns a generic 500 error without exposing stack traces.
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				corrID := GetCorrelationID(r.Context())
				log.Printf("[PANIC] id=%s recovered from error: %v on path %s", corrID, rec, r.URL.Path)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// RateLimiter implements a token bucket rate limiter keyed by remote host.
type RateLimiter struct {
	mu       sync.Mutex
	limits   map[string]*clientBucket
	capacity int
	window   time.Duration
}

type clientBucket struct {
	count    int
	lastSeen time.Time
}

// NewRateLimiter creates an in-memory rate limiter.
func NewRateLimiter(capacity int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		limits:   make(map[string]*clientBucket),
		capacity: capacity,
		window:   window,
	}
}

func (rl *RateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	bucket, exists := rl.limits[key]
	if !exists || now.Sub(bucket.lastSeen) > rl.window {
		rl.limits[key] = &clientBucket{count: 1, lastSeen: now}
		return true
	}

	if bucket.count >= rl.capacity {
		return false
	}

	bucket.count++
	return true
}

// Middleware creates an HTTP middleware enforcing rate limits.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}

		if !rl.Allow(host) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
