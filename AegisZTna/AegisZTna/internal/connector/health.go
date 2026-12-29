package connector

import (
	"context"
	"net"
	"sync"
	"time"
)

// HealthChecker periodically verifies connectivity to private backend resources.
type HealthChecker struct {
	router   *ResourceRouter
	interval time.Duration
	timeout  time.Duration
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewHealthChecker initializes a health checker.
func NewHealthChecker(router *ResourceRouter, interval, timeout time.Duration) *HealthChecker {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	return &HealthChecker{
		router:   router,
		interval: interval,
		timeout:  timeout,
		stopCh:   make(chan struct{}),
	}
}

// Start begins periodic background health checking.
func (h *HealthChecker) Start(ctx context.Context, tenantID string) {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		ticker := time.NewTicker(h.interval)
		defer ticker.Stop()

		// Run immediate initial check
		h.CheckAll(tenantID)

		for {
			select {
			case <-ctx.Done():
				return
			case <-h.stopCh:
				return
			case <-ticker.C:
				h.CheckAll(tenantID)
			}
		}
	}()
}

// Stop gracefully stops the health checking loop.
func (h *HealthChecker) Stop() {
	close(h.stopCh)
	h.wg.Wait()
}

// CheckAll checks all resources registered for a tenant.
func (h *HealthChecker) CheckAll(tenantID string) {
	resources := h.router.ListResources(tenantID)
	for _, res := range resources {
		h.CheckResource(res)
	}
}

// CheckResource tests connectivity to an individual backend resource.
func (h *HealthChecker) CheckResource(res *ProtectedResource) HealthStatus {
	d := net.Dialer{Timeout: h.timeout}
	conn, err := d.Dial("tcp", res.BackendAddress)
	if err != nil {
		_ = h.router.UpdateHealthStatus(res.ID, HealthStatusUnhealthy)
		return HealthStatusUnhealthy
	}
	_ = conn.Close()
	_ = h.router.UpdateHealthStatus(res.ID, HealthStatusHealthy)
	return HealthStatusHealthy
}
