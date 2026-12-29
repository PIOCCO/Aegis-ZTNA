package connector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
)

// ResourceConnector manages access to private resources within a protected environment.
type ResourceConnector struct {
	cfg     Config
	router  *ResourceRouter
	proxy   *TCPProxy
	health  *HealthChecker
	mu      sync.Mutex
	running bool
}

// NewResourceConnector initializes a new resource connector instance.
func NewResourceConnector(cfg Config) *ResourceConnector {
	router := NewResourceRouter()
	proxy := NewTCPProxy(cfg.ConnectTimeout)
	health := NewHealthChecker(router, cfg.HealthCheckInterval, cfg.ConnectTimeout)

	return &ResourceConnector{
		cfg:    cfg,
		router: router,
		proxy:  proxy,
		health: health,
	}
}

// Router returns the connector's resource routing table.
func (c *ResourceConnector) Router() *ResourceRouter {
	return c.router
}

// HealthChecker returns the connector's health checker.
func (c *ResourceConnector) HealthChecker() *HealthChecker {
	return c.health
}

// RegisterResource adds a protected private resource to this connector.
func (c *ResourceConnector) RegisterResource(res *ProtectedResource) error {
	if res.TenantID != c.cfg.TenantID {
		return ErrCrossTenantResourceAccess
	}
	return c.router.RegisterResource(res)
}

// Start begins the background health monitoring loop.
func (c *ResourceConnector) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.running {
		return errors.New("connector already running")
	}

	c.health.Start(ctx, c.cfg.TenantID)
	c.running = true
	return nil
}

// Stop shuts down the connector's background processes.
func (c *ResourceConnector) Stop() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.running {
		return nil
	}

	c.health.Stop()
	c.running = false
	return nil
}

// HandleVirtualConnection resolves a client's virtual destination and proxies traffic to the backend.
// Validates tenant isolation and backend health.
func (c *ResourceConnector) HandleVirtualConnection(ctx context.Context, tenantID, virtualTarget string, clientConn net.Conn) (*StreamMetrics, error) {
	if tenantID != c.cfg.TenantID {
		return nil, ErrCrossTenantResourceAccess
	}

	res, err := c.router.LookupResource(tenantID, virtualTarget)
	if err != nil {
		return nil, err
	}

	if res.HealthStatus == HealthStatusUnhealthy {
		return nil, fmt.Errorf("%w: backend %s is not reachable", ErrResourceUnhealthy, res.BackendAddress)
	}

	return c.proxy.ProxyStream(ctx, clientConn, res.BackendAddress)
}
