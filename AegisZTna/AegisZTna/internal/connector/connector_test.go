package connector_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"aegisztna/internal/connector"
)

// startEchoServer starts an in-memory TCP listener that echoes back everything it reads.
func startEchoServer(t *testing.T) (string, func()) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}

	var wg sync.WaitGroup
	stopCh := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
					return
				}
			}

			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	cleanup := func() {
		close(stopCh)
		_ = l.Close()
		wg.Wait()
	}

	return l.Addr().String(), cleanup
}

func TestConnector_RegistrationAndRouting(t *testing.T) {
	cfg := connector.DefaultConfig("tenant-finance")
	conn := connector.NewResourceConnector(cfg)

	// 1. Register valid resource
	res1 := &connector.ProtectedResource{
		ID:             "res-db-01",
		TenantID:       "tenant-finance",
		Name:           "Finance Ledger Postgres",
		Type:           connector.ResourceTypeDatabase,
		VirtualAddress: "10.8.0.50:5432",
		BackendAddress: "10.0.2.15:5432",
	}
	if err := conn.RegisterResource(res1); err != nil {
		t.Fatalf("register valid resource: %v", err)
	}

	// 2. Reject cross-tenant registration
	resAlien := &connector.ProtectedResource{
		ID:             "res-alien",
		TenantID:       "tenant-marketing",
		Name:           "Alien Resource",
		Type:           connector.ResourceTypeHTTPApp,
		VirtualAddress: "10.8.0.60:80",
		BackendAddress: "10.0.3.10:80",
	}
	if err := conn.RegisterResource(resAlien); !errors.Is(err, connector.ErrCrossTenantResourceAccess) {
		t.Fatalf("expected ErrCrossTenantResourceAccess, got %v", err)
	}

	// 3. Lookup registered resource
	found, err := conn.Router().LookupResource("tenant-finance", "10.8.0.50:5432")
	if err != nil {
		t.Fatalf("lookup resource: %v", err)
	}
	if found.BackendAddress != "10.0.2.15:5432" {
		t.Errorf("expected backend 10.0.2.15:5432, got %s", found.BackendAddress)
	}

	// 4. Reject lookup from different tenant
	_, err = conn.Router().LookupResource("tenant-marketing", "10.8.0.50:5432")
	if err == nil {
		t.Fatalf("expected lookup error for cross-tenant query")
	}
}

func TestConnector_HealthChecker(t *testing.T) {
	echoAddr, cleanup := startEchoServer(t)
	defer cleanup()

	cfg := connector.DefaultConfig("tenant-infra")
	conn := connector.NewResourceConnector(cfg)

	// Resource 1: Healthy backend (pointing to active echo server)
	healthyRes := &connector.ProtectedResource{
		ID:             "res-healthy",
		TenantID:       "tenant-infra",
		Name:           "Healthy API",
		Type:           connector.ResourceTypeInternalAPI,
		VirtualAddress: "10.8.0.10:8080",
		BackendAddress: echoAddr,
	}
	_ = conn.RegisterResource(healthyRes)

	// Resource 2: Dead backend (pointing to closed port)
	deadRes := &connector.ProtectedResource{
		ID:             "res-dead",
		TenantID:       "tenant-infra",
		Name:           "Dead Service",
		Type:           connector.ResourceTypeDatabase,
		VirtualAddress: "10.8.0.11:9999",
		BackendAddress: "127.0.0.1:49999", // closed port
	}
	_ = conn.RegisterResource(deadRes)

	// Check healthy resource
	status1 := conn.HealthChecker().CheckResource(healthyRes)
	if status1 != connector.HealthStatusHealthy {
		t.Errorf("expected HealthStatusHealthy, got %s", status1)
	}

	// Check dead resource
	status2 := conn.HealthChecker().CheckResource(deadRes)
	if status2 != connector.HealthStatusUnhealthy {
		t.Errorf("expected HealthStatusUnhealthy, got %s", status2)
	}
}

func TestConnector_EndToEndStreamProxying(t *testing.T) {
	echoAddr, cleanup := startEchoServer(t)
	defer cleanup()

	cfg := connector.DefaultConfig("tenant-prod")
	conn := connector.NewResourceConnector(cfg)

	virtualTarget := "10.8.0.100:9000"
	res := &connector.ProtectedResource{
		ID:             "res-echo",
		TenantID:       "tenant-prod",
		Name:           "Echo App",
		Type:           connector.ResourceTypeHTTPApp,
		VirtualAddress: virtualTarget,
		BackendAddress: echoAddr,
		HealthStatus:   connector.HealthStatusHealthy,
	}
	_ = conn.RegisterResource(res)

	// Create in-memory connected pipe simulating client connection
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Run proxy in background goroutine
	proxyDone := make(chan error, 1)
	go func() {
		_, err := conn.HandleVirtualConnection(ctx, "tenant-prod", virtualTarget, serverSide)
		proxyDone <- err
	}()

	// Send data through clientSide
	testPayload := []byte("HELLO_AEGIS_ZTNA_PROTECTED_RESOURCE")
	go func() {
		_, _ = clientSide.Write(testPayload)
	}()

	// Read echoed data
	buf := make([]byte, len(testPayload))
	_, err := io.ReadFull(clientSide, buf)
	if err != nil {
		t.Fatalf("read echoed data: %v", err)
	}

	if string(buf) != string(testPayload) {
		t.Errorf("echo mismatch: expected %s, got %s", string(testPayload), string(buf))
	}

	// Close client connection and wait for proxy to complete cleanly
	_ = clientSide.Close()
	select {
	case err := <-proxyDone:
		if err != nil {
			t.Errorf("proxy returned unexpected error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Errorf("proxy stream did not terminate within timeout")
	}
}

func TestConnector_UnhealthyResourceRejection(t *testing.T) {
	cfg := connector.DefaultConfig("tenant-prod")
	conn := connector.NewResourceConnector(cfg)

	virtualTarget := "10.8.0.200:3306"
	res := &connector.ProtectedResource{
		ID:             "res-mysql-down",
		TenantID:       "tenant-prod",
		Name:           "MySQL Down",
		Type:           connector.ResourceTypeDatabase,
		VirtualAddress: virtualTarget,
		BackendAddress: "127.0.0.1:3306",
		HealthStatus:   connector.HealthStatusUnhealthy, // Explicitly UNHEALTHY
	}
	_ = conn.RegisterResource(res)

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	_, err := conn.HandleVirtualConnection(context.Background(), "tenant-prod", virtualTarget, serverSide)
	if !errors.Is(err, connector.ErrResourceUnhealthy) {
		t.Fatalf("expected ErrResourceUnhealthy, got %v", err)
	}
}
