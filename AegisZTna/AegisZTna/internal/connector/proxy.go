package connector

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// StreamMetrics tracks throughput and lifecycle metrics for a proxied connection.
type StreamMetrics struct {
	BytesIn      int64
	BytesOut     int64
	ConnectedAt  time.Time
	TerminatedAt time.Time
}

// TCPProxy proxies bidirectional byte streams between client connections and private backend endpoints.
type TCPProxy struct {
	connectTimeout time.Duration
	activeStreams  int64
}

// NewTCPProxy initializes a TCPProxy instance.
func NewTCPProxy(connectTimeout time.Duration) *TCPProxy {
	if connectTimeout <= 0 {
		connectTimeout = 5 * time.Second
	}
	return &TCPProxy{connectTimeout: connectTimeout}
}

// ActiveStreams returns the number of currently active proxied connections.
func (p *TCPProxy) ActiveStreams() int64 {
	return atomic.LoadInt64(&p.activeStreams)
}

// ProxyStream connects to backendAddr and relays traffic between clientConn and backendConn.
func (p *TCPProxy) ProxyStream(ctx context.Context, clientConn net.Conn, backendAddr string) (*StreamMetrics, error) {
	if clientConn == nil {
		return nil, fmt.Errorf("client connection is nil")
	}

	d := net.Dialer{Timeout: p.connectTimeout}
	backendConn, err := d.DialContext(ctx, "tcp", backendAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	defer backendConn.Close()

	atomic.AddInt64(&p.activeStreams, 1)
	defer atomic.AddInt64(&p.activeStreams, -1)

	metrics := &StreamMetrics{
		ConnectedAt: time.Now().UTC(),
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Backend
	go func() {
		defer wg.Done()
		defer backendConn.Close()
		n, _ := io.Copy(backendConn, clientConn)
		atomic.AddInt64(&metrics.BytesIn, n)
	}()

	// Backend -> Client
	go func() {
		defer wg.Done()
		defer clientConn.Close()
		n, _ := io.Copy(clientConn, backendConn)
		atomic.AddInt64(&metrics.BytesOut, n)
	}()

	// Wait for either context cancellation or connection close
	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = backendConn.Close()
		<-doneCh
	case <-doneCh:
	}

	metrics.TerminatedAt = time.Now().UTC()
	return metrics, nil
}
