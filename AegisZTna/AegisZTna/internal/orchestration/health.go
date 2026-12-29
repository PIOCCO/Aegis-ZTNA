package orchestration

import (
	"context"
	"log"
	"sync"
	"time"

	"aegisztna/internal/database"
)

// HealthMonitorConfig configures the failure detector.
type HealthMonitorConfig struct {
	Registry         *Registry
	HeartbeatTimeout time.Duration // Time without heartbeat before marking UNHEALTHY (default 30s)
	OfflineTimeout   time.Duration // Time before marking OFFLINE (default 90s)
	CheckInterval    time.Duration // Interval to run health audit (default 5s)
	Store            database.Store
	OnStateChange    func(nodeID string, oldStatus, newStatus NodeStatus)
}

// HealthMonitor runs background health checking across all registered gateways.
// In accordance with Zero Trust architecture requirements:
// Heartbeats are treated strictly as a metric for cluster liveness and capacity planning.
// Heartbeats are NOT treated as cryptographic proof that a gateway or its host is secure.
type HealthMonitor struct {
	mu            sync.Mutex
	registry      *Registry
	hbTimeout     time.Duration
	offTimeout    time.Duration
	checkInterval time.Duration
	store         database.Store
	onStateChange func(nodeID string, oldStatus, newStatus NodeStatus)
	stopCh        chan struct{}
	wg            sync.WaitGroup
	running       bool
}

// NewHealthMonitor creates an initialized HealthMonitor.
func NewHealthMonitor(cfg HealthMonitorConfig) *HealthMonitor {
	hbTimeout := cfg.HeartbeatTimeout
	if hbTimeout <= 0 {
		hbTimeout = 30 * time.Second
	}
	offTimeout := cfg.OfflineTimeout
	if offTimeout <= 0 {
		offTimeout = 90 * time.Second
	}
	interval := cfg.CheckInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}

	return &HealthMonitor{
		registry:      cfg.Registry,
		hbTimeout:     hbTimeout,
		offTimeout:    offTimeout,
		checkInterval: interval,
		store:         cfg.Store,
		onStateChange: cfg.OnStateChange,
		stopCh:        make(chan struct{}),
	}
}

// Start begins the background health monitoring loop.
func (h *HealthMonitor) Start(ctx context.Context) {
	h.mu.Lock()
	if h.running {
		h.mu.Unlock()
		return
	}
	h.running = true
	h.mu.Unlock()

	h.wg.Add(1)
	go h.monitorLoop(ctx)
}

// Stop halts the background health monitoring loop.
func (h *HealthMonitor) Stop() {
	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return
	}
	h.running = false
	close(h.stopCh)
	h.mu.Unlock()

	h.wg.Wait()
}

// CheckNodesOnce runs a single pass over all registered nodes to detect timeouts.
func (h *HealthMonitor) CheckNodesOnce() int {
	if h.registry == nil {
		return 0
	}

	now := time.Now().UTC()
	nodes := h.registry.ListNodes(nil)
	changes := 0

	for _, node := range nodes {
		// Ignore nodes that were explicitly placed in DRAINING or OFFLINE state by operators
		if node.Status == NodeStatusDraining || node.Status == NodeStatusOffline {
			continue
		}

		elapsed := now.Sub(node.LastHeartbeat)
		var targetStatus NodeStatus

		if elapsed > h.offTimeout {
			targetStatus = NodeStatusOffline
		} else if elapsed > h.hbTimeout {
			targetStatus = NodeStatusUnhealthy
		} else {
			continue
		}

		if node.Status != targetStatus {
			old := node.Status
			_ = h.registry.SetNodeStatus(node.ID, targetStatus)
			changes++

			log.Printf("[HEALTH-MONITOR] node=%s transitioned %s -> %s (last heartbeat %s ago)",
				node.ID, old, targetStatus, elapsed.Round(time.Millisecond))

			if h.onStateChange != nil {
				h.onStateChange(node.ID, old, targetStatus)
			}

			if h.store != nil {
				_ = h.store.RecordAuditEvent(&database.AuditEvent{
					TenantID:  "SYSTEM",
					ActorID:   "HEALTH_MONITOR",
					EventType: "GATEWAY_HEALTH_CHANGE",
					Resource:  "gateway:" + node.ID,
					Action:    "status_change",
					Status:    string(targetStatus),
					Reason:    "heartbeat timeout",
					Timestamp: now,
				})
			}
		}
	}

	return changes
}

func (h *HealthMonitor) monitorLoop(ctx context.Context) {
	defer h.wg.Done()
	ticker := time.NewTicker(h.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.CheckNodesOnce()
		}
	}
}
