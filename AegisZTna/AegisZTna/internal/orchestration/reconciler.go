package orchestration

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"aegisztna/internal/database"
)

// ReconcilerConfig configures the orchestrator reconciliation loop.
type ReconcilerConfig struct {
	Registry      *Registry
	HealthMonitor *HealthMonitor
	Distributor   *PolicyDistributor
	Store         database.Store
	Interval      time.Duration
}

// ClusterMetrics reports current health and capacity across the distributed cluster.
type ClusterMetrics struct {
	TotalNodes     int            `json:"total_nodes"`
	OnlineNodes    int            `json:"online_nodes"`
	DrainingNodes  int            `json:"draining_nodes"`
	UnhealthyNodes int            `json:"unhealthy_nodes"`
	OfflineNodes   int            `json:"offline_nodes"`
	TotalCapacity  int            `json:"total_capacity"`
	ActiveSessions int            `json:"active_sessions"`
	StaleNodes     int            `json:"stale_policy_nodes"`
	RegionSummary  map[string]int `json:"region_summary"` // region -> online node count
}

// Reconciler continuously reconciles actual gateway cluster state against desired state.
// In accordance with distributed-systems requirements:
// It uses continuous state reconciliation rather than relying exclusively on one-time commands.
type Reconciler struct {
	mu          sync.Mutex
	registry    *Registry
	monitor     *HealthMonitor
	distributor *PolicyDistributor
	store       database.Store
	interval    time.Duration
	stopCh      chan struct{}
	wg          sync.WaitGroup
	running     bool
}

// NewReconciler creates an initialized cluster orchestrator Reconciler.
func NewReconciler(cfg ReconcilerConfig) *Reconciler {
	interval := cfg.Interval
	if interval <= 0 {
		interval = 10 * time.Second
	}

	return &Reconciler{
		registry:    cfg.Registry,
		monitor:     cfg.HealthMonitor,
		distributor: cfg.Distributor,
		store:       cfg.Store,
		interval:    interval,
		stopCh:      make(chan struct{}),
	}
}

// Start launches the background reconciliation worker.
func (r *Reconciler) Start(ctx context.Context) {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return
	}
	r.running = true
	r.mu.Unlock()

	r.wg.Add(1)
	go r.reconcileLoop(ctx)
}

// Stop halts the background reconciliation worker.
func (r *Reconciler) Stop() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	close(r.stopCh)
	r.mu.Unlock()

	r.wg.Wait()
}

// ReconcileOnce executes one pass of cluster desired-state reconciliation.
func (r *Reconciler) ReconcileOnce() (*ClusterMetrics, error) {
	if r.registry == nil {
		return nil, errors.New("registry not configured")
	}

	// 1. Audit node liveness via HealthMonitor
	if r.monitor != nil {
		r.monitor.CheckNodesOnce()
	}

	// 2. Collect current cluster state
	nodes := r.registry.ListNodes(nil)
	metrics := &ClusterMetrics{
		TotalNodes:    len(nodes),
		RegionSummary: make(map[string]int),
	}

	for _, n := range nodes {
		metrics.TotalCapacity += n.Capacity
		metrics.ActiveSessions += n.ActiveSessions

		switch n.Status {
		case NodeStatusOnline:
			metrics.OnlineNodes++
			metrics.RegionSummary[n.Region]++
		case NodeStatusDraining:
			metrics.DrainingNodes++
		case NodeStatusUnhealthy:
			metrics.UnhealthyNodes++
		case NodeStatusOffline:
			metrics.OfflineNodes++
		}

		// 3. Stale policy version reconciliation
		if r.distributor != nil {
			for _, tenant := range n.AssignedTenants {
				desiredVer := r.distributor.GetTenantVersion(tenant)
				if desiredVer > 0 && n.PolicyBundleVersion < desiredVer {
					metrics.StaleNodes++
					log.Printf("[RECONCILER] node=%s runs stale policy bundle (ver=%d < desired=%d for tenant=%s)",
						n.ID, n.PolicyBundleVersion, desiredVer, tenant)
					break
				}
			}
		}
	}

	// 4. Capacity utilization warning
	if metrics.TotalCapacity > 0 {
		utilization := float64(metrics.ActiveSessions) / float64(metrics.TotalCapacity)
		if utilization > 0.85 {
			log.Printf("[RECONCILER-ALERT] Cluster utilization is high: %.1f%% (%d/%d sessions)",
				utilization*100, metrics.ActiveSessions, metrics.TotalCapacity)
		}
	}

	return metrics, nil
}

func (r *Reconciler) reconcileLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopCh:
			return
		case <-ticker.C:
			_, err := r.ReconcileOnce()
			if err != nil {
				log.Printf("[RECONCILER] reconciliation pass error: %v", err)
			}
		}
	}
}
