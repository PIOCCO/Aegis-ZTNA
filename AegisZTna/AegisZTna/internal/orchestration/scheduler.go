package orchestration

import (
	"errors"
	"sort"
	"strings"
)

// Scheduler selects the optimal gateway node for an incoming client session request.
type Scheduler interface {
	ScheduleGateway(tenantID, preferredRegion string) (*GatewayNode, error)
}

// LeastLoadedScheduler implements a capacity-aware, least-loaded scheduling strategy.
type LeastLoadedScheduler struct {
	registry *Registry
}

// NewLeastLoadedScheduler creates a scheduler backed by the gateway registry.
func NewLeastLoadedScheduler(reg *Registry) *LeastLoadedScheduler {
	return &LeastLoadedScheduler{registry: reg}
}

// ScheduleGateway selects the most suitable gateway node for the client's tenant and region.
func (s *LeastLoadedScheduler) ScheduleGateway(tenantID, preferredRegion string) (*GatewayNode, error) {
	if s.registry == nil {
		return nil, errors.New("registry not configured")
	}

	// 1. Gather all nodes eligible to accept traffic for this tenant
	candidates := s.registry.ListNodes(func(n *GatewayNode) bool {
		return n.CanAcceptTraffic(tenantID)
	})

	if len(candidates) == 0 {
		return nil, ErrNoAvailableGateway
	}

	// 2. Filter by preferred region if provided
	var regionMatches []*GatewayNode
	if preferredRegion != "" {
		for _, node := range candidates {
			if strings.EqualFold(node.Region, preferredRegion) {
				regionMatches = append(regionMatches, node)
			}
		}
	}

	// Fallback to all candidates if no nodes available in preferred region
	pool := regionMatches
	if len(pool) == 0 {
		pool = candidates
	}

	// 3. Sort pool by least loaded (lowest ActiveSessions or lowest utilization ratio)
	sort.Slice(pool, func(i, j int) bool {
		// Calculate utilization ratio if capacity is configured
		var utilI, utilJ float64
		if pool[i].Capacity > 0 {
			utilI = float64(pool[i].ActiveSessions) / float64(pool[i].Capacity)
		} else {
			utilI = float64(pool[i].ActiveSessions)
		}

		if pool[j].Capacity > 0 {
			utilJ = float64(pool[j].ActiveSessions) / float64(pool[j].Capacity)
		} else {
			utilJ = float64(pool[j].ActiveSessions)
		}

		if utilI == utilJ {
			// Tie-breaker: lowest absolute session count
			return pool[i].ActiveSessions < pool[j].ActiveSessions
		}
		return utilI < utilJ
	})

	return pool[0], nil
}
