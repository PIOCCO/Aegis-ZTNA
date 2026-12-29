package connector

import (
	"fmt"
	"sync"
	"time"
)

// ResourceRouter manages the mapping from virtual addresses to backend private resources.
type ResourceRouter struct {
	mu        sync.RWMutex
	resources map[string]*ProtectedResource // key: "tenantID:virtualAddress"
	byID      map[string]*ProtectedResource // key: resourceID
}

// NewResourceRouter initializes an empty resource routing table.
func NewResourceRouter() *ResourceRouter {
	return &ResourceRouter{
		resources: make(map[string]*ProtectedResource),
		byID:      make(map[string]*ProtectedResource),
	}
}

// RegisterResource adds or updates a protected resource in the routing table.
func (r *ResourceRouter) RegisterResource(res *ProtectedResource) error {
	if res == nil || res.ID == "" || res.TenantID == "" || res.VirtualAddress == "" || res.BackendAddress == "" {
		return ErrInvalidResourceConfig
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	key := fmt.Sprintf("%s:%s", res.TenantID, res.VirtualAddress)
	resCopy := *res
	if resCopy.HealthStatus == "" {
		resCopy.HealthStatus = HealthStatusUnknown
	}
	r.resources[key] = &resCopy
	r.byID[res.ID] = &resCopy

	return nil
}

// LookupResource resolves a virtual address to the underlying private resource.
// Strictly enforces tenant isolation.
func (r *ResourceRouter) LookupResource(tenantID, virtualAddress string) (*ProtectedResource, error) {
	if tenantID == "" || virtualAddress == "" {
		return nil, ErrResourceNotFound
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	key := fmt.Sprintf("%s:%s", tenantID, virtualAddress)
	res, ok := r.resources[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s for tenant %s", ErrResourceNotFound, virtualAddress, tenantID)
	}

	if res.TenantID != tenantID {
		return nil, ErrCrossTenantResourceAccess
	}

	resCopy := *res
	return &resCopy, nil
}

// UpdateHealthStatus updates the health check state of a registered resource.
func (r *ResourceRouter) UpdateHealthStatus(resourceID string, status HealthStatus) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	res, ok := r.byID[resourceID]
	if !ok {
		return ErrResourceNotFound
	}

	res.HealthStatus = status
	res.LastHealthCheck = time.Now().UTC()
	return nil
}

// ListResources returns all registered resources for a given tenant.
func (r *ResourceRouter) ListResources(tenantID string) []*ProtectedResource {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var out []*ProtectedResource
	for _, res := range r.byID {
		if res.TenantID == tenantID {
			resCopy := *res
			out = append(out, &resCopy)
		}
	}
	return out
}
