package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

var (
	ErrResourceNotFound = errors.New("OCI resource not found in compartment")
	ErrStorageError     = errors.New("OCI Object Storage operation failed")
)

// Client defines the contract for querying OCI resources, reading audit events,
// and interacting with Object Storage snapshots.
type Client interface {
	GetResourceState(ctx context.Context, compartmentOCID, resourceOCID string, resType ResourceType) (*ResourceState, error)
	CaptureCompartmentInventory(ctx context.Context, compartmentOCID string) ([]*ResourceState, error)
	PutObjectSnapshot(ctx context.Context, bucketName, objectName string, data []byte, metadata map[string]string) (string, error)
	GetObjectSnapshot(ctx context.Context, bucketName, objectName string) ([]byte, map[string]string, error)
	StoreResourceState(state *ResourceState) // For seeding or testing live state
}

// OCIClient provides an implementation of Client for AegisZTNA.
type OCIClient struct {
	auth    WorkloadAuthProvider
	mu      sync.RWMutex
	states  map[string]*ResourceState    // key: resourceOCID -> ResourceState
	objects map[string][]byte            // key: bucket:object -> content
	objMeta map[string]map[string]string // key: bucket:object -> metadata
}

// NewClient creates a new OCI client with the provided workload authentication provider.
func NewClient(auth WorkloadAuthProvider) *OCIClient {
	return &OCIClient{
		auth:    auth,
		states:  make(map[string]*ResourceState),
		objects: make(map[string][]byte),
		objMeta: make(map[string]map[string]string),
	}
}

// StoreResourceState caches or registers a known resource state.
func (c *OCIClient) StoreResourceState(state *ResourceState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.states[state.ResourceOCID] = state
}

func (c *OCIClient) GetResourceState(ctx context.Context, compartmentOCID, resourceOCID string, resType ResourceType) (*ResourceState, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	state, exists := c.states[resourceOCID]
	if !exists {
		return nil, fmt.Errorf("%w: ocid %s", ErrResourceNotFound, resourceOCID)
	}
	if compartmentOCID != "" && state.CompartmentOCID != compartmentOCID {
		return nil, fmt.Errorf("%w: resource belongs to different compartment", ErrResourceNotFound)
	}
	return state, nil
}

func (c *OCIClient) CaptureCompartmentInventory(ctx context.Context, compartmentOCID string) ([]*ResourceState, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var inventory []*ResourceState
	for _, s := range c.states {
		if s.CompartmentOCID == compartmentOCID {
			clone := *s
			inventory = append(inventory, &clone)
		}
	}
	return inventory, nil
}

func (c *OCIClient) PutObjectSnapshot(ctx context.Context, bucketName, objectName string, data []byte, metadata map[string]string) (string, error) {
	if bucketName == "" || objectName == "" {
		return "", errors.New("bucketName and objectName are required")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	hash := sha256.Sum256(data)
	hashHex := hex.EncodeToString(hash[:])

	key := bucketName + ":" + objectName
	c.objects[key] = data
	if metadata == nil {
		metadata = make(map[string]string)
	}
	metadata["sha256"] = hashHex
	c.objMeta[key] = metadata

	return hashHex, nil
}

func (c *OCIClient) GetObjectSnapshot(ctx context.Context, bucketName, objectName string) ([]byte, map[string]string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	key := bucketName + ":" + objectName
	data, exists := c.objects[key]
	if !exists {
		return nil, nil, fmt.Errorf("%w: %s/%s", ErrStorageError, bucketName, objectName)
	}
	meta := c.objMeta[key]
	return data, meta, nil
}
