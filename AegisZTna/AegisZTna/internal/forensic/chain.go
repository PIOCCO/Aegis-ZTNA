package forensic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// EvidenceChain coordinates append operations for a single tenant's tamper-evident audit ledger.
type EvidenceChain struct {
	mu          sync.Mutex
	tenantID    string
	store       EvidenceStore
	signer      *Signer
	latestSeq   uint64
	latestHash  string
	initialized bool
}

// NewEvidenceChain initializes a tenant evidence chain coordinator.
func NewEvidenceChain(tenantID string, store EvidenceStore, signer *Signer) (*EvidenceChain, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}
	if store == nil {
		return nil, errors.New("store cannot be nil")
	}

	c := &EvidenceChain{
		tenantID: tenantID,
		store:    store,
		signer:   signer,
	}

	return c, nil
}

func (c *EvidenceChain) ensureInitialized(ctx context.Context) error {
	if c.initialized {
		return nil
	}

	latest, err := c.store.GetLatestRecord(ctx, c.tenantID)
	if err != nil {
		if errors.Is(err, ErrRecordNotFound) {
			// Genesis state
			c.latestSeq = 0
			c.latestHash = GenesisHash
			c.initialized = true
			return nil
		}
		return fmt.Errorf("load latest record: %w", err)
	}

	c.latestSeq = latest.Sequence
	c.latestHash = latest.RecordHash
	c.initialized = true
	return nil
}

// Append creates, hashes, optionally signs, and appends a new forensic record to the tenant's chain.
func (c *EvidenceChain) Append(ctx context.Context, sourceID, eventType string, payload interface{}) (*ForensicRecord, error) {
	if sourceID == "" || eventType == "" {
		return nil, errors.New("sourceID and eventType are required")
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureInitialized(ctx); err != nil {
		return nil, err
	}

	nextSeq := c.latestSeq + 1
	prevHash := c.latestHash
	now := time.Now().UTC()

	record := &ForensicRecord{
		Sequence:    nextSeq,
		Timestamp:   now,
		TenantID:    c.tenantID,
		SourceID:    sourceID,
		EventType:   eventType,
		PayloadJSON: string(payloadBytes),
		PrevHash:    prevHash,
	}

	// Compute canonical record hash
	record.RecordHash = record.ComputeRecordHash()

	// Sign record if signer is present
	if c.signer != nil {
		if err := c.signer.SignRecord(record); err != nil {
			return nil, fmt.Errorf("sign record: %w", err)
		}
	}

	// Commit to store
	if err := c.store.AppendRecord(ctx, record); err != nil {
		return nil, fmt.Errorf("commit record: %w", err)
	}

	// Advance chain state
	c.latestSeq = nextSeq
	c.latestHash = record.RecordHash

	return record, nil
}

// CreateCheckpoint seals an interval of records and signs the resulting checkpoint.
func (c *EvidenceChain) CreateCheckpoint(ctx context.Context, checkpointID string, startSeq, endSeq uint64) (*EvidenceCheckpoint, error) {
	if c.signer == nil {
		return nil, errors.New("cannot create checkpoint without configured signer")
	}
	if startSeq > endSeq || startSeq == 0 {
		return nil, errors.New("invalid sequence range")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	startRec, err := c.store.GetRecord(ctx, c.tenantID, startSeq)
	if err != nil {
		return nil, fmt.Errorf("get start record (%d): %w", startSeq, err)
	}

	endRec, err := c.store.GetRecord(ctx, c.tenantID, endSeq)
	if err != nil {
		return nil, fmt.Errorf("get end record (%d): %w", endSeq, err)
	}

	cp := &EvidenceCheckpoint{
		CheckpointID:  checkpointID,
		TenantID:      c.tenantID,
		StartSequence: startSeq,
		EndSequence:   endSeq,
		StartHash:     startRec.RecordHash,
		EndHash:       endRec.RecordHash,
		RecordCount:   endSeq - startSeq + 1,
		Timestamp:     time.Now().UTC(),
	}

	if err := c.signer.SignCheckpoint(cp); err != nil {
		return nil, fmt.Errorf("sign checkpoint: %w", err)
	}

	if err := c.store.StoreCheckpoint(ctx, cp); err != nil {
		return nil, fmt.Errorf("store checkpoint: %w", err)
	}

	return cp, nil
}

// LatestSequence returns the most recent sequence number on this tenant's chain.
func (c *EvidenceChain) LatestSequence() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latestSeq
}

// LatestHash returns the latest record hash on this tenant's chain.
func (c *EvidenceChain) LatestHash() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latestHash
}
