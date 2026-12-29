package forensic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrRecordNotFound     = errors.New("forensic record not found")
	ErrCheckpointNotFound = errors.New("forensic checkpoint not found")
	ErrSequenceConflict   = errors.New("forensic sequence conflict")
	ErrHashMismatch       = errors.New("hash pointer mismatch")
	ErrTenantMismatch     = errors.New("tenant ID mismatch")
)

// TimelineFilter specifies query criteria for forensic timelines.
type TimelineFilter struct {
	TenantID   string
	StartTime  time.Time
	EndTime    time.Time
	SourceID   string
	EventType  string
	ActorID    string // Filter inside payload
	Resource   string // Filter inside payload
	Limit      int
	Offset     int
	Descending bool
}

// EvidenceStore defines the append-only storage interface for forensic records and checkpoints.
type EvidenceStore interface {
	// AppendRecord writes a new record to the tenant's linear hash chain.
	AppendRecord(ctx context.Context, record *ForensicRecord) error

	// GetRecord retrieves a record by tenant and exact sequence number.
	GetRecord(ctx context.Context, tenantID string, sequence uint64) (*ForensicRecord, error)

	// GetLatestRecord returns the most recent record on the tenant's chain.
	// Returns ErrRecordNotFound if the chain is empty.
	GetLatestRecord(ctx context.Context, tenantID string) (*ForensicRecord, error)

	// QueryTimeline retrieves records matching the filter criteria.
	QueryTimeline(ctx context.Context, filter TimelineFilter) ([]*ForensicRecord, error)

	// StoreCheckpoint records a signed batch checkpoint.
	StoreCheckpoint(ctx context.Context, cp *EvidenceCheckpoint) error

	// GetCheckpoints lists checkpoints for a given tenant.
	GetCheckpoints(ctx context.Context, tenantID string) ([]*EvidenceCheckpoint, error)
}

// MemoryEvidenceStore provides a thread-safe in-memory implementation of EvidenceStore.
type MemoryEvidenceStore struct {
	mu          sync.RWMutex
	records     map[string][]*ForensicRecord     // tenantID -> ordered list of records
	checkpoints map[string][]*EvidenceCheckpoint // tenantID -> list of checkpoints
}

// NewMemoryEvidenceStore initializes an in-memory evidence store.
func NewMemoryEvidenceStore() *MemoryEvidenceStore {
	return &MemoryEvidenceStore{
		records:     make(map[string][]*ForensicRecord),
		checkpoints: make(map[string][]*EvidenceCheckpoint),
	}
}

func (s *MemoryEvidenceStore) AppendRecord(ctx context.Context, record *ForensicRecord) error {
	if record == nil {
		return errors.New("record cannot be nil")
	}
	if record.TenantID == "" {
		return ErrTenantMismatch
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	chain := s.records[record.TenantID]
	expectedSeq := uint64(len(chain) + 1)
	if record.Sequence != expectedSeq {
		return fmt.Errorf("%w: expected sequence %d, got %d", ErrSequenceConflict, expectedSeq, record.Sequence)
	}

	// Verify hash pointer against prior record
	if len(chain) == 0 {
		if record.PrevHash != GenesisHash {
			return fmt.Errorf("%w: initial record must link to GenesisHash, got %s", ErrHashMismatch, record.PrevHash)
		}
	} else {
		prev := chain[len(chain)-1]
		if record.PrevHash != prev.RecordHash {
			return fmt.Errorf("%w: record PrevHash %s does not match prior RecordHash %s", ErrHashMismatch, record.PrevHash, prev.RecordHash)
		}
	}

	// Deep copy record to preserve immutability in memory
	recCopy := *record
	s.records[record.TenantID] = append(chain, &recCopy)
	return nil
}

func (s *MemoryEvidenceStore) GetRecord(ctx context.Context, tenantID string, sequence uint64) (*ForensicRecord, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	chain, ok := s.records[tenantID]
	if !ok || sequence == 0 || int(sequence) > len(chain) {
		return nil, ErrRecordNotFound
	}

	rec := chain[sequence-1]
	recCopy := *rec
	return &recCopy, nil
}

func (s *MemoryEvidenceStore) GetLatestRecord(ctx context.Context, tenantID string) (*ForensicRecord, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	chain, ok := s.records[tenantID]
	if !ok || len(chain) == 0 {
		return nil, ErrRecordNotFound
	}

	rec := chain[len(chain)-1]
	recCopy := *rec
	return &recCopy, nil
}

func (s *MemoryEvidenceStore) QueryTimeline(ctx context.Context, filter TimelineFilter) ([]*ForensicRecord, error) {
	if filter.TenantID == "" {
		return nil, ErrTenantMismatch
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	chain := s.records[filter.TenantID]
	var matched []*ForensicRecord

	for _, rec := range chain {
		if !filter.StartTime.IsZero() && rec.Timestamp.Before(filter.StartTime) {
			continue
		}
		if !filter.EndTime.IsZero() && rec.Timestamp.After(filter.EndTime) {
			continue
		}
		if filter.SourceID != "" && rec.SourceID != filter.SourceID {
			continue
		}
		if filter.EventType != "" && rec.EventType != filter.EventType {
			continue
		}

		recCopy := *rec
		matched = append(matched, &recCopy)
	}

	if filter.Descending {
		for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
			matched[i], matched[j] = matched[j], matched[i]
		}
	}

	// Offset and limit
	total := len(matched)
	if filter.Offset >= total {
		return []*ForensicRecord{}, nil
	}
	end := total
	if filter.Limit > 0 && filter.Offset+filter.Limit < end {
		end = filter.Offset + filter.Limit
	}

	return matched[filter.Offset:end], nil
}

func (s *MemoryEvidenceStore) StoreCheckpoint(ctx context.Context, cp *EvidenceCheckpoint) error {
	if cp == nil || cp.TenantID == "" {
		return ErrTenantMismatch
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cpCopy := *cp
	s.checkpoints[cp.TenantID] = append(s.checkpoints[cp.TenantID], &cpCopy)
	return nil
}

func (s *MemoryEvidenceStore) GetCheckpoints(ctx context.Context, tenantID string) ([]*EvidenceCheckpoint, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	cps := s.checkpoints[tenantID]
	var out []*EvidenceCheckpoint
	for _, cp := range cps {
		cpCopy := *cp
		out = append(out, &cpCopy)
	}
	return out, nil
}

// SQLEvidenceStore provides a persistent SQL implementation for EvidenceStore.
type SQLEvidenceStore struct {
	db *sql.DB
}

// NewSQLEvidenceStore initializes a SQL-backed evidence store.
func NewSQLEvidenceStore(db *sql.DB) *SQLEvidenceStore {
	return &SQLEvidenceStore{db: db}
}

// InitSchema creates the required tables if they don't already exist.
func (s *SQLEvidenceStore) InitSchema(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS forensic_records (
			sequence BIGINT NOT NULL,
			tenant_id VARCHAR(64) NOT NULL,
			timestamp TIMESTAMP NOT NULL,
			source_id VARCHAR(64) NOT NULL,
			event_type VARCHAR(64) NOT NULL,
			payload_json TEXT NOT NULL,
			prev_hash VARCHAR(64) NOT NULL,
			record_hash VARCHAR(64) NOT NULL,
			signature TEXT,
			PRIMARY KEY (tenant_id, sequence)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_forensic_records_time ON forensic_records(tenant_id, timestamp);`,
		`CREATE INDEX IF NOT EXISTS idx_forensic_records_type ON forensic_records(tenant_id, event_type);`,
		`CREATE TABLE IF NOT EXISTS forensic_checkpoints (
			checkpoint_id VARCHAR(64) PRIMARY KEY,
			tenant_id VARCHAR(64) NOT NULL,
			start_sequence BIGINT NOT NULL,
			end_sequence BIGINT NOT NULL,
			start_hash VARCHAR(64) NOT NULL,
			end_hash VARCHAR(64) NOT NULL,
			record_count BIGINT NOT NULL,
			timestamp TIMESTAMP NOT NULL,
			signer_key_id VARCHAR(64) NOT NULL,
			signature TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_checkpoints_tenant ON forensic_checkpoints(tenant_id, timestamp);`,
	}

	for _, q := range queries {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("init forensic schema: %w", err)
		}
	}
	return nil
}

func (s *SQLEvidenceStore) AppendRecord(ctx context.Context, record *ForensicRecord) error {
	if record == nil || record.TenantID == "" {
		return ErrTenantMismatch
	}

	query := `INSERT INTO forensic_records (sequence, tenant_id, timestamp, source_id, event_type, payload_json, prev_hash, record_hash, signature)
	          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	_, err := s.db.ExecContext(ctx, query,
		record.Sequence,
		record.TenantID,
		record.Timestamp.UTC(),
		record.SourceID,
		record.EventType,
		record.PayloadJSON,
		record.PrevHash,
		record.RecordHash,
		record.Signature,
	)
	if err != nil {
		return fmt.Errorf("append forensic record: %w", err)
	}
	return nil
}

func (s *SQLEvidenceStore) GetRecord(ctx context.Context, tenantID string, sequence uint64) (*ForensicRecord, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	query := `SELECT sequence, tenant_id, timestamp, source_id, event_type, payload_json, prev_hash, record_hash, signature
	          FROM forensic_records WHERE tenant_id = $1 AND sequence = $2`
	row := s.db.QueryRowContext(ctx, query, tenantID, sequence)

	var rec ForensicRecord
	var sig sql.NullString
	if err := row.Scan(&rec.Sequence, &rec.TenantID, &rec.Timestamp, &rec.SourceID, &rec.EventType, &rec.PayloadJSON, &rec.PrevHash, &rec.RecordHash, &sig); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRecordNotFound
		}
		return nil, fmt.Errorf("scan forensic record: %w", err)
	}
	if sig.Valid {
		rec.Signature = sig.String
	}
	return &rec, nil
}

func (s *SQLEvidenceStore) GetLatestRecord(ctx context.Context, tenantID string) (*ForensicRecord, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	query := `SELECT sequence, tenant_id, timestamp, source_id, event_type, payload_json, prev_hash, record_hash, signature
	          FROM forensic_records WHERE tenant_id = $1 ORDER BY sequence DESC LIMIT 1`
	row := s.db.QueryRowContext(ctx, query, tenantID)

	var rec ForensicRecord
	var sig sql.NullString
	if err := row.Scan(&rec.Sequence, &rec.TenantID, &rec.Timestamp, &rec.SourceID, &rec.EventType, &rec.PayloadJSON, &rec.PrevHash, &rec.RecordHash, &sig); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRecordNotFound
		}
		return nil, fmt.Errorf("scan latest forensic record: %w", err)
	}
	if sig.Valid {
		rec.Signature = sig.String
	}
	return &rec, nil
}

func (s *SQLEvidenceStore) QueryTimeline(ctx context.Context, filter TimelineFilter) ([]*ForensicRecord, error) {
	if filter.TenantID == "" {
		return nil, ErrTenantMismatch
	}

	query := `SELECT sequence, tenant_id, timestamp, source_id, event_type, payload_json, prev_hash, record_hash, signature
	          FROM forensic_records WHERE tenant_id = $1`
	args := []interface{}{filter.TenantID}
	argIdx := 2

	if !filter.StartTime.IsZero() {
		query += fmt.Sprintf(" AND timestamp >= $%d", argIdx)
		args = append(args, filter.StartTime.UTC())
		argIdx++
	}
	if !filter.EndTime.IsZero() {
		query += fmt.Sprintf(" AND timestamp <= $%d", argIdx)
		args = append(args, filter.EndTime.UTC())
		argIdx++
	}
	if filter.SourceID != "" {
		query += fmt.Sprintf(" AND source_id = $%d", argIdx)
		args = append(args, filter.SourceID)
		argIdx++
	}
	if filter.EventType != "" {
		query += fmt.Sprintf(" AND event_type = $%d", argIdx)
		args = append(args, filter.EventType)
		argIdx++
	}

	if filter.Descending {
		query += " ORDER BY sequence DESC"
	} else {
		query += " ORDER BY sequence ASC"
	}

	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT $%d", argIdx)
		args = append(args, filter.Limit)
		argIdx++
	}
	if filter.Offset > 0 {
		query += fmt.Sprintf(" OFFSET $%d", argIdx)
		args = append(args, filter.Offset)
		argIdx++
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query forensic records: %w", err)
	}
	defer rows.Close()

	var records []*ForensicRecord
	for rows.Next() {
		var rec ForensicRecord
		var sig sql.NullString
		if err := rows.Scan(&rec.Sequence, &rec.TenantID, &rec.Timestamp, &rec.SourceID, &rec.EventType, &rec.PayloadJSON, &rec.PrevHash, &rec.RecordHash, &sig); err != nil {
			return nil, fmt.Errorf("scan timeline row: %w", err)
		}
		if sig.Valid {
			rec.Signature = sig.String
		}
		records = append(records, &rec)
	}
	return records, rows.Err()
}

func (s *SQLEvidenceStore) StoreCheckpoint(ctx context.Context, cp *EvidenceCheckpoint) error {
	if cp == nil || cp.TenantID == "" {
		return ErrTenantMismatch
	}

	query := `INSERT INTO forensic_checkpoints (checkpoint_id, tenant_id, start_sequence, end_sequence, start_hash, end_hash, record_count, timestamp, signer_key_id, signature)
	          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	_, err := s.db.ExecContext(ctx, query,
		cp.CheckpointID,
		cp.TenantID,
		cp.StartSequence,
		cp.EndSequence,
		cp.StartHash,
		cp.EndHash,
		cp.RecordCount,
		cp.Timestamp.UTC(),
		cp.SignerKeyID,
		cp.Signature,
	)
	if err != nil {
		return fmt.Errorf("store checkpoint: %w", err)
	}
	return nil
}

func (s *SQLEvidenceStore) GetCheckpoints(ctx context.Context, tenantID string) ([]*EvidenceCheckpoint, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}

	query := `SELECT checkpoint_id, tenant_id, start_sequence, end_sequence, start_hash, end_hash, record_count, timestamp, signer_key_id, signature
	          FROM forensic_checkpoints WHERE tenant_id = $1 ORDER BY timestamp ASC`
	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("query checkpoints: %w", err)
	}
	defer rows.Close()

	var checkpoints []*EvidenceCheckpoint
	for rows.Next() {
		var cp EvidenceCheckpoint
		if err := rows.Scan(&cp.CheckpointID, &cp.TenantID, &cp.StartSequence, &cp.EndSequence, &cp.StartHash, &cp.EndHash, &cp.RecordCount, &cp.Timestamp, &cp.SignerKeyID, &cp.Signature); err != nil {
			return nil, fmt.Errorf("scan checkpoint row: %w", err)
		}
		checkpoints = append(checkpoints, &cp)
	}
	return checkpoints, rows.Err()
}
