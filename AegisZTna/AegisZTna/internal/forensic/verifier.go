package forensic

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

// VerificationReport details the outcome of a cryptographic chain audit.
type VerificationReport struct {
	TenantID         string    `json:"tenant_id"`
	AuditedAt        time.Time `json:"audited_at"`
	TotalRecords     uint64    `json:"total_records"`
	FirstSequence    uint64    `json:"first_sequence"`
	LastSequence     uint64    `json:"last_sequence"`
	GenesisHashValid bool      `json:"genesis_hash_valid"`
	ChainIntact      bool      `json:"chain_intact"`
	SignaturesValid  bool      `json:"signatures_valid"`
	IsValid          bool      `json:"is_valid"`
	BrokenSequence   uint64    `json:"broken_sequence,omitempty"`
	FailureReason    string    `json:"failure_reason,omitempty"`
	CheckpointsCount int       `json:"checkpoints_count"`
}

// ChainVerifier performs full cryptographic audits of a tenant's evidence ledger.
type ChainVerifier struct {
	verifier *Verifier
}

// NewChainVerifier creates a new verifier with optional trusted signer keys.
func NewChainVerifier(verifier *Verifier) *ChainVerifier {
	return &ChainVerifier{verifier: verifier}
}

// VerifyTenantChain audits the entire linear hash chain of a tenant.
func (v *ChainVerifier) VerifyTenantChain(ctx context.Context, tenantID string, store EvidenceStore, signerPubKey ed25519.PublicKey) (*VerificationReport, error) {
	if tenantID == "" {
		return nil, ErrTenantMismatch
	}
	if store == nil {
		return nil, errors.New("store cannot be nil")
	}

	report := &VerificationReport{
		TenantID:        tenantID,
		AuditedAt:       time.Now().UTC(),
		ChainIntact:     true,
		SignaturesValid: true,
		IsValid:         true,
	}

	// Fetch all records for tenant
	records, err := store.QueryTimeline(ctx, TimelineFilter{
		TenantID:   tenantID,
		Descending: false,
	})
	if err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}

	if len(records) == 0 {
		report.GenesisHashValid = true
		return report, nil
	}

	report.TotalRecords = uint64(len(records))
	report.FirstSequence = records[0].Sequence
	report.LastSequence = records[len(records)-1].Sequence

	var prevHash string = GenesisHash
	var prevTime time.Time

	for i, rec := range records {
		expectedSeq := uint64(i + 1)

		// 1. Check Sequence Number
		if rec.Sequence != expectedSeq {
			report.ChainIntact = false
			report.IsValid = false
			report.BrokenSequence = rec.Sequence
			report.FailureReason = fmt.Sprintf("sequence gap: expected %d, got %d", expectedSeq, rec.Sequence)
			return report, nil
		}

		// 2. Check Tenant Isolation
		if rec.TenantID != tenantID {
			report.ChainIntact = false
			report.IsValid = false
			report.BrokenSequence = rec.Sequence
			report.FailureReason = fmt.Sprintf("tenant mismatch: expected %s, got %s", tenantID, rec.TenantID)
			return report, nil
		}

		// 3. Check PrevHash linkage
		if i == 0 {
			if rec.PrevHash != GenesisHash {
				report.GenesisHashValid = false
				report.ChainIntact = false
				report.IsValid = false
				report.BrokenSequence = rec.Sequence
				report.FailureReason = fmt.Sprintf("initial record PrevHash must be GenesisHash, got %s", rec.PrevHash)
				return report, nil
			}
			report.GenesisHashValid = true
		} else {
			if rec.PrevHash != prevHash {
				report.ChainIntact = false
				report.IsValid = false
				report.BrokenSequence = rec.Sequence
				report.FailureReason = fmt.Sprintf("broken hash pointer at seq %d: expected %s, got %s", rec.Sequence, prevHash, rec.PrevHash)
				return report, nil
			}
		}

		// 4. Recompute RecordHash to detect payload tampering
		recomputed := rec.ComputeRecordHash()
		if rec.RecordHash != recomputed {
			report.ChainIntact = false
			report.IsValid = false
			report.BrokenSequence = rec.Sequence
			report.FailureReason = fmt.Sprintf("tampered record hash at seq %d: stored %s, recomputed %s", rec.Sequence, rec.RecordHash, recomputed)
			return report, nil
		}

		// 5. Check Timestamp ordering (monotonic)
		if !prevTime.IsZero() && rec.Timestamp.Before(prevTime) {
			report.ChainIntact = false
			report.IsValid = false
			report.BrokenSequence = rec.Sequence
			report.FailureReason = fmt.Sprintf("timestamp inversion at seq %d: previous was %s, current is %s", rec.Sequence, prevTime.Format(time.RFC3339Nano), rec.Timestamp.Format(time.RFC3339Nano))
			return report, nil
		}

		// 6. Verify Ed25519 signature if public key provided
		if len(signerPubKey) == ed25519.PublicKeySize && rec.Signature != "" {
			if v.verifier != nil {
				if err := v.verifier.VerifyRecord(rec, signerPubKey); err != nil {
					report.SignaturesValid = false
					report.IsValid = false
					report.BrokenSequence = rec.Sequence
					report.FailureReason = fmt.Sprintf("invalid signature at seq %d: %v", rec.Sequence, err)
					return report, nil
				}
			}
		}

		prevHash = rec.RecordHash
		prevTime = rec.Timestamp
	}

	// 7. Verify Checkpoints
	checkpoints, err := store.GetCheckpoints(ctx, tenantID)
	if err == nil {
		report.CheckpointsCount = len(checkpoints)
		if v.verifier != nil {
			for _, cp := range checkpoints {
				if err := v.verifier.VerifyCheckpoint(cp); err != nil {
					report.SignaturesValid = false
					report.IsValid = false
					report.FailureReason = fmt.Sprintf("invalid checkpoint signature for %s: %v", cp.CheckpointID, err)
					return report, nil
				}
			}
		}
	}

	return report, nil
}
