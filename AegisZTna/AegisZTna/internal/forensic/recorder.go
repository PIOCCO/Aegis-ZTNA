package forensic

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/oci"
)

var (
	ErrSnapshotNotFound = errors.New("snapshot not found")
	ErrReportNotFound   = errors.New("forensic report not found")
)

// Recorder coordinates state capturing, change diffing, forensic analysis, and Object Storage archival.
type Recorder struct {
	mu           sync.RWMutex
	ociClient    oci.Client
	store        database.Store
	bucketName   string
	snapshots    map[string]*Snapshot     // key: snapshotID
	resSnapshots map[string][]*Snapshot   // key: tenantID:resourceOCID -> historical snapshots
	changes      map[string]*ChangeRecord // key: changeID
	reports      map[string]*ChangeReport // key: reportID
}

// NewRecorder creates an initialized forensic recorder.
func NewRecorder(ociClient oci.Client, store database.Store, bucketName string) *Recorder {
	return &Recorder{
		ociClient:    ociClient,
		store:        store,
		bucketName:   bucketName,
		snapshots:    make(map[string]*Snapshot),
		resSnapshots: make(map[string][]*Snapshot),
		changes:      make(map[string]*ChangeRecord),
		reports:      make(map[string]*ChangeReport),
	}
}

// CaptureSnapshot captures an immutable state of an individual resource.
func (r *Recorder) CaptureSnapshot(ctx context.Context, tenantID string, state *oci.ResourceState, trigger TriggerType) (*Snapshot, error) {
	if state == nil || state.ResourceOCID == "" {
		return nil, errors.New("invalid resource state")
	}

	stateBytes, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshal state: %w", err)
	}

	hash := sha256.Sum256(stateBytes)
	hashHex := hex.EncodeToString(hash[:])

	snapshotID := generateID("snap")
	storagePath := fmt.Sprintf("tenants/%s/resources/%s/%s.json", tenantID, state.ResourceOCID, snapshotID)

	// Persist to OCI Object Storage with metadata
	var storageURI string
	if r.ociClient != nil && r.bucketName != "" {
		_, err := r.ociClient.PutObjectSnapshot(ctx, r.bucketName, storagePath, stateBytes, map[string]string{
			"tenant_id":     tenantID,
			"resource_ocid": state.ResourceOCID,
			"trigger":       string(trigger),
			"sha256":        hashHex,
		})
		if err == nil {
			storageURI = fmt.Sprintf("oci://%s/%s", r.bucketName, storagePath)
		}
	}

	snap := &Snapshot{
		ID:                snapshotID,
		TenantID:          tenantID,
		ResourceOCID:      state.ResourceOCID,
		ResourceType:      string(state.ResourceType),
		CompartmentOCID:   state.CompartmentOCID,
		ConfigurationJSON: string(stateBytes),
		SHA256Hash:        hashHex,
		StorageURI:        storageURI,
		Trigger:           trigger,
		CapturedAt:        time.Now().UTC(),
	}

	r.mu.Lock()
	r.snapshots[snapshotID] = snap
	histKey := tenantID + ":" + state.ResourceOCID
	r.resSnapshots[histKey] = append(r.resSnapshots[histKey], snap)
	r.mu.Unlock()

	return snap, nil
}

// RecordTerraformChangeWorkflow implements the complete Terraform-controlled change workflow:
// 1. Pre-change inventory snapshot
// 2. Execution of Terraform apply
// 3. Post-change inventory snapshot
// 4. Comparison and structural diffing
// 5. Production of structured ChangeReport with SHA-256 integrity hash
// 6. Persistence to OCI Object Storage
func (r *Recorder) RecordTerraformChangeWorkflow(
	ctx context.Context,
	tenantID, compartmentOCID, executionID string,
	applyFn func() error,
) (*ChangeReport, error) {
	// Step 1: Pre-change inventory
	preInv, err := r.ociClient.CaptureCompartmentInventory(ctx, compartmentOCID)
	if err != nil {
		return nil, fmt.Errorf("capture pre-inventory: %w", err)
	}

	preSnapshots := make(map[string]*Snapshot)
	preStates := make(map[string]*oci.ResourceState)
	for _, res := range preInv {
		snap, err := r.CaptureSnapshot(ctx, tenantID, res, TriggerTerraformPre)
		if err == nil {
			preSnapshots[res.ResourceOCID] = snap
			preStates[res.ResourceOCID] = res
		}
	}

	// Step 2: Apply Terraform plan
	if err := applyFn(); err != nil {
		return nil, fmt.Errorf("terraform execution failed: %w", err)
	}

	// Step 3: Post-change inventory
	postInv, err := r.ociClient.CaptureCompartmentInventory(ctx, compartmentOCID)
	if err != nil {
		return nil, fmt.Errorf("capture post-inventory: %w", err)
	}

	postSnapshots := make(map[string]*Snapshot)
	postStates := make(map[string]*oci.ResourceState)
	for _, res := range postInv {
		snap, err := r.CaptureSnapshot(ctx, tenantID, res, TriggerTerraformPost)
		if err == nil {
			postSnapshots[res.ResourceOCID] = snap
			postStates[res.ResourceOCID] = res
		}
	}

	// Step 4: Compare states and produce ChangeRecords
	var changes []*ChangeRecord

	// Check for modified and removed resources
	for ocid, preState := range preStates {
		postState := postStates[ocid]
		if postState == nil {
			// Resource deleted
			diffs := DiffResources(preState, nil)
			ch := r.createChangeRecord(tenantID, ocid, string(preState.ResourceType), preSnapshots[ocid].ID, "", "Terraform-Service", "DELETED", "VERIFIED", diffs, executionID, "")
			changes = append(changes, ch)
		} else {
			// Compare before and after
			diffs := DiffResources(preState, postState)
			if len(diffs) > 0 {
				ch := r.createChangeRecord(tenantID, ocid, string(postState.ResourceType), preSnapshots[ocid].ID, postSnapshots[ocid].ID, "Terraform-Service", "MODIFIED", "VERIFIED", diffs, executionID, "")
				changes = append(changes, ch)
			}
		}
	}

	// Check for newly created resources
	for ocid, postState := range postStates {
		if preStates[ocid] == nil {
			diffs := DiffResources(nil, postState)
			ch := r.createChangeRecord(tenantID, ocid, string(postState.ResourceType), "", postSnapshots[ocid].ID, "Terraform-Service", "CREATED", "VERIFIED", diffs, executionID, "")
			changes = append(changes, ch)
		}
	}

	// Step 5: Build ChangeReport
	reportID := generateID("rep")
	report := &ChangeReport{
		ReportID:             reportID,
		TenantID:             tenantID,
		Trigger:              TriggerTerraformPost,
		GeneratedAt:          time.Now().UTC(),
		TerraformExecutionID: executionID,
		ChangesCount:         len(changes),
		Changes:              changes,
	}

	// Store report in OCI Object Storage
	repBytes, _ := json.Marshal(report)
	storagePath := fmt.Sprintf("tenants/%s/reports/%s.json", tenantID, reportID)
	if r.ociClient != nil && r.bucketName != "" {
		_, err := r.ociClient.PutObjectSnapshot(ctx, r.bucketName, storagePath, repBytes, map[string]string{
			"report_id":    reportID,
			"execution_id": executionID,
		})
		if err == nil {
			report.StorageURI = fmt.Sprintf("oci://%s/%s", r.bucketName, storagePath)
		}
	}

	r.mu.Lock()
	r.reports[reportID] = report
	for _, c := range changes {
		r.changes[c.ID] = c
	}
	r.mu.Unlock()

	return report, nil
}

// HandleExternalAuditEvent processes an out-of-band change detected via OCI Events / OCI Audit.
func (r *Recorder) HandleExternalAuditEvent(ctx context.Context, tenantID string, ev *oci.AuditEvent) (*ChangeRecord, error) {
	if ev == nil || ev.Data.ResourceID == "" {
		return nil, errors.New("invalid audit event payload")
	}

	resourceOCID := ev.Data.ResourceID
	compartmentOCID := ev.Data.CompartmentID
	actor := ev.Data.Identity.PrincipalName
	if actor == "" {
		actor = ev.Data.Identity.PrincipalID
	}

	// Retrieve current live state from OCI
	currState, err := r.ociClient.GetResourceState(ctx, compartmentOCID, resourceOCID, "")
	var postSnap *Snapshot
	if err == nil && currState != nil {
		postSnap, _ = r.CaptureSnapshot(ctx, tenantID, currState, TriggerAuditEvent)
	}

	// Correlate with latest existing previous snapshot
	r.mu.RLock()
	histKey := tenantID + ":" + resourceOCID
	history := r.resSnapshots[histKey]
	var preSnap *Snapshot
	if len(history) > 1 && postSnap != nil {
		// Latest snapshot is postSnap; previous is len-2
		preSnap = history[len(history)-2]
	} else if len(history) == 1 && postSnap == nil {
		preSnap = history[0]
	}
	r.mu.RUnlock()

	certainty := "VERIFIED"
	var diffs []AttributeDiff
	var beforeSnapID string
	var afterSnapID string
	resType := "Unknown"

	if postSnap != nil {
		afterSnapID = postSnap.ID
		resType = postSnap.ResourceType
	}

	if preSnap != nil {
		beforeSnapID = preSnap.ID
		var preState oci.ResourceState
		_ = json.Unmarshal([]byte(preSnap.ConfigurationJSON), &preState)
		diffs = DiffResources(&preState, currState)
	} else {
		// As per security prompt: Do not claim that an OCI Audit event always contains
		// the complete previous resource configuration. Mark as UNCERTAIN or UNAVAILABLE.
		certainty = "UNCERTAIN"
		if ev.Data.StateChange != nil && ev.Data.StateChange.Previous != nil {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "state_change.audit_payload",
				OldValue:      ev.Data.StateChange.Previous,
				NewValue:      ev.Data.StateChange.Current,
				DiffType:      DiffModified,
			})
		} else {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "state",
				OldValue:      "UNAVAILABLE (no trustworthy previous snapshot exists)",
				NewValue:      currState,
				DiffType:      DiffModified,
			})
		}
	}

	ch := r.createChangeRecord(
		tenantID,
		resourceOCID,
		resType,
		beforeSnapID,
		afterSnapID,
		actor,
		"MODIFIED",
		certainty,
		diffs,
		"",
		ev.EventID,
	)

	r.mu.Lock()
	r.changes[ch.ID] = ch
	r.mu.Unlock()

	return ch, nil
}

func (r *Recorder) createChangeRecord(
	tenantID, resourceOCID, resType, beforeSnapID, afterSnapID, actor, changeType, certainty string,
	diffs []AttributeDiff, execID, auditEventID string,
) *ChangeRecord {
	chID := generateID("chg")
	now := time.Now().UTC()

	diffBytes, _ := json.Marshal(diffs)
	hash := sha256.Sum256(diffBytes)

	return &ChangeRecord{
		ID:                     chID,
		TenantID:               tenantID,
		ResourceOCID:           resourceOCID,
		ResourceType:           resType,
		BeforeSnapshotID:       beforeSnapID,
		AfterSnapshotID:        afterSnapID,
		ActorIdentity:          actor,
		ChangeType:             changeType,
		PreviousStateCertainty: certainty,
		Diffs:                  diffs,
		AssociatedAuditEventID: auditEventID,
		TerraformExecutionID:   execID,
		IntegrityHash:          hex.EncodeToString(hash[:]),
		Timestamp:              now,
	}
}

// Forensic Query API Support

func (r *Recorder) GetResourceHistory(tenantID, resourceOCID string) ([]*Snapshot, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	histKey := tenantID + ":" + resourceOCID
	history := r.resSnapshots[histKey]
	if len(history) == 0 {
		return nil, ErrSnapshotNotFound
	}
	res := make([]*Snapshot, len(history))
	copy(res, history)
	return res, nil
}

func (r *Recorder) CompareSnapshots(tenantID, beforeID, afterID string) ([]AttributeDiff, error) {
	r.mu.RLock()
	snapBefore := r.snapshots[beforeID]
	snapAfter := r.snapshots[afterID]
	r.mu.RUnlock()

	if snapBefore == nil || snapAfter == nil {
		return nil, ErrSnapshotNotFound
	}
	if snapBefore.TenantID != tenantID || snapAfter.TenantID != tenantID {
		return nil, database.ErrCrossTenantAccess
	}

	var stateBefore, stateAfter oci.ResourceState
	_ = json.Unmarshal([]byte(snapBefore.ConfigurationJSON), &stateBefore)
	_ = json.Unmarshal([]byte(snapAfter.ConfigurationJSON), &stateAfter)

	return DiffResources(&stateBefore, &stateAfter), nil
}

func (r *Recorder) GetChangeReport(tenantID, reportID string) (*ChangeReport, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	rep, exists := r.reports[reportID]
	if !exists {
		return nil, ErrReportNotFound
	}
	if rep.TenantID != tenantID {
		return nil, database.ErrCrossTenantAccess
	}
	return rep, nil
}

func generateID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}
