package forensic

import "time"

type TriggerType string

const (
	TriggerTerraformPre  TriggerType = "TERRAFORM_PRE"
	TriggerTerraformPost TriggerType = "TERRAFORM_POST"
	TriggerAuditEvent    TriggerType = "AUDIT_EVENT"
	TriggerPeriodic      TriggerType = "PERIODIC_INVENTORY"
)

type DiffType string

const (
	DiffAdded    DiffType = "ADDED"
	DiffModified DiffType = "MODIFIED"
	DiffRemoved  DiffType = "REMOVED"
)

// AttributeDiff describes a granular change in a configuration attribute.
type AttributeDiff struct {
	AttributePath string      `json:"attribute_path"`
	OldValue      interface{} `json:"old_value"`
	NewValue      interface{} `json:"new_value"`
	DiffType      DiffType    `json:"diff_type"`
}

// Snapshot represents an immutable captured state of a cloud resource.
type Snapshot struct {
	ID                string      `json:"id"`
	TenantID          string      `json:"tenant_id"`
	ResourceOCID      string      `json:"resource_ocid"`
	ResourceType      string      `json:"resource_type"`
	CompartmentOCID   string      `json:"compartment_ocid"`
	ConfigurationJSON string      `json:"configuration_json"`
	SHA256Hash        string      `json:"sha256_hash"`
	StorageURI        string      `json:"storage_uri,omitempty"`
	Trigger           TriggerType `json:"trigger"`
	CapturedAt        time.Time   `json:"captured_at"`
}

// ChangeRecord records the verified delta between two states.
type ChangeRecord struct {
	ID                     string          `json:"id"`
	TenantID               string          `json:"tenant_id"`
	ResourceOCID           string          `json:"resource_ocid"`
	ResourceType           string          `json:"resource_type"`
	BeforeSnapshotID       string          `json:"before_snapshot_id,omitempty"`
	AfterSnapshotID        string          `json:"after_snapshot_id"`
	ActorIdentity          string          `json:"actor_identity,omitempty"`
	ChangeType             string          `json:"change_type"`              // CREATED, MODIFIED, DELETED
	PreviousStateCertainty string          `json:"previous_state_certainty"` // VERIFIED, UNCERTAIN, UNAVAILABLE
	Diffs                  []AttributeDiff `json:"diffs"`
	AssociatedAuditEventID string          `json:"associated_audit_event_id,omitempty"`
	TerraformExecutionID   string          `json:"terraform_execution_id,omitempty"`
	IntegrityHash          string          `json:"integrity_hash"`
	Timestamp              time.Time       `json:"timestamp"`
}

// ChangeReport summarizes a complete batch of changes (e.g. from a Terraform execution).
type ChangeReport struct {
	ReportID             string          `json:"report_id"`
	TenantID             string          `json:"tenant_id"`
	Trigger              TriggerType     `json:"trigger"`
	GeneratedAt          time.Time       `json:"generated_at"`
	BeforeInventoryHash  string          `json:"before_inventory_hash"`
	AfterInventoryHash   string          `json:"after_inventory_hash"`
	TerraformExecutionID string          `json:"terraform_execution_id,omitempty"`
	ChangesCount         int             `json:"changes_count"`
	Changes              []*ChangeRecord `json:"changes"`
	StorageURI           string          `json:"storage_uri,omitempty"`
}
