package forensic_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/forensic"
	"aegisztna/internal/oci"
)

func setupTestForensic(t *testing.T) (*forensic.Recorder, *oci.OCIClient, database.Store) {
	auth := oci.NewInstancePrincipalProvider("us-ashburn-1", "ocid1.tenancy.oc1..demo")
	ociClient := oci.NewClient(auth)
	store := database.NewMemoryStore()
	recorder := forensic.NewRecorder(ociClient, store, "aegis-audit-bucket")
	return recorder, ociClient, store
}

func TestForensic_TerraformChangeWorkflow(t *testing.T) {
	recorder, ociClient, _ := setupTestForensic(t)

	compOCID := "ocid1.compartment.oc1..demo"
	vcnOCID := "ocid1.vcn.oc1.iad.amaaaaaa100"

	// Initial VCN State: Single Ingress Rule on 8443
	initialState := &oci.ResourceState{
		ResourceOCID:    vcnOCID,
		ResourceType:    oci.ResourceTypeVCN,
		CompartmentOCID: compOCID,
		DisplayName:     "aegis-vcn",
		LifecycleState:  "AVAILABLE",
		CIDRBlocks:      []string{"10.0.0.0/16"},
		SecurityRules: []oci.SecurityRule{
			{Direction: "INGRESS", Protocol: "6", PortRange: "8443", Source: "0.0.0.0/0", Description: "mTLS Gateway"},
		},
		CapturedAt: time.Now(),
	}
	ociClient.StoreResourceState(initialState)

	// Simulated Terraform Apply function: Administrator adds a new security rule for port 443
	terraformApply := func() error {
		updatedState := &oci.ResourceState{
			ResourceOCID:    vcnOCID,
			ResourceType:    oci.ResourceTypeVCN,
			CompartmentOCID: compOCID,
			DisplayName:     "aegis-vcn",
			LifecycleState:  "AVAILABLE",
			CIDRBlocks:      []string{"10.0.0.0/16"},
			SecurityRules: []oci.SecurityRule{
				{Direction: "INGRESS", Protocol: "6", PortRange: "8443", Source: "0.0.0.0/0", Description: "mTLS Gateway"},
				{Direction: "INGRESS", Protocol: "6", PortRange: "443", Source: "10.0.0.0/8", Description: "Internal HTTPS"},
			},
			CapturedAt: time.Now(),
		}
		ociClient.StoreResourceState(updatedState)
		return nil
	}

	// Run complete automated change workflow
	report, err := recorder.RecordTerraformChangeWorkflow(
		context.Background(),
		"tenant-alpha",
		compOCID,
		"tf-run-9876",
		terraformApply,
	)
	if err != nil {
		t.Fatalf("terraform change workflow failed: %v", err)
	}

	if report.ChangesCount != 1 {
		t.Fatalf("expected 1 changed resource, got %d", report.ChangesCount)
	}

	change := report.Changes[0]
	if change.ResourceOCID != vcnOCID || change.ChangeType != "MODIFIED" {
		t.Errorf("unexpected change record: %+v", change)
	}
	if len(change.Diffs) != 1 {
		t.Fatalf("expected 1 granular diff for security rule, got %d", len(change.Diffs))
	}
	if change.Diffs[0].DiffType != forensic.DiffAdded {
		t.Errorf("expected DiffAdded, got %s", change.Diffs[0].DiffType)
	}

	// Verify report stored in OCI Object Storage
	if report.StorageURI == "" {
		t.Errorf("expected report to be stored in Object Storage with valid storage URI")
	}
}

func TestForensic_ExternalAuditEvent(t *testing.T) {
	recorder, ociClient, _ := setupTestForensic(t)

	compOCID := "ocid1.compartment.oc1..demo"
	resOCID := "ocid1.securitylist.oc1.iad.sl123"

	// Live state in OCI after an admin changed it via OCI Console
	ociClient.StoreResourceState(&oci.ResourceState{
		ResourceOCID:    resOCID,
		ResourceType:    oci.ResourceTypeSecurityList,
		CompartmentOCID: compOCID,
		DisplayName:     "Default SL",
		LifecycleState:  "AVAILABLE",
		SecurityRules: []oci.SecurityRule{
			{Direction: "INGRESS", Protocol: "6", PortRange: "22", Source: "0.0.0.0/0", Description: "CRITICAL: Open SSH"},
		},
		CapturedAt: time.Now(),
	})

	// Case 1: Ingesting audit event with NO prior snapshot -> MUST mark as UNCERTAIN
	ev := &oci.AuditEvent{
		EventType: "com.oraclecloud.virtualnetwork.updatesecuritylist",
		EventID:   "evt-console-change-1",
		Data: oci.AuditEventData{
			CompartmentID: compOCID,
			ResourceID:    resOCID,
			Identity: oci.AuditIdentity{
				PrincipalName: "malicious-actor@outside.com",
			},
		},
	}

	changeRecord, err := recorder.HandleExternalAuditEvent(context.Background(), "tenant-beta", ev)
	if err != nil {
		t.Fatalf("handle external audit event failed: %v", err)
	}

	if changeRecord.PreviousStateCertainty != "UNCERTAIN" {
		t.Errorf("expected UNCERTAIN previous state when no prior snapshot existed, got: %s", changeRecord.PreviousStateCertainty)
	}
	if changeRecord.ActorIdentity != "malicious-actor@outside.com" {
		t.Errorf("expected actor to be captured, got %s", changeRecord.ActorIdentity)
	}
}

func TestForensic_API(t *testing.T) {
	recorder, _, store := setupTestForensic(t)
	api := forensic.NewAPI(recorder, store)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// Create two snapshots for history and compare
	s1, _ := recorder.CaptureSnapshot(context.Background(), "tenant-corp", &oci.ResourceState{
		ResourceOCID: "ocid1.vcn.oc1..test",
		DisplayName:  "VCN-v1",
	}, forensic.TriggerPeriodic)

	s2, _ := recorder.CaptureSnapshot(context.Background(), "tenant-corp", &oci.ResourceState{
		ResourceOCID: "ocid1.vcn.oc1..test",
		DisplayName:  "VCN-v2",
	}, forensic.TriggerAuditEvent)

	// Test 1: GET /v1/audit/resources/{resourceID}/history
	reqHistory := httptest.NewRequest("GET", "/v1/audit/resources/ocid1.vcn.oc1..test/history", nil)
	reqHistory.Header.Set("X-Aegis-Tenant-ID", "tenant-corp")
	w1 := httptest.NewRecorder()
	mux.ServeHTTP(w1, reqHistory)

	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for history, got %d: %s", w1.Code, w1.Body.String())
	}

	// Test 2: GET /v1/audit/resources/{resourceID}/compare?before={s1}&after={s2}
	reqCompare := httptest.NewRequest("GET", "/v1/audit/resources/ocid1.vcn.oc1..test/compare?before="+s1.ID+"&after="+s2.ID, nil)
	reqCompare.Header.Set("X-Aegis-Tenant-ID", "tenant-corp")
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, reqCompare)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for compare, got %d: %s", w2.Code, w2.Body.String())
	}

	// Test 3: Cross-tenant isolation on compare -> Tenant Evil trying to compare Tenant Corp's snapshots
	reqCross := httptest.NewRequest("GET", "/v1/audit/resources/ocid1.vcn.oc1..test/compare?before="+s1.ID+"&after="+s2.ID, nil)
	reqCross.Header.Set("X-Aegis-Tenant-ID", "tenant-evil")
	wCross := httptest.NewRecorder()
	mux.ServeHTTP(wCross, reqCross)

	if wCross.Code == http.StatusOK {
		t.Fatal("SECURITY VIOLATION: cross-tenant snapshot comparison was permitted!")
	}
}
