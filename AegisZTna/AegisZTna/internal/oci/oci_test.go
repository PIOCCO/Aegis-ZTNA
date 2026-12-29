package oci_test

import (
	"context"
	"testing"
	"time"

	"aegisztna/internal/oci"
)

func TestOCIClient_InventoryAndSnapshot(t *testing.T) {
	auth := oci.NewInstancePrincipalProvider("us-ashburn-1", "ocid1.tenancy.oc1..aaaaaaaademo")
	client := oci.NewClient(auth)

	vcnOCID := "ocid1.vcn.oc1.iad.amaaaaaa12345"
	compOCID := "ocid1.compartment.oc1..aaaaaaaaztna"

	client.StoreResourceState(&oci.ResourceState{
		ResourceOCID:    vcnOCID,
		ResourceType:    oci.ResourceTypeVCN,
		CompartmentOCID: compOCID,
		DisplayName:     "aegis-ztna-prod-vcn",
		LifecycleState:  "AVAILABLE",
		CIDRBlocks:      []string{"10.0.0.0/16"},
		SecurityRules: []oci.SecurityRule{
			{Direction: "INGRESS", Protocol: "6", PortRange: "8443", Source: "0.0.0.0/0", Description: "mTLS Gateway"},
		},
		CapturedAt: time.Now(),
	})

	// GetResourceState
	res, err := client.GetResourceState(context.Background(), compOCID, vcnOCID, oci.ResourceTypeVCN)
	if err != nil {
		t.Fatalf("get resource state failed: %v", err)
	}
	if res.DisplayName != "aegis-ztna-prod-vcn" || len(res.SecurityRules) != 1 {
		t.Errorf("unexpected resource details: %+v", res)
	}

	// CaptureCompartmentInventory
	inv, err := client.CaptureCompartmentInventory(context.Background(), compOCID)
	if err != nil || len(inv) != 1 {
		t.Fatalf("expected 1 inventory item, got %d (err: %v)", len(inv), err)
	}

	// PutObjectSnapshot
	payload := []byte(`{"resource": "test"}`)
	hash, err := client.PutObjectSnapshot(context.Background(), "aegis-audit-bucket", "snapshot-01.json", payload, map[string]string{
		"tenant": "tenant-corp",
	})
	if err != nil || hash == "" {
		t.Fatalf("put object snapshot failed: %v", err)
	}

	// GetObjectSnapshot
	data, meta, err := client.GetObjectSnapshot(context.Background(), "aegis-audit-bucket", "snapshot-01.json")
	if err != nil {
		t.Fatalf("get object snapshot failed: %v", err)
	}
	if string(data) != string(payload) || meta["sha256"] != hash {
		t.Errorf("snapshot data or hash mismatch: got %s, meta: %+v", string(data), meta)
	}
}

func TestOCI_ParseAuditEvent(t *testing.T) {
	rawJSON := []byte(`{
		"eventType": "com.oraclecloud.virtualnetwork.updatesecuritylist",
		"cloudEventsVersion": "0.1",
		"eventID": "evt-12345",
		"source": "VirtualNetwork",
		"eventTime": "2026-11-02T12:00:00Z",
		"contentType": "application/json",
		"data": {
			"compartmentId": "ocid1.compartment.oc1..demo",
			"resourceId": "ocid1.securitylist.oc1.iad.demo123",
			"resourceName": "Default Security List",
			"identity": {
				"principalId": "ocid1.user.oc1..operator",
				"principalName": "operator@corp.com",
				"ipAddress": "198.51.100.12"
			}
		}
	}`)

	ev, err := oci.ParseAuditEvent(rawJSON)
	if err != nil {
		t.Fatalf("parse audit event failed: %v", err)
	}
	if ev.EventType != "com.oraclecloud.virtualnetwork.updatesecuritylist" {
		t.Errorf("unexpected eventType: %s", ev.EventType)
	}
	if ev.Data.Identity.PrincipalName != "operator@corp.com" {
		t.Errorf("unexpected principal: %s", ev.Data.Identity.PrincipalName)
	}
}
