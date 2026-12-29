package device_test

import (
	"testing"
	"time"

	"aegisztna/internal/database"
	"aegisztna/internal/device"
)

func TestDeviceService_PostureAssessment(t *testing.T) {
	store := database.NewMemoryStore()
	_ = store.CreateTenant(&database.Tenant{ID: "tenant-dev", Status: "ACTIVE"})

	svc := device.NewService(store, device.DefaultThresholds())

	// Register device
	dev := &database.Device{
		ID:           "dev-ws-1",
		SerialNumber: "SN-MAC-101",
		DeviceName:   "Alice Mac",
		OSType:       "macOS",
		OSVersion:    "14.4",
	}
	if err := svc.RegisterDevice("tenant-dev", dev); err != nil {
		t.Fatalf("register device failed: %v", err)
	}

	// 1. Compliant Telemetry
	compliantReport, err := svc.AssessPosture("tenant-dev", "dev-ws-1", device.PostureTelemetry{
		DiskEncrypted:   true,
		FirewallEnabled: true,
		EDRActive:       true,
		CapturedAt:      time.Now(),
	})
	if err != nil {
		t.Fatalf("assess posture failed: %v", err)
	}
	if compliantReport.TrustStatus != "TRUSTED" || compliantReport.TrustScore != 100 {
		t.Errorf("expected TRUSTED with score 100, got %s with score %d", compliantReport.TrustStatus, compliantReport.TrustScore)
	}

	// 2. Telemetry with disabled disk encryption and firewall
	nonCompliantReport, err := svc.AssessPosture("tenant-dev", "dev-ws-1", device.PostureTelemetry{
		DiskEncrypted:   false, // -30
		FirewallEnabled: false, // -20
		EDRActive:       true,
		CapturedAt:      time.Now(),
	})
	if err != nil {
		t.Fatalf("assess posture failed: %v", err)
	}
	if nonCompliantReport.TrustStatus != "UNTRUSTED" || nonCompliantReport.TrustScore != 50 {
		t.Errorf("expected UNTRUSTED with score 50, got %s with score %d", nonCompliantReport.TrustStatus, nonCompliantReport.TrustScore)
	}
	if len(nonCompliantReport.ComplianceIssues) != 2 {
		t.Errorf("expected 2 issues, got %d", len(nonCompliantReport.ComplianceIssues))
	}

	// 3. Jailbroken Telemetry -> COMPROMISED
	compromisedReport, err := svc.AssessPosture("tenant-dev", "dev-ws-1", device.PostureTelemetry{
		Jailbroken: true,
		CapturedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("assess posture failed: %v", err)
	}
	if compromisedReport.TrustStatus != "COMPROMISED" || compromisedReport.TrustScore != 0 {
		t.Errorf("expected COMPROMISED with score 0, got %s with score %d", compromisedReport.TrustStatus, compromisedReport.TrustScore)
	}
}
