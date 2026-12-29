package p4

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"aegisztna/internal/identity"
	"aegisztna/internal/session"
)

func testIdentity(userID string) *identity.ClientIdentity {
	return &identity.ClientIdentity{
		TenantID: "tenant-corp",
		UserID:   userID,
		DeviceID: "dev-1",
	}
}

func TestMemoryController_DenyByDefaultAndMicrosegACL(t *testing.T) {
	ctx := context.Background()
	ctrl := NewMemoryController()

	vip := net.ParseIP("10.8.0.2")
	dst := net.ParseIP("10.20.0.10")

	// 1. Unregistered session must be dropped by session_anti_spoof.
	dec := ctrl.EvaluatePacket(PacketTuple{
		IngressPort: 1,
		SrcIP:       vip,
		DstIP:       dst,
		Protocol:    6,
		DstPort:     443,
	})
	if dec.Allowed {
		t.Fatalf("expected packet from unregistered session to be dropped, got %+v", dec)
	}

	// 2. Register session on ingress port 1.
	if err := ctrl.ProgramSession(ctx, SessionRule{
		SessionID:   "sess-1",
		VirtualIP:   vip,
		IngressPort: 1,
		MeterIndex:  MeterIndexForSession("sess-1"),
	}); err != nil {
		t.Fatalf("ProgramSession: %v", err)
	}

	// 3. Spoofed ingress port must be dropped.
	dec = ctrl.EvaluatePacket(PacketTuple{
		IngressPort: 2,
		SrcIP:       vip,
		DstIP:       dst,
		Protocol:    6,
		DstPort:     443,
	})
	if dec.Allowed {
		t.Fatalf("expected packet on wrong ingress port to be dropped, got %+v", dec)
	}

	// 4. Active session without matching microseg_acl must be denied by default.
	dec = ctrl.EvaluatePacket(PacketTuple{
		IngressPort: 1,
		SrcIP:       vip,
		DstIP:       dst,
		Protocol:    6,
		DstPort:     443,
	})
	if dec.Allowed {
		t.Fatalf("expected packet without ACL match to be denied by default, got %+v", dec)
	}

	// 5. Program ALLOW rule for subnet 10.20.0.0/24 TCP/443 -> egress port 3.
	if err := ctrl.ProgramMicrosegRule(ctx, MicrosegRule{
		RuleID:     "acl-allow-https",
		DstCIDR:    "10.20.0.0/24",
		Protocol:   6,
		DstPort:    443,
		EgressPort: 3,
		Allow:      true,
		Priority:   100,
	}); err != nil {
		t.Fatalf("ProgramMicrosegRule allow: %v", err)
	}

	dec = ctrl.EvaluatePacket(PacketTuple{
		IngressPort: 1,
		SrcIP:       vip,
		DstIP:       dst,
		Protocol:    6,
		DstPort:     443,
	})
	if !dec.Allowed || dec.EgressPort != 3 {
		t.Fatalf("expected packet to be allowed to port 3, got %+v", dec)
	}

	// 6. Program higher-priority explicit DENY for specific host 10.20.0.10/32.
	if err := ctrl.ProgramMicrosegRule(ctx, MicrosegRule{
		RuleID:   "acl-deny-sensitive-host",
		DstCIDR:  "10.20.0.10/32",
		Protocol: 6,
		DstPort:  443,
		Allow:    false,
		Priority: 10,
	}); err != nil {
		t.Fatalf("ProgramMicrosegRule deny: %v", err)
	}

	dec = ctrl.EvaluatePacket(PacketTuple{
		IngressPort: 1,
		SrcIP:       vip,
		DstIP:       dst,
		Protocol:    6,
		DstPort:     443,
	})
	if dec.Allowed || dec.MatchedID != "acl-deny-sensitive-host" {
		t.Fatalf("expected explicit deny to override allow, got %+v", dec)
	}
}

func TestPEPSync_SessionLifecycleKillSwitch(t *testing.T) {
	ipam, err := session.NewIPAllocator("10.8.0.0/24")
	if err != nil {
		t.Fatalf("NewIPAllocator: %v", err)
	}
	sm := session.NewSessionManager(ipam, time.Hour)
	ctrl := NewMemoryController()
	pepSync := NewPEPSync(ctrl, 1)
	sm.SetLifecycleHook(pepSync)

	_ = ctrl.ProgramMicrosegRule(context.Background(), MicrosegRule{
		RuleID:     "acl-corp-all",
		DstCIDR:    "10.20.0.0/16",
		EgressPort: 2,
		Allow:      true,
		Priority:   50,
	})

	sess, err := sm.CreateSession(testIdentity("alice"), time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if stats := ctrl.Stats(); stats.ActiveSessions != 1 {
		t.Fatalf("expected 1 active P4 session, got %d", stats.ActiveSessions)
	}

	pkt := PacketTuple{
		IngressPort: 1,
		SrcIP:       sess.VirtualIP,
		DstIP:       net.ParseIP("10.20.1.5"),
		Protocol:    6,
		DstPort:     8080,
	}
	if dec := ctrl.EvaluatePacket(pkt); !dec.Allowed {
		t.Fatalf("expected packet for active session to be allowed, got %+v", dec)
	}

	// Revoking identity immediately removes VirtualIP from session_anti_spoof.
	if n := sm.RevokeIdentitySessions(testIdentity("alice").CanonicalID()); n != 1 {
		t.Fatalf("expected 1 revoked session, got %d", n)
	}
	if stats := ctrl.Stats(); stats.ActiveSessions != 0 {
		t.Fatalf("expected 0 active P4 sessions after revocation, got %d", stats.ActiveSessions)
	}
	if dec := ctrl.EvaluatePacket(pkt); dec.Allowed {
		t.Fatalf("expected packet to be dropped immediately after revocation, got %+v", dec)
	}

	// Verify TerminateSession also triggers OnSessionEnded.
	sess2, err := sm.CreateSession(testIdentity("bob"), time.Hour)
	if err != nil {
		t.Fatalf("CreateSession bob: %v", err)
	}
	if err := sm.TerminateSession(sess2.ID); err != nil {
		t.Fatalf("TerminateSession: %v", err)
	}
	if stats := ctrl.Stats(); stats.ActiveSessions != 0 {
		t.Fatalf("expected 0 active P4 sessions after termination, got %d", stats.ActiveSessions)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHTTPBridgeController_EmitsP4RuntimeWriteRequests(t *testing.T) {
	var captured []WriteRequest
	ctrl, err := NewHTTPBridgeController("http://p4-bridge.local/v1/p4runtime/write", 7, time.Second)
	if err != nil {
		t.Fatalf("NewHTTPBridgeController: %v", err)
	}
	ctrl.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			var req WriteRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Fatalf("unmarshal WriteRequest: %v", err)
			}
			captured = append(captured, req)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	ctx := context.Background()
	vip := net.ParseIP("10.8.0.5")
	if err := ctrl.ProgramSession(ctx, SessionRule{
		SessionID:   "sess-http-1",
		VirtualIP:   vip,
		IngressPort: 1,
		MeterIndex:  42,
	}); err != nil {
		t.Fatalf("ProgramSession: %v", err)
	}
	if err := ctrl.RevokeSession(ctx, vip); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	if len(captured) != 2 {
		t.Fatalf("expected 2 bridge write requests, got %d", len(captured))
	}
	if captured[0].Table != TableSessionAntiSpoof || captured[0].Operation != OpInsert || captured[0].DeviceID != 7 {
		t.Fatalf("unexpected first write request: %+v", captured[0])
	}
	if captured[1].Table != TableSessionAntiSpoof || captured[1].Operation != OpDelete {
		t.Fatalf("unexpected second write request: %+v", captured[1])
	}
}
