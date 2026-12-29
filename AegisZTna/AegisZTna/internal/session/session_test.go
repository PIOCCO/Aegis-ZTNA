package session_test

import (
	"sync"
	"testing"
	"time"

	"aegisztna/internal/identity"
	"aegisztna/internal/session"
)

func TestIPAllocator_Basic(t *testing.T) {
	// 10.8.0.0/29:
	// Network: 10.8.0.0
	// Gateway: 10.8.0.1
	// Usable clients: 10.8.0.2 to 10.8.0.6 (5 usable client addresses)
	// Broadcast: 10.8.0.7
	ipam, err := session.NewIPAllocator("10.8.0.0/29")
	if err != nil {
		t.Fatalf("failed to create IPAM: %v", err)
	}

	if ipam.GatewayIP().String() != "10.8.0.1" {
		t.Fatalf("expected gateway IP 10.8.0.1, got %s", ipam.GatewayIP().String())
	}
	if ipam.Capacity() != 5 {
		t.Fatalf("expected capacity 5, got %d", ipam.Capacity())
	}
	if ipam.Available() != 5 {
		t.Fatalf("expected available 5, got %d", ipam.Available())
	}

	// Allocate all 5
	ips := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		ip, err := ipam.Allocate()
		if err != nil {
			t.Fatalf("unexpected allocation error at index %d: %v", i, err)
		}
		ips = append(ips, ip.String())
	}

	if ipam.Available() != 0 {
		t.Fatalf("expected available 0, got %d", ipam.Available())
	}

	// 6th allocation must fail
	_, err = ipam.Allocate()
	if err != session.ErrPoolExhausted {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}

	// Release first IP
	firstIP := ipam.GatewayIP() // not allocated
	if err := ipam.Release(firstIP); err != session.ErrIPNotAssigned {
		t.Fatalf("expected ErrIPNotAssigned for gateway IP, got %v", err)
	}

	allocatedFirst := ips[0]
	ipObj := ipam.Subnet().IP
	copy(ipObj, ipam.GatewayIP())
	ipObj[3] = 2 // 10.8.0.2
	if err := ipam.Release(ipObj); err != nil {
		t.Fatalf("failed to release allocated IP: %v", err)
	}
	if ipam.Available() != 1 {
		t.Fatalf("expected available 1 after release, got %d", ipam.Available())
	}

	// Re-allocate should succeed
	realloc, err := ipam.Allocate()
	if err != nil {
		t.Fatalf("failed to re-allocate: %v", err)
	}
	if realloc.String() != allocatedFirst {
		t.Fatalf("expected re-allocated IP %s, got %s", allocatedFirst, realloc.String())
	}
}

func TestSessionManager_Lifecycle(t *testing.T) {
	ipam, err := session.NewIPAllocator("10.10.0.0/24")
	if err != nil {
		t.Fatalf("new IPAM failed: %v", err)
	}
	sm := session.NewSessionManager(ipam, time.Hour)

	id := &identity.ClientIdentity{
		TenantID:          "tenant-prod",
		UserID:            "user-100",
		CommonName:        "user-100@tenant-prod",
		SerialNumber:      "1234abcd",
		FingerprintSHA256: "abcd",
	}

	sess, err := sm.CreateSession(id, 2*time.Hour)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	if sess.ID == "" || len(sess.TunnelKey) != 32 {
		t.Fatalf("invalid session ID or tunnel key length: id=%s key_len=%d", sess.ID, len(sess.TunnelKey))
	}
	if !sess.IsActive() {
		t.Fatal("expected session to be active")
	}
	if sess.VirtualIP.String() != "10.10.0.2" {
		t.Fatalf("expected first client IP 10.10.0.2, got %s", sess.VirtualIP.String())
	}

	// Lookup by ID
	retrieved, err := sm.GetSession(sess.ID)
	if err != nil || retrieved.ID != sess.ID {
		t.Fatalf("failed to retrieve session by ID: %v", err)
	}

	// Lookup by Virtual IP
	byIP, err := sm.GetSessionByIP(sess.VirtualIP)
	if err != nil || byIP.ID != sess.ID {
		t.Fatalf("failed to retrieve session by IP: %v", err)
	}

	// Heartbeat
	if err := sm.Heartbeat(sess.ID); err != nil {
		t.Fatalf("heartbeat failed: %v", err)
	}

	// Terminate session
	if err := sm.TerminateSession(sess.ID); err != nil {
		t.Fatalf("terminate session failed: %v", err)
	}
	if sess.State != session.SessionTerminated {
		t.Fatalf("expected state TERMINATED, got %s", sess.State)
	}

	// IP should be reclaimed
	if ipam.IsAllocated(sess.VirtualIP) {
		t.Fatal("expected virtual IP to be released after session termination")
	}
}

func TestSessionManager_RevokeIdentitySessions(t *testing.T) {
	ipam, err := session.NewIPAllocator("10.20.0.0/24")
	if err != nil {
		t.Fatalf("new IPAM failed: %v", err)
	}
	sm := session.NewSessionManager(ipam, time.Hour)

	id1 := &identity.ClientIdentity{TenantID: "corp", UserID: "compromised-user"}
	id2 := &identity.ClientIdentity{TenantID: "corp", UserID: "innocent-user"}

	s1, _ := sm.CreateSession(id1, time.Hour)
	s2, _ := sm.CreateSession(id1, time.Hour)
	s3, _ := sm.CreateSession(id2, time.Hour)

	if sm.ActiveCount() != 3 {
		t.Fatalf("expected 3 active sessions, got %d", sm.ActiveCount())
	}

	// Revoke compromised user's identity
	revokedCount := sm.RevokeIdentitySessions("corp/compromised-user")
	if revokedCount != 2 {
		t.Fatalf("expected 2 revoked sessions, got %d", revokedCount)
	}

	if s1.State != session.SessionRevoked || s2.State != session.SessionRevoked {
		t.Errorf("expected sessions to be in REVOKED state")
	}
	if s3.State != session.SessionActive {
		t.Errorf("innocent session was unexpectedly affected")
	}
	if sm.ActiveCount() != 1 {
		t.Fatalf("expected 1 remaining session, got %d", sm.ActiveCount())
	}
}

func TestSessionManager_ReapExpired(t *testing.T) {
	ipam, _ := session.NewIPAllocator("10.30.0.0/24")
	sm := session.NewSessionManager(ipam, time.Millisecond*50)

	id := &identity.ClientIdentity{TenantID: "corp", UserID: "user-1"}
	s, err := sm.CreateSession(id, time.Millisecond*10)
	if err != nil {
		t.Fatalf("create session failed: %v", err)
	}

	time.Sleep(30 * time.Millisecond)

	reaped := sm.ReapExpired()
	if reaped != 1 {
		t.Fatalf("expected 1 session reaped, got %d", reaped)
	}
	if s.State != session.SessionExpired {
		t.Fatalf("expected state EXPIRED, got %s", s.State)
	}
	if ipam.IsAllocated(s.VirtualIP) {
		t.Fatal("expected virtual IP reclaimed after reap")
	}
}

func TestSessionManager_Concurrency(t *testing.T) {
	ipam, _ := session.NewIPAllocator("10.40.0.0/16")
	sm := session.NewSessionManager(ipam, time.Hour)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := &identity.ClientIdentity{
				TenantID: "corp",
				UserID:   "concurrent-user",
			}
			sess, err := sm.CreateSession(id, time.Hour)
			if err != nil {
				return
			}
			_ = sm.Heartbeat(sess.ID)
			_ = sm.TerminateSession(sess.ID)
		}(i)
	}
	wg.Wait()
}
