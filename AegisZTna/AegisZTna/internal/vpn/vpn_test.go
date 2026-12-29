package vpn_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"aegisztna/internal/identity"
	"aegisztna/internal/session"
	"aegisztna/internal/vpn"
)

func TestIPv4Packet_ParsingAndValidation(t *testing.T) {
	src := net.ParseIP("10.8.0.2")
	dst := net.ParseIP("10.8.0.1")
	payload := []byte("hello-aegis-ztna")

	pkt := vpn.BuildTestIPv4Packet(src, dst, payload)
	if len(pkt) != 20+len(payload) {
		t.Fatalf("unexpected packet length: %d", len(pkt))
	}

	hdr, err := vpn.ParseIPv4Header(pkt)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}

	if hdr.Version != 4 {
		t.Errorf("expected IPv4, got %d", hdr.Version)
	}
	if !hdr.SourceIP.Equal(src.To4()) {
		t.Errorf("expected source %s, got %s", src, hdr.SourceIP)
	}
	if !hdr.DestinationIP.Equal(dst.To4()) {
		t.Errorf("expected destination %s, got %s", dst, hdr.DestinationIP)
	}

	// Validate with matching source IP
	_, err = vpn.ValidatePacket(pkt, src)
	if err != nil {
		t.Fatalf("expected valid packet, got %v", err)
	}

	// Validate with spoofed source IP -> MUST FAIL
	spoofedIP := net.ParseIP("10.8.0.99")
	_, err = vpn.ValidatePacket(pkt, spoofedIP)
	if !errors.Is(err, vpn.ErrSpoofedSourceIP) {
		t.Fatalf("expected ErrSpoofedSourceIP, got %v", err)
	}

	// Truncated packet
	_, err = vpn.ParseIPv4Header([]byte{0x45, 0x00})
	if err == nil {
		t.Fatal("expected error parsing truncated packet")
	}
}

func TestDatagram_AEAD_EncryptionAndTampering(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	sessionID := "sess-test-token-12345"
	packet := []byte("secret-internal-ip-payload")

	datagram, err := vpn.PackDatagram(key, sessionID, packet)
	if err != nil {
		t.Fatalf("pack failed: %v", err)
	}

	unpackedID, payload, err := vpn.UnpackSessionID(datagram)
	if err != nil {
		t.Fatalf("unpack failed: %v", err)
	}
	if unpackedID != sessionID {
		t.Fatalf("expected session ID %s, got %s", sessionID, unpackedID)
	}

	decrypted, err := vpn.DecryptPayload(key, sessionID, payload)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if !bytes.Equal(decrypted, packet) {
		t.Fatalf("decrypted %q != original %q", decrypted, packet)
	}

	// Tampering test: flip one byte in the ciphertext -> MUST FAIL AUTH
	tampered := make([]byte, len(payload))
	copy(tampered, payload)
	tampered[len(tampered)-1] ^= 0xFF

	_, err = vpn.DecryptPayload(key, sessionID, tampered)
	if !errors.Is(err, vpn.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on tampered ciphertext, got %v", err)
	}

	// Mismatched key -> MUST FAIL AUTH
	wrongKey := make([]byte, 32)
	copy(wrongKey, key)
	wrongKey[0] ^= 0x01
	_, err = vpn.DecryptPayload(wrongKey, sessionID, payload)
	if !errors.Is(err, vpn.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on wrong key, got %v", err)
	}
}

// TestVPN_EndToEnd_RealPacketTransmission drives the real data plane end to end:
// real UDP sockets, AEAD encryption, anti-replay, session lookup and anti-spoofing.
// Only the TUN devices are in-memory (vpn.MemoryDevice), because the assertions
// below observe what the tunnel delivered to the "OS stack" (ReadInbound) and
// emulate the OS emitting packets (InjectOutbound); a kernel TUN fd cannot do
// either. It therefore needs no privileges and runs on every platform. The kernel
// TUN path is covered separately by the privileged tests (see docs/TESTING.md).
func TestVPN_EndToEnd_RealPacketTransmission(t *testing.T) {
	// 1. Initialize IPAM and SessionManager
	ipam, err := session.NewIPAllocator("10.8.0.0/24")
	if err != nil {
		t.Fatalf("new IPAM failed: %v", err)
	}
	sm := session.NewSessionManager(ipam, time.Hour)

	// 2. Provision Gateway TUN Device and TunnelServer
	gwDev := vpn.NewMemoryDevice(vpn.DefaultConfig("aegis-gw", ipam.GatewayIP()))
	defer gwDev.Close()

	gwServer, err := vpn.NewTunnelServer(gwDev, sm, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("create tunnel server failed: %v", err)
	}
	defer gwServer.Close()
	gwServer.Start()

	// 3. Negotiate client session
	clientID := &identity.ClientIdentity{
		TenantID: "tenant-vpn-test",
		UserID:   "usr-dev-01",
	}
	clientSession, err := sm.CreateSession(clientID, time.Hour)
	if err != nil {
		t.Fatalf("create session failed: %v", err)
	}

	// 4. Provision Client TUN Device and TunnelClient
	clientDev := vpn.NewMemoryDevice(vpn.DefaultConfig("aegis-cli", clientSession.VirtualIP))
	defer clientDev.Close()

	clientTunnel, err := vpn.NewTunnelClient(
		clientDev,
		clientSession.ID,
		clientSession.TunnelKey,
		clientSession.VirtualIP,
		gwServer.LocalAddr().String(),
	)
	if err != nil {
		t.Fatalf("create tunnel client failed: %v", err)
	}
	defer clientTunnel.Close()
	clientTunnel.Start()

	var (
		gwInspector     vpn.InboundInspector = gwDev
		clientInspector vpn.InboundInspector = clientDev
	)

	// -----------------------------------------------------------------
	// TEST CASE A: Authorized Client packet -> Gateway TUN (Upstream)
	// -----------------------------------------------------------------
	payloadA := []byte("PING-GATEWAY-FROM-CLIENT")
	pktA := vpn.BuildTestIPv4Packet(clientSession.VirtualIP, ipam.GatewayIP(), payloadA)

	if err := clientTunnel.SendPacket(pktA); err != nil {
		t.Fatalf("client send failed: %v", err)
	}

	receivedAtGateway, err := gwInspector.ReadInbound(2 * time.Second)
	if err != nil {
		t.Fatalf("gateway did not receive packet: %v", err)
	}

	hdrA, err := vpn.ParseIPv4Header(receivedAtGateway)
	if err != nil {
		t.Fatalf("parse gateway received packet: %v", err)
	}
	if !hdrA.SourceIP.Equal(clientSession.VirtualIP.To4()) {
		t.Fatalf("expected packet source %s, got %s", clientSession.VirtualIP, hdrA.SourceIP)
	}
	if !bytes.Contains(receivedAtGateway, payloadA) {
		t.Fatal("received packet payload corrupted at gateway")
	}

	// -----------------------------------------------------------------
	// TEST CASE B: Anti-Spoofing Enforcement -> Gateway MUST DROP
	// -----------------------------------------------------------------
	spoofedSrc := net.ParseIP("10.8.0.222") // Not allocated to this session!
	spoofedPkt := vpn.BuildTestIPv4Packet(spoofedSrc, ipam.GatewayIP(), []byte("MALICIOUS-SPOOF"))

	_ = clientTunnel.SendPacket(spoofedPkt)

	// Gateway TUN should NOT receive this packet: expect a genuine timeout, not
	// some other failure (e.g. a closed device) that would also look like "no packet".
	_, err = gwInspector.ReadInbound(100 * time.Millisecond)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: Spoofed packet was accepted by gateway and injected into TUN interface!")
	}
	if !errors.Is(err, vpn.ErrReadTimeout) {
		t.Fatalf("expected ErrReadTimeout while verifying the spoofed packet was dropped, got %v", err)
	}

	// -----------------------------------------------------------------
	// TEST CASE C: Gateway Return Packet -> Client TUN (Downstream)
	// -----------------------------------------------------------------
	payloadC := []byte("PONG-FROM-GATEWAY-TO-CLIENT")
	pktC := vpn.BuildTestIPv4Packet(ipam.GatewayIP(), clientSession.VirtualIP, payloadC)

	// Simulate gateway OS injecting outbound packet into TUN interface
	if err := gwInspector.InjectOutbound(pktC); err != nil {
		t.Fatalf("inject outbound failed: %v", err)
	}

	// Client TUN should receive decrypted return packet
	receivedAtClient, err := clientInspector.ReadInbound(2 * time.Second)
	if err != nil {
		t.Fatalf("client did not receive return packet: %v", err)
	}

	hdrC, err := vpn.ParseIPv4Header(receivedAtClient)
	if err != nil {
		t.Fatalf("parse client received packet: %v", err)
	}
	if !hdrC.SourceIP.Equal(ipam.GatewayIP().To4()) {
		t.Fatalf("expected source %s, got %s", ipam.GatewayIP(), hdrC.SourceIP)
	}
	if !bytes.Contains(receivedAtClient, payloadC) {
		t.Fatal("received packet payload corrupted at client")
	}
}
