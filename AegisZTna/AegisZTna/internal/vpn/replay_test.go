package vpn

import (
	"crypto/rand"
	"testing"
)

func TestReplayWindow_InOrder(t *testing.T) {
	rw := NewReplayWindow()

	for i := uint64(1); i <= 100; i++ {
		if !rw.CheckAndUpdate(i) {
			t.Fatalf("expected seq %d to be accepted", i)
		}
	}
	if rw.MaxSeq() != 100 {
		t.Fatalf("expected maxSeq 100, got %d", rw.MaxSeq())
	}
}

func TestReplayWindow_DuplicatesDropped(t *testing.T) {
	rw := NewReplayWindow()

	if !rw.CheckAndUpdate(1) {
		t.Fatal("expected seq 1 accepted")
	}
	if !rw.CheckAndUpdate(2) {
		t.Fatal("expected seq 2 accepted")
	}
	// Duplicate 2
	if rw.CheckAndUpdate(2) {
		t.Fatal("SECURITY VIOLATION: duplicate seq 2 was accepted by replay window!")
	}
	// Duplicate 1
	if rw.CheckAndUpdate(1) {
		t.Fatal("SECURITY VIOLATION: duplicate seq 1 was accepted by replay window!")
	}
}

func TestReplayWindow_OutOfOrderWithinWindow(t *testing.T) {
	rw := NewReplayWindow()

	// Receive 1, 5, 2, 4, 3
	seqs := []uint64{1, 5, 2, 4, 3}
	for _, s := range seqs {
		if !rw.CheckAndUpdate(s) {
			t.Fatalf("expected out-of-order seq %d within window to be accepted", s)
		}
	}

	// Any repeat should be rejected
	for _, s := range seqs {
		if rw.CheckAndUpdate(s) {
			t.Fatalf("expected replay of seq %d to be rejected", s)
		}
	}
}

func TestReplayWindow_TooOldPacketsDropped(t *testing.T) {
	rw := NewReplayWindow()

	// Establish maxSeq = 100
	if !rw.CheckAndUpdate(100) {
		t.Fatal("expected seq 100 accepted")
	}

	// 100 - 64 = 36 (falls outside 64-packet window: 100 - 36 = 64)
	if rw.CheckAndUpdate(36) {
		t.Fatal("SECURITY VIOLATION: packet older than 64-packet window was accepted!")
	}
	if rw.CheckAndUpdate(20) {
		t.Fatal("SECURITY VIOLATION: stale packet seq 20 was accepted!")
	}

	// 100 - 63 = 37 (is inside window, distance 63)
	if !rw.CheckAndUpdate(37) {
		t.Fatal("expected packet at boundary 37 (distance 63) to be accepted")
	}
	// Repeating 37 should fail
	if rw.CheckAndUpdate(37) {
		t.Fatal("expected duplicate boundary packet 37 to be rejected")
	}
}

func TestCrypto_SequencedDatagram(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	sessionID := "test-session-001"
	packet := []byte("PACKET-DATA-PAYLOAD-FOR-TESTING")
	seq := uint64(42)

	datagram, err := PackDatagramSeq(key, sessionID, seq, packet)
	if err != nil {
		t.Fatalf("pack datagram seq: %v", err)
	}

	sessID, unpackedSeq, isSeq, payload, err := UnpackDatagram(datagram)
	if err != nil {
		t.Fatalf("unpack datagram: %v", err)
	}
	if !isSeq || unpackedSeq != seq || sessID != sessionID {
		t.Fatalf("unpacked header mismatch: isSeq=%v, seq=%d, sessID=%s", isSeq, unpackedSeq, sessID)
	}

	plaintext, err := DecryptPayloadSeq(key, sessID, unpackedSeq, payload)
	if err != nil {
		t.Fatalf("decrypt payload seq: %v", err)
	}

	if string(plaintext) != string(packet) {
		t.Fatalf("plaintext mismatch: %s vs %s", string(plaintext), string(packet))
	}
}

func TestCrypto_SequenceTamperingFailsAuth(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	sessionID := "test-session-002"
	packet := []byte("CONFIDENTIAL-IP-PACKET")
	seq := uint64(10)

	datagram, err := PackDatagramSeq(key, sessionID, seq, packet)
	if err != nil {
		t.Fatalf("pack datagram seq: %v", err)
	}

	sessID, unpackedSeq, _, payload, err := UnpackDatagram(datagram)
	if err != nil {
		t.Fatalf("unpack datagram: %v", err)
	}

	// Attacker tries to modify sequence number in flight (e.g. seq = 11)
	tamperedSeq := unpackedSeq + 1
	_, err = DecryptPayloadSeq(key, sessID, tamperedSeq, payload)
	if err != ErrDecryptionFailed {
		t.Fatalf("SECURITY VIOLATION: sequence number tampering was not rejected by AEAD! Got %v", err)
	}
}
