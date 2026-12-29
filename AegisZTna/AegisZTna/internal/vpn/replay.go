package vpn

import (
	"errors"
	"sync"
)

var (
	ErrReplayDetected = errors.New("anti-replay filter: duplicate or out-of-window packet detected")
	ErrZeroSequence   = errors.New("anti-replay filter: packet sequence number must be greater than zero")
)

// ReplayWindowSize defines the anti-replay sliding window size in packets (RFC 4303 standard).
const ReplayWindowSize uint64 = 64

// ReplayWindow implements an RFC 4303 / IPsec compliant 64-packet anti-replay sliding window.
// It tracks received sequence numbers to detect and drop duplicate or replayed packets.
type ReplayWindow struct {
	mu     sync.Mutex
	maxSeq uint64
	bitmap uint64 // Bit k represents whether packet (maxSeq - k) has been received
}

// NewReplayWindow creates an initialized ReplayWindow.
func NewReplayWindow() *ReplayWindow {
	return &ReplayWindow{}
}

// CheckAndUpdate atomically checks if a sequence number is acceptable, and if so,
// marks it as received in the window. Returns true if accepted, false if replayed or too old.
func (rw *ReplayWindow) CheckAndUpdate(seq uint64) bool {
	if seq == 0 {
		return false
	}

	rw.mu.Lock()
	defer rw.mu.Unlock()

	// First packet received
	if rw.maxSeq == 0 {
		rw.maxSeq = seq
		rw.bitmap = 1
		return true
	}

	// Case 1: Packet sequence is greater than maxSeq (new highest packet)
	if seq > rw.maxSeq {
		diff := seq - rw.maxSeq
		if diff < ReplayWindowSize {
			rw.bitmap = (rw.bitmap << diff) | 1
		} else {
			rw.bitmap = 1
		}
		rw.maxSeq = seq
		return true
	}

	// Case 2: Packet sequence is older than window allows (fell off the left edge)
	diff := rw.maxSeq - seq
	if diff >= ReplayWindowSize {
		return false // Too old, dropped to prevent replay
	}

	// Case 3: Packet sequence is within window
	mask := uint64(1) << diff
	if (rw.bitmap & mask) != 0 {
		return false // Duplicate packet, drop
	}

	// Mark packet received
	rw.bitmap |= mask
	return true
}

// MaxSeq returns the highest sequence number observed so far.
func (rw *ReplayWindow) MaxSeq() uint64 {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	return rw.maxSeq
}

// Reset clears the sliding window state.
func (rw *ReplayWindow) Reset() {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	rw.maxSeq = 0
	rw.bitmap = 0
}
