package vpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// TunnelMagicHeader is the 1-byte magic identifier for legacy AegisZTNA VPN datagrams.
	TunnelMagicHeader byte = 0xA1

	// TunnelMagicSeqHeader is the 1-byte magic identifier for sequenced datagrams with anti-replay protection.
	TunnelMagicSeqHeader byte = 0xA2

	// GCMNonceSize is the standard 12-byte nonce required for AES-GCM.
	GCMNonceSize = 12

	// SequenceSize is the 8-byte big-endian sequence number size.
	SequenceSize = 8
)

var (
	ErrDatagramTooShort = errors.New("datagram shorter than header minimum")
	ErrInvalidMagic     = errors.New("invalid vpn datagram magic byte")
	ErrInvalidKeySize   = errors.New("aead key must be 32 bytes for AES-256-GCM")
	ErrDecryptionFailed = errors.New("aead authentication failed or payload corrupted")
)

// PackDatagramSeq encrypts an IP packet using AES-256-GCM with a 64-bit sequence number
// and prepends session header metadata.
// Wire format:
// [1B Magic (0xA2)] + [1B SessionIDLen] + [NB SessionID] + [8B SeqNum] + [12B Nonce] + [Ciphertext + Tag]
// AAD: SessionID + 8-byte SeqNum
func PackDatagramSeq(key []byte, sessionID string, seq uint64, packet []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeySize
	}
	if len(sessionID) == 0 || len(sessionID) > 255 {
		return nil, errors.New("sessionID must be between 1 and 255 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, GCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	sessBytes := []byte(sessionID)
	seqBytes := make([]byte, SequenceSize)
	binary.BigEndian.PutUint64(seqBytes, seq)

	// Additional Authenticated Data: SessionID + SequenceNumber
	aad := append(sessBytes, seqBytes...)
	ciphertext := aead.Seal(nil, nonce, packet, aad)

	headerLen := 2 + len(sessBytes) + SequenceSize + GCMNonceSize
	out := make([]byte, headerLen+len(ciphertext))
	out[0] = TunnelMagicSeqHeader
	out[1] = byte(len(sessBytes))
	copy(out[2:2+len(sessBytes)], sessBytes)
	copy(out[2+len(sessBytes):2+len(sessBytes)+SequenceSize], seqBytes)
	copy(out[2+len(sessBytes)+SequenceSize:headerLen], nonce)
	copy(out[headerLen:], ciphertext)

	return out, nil
}

// PackDatagram encrypts an IP packet (legacy compatible). If seq is 0, uses standard format.
func PackDatagram(key []byte, sessionID string, packet []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeySize
	}
	if len(sessionID) == 0 || len(sessionID) > 255 {
		return nil, errors.New("sessionID must be between 1 and 255 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, GCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	sessBytes := []byte(sessionID)
	headerLen := 2 + len(sessBytes) + GCMNonceSize
	ciphertext := aead.Seal(nil, nonce, packet, sessBytes)

	out := make([]byte, headerLen+len(ciphertext))
	out[0] = TunnelMagicHeader
	out[1] = byte(len(sessBytes))
	copy(out[2:2+len(sessBytes)], sessBytes)
	copy(out[2+len(sessBytes):headerLen], nonce)
	copy(out[headerLen:], ciphertext)

	return out, nil
}

// UnpackDatagram extracts session identifier, sequence number (if present), and payload from a raw datagram.
func UnpackDatagram(datagram []byte) (sessionID string, seq uint64, isSequenced bool, payload []byte, err error) {
	if len(datagram) < 2+GCMNonceSize {
		return "", 0, false, nil, ErrDatagramTooShort
	}

	magic := datagram[0]
	sessLen := int(datagram[1])

	switch magic {
	case TunnelMagicSeqHeader:
		headerLen := 2 + sessLen + SequenceSize + GCMNonceSize
		if len(datagram) < headerLen {
			return "", 0, false, nil, ErrDatagramTooShort
		}
		sessID := string(datagram[2 : 2+sessLen])
		sequence := binary.BigEndian.Uint64(datagram[2+sessLen : 2+sessLen+SequenceSize])
		payload := datagram[2+sessLen+SequenceSize:] // contains nonce + ciphertext
		return sessID, sequence, true, payload, nil

	case TunnelMagicHeader:
		headerLen := 2 + sessLen + GCMNonceSize
		if len(datagram) < headerLen {
			return "", 0, false, nil, ErrDatagramTooShort
		}
		sessID := string(datagram[2 : 2+sessLen])
		payload := datagram[2+sessLen:] // contains nonce + ciphertext
		return sessID, 0, false, payload, nil

	default:
		return "", 0, false, nil, ErrInvalidMagic
	}
}

// UnpackSessionID extracts session ID and payload (backward compatibility helper).
func UnpackSessionID(datagram []byte) (sessionID string, encryptedPayload []byte, err error) {
	sessID, _, _, payload, err := UnpackDatagram(datagram)
	return sessID, payload, err
}

// DecryptPayloadSeq decrypts and authenticates a sequenced payload using AES-256-GCM.
func DecryptPayloadSeq(key []byte, sessionID string, seq uint64, encryptedPayload []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeySize
	}
	if len(encryptedPayload) < GCMNonceSize {
		return nil, ErrDatagramTooShort
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := encryptedPayload[:GCMNonceSize]
	ciphertext := encryptedPayload[GCMNonceSize:]

	sessBytes := []byte(sessionID)
	seqBytes := make([]byte, SequenceSize)
	binary.BigEndian.PutUint64(seqBytes, seq)
	aad := append(sessBytes, seqBytes...)

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plaintext, nil
}

// DecryptPayload decrypts unsequenced or legacy payloads.
func DecryptPayload(key []byte, sessionID string, encryptedPayload []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeySize
	}
	if len(encryptedPayload) < GCMNonceSize {
		return nil, ErrDatagramTooShort
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := encryptedPayload[:GCMNonceSize]
	ciphertext := encryptedPayload[GCMNonceSize:]

	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(sessionID))
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plaintext, nil
}
