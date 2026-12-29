package forensic

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// GenesisHash is the standard 64-character hex zero hash for sequence 1.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Standard forensic event types.
const (
	EventTypeAuth          = "AUTH_SESSION"
	EventTypePEPEnforce    = "PEP_ENFORCEMENT"
	EventTypeTunnel        = "TUNNEL_LIFECYCLE"
	EventTypePolicyUpdate  = "POLICY_UPDATE"
	EventTypeHostTelemetry = "HOST_TELEMETRY"
)

// AuthEventPayload captures authentication, mTLS handshake, and lease issuance details.
type AuthEventPayload struct {
	SessionID         string    `json:"session_id"`
	UserID            string    `json:"user_id"`
	ClientIP          string    `json:"client_ip"`
	CertificateSerial string    `json:"certificate_serial,omitempty"`
	CertFingerprint   string    `json:"cert_fingerprint,omitempty"`
	DeviceID          string    `json:"device_id,omitempty"`
	LeaseID           string    `json:"lease_id,omitempty"`
	Action            string    `json:"action"` // LOGIN, LOGOUT, LEASE_ISSUED, LEASE_REVOKED
	Status            string    `json:"status"` // SUCCESS, FAILURE
	FailureReason     string    `json:"failure_reason,omitempty"`
	Timestamp         time.Time `json:"timestamp"`
}

// PEPEnforcementPayload records local data-plane policy enforcement decisions.
type PEPEnforcementPayload struct {
	GatewayID       string    `json:"gateway_id"`
	SessionID       string    `json:"session_id"`
	UserID          string    `json:"user_id"`
	DeviceID        string    `json:"device_id,omitempty"`
	LeaseID         string    `json:"lease_id,omitempty"`
	Resource        string    `json:"resource"`
	Action          string    `json:"action"`   // CONNECT, TCP_SYN, UDP_PACKET, HTTP_REQUEST
	Decision        string    `json:"decision"` // PERMIT, DENY
	PolicyID        string    `json:"policy_id,omitempty"`
	PolicyVersion   uint64    `json:"policy_version,omitempty"`
	RuleMatched     string    `json:"rule_matched,omitempty"`
	DestinationIP   string    `json:"destination_ip,omitempty"`
	DestinationPort int       `json:"destination_port,omitempty"`
	SourceVirtualIP string    `json:"source_virtual_ip,omitempty"`
	DenialReason    string    `json:"denial_reason,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
}

// TunnelEventPayload records VPN data-plane lifecycle and security events.
type TunnelEventPayload struct {
	GatewayID       string    `json:"gateway_id"`
	SessionID       string    `json:"session_id"`
	VirtualIP       string    `json:"virtual_ip"`
	RemoteAddr      string    `json:"remote_addr"`
	EventType       string    `json:"event_type"` // CONNECTED, DISCONNECTED, REPLAY_ATTACK_DETECTED, PACKET_DROPPED
	PacketsSent     uint64    `json:"packets_sent,omitempty"`
	PacketsReceived uint64    `json:"packets_received,omitempty"`
	BytesSent       uint64    `json:"bytes_sent,omitempty"`
	BytesReceived   uint64    `json:"bytes_received,omitempty"`
	ReplaySequence  uint64    `json:"replay_sequence,omitempty"`
	Details         string    `json:"details,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
}

// PolicyUpdatePayload records control-plane policy bundle updates distributed to gateways.
type PolicyUpdatePayload struct {
	BundleVersion uint64    `json:"bundle_version"`
	BundleDigest  string    `json:"bundle_digest"`
	DistributorID string    `json:"distributor_id"`
	RuleCount     int       `json:"rule_count"`
	TargetTenant  string    `json:"target_tenant"`
	Timestamp     time.Time `json:"timestamp"`
}

// HostTelemetryPayload records protected-host agent telemetry (process, socket, integrity).
type HostTelemetryPayload struct {
	HostID         string    `json:"host_id"`
	ProcessName    string    `json:"process_name,omitempty"`
	ProcessPID     int       `json:"process_pid,omitempty"`
	ProcessSHA256  string    `json:"process_sha256,omitempty"`
	ParentPID      int       `json:"parent_pid,omitempty"`
	CommandLine    string    `json:"command_line,omitempty"`
	SocketRemoteIP string    `json:"socket_remote_ip,omitempty"`
	SocketPort     int       `json:"socket_port,omitempty"`
	EventType      string    `json:"event_type"` // PROCESS_EXEC, SOCKET_OPEN, CONFIG_CHANGE
	Timestamp      time.Time `json:"timestamp"`
}

// ForensicRecord represents a single tamper-evident, cryptographically chained event record.
type ForensicRecord struct {
	Sequence    uint64    `json:"sequence"`
	Timestamp   time.Time `json:"timestamp"`
	TenantID    string    `json:"tenant_id"`
	SourceID    string    `json:"source_id"` // Gateway ID, Host ID, or Control-Plane ID
	EventType   string    `json:"event_type"`
	PayloadJSON string    `json:"payload_json"`
	PrevHash    string    `json:"prev_hash"`
	RecordHash  string    `json:"record_hash"`
	Signature   string    `json:"signature,omitempty"` // Hex Ed25519 signature
}

// CanonicalBytes returns the deterministic byte sequence used for SHA-256 hash chaining.
// Formula: Sequence:TimestampRFC3339Nano:TenantID:SourceID:EventType:PrevHash:SHA256(PayloadJSON)
func (r *ForensicRecord) CanonicalBytes() []byte {
	payloadHash := sha256.Sum256([]byte(r.PayloadJSON))
	payloadHex := hex.EncodeToString(payloadHash[:])

	formatted := fmt.Sprintf("%d:%s:%s:%s:%s:%s:%s",
		r.Sequence,
		r.Timestamp.UTC().Format(time.RFC3339Nano),
		r.TenantID,
		r.SourceID,
		r.EventType,
		r.PrevHash,
		payloadHex,
	)
	return []byte(formatted)
}

// ComputeRecordHash calculates the SHA-256 hash over the canonical record representation.
func (r *ForensicRecord) ComputeRecordHash() string {
	sum := sha256.Sum256(r.CanonicalBytes())
	return hex.EncodeToString(sum[:])
}

// EvidenceCheckpoint represents a signed checkpoint/anchor over an interval of forensic records.
// This enables periodic external anchoring and batch cryptographic non-repudiation.
type EvidenceCheckpoint struct {
	CheckpointID  string    `json:"checkpoint_id"`
	TenantID      string    `json:"tenant_id"`
	StartSequence uint64    `json:"start_sequence"`
	EndSequence   uint64    `json:"end_sequence"`
	StartHash     string    `json:"start_hash"`
	EndHash       string    `json:"end_hash"`
	RecordCount   uint64    `json:"record_count"`
	Timestamp     time.Time `json:"timestamp"`
	SignerKeyID   string    `json:"signer_key_id"`
	Signature     string    `json:"signature"` // Ed25519 signature of checkpoint digest
}

// Digest computes the SHA-256 digest of the checkpoint fields.
func (c *EvidenceCheckpoint) Digest() []byte {
	raw := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%d:%s",
		c.CheckpointID,
		c.TenantID,
		c.StartSequence,
		c.EndSequence,
		c.StartHash,
		c.EndHash,
		c.RecordCount,
		c.Timestamp.UTC().Format(time.RFC3339Nano),
	)
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// Sign signs the checkpoint with an Ed25519 private key.
func (c *EvidenceCheckpoint) Sign(privKey ed25519.PrivateKey, keyID string) error {
	if len(privKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid private key size: %d", len(privKey))
	}
	digest := c.Digest()
	sig := ed25519.Sign(privKey, digest)
	c.SignerKeyID = keyID
	c.Signature = hex.EncodeToString(sig)
	return nil
}

// Verify verifies the checkpoint signature against an Ed25519 public key.
func (c *EvidenceCheckpoint) Verify(pubKey ed25519.PublicKey) bool {
	sigBytes, err := hex.DecodeString(c.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pubKey, c.Digest(), sigBytes)
}
