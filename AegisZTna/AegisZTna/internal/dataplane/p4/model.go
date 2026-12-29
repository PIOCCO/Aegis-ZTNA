// Package p4 provides the Go control-plane bridge and in-memory simulator for
// AegisZTNA's P4_16 post-decryption micro-segmentation and anti-spoofing PEP
// (dataplane/p4/aegis_pep.p4).
package p4

import (
	"context"
	"net"
	"time"
)

// Table names matching dataplane/p4/aegis_pep.p4.
const (
	TableSessionAntiSpoof = "AegisIngress.session_anti_spoof"
	TableMicrosegACL      = "AegisIngress.microseg_acl"
)

// WriteOp mirrors P4Runtime Update_Type operations.
type WriteOp string

const (
	OpInsert WriteOp = "INSERT"
	OpModify WriteOp = "MODIFY"
	OpDelete WriteOp = "DELETE"
)

// SessionRule represents an entry in AegisIngress.session_anti_spoof.
type SessionRule struct {
	SessionID   string    `json:"session_id"`
	VirtualIP   net.IP    `json:"virtual_ip"`
	IngressPort uint16    `json:"ingress_port"`
	MeterIndex  uint32    `json:"meter_index"`
	CreatedAt   time.Time `json:"created_at"`
}

// MicrosegRule represents an entry in AegisIngress.microseg_acl.
// Zero/empty fields act as wildcards (ternary mask = 0) in the P4 table.
type MicrosegRule struct {
	RuleID     string `json:"rule_id"`
	TenantID   string `json:"tenant_id,omitempty"`
	SrcIP      net.IP `json:"src_ip,omitempty"`      // nil = wildcard
	DstCIDR    string `json:"dst_cidr,omitempty"`    // "" or "0.0.0.0/0" = wildcard
	Protocol   uint8  `json:"protocol,omitempty"`    // 0 = wildcard (TCP=6, UDP=17, ICMP=1)
	DstPort    uint16 `json:"dst_port,omitempty"`    // 0 = wildcard
	EgressPort uint16 `json:"egress_port,omitempty"` // target port when Allow=true
	Allow      bool   `json:"allow"`                 // true=allow_forward, false=deny_forward
	Priority   int    `json:"priority"`              // lower number = higher priority
}

// WriteRequest represents a P4Runtime-style table update payload sent to a bridge.
type WriteRequest struct {
	DeviceID  uint64        `json:"device_id"`
	Table     string        `json:"table"`
	Operation WriteOp       `json:"operation"`
	Session   *SessionRule  `json:"session,omitempty"`
	ACL       *MicrosegRule `json:"acl,omitempty"`
	Timestamp time.Time     `json:"timestamp"`
}

// PacketTuple represents an IPv4/L4 packet entering the P4 ingress pipeline.
type PacketTuple struct {
	IngressPort uint16
	SrcIP       net.IP
	DstIP       net.IP
	Protocol    uint8
	DstPort     uint16
}

// Decision captures the simulated P4 pipeline verdict for a packet.
type Decision struct {
	Allowed    bool
	EgressPort uint16
	Reason     string
	MatchedID  string
}

// Stats reports current programmed table sizes and packet counters.
type Stats struct {
	ActiveSessions int    `json:"active_sessions"`
	ACLRules       int    `json:"acl_rules"`
	AllowedPackets uint64 `json:"allowed_packets"`
	DroppedPackets uint64 `json:"dropped_packets"`
}

// Controller programs P4 data-plane tables for anti-spoofing and micro-segmentation.
type Controller interface {
	ProgramSession(ctx context.Context, rule SessionRule) error
	RevokeSession(ctx context.Context, virtualIP net.IP) error
	ProgramMicrosegRule(ctx context.Context, rule MicrosegRule) error
	RemoveMicrosegRule(ctx context.Context, ruleID string) error
	Stats() Stats
}
