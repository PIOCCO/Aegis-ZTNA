package p4

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// MemoryController is a thread-safe in-memory simulation of the aegis_pep.p4
// ingress pipeline. It enforces the exact same deny-by-default, anti-spoofing,
// and priority-ordered ternary ACL semantics for testing and dry-run mode.
type MemoryController struct {
	mu       sync.RWMutex
	sessions map[string]SessionRule // key: ipv4 string
	acls     map[string]MicrosegRule

	allowedPackets atomic.Uint64
	droppedPackets atomic.Uint64
}

// NewMemoryController initializes an empty in-memory P4 data-plane controller.
func NewMemoryController() *MemoryController {
	return &MemoryController{
		sessions: make(map[string]SessionRule),
		acls:     make(map[string]MicrosegRule),
	}
}

// ProgramSession inserts or updates a session entry in session_anti_spoof.
func (c *MemoryController) ProgramSession(_ context.Context, rule SessionRule) error {
	ip4 := rule.VirtualIP.To4()
	if ip4 == nil {
		return errors.New("p4: valid IPv4 virtual IP required")
	}
	rule.VirtualIP = ip4
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}

	c.mu.Lock()
	c.sessions[ip4.String()] = rule
	c.mu.Unlock()
	return nil
}

// RevokeSession deletes a session entry from session_anti_spoof (instant kill-switch).
func (c *MemoryController) RevokeSession(_ context.Context, virtualIP net.IP) error {
	ip4 := virtualIP.To4()
	if ip4 == nil {
		return errors.New("p4: valid IPv4 virtual IP required")
	}

	c.mu.Lock()
	delete(c.sessions, ip4.String())
	c.mu.Unlock()
	return nil
}

// ProgramMicrosegRule inserts or updates a rule in microseg_acl.
func (c *MemoryController) ProgramMicrosegRule(_ context.Context, rule MicrosegRule) error {
	if rule.RuleID == "" {
		return errors.New("p4: rule_id required")
	}
	if rule.DstCIDR != "" {
		if _, _, err := net.ParseCIDR(rule.DstCIDR); err != nil {
			return fmt.Errorf("p4: invalid dst_cidr %q: %w", rule.DstCIDR, err)
		}
	}
	if rule.SrcIP != nil {
		ip4 := rule.SrcIP.To4()
		if ip4 == nil {
			return errors.New("p4: src_ip must be IPv4")
		}
		rule.SrcIP = ip4
	}

	c.mu.Lock()
	c.acls[rule.RuleID] = rule
	c.mu.Unlock()
	return nil
}

// RemoveMicrosegRule deletes a rule from microseg_acl.
func (c *MemoryController) RemoveMicrosegRule(_ context.Context, ruleID string) error {
	if ruleID == "" {
		return errors.New("p4: rule_id required")
	}
	c.mu.Lock()
	delete(c.acls, ruleID)
	c.mu.Unlock()
	return nil
}

// EvaluatePacket simulates AegisIngress.apply for a packet tuple.
func (c *MemoryController) EvaluatePacket(pkt PacketTuple) Decision {
	src4 := pkt.SrcIP.To4()
	dst4 := pkt.DstIP.To4()
	if src4 == nil || dst4 == nil {
		c.droppedPackets.Add(1)
		return Decision{Allowed: false, Reason: "invalid IPv4 header"}
	}

	c.mu.RLock()
	sess, ok := c.sessions[src4.String()]
	if !ok {
		c.mu.RUnlock()
		c.droppedPackets.Add(1)
		return Decision{Allowed: false, Reason: "session_anti_spoof miss (no active session)"}
	}
	if sess.IngressPort != 0 && sess.IngressPort != pkt.IngressPort {
		c.mu.RUnlock()
		c.droppedPackets.Add(1)
		return Decision{Allowed: false, Reason: "session_anti_spoof ingress port mismatch"}
	}

	rules := make([]MicrosegRule, 0, len(c.acls))
	for _, r := range c.acls {
		rules = append(rules, r)
	}
	c.mu.RUnlock()

	// Sort by ascending priority; on tie, DENY precedes ALLOW.
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		if rules[i].Allow != rules[j].Allow {
			return !rules[i].Allow
		}
		return rules[i].RuleID < rules[j].RuleID
	})

	for _, r := range rules {
		if !matchMicrosegRule(r, src4, dst4, pkt.Protocol, pkt.DstPort) {
			continue
		}
		if !r.Allow {
			c.droppedPackets.Add(1)
			return Decision{
				Allowed:   false,
				Reason:    "microseg_acl explicit deny",
				MatchedID: r.RuleID,
			}
		}
		c.allowedPackets.Add(1)
		return Decision{
			Allowed:    true,
			EgressPort: r.EgressPort,
			Reason:     "microseg_acl allow_forward",
			MatchedID:  r.RuleID,
		}
	}

	c.droppedPackets.Add(1)
	return Decision{Allowed: false, Reason: "microseg_acl default_action deny_forward"}
}

func matchMicrosegRule(r MicrosegRule, src4, dst4 net.IP, proto uint8, dstPort uint16) bool {
	if r.SrcIP != nil && !r.SrcIP.Equal(src4) {
		return false
	}
	if r.DstCIDR != "" {
		_, ipNet, err := net.ParseCIDR(r.DstCIDR)
		if err != nil || !ipNet.Contains(dst4) {
			return false
		}
	}
	if r.Protocol != 0 && r.Protocol != proto {
		return false
	}
	if r.DstPort != 0 && r.DstPort != dstPort {
		return false
	}
	return true
}

// Stats returns current table sizes and packet counters.
func (c *MemoryController) Stats() Stats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Stats{
		ActiveSessions: len(c.sessions),
		ACLRules:       len(c.acls),
		AllowedPackets: c.allowedPackets.Load(),
		DroppedPackets: c.droppedPackets.Load(),
	}
}

// HTTPBridgeController pushes P4Runtime WriteRequests over HTTP/JSON to a
// P4Runtime bridge/sidecar (e.g., translating to BMv2 simple_switch_grpc)
// while maintaining a local mirror for Stats().
type HTTPBridgeController struct {
	bridgeURL  string
	deviceID   uint64
	httpClient *http.Client
	mirror     *MemoryController
}

// NewHTTPBridgeController creates a controller targeting an HTTP P4Runtime bridge.
func NewHTTPBridgeController(bridgeURL string, deviceID uint64, timeout time.Duration) (*HTTPBridgeController, error) {
	if bridgeURL == "" {
		return nil, errors.New("p4: bridge URL required")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &HTTPBridgeController{
		bridgeURL:  bridgeURL,
		deviceID:   deviceID,
		httpClient: &http.Client{Timeout: timeout},
		mirror:     NewMemoryController(),
	}, nil
}

func (h *HTTPBridgeController) ProgramSession(ctx context.Context, rule SessionRule) error {
	if err := h.mirror.ProgramSession(ctx, rule); err != nil {
		return err
	}
	return h.sendWrite(ctx, WriteRequest{
		DeviceID:  h.deviceID,
		Table:     TableSessionAntiSpoof,
		Operation: OpInsert,
		Session:   &rule,
		Timestamp: time.Now().UTC(),
	})
}

func (h *HTTPBridgeController) RevokeSession(ctx context.Context, virtualIP net.IP) error {
	if err := h.mirror.RevokeSession(ctx, virtualIP); err != nil {
		return err
	}
	return h.sendWrite(ctx, WriteRequest{
		DeviceID:  h.deviceID,
		Table:     TableSessionAntiSpoof,
		Operation: OpDelete,
		Session:   &SessionRule{VirtualIP: virtualIP.To4()},
		Timestamp: time.Now().UTC(),
	})
}

func (h *HTTPBridgeController) ProgramMicrosegRule(ctx context.Context, rule MicrosegRule) error {
	if err := h.mirror.ProgramMicrosegRule(ctx, rule); err != nil {
		return err
	}
	return h.sendWrite(ctx, WriteRequest{
		DeviceID:  h.deviceID,
		Table:     TableMicrosegACL,
		Operation: OpInsert,
		ACL:       &rule,
		Timestamp: time.Now().UTC(),
	})
}

func (h *HTTPBridgeController) RemoveMicrosegRule(ctx context.Context, ruleID string) error {
	if err := h.mirror.RemoveMicrosegRule(ctx, ruleID); err != nil {
		return err
	}
	return h.sendWrite(ctx, WriteRequest{
		DeviceID:  h.deviceID,
		Table:     TableMicrosegACL,
		Operation: OpDelete,
		ACL:       &MicrosegRule{RuleID: ruleID},
		Timestamp: time.Now().UTC(),
	})
}

func (h *HTTPBridgeController) Stats() Stats {
	return h.mirror.Stats()
}

func (h *HTTPBridgeController) sendWrite(ctx context.Context, req WriteRequest) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("p4: marshal write request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, h.bridgeURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("p4: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := h.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("p4: bridge write failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("p4: bridge returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// MeterIndexForSession deterministically maps a session ID into [0, 4095]
// matching the 4096-entry session_meter in aegis_pep.p4.
func MeterIndexForSession(sessionID string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(sessionID))
	return h.Sum32() % 4096
}
