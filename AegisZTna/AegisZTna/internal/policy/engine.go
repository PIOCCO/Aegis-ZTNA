package policy

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"aegisztna/internal/identity"
)

// Request contains all input attributes for evaluating a Zero Trust access request.
type Request struct {
	Identity *identity.ClientIdentity `json:"identity"`
	Resource string                   `json:"resource"`
	Action   string                   `json:"action"`
	TenantID string                   `json:"tenant_id,omitempty"`
	Team     string                   `json:"team,omitempty"`
	Context  map[string]interface{}   `json:"context,omitempty"`
}

// Decision contains the outcome of a policy evaluation.
type Decision struct {
	Allowed  bool   `json:"allowed"`
	Allow    bool   `json:"allow"` // alias for backwards compatibility
	Reason   string `json:"reason"`
	PolicyID string `json:"policy_id,omitempty"`
}

// Engine defines the core authorization engine contract.
type Engine interface {
	Evaluate(ctx context.Context, req Request) Decision
}

// Rule defines an authorization rule for the MemoryEngine.
type Rule struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	Description string `json:"description,omitempty"`
	Subject     string `json:"subject"`  // "*", "user:bob", "team:devops", or canonical identity
	Resource    string `json:"resource"` // "*", "vpn-control", "internal-app/*"
	Action      string `json:"action"`   // "*", "connect", "read", "write"
	Effect      Effect `json:"effect"`   // ALLOW or DENY
	Priority    int    `json:"priority"` // Lower number = higher precedence (e.g. 10 before 100)
}

// MemoryEngine is a thread-safe, independent policy engine implementing Engine.
type MemoryEngine struct {
	mu    sync.RWMutex
	rules map[string][]*Rule // key: tenantID (empty string = global)
}

// NewMemoryEngine creates an initialized MemoryEngine with deny-by-default behavior.
func NewMemoryEngine() *MemoryEngine {
	return &MemoryEngine{
		rules: make(map[string][]*Rule),
	}
}

// AddRule registers an authorization rule into the engine.
func (e *MemoryEngine) AddRule(rule *Rule) {
	if rule == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	tenant := rule.TenantID
	e.rules[tenant] = append(e.rules[tenant], rule)
}

// ClearRules removes all rules for the specified tenant, or all rules if tenantID is "*".
func (e *MemoryEngine) ClearRules(tenantID string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if tenantID == "*" {
		e.rules = make(map[string][]*Rule)
		return
	}
	delete(e.rules, tenantID)
}

// Evaluate evaluates the request against all matching rules in priority order.
// In accordance with Zero Trust requirements:
// 1. Behavior is deny-by-default.
// 2. Explicit DENY rules override all ALLOW rules regardless of evaluation order.
// 3. Priority evaluation occurs in ascending numerical order.
func (e *MemoryEngine) Evaluate(ctx context.Context, req Request) Decision {
	if req.Identity == nil {
		return Decision{
			Allowed: false,
			Reason:  "default-deny: missing client identity",
		}
	}

	tenantID := req.TenantID
	if tenantID == "" && req.Identity != nil {
		tenantID = req.Identity.TenantID
	}

	e.mu.RLock()
	var candidates []*Rule
	// Add global rules
	if global, ok := e.rules[""]; ok {
		candidates = append(candidates, global...)
	}
	// Add tenant-specific rules
	if tenantID != "" {
		if tenantRules, ok := e.rules[tenantID]; ok {
			candidates = append(candidates, tenantRules...)
		}
	}
	e.mu.RUnlock()

	if len(candidates) == 0 {
		return Decision{
			Allowed: false,
			Reason:  "default-deny: no authorization rules configured",
		}
	}

	// Sort rules by Priority (ascending)
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Priority < candidates[j].Priority
	})

	var matchedAllow *Rule
	var matchedDeny *Rule

	for _, rule := range candidates {
		if !matchSubject(rule.Subject, req) {
			continue
		}
		if !matchGlob(rule.Resource, req.Resource) {
			continue
		}
		if !matchGlob(rule.Action, req.Action) {
			continue
		}

		// Rule matched!
		if rule.Effect == EffectDeny {
			matchedDeny = rule
			// Explicit deny precedence: immediately stop and deny
			break
		} else if rule.Effect == EffectAllow && matchedAllow == nil {
			matchedAllow = rule
		}
	}

	if matchedDeny != nil {
		return Decision{
			Allowed:  false,
			Allow:    false,
			PolicyID: matchedDeny.ID,
			Reason:   fmt.Sprintf("explicit deny by policy %s", matchedDeny.ID),
		}
	}

	if matchedAllow != nil {
		return Decision{
			Allowed:  true,
			Allow:    true,
			PolicyID: matchedAllow.ID,
			Reason:   fmt.Sprintf("authorized by policy %s", matchedAllow.ID),
		}
	}

	return Decision{
		Allowed: false,
		Allow:   false,
		Reason:  "default-deny: no matching allow policy satisfied all criteria",
	}
}

func matchSubject(pattern string, req Request) bool {
	if pattern == "*" {
		return true
	}
	if req.Identity == nil {
		return false
	}

	// Direct match against canonical ID, UserID, CommonName
	if pattern == req.Identity.CanonicalID() ||
		pattern == req.Identity.UserID ||
		pattern == req.Identity.CommonName {
		return true
	}

	// Prefix matches
	if strings.HasPrefix(pattern, "user:") && strings.TrimPrefix(pattern, "user:") == req.Identity.UserID {
		return true
	}
	if strings.HasPrefix(pattern, "tenant:") && strings.TrimPrefix(pattern, "tenant:") == req.Identity.TenantID {
		return true
	}
	if req.Team != "" && strings.HasPrefix(pattern, "team:") && strings.TrimPrefix(pattern, "team:") == req.Team {
		return true
	}

	return false
}

func matchGlob(pattern, value string) bool {
	if pattern == "*" || pattern == value {
		return true
	}
	matched, err := path.Match(pattern, value)
	return err == nil && matched
}

// EngineAccessEvaluator adapts an Engine to satisfy gateway.AccessEvaluator.
type EngineAccessEvaluator struct {
	engine Engine
}

// NewAccessEvaluator creates an AccessEvaluator adapter for any Engine.
func NewAccessEvaluator(engine Engine) *EngineAccessEvaluator {
	return &EngineAccessEvaluator{engine: engine}
}

// EvaluateAccess evaluates access using the underlying policy engine.
func (a *EngineAccessEvaluator) EvaluateAccess(ctx context.Context, id *identity.ClientIdentity, resource, action string) (bool, string, error) {
	tenantID := ""
	if id != nil {
		tenantID = id.TenantID
	}
	dec := a.engine.Evaluate(ctx, Request{
		Identity: id,
		Resource: resource,
		Action:   action,
		TenantID: tenantID,
	})
	return dec.Allowed, dec.Reason, nil
}
