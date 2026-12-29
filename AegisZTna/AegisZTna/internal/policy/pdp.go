package policy

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// PDP (Policy Decision Point) evaluates access requests against active tenant policies.
type PDP struct {
	mu       sync.RWMutex
	policies map[string]map[string]*Policy // key: tenantID -> policyID -> Policy
}

// NewPDP creates an initialized Policy Decision Point.
func NewPDP() *PDP {
	return &PDP{
		policies: make(map[string]map[string]*Policy),
	}
}

// LoadPolicy registers or updates a policy in the PDP repository.
func (p *PDP) LoadPolicy(policy *Policy) error {
	if policy == nil || policy.TenantID == "" || policy.ID == "" {
		return ErrInvalidPolicy
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.policies[policy.TenantID] == nil {
		p.policies[policy.TenantID] = make(map[string]*Policy)
	}
	p.policies[policy.TenantID][policy.ID] = policy
	return nil
}

// RemovePolicy deletes a policy from the PDP.
func (p *PDP) RemovePolicy(tenantID, policyID string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.policies[tenantID] != nil {
		delete(p.policies[tenantID], policyID)
	}
}

// Evaluate performs Zero Trust authorization evaluation against the context.
// In accordance with Zero Trust specifications:
// 1. Default effect is DENY.
// 2. Explicit DENY policies take absolute precedence over ALLOW policies.
// 3. Policies are evaluated by priority (ascending order: priority 10 runs before 100).
func (p *PDP) Evaluate(ctx EvaluationContext) EvaluationResult {
	start := time.Now().UTC()

	p.mu.RLock()
	tenantPolicies := p.policies[ctx.TenantID]
	var candidateList []*Policy
	if tenantPolicies != nil {
		candidateList = make([]*Policy, 0, len(tenantPolicies))
		for _, pol := range tenantPolicies {
			candidateList = append(candidateList, pol)
		}
	}
	p.mu.RUnlock()

	if len(candidateList) == 0 {
		return EvaluationResult{
			Allowed:                false,
			Effect:                 EffectDeny,
			Reason:                 "default-deny: no active policies configured for tenant",
			EvaluatedPoliciesCount: 0,
			EvaluatedAt:            start,
		}
	}

	// Sort policies by priority (ascending)
	sort.Slice(candidateList, func(i, j int) bool {
		return candidateList[i].Priority < candidateList[j].Priority
	})

	var matchedAllowPolicy *Policy
	matchedDeny := false
	var matchedDenyPolicy *Policy
	evaluatedCount := 0

	for _, pol := range candidateList {
		evaluatedCount++

		// Check Subject, Resource, Action matching
		if !matchPattern(pol.Subject, ctx.Subject.UserID, ctx.Subject.Roles, ctx.Subject.Groups) {
			continue
		}
		if !matchTarget(pol.Resource, ctx.Resource) {
			continue
		}
		if !matchTarget(pol.Action, ctx.Action) {
			continue
		}

		// Evaluate conditions
		if !evaluateConditions(pol.Conditions, ctx) {
			continue
		}

		// Rule matched!
		if pol.Effect == EffectDeny {
			matchedDeny = true
			matchedDenyPolicy = pol
			// Explicit deny precedence: immediately deny
			break
		} else if pol.Effect == EffectAllow && matchedAllowPolicy == nil {
			matchedAllowPolicy = pol
		}
	}

	if matchedDeny {
		return EvaluationResult{
			Allowed:                false,
			Effect:                 EffectDeny,
			PolicyID:               matchedDenyPolicy.ID,
			Reason:                 fmt.Sprintf("explicit deny by policy %s (%s)", matchedDenyPolicy.ID, matchedDenyPolicy.Name),
			EvaluatedPoliciesCount: evaluatedCount,
			EvaluatedAt:            start,
		}
	}

	if matchedAllowPolicy != nil {
		validity := matchedAllowPolicy.ValidityDuration
		if validity <= 0 {
			validity = 15 * time.Minute
		}
		return EvaluationResult{
			Allowed:                true,
			Effect:                 EffectAllow,
			PolicyID:               matchedAllowPolicy.ID,
			Reason:                 fmt.Sprintf("authorized by policy %s (%s)", matchedAllowPolicy.ID, matchedAllowPolicy.Name),
			ValidityDuration:       validity,
			EvaluatedPoliciesCount: evaluatedCount,
			EvaluatedAt:            start,
		}
	}

	return EvaluationResult{
		Allowed:                false,
		Effect:                 EffectDeny,
		Reason:                 "default-deny: no matching allow policy satisfied all conditions",
		EvaluatedPoliciesCount: evaluatedCount,
		EvaluatedAt:            start,
	}
}

func matchTarget(pattern, value string) bool {
	if pattern == "*" || pattern == value {
		return true
	}
	matched, err := path.Match(pattern, value)
	return err == nil && matched
}

func matchPattern(pattern, userID string, roles, groups []string) bool {
	if pattern == "*" {
		return true
	}
	if pattern == userID || pattern == "user:"+userID {
		return true
	}
	for _, role := range roles {
		if pattern == "role:"+role || pattern == role {
			return true
		}
	}
	for _, group := range groups {
		if pattern == "group:"+group || pattern == group {
			return true
		}
	}
	return false
}

func evaluateConditions(conditions []Condition, ctx EvaluationContext) bool {
	for _, cond := range conditions {
		attrVal := resolveAttribute(cond.Attribute, ctx)
		if !compareValues(attrVal, cond.Operator, cond.Value) {
			return false
		}
	}
	return true
}

func resolveAttribute(attr string, ctx EvaluationContext) interface{} {
	switch strings.ToLower(attr) {
	case "user.department":
		return ctx.Subject.Department
	case "user.id":
		return ctx.Subject.UserID
	case "user.email":
		return ctx.Subject.Email
	case "device.id":
		return ctx.Device.DeviceID
	case "device.trust_status":
		return ctx.Device.TrustStatus
	case "device.trust_score":
		return ctx.Device.TrustScore
	case "device.disk_encrypted":
		return ctx.Device.DiskEncrypted
	case "device.firewall_enabled":
		return ctx.Device.FirewallEnabled
	case "device.edr_active":
		return ctx.Device.EDRActive
	case "device.certificate_valid":
		return ctx.Device.CertificateValid
	case "client.ip":
		return ctx.ClientIP
	default:
		if ctx.Environment != nil {
			return ctx.Environment[attr]
		}
		return nil
	}
}

func compareValues(actual interface{}, op Operator, expected interface{}) bool {
	switch op {
	case OpEquals:
		return fmt.Sprintf("%v", actual) == fmt.Sprintf("%v", expected)
	case OpNotEquals:
		return fmt.Sprintf("%v", actual) != fmt.Sprintf("%v", expected)
	case OpIn:
		switch expList := expected.(type) {
		case []string:
			for _, item := range expList {
				if fmt.Sprintf("%v", actual) == item {
					return true
				}
			}
		case []interface{}:
			for _, item := range expList {
				if fmt.Sprintf("%v", actual) == fmt.Sprintf("%v", item) {
					return true
				}
			}
		}
		return false
	case OpContains:
		return strings.Contains(fmt.Sprintf("%v", actual), fmt.Sprintf("%v", expected))
	case OpGreaterThanOrEqual:
		a, okA := toFloat(actual)
		e, okE := toFloat(expected)
		return okA && okE && a >= e
	case OpLessThanOrEqual:
		a, okA := toFloat(actual)
		e, okE := toFloat(expected)
		return okA && okE && a <= e
	default:
		return false
	}
}

func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	default:
		return 0, false
	}
}
