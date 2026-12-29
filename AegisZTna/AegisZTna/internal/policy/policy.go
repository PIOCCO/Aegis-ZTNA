package policy

import "context"

// DefaultEngine is the package-level default authorization engine maintained
// for backward compatibility with prototype test cases.
var defaultEngine = NewMemoryEngine()

// ResetDefaultEngine clears all rules from the default engine.
func ResetDefaultEngine() {
	defaultEngine.ClearRules("*")
}

// SetDefaultRule registers an explicit rule into the default engine.
func SetDefaultRule(rule *Rule) {
	defaultEngine.AddRule(rule)
}

// Evaluate is a convenience function evaluating access requests using the default in-memory engine.
// Note: In production, access decisions must be evaluated via PDP using tenant-scoped policies.
func Evaluate(r Request) Decision {
	if r.Identity == nil || r.Resource == "" || r.Action == "" {
		return Decision{
			Allowed:  false,
			Allow:    false,
			Reason:   "identity, resource, and action are required",
			PolicyID: "AZ-BASE-001",
		}
	}
	return defaultEngine.Evaluate(context.Background(), r)
}
