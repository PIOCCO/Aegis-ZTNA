package forensic

import (
	"fmt"
	"reflect"
	"strings"

	"aegisztna/internal/oci"
)

var sensitiveKeyWords = []string{"password", "secret", "token", "key", "cert", "credential", "private"}

// DiffResources compares two OCI resource states and produces granular attribute diffs.
func DiffResources(before, after *oci.ResourceState) []AttributeDiff {
	var diffs []AttributeDiff

	if before == nil && after == nil {
		return diffs
	}

	if before == nil {
		return []AttributeDiff{
			{AttributePath: "resource", OldValue: nil, NewValue: sanitizeValue(after.ResourceOCID), DiffType: DiffAdded},
		}
	}

	if after == nil {
		return []AttributeDiff{
			{AttributePath: "resource", OldValue: sanitizeValue(before.ResourceOCID), NewValue: nil, DiffType: DiffRemoved},
		}
	}

	// 1. Display Name
	if before.DisplayName != after.DisplayName {
		diffs = append(diffs, AttributeDiff{
			AttributePath: "display_name",
			OldValue:      before.DisplayName,
			NewValue:      after.DisplayName,
			DiffType:      DiffModified,
		})
	}

	// 2. Lifecycle State
	if before.LifecycleState != after.LifecycleState {
		diffs = append(diffs, AttributeDiff{
			AttributePath: "lifecycle_state",
			OldValue:      before.LifecycleState,
			NewValue:      after.LifecycleState,
			DiffType:      DiffModified,
		})
	}

	// 3. CIDR Blocks
	diffs = append(diffs, diffStringSlices("cidr_blocks", before.CIDRBlocks, after.CIDRBlocks)...)

	// 4. Security Rules
	diffs = append(diffs, diffSecurityRules(before.SecurityRules, after.SecurityRules)...)

	// 5. Generic Attributes (with secret redaction)
	for k, vOld := range before.Attributes {
		if isSensitive(k) {
			continue
		}
		if vNew, exists := after.Attributes[k]; !exists {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "attributes." + k,
				OldValue:      sanitizeValue(vOld),
				NewValue:      nil,
				DiffType:      DiffRemoved,
			})
		} else if !reflect.DeepEqual(vOld, vNew) {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "attributes." + k,
				OldValue:      sanitizeValue(vOld),
				NewValue:      sanitizeValue(vNew),
				DiffType:      DiffModified,
			})
		}
	}

	for k, vNew := range after.Attributes {
		if isSensitive(k) {
			continue
		}
		if _, exists := before.Attributes[k]; !exists {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "attributes." + k,
				OldValue:      nil,
				NewValue:      sanitizeValue(vNew),
				DiffType:      DiffAdded,
			})
		}
	}

	return diffs
}

func diffStringSlices(attr string, oldList, newList []string) []AttributeDiff {
	var diffs []AttributeDiff
	oldMap := make(map[string]bool)
	newMap := make(map[string]bool)

	for _, item := range oldList {
		oldMap[item] = true
	}
	for _, item := range newList {
		newMap[item] = true
	}

	for item := range oldMap {
		if !newMap[item] {
			diffs = append(diffs, AttributeDiff{
				AttributePath: attr + "[" + item + "]",
				OldValue:      item,
				NewValue:      nil,
				DiffType:      DiffRemoved,
			})
		}
	}

	for item := range newMap {
		if !oldMap[item] {
			diffs = append(diffs, AttributeDiff{
				AttributePath: attr + "[" + item + "]",
				OldValue:      nil,
				NewValue:      item,
				DiffType:      DiffAdded,
			})
		}
	}

	return diffs
}

func diffSecurityRules(oldRules, newRules []oci.SecurityRule) []AttributeDiff {
	var diffs []AttributeDiff

	ruleKey := func(r oci.SecurityRule) string {
		return fmt.Sprintf("%s:%s:%s:%s:%s", r.Direction, r.Protocol, r.Source, r.Destination, r.PortRange)
	}

	oldMap := make(map[string]oci.SecurityRule)
	newMap := make(map[string]oci.SecurityRule)

	for _, r := range oldRules {
		oldMap[ruleKey(r)] = r
	}
	for _, r := range newRules {
		newMap[ruleKey(r)] = r
	}

	for k, r := range oldMap {
		if _, exists := newMap[k]; !exists {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "security_rules." + k,
				OldValue:      r,
				NewValue:      nil,
				DiffType:      DiffRemoved,
			})
		}
	}

	for k, r := range newMap {
		if _, exists := oldMap[k]; !exists {
			diffs = append(diffs, AttributeDiff{
				AttributePath: "security_rules." + k,
				OldValue:      nil,
				NewValue:      r,
				DiffType:      DiffAdded,
			})
		}
	}

	return diffs
}

func isSensitive(key string) bool {
	lower := strings.ToLower(key)
	for _, kw := range sensitiveKeyWords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func sanitizeValue(v interface{}) interface{} {
	if v == nil {
		return nil
	}
	return v
}
