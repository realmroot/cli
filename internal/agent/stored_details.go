package agent

import (
	"encoding/json"
	"slices"
)

// DescribesStoredDetails reports whether the current authorization details still
// describe the stored ones: each stored detail has its own current detail in which
// every member it stores is unchanged. An authorization server may enrich a detail
// with new members (RFC 9396), and that keeps the same Context.
func DescribesStoredDetails(current, stored []map[string]any) bool {
	if len(current) != len(stored) {
		return false
	}
	remaining := slices.Clone(current)
	for _, detail := range stored {
		index := slices.IndexFunc(remaining, func(candidate map[string]any) bool { return describesStoredDetail(candidate, detail) })
		if index < 0 {
			return false
		}
		remaining = slices.Delete(remaining, index, index+1)
	}
	return true
}

func describesStoredDetail(current, stored map[string]any) bool {
	for name, value := range stored {
		currentValue, ok := current[name]
		if !ok || !sameJSONValue(currentValue, value) {
			return false
		}
	}
	return true
}

func sameJSONValue(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}

// MatchStoredDetails returns the index of the stored details that the current
// details describe: an exact match first, otherwise the only stored entry the
// current details describe. It returns -1 when none or several match.
func MatchStoredDetails(current []map[string]any, stored [][]map[string]any) int {
	return matchIndex(len(stored),
		func(index int) bool { return sameAuthorizationDetails(current, stored[index]) },
		func(index int) bool { return DescribesStoredDetails(current, stored[index]) })
}

// MatchCurrentDetails returns the index of the current details that describe the
// stored details, with the same precedence as MatchStoredDetails.
func MatchCurrentDetails(current [][]map[string]any, stored []map[string]any) int {
	return matchIndex(len(current),
		func(index int) bool { return sameAuthorizationDetails(current[index], stored) },
		func(index int) bool { return DescribesStoredDetails(current[index], stored) })
}

func matchIndex(count int, exact, describes func(int) bool) int {
	for index := range count {
		if exact(index) {
			return index
		}
	}
	match := -1
	for index := range count {
		if describes(index) {
			if match >= 0 {
				return -1
			}
			match = index
		}
	}
	return match
}
