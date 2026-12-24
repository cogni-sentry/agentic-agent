package securityaudit

import (
	"fmt"
	"sort"
)

// OrderHistorySummaries orders summaries from parent to child. Created time and
// version are preferred when available; lineage is used as a compatibility
// fallback for older rows whose summary JSON predates those fields.
func OrderHistorySummaries(items []HistorySummary) []HistorySummary {
	if len(items) == 0 {
		return nil
	}
	unique := make([]HistorySummary, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		key := item.ID
		if key == "" {
			key = fmt.Sprintf("%s#%d", item.PreviousSummaryID, len(unique))
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, item)
	}
	sort.SliceStable(unique, func(left, right int) bool {
		if !unique[left].CreatedAt.Equal(unique[right].CreatedAt) {
			return unique[left].CreatedAt.Before(unique[right].CreatedAt)
		}
		if unique[left].Version != unique[right].Version {
			return unique[left].Version < unique[right].Version
		}
		if unique[left].SourceTurns != unique[right].SourceTurns {
			return unique[left].SourceTurns < unique[right].SourceTurns
		}
		if unique[left].SourceTokens != unique[right].SourceTokens {
			return unique[left].SourceTokens < unique[right].SourceTokens
		}
		return unique[left].ID < unique[right].ID
	})

	byID := make(map[string]int, len(unique))
	for index, item := range unique {
		if item.ID != "" {
			byID[item.ID] = index
		}
	}
	result := make([]HistorySummary, 0, len(unique))
	state := make([]uint8, len(unique))
	var visit func(int)
	visit = func(index int) {
		switch state[index] {
		case 1, 2:
			return
		}
		state[index] = 1
		if parent, ok := byID[unique[index].PreviousSummaryID]; ok && parent != index {
			visit(parent)
		}
		state[index] = 2
		result = append(result, unique[index])
	}
	for index := range unique {
		visit(index)
	}
	return result
}
