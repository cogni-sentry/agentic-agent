package telemetry

import (
	"fmt"
	"time"
)

func markAIAgentPrograms(store *Store, paths ...string) {
	if store == nil || len(paths) == 0 {
		return
	}
	assets := make([]AssetSummary, 0, len(paths))
	for index, path := range paths {
		assets = append(assets, AssetSummary{
			ID:          fmt.Sprintf("test-agent-%d", index),
			Name:        fmt.Sprintf("Test Agent %d", index),
			DisplayName: fmt.Sprintf("Test Agent %d", index),
			AssetType:   "process",
			Category:    "cli_agent",
			AssetClass:  "agent",
			Executable:  path,
			Running:     true,
		})
	}
	store.ReplaceAssets(assets, time.Now().UTC())
}
