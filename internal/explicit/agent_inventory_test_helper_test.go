package explicit

import (
	"fmt"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func seedAgentAssets(t *testing.T, store *telemetry.Store, paths ...string) {
	t.Helper()
	if store == nil {
		t.Fatal("telemetry store is required")
	}
	assets := make([]telemetry.AssetSummary, 0, len(paths))
	for index, path := range paths {
		assets = append(assets, telemetry.AssetSummary{
			ID:          fmt.Sprintf("explicit-test-agent-%d", index),
			Name:        fmt.Sprintf("Explicit Test Agent %d", index),
			DisplayName: fmt.Sprintf("Explicit Test Agent %d", index),
			AssetType:   "process",
			Category:    "cli_agent",
			AssetClass:  "agent",
			Executable:  path,
			Running:     true,
		})
	}
	store.ReplaceAssets(assets, time.Now().UTC())
}
