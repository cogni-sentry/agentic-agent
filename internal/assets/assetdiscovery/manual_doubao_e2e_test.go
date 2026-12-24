//go:build manual_e2e

package assetdiscovery

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/assets"
)

func TestManualDoubaoLocalConversationE2E(t *testing.T) {
	home := strings.TrimSpace(os.Getenv("DOUBAO_E2E_HOME"))
	if home == "" {
		t.Skip("DOUBAO_E2E_HOME is not set")
	}
	marker := strings.TrimSpace(os.Getenv("DOUBAO_E2E_MARKER"))
	records := (doubaoLocalConversationAdapter{}).Discover(context.Background(), []string{home})
	sessions, userMessages, assistantMessages, toolCalls, toolResults, searchIDs, markerSessions, extractedTitles := 0, 0, 0, 0, 0, 0, 0, 0
	for _, record := range records {
		sessionMessages := 0
		matched := false
		for _, message := range record.Analysis {
			sessionMessages++
			toolCalls += len(message.ToolCalls)
			for _, encoded := range message.ToolCalls {
				var call struct {
					SearchID    string `json:"search_id"`
					ResultCount int    `json:"result_count"`
				}
				if json.Unmarshal([]byte(encoded), &call) == nil {
					toolResults += call.ResultCount
					if call.SearchID != "" {
						searchIDs++
					}
				}
			}
			switch message.Role {
			case "user":
				userMessages++
			case "assistant":
				assistantMessages++
			}
			if marker != "" && strings.Contains(message.Content, marker) {
				matched = true
			}
		}
		if sessionMessages > 0 {
			sessions++
		}
		if record.Session.Title != "" && !strings.HasPrefix(record.Session.Title, "豆包会话 ") {
			extractedTitles++
		}
		if matched {
			markerSessions++
		}
	}
	t.Logf(
		"records=%d sessions=%d user_messages=%d assistant_messages=%d tool_calls=%d tool_results=%d search_ids=%d marker_sessions=%d extracted_titles=%d",
		len(records), sessions, userMessages, assistantMessages, toolCalls, toolResults, searchIDs, markerSessions, extractedTitles,
	)
	if marker != "" && markerSessions == 0 {
		t.Fatalf("marker %q was not found in normalized local messages", marker)
	}
}

func TestManualDoubaoAssetInventoryE2E(t *testing.T) {
	home := strings.TrimSpace(os.Getenv("DOUBAO_E2E_HOME"))
	if home == "" {
		t.Skip("DOUBAO_E2E_HOME is not set")
	}
	marker := strings.TrimSpace(os.Getenv("DOUBAO_E2E_MARKER"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	plugin := newWithHomeDirectory(home).WithLowImpact(true)
	summaries, err := plugin.Scan(ctx, assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	matchedAsset, matchedSessions, markerSessions := false, 0, 0
	for _, summary := range summaries {
		if !strings.EqualFold(summary.Name, "doubao-pro") &&
			!strings.EqualFold(strings.TrimSpace(summary.AppID), doubaoAppID) {
			continue
		}
		matchedAsset = true
		for _, session := range summary.LocalSessions {
			matchedSessions++
			if session.Content == nil {
				continue
			}
			for _, message := range session.Content.Messages {
				if marker != "" && strings.Contains(message.Content, marker) {
					markerSessions++
				}
			}
		}
	}
	t.Logf(
		"inventory_assets=%d doubao_asset=%v local_sessions=%d marker_messages=%d",
		len(summaries), matchedAsset, matchedSessions, markerSessions,
	)
	if !matchedAsset || matchedSessions == 0 || marker != "" && markerSessions == 0 {
		t.Fatal("real Doubao inventory did not contain the normalized local transcript")
	}
}
