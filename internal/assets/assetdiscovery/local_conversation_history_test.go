package assetdiscovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/telemetry"
)

func TestBoundLocalConversationAnalysisCountsAndDropsOversizedToolArguments(t *testing.T) {
	messages := []telemetry.AIMessagePreview{{
		Role: "assistant", Event: "tool_use",
		ToolCallDetails: []telemetry.AIToolCallDetail{{
			ID: "call-1", Name: "write_file",
			Arguments: `{"content":"` +
				strings.Repeat("x", maxLocalConversationAnalysisBytes+1024) + `"}`,
		}},
	}}

	analysis, truncated := boundLocalConversationAnalysis(messages)
	if !truncated || len(analysis) != 1 {
		t.Fatalf("oversized tool call was not represented as clipped: truncated=%v analysis=%#v", truncated, analysis)
	}
	retained := analysis[0]
	if !retained.Truncated || len(retained.ToolCallDetails) != 0 {
		t.Fatalf("oversized tool arguments escaped the analysis budget: %#v", retained)
	}
	measured := len(retained.Role) + len(retained.Content)
	for _, call := range retained.ToolCalls {
		measured += len(call)
	}
	for _, call := range retained.ToolCallDetails {
		measured += len(call.ID) + len(call.Name) + len(call.Arguments)
	}
	if measured > maxLocalConversationAnalysisBytes {
		t.Fatalf("retained analysis message measures %d bytes, limit %d", measured, maxLocalConversationAnalysisBytes)
	}
}

func TestLocalConversationSnapshotsBudgetCountsToolCallDetails(t *testing.T) {
	snapshot := assets.LocalConversationSnapshot{
		Home: "/synthetic/home", Source: deepSeekLocalConversationKind,
		AppID: deepSeekAppID, SessionID: "session-tool-budget",
		Messages: []telemetry.AIMessagePreview{{
			Role: "assistant", Event: "tool_use",
			ToolCallDetails: []telemetry.AIToolCallDetail{{
				ID:        "call-1",
				Name:      "write_file",
				Arguments: `{"content":"` + strings.Repeat("x", 2048) + `"}`,
			}},
		}},
	}
	const limit = 1024
	tested := localConversationSnapshotTransferSize(snapshot)
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if tested < len(encoded) {
		t.Fatalf("snapshot transfer estimate %d is below encoded size %d", tested, len(encoded))
	}
	if tested <= limit {
		t.Fatalf("tool-call detail snapshot measured %d bytes, want over %d", tested, limit)
	}
	bounded := boundLocalConversationSnapshots(
		[]assets.LocalConversationSnapshot{snapshot}, limit,
	)
	if len(bounded) != 1 || !bounded[0].Truncated || len(bounded[0].Messages) != 0 {
		t.Fatalf("oversized tool-call snapshot crossed IPC budget: %#v", bounded)
	}
	if got := localConversationSnapshotTransferSize(bounded[0]); got > limit {
		t.Fatalf("truncated snapshot measures %d bytes, limit %d", got, limit)
	}

	snapshot.Messages[0].ToolCallDetails[0].Arguments = `{"content":"small"}`
	bounded = boundLocalConversationSnapshots(
		[]assets.LocalConversationSnapshot{snapshot}, 4096,
	)
	if len(bounded) != 1 || bounded[0].Truncated ||
		len(bounded[0].Messages) != 1 ||
		len(bounded[0].Messages[0].ToolCallDetails) != 1 {
		t.Fatalf("small structured tool call was discarded: %#v", bounded)
	}
	if maxLocalConversationSnapshotTransferBytes != 32<<20 {
		t.Fatalf("snapshot IPC budget = %d, want 32 MiB", maxLocalConversationSnapshotTransferBytes)
	}
}

func TestLocalConversationCoverageSurvivesAssetScan(t *testing.T) {
	home := t.TempDir()
	sessionDir := filepath.Join(home, ".codex", "sessions", "2026", "12", "30")
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(sessionDir, "corrupt.jsonl")
	if err := os.WriteFile(corruptPath, []byte("{not-json}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plugin := newWithHomeDirectory(home)
	if _, err := plugin.Scan(context.Background(), assets.ScanFull); err != nil {
		t.Fatal(err)
	}
	report := plugin.LastReport()
	if report.Coverage.Complete {
		t.Fatal("corrupt local transcript was reported as complete coverage")
	}
	found := false
	for _, issue := range report.Coverage.Issues {
		if issue.Surface == codexLocalConversationKind &&
			issue.Status == "partial" &&
			strings.Contains(issue.Reason, "malformed JSON") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("corrupt local transcript issue was not reported: %#v", report.Coverage.Issues)
	}
}

func TestLocalConversationAdaptersReportCancellationCoverage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, adapter := range localConversationAdapters {
		_, issues := adapter.DiscoverWithIssues(ctx, []string{t.TempDir()})
		if len(issues) == 0 {
			t.Errorf("%s did not report canceled discovery", adapter.Name())
			continue
		}
		if issues[0].Status != "partial" ||
			!strings.Contains(strings.ToLower(issues[0].Reason), "cancel") {
			t.Errorf("%s cancellation issue = %#v", adapter.Name(), issues[0])
		}
	}
}

func TestLocalConversationAdaptersTreatMissingStoresAsComplete(t *testing.T) {
	home := t.TempDir()
	for _, adapter := range localConversationAdapters {
		records, issues := adapter.DiscoverWithIssues(
			context.Background(), []string{home},
		)
		if len(records) != 0 || len(issues) != 0 {
			t.Errorf(
				"%s empty home produced records=%d issues=%#v",
				adapter.Name(), len(records), issues,
			)
		}
	}
}

func TestLocalConversationPermissionFailureIsUnavailable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission-denied coverage requires a non-root Unix process")
	}
	home := t.TempDir()
	root := filepath.Join(home, ".codex", "sessions")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(root, 0o700)
	plugin := newWithHomeDirectory(home)
	if _, err := plugin.Scan(context.Background(), assets.ScanFull); err != nil {
		t.Fatal(err)
	}
	report := plugin.LastReport()
	found := false
	for _, issue := range report.Coverage.Issues {
		if issue.Surface == codexLocalConversationKind &&
			issue.Path == root && issue.Status == "unavailable" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("permission-denied transcript root was not unavailable: %#v", report.Coverage.Issues)
	}
}

func TestLocalConversationIssueCollectorIsBounded(t *testing.T) {
	collector := newLocalConversationIssueCollector("fixture")
	for index := 0; index < maxLocalConversationCoverageIssues*3; index++ {
		collector.add(
			string(rune(index+1)),
			"partial",
			"distinct fixture issue",
		)
	}
	if len(collector.issues) != maxLocalConversationCoverageIssues {
		t.Fatalf("collected issues = %d, want %d", len(collector.issues), maxLocalConversationCoverageIssues)
	}
}
