package assetdiscovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/telemetry"
)

const (
	maxLocalConversationSessionsPerAsset = 50
	maxLocalConversationCoverageIssues   = 64
	// Security analysis uses an unredacted transient view of the transcript.
	// Keep a larger rolling window than the bounded UI preview, but never hold
	// an unbounded file or full LevelDB history in memory.
	maxLocalConversationAnalysisMessages = 512
	maxLocalConversationAnalysisBytes    = 1 << 20
)

// localConversationAdapter turns an application-owned local transcript store
// into the same bounded, role-aware message model used by local MITM sessions.
// Adapters must validate their application-specific schema before emitting
// records; raw file contents are never attached merely because a file looks
// like JSON or contains an AI-like word.
//
// The registry is deliberately small and explicit. Applications that pin
// certificates can add an adapter without creating a second message format or
// changing classification, session, analytics and UI contracts.
type localConversationAdapter interface {
	Name() string
	Discover(ctx context.Context, homes []string) []localConversationRecord
	DiscoverWithIssues(
		ctx context.Context,
		homes []string,
	) ([]localConversationRecord, []localConversationIssue)
}

type localConversationRecord struct {
	Home                string
	AppID               string
	AssetNames          []string
	ApplicationCategory string
	FallbackAssetNames  []string
	Evidence            telemetry.AssetEvidence
	Session             telemetry.AssetLocalSession
	Analysis            []telemetry.AIMessagePreview
	AnalysisTrunc       bool
}

type localConversationIssue struct {
	Surface string
	Path    string
	Status  string
	Reason  string
}

type localConversationIssueCollector struct {
	surface string
	issues  []localConversationIssue
	seen    map[string]bool
}

func newLocalConversationIssueCollector(surface string) *localConversationIssueCollector {
	return &localConversationIssueCollector{
		surface: surface,
		issues:  make([]localConversationIssue, 0, 8),
		seen:    make(map[string]bool),
	}
}

func (collector *localConversationIssueCollector) add(
	path, status, reason string,
) {
	if collector == nil {
		return
	}
	status = strings.TrimSpace(status)
	if status == "" {
		status = "partial"
	}
	reason = strings.TrimSpace(reason)
	key := strings.Join([]string{collector.surface, path, status, reason}, "\x00")
	if collector.seen[key] {
		return
	}
	if len(collector.issues) >= maxLocalConversationCoverageIssues {
		return
	}
	collector.seen[key] = true
	collector.issues = append(collector.issues, localConversationIssue{
		Surface: collector.surface,
		Path:    path,
		Status:  status,
		Reason:  reason,
	})
}

func (collector *localConversationIssueCollector) addError(
	path, operation string,
	err error,
) {
	if err == nil {
		return
	}
	status := "partial"
	if errors.Is(err, os.ErrPermission) {
		status = "unavailable"
	}
	collector.add(
		path,
		status,
		strings.TrimSpace(operation+": "+err.Error()),
	)
}

var localConversationAdapters = []localConversationAdapter{
	deepSeekHarnessLocalConversationAdapter{},
	doubaoLocalConversationAdapter{},
	workBuddyLocalConversationAdapter{},
	codexLocalConversationAdapter{},
}

func discoverLocalConversationHistory(
	ctx context.Context,
	homes []string,
) map[string][]localConversationRecord {
	records, _ := discoverLocalConversationHistoryWithIssuesFiltered(ctx, homes, "")
	return records
}

// discoverMonitoredLocalConversationHistory is used by frequent liveness and
// watcher refreshes. Codex transcripts are stable through local MITM and large
// enough that rereading them on every refresh creates a sustained CPU spike.
func discoverMonitoredLocalConversationHistory(
	ctx context.Context,
	homes []string,
) map[string][]localConversationRecord {
	records, _ := discoverLocalConversationHistoryWithIssuesFiltered(
		ctx, homes, assets.ScanProcesses,
	)
	return records
}

func discoverLocalConversationHistoryFiltered(
	ctx context.Context,
	homes []string,
	mode assets.ScanMode,
) map[string][]localConversationRecord {
	records, _ := discoverLocalConversationHistoryWithIssuesFiltered(ctx, homes, mode)
	return records
}

func discoverLocalConversationHistoryWithIssues(
	ctx context.Context,
	homes []string,
) (map[string][]localConversationRecord, []localConversationIssue) {
	return discoverLocalConversationHistoryWithIssuesFiltered(ctx, homes, "")
}

func discoverMonitoredLocalConversationHistoryWithIssues(
	ctx context.Context,
	homes []string,
) (map[string][]localConversationRecord, []localConversationIssue) {
	return discoverLocalConversationHistoryWithIssuesFiltered(
		ctx, homes, assets.ScanProcesses,
	)
}

func discoverLocalConversationHistoryWithIssuesFiltered(
	ctx context.Context,
	homes []string,
	mode assets.ScanMode,
) (map[string][]localConversationRecord, []localConversationIssue) {
	result := make(map[string][]localConversationRecord, len(homes))
	issues := make([]localConversationIssue, 0)
	issueSeen := make(map[string]bool)
	addIssues := func(values ...localConversationIssue) {
		for _, issue := range values {
			if len(issues) >= maxLocalConversationCoverageIssues {
				return
			}
			key := strings.Join(
				[]string{issue.Surface, issue.Path, issue.Status, issue.Reason},
				"\x00",
			)
			if issueSeen[key] {
				continue
			}
			issueSeen[key] = true
			issues = append(issues, issue)
		}
	}
	for _, adapter := range localConversationAdapters {
		if ctx.Err() != nil {
			addIssues(localConversationIssue{
				Surface: adapter.Name(),
				Status:  "partial",
				Reason:  "local conversation scan canceled: " + ctx.Err().Error(),
			})
			break
		}
		if mode == assets.ScanProcesses && adapter.Name() == codexLocalConversationKind {
			continue
		}
		records, adapterIssues := adapter.DiscoverWithIssues(ctx, homes)
		addIssues(adapterIssues...)
		if ctx.Err() != nil {
			addIssues(localConversationIssue{
				Surface: adapter.Name(),
				Status:  "partial",
				Reason:  "local conversation scan canceled: " + ctx.Err().Error(),
			})
			break
		}
		for _, record := range records {
			if strings.TrimSpace(record.Home) == "" || strings.TrimSpace(record.Session.ID) == "" {
				continue
			}
			result[record.Home] = append(result[record.Home], record)
		}
	}
	for home, records := range result {
		sort.SliceStable(records, func(left, right int) bool {
			leftTime := records[left].Session.UpdatedAt
			rightTime := records[right].Session.UpdatedAt
			if !leftTime.Equal(rightTime) {
				return leftTime.After(rightTime)
			}
			return records[left].Session.ID < records[right].Session.ID
		})
		// Cap each application independently. A shared per-profile cap would let
		// one busy assistant evict every transcript belonging to another adapter.
		perAsset := make(map[string]int)
		limitedAssets := make(map[string]int)
		limited := make([]localConversationRecord, 0, min(len(records), maxLocalConversationSessionsPerAsset*len(localConversationAdapters)))
		for _, record := range records {
			key := normalizedAssetName(record.AppID)
			if key == "" {
				key = normalizedAssetName(record.Evidence.Source)
			}
			if key == "" {
				key = normalizedAssetName(record.Session.Source)
			}
			if perAsset[key] >= maxLocalConversationSessionsPerAsset {
				limitedAssets[key]++
				continue
			}
			perAsset[key]++
			limited = append(limited, record)
		}
		for asset, count := range limitedAssets {
			addIssues(localConversationIssue{
				Surface: asset,
				Path:    home,
				Status:  "partial",
				Reason:  fmt.Sprintf("local conversation session cap retained %d most recent sessions and omitted %d", maxLocalConversationSessionsPerAsset, count),
			})
		}
		result[home] = limited
	}
	return result, issues
}

// boundLocalConversationAnalysis retains the newest messages needed for
// security analysis. Unlike BoundAIContentStructureForStorage, this path must
// never redact secrets before the deterministic matcher and platform audit see
// the same bytes. The unredacted result is kept only in memory and is not
// persisted with the asset snapshot.
func boundLocalConversationAnalysis(
	messages []telemetry.AIMessagePreview,
) ([]telemetry.AIMessagePreview, bool) {
	if len(messages) == 0 {
		return nil, false
	}
	start := len(messages) - maxLocalConversationAnalysisMessages
	if start < 0 {
		start = 0
	}
	truncated := start > 0
	kept := make([]telemetry.AIMessagePreview, 0, len(messages)-start)
	remaining := maxLocalConversationAnalysisBytes
	for index := len(messages) - 1; index >= start && remaining > 0; index-- {
		message := messages[index]
		size := len(message.Role) + len(message.Content)
		for _, call := range message.ToolCalls {
			size += len(call)
		}
		for _, call := range message.ToolCallDetails {
			size += len(call.ID) + len(call.Name) + len(call.Arguments)
		}
		if size > remaining {
			if len(kept) > 0 {
				truncated = true
				break
			}
			if len(message.Role) > remaining {
				continue
			}
			contentLimit := remaining - len(message.Role)
			if len(message.Content) > contentLimit {
				message.Content = localConversationBytePrefix(
					message.Content, contentLimit,
				)
			}
			message.Truncated = true
			message.ToolCalls = nil
			message.ToolCallDetails = nil
			truncated = true
			size = len(message.Role) + len(message.Content)
		}
		kept = append(kept, message)
		remaining -= size
	}
	for left, right := 0, len(kept)-1; left < right; left, right = left+1, right-1 {
		kept[left], kept[right] = kept[right], kept[left]
	}
	return kept, truncated
}

func localConversationBytePrefix(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	for limit > 0 && !utf8.RuneStart(value[limit]) {
		limit--
	}
	return value[:limit]
}

func attachLocalConversationHistory(
	summary *telemetry.AssetSummary,
	home string,
	recordsByHome map[string][]localConversationRecord,
) bool {
	if summary == nil || strings.TrimSpace(home) == "" {
		return false
	}
	changed := false
	for _, record := range recordsByHome[home] {
		if !localConversationMatchesAsset(summary, record) {
			continue
		}
		previous := localSessionByID(summary.LocalSessions, record.Session.ID)
		if previous == nil || !sameLocalConversationSession(record.Session, *previous) {
			merged := mergeLocalConversationSessions(
				summary.LocalSessions, []telemetry.AssetLocalSession{record.Session},
			)
			if !reflect.DeepEqual(summary.LocalSessions, merged) {
				summary.LocalSessions = merged
				changed = true
			}
		}
		if record.Evidence.Channel != "" || record.Evidence.Path != "" {
			summary.EvidenceDetails = appendLocalConversationEvidence(
				summary.EvidenceDetails,
				record.Evidence,
			)
		}
	}
	return changed
}

func localConversationMatchesAsset(
	summary *telemetry.AssetSummary,
	record localConversationRecord,
) bool {
	if summary == nil {
		return false
	}
	assetType := strings.ToLower(strings.TrimSpace(summary.AssetType))
	category := strings.ToLower(strings.TrimSpace(summary.Category))
	// App-level transcript adapters describe the desktop/CLI application that
	// owns the local store. Configurations discovered inside that application
	// can inherit the same App ID (for example an MCP server declared by
	// Codex), and unrelated extensions can share a generic display name such
	// as "ChatGPT". Neither is the owner of the transcript.
	if assetType != "" && assetType != "application" && assetType != "process" {
		return false
	}
	switch category {
	case "browser_extension", "ai_browser_extension", "ide_extension",
		"mcp_server", "ai_plugin", "ai_service", "ai_secret_exposure",
		"ai_instruction", "skill":
		return false
	}
	recordAppID := strings.TrimSpace(record.AppID)
	summaryAppID := strings.TrimSpace(summary.AppID)
	if recordAppID != "" && summaryAppID != "" {
		return strings.EqualFold(summaryAppID, recordAppID)
	}
	summaryNames := []string{summary.Name, summary.DisplayName}
	for _, expected := range record.AssetNames {
		expected = normalizedAssetName(expected)
		if expected == "" {
			continue
		}
		for _, candidate := range summaryNames {
			if normalizedAssetName(candidate) == expected {
				return true
			}
		}
	}
	return false
}

func localConversationHomeForSummary(
	summary telemetry.AssetSummary,
	recordsByHome map[string][]localConversationRecord,
) string {
	if len(recordsByHome) == 0 {
		return ""
	}
	paths := []string{summary.InstallPath, summary.Executable, summary.BinaryPath}
	for _, evidence := range summary.EvidenceDetails {
		paths = append(paths, evidence.Path)
	}
	for home := range recordsByHome {
		for _, path := range paths {
			if pathWithinHome(path, home) {
				return home
			}
		}
	}
	if len(recordsByHome) == 1 {
		for home := range recordsByHome {
			return home
		}
	}
	return ""
}

func localSessionByID(
	sessions []telemetry.AssetLocalSession,
	id string,
) *telemetry.AssetLocalSession {
	for index := range sessions {
		if sessions[index].ID == id {
			return &sessions[index]
		}
	}
	return nil
}

func preferLocalConversationSession(
	incoming, existing telemetry.AssetLocalSession,
) bool {
	if incoming.UpdatedAt.After(existing.UpdatedAt) {
		return true
	}
	if existing.UpdatedAt.After(incoming.UpdatedAt) {
		return false
	}
	incomingMessages := localConversationMessageCount(incoming)
	existingMessages := localConversationMessageCount(existing)
	if incomingMessages != existingMessages {
		return incomingMessages > existingMessages
	}
	incomingCharacters := localConversationCharacterCount(incoming.Content)
	existingCharacters := localConversationCharacterCount(existing.Content)
	if incomingCharacters != existingCharacters {
		return incomingCharacters > existingCharacters
	}
	return !sameLocalConversationSession(incoming, existing)
}

func sameLocalConversationSession(
	left, right telemetry.AssetLocalSession,
) bool {
	return left.ID == right.ID &&
		left.Title == right.Title &&
		left.Source == right.Source &&
		left.CaptureSource == right.CaptureSource &&
		left.Workspace == right.Workspace &&
		left.Model == right.Model &&
		left.CreatedAt.Equal(right.CreatedAt) &&
		left.UpdatedAt.Equal(right.UpdatedAt) &&
		left.Turns == right.Turns &&
		left.UserMessages == right.UserMessages &&
		left.AssistantMessages == right.AssistantMessages &&
		left.ToolCalls == right.ToolCalls &&
		left.Truncated == right.Truncated &&
		reflect.DeepEqual(left.Content, right.Content)
}

func mergeLocalConversationSessions(
	existing, incoming []telemetry.AssetLocalSession,
) []telemetry.AssetLocalSession {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	byID := make(map[string]telemetry.AssetLocalSession, len(existing)+len(incoming))
	for _, item := range existing {
		if item.ID != "" {
			byID[item.ID] = item
		}
	}
	for _, item := range incoming {
		if item.ID == "" {
			continue
		}
		if previous, found := byID[item.ID]; !found ||
			preferLocalConversationSession(item, previous) {
			byID[item.ID] = item
		}
	}
	result := make([]telemetry.AssetLocalSession, 0, len(byID))
	for _, item := range byID {
		result = append(result, item)
	}
	sort.Slice(result, func(left, right int) bool {
		if !result[left].UpdatedAt.Equal(result[right].UpdatedAt) {
			return result[left].UpdatedAt.After(result[right].UpdatedAt)
		}
		return result[left].ID < result[right].ID
	})
	if len(result) > maxLocalConversationSessionsPerAsset {
		result = result[:maxLocalConversationSessionsPerAsset]
	}
	return result
}

func appendLocalConversationEvidence(
	existing []telemetry.AssetEvidence,
	incoming telemetry.AssetEvidence,
) []telemetry.AssetEvidence {
	for _, item := range existing {
		if item.Channel == incoming.Channel &&
			item.Source == incoming.Source &&
			item.Path == incoming.Path &&
			item.Proof == incoming.Proof {
			return existing
		}
	}
	return append(existing, incoming)
}

func localConversationMessageCount(session telemetry.AssetLocalSession) int {
	if session.Content != nil && len(session.Content.Messages) > 0 {
		return len(session.Content.Messages)
	}
	return session.UserMessages + session.AssistantMessages
}

func localConversationCharacterCount(content *telemetry.AIContentStructure) int {
	if content == nil {
		return 0
	}
	count := 0
	for _, message := range content.Messages {
		count += len(message.Content)
	}
	return count
}
