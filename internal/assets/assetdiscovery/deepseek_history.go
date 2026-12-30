package assetdiscovery

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/telemetry"
)

const (
	deepSeekSessionSource        = "deepseek-harness-local"
	deepSeekAppID                = "com.deepseek.dsh"
	maxDeepSeekSessionFiles      = 200
	maxDeepSeekSessionFileBytes  = 4 << 20
	maxDeepSeekSessionBytes      = 32 << 20
	maxDeepSeekSessionLineBytes  = 8 << 20
	maxDeepSeekSessionsPerApp    = 50
	maxDeepSeekSessionTitleRunes = 120
	maxDeepSeekProfileBytes      = 1 << 20
)

type deepSeekSessionEvent struct {
	Type      string          `json:"type"`
	Time      int64           `json:"time"`
	ID        string          `json:"id"`
	CreatedAt int64           `json:"createdAt"`
	CWD       string          `json:"cwd"`
	Data      json.RawMessage `json:"data"`
}

func discoverDeepSeekHarnessLocalState(
	ctx context.Context,
	homes []string,
) (map[string][]telemetry.AssetLocalSession, map[string][]string) {
	sessionsByHome := make(map[string][]telemetry.AssetLocalSession, len(homes))
	bundlesByHome := make(map[string][]string, len(homes))
	for _, home := range homes {
		if err := ctx.Err(); err != nil {
			break
		}
		bundlesByHome[home] = discoverDeepSeekProfileBundles(home)
		sessionsByHome[home] = discoverDeepSeekSessions(ctx, home)
	}
	return sessionsByHome, bundlesByHome
}

// ApplyDeepSeekHarnessLocalHistory enriches already-persisted application
// assets without waiting for the heavier filesystem inventory scan. Guard uses
// this at startup so offline history remains visible even when an application
// is closed or an unrelated asset subprocess is slow.
func ApplyDeepSeekHarnessLocalHistory(
	ctx context.Context,
	assets []telemetry.AssetSummary,
	configuredHomes []string,
) ([]telemetry.AssetSummary, bool) {
	homes := discoverHomeDirectories("", configuredHomes)
	if len(homes) == 0 {
		return assets, false
	}
	sessionsByHome, bundlesByHome := discoverDeepSeekHarnessLocalState(ctx, homes)
	result := make([]telemetry.AssetSummary, len(assets))
	copy(result, assets)
	changed := false
	for index := range result {
		if normalizedAssetName(result[index].Name) != "deepseek-harness" {
			continue
		}
		home := localHistoryHomeForSummary(result[index], sessionsByHome)
		if home == "" && len(sessionsByHome) == 1 {
			for candidate := range sessionsByHome {
				home = candidate
			}
		}
		if home == "" {
			continue
		}
		if result[index].Details != nil {
			details := make(map[string]string, len(result[index].Details))
			for key, value := range result[index].Details {
				details[key] = value
			}
			result[index].Details = details
		}
		if attachDeepSeekHarnessLocalState(
			&result[index], home, sessionsByHome, bundlesByHome,
		) {
			changed = true
		}
	}
	return result, changed
}

func discoverDeepSeekSessions(ctx context.Context, home string) []telemetry.AssetLocalSession {
	results := discoverDeepSeekConversationResults(ctx, home)
	sessions := make([]telemetry.AssetLocalSession, 0, len(results))
	for _, result := range results {
		sessions = append(sessions, result.Session)
	}
	return sessions
}

func discoverDeepSeekConversationResults(
	ctx context.Context,
	home string,
) []deepSeekLocalConversationResult {
	results, _ := discoverDeepSeekConversationResultsWithIssues(ctx, home)
	return results
}

func discoverDeepSeekConversationResultsWithIssues(
	ctx context.Context,
	home string,
) ([]deepSeekLocalConversationResult, []localConversationIssue) {
	collector := newLocalConversationIssueCollector(deepSeekLocalConversationKind)
	root := filepath.Join(home, ".dsh", "sessions")
	projects, err := os.ReadDir(root)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			collector.addError(root, "read DeepSeek session root", err)
		}
		return nil, collector.issues
	}
	byID := make(map[string]deepSeekLocalConversationResult)
	filesRead := 0
	decodedBytes := int64(0)
	for _, project := range projects {
		if ctx.Err() != nil {
			collector.addError(root, "scan DeepSeek session root", ctx.Err())
			break
		}
		if !project.IsDir() {
			continue
		}
		projectPath := filepath.Join(root, project.Name())
		entries, readErr := os.ReadDir(projectPath)
		if readErr != nil {
			collector.addError(projectPath, "read DeepSeek project directory", readErr)
			continue
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				collector.addError(projectPath, "scan DeepSeek project directory", ctx.Err())
				break
			}
			if !entry.IsDir() {
				continue
			}
			sessionDir := filepath.Join(projectPath, entry.Name())
			path := filepath.Join(sessionDir, "session.v4.jsonl.zstd")
			info, statErr := os.Lstat(path)
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			if statErr != nil {
				collector.addError(path, "inspect DeepSeek session file", statErr)
				continue
			}
			if !info.Mode().IsRegular() || info.Size() <= 0 {
				continue
			}
			if info.Size() > maxDeepSeekSessionFileBytes {
				collector.add(path, "partial", "DeepSeek Harness session file exceeds maximum compressed size")
				continue
			}
			if filesRead >= maxDeepSeekSessionFiles {
				collector.add(
					path,
					"partial",
					"DeepSeek Harness session file-count budget omitted additional transcripts",
				)
				break
			}
			filesRead++
			remaining := maxDeepSeekSessionBytes - decodedBytes
			if remaining <= 0 {
				collector.add(
					path,
					"partial",
					"DeepSeek Harness decoded-byte budget omitted additional transcripts",
				)
				break
			}
			parsed, decoded, parseErr, coverageErr := parseDeepSeekSessionFile(
				ctx, path, strings.TrimPrefix(entry.Name(), "session-"), info.ModTime().UTC(), remaining,
			)
			decodedBytes += decoded
			if parseErr != nil {
				collector.addError(path, "parse DeepSeek session file", parseErr)
				continue
			}
			if coverageErr != nil {
				collector.addError(path, "inspect DeepSeek session content", coverageErr)
			}
			if parsed.Session.ID == "" ||
				parsed.Session.Content == nil || len(parsed.Session.Content.Messages) == 0 {
				continue
			}
			parsed.Session.Source = deepSeekSessionSource
			previous, exists := byID[parsed.Session.ID]
			if !exists ||
				parsed.Session.UpdatedAt.After(previous.Session.UpdatedAt) ||
				(parsed.Session.UpdatedAt.Equal(previous.Session.UpdatedAt) &&
					localConversationMessageCount(parsed.Session) >
						localConversationMessageCount(previous.Session)) {
				byID[parsed.Session.ID] = parsed
			}
		}
	}
	result := make([]deepSeekLocalConversationResult, 0, len(byID))
	for _, parsed := range byID {
		result = append(result, parsed)
	}
	sort.Slice(result, func(left, right int) bool {
		if !result[left].Session.UpdatedAt.Equal(result[right].Session.UpdatedAt) {
			return result[left].Session.UpdatedAt.After(result[right].Session.UpdatedAt)
		}
		return result[left].Session.ID < result[right].Session.ID
	})
	if len(result) > maxDeepSeekSessionsPerApp {
		collector.add(
			root,
			"partial",
			"DeepSeek Harness session cap omitted older transcripts",
		)
		result = result[:maxDeepSeekSessionsPerApp]
	}
	return result, collector.issues
}

func parseDeepSeekSessionFile(
	ctx context.Context,
	path, fallbackID string,
	fallbackTime time.Time,
	maxDecodedBytes int64,
) (
	deepSeekLocalConversationResult,
	int64,
	error,
	error,
) {
	file, err := os.Open(path)
	if err != nil {
		return deepSeekLocalConversationResult{}, 0, err, nil
	}
	defer file.Close()
	decoder, err := zstd.NewReader(
		file,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(uint64(maxDeepSeekSessionBytes)+1),
	)
	if err != nil {
		return deepSeekLocalConversationResult{}, 0, err, nil
	}
	defer decoder.Close()
	limited := &io.LimitedReader{R: decoder, N: maxDecodedBytes}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 64<<10), maxDeepSeekSessionLineBytes)
	session := telemetry.AssetLocalSession{ID: fallbackID}
	builder := newDeepSeekConversationBuilder()
	var createdMS, updatedMS int64
	lines := 0
	for scanner.Scan() {
		lines++
		if lines%256 == 0 && ctx.Err() != nil {
			return deepSeekLocalConversationResult{}, limited.N, ctx.Err(), nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event deepSeekSessionEvent
		if json.Unmarshal([]byte(line), &event) != nil {
			continue
		}
		if event.Type == "session" {
			if id := strings.TrimSpace(event.ID); id != "" {
				session.ID = id
			}
			session.Workspace = strings.TrimSpace(event.CWD)
			if event.CreatedAt > createdMS {
				createdMS = event.CreatedAt
			}
		}
		if event.Time > updatedMS {
			updatedMS = event.Time
		}
		if createdMS == 0 && event.Time > 0 {
			createdMS = event.Time
		}
		switch event.Type {
		case "turn/start":
			session.Turns++
		case "user/message":
			if builder.appendUser(event.Data) {
				session.UserMessages++
			}
		case "assistant/message":
			if builder.appendAssistant(event.Data) {
				session.AssistantMessages++
			}
		case "tool/call":
			if !builder.appendToolCall(event.Data) &&
				(strings.TrimSpace(string(event.Data)) == "" ||
					strings.TrimSpace(string(event.Data)) == "null") {
				builder.appendAnonymousToolCall()
			}
		case "tool/result":
			builder.appendToolResult(event.Data)
		case "session/title":
			var data struct {
				Title string `json:"title"`
			}
			if json.Unmarshal(event.Data, &data) == nil {
				if title := normalizeDeepSeekSessionTitle(data.Title); title != "" {
					session.Title = title
				}
			}
		}
	}
	decoded := maxDecodedBytes - limited.N
	scanErr := scanner.Err()
	coverageErr := error(nil)
	if scanErr != nil && !errors.Is(scanErr, io.EOF) && decoded > 0 {
		// A line can exceed the metadata budget. Earlier session/header and
		// accounting events are still valid metadata, so retain them.
		coverageErr = scanErr
		scanErr = nil
	}
	session.CreatedAt = deepSeekEventTime(createdMS)
	session.UpdatedAt = deepSeekEventTime(updatedMS)
	if session.CreatedAt.IsZero() {
		session.CreatedAt = fallbackTime
	}
	if session.UpdatedAt.IsZero() {
		session.UpdatedAt = fallbackTime
	}
	if session.UpdatedAt.Before(session.CreatedAt) {
		session.UpdatedAt = session.CreatedAt
	}
	session.Source = deepSeekSessionSource
	session.CaptureSource = "local-app-data"
	session.ToolCalls = builder.toolCallCount()
	if session.Title == "" {
		session.Title = deepSeekFallbackTitle(session.ID)
	}
	normalized := builder.normalized()
	analysis, analysisTruncated := boundLocalConversationAnalysis(normalized)
	bounded := telemetry.BoundAIContentStructureForStorage(&telemetry.AIContentStructure{
		Format:   deepSeekSessionSource,
		Messages: normalized,
	})
	session.Content = bounded
	session.Truncated = localConversationStructureTruncated(normalized, bounded)
	return deepSeekLocalConversationResult{
		Session:           session,
		Analysis:          analysis,
		AnalysisTruncated: analysisTruncated,
		EvidencePath:      path,
	}, decoded, scanErr, coverageErr
}

func deepSeekEventTime(milliseconds int64) time.Time {
	const (
		earliest = int64(946684800000)  // 2000-01-01
		latest   = int64(4102444800000) // 2100-01-01
	)
	if milliseconds < earliest || milliseconds > latest {
		return time.Time{}
	}
	return time.UnixMilli(milliseconds).UTC()
}

func normalizeDeepSeekSessionTitle(value string) string {
	cleaned := strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, value)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if utf8.RuneCountInString(cleaned) <= maxDeepSeekSessionTitleRunes {
		return cleaned
	}
	runes := []rune(cleaned)
	return string(runes[:maxDeepSeekSessionTitleRunes-1]) + "…"
}

func discoverDeepSeekProfileBundles(home string) []string {
	root := filepath.Join(home, ".dsh", "profiles")
	profiles, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	result := make([]string, 0, 4)
	for _, profile := range profiles {
		if !profile.IsDir() {
			continue
		}
		path := filepath.Join(root, profile.Name(), "package.json")
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() ||
			info.Size() <= 0 || info.Size() > maxDeepSeekProfileBytes {
			continue
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		var manifest struct {
			DSH struct {
				Profile struct {
					Bundles []string `json:"bundles"`
				} `json:"profile"`
			} `json:"dsh"`
		}
		if json.Unmarshal(raw, &manifest) != nil {
			continue
		}
		for _, bundle := range manifest.DSH.Profile.Bundles {
			bundle = strings.TrimSpace(bundle)
			if bundle == "" {
				continue
			}
			if _, exists := seen[bundle]; exists {
				continue
			}
			seen[bundle] = struct{}{}
			result = append(result, bundle)
		}
	}
	sort.Strings(result)
	return result
}

func enrichDeepSeekHarnessAsset(
	asset assetplugin.Asset,
	summary *telemetry.AssetSummary,
	sessionsByHome map[string][]telemetry.AssetLocalSession,
	bundlesByHome map[string][]string,
) {
	if normalizedAssetName(asset.Name) != "deepseek-harness" {
		return
	}
	home := assetEvidenceHome(asset, sessionsByHome)
	if home == "" && len(sessionsByHome) == 1 {
		for candidate := range sessionsByHome {
			home = candidate
		}
	}
	if home == "" {
		return
	}
	attachDeepSeekHarnessLocalState(summary, home, sessionsByHome, bundlesByHome)
}

func attachDeepSeekHarnessLocalState(
	summary *telemetry.AssetSummary,
	home string,
	sessionsByHome map[string][]telemetry.AssetLocalSession,
	bundlesByHome map[string][]string,
) bool {
	changed := false
	if sessions := sessionsByHome[home]; len(sessions) > 0 {
		if !sameLocalSessions(summary.LocalSessions, sessions) {
			summary.LocalSessions = append([]telemetry.AssetLocalSession(nil), sessions...)
			changed = true
		}
	}
	if bundles := bundlesByHome[home]; len(bundles) > 0 {
		encoded := strings.Join(bundles, ", ")
		if summary.Details != nil && summary.Details["profile_bundles"] == encoded {
			return changed
		}
		if summary.Details == nil {
			summary.Details = make(map[string]string, 1)
		}
		summary.Details["profile_bundles"] = encoded
		changed = true
	}
	return changed
}

func sameLocalSessions(left, right []telemetry.AssetLocalSession) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		a, b := left[index], right[index]
		if !sameLocalConversationSession(a, b) {
			return false
		}
	}
	return true
}

func normalizedAssetName(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func assetEvidenceHome(
	asset assetplugin.Asset,
	homes map[string][]telemetry.AssetLocalSession,
) string {
	paths := []string{asset.InstallPath}
	for _, evidence := range asset.EvidenceDetails {
		paths = append(paths, evidence.Path)
	}
	paths = append(paths, asset.Evidence...)
	for _, path := range paths {
		for home := range homes {
			if pathWithinHome(path, home) {
				return home
			}
		}
	}
	return ""
}

func localHistoryHomeForSummary(
	summary telemetry.AssetSummary,
	homes map[string][]telemetry.AssetLocalSession,
) string {
	paths := []string{summary.InstallPath, summary.Executable}
	for _, evidence := range summary.EvidenceDetails {
		paths = append(paths, evidence.Path)
	}
	paths = append(paths, summary.Evidence...)
	for _, path := range paths {
		for home := range homes {
			if pathWithinHome(path, home) {
				return home
			}
		}
	}
	return ""
}

func pathWithinHome(path, home string) bool {
	path = strings.TrimSpace(path)
	home = strings.TrimSpace(home)
	if path == "" || home == "" {
		return false
	}
	relative, err := filepath.Rel(home, path)
	if err != nil {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
