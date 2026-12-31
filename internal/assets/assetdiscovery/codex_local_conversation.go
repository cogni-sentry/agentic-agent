package assetdiscovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/telemetry"
)

const (
	codexLocalConversationKind = "codex-local-session"
	codexDesktopAppID          = "com.openai.codex"
	maxCodexSessionFiles       = 32
	maxCodexSessionFileBytes   = 96 << 20
	maxCodexSessionTotalBytes  = 256 << 20
	maxCodexSessionLineBytes   = 32 << 20
	maxCodexSessionMessages    = 512
	maxCodexSessionTitleRunes  = 120
)

type codexLocalConversationAdapter struct{}

func (codexLocalConversationAdapter) Name() string {
	return codexLocalConversationKind
}

func (codexLocalConversationAdapter) Discover(
	ctx context.Context,
	homes []string,
) []localConversationRecord {
	records, _ := (codexLocalConversationAdapter{}).DiscoverWithIssues(ctx, homes)
	return records
}

func (codexLocalConversationAdapter) DiscoverWithIssues(
	ctx context.Context,
	homes []string,
) ([]localConversationRecord, []localConversationIssue) {
	var records []localConversationRecord
	collector := newLocalConversationIssueCollector(codexLocalConversationKind)
	for _, home := range homes {
		if ctx.Err() != nil {
			collector.addError(home, "scan Codex local conversations", ctx.Err())
			break
		}
		for _, path := range discoverCodexSessionFilesWithIssues(ctx, home, collector) {
			parsed, ok := parseCodexSessionFileWithIssues(ctx, path, collector)
			if !ok {
				continue
			}
			records = append(records, localConversationRecord{
				Home:       home,
				AppID:      codexDesktopAppID,
				AssetNames: []string{"chatgpt-desktop", "ChatGPT Desktop", "ChatGPT", "Codex"},
				Evidence: telemetry.AssetEvidence{
					Channel:    "local_app_data",
					Source:     codexLocalConversationKind,
					Path:       path,
					Proof:      "role-aware user, assistant, reasoning and tool messages normalized from the ChatGPT/Codex session transcript",
					Confidence: "confirmed",
				},
				Session:       parsed.Session,
				Analysis:      parsed.Analysis,
				AnalysisTrunc: parsed.AnalysisTruncated,
			})
		}
	}
	return records, collector.issues
}

type codexLocalConversationResult struct {
	Session           telemetry.AssetLocalSession
	Analysis          []telemetry.AIMessagePreview
	AnalysisTruncated bool
}

type codexLogEvent struct {
	Type      string          `json:"type"`
	Timestamp string          `json:"timestamp"`
	Payload   json.RawMessage `json:"payload"`
}

type codexContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type codexSessionBuilder struct {
	analysisMessages []telemetry.AIMessagePreview
	visibleMessages  []telemetry.AIMessagePreview
	analysisDropped  bool
	visibleDropped   bool
	callNames        map[string]string
	callIDs          map[string]bool
	seenOccurrences  map[string]bool
	userCount        int
	assistantCount   int
	toolCalls        int
	firstUser        string
}

func newCodexSessionBuilder() *codexSessionBuilder {
	return &codexSessionBuilder{
		callNames:       make(map[string]string),
		callIDs:         make(map[string]bool),
		seenOccurrences: make(map[string]bool),
	}
}

func (builder *codexSessionBuilder) add(
	message telemetry.AIMessagePreview,
	occurrence string,
	visible, user, assistant bool,
) {
	occurrence = strings.TrimSpace(occurrence)
	if occurrence != "" {
		// JSONL snapshots may replay the same record. Use its stable source
		// occurrence rather than message text so a user legitimately sending
		// the same phrase twice (for example "继续") retains both messages.
		// Hash the complete identity so the long-lived seen map never retains
		// full message or tool bodies from a large transcript file.
		digest := sha256.New()
		for _, field := range []string{
			occurrence, message.Role, message.Event, message.ToolUseID,
		} {
			_, _ = io.WriteString(digest, field)
			_, _ = digest.Write([]byte{0})
		}
		_, _ = io.WriteString(digest, message.Content)
		key := string(digest.Sum(nil))
		if builder.seenOccurrences[key] {
			return
		}
		builder.seenOccurrences[key] = true
	}
	var dropped bool
	builder.analysisMessages, dropped = appendCodexMessage(
		builder.analysisMessages, message,
	)
	builder.analysisDropped = builder.analysisDropped || dropped
	if !visible {
		return
	}
	builder.visibleMessages, dropped = appendCodexMessage(
		builder.visibleMessages, message,
	)
	builder.visibleDropped = builder.visibleDropped || dropped
	if user {
		builder.userCount++
	}
	if assistant {
		builder.assistantCount++
	}
	if builder.firstUser == "" && user {
		builder.firstUser = normalizeCodexTitle(message.Content)
	}
}

func appendCodexMessage(
	messages []telemetry.AIMessagePreview,
	message telemetry.AIMessagePreview,
) ([]telemetry.AIMessagePreview, bool) {
	messages = append(messages, message)
	dropped := false
	if len(messages) > maxCodexSessionMessages {
		messages = messages[len(messages)-maxCodexSessionMessages:]
		dropped = true
	}
	return messages, dropped
}

func discoverCodexSessionFiles(home string) []string {
	return discoverCodexSessionFilesWithIssues(
		context.Background(), home, nil,
	)
}

func discoverCodexSessionFilesWithIssues(
	ctx context.Context,
	home string,
	collector *localConversationIssueCollector,
) []string {
	type candidate struct {
		path    string
		size    int64
		modTime time.Time
	}
	var candidates []candidate
	for _, root := range []string{
		filepath.Join(home, ".codex", "sessions"),
		filepath.Join(home, ".codex", "archived_sessions"),
	} {
		info, err := os.Stat(root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			collector.addError(root, "stat Codex session root", err)
			continue
		}
		if !info.IsDir() {
			collector.add(root, "partial", "Codex session root is not a directory")
			continue
		}
		const maxDepth = 6
		walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				collector.addError(root, "scan Codex session root", ctx.Err())
				return ctx.Err()
			}
			if walkErr != nil {
				collector.addError(path, "walk Codex session root", walkErr)
				if entry != nil && entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if entry == nil {
				collector.add(path, "partial", "Codex session walk returned no directory entry")
				return nil
			}
			if entry.IsDir() {
				relative, _ := filepath.Rel(root, path)
				if relative != "." &&
					len(strings.FieldsFunc(relative, func(r rune) bool {
						return r == '/' || r == '\\'
					})) > maxDepth {
					collector.add(path, "partial", "Codex session directory exceeds maximum scan depth")
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 ||
				!strings.EqualFold(filepath.Ext(entry.Name()), ".jsonl") {
				return nil
			}
			fileInfo, err := entry.Info()
			if err != nil {
				collector.addError(path, "inspect Codex session file", err)
				return nil
			}
			if !fileInfo.Mode().IsRegular() || fileInfo.Size() <= 0 {
				return nil
			}
			if fileInfo.Size() > maxCodexSessionFileBytes {
				collector.add(path, "partial", "Codex session file exceeds maximum readable size")
				return nil
			}
			candidates = append(candidates, candidate{
				path: path, size: fileInfo.Size(), modTime: fileInfo.ModTime(),
			})
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, context.Canceled) {
			collector.addError(root, "walk Codex session root", walkErr)
		}
	}
	sort.SliceStable(candidates, func(left, right int) bool {
		if !candidates[left].modTime.Equal(candidates[right].modTime) {
			return candidates[left].modTime.After(candidates[right].modTime)
		}
		return candidates[left].path < candidates[right].path
	})
	result := make([]string, 0, min(len(candidates), maxCodexSessionFiles))
	var total int64
	for _, candidate := range candidates {
		if len(result) >= maxCodexSessionFiles {
			collector.add(
				candidate.path,
				"partial",
				"Codex session file-count budget omitted additional transcripts",
			)
			break
		}
		if total+candidate.size > maxCodexSessionTotalBytes {
			collector.add(
				candidate.path,
				"partial",
				"Codex session byte budget omitted additional transcripts",
			)
			break
		}
		total += candidate.size
		result = append(result, candidate.path)
	}
	return result
}

func parseCodexSessionFile(
	ctx context.Context,
	path string,
) (codexLocalConversationResult, bool) {
	return parseCodexSessionFileWithIssues(ctx, path, nil)
}

func parseCodexSessionFileWithIssues(
	ctx context.Context,
	path string,
	collector *localConversationIssueCollector,
) (codexLocalConversationResult, bool) {
	file, err := os.Open(path)
	if err != nil {
		collector.addError(path, "open Codex session file", err)
		return codexLocalConversationResult{}, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		collector.addError(path, "stat Codex session file", err)
		return codexLocalConversationResult{}, false
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), maxCodexSessionLineBytes)
	builder := newCodexSessionBuilder()
	session := telemetry.AssetLocalSession{
		ID: strings.TrimSuffix(strings.TrimSuffix(
			filepath.Base(path), filepath.Ext(path)), ""),
		Source:        codexLocalConversationKind,
		CaptureSource: "local-app-data",
		UpdatedAt:     info.ModTime().UTC(),
	}
	turns := make(map[string]bool)
	lineNumber := 0
	invalidLines := 0
	for scanner.Scan() {
		lineNumber++
		if lineNumber%256 == 0 && ctx.Err() != nil {
			collector.addError(path, "scan Codex session file", ctx.Err())
			return codexLocalConversationResult{}, false
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event codexLogEvent
		if json.Unmarshal(line, &event) != nil {
			invalidLines++
			continue
		}
		timestamp := parseCodexTimestamp(event.Timestamp)
		if !timestamp.IsZero() {
			if session.CreatedAt.IsZero() || timestamp.Before(session.CreatedAt) {
				session.CreatedAt = timestamp
			}
			if session.UpdatedAt.IsZero() || timestamp.After(session.UpdatedAt) {
				session.UpdatedAt = timestamp
			}
		}
		switch event.Type {
		case "session_meta":
			var payload struct {
				ID     string `json:"id"`
				CWD    string `json:"cwd"`
				Source string `json:"source"`
			}
			if json.Unmarshal(event.Payload, &payload) == nil {
				if id := strings.TrimSpace(payload.ID); id != "" {
					session.ID = id
				}
				session.Workspace = strings.TrimSpace(payload.CWD)
			}
		case "turn_context":
			var payload struct {
				Model  string `json:"model"`
				TurnID string `json:"turn_id"`
			}
			if json.Unmarshal(event.Payload, &payload) == nil {
				if model := strings.TrimSpace(payload.Model); model != "" {
					session.Model = model
				}
				if turnID := strings.TrimSpace(payload.TurnID); turnID != "" {
					turns[turnID] = true
				}
			}
		case "response_item":
			occurrence := strings.TrimSpace(event.Timestamp)
			if occurrence == "" {
				occurrence = fmt.Sprintf("line:%d", lineNumber)
			}
			parseCodexResponseItem(builder, event.Payload, occurrence)
		}
	}
	if err := scanner.Err(); err != nil {
		collector.addError(path, "read Codex session file", err)
	}
	if invalidLines > 0 {
		collector.add(
			path,
			"partial",
			fmt.Sprintf("Codex session file contained %d malformed JSON lines", invalidLines),
		)
	}
	if session.ID == "" || len(builder.visibleMessages) == 0 {
		return codexLocalConversationResult{}, false
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = session.UpdatedAt
	}
	session.Turns = len(turns)
	if session.Turns == 0 {
		session.Turns = 1
	}
	session.UserMessages = builder.userCount
	session.AssistantMessages = builder.assistantCount
	session.ToolCalls = builder.toolCalls
	session.Title = builder.firstUser
	if session.Title == "" {
		session.Title = "ChatGPT Desktop 会话 " + localConversationIDDisplay(session.ID)
	}
	analysis, analysisTruncated := boundLocalConversationAnalysis(
		builder.analysisMessages,
	)
	analysisTruncated = analysisTruncated || builder.analysisDropped
	display := builder.visibleMessages
	bounded := telemetry.BoundAIContentStructureForStorage(&telemetry.AIContentStructure{
		Format:   codexLocalConversationKind,
		Messages: display,
	})
	session.Content = bounded
	session.Truncated = builder.visibleDropped ||
		localConversationStructureTruncated(display, bounded)
	return codexLocalConversationResult{
		Session: session, Analysis: analysis,
		AnalysisTruncated: analysisTruncated,
	}, true
}

func parseCodexResponseItem(
	builder *codexSessionBuilder,
	raw json.RawMessage,
	occurrence string,
) {
	var payload struct {
		Type      string          `json:"type"`
		Role      string          `json:"role"`
		Content   json.RawMessage `json:"content"`
		Summary   json.RawMessage `json:"summary"`
		CallID    string          `json:"call_id"`
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Input     json.RawMessage `json:"input"`
		Output    json.RawMessage `json:"output"`
		IsError   bool            `json:"is_error"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(payload.Type)) {
	case "message":
		role := normalizeCodexRole(payload.Role)
		content := codexContentText(payload.Content)
		if content == "" {
			return
		}
		visible := (role == "user" || role == "assistant") &&
			!isCodexInternalUserContext(role, content)
		builder.add(telemetry.AIMessagePreview{
			Role: role, Content: content,
		}, occurrence, visible, role == "user", role == "assistant")
	case "reasoning":
		content := codexContentText(payload.Content)
		if content == "" {
			content = codexContentText(payload.Summary)
		}
		if content == "" {
			return
		}
		builder.add(telemetry.AIMessagePreview{
			Role: "assistant", Event: "reasoning", Content: content,
		}, occurrence, true, false, false)
	case "function_call", "custom_tool_call":
		callID := strings.TrimSpace(payload.CallID)
		if callID != "" && builder.callIDs[callID] {
			return
		}
		if callID != "" {
			builder.callIDs[callID] = true
		}
		name := strings.TrimSpace(payload.Name)
		if name != "" && callID != "" {
			builder.callNames[callID] = name
		}
		arguments := codexArgumentText(payload.Arguments)
		if arguments == "" {
			arguments = codexArgumentText(payload.Input)
		}
		call := telemetry.AIToolCallDetail{
			ID: callID, Name: name, Arguments: arguments,
		}
		builder.toolCalls++
		builder.add(telemetry.AIMessagePreview{
			Role: "assistant", Event: "tool_use",
			ToolName: name, ToolUseID: callID,
			ToolCalls:       nonEmptyDeepSeekStrings(name),
			ToolCallDetails: []telemetry.AIToolCallDetail{call},
		}, occurrence, true, false, false)
	case "function_call_output", "custom_tool_call_output":
		callID := strings.TrimSpace(payload.CallID)
		content := codexContentText(payload.Output)
		if content == "" && callID == "" {
			return
		}
		builder.add(telemetry.AIMessagePreview{
			Role: "tool", Event: "tool_result", Content: content,
			ToolName: builder.callNames[callID], ToolUseID: callID,
			IsError: payload.IsError,
		}, occurrence, true, false, false)
	}
}

func normalizeCodexRole(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "user", "human":
		return "user"
	case "assistant", "ai", "model":
		return "assistant"
	case "system", "developer":
		return strings.ToLower(strings.TrimSpace(value))
	case "tool", "function":
		return "tool"
	default:
		return "message"
	}
}

func isCodexInternalUserContext(role, content string) bool {
	if role != "user" {
		return false
	}
	trimmed := strings.TrimSpace(content)
	for _, prefix := range []string{
		"<environment_context>",
		"<codex_internal_context",
		"<permissions instructions>",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func codexContentText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return strings.TrimSpace(direct)
	}
	var blocks []codexContentBlock
	if json.Unmarshal(raw, &blocks) == nil {
		parts := make([]string, 0, len(blocks))
		for _, block := range blocks {
			if text := strings.TrimSpace(block.Text); text != "" {
				parts = append(parts, text)
			}
		}
		if len(parts) > 0 {
			return strings.TrimSpace(strings.Join(parts, "\n"))
		}
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) == nil {
		for _, key := range []string{"text", "content", "output", "result"} {
			if value, exists := object[key]; exists {
				if encoded, err := json.Marshal(value); err == nil {
					if text := codexContentText(encoded); text != "" {
						return text
					}
				}
			}
		}
	}
	return trimmed
}

func codexArgumentText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return strings.TrimSpace(direct)
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) == nil {
		return compact.String()
	}
	return trimmed
}

func parseCodexTimestamp(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

func normalizeCodexTitle(value string) string {
	clean := strings.Join(strings.Fields(value), " ")
	if clean == "" {
		return ""
	}
	runes := []rune(clean)
	if len(runes) > maxCodexSessionTitleRunes {
		return string(runes[:maxCodexSessionTitleRunes-1]) + "…"
	}
	return clean
}
