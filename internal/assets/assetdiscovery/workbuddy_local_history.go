package assetdiscovery

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/telemetry"
)

const (
	workBuddyAppID                 = "com.tencent.workbuddy.mac"
	workBuddyGenericAppID          = "com.tencent.workbuddy"
	workBuddyLocalConversationKind = "workbuddy-session-jsonl"
	maxWorkBuddySessionFiles       = 256
	maxWorkBuddySessionFileBytes   = 64 << 20
	maxWorkBuddySessionLineBytes   = 8 << 20
	maxWorkBuddySessionTotalBytes  = 128 << 20
)

type workBuddyLocalConversationAdapter struct{}

func (workBuddyLocalConversationAdapter) Name() string {
	return workBuddyLocalConversationKind
}

func (workBuddyLocalConversationAdapter) Discover(
	ctx context.Context,
	homes []string,
) []localConversationRecord {
	records, _ := (workBuddyLocalConversationAdapter{}).DiscoverWithIssues(ctx, homes)
	return records
}

func (workBuddyLocalConversationAdapter) DiscoverWithIssues(
	ctx context.Context,
	homes []string,
) ([]localConversationRecord, []localConversationIssue) {
	return (workBuddyLocalConversationAdapter{}).discoverForOSWithIssues(
		ctx, homes, runtime.GOOS,
	)
}

func (workBuddyLocalConversationAdapter) discoverForOS(
	ctx context.Context,
	homes []string,
	goos string,
) []localConversationRecord {
	records, _ := (workBuddyLocalConversationAdapter{}).discoverForOSWithIssues(
		ctx, homes, goos,
	)
	return records
}

func (workBuddyLocalConversationAdapter) discoverForOSWithIssues(
	ctx context.Context,
	homes []string,
	goos string,
) ([]localConversationRecord, []localConversationIssue) {
	var records []localConversationRecord
	collector := newLocalConversationIssueCollector(workBuddyLocalConversationKind)
	for _, home := range homes {
		if ctx.Err() != nil {
			collector.addError(home, "scan WorkBuddy local conversations", ctx.Err())
			break
		}
		files, _ := discoverWorkBuddySessionFilesWithIssues(
			ctx, home, goos, collector,
		)
		if len(files) > maxWorkBuddySessionFiles {
			collector.add(
				home,
				"partial",
				fmt.Sprintf("WorkBuddy session file-count budget retained %d and omitted %d", maxWorkBuddySessionFiles, len(files)-maxWorkBuddySessionFiles),
			)
			files = files[:maxWorkBuddySessionFiles]
		}
		readBytes := int64(0)
		for _, path := range files {
			if ctx.Err() != nil {
				collector.addError(home, "scan WorkBuddy sessions", ctx.Err())
				break
			}
			if readBytes >= maxWorkBuddySessionTotalBytes {
				collector.add(
					path,
					"partial",
					"WorkBuddy session byte budget omitted additional transcripts",
				)
				break
			}
			remaining := maxWorkBuddySessionTotalBytes - readBytes
			parsed, read, ok := parseWorkBuddySessionFileWithIssues(
				ctx, path, remaining, collector,
			)
			readBytes += read
			if !ok {
				continue
			}
			parsed.Home = home
			if !strings.EqualFold(goos, "darwin") {
				parsed.AppID = workBuddyGenericAppID
			}
			records = append(records, parsed)
		}
	}
	return records, collector.issues
}

func discoverWorkBuddySessionFiles(
	ctx context.Context,
	home, goos string,
) ([]string, int64) {
	return discoverWorkBuddySessionFilesWithIssues(ctx, home, goos, nil)
}

func discoverWorkBuddySessionFilesWithIssues(
	ctx context.Context,
	home, goos string,
	collector *localConversationIssueCollector,
) ([]string, int64) {
	seenDirectories := make(map[string]bool)
	type candidate struct {
		path    string
		modTime time.Time
	}
	var candidates []candidate
	var totalBytes int64
	for _, root := range workBuddyProjectRoots(home, goos) {
		root = filepath.Clean(root)
		key := root
		if strings.EqualFold(goos, "windows") {
			key = strings.ToLower(key)
		}
		if seenDirectories[key] {
			continue
		}
		seenDirectories[key] = true
		info, err := os.Stat(root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			collector.addError(root, "stat WorkBuddy project root", err)
			continue
		}
		if !info.IsDir() {
			collector.add(root, "partial", "WorkBuddy project root is not a directory")
			continue
		}
		const maxDepth = 8
		walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if ctx.Err() != nil {
				collector.addError(root, "scan WorkBuddy project root", ctx.Err())
				return ctx.Err()
			}
			if err != nil {
				collector.addError(path, "walk WorkBuddy project root", err)
				if entry != nil && entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if entry == nil {
				collector.add(path, "partial", "WorkBuddy walk returned no directory entry")
				return nil
			}
			relative, relativeErr := filepath.Rel(root, path)
			if relativeErr != nil {
				collector.addError(path, "resolve WorkBuddy project path", relativeErr)
				return nil
			}
			depth := 0
			if relative != "." {
				depth = len(strings.FieldsFunc(relative, func(character rune) bool {
					return character == '/' || character == '\\'
				}))
			}
			if entry.IsDir() {
				if depth > maxDepth {
					collector.add(path, "partial", "WorkBuddy project directory exceeds maximum scan depth")
					return filepath.SkipDir
				}
				if depth > 0 && localConversationScanSkipDirectory(entry.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 ||
				!strings.EqualFold(filepath.Ext(entry.Name()), ".jsonl") {
				return nil
			}
			info, statErr := entry.Info()
			if statErr != nil {
				collector.addError(path, "inspect WorkBuddy session file", statErr)
				return nil
			}
			if !info.Mode().IsRegular() || info.Size() <= 0 {
				return nil
			}
			if info.Size() > maxWorkBuddySessionFileBytes {
				collector.add(path, "partial", "WorkBuddy session file exceeds maximum readable size")
				return nil
			}
			totalBytes += info.Size()
			candidates = append(candidates, candidate{
				path: path, modTime: info.ModTime(),
			})
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, context.Canceled) {
			collector.addError(root, "walk WorkBuddy project root", walkErr)
		}
	}
	sort.Slice(candidates, func(left, right int) bool {
		if !candidates[left].modTime.Equal(candidates[right].modTime) {
			return candidates[left].modTime.After(candidates[right].modTime)
		}
		return candidates[left].path < candidates[right].path
	})
	paths := make([]string, 0, len(candidates))
	for _, item := range candidates {
		paths = append(paths, item.path)
	}
	return paths, totalBytes
}

func workBuddyProjectRoots(home, goos string) []string {
	home = strings.TrimSpace(home)
	if home == "" {
		return nil
	}
	roots := []string{
		filepath.Join(home, ".workbuddy", "projects"),
	}
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "darwin":
		roots = append(roots, filepath.Join(
			home, "Library", "Application Support", "WorkBuddy", "projects",
		))
	case "windows":
		roots = append(roots,
			filepath.Join(home, "AppData", "Roaming", "WorkBuddy", "projects"),
			filepath.Join(home, "AppData", "Local", "WorkBuddy", "projects"),
		)
	default:
		roots = append(roots,
			filepath.Join(home, ".config", "WorkBuddy", "projects"),
			filepath.Join(home, ".local", "share", "WorkBuddy", "projects"),
		)
	}
	seen := make(map[string]bool)
	result := make([]string, 0, len(roots))
	for _, root := range roots {
		clean := filepath.Clean(root)
		key := clean
		if strings.EqualFold(goos, "windows") {
			key = strings.ToLower(key)
		}
		if !seen[key] {
			seen[key] = true
			result = append(result, clean)
		}
	}
	return result
}

type workBuddySessionEvent struct {
	Type         string          `json:"type"`
	ID           string          `json:"id"`
	SessionID    string          `json:"sessionId"`
	Role         string          `json:"role"`
	Timestamp    json.RawMessage `json:"timestamp"`
	CreatedAt    json.RawMessage `json:"createdAt"`
	UpdatedAt    json.RawMessage `json:"updatedAt"`
	CWD          string          `json:"cwd"`
	Status       string          `json:"status"`
	Model        string          `json:"model"`
	AITitle      string          `json:"aiTitle"`
	Content      json.RawMessage `json:"content"`
	RawContent   json.RawMessage `json:"rawContent"`
	ProviderData struct {
		Model            string `json:"model"`
		RequestModelName string `json:"requestModelName"`
	} `json:"providerData"`
}

type workBuddyMessageRecord struct {
	message   telemetry.AIMessagePreview
	timestamp time.Time
	order     int
	visible   bool
}

func parseWorkBuddySessionFile(
	ctx context.Context,
	path string,
	budget int64,
) (localConversationRecord, int64, bool) {
	return parseWorkBuddySessionFileWithIssues(ctx, path, budget, nil)
}

func parseWorkBuddySessionFileWithIssues(
	ctx context.Context,
	path string,
	budget int64,
	collector *localConversationIssueCollector,
) (localConversationRecord, int64, bool) {
	file, err := os.Open(path)
	if err != nil {
		collector.addError(path, "open WorkBuddy session file", err)
		return localConversationRecord{}, 0, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		collector.addError(path, "stat WorkBuddy session file", err)
		return localConversationRecord{}, 0, false
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return localConversationRecord{}, 0, false
	}
	if info.Size() > budget {
		collector.add(
			path,
			"partial",
			"WorkBuddy session file exceeds the remaining readable byte budget",
		)
		return localConversationRecord{}, 0, false
	}
	fallbackTime := info.ModTime().UTC()
	fallbackID := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	byID := make(map[string]workBuddyMessageRecord)
	sessionID := ""
	title := ""
	workspace := ""
	model := ""
	var created, updated time.Time
	order := 0
	sawConversation := false
	limited := &io.LimitedReader{R: file, N: budget}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 64<<10), maxWorkBuddySessionLineBytes)
	invalidLines := 0
	for scanner.Scan() {
		order++
		if order%256 == 0 && ctx.Err() != nil {
			collector.addError(path, "scan WorkBuddy session file", ctx.Err())
			return localConversationRecord{}, budget - limited.N, false
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event workBuddySessionEvent
		if json.Unmarshal([]byte(line), &event) != nil {
			invalidLines++
			continue
		}
		if event.SessionID != "" {
			sessionID = event.SessionID
		}
		if event.CWD != "" {
			workspace = event.CWD
		}
		if timestamp := workBuddyEventTime(event.Timestamp); !timestamp.IsZero() {
			if created.IsZero() || timestamp.Before(created) {
				created = timestamp
			}
			if timestamp.After(updated) {
				updated = timestamp
			}
		} else if timestamp := workBuddyEventTime(event.CreatedAt); !timestamp.IsZero() {
			if created.IsZero() || timestamp.Before(created) {
				created = timestamp
			}
		}
		if timestamp := workBuddyEventTime(event.UpdatedAt); !timestamp.IsZero() &&
			timestamp.After(updated) {
			updated = timestamp
		}
		switch strings.ToLower(strings.TrimSpace(event.Type)) {
		case "ai-title":
			if value := strings.TrimSpace(event.AITitle); value != "" {
				title = value
			}
			continue
		case "message", "reasoning":
		default:
			continue
		}
		role := normalizeWorkBuddyRole(event.Role)
		visible := true
		eventName := ""
		if strings.EqualFold(event.Type, "reasoning") {
			role = "assistant"
			visible = false
			eventName = "reasoning"
		}
		if role == "" || (strings.EqualFold(event.Status, "pending") ||
			strings.EqualFold(event.Status, "running")) {
			continue
		}
		text, calls, details := workBuddyContent(event.Content, event.RawContent)
		if text == "" && len(calls) == 0 {
			continue
		}
		messageID := strings.TrimSpace(event.ID)
		if messageID == "" {
			messageID = fmt.Sprintf("%s:%d", fallbackID, order)
		}
		message := telemetry.AIMessagePreview{
			Role: role, Event: eventName, Content: text, ToolCalls: calls,
			ToolCallDetails: details,
		}
		messageTime := workBuddyEventTime(event.Timestamp)
		previous, exists := byID[messageID]
		if !exists || preferWorkBuddyMessage(message, messageTime, previous.message) {
			byID[messageID] = workBuddyMessageRecord{
				message: message, timestamp: messageTime,
				order: order, visible: visible,
			}
		}
		sawConversation = true
		if model == "" {
			model = strings.TrimSpace(event.ProviderData.RequestModelName)
		}
		if model == "" {
			model = strings.TrimSpace(event.ProviderData.Model)
		}
		if model == "" {
			model = strings.TrimSpace(event.Model)
		}
	}
	if err := scanner.Err(); err != nil {
		collector.addError(path, "read WorkBuddy session file", err)
	}
	if ctx.Err() != nil {
		collector.addError(path, "scan WorkBuddy session file", ctx.Err())
	}
	if invalidLines > 0 {
		collector.add(
			path,
			"partial",
			fmt.Sprintf("WorkBuddy session file contained %d malformed JSON lines", invalidLines),
		)
	}
	if !sawConversation || len(byID) == 0 {
		return localConversationRecord{}, budget - limited.N, false
	}
	if sessionID == "" {
		sessionID = fallbackID
	}
	messages := make([]workBuddyMessageRecord, 0, len(byID))
	for _, message := range byID {
		messages = append(messages, message)
	}
	sort.SliceStable(messages, func(left, right int) bool {
		if !messages[left].timestamp.Equal(messages[right].timestamp) {
			if messages[left].timestamp.IsZero() {
				return false
			}
			if messages[right].timestamp.IsZero() {
				return true
			}
			return messages[left].timestamp.Before(messages[right].timestamp)
		}
		return messages[left].order < messages[right].order
	})
	analysisMessages := make([]telemetry.AIMessagePreview, 0, len(messages))
	normalized := make([]telemetry.AIMessagePreview, 0, len(messages))
	userMessages, assistantMessages, toolCalls := 0, 0, 0
	for _, item := range messages {
		message := item.message
		message.Content = strings.TrimSpace(message.Content)
		if message.Content == "" && len(message.ToolCalls) == 0 {
			continue
		}
		if len(analysisMessages) > 0 {
			previous := analysisMessages[len(analysisMessages)-1]
			if previous.Role == message.Role &&
				previous.Event == message.Event &&
				previous.Content == message.Content {
				continue
			}
		}
		analysisMessages = append(analysisMessages, message)
		if !item.visible {
			continue
		}
		if len(normalized) > 0 {
			previous := normalized[len(normalized)-1]
			if previous.Role == message.Role &&
				previous.Event == message.Event &&
				previous.Content == message.Content {
				continue
			}
		}
		normalized = append(normalized, message)
		switch message.Role {
		case "user":
			userMessages++
		case "assistant":
			assistantMessages++
		}
		toolCalls += len(message.ToolCalls)
	}
	if len(normalized) == 0 {
		return localConversationRecord{}, budget - limited.N, false
	}
	if created.IsZero() {
		created = fallbackTime
	}
	if updated.IsZero() {
		updated = fallbackTime
	}
	if title == "" {
		title = "WorkBuddy 会话 " + localConversationIDDisplay(sessionID)
	}
	analysis, analysisTruncated := boundLocalConversationAnalysis(analysisMessages)
	bounded := telemetry.BoundAIContentStructureForStorage(&telemetry.AIContentStructure{
		Format:   workBuddyLocalConversationKind,
		Messages: normalized,
	})
	session := telemetry.AssetLocalSession{
		ID:                sessionID,
		Title:             title,
		Source:            workBuddyLocalConversationKind,
		CaptureSource:     "local-app-data",
		Workspace:         workspace,
		Model:             model,
		CreatedAt:         created,
		UpdatedAt:         updated,
		Turns:             min(userMessages, assistantMessages),
		UserMessages:      userMessages,
		AssistantMessages: assistantMessages,
		ToolCalls:         toolCalls,
		Content:           bounded,
		Truncated:         localConversationStructureTruncated(normalized, bounded),
	}
	if session.Turns == 0 {
		session.Turns = 1
	}
	return localConversationRecord{
		AppID:      workBuddyAppID,
		AssetNames: []string{"workbuddy", "WorkBuddy"},
		Evidence: telemetry.AssetEvidence{
			Channel:    "local_app_data",
			Source:     workBuddyLocalConversationKind,
			Path:       path,
			Proof:      "role-aware conversation messages normalized from WorkBuddy's local JSONL transcript",
			Confidence: "confirmed",
		},
		Session:       session,
		Analysis:      analysis,
		AnalysisTrunc: analysisTruncated,
	}, budget - limited.N, true
}

func workBuddyEventTime(raw json.RawMessage) time.Time {
	value := strings.TrimSpace(string(raw))
	if value == "" || value == "null" {
		return time.Time{}
	}
	var millis int64
	if json.Unmarshal(raw, &millis) == nil && millis > 0 {
		if millis < 10_000_000_000 {
			millis *= 1000
		}
		return time.UnixMilli(millis).UTC()
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(text)); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

func normalizeWorkBuddyRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "user", "human":
		return "user"
	case "assistant", "ai", "model":
		return "assistant"
	case "system", "developer", "tool", "function":
		return strings.ToLower(strings.TrimSpace(role))
	default:
		return ""
	}
}

func workBuddyContent(content, rawContent json.RawMessage) (string, []string, []telemetry.AIToolCallDetail) {
	text, calls, details := workBuddyContentValue(content)
	if text == "" && len(calls) == 0 {
		text, calls, details = workBuddyContentValue(rawContent)
	}
	return text, calls, details
}

func workBuddyContentValue(raw json.RawMessage) (string, []string, []telemetry.AIToolCallDetail) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil, nil
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return strings.TrimSpace(direct), nil, nil
	}
	var blocks []map[string]json.RawMessage
	if json.Unmarshal(raw, &blocks) != nil {
		return "", nil, nil
	}
	var textParts []string
	var calls []string
	var details []telemetry.AIToolCallDetail
	for _, block := range blocks {
		var kind string
		_ = json.Unmarshal(block["type"], &kind)
		kind = strings.ToLower(strings.TrimSpace(kind))
		var text string
		for _, key := range []string{"text", "content", "output_text"} {
			if rawText, found := block[key]; found &&
				json.Unmarshal(rawText, &text) == nil && strings.TrimSpace(text) != "" {
				break
			}
		}
		switch kind {
		case "reasoning_text", "reasoning", "input_text", "output_text", "text",
			"thinking", "summary_text":
			if strings.TrimSpace(text) != "" {
				textParts = append(textParts, text)
			}
		case "tool_use", "function_call", "tool_call":
			arguments := block["input"]
			if len(arguments) == 0 {
				arguments = block["arguments"]
			}
			if len(arguments) > 0 && strings.TrimSpace(string(arguments)) != "null" {
				encoded := strings.TrimSpace(string(arguments))
				calls = append(calls, encoded)
				var id, name string
				_ = json.Unmarshal(block["id"], &id)
				_ = json.Unmarshal(block["call_id"], &id)
				_ = json.Unmarshal(block["name"], &name)
				_ = json.Unmarshal(block["tool_name"], &name)
				details = append(details, telemetry.AIToolCallDetail{
					ID: strings.TrimSpace(id), Name: strings.TrimSpace(name),
					Arguments: encoded,
				})
			}
		case "tool_result":
			if strings.TrimSpace(text) != "" {
				textParts = append(textParts, text)
			}
		}
	}
	return strings.TrimSpace(strings.Join(textParts, "\n")), calls, details
}

func preferWorkBuddyMessage(
	incoming telemetry.AIMessagePreview,
	incomingTime time.Time,
	existing telemetry.AIMessagePreview,
) bool {
	if strings.HasPrefix(incoming.Content, existing.Content) {
		return len(incoming.Content) >= len(existing.Content)
	}
	if !incomingTime.IsZero() {
		return true
	}
	return len(incoming.Content) > len(existing.Content)
}
