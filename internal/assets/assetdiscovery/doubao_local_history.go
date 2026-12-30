package assetdiscovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"agentic-agent/internal/telemetry"
)

const (
	doubaoAppID                 = "com.bot.neotix.doubao"
	doubaoLocalConversationKind = "doubao-indexeddb"
)

type doubaoLocalConversationAdapter struct{}

func (doubaoLocalConversationAdapter) Name() string {
	return doubaoLocalConversationKind
}

func (doubaoLocalConversationAdapter) Discover(
	ctx context.Context,
	homes []string,
) []localConversationRecord {
	records, _ := (doubaoLocalConversationAdapter{}).DiscoverWithIssues(ctx, homes)
	return records
}

func (doubaoLocalConversationAdapter) DiscoverWithIssues(
	ctx context.Context,
	homes []string,
) ([]localConversationRecord, []localConversationIssue) {
	return (doubaoLocalConversationAdapter{}).discoverForOSWithIssues(
		ctx, homes, runtime.GOOS,
	)
}

func (doubaoLocalConversationAdapter) discoverForOS(
	ctx context.Context,
	homes []string,
	goos string,
) []localConversationRecord {
	records, _ := (doubaoLocalConversationAdapter{}).discoverForOSWithIssues(
		ctx, homes, goos,
	)
	return records
}

func (doubaoLocalConversationAdapter) discoverForOSWithIssues(
	ctx context.Context,
	homes []string,
	goos string,
) ([]localConversationRecord, []localConversationIssue) {
	var records []localConversationRecord
	coverage := newLocalConversationIssueCollector(doubaoLocalConversationKind)
	for _, home := range homes {
		if ctx.Err() != nil {
			coverage.addError(home, "scan Doubao local conversations", ctx.Err())
			break
		}
		for _, directory := range discoverDoubaoIndexedDBDirectoriesWithIssues(
			ctx, home, goos, coverage,
		) {
			doubaoCollector := newDoubaoLocalConversationCollector()
			// A live Chromium database can have a partial final WAL record.
			// scanChromiumIndexedDB keeps every complete record it could read
			// and still returns already observed messages with a diagnostic.
			if scanErr := scanChromiumIndexedDB(
				ctx, directory, doubaoCollector.observe,
			); scanErr != nil {
				coverage.addError(directory, "scan Doubao IndexedDB transcript", scanErr)
			}
			for _, parsed := range doubaoCollector.sessions() {
				records = append(records, localConversationRecord{
					Home:       home,
					AppID:      doubaoAppID,
					AssetNames: []string{"doubao-pro", "豆包专业版", "Doubao", "豆包"},
					Evidence: telemetry.AssetEvidence{
						Channel:    "local_app_data",
						Source:     doubaoLocalConversationKind,
						Path:       directory,
						Proof:      "role-aware conversation messages normalized from the application's IndexedDB transcript",
						Confidence: "confirmed",
					},
					Session:       parsed.Session,
					Analysis:      parsed.Analysis,
					AnalysisTrunc: parsed.AnalysisTruncated,
				})
			}
		}
	}
	return records, coverage.issues
}

func discoverDoubaoIndexedDBDirectories(
	home string,
	goos string,
) []string {
	return discoverDoubaoIndexedDBDirectoriesWithIssues(
		context.Background(), home, goos, nil,
	)
}

func discoverDoubaoIndexedDBDirectoriesWithIssues(
	ctx context.Context,
	home string,
	goos string,
	collector *localConversationIssueCollector,
) []string {
	seen := make(map[string]bool)
	var result []string
	for _, root := range doubaoDataRootsForOS(home, goos) {
		info, err := os.Stat(root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			collector.addError(root, "stat Doubao data root", err)
			continue
		}
		if !info.IsDir() {
			collector.add(root, "partial", "Doubao data root is not a directory")
			continue
		}
		for _, directory := range findChromiumIndexedDBDirectories(
			ctx, root, collector,
		) {
			key := strings.ToLower(filepath.Clean(directory))
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, directory)
		}
	}
	sort.Strings(result)
	return result
}

func doubaoDataRootsForOS(home, goos string) []string {
	home = strings.TrimSpace(home)
	if home == "" {
		return nil
	}
	var roots []string
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "darwin":
		roots = []string{
			filepath.Join(home, "Library", "Containers", "com.bot.neotix.doubao", "Data", "Library", "Application Support", "Doubao"),
			filepath.Join(home, "Library", "Application Support", "Doubao"),
			filepath.Join(home, "Library", "Application Support", "com.bot.neotix.doubao"),
		}
	case "windows":
		roots = []string{
			filepath.Join(home, "AppData", "Roaming", "Doubao"),
			filepath.Join(home, "AppData", "Local", "Doubao", "User Data"),
			filepath.Join(home, "AppData", "Local", "Doubao"),
			filepath.Join(home, "AppData", "Local", "com.bot.neotix.doubao"),
			filepath.Join(home, "AppData", "Local", "ByteDance", "Doubao"),
		}
		for _, pattern := range []string{
			filepath.Join(home, "AppData", "Local", "Packages", "*", "LocalCache", "Roaming", "Doubao"),
			filepath.Join(home, "AppData", "Local", "Packages", "*", "LocalCache", "Local", "Doubao"),
		} {
			matches, _ := filepath.Glob(pattern)
			roots = append(roots, matches...)
		}
	default:
		roots = []string{
			filepath.Join(home, ".config", "Doubao"),
			filepath.Join(home, ".config", "doubao"),
			filepath.Join(home, ".config", "com.bot.neotix.doubao"),
			filepath.Join(home, ".local", "share", "Doubao"),
			filepath.Join(home, ".local", "share", "doubao"),
			filepath.Join(home, ".local", "share", "com.bot.neotix.doubao"),
		}
	}
	roots = append(roots, filepath.Join(home, ".doubao"))
	seen := make(map[string]bool, len(roots))
	result := make([]string, 0, len(roots))
	for _, root := range roots {
		cleaned := filepath.Clean(root)
		key := cleaned
		if strings.EqualFold(goos, "windows") {
			key = strings.ToLower(key)
		}
		if !seen[key] {
			seen[key] = true
			result = append(result, cleaned)
		}
	}
	return result
}

func findChromiumIndexedDBDirectories(
	ctx context.Context,
	root string,
	collector *localConversationIssueCollector,
) []string {
	const maxDepth = 8
	var result []string
	walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if ctx.Err() != nil {
			collector.addError(root, "scan Doubao data root", ctx.Err())
			return ctx.Err()
		}
		if err != nil {
			collector.addError(path, "walk Doubao data root", err)
			if entry != nil && entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry == nil {
			collector.add(path, "partial", "Doubao walk returned no directory entry")
			return nil
		}
		relative, relativeErr := filepath.Rel(root, path)
		if relativeErr != nil {
			collector.addError(path, "resolve Doubao data path", relativeErr)
			return nil
		}
		depth := 0
		if relative != "." {
			depth = len(strings.FieldsFunc(relative, func(character rune) bool {
				return character == '/' || character == '\\'
			}))
		}
		if entry.IsDir() && depth > maxDepth {
			collector.add(path, "partial", "Doubao data directory exceeds maximum scan depth")
			return filepath.SkipDir
		}
		if entry.IsDir() &&
			strings.HasSuffix(strings.ToLower(entry.Name()), ".indexeddb.leveldb") &&
			strings.EqualFold(filepath.Base(filepath.Dir(path)), "IndexedDB") {
			result = append(result, path)
			return filepath.SkipDir
		}
		if entry.IsDir() && depth > 0 && localConversationScanSkipDirectory(entry.Name()) {
			return filepath.SkipDir
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, context.Canceled) {
		collector.addError(root, "walk Doubao data root", walkErr)
	}
	return result
}

func localConversationScanSkipDirectory(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cache", "code cache", "gpucache", "node_modules", "crashpad", "shadercache":
		return true
	default:
		return false
	}
}

type doubaoSerializedToken struct {
	key   string
	tag   byte
	value any
	pos   int
}

type doubaoLocalMessage struct {
	ID         string
	Role       string
	Content    strings.Builder
	Parts      []string
	ToolCalls  []string
	CreatedAt  time.Time
	Sequence   int
	TokenIndex int
}

type doubaoLocalConversationCollector struct {
	messages map[string]map[string]*doubaoLocalMessage
	titles   map[string]string
	times    map[string]time.Time
}

func newDoubaoLocalConversationCollector() *doubaoLocalConversationCollector {
	return &doubaoLocalConversationCollector{
		messages: make(map[string]map[string]*doubaoLocalMessage),
		titles:   make(map[string]string),
		times:    make(map[string]time.Time),
	}
}

func (collector *doubaoLocalConversationCollector) observe(payload []byte) {
	tokens := scanDoubaoSerializedTokens(payload)
	if len(tokens) == 0 {
		return
	}
	if conversationID, title := doubaoConversationTitle(payload, tokens); conversationID != "" && title != "" {
		collector.titles[conversationID] = title
	}
	for _, message := range doubaoMessagesFromTokens(tokens) {
		if message == nil || message.ID == "" || message.Role == "" ||
			len(message.Parts) == 0 || strings.TrimSpace(message.Parts[0]) == "" {
			continue
		}
		conversationID := messageConversationID(tokens, message.TokenIndex)
		if conversationID == "" {
			conversationID = "message-" + message.ID
		}
		messages := collector.messages[conversationID]
		if messages == nil {
			messages = make(map[string]*doubaoLocalMessage)
			collector.messages[conversationID] = messages
		}
		previous := messages[message.ID]
		if previous == nil || preferDoubaoMessage(message, previous) {
			messages[message.ID] = message
		}
		if !message.CreatedAt.IsZero() {
			if previousTime := collector.times[conversationID]; previousTime.IsZero() ||
				message.CreatedAt.After(previousTime) {
				collector.times[conversationID] = message.CreatedAt
			}
		}
	}
}

type doubaoLocalConversationResult struct {
	Session           telemetry.AssetLocalSession
	Analysis          []telemetry.AIMessagePreview
	AnalysisTruncated bool
}

func (collector *doubaoLocalConversationCollector) sessions() []doubaoLocalConversationResult {
	result := make([]doubaoLocalConversationResult, 0, len(collector.messages))
	for conversationID, messageMap := range collector.messages {
		messages := make([]*doubaoLocalMessage, 0, len(messageMap))
		for _, message := range messageMap {
			messages = append(messages, message)
		}
		sort.SliceStable(messages, func(left, right int) bool {
			leftTime, rightTime := messages[left].CreatedAt, messages[right].CreatedAt
			if !leftTime.Equal(rightTime) {
				if leftTime.IsZero() {
					return false
				}
				if rightTime.IsZero() {
					return true
				}
				return leftTime.Before(rightTime)
			}
			return messages[left].Sequence < messages[right].Sequence
		})
		normalized := make([]telemetry.AIMessagePreview, 0, len(messages))
		userMessages, assistantMessages, toolCalls := 0, 0, 0
		var createdAt, updatedAt time.Time
		for _, message := range messages {
			content := strings.TrimSpace(strings.Join(message.Parts, "\n"))
			if content == "" && len(message.ToolCalls) == 0 {
				continue
			}
			normalized = append(normalized, telemetry.AIMessagePreview{
				Role: message.Role, Content: content,
				ToolCalls: append([]string(nil), message.ToolCalls...),
			})
			toolCalls += len(message.ToolCalls)
			switch message.Role {
			case "user":
				userMessages++
			case "assistant":
				assistantMessages++
			}
			if !message.CreatedAt.IsZero() {
				if createdAt.IsZero() || message.CreatedAt.Before(createdAt) {
					createdAt = message.CreatedAt
				}
				if updatedAt.IsZero() || message.CreatedAt.After(updatedAt) {
					updatedAt = message.CreatedAt
				}
			}
		}
		if len(normalized) == 0 {
			continue
		}
		analysis, analysisTruncated := boundLocalConversationAnalysis(normalized)
		bounded := telemetry.BoundAIContentStructureForStorage(&telemetry.AIContentStructure{
			Format:   doubaoLocalConversationKind,
			Messages: normalized,
		})
		title := collector.titles[conversationID]
		if title == "" {
			title = "豆包会话 " + localConversationIDDisplay(conversationID)
		}
		turns := min(userMessages, assistantMessages)
		if turns == 0 && (userMessages > 0 || assistantMessages > 0) {
			turns = 1
		}
		result = append(result, doubaoLocalConversationResult{
			Analysis:          analysis,
			AnalysisTruncated: analysisTruncated,
			Session: telemetry.AssetLocalSession{
				ID:                conversationID,
				Title:             title,
				Source:            doubaoLocalConversationKind,
				CaptureSource:     "local-app-data",
				CreatedAt:         createdAt,
				UpdatedAt:         updatedAt,
				Turns:             turns,
				UserMessages:      userMessages,
				AssistantMessages: assistantMessages,
				ToolCalls:         toolCalls,
				Content:           bounded,
				Truncated:         localConversationStructureTruncated(normalized, bounded),
			},
		})
	}
	sort.Slice(result, func(left, right int) bool {
		if !result[left].Session.UpdatedAt.Equal(result[right].Session.UpdatedAt) {
			return result[left].Session.UpdatedAt.After(result[right].Session.UpdatedAt)
		}
		return result[left].Session.ID < result[right].Session.ID
	})
	if len(result) > maxLocalConversationSessionsPerAsset {
		result = result[:maxLocalConversationSessionsPerAsset]
	}
	return result
}

func localConversationStructureTruncated(
	full []telemetry.AIMessagePreview,
	bounded *telemetry.AIContentStructure,
) bool {
	if bounded == nil || len(bounded.Messages) != len(full) {
		return true
	}
	for _, message := range bounded.Messages {
		if message.Truncated {
			return true
		}
	}
	return false
}

func localConversationIDDisplay(id string) string {
	id = strings.TrimPrefix(strings.TrimSpace(id), "local_")
	if len(id) > 8 {
		return id[len(id)-8:]
	}
	if id == "" {
		return "未知"
	}
	return id
}

func preferDoubaoMessage(incoming, existing *doubaoLocalMessage) bool {
	if incoming == nil {
		return false
	}
	if existing == nil {
		return true
	}
	incomingText := strings.Join(incoming.Parts, "\n")
	existingText := strings.Join(existing.Parts, "\n")
	if strings.HasPrefix(incomingText, existingText) {
		return len(incomingText) >= len(existingText)
	}
	if incoming.CreatedAt.After(existing.CreatedAt) {
		return true
	}
	return len(incomingText) > len(existingText)
}

func doubaoMessagesFromTokens(tokens []doubaoSerializedToken) []*doubaoLocalMessage {
	result := make([]*doubaoLocalMessage, 0, 4)
	for index, token := range tokens {
		if token.key != "user_type" {
			continue
		}
		userType, ok := token.value.(int32)
		if !ok || userType < 0 || userType > 2 {
			continue
		}
		messageID := ""
		for previous := index - 1; previous >= 0; previous-- {
			gap := token.pos - tokens[previous].pos
			if gap <= 0 {
				continue
			}
			if gap > 4096 {
				break
			}
			if tokens[previous].key == "message_id" ||
				tokens[previous].key == "local_message_id" {
				if value, stringOK := tokens[previous].value.(string); stringOK &&
					strings.TrimSpace(value) != "" {
					messageID = strings.TrimSpace(value)
					break
				}
			}
		}
		if messageID == "" {
			continue
		}
		end := len(tokens)
		for next := index + 1; next < len(tokens); next++ {
			if tokens[next].pos-token.pos > 64<<10 {
				end = next
				break
			}
			if tokens[next].key == "user_type" {
				end = next
				break
			}
		}
		parts, toolCalls, _ := doubaoMessageText(tokens[index+1 : end])
		if len(parts) == 0 && len(toolCalls) == 0 {
			continue
		}
		role := "assistant"
		if userType == 1 {
			role = "user"
		}
		message := &doubaoLocalMessage{
			ID: messageID, Role: role, Parts: parts, ToolCalls: toolCalls,
			Sequence: index, TokenIndex: index,
		}
		if timestamp := doubaoNearestTime(tokens, index); !timestamp.IsZero() {
			message.CreatedAt = timestamp
		}
		result = append(result, message)
	}
	return result
}

func doubaoMessageText(tokens []doubaoSerializedToken) ([]string, []string, bool) {
	var parts []string
	activeBlock := ""
	finished := false
	for _, token := range tokens {
		switch token.key {
		case "text_block", "reasoning_block", "code_block":
			activeBlock = token.key
		case "search_query_result_block":
			activeBlock = ""
		case "text", "code":
			if activeBlock == "" {
				continue
			}
			if text, ok := token.value.(string); ok && strings.TrimSpace(text) != "" {
				parts = append(parts, text)
			}
			activeBlock = ""
		case "is_finish":
			switch value := token.value.(type) {
			case bool:
				finished = finished || value
			case string:
				finished = finished || value == "1" || strings.EqualFold(value, "true")
			}
		case "content_block", "content_blocks_v2":
			activeBlock = ""
		}
	}
	return parts, doubaoSearchToolCalls(tokens), finished
}

type doubaoSearchToolCall struct {
	Tool        string `json:"tool"`
	Summary     string `json:"summary,omitempty"`
	SearchID    string `json:"search_id,omitempty"`
	ResultCount int    `json:"result_count,omitempty"`
}

// doubaoSearchToolCalls converts the app's typed web-search result block into
// the same tool-call argument representation used by local MITM sessions.
// The block is only accepted after the validated message envelope has been
// established; generic text containing "search" never creates a tool call.
func doubaoSearchToolCalls(tokens []doubaoSerializedToken) []string {
	var result []string
	for index, token := range tokens {
		if token.key != "search_query_result_block" {
			continue
		}
		call := doubaoSearchToolCall{Tool: "web_search"}
		for next := index + 1; next < len(tokens); next++ {
			candidate := tokens[next]
			if candidate.key == "search_query_result_block" {
				break
			}
			switch candidate.key {
			case "summary":
				if call.Summary == "" {
					call.Summary, _ = candidate.value.(string)
				}
			case "search_id":
				if call.SearchID == "" {
					call.SearchID, _ = candidate.value.(string)
				}
			case "text_card":
				call.ResultCount++
			}
		}
		if encoded, err := json.Marshal(call); err == nil {
			result = append(result, string(encoded))
		}
	}
	return result
}

func doubaoNearestTime(
	tokens []doubaoSerializedToken,
	candidateIndex int,
) time.Time {
	candidatePosition := tokens[candidateIndex].pos
	bestDistance := 4096 + 1
	var result time.Time
	for index, token := range tokens {
		if token.key != "create_time" {
			continue
		}
		value, ok := token.value.(float64)
		if !ok || value < 1e12 || value > 4e12 {
			continue
		}
		distance := token.pos - candidatePosition
		if index < candidateIndex {
			distance = -distance
		}
		if distance < 0 {
			distance = -distance
		}
		if distance <= bestDistance {
			bestDistance = distance
			if millis := int64(value); millis > 0 {
				result = time.UnixMilli(millis).UTC()
			}
		}
	}
	return result
}

func messageConversationID(
	tokens []doubaoSerializedToken,
	candidateIndex int,
) string {
	if candidateIndex < 0 || candidateIndex >= len(tokens) {
		return ""
	}
	position := tokens[candidateIndex].pos
	bestDistance := 64<<10 + 1
	best := ""
	fallback := ""
	fallbackDistance := bestDistance
	for _, token := range tokens {
		if token.key != "conversation_id" && token.key != "_id" &&
			token.key != "local_conversation_id" {
			continue
		}
		value, ok := token.value.(string)
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		distance := token.pos - position
		if distance < 0 {
			distance = -distance
		}
		if distance > 64<<10 {
			continue
		}
		if doubaoConversationIdentifier(value) {
			if distance < bestDistance {
				bestDistance = distance
				best = value
			}
		} else if token.key == "local_conversation_id" && distance < fallbackDistance {
			fallbackDistance = distance
			fallback = value
		}
	}
	if best != "" {
		return best
	}
	return fallback
}

func doubaoConversationIdentifier(value string) bool {
	if len(value) < 8 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func doubaoConversationTitle(
	payload []byte,
	tokens []doubaoSerializedToken,
) (string, string) {
	id := ""
	title := ""
	creator := false
	presentation := false
	for _, token := range tokens {
		switch token.key {
		case "_id", "conversation_id":
			value, ok := token.value.(string)
			if ok && doubaoConversationIdentifier(strings.TrimSpace(value)) {
				id = strings.TrimSpace(value)
			}
		case "name":
			value, ok := token.value.(string)
			if ok {
				value = strings.TrimSpace(value)
				if len(value) > 0 && len(value) <= 256 {
					title = value
				}
			}
		case "creator":
			creator = true
		case "image", "conversation_type":
			presentation = true
		}
	}
	if id == "" {
		id = doubaoRawSerializedOneByteField(payload, "_id")
	}
	if title == "" {
		title = doubaoRawSerializedOneByteField(payload, "name")
	}
	// A V8-serialized message embeds many small metadata objects that can also
	// contain "name", "image", and "_id" strings. Only treat the transcript as
	// a conversation title record when its own conversation-shape fields are
	// present together; otherwise an unrelated permission or tool label would
	// become the user-visible session title.
	if id == "" || title == "" || !creator || !presentation {
		return "", ""
	}
	return id, title
}

func doubaoRawSerializedOneByteField(payload []byte, key string) string {
	pattern := append([]byte(key), '"')
	searchFrom := 0
	for searchFrom < len(payload) {
		index := bytes.Index(payload[searchFrom:], pattern)
		if index < 0 {
			return ""
		}
		position := searchFrom + index + len(pattern)
		length, next, ok := readLocalVarint(payload, position)
		if ok && length > 0 && length <= 256 && next+int(length) <= len(payload) {
			raw := payload[next : next+int(length)]
			printable := true
			for _, value := range raw {
				if value < 0x20 || value == 0x7f {
					printable = false
					break
				}
			}
			if printable {
				return string(raw)
			}
		}
		searchFrom = position
	}
	return ""
}

func scanDoubaoSerializedTokens(data []byte) []doubaoSerializedToken {
	result := make([]doubaoSerializedToken, 0, 64)
	for position := 0; position < len(data); {
		keyLength, next, ok := readLocalVarint(data, position)
		if !ok || keyLength == 0 || keyLength > 64 || next+int(keyLength) > len(data) {
			position++
			continue
		}
		keyBytes := data[next : next+int(keyLength)]
		key := string(keyBytes)
		if !doubaoSerializedKey(key) {
			position++
			continue
		}
		valuePosition := next + int(keyLength)
		for valuePosition < len(data) && data[valuePosition] == 0 {
			valuePosition++
		}
		value, tag, end, ok := doubaoSerializedValue(data, valuePosition)
		if !ok {
			position = next
			continue
		}
		result = append(result, doubaoSerializedToken{
			key: key, tag: tag, value: value, pos: position,
		})
		position = end
	}
	return result
}

func doubaoSerializedKey(key string) bool {
	switch key {
	case "_id", "conversation_id", "local_conversation_id", "message_id",
		"local_message_id", "user_type", "sender_id", "role", "create_time",
		"update_time", "content_block", "content_blocks_v2", "text_block",
		"reasoning_block", "code_block", "text", "code", "tts_content", "name",
		"is_finish", "creator", "image", "conversation_type", "createTime",
		"search_query_result_block", "summary", "results", "text_card", "search_id":
		return true
	default:
		return false
	}
}

func doubaoSerializedValue(
	data []byte,
	offset int,
) (any, byte, int, bool) {
	if offset >= len(data) {
		return nil, 0, offset, false
	}
	tag := data[offset]
	position := offset + 1
	switch tag {
	case '_', '0':
		return nil, tag, position, true
	case 'T':
		return true, tag, position, true
	case 'F':
		return false, tag, position, true
	case 'I':
		raw, next, ok := readLocalVarint(data, position)
		value := int32(raw>>1) ^ -int32(raw&1)
		return value, tag, next, ok
	case 'U':
		raw, next, ok := readLocalVarint(data, position)
		return uint32(raw), tag, next, ok
	case 'N':
		if position+8 > len(data) {
			return nil, tag, position, false
		}
		value := math.Float64frombits(binary.LittleEndian.Uint64(data[position:]))
		return value, tag, position + 8, true
	case 'S', '"':
		length, next, ok := readLocalVarint(data, position)
		if !ok || length > 1<<20 || next+int(length) > len(data) {
			return nil, tag, position, false
		}
		raw := data[next : next+int(length)]
		if tag == 'S' {
			return string(raw), tag, next + int(length), true
		}
		runes := make([]rune, len(raw))
		for index, value := range raw {
			runes[index] = rune(value)
		}
		return string(runes), tag, next + int(length), true
	case 'c':
		length, next, ok := readLocalVarint(data, position)
		// Chromium's V8 value serializer stores the byte length for a
		// two-byte string. Decode exactly that byte span, then split it into
		// UTF-16 code units; treating it as a code-unit count reads into the
		// following serialized fields and appends unrelated binary text.
		if !ok || length%2 != 0 || length > 2<<20 ||
			length > uint64(len(data)-next) {
			return nil, tag, position, false
		}
		unitCount := int(length / 2)
		units := make([]uint16, unitCount)
		for index := range units {
			units[index] = binary.LittleEndian.Uint16(data[next+index*2:])
		}
		return string(utf16.Decode(units)), tag, next + int(length), true
	case 'o', 'A', '{', '$', 'a', '@':
		return nil, tag, position, true
	default:
		return nil, tag, position, false
	}
}
