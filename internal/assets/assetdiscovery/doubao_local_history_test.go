package assetdiscovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/comparer"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"

	"agentic-agent/internal/telemetry"
)

func TestDoubaoIndexedDBAdapterNormalizesTranscriptAcrossPlatforms(t *testing.T) {
	const (
		conversationID = "38461262049928194"
		title          = "本地会话捕获验证"
		userText       = "请检查这条用户消息"
		assistantText  = "这是助手回复"
	)
	createdAt := time.Date(2026, 12, 20, 4, 10, 0, 0, time.UTC)
	updatedAt := createdAt.Add(2 * time.Second)
	payload := buildDoubaoConversationPayload(
		conversationID, title, userText, assistantText, createdAt, updatedAt,
	)
	for _, goos := range []string{"darwin", "windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			home := t.TempDir()
			directory := doubaoTestIndexedDBDirectory(home, goos)
			if err := os.MkdirAll(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(
				filepath.Join(directory, "000004.log"),
				buildDoubaoTestWAL(payload),
				0o600,
			); err != nil {
				t.Fatal(err)
			}

			records := (doubaoLocalConversationAdapter{}).discoverForOS(
				context.Background(), []string{home}, goos,
			)
			if len(records) != 1 {
				t.Fatalf("records = %#v", records)
			}
			record := records[0]
			if record.Home != home ||
				record.AppID != doubaoAppID ||
				record.Evidence.Source != doubaoLocalConversationKind ||
				record.Evidence.Path != directory {
				t.Fatalf("record metadata = %#v", record)
			}
			session := record.Session
			if session.ID != conversationID ||
				session.Title != title ||
				session.Source != doubaoLocalConversationKind ||
				session.CaptureSource != "local-app-data" ||
				session.UserMessages != 1 ||
				session.AssistantMessages != 1 ||
				session.Turns != 1 ||
				session.Truncated ||
				!session.CreatedAt.Equal(createdAt) ||
				!session.UpdatedAt.Equal(updatedAt) {
				t.Fatalf("session = %#v", session)
			}
			if session.Content == nil ||
				session.Content.Format != doubaoLocalConversationKind ||
				len(session.Content.Messages) != 2 {
				t.Fatalf("content = %#v", session.Content)
			}
			if session.Content.Messages[0].Role != "user" ||
				session.Content.Messages[0].Content != userText ||
				session.Content.Messages[1].Role != "assistant" ||
				session.Content.Messages[1].Content != assistantText {
				t.Fatalf("messages = %#v", session.Content.Messages)
			}
			if len(record.Analysis) != 2 ||
				record.Analysis[0].Role != "user" ||
				record.Analysis[0].Content != userText ||
				record.Analysis[1].Role != "assistant" ||
				record.Analysis[1].Content != assistantText ||
				record.AnalysisTrunc {
				t.Fatalf("transient security analysis = %#v", record.Analysis)
			}
		})
	}
}

func TestDoubaoIndexedDBAdapterReadsCompactedTables(t *testing.T) {
	home := t.TempDir()
	directory := doubaoTestIndexedDBDirectory(home, "darwin")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := buildDoubaoConversationPayload(
		"98765432101234567",
		"压缩表会话",
		"表内用户消息",
		"表内助手回复",
		time.UnixMilli(1797711000000).UTC(),
		time.UnixMilli(1797711002000).UTC(),
	)
	database, err := leveldb.OpenFile(directory, &opt.Options{
		Comparer: chromiumIndexedDBComparer{Comparer: comparer.DefaultComparer},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Put([]byte("conversation-record"), payload, nil); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.CompactRange(util.Range{}); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	hasTable := false
	for _, entry := range entries {
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".ldb") {
			hasTable = true
		}
		// Exercise the immutable-table path independently of a WAL that the
		// test writer may leave behind.
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".log") {
			if removeErr := os.Remove(filepath.Join(directory, entry.Name())); removeErr != nil {
				t.Fatal(removeErr)
			}
		}
	}
	if !hasTable {
		t.Fatal("test database did not produce an immutable table")
	}

	records := (doubaoLocalConversationAdapter{}).discoverForOS(
		context.Background(), []string{home}, "darwin",
	)
	if len(records) != 1 || records[0].Session.Content == nil ||
		len(records[0].Session.Content.Messages) != 2 {
		t.Fatalf("table records = %#v", records)
	}
	messages := records[0].Session.Content.Messages
	if messages[0].Role != "user" || messages[0].Content != "表内用户消息" ||
		messages[1].Role != "assistant" || messages[1].Content != "表内助手回复" {
		t.Fatalf("table messages = %#v", messages)
	}
}

func TestDoubaoAnalysisPreservesPlaintextWhileDisplayCopyRedacts(t *testing.T) {
	const secret = "sk-proj-abcdefghijklmnop1234"
	home := t.TempDir()
	directory := doubaoTestIndexedDBDirectory(home, "darwin")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	payload := buildDoubaoConversationPayload(
		"12345678901234567", "安全分析", "用户提交 "+secret, "助手回复",
		now, now.Add(time.Second),
	)
	if err := os.WriteFile(
		filepath.Join(directory, "000004.log"),
		buildDoubaoTestWAL(payload),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	records := (doubaoLocalConversationAdapter{}).discoverForOS(
		context.Background(), []string{home}, "darwin",
	)
	if len(records) != 1 || len(records[0].Analysis) != 2 ||
		!strings.Contains(records[0].Analysis[0].Content, secret) {
		t.Fatalf("transient security content = %#v", records)
	}
	if records[0].Session.Content == nil ||
		strings.Contains(records[0].Session.Content.Messages[0].Content, secret) ||
		!strings.Contains(records[0].Session.Content.Messages[0].Content, "[REDACTED_KEY]") {
		t.Fatalf("display copy leaked or lost redaction: %#v", records[0].Session.Content)
	}
}

func TestDoubaoSearchResultBlockBecomesStructuredToolCall(t *testing.T) {
	payload := []byte{'o'}
	payload = appendDoubaoField(payload, "search_query_result_block", []byte{'o'})
	payload = appendDoubaoField(
		payload, "summary",
		doubaoTwoByte("搜索 2 个关键词，参考 2 篇资料"),
	)
	// The production records contain a dense array of the actual query
	// strings here. Its array header is deliberately present so the scanner
	// skips it as a value rather than mistaking it for a second tool call.
	payload = appendDoubaoField(payload, "queries", []byte{'A', 2, 0})
	payload = appendDoubaoField(payload, "results", []byte{'A', 2})
	for index, title := range []string{"资料一", "资料二"} {
		payload = appendDoubaoField(payload, "text_card", []byte{'o'})
		payload = appendDoubaoField(payload, "id", doubaoDouble(float64(index+1)))
		payload = appendDoubaoField(payload, "title", doubaoTwoByte(title))
		payload = appendDoubaoField(payload, "url", doubaoOneByte("https://example.test/result"))
		payload = appendDoubaoField(payload, "search_id", doubaoOneByte("search-123"))
	}
	tokens := scanDoubaoSerializedTokens(payload)
	_, calls, _ := doubaoMessageText(tokens)
	if len(calls) != 1 {
		t.Fatalf("tool calls = %#v tokens=%#v", calls, tokens)
	}
	var call doubaoSearchToolCall
	if err := json.Unmarshal([]byte(calls[0]), &call); err != nil {
		t.Fatal(err)
	}
	if call.Tool != "web_search" ||
		call.Summary != "搜索 2 个关键词，参考 2 篇资料" ||
		call.SearchID != "search-123" ||
		call.ResultCount != 2 {
		t.Fatalf("search tool call = %#v", call)
	}
}

func TestDoubaoConversationTitleRejectsNestedMetadata(t *testing.T) {
	payload := append([]byte{0xff, 0x0f}, "_id"...)
	payload = append(payload, doubaoOneByte("38461147500754690")...)
	payload = appendDoubaoField(payload, "name", doubaoTwoByte("ACCESS_COARSE_LOCATION"))
	payload = appendDoubaoField(payload, "image", []byte{'o', '{', 0})

	tokens := scanDoubaoSerializedTokens(payload)
	if id, title := doubaoConversationTitle(payload, tokens); id != "" || title != "" {
		t.Fatalf("nested metadata was accepted as a conversation title: id=%q title=%q", id, title)
	}
}

func TestChromiumLevelDBWALReassemblesFragmentedWrite(t *testing.T) {
	value := bytes.Repeat([]byte{'x'}, levelDBLogBlockSize+4096)
	batch := buildDoubaoWriteBatch(value)
	wal := buildChromiumTestLog(batch)
	values, err := readChromiumLevelDBWAL(wal)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || !bytes.Equal(values[0], value) {
		t.Fatalf("fragmented WAL values = %d, matching=%v", len(values), len(values) == 1 && bytes.Equal(values[0], value))
	}
}

func TestLocalConversationHistoryAttachesOnlyToMatchingAIInventoryAsset(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 20, 0, 0, time.UTC)
	record := localConversationRecord{
		Home:       "/Users/test",
		AppID:      doubaoAppID,
		AssetNames: []string{"doubao-pro", "豆包专业版"},
		Evidence: telemetry.AssetEvidence{
			Channel: "local_app_data", Source: doubaoLocalConversationKind,
			Path:  "/Users/test/Doubao/Default/IndexedDB/chat.indexeddb.leveldb",
			Proof: "normalized", Confidence: "confirmed",
		},
		Session: telemetry.AssetLocalSession{
			ID: "conversation-1", Title: "测试", UpdatedAt: now,
			UserMessages: 1, AssistantMessages: 1, Source: doubaoLocalConversationKind,
			Content: telemetry.BoundAIContentStructureForStorage(&telemetry.AIContentStructure{
				Format: doubaoLocalConversationKind,
				Messages: []telemetry.AIMessagePreview{
					{Role: "user", Content: "用户消息"},
					{Role: "assistant", Content: "助手消息"},
				},
			}),
		},
	}
	records := map[string][]localConversationRecord{record.Home: {record}}
	summary := telemetry.AssetSummary{
		Name: "doubao-pro", DisplayName: "豆包专业版",
		AppID: doubaoAppID, AssetClass: "agent",
	}
	if !attachLocalConversationHistory(&summary, record.Home, records) {
		t.Fatal("matching asset was not enriched")
	}
	if len(summary.LocalSessions) != 1 || len(summary.EvidenceDetails) != 1 ||
		len(summary.LocalSessions[0].Content.Messages) != 2 {
		t.Fatalf("enriched summary = %#v", summary)
	}
	unrelated := telemetry.AssetSummary{Name: "other-chat", AppID: "example.other"}
	if attachLocalConversationHistory(&unrelated, record.Home, records) {
		t.Fatal("unrelated asset received another application's transcript")
	}
}

func TestMergeAssetSummaryFieldsPreservesLocalConversationContent(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 40, 0, 0, time.UTC)
	source := telemetry.AssetSummary{
		LocalSessions: []telemetry.AssetLocalSession{{
			ID: "conversation", UpdatedAt: now, UserMessages: 1, AssistantMessages: 1,
			Content: &telemetry.AIContentStructure{
				Format: doubaoLocalConversationKind,
				Messages: []telemetry.AIMessagePreview{
					{Role: "user", Content: "本地问题"},
					{Role: "assistant", Content: "本地回答"},
				},
			},
		}},
	}
	destination := telemetry.AssetSummary{ID: "doubao-pro", Name: "doubao-pro"}
	mergeAssetSummaryFields(&destination, source)
	if len(destination.LocalSessions) != 1 ||
		destination.LocalSessions[0].Content == nil ||
		destination.LocalSessions[0].Content.Messages[1].Content != "本地回答" {
		t.Fatalf("local conversation content was lost during asset merge: %#v", destination.LocalSessions)
	}
}

func doubaoTestIndexedDBDirectory(home, goos string) string {
	var root string
	switch goos {
	case "darwin":
		root = filepath.Join(
			home, "Library", "Containers", doubaoAppID, "Data",
			"Library", "Application Support", "Doubao",
		)
	case "windows":
		root = filepath.Join(home, "AppData", "Roaming", "Doubao")
	default:
		root = filepath.Join(home, ".config", "Doubao")
	}
	return filepath.Join(
		root, "Default", "IndexedDB", "chrome_doubao-chat_0.indexeddb.leveldb",
	)
}

func buildDoubaoConversationPayload(
	conversationID, title, userText, assistantText string,
	createdAt, updatedAt time.Time,
) []byte {
	var payload []byte
	payload = append(payload, 0xff, 0x0f)
	// Chromium can use its fast object-key transition path for `_id`,
	// omitting the usual one-byte key length while preserving the value tag.
	payload = append(payload, "_id"...)
	payload = append(payload, doubaoOneByte(conversationID)...)
	payload = appendDoubaoField(payload, "creator", []byte{'T'})
	payload = appendDoubaoField(payload, "name", doubaoTwoByte(title))
	payload = appendDoubaoField(payload, "image", []byte{'o', '{', 0})
	// An in-flight fragment may precede the finalized snapshot. It has no
	// role-bearing message and must not create a duplicate.
	payload = appendDoubaoField(payload, "local_message_id", doubaoOneByte("fragment-user"))
	payload = appendDoubaoField(payload, "content_block", []byte{'A', 1})
	payload = appendDoubaoField(payload, "text_block", []byte{'o'})
	payload = appendDoubaoField(payload, "text", doubaoTwoByte("未完成片段"))
	payload = append(payload, '{', 1)
	payload = append(payload, '$', 0, 1)
	payload = appendDoubaoMessage(
		payload, conversationID, "local_message_id", "user-message-1",
		1, createdAt, userText,
	)
	payload = appendDoubaoMessage(
		payload, conversationID, "message_id", "assistant-message-1",
		2, updatedAt, assistantText,
	)
	return payload
}

func appendDoubaoMessage(
	destination []byte,
	conversationID, idField, id string,
	userType int32,
	createdAt time.Time,
	text string,
) []byte {
	destination = appendDoubaoField(destination, idField, doubaoOneByte(id))
	destination = appendDoubaoField(destination, "conversation_id", doubaoOneByte(conversationID))
	destination = appendDoubaoField(destination, "user_type", doubaoInt32(userType))
	destination = appendDoubaoField(destination, "create_time", doubaoDouble(float64(createdAt.UnixMilli())))
	block := []byte{'o'}
	block = appendDoubaoField(block, "block_id", doubaoOneByte(id+"-block"))
	block = appendDoubaoField(block, "block_type", doubaoInt32(10000))
	content := []byte{'o'}
	textBlock := []byte{'o'}
	textBlock = appendDoubaoField(textBlock, "text", doubaoTwoByte(text))
	textBlock = append(textBlock, '{', 1)
	content = appendDoubaoField(content, "text_block", textBlock)
	content = append(content, '{', 1)
	block = appendDoubaoField(block, "content", content)
	block = append(block, '{', 3)
	array := []byte{'A', 1}
	array = append(array, block...)
	array = append(array, '$', 0, 1)
	destination = appendDoubaoField(destination, "content_blocks_v2", array)
	destination = appendDoubaoField(destination, "is_finish", []byte{'T'})
	destination = appendDoubaoField(destination, "tts_content", doubaoTwoByte(text))
	return destination
}

func appendDoubaoField(destination []byte, key string, encodedValue []byte) []byte {
	destination = append(destination, byte(len(key)))
	destination = append(destination, key...)
	destination = append(destination, encodedValue...)
	return destination
}

func doubaoOneByte(value string) []byte {
	encoded := []byte{'"'}
	encoded = append(encoded, doubaoVarint(uint64(len(value)))...)
	encoded = append(encoded, []byte(value)...)
	return encoded
}

func doubaoTwoByte(value string) []byte {
	units := utf16.Encode([]rune(value))
	encoded := []byte{'c'}
	// Chromium records the encoded UTF-16 byte span here, not the code-unit
	// count. Tests use the same wire representation as the real application.
	encoded = append(encoded, doubaoVarint(uint64(len(units)*2))...)
	for _, unit := range units {
		var raw [2]byte
		binary.LittleEndian.PutUint16(raw[:], unit)
		encoded = append(encoded, raw[:]...)
	}
	return encoded
}

func doubaoInt32(value int32) []byte {
	zigzag := uint32(value<<1) ^ uint32(value>>31)
	encoded := []byte{'I'}
	return append(encoded, doubaoVarint(uint64(zigzag))...)
}

func doubaoDouble(value float64) []byte {
	encoded := []byte{'N'}
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], math.Float64bits(value))
	return append(encoded, raw[:]...)
}

func doubaoVarint(value uint64) []byte {
	var encoded []byte
	for {
		next := byte(value & 0x7f)
		value >>= 7
		if value != 0 {
			next |= 0x80
		}
		encoded = append(encoded, next)
		if value == 0 {
			return encoded
		}
	}
}

func buildDoubaoWriteBatch(value []byte) []byte {
	batch := make([]byte, 12)
	binary.LittleEndian.PutUint64(batch[0:8], 1)
	binary.LittleEndian.PutUint32(batch[8:12], 1)
	batch = append(batch, 1)
	batch = append(batch, doubaoVarint(uint64(len("key")))...)
	batch = append(batch, "key"...)
	batch = append(batch, doubaoVarint(uint64(len(value)))...)
	batch = append(batch, value...)
	return batch
}

func buildDoubaoTestWAL(value []byte) []byte {
	return buildChromiumTestLog(buildDoubaoWriteBatch(value))
}

func buildChromiumTestLog(batch []byte) []byte {
	var output []byte
	position := 0
	for position < len(batch) {
		remainingInBlock := levelDBLogBlockSize - len(output)%levelDBLogBlockSize
		if remainingInBlock < 7 {
			output = append(output, make([]byte, remainingInBlock)...)
			continue
		}
		available := remainingInBlock - 7
		length := min(available, len(batch)-position)
		recordType := byte(1)
		switch {
		case position > 0 && position+length < len(batch):
			recordType = 3
		case position > 0:
			recordType = 4
		case position+length < len(batch):
			recordType = 2
		}
		var header [7]byte
		binary.LittleEndian.PutUint16(header[4:6], uint16(length))
		header[6] = recordType
		output = append(output, header[:]...)
		output = append(output, batch[position:position+length]...)
		position += length
	}
	return output
}
