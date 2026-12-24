package runtimeevents

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"agentic-agent/internal/protocol"
)

const (
	maxEventLineBytes   = 16 << 20
	maxBatchDecodedSize = 256 << 20
)

type Event struct {
	ID               string         `json:"id"`
	BatchID          string         `json:"batch_id"`
	TerminalID       string         `json:"terminal_id"`
	AppID            string         `json:"app_id,omitempty"`
	Host             string         `json:"host,omitempty"`
	Collector        string         `json:"collector"`
	Platform         string         `json:"platform"`
	CollectorVersion string         `json:"collector_version,omitempty"`
	EventIndex       int            `json:"event_index"`
	EventType        string         `json:"event_type"`
	Category         string         `json:"category,omitempty"`
	Phase            string         `json:"phase,omitempty"`
	Process          map[string]any `json:"process,omitempty"`
	Fields           map[string]any `json:"fields,omitempty"`
	Syscall          map[string]any `json:"syscall,omitempty"`
	Event            map[string]any `json:"event"`
	Object           string         `json:"object,omitempty"`
	OccurredAt       time.Time      `json:"occurred_at"`
	ReceivedAt       time.Time      `json:"received_at"`
}

type TrendPoint struct {
	Start   time.Time `json:"start"`
	Total   int       `json:"total"`
	Batches int       `json:"batches"`
}

type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type TerminalCount struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Stats struct {
	Start             time.Time       `json:"start"`
	End               time.Time       `json:"end"`
	TotalEvents       int             `json:"total_events"`
	Batches           int             `json:"batches"`
	AffectedTerminals int             `json:"affected_terminals"`
	EventTypes        int             `json:"event_types"`
	Categories        int             `json:"categories"`
	Collectors        int             `json:"collectors"`
	CompressedBytes   int64           `json:"compressed_bytes"`
	UncompressedBytes int64           `json:"uncompressed_bytes"`
	LastSeenAt        time.Time       `json:"last_seen_at,omitempty"`
	Trend             []TrendPoint    `json:"trend"`
	ByEventType       []Count         `json:"by_event_type"`
	ByCategory        []Count         `json:"by_category"`
	ByCollector       []Count         `json:"by_collector"`
	ByTerminal        []TerminalCount `json:"by_terminal"`
}

type Page struct {
	Items    []Event `json:"items"`
	Total    int     `json:"total"`
	Page     int     `json:"page"`
	PageSize int     `json:"page_size"`
	Pages    int     `json:"pages"`
}

type Filter struct {
	Start      time.Time
	End        time.Time
	EventType  string
	Collector  string
	Platform   string
	TerminalID string
	Query      string
	Page       int
	PageSize   int
}

// DecodeBatch decodes one compressed JSONL event window and keeps only events
// whose own timestamp falls inside the requested range.
func DecodeBatch(batch protocol.ADRBatchRecord, start, end time.Time) ([]Event, error) {
	if len(batch.Payload) == 0 {
		return nil, nil
	}
	decoder, err := zstd.NewReader(
		bytes.NewReader(batch.Payload),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxBatchDecodedSize+1),
	)
	if err != nil {
		return nil, fmt.Errorf("open runtime batch %s: %w", batch.BatchID, err)
	}
	defer decoder.Close()
	raw, err := io.ReadAll(io.LimitReader(decoder, maxBatchDecodedSize+1))
	if err != nil {
		return nil, fmt.Errorf("decode runtime batch %s: %w", batch.BatchID, err)
	}
	if len(raw) > maxBatchDecodedSize {
		return nil, fmt.Errorf("runtime batch %s exceeds decoded size limit", batch.BatchID)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64<<10), maxEventLineBytes)
	result := make([]Event, 0, batch.EventCount)
	for index := 0; scanner.Scan(); index++ {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, fmt.Errorf("decode runtime event %s#%d: %w", batch.BatchID, index, err)
		}
		view := FromBatch(batch, index, event)
		if view.OccurredAt.Before(start) || view.OccurredAt.After(end) {
			continue
		}
		result = append(result, view)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan runtime batch %s: %w", batch.BatchID, err)
	}
	return result, nil
}

// DecodeAllBatch decodes a stored batch without a time-window filter. Runtime
// indexing uses this path because a page request may cover only part of a
// batch that must remain fully searchable later.
func DecodeAllBatch(batch protocol.ADRBatchRecord) ([]Event, error) {
	return DecodeBatch(batch, time.Time{}, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
}

// FromBatch converts one raw event object into the bounded management view.
func FromBatch(batch protocol.ADRBatchRecord, index int, event map[string]any) Event {
	occurred := EventTime(event, batch.EndedAt)
	process := firstObjectMap(event["process"], nestedMap(event, "event", "process"))
	fields := firstObjectMap(event["fields"], nestedMap(event, "event", "fields"))
	syscall := firstObjectMap(event["syscall"], nestedMap(event, "event", "syscall"))
	eventType := firstNonEmptyString(
		stringValue(event["event_type"]),
		nestedString(event, "event", "event_type"),
		stringValue(fields["event_type"]),
	)
	if eventType == "" {
		provider := firstNonEmptyString(stringValue(event["provider_name"]), "runtime")
		eventID := firstNonEmptyString(stringValue(event["event_id"]), "unknown")
		eventType = provider + " · Event " + eventID
	}
	view := Event{
		ID:      batch.BatchID + ":" + strconv.Itoa(index),
		BatchID: batch.BatchID, TerminalID: batch.TerminalID, AppID: batch.AppID,
		Host: batch.Host, Collector: firstNonEmptyString(batch.Collector, "runtime"),
		Platform:         firstNonEmptyString(batch.Platform, "unknown"),
		CollectorVersion: batch.CollectorVersion, EventIndex: index,
		EventType: eventType, Category: stringValue(event["category"]),
		Phase: stringValue(event["phase"]), Process: process, Fields: fields,
		Syscall: syscall, Event: event, OccurredAt: occurred,
		ReceivedAt: batch.ReceivedAt,
	}
	view.Object = ObjectSummary(view)
	return view
}

// SearchText returns the lower-cased searchable projection used by the
// management event list. Sensitive maps remain the same shape the UI already
// exposes through the authenticated runtime-event endpoint.
func (event Event) SearchText() string {
	return strings.ToLower(strings.Join([]string{
		event.ID, event.BatchID, event.TerminalID, event.AppID, event.Host,
		event.Collector, event.Platform, event.EventType, event.Category, event.Phase,
		event.Object, jsonText(event.Process), jsonText(event.Fields),
		jsonText(event.Syscall), jsonText(event.Event),
	}, " "))
}

func EventTime(event map[string]any, fallback time.Time) time.Time {
	for _, key := range []string{"timestamp_unix_ns", "timestamp_ns", "time_unix_nano"} {
		if value, ok := numericInt64(event[key]); ok && value > 0 {
			return time.Unix(0, value).UTC()
		}
	}
	for _, key := range []string{"timestamp", "time", "@timestamp", "adr_received_at"} {
		value := stringValue(event[key])
		if value == "" {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return parsed.UTC()
		}
	}
	return fallback.UTC()
}

func ObjectSummary(event Event) string {
	if object := objectString(event.Fields, "endpoint"); object != "" {
		return object
	}
	for _, key := range []string{
		"path", "file_path", "object", "executable", "link_path",
		"target_path", "source_path", "target", "name",
	} {
		if value := stringValue(event.Fields[key]); value != "" {
			return value
		}
	}
	if fds, ok := event.Event["fds"].([]any); ok {
		for _, item := range fds {
			if fd, ok := item.(map[string]any); ok {
				if path := stringValue(fd["path"]); path != "" {
					return path
				}
			}
		}
	}
	return firstNonEmptyString(
		stringValue(event.Process["cmdline"]),
		stringValue(event.Process["executable"]),
		stringValue(event.Process["exe"]),
		stringValue(event.Process["comm"]),
		event.EventType,
	)
}

// Summarize recomputes breakdowns from a bounded event slice. Durable runtime
// statistics use hourly aggregates, but this helper remains useful for tests
// and for validating aggregate reconciliation.
func Summarize(events []Event, start, end time.Time) (
	[]Count, []Count, []Count, []TerminalCount, []TrendPoint,
) {
	eventTypes := map[string]int{}
	categories := map[string]int{}
	collectors := map[string]int{}
	terminals := map[string]*TerminalCount{}
	bucketStart := start.Truncate(time.Hour)
	bucketCount := int(end.Sub(bucketStart)/time.Hour) + 1
	if bucketCount < 1 {
		bucketCount = 1
	}
	trend := make([]TrendPoint, bucketCount)
	for index := range trend {
		trend[index].Start = bucketStart.Add(time.Duration(index) * time.Hour)
	}
	batchesByBucket := map[string]bool{}
	for _, event := range events {
		eventTypes[firstNonEmptyString(event.EventType, "未分类")]++
		categories[firstNonEmptyString(event.Category, "未分类")]++
		collectors[firstNonEmptyString(event.Collector, "unknown")]++
		terminalKey := firstNonEmptyString(event.TerminalID, "未记录终端")
		if terminals[terminalKey] == nil {
			terminals[terminalKey] = &TerminalCount{ID: event.TerminalID, Name: terminalKey}
		}
		terminals[terminalKey].Count++
		bucket := int(event.OccurredAt.Sub(bucketStart) / time.Hour)
		if bucket >= 0 && bucket < len(trend) {
			trend[bucket].Total++
			key := event.BatchID + "\x00" + strconv.Itoa(bucket)
			if !batchesByBucket[key] {
				batchesByBucket[key] = true
				trend[bucket].Batches++
			}
		}
	}
	terminalItems := make([]TerminalCount, 0, len(terminals))
	for _, terminal := range terminals {
		terminalItems = append(terminalItems, *terminal)
	}
	sort.Slice(terminalItems, func(i, j int) bool {
		if terminalItems[i].Count != terminalItems[j].Count {
			return terminalItems[i].Count > terminalItems[j].Count
		}
		return terminalItems[i].Name < terminalItems[j].Name
	})
	return CountsFromMap(eventTypes), CountsFromMap(categories),
		CountsFromMap(collectors), terminalItems, trend
}

func CountsFromMap(values map[string]int) []Count {
	result := make([]Count, 0, len(values))
	for name, count := range values {
		result = append(result, Count{Name: name, Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count != result[j].Count {
			return result[i].Count > result[j].Count
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func nestedString(value map[string]any, path ...string) string {
	var current any = value
	for _, part := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = object[part]
	}
	text, _ := current.(string)
	return strings.TrimSpace(text)
}

func nestedMap(values map[string]any, parent, key string) any {
	child, ok := values[parent].(map[string]any)
	if !ok {
		return nil
	}
	return child[key]
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func objectString(values map[string]any, key string) string {
	value, ok := values[key].(map[string]any)
	if !ok {
		return ""
	}
	address := firstNonEmptyString(stringValue(value["address"]), stringValue(value["path"]))
	port := firstNonEmptyString(stringValue(value["port"]), stringValue(value["remote_port"]))
	if address != "" && port != "" {
		return address + ":" + port
	}
	return firstNonEmptyString(address, port)
}

func objectMap(value any) map[string]any {
	if value == nil {
		return nil
	}
	if result, ok := value.(map[string]any); ok {
		return result
	}
	return nil
}

func firstObjectMap(values ...any) map[string]any {
	for _, value := range values {
		if result := objectMap(value); len(result) > 0 {
			return result
		}
	}
	return nil
}

func stringValue(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	default:
		return ""
	}
}

func numericInt64(value any) (int64, bool) {
	switch typed := value.(type) {
	case float64:
		return int64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		return parsed, err == nil
	case string:
		parsed, err := strconv.ParseInt(typed, 10, 64)
		return parsed, err == nil
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	default:
		return 0, false
	}
}

func jsonText(value any) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
