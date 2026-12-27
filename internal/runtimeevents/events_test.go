package runtimeevents

import (
	"bytes"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"agentic-agent/internal/protocol"
)

func compressedRuntimeBatch(t *testing.T, lines ...string) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := writer.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestDecodeBatchUsesEventTimeInsteadOfBatchFallback(t *testing.T) {
	batchEnd := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	batch := protocol.ADRBatchRecord{
		ADRBatchMetadata: protocol.ADRBatchMetadata{
			BatchID: "batch-event-time", TerminalID: "terminal-1",
			Collector: "generic", Platform: "linux", EventCount: 1,
			StartedAt: batchEnd.Add(-time.Hour), EndedAt: batchEnd, ReceivedAt: batchEnd,
		},
		Payload: compressedRuntimeBatch(t,
			`{"event_type":"exec","occurred_at":"2026-12-19T11:15:30.123456789Z"}`,
		),
	}
	start := time.Date(2026, 12, 19, 11, 15, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	events, err := DecodeBatch(batch, start, end)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("decoded events = %d, want 1", len(events))
	}
	want := time.Date(2026, 12, 19, 11, 15, 30, 123456789, time.UTC)
	if !events[0].OccurredAt.Equal(want) {
		t.Fatalf("occurred_at = %s, want %s", events[0].OccurredAt, want)
	}
}

func TestDecodeBatchPreservesNanosecondPrecision(t *testing.T) {
	batch := protocol.ADRBatchRecord{
		ADRBatchMetadata: protocol.ADRBatchMetadata{
			BatchID: "batch-nanoseconds", TerminalID: "terminal-1",
			Collector: "adr", Platform: "linux", EventCount: 1,
		},
		Payload: compressedRuntimeBatch(t,
			`{"event_type":"exec","timestamp_unix_ns":1797678930123456789}`,
		),
	}
	events, err := DecodeAllBatch(batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("decoded events = %d, want 1", len(events))
	}
	if got, want := events[0].OccurredAt.UnixNano(), int64(1797678930123456789); got != want {
		t.Fatalf("occurred_at nanoseconds = %d, want %d", got, want)
	}
}

func TestEventTimeRecognizesCollectorTimestampFormats(t *testing.T) {
	fallback := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		event map[string]any
		want  time.Time
	}{
		{
			name: "unix milliseconds",
			event: map[string]any{
				"timestamp": int64(1797678600123),
			},
			want: time.Date(2026, 12, 19, 11, 10, 0, 123_000_000, time.UTC),
		},
		{
			name: "Sysmon system time",
			event: map[string]any{
				"Event": map[string]any{
					"System": map[string]any{
						"TimeCreated": map[string]any{
							"SystemTime": "2026-12-19T11:11:02.1234567Z",
						},
					},
				},
			},
			want: time.Date(2026, 12, 19, 11, 11, 2, 123_456_700, time.UTC),
		},
		{
			name: "Sysmon event data UTC time",
			event: map[string]any{
				"Event": map[string]any{
					"EventData": map[string]any{
						"UtcTime": "2026-12-19 11:12:03.9876543",
					},
				},
			},
			want: time.Date(2026, 12, 19, 11, 12, 3, 987_654_300, time.UTC),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := EventTime(test.event, fallback); !got.Equal(test.want) {
				t.Fatalf("EventTime() = %s, want %s", got, test.want)
			}
		})
	}
}
