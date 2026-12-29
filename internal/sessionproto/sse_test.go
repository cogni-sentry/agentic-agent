package sessionproto

import (
	"encoding/json"
	"testing"
)

func TestParseSSEEventsAcceptsBOMAndAllSpecifiedLineEndings(t *testing.T) {
	payload := `{"jsonrpc":"2.0","result":{"parts":[{"kind":"text","text":"answer"}]}}`
	cases := []struct {
		name string
		body string
	}{
		{
			name: "LF with leading UTF-8 BOM",
			body: "\xef\xbb\xbfevent: message\ndata: first\ndata: second\n\n",
		},
		{
			name: "CRLF",
			body: "event: message\r\ndata: first\r\ndata: second\r\n\r\n",
		},
		{
			name: "CR only",
			body: "event: message\rdata: first\rdata: second\r\r",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events := ParseSSEEvents([]byte(tc.body))
			if len(events) != 1 {
				t.Fatalf("events = %#v, want one event", events)
			}
			if events[0].Name != "message" || events[0].Data != "first\nsecond" {
				t.Fatalf("event = %#v, want message with both data lines", events[0])
			}
		})
	}

	properJSON := []byte("\xef\xbb\xbf" + payload)
	if !json.Valid(stripSSEBOM(properJSON)) {
		t.Fatal("fixture must be valid JSON after removing the leading BOM")
	}
	if LooksLikeSSE(properJSON) {
		t.Fatal("valid JSON after a leading BOM must not be classified as SSE")
	}
	if !LooksLikeSSE([]byte("\xef\xbb\xbfdata: " + payload + "\r\r")) {
		t.Fatal("BOM-prefixed CR-only event stream was not recognized as SSE")
	}
}
