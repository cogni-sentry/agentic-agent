package streamparse

import (
	"strings"
	"testing"
)

func TestEventStreamCompleteStreamsProviderCompletionSignals(t *testing.T) {
	open := ": keepalive\nid: 0\n" +
		"data: {\"choices\":[{\"delta\":{\"content\":\"working\"}}]}\n\n"
	if EventStreamComplete(strings.NewReader(open)) {
		t.Fatal("open SSE without a completion signal was reported complete")
	}
	complete := open + "data: [DONE]\n\n"
	if !EventStreamComplete(strings.NewReader(complete)) {
		t.Fatal("bounded complete SSE was not recognized")
	}
	finish := "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n"
	if !EventStreamComplete(strings.NewReader(finish)) {
		t.Fatal("OpenAI finish_reason was not recognized")
	}
}
