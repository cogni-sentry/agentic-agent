package aimatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sseTestSecret = "sk-proj-abcdefghijklmnop1234"

func analyzeSSEBody(t *testing.T, body string) Result {
	t.Helper()
	path := filepath.Join(t.TempDir(), "response.sse")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "sse-test", Direction: DirectionResponse, Complete: true,
		ContentType: "text/event-stream", ContentSHA256: "sse-digest",
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAnalyzeSSEReconstructsValueSplitAcrossDeltas(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"choices\":[{\"delta\":{\"content\":\"sk-proj-abcdef\"}}]}\n\n"+
		"data: {\"choices\":[{\"delta\":{\"content\":\"ghijklmnop1234\"}}]}\n\n"+
		"data: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\n"+
		"data: [DONE]\n\n")
	if result.Status != CoverageComplete || result.UnitsEvaluated != 1 ||
		len(result.Matches) != 1 {
		t.Fatalf("result=%#v", result)
	}
	match := result.Matches[0]
	if match.RuleID != "secret.provider-token" ||
		match.UnitKind != UnitText ||
		match.StartByte != 0 || match.EndByte != len(sseTestSecret) {
		t.Fatalf("match=%#v", match)
	}
	if result.NormalizerVersion != NormalizerVersion {
		t.Fatalf("normalizer version=%q want %q",
			result.NormalizerVersion, NormalizerVersion)
	}
}

func TestAnalyzeSSEDecodesEscapedUnicodeAcrossEvents(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"choices\":[{\"delta\":{\"content\":\"sk-proj-\\u0061bcdef\"}}]}\n\n"+
		"data: {\"choices\":[{\"delta\":{\"content\":\"ghijklmnop1234\"}}]}\n\n"+
		"data: [DONE]\n\n")
	if result.Status != CoverageComplete || len(result.Matches) != 1 ||
		result.Matches[0].RuleID != "secret.provider-token" {
		t.Fatalf("escaped SSE content failed: %#v", result)
	}
}

func TestAnalyzeSSECompleteZeroHitIsDistinctFromCoverageGap(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"choices\":[{\"delta\":{\"content\":\"ordinary response\"}}]}\n\n"+
		"data: [DONE]\n\n")
	if result.Status != CoverageComplete || result.UnitsEvaluated != 1 ||
		len(result.Matches) != 0 {
		t.Fatalf("complete zero-hit result=%#v", result)
	}
}

func TestAnalyzeSSEExcludesProtocolDecoys(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"id\":\""+sseTestSecret+"\",\"model\":\""+sseTestSecret+
		"\",\"type\":\"response.output_text.delta\",\"delta\":\"ordinary\"}\n\n"+
		"data: {\"type\":\"response.completed\",\"response\":{\"id\":\""+
		sseTestSecret+"\",\"status\":\"completed\"}}\n\n")
	if result.Status != CoverageComplete || len(result.Matches) != 0 {
		t.Fatalf("protocol fields entered matching: %#v", result)
	}
}

func TestAnalyzeSSEReconstructsToolArgumentsAndKeepsCallsSeparate(t *testing.T) {
	t.Run("split tool arguments match after completion", func(t *testing.T) {
		result := analyzeSSEBody(t, ""+
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,"+
			"\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"rm -\"}}]}}]}\n\n"+
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,"+
			"\"function\":{\"arguments\":\"rf /tmp/example\\\"}\"}}]}}]}\n\n"+
			"data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n\n")
		if result.Status != CoverageComplete || len(result.Matches) != 1 ||
			result.Matches[0].RuleID != "action.destructive-command" ||
			result.Matches[0].UnitKind != UnitToolArguments {
			t.Fatalf("result=%#v", result)
		}
	})

	t.Run("fragments from different calls are not joined", func(t *testing.T) {
		body := "" +
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0," +
			"\"function\":{\"arguments\":\"{\\\"command\\\":\\\"rm -\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1," +
			"\"function\":{\"arguments\":\"rf /tmp/example\\\"}\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n\n"
		path := filepath.Join(t.TempDir(), "tools.sse")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		normalized, err := normalizeSSEContent(path)
		if err != nil {
			t.Fatal(err)
		}
		defer normalized.close()
		if normalized.incompleteReason != "" || len(normalized.units) != 2 {
			content, _ := os.ReadFile(normalized.path)
			t.Fatalf("normalized=%#v content=%q", normalized, content)
		}
		result, err := AnalyzeFile(path, Capture{
			ID: "separate-tools", Direction: DirectionResponse, Complete: true,
			ContentType: "text/event-stream",
		})
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CoverageComplete {
			t.Fatalf("result=%#v", result)
		}
		for _, match := range result.Matches {
			if match.RuleID == "action.destructive-command" {
				t.Fatalf("different tool calls were joined: %#v", match)
			}
		}
	})
}

func TestAnalyzeSSEReplacesCumulativeSnapshots(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"type\":\"response.output_text.delta\",\"output_index\":0,"+
		"\"content_index\":0,\"delta\":\"ordinary\"}\n\n"+
		"data: {\"type\":\"response.output_text.done\",\"output_index\":0,"+
		"\"content_index\":0,\"text\":\"ordinary "+sseTestSecret+"\"}\n\n"+
		"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n")
	if result.Status != CoverageComplete || result.UnitsEvaluated != 1 ||
		len(result.Matches) != 1 {
		t.Fatalf("result=%#v", result)
	}
	if result.Matches[0].StartByte != len("ordinary ") {
		t.Fatalf("snapshot was duplicated instead of replaced: %#v", result.Matches[0])
	}
}

func TestAnalyzeSSEWithoutCompletionNeverReturnsMatches(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"choices\":[{\"delta\":{\"content\":\"ordinary "+
		sseTestSecret+"\"}}]}\n\n")
	if result.Status != CoverageIncomplete ||
		result.Reason != "stream_completion_not_observed" ||
		len(result.Matches) != 0 {
		t.Fatalf("incomplete stream produced final result: %#v", result)
	}
}

func TestAnalyzeSSEMalformedContentEventNeverLooksComplete(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"choices\":[{\"delta\":{\"content\":\"ordinary\"}}]}\n\n"+
		"data: {\"choices\":[{\"delta\":{\"content\":\n\n"+
		"data: [DONE]\n\n")
	if result.Status != CoverageIncomplete ||
		result.Reason != "sse_event_malformed" ||
		len(result.Matches) != 0 {
		t.Fatalf("malformed event was ignored: %#v", result)
	}
}

func TestAnalyzeSSEFailureEventNeverLooksComplete(t *testing.T) {
	result := analyzeSSEBody(t, ""+
		"data: {\"choices\":[{\"delta\":{\"content\":\"ordinary "+
		sseTestSecret+"\"}}]}\n\n"+
		"data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\"}}\n\n")
	if result.Status != CoverageIncomplete ||
		result.Reason != "sse_response_failed" ||
		len(result.Matches) != 0 {
		t.Fatalf("failed stream produced a final result: %#v", result)
	}
}

func TestAnalyzeSSESupportsMultilineCRLFCommentsAndMissingFinalNewline(t *testing.T) {
	body := "" +
		"\xef\xbb\xbf: keepalive\r\n\r\n" +
		"event: response.output_text.delta\r\n" +
		"data: {\"type\":\"response.output_text.delta\",\r\n" +
		"data: \"delta\":\"" + sseTestSecret + "\"}\r\n\r\n" +
		"event: message_stop\r\n" +
		"data: {\"type\":\"message_stop\"}"
	result := analyzeSSEBody(t, body)
	if result.Status != CoverageComplete || len(result.Matches) != 1 ||
		result.Matches[0].RuleID != "secret.provider-token" {
		t.Fatalf("result=%#v", result)
	}
}

func TestAnalyzeSSEDoesNotUseTailOnlyCompletionDetection(t *testing.T) {
	padding := strings.Repeat("x", 4<<20)
	body := "data: {\"type\":\"response.completed\",\"response\":{\"output\":[{" +
		"\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"" +
		padding + " " + sseTestSecret + "\"}]}]}}\n\n"
	path := filepath.Join(t.TempDir(), "large-completed.sse")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	normalized, err := normalizeSSEContent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer normalized.close()
	written, err := os.ReadFile(normalized.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(written), " "+sseTestSecret) {
		t.Fatalf("normalized tail did not contain full content: units=%d size=%d",
			len(normalized.units), len(written))
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "large-sse", Direction: DirectionResponse, Complete: true,
		ContentType: "text/event-stream",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageComplete || len(result.Matches) != 1 ||
		result.Matches[0].StartByte != len(padding)+1 {
		t.Fatalf("completion was missed or large SSE line failed: result=%#v normalized=%#v size=%d",
			result, normalized.units, len(written))
	}
}
