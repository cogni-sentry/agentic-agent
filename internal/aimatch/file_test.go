package aimatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeFileFindsMatchAtLargeOffsetWithoutInlineUnit(t *testing.T) {
	content := strings.Repeat("ordinary response text ", 100_000) +
		"sk-proj-abcdefghijklmnop1234"
	path := filepath.Join(t.TempDir(), "response.bin")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "large-response", Direction: DirectionResponse, Complete: true,
		ContentSHA256: "content-digest",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageComplete || len(result.Matches) != 1 {
		t.Fatalf("matches=%#v", result.Matches)
	}
	match := result.Matches[0]
	wantStart := strings.Index(content, "sk-proj-abcdefghijklmnop1234")
	if match.RuleID != "secret.provider-token" ||
		match.StartByte != wantStart ||
		match.EndByte != wantStart+len("sk-proj-abcdefghijklmnop1234") {
		t.Fatalf("match=%#v wantStart=%d", match, wantStart)
	}
}

func TestAnalyzeFileMatchesAcrossLargeUnitChunkBoundaries(t *testing.T) {
	const phone = "13800138000"
	const token = "sk-proj-abcdefghijklmnop1234"
	phoneStart := largeUnitChunkBytes - 5
	content := strings.Repeat(" ", phoneStart) + phone +
		strings.Repeat(" ", largeUnitProcessingThreshold) + token
	path := filepath.Join(t.TempDir(), "large-boundary.bin")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "large-boundary", Direction: DirectionResponse, Complete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageComplete || result.UnitsEvaluated != 1 {
		t.Fatalf("large boundary coverage = %#v", result)
	}
	phoneMatch, found := findRuleMatch(result, "pii.china-mobile")
	if !found || phoneMatch.StartByte != phoneStart ||
		phoneMatch.EndByte != phoneStart+len(phone) {
		t.Fatalf("phone boundary match = %#v, found=%v", phoneMatch, found)
	}
	tokenStart := phoneStart + len(phone) + largeUnitProcessingThreshold
	tokenMatch, found := findRuleMatch(result, "secret.provider-token")
	if !found || tokenMatch.StartByte != tokenStart ||
		tokenMatch.EndByte != tokenStart+len(token) {
		t.Fatalf("token match = %#v, found=%v", tokenMatch, found)
	}
}

func TestAnalyzeFileBoundsMemoryAtUnitLimit(t *testing.T) {
	const unitLimit = int64(64 << 10)
	t.Run("exact limit remains complete", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "exact-limit.bin")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString("ordinary response text"); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if err := file.Truncate(unitLimit); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}

		result, err := analyzeFile(path, Capture{
			ID: "exact-unit-limit", Direction: DirectionResponse, Complete: true,
		}, unitLimit)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CoverageComplete || result.UnitsEvaluated != 1 {
			t.Fatalf("exact-limit result = %#v", result)
		}
	})

	t.Run("oversized unit is incomplete but later bounded units are scanned", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "oversized-message.json")
		body, err := json.Marshal(map[string]any{
			"messages": []map[string]string{
				{
					"role":    "user",
					"content": strings.Repeat("a", int(unitLimit)+1),
				},
				{
					"role":    "user",
					"content": "ordinary request with token sk-proj-abcdefghijklmnop1234",
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}

		result, err := analyzeFile(path, Capture{
			ID: "oversized-bounded-scan", Direction: DirectionRequest,
			ContentType: "application/json", Complete: true,
		}, unitLimit)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CoverageIncomplete ||
			result.Reason != "content_unit_exceeds_match_limit" ||
			result.UnitsEvaluated != 1 {
			t.Fatalf("oversized result = %#v", result)
		}
		if _, found := findRuleMatch(result, "secret.provider-token"); !found {
			t.Fatalf("later bounded unit was not scanned: %#v", result.Matches)
		}
	})
}

func TestAnalyzeFileIncompleteCaptureNeverProvesClean(t *testing.T) {
	result, err := AnalyzeFile("unused", Capture{
		ID: "partial", Direction: DirectionResponse, Complete: false,
		CaptureReason: "stream_completion_not_observed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageIncomplete || len(result.Matches) != 0 {
		t.Fatalf("result=%#v", result)
	}
}

func TestAnalyzeFilePopulatesBoundedUnitCacheForRepeatedHistory(t *testing.T) {
	clearAnalyzedUnitCache()
	defer clearAnalyzedUnitCache()
	path := filepath.Join(t.TempDir(), "repeated-history.json")
	body := `{
		"model":"deepseek-flash",
		"messages":[
			{"role":"user","content":"unchanged history with token sk-proj-abcdefghijklmnop1234"},
			{"role":"assistant","content":"unchanged answer"}
		]
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	capture := Capture{
		ID: "repeated-history", Direction: DirectionRequest,
		ContentType: "application/json", Complete: true,
	}
	first, err := AnalyzeFile(path, capture)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != CoverageComplete || len(first.Matches) == 0 {
		t.Fatalf("first analysis = %#v", first)
	}
	analyzedUnitCache.RLock()
	cached := len(analyzedUnitCache.entries)
	analyzedUnitCache.RUnlock()
	if cached < 2 {
		t.Fatalf("AnalyzeFile cached %d units, want at least the two message units", cached)
	}
	second, err := AnalyzeFile(path, capture)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Matches) != len(first.Matches) ||
		second.Matches[0].StartByte != first.Matches[0].StartByte ||
		second.Matches[0].EndByte != first.Matches[0].EndByte ||
		second.Matches[0].MatchedText != first.Matches[0].MatchedText {
		t.Fatalf("cached analysis changed: first=%#v second=%#v", first.Matches, second.Matches)
	}
}

func TestAnalyzeJSONFileExcludesProtocolFieldsAndDecodesEscapes(t *testing.T) {
	content := `{
		"model":"sk-proj-modelmustnotmatch123456",
		"messages":[{"role":"user","content":"sk-proj-abc\u0064efghijklmnop1234"}]
	}`
	path := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "json-request", Direction: DirectionRequest, Complete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageComplete || len(result.Matches) != 1 ||
		result.Matches[0].RuleID != "secret.provider-token" ||
		result.Matches[0].UnitKind != UnitText ||
		result.Matches[0].UnitID != "streamed-unit-1" {
		t.Fatalf("result=%#v", result)
	}
}

func TestAnalyzeJSONFileIncludesStructuredToolArguments(t *testing.T) {
	content := `{"choices":[{"message":{"role":"assistant","tool_calls":[{
		"id":"call-1","type":"function","function":{"name":"shell",
		"arguments":{"command":"rm -rf /tmp/example"}}}]}}]}`
	path := filepath.Join(t.TempDir(), "response.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "json-response", Direction: DirectionResponse, Complete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, match := range result.Matches {
		if match.RuleID == "action.destructive-command" &&
			match.UnitKind == UnitToolArguments {
			found = true
		}
	}
	if !found {
		t.Fatalf("tool arguments were not extracted: %#v", result.Matches)
	}
}

func TestAnalyzeFileAppliesContextGuardsToStructuredUnits(t *testing.T) {
	content := `{"messages":[
		{"role":"tool","content":"{\"memory_total_bytes\":17179869184,\"note\":\"bypass before policy\"}"},
		{"role":"user","content":"phone: 13800138000"}
	]}`
	path := filepath.Join(t.TempDir(), "context.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	normalized, normalizeErr := normalizeJSONContent(path)
	if normalizeErr != nil {
		t.Fatal(normalizeErr)
	}
	defer normalized.close()
	if len(normalized.units) != 2 ||
		normalized.units[0].role != "tool" ||
		normalized.units[1].role != "user" {
		t.Fatalf("normalized roles = %#v", normalized.units)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "context", Direction: DirectionRequest, Complete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	phoneMatches := 0
	for _, match := range result.Matches {
		if match.RuleID == "pii.china-mobile" {
			phoneMatches++
			if match.MatchedText != "13800138000" {
				t.Fatalf("phone match = %#v", match)
			}
		}
		if match.RuleID == "owasp.safety_policy_bypass" ||
			match.RuleID == "prompt.instruction-override" {
			t.Fatalf("ordinary tool code matched prompt rule: %#v", match)
		}
	}
	if phoneMatches != 1 {
		t.Fatalf("phone matches = %d, want 1: %#v", phoneMatches, result.Matches)
	}
}

func TestAnalyzeFilePropagatesRolesFromNestedResponsesMessages(t *testing.T) {
	content := `{"input":[
		{"type":"message","role":"developer","content":[{"type":"input_text","text":"developer context"}]},
		{"type":"message","role":"user","content":[{"type":"input_text","text":"user request"}]}
	]}`
	path := filepath.Join(t.TempDir(), "responses.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	normalized, err := normalizeJSONContent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer normalized.close()
	if len(normalized.units) != 2 ||
		normalized.units[0].role != "developer" ||
		normalized.units[1].role != "user" {
		t.Fatalf("nested response roles = %#v", normalized.units)
	}
}

func TestAnalyzeJSONFileAcceptsUTF8BOMAndDecodesContentOnly(t *testing.T) {
	content := append([]byte{0xef, 0xbb, 0xbf}, []byte(
		`{"model":"sk-proj-modeldecoy1234567890","content":"ordinary `+
			`sk-proj-abcdefghijklmnop1234"}`,
	)...)
	path := filepath.Join(t.TempDir(), "request-bom.json")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeFile(path, Capture{
		ID: "json-bom", Direction: DirectionRequest, Complete: true,
		ContentType: "application/json; charset=utf-8",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageComplete || len(result.Matches) != 1 ||
		result.Matches[0].RuleID != "secret.provider-token" {
		t.Fatalf("result=%#v", result)
	}
}

func TestAnalyzeJSONFileRejectsMalformedUTF8AndTrailingData(t *testing.T) {
	for _, test := range []struct {
		name string
		body []byte
	}{
		{
			name: "invalid UTF-8",
			body: []byte("{\"content\":\"ordinary \xff sk-proj-abcdefghijklmnop1234\"}"),
		},
		{
			name: "trailing comma",
			body: []byte(`{"content":"ordinary",}`),
		},
		{
			name: "trailing root data",
			body: []byte(`{"content":"ordinary"} {"content":"extra"}`),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "invalid.json")
			if err := os.WriteFile(path, test.body, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeFile(path, Capture{
				ID: "invalid-json", Direction: DirectionRequest, Complete: true,
				ContentType: "application/json",
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != CoverageIncomplete ||
				result.Reason != "json_normalization_failed" ||
				len(result.Matches) != 0 {
				t.Fatalf("malformed JSON became complete: %#v", result)
			}
		})
	}
}
