package explicit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/telemetry"
)

func TestOfflineLocalRegexUsesPersistedPlatformBundleForRequestAndResponse(t *testing.T) {
	original := aimatch.CurrentRuleBundle()
	t.Cleanup(func() { _ = aimatch.InstallRuleBundle(original) })

	bundle := original
	bundle.RulesetVersion = "offline-platform-bundle-v1"
	bundle.Rules = append(append([]aimatch.RuleDefinition(nil), original.Rules...), aimatch.RuleDefinition{
		ID: "custom.offline-content", Version: 1, Category: "offline_test",
		EvidenceClass: aimatch.EvidenceDeterministic,
		Severity:      "high", Confidence: "high",
		UnitKinds: []aimatch.UnitKind{
			aimatch.UnitText, aimatch.UnitReasoning,
			aimatch.UnitToolArguments, aimatch.UnitToolResult,
		},
		Pattern:       `OFFLINE-(?:REQ|RESP)-[0-9]{6}`,
		MaskedExcerpt: "[OFFLINE RULE]",
	})
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/internal/guard/ai-match-rules" {
			http.NotFound(writer, request)
			return
		}
		_ = json.NewEncoder(writer).Encode(bundle)
	}))

	originResponse := `{"choices":[{"message":{"role":"assistant","content":"offline response OFFLINE-RESP-654321"}}]}`
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, originResponse)
	}))
	defer origin.Close()

	database, err := telemetry.OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"), telemetry.SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	proxy.config.Telemetry = store
	proxy.refreshAIRules(context.Background())

	// Simulate a Guard restart: discard the in-memory bundle, restore the
	// built-in default, then load the platform rule bundle from local storage.
	if err := aimatch.InstallRuleBundle(original); err != nil {
		t.Fatal(err)
	}
	proxy.loadPersistedAIRules()
	if got := aimatch.CurrentRulesetVersion(); got != bundle.RulesetVersion {
		t.Fatalf("offline ruleset = %q, want %q", got, bundle.RulesetVersion)
	}

	// Disconnect the management platform before any model traffic. Business
	// traffic and local regex matching must continue independently.
	gateway.Close()
	proxy.gatewayForwardTransport = nil
	proxy.aiAuditWait.Store(false)
	payload := `{"model":"offline-model","messages":[{"role":"user","content":"offline request OFFLINE-REQ-123456"}]}`
	response, _, err := proxy.forwardLocalMITMRequest(
		newAIAuditTestRequest(t, origin, payload),
		"https",
		localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
	)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(body) != originResponse {
		t.Fatalf("offline origin response status=%d body=%q err=%v", response.StatusCode, body, err)
	}

	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	foundRequest, foundResponse := false, false
	for _, session := range snapshot.Sessions {
		if session.AIContent == nil {
			continue
		}
		requestMatch := session.AIContent.RequestMatch
		responseMatch := session.AIContent.ResponseMatch
		if matchResultHasRule(requestMatch, "custom.offline-content", bundle.RulesetVersion) {
			foundRequest = true
		}
		if matchResultHasRule(responseMatch, "custom.offline-content", bundle.RulesetVersion) {
			foundResponse = true
		}
	}
	if !foundRequest || !foundResponse {
		t.Fatalf("offline local matches request=%v response=%v sessions=%d",
			foundRequest, foundResponse, len(snapshot.Sessions))
	}
}

func matchResultHasRule(result *aimatch.Result, ruleID, rulesetVersion string) bool {
	if result == nil || result.Status != aimatch.CoverageComplete ||
		result.RulesetVersion != rulesetVersion {
		return false
	}
	for _, match := range result.Matches {
		if match.RuleID == ruleID {
			return true
		}
	}
	return false
}
