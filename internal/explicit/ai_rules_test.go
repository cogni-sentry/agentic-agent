package explicit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
)

func TestRefreshAIRulesInstallsOnlyValidVersionedBundle(t *testing.T) {
	original := aimatch.CurrentRuleBundle()
	t.Cleanup(func() { _ = aimatch.InstallRuleBundle(original) })
	bundle := aimatch.RuleBundle{
		SchemaVersion: aimatch.ResultSchemaVersion, RulesetVersion: "terminal-custom-v1",
		EngineVersion: aimatch.EngineVersion, NormalizerVersion: aimatch.NormalizerVersion,
		Rules: []aimatch.RuleDefinition{{
			ID: "custom.terminal", Version: 1, Category: "customer_identifier",
			EvidenceClass: aimatch.EvidenceDeterministic,
			Severity:      "medium", Confidence: "high",
			UnitKinds: []aimatch.UnitKind{aimatch.UnitText},
			Pattern:   `\bTERM-[0-9]{6}\b`, MaskedExcerpt: "[TERMINAL ID]",
		}},
	}
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			t.Errorf("method=%s", request.Method)
		}
		_ = json.NewEncoder(writer).Encode(bundle)
	}))
	defer gateway.Close()
	proxy := newAIAuditTestProxy(t, gateway, gateway)
	proxy.refreshAIRules(context.Background())
	result := aimatch.Analyze(aimatch.Capture{
		ID: "req", Direction: aimatch.DirectionRequest, Complete: true,
		Units: []aimatch.Unit{{
			ID: "unit", Kind: aimatch.UnitText, Complete: true, Text: "TERM-123456",
		}},
	})
	if result.RulesetVersion != bundle.RulesetVersion ||
		len(result.Matches) != 1 || result.Matches[0].RuleID != "custom.terminal" {
		t.Fatalf("refreshed rules were not installed: %#v", result)
	}
}

func TestHeartbeatThrottlesUnchangedRuleRefreshes(t *testing.T) {
	original := aimatch.CurrentRuleBundle()
	t.Cleanup(func() { _ = aimatch.InstallRuleBundle(original) })
	var requests atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(writer).Encode(original)
	}))
	defer gateway.Close()
	proxy := newAIAuditTestProxy(t, gateway, gateway)

	proxy.aiRulesRefreshAt.Store(time.Now().Add(-2 * time.Second).UnixNano())
	proxy.onHeartbeatSuccess()
	time.Sleep(100 * time.Millisecond)
	if requests.Load() != 0 {
		t.Fatalf("heartbeat refreshed rules inside interval: requests=%d", requests.Load())
	}

	proxy.aiRulesRefreshAt.Store(time.Now().Add(-aiRulesRefreshInterval - time.Second).UnixNano())
	proxy.onHeartbeatSuccess()
	deadline := time.Now().Add(time.Second)
	for requests.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if requests.Load() != 1 {
		t.Fatalf("periodic rule refresh requests=%d, want 1", requests.Load())
	}
	proxy.aiRulesRefreshAt.Store(time.Now().Add(-2 * time.Second).UnixNano())
	proxy.onHeartbeatSuccess()
	time.Sleep(100 * time.Millisecond)
	if requests.Load() != 1 {
		t.Fatalf("heartbeat repeated rule refresh: requests=%d", requests.Load())
	}
}
