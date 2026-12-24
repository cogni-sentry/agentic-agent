package explicit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func newAIAuditWatermarkTestProxy(
	t *testing.T,
	path string,
) (*Proxy, *telemetry.Store) {
	t.Helper()
	database, err := telemetry.OpenSQLite(path, telemetry.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	return &Proxy{config: Config{
		Telemetry:  store,
		TerminalID: "terminal-watermark",
		AppID:      "com.openai.codex",
	}}, store
}

func TestAIIncrementalWatermarkSurvivesTerminalRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	firstProxy, firstStore := newAIAuditWatermarkTestProxy(t, path)
	first := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"}
	]}`)
	second := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"},
		{"role":"assistant","content":"first answer"},
		{"role":"user","content":"second prompt"}
	]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	request.Header.Set(protocol.HeaderChatSessionID, "restart-session")
	inspection, ok := inspectAIRequestIncrementWithIdentity(
		request,
		"api.deepseek.com",
		first,
		firstProxy.aiChatSessionIdentity(request, telemetry.ProcessInfo{}),
	)
	if !ok {
		t.Fatal("first request was not inspectable")
	}
	stateKey, _ := firstProxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class:      aitraffic.ClassAI,
		Confidence: aitraffic.ConfidenceConfirmed,
		Provider:   "api.deepseek.com",
		Protocol:   "chat_completions",
	})
	firstProxy.finishIncrementalAIAudit(stateKey, true)
	if _, found, err := firstStore.LoadAIAuditWatermark(stateKey); err != nil || !found {
		t.Fatalf("confirmed watermark was not persisted found=%v err=%v", found, err)
	}
	if err := firstStore.Close(); err != nil {
		t.Fatal(err)
	}

	restartedProxy, restartedStore := newAIAuditWatermarkTestProxy(t, path)
	defer restartedStore.Close()
	request = httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	request.Header.Set(protocol.HeaderChatSessionID, "restart-session")
	body, incremental, count, restartedKey :=
		restartedProxy.incrementalAIAuditRequest(
			request, "api.deepseek.com", second,
		)
	if !incremental || count != 3 ||
		strings.Contains(string(body), "first prompt") ||
		!strings.Contains(string(body), "first answer") ||
		!strings.Contains(string(body), "second prompt") {
		t.Fatalf(
			"restarted incremental=%v count=%d body=%s",
			incremental, count, body,
		)
	}
	restartedProxy.finishIncrementalAIAudit(restartedKey, true)
}

func TestAIFailedDeliveryRetriesConfirmedDeltaInsteadOfFullBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	proxy, store := newAIAuditWatermarkTestProxy(t, path)
	defer store.Close()
	first := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"}
	]}`)
	second := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"},
		{"role":"user","content":"retry prompt"}
	]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	request.Header.Set(protocol.HeaderChatSessionID, "retry-session")
	inspection, ok := inspectAIRequestIncrementWithIdentity(
		request,
		"api.deepseek.com",
		first,
		proxy.aiChatSessionIdentity(request, telemetry.ProcessInfo{}),
	)
	if !ok {
		t.Fatal("first request was not inspectable")
	}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class:      aitraffic.ClassAI,
		Confidence: aitraffic.ConfidenceConfirmed,
		Provider:   "api.deepseek.com",
		Protocol:   "chat_completions",
	})
	proxy.finishIncrementalAIAudit(stateKey, true)

	_, incremental, _, stateKey := proxy.incrementalAIAuditRequest(
		request, "api.deepseek.com", second,
	)
	if !incremental {
		t.Fatal("second request did not use the confirmed watermark")
	}
	proxy.finishIncrementalAIAudit(stateKey, false)

	body, incremental, count, retryKey := proxy.incrementalAIAuditRequest(
		request, "api.deepseek.com", second,
	)
	if !incremental || count != 2 ||
		strings.Contains(string(body), "first prompt") ||
		!bytes.Contains(body, []byte("retry prompt")) {
		t.Fatalf(
			"retry incremental=%v count=%d body=%s",
			incremental, count, body,
		)
	}
	proxy.finishIncrementalAIAudit(retryKey, true)
}

func TestAIAuditRuleReplacementKeepsConfirmedHistoryWatermark(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	proxy, store := newAIAuditWatermarkTestProxy(t, path)
	defer store.Close()
	first := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"}
	]}`)
	second := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"},
		{"role":"user","content":"second prompt"}
	]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	request.Header.Set(protocol.HeaderChatSessionID, "rule-change-session")
	inspection, ok := inspectAIRequestIncrementWithIdentity(
		request,
		"api.deepseek.com",
		first,
		proxy.aiChatSessionIdentity(request, telemetry.ProcessInfo{}),
	)
	if !ok {
		t.Fatal("first request was not inspectable")
	}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class:      aitraffic.ClassAI,
		Confidence: aitraffic.ConfidenceConfirmed,
	})
	proxy.finishIncrementalAIAudit(stateKey, true)
	if _, found, err := store.LoadAIAuditWatermark(stateKey); err != nil || !found {
		t.Fatalf("watermark was not persisted found=%v err=%v", found, err)
	}
	watermark, found, err := store.LoadAIAuditWatermark(stateKey)
	if err != nil || !found {
		t.Fatalf("watermark was not available found=%v err=%v", found, err)
	}
	watermark.RulesetVersion = "previous-ruleset"
	if err := store.SaveAIAuditWatermark(stateKey, watermark); err != nil {
		t.Fatal(err)
	}

	proxy.clearIncrementalAIAuditStates()
	body, incremental, count, _ := proxy.incrementalAIAuditRequest(
		request, "api.deepseek.com", second,
	)
	if !incremental || count != 2 ||
		bytes.Contains(body, []byte("first prompt")) ||
		!bytes.Contains(body, []byte("second prompt")) {
		t.Fatalf(
			"rule replacement uploaded historical messages again: incremental=%v count=%d body=%s",
			incremental, count, body,
		)
	}
}

func TestAIBranchingHistorySendsOnlyUnseenMessagesFromLocalHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	proxy, store := newAIAuditWatermarkTestProxy(t, path)
	defer store.Close()
	baseline := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"},
		{"role":"assistant","content":"first answer"},
		{"role":"user","content":"second prompt"}
	]}`)
	branch := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"},
		{"role":"assistant","content":"first answer"}
	]}`)
	extended := []byte(`{"model":"deepseek-chat","messages":[
		{"role":"user","content":"first prompt"},
		{"role":"assistant","content":"first answer"},
		{"role":"user","content":"new branch prompt"}
	]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	request.Header.Set(protocol.HeaderChatSessionID, "branch-session")
	inspection, ok := inspectAIRequestIncrementWithIdentity(
		request,
		"api.deepseek.com",
		baseline,
		proxy.aiChatSessionIdentity(request, telemetry.ProcessInfo{}),
	)
	if !ok {
		t.Fatal("baseline request was not inspectable")
	}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class:      aitraffic.ClassAI,
		Confidence: aitraffic.ConfidenceConfirmed,
	})
	proxy.finishIncrementalAIAudit(stateKey, true)

	deltaBody, incremental, count, branchKey := proxy.incrementalAIAuditRequest(
		request, "api.deepseek.com", branch,
	)
	var branchEnvelope struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(deltaBody, &branchEnvelope); err != nil {
		t.Fatal(err)
	}
	if !incremental || count != 2 || len(branchEnvelope.Messages) != 0 {
		t.Fatalf("shorter branch incremental=%v count=%d body=%s",
			incremental, count, deltaBody)
	}
	proxy.finishIncrementalAIAudit(branchKey, true)

	deltaBody, incremental, count, extendedKey := proxy.incrementalAIAuditRequest(
		request, "api.deepseek.com", extended,
	)
	var extendedEnvelope struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(deltaBody, &extendedEnvelope); err != nil {
		t.Fatal(err)
	}
	if !incremental || count != 3 || len(extendedEnvelope.Messages) != 1 ||
		extendedEnvelope.Messages[0].Content != "new branch prompt" {
		t.Fatalf("branch extension incremental=%v count=%d body=%s",
			incremental, count, deltaBody)
	}
	proxy.finishIncrementalAIAudit(extendedKey, true)
}
