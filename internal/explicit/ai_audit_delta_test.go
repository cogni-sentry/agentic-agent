package explicit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

type orderedAuditRoundTripper struct {
	mu      sync.Mutex
	phases  []string
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

type failingAuditRoundTripper struct{}

func (failingAuditRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("audit gateway unavailable")
}

func BenchmarkIncrementalAIRequestLargeHistory(b *testing.B) {
	build := func(count int) []byte {
		var body bytes.Buffer
		body.WriteString(`{"model":"deepseek-flash","prompt_cache_key":"large-session","input":[`)
		for index := 0; index < count; index++ {
			if index > 0 {
				body.WriteByte(',')
			}
			body.WriteString(`{"role":"user","content":"`)
			body.Write(bytes.Repeat([]byte("history-"), 220))
			body.WriteString(`"}`)
		}
		body.WriteString(`]}`)
		return body.Bytes()
	}
	baseline := build(1800)
	current := build(1801)
	request := httptest.NewRequest(
		http.MethodPost, "https://api.deepseek.com/responses", nil,
	)
	inspection, ok := inspectAIRequestIncrement(
		request, "api.deepseek.com", baseline,
	)
	if !ok {
		b.Fatal("baseline request was not inspectable")
	}
	proxy := &Proxy{}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class: aitraffic.ClassAI, Confidence: aitraffic.ConfidenceConfirmed,
		Provider: "api.deepseek.com", Protocol: "responses",
	})
	proxy.finishIncrementalAIAudit(stateKey, true)

	b.SetBytes(int64(len(current)))
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		inspection, ok := inspectAIRequestIncrement(
			request, "api.deepseek.com", current,
		)
		if !ok {
			b.Fatal("current request was not inspectable")
		}
		plan, ok := proxy.tryAcquireAIIncrementalRequest(inspection)
		if !ok {
			b.Fatal("appended request did not acquire incremental processing")
		}
		proxy.finishIncrementalAIAudit(plan.stateKey, true)
	}
}

func (transport *orderedAuditRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	var report protocol.AIAuditReport
	if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
		return nil, err
	}
	if report.Phase == protocol.AIAuditPhaseRequest {
		transport.once.Do(func() { close(transport.started) })
		<-transport.release
	}
	transport.mu.Lock()
	transport.phases = append(transport.phases, report.Phase)
	transport.mu.Unlock()
	body, _ := json.Marshal(protocol.AIAuditDecisionResponse{
		Decision: protocol.AIAuditDecisionAllow,
		Mode:     "audit",
	})
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    request,
	}, nil
}

func (transport *orderedAuditRoundTripper) snapshot() []string {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return append([]string(nil), transport.phases...)
}

func TestAsyncAIAuditPreservesPerSessionDeliveryOrder(t *testing.T) {
	transport := &orderedAuditRoundTripper{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	proxy := &Proxy{
		healthURL:               "https://gateway.test/healthz",
		gatewayForwardTransport: transport,
		aiAuditSlots:            make(chan struct{}, 4),
	}
	proxy.SetReady(true)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	base := protocol.AIAuditReport{
		Phase:         protocol.AIAuditPhaseRequest,
		ReportID:      "ordered:request",
		RequestID:     "ordered",
		FlowID:        "ordered",
		ChatSessionID: "ordered-session",
		TargetHost:    "api.deepseek.com",
	}
	proxy.queueLocalAIAudit(request, base)
	select {
	case <-transport.started:
	case <-time.After(15 * time.Second):
		t.Fatal("first audit report did not start")
	}
	responseReport := base
	responseReport.Phase = protocol.AIAuditPhaseResponse
	responseReport.ReportID = "ordered:response"
	proxy.queueLocalAIAudit(request, responseReport)
	time.Sleep(50 * time.Millisecond)
	if phases := transport.snapshot(); len(phases) != 0 {
		t.Fatalf("later report overtook blocked request report: %v", phases)
	}
	close(transport.release)
	// The asynchronous transport performs a bounded retry before surfacing a
	// failure. Allow that retry to settle under race instrumentation instead
	// of asserting that it must finish inside one second.
	deadline := time.Now().Add(15 * time.Second)
	for len(transport.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	phases := transport.snapshot()
	if len(phases) != 2 ||
		phases[0] != protocol.AIAuditPhaseRequest ||
		phases[1] != protocol.AIAuditPhaseResponse {
		t.Fatalf("asynchronous audit delivery order = %v", phases)
	}
}

func TestIncrementalAIAuditRequestSendsOnlyAppendedMessages(t *testing.T) {
	proxy := &Proxy{}
	first := []byte(`{"model":"deepseek-chat","stream":false,"tools":[{"name":"large"}],"messages":[{"role":"user","content":"first prompt"}]}`)
	request := httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", bytes.NewReader(first))
	request.Header.Set(protocol.HeaderChatSessionID, "session-delta")

	body, incremental, count, stateKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", first)
	if incremental || count != 1 || !bytes.Equal(body, first) {
		t.Fatalf("baseline incremental=%v count=%d body=%s", incremental, count, body)
	}
	proxy.finishIncrementalAIAudit(stateKey, true)

	second := []byte(`{"model":"deepseek-chat","stream":false,"tools":[{"name":"large"}],"messages":[` +
		`{"role":"user","content":"first prompt"},` +
		`{"role":"assistant","content":"first answer"},` +
		`{"role":"user","content":"second prompt"}]}`)
	request = httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", bytes.NewReader(second))
	request.Header.Set(protocol.HeaderChatSessionID, "session-delta")
	body, incremental, count, stateKey = proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	if !incremental || count != 3 || len(body) >= len(second) {
		t.Fatalf("incremental=%v count=%d body_bytes=%d full_bytes=%d", incremental, count, len(body), len(second))
	}
	proxy.finishIncrementalAIAudit(stateKey, true)
	var envelope struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Messages) != 2 ||
		envelope.Messages[0].Content != "first answer" ||
		envelope.Messages[1].Content != "second prompt" {
		t.Fatalf("incremental messages = %#v", envelope.Messages)
	}

	request = httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", bytes.NewReader(second))
	request.Header.Set(protocol.HeaderChatSessionID, "session-delta")
	body, incremental, count, stateKey = proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	if !incremental || count != 3 || len(envelope.Messages) != 0 {
		t.Fatalf("duplicate suffix incremental=%v count=%d messages=%#v", incremental, count, envelope.Messages)
	}
	proxy.finishIncrementalAIAudit(stateKey, true)

	proxy.invalidateIncrementalAIAuditSession(protocol.AIAuditReport{
		ChatSessionID: "session-delta",
		TargetHost:    "api.deepseek.com",
	})
	request = httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", bytes.NewReader(second))
	request.Header.Set(protocol.HeaderChatSessionID, "session-delta")
	body, incremental, count, _ = proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	if incremental || count != 3 || !bytes.Equal(body, second) {
		t.Fatalf("failed delivery did not force a baseline: incremental=%v count=%d body=%s", incremental, count, body)
	}

	compacted := []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"replaced history"}]}`)
	request = httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", bytes.NewReader(compacted))
	request.Header.Set(protocol.HeaderChatSessionID, "session-delta")
	body, incremental, count, _ = proxy.incrementalAIAuditRequest(request, "api.deepseek.com", compacted)
	if incremental || count != 1 || !bytes.Equal(body, compacted) {
		t.Fatalf("compacted fallback incremental=%v count=%d body=%s", incremental, count, body)
	}
}

func TestAIIncrementalAcquisitionAllowsReservedAIPrefix(t *testing.T) {
	proxy := &Proxy{}
	firstBody := []byte(`{
		"model":"deepseek-chat",
		"prompt_cache_key":"body-session",
		"input":[
			{"role":"user","content":"first"},
			{"role":"assistant","content":"answer"}
		]
	}`)
	request := httptest.NewRequest(
		http.MethodPost, "https://api.deepseek.com/responses",
		bytes.NewReader(firstBody),
	)
	first, ok := inspectAIRequestIncrement(request, "api.deepseek.com", firstBody)
	if !ok || first.sessionID != "body-session" {
		t.Fatalf("first inspection = %#v, ok=%v", first, ok)
	}
	if _, ok := proxy.tryAcquireAIIncrementalRequest(first); ok {
		t.Fatal("new session was treated as incremental without a confirmed baseline")
	}
	classification := aitraffic.Result{
		Class: aitraffic.ClassAI, Provider: "api.deepseek.com",
		Protocol: "responses", Reason: "Responses schema",
	}
	stateKey, messageCount := proxy.reserveFullAIAuditBaseline(first, classification)
	if stateKey == "" || messageCount != 2 {
		t.Fatalf("baseline stateKey=%q count=%d", stateKey, messageCount)
	}
	inFlight, ok := proxy.tryAcquireAIIncrementalRequest(first)
	if !ok || !inFlight.incremental {
		t.Fatal("reserved baseline did not allow an in-flight incremental suffix")
	}
	proxy.finishIncrementalAIAudit(inFlight.stateKey, true)
	proxy.finishIncrementalAIAudit(stateKey, true)

	secondBody := []byte(`{
		"model":"deepseek-chat",
		"prompt_cache_key":"body-session",
		"input":[
			{"role":"user","content":"first"},
			{"role":"assistant","content":"answer"},
			{"role":"user","content":"second"}
		]
	}`)
	request = httptest.NewRequest(
		http.MethodPost, "https://api.deepseek.com/responses",
		bytes.NewReader(secondBody),
	)
	second, ok := inspectAIRequestIncrement(request, "api.deepseek.com", secondBody)
	if !ok {
		t.Fatal("second request was not inspectable")
	}
	plan, ok := proxy.tryAcquireAIIncrementalRequest(second)
	if !ok || !plan.incremental || plan.messageCount != 3 ||
		plan.classification.Class != aitraffic.ClassAI ||
		strings.Contains(string(plan.body), `"first"`) ||
		!strings.Contains(string(plan.body), `"second"`) {
		t.Fatalf("incremental plan = %#v, ok=%v", plan, ok)
	}
	proxy.finishIncrementalAIAudit(plan.stateKey, true)

	compacted := []byte(`{
		"model":"deepseek-chat",
		"prompt_cache_key":"body-session",
		"input":[{"role":"user","content":"replacement"}]
	}`)
	request = httptest.NewRequest(
		http.MethodPost, "https://api.deepseek.com/responses",
		bytes.NewReader(compacted),
	)
	compactedInspection, ok := inspectAIRequestIncrement(
		request, "api.deepseek.com", compacted,
	)
	if !ok {
		t.Fatal("compacted request was not inspectable")
	}
	compactedPlan, ok := proxy.tryAcquireAIIncrementalRequest(compactedInspection)
	if !ok || !compactedPlan.incremental ||
		!strings.Contains(string(compactedPlan.body), "replacement") ||
		strings.Contains(string(compactedPlan.body), `"first"`) {
		t.Fatalf("rewritten history plan = %#v, ok=%v", compactedPlan, ok)
	}
}

func TestAIRuleReplacementInvalidatesIncrementalSessions(t *testing.T) {
	proxy := &Proxy{}
	body := []byte(`{"prompt_cache_key":"rule-session","messages":[{"role":"user","content":"hello"}]}`)
	request := httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/responses", nil)
	inspection, ok := inspectAIRequestIncrement(request, "api.deepseek.com", body)
	if !ok {
		t.Fatal("request was not inspectable")
	}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class: aitraffic.ClassAI, Protocol: "responses",
	})
	proxy.finishIncrementalAIAudit(stateKey, true)
	if _, ok := proxy.tryAcquireAIIncrementalRequest(inspection); !ok {
		t.Fatal("test setup did not produce an acknowledged incremental session")
	}
	proxy.clearIncrementalAIAuditStates()
	if _, ok := proxy.tryAcquireAIIncrementalRequest(inspection); ok {
		t.Fatal("rule replacement did not invalidate the processed-message watermark")
	}
}

func TestGatewayDisconnectInvalidatesIncrementalSessions(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(true)
	body := []byte(`{"prompt_cache_key":"gateway-session","messages":[{"role":"user","content":"hello"}]}`)
	request := httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/responses", nil)
	inspection, ok := inspectAIRequestIncrement(request, "api.deepseek.com", body)
	if !ok {
		t.Fatal("request was not inspectable")
	}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(inspection, aitraffic.Result{
		Class: aitraffic.ClassAI, Protocol: "responses",
	})
	proxy.finishIncrementalAIAudit(stateKey, true)
	proxy.SetReady(false)
	proxy.aiAuditDeltaMu.Lock()
	pending := len(proxy.aiAuditDeltaStates)
	proxy.aiAuditDeltaMu.Unlock()
	if pending != 0 {
		t.Fatalf("gateway disconnect retained %d incremental states", pending)
	}
}

func TestAsyncAuditFailureForcesCompleteBaselineOnNextRequest(t *testing.T) {
	proxy := &Proxy{
		healthURL:               "https://gateway.test/healthz",
		gatewayForwardTransport: failingAuditRoundTripper{},
		aiAuditSlots:            make(chan struct{}, 1),
	}
	proxy.SetReady(true)
	first := []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"first"}]}`)
	second := []byte(`{"model":"deepseek-chat","messages":[` +
		`{"role":"user","content":"first"},` +
		`{"role":"assistant","content":"answer"},` +
		`{"role":"user","content":"second"}]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		bytes.NewReader(second),
	)
	request.Header.Set(protocol.HeaderChatSessionID, "session-failure")
	_, _, _, stateKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", first)
	proxy.finishIncrementalAIAudit(stateKey, true)
	_, incremental, _, stateKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	if !incremental {
		t.Fatal("test setup did not produce an incremental request")
	}
	proxy.queueLocalAIAudit(request, protocol.AIAuditReport{
		Phase:         protocol.AIAuditPhaseRequest,
		ReportID:      "failure:request",
		RequestID:     "failure",
		FlowID:        "failure",
		ChatSessionID: "session-failure",
		TargetHost:    "api.deepseek.com",
	}, stateKey)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		proxy.aiAuditDeltaMu.Lock()
		pending := len(proxy.aiAuditDeltaStates)
		proxy.aiAuditDeltaMu.Unlock()
		if pending == 0 && len(proxy.aiAuditSlots) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	body, incremental, count, _ := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	if incremental || count != 3 || !bytes.Equal(body, second) {
		t.Fatalf("failed async delivery did not resync baseline: incremental=%v count=%d body=%s", incremental, count, body)
	}
}

func TestInFlightIncrementalAuditSendsSuffixWithoutWaitingForBaselineAck(t *testing.T) {
	proxy := &Proxy{}
	first := []byte(`{"messages":[{"role":"user","content":"first"}]}`)
	second := []byte(`{"messages":[{"role":"user","content":"first"},{"role":"user","content":"second"}]}`)
	third := []byte(`{"messages":[{"role":"user","content":"first"},{"role":"user","content":"second"},{"role":"user","content":"third"}]}`)
	request := httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", nil)
	request.Header.Set(protocol.HeaderChatSessionID, "session-in-flight")

	_, incremental, _, firstKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", first)
	if incremental {
		t.Fatal("first request should establish a baseline")
	}
	body, incremental, count, secondKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	if !incremental || count != 2 || strings.Contains(string(body), `"first"`) ||
		!strings.Contains(string(body), `"second"`) || secondKey != firstKey {
		t.Fatalf("request behind an unacknowledged baseline did not send its suffix: incremental=%v count=%d key=%q/%q", incremental, count, firstKey, secondKey)
	}
	_, incremental, _, thirdKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", third)
	if !incremental {
		t.Fatal("request behind an unacknowledged incremental suffix did not send its suffix")
	}

	proxy.finishIncrementalAIAudit(firstKey, true)
	proxy.finishIncrementalAIAudit(secondKey, true)
	proxy.finishIncrementalAIAudit(thirdKey, true)
	fourth := []byte(`{"messages":[{"role":"user","content":"first"},{"role":"user","content":"second"},{"role":"user","content":"third"},{"role":"user","content":"fourth"}]}`)
	body, incremental, count, _ = proxy.incrementalAIAuditRequest(request, "api.deepseek.com", fourth)
	if !incremental || count != 4 || strings.Contains(string(body), `"first"`) ||
		!strings.Contains(string(body), `"fourth"`) {
		t.Fatalf("next request did not use the acknowledged baseline: incremental=%v count=%d body=%s", incremental, count, body)
	}
}

func TestFailedInFlightAuditReestablishesBaselineThenResumesIncremental(t *testing.T) {
	proxy := &Proxy{}
	first := []byte(`{"messages":[{"role":"user","content":"first"}]}`)
	second := []byte(`{"messages":[{"role":"user","content":"first"},{"role":"user","content":"second"}]}`)
	third := []byte(`{"messages":[{"role":"user","content":"first"},{"role":"user","content":"second"},{"role":"user","content":"third"}]}`)
	request := httptest.NewRequest(http.MethodPost, "https://api.deepseek.com/v1/chat/completions", nil)
	request.Header.Set(protocol.HeaderChatSessionID, "session-failure-drain")

	_, _, _, firstKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", first)
	_, _, _, secondKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", second)
	proxy.finishIncrementalAIAudit(firstKey, false)
	_, incremental, _, thirdKey := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", third)
	if incremental {
		t.Fatal("new request resumed incremental delivery before failed queue drained")
	}
	proxy.finishIncrementalAIAudit(secondKey, true)
	proxy.finishIncrementalAIAudit(thirdKey, true)

	body, incremental, count, _ := proxy.incrementalAIAuditRequest(request, "api.deepseek.com", third)
	if !incremental || count != 3 || !bytes.Contains(body, []byte(`"messages":[]`)) {
		t.Fatalf("acknowledged fallback did not resume incremental delivery: incremental=%v count=%d body=%s", incremental, count, body)
	}
}

func TestLocalMITMAuditReportsIncrementalSuffixForRequestAndResponse(t *testing.T) {
	var originMu sync.Mutex
	var originBodies []string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read origin request: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		originMu.Lock()
		originBodies = append(originBodies, string(body))
		originMu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"origin answer"}}]}`)
	}))
	defer origin.Close()

	var mu sync.Mutex
	var reports []protocol.AIAuditReport
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == protocol.PathAIMatchRules {
			http.NotFound(writer, request)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, report)
		mu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxyUnready(t, origin, gateway)
	proxy.config.Telemetry = telemetry.NewStore(
		16, time.Now().UTC(), "", "", "", "", nil,
	)
	database, err := telemetry.OpenSQLite(
		filepath.Join(t.TempDir(), "incremental.db"),
		telemetry.SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.config.Telemetry.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := proxy.config.Telemetry.Close(); err != nil {
			t.Errorf("close incremental audit telemetry: %v", err)
		}
	})
	proxy.SetReady(true)
	stateKey := strings.Join([]string{
		"session-incremental-e2e",
		strings.Split(strings.TrimPrefix(origin.URL, "https://"), ":")[0],
		"/v1/chat/completions",
		"messages",
	}, "\x00")
	waitForAcknowledgedMessages := func(
		wantRequest, wantResponse int,
	) ([]telemetry.AIConversationMessage, []telemetry.AIConversationMessage) {
		t.Helper()
		// Asynchronous gateway delivery may wait behind capture uploads and
		// other concurrent tests. This is deliberately longer than the
		// production async report timeout so load changes the elapsed time,
		// never the expected report count.
		deadline := time.Now().Add(45 * time.Second)
		for {
			requestMessages, requestErr := proxy.config.Telemetry.LoadAIConversationMessages(
				stateKey, telemetry.AIConversationDirectionRequest,
			)
			responseMessages, responseErr := proxy.config.Telemetry.LoadAIConversationMessages(
				stateKey, telemetry.AIConversationDirectionResponse,
			)
			if requestErr != nil {
				t.Fatal(requestErr)
			}
			if responseErr != nil {
				t.Fatal(responseErr)
			}
			allAcknowledged := len(requestMessages) == wantRequest &&
				len(responseMessages) == wantResponse
			for _, message := range append(requestMessages, responseMessages...) {
				if !message.AnalysisComplete || !message.ReportAcknowledged {
					allAcknowledged = false
				}
			}
			if allAcknowledged {
				return requestMessages, responseMessages
			}
			if time.Now().After(deadline) {
				t.Fatalf(
					"timed out waiting for acknowledged messages: request=%d/%d response=%d/%d",
					len(requestMessages), wantRequest, len(responseMessages), wantResponse,
				)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	payloads := []string{
		`{"model":"request-model","chat_session_id":"session-incremental-e2e","messages":[{"role":"user","content":"first prompt"}]}`,
		`{"model":"request-model","chat_session_id":"session-incremental-e2e","messages":[` +
			`{"role":"user","content":"first prompt"},` +
			`{"role":"assistant","content":"first answer"},` +
			`{"role":"user","content":"second prompt"}]}`,
	}
	for payloadIndex, payload := range payloads {
		response, _, err := proxy.forwardLocalMITMRequest(
			newAIAuditTestRequest(t, origin, payload),
			"https",
			localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
		)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if payloadIndex == 0 {
			// Let the asynchronous baseline request and response be
			// acknowledged before the next turn. The next turn must then
			// report only its suffix, independently of scheduler load.
			_ = waitForAIAuditReports(t, &mu, &reports, 2)
			waitForAcknowledgedMessages(1, 1)
		}
	}
	originMu.Lock()
	gotOriginBodies := append([]string(nil), originBodies...)
	originMu.Unlock()
	if len(gotOriginBodies) != len(payloads) ||
		gotOriginBodies[0] != payloads[0] ||
		gotOriginBodies[1] != payloads[1] {
		t.Fatal("incremental analysis changed the request bytes sent to the origin")
	}

	reportSnapshot := waitForAIAuditReports(t, &mu, &reports, 4)
	reports = reportSnapshot
	if len(reports) != 4 {
		t.Fatalf("audit reports = %d, want four request/response reports", len(reports))
	}
	if reports[0].RequestIncremental || reports[0].RequestMessageCount != 1 {
		t.Fatalf("baseline request metadata = %+v", reports[0])
	}
	for _, index := range []int{2, 3} {
		report := reports[index]
		if !report.RequestIncremental || report.RequestMessageCount != 3 {
			t.Fatalf("report %d incremental=%v count=%d", index, report.RequestIncremental, report.RequestMessageCount)
		}
		if strings.Contains(string(report.RequestBody), "first prompt") ||
			!strings.Contains(string(report.RequestBody), "first answer") ||
			!strings.Contains(string(report.RequestBody), "second prompt") {
			t.Fatalf("report %d request body = %s", index, report.RequestBody)
		}
	}
	requestMessages, responseMessages := waitForAcknowledgedMessages(3, 2)
	messageCounts := map[int]bool{}
	for _, session := range proxy.config.Telemetry.QuerySessions(
		telemetry.SessionQuery{PageSize: 16},
	).Items {
		if session.AIContent == nil || session.AIContent.RequestStructure == nil {
			continue
		}
		messageCounts[len(session.AIContent.RequestStructure.Messages)] = true
	}
	if !messageCounts[1] || !messageCounts[2] || messageCounts[3] {
		t.Fatalf(
			"local structures must contain baseline then delta messages only: %v",
			messageCounts,
		)
	}
	if len(requestMessages) != 3 {
		t.Fatalf("persisted request messages = %#v", requestMessages)
	}
	for _, message := range requestMessages {
		if !message.AnalysisComplete || !message.ReportAcknowledged ||
			len(message.Content) == 0 {
			t.Fatalf("incomplete persisted request message = %#v", message)
		}
	}
	if len(responseMessages) != 2 {
		t.Fatalf("persisted response messages = %#v", responseMessages)
	}
	for _, message := range responseMessages {
		if !message.AnalysisComplete || !message.ReportAcknowledged ||
			!bytes.Contains(message.Content, []byte("origin answer")) {
			t.Fatalf("incomplete persisted response message = %#v", message)
		}
	}
}

func TestLocalMITMLargeCaptureRecoversSessionAndIncrementalDelta(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("oversized capture throughput is validated without race instrumentation")
	}
	history := bytes.Repeat([]byte("h"), localMITMSampleBytes+1024)
	buildPayload := func(includeNewPrompt bool) string {
		var body bytes.Buffer
		body.WriteString(`{"model":"request-model","messages":[`)
		body.WriteString(`{"role":"user","content":"first prompt"},`)
		body.WriteString(`{"role":"assistant","content":"`)
		body.Write(history)
		body.WriteString(`"}`)
		if includeNewPrompt {
			body.WriteString(`,{"role":"user","content":"new prompt"}`)
		}
		body.WriteString(`]}`)
		return body.String()
	}
	baselinePayload := buildPayload(false)
	currentPayload := buildPayload(true)

	var originBodies []string
	var originMu sync.Mutex
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read origin request: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		originMu.Lock()
		originBodies = append(originBodies, string(body))
		originMu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"origin answer"}}]}`)
	}))
	defer origin.Close()

	var reports []protocol.AIAuditReport
	var reportMu sync.Mutex
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == protocol.PathAICapture {
			_, _ = io.Copy(io.Discard, request.Body)
			total, _ := strconv.ParseInt(
				request.Header.Get(protocol.HeaderAICaptureTotal), 10, 64,
			)
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(writer).Encode(protocol.AICaptureReceipt{
				CaptureID: request.Header.Get(protocol.HeaderAICaptureID),
				Direction: request.Header.Get(protocol.HeaderAICaptureDirection),
				Total:     total,
				Offset:    total,
				SHA256:    request.Header.Get(protocol.HeaderAICaptureSHA256),
				Complete:  true,
			})
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		reportMu.Lock()
		reports = append(reports, report)
		reportMu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxyUnready(t, origin, gateway)
	proxy.config.Telemetry = telemetry.NewStore(
		16, time.Now().UTC(), "", "", "", "", nil,
	)
	proxy.SetReady(true)

	baselineRequest := newAIAuditTestRequest(t, origin, baselinePayload)
	target := strings.TrimPrefix(origin.URL, "https://")
	host := normalizeLocalMITMHost(target)
	identity := proxy.aiChatSessionIdentity(baselineRequest, telemetry.ProcessInfo{})
	baselineInspection, ok := inspectAIRequestIncrementWithIdentity(
		baselineRequest, host, []byte(baselinePayload), identity,
	)
	if !ok {
		t.Fatal("large baseline request was not inspectable")
	}
	stateKey, _ := proxy.reserveFullAIAuditBaseline(
		baselineInspection,
		aitraffic.Result{
			Class: aitraffic.ClassAI, Confidence: aitraffic.ConfidenceConfirmed,
			Provider: "api.example.test", Protocol: "llm_http",
		},
	)
	proxy.finishIncrementalAIAudit(stateKey, true)

	currentRequest := newAIAuditTestRequest(t, origin, currentPayload)

	response, _, err := proxy.forwardLocalMITMRequest(
		currentRequest,
		"https",
		localMITMConnection{target: target},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()

	originMu.Lock()
	if len(originBodies) != 1 || originBodies[0] != currentPayload {
		originMu.Unlock()
		t.Fatalf("large current request changed before origin: bodies=%d", len(originBodies))
	}
	originMu.Unlock()

	reports = waitForAIAuditReports(t, &reportMu, &reports, 2)
	if len(reports) != 2 {
		t.Fatalf("audit reports = %d, want request and response", len(reports))
	}
	requestReport := reports[0]
	if !strings.HasPrefix(requestReport.ChatSessionID, "ai-session-") {
		t.Fatalf("large request session ID = %q", requestReport.ChatSessionID)
	}
	if !requestReport.RequestIncremental ||
		requestReport.RequestCaptureID != "" ||
		!bytes.Contains(requestReport.RequestBody, []byte("new prompt")) ||
		bytes.Contains(requestReport.RequestBody, []byte("first prompt")) ||
		len(requestReport.RequestBody) > 1024 {
		t.Fatalf(
			"large request did not emit a bounded incremental delta: session=%q incremental=%v count=%d capture=%q bytes=%d",
			requestReport.ChatSessionID,
			requestReport.RequestIncremental,
			requestReport.RequestMessageCount,
			requestReport.RequestCaptureID,
			len(requestReport.RequestBody),
		)
	}
	if reports[1].ChatSessionID != requestReport.ChatSessionID {
		t.Fatalf(
			"response session %q differs from request session %q",
			reports[1].ChatSessionID,
			requestReport.ChatSessionID,
		)
	}
}

func waitForAIAuditReports(
	t *testing.T,
	mu *sync.Mutex,
	reports *[]protocol.AIAuditReport,
	want int,
) []protocol.AIAuditReport {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		mu.Lock()
		if len(*reports) >= want {
			snapshot := append([]protocol.AIAuditReport(nil), (*reports)...)
			mu.Unlock()
			return snapshot
		}
		count := len(*reports)
		mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d AI audit reports; received %d", want, count)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
