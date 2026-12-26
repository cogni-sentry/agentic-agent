package explicit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func newAIRequestLedgerTestProxy(t *testing.T) (*Proxy, *telemetry.Store) {
	t.Helper()
	database, err := telemetry.OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		telemetry.SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &Proxy{config: Config{
		TerminalID: "terminal-ledger",
		Telemetry:  store,
	}}, store
}

func inspectLedgerRequest(
	t *testing.T,
	sessionID string,
	messages []string,
) (*http.Request, *aiRequestIncrementInspection) {
	t.Helper()
	rawMessages := make([]json.RawMessage, len(messages))
	for index := range messages {
		rawMessages[index] = json.RawMessage(messages[index])
	}
	encodedMessages, err := json.Marshal(rawMessages)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"ledger-model","chat_session_id":"` +
		sessionID + `","messages":` + string(encodedMessages) + `}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/chat/completions",
		bytes.NewReader(body),
	)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Length", strconv.Itoa(len(body)))
	inspection, ok := inspectDecodedAIRequestIncrementWithIdentity(
		request, "api.example.test", body, "terminal-ledger",
	)
	if !ok {
		t.Fatal("complete AI request was not inspected")
	}
	return request, inspection
}

func TestAIRequestMessageLedgerAnalyzesAndReportsOnlyMissingMessages(t *testing.T) {
	proxy, store := newAIRequestLedgerTestProxy(t)
	classification := aitraffic.Result{
		Class: aitraffic.ClassAI, Confidence: aitraffic.ConfidenceConfirmed,
		Reason: "test conversation", Protocol: "openai_chat",
	}
	system := `{"role":"system","content":"stable system"}`
	userOne := `{"role":"user","content":"first complete user message"}`
	assistantOne := `{"role":"assistant","content":"complete assistant answer"}`
	userTwo := `{"role":"user","content":"complete second user message"}`

	_, first := inspectLedgerRequest(
		t, "ledger-session", []string{system, userOne},
	)
	firstPlan, ok := proxy.planAIRequestMessageLedger(first, classification)
	if !ok || firstPlan.incremental || !firstPlan.hasReport ||
		len(firstPlan.analysisIDs) != 2 || len(firstPlan.reportIDs) != 2 {
		t.Fatalf("first plan = %#v, ok=%v", firstPlan, ok)
	}
	proxy.markAIRequestMessagesAnalyzed(firstPlan)
	if err := store.MarkAIConversationMessagesAcknowledged(
		first.stateKey, telemetry.AIConversationDirectionRequest,
		firstPlan.reportIDs,
	); err != nil {
		t.Fatal(err)
	}

	_, second := inspectLedgerRequest(
		t, "ledger-session",
		[]string{system, userOne, assistantOne, userTwo},
	)
	secondPlan, ok := proxy.planAIRequestMessageLedger(second, classification)
	if !ok || !secondPlan.incremental || !secondPlan.hasReport ||
		len(secondPlan.analysisIDs) != 2 || len(secondPlan.reportIDs) != 2 {
		t.Fatalf("second plan = %#v, ok=%v", secondPlan, ok)
	}
	for _, content := range []string{assistantOne, userTwo} {
		if !bytes.Contains(secondPlan.body, []byte(content)) ||
			!bytes.Contains(secondPlan.analysisBody, []byte(content)) {
			t.Fatalf("new message missing from delta plan: %s", content)
		}
	}
	for _, content := range []string{system, userOne} {
		if bytes.Contains(secondPlan.body, []byte(content)) ||
			bytes.Contains(secondPlan.analysisBody, []byte(content)) {
			t.Fatalf("already analyzed message was replayed: %s", content)
		}
	}
	proxy.markAIRequestMessagesAnalyzed(secondPlan)
	if err := store.MarkAIConversationMessagesAcknowledged(
		second.stateKey, telemetry.AIConversationDirectionRequest,
		secondPlan.reportIDs,
	); err != nil {
		t.Fatal(err)
	}

	// Context compaction removes the first user message, but new content is
	// still identified by content/occurrence rather than append-only position.
	compacted := `{"role":"user","content":"new compacted summary"}`
	_, third := inspectLedgerRequest(
		t, "ledger-session", []string{system, assistantOne, compacted},
	)
	thirdPlan, ok := proxy.planAIRequestMessageLedger(third, classification)
	if !ok || !thirdPlan.incremental ||
		len(thirdPlan.analysisIDs) != 1 || len(thirdPlan.reportIDs) != 1 {
		t.Fatalf("compacted plan = %#v, ok=%v", thirdPlan, ok)
	}
	if !bytes.Contains(thirdPlan.body, []byte(compacted)) ||
		bytes.Contains(thirdPlan.body, []byte(system)) {
		t.Fatalf("compacted delta = %s", thirdPlan.body)
	}
}

func TestAIRequestMessageLedgerSeparatesLocalRulesFromPlatformAck(t *testing.T) {
	proxy, store := newAIRequestLedgerTestProxy(t)
	classification := aitraffic.Result{
		Class: aitraffic.ClassAI, Confidence: aitraffic.ConfidenceConfirmed,
	}
	_, inspection := inspectLedgerRequest(
		t, "ledger-independent",
		[]string{`{"role":"user","content":"complete message"}`},
	)
	plan, ok := proxy.planAIRequestMessageLedger(inspection, classification)
	if !ok {
		t.Fatal("initial plan was not created")
	}
	// Local analysis completed, platform did not acknowledge.
	if err := store.MarkAIConversationMessagesAnalyzed(
		inspection.stateKey, telemetry.AIConversationDirectionRequest,
		aimatch.CurrentRulesetVersion(), plan.reportIDs, time.Now(),
	); err != nil {
		t.Fatal(err)
	}
	unacked, ok := proxy.planAIRequestMessageLedger(inspection, classification)
	if !ok || len(unacked.analysisIDs) != 0 ||
		len(unacked.reportIDs) != 1 || !unacked.hasReport {
		t.Fatalf("unacknowledged plan = %#v, ok=%v", unacked, ok)
	}
	if err := store.MarkAIConversationMessagesAcknowledged(
		inspection.stateKey, telemetry.AIConversationDirectionRequest,
		unacked.reportIDs,
	); err != nil {
		t.Fatal(err)
	}
	// Platform acknowledged, but local processing used an older ruleset.
	if err := store.MarkAIConversationMessagesAnalyzed(
		inspection.stateKey, telemetry.AIConversationDirectionRequest,
		"old-ruleset", plan.reportIDs, time.Now(),
	); err != nil {
		t.Fatal(err)
	}
	ruleChanged, ok := proxy.planAIRequestMessageLedger(inspection, classification)
	if !ok || len(ruleChanged.analysisIDs) != 1 ||
		len(ruleChanged.reportIDs) != 0 || ruleChanged.hasReport {
		t.Fatalf("rule-change plan = %#v, ok=%v", ruleChanged, ok)
	}
	if !strings.Contains(string(ruleChanged.analysisBody), "complete message") ||
		len(ruleChanged.body) != 0 {
		t.Fatalf("rule-change bodies analysis=%s report=%s",
			ruleChanged.analysisBody, ruleChanged.body)
	}
}

func TestResponseLedgerStoresLogicalStreamingMessagesOnly(t *testing.T) {
	proxy, store := newAIRequestLedgerTestProxy(t)
	body := []byte(
		"event: response.reasoning_text.delta\ndata: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"plan \"}\n\n" +
			"event: response.reasoning_text.delta\ndata: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"carefully\"}\n\n" +
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"final \"}\n\n" +
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"answer\"}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"final answer\"}]}]}}\n\n",
	)
	for attempt := 0; attempt < 2; attempt++ {
		messages := proxy.storeAIResponseLedgerMessages(
			"response-ledger-session", "flow-1:response",
			body, "text/event-stream", http.StatusOK,
		)
		if len(messages) != 2 {
			t.Fatalf("attempt %d stored messages = %#v", attempt+1, messages)
		}
		if messages[0].Event != "reasoning" ||
			!bytes.Contains(messages[0].Content, []byte("plan carefully")) ||
			messages[1].Event != "message" ||
			!bytes.Contains(messages[1].Content, []byte("final answer")) {
			t.Fatalf("attempt %d logical messages = %#v", attempt+1, messages)
		}
	}
	loaded, err := store.LoadAIConversationMessages(
		"response-ledger-session", telemetry.AIConversationDirectionResponse,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 {
		t.Fatalf("durable response messages = %#v", loaded)
	}
	for _, message := range loaded {
		if strings.Contains(strings.ToLower(message.Event), "delta") ||
			strings.Contains(strings.ToLower(message.Event), "completed") {
			t.Fatalf("raw stream frame was persisted: %#v", message)
		}
	}
}

func TestLargeCompleteAIMessagesPersistAndReportIncrementally(t *testing.T) {
	history := bytes.Repeat([]byte("h"), localMITMSampleBytes+(128<<10))
	buildPayload := func(withNewMessage bool) string {
		var body strings.Builder
		body.WriteString(`{"model":"ledger-model","chat_session_id":"large-ledger-session","messages":[`)
		body.WriteString(`{"role":"user","content":"baseline prompt"},`)
		body.WriteString(`{"role":"assistant","content":"`)
		body.Write(history)
		body.WriteString(`"}`)
		if withNewMessage {
			body.WriteString(`,{"role":"user","content":"new complete message"}`)
		}
		body.WriteString(`]}`)
		return body.String()
	}
	baseline := buildPayload(false)
	extended := buildPayload(true)
	var originBodies []string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		raw, _ := io.ReadAll(request.Body)
		originBodies = append(originBodies, string(raw))
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(
			writer,
			`{"choices":[{"message":{"role":"assistant","content":"origin answer"}}]}`,
		)
	}))
	defer origin.Close()
	var reports []protocol.AIAuditReport
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		switch request.URL.Path {
		case protocol.PathAIMatchRules:
			http.NotFound(writer, request)
			return
		case protocol.PathAICapture:
			writeBudgetCaptureReceipt(writer, request, io.Discard)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		reports = append(reports, report)
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	proxy, store := newAIRequestLedgerTestProxy(t)
	proxy.config.AppID = "com.example.client"
	proxy.config.GatewayAddress = gateway.Listener.Addr().String()
	proxy.config.Telemetry = store
	configured := newAIAuditTestProxyUnready(t, origin, gateway)
	proxy.healthURL = configured.healthURL
	proxy.directHTTPTransport = configured.directHTTPTransport
	proxy.gatewayForwardTransport = configured.gatewayForwardTransport
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)

	for _, payload := range []string{baseline, extended} {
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
	}
	if len(originBodies) != 2 ||
		originBodies[0] != baseline || originBodies[1] != extended {
		t.Fatal("large AI request forwarding was modified")
	}
	if len(reports) != 4 {
		t.Fatalf("reports = %d, want four", len(reports))
	}
	for index, report := range reports {
		if report.RequestCaptureID != "" && len(report.RequestBody) != 0 {
			t.Fatalf(
				"report %d contains both request capture %q and %d inline bytes",
				index, report.RequestCaptureID, len(report.RequestBody),
			)
		}
	}
	if reports[0].RequestIncremental ||
		!strings.Contains(string(reports[0].RequestBody), `"baseline prompt"`) &&
			reports[0].RequestCaptureID == "" {
		t.Fatalf("baseline request report = %#v", reports[0])
	}
	secondRequestReport := reports[2]
	if !secondRequestReport.RequestIncremental ||
		strings.Contains(string(secondRequestReport.RequestBody), string(history)) ||
		!strings.Contains(string(secondRequestReport.RequestBody), "new complete message") {
		t.Fatalf("incremental large request report = %#v", secondRequestReport)
	}
	stateKey := strings.Join([]string{
		"large-ledger-session", "127.0.0.1", "/v1/chat/completions", "messages",
	}, "\x00")
	storedRequests, err := store.LoadAIConversationMessages(
		stateKey, telemetry.AIConversationDirectionRequest,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(storedRequests) != 3 {
		t.Fatalf("persisted request messages = %d, want 3", len(storedRequests))
	}
	foundFullHistory := false
	for _, message := range storedRequests {
		if bytes.Contains(message.Content, history) &&
			len(message.Content) > len(history) {
			foundFullHistory = true
		}
		if !message.AnalysisComplete || !message.ReportAcknowledged {
			t.Fatalf("large message state = %#v", message)
		}
	}
	if !foundFullHistory {
		t.Fatal("complete large assistant message was not persisted locally")
	}
}
