package explicit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/aimatchbridge"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMWebSocketAuditsOnlyCompleteLogicalRequests(t *testing.T) {
	request, err := http.NewRequest(
		http.MethodGet,
		"https://ws.example.test/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := &localMITMForwardContext{
		flowID: "flow-ws",
		host:   "ws.example.test",
		classification: aitraffic.Result{
			Class:    aitraffic.ClassAI,
			Provider: "synthetic-provider",
			Protocol: "websocket",
		},
	}
	proxy := &Proxy{}
	tracker := newLocalMITMWebSocketAuditTracker()
	if got := tracker.ObserveRequest(
		[]byte(`{"type":"input_text.delta","delta":"partial"}`), false,
	); len(got) != 0 || !tracker.requestPending() ||
		forwarded.webSocketAuditSequence.Load() != 0 {
		t.Fatalf("partial request emitted: output=%#v pending=%t", got, tracker.requestPending())
	}
	payload := []byte(
		`{"messages":[{"role":"user","content":"repeat me"}]}`,
	)
	var reports []protocol.AIAuditReport
	for _, requestPayload := range [][]byte{payload, payload} {
		completed := tracker.ObserveRequest(requestPayload, false)
		if len(completed) != 1 || tracker.requestPending() {
			t.Fatalf("complete request aggregation = %#v pending=%t", completed, tracker.requestPending())
		}
		reports = append(reports, proxy.localMITMWebSocketAuditReport(
			request, forwarded, protocol.AIAuditPhaseRequest,
			completed[0].Body, false,
		))
	}
	seen := make(map[string]bool, len(reports))
	for index, report := range reports {
		if report.RequestID == "" ||
			report.ReportID != report.RequestID+":"+report.Phase {
			t.Fatalf("report[%d] identity = %#v", index, report)
		}
		if report.FlowID != forwarded.flowID ||
			report.ResponseTruncated ||
			seen[report.RequestID] || seen[report.ReportID] {
			t.Fatalf("report[%d] identity is duplicated or inconsistent: %#v", index, report)
		}
		seen[report.RequestID] = true
		seen[report.ReportID] = true
	}
	if reports[0].RequestID != "flow-ws:ws:1" ||
		reports[1].RequestID != "flow-ws:ws:2" {
		t.Fatalf("sequential identities = %#v", reports)
	}
}

type localMITMWebSocketCaptureTransport struct {
	reports chan protocol.AIAuditReport
}

func (transport *localMITMWebSocketCaptureTransport) RoundTrip(
	request *http.Request,
) (*http.Response, error) {
	var report protocol.AIAuditReport
	if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
		return nil, err
	}
	transport.reports <- report
	body, _ := json.Marshal(protocol.AIAuditDecisionResponse{
		Decision: protocol.AIAuditDecisionAllow,
		ReportID: report.ReportID,
	})
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    request,
	}, nil
}

type localMITMWebSocketFailingWriter struct{}

func (writer localMITMWebSocketFailingWriter) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (writer localMITMWebSocketFailingWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func (writer localMITMWebSocketFailingWriter) Close() error {
	return nil
}

func TestLocalMITMWebSocketBufferedReplayFailureReportsMissingResponseGap(
	t *testing.T,
) {
	transport := &localMITMWebSocketCaptureTransport{
		reports: make(chan protocol.AIAuditReport, 2),
	}
	proxy := &Proxy{
		config:                  Config{},
		healthURL:               "https://gateway.test/healthz",
		gatewayForwardTransport: transport,
	}
	proxy.SetReady(true)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://ws.example.test/socket",
		nil,
	)
	request.Header.Set(protocol.HeaderChatSessionID, "provider-session-replay")
	classification := aitraffic.Result{
		Class:      aitraffic.ClassAI,
		Confidence: aitraffic.ConfidenceConfirmed,
		Provider:   "synthetic-provider",
		Protocol:   "websocket",
	}
	forwarded := &localMITMForwardContext{
		request:          request,
		flowID:           "flow-ws-replay-failure",
		host:             "ws.example.test",
		scheme:           "https",
		target:           "ws.example.test:443",
		inspectWebSocket: true,
		classification:   classification,
	}
	client, peer := net.Pipe()
	defer peer.Close()
	payload := []byte(`{"messages":[{"role":"user","content":"complete request"}]}`)
	proxy.migrateLocalMITMWebSocket(
		context.Background(),
		client,
		localMITMWebSocketFailingWriter{},
		nil,
		nil,
		nil,
		[][]byte{webSocketTestFrame(0x1, true, payload, false)},
		nil,
		localMITMConnection{},
		forwarded,
		classification,
		localMITMWebSocketInspection{
			classification: classification,
			complete:       true,
			payload:        payload,
			fromClient:     true,
			opcode:         0x1,
		},
	)

	reports := make([]protocol.AIAuditReport, 0, 2)
	deadline := time.After(5 * time.Second)
	for len(reports) < 2 {
		select {
		case report := <-transport.reports:
			reports = append(reports, report)
		case <-deadline:
			t.Fatalf("buffered replay failure reports = %#v", reports)
		}
	}
	if reports[0].Phase != protocol.AIAuditPhaseRequest ||
		reports[1].Phase != protocol.AIAuditPhaseResponse ||
		reports[0].RequestID == "" ||
		reports[0].RequestID != reports[1].RequestID ||
		!reports[1].ResponseTruncated ||
		!reports[1].ResponseSemanticIncomplete ||
		string(reports[1].ResponseBody) != `{"messages":[]}` {
		t.Fatalf("buffered replay request/gap = %#v", reports)
	}
}

func TestLocalMITMWebSocketStreamingResponseEmitsOnlyAfterCompletion(t *testing.T) {
	forwarded := &localMITMForwardContext{flowID: "flow-ws-stream"}
	tracker := newLocalMITMWebSocketAuditTracker()
	frames := []string{
		`{"type":"response.created","response":{"id":"resp-1","status":"in_progress"}}`,
		`{"type":"response.output_text.delta","response_id":"resp-1","delta":"server "}`,
		`{"type":"response.output_text.delta","response_id":"resp-1","delta":"greeting"}`,
	}
	for index, frame := range frames {
		if got := tracker.ObserveResponse([]byte(frame), false); len(got) != 0 {
			t.Fatalf("frame %d emitted a partial response: %#v", index, got)
		}
		if !tracker.responsePending() ||
			forwarded.webSocketAuditSequence.Load() != 0 {
			t.Fatalf("frame %d allocated an audit identity before completion", index)
		}
	}
	completed := tracker.ObserveResponse(
		[]byte(`{"type":"response.completed","response":{"id":"resp-1","status":"completed"}}`),
		false,
	)
	if len(completed) != 1 ||
		!strings.Contains(string(completed[0].Body), "server greeting") ||
		tracker.responsePending() ||
		forwarded.webSocketAuditSequence.Load() != 0 {
		t.Fatalf("completed response = %#v pending=%t sequence=%d",
			completed, tracker.responsePending(),
			forwarded.webSocketAuditSequence.Load())
	}
}

func TestLocalMITMWebSocketRequestAndResponseShareLogicalExchangeID(t *testing.T) {
	request, err := http.NewRequest(
		http.MethodGet,
		"https://ws.example.test/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := &localMITMForwardContext{
		flowID: "flow-ws-pair",
		host:   "ws.example.test",
		classification: aitraffic.Result{
			Class:    aitraffic.ClassAI,
			Provider: "synthetic-provider",
			Protocol: "websocket",
		},
	}
	tracker := newLocalMITMWebSocketAuditTracker()
	requests := tracker.ObserveRequest(
		[]byte(`{"messages":[{"role":"user","content":"hello"}]}`), false,
	)
	if len(requests) != 1 {
		t.Fatalf("requests = %#v", requests)
	}
	requestExchangeID := tracker.BindRequest(forwarded, requests[0].RequestID)
	if !tracker.responsePending() {
		t.Fatal("complete request without a response did not remain pending")
	}

	var responses []aimatchbridge.CanonicalWebSocketResponse
	for _, payload := range []string{
		`{"type":"response.output_text.delta","response_id":"resp-pair","delta":"hello"}`,
		`{"type":"response.completed","response":{"id":"resp-pair","status":"completed"}}`,
	} {
		responses = append(
			responses, tracker.ObserveResponse([]byte(payload), false)...,
		)
	}
	if len(responses) != 1 {
		t.Fatalf("responses = %#v", responses)
	}
	responseExchangeID := tracker.BindResponse(
		forwarded, responses[0].ResponseID,
	)
	if requestExchangeID != responseExchangeID ||
		forwarded.webSocketAuditSequence.Load() != 1 {
		t.Fatalf(
			"request/response exchange IDs differ: request=%q response=%q sequence=%d",
			requestExchangeID, responseExchangeID,
			forwarded.webSocketAuditSequence.Load(),
		)
	}
	if tracker.responsePending() {
		t.Fatal("pairing the completed response left an outstanding exchange")
	}
	proxy := &Proxy{}
	requestReport := proxy.localMITMWebSocketAuditReportWithExchangeID(
		request, forwarded, protocol.AIAuditPhaseRequest,
		requests[0].Body, false, requestExchangeID,
	)
	responseReport := proxy.localMITMWebSocketAuditReportWithExchangeID(
		request, forwarded, protocol.AIAuditPhaseResponse,
		responses[0].Body, false, responseExchangeID,
	)
	if requestReport.RequestID != responseReport.RequestID ||
		requestReport.ReportID != requestExchangeID+":request" ||
		responseReport.ReportID != requestExchangeID+":response" {
		t.Fatalf(
			"paired reports request=%#v response=%#v",
			requestReport, responseReport,
		)
	}
}

func TestLocalMITMWebSocketConcurrentResponsesUseTheirRequestedExchangeID(t *testing.T) {
	forwarded := &localMITMForwardContext{
		flowID: "flow-ws-concurrent",
		host:   "ws.example.test",
		classification: aitraffic.Result{
			Class:    aitraffic.ClassAI,
			Provider: "synthetic-provider",
			Protocol: "websocket",
		},
	}
	tracker := newLocalMITMWebSocketAuditTracker()
	requests := []struct {
		payload string
		want    string
	}{
		{
			payload: `{"request_id":"req-a","messages":[{"role":"user","content":"a"}]}`,
			want:    "req-a",
		},
		{
			payload: `{"request_id":"req-b","messages":[{"role":"user","content":"b"}]}`,
			want:    "req-b",
		},
	}
	for index, request := range requests {
		completed := tracker.ObserveRequest([]byte(request.payload), false)
		if len(completed) != 1 || completed[0].RequestID != request.want {
			t.Fatalf("request[%d] = %#v", index, completed)
		}
		tracker.BindRequest(forwarded, completed[0].RequestID)
	}
	exchanges := make(map[string]string)
	for _, responseID := range []string{"req-b", "req-a"} {
		var responses []aimatchbridge.CanonicalWebSocketResponse
		for _, payload := range []string{
			`{"type":"response.output_text.delta","response_id":"` + responseID + `","delta":"answer"}`,
			`{"type":"response.completed","response":{"id":"` + responseID + `","status":"completed"}}`,
		} {
			responses = append(
				responses, tracker.ObserveResponse([]byte(payload), false)...,
			)
		}
		if len(responses) != 1 {
			t.Fatalf("response %q = %#v", responseID, responses)
		}
		exchanges[responseID] = tracker.BindResponse(
			forwarded, responses[0].ResponseID,
		)
	}
	if exchanges["req-a"] == exchanges["req-b"] ||
		exchanges["req-a"] == "" || exchanges["req-b"] == "" ||
		forwarded.webSocketAuditSequence.Load() != 2 {
		t.Fatalf("concurrent exchange IDs = %#v sequence=%d",
			exchanges, forwarded.webSocketAuditSequence.Load())
	}
	if tracker.responsePending() {
		t.Fatal("concurrent responses left pending exchanges")
	}
}

func TestLocalMITMWebSocketMissingResponseProducesGapForPendingRequest(t *testing.T) {
	forwarded := &localMITMForwardContext{flowID: "flow-ws-missing-response"}
	tracker := newLocalMITMWebSocketAuditTracker()
	requests := tracker.ObserveRequest(
		[]byte(`{"messages":[{"role":"user","content":"hello"}]}`),
		false,
	)
	if len(requests) != 1 {
		t.Fatalf("requests = %#v", requests)
	}
	exchangeID := tracker.BindRequest(forwarded, requests[0].RequestID)
	if exchangeID == "" || !tracker.HasPending() ||
		!tracker.responsePending() {
		t.Fatalf("complete request without response pending=%t exchange=%q",
			tracker.HasPending(), exchangeID)
	}
	gaps := tracker.takePendingResponseGaps(forwarded)
	if len(gaps) != 1 || gaps[0] != exchangeID ||
		tracker.HasPending() || tracker.responsePending() {
		t.Fatalf("response gaps = %#v pending=%t exchange=%q",
			gaps, tracker.HasPending(), exchangeID)
	}
}

func TestLocalMITMWebSocketPendingExchangeOverflowBecomesSingleGap(t *testing.T) {
	forwarded := &localMITMForwardContext{flowID: "flow-ws-pending-overflow"}
	tracker := newLocalMITMWebSocketAuditTracker()
	tracker.overflow = true
	if !tracker.HasPending() || !tracker.responsePending() ||
		tracker.BindRequest(forwarded, "request-after-overflow") != "" ||
		tracker.BindResponse(forwarded, "response-after-overflow") != "" {
		t.Fatalf("overflow tracker pending=%t response=%t",
			tracker.HasPending(), tracker.responsePending())
	}
	gaps := tracker.takePendingResponseGaps(forwarded)
	if len(gaps) != 1 || gaps[0] == "" ||
		tracker.HasPending() || tracker.responsePending() {
		t.Fatalf("overflow gaps = %#v pending=%t response=%t",
			gaps, tracker.HasPending(), tracker.responsePending())
	}
}

func TestLocalMITMWebSocketConcurrentUnknownResponsesAreNotFIFOPaired(t *testing.T) {
	forwarded := &localMITMForwardContext{flowID: "flow-ws-unknown-responses"}
	tracker := newLocalMITMWebSocketAuditTracker()
	firstRequest := tracker.ObserveRequest(
		[]byte(`{"request_id":"req-a","messages":[{"role":"user","content":"a"}]}`),
		false,
	)
	secondRequest := tracker.ObserveRequest(
		[]byte(`{"request_id":"req-b","messages":[{"role":"user","content":"b"}]}`),
		false,
	)
	if len(firstRequest) != 1 || len(secondRequest) != 1 {
		t.Fatalf("requests first=%#v second=%#v", firstRequest, secondRequest)
	}
	firstID := tracker.BindRequest(forwarded, firstRequest[0].RequestID)
	secondID := tracker.BindRequest(forwarded, secondRequest[0].RequestID)

	unpairedIDs := []string{
		tracker.BindResponse(forwarded, "server-generated-a"),
		tracker.BindResponse(forwarded, "server-generated-b"),
	}
	for _, id := range unpairedIDs {
		if id != "" {
			t.Fatalf("ambiguous concurrent response was published: %#v requests=%q,%q",
				unpairedIDs, firstID, secondID)
		}
	}
	gaps := tracker.takePendingResponseGaps(forwarded)
	if len(gaps) != 2 || gaps[0] != firstID || gaps[1] != secondID {
		t.Fatalf("remaining pending requests = %#v want %q,%q",
			gaps, firstID, secondID)
	}
}

func TestLocalMITMWebSocketIncompleteStreamCoverageGapOmitsPartialPayload(t *testing.T) {
	request, err := http.NewRequest(
		http.MethodGet,
		"https://ws.example.test/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := &localMITMForwardContext{
		request: request,
		flowID:  "flow-ws-incomplete",
		host:    "ws.example.test",
		classification: aitraffic.Result{
			Class:    aitraffic.ClassAI,
			Provider: "synthetic-provider",
			Protocol: "websocket",
		},
	}
	report := (&Proxy{}).localMITMWebSocketCoverageGapReport(
		forwarded, protocol.AIAuditPhaseResponse,
	)
	if string(report.ResponseBody) != `{"messages":[]}` ||
		!report.ResponseTruncated ||
		!report.ResponseSemanticIncomplete ||
		strings.Contains(string(report.ResponseBody), "partial") {
		t.Fatalf("coverage gap report leaked partial payload: %#v", report)
	}
}

func TestLocalMITMWebSocketReconstructsAIMessageAndAuditsItLocally(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "websocket-e2e")
	if err != nil {
		t.Fatal(err)
	}
	originResponseFrames := [][]byte{
		[]byte(`{"type":"response.created","response":{"id":"resp-ws","status":"in_progress"}}`),
		[]byte(`{"type":"response.output_text.delta","response_id":"resp-ws","item_id":"msg-ws","delta":"server "}`),
		[]byte(`{"type":"response.output_text.delta","response_id":"resp-ws","item_id":"msg-ws","delta":"greeting"}`),
		[]byte(`{"type":"response.completed","response":{"id":"resp-ws","status":"completed"}}`),
	}
	originMessages := make(chan string, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		if !strings.EqualFold(request.Header.Get("Upgrade"), "websocket") ||
			!strings.Contains(strings.ToLower(request.Header.Get("Connection")), "upgrade") {
			http.Error(writer, "websocket upgrade headers missing", http.StatusBadRequest)
			return
		}
		connection, readWriter := hijackWebSocketResponse(t, writer)
		defer connection.Close()
		_, _ = readWriter.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		)
		_ = readWriter.Flush()
		reconstructor := &aitraffic.WebSocketMessageReconstructor{}
		for {
			frame, err := aitraffic.ReadWebSocketFrame(readWriter, 1<<20)
			if err != nil {
				return
			}
			message, complete, err := reconstructor.Add(frame, aitraffic.MaxSessionBytes)
			if err != nil {
				return
			}
			if !complete {
				continue
			}
			originMessages <- string(message)
			for _, responseFrame := range originResponseFrames {
				_, _ = connection.Write(
					webSocketTestFrame(0x1, true, responseFrame, false),
				)
			}
		}
	}))
	defer origin.Close()

	gatewayReports := make(chan protocol.AIAuditReport, 4)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI audit report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		gatewayReports <- report
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.websocket",
		TerminalID:           "websocket-e2e",
		Telemetry:            store,
		ProcessResolver:      staticProcessResolver{process: telemetryProcess("/usr/bin/ws-client")},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}
	gatewayTransport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(gateway.Listener.Addr().String())
		},
	}
	proxy.gatewayForwardTransport = gatewayTransport
	proxy.healthURL = gateway.URL + "/healthz"
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()

	proxyURL, _ := url.Parse(proxyServer.URL)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	clientTransport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "ws.example.test"},
	}
	defer clientTransport.CloseIdleConnections()
	request, err := http.NewRequest(
		http.MethodGet,
		"https://ws.example.test/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	response, err := clientTransport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", response.StatusCode)
	}
	clientConnection, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("WebSocket response body is not bidirectional")
	}
	defer clientConnection.Close()

	// The first application message may arrive long after the HTTP upgrade.
	time.Sleep(350 * time.Millisecond)
	aiMessage := []byte(
		`{"model":"deepseek-chat","messages":[{"role":"system","content":"rules"},` +
			`{"role":"user","content":"hello"},{"role":"tool","content":"result"}]}`,
	)
	middle := len(aiMessage) / 2
	if _, err := clientConnection.Write(
		webSocketTestFrame(0x1, false, aiMessage[:middle], true),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConnection.Write(
		webSocketTestFrame(0x0, true, aiMessage[middle:], true),
	); err != nil {
		t.Fatal(err)
	}
	var requestReport protocol.AIAuditReport
	select {
	case report := <-gatewayReports:
		requestReport = report
		if report.Phase != protocol.AIAuditPhaseRequest ||
			string(report.RequestBody) != string(aiMessage) {
			t.Fatalf("Gateway audit report = %+v", report)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Gateway did not receive the reconstructed AI WebSocket audit report")
	}
	select {
	case message := <-originMessages:
		if message != string(aiMessage) {
			t.Fatalf("origin message = %q, want %q", message, aiMessage)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("local origin did not receive the AI WebSocket message")
	}
	for index, expected := range originResponseFrames {
		frame, err := aitraffic.ReadWebSocketFrame(clientConnection, 1<<20)
		if err != nil {
			t.Fatalf("read response frame %d: %v", index, err)
		}
		if string(frame.Payload) != string(expected) {
			t.Fatalf("response frame %d = %q", index, frame.Payload)
		}
	}
	var responseReport protocol.AIAuditReport
	select {
	case report := <-gatewayReports:
		responseReport = report
		if report.Phase != protocol.AIAuditPhaseResponse ||
			!strings.Contains(string(report.ResponseBody), "server greeting") ||
			report.ResponseSemanticIncomplete {
			t.Fatalf("Gateway response audit report = %+v", report)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Gateway did not receive the WebSocket response audit report")
	}
	select {
	case report := <-gatewayReports:
		t.Fatalf("streaming response emitted more than one audit report: %+v", report)
	case <-time.After(250 * time.Millisecond):
	}
	sessions := store.QuerySessions(telemetry.SessionQuery{PageSize: 100}).Items
	var session *telemetry.Session
	for _, candidate := range sessions {
		if candidate.Host == "ws.example.test" && candidate.TrafficClass == "ai" {
			copied := candidate
			session = &copied
			break
		}
	}
	if session == nil {
		t.Fatalf("migrated WebSocket AI session was not recorded: %#v", sessions)
	}
	if session.Route != "local_ai_gateway" ||
		session.LocalRoute != "local_ai_gateway" ||
		session.ChatSessionID == "" ||
		session.AIContent == nil ||
		session.AIContent.Model != "deepseek-chat" ||
		!strings.Contains(session.AIContent.RequestPreview, "hello") ||
		session.AIContent.RequestStructure == nil {
		t.Fatalf("migrated WebSocket AI session = %#v", session)
	}
	if requestReport.ChatSessionID != session.ChatSessionID ||
		responseReport.ChatSessionID != session.ChatSessionID {
		t.Fatalf(
			"WebSocket session identity request=%q response=%q stored=%q",
			requestReport.ChatSessionID,
			responseReport.ChatSessionID,
			session.ChatSessionID,
		)
	}
	if requestReport.RequestID != responseReport.RequestID {
		t.Fatalf(
			"WebSocket request/response were not paired: request=%q response=%q",
			requestReport.RequestID, responseReport.RequestID,
		)
	}
}

func TestLocalMITMWebSocketRecognizesLaterAIMessageAfterNonAI(t *testing.T) {
	classifier := &localMITMSessionClassifier{}
	reconstructor := &aitraffic.WebSocketMessageReconstructor{}
	first := inspectLocalMITMWebSocketFrame(
		reconstructor,
		aitraffic.WebSocketFrame{
			Opcode: 0x1, Fin: true,
			Payload: []byte(`{"type":"ping","status":"ready"}`),
		},
		classifier,
		"ws.example.test",
	)
	if first.classification.Class != aitraffic.ClassNonAI ||
		first.stop || !first.complete {
		t.Fatalf("first ordinary message = %#v", first)
	}
	second := inspectLocalMITMWebSocketFrame(
		reconstructor,
		aitraffic.WebSocketFrame{
			Opcode: 0x1, Fin: true,
			Payload: []byte(
				`{"messages":[{"role":"user","content":"hello"},` +
					`{"role":"tool","content":"result","tool_call_id":"call-1"}]}`,
			),
		},
		classifier,
		"ws.example.test",
	)
	if second.classification.Class != aitraffic.ClassAI ||
		second.payload == nil || !second.complete || !second.stop {
		t.Fatalf("later AI-shaped message was not recognized = %#v", second)
	}
}

func TestLocalMITMWebSocketPassesNonAIMessageDirectAfterInspection(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "websocket-direct")
	if err != nil {
		t.Fatal(err)
	}
	originMessages := make(chan string, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		if !strings.EqualFold(request.Header.Get("Upgrade"), "websocket") ||
			!strings.Contains(strings.ToLower(request.Header.Get("Connection")), "upgrade") {
			http.Error(writer, "websocket upgrade headers missing", http.StatusBadRequest)
			return
		}
		connection, readWriter := hijackWebSocketResponse(t, writer)
		defer connection.Close()
		_, _ = readWriter.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		)
		_ = readWriter.Flush()
		frame, err := aitraffic.ReadWebSocketFrame(readWriter, aitraffic.MaxSessionBytes*2)
		if err != nil {
			return
		}
		originMessages <- string(frame.Payload)
		_, _ = connection.Write(webSocketTestFrame(0x1, true, []byte("direct-echo"), false))
	}))
	defer origin.Close()
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		http.ResponseWriter,
		*http.Request,
	) {
		gatewayCalls.Add(1)
	}))
	defer gateway.Close()
	gatewayTransport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(gateway.Listener.Addr().String())
		},
	}
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.websocket",
		TerminalID:           "websocket-direct",
		ProcessResolver:      staticProcessResolver{process: telemetryProcess("/usr/bin/ws-client")},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}
	proxy.gatewayForwardTransport = gatewayTransport
	proxy.SetReady(true)
	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()

	proxyURL, _ := url.Parse(proxyServer.URL)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	clientTransport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "www.deepseek.com"},
	}
	request, err := http.NewRequest(
		http.MethodGet,
		"https://www.deepseek.com/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	response, err := clientTransport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	clientConnection := response.Body.(io.ReadWriteCloser)
	defer clientConnection.Close()

	ordinary := []byte(`{"operation":"document-settings","theme":"dark"}`)
	if _, err := clientConnection.Write(
		webSocketTestFrame(0x1, true, ordinary, true),
	); err != nil {
		t.Fatal(err)
	}
	select {
	case message := <-originMessages:
		if message != string(ordinary) {
			t.Fatalf("origin message = %q, want %q", message, ordinary)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origin did not receive the direct WebSocket message")
	}
	echo, err := aitraffic.ReadWebSocketFrame(clientConnection, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if string(echo.Payload) != "direct-echo" {
		t.Fatalf("echo = %q", echo.Payload)
	}
	if gatewayCalls.Load() != 0 {
		t.Fatalf("Gateway received %d non-AI WebSocket connections", gatewayCalls.Load())
	}
}

func TestLocalMITMWebSocketDynamicallyFallsBackAfterUpgradeWithoutUsefulData(t *testing.T) {
	process := telemetry.ProcessInfo{
		PID:        4242,
		AppID:      "com.example.remote-terminal",
		Name:       "Remote Terminal",
		Executable: "/Applications/Remote Terminal.app/Contents/MacOS/Remote Terminal",
	}
	var incompatibilities []string
	proxy := &Proxy{
		config: Config{
			OriginTransportIncompatibleHandler: func(
				host string,
				got telemetry.ProcessInfo,
				class string,
			) {
				if got.AppID != process.AppID || class != string(aitraffic.ClassNonAI) {
					t.Fatalf("incompatibility process=%#v class=%q", got, class)
				}
				incompatibilities = append(incompatibilities, host)
			},
		},
		localMITMOriginRetries: newLocalMITMOriginRetryTracker(),
	}
	request, _ := http.NewRequest(http.MethodGet, "https://terminal.example.test/socket/control", nil)
	response := &http.Response{Request: request}
	meta := localMITMConnection{process: process}
	forwarded := &localMITMForwardContext{
		route:          "local_direct",
		classification: aitraffic.Result{Class: aitraffic.ClassNonAI},
	}
	proxy.observeLocalMITMWebSocketOutcome(
		response,
		meta,
		forwarded,
		35*time.Second,
		localMITMWebSocketFailureMaxBytes-1,
	)
	if len(incompatibilities) != 1 || incompatibilities[0] != "terminal.example.test" {
		t.Fatalf("incompatibilities = %#v", incompatibilities)
	}

	// A connection carrying sufficient application data is not incompatibility
	// evidence, regardless of how long it remained open.
	proxy.observeLocalMITMWebSocketOutcome(
		response,
		meta,
		forwarded,
		time.Second,
		localMITMWebSocketFailureMaxBytes,
	)
	if len(incompatibilities) != 1 {
		t.Fatalf("healthy connection was treated as incompatible: %v", incompatibilities)
	}
}

func TestLocalMITMWebSocketServerAIMessageDoesNotClassifyWithoutAIRequest(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	originWrote := make(chan struct{}, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		connection, readWriter := hijackWebSocketResponse(t, writer)
		defer connection.Close()
		_, _ = readWriter.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		)
		// Response frames must remain eligible for direct replay even when a
		// server message itself looks like an assistant response.
		time.Sleep(20 * time.Millisecond)
		buffered := append(
			webSocketTestFrame(0x1, true, []byte("origin-greeting"), false),
			webSocketTestFrame(
				0x1,
				true,
				[]byte(`{"messages":[{"role":"assistant","content":"server greeting"}]}`),
				false,
			)...,
		)
		_, _ = readWriter.Write(buffered)
		_ = readWriter.Flush()
		originWrote <- struct{}{}
		<-release
	}))
	defer origin.Close()
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		gatewayCalls.Add(1)
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI audit report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	clientTransport := newWebSocketMITMTestClient(
		t, origin, gateway, "websocket-buffered-replay",
	)
	request, err := http.NewRequest(http.MethodGet, "https://www.deepseek.com/socket", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	response, err := clientTransport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	client := response.Body.(io.ReadWriteCloser)
	defer client.Close()
	<-originWrote

	for index, want := range []string{
		"origin-greeting",
		`{"messages":[{"role":"assistant","content":"server greeting"}]}`,
	} {
		type readResult struct {
			payload []byte
			err     error
		}
		read := make(chan readResult, 1)
		go func() {
			frame, readErr := aitraffic.ReadWebSocketFrame(client, 1<<20)
			read <- readResult{payload: frame.Payload, err: readErr}
		}()
		select {
		case result := <-read:
			if result.err != nil {
				t.Fatal(result.err)
			}
			if string(result.payload) != want {
				t.Fatalf("frame %d = %q, want %q", index, result.payload, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf(
				"timed out waiting for frame %d; gateway calls=%d",
				index, gatewayCalls.Load(),
			)
		}
	}
	if gatewayCalls.Load() != 0 {
		t.Fatalf("server-only WebSocket message entered Gateway %d times", gatewayCalls.Load())
	}
}

func TestLocalMITMWebSocketStopsRecognitionBufferingAtOneMiB(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large WebSocket framing throughput is validated without race instrumentation")
	}
	release := make(chan struct{})
	defer close(release)
	originPayloads := make(chan int, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		connection, readWriter := hijackWebSocketResponse(t, writer)
		defer connection.Close()
		_, _ = readWriter.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		)
		_ = readWriter.Flush()
		total := 0
		for range 2 {
			frame, err := aitraffic.ReadWebSocketFrame(
				readWriter,
				aitraffic.MaxSessionBytes,
			)
			if err != nil {
				return
			}
			total += len(frame.Payload)
		}
		originPayloads <- total
		<-release
	}))
	defer origin.Close()
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		http.ResponseWriter,
		*http.Request,
	) {
		gatewayCalls.Add(1)
	}))
	defer gateway.Close()

	clientTransport := newWebSocketMITMTestClient(
		t, origin, gateway, "websocket-bounded-message",
	)
	request, err := http.NewRequest(http.MethodGet, "https://www.deepseek.com/socket", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	response, err := clientTransport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	client := response.Body.(io.ReadWriteCloser)
	defer client.Close()

	prefix := bytes.Repeat([]byte("x"), aitraffic.MaxSessionBytes)
	tail := bytes.Repeat([]byte("y"), 4096)
	frames := append(
		webSocketTestFrame(0x1, false, prefix, true),
		webSocketTestFrame(0x0, true, tail, true)...,
	)
	if _, err := client.Write(frames); err != nil {
		t.Fatal(err)
	}
	select {
	case length := <-originPayloads:
		want := len(prefix) + len(tail)
		if length != want {
			t.Fatalf("origin payload length = %d, want %d", length, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origin did not receive the pass-through frame after the 1 MiB recognition prefix")
	}
	if gatewayCalls.Load() != 0 {
		t.Fatalf("Gateway received %d non-AI WebSocket connections", gatewayCalls.Load())
	}
}

func hijackWebSocketResponse(
	t *testing.T,
	writer http.ResponseWriter,
) (net.Conn, *bufio.ReadWriter) {
	t.Helper()
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		t.Fatal("response writer cannot hijack")
	}
	connection, readWriter, err := hijacker.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	return connection, readWriter
}

func dialTLSTestServer(address string) (net.Conn, error) {
	raw, err := net.Dial("tcp", address)
	if err != nil {
		return nil, err
	}
	connection := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	if err := connection.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return connection, nil
}

func newWebSocketMITMTestClient(
	t *testing.T,
	origin *httptest.Server,
	gateway *httptest.Server,
	terminalID string,
) *http.Transport {
	t.Helper()
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), terminalID)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.websocket",
		TerminalID:           terminalID,
		ProcessResolver:      staticProcessResolver{process: telemetryProcess("/usr/bin/ws-client")},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	testTransport := func(server *httptest.Server) *http.Transport {
		return &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(server.Listener.Addr().String())
			},
		}
	}
	proxy.directHTTPTransport = testTransport(origin)
	gatewayTransport := testTransport(gateway)
	proxy.gatewayForwardTransport = gatewayTransport
	proxy.healthURL = gateway.URL + "/healthz"
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	proxyServer := httptest.NewServer(proxy)
	t.Cleanup(proxyServer.Close)

	proxyURL, _ := url.Parse(proxyServer.URL)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	clientTransport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{RootCAs: roots},
	}
	t.Cleanup(clientTransport.CloseIdleConnections)
	return clientTransport
}

func TestLocalMITMWebSocketPersistsReconstructedBlockConversation(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "pbbp2-flow", Mode: "local_mitm", Route: "local_ai_gateway",
		Protocol: "websocket", Host: "socket.example.test", Path: "/ws/v2",
		Process: telemetry.ProcessInfo{Name: "msedge"},
	})
	store.SetClassification(
		"pbbp2-flow", "ai", "confirmed", "block conversation schema", nil,
		"local_ai_gateway",
	)
	proxy := &Proxy{config: Config{Telemetry: store}}
	var request, response *telemetry.AIContentStructure

	proxy.recordLocalMITMWebSocketContent(
		"pbbp2-flow", pbbp2TestString("测试问题"), 0x2,
		true, &request, &response,
	)
	proxy.recordLocalMITMWebSocketContent(
		"pbbp2-flow", pbbp2TestString("我是"), 0x2,
		false, &request, &response,
	)
	proxy.recordLocalMITMWebSocketContent(
		"pbbp2-flow", pbbp2TestString("豆包"), 0x2,
		false, &request, &response,
	)

	session, found := store.SessionByID("pbbp2-flow")
	if !found || session.AIContent == nil ||
		session.AIContent.RequestStructure == nil ||
		session.AIContent.ResponseStructure == nil {
		t.Fatalf("stored PBBP2 session = %#v found=%t", session, found)
	}
	req := session.AIContent.RequestStructure.Messages
	resp := session.AIContent.ResponseStructure.Messages
	if len(req) != 1 || req[0].Role != "user" || req[0].Content != "测试问题" ||
		len(resp) != 1 || resp[0].Role != "assistant" || resp[0].Content != "我是豆包" {
		t.Fatalf("PBBP2 structures: request=%#v response=%#v", req, resp)
	}
}

func pbbp2TestString(value string) []byte {
	var length [binary.MaxVarintLen64]byte
	count := binary.PutUvarint(length[:], uint64(len(value)))
	result := []byte{0x0a}
	result = append(result, length[:count]...)
	return append(result, value...)
}

func webSocketTestFrame(
	opcode byte,
	final bool,
	payload []byte,
	masked bool,
) []byte {
	first := opcode
	if final {
		first |= 0x80
	}
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	header := []byte{first}
	switch {
	case len(payload) < 126:
		header = append(header, maskBit|byte(len(payload)))
	case len(payload) <= 0xffff:
		header = append(header, maskBit|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		header = append(header, maskBit|127)
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(payload)))
		header = append(header, length[:]...)
	}
	if !masked {
		return append(header, payload...)
	}
	mask := [4]byte{0x10, 0x20, 0x30, 0x40}
	header = append(header, mask[:]...)
	for index, value := range payload {
		header = append(header, value^mask[index%len(mask)])
	}
	return header
}

func telemetryProcess(executable string) telemetry.ProcessInfo {
	return telemetry.ProcessInfo{
		Name: strings.TrimPrefix(strings.TrimPrefix(executable, "/usr/bin/"), "/"), Executable: executable,
	}
}
