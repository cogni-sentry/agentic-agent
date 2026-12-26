package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMStopsInspectingAfterSixRequests(t *testing.T) {
	var directCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		directCalls.Add(1)
		_, _ = io.WriteString(writer, `{"status":"direct"}`)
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
	proxy := &Proxy{
		config: Config{TerminalID: "budget-test"},
		directHTTPTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
		gatewayForwardTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(gateway.Listener.Addr().String())
			},
		},
	}
	proxy.SetReady(true)
	connection := localMITMConnection{
		target:     "www.deepseek.com:443",
		classifier: &localMITMSessionClassifier{},
	}
	for requestIndex := 0; requestIndex < aitraffic.MaxSessionRequests; requestIndex++ {
		body := `{"operation":"refresh","document":42}`
		response := forwardBudgetTestRequest(
			t, proxy, connection, http.MethodPost, "/ordinary", body,
		)
		_ = response.Body.Close()
	}
	aiBody := `{"messages":[{"role":"user","content":"seventh request"}]}`
	response := forwardBudgetTestRequest(
		t, proxy, connection, http.MethodPost, "/later", aiBody,
	)
	_ = response.Body.Close()
	if directCalls.Load() != aitraffic.MaxSessionRequests+1 {
		t.Fatalf("direct calls = %d, want %d", directCalls.Load(), aitraffic.MaxSessionRequests+1)
	}
	if gatewayCalls.Load() != 0 {
		t.Fatalf("Gateway received %d post-budget requests", gatewayCalls.Load())
	}
}

func TestLocalMITMDoesNotRecognizePastOneMiBBodyPrefix(t *testing.T) {
	lateBody := append(
		[]byte(`{"operation":"upload","padding":"`),
		bytes.Repeat([]byte("x"), aitraffic.MaxSessionBytes)...,
	)
	lateBody = append(
		lateBody,
		[]byte(`","messages":[{"role":"user","content":"outside inspection window"}]}`)...,
	)
	var directBody []byte
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		directBody, _ = io.ReadAll(request.Body)
		_, _ = io.WriteString(writer, `{"status":"direct"}`)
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
	proxy := &Proxy{
		config: Config{TerminalID: "budget-test"},
		directHTTPTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
		gatewayForwardTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(gateway.Listener.Addr().String())
			},
		},
	}
	proxy.SetReady(true)
	connection := localMITMConnection{
		target:     "api.deepseek.com:443",
		classifier: &localMITMSessionClassifier{},
	}
	response := forwardBudgetTestRequest(
		t,
		proxy,
		connection,
		http.MethodPost,
		"/v1/chat/completions",
		string(lateBody),
	)
	_ = response.Body.Close()
	if !bytes.Equal(directBody, lateBody) {
		t.Fatalf("direct body length = %d, want %d", len(directBody), len(lateBody))
	}
	if gatewayCalls.Load() != 0 {
		t.Fatalf("Gateway received %d requests whose AI schema was past the 1 MiB recognition context", gatewayCalls.Load())
	}
}

func TestLocalMITMProxiesLargeMessageWhenSchemaIsInsideRecognitionContext(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large regex throughput is validated without race instrumentation")
	}
	largeBody := append(
		[]byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"`),
		bytes.Repeat([]byte("a"), aitraffic.MaxSessionBytes+4096)...,
	)
	largeBody = append(largeBody, []byte(`"}]}`)...)
	var directCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		directCalls.Add(1)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"status":"origin"}`)
	}))
	defer origin.Close()
	var report protocol.AIAuditReport
	var gatewayCalls atomic.Int32
	var capturedRequest bytes.Buffer
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		if request.URL.Path == protocol.PathAICapture {
			offset, _ := strconv.ParseInt(
				request.Header.Get(protocol.HeaderAICaptureOffset),
				10,
				64,
			)
			destination := io.Writer(io.Discard)
			if offset == int64(capturedRequest.Len()) {
				destination = &capturedRequest
			}
			writeBudgetCaptureReceipt(writer, request, destination)
			return
		}
		gatewayCalls.Add(1)
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI audit report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	proxy := &Proxy{
		config: Config{TerminalID: "budget-test"},
		directHTTPTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
		gatewayForwardTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(gateway.Listener.Addr().String())
			},
		},
		healthURL: gateway.URL + "/healthz",
	}
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	connection := localMITMConnection{
		target:     "api.deepseek.com:443",
		classifier: &localMITMSessionClassifier{},
	}
	response := forwardBudgetTestRequest(
		t, proxy, connection, http.MethodPost, "/v1/chat/completions", string(largeBody),
	)
	_ = response.Body.Close()
	if gatewayCalls.Load() != 2 || directCalls.Load() != 1 {
		t.Fatalf("gateway calls=%d direct calls=%d", gatewayCalls.Load(), directCalls.Load())
	}
	auditedBody := report.RequestBody
	if report.RequestCaptureID != "" {
		auditedBody = capturedRequest.Bytes()
	}
	if !bytes.Equal(auditedBody, largeBody) {
		t.Fatalf("audited body length=%d, want %d", len(auditedBody), len(largeBody))
	}
}

func TestAIPairCaptureIncludesMessagesBeyondRecognitionContext(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large complete-message capture throughput is validated without race instrumentation")
	}
	var body bytes.Buffer
	body.WriteString(`{"model":"deepseek-chat","stream":true,"messages":[{"role":"developer","content":"`)
	body.Write(bytes.Repeat([]byte("x"), aitraffic.MaxSessionBytes+(16<<10)))
	body.WriteString(`"},{"role":"user","content":"最后一条真实用户消息"}]}`)

	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(
			writer,
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"完整\"}\n\n"+
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"响应\"}\n\n",
		)
	}))
	defer origin.Close()
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		if request.URL.Path == protocol.PathAICapture {
			writeBudgetCaptureReceipt(writer, request, io.Discard)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI audit report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	store := telemetry.NewStore(
		1, time.Now(), gateway.Listener.Addr().String(),
		"", "", "", nil,
	)
	proxy := &Proxy{
		config: Config{
			TerminalID:     "pair-capture-test",
			GatewayAddress: gateway.Listener.Addr().String(),
			Telemetry:      store,
		},
		gatewayForwardTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(gateway.Listener.Addr().String())
			},
		},
		directHTTPTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
		healthURL: gateway.URL + "/healthz",
	}
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	connection := localMITMConnection{
		target:     "api.deepseek.com:443",
		classifier: &localMITMSessionClassifier{},
	}
	response := forwardBudgetTestRequest(
		t, proxy, connection, http.MethodPost, "/v1/responses", body.String(),
	)
	_ = response.Body.Close()
	sessions := store.QuerySessions(telemetry.SessionQuery{PageSize: 10}).Items
	if len(sessions) != 1 || sessions[0].AIContent == nil {
		t.Fatalf("captured pair = %#v", sessions)
	}
	content := sessions[0].AIContent
	if !content.Truncated {
		t.Fatalf("bounded request was not marked truncated; request match = %#v", content.RequestMatch)
	}
	if content.RequestStructure == nil {
		t.Fatal("request structure was not captured")
	}
	if content.ResponseStructure == nil {
		t.Fatal("response structure was not captured")
	}
	messages := content.RequestStructure.Messages
	if len(messages) == 0 {
		t.Fatal("captured request messages are empty")
	}
	last := messages[len(messages)-1]
	if last.Role != "user" || !strings.Contains(last.Content, "最后一条真实用户消息") {
		t.Fatalf("complete AI analysis omitted content beyond the 1 MiB recognition context = %#v", last)
	}
	responseText := content.ResponseStructure.Messages
	if len(responseText) != 1 || responseText[0].Content != "完整响应" {
		t.Fatalf("response pair = %#v", responseText)
	}
}

func forwardBudgetTestRequest(
	t *testing.T,
	proxy *Proxy,
	connection localMITMConnection,
	method string,
	path string,
	body string,
) *http.Response {
	t.Helper()
	request, err := http.NewRequest(
		method,
		"https://www.deepseek.com"+path,
		bytes.NewBufferString(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, _, err := proxy.forwardLocalMITMRequest(request, "https", connection)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(response.Body)
	return response
}

func writeBudgetCaptureReceipt(
	writer http.ResponseWriter,
	request *http.Request,
	destination io.Writer,
) {
	count, err := io.Copy(destination, request.Body)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}
	offset, _ := strconv.ParseInt(request.Header.Get(protocol.HeaderAICaptureOffset), 10, 64)
	total, _ := strconv.ParseInt(request.Header.Get(protocol.HeaderAICaptureTotal), 10, 64)
	next := offset + count
	complete := next >= total
	receipt := protocol.AICaptureReceipt{
		CaptureID: request.Header.Get(protocol.HeaderAICaptureID),
		Direction: request.Header.Get(protocol.HeaderAICaptureDirection),
		Bytes:     count,
		Offset:    next,
		Total:     total,
		Complete:  complete,
		SHA256:    request.Header.Get(protocol.HeaderAICaptureSHA256),
	}
	writer.Header().Set("Content-Type", "application/json")
	if complete {
		writer.WriteHeader(http.StatusCreated)
	} else {
		writer.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(writer).Encode(receipt)
}
