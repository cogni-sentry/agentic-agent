package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
)

func TestLocalAIAuditReturnsOriginResponseWithoutGatewayReinjection(t *testing.T) {
	originResponse := `{"model":"response-model","choices":[{"message":{"role":"assistant","content":"origin-response-marker"}}]}`
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, originResponse)
	}))
	defer origin.Close()

	var mu sync.Mutex
	var reports []protocol.AIAuditReport
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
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

	proxy := newAIAuditTestProxy(t, origin, gateway)
	response, closeConnection, err := proxy.forwardLocalMITMRequest(
		newAIAuditTestRequest(t, origin, `{"model":"request-model","messages":[{"role":"user","content":"request-marker"}]}`),
		"https",
		localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if closeConnection || response.StatusCode != http.StatusOK ||
		string(body) != originResponse {
		t.Fatalf("close=%v status=%d body=%q", closeConnection, response.StatusCode, body)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 2 {
		t.Fatalf("audit reports = %d, want request and response", len(reports))
	}
	if reports[0].Phase != protocol.AIAuditPhaseRequest ||
		!strings.Contains(string(reports[0].RequestBody), "request-marker") ||
		reports[0].ResponseBodyBytes != 0 {
		t.Fatalf("request report = %+v", reports[0])
	}
	if len(reports[0].AIRegexResults) != 1 ||
		reports[0].AIRegexResults[0].Status != aimatch.CoverageComplete ||
		reports[0].AIRegexResults[0].ContentSHA256 == "" {
		t.Fatalf("request report lost complete zero-hit result: %#v", reports[0].AIRegexResults)
	}
	if reports[1].Phase != protocol.AIAuditPhaseResponse ||
		!strings.Contains(string(reports[1].RequestBody), "request-marker") ||
		!strings.Contains(string(reports[1].ResponseBody), "origin-response-marker") ||
		reports[1].TargetHost == "" {
		t.Fatalf("response report = %+v", reports[1])
	}
}

func TestLocalAIAuditProtectionBlocksRequestAndResponseAtTerminal(t *testing.T) {
	for _, test := range []struct {
		name        string
		blockPhase  string
		wantOrigin  int32
		wantStatus  int
		wantReports int
	}{
		{name: "request", blockPhase: protocol.AIAuditPhaseRequest, wantOrigin: 0, wantStatus: http.StatusForbidden, wantReports: 1},
		{name: "response", blockPhase: protocol.AIAuditPhaseResponse, wantOrigin: 1, wantStatus: http.StatusForbidden, wantReports: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			originResponse := `{"choices":[{"message":{"role":"assistant","content":"blocked-response"}}]}`
			originCalls := make(chan struct{}, 1)
			origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				originCalls <- struct{}{}
				writer.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(writer, originResponse)
			}))
			defer origin.Close()

			var mu sync.Mutex
			reportCount := 0
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				var report protocol.AIAuditReport
				if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
					t.Errorf("decode report: %v", err)
					http.Error(writer, err.Error(), http.StatusBadRequest)
					return
				}
				mu.Lock()
				reportCount++
				mu.Unlock()
				if report.Phase == test.blockPhase {
					writeAIAuditTestDecision(writer, protocol.AIAuditDecisionBlock)
					return
				}
				writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
			}))
			defer gateway.Close()

			proxy := newAIAuditTestProxy(t, origin, gateway)
			response, _, err := proxy.forwardLocalMITMRequest(
				newAIAuditTestRequest(t, origin, `{"model":"request-model","messages":[{"role":"user","content":"protected"}]}`),
				"https",
				localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
			)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, _ := io.ReadAll(response.Body)
			if response.StatusCode != test.wantStatus ||
				!strings.Contains(string(body), "blocked by AgenticGuard") {
				t.Fatalf("status=%d body=%q", response.StatusCode, body)
			}
			originCount := len(originCalls)
			if originCount != int(test.wantOrigin) {
				t.Fatalf("origin calls = %d, want %d", originCount, test.wantOrigin)
			}
			mu.Lock()
			defer mu.Unlock()
			if reportCount != test.wantReports {
				t.Fatalf("audit reports = %d, want %d", reportCount, test.wantReports)
			}
		})
	}
}

func TestLocalAIAuditDefaultPolicyReportsAsynchronouslyAndPassesImmediately(t *testing.T) {
	originResponse := `{"model":"response-model","choices":[{"message":{"role":"assistant","content":"async-origin-response"}}]}`
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, originResponse)
	}))
	defer origin.Close()

	var gatewayCalls atomic.Int32
	gatewayRelease := make(chan struct{})
	gatewayReleased := false
	releaseGateway := func() {
		if !gatewayReleased {
			close(gatewayRelease)
			gatewayReleased = true
		}
	}
	defer releaseGateway()
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		gatewayCalls.Add(1)
		<-gatewayRelease
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionBlock)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	proxy.aiAuditWait.Store(false)
	type forwardResult struct {
		response *http.Response
		err      error
	}
	auditRequest := newAIAuditTestRequest(
		t,
		origin,
		`{"model":"request-model","messages":[{"role":"user","content":"async-request"}]}`,
	)
	result := make(chan forwardResult, 1)
	go func() {
		response, _, err := proxy.forwardLocalMITMRequest(
			auditRequest,
			"https",
			localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
		)
		result <- forwardResult{response: response, err: err}
	}()
	var forwarded forwardResult
	select {
	case forwarded = <-result:
	case <-time.After(5 * time.Second):
		releaseGateway()
		t.Fatal("default async policy blocked business traffic on the audit gateway")
	}
	releaseGateway()
	response, err := forwarded.response, forwarded.err
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != originResponse {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for gatewayCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if gatewayCalls.Load() == 0 {
		t.Fatal("plaintext AI report was not submitted asynchronously")
	}
}

func TestLocalAIAuditAsyncReportPreservesLatestTurnBeyondLegacyPreviewLimit(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer origin.Close()

	reports := make(chan protocol.AIAuditReport, 2)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		reports <- report
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	proxy.aiAuditWait.Store(false)
	payload := `{"model":"request-model","messages":[` +
		`{"role":"user","content":"` + strings.Repeat("history-", 40<<10) + `"},` +
		`{"role":"user","content":"latest-turn-marker"}]}`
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

	var requestReport protocol.AIAuditReport
	deadline := time.After(2 * time.Second)
	for requestReport.Phase != protocol.AIAuditPhaseRequest {
		select {
		case report := <-reports:
			requestReport = report
		case <-deadline:
			t.Fatal("asynchronous request audit report was not submitted")
		}
	}
	if requestReport.RequestTruncated ||
		!bytes.Contains(requestReport.RequestBody, []byte("latest-turn-marker")) {
		t.Fatalf(
			"request report truncated=%v body_bytes=%d lost the latest turn",
			requestReport.RequestTruncated,
			len(requestReport.RequestBody),
		)
	}
}

func TestLargeLocalAIAuditUsesVerifiedCaptureInsteadOfInlineBase64(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large capture throughput is validated without race instrumentation")
	}
	originResponse := `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, originResponse)
	}))
	defer origin.Close()

	reports := make(chan protocol.AIAuditReport, 2)
	var captureChunks atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == protocol.PathAICapture {
			if _, err := io.Copy(io.Discard, request.Body); err != nil {
				t.Errorf("read capture chunk: %v", err)
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			total, err := strconv.ParseInt(request.Header.Get(protocol.HeaderAICaptureTotal), 10, 64)
			if err != nil {
				t.Errorf("capture total: %v", err)
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			offset, err := strconv.ParseInt(request.Header.Get(protocol.HeaderAICaptureOffset), 10, 64)
			if err != nil {
				t.Errorf("capture offset: %v", err)
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			captureChunks.Add(1)
			nextOffset := offset + request.ContentLength
			status := http.StatusAccepted
			if nextOffset == total {
				status = http.StatusCreated
			}
			writer.WriteHeader(status)
			_ = json.NewEncoder(writer).Encode(protocol.AICaptureReceipt{
				CaptureID: request.Header.Get(protocol.HeaderAICaptureID),
				Direction: request.Header.Get(protocol.HeaderAICaptureDirection),
				Bytes:     nextOffset, Offset: nextOffset, Total: total,
				Complete: nextOffset == total,
				SHA256:   request.Header.Get(protocol.HeaderAICaptureSHA256),
			})
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		reports <- report
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	payload := `{"model":"request-model","messages":[{"role":"user","content":"` +
		strings.Repeat("x", localAIAuditInlineBodyBytes+64) + `"}]}`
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

	var requestReport, responseReport protocol.AIAuditReport
	for index := 0; index < 2; index++ {
		select {
		case report := <-reports:
			if report.Phase == protocol.AIAuditPhaseRequest {
				requestReport = report
			} else if report.Phase == protocol.AIAuditPhaseResponse {
				responseReport = report
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for phase %d report", index)
		}
	}
	for _, report := range []protocol.AIAuditReport{requestReport, responseReport} {
		if report.RequestCaptureID == "" || len(report.RequestBody) != 0 {
			t.Fatalf("large request was not moved to capture: %+v", report)
		}
	}
	if requestReport.RequestCaptureID != responseReport.RequestCaptureID {
		t.Fatalf("request/response capture IDs differ: %q != %q",
			requestReport.RequestCaptureID, responseReport.RequestCaptureID)
	}
	if captureChunks.Load() == 0 {
		t.Fatal("gateway did not receive the large request capture")
	}
}

func TestLocalAIAuditDecisionTimeoutIsThreeSecondsAndFailsOpen(t *testing.T) {
	if localAIAuditDecisionTimeout != 3*time.Second {
		t.Fatalf("decision timeout = %s, want 3s", localAIAuditDecisionTimeout)
	}
	if localAIAuditAsyncReportTimeout <= localAIAuditDecisionTimeout {
		t.Fatalf(
			"async report timeout = %s, must exceed blocking decision timeout %s",
			localAIAuditAsyncReportTimeout,
			localAIAuditDecisionTimeout,
		)
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"timeout-origin"}}]}`)
	}))
	defer origin.Close()

	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		if report.Phase == protocol.AIAuditPhaseRequest {
			<-request.Context().Done()
			return
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	started := time.Now()
	response, _, err := proxy.forwardLocalMITMRequest(
		newAIAuditTestRequest(t, origin, `{"model":"request-model","messages":[{"role":"user","content":"slow-platform"}]}`),
		"https",
		localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	elapsed := time.Since(started)
	if response.StatusCode != http.StatusOK ||
		!strings.Contains(string(body), "timeout-origin") {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
	// The configured deadline is asserted above. Allow scheduler and race
	// instrument overhead when measuring wall-clock fail-open delivery.
	if elapsed < 3*time.Second || elapsed > 7*time.Second {
		t.Fatalf("fail-open elapsed = %s, want about 3s", elapsed)
	}
}

func TestAIAuditGatewayTransportUsesHTTP2AndCompletesIndependently(t *testing.T) {
	var calls atomic.Int32
	pendingWorkStarted := make(chan struct{})
	pendingWorkRelease := make(chan struct{})
	protocols := make(chan int, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		call := calls.Add(1)
		protocols <- request.ProtoMajor
		if call == 1 {
			go func() {
				close(pendingWorkStarted)
				<-pendingWorkRelease
			}()
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "audit-transport-test")
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(Config{
		GatewayAddress:       server.Listener.Addr().String(),
		GatewayServerName:    "example.com",
		GatewayCAs:           roots,
		ClientCertificate:    server.TLS.Certificates[0],
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
		AppID:                "com.example.audit",
		TerminalID:           "terminal-audit",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	proxy.SetReady(true)

	originalRequest := httptest.NewRequest(
		http.MethodPost,
		"https://api.deepseek.com/v1/chat/completions",
		nil,
	)
	firstReport := protocol.AIAuditReport{
		Phase: protocol.AIAuditPhaseRequest, ReportID: "first",
		RequestID: "first", FlowID: "first", TargetHost: "api.deepseek.com",
	}
	firstOutcome := proxy.submitLocalAIAudit(context.Background(), originalRequest, firstReport)
	if firstOutcome.TransportErr != nil {
		t.Fatal(firstOutcome.TransportErr)
	}
	select {
	case <-pendingWorkStarted:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("first audit background work did not start")
	}

	secondReport := firstReport
	secondReport.ReportID = "second"
	secondReport.RequestID = "second"
	secondReport.FlowID = "second"
	started := time.Now()
	secondOutcome := proxy.submitLocalAIAudit(context.Background(), originalRequest, secondReport)
	close(pendingWorkRelease)
	if secondOutcome.TransportErr != nil {
		t.Fatalf("second audit request failed while the first ticket was active: %v", secondOutcome.TransportErr)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("second audit request took %s while the first ticket was active", elapsed)
	}
	if calls.Load() != 2 {
		t.Fatalf("gateway audit calls = %d, want 2", calls.Load())
	}
	for index := 0; index < 2; index++ {
		if protocol := <-protocols; protocol != 2 {
			t.Fatalf("gateway audit request %d used HTTP/%d, want HTTP/2", index+1, protocol)
		}
	}
}

func TestBufferLocalMITMBodyForAuditPreservesAllBytes(t *testing.T) {
	payload := []byte("0123456789abcdef")
	body := io.NopCloser(strings.NewReader(string(payload)))
	fragment, replay, truncated, err := bufferLocalMITMBodyForAudit(body, 6)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || string(fragment) != "012345" {
		t.Fatalf("fragment=%q truncated=%v", fragment, truncated)
	}
	restored, err := io.ReadAll(replay)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(payload) {
		t.Fatalf("restored=%q, want %q", restored, payload)
	}
}

func newAIAuditTestProxy(t *testing.T, origin, gateway *httptest.Server) *Proxy {
	t.Helper()
	proxy := newAIAuditTestProxyUnready(t, origin, gateway)
	proxy.aiAuditWait.Store(true)
	// Tests configure config.Telemetry and request capture after this helper
	// returns. Do not start the production recovery goroutine here: it would
	// read those fields concurrently with the test setup and does not exercise
	// anything specific to these audit-path cases.
	proxy.ready.Store(true)
	proxy.healthMu.Lock()
	proxy.healthState = gatewayHealthClosed
	proxy.recoveryProbeActive = false
	proxy.recoveryHeartbeats = 0
	proxy.healthMu.Unlock()
	return proxy
}

func newAIAuditTestProxyUnready(t *testing.T, origin, gateway *httptest.Server) *Proxy {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	direct := newLocalOriginTransport()
	direct.TLSClientConfig.RootCAs = roots

	gatewayTransport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := net.Dial("tcp", gateway.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			connection := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
			if err := connection.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return connection, nil
		},
	}
	proxy := &Proxy{
		config: Config{
			AppID:          "com.example.client",
			TerminalID:     "terminal-test",
			GatewayAddress: gateway.Listener.Addr().String(),
		},
		healthURL:               gateway.URL + "/healthz",
		directHTTPTransport:     direct,
		gatewayForwardTransport: gatewayTransport,
	}
	return proxy
}

func newAIAuditTestRequest(t *testing.T, origin *httptest.Server, payload string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(
		http.MethodPost,
		origin.URL+"/v1/chat/completions",
		strings.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	return request
}

func writeAIAuditTestDecision(writer http.ResponseWriter, decision string) {
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(protocol.AIAuditDecisionResponse{
		Decision: decision,
		Mode:     "protect",
	})
}
