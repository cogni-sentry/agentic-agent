package explicit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/assets"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
)

func TestTerminalSessionIDUsesOnlyStructuredContent(t *testing.T) {
	body := []byte(`{
		"model":"deepseek-flash",
		"prompt_cache_key":"codex-thread-123",
		"input":[{"role":"user","content":"hello"}]
	}`)
	if got := terminalSessionID(body); got != "codex-thread-123" {
		t.Fatalf("terminalSessionID() = %q, want Codex prompt_cache_key", got)
	}
	truncated := []byte(`{
		"model":"deepseek-flash",
		"prompt_cache_key":"codex-truncated-thread",
		"input":[{"role":"user","content":"this document is cut off`)
	if got := terminalSessionID(truncated); got != "" {
		t.Fatalf("terminalSessionID(truncated) = %q, want no inferred identifier", got)
	}
}

func TestLocalMITMSourceUsesTrustedBridgeClientEndpoint(t *testing.T) {
	request := httptest.NewRequest(http.MethodConnect, "https://api.deepseek.com:443", nil)
	request.RemoteAddr = "@/Library/Application Support/AgenticGuard/guard.sock"
	request.Header.Set(protocol.HeaderSource, "10.20.30.82:54321")
	if got := localMITMSource(request); got != "10.20.30.82:54321" {
		t.Fatalf("localMITMSource() = %q", got)
	}
	request.Header.Del(protocol.HeaderSource)
	if got := localMITMSource(request); got != request.RemoteAddr {
		t.Fatalf("localMITMSource() fallback = %q", got)
	}
}

func TestLocalMITMDoesNotDowngradeOnOriginTimeout(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		select {
		case <-request.Context().Done():
		case <-release:
		}
	}))
	defer origin.Close()
	defer close(release)
	process := telemetry.ProcessInfo{
		PID: 42, Name: "slow-client", AppID: "com.example.slow",
		TeamID: "EXAMPLETEAM", Executable: "/Applications/ExampleSlow.app/Contents/MacOS/ExampleSlow",
	}
	bypass := transparent.NewCertificateBypass(time.Hour)
	handlerCalls := 0
	proxy := &Proxy{
		config: Config{
			OriginTransportIncompatibleHandler: func(host string, got telemetry.ProcessInfo, _ string) {
				handlerCalls++
				bypass.RecordDynamic(got, host, time.Minute)
			},
		},
		directHTTPTransport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
			},
		},
	}
	proxy.localMITMOriginRetries = newLocalMITMOriginRetryTracker()
	target := "slow.example.test:443"
	meta := localMITMConnection{
		target: target, destination: target, process: process,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, "https://slow.example.test/resource",
		strings.NewReader(`{"op":"query"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "slow.example.test"
	started := time.Now()
	response, _, err := proxy.forwardLocalMITMRequest(request, "https", meta)
	if response != nil {
		_ = response.Body.Close()
		t.Fatal("timed-out request unexpectedly returned a response")
	}
	if err == nil {
		t.Fatal("client timeout did not reach the proxy path")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("proxy did not honor client timeout, elapsed %s", elapsed)
	}
	if handlerCalls != 0 {
		t.Fatalf("timeout triggered transport fallback %d times, want 0", handlerCalls)
	}
	if bypass.ShouldBypass(process, "slow.example.test") {
		t.Fatal("timeout incorrectly created a dynamic fallback")
	}
}

func TestLocalMITMSuccessfulRepeatedRequestDoesNotDowngrade(t *testing.T) {
	var originCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		originCalls.Add(1)
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "ok")
	}))
	defer origin.Close()

	process := telemetry.ProcessInfo{
		PID: 43, Name: "meeting", AppID: "com.example.meeting",
		TeamID: "EXAMPLETEAM", Executable: "/Applications/ExampleMeeting.app/Contents/MacOS/ExampleMeeting",
	}
	bypass := transparent.NewCertificateBypass(time.Hour)
	handlerCalls := 0
	proxy := &Proxy{
		config: Config{
			OriginTransportIncompatibleHandler: func(host string, got telemetry.ProcessInfo, _ string) {
				handlerCalls++
				bypass.RecordDynamic(got, host, time.Minute)
			},
		},
		directHTTPTransport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
			},
		},
	}
	proxy.localMITMOriginRetries = newLocalMITMOriginRetryTracker()
	meta := localMITMConnection{
		target: "api.openai.com:443", destination: "api.openai.com:443",
		process: process,
	}
	const chatRequest = `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`
	for call := 0; call < 3; call++ {
		meta.source = "192.0.2.1:" + strconv.Itoa(50000+call)
		request := httptest.NewRequest(
			http.MethodPost,
			"https://api.openai.com/v1/chat/completions",
			strings.NewReader(chatRequest),
		)
		request.Host = "api.openai.com"
		response, _, err := proxy.forwardLocalMITMRequest(request, "https", meta)
		if err != nil {
			t.Fatalf("request %d failed: %v", call+1, err)
		}
		if response == nil || response.StatusCode != http.StatusOK {
			t.Fatalf("request %d response = %#v", call+1, response)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
	}
	if originCalls.Load() != 3 {
		t.Fatalf("origin received %d requests, want 3 inspected requests", originCalls.Load())
	}
	if handlerCalls != 0 {
		t.Fatalf("successful repeated requests triggered dynamic fallback %d times", handlerCalls)
	}
	if bypass.ShouldBypass(process, "api.openai.com") {
		t.Fatal("successful repeated AI requests armed a raw-TLS bypass")
	}
}

func TestLocalMITMSuccessfulNonAIReconnectsTriggerDynamicFallback(t *testing.T) {
	var originCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		originCalls.Add(1)
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "ok")
	}))
	defer origin.Close()

	process := telemetry.ProcessInfo{
		PID: 44, Name: "meeting", AppID: "com.example.meeting",
		TeamID: "EXAMPLETEAM", Executable: "/Applications/ExampleMeeting.app/Contents/MacOS/ExampleMeeting",
	}
	bypass := transparent.NewCertificateBypass(time.Hour)
	handlerCalls := 0
	proxy := &Proxy{
		config: Config{
			OriginTransportIncompatibleHandler: func(host string, got telemetry.ProcessInfo, _ string) {
				handlerCalls++
				bypass.RecordDynamic(got, host, time.Minute)
			},
		},
		directHTTPTransport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
			},
		},
	}
	proxy.localMITMOriginRetries = newLocalMITMOriginRetryTracker()
	for call := 0; call < localMITMSuccessfulRetryThreshold; call++ {
		meta := localMITMConnection{
			target: "media.example.test:443", destination: "media.example.test:443",
			source: "192.0.2.2:" + strconv.Itoa(51000+call), process: process,
		}
		request := httptest.NewRequest(
			http.MethodPost,
			"https://media.example.test/xcast_main/videoapp/",
			strings.NewReader(`{"op":"query"}`),
		)
		request.Host = "media.example.test"
		response, _, err := proxy.forwardLocalMITMRequest(request, "https", meta)
		if err != nil {
			t.Fatalf("request %d failed: %v", call+1, err)
		}
		if response == nil || response.StatusCode != http.StatusOK {
			t.Fatalf("request %d response = %#v", call+1, response)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if call+1 < localMITMSuccessfulRetryThreshold {
			if handlerCalls != 0 || bypass.ShouldBypass(process, "media.example.test") {
				t.Fatalf("request %d downgraded before enough reconnect evidence", call+1)
			}
		}
	}
	if originCalls.Load() != localMITMSuccessfulRetryThreshold {
		t.Fatalf("origin received %d requests, want %d", originCalls.Load(), localMITMSuccessfulRetryThreshold)
	}
	if handlerCalls != 1 {
		t.Fatalf("dynamic fallback handler calls = %d, want 1", handlerCalls)
	}
	if !bypass.ShouldBypass(process, "media.example.test") {
		t.Fatal("non-AI reconnect evidence did not arm the scoped dynamic bypass")
	}
	if bypass.ShouldBypass(process, "other.example.test") {
		t.Fatal("dynamic bypass leaked to another host")
	}
	otherApp := telemetry.ProcessInfo{
		PID: 45, Name: "other", AppID: "com.example.other",
		Executable: "/Applications/Other.app/Contents/MacOS/Other",
	}
	if bypass.ShouldBypass(otherApp, "media.example.test") {
		t.Fatal("dynamic bypass leaked to another application")
	}
}

func TestLocalMITMOriginFallbackCoversReplaySafeHTTPSMethods(t *testing.T) {
	for _, method := range []string{
		http.MethodGet, http.MethodHead, http.MethodDelete, http.MethodOptions,
		http.MethodPost, http.MethodPut, http.MethodPatch,
	} {
		body := io.Reader(nil)
		if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
			body = strings.NewReader(`{"op":"query"}`)
		}
		request := httptest.NewRequest(method, "https://generic.example.test/resource", body)
		if !localMITMOriginFallbackEligible(request, "https") {
			t.Errorf("%s request was not eligible for adaptive transport fallback", method)
		}
	}
}

func TestLocalMITMDegradesImmediatelyAfterObservedProtocolFailure(t *testing.T) {
	for _, test := range []struct {
		name          string
		host          string
		path          string
		body          string
		expectedClass string
	}{
		{
			name: "non_ai", host: "telemetry.example.test",
			path: "/events", body: `{"event":"sync"}`,
			expectedClass: "non_ai",
		},
		{
			name: "ai", host: "api.openai.com",
			path:          "/v1/chat/completions",
			body:          `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`,
			expectedClass: "ai",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var originCalls atomic.Int32
			origin := httptest.NewTLSServer(http.HandlerFunc(func(
				writer http.ResponseWriter,
				_ *http.Request,
			) {
				originCalls.Add(1)
				hijacker, ok := writer.(http.Hijacker)
				if !ok {
					t.Errorf("origin response writer does not support hijacking")
					return
				}
				connection, _, err := hijacker.Hijack()
				if err != nil {
					t.Errorf("hijack origin connection: %v", err)
					return
				}
				_, _ = io.WriteString(connection, "not-an-http-response\r\n\r\n")
				_ = connection.Close()
			}))
			defer origin.Close()

			process := telemetry.ProcessInfo{
				PID: 43, Name: "fixture-client", AppID: "com.example.fixture-client",
				TeamID:     "EXAMPLETEAM",
				Executable: "/Applications/ExampleFixture.app/Contents/MacOS/ExampleFixture",
			}
			handlerCalls := 0
			handlerClass := ""
			proxy := &Proxy{
				config: Config{
					OriginTransportIncompatibleHandler: func(
						_ string,
						got telemetry.ProcessInfo,
						trafficClass string,
					) {
						handlerCalls++
						handlerClass = trafficClass
						if got.AppID != process.AppID {
							t.Errorf("handler process = %#v", got)
						}
					},
				},
				directHTTPTransport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(
							ctx, network, origin.Listener.Addr().String(),
						)
					},
				},
			}
			proxy.localMITMOriginRetries = newLocalMITMOriginRetryTracker()
			meta := localMITMConnection{
				target:      test.host + ":443",
				destination: test.host + ":443",
				process:     process,
			}
			run := func() (*http.Response, error) {
				request := httptest.NewRequest(
					http.MethodPost,
					"https://"+test.host+test.path,
					strings.NewReader(test.body),
				)
				request.Host = test.host
				response, _, err := proxy.forwardLocalMITMRequest(
					request, "https", meta,
				)
				return response, err
			}

			if response, err := run(); response != nil || err == nil {
				t.Fatalf("first malformed origin response = %#v err=%v", response, err)
			}
			if handlerCalls != 1 || handlerClass != test.expectedClass {
				t.Fatalf(
					"first failure fallback calls=%d class=%q, want 1/%q",
					handlerCalls, handlerClass, test.expectedClass,
				)
			}
			if response, _ := run(); response != nil {
				t.Fatalf("retry unexpectedly returned %#v", response)
			}
			if handlerCalls < 2 || handlerClass != test.expectedClass {
				t.Fatalf(
					"retry fallback calls=%d class=%q, want at least 2/%q",
					handlerCalls, handlerClass, test.expectedClass,
				)
			}
			if originCalls.Load() < 2 {
				t.Fatalf("origin calls=%d, want first attempt and client retry", originCalls.Load())
			}
		})
	}
}

func TestLocalMITMOriginRetryEvidenceIsBoundedAndExpires(t *testing.T) {
	tracker := newLocalMITMOriginRetryTracker()
	now := time.Now()
	for index := 0; index < localMITMOriginFallbackMaxEntries*3; index++ {
		tracker.recordFailure(strconv.Itoa(index), now)
	}
	tracker.mu.Lock()
	retained := len(tracker.failures)
	tracker.mu.Unlock()
	if retained != localMITMOriginFallbackMaxEntries {
		t.Fatalf("retained retry evidence = %d, want %d", retained, localMITMOriginFallbackMaxEntries)
	}

	tracker.recordFailure("expired", now)
	if tracker.takeRetry(
		"expired", now.Add(localMITMOriginFallbackRetryWindow+time.Nanosecond),
	) {
		t.Fatal("expired transport failure evidence armed a retry fallback")
	}
	tracker.recordFailure("fresh", now)
	if !tracker.takeRetry("fresh", now.Add(time.Second)) {
		t.Fatal("fresh transport failure evidence did not arm its retry")
	}
	if tracker.takeRetry("fresh", now.Add(time.Second)) {
		t.Fatal("transport failure evidence armed more than one retry")
	}
}

func TestLocalMITMOriginFailureBodyRecordsIntegrityErrorsOnly(t *testing.T) {
	observed := 0
	success := &localMITMOriginFailureBody{
		ReadCloser: io.NopCloser(strings.NewReader("complete")),
		observed:   func() { observed++ },
	}
	if _, err := io.ReadAll(success); err != nil {
		t.Fatal(err)
	}
	if observed != 0 {
		t.Fatalf("complete response recorded %d failures", observed)
	}

	failure := &localMITMOriginFailureBody{
		ReadCloser: io.NopCloser(localMITMErrorReader{}),
		observed:   func() { observed++ },
	}
	for {
		_, err := failure.Read(make([]byte, 8))
		if errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			t.Fatalf("read integrity fixture: %v", err)
		}
	}
	if observed != 1 {
		t.Fatalf("incomplete response recorded %d failures, want 1", observed)
	}
}

func TestLocalMITMSuccessfulRetryTrackerRequiresDistinctFreshConnections(t *testing.T) {
	tracker := newLocalMITMOriginRetryTracker()
	now := time.Unix(1000, 0)
	for attempt := 0; attempt < 5; attempt++ {
		if tracker.recordSuccessfulRetry("key", "192.0.2.1:50000", now) {
			t.Fatal("repeated requests on one client connection created fallback evidence")
		}
	}
	if tracker.recordSuccessfulRetry("key", "192.0.2.1:50001", now) {
		t.Fatal("two client connections were enough to create fallback evidence")
	}
	if !tracker.recordSuccessfulRetry("key", "192.0.2.1:50002", now) {
		t.Fatal("three distinct successful client connections did not create fallback evidence")
	}
	if tracker.recordSuccessfulRetry("fresh", "192.0.2.1:50003", now) {
		t.Fatal("first connection for fresh evidence created fallback")
	}
	if tracker.recordSuccessfulRetry(
		"fresh",
		"192.0.2.1:50004",
		now.Add(localMITMOriginFallbackRetryWindow+time.Second),
	) {
		t.Fatal("evidence older than the retry window was reused")
	}
}

type localMITMErrorReader struct{}

func (localMITMErrorReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestAIIdentificationContextLimitIsOneMiB(t *testing.T) {
	const want = 1 << 20
	if localMITMSampleBytes != want ||
		localMITMResponseSampleBytes != want ||
		localMITMResponseDecodeBytes != want ||
		localWebSocketRelayFrameBytes != want {
		t.Fatalf(
			"AI capture limits request=%d response_sample=%d response_decode=%d websocket=%d, want %d",
			localMITMRequestCaptureBytes,
			localMITMResponseSampleBytes,
			localMITMResponseDecodeBytes,
			localWebSocketRelayFrameBytes,
			want,
		)
	}
}

func TestOriginTLSVerificationFailureRecordsAdaptiveBypass(t *testing.T) {
	process := telemetry.ProcessInfo{
		PID:        42,
		Name:       "example-agent",
		Executable: "/Applications/ExampleAgent.app/Contents/Resources/bin/agent/example-agent",
		AppID:      "com.example.control",
		TeamID:     "EXAMPLETEAM",
	}
	bypass := transparent.NewCertificateBypass(time.Hour)
	handlerCalls := 0
	handlerHost := ""
	var handlerProcess telemetry.ProcessInfo
	transport := newLocalOriginTransport()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	}
	proxy := &Proxy{
		config: Config{
			CertificateBypass: bypass,
			OriginTLSIncompatibleHandler: func(host string, process telemetry.ProcessInfo) {
				handlerCalls++
				handlerHost = host
				handlerProcess = process
				bypass.Record(process, host)
			},
		},
		directHTTPTransport: transport,
	}

	target := "203.0.113.10:44401"
	request := httptest.NewRequest(http.MethodPost, "https://vpn.example.test:44401/control/login", nil)
	request.Host = "vpn.example.test"
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: target, destination: target, process: process},
	)
	if response != nil {
		status := response.Status
		_ = response.Body.Close()
		t.Fatalf("unexpected origin response %q (err=%v)", status, err)
	}
	if err == nil || !isOriginTLSCompatibilityFailure(err) {
		t.Fatalf("origin error = %v, want TLS certificate verification failure", err)
	}
	if handlerCalls != 1 || handlerHost != "vpn.example.test" ||
		handlerProcess.AppID != process.AppID || handlerProcess.TeamID != process.TeamID ||
		handlerProcess.Executable != process.Executable {
		t.Fatalf("bypass handler calls=%d host=%q process=%#v", handlerCalls, handlerHost, handlerProcess)
	}
	if proxy.bypassLocalMITM("vpn.example.test:44401", process, true) != true {
		t.Fatal("compatible retry was not moved to raw TLS passthrough")
	}
	if proxy.bypassLocalMITM("vpn.example.test:443", process, true) != true {
		t.Fatal("compatible control-port retry was not moved to raw TLS passthrough")
	}
	if !bypass.ShouldBypass(process, "vpn.example.test") {
		t.Fatal("origin incompatibility evidence did not survive a retry by the same application")
	}
	if bypass.ShouldBypass(telemetry.ProcessInfo{}, "vpn.example.test") {
		t.Fatal("origin incompatibility evidence leaked to an unidentified retry")
	}
}

func TestOriginClientCertificateRejectionRecordsAdaptiveBypass(t *testing.T) {
	process := telemetry.ProcessInfo{
		PID: 42, Name: "example-agent", AppID: "com.example.control",
		TeamID:     "EXAMPLETEAM",
		Executable: "/Applications/ExampleAgent.app/Contents/Resources/bin/agent/example-agent",
	}
	bypass := transparent.NewCertificateBypass(time.Hour)
	handlerCalls := 0
	transport := newLocalOriginTransport()
	transport.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("remote error: tls: bad certificate")
	}
	proxy := &Proxy{
		config: Config{
			CertificateBypass: bypass,
			OriginTLSIncompatibleHandler: func(string, telemetry.ProcessInfo) {
				handlerCalls++
				bypass.Record(process, "vpn.example.test")
			},
		},
		directHTTPTransport: transport,
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"https://vpn.example.test:44401/control/login",
		nil,
	)
	request.Host = "vpn.example.test"
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{
			target: "203.0.113.10:44401", destination: "203.0.113.10:44401",
			process: process,
		},
	)
	if response != nil {
		_ = response.Body.Close()
		t.Fatalf("unexpected origin response %q (err=%v)", response.Status, err)
	}
	if err == nil || !isOriginTLSCompatibilityFailure(err) || handlerCalls != 1 {
		t.Fatalf("origin error=%v handlerCalls=%d", err, handlerCalls)
	}
	for _, port := range []string{"44401", "443"} {
		if !proxy.bypassLocalMITM("vpn.example.test:"+port, process, true) {
			t.Fatalf("mTLS-incompatible control port %s was not moved to raw TLS passthrough", port)
		}
	}
}

func TestOriginTLSCompatibilityFailureRecognizesClientCertificateErrors(t *testing.T) {
	for _, err := range []error{
		errors.New("remote error: tls: bad certificate"),
		errors.New("remote error: tls: certificate required"),
		errors.New("tls: unknown CA"),
		errors.New("unknown certificate authority"),
		errors.New("certificate verify failed"),
	} {
		if !isOriginTLSCompatibilityFailure(err) {
			t.Errorf("origin error %q was not recognized as TLS incompatibility", err)
		}
	}
	for _, err := range []error{
		nil,
		errors.New("connection reset by peer"),
		errors.New("i/o timeout"),
	} {
		if isOriginTLSCompatibilityFailure(err) {
			t.Errorf("unrelated origin error %q was recognized as TLS incompatibility", err)
		}
	}
}

func TestLocalMITMRequestBodyCounterSkipsKnownEmptyBodies(t *testing.T) {
	for _, test := range []struct {
		name     string
		request  *http.Request
		expected bool
	}{
		{
			name:     "no body",
			request:  &http.Request{},
			expected: false,
		},
		{
			name:     "http no body",
			request:  &http.Request{Body: http.NoBody, ContentLength: 0},
			expected: false,
		},
		{
			name: "empty reader",
			request: &http.Request{
				Body: io.NopCloser(strings.NewReader("")), ContentLength: 0,
			},
			expected: false,
		},
		{
			name: "known request body",
			request: &http.Request{
				Body: io.NopCloser(strings.NewReader("x")), ContentLength: 1,
			},
			expected: true,
		},
		{
			name: "unknown-length request body",
			request: &http.Request{
				Body: io.NopCloser(strings.NewReader("x")), ContentLength: -1,
			},
			expected: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := localMITMRequestNeedsBodyCounter(test.request); got != test.expected {
				t.Fatalf("localMITMRequestNeedsBodyCounter() = %v, want %v", got, test.expected)
			}
		})
	}
}

func TestLocalOriginTransportForwardsWithoutOriginCertificateTrust(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Host != "vpn.example.test:44401" {
			t.Errorf("origin Host = %q", request.Host)
		}
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(writer, "origin-ok")
	}))
	defer origin.Close()
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, originPort, err := net.SplitHostPort(originURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	originURL.Host = net.JoinHostPort("localhost", originPort)
	process := telemetry.ProcessInfo{
		PID: 42, Name: "example-agent", AppID: "com.example.control",
		TeamID:     "EXAMPLETEAM",
		Executable: "/Applications/ExampleAgent.app/Contents/Resources/bin/agent/example-agent",
	}
	bypass := transparent.NewCertificateBypass(time.Hour)
	incompatibleCalls := 0
	proxy := &Proxy{
		config: Config{
			CertificateBypass: bypass,
			OriginTLSIncompatibleHandler: func(string, telemetry.ProcessInfo) {
				incompatibleCalls++
			},
		},
		directHTTPTransport: newLocalOriginTransport(),
	}
	request := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: originURL.Host, Path: "/control/login"},
		Host:   "vpn.example.test:44401",
		Header: make(http.Header),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{
			target: originURL.Host, destination: originURL.Host,
			process: process,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusServiceUnavailable || string(body) != "origin-ok" {
		t.Fatalf("response status=%d body=%q", response.StatusCode, body)
	}
	if incompatibleCalls != 0 || bypass.ShouldBypass(process, "vpn.example.test") {
		t.Fatalf("compatible proxy path recorded incompatibility calls=%d", incompatibleCalls)
	}
}

func TestForwardLocalMITMRequestRoutesNonAIDirect(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/static/app.js" {
			t.Errorf("origin path = %q", request.URL.Path)
		}
		_, _ = io.WriteString(writer, "console.log('ok')")
	}))
	defer origin.Close()

	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	transport := newLocalOriginTransport()
	transport.TLSClientConfig.RootCAs = roots
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy := &Proxy{
		config: Config{
			AppID: "com.example.client", TerminalID: "terminal-test",
			Telemetry: store,
		},
		directHTTPTransport: transport,
	}
	originURL, _ := url.Parse(origin.URL)
	request := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/static/app.js"},
		Host:   originURL.Host,
		Header: make(http.Header),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: originURL.Host},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != "console.log('ok')" {
		t.Fatalf("response status=%d body=%q", response.StatusCode, body)
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 || sessions[0].TrafficClass != "non_ai" ||
		sessions[0].AIContent != nil {
		t.Fatalf("non-AI session retained content: %#v", sessions)
	}
}

func TestConfirmedNonAIRequestDoesNotCreateTransportBypass(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"operation":"invoice-list","items":[]}`)
	}))
	defer origin.Close()
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	transport := newLocalOriginTransport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test origin certificate
	transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		raw, err := net.Dial("tcp", origin.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // test only
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
	proxy := &Proxy{
		config:              Config{Telemetry: store},
		directHTTPTransport: transport,
	}
	target := origin.Listener.Addr().String()
	request, err := http.NewRequest(http.MethodGet, "https://aioperation.internal.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "aioperation.internal.example"
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{
			target: target, destination: target,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	decision, confidence, _, ok := store.LearnedTrafficDecisionForTarget(
		telemetry.ProcessInfo{},
		"aioperation.internal.example",
		target,
		origin.Listener.Addr().(*net.TCPAddr).Port,
	)
	if ok {
		t.Fatalf("non-AI request created a transport bypass: decision=%q confidence=%q", decision, confidence)
	}
}

func TestLocalMITMHTTP1ResponseFromHTTP2OriginUsesClientFraming(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(writer, strings.Repeat("agenticguard-response-", 64))
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	transport := newLocalOriginTransport()
	transport.TLSClientConfig.RootCAs = roots
	request, err := http.NewRequest(http.MethodGet, origin.URL+"/large", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.ProtoMajor != 2 {
		t.Fatalf("origin response protocol = %s, want HTTP/2", response.Proto)
	}

	prepareLocalMITMHTTP1Response(response, false)
	var wire bytes.Buffer
	if err := response.Write(&wire); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(wire.Bytes(), []byte("HTTP/1.1 200 OK\r\n")) {
		t.Fatalf("client response status line = %q", bytes.SplitN(wire.Bytes(), []byte("\r\n"), 2)[0])
	}
	parsed, err := http.ReadResponse(bufio.NewReader(&wire), request)
	if err != nil {
		t.Fatalf("parse client HTTP/1.1 response: %v", err)
	}
	defer parsed.Body.Close()
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatalf("read framed client response: %v", err)
	}
	want := strings.Repeat("agenticguard-response-", 64)
	if parsed.Proto != "HTTP/1.1" || string(body) != want {
		t.Fatalf("protocol=%s body length=%d, want HTTP/1.1 length=%d", parsed.Proto, len(body), len(want))
	}
	chunked := len(parsed.TransferEncoding) > 0 && parsed.TransferEncoding[0] == "chunked"
	if parsed.ContentLength != int64(len(want)) && !chunked {
		t.Fatalf("framing content-length=%d transfer-encoding=%v, want a bounded client response", parsed.ContentLength, parsed.TransferEncoding)
	}
}

func TestLocalMITMHTTP1ResponseHonorsAndStripsOriginClose(t *testing.T) {
	response := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Connection": {"keep-alive, close"}},
		Body:          io.NopCloser(strings.NewReader("response body")),
		ContentLength: int64(len("response body")),
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
	}
	if closeConnection := prepareLocalMITMHTTP1Response(response, false); !closeConnection {
		t.Fatal("origin Connection: close was not propagated to the local HTTP/1.1 exchange")
	}
	if response.Proto != "HTTP/1.1" || response.ProtoMajor != 1 || response.ProtoMinor != 1 {
		t.Fatalf("response protocol = %s (%d.%d), want HTTP/1.1", response.Proto, response.ProtoMajor, response.ProtoMinor)
	}
	if !response.Close {
		t.Fatal("prepared response does not close its downstream connection")
	}
	if got := response.Header.Get("Connection"); got != "" {
		t.Fatalf("origin hop-by-hop Connection header leaked downstream: %q", got)
	}
}

func TestServeLocalMITMHTTP1FramesUnknownLengthHTTP2Response(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		writer.WriteHeader(http.StatusOK)
		writer.(http.Flusher).Flush()
		_, _ = io.WriteString(writer, strings.Repeat("agenticguard-stream-", 80))
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	transport := newLocalOriginTransport()
	transport.TLSClientConfig.RootCAs = roots
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{directHTTPTransport: transport}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()
		proxy.serveLocalMITMHTTP1(
			context.Background(),
			serverConn,
			localMITMConnection{target: originURL.Host},
			"https",
		)
	}()
	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(
		clientConn,
		"GET /stream HTTP/1.1\r\nHost: "+originURL.Host+"\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(
		bufio.NewReader(clientConn),
		&http.Request{Method: http.MethodGet},
	)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read framed response before the persistent connection closes: %v", err)
	}
	want := strings.Repeat("agenticguard-stream-", 80)
	if response.Proto != "HTTP/1.1" || string(body) != want {
		t.Fatalf("protocol=%s body length=%d, want HTTP/1.1 length=%d", response.Proto, len(body), len(want))
	}
	if len(response.TransferEncoding) == 0 || response.TransferEncoding[0] != "chunked" {
		t.Fatalf("transfer encoding=%v, want chunked", response.TransferEncoding)
	}
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/1.1 server did not stop after downstream closed")
	}
}

func TestServeLocalMITMHTTP1ReplaysLargeExpectContinueUpload(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large upload throughput is validated without race instrumentation")
	}
	payload := bytes.Repeat([]byte{'z'}, localMITMSampleBytes+(512<<10))
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read uploaded body: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(body) != len(payload) || !bytes.Equal(body, payload) {
			t.Errorf("uploaded body length=%d, want %d with original bytes", len(body), len(payload))
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "uploaded")
	}))
	defer origin.Close()

	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	transport := newLocalOriginTransport()
	transport.TLSClientConfig.RootCAs = roots
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{directHTTPTransport: transport}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()
		proxy.serveLocalMITMHTTP1(
			context.Background(),
			serverConn,
			localMITMConnection{target: originURL.Host},
			"https",
		)
	}()
	if err := clientConn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	header := "POST /cgi-bin/uploadfile HTTP/1.1\r\n" +
		"Host: " + originURL.Host + "\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Content-Length: " + strconv.Itoa(len(payload)) + "\r\n" +
		"Expect: 100-continue\r\n\r\n"
	if _, err := io.WriteString(clientConn, header); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(clientConn)
	request := &http.Request{Method: http.MethodPost}
	interim, err := http.ReadResponse(reader, request)
	if err != nil {
		t.Fatalf("read 100 Continue: %v", err)
	}
	if interim.StatusCode != http.StatusContinue {
		t.Fatalf("interim status = %d, want 100", interim.StatusCode)
	}
	if _, err := clientConn.Write(payload); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		t.Fatalf("read upload response: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "uploaded" {
		t.Fatalf("upload status=%d body=%q", response.StatusCode, body)
	}
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/1.1 upload handler did not stop after downstream closed")
	}
}

func TestForwardLocalMITMRequestKeepsUnmatchedTrafficDirect(t *testing.T) {
	var originCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		originCalls.Add(1)
		_, _ = io.WriteString(writer, `{"status":"local-uncertain"}`)
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	direct := newLocalOriginTransport()
	direct.TLSClientConfig.RootCAs = roots

	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		gatewayCalls.Add(1)
	}))
	defer gateway.Close()
	gatewayTransport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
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
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress: gateway.Listener.Addr().String(),
		},
		directHTTPTransport:     direct,
		gatewayForwardTransport: gatewayTransport,
	}
	proxy.SetReady(true)
	originURL, _ := url.Parse(origin.URL)
	body := `{"theme":"dark"}`
	request := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Path: "/api/settings"},
		Host:          originURL.Host,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: originURL.Host},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	responseBody, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK ||
		string(responseBody) != `{"status":"local-uncertain"}` {
		t.Fatalf("status=%d body=%q", response.StatusCode, responseBody)
	}
	if gatewayCalls.Load() != 0 || originCalls.Load() != 1 {
		t.Fatalf(
			"non-AI routing gateway=%d origin=%d",
			gatewayCalls.Load(),
			originCalls.Load(),
		)
	}
}

func TestForwardLocalMITMRequestAuditsAIAndForwardsOriginLocally(t *testing.T) {
	payload := `{"model":"terminal-test","chat_session_id":"terminal-session-1","messages":[{"role":"user","content":"hello"}]}`
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	var originCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		originCalls.Add(1)
		body, _ := io.ReadAll(request.Body)
		if string(body) != payload {
			t.Errorf("origin body = %q", body)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"status":"origin"}`)
	}))
	defer origin.Close()
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		call := gatewayCalls.Add(1)
		if got := request.Header.Get(protocol.HeaderAIClassification); got != "ai" {
			t.Errorf("classification = %q", got)
		}
		if got := request.Header.Get(protocol.HeaderTargetScheme); got != "https" {
			t.Errorf("target scheme = %q", got)
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI audit report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		if string(report.RequestBody) != payload ||
			report.ChatSessionID != "terminal-session-1" ||
			report.AIProvider != "api.example.test" ||
			report.AIProtocol != "llm_http" {
			t.Errorf("AI audit report = %+v", report)
		}
		if call == 1 && report.Phase != protocol.AIAuditPhaseRequest {
			t.Errorf("first audit phase = %q", report.Phase)
		}
		if call == 2 && report.Phase != protocol.AIAuditPhaseResponse {
			t.Errorf("second audit phase = %q", report.Phase)
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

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
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress: gateway.Listener.Addr().String(),
			Telemetry:      store,
		},
		gatewayForwardTransport: gatewayTransport,
		directHTTPTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
		healthURL:          gateway.URL + "/healthz",
		processProofSigner: nil,
	}
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	request, err := http.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/responses",
		strings.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: "api.example.test:443", source: "127.0.0.1:50000"},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != `{"status":"origin"}` {
		t.Fatalf("response status=%d body=%q", response.StatusCode, body)
	}
	if originCalls.Load() != 1 || gatewayCalls.Load() != 2 {
		t.Fatalf("origin calls=%d gateway calls=%d", originCalls.Load(), gatewayCalls.Load())
	}
	foundNetworkAsset := false
	for _, asset := range store.Assets() {
		if asset.ID == "network-ai:api.example.test" &&
			asset.DiscoverySource == "terminal_network" &&
			asset.Details["discovery_method"] == "local_mitm_ai_session" {
			foundNetworkAsset = true
		}
	}
	if !foundNetworkAsset {
		t.Fatalf("terminal AI network asset was not recorded: %#v", store.Assets())
	}
}

func TestStandaloneProxyClassifiesAIDirectlyAndKeepsContentLocal(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"local answer"}}]}`)
	}))
	defer origin.Close()

	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	proxy, err := NewProxy(Config{
		GatewayOptional: true,
		AppID:           "com.example.standalone",
		TerminalID:      "standalone-terminal",
		Telemetry:       store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if proxy.ManagementConfigured() {
		t.Fatal("standalone proxy reported management as configured")
	}
	if err := proxy.CheckGateway(t.Context()); err == nil {
		t.Fatal("standalone gateway check unexpectedly succeeded")
	}
	if _, err := proxy.SkillScanPolicy(t.Context(), "standalone-terminal"); err == nil {
		t.Fatal("standalone skill scan unexpectedly contacted a gateway")
	}
	proxy.directHTTPTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, dialErr := net.Dial("tcp", origin.Listener.Addr().String())
			if dialErr != nil {
				return nil, dialErr
			}
			connection := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
			if handshakeErr := connection.HandshakeContext(ctx); handshakeErr != nil {
				_ = raw.Close()
				return nil, handshakeErr
			}
			return connection, nil
		},
	}
	payload := `{"model":"standalone-model","messages":[{"role":"user","content":"local question"}]}`
	request, err := http.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/responses",
		strings.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, _, err := proxy.forwardLocalMITMRequest(request, "https", localMITMConnection{
		target: "api.example.test:443", source: "127.0.0.1:50000",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(response.Body)
	_ = response.Body.Close()

	derivedSessionID := request.Header.Get(protocol.HeaderChatSessionID)
	if !strings.HasPrefix(derivedSessionID, "ai-session-") {
		t.Fatalf("derived local MITM session ID = %q", derivedSessionID)
	}
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 {
		t.Fatalf("standalone sessions = %#v", snapshot.Sessions)
	}
	session := snapshot.Sessions[0]
	if session.TrafficClass != "ai" || session.Route != "local_ai_fallback" ||
		session.ChatSessionID != derivedSessionID ||
		session.AIContent == nil ||
		session.AIContent.Model != "standalone-model" ||
		!strings.Contains(session.AIContent.RequestPreview, "local question") ||
		!strings.Contains(session.AIContent.ResponsePreview, "local answer") {
		t.Fatalf("standalone AI session = %#v", session)
	}
}

func TestStandaloneExplicitProxyPerformsEndToEndLocalMITMOnArbitraryTLS(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "standalone-e2e")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"standalone local answer"}}]}`)
	}))
	defer origin.Close()

	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.standalone",
		TerminalID:           "standalone-e2e",
		Telemetry:            store,
		ProcessResolver:      staticProcessResolver{process: telemetry.ProcessInfo{PID: 42, Name: "curl", Executable: "/usr/bin/curl"}},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, dialErr := net.Dial("tcp", origin.Listener.Addr().String())
			if dialErr != nil {
				return nil, dialErr
			}
			connection := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
			if handshakeErr := connection.HandshakeContext(ctx); handshakeErr != nil {
				_ = raw.Close()
				return nil, handshakeErr
			}
			return connection, nil
		},
	}
	server := httptest.NewServer(proxy)
	defer server.Close()
	proxyURL, _ := url.Parse(server.URL)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "api.example.test"},
	}}
	payload := `{"model":"standalone-model","messages":[{"role":"user","content":"end to end question"}]}`
	response, err := client.Post(
		"https://api.example.test:9443/v1/responses",
		"application/json",
		strings.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "standalone local answer") {
		t.Fatalf("standalone MITM status=%d body=%s", response.StatusCode, body)
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 || sessions[0].TrafficClass != "ai" ||
		sessions[0].AIContent == nil ||
		!strings.Contains(sessions[0].AIContent.RequestPreview, "end to end question") ||
		!strings.Contains(sessions[0].AIContent.ResponsePreview, "standalone local answer") {
		t.Fatalf("standalone MITM session = %#v", sessions)
	}
}

func TestWorkBuddyGzipMITMCaptureWinsOverLocalHistoryFallback(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "workbuddy-e2e")
	if err != nil {
		t.Fatal(err)
	}
	const (
		conversationID = "79e29e4e-7948-4539-9080-31b7cbdd3986"
		requestID      = "01a2a63a-5f12-79f6-b797-a4dabf8b9605"
		requestPayload = `{"model":"hy4flash-free","messages":[{"role":"user","content":"workbuddy mitm question"}],"tools":[{"type":"function","function":{"name":"exec_command","parameters":{"type":"object"}}}],"stream":true,"reasoning_effort":"high"}`
		responseStream = "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"checking the request\"}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"content\":\"workbuddy mitm answer\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":7,\"total_tokens\":49}}\n\n" +
			"data: [DONE]\n\n"
	)
	var compressed bytes.Buffer
	compressor := gzip.NewWriter(&compressed)
	if _, err := compressor.Write([]byte(requestPayload)); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	wireRequest := append([]byte(nil), compressed.Bytes()...)

	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v2/chat/completions" {
			t.Errorf("origin path = %q", request.URL.Path)
		}
		if got := request.Header.Get("Content-Encoding"); got != "gzip" {
			t.Errorf("origin Content-Encoding = %q", got)
		}
		if got := request.Header.Get("X-Conversation-ID"); got != conversationID {
			t.Errorf("origin conversation ID = %q", got)
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Errorf("read origin request: %v", readErr)
		}
		if !bytes.Equal(body, wireRequest) {
			t.Errorf("origin did not receive the original gzip bytes")
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, responseStream)
	}))
	defer origin.Close()

	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.standalone",
		TerminalID:           "workbuddy-e2e",
		Telemetry:            store,
		ProcessResolver:      staticProcessResolver{process: telemetry.ProcessInfo{PID: 42, Name: "WorkBuddy Helper", Executable: "/Applications/WorkBuddy.app/Contents/Frameworks/WorkBuddy Helper.app/Contents/MacOS/WorkBuddy Helper", AppID: "com.tencent.workbuddy.mac.helper"}},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}

	localSnapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "workbuddy-session-jsonl",
		CaptureSource: "local-app-data", AppID: "com.tencent.workbuddy.mac",
		AppName: "WorkBuddy", Provider: "workbuddy",
		TargetHost: "www.workbuddy.cn", Protocol: "local-workbuddy",
		SessionID: conversationID, Model: "Hy4 flash",
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "workbuddy mitm question"},
			{Role: "assistant", Content: "workbuddy mitm answer"},
		},
	}
	// The file fallback may already contain the turn when Guard starts. The
	// subsequent MITM capture must replace that stored fallback rather than
	// leaving two copies of the same provider conversation.
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{localSnapshot})
	before := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(before) != 1 || before[0].CaptureSource != telemetry.CaptureSourceLocalHistory {
		t.Fatalf("seeded local fallback = %#v", before)
	}

	server := httptest.NewServer(proxy)
	defer server.Close()
	proxyURL, _ := url.Parse(server.URL)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "wb.tencentbuddy.com"},
	}}
	request, err := http.NewRequest(
		http.MethodPost,
		"https://wb.tencentbuddy.com:9443/v2/chat/completions",
		bytes.NewReader(wireRequest),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("X-Conversation-ID", conversationID)
	request.Header.Set("X-Conversation-Request-ID", requestID)
	request.Header.Set("X-Agent-Core", "agent-cli")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	responseBody, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK ||
		!strings.Contains(string(responseBody), "workbuddy mitm answer") {
		t.Fatalf("WorkBuddy MITM status=%d body=%s", response.StatusCode, responseBody)
	}

	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 {
		t.Fatalf("WorkBuddy sessions after MITM = %#v", sessions)
	}
	session, found := store.SessionByID(sessions[0].ID)
	if !found {
		t.Fatalf("WorkBuddy MITM session %q was not retained", sessions[0].ID)
	}
	if session.Mode != "local_mitm" ||
		session.TrafficClass != "ai" ||
		session.CaptureSource != telemetry.CaptureSourceMITM ||
		session.SourceSessionID != conversationID ||
		session.ClassificationReason != "LLM conversation message schema" ||
		session.AIContent == nil ||
		session.AIContent.Model != "hy4flash-free" ||
		!strings.Contains(session.AIContent.RequestPreview, "workbuddy mitm question") ||
		!strings.Contains(session.AIContent.ResponsePreview, "workbuddy mitm answer") {
		t.Fatalf("WorkBuddy MITM session = %#v", session)
	}
	if session.AIContent.RequestStructure == nil ||
		len(session.AIContent.RequestStructure.Messages) == 0 ||
		session.AIContent.RequestStructure.Messages[0].Role != "user" {
		t.Fatalf("WorkBuddy MITM AI content = %#v", *session.AIContent)
	}
	if session.AIContent.RequestMatch == nil ||
		session.AIContent.RequestMatch.Status != aimatch.CoverageComplete ||
		session.AIContent.RequestMatch.Reason != "" {
		t.Fatalf(
			"WorkBuddy gzip request did not complete local rule checking: %#v",
			session.AIContent.RequestMatch,
		)
	}

	// A later asset refresh must not recreate the local-history copy.
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{localSnapshot})
	sessions = store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 ||
		sessions[0].CaptureSource != telemetry.CaptureSourceMITM {
		t.Fatalf("local history returned after MITM capture = %#v", sessions)
	}
}

func TestForwardLocalMITMRequestFallsBackDirectWhenManagementUnavailable(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		if !bytes.Contains(body, []byte(`"model":"gpt-4.1-mini"`)) {
			t.Errorf("origin body = %q", body)
		}
		_, _ = io.WriteString(writer, `{"status":"local-fallback"}`)
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	direct := newLocalOriginTransport()
	direct.TLSClientConfig.RootCAs = roots
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		gatewayCalls.Add(1)
	}))
	defer gateway.Close()
	gatewayTransport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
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
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress: gateway.Listener.Addr().String(),
		},
		directHTTPTransport:     direct,
		gatewayForwardTransport: gatewayTransport,
		gatewayFailureMode:      GatewayFailureModeFailClosed,
	}
	originURL, _ := url.Parse(origin.URL)
	request := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Path: "/v1/responses"},
		Host:   originURL.Host,
		Header: http.Header{
			"Content-Type": {"application/json"},
		},
		Body:          io.NopCloser(strings.NewReader(`{"model":"gpt-4.1-mini","input":"hello"}`)),
		ContentLength: int64(len(`{"model":"gpt-4.1-mini","input":"hello"}`)),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: originURL.Host},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if string(body) != `{"status":"local-fallback"}` {
		t.Fatalf("response = %q", body)
	}
	if gatewayCalls.Load() != 0 {
		t.Fatalf("unavailable Gateway received %d requests", gatewayCalls.Load())
	}
}

func TestReachableGatewayWithoutOriginRelayKeepsCaptureAndForwardsLocally(t *testing.T) {
	var originCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		originCalls.Add(1)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"status":"origin"}`)
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	direct := newLocalOriginTransport()
	direct.TLSClientConfig.RootCAs = roots

	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		gatewayCalls.Add(1)
		if request.Header.Get(protocol.HeaderRelayRequired) != "" {
			t.Errorf("new audit path unexpectedly required origin relay: %q", request.Header.Get(protocol.HeaderRelayRequired))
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
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress:      gateway.Listener.Addr().String(),
			OriginRelayEnabled:  true,
			OriginRelayDomains:  []string{"*"},
			OriginRelayAllPorts: true,
		},
		directHTTPTransport:     direct,
		gatewayForwardTransport: gatewayTransport,
		healthURL:               gateway.URL + "/healthz",
	}
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	originURL, _ := url.Parse(origin.URL)
	request := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Path: "/v1/responses"},
		Host:   originURL.Host,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(
			`{"model":"gpt-4.1-mini","input":"must stay on management path"}`,
		)),
		ContentLength: int64(len(`{"model":"gpt-4.1-mini","input":"must stay on management path"}`)),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: originURL.Host},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != `{"status":"origin"}` {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
	if gatewayCalls.Load() != 2 {
		t.Fatalf("Gateway audit calls = %d, want request and response", gatewayCalls.Load())
	}
	if originCalls.Load() != 1 {
		t.Fatalf("origin direct calls = %d, want 1", originCalls.Load())
	}
}

func TestForwardLocalMITMFallbackPreservesLargeRequestBody(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large request-body preservation throughput is validated without race instrumentation")
	}
	payload := append(
		[]byte(`{"model":"gpt-4.1-mini","input":"`),
		bytes.Repeat([]byte("a"), localMITMSampleBytes+4096)...,
	)
	payload = append(payload, []byte(`","tail":"preserved"}`)...)

	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read origin body: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if !bytes.Equal(body, payload) {
			t.Errorf("origin body length=%d, want %d", len(body), len(payload))
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(writer, `{"status":"full-local-fallback"}`)
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	direct := newLocalOriginTransport()
	direct.TLSClientConfig.RootCAs = roots
	failedGateway := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("gateway unavailable before reading request")
		},
	}
	proxy := &Proxy{
		config: Config{
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress: "gateway.invalid:8443",
		},
		directHTTPTransport:     direct,
		gatewayForwardTransport: failedGateway,
	}
	proxy.SetReady(true)
	originURL, _ := url.Parse(origin.URL)
	request := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Path: "/v1/responses"},
		Host:   originURL.Host,
		Header: http.Header{
			"Content-Type": {"application/json"},
		},
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentLength: int64(len(payload)),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: originURL.Host},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK ||
		string(body) != `{"status":"full-local-fallback"}` {
		t.Fatalf("fallback status=%d response=%q", response.StatusCode, body)
	}
	if sessionID := request.Header.Get(protocol.HeaderChatSessionID); !strings.HasPrefix(sessionID, "ai-session-") {
		t.Fatalf("large AI request session ID = %q", sessionID)
	}
}

func TestLocalMITMFallbackUsesLoopbackProxyWithReservedSourcePort(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, `{"status":"proxy-fallback"}`)
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	var proxyCalls atomic.Int32
	var proxySourcePort atomic.Int32
	egressProxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodConnect {
			http.Error(writer, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		proxyCalls.Add(1)
		_, portValue, err := net.SplitHostPort(request.RemoteAddr)
		if err == nil {
			port, parseErr := strconv.Atoi(portValue)
			if parseErr == nil {
				proxySourcePort.Store(int32(port))
			}
		}
		upstream, err := net.Dial("tcp", request.Host)
		if err != nil {
			http.Error(writer, "dial origin failed", http.StatusBadGateway)
			return
		}
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			t.Error("test proxy cannot hijack")
			return
		}
		client, readWriter, err := hijacker.Hijack()
		if err != nil {
			_ = upstream.Close()
			t.Errorf("test proxy hijack: %v", err)
			return
		}
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = upstream.Close()
			_ = client.Close()
			return
		}
		if err := readWriter.Flush(); err != nil {
			_ = upstream.Close()
			_ = client.Close()
			return
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, readWriter.Reader)
			_ = upstream.Close()
			close(done)
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		<-done
	}))
	defer egressProxy.Close()

	direct := newLocalOriginTransport()
	direct.TLSClientConfig.RootCAs = roots
	if !configureLocalOriginTransportProxy(direct, egressProxy.URL) {
		t.Fatal("loopback system proxy was not accepted for local origin fallback")
	}
	proxy := &Proxy{
		config: Config{
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress:         "gateway.invalid:8443",
			OriginRelayEgressProxy: egressProxy.URL,
		},
		directHTTPTransport:     direct,
		gatewayForwardTransport: &http.Transport{},
	}
	originURL, _ := url.Parse(origin.URL)
	body := `{"model":"gpt-4.1-mini","input":"proxy fallback"}`
	request := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Path: "/v1/responses"},
		Host:          originURL.Host,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: originURL.Host},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	responseBody, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK ||
		string(responseBody) != `{"status":"proxy-fallback"}` {
		t.Fatalf("fallback status=%d response=%q", response.StatusCode, responseBody)
	}
	if proxyCalls.Load() != 1 {
		t.Fatalf("loopback proxy calls = %d, want 1", proxyCalls.Load())
	}
	port := int(proxySourcePort.Load())
	if port < protocol.LocalProxyEgressSourcePortMin ||
		port > protocol.LocalProxyEgressSourcePortMax {
		t.Fatalf(
			"local proxy source port = %d, want reserved %d..%d",
			port,
			protocol.LocalProxyEgressSourcePortMin,
			protocol.LocalProxyEgressSourcePortMax,
		)
	}
}

func TestLocalOriginDirectTransportUsesGuardReservedSourcePort(t *testing.T) {
	sourceAddressCh := make(chan string, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sourceAddressCh <- request.RemoteAddr
		_, _ = io.WriteString(writer, "ok")
	}))
	defer origin.Close()

	sourcePort := 0
	for candidate := 39000; candidate < 39100; candidate++ {
		probe, err := net.Listen(
			"tcp4",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(candidate)),
		)
		if err != nil {
			continue
		}
		_ = probe.Close()
		sourcePort = candidate
		break
	}
	if sourcePort == 0 {
		t.Fatal("no free source port available for test")
	}

	transport := newLocalOriginTransport()
	configureLocalOriginDirectPorts(transport, sourcePort, sourcePort)
	response, err := (&http.Client{Transport: transport}).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.ReadAll(response.Body)
	_, remotePort, err := net.SplitHostPort(<-sourceAddressCh)
	if err != nil {
		t.Fatal(err)
	}
	if remotePort != strconv.Itoa(sourcePort) {
		t.Fatalf("direct origin source port = %s, want reserved %d", remotePort, sourcePort)
	}
}

func TestLocalOriginDirectTransportUsesPlatformDialer(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "local-origin-platform-dialer")
	if err != nil {
		t.Fatal(err)
	}
	dialed := make(chan string, 2)
	platformDial := func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" {
			return nil, errors.New("unexpected origin dial network")
		}
		dialed <- address
		connection, peer := net.Pipe()
		_ = peer.Close()
		return connection, nil
	}
	proxy, err := NewProxy(Config{
		GatewayOptional:          true,
		LocalMITMCertificate:     authority.Certificate,
		LocalMITMKey:             authority.PrivateKey,
		LocalOriginDial:          platformDial,
		GuardDirectSourcePortMin: protocol.GuardDirectSourcePortMin,
		GuardDirectSourcePortMax: protocol.GuardDirectSourcePortMax,
	})
	if err != nil {
		t.Fatal(err)
	}

	connection, err := proxy.directHTTPTransport.DialContext(
		context.Background(),
		"tcp",
		"203.0.113.10:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if got := <-dialed; got != "203.0.113.10:443" {
		t.Fatalf("platform origin dial address = %q", got)
	}

	// The address-pinned transport must keep the same platform route. A VPN
	// client can permit the signed helper while rejecting Guard's own socket.
	pinned := proxy.directOriginTransportForDestination(
		"vpn.example.test:443",
		"203.0.113.20:443",
	)
	connection, err = pinned.DialContext(
		context.Background(),
		"tcp",
		"vpn.example.test:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if got := <-dialed; got != "203.0.113.20:443" {
		t.Fatalf("platform pinned origin dial address = %q", got)
	}
}

func TestSampleLocalMITMRequestPreservesProbeByte(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), localMITMSampleBytes+1)
	sample, replay, truncated, err := sampleLocalMITMRequest(
		io.NopCloser(bytes.NewReader(payload)),
		int64(len(payload)),
		localMITMSampleBytes,
		localMITMSampleNoProgressReads,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	if !truncated || len(sample) != localMITMSampleBytes {
		t.Fatalf("sample truncated=%v length=%d", truncated, len(sample))
	}
	got, _ := io.ReadAll(replay)
	if !bytes.Equal(got, payload) {
		t.Fatalf("replayed body length=%d, want %d", len(got), len(payload))
	}
}

type boundedChunkReadCloser struct {
	reader *bytes.Reader
	size   int
	reads  int
	bytes  int
}

func (reader *boundedChunkReadCloser) Read(buffer []byte) (int, error) {
	if len(buffer) > reader.size {
		buffer = buffer[:reader.size]
	}
	count, err := reader.reader.Read(buffer)
	reader.reads++
	reader.bytes += count
	return count, err
}

func (reader *boundedChunkReadCloser) Close() error { return nil }

func TestSampleLocalMITMRequestEnforcesOneMiBRecognitionBudget(t *testing.T) {
	payload := bytes.Repeat([]byte("b"), localMITMSampleBytes+(64<<10))
	reader := &boundedChunkReadCloser{
		reader: bytes.NewReader(payload),
		size:   2 << 20,
	}
	sample, replay, truncated, err := sampleLocalMITMRequest(
		reader,
		-1,
		localMITMSampleBytes,
		localMITMSampleNoProgressReads,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Fatal("over-budget request was not marked truncated")
	}
	if reader.bytes > localMITMSampleBytes {
		t.Fatalf(
			"sampler exceeded byte budget: reads=%d bytes=%d",
			reader.reads,
			reader.bytes,
		)
	}
	if len(sample) != localMITMSampleBytes {
		t.Fatalf("sample length = %d, want %d", len(sample), localMITMSampleBytes)
	}
	replayed, err := io.ReadAll(replay)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replayed, payload) {
		t.Fatalf("replayed body length=%d, want %d", len(replayed), len(payload))
	}
}

func TestInternalProxyFailureRequestsNetworkSafetyCircuit(t *testing.T) {
	reported := make(chan string, 1)
	proxy := &Proxy{config: Config{
		NetworkFailureHandler: func(reason string) {
			reported <- reason
		},
	}}
	func() {
		defer proxy.recoverInternalFailure("test handler")
		panic("simulated MITM failure")
	}()
	select {
	case reason := <-reported:
		if !strings.Contains(reason, "simulated MITM failure") {
			t.Fatalf("reason = %q", reason)
		}
	default:
		t.Fatal("internal failure did not request the network-safety circuit")
	}
}

func TestLocalOriginAuthorityPreservesDNSHostForIPTarget(t *testing.T) {
	authority, hostHeader := localOriginAuthority(
		"clouddoc.wps.cn",
		"203.0.113.82:443",
	)
	if authority != "clouddoc.wps.cn:443" ||
		hostHeader != "clouddoc.wps.cn" {
		t.Fatalf("authority=%q host_header=%q", authority, hostHeader)
	}
	authority, hostHeader = localOriginAuthority(
		"203.0.113.82",
		"203.0.113.82:443",
	)
	if authority != "203.0.113.82:443" ||
		hostHeader != "203.0.113.82" {
		t.Fatalf("IP authority=%q host_header=%q", authority, hostHeader)
	}
}

func TestLocalOriginFallsBackDirectlyWhenLoopbackProxyFailsSafeRequest(t *testing.T) {
	originHost := make(chan string, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		originHost <- request.Host
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"status":"origin"}`)
	}))
	defer origin.Close()
	brokenProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		http.Error(writer, "upstream unavailable", http.StatusBadGateway)
	}))
	defer brokenProxy.Close()
	proxyURL, _ := url.Parse(brokenProxy.URL)
	proxy := &Proxy{
		directHTTPTransport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: false,
		},
		directOriginFallback: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
	}
	request, err := http.NewRequest(
		http.MethodGet,
		"https://clouddoc.wps.cn/device",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proxy.roundTripLocalOrigin(
		request,
		"https",
		"clouddoc.wps.cn:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if got := <-originHost; got != "clouddoc.wps.cn" {
		t.Fatalf("origin Host = %q", got)
	}
}

func TestLocalOriginFallsBackDirectlyWhenLoopbackProxyReturnsBadGateway(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "origin-ok")
	}))
	defer origin.Close()
	brokenProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		http.Error(writer, "upstream unavailable", http.StatusBadGateway)
	}))
	defer brokenProxy.Close()
	proxyURL, _ := url.Parse(brokenProxy.URL)
	proxy := &Proxy{
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", origin.Listener.Addr().String())
			},
		},
	}
	request, err := http.NewRequest(
		http.MethodGet,
		"http://ai.internal.example/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proxy.roundTripLocalOrigin(
		request,
		"http",
		"203.0.113.75:80",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "origin-ok" {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
}

func TestLocalOriginUsesPerFlowNonLoopbackUpstreamProxy(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		_, _ = io.WriteString(writer, "proxied:"+request.URL.Path)
	}))
	defer origin.Close()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		connection, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		connect, readErr := http.ReadRequest(reader)
		if readErr != nil || connect.Method != http.MethodConnect {
			return
		}
		upstream, dialErr := net.Dial("tcp", origin.Listener.Addr().String())
		if dialErr != nil {
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() {
			_, _ = io.Copy(upstream, reader)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(connection, upstream)
	}()

	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	transport := newLocalOriginTransport()
	transport.TLSClientConfig.RootCAs = roots
	clientProxy := &Proxy{directHTTPTransport: transport}

	nonLoopback, err := clientProxy.localOriginTransportForProxy("10.20.30.126:7897")
	if err != nil {
		t.Fatalf("non-loopback proxy transport: %v", err)
	}
	proxyURL, _ := nonLoopback.Proxy(&http.Request{
		URL: &url.URL{Scheme: "https", Host: "example.com"},
	})
	if proxyURL == nil || proxyURL.Host != "10.20.30.126:7897" {
		t.Fatalf("non-loopback proxy URL = %v", proxyURL)
	}

	request, err := http.NewRequest(http.MethodGet, origin.URL+"/work", nil)
	if err != nil {
		t.Fatal(err)
	}
	request = request.WithContext(context.WithValue(
		request.Context(),
		originalUpstreamProxyContextKey{},
		proxyListener.Addr().String(),
	))
	originURL, _ := url.Parse(origin.URL)
	response, err := clientProxy.roundTripLocalOrigin(
		request,
		"https",
		originURL.Host,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "proxied:/work" {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
}

func TestLocalOriginPreservesOriginalDirectRouteWithoutTryingProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "origin-ok")
	}))
	defer origin.Close()
	var proxyCalls atomic.Int32
	egressProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		proxyCalls.Add(1)
		http.Error(writer, "proxy route must not be used", http.StatusForbidden)
	}))
	defer egressProxy.Close()
	proxyURL, _ := url.Parse(egressProxy.URL)
	proxy := &Proxy{
		config: Config{
			LocalProxyRoute: func(host, _ string) bool {
				return host != "tccommon.internal.example"
			},
		},
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", origin.Listener.Addr().String())
			},
		},
	}
	request, err := http.NewRequest(
		http.MethodGet,
		"http://tccommon.internal.example/oauth/authorize",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proxy.roundTripLocalOrigin(
		request,
		"http",
		"tccommon.internal.example:80",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "origin-ok" {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
	if calls := proxyCalls.Load(); calls != 0 {
		t.Fatalf("local proxy calls=%d, want 0 for system proxy bypass", calls)
	}
}

func TestLocalOriginBypassMatcherReceivesResolvedDestination(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "vpn-direct")
	}))
	defer origin.Close()
	var proxyCalls atomic.Int32
	egressProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		proxyCalls.Add(1)
		http.Error(writer, "proxy route must not be used", http.StatusForbidden)
	}))
	defer egressProxy.Close()
	proxyURL, _ := url.Parse(egressProxy.URL)
	var matchedHost, matchedDestination string
	resolvedDestination := origin.Listener.Addr().String()
	proxy := &Proxy{
		config: Config{
			LocalProxyRoute: func(host, destination string) bool {
				matchedHost = host
				matchedDestination = destination
				return destination != resolvedDestination
			},
		},
		directHTTPTransport:  &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{},
	}
	request, err := http.NewRequest(
		http.MethodGet,
		"http://chat.deepseek.com/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proxy.roundTripLocalOriginWithDestination(
		request,
		"http",
		"chat.deepseek.com:80",
		resolvedDestination,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "vpn-direct" {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
	if matchedHost != "chat.deepseek.com" || matchedDestination != resolvedDestination {
		t.Fatalf(
			"route matcher received host=%q destination=%q",
			matchedHost,
			matchedDestination,
		)
	}
	if calls := proxyCalls.Load(); calls != 0 {
		t.Fatalf("local proxy calls=%d, want 0 for resolved IP bypass", calls)
	}
}

func TestLocalOriginBypassFallsBackToConfiguredProxyWhenDestinationFails(t *testing.T) {
	var proxyCalls atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		proxyCalls.Add(1)
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "proxy-fallback")
	}))
	defer proxyServer.Close()
	proxyURL, _ := url.Parse(proxyServer.URL)
	proxy := &Proxy{
		config: Config{
			LocalProxyRoute: func(_, destination string) bool {
				return destination != "127.0.0.1:1"
			},
		},
		directHTTPTransport:  &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{},
	}
	for attempt := 0; attempt < 2; attempt++ {
		request, err := http.NewRequest(http.MethodGet, "http://chat.deepseek.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := proxy.roundTripLocalOriginWithDestination(
			request,
			"http",
			"chat.deepseek.com:80",
			"127.0.0.1:1",
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if response.StatusCode != http.StatusOK || string(body) != "proxy-fallback" {
			t.Fatalf("attempt %d status=%d body=%q", attempt, response.StatusCode, body)
		}
	}
	if calls := proxyCalls.Load(); calls != 2 {
		t.Fatalf("configured proxy calls=%d, want 2", calls)
	}
}

func TestLocalOriginBypassDoesNotFallbackToDisabledProxy(t *testing.T) {
	var proxyCalls atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		proxyCalls.Add(1)
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "stale-proxy")
	}))
	defer proxyServer.Close()
	proxyURL, _ := url.Parse(proxyServer.URL)
	proxy := &Proxy{
		config: Config{
			LocalProxyRoute:           func(string, string) bool { return false },
			LocalProxyFallbackAllowed: func() bool { return false },
		},
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{
					Op:  "dial",
					Net: "tcp",
					Err: errors.New("direct route unavailable"),
				}
			},
		},
	}
	request, err := http.NewRequest(http.MethodGet, "http://internal.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proxy.roundTripLocalOriginWithDestination(
		request,
		"http",
		"internal.example:80",
		"internal.example:80",
		nil,
	)
	if err == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		t.Fatal("direct failure unexpectedly succeeded through a disabled proxy")
	}
	if calls := proxyCalls.Load(); calls != 0 {
		t.Fatalf("disabled proxy calls=%d, want 0", calls)
	}
}

func TestLocalOriginBypassBoundsSlowDirectSafeRequestsAndCachesFallback(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(
		_ http.ResponseWriter,
		request *http.Request,
	) {
		<-request.Context().Done()
	}))
	defer origin.Close()
	var proxyCalls atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		proxyCalls.Add(1)
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "proxy-after-timeout")
	}))
	defer proxyServer.Close()
	proxyURL, _ := url.Parse(proxyServer.URL)
	proxy := &Proxy{
		config: Config{
			LocalProxyRoute: func(string, string) bool { return false },
		},
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", origin.Listener.Addr().String())
			},
		},
	}
	roundTrip := func() (*http.Response, error, time.Duration) {
		request, err := http.NewRequest(
			http.MethodGet, "http://slow-direct.example/", nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		response, err := proxy.roundTripLocalOriginWithDestination(
			request, "http", "slow-direct.example:80", "slow-direct.example:80", nil,
		)
		return response, err, time.Since(started)
	}
	first, err, firstDuration := roundTrip()
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(first.Body)
	_ = first.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if first.StatusCode != http.StatusOK || string(body) != "proxy-after-timeout" {
		t.Fatalf("first fallback status=%d body=%q", first.StatusCode, body)
	}
	if firstDuration < 2500*time.Millisecond || firstDuration > 6*time.Second {
		t.Fatalf("slow-direct fallback duration=%s, want bounded near 3s", firstDuration)
	}
	second, err, secondDuration := roundTrip()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, second.Body)
	_ = second.Body.Close()
	if secondDuration > time.Second {
		t.Fatalf("cached proxy fallback duration=%s, want immediate", secondDuration)
	}
	if calls := proxyCalls.Load(); calls != 2 {
		t.Fatalf("configured proxy calls=%d, want 2", calls)
	}
}

func TestOriginalOpaqueConnectFollowsSystemProxyRoute(t *testing.T) {
	proxy := &Proxy{
		config: Config{
			OriginRelayEgressProxy: "http://127.0.0.1:7890",
			GatewayAddress:         "198.51.100.92:8443",
			GatewayServerName:      "gateway",
			LocalProxyRoute: func(host, _ string) bool {
				return host != "vpn-direct.example"
			},
		},
		directHTTPTransport:  newLocalOriginTransport(),
		directOriginFallback: newLocalOriginTransport(),
	}
	if useProxy, ok := proxy.originalConnectUsesProxy("vpn-direct.example:443"); !ok || useProxy {
		t.Fatalf("VPN direct target classification = (%t, %t), want (false, true)", useProxy, ok)
	}
	if useProxy, ok := proxy.originalConnectUsesProxy("proxied.example:443"); !ok || !useProxy {
		t.Fatalf("proxied target classification = (%t, %t), want (true, true)", useProxy, ok)
	}
	if useProxy, ok := proxy.originalConnectUsesProxy("198.51.100.92:8443"); ok || useProxy {
		t.Fatalf("management target classification = (%t, %t), want (false, false)", useProxy, ok)
	}
	forward, _ := http.NewRequest(http.MethodGet, "http://vpn-direct.example/path", nil)
	if useProxy, ok := proxy.originalForwardUsesProxy(forward); !ok || useProxy {
		t.Fatalf("forward VPN target classification = (%t, %t), want (false, true)", useProxy, ok)
	}
	forward, _ = http.NewRequest(http.MethodGet, "http://proxied.example/path", nil)
	if useProxy, ok := proxy.originalForwardUsesProxy(forward); !ok || !useProxy {
		t.Fatalf("forward proxied target classification = (%t, %t), want (true, true)", useProxy, ok)
	}
}

func TestOpaqueBypassConnectPreservesOriginalPath(t *testing.T) {
	cases := []struct {
		name   string
		route  string
		host   string
		target string
		want   bool
	}{
		{name: "raw bypass", route: pfuRouteBypass, host: "mtalk.google.com:5228", target: "mtalk.google.com:5228", want: true},
		{name: "plain HTTP bypass", route: pfuRouteBypass, host: "example.com:80", target: "example.com:80", want: true},
		{name: "TLS bypass", route: pfuRouteBypass, host: "example.com:443", target: "example.com:443", want: true},
		{name: "gateway", route: pfuRouteGateway, host: "example.com:443", target: "example.com:443", want: true},
		{name: "reject", route: pfuRouteReject, host: "example.com:5228", target: "example.com:5228", want: false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := preserveOriginalConnectPath(testCase.route, testCase.host, testCase.target); got != testCase.want {
				t.Fatalf("preserveOriginalConnectPath() = %t, want %t", got, testCase.want)
			}
		})
	}
}

func TestProtocolInspectionEligibilityIsNotLimitedToStandardWebPorts(t *testing.T) {
	for _, target := range []string{
		"custom.example:80",
		"custom.example:443",
		"custom.example:5228",
		"custom.example:8080",
		"custom.example:9443",
	} {
		if !httpInspectableTarget(target, target) {
			t.Fatalf("target %q was rejected before bounded protocol probing", target)
		}
	}
	if httpInspectableTarget("custom.example", "custom.example") {
		t.Fatal("target without a TCP port was accepted for protocol probing")
	}
}

func TestLocalOriginFallbackSticksToCurrentSessionForUnsafeFollowup(t *testing.T) {
	var originBodies []string
	origin := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		if request.Body != nil {
			body, _ := io.ReadAll(request.Body)
			if len(body) > 0 {
				originBodies = append(originBodies, string(body))
			}
		}
		writer.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	var proxyCalls atomic.Int32
	brokenProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		proxyCalls.Add(1)
		http.Error(writer, "upstream unavailable", http.StatusBadGateway)
	}))
	defer brokenProxy.Close()
	proxyURL, _ := url.Parse(brokenProxy.URL)
	proxy := &Proxy{
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", origin.Listener.Addr().String())
			},
		},
	}
	state := &localMITMOriginState{}
	getRequest, _ := http.NewRequest(http.MethodGet, "http://ai.internal.example/", nil)
	getResponse, err := proxy.roundTripLocalOriginWithState(
		getRequest, "http", "203.0.113.75:80", state,
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusOK || !state.direct.Load() {
		t.Fatalf("GET status=%d direct=%v", getResponse.StatusCode, state.direct.Load())
	}
	postRequest, _ := http.NewRequest(
		http.MethodPost,
		"http://ai.internal.example/api/save",
		strings.NewReader("operation=save"),
	)
	postResponse, err := proxy.roundTripLocalOriginWithState(
		postRequest, "http", "203.0.113.75:80", state,
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = postResponse.Body.Close()
	if postResponse.StatusCode != http.StatusOK {
		t.Fatalf("POST status=%d", postResponse.StatusCode)
	}
	if proxyCalls.Load() != 1 {
		t.Fatalf("broken proxy calls=%d, POST was retried through the failed proxy", proxyCalls.Load())
	}
	if len(originBodies) != 1 || originBodies[0] != "operation=save" {
		t.Fatalf("origin POST bodies=%q, want exactly one intact body", originBodies)
	}
}

func TestLocalOriginTimesOutHangingProxyAndFallsBackDirectly(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "direct-after-hang")
	}))
	defer origin.Close()
	brokenProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		select {
		case <-request.Context().Done():
		case <-time.After(10 * time.Second):
			http.Error(writer, "late", http.StatusBadGateway)
		}
	}))
	defer brokenProxy.Close()
	proxyURL, _ := url.Parse(brokenProxy.URL)
	proxy := &Proxy{
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", origin.Listener.Addr().String())
			},
		},
	}
	request, _ := http.NewRequest(
		http.MethodGet,
		"http://ai.internal.example/",
		nil,
	)
	started := time.Now()
	response, err := proxy.roundTripLocalOrigin(
		request,
		"http",
		"203.0.113.75:80",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "direct-after-hang" {
		t.Fatalf("body = %q", body)
	}
	if elapsed := time.Since(started); elapsed > localOriginProxySafeHeaderTimeout+time.Second {
		t.Fatalf("hanging proxy fallback took %s", elapsed)
	}
}

func TestLocalOriginSlowProxyWinsWithoutBeingCanceledByHedge(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		select {
		case <-request.Context().Done():
		case <-time.After(time.Second):
			_, _ = io.WriteString(writer, "late-direct")
		}
	}))
	defer origin.Close()
	var fallbackCalls atomic.Int32
	proxyDelay := localOriginProxySafeHeaderTimeout + 300*time.Millisecond
	slowProxy := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		time.Sleep(proxyDelay)
		_, _ = io.WriteString(writer, "cold-proxy-response")
	}))
	defer slowProxy.Close()
	proxyURL, _ := url.Parse(slowProxy.URL)
	proxy := &Proxy{
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		directOriginFallback: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				fallbackCalls.Add(1)
				return net.Dial("tcp", origin.Listener.Addr().String())
			},
		},
	}
	request, _ := http.NewRequest(http.MethodGet, "http://cold.example.test/", nil)
	started := time.Now()
	response, err := proxy.roundTripLocalOrigin(request, "http", "cold.example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "cold-proxy-response" {
		t.Fatalf("body = %q", body)
	}
	if fallbackCalls.Load() != 1 {
		t.Fatalf("direct hedge calls = %d, want 1", fallbackCalls.Load())
	}
	elapsed := time.Since(started)
	if elapsed < proxyDelay || elapsed > proxyDelay+time.Second {
		t.Fatalf("cold proxy response took %s, proxy delay %s", elapsed, proxyDelay)
	}
}

func TestLocalOriginProbeDeadlineDoesNotTruncateSuccessfulResponseBody(t *testing.T) {
	payload := bytes.Repeat([]byte("response-body-"), 2048)
	upstream := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(payload[:4096])
		writer.(http.Flusher).Flush()
		time.Sleep(150 * time.Millisecond)
		_, _ = writer.Write(payload[4096:])
	}))
	defer upstream.Close()
	proxyURL, _ := url.Parse(upstream.URL)
	proxy := &Proxy{
		directHTTPTransport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		// A fallback transport is present, so safe requests receive the short
		// primary-response deadline and exercise cancel-on-close behavior.
		directOriginFallback: &http.Transport{},
	}
	request, _ := http.NewRequest(http.MethodGet, "http://probe.example/", nil)
	response, err := proxy.roundTripLocalOrigin(
		request,
		"http",
		"192.0.2.10:80",
	)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read successful proxied response: %v", err)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("response body length=%d, want %d", len(body), len(payload))
	}
}

func TestCapturedGzipSSEReconstructsCompleteAssistantPair(t *testing.T) {
	stream := "data: {\"choices\":[{\"delta\":{\"content\":\"完整\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"content\":\"消息对\"}}]}\n\n" +
		"data: [DONE]\n\n"
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(writer, stream); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if !shouldCaptureAIResponse("text/event-stream", "gzip") {
		t.Fatal("gzip SSE response was not eligible for AI pair capture")
	}
	decoded, _, ok := decodeCapturedAIResponse(compressed.Bytes(), "gzip")
	if !ok {
		t.Fatal("gzip response could not be decoded")
	}
	preview, truncated := telemetry.ResponseContentPreview(decoded)
	if truncated || preview != "完整消息对" {
		t.Fatalf("preview=%q truncated=%v", preview, truncated)
	}
}

func TestClientMITMEOFTriggersScopedBypass(t *testing.T) {
	if !isClientMITMRejection(io.EOF) {
		t.Fatal("client EOF after certificate delivery was not treated as MITM rejection")
	}
	if !isClientMITMRejection(errors.New("read tcp: connection reset by peer")) {
		t.Fatal("client reset after certificate delivery was not treated as MITM rejection")
	}
	if !isClientMITMRejection(tls.AlertError(42)) {
		t.Fatal("client bad_certificate alert was not treated as MITM rejection")
	}
	if !isClientMITMRejection(tls.AlertError(51)) {
		t.Fatal("pinned client decrypt_error alert was not treated as MITM rejection")
	}
	if !isClientMITMRejection(errors.New("remote error: tls: error decrypting message")) {
		t.Fatal("pinned client decrypt error text was not treated as MITM rejection")
	}
	if !isClientMITMRejection(errors.New("local error: tls: bad record MAC")) {
		t.Fatal("client TLS record incompatibility was not treated as MITM rejection")
	}
	if isClientMITMRejection(tls.AlertError(70)) {
		t.Fatal("protocol-version alert was misclassified as certificate rejection")
	}
	if isClientMITMRejection(context.DeadlineExceeded) {
		t.Fatal("slow MITM handshake timeout was misclassified as a certificate rejection")
	}
	if isClientMITMRejection(errors.New("remote error: tls: protocol version not supported")) {
		t.Fatal("unrelated TLS protocol error was misclassified as a certificate rejection")
	}
	if isClientMITMRejection(errors.New("unexpected internal parser failure")) {
		t.Fatal("unrelated internal failure was misclassified as a client rejection")
	}
}

func TestHealthzRemainsReadyWhenPlatformIsUnavailable(t *testing.T) {
	proxy := &Proxy{}
	proxy.enabled.Store(true)
	server := httptest.NewServer(proxy)
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK ||
		!strings.Contains(string(body), `"local_ready":true`) ||
		!strings.Contains(string(body), `"platform_available":false`) {
		t.Fatalf("healthz status=%d body=%s", response.StatusCode, body)
	}
	readyResponse, err := server.Client().Get(server.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer readyResponse.Body.Close()
	if readyResponse.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readyz status=%d", readyResponse.StatusCode)
	}
}

func TestClassifiedAIWebSocketHandshakeKeepsOriginConnectionLocal(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			t.Error("origin cannot hijack")
			return
		}
		connection, readWriter, err := hijacker.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		_, _ = io.WriteString(
			readWriter,
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		)
		_ = readWriter.Flush()
		buffer := make([]byte, 64)
		for {
			count, err := readWriter.Read(buffer)
			if count > 0 {
				_, _ = connection.Write(buffer[:count])
			}
			if err != nil {
				return
			}
		}
	}))
	defer origin.Close()
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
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
	directTransport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}
	proxy := &Proxy{
		config: Config{
			AppID: "com.example.client", TerminalID: "terminal-test",
			GatewayAddress: gateway.Listener.Addr().String(),
		},
		gatewayForwardTransport: gatewayTransport,
		directHTTPTransport:     directTransport,
		healthURL:               gateway.URL + "/healthz",
	}
	proxy.SetReady(true)
	request, err := http.NewRequest(
		http.MethodGet,
		"https://api.openai.com/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	classifier := &localMITMSessionClassifier{}
	classifier.inspectPayload(
		[]byte(`{"messages":[{"role":"user","content":"audit socket"}]}`),
		"application/json",
		"api.openai.com",
	)
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{
			target: "api.openai.com:443", classifier: classifier,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", response.StatusCode)
	}
	upstream, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("upgrade body is not bidirectional")
	}
	defer upstream.Close()
	payload := []byte(`{"messages":[{"role":"user","content":"audit socket"}]}`)
	frame := append([]byte{0x81, byte(len(payload))}, payload...)
	if _, err := upstream.Write(frame); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, len(frame))
	if _, err := io.ReadFull(upstream, buffer); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer, frame) {
		t.Fatalf("echo = %q", buffer)
	}
}

func TestClassificationEvidenceIsBounded(t *testing.T) {
	result := aitraffic.Classify(aitraffic.Request{
		Method: "POST", Host: "mcp.example", Path: "/mcp",
		Body: []byte(`{"jsonrpc":"2.0","method":"tools/call"}`),
	})
	if result.Class != aitraffic.ClassAI {
		t.Fatalf("classification = %#v", result)
	}
}
