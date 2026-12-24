package explicit

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestLocalMITMRecordsUnknownLengthResponseBytes(t *testing.T) {
	const responseBody = `{"operation":"refresh","result":"complete"}`
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.Header().Set("Content-Type", "application/json")
		flusher, _ := writer.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(writer, responseBody)
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer origin.Close()

	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy := &Proxy{
		config: Config{
			TerminalID: "response-metrics-test",
			Telemetry:  store,
		},
		directHTTPTransport: &http.Transport{
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return dialTLSTestServer(origin.Listener.Addr().String())
			},
		},
	}
	request, err := http.NewRequest(
		http.MethodPost,
		"https://www.deepseek.com/response-metrics",
		strings.NewReader(`{"operation":"refresh"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, _, err := proxy.forwardLocalMITMRequest(
		request,
		"https",
		localMITMConnection{target: "www.deepseek.com:443"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v", sessions)
	}
	if sessions[0].ResponseBytes != int64(len(responseBody)) {
		t.Fatalf(
			"response bytes = %d, want %d",
			sessions[0].ResponseBytes,
			len(responseBody),
		)
	}
}
