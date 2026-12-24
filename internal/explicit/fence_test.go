package explicit

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func fenceRequest(t *testing.T, trusted bool) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://guard/internal/pf/fence/programs", nil)
	if trusted {
		request = request.WithContext(context.WithValue(
			request.Context(),
			http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"},
		))
		request.Header.Set(protocol.HeaderTrustedBridge, "1")
	}
	return request
}

func TestFenceProgramsRequireTrustedBridge(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy := &Proxy{config: Config{Telemetry: store}}
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, fenceRequest(t, false))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("untrusted status = %d, want 403", recorder.Code)
	}
}

func TestFenceProgramsReportPolicyEnabledApplications(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, `C:\App\app.exe`)
	store.ConfigureProcessPolicy([]string{`C:\App\`}, nil, true)
	store.ObserveProcesses([]telemetry.ProcessInfo{
		{PID: 1, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 2, Name: "other", Executable: `C:\Other\other.exe`},
	}, time.Nanosecond)
	proxy := &Proxy{config: Config{Telemetry: store}}
	proxy.enabled.Store(true)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, fenceRequest(t, true))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Programs []string `json:"programs"`
		Bypass   bool     `json:"bypass"`
		Enabled  bool     `json:"enabled"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Programs) != 1 || payload.Programs[0] != `C:\App\app.exe` {
		t.Fatalf("programs = %#v", payload.Programs)
	}
	if !payload.Enabled {
		t.Fatal("guard traffic should be reported as enabled")
	}
}

func TestFenceProgramsRejectGet(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy := &Proxy{config: Config{Telemetry: store}}
	request := fenceRequest(t, true)
	request.Method = http.MethodGet
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", recorder.Code)
	}
}
