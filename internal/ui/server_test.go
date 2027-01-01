package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/plugins"
	"agentic-agent/internal/reproxy"
	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/skillscan"
	"agentic-agent/internal/telemetry"
)

type fakeSkillScanEngineController struct {
	view     telemetry.SkillScanEngine
	endpoint string
	err      error
	scanErr  error
	scans    int
}

func (controller *fakeSkillScanEngineController) ScanNow() (telemetry.SkillScanEngine, error) {
	controller.scans++
	return controller.view, controller.scanErr
}

func (controller *fakeSkillScanEngineController) EngineView() telemetry.SkillScanEngine {
	return controller.view
}

func (controller *fakeSkillScanEngineController) ConfigureEngine(endpoint string) (telemetry.SkillScanEngine, error) {
	controller.endpoint = endpoint
	return controller.view, controller.err
}

func TestSnapshotEndpoint(t *testing.T) {
	store := telemetry.NewStore(123, time.Now(), "gateway:8443", "gateway", "127.0.0.1:18080", "/tmp/guard.sock", nil)
	store.SetReady(true)
	server := NewServer(store, 123, nil)
	// Keep this correctness test independent of scheduler pauses in the full
	// cross-package suite while retaining the production 500ms default.
	server.snapshotTTL = time.Hour
	handler := server.Handler()
	const requests = 16
	start := make(chan struct{})
	bodies := make(chan []byte, requests)
	var wait sync.WaitGroup
	wait.Add(requests)
	for range requests {
		go func() {
			defer wait.Done()
			<-start
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/snapshot", nil))
			if recorder.Code != http.StatusOK {
				t.Errorf("status = %d", recorder.Code)
				return
			}
			bodies <- append([]byte(nil), recorder.Body.Bytes()...)
		}()
	}
	close(start)
	wait.Wait()
	close(bodies)
	var reference []byte
	count := 0
	for body := range bodies {
		if reference == nil {
			reference = body
		} else if !bytes.Equal(reference, body) {
			t.Fatal("concurrent snapshot requests were not coalesced")
		}
		count++
	}
	if count != requests {
		t.Fatalf("successful concurrent snapshots = %d, want %d", count, requests)
	}
	var snapshot telemetry.Snapshot
	if err := json.Unmarshal(reference, &snapshot); err != nil {
		t.Fatal(err)
	}
	if !snapshot.Guard.Ready || snapshot.Guard.PID != 123 {
		t.Fatalf("snapshot = %#v", snapshot.Guard)
	}
}

func TestSkillScanEngineConfigurationRequiresControlTokenAndHonorsPlatformLock(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	controller := &fakeSkillScanEngineController{
		view: telemetry.SkillScanEngine{Configured: true, Endpoint: "scanner.example:8080"},
	}
	server := NewServer(store, 1, nil).SetSkillScanEngine(controller)
	handler := server.Handler()

	read := httptest.NewRecorder()
	handler.ServeHTTP(read, httptest.NewRequest(http.MethodGet, "/api/skill-scan-engine", nil))
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), "scanner.example:8080") {
		t.Fatalf("GET skill scan engine = %d %s", read.Code, read.Body.String())
	}

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPut, "/api/skill-scan-engine", strings.NewReader(`{"endpoint":"scanner.example:443"}`)))
	if unauthorized.Code != http.StatusForbidden {
		t.Fatalf("unauthorized PUT status = %d", unauthorized.Code)
	}

	allowed := httptest.NewRequest(http.MethodPut, "/api/skill-scan-engine", strings.NewReader(`{"endpoint":"scanner.example:8080"}`))
	allowed.Header.Set("X-AgenticGuard-UI-Token", server.token)
	update := httptest.NewRecorder()
	handler.ServeHTTP(update, allowed)
	if update.Code != http.StatusOK || controller.endpoint != "scanner.example:8080" {
		t.Fatalf("authorized PUT = %d, endpoint=%q body=%s", update.Code, controller.endpoint, update.Body.String())
	}

	controller.err = skillscan.ErrThirdPartyEngineManaged
	locked := httptest.NewRequest(http.MethodPut, "/api/skill-scan-engine", strings.NewReader(`{"endpoint":"scanner.example:8080"}`))
	locked.Header.Set("X-AgenticGuard-UI-Token", server.token)
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, locked)
	if denied.Code != http.StatusConflict {
		t.Fatalf("managed-platform PUT status = %d body=%s", denied.Code, denied.Body.String())
	}

	scan := httptest.NewRequest(http.MethodPost, "/api/skill-scan-engine/scan", nil)
	scan.Header.Set("X-AgenticGuard-UI-Token", server.token)
	controller.err = nil
	scanned := httptest.NewRecorder()
	handler.ServeHTTP(scanned, scan)
	if scanned.Code != http.StatusOK || controller.scans != 1 {
		t.Fatalf("manual scan = %d, calls=%d body=%s", scanned.Code, controller.scans, scanned.Body.String())
	}
	controller.scanErr = skillscan.ErrThirdPartyEngineNotConfigured
	unconfigured := httptest.NewRequest(http.MethodPost, "/api/skill-scan-engine/scan", nil)
	unconfigured.Header.Set("X-AgenticGuard-UI-Token", server.token)
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, unconfigured)
	if blocked.Code != http.StatusConflict {
		t.Fatalf("unconfigured manual scan = %d body=%s", blocked.Code, blocked.Body.String())
	}
}

func TestEmbeddedGuardWebConsoleUsesTheDesktopBundle(t *testing.T) {
	server := NewServer(telemetry.NewStore(1, time.Now(), "", "", "", "", nil), 1, nil)
	handler := server.Handler()
	var response *httptest.ResponseRecorder
	for _, path := range []string{"/", "/apps", "/activity", "/advanced/overview", "/advanced/assets", "/advanced/network", "/advanced/policy", "/advanced/diagnostics", "/network"} {
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("web console path %s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), `name="guard-ui-token" content="`+server.token+`"`) {
		t.Fatal("Guard did not inject its one-time control token into the Desktop entry")
	}
	if strings.Contains(response.Body.String(), "__UI_TOKEN__") {
		t.Fatal("Guard web console leaked the token placeholder")
	}
	assets := regexp.MustCompile(`(?:src|href)="(/assets/[^"]+)"`).
		FindAllStringSubmatch(response.Body.String(), -1)
	if len(assets) < 2 {
		t.Fatalf("compiled Desktop assets = %#v", assets)
	}
	var cssBody, jsBody string
	for _, match := range assets {
		asset := httptest.NewRecorder()
		handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, match[1], nil))
		if asset.Code != http.StatusOK {
			t.Fatalf("asset %s status=%d", match[1], asset.Code)
		}
		if strings.HasSuffix(match[1], ".css") {
			cssBody += asset.Body.String()
		}
		if strings.HasSuffix(match[1], ".js") {
			jsBody += asset.Body.String()
		}
	}
	if !strings.Contains(cssBody, "#0b57d0") || !strings.Contains(cssBody, "#f6f7f9") {
		t.Fatal("Guard web console is not using the management-platform color tokens")
	}
	if !strings.Contains(jsBody, "AI 使用安全概览") || !strings.Contains(jsBody, "AI 资产统计") {
		t.Fatal("Guard web console is not serving the same Desktop analytics pages")
	}
}

func TestADRAndGenericPluginControls(t *testing.T) {
	store := telemetry.NewStore(123, time.Now(), "", "", "", "", nil)
	adrEnabled := false
	pluginEnabled := map[string]bool{"adr": false}
	server := NewServer(store, 123, nil).
		SetADR(
			func() runtimecapture.Snapshot {
				return runtimecapture.Snapshot{Enabled: adrEnabled, Running: adrEnabled, State: "collecting"}
			},
			func(enabled bool) error { adrEnabled = enabled; pluginEnabled["adr"] = enabled; return nil },
		).
		SetPlugins(
			func() []plugins.Snapshot {
				return []plugins.Snapshot{
					{Name: "adr", Enabled: pluginEnabled["adr"], Running: pluginEnabled["adr"], State: "collecting"},
				}
			},
			func(name string, enabled bool) error { pluginEnabled[name] = enabled; return nil },
		)
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodPut, "/api/adr", strings.NewReader(`{"enabled":true}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !adrEnabled {
		t.Fatalf("ADR enable status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPut, "/api/runtime-capture", strings.NewReader(`{"enabled":false}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || adrEnabled {
		t.Fatalf("runtime capture disable status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPut, "/api/plugins/adr", strings.NewReader(`{"enabled":true}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !pluginEnabled["adr"] {
		t.Fatalf("plugin disable status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/plugins", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"adr"`) {
		t.Fatalf("plugins status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestShutdownRequiresControlToken(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	server := NewServer(store, 1, nil)
	var calls atomic.Int32
	server.SetShutdownHandler(func() { calls.Add(1) })
	handler := server.Handler()

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/api/shutdown", nil))
	if unauthorized.Code != http.StatusForbidden {
		t.Fatalf("unauthorized shutdown = %d", unauthorized.Code)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/shutdown", nil)
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("shutdown = %d: %s", response.Code, response.Body.String())
	}
	deadline := time.Now().Add(time.Second)
	for calls.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 1 {
		t.Fatalf("shutdown handler calls = %d", calls.Load())
	}
}

func TestAssetInventoryIngestRequiresControlToken(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	var received assets.InventorySubmission
	server := NewServer(store, 1, nil).SetAssetIngest(func(_ context.Context, submission assets.InventorySubmission) error {
		received = submission
		return nil
	})
	handler := server.Handler()
	body := []byte(`{"assets":[{"id":"user-agent","name":"User Agent"}],"report":{"coverage":{"complete":true}},"scanned_at":"2026-11-26T05:00:00Z","duration_ms":42,"cpu_percent":2.5}`)

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/api/assets/inventory", bytes.NewReader(body)))
	if unauthorized.Code != http.StatusForbidden {
		t.Fatalf("unauthorized ingest = %d", unauthorized.Code)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/assets/inventory", bytes.NewReader(body))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || len(received.Assets) != 1 || received.DurationMS != 42 || received.CPUPercent != 2.5 {
		t.Fatalf("ingest status=%d submission=%#v body=%s", response.Code, received, response.Body.String())
	}
}

func TestDashboardEntryUsesHashedDesktopBundle(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	recorder := httptest.NewRecorder()
	NewServer(store, 1, nil).Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	if len(recorder.Body.Bytes()) == 0 {
		t.Fatal("dashboard body is empty")
	}
	for _, expected := range []string{
		`name="guard-ui-token"`,
		`/assets/index-`,
	} {
		if !strings.Contains(recorder.Body.String(), expected) {
			t.Errorf("desktop web entry does not contain %q", expected)
		}
	}
	if strings.Contains(recorder.Body.String(), "__UI_TOKEN__") {
		t.Fatal("desktop web entry retained the token placeholder")
	}
}

type fakeController struct {
	enabled       bool
	quicEnabled   bool
	checkErr      error
	closed        string
	processPolicy string
	processState  bool
	processErr    error
	domainPattern string
	domainState   bool
	domainErr     error
	reproxyResult reproxy.Result
	reproxyErr    error
	reproxyPolicy string
}

func (controller *fakeController) TrafficEnabled() bool           { return controller.enabled }
func (controller *fakeController) SetTrafficEnabled(enabled bool) { controller.enabled = enabled }
func (controller *fakeController) QUICDowngradeEnabled() bool     { return controller.quicEnabled }
func (controller *fakeController) SetQUICDowngradeEnabled(enabled bool) {
	controller.quicEnabled = enabled
}
func (controller *fakeController) CheckGateway(context.Context) error { return controller.checkErr }
func (controller *fakeController) CloseSession(id string) bool {
	controller.closed = id
	return true
}
func (controller *fakeController) SetProcessProxy(policyID string, enabled bool) error {
	controller.processPolicy = policyID
	controller.processState = enabled
	return controller.processErr
}
func (controller *fakeController) SetDomainProxy(pattern string, enabled bool) (telemetry.DomainSummary, error) {
	controller.domainPattern = pattern
	controller.domainState = enabled
	return telemetry.DomainSummary{Pattern: pattern, ProxyEnabled: enabled}, controller.domainErr
}
func (controller *fakeController) RemoveDomainProxy(pattern string) error {
	controller.domainPattern = pattern
	return controller.domainErr
}

func (controller *fakeController) ReapplyExistingConnections(_ context.Context, policyID string) (reproxy.Result, error) {
	controller.reproxyPolicy = policyID
	return controller.reproxyResult, controller.reproxyErr
}

func TestControlEndpointsRequireTokenAndMutateProxy(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	controller := &fakeController{
		enabled: true, quicEnabled: true, checkErr: errors.New("offline"),
	}
	server := NewServer(store, 1, controller)

	request := httptest.NewRequest(http.MethodPut, "/api/proxy", strings.NewReader(`{"enabled":false}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || controller.enabled {
		t.Fatalf("status = %d enabled = %v", recorder.Code, controller.enabled)
	}

	request = httptest.NewRequest(
		http.MethodPut, "/api/quic-downgrade", strings.NewReader(`{"enabled":false}`),
	)
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	request.Header.Set("Content-Type", "application/json")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || controller.quicEnabled {
		t.Fatalf("QUIC downgrade status = %d enabled = %v", recorder.Code, controller.quicEnabled)
	}

	request = httptest.NewRequest(
		http.MethodPut,
		"/api/non-ai-bypass",
		strings.NewReader(`{"rules":[{"app_id":"com.example.agent","host":"telemetry.example.com","port":443,"enabled":true}]}`),
	)
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	request.Header.Set("Content-Type", "application/json")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK ||
		len(store.LocalNonAIBypassRules()) != 1 ||
		store.LocalNonAIBypassRules()[0].Host != "telemetry.example.com" {
		t.Fatalf(
			"non-AI bypass status = %d body = %s",
			recorder.Code,
			recorder.Body.String(),
		)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/gateway/check", nil)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("unprotected status = %d", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodDelete, "/api/sessions/flow-1", nil)
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || controller.closed != "flow-1" {
		t.Fatalf("session close status = %d closed = %q", recorder.Code, controller.closed)
	}

	request = httptest.NewRequest(http.MethodPut, "/api/processes/policy-1", strings.NewReader(`{"enabled":false}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	request.Header.Set("Content-Type", "application/json")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || controller.processPolicy != "policy-1" || controller.processState {
		t.Fatalf("process control status = %d policy = %q enabled = %v", recorder.Code, controller.processPolicy, controller.processState)
	}

	request = httptest.NewRequest(http.MethodPut, "/api/domains", strings.NewReader(`{"pattern":"*.example.com","enabled":true}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	request.Header.Set("Content-Type", "application/json")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || controller.domainPattern != "*.example.com" || !controller.domainState {
		t.Fatalf("domain control status = %d pattern = %q enabled = %v", recorder.Code, controller.domainPattern, controller.domainState)
	}

	controller.reproxyResult = reproxy.Result{Inspected: 4, Matched: 2, Reset: 1, Unsupported: 1}
	request = httptest.NewRequest(http.MethodPost, "/api/reproxy", strings.NewReader(`{"policy_id":"chrome"}`))
	request.Header.Set("X-AgenticGuard-UI-Token", server.token)
	request.Header.Set("Content-Type", "application/json")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK ||
		!strings.Contains(recorder.Body.String(), `"reset":1`) ||
		!strings.Contains(recorder.Body.String(), `"unsupported":1`) ||
		controller.reproxyPolicy != "chrome" {
		t.Fatalf("reproxy status = %d policy = %q body = %s", recorder.Code, controller.reproxyPolicy, recorder.Body.String())
	}
}

func TestControlStatusIsLightweightAndReportsWatchdogState(t *testing.T) {
	store := telemetry.NewStore(42, time.Now(), "", "", "", "", nil)
	store.SetNetworkIntercept(telemetry.NetworkInterceptSnapshot{
		Configured: true, Ready: true, State: "ready",
	})
	store.SetLocalMITMHealth(telemetry.LocalMITMHealthSnapshot{Ready: true})
	controller := &fakeController{
		enabled: true, quicEnabled: true,
	}
	server := NewServer(store, 42, controller)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(
		recorder,
		httptest.NewRequest(http.MethodGet, "/api/control-status", nil),
	)
	var status controlStatus
	if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK ||
		!status.NetworkInterceptConfigured ||
		!status.NetworkInterceptReady ||
		!status.LocalMITMReady ||
		!status.GuardReady {
		t.Fatalf("control status = %d %#v", recorder.Code, status)
	}
	if strings.Contains(recorder.Body.String(), `"assets"`) ||
		strings.Contains(recorder.Body.String(), `"sessions"`) {
		t.Fatalf("lightweight status included dashboard snapshot data: %s", recorder.Body.String())
	}
}

func TestSessionPaginationSearchEndpoint(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	for index := 0; index < 30; index++ {
		id := fmt.Sprintf("flow-%02d", index)
		host := "other.example:443"
		if index%2 == 0 {
			host = "codex.example:443"
		}
		store.Begin(telemetry.BeginOptions{
			ID:          id,
			Mode:        "pf_uid",
			Route:       "gateway",
			Source:      fmt.Sprintf("192.0.2.1:%d", 40000+index),
			Destination: "203.0.113.1:443",
			Host:        host,
			Process:     telemetry.ProcessInfo{Name: "codex", Executable: "/usr/local/bin/codex"},
		})
		store.End(id, telemetry.EndOptions{State: "closed", Route: "gateway"})
	}
	server := NewServer(store, 1, nil)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions?page=2&page_size=5&q=codex.example&state=closed",
		nil,
	)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var page telemetry.SessionPage
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 15 || page.Page != 2 || page.PageSize != 5 || page.Pages != 3 || len(page.Items) != 5 {
		t.Fatalf("page = %#v", page)
	}
	for _, session := range page.Items {
		if session.Host != "codex.example:443" {
			t.Fatalf("unexpected session = %#v", session)
		}
	}
}

func TestSessionEndpointPassesApplicationAttributionFilters(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "chrome-helper-session", Mode: "local_mitm", Route: "local_ai_fallback",
		Host: "chat.deepseek.com", Destination: "chat.deepseek.com:443",
		Process: telemetry.ProcessInfo{
			Name:       "Google Chrome Helper (Renderer)",
			AppID:      "com.google.Chrome.helper",
			Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper",
		},
	})
	store.SetClassification(
		"chrome-helper-session", "ai", "confirmed", "confirmed model request",
		[]string{"messages"}, "local_ai_fallback",
	)
	store.End("chrome-helper-session", telemetry.EndOptions{
		State: "closed", Route: "local_ai_fallback",
	})
	server := NewServer(store, 1, nil)
	query := url.Values{
		"classification":     {"ai"},
		"browser_family":     {"com.google.Chrome"},
		"process_name":       {"Google Chrome Helper (Renderer)"},
		"process_executable": {"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper"},
		"page":               {"1"},
		"page_size":          {"10"},
	}
	request := httptest.NewRequest(
		http.MethodGet, "/api/sessions?"+query.Encode(), nil,
	)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var page telemetry.SessionPage
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != "chrome-helper-session" {
		t.Fatalf("attribution filter result = %#v", page)
	}
}

func TestSessionHistoryEndpointReturnsEveryAgentTurnAcrossConversations(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	start := func(id, conversation string) {
		store.Begin(telemetry.BeginOptions{
			ID: id, Mode: "local_mitm", Protocol: "https",
			Host: "chat.deepseek.com", Destination: "chat.deepseek.com:443",
			Path: "/api/v0/chat/completion", Method: http.MethodPost,
			Process: telemetry.ProcessInfo{Name: "Safari", AppID: "com.apple.Safari"},
		})
		store.SetClassification(id, "ai", "confirmed", "DeepSeek Web", nil, "local_direct")
		store.SetChatSessionID(id, conversation)
		store.End(id, telemetry.EndOptions{State: "closed", Route: "local_direct"})
	}
	start("turn-1", "conversation-a")
	start("turn-2", "conversation-a")
	start("other-chat", "conversation-b")

	server := NewServer(store, 1, nil)
	request := httptest.NewRequest(http.MethodGet, "/api/sessions/turn-2/history", nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Items []telemetry.Session `json:"items"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Items) != 3 ||
		payload.Items[0].ID != "turn-1" ||
		payload.Items[1].ID != "turn-2" ||
		payload.Items[2].ID != "other-chat" {
		t.Fatalf("conversation history = %#v", payload.Items)
	}
}

func TestSkillPageAndMarkdownPreview(t *testing.T) {
	skillDir := t.TempDir()
	skillPath := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Review\n\nUse `Read` and **report** issues.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(skillDir, "references"), 0o700); err != nil {
		t.Fatal(err)
	}
	referencePath := filepath.Join(skillDir, "references", "guide.md")
	if err := os.WriteFile(referencePath, []byte("# Reference\n\nAll nested files are previewable.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID:          "codex-cli",
		Name:        "codex-cli",
		DisplayName: "OpenAI Codex CLI",
		Confidence:  "confirmed",
		AssetType:   "process",
		SkillCount:  1,
		Skills: []telemetry.AssetSkill{{
			Name:          "review",
			Description:   "Review changes",
			FilePath:      skillPath,
			Tools:         []string{"Read"},
			ContentStatus: "not_transferred",
		}},
	}}, time.Now())
	server := NewServer(store, 1, nil)

	pageRequest := httptest.NewRequest(http.MethodGet, "/skills", nil)
	pageResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "guard-ui-token") {
		t.Fatalf("skill page status = %d", pageResponse.Code)
	}

	listRequest := httptest.NewRequest(http.MethodGet, "/api/skills?q=review", nil)
	listResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("skill list status = %d", listResponse.Code)
	}
	var page telemetry.SkillPage
	if err := json.Unmarshal(listResponse.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
		t.Fatalf("skill page = %#v, %v", page, err)
	}

	previewRequest := httptest.NewRequest(http.MethodGet, "/api/skills/"+page.Items[0].ID, nil)
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	var preview struct {
		HTML         string                 `json:"html"`
		SelectedFile string                 `json:"selected_file"`
		Skill        telemetry.SkillSummary `json:"skill"`
	}
	if previewResponse.Code != http.StatusOK ||
		json.Unmarshal(previewResponse.Body.Bytes(), &preview) != nil ||
		!strings.Contains(preview.HTML, "<strong>report</strong>") ||
		preview.SelectedFile != "SKILL.md" || len(preview.Skill.Files) != 2 {
		t.Fatalf("preview status = %d body = %s", previewResponse.Code, previewResponse.Body.String())
	}
	referenceRequest := httptest.NewRequest(http.MethodGet, "/api/skills/"+page.Items[0].ID+"?file=references/guide.md", nil)
	referenceResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(referenceResponse, referenceRequest)
	if referenceResponse.Code != http.StatusOK ||
		json.Unmarshal(referenceResponse.Body.Bytes(), &preview) != nil ||
		preview.SelectedFile != "references/guide.md" ||
		!strings.Contains(preview.HTML, "All nested files are previewable.") {
		t.Fatalf("reference preview status = %d body = %s", referenceResponse.Code, referenceResponse.Body.String())
	}
}

func TestSkillPreviewRejectsPathOutsideSkillRoot(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "review", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillPath, []byte("# Review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("do not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	skill, ok := readLocalSkillFile(filepath.Dir(skillPath), "../secret.txt", ptrInt64(1<<20))
	if ok && skill.ContentLoaded {
		t.Fatalf("path traversal was accepted: %#v", skill)
	}
}

func ptrInt64(value int64) *int64 { return &value }

func TestDomainPageListAndControl(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if _, err := store.SetDomainProxy("*.example.com", true); err != nil {
		t.Fatal(err)
	}
	controller := &fakeController{enabled: true}
	server := NewServer(store, 1, controller)

	pageRequest := httptest.NewRequest(http.MethodGet, "/domains", nil)
	pageResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "guard-ui-token") {
		t.Fatalf("domain page status = %d", pageResponse.Code)
	}
	listRequest := httptest.NewRequest(http.MethodGet, "/api/domains?q=example.com", nil)
	listResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(listResponse, listRequest)
	var page telemetry.DomainPage
	if listResponse.Code != http.StatusOK || json.Unmarshal(listResponse.Body.Bytes(), &page) != nil ||
		page.Total != 1 || page.Items[0].Status != "proxied" {
		t.Fatalf("domain page = %#v status=%d", page, listResponse.Code)
	}

	controlRequest := httptest.NewRequest(
		http.MethodPut,
		"/api/domains",
		strings.NewReader(`{"pattern":"*.example.com","enabled":false}`),
	)
	controlRequest.Header.Set("X-AgenticGuard-UI-Token", server.token)
	controlResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(controlResponse, controlRequest)
	if controlResponse.Code != http.StatusOK || controller.domainPattern != "*.example.com" || controller.domainState {
		t.Fatalf("domain control status = %d", controlResponse.Code)
	}
}

func TestSessionHistoryPaginationOmitsLargeStructuresInSummaryMode(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	for _, id := range []string{"turn-1", "turn-2"} {
		store.Begin(telemetry.BeginOptions{
			ID: id, Mode: "local_mitm", Protocol: "https",
			Host: "chat.deepseek.com", Destination: "chat.deepseek.com:443",
			Path: "/api/v0/chat/completion", Method: http.MethodPost,
			Process: telemetry.ProcessInfo{Name: "Safari", AppID: "com.apple.Safari"},
		})
		store.SetClassification(id, "ai", "confirmed", "DeepSeek Web", nil, "local_direct")
		store.SetChatSessionID(id, "conversation-a")
		store.SetAIContent(id, telemetry.AIContent{
			Model:          "deepseek-chat",
			RequestPreview: "bounded preview",
			RequestStructure: &telemetry.AIContentStructure{
				Format:   "messages",
				Messages: []telemetry.AIMessagePreview{{Role: "user", Content: "large details"}},
			},
		})
		store.End(id, telemetry.EndOptions{State: "closed", Route: "local_direct"})
	}
	server := NewServer(store, 1, nil)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/turn-2/history?page=2&page_size=1&summary=1",
		nil,
	)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	var page sessionHistoryPage
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &page) != nil {
		t.Fatalf("history status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	if page.Total != 2 || page.Page != 2 || page.PageSize != 1 || page.Pages != 2 ||
		len(page.Items) != 1 || page.Items[0].ID != "turn-2" {
		t.Fatalf("history page = %#v", page)
	}
	if page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.RequestPreview != "bounded preview" ||
		page.Items[0].AIContent.RequestStructure != nil {
		t.Fatalf("history summary retained heavy content = %#v", page.Items[0].AIContent)
	}
}

func TestSessionAIContentIsPaginatedPerDirection(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "large-ai", Mode: "local_mitm", Protocol: "https",
		Host: "api.deepseek.com", Destination: "api.deepseek.com:443",
		Path: "/responses", Method: http.MethodPost,
		Process: telemetry.ProcessInfo{Name: "codex", AppID: "com.openai.codex"},
	})
	store.SetClassification("large-ai", "ai", "confirmed", "LLM input", nil, "local_ai_gateway")
	store.SetChatSessionID("large-ai", "conversation-large")
	messages := make([]telemetry.AIMessagePreview, 45)
	for index := range messages {
		messages[index] = telemetry.AIMessagePreview{
			Role:    "user",
			Content: "message-" + strconv.Itoa(index+1),
		}
	}
	store.SetAIContent("large-ai", telemetry.AIContent{
		Model: "deepseek-flash",
		RequestStructure: &telemetry.AIContentStructure{
			Format:   "messages",
			Stream:   true,
			Messages: messages,
			Tools:    []string{"shell", "search"},
		},
		ResponseStructure: &telemetry.AIContentStructure{
			Format: "messages",
			Messages: []telemetry.AIMessagePreview{{
				Role: "assistant", Content: "final answer",
			}},
		},
		CapturedAt: time.Now().UTC(),
	})
	store.End("large-ai", telemetry.EndOptions{State: "closed", Route: "local_ai_gateway"})
	server := NewServer(store, 1, nil)

	request := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/large-ai/ai-content?direction=request&page=2&page_size=20",
		nil,
	)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	var page sessionAIContentPage
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &page) != nil {
		t.Fatalf("request page status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	if page.Total != 45 || page.Page != 2 || page.PageSize != 20 || page.Pages != 3 ||
		len(page.Messages) != 20 || page.Messages[0].Content != "message-21" ||
		page.Messages[19].Content != "message-40" ||
		page.Model != "deepseek-flash" || page.Format != "messages" ||
		!page.Stream || len(page.Tools) != 2 {
		t.Fatalf("request page = %#v", page)
	}

	responseRequest := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/large-ai/ai-content?direction=response&page=1&page_size=20",
		nil,
	)
	responseRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(responseRecorder, responseRequest)
	var responsePage sessionAIContentPage
	if responseRecorder.Code != http.StatusOK ||
		json.Unmarshal(responseRecorder.Body.Bytes(), &responsePage) != nil ||
		responsePage.Total != 1 || len(responsePage.Messages) != 1 ||
		responsePage.Messages[0].Role != "assistant" {
		t.Fatalf("response page status = %d body = %s", responseRecorder.Code, responseRecorder.Body.String())
	}

	timelineRequest := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/large-ai/ai-content?direction=timeline&page=3&page_size=20",
		nil,
	)
	timelineRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(timelineRecorder, timelineRequest)
	var timelinePage sessionAIContentPage
	if timelineRecorder.Code != http.StatusOK ||
		json.Unmarshal(timelineRecorder.Body.Bytes(), &timelinePage) != nil {
		t.Fatalf("timeline page status = %d body = %s", timelineRecorder.Code, timelineRecorder.Body.String())
	}
	if timelinePage.Direction != "timeline" || timelinePage.Total != 46 ||
		timelinePage.RequestTotal != 45 || timelinePage.ResponseTotal != 1 ||
		timelinePage.Page != 3 || timelinePage.Pages != 3 ||
		len(timelinePage.Messages) != 6 ||
		timelinePage.Messages[0].Content != "message-41" ||
		timelinePage.Messages[4].Content != "message-45" ||
		timelinePage.Messages[5].Role != "assistant" ||
		timelinePage.Messages[5].Content != "final answer" ||
		timelinePage.Format != "timeline" || !timelinePage.Stream {
		t.Fatalf("timeline page = %#v", timelinePage)
	}
}

func TestSessionAITimelineReturnsEmptyArrayInsteadOfNull(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "metadata-only", Mode: "local_mitm", Protocol: "https",
		Host: "api.example.test", Destination: "api.example.test:443",
		Path: "/chat/completion", Method: http.MethodPost,
		Process: telemetry.ProcessInfo{Name: "Google Chrome Helper", AppID: "com.google.Chrome.helper"},
	})
	store.SetClassification("metadata-only", "ai", "confirmed", "registered endpoint", nil, "local_ai_fallback")
	store.SetAIContent("metadata-only", telemetry.AIContent{
		RequestStructure: &telemetry.AIContentStructure{Format: "messages"},
		CapturedAt:       time.Now().UTC(),
	})
	store.End("metadata-only", telemetry.EndOptions{State: "closed", Route: "local_ai_fallback"})

	server := NewServer(store, 1, nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/metadata-only/ai-content?direction=timeline&page=1&page_size=20",
		nil,
	))
	if recorder.Code != http.StatusOK ||
		!strings.Contains(recorder.Body.String(), `"messages":[]`) {
		t.Fatalf("timeline status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var page sessionAIContentPage
	if json.Unmarshal(recorder.Body.Bytes(), &page) != nil || page.Messages == nil {
		t.Fatalf("timeline messages must decode as an empty array: %#v", page.Messages)
	}
}

func TestSessionHistoryExcludesTransportOnlyWebSocketForSubstantiveView(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{
		Name: "Google Chrome Helper (Aperitif)", AppID: "com.google.Chrome.helper",
	}
	store.Begin(telemetry.BeginOptions{
		ID: "http-turn", Mode: "local_mitm", Protocol: "https",
		Host: "api.example.test", Destination: "api.example.test:443",
		Path: "/chat/completion", Method: http.MethodPost, Process: process,
	})
	store.SetClassification("http-turn", "ai", "confirmed", "registered endpoint", nil, "local_ai_fallback")
	store.SetChatSessionID("http-turn", "conversation-1")
	store.SetAIContent("http-turn", telemetry.AIContent{
		RequestPreview: "你好",
		RequestStructure: &telemetry.AIContentStructure{
			Format: "messages",
			Messages: []telemetry.AIMessagePreview{{
				Role: "user", Content: "你好",
			}},
		},
		CapturedAt: time.Now().UTC(),
	})
	store.End("http-turn", telemetry.EndOptions{State: "closed", Route: "local_ai_fallback"})

	store.Begin(telemetry.BeginOptions{
		ID: "ws-handshake", Mode: "local_mitm", Protocol: "https",
		Host: "socket.example.test", Destination: "socket.example.test:443",
		Path: "/ws/v2", Method: http.MethodGet, Process: process,
	})
	store.SetClassification(
		"ws-handshake", "ai", "confirmed",
		"registered AI provider browser WebSocket",
		[]string{"provider=doubao operation=conversation-websocket"}, "local_ai_fallback",
	)
	store.End("ws-handshake", telemetry.EndOptions{State: "closed", Route: "local_ai_fallback"})
	store.Begin(telemetry.BeginOptions{
		ID: "ws-only-handshake", Mode: "local_mitm", Protocol: "https",
		Host: "socket.example.test", Destination: "socket.example.test:443",
		Path: "/ws/v2", Method: http.MethodGet,
		Process: telemetry.ProcessInfo{Name: "Safari", AppID: "com.apple.Safari"},
	})
	store.SetClassification(
		"ws-only-handshake", "ai", "confirmed",
		"registered AI provider browser WebSocket",
		[]string{"provider=doubao operation=conversation-websocket"}, "local_ai_fallback",
	)
	store.End("ws-only-handshake", telemetry.EndOptions{State: "closed", Route: "local_ai_fallback"})

	server := NewServer(store, 1, nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/http-turn/history?content=substantive&summary=1&page_size=100",
		nil,
	))
	var page sessionHistoryPage
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &page) != nil {
		t.Fatalf("history status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != "http-turn" {
		t.Fatalf("substantive history = %#v", page)
	}
	emptyRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(emptyRecorder, httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/ws-only-handshake/history?content=substantive&summary=1&page_size=100",
		nil,
	))
	var emptyPage sessionHistoryPage
	if emptyRecorder.Code != http.StatusOK ||
		json.Unmarshal(emptyRecorder.Body.Bytes(), &emptyPage) != nil ||
		emptyPage.Items == nil ||
		!strings.Contains(emptyRecorder.Body.String(), `"items":[]`) {
		t.Fatalf("empty substantive history status = %d body = %s",
			emptyRecorder.Code, emptyRecorder.Body.String())
	}
}

func TestAICallTimelineMergesStreamingResponseChunks(t *testing.T) {
	timeline := mergeAICallTimeline(
		&telemetry.AIContentStructure{Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "question"},
			{Role: "assistant", Event: "tool_use", ToolName: "shell", ToolCalls: []string{"shell"}},
			{Role: "tool", Content: "tool output"},
		}},
		&telemetry.AIContentStructure{Messages: []telemetry.AIMessagePreview{
			{Role: "assistant", Content: "first "},
			{Role: "assistant", Content: "first second "},
			{Role: "assistant", Content: "third"},
		}},
	)
	if len(timeline) != 4 {
		t.Fatalf("timeline length = %d, want 4: %#v", len(timeline), timeline)
	}
	if timeline[0].Role != "user" || timeline[1].Event != "tool_use" ||
		timeline[2].Role != "tool" || timeline[3].Role != "assistant" ||
		timeline[3].Content != "first second third" {
		t.Fatalf("timeline order/content = %#v", timeline)
	}
}

func TestAICallTimelineMergesPersistedProtocolDeltasAndDropsPromptEcho(t *testing.T) {
	timeline := mergeAICallTimeline(
		&telemetry.AIContentStructure{Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "question"},
		}},
		&telemetry.AIContentStructure{Format: "response", Messages: []telemetry.AIMessagePreview{
			{Role: "message", Content: "question"},
			{Role: "assistant", Event: "response.reasoning_text.delta", Content: "分析"},
			{Role: "assistant", Event: "response.reasoning_text.delta", Content: "问题"},
			{Role: "assistant", Event: "response.output_text.delta", Content: "最终"},
			{Role: "assistant", Event: "response.output_text.delta", Content: "最终回答"},
			{Role: "assistant", Event: "response.output_text.done", Content: "最终回答"},
		}},
	)
	if len(timeline) != 3 ||
		timeline[1].Content != "分析问题" ||
		timeline[2].Content != "最终回答" {
		t.Fatalf("protocol delta timeline = %#v", timeline)
	}
}

func TestSessionHistoryPrefersLatestConnectionWithModelResponse(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	for index, id := range []string{"turn-with-response", "turn-without-response"} {
		store.Begin(telemetry.BeginOptions{
			ID: id, Mode: "local_mitm", Protocol: "https",
			Host: "api.deepseek.com", Destination: "api.deepseek.com:443",
			Path: "/responses", Method: http.MethodPost,
			Process: telemetry.ProcessInfo{Name: "codex", AppID: "com.openai.codex"},
		})
		store.SetClassification(id, "ai", "confirmed", "LLM input", nil, "local_ai_gateway")
		store.SetChatSessionID(id, "conversation-preferred")
		content := telemetry.AIContent{Model: "deepseek-flash"}
		store.SetAIContent(id, content)
		if index == 0 {
			store.RecordAIResponse(
				id,
				"completed response",
				&telemetry.AIContentStructure{
					Messages: []telemetry.AIMessagePreview{{Role: "assistant", Content: "completed response"}},
				},
				false,
				"",
			)
		}
		store.End(id, telemetry.EndOptions{State: "closed", Route: "local_ai_gateway"})
	}
	server := NewServer(store, 1, nil)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/turn-without-response/history?page_size=1&summary=1&preferred=response",
		nil,
	)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	var page sessionHistoryPage
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &page) != nil ||
		page.Total != 2 || page.Page != 1 || len(page.Items) != 1 ||
		page.Items[0].ID != "turn-with-response" ||
		page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.ResponsePreview != "completed response" {
		t.Fatalf("preferred response page = %#v status=%d body=%s", page, recorder.Code, recorder.Body.String())
	}
}

func TestSessionHistoryPreferredResponseStaysInOpenedConversation(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	add := func(id, conversation string, withResponse bool) {
		store.Begin(telemetry.BeginOptions{
			ID: id, Mode: "local_mitm", Protocol: "https",
			Host: "api.deepseek.com", Destination: "api.deepseek.com:443",
			Path: "/responses", Method: http.MethodPost,
			Process: telemetry.ProcessInfo{Name: "codex", AppID: "com.openai.codex.cli"},
		})
		store.SetClassification(id, "ai", "confirmed", "LLM input", nil, "local_ai_fallback")
		store.SetChatSessionID(id, conversation)
		store.SetAIContent(id, telemetry.AIContent{Model: "deepseek-flash"})
		if withResponse {
			store.RecordAIResponse(
				id,
				"completed response",
				&telemetry.AIContentStructure{
					Messages: []telemetry.AIMessagePreview{{Role: "assistant", Content: "completed response"}},
				},
				false,
				"",
			)
		}
		store.End(id, telemetry.EndOptions{State: "closed", Route: "local_ai_fallback"})
	}
	add("current-with-response", "conversation-current", true)
	add("other-with-response", "conversation-old", true)
	add("current-without-response", "conversation-current", false)

	server := NewServer(store, 1, nil)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/sessions/current-without-response/history?page=1&page_size=1&summary=1&preferred=response",
		nil,
	)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	var page sessionHistoryPage
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &page) != nil ||
		page.Total != 3 || page.Page != 1 || len(page.Items) != 1 ||
		page.Items[0].ID != "current-with-response" {
		t.Fatalf("preferred response escaped opened conversation: %#v status=%d body=%s",
			page, recorder.Code, recorder.Body.String())
	}
}
