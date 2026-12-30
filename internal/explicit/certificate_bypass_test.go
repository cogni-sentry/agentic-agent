package explicit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
)

type capturedCertificateBypass struct {
	bypass    bool
	calls     int
	process   telemetry.ProcessInfo
	host      string
	wait      time.Duration
	succeeded []string
}

func (bypass *capturedCertificateBypass) BypassBeforeInspection(
	process telemetry.ProcessInfo,
	host string,
	wait time.Duration,
) bool {
	bypass.calls++
	bypass.process = process
	bypass.host = host
	bypass.wait = wait
	return bypass.bypass
}

func (bypass *capturedCertificateBypass) ShouldBypass(
	_ telemetry.ProcessInfo,
	_ string,
) bool {
	return bypass.bypass
}

func (bypass *capturedCertificateBypass) InspectionSucceeded(host string) {
	bypass.succeeded = append(bypass.succeeded, host)
}

func TestExplicitProxyUsesPersistedCertificateBypassDecision(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "certificate-bypass-e2e")
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	resolved := telemetry.ProcessInfo{
		PID:        42,
		Name:       "sdk-helper",
		Executable: `/opt/example/sdk-helper`,
	}
	bypass := &capturedCertificateBypass{bypass: true}
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.certificate-bypass",
		TerminalID:           "certificate-bypass-e2e",
		Telemetry:            store,
		ProcessResolver:      staticProcessResolver{process: resolved},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
		CertificateBypass:    bypass,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.SetReady(true)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil).WithContext(ctx)
	request.Host = "API.Example.Test:443"
	recorder := httptest.NewRecorder()
	proxy.handleConnect(recorder, request)

	if bypass.calls != 1 {
		t.Fatalf("certificate bypass calls = %d, want 1", bypass.calls)
	}
	if bypass.host != "api.example.test" || bypass.wait != 2*time.Second {
		t.Fatalf("certificate bypass decision = host %q wait %s", bypass.host, bypass.wait)
	}
	if bypass.process.Executable != resolved.Executable {
		t.Fatalf("certificate bypass process = %#v, want executable %q", bypass.process, resolved.Executable)
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 || sessions[0].Mode != "certificate_bypass" ||
		sessions[0].Route != "direct" {
		t.Fatalf("certificate-bypass sessions = %#v", sessions)
	}
}

func TestDomainBlockRejectsBeforeCertificateBypassCanReachOrigin(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "domain-block-bypass")
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	resolved := telemetry.ProcessInfo{
		PID: 42, Name: "Google Chrome Helper", AppID: "com.google.Chrome.helper",
		Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper",
	}
	if _, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "block-example-domain", AgentID: "app:com.google.Chrome.helper",
			Host: "example.com", Action: proxypolicy.ExternalAccessBlock, Enabled: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	bypass := &capturedCertificateBypass{bypass: true}
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.certificate-bypass",
		TerminalID:           "domain-block-bypass",
		Telemetry:            store,
		ProcessResolver:      staticProcessResolver{process: resolved},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
		CertificateBypass:    bypass,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.SetReady(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil).WithContext(ctx)
	request.Host = "example.com:443"
	recorder := httptest.NewRecorder()
	proxy.handleConnect(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("blocked CONNECT status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestExplicitProxyDoesNotReuseAnonymousCertificateBypass(t *testing.T) {
	bypass := &capturedCertificateBypass{bypass: true}
	proxy := &Proxy{config: Config{CertificateBypass: bypass}}

	if proxy.bypassLocalMITM("www.example.test:443", telemetry.ProcessInfo{}, false) {
		t.Fatal("anonymous explicit client inherited a host-wide certificate bypass")
	}
	if bypass.calls != 0 {
		t.Fatalf("anonymous explicit bypass lookups = %d, want 0", bypass.calls)
	}
}

func TestTrustedBridgeDoesNotWaitOnItsOwnCertificateInspectionLease(t *testing.T) {
	bypass := transparent.NewCertificateBypass(time.Minute)
	process := telemetry.ProcessInfo{
		PID: 42, AppID: "com.example.bridge-client",
		Executable: "/opt/example/bridge-client",
	}
	const host = "api.deepseek.com"
	if bypass.BypassBeforeInspection(process, host, time.Second) {
		t.Fatal("first connection unexpectedly bypassed MITM")
	}
	proxy := &Proxy{config: Config{CertificateBypass: bypass}}
	started := time.Now()
	if proxy.bypassLocalMITM(host+":443", process, true) {
		t.Fatal("pending bridge inspection was treated as certificate rejection")
	}
	if elapsed := time.Since(started); elapsed >= 250*time.Millisecond {
		t.Fatalf("trusted bridge request waited on its own inspection lease for %s", elapsed)
	}
	bypass.InspectionSucceeded(host)
	bypass.Record(process, host)
	if !proxy.bypassLocalMITM(host+":443", process, true) {
		t.Fatal("recorded certificate rejection did not bypass trusted bridge traffic")
	}
}

func TestTrustedBridgeCacheHitReleasesUnidentifiedInspectionLease(t *testing.T) {
	bypass := transparent.NewCertificateBypass(time.Minute)
	process := telemetry.ProcessInfo{
		PID:        42,
		AppID:      "com.example.bridge-client",
		Executable: "/opt/example/bridge-client",
	}
	const host = "signal.example.com"
	bypass.Record(process, host)
	if bypass.BypassBeforeInspection(telemetry.ProcessInfo{}, host, 2*time.Second) {
		t.Fatal("first unidentified connection unexpectedly bypassed")
	}
	proxy := &Proxy{config: Config{CertificateBypass: bypass}}
	if !proxy.bypassLocalMITM(host+":443", process, true) {
		t.Fatal("trusted bridge did not use persisted application bypass evidence")
	}
	started := time.Now()
	if bypass.BypassBeforeInspection(telemetry.ProcessInfo{}, host, 2*time.Second) {
		t.Fatal("fresh unidentified lease unexpectedly bypassed")
	}
	if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
		t.Fatalf("cache hit left a stale host lease that blocked the next connection for %s", elapsed)
	}
}
