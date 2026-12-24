package explicit

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

// policyIDFor mirrors the store's opaque program policy identifier.
func policyIDFor(executable string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("program:" + executable))
}

func unixAddr() *net.UnixAddr {
	return &net.UnixAddr{Name: "guard.sock", Net: "unix"}
}

// staticProcessResolver (metadata_test.go) emulates the platform resolver
// (GetExtendedTcpTable on Windows, lsof on macOS).

func newIdentityStore(t *testing.T, prefixes ...string) *telemetry.Store {
	t.Helper()
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if len(prefixes) > 0 {
		store.ConfigureProcessPolicy(prefixes, nil, true)
		seedAgentAssets(t, store, `C:\App\app.exe`)
	}
	store.ObserveProcesses([]telemetry.ProcessInfo{
		{PID: 42, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 43, Name: "other", Executable: `C:\Other\other.exe`},
	}, time.Nanosecond)
	return store
}

func connectRequest(host string) *http.Request {
	request := httptest.NewRequest(http.MethodConnect, "http://guard/", nil)
	request.Host = host
	request.RemoteAddr = "127.0.0.1:5555"
	return request
}

// The Windows system-proxy path sends traffic to the gateway only when both the
// resolved application and destination domain match the policy.
func TestExplicitClientIdentityRoutesSelectedApplication(t *testing.T) {
	store := newIdentityStore(t, `C:\App\`)
	if _, err := store.SetDomainProxy("unlisted.example.com", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{PID: 42, Name: "app", Executable: `C:\App\app.exe`}},
	}}
	route, process := proxy.pfuRoute(connectRequest("unlisted.example.com:443"))
	if route != pfuRouteGateway {
		t.Fatalf("route = %q, want gateway", route)
	}
	if process.PID != 42 || process.Executable != `C:\App\app.exe` {
		t.Fatalf("process = %#v", process)
	}
}

func TestUnclassifiedPreflightTrafficStaysDirectWithoutNetworkWideIntercept(t *testing.T) {
	proxy := &Proxy{config: Config{
		GatewayAddress: "198.51.100.65:8443",
	}}
	request := connectRequest("www.apple.com:443")
	route, _ := proxy.explicitClientRoute(request, "www.apple.com:443")
	if route != pfuRouteBypass {
		t.Fatalf("unclassified preflight route = %q, want direct bypass", route)
	}
}

func TestHookIdentityInheritsAppPolicyThroughResolverAncestors(t *testing.T) {
	store := newIdentityStore(t, `C:\App\app.exe`)
	if _, err := store.SetDomainProxy("api.deepseek.com", true); err != nil {
		t.Fatal(err)
	}
	parent := telemetry.ProcessInfo{PID: 42, Name: "app", Executable: `C:\App\app.exe`}
	child := telemetry.ProcessInfo{
		PID:        52,
		Name:       "codex",
		Executable: `C:\Tools\codex.exe`,
		Ancestors:  []telemetry.ProcessInfo{parent},
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: child},
		HookToken:       "hook-token",
	}}
	request := connectRequest("api.deepseek.com:443")
	request.Header.Set("X-AgenticGuard-Client-Token", "hook-token")
	request.Header.Set("X-AgenticGuard-Client-PID", "52")
	request.Header.Set("X-AgenticGuard-Client-Name", "codex")
	request.Header.Set("X-AgenticGuard-Process-Path", `C:\Tools\codex.exe`)
	route, process := proxy.pfuRoute(request)
	if route != pfuRouteGateway {
		t.Fatalf("route = %q, want gateway; process = %#v", route, process)
	}
	if len(process.Ancestors) != 1 || process.Ancestors[0].PID != 42 {
		t.Fatalf("ancestors = %#v", process.Ancestors)
	}
}

// TestExplicitClientIdentityRequiresSelectedApp covers an application that is
// not selected even though the requested domain is allowed.
func TestExplicitClientIdentityRequiresSelectedApp(t *testing.T) {
	store := newIdentityStore(t)
	if _, err := store.SetDomainProxy("allowed.example.com", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{PID: 43, Executable: `C:\Other\other.exe`}},
	}}
	route, _ := proxy.pfuRoute(connectRequest("allowed.example.com:443"))
	if route != pfuRouteBypass {
		t.Fatalf("route = %q, want bypass for an unselected App", route)
	}
	route, _ = proxy.pfuRoute(connectRequest("blocked.example.net:443"))
	if route != pfuRouteBypass {
		t.Fatalf("unmatched route = %q, want bypass", route)
	}
}

func TestExplicitClientIdentityDisabledUsesDirect(t *testing.T) {
	store := newIdentityStore(t, `C:\App\`)
	proxy := &Proxy{config: Config{
		Telemetry:                     store,
		ProcessResolver:               staticProcessResolver{process: telemetry.ProcessInfo{PID: 42, Executable: `C:\App\app.exe`}},
		DisableExplicitClientIdentity: true,
	}}
	route, _ := proxy.pfuRoute(connectRequest("unlisted.example.com:443"))
	if route != pfuRouteBypass {
		t.Fatalf("route = %q, want bypass when identity is disabled", route)
	}
	if _, err := store.SetDomainProxy("allowed.example.com", true); err != nil {
		t.Fatal(err)
	}
	route, _ = proxy.pfuRoute(connectRequest("allowed.example.com:443"))
	if route != pfuRouteBypass {
		t.Fatalf("domain-only route = %q, want bypass without identity", route)
	}
}

// A resolver miss cannot satisfy the App condition, so it must stay direct.
func TestExplicitClientIdentityResolverMissUsesDirect(t *testing.T) {
	store := newIdentityStore(t, `C:\App\`)
	if _, err := store.SetDomainProxy("allowed.example.com", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{err: errors.New("no local process owns the endpoint")},
	}}
	route, process := proxy.pfuRoute(connectRequest("allowed.example.com:443"))
	if route != pfuRouteBypass || process.PID != 0 {
		t.Fatalf("route = %q process = %#v, want direct without identity", route, process)
	}
	route, _ = proxy.pfuRoute(connectRequest("unlisted.example.com:443"))
	if route != pfuRouteBypass {
		t.Fatalf("unmatched route = %q", route)
	}
}

// An explicit App opt-out wins even when the domain is allowed.
func TestExplicitClientIdentityHonoursExplicitOptOut(t *testing.T) {
	store := newIdentityStore(t)
	if _, err := store.SetDomainProxy("unlisted.example.com", true); err != nil {
		t.Fatal(err)
	}
	policyID := policyIDFor(`C:\App\app.exe`)
	if err := store.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{PID: 42, Executable: `C:\App\app.exe`}},
	}}
	route, _ := proxy.pfuRoute(connectRequest("unlisted.example.com:443"))
	if route != pfuRouteBypass {
		t.Fatalf("route = %q, want bypass for a disabled application", route)
	}
}

// TestTrustedBridgeStillUsesFlowIdentity keeps the bridged contract intact.
func TestTrustedBridgeStillUsesFlowIdentity(t *testing.T) {
	store := newIdentityStore(t, `C:\App\`)
	if _, err := store.SetDomainProxy("unlisted.example.com", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{err: errors.New("must not be consulted")},
	}}
	request := connectRequest("unlisted.example.com:443")
	request = request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey, unixAddr()))
	request.Header.Set("X-AgenticGuard-Trusted-Bridge", "1")
	request.Header.Set("X-AgenticGuard-Mode", "pf_uid")
	request.Header.Set("X-AgenticGuard-Process-Path", `C:\App\app.exe`)
	route, process := proxy.pfuRoute(request)
	if route != pfuRouteGateway || process.Executable != `C:\App\app.exe` {
		t.Fatalf("route = %q process = %#v", route, process)
	}
}

func TestManagementPlaneAlwaysBypassesAppAndDomainPolicy(t *testing.T) {
	store := newIdentityStore(t, `C:\App\`)
	for _, domain := range []string{
		"198.51.100.65",
		"gateway",
		"platform.internal",
	} {
		if _, err := store.SetDomainProxy(domain, true); err != nil {
			t.Fatal(err)
		}
	}
	proxy := &Proxy{config: Config{
		GatewayAddress:    "198.51.100.65:8443",
		GatewayServerName: "gateway",
		ManagementEndpoints: []string{
			"https://platform.internal:9443",
		},
		Telemetry: store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID: 42, Name: "app", Executable: `C:\App\app.exe`,
		}},
	}}
	for _, target := range []string{
		"198.51.100.65:9443",
		"gateway:9443",
		"platform.internal:9443",
	} {
		route, process := proxy.pfuRoute(connectRequest(target))
		if route != pfuRouteBypass || process.PID != 0 {
			t.Fatalf("management target %q route=%q process=%#v", target, route, process)
		}
	}

	request := connectRequest("198.51.100.65:9443")
	request = request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey, unixAddr()))
	request.Header.Set("X-AgenticGuard-Trusted-Bridge", "1")
	request.Header.Set("X-AgenticGuard-Mode", "pf_uid")
	request.Header.Set("X-AgenticGuard-Process-Path", `C:\App\app.exe`)
	if route, _ := proxy.pfuRoute(request); route != pfuRouteBypass {
		t.Fatalf("trusted bridge management route = %q, want bypass", route)
	}
}

func TestManagementEndpointNormalization(t *testing.T) {
	tests := map[string][2]string{
		"198.51.100.65:9443":                   {"198.51.100.65", "9443"},
		"https://198.51.100.65:9443/login":     {"198.51.100.65", "9443"},
		"https://management.example.com/login": {"management.example.com", "443"},
		"[::1]:9443":                           {"::1", "9443"},
		"GATEWAY.EXAMPLE.COM.":                 {"gateway.example.com", ""},
		"http://[2001:db8::1]:9443/management": {"2001:db8::1", "9443"},
	}
	for input, want := range tests {
		host, port := managementEndpoint(input)
		if host != want[0] || port != want[1] {
			t.Fatalf("managementEndpoint(%q) = %q/%q, want %q/%q", input, host, port, want[0], want[1])
		}
	}
}

func TestNonNetworkBridgeEndpointSkipsProcessLookup(t *testing.T) {
	resolver := &countingProcessResolver{}
	proxy := &Proxy{config: Config{ProcessResolver: resolver}}
	if _, ok := proxy.lookupClientProcessEndpoint(context.Background(), "@"); ok {
		t.Fatal("abstract bridge address unexpectedly resolved to a process")
	}
	if _, ok := proxy.lookupClientProcessConnection(
		context.Background(),
		"@",
		"example.com:443",
	); ok {
		t.Fatal("abstract bridge address unexpectedly resolved through a connection lookup")
	}
	if resolver.calls != 0 {
		t.Fatalf("TCP process resolver calls = %d, want 0 for a non-network bridge", resolver.calls)
	}
}

type countingProcessResolver struct {
	calls int
}

func (resolver *countingProcessResolver) Lookup(
	context.Context,
	string,
) (telemetry.ProcessInfo, error) {
	resolver.calls++
	return telemetry.ProcessInfo{PID: 42}, nil
}
