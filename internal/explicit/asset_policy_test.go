package explicit

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMOriginFailureFailOpenIsLimitedToLocalResourceFaults(t *testing.T) {
	if localMITMOriginFailureRequiresFailOpen(errors.New("read tcp: EOF")) {
		t.Fatal("remote EOF opened the network-wide fail-open circuit")
	}
	if localMITMOriginFailureRequiresFailOpen(errors.New("dial tcp: connection reset by peer")) {
		t.Fatal("remote reset opened the network-wide fail-open circuit")
	}
	if !localMITMOriginFailureRequiresFailOpen(errors.Join(
		errors.New("dial reserved port"),
		syscall.EADDRINUSE,
	)) {
		t.Fatal("local address exhaustion did not open the fail-open circuit")
	}
	if !localMITMOriginFailureRequiresFailOpen(errors.Join(
		errors.New("open socket"),
		syscall.EMFILE,
	)) {
		t.Fatal("local file-descriptor exhaustion did not open the fail-open circuit")
	}
}

func TestExplicitRouteUsesAssetPolicyWithoutDomainRules(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		AssetDefaultAction:  proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{
			{AssetID: "audit", AuditPolicy: proxypolicy.AssetAuditRequired, Hosts: []string{"audit.example.com"}},
			{AssetID: "bypass", AuditPolicy: proxypolicy.AssetBypassAllowed, Hosts: []string{"direct.example.com"}},
			{AssetID: "block", AuditPolicy: proxypolicy.AssetBlock, Hosts: []string{"blocked.example.com"}},
		},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{config: Config{
		Telemetry: store, DisableExplicitClientIdentity: true,
		GatewayCAs: x509.NewCertPool(),
	}}
	for host, want := range map[string]string{
		"audit.example.com:443":   pfuRouteGateway,
		"direct.example.com:443":  pfuRouteBypass,
		"blocked.example.com:443": pfuRouteReject,
		"unknown.example.com:443": pfuRouteGateway,
		"api.openai.com:443":      pfuRouteGateway,
	} {
		request := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		request.Host = host
		route, _ := proxy.explicitClientRoute(request, host)
		if route != want {
			t.Errorf("route %q = %q, want %q", host, route, want)
		}
	}
}

func TestAssetRouteHandlesProcessBoundRuleAndManagementBypass(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		Assets: []proxypolicy.AssetRule{{
			AssetID: "chatgpt", AuditPolicy: proxypolicy.AssetAuditRequired,
			ProcessPaths: []string{"/Applications/ChatGPT.app"},
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{config: Config{
		Telemetry: store, GatewayAddress: "127.0.0.1:8443",
		GatewayServerName: "gateway",
	}}
	if route, ok := proxy.assetRoute(telemetry.ProcessInfo{
		Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
	}, "any.example.com:443", "203.0.113.10:443"); !ok || route != pfuRouteGateway {
		t.Fatalf("process asset route = %q, ok=%v", route, ok)
	}
	request := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8443/login", nil)
	request.Host = "127.0.0.1:8443"
	if route, _ := proxy.explicitClientRoute(request, request.Host); route != pfuRouteBypass {
		t.Fatalf("management route = %q", route)
	}
}

func TestManagedProxyCaptureIsLimitedToExplicitAuditAssets(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{{
			AssetID: "codex", AuditPolicy: proxypolicy.AssetAuditRequired,
			ProcessPaths: []string{"/Applications/Codex.app"},
		}, {
			AssetID: "direct", AuditPolicy: proxypolicy.AssetBypassAllowed,
			Hosts: []string{"direct.example.com"},
		}},
		SyncIntervalSeconds: 2,
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:             Config{Telemetry: store},
		gatewayFailureMode: GatewayFailureModeFailClosed,
	}
	codex := telemetry.ProcessInfo{
		Name:       "Codex",
		AppID:      "com.openai.codex",
		Executable: "/Applications/Codex.app/Contents/MacOS/Codex",
	}
	if !proxy.managedProxyCaptureRequired(codex, "api.deepseek.com:443", "203.0.113.10:443") {
		t.Fatal("explicit proxy asset did not request complete session capture")
	}
	networkWide := telemetry.ProcessInfo{Name: "Network-wide TCP", AppID: protocol.NetworkWideAppID}
	if proxy.managedProxyCaptureRequired(networkWide, "unknown.example.com:443", "203.0.113.11:443") {
		t.Fatal("network-wide sample traffic requested complete session capture")
	}
	unmanaged := telemetry.ProcessInfo{
		Name: "curl", Executable: "/usr/bin/curl",
	}
	if proxy.managedProxyCaptureRequired(unmanaged, "direct.example.com:443", "203.0.113.12:443") {
		t.Fatal("bypass asset requested complete session capture")
	}
}

func TestNetworkWideTrafficAlwaysAttemptsInspectionBeforePolicyBypass(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		AssetDefaultAction:  proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{{
			AssetID: "known-non-ai", AuditPolicy: proxypolicy.AssetBypassAllowed,
			Hosts: []string{"updates.example.com"}, Ports: []int{443},
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:             Config{Telemetry: store},
		gatewayFailureMode: GatewayFailureModeFailClosed,
	}
	networkProcess := telemetry.ProcessInfo{
		Name: "Network-wide TCP", AppID: protocol.NetworkWideAppID,
	}
	if !proxy.assetAuditRequired(networkProcess, "unknown.example.com:443", "203.0.113.10:443") {
		t.Fatal("unknown network-wide traffic must enter Gateway inspection")
	}
	if route, ok := proxy.assetRoute(
		networkProcess, "unknown.example.com:443", "203.0.113.10:443",
	); !ok || route != pfuRouteGateway {
		t.Fatalf("unknown default route = %q, ok=%v; want gateway", route, ok)
	}
	if route, ok := proxy.assetRoute(
		networkProcess, "api.openai.com:443", "203.0.113.13:443",
	); !ok || route != pfuRouteGateway {
		t.Fatalf("AI default route = %q, ok=%v; want gateway", route, ok)
	}
	route, ok := proxy.assetRoute(
		networkProcess, "updates.example.com:443", "203.0.113.11:443",
	)
	if !ok || route != pfuRouteGateway {
		t.Fatalf("bypass-policy capture route = %q, ok=%v; want inspection attempt", route, ok)
	}
	if proxy.assetAuditRequired(networkProcess, "updates.example.com:443", "203.0.113.11:443") {
		t.Fatal("explicit bypass policy still required a fail-closed gateway decision")
	}
}

func TestNetworkWideCaptureAttemptsForUnselectedApplicationBeforePolicy(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:             Config{Telemetry: store, NetworkWideIntercept: true},
		gatewayFailureMode: GatewayFailureModeFailClosed,
	}
	unselected := telemetry.ProcessInfo{
		PID:        22685,
		Name:       "企业微信",
		Executable: "/Applications/企业微信.app/Contents/MacOS/企业微信",
		AppID:      "com.tencent.WeWorkMac",
	}
	if store.ProcessProxyEnabled(unselected) {
		t.Fatal("test application unexpectedly started as selected")
	}
	route, ok := proxy.assetRoute(
		unselected,
		"i.work.weixin.qq.com:443",
		"203.0.113.59:443",
	)
	if !ok || route != pfuRouteGateway {
		t.Fatalf("unselected application capture route = %q, ok=%v; want inspection attempt", route, ok)
	}
	if !proxy.assetAuditRequired(
		unselected,
		"i.work.weixin.qq.com:443",
		"203.0.113.59:443",
	) {
		t.Fatal("network-wide default audit was not applied before classification")
	}

	request := httptest.NewRequest(http.MethodConnect, "https://i.work.weixin.qq.com:443", nil)
	request.Host = "i.work.weixin.qq.com:443"
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderTargetHost, "i.work.weixin.qq.com:443")
	request.Header.Set(protocol.HeaderDestination, "203.0.113.59:443")
	request.Header.Set(protocol.HeaderClientPID, "22685")
	request.Header.Set(protocol.HeaderClientName, "企业微信")
	request.Header.Set(protocol.HeaderProcessPath, unselected.Executable)
	request.Header.Set(protocol.HeaderAppID, unselected.AppID)
	request = request.WithContext(context.WithValue(
		request.Context(),
		http.LocalAddrContextKey,
		&net.UnixAddr{Name: "guard.sock", Net: "unix"},
	))
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("PF route = %q, want inspection attempt", route)
	}
	recorder := httptest.NewRecorder()
	decisionRequest := request.Clone(request.Context())
	decisionRequest.Method = http.MethodPost
	decisionRequest.URL.Path = "/internal/pf/process/decision"
	proxy.handlePFProcessDecision(recorder, decisionRequest)
	if recorder.Code != http.StatusOK {
		t.Fatalf("PF decision status = %d", recorder.Code)
	}
	var decision struct {
		ProxyEnabled bool `json:"proxy_enabled"`
		Managed      bool `json:"managed"`
		Block        bool `json:"block"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&decision); err != nil {
		t.Fatal(err)
	}
	if !decision.ProxyEnabled || decision.Block || !decision.Managed {
		t.Fatalf("PF decision = %#v; want managed MITM attempt", decision)
	}

	anonymous := telemetry.ProcessInfo{
		Name: "Network-wide TCP", AppID: protocol.NetworkWideAppID,
	}
	if route, ok := proxy.assetRoute(
		anonymous,
		"unknown.example.com:443",
		"203.0.113.10:443",
	); !ok || route != pfuRouteGateway {
		t.Fatalf("anonymous route = %q, ok=%v; want gateway", route, ok)
	}
}

func TestNetworkWideAssetDefaultAppliesToSelectedApplication(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	seedAgentAssets(t, store, "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT")
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
		Processes: []proxypolicy.ProcessRule{{
			Path: "/Applications/ChatGPT.app", Enabled: true,
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:             Config{Telemetry: store, NetworkWideIntercept: true},
		gatewayFailureMode: GatewayFailureModeFailClosed,
	}
	selected := telemetry.ProcessInfo{
		PID:        430,
		Name:       "ChatGPT",
		Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
		AppID:      "com.openai.chat",
	}
	if !store.ProcessProxyEnabled(selected) {
		t.Fatal("test application was not selected")
	}
	if route, ok := proxy.assetRoute(
		selected,
		"unknown.example.com:443",
		"203.0.113.20:443",
	); !ok || route != pfuRouteGateway {
		t.Fatalf("selected application unknown route = %q, ok=%v; want gateway", route, ok)
	}
	if route, ok := proxy.assetRoute(
		selected,
		"api.openai.com:443",
		"203.0.113.21:443",
	); !ok || route != pfuRouteGateway {
		t.Fatalf("selected application AI route = %q, ok=%v; want gateway", route, ok)
	}
}

func TestKnownNonLLMTCPPortsBypassWithoutAssetPolicy(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:              Config{Telemetry: store},
		passThroughTCPPorts: tcpPortSet([]int{22, 3389}),
	}
	for _, target := range []string{"shell.example.com:22", "desktop.example.com:3389"} {
		request := httptest.NewRequest(http.MethodConnect, "http://"+target, nil)
		request.Host = target
		request.Header.Set(protocol.HeaderTrustedBridge, "1")
		request.Header.Set(protocol.HeaderMode, "pf_uid")
		request.Header.Set(protocol.HeaderTargetHost, target)
		request.Header.Set(protocol.HeaderDestination, target)
		request.Header.Set(protocol.HeaderAppID, protocol.NetworkWideAppID)
		if route, _ := proxy.pfuRoute(request); route != pfuRouteBypass {
			t.Errorf("route %q = %q, want protocol bypass", target, route)
		}
		if route, _ := proxy.explicitClientRoute(request, target); route != pfuRouteBypass {
			t.Errorf("explicit route %q = %q, want protocol bypass", target, route)
		}
	}
	request := httptest.NewRequest(http.MethodConnect, "https://api.example.com:443", nil)
	request.Host = "api.example.com:443"
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderTargetHost, "api.example.com:443")
	request.Header.Set(protocol.HeaderDestination, "203.0.113.10:443")
	request.Header.Set(protocol.HeaderAppID, protocol.NetworkWideAppID)
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("unclassified 443 route = %q, want gateway", route)
	}
	dnsRequest := httptest.NewRequest(http.MethodConnect, "http://dns.example.com:53", nil)
	dnsRequest.Host = "dns.example.com:53"
	dnsRequest.Header.Set(protocol.HeaderTrustedBridge, "1")
	dnsRequest.Header.Set(protocol.HeaderMode, "pf_uid")
	dnsRequest.Header.Set(protocol.HeaderTargetHost, "dns.example.com:53")
	dnsRequest.Header.Set(protocol.HeaderDestination, "203.0.113.53:53")
	dnsRequest.Header.Set(protocol.HeaderAppID, protocol.NetworkWideAppID)
	if route, _ := proxy.pfuRoute(dnsRequest); route != pfuRouteGateway {
		t.Fatalf("TCP/53 route = %q, want gateway", route)
	}
}

func TestExplicitAssetAuditOverridesProtocolPortBypass(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{{
			AssetID:     "must-audit-even-on-22",
			AuditPolicy: proxypolicy.AssetAuditRequired,
			Hosts:       []string{"shell.example.com"},
			Ports:       []int{22},
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:              Config{Telemetry: store},
		passThroughTCPPorts: tcpPortSet([]int{22, 3389}),
	}
	request := httptest.NewRequest(http.MethodConnect, "http://shell.example.com:22", nil)
	request.Host = "shell.example.com:22"
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderTargetHost, "shell.example.com:22")
	request.Header.Set(protocol.HeaderDestination, "203.0.113.20:22")
	request.Header.Set(protocol.HeaderAppID, protocol.NetworkWideAppID)
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("explicit asset audit route = %q, want gateway", route)
	}
}

func TestGatewayFailureDefaultsToConnectivityPreservingFallback(t *testing.T) {
	proxy := &Proxy{gatewayFailureMode: GatewayFailureModeFailOpen}
	networkProcess := telemetry.ProcessInfo{AppID: protocol.NetworkWideAppID}
	if proxy.assetAuditRequired(networkProcess, "unknown.example.com:443", "203.0.113.10:443") {
		t.Fatal("default network failure mode did not preserve connectivity")
	}
}

func TestRepeatedNetworkWideCaptureFailuresTriggerFailOpen(t *testing.T) {
	triggered := make(chan string, 1)
	proxy := &Proxy{config: Config{
		NetworkFailureHandler: func(reason string) {
			triggered <- reason
		},
	}}
	for index := 0; index < networkFailureThreshold; index++ {
		proxy.noteNetworkWideFailure(
			"gateway tunnel closed before returning data",
			telemetry.ProcessInfo{PID: 100 + index},
		)
	}
	select {
	case reason := <-triggered:
		if !strings.Contains(reason, "rapid TCP failures") {
			t.Fatalf("reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("repeated network-wide capture failures did not open the safety circuit")
	}
}

func TestOneNoisyProcessCannotOpenNetworkWideCircuit(t *testing.T) {
	triggered := make(chan string, 1)
	proxy := &Proxy{config: Config{
		NetworkFailureHandler: func(reason string) {
			triggered <- reason
		},
	}}
	for index := 0; index < networkFailureThreshold*4; index++ {
		proxy.noteNetworkWideFailure(
			"gateway tunnel closed before returning data",
			telemetry.ProcessInfo{PID: 4242},
		)
	}
	select {
	case reason := <-triggered:
		t.Fatalf("one process opened the network-wide circuit: %s", reason)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDistinctFailingDestinationsFromOneProcessOpenCircuit(t *testing.T) {
	triggered := make(chan string, 1)
	proxy := &Proxy{config: Config{
		NetworkFailureHandler: func(reason string) {
			triggered <- reason
		},
	}}
	process := telemetry.ProcessInfo{PID: 4242}
	for _, target := range []string{
		"one.example:443",
		"two.example:443",
		"three.example:443",
	} {
		proxy.noteNetworkWideFailure(
			"local MITM origin connection failed",
			process,
			target,
		)
	}
	select {
	case reason := <-triggered:
		if !strings.Contains(reason, "rapid TCP failures") {
			t.Fatalf("reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("distinct failing destinations did not open the safety circuit")
	}
}

func TestTargetSpecificGateway5xxDoesNotOpenNetworkWideCircuit(t *testing.T) {
	triggered := make(chan string, 1)
	proxy := &Proxy{config: Config{
		NetworkFailureHandler: func(reason string) {
			triggered <- reason
		},
	}}
	for index := 0; index < networkFailureThreshold*4; index++ {
		proxy.noteGatewayConnectFailure(
			&http.Response{StatusCode: http.StatusBadGateway},
			telemetry.ProcessInfo{PID: 100 + index},
		)
	}
	select {
	case reason := <-triggered:
		t.Fatalf("target-specific 5xx opened the network-wide circuit: %s", reason)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestNetworkInterceptBypassesConfiguredUpstreamProxy(t *testing.T) {
	proxy := &Proxy{config: Config{
		NetworkWideIntercept: true,
		NetworkInterceptBypassProcesses: []string{
			"verge-mihomo",
			"mihomo",
		},
	}}
	if !proxy.networkInterceptBypassProcess(telemetry.ProcessInfo{
		Name:       "verge-mihomo",
		Executable: `C:\Program Files\Clash Verge\verge-mihomo.exe`,
	}) {
		t.Fatal("configured upstream proxy was not bypassed")
	}
	if proxy.networkInterceptBypassProcess(telemetry.ProcessInfo{
		Name:       "chrome",
		Executable: `C:\Program Files\Google\Chrome\Application\chrome.exe`,
	}) {
		t.Fatal("ordinary business process was incorrectly bypassed")
	}
}

func TestTechnicalTargetDegradationDoesNotSkipNetworkWideMitmAttempt(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{{
			AssetID:     "must-audit",
			AuditPolicy: proxypolicy.AssetAuditRequired,
			Hosts:       []string{"audit.example.com"},
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{
		config:             Config{Telemetry: store},
		gatewayFailureMode: GatewayFailureModeFailOpen,
	}
	process := telemetry.ProcessInfo{
		Name: "curl", Executable: "/usr/bin/curl", AppID: protocol.NetworkWideAppID,
	}
	host := "audit.example.com:443"
	target := "203.0.113.10:443"
	if route, ok := proxy.assetRoute(process, host, target); !ok || route != pfuRouteGateway {
		t.Fatalf("initial audit route = %q, ok=%v", route, ok)
	}
	proxy.markTargetDegraded(process, host, target, "gateway tunnel closed before returning data")
	if route, ok := proxy.assetRoute(process, host, target); !ok || route != pfuRouteGateway {
		t.Fatalf("degraded target capture route = %q, ok=%v; want MITM attempt", route, ok)
	}
	proxy.clearTargetDegraded(process, host, target)
	if route, ok := proxy.assetRoute(process, host, target); !ok || route != pfuRouteGateway {
		t.Fatalf("recovered audit route = %q, ok=%v", route, ok)
	}
}
