package explicit

import (
	"context"
	"crypto"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/processproof"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestProcessMetadataIncludesExecutionEvidence(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	headers := make(http.Header)
	setProcessMetadata(headers, telemetry.ProcessInfo{
		PID: os.Getpid(), Name: "test", Executable: executable,
	})
	if headers.Get(protocol.HeaderProcessStart) == "" {
		t.Fatal("process start evidence is missing")
	}
	if headers.Get(protocol.HeaderBootID) == "" {
		t.Fatal("boot evidence is missing")
	}
	if headers.Get(protocol.HeaderExecutableSHA256) == "" {
		t.Fatal("executable hash is missing")
	}
}

func TestProcessProofIsOnlySignedForManagedRules(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := processproof.NewSigner(bundle.GuardTLSCertificate().PrivateKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		config:             Config{TerminalID: "terminal-managed"},
		processProofSigner: signer,
	}
	headers := make(http.Header)
	headers.Set(protocol.HeaderAppID, "com.example.agent")
	headers.Set(protocol.HeaderProcessPath, "/usr/local/bin/agent")
	proxy.applyProcessProof(headers)
	if headers.Get(protocol.HeaderProcessProof) != "" {
		t.Fatal("unmanaged process was signed")
	}

	proxy.processProofRules = []proxypolicy.ProcessProofRule{{
		AID: "ag:a:managed", AppID: "com.example.agent", ProcessPath: "/usr/local/bin/agent", Enabled: true,
	}}
	proxy.applyProcessProof(headers)
	if headers.Get(protocol.HeaderProcessProof) == "" ||
		headers.Get(protocol.HeaderProcessProofTime) == "" ||
		headers.Get(protocol.HeaderProcessProofAID) != "ag:a:managed" {
		t.Fatalf("managed process proof headers = %#v", headers)
	}

	headers.Set(protocol.HeaderAppID, "com.example.unmanaged")
	proxy.applyProcessProof(headers)
	if headers.Get(protocol.HeaderProcessProof) != "" ||
		headers.Get(protocol.HeaderProcessProofAID) != "" {
		t.Fatal("stale proof headers survived a non-signing decision")
	}
}

func TestMetadataHeadersUseVerifiedBridgeIdentity(t *testing.T) {
	proxy := &Proxy{config: Config{
		AppID:       "com.example.default",
		TeamID:      "DEFAULTTEAM",
		ProcessPath: "/Applications/Default.app/Contents/MacOS/Default",
		TerminalID:  "terminal-default",
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey, &net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderAppID, "com.google.Chrome")
	request.Header.Set(protocol.HeaderTeamID, "CHROMETEAM")
	request.Header.Set(protocol.HeaderProcessPath, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
	request.Header.Set(protocol.HeaderFlowID, "flow-from-bridge")
	request.Header.Set(protocol.HeaderTerminalID, "terminal-from-bridge")

	headers := proxy.metadataHeaders(request)
	if got := headers.Get(protocol.HeaderAppID); got != "com.google.Chrome" {
		t.Fatalf("App ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderTeamID); got != "CHROMETEAM" {
		t.Fatalf("Team ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderFlowID); got != "flow-from-bridge" {
		t.Fatalf("Flow ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderTerminalID); got != "terminal-default" {
		t.Fatalf("Terminal ID = %q", got)
	}
}

func TestTrustedBridgeMetadataRecoversResolvedProcessIdentity(t *testing.T) {
	proxy := &Proxy{config: Config{
		TerminalID: "terminal-default",
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID:        4242,
			Name:       "codex",
			UID:        501,
			Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
			AppID:      "com.openai.codex",
			TeamID:     "TEAM123456",
		}},
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderSource, "192.0.2.96:52000")

	proxy.hydrateTrustedBridgeMetadata(request)
	headers := proxy.metadataHeaders(request)
	if got := headers.Get(protocol.HeaderAppID); got != "com.openai.codex" {
		t.Fatalf("App ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderTeamID); got != "TEAM123456" {
		t.Fatalf("Team ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderProcessPath); got !=
		"/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex" {
		t.Fatalf("process path = %q", got)
	}
	if got := request.Header.Get(protocol.HeaderClientPID); got != "4242" {
		t.Fatalf("client PID = %q", got)
	}
}

func TestTrustedBridgeMetadataUsesTransparentConnectionResolution(t *testing.T) {
	resolver := &transparentRecordingResolver{process: telemetry.ProcessInfo{
		PID:        4242,
		Name:       "codex",
		Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
		AppID:      "com.openai.codex",
	}}
	proxy := &Proxy{config: Config{TerminalID: "terminal-default", ProcessResolver: resolver}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderSource, "192.0.2.10:62041")
	request.Header.Set(protocol.HeaderOriginalDestination, "api.deepseek.com:443")

	proxy.hydrateTrustedBridgeMetadata(request)
	if resolver.transparentCalls != 1 || resolver.lookupCalls != 0 {
		t.Fatalf("resolver calls transparent=%d lookup=%d", resolver.transparentCalls, resolver.lookupCalls)
	}
	if got := request.Header.Get(protocol.HeaderAppID); got != "com.openai.codex" {
		t.Fatalf("App ID = %q", got)
	}
}

func TestResolvedWebKitIdentityOverridesNetworkHelperMetadata(t *testing.T) {
	proxy := &Proxy{config: Config{TerminalID: "terminal-safari"}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderAppID, "com.apple.WebKit.Networking")
	request.Header.Set(protocol.HeaderProcessPath,
		"/System/Library/Frameworks/WebKit.framework/com.apple.WebKit.Networking")
	request = request.WithContext(withResolvedProcessIdentity(request.Context(), telemetry.ProcessInfo{
		PID:        22151,
		Name:       "Safari",
		AppID:      "com.apple.Safari",
		Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
	}))
	headers := proxy.metadataHeaders(request)
	if got := headers.Get(protocol.HeaderAppID); got != "com.apple.Safari" {
		t.Fatalf("App ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderProcessPath); got != "/Applications/Safari.app/Contents/MacOS/Safari" {
		t.Fatalf("process path = %q", got)
	}
	if got := headers.Get(protocol.HeaderClientPID); got != "22151" {
		t.Fatalf("client PID = %q", got)
	}
}

func TestGatewayConnectHeadersPreserveOriginalNetworkEndpoints(t *testing.T) {
	proxy := &Proxy{}
	request, err := http.NewRequest(http.MethodConnect, "http://guard.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.RemoteAddr = "192.0.2.10:51000"
	request.Header.Set(protocol.HeaderSource, "198.51.100.24:61234")
	headers := proxy.gatewayConnectHeaders(request, "api.deepseek.com:443", "flow-tuple", false)
	if got := headers.Get(protocol.HeaderFlowID); got != "flow-tuple" {
		t.Fatalf("Flow ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderSource); got != "198.51.100.24:61234" {
		t.Fatalf("source = %q", got)
	}
	if got := headers.Get(protocol.HeaderDestination); got != "api.deepseek.com:443" {
		t.Fatalf("destination = %q", got)
	}
	headers = proxy.gatewayConnectHeaders(request, "api.deepseek.com:443", "flow-full", true)
	if got := headers.Get(protocol.HeaderCaptureMode); got != protocol.CaptureModeManagedProxyFull {
		t.Fatalf("capture mode = %q", got)
	}

	request.Header.Del(protocol.HeaderSource)
	headers = proxy.gatewayConnectHeaders(request, "api.deepseek.com:443", "flow-fallback", false)
	if got := headers.Get(protocol.HeaderSource); got != "192.0.2.10:51000" {
		t.Fatalf("fallback source = %q", got)
	}
}

func TestGatewayConnectHeadersRequireTerminalEgressOnlyForRelayAllowlist(t *testing.T) {
	proxy := &Proxy{config: Config{
		TerminalID:           "terminal-vpn",
		NetworkWideIntercept: true,
		OriginRelayEnabled:   true,
		OriginRelayDomains:   []string{"corp.example", "api.openai.com"},
	}}
	proxy.originRelayReady.Store(true)
	request, err := http.NewRequest(http.MethodConnect, "http://guard.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	headers := proxy.gatewayConnectHeaders(
		request, "jean.corp.example:443", "flow-vpn", false,
	)
	if got := headers.Get(protocol.HeaderRelayRequired); got != "terminal-egress-v1" {
		t.Fatalf("relay requirement = %q", got)
	}
	for _, target := range []string{"api.openai.com:443", "jean.corp.example:443"} {
		headers = proxy.gatewayConnectHeaders(
			request, target, "flow-all-"+target, false,
		)
		if got := headers.Get(protocol.HeaderRelayRequired); got != "terminal-egress-v1" {
			t.Fatalf("target %q relay requirement = %q", target, got)
		}
	}
	for _, target := range []string{"www.baidu.com:443", "10.1.2.3:443"} {
		headers = proxy.gatewayConnectHeaders(
			request, target, "flow-denied-"+target, false,
		)
		if got := headers.Get(protocol.HeaderRelayRequired); got != "" {
			t.Fatalf("target %q unexpectedly required relay: %q", target, got)
		}
	}
	headers = proxy.gatewayConnectHeaders(
		request, "jean.corp.example:8443", "flow-vpn-port-denied", false,
	)
	if got := headers.Get(protocol.HeaderRelayRequired); got != "" {
		t.Fatalf("non-allowlisted port unexpectedly required relay: %q", got)
	}
	proxy.originRelayAllPorts = true
	headers = proxy.gatewayConnectHeaders(
		request, "jean.corp.example:8443", "flow-vpn-all-ports", false,
	)
	if got := headers.Get(protocol.HeaderRelayRequired); got != "terminal-egress-v1" {
		t.Fatalf("all-ports relay requirement = %q", got)
	}

	proxy.originRelayReady.Store(false)
	headers = proxy.gatewayConnectHeaders(
		request, "jean.corp.example:443", "flow-vpn-not-ready", false,
	)
	if got := headers.Get(protocol.HeaderRelayRequired); got != "" {
		t.Fatalf("unexpected relay requirement while relay is unavailable: %q", got)
	}
}

func TestMetadataHeadersRejectSpoofingWithoutConfiguredFallback(t *testing.T) {
	proxy := &Proxy{config: Config{
		AppID:       "com.example.default",
		TeamID:      "DEFAULTTEAM",
		ProcessPath: "/Applications/Default.app/Contents/MacOS/Default",
		TerminalID:  "terminal-default",
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18080}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderAppID, "com.attacker")
	request.Header.Set(protocol.HeaderTeamID, "ATTACKER")

	headers := proxy.metadataHeaders(request)
	if got := headers.Get(protocol.HeaderAppID); got != "" {
		t.Fatalf("spoofed App ID or Guard identity was used as process identity: %q", got)
	}
	if got := headers.Get(protocol.HeaderTeamID); got != "" {
		t.Fatalf("spoofed Team ID or Guard identity was used as process identity: %q", got)
	}
	if got := headers.Get(protocol.HeaderTerminalID); got != "terminal-default" {
		t.Fatalf("spoofed Terminal ID was accepted: %q", got)
	}
}

func TestMetadataHeadersUseResolvedProcessIdentity(t *testing.T) {
	proxy := &Proxy{config: Config{
		AppID:       "com.example.default",
		TeamID:      "DEFAULTTEAM",
		ProcessPath: "/Applications/Default.app/Contents/MacOS/Default",
		TerminalID:  "terminal-default",
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID:        4242,
			Name:       "Google Chrome Helper",
			Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Helper",
			AppID:      "com.google.Chrome",
			TeamID:     "CHROMETEAM",
		}},
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey,
			&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18080}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.RemoteAddr = "127.0.0.1:52000"
	request.Header.Set(protocol.HeaderAppID, "com.attacker")

	headers := proxy.metadataHeaders(request)
	if got := headers.Get(protocol.HeaderAppID); got != "com.google.Chrome" {
		t.Fatalf("App ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderTeamID); got != "CHROMETEAM" {
		t.Fatalf("Team ID = %q", got)
	}
	if got := headers.Get(protocol.HeaderProcessPath); got != "/Applications/Google Chrome.app/Contents/Frameworks/Helper" {
		t.Fatalf("process path = %q", got)
	}
}

func TestMetadataHeadersForwardVerifiedHookProcessPath(t *testing.T) {
	proxy := &Proxy{config: Config{
		AppID:       "com.example.default",
		TeamID:      "DEFAULTTEAM",
		ProcessPath: "/Applications/Default.app/Contents/MacOS/Default",
		TerminalID:  "terminal-default",
		HookToken:   "verified-hook-token",
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey,
			&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18080}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.RemoteAddr = "127.0.0.1:52000"
	request.Header.Set(protocol.HeaderClientToken, "verified-hook-token")
	request.Header.Set(protocol.HeaderClientPID, "4242")
	request.Header.Set(protocol.HeaderClientName, "codex")
	request.Header.Set(protocol.HeaderProcessPath,
		`C:\Users\test\AppData\Local\OpenAI\Codex\bin\codex.exe`)
	request.Header.Set(protocol.HeaderAppID, "com.attacker")

	headers := proxy.metadataHeaders(request)
	if got := headers.Get(protocol.HeaderProcessPath); got !=
		`C:\Users\test\AppData\Local\OpenAI\Codex\bin\codex.exe` {
		t.Fatalf("process path = %q", got)
	}
	if got := headers.Get(protocol.HeaderClientPID); got != "4242" {
		t.Fatalf("client PID = %q", got)
	}
	if got := headers.Get(protocol.HeaderClientName); got != "codex" {
		t.Fatalf("client name = %q", got)
	}
	if got := headers.Get(protocol.HeaderAppID); got != "" {
		t.Fatalf("spoofed App ID or Guard identity was used as process identity: %q", got)
	}
}

func TestTelemetryUsesTrustedBridgeMetadata(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "127.0.0.1:18080", "/tmp/guard.sock", nil)
	proxy := &Proxy{config: Config{
		AppID:       "com.example.default",
		TeamID:      "DEFAULTTEAM",
		ProcessPath: "/Applications/Default.app/Contents/MacOS/Default",
		Telemetry:   store,
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey, &net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "example.com:443"
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderSource, "192.0.2.10:51000")
	request.Header.Set(protocol.HeaderDestination, "93.184.216.34:443")
	request.Header.Set(protocol.HeaderAppID, "local.bridge.target")
	request.Header.Set(protocol.HeaderTeamID, "LOCAL")
	request.Header.Set(protocol.HeaderProcessPath, "/Applications/BridgeTarget.app/Contents/MacOS/BridgeTarget")
	request.Header.Set(protocol.HeaderClientUID, "70")

	proxy.beginSession(request, "flow-pf", "CONNECT", "example.com:443", "", "gateway")
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 {
		t.Fatalf("sessions = %#v", snapshot.Sessions)
	}
	session := snapshot.Sessions[0]
	if session.Mode != "pf_uid" ||
		session.Source != "192.0.2.10:51000" ||
		session.Destination != "93.184.216.34:443" ||
		session.Process.UID != 70 ||
		session.Process.AppID != "local.bridge.target" {
		t.Fatalf("unexpected session: %#v", session)
	}

	request.Header.Del(protocol.HeaderAppID)
	request.Header.Del(protocol.HeaderTeamID)
	request.Header.Set(protocol.HeaderProcessPath, "/Applications/Docker.app/Contents/Resources/bin/cagent")
	request.Header.Set(protocol.HeaderClientPID, "123")
	proxy.beginSession(request, "flow-docker", "CONNECT", "example.com:443", "", "direct")
	snapshot = store.Snapshot(telemetry.ResourceSnapshot{})
	for _, observed := range snapshot.Sessions {
		if observed.ID == "flow-docker" {
			if observed.Process.AppID != "" || observed.Process.TeamID != "" ||
				observed.Process.Executable != "/Applications/Docker.app/Contents/Resources/bin/cagent" {
				t.Fatalf("non-Chrome identity leaked static defaults: %#v", observed.Process)
			}
			return
		}
	}
	t.Fatal("docker session was not recorded")
}

func TestExplicitSessionKeepsGuardsIdentityOutOfUnknownProcess(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "127.0.0.1:18080", "/tmp/guard.sock", nil)
	proxy := &Proxy{config: Config{
		AppID:       "com.openai.codex",
		TeamID:      "GUARDTEAM",
		ProcessPath: "/Applications/AgenticGuard.app/Contents/MacOS/AgenticGuard",
		TerminalID:  "terminal-local",
		Telemetry:   store,
	}}
	request := httptest.NewRequest(
		http.MethodConnect,
		"http://example.com:443/",
		nil,
	)
	request.RemoteAddr = "127.0.0.1:52000"
	proxy.beginSession(request, "flow-unknown", "CONNECT", "example.com:443", "", "gateway")

	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 {
		t.Fatalf("sessions = %#v", snapshot.Sessions)
	}
	process := snapshot.Sessions[0].Process
	if process.AppID != "" || process.TeamID != "" || process.Executable != "" {
		t.Fatalf("unknown process inherited Guard identity: %#v", process)
	}
}

func TestExplicitSessionPreservesPartialProcessIdentity(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "gateway:8443", "gateway", "127.0.0.1:18080", "/tmp/guard.sock", nil)
	proxy := &Proxy{config: Config{
		AppID:      "com.openai.codex",
		TerminalID: "terminal-local",
		Telemetry:  store,
	}}
	request := httptest.NewRequest(
		http.MethodConnect,
		"http://example.com:443/",
		nil,
	)
	request.RemoteAddr = "127.0.0.1:52000"
	request = request.WithContext(withResolvedProcessIdentity(request.Context(), telemetry.ProcessInfo{
		PID:  4242,
		Name: "mystery-helper",
		UID:  501,
	}))
	proxy.beginSession(request, "flow-partial", "CONNECT", "example.com:443", "", "gateway")

	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 {
		t.Fatalf("sessions = %#v", snapshot.Sessions)
	}
	process := snapshot.Sessions[0].Process
	if process.PID != 4242 || process.Name != "mystery-helper" || process.UID != 501 {
		t.Fatalf("partial process identity was not preserved: %#v", process)
	}
	if process.AppID != "" || process.Executable != "" {
		t.Fatalf("partial process was filled with Guard identity: %#v", process)
	}
}

type staticProcessResolver struct {
	process telemetry.ProcessInfo
	err     error
}

type transparentRecordingResolver struct {
	process          telemetry.ProcessInfo
	lookupCalls      int
	transparentCalls int
}

func (resolver *transparentRecordingResolver) Lookup(context.Context, string) (telemetry.ProcessInfo, error) {
	resolver.lookupCalls++
	return telemetry.ProcessInfo{}, telemetry.ErrProcessLookupPending
}

func (resolver *transparentRecordingResolver) LookupTransparentConnection(
	context.Context,
	string,
	string,
	string,
) (telemetry.ProcessInfo, error) {
	resolver.transparentCalls++
	return resolver.process, nil
}

func (resolver staticProcessResolver) Lookup(context.Context, string) (telemetry.ProcessInfo, error) {
	return resolver.process, resolver.err
}

func TestPFUProcessScopeRoutesUnmatchedTrafficDirectly(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
	store.ConfigureProcessPolicy([]string{"/Applications/Google Chrome.app/"}, nil, true)
	if _, err := store.SetDomainProxy("guard.test", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		PFUIDPrefixes:   []string{"/Applications/Google Chrome.app/"},
		PFUIDBypass:     true,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{PID: 123, Executable: "/Applications/Docker.app/Contents/Resources/bin/cagent"}},
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey, &net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderSource, "192.0.2.10:51000")

	route, process := proxy.pfuRoute(request)
	if route != pfuRouteBypass || process.PID != 123 {
		t.Fatalf("route = %q process = %#v", route, process)
	}
	proxy.config.ProcessResolver = staticProcessResolver{process: telemetry.ProcessInfo{
		PID:        456,
		Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Helper",
	}}
	route, process = proxy.pfuRoute(request)
	if route != pfuRouteGateway || process.PID != 456 {
		t.Fatalf("route = %q process = %#v", route, process)
	}
}

func TestPFUProcessPolicyCanBeChangedAtRuntime(t *testing.T) {
	process := telemetry.ProcessInfo{
		PID:        123,
		Name:       "cagent",
		UID:        501,
		Executable: "/Applications/Docker.app/Contents/Resources/bin/cagent",
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, process.Executable)
	store.ConfigureProcessPolicy([]string{"/Applications/Google Chrome.app/"}, nil, true)
	if _, err := store.SetDomainProxy("guard.test", true); err != nil {
		t.Fatal(err)
	}
	store.Begin(telemetry.BeginOptions{ID: "observed", Mode: "pf_uid", Process: process})
	store.End("observed", telemetry.EndOptions{State: "closed", Route: "direct"})
	policyID := store.Snapshot(telemetry.ResourceSnapshot{}).Processes[0].PolicyID

	proxy := &Proxy{config: Config{
		Telemetry:       store,
		PFUIDBypass:     true,
		PFUIDPrefixes:   []string{"/Applications/Google Chrome.app/"},
		ProcessResolver: staticProcessResolver{process: process},
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey, &net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderSource, "192.0.2.10:51000")

	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("default route = %q", route)
	}
	if err := proxy.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	if route, _ := proxy.pfuRoute(request); route != pfuRouteBypass {
		t.Fatalf("disabled route = %q", route)
	}
	if err := proxy.SetProcessProxy(policyID, true); err != nil {
		t.Fatal(err)
	}
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("re-enabled route = %q", route)
	}
}

func TestPFProcessDecisionEndpointObservesAndReflectsPolicy(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, "/Applications/Docker.app/Contents/Resources/bin/cagent")
	store.ConfigureProcessPolicy([]string{"/Applications/Google Chrome.app/"}, nil, true)
	if _, err := store.SetDomainProxy("guard.test", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry:     store,
		PFUIDPrefixes: []string{"/Applications/Google Chrome.app/"},
		PFUIDBypass:   true,
	}}
	request := httptest.NewRequest(http.MethodPost, "http://guard/internal/pf/process/decision", nil)
	request = request.WithContext(context.WithValue(
		request.Context(),
		http.LocalAddrContextKey,
		&net.UnixAddr{Name: "guard.sock", Net: "unix"},
	))
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderClientPID, "123")
	request.Header.Set(protocol.HeaderClientName, "cagent")
	request.Header.Set(protocol.HeaderClientUID, "501")
	request.Header.Set(protocol.HeaderProcessPath, "/Applications/Docker.app/Contents/Resources/bin/cagent")
	request.Header.Set(protocol.HeaderTargetHost, "guard.test")

	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var decision struct {
		ProxyEnabled bool `json:"proxy_enabled"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &decision); err != nil {
		t.Fatal(err)
	}
	if !decision.ProxyEnabled {
		t.Fatal("recognized agent was not enabled by default")
	}
	processes := store.Snapshot(telemetry.ResourceSnapshot{}).Processes
	if len(processes) != 1 || processes[0].Status != "proxied" {
		t.Fatalf("processes = %#v", processes)
	}
	if err := store.SetProcessProxy(processes[0].PolicyID, false); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if err := json.Unmarshal(recorder.Body.Bytes(), &decision); err != nil {
		t.Fatal(err)
	}
	if decision.ProxyEnabled {
		t.Fatal("disabled process policy was not reflected")
	}
}

func TestNetworkWidePFDecisionAppliesExplicitAssetDefaultPolicy(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true, SyncIntervalSeconds: 2,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{
			{
				AssetID: "known-non-ai", AuditPolicy: proxypolicy.AssetBypassAllowed,
				Hosts: []string{"updates.example.com"}, Ports: []int{443},
			},
			{
				AssetID: "blocked-ai", AuditPolicy: proxypolicy.AssetBlock,
				Hosts: []string{"blocked.example.com"}, Ports: []int{443},
			},
		},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	proxy := &Proxy{config: Config{
		Telemetry: store, NetworkWideIntercept: true,
		GatewayAddress: "198.51.100.65:8443", GatewayServerName: "gateway",
	}}
	decide := func(host, target string) (enabled, managed, blocked bool) {
		request := httptest.NewRequest(http.MethodPost, "http://guard/internal/pf/process/decision", nil)
		request = request.WithContext(context.WithValue(
			request.Context(), http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"},
		))
		request.Header.Set(protocol.HeaderTrustedBridge, "1")
		request.Header.Set(protocol.HeaderTargetHost, host)
		request.Header.Set(protocol.HeaderDestination, target)
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		var decision struct {
			ProxyEnabled bool `json:"proxy_enabled"`
			Managed      bool `json:"managed"`
			Block        bool `json:"block"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &decision); err != nil {
			t.Fatal(err)
		}
		return decision.ProxyEnabled, decision.Managed, decision.Block
	}
	if enabled, managed, blocked := decide("unknown.example.com", "203.0.113.10:443"); !enabled || !managed || blocked {
		t.Fatalf("unknown observation decision enabled=%t managed=%t blocked=%t", enabled, managed, blocked)
	}
	if enabled, managed, blocked := decide("api.openai.com", "203.0.113.13:443"); !enabled || !managed || blocked {
		t.Fatalf("AI observation decision enabled=%t managed=%t blocked=%t", enabled, managed, blocked)
	}
	if enabled, managed, blocked := decide("updates.example.com", "203.0.113.11:443"); !enabled || !managed || blocked {
		t.Fatalf("bypass observation decision enabled=%t managed=%t blocked=%t", enabled, managed, blocked)
	}
	if enabled, managed, blocked := decide("blocked.example.com", "203.0.113.12:443"); !enabled || !managed || blocked {
		t.Fatalf("block-policy observation decision enabled=%t managed=%t blocked=%t", enabled, managed, blocked)
	}
	if enabled, managed, blocked := decide("198.51.100.65:9443", "198.51.100.65:9443"); enabled || managed || blocked {
		t.Fatalf("management decision enabled=%t managed=%t blocked=%t", enabled, managed, blocked)
	}
}

func TestPFBridgeStatusEndpointRequiresTrustedSocket(t *testing.T) {
	proxy := &Proxy{}
	proxy.ready.Store(true)
	proxy.enabled.Store(true)

	request := httptest.NewRequest(http.MethodGet, "http://guard/internal/pf/status", nil)
	request = request.WithContext(context.WithValue(
		request.Context(),
		http.LocalAddrContextKey,
		&net.UnixAddr{Name: "guard.sock", Net: "unix"},
	))
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var status struct {
		Ready          bool `json:"ready"`
		TrafficEnabled bool `json:"traffic_enabled"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Ready || !status.TrafficEnabled {
		t.Fatalf("bridge status = %#v", status)
	}

	untrusted := httptest.NewRequest(http.MethodGet, "http://guard/internal/pf/status", nil)
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, untrusted)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("untrusted status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
}

func TestSelectedAgentProxiesEveryDomainAndOtherAgentStaysDirect(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, "/Applications/Docker.app/Contents/Resources/bin/cagent")
	store.ConfigureProcessPolicy([]string{"/Applications/Docker.app/"}, nil, true)
	if _, err := store.SetDomainProxy("*.example.com", true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetDomainProxy("api.example.com", false); err != nil {
		t.Fatal(err)
	}
	process := telemetry.ProcessInfo{
		PID:        123,
		Name:       "cagent",
		Executable: "/Applications/Docker.app/Contents/Resources/bin/cagent",
	}
	proxy := &Proxy{config: Config{
		Telemetry:       store,
		PFUIDPrefixes:   []string{"/Applications/Other.app/"},
		PFUIDBypass:     true,
		ProcessResolver: staticProcessResolver{process: process},
	}}
	request, err := http.NewRequestWithContext(
		context.WithValue(context.Background(), http.LocalAddrContextKey, &net.UnixAddr{Name: "guard.sock", Net: "unix"}),
		http.MethodConnect,
		"http://guard.test/",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderSource, "192.0.2.10:51000")
	request.Header.Set(protocol.HeaderTargetHost, "www.example.com")
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("wildcard domain route = %q", route)
	}
	request.Header.Set(protocol.HeaderTargetHost, "api.example.com")
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("domain deny overrode selected agent route = %q", route)
	}
	proxy.config.ProcessResolver = staticProcessResolver{process: telemetry.ProcessInfo{
		PID: 456, Name: "other", Executable: "/Applications/Other.app/Contents/MacOS/other",
	}}
	request.Header.Set(protocol.HeaderTargetHost, "www.example.com")
	if route, _ := proxy.pfuRoute(request); route != pfuRouteBypass {
		t.Fatalf("domain-only route = %q, want bypass", route)
	}
}
