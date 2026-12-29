package explicit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestGatewayPolicySyncAndAcknowledgement(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	quicDowngrade := false
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true, RuntimeCaptureEnabled: true,
		DowngradeQUIC: &quicDowngrade,
		Domains:       []proxypolicy.DomainRule{{Pattern: "api.example.com", Enabled: true}},
		Processes: []proxypolicy.ProcessRule{{
			Path: "/Applications/Agent.app", Enabled: true,
		}},
		ProcessProofRules: []proxypolicy.ProcessProofRule{{
			AID: "ag:a:managed", AppID: "com.example.agent", Enabled: true,
		}},
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{{
			AppID: "com.example.browser", Host: "www.baidu.com", Port: 443,
			Decision: "direct", Confidence: "confirmed",
			ExpiresAt: time.Now().Add(10 * time.Minute),
		}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var fetched atomic.Int32
	var policyChanged atomic.Int32
	var acknowledged atomic.Value
	var advertisedRevision atomic.Value
	acknowledged.Store("")
	advertisedRevision.Store(policy.Revision)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/healthz":
			acknowledged.Store(request.Header.Get(proxypolicy.HeaderRevision))
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"status": "ok", "proxy_policy_revision": advertisedRevision.Load().(string),
				"proxy_policy_sync_interval_seconds": 5, "ai_decision_wait": true,
			})
		case "/agenticguard/api/proxy-policy":
			if request.Header.Get(protocol.HeaderTerminalID) != "terminal-policy" {
				http.Error(writer, "terminal identity is required", http.StatusBadRequest)
				return
			}
			fetched.Add(1)
			_ = json.NewEncoder(writer).Encode(policy)
		default:
			http.NotFound(writer, request)
		}
	})}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() {
		_ = server.Serve(tlsListener)
	}()
	t.Cleanup(func() { _ = server.Close() })

	store := telemetry.NewStore(1, time.Now(), listener.Addr().String(), "gateway", "", "", nil)
	seedAgentAssets(t, store, "/Applications/Agent.app/Contents/MacOS/agent")
	proxy, err := NewProxy(Config{
		GatewayAddress:    listener.Addr().String(),
		GatewayServerName: "gateway",
		GatewayCAs:        transportCAs,
		ClientCertificate: bundle.GuardTLSCertificate(),
		AppID:             "com.example.agent",
		TerminalID:        "terminal-policy",
		Telemetry:         store,
		PolicyChanged: func(string) {
			policyChanged.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := proxy.probeGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if store.GatewayPolicyRevision() != policy.Revision {
		t.Fatalf("policy revision = %q", store.GatewayPolicyRevision())
	}
	if !proxy.localAIAuditWaitEnabled() {
		t.Fatal("AI decision wait policy was not applied from heartbeat")
	}
	if proxy.QUICDowngradeEnabled() || store.QUICDowngradeEnabled() {
		t.Fatal("gateway QUIC downgrade policy was not applied to the terminal")
	}
	if !store.GatewayRuntimeCaptureEnabled() {
		t.Fatal("runtime capture policy was not applied with the proxy policy")
	}
	if decision, confidence, _, ok := store.LearnedTrafficDecision(
		telemetry.ProcessInfo{AppID: "com.example.browser"},
		"www.baidu.com", 443,
	); !ok || decision != "direct" || confidence != "confirmed" {
		t.Fatalf("learned policy after sync = %q %q %t", decision, confidence, ok)
	}
	proofHeaders := make(http.Header)
	proofHeaders.Set(protocol.HeaderAppID, "com.example.agent")
	proxy.applyProcessProof(proofHeaders)
	if proofHeaders.Get(protocol.HeaderProcessProofAID) != "ag:a:managed" ||
		proofHeaders.Get(protocol.HeaderProcessProof) == "" {
		t.Fatalf("managed process proof was not applied: %#v", proofHeaders)
	}
	proofHeaders.Set(protocol.HeaderAppID, "com.example.other")
	proxy.applyProcessProof(proofHeaders)
	if proofHeaders.Get(protocol.HeaderProcessProof) != "" {
		t.Fatal("unmanaged process received a proof from the synced policy")
	}
	callbackDeadline := time.Now().Add(time.Second)
	for policyChanged.Load() == 0 && time.Now().Before(callbackDeadline) {
		time.Sleep(time.Millisecond)
	}
	if policyChanged.Load() != 1 {
		t.Fatalf("runtime policy callback count = %d, want 1", policyChanged.Load())
	}
	process := telemetry.ProcessInfo{
		Name: "agent", Executable: "/Applications/Agent.app/Contents/MacOS/agent",
	}
	if enabled, source := store.ProxyEnabledFor(process, "api.example.com:443"); !enabled || source != "agent" {
		t.Fatalf("selected agent = enabled %v source %q", enabled, source)
	}
	if enabled, source := store.ProxyEnabledFor(process, "unlisted.example.net:443"); !enabled || source != "agent" {
		t.Fatalf("selected agent on unlisted domain = enabled %v source %q", enabled, source)
	}
	if err := proxy.probeGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if fetched.Load() != 1 {
		t.Fatalf("policy fetch count = %d, want 1", fetched.Load())
	}
	if acknowledged.Load() != policy.Revision {
		t.Fatalf("acknowledged revision = %v, want %s", acknowledged.Load(), policy.Revision)
	}
	advertisedRevision.Store("next-revision")
	if err := proxy.probeGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if fetched.Load() != 1 {
		t.Fatalf("policy fetched before configured interval elapsed: %d", fetched.Load())
	}
}

func TestExplicitProxyInspectsLoopbackAndForwardsOriginLocally(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/local" {
			http.NotFound(writer, request)
			return
		}
		_, _ = writer.Write([]byte("local origin"))
	}))
	defer origin.Close()

	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy, err := NewProxy(Config{
		GatewayAddress:                "127.0.0.1:1",
		GatewayServerName:             "gateway",
		GatewayCAs:                    transportCAs,
		ClientCertificate:             bundle.GuardTLSCertificate(),
		Telemetry:                     store,
		NetworkWideIntercept:          true,
		DisableExplicitClientIdentity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = newLocalOriginTransport()
	request := httptest.NewRequest(http.MethodGet, origin.URL+"/local", nil)
	request.Host = origin.Listener.Addr().String()
	request.RemoteAddr = "127.0.0.1:34567"
	if route, _ := proxy.pfuRoute(request); route != pfuRouteGateway {
		t.Fatalf("loopback explicit route = %q, want local inspection", route)
	}
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "local origin" {
		t.Fatalf("loopback explicit response = %d %q", recorder.Code, recorder.Body.String())
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 {
		t.Fatalf("loopback sessions = %d, want 1: %#v", len(sessions), sessions)
	}
	if sessions[0].TrafficClass != "non_ai" || sessions[0].Route != "local_direct" {
		t.Fatalf(
			"loopback classification = class %q route %q, want non_ai local_direct",
			sessions[0].TrafficClass,
			sessions[0].Route,
		)
	}
}

func TestPublishAssetInventoryIncludesTerminalDomainCatalog(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	var inventory protocol.AgentInventory
	var uploadAttempts atomic.Int32
	var inventoryMaterial string
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathAgentInventory {
			http.NotFound(writer, request)
			return
		}
		if request.Header.Get(protocol.HeaderTerminalID) != "terminal-domain-catalog" {
			http.Error(writer, "terminal identity is required", http.StatusBadRequest)
			return
		}
		if uploadAttempts.Add(1) <= 2 {
			http.Error(writer, "temporary management-plane outage", http.StatusServiceUnavailable)
			return
		}
		if err := json.NewDecoder(request.Body).Decode(&inventory); err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		inventoryMaterial = request.Header.Get(protocol.HeaderInventoryMaterial)
		_ = json.NewEncoder(writer).Encode(map[string]string{"status": "ok"})
	})}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() { _ = server.Serve(tlsListener) }()
	t.Cleanup(func() { _ = server.Close() })

	store := telemetry.NewStore(1, time.Now(), listener.Addr().String(), "gateway", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "qianfan-direct", Mode: "explicit", Route: "direct",
		Destination: "qianfan.baidubce.com:443", Host: "qianfan.baidubce.com:443",
		Process: telemetry.ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"},
	})
	store.End("qianfan-direct", telemetry.EndOptions{State: "closed", Route: "direct"})
	processSnapshotAt := time.Now().UTC()
	store.ReplaceRunningProcesses([]telemetry.ProcessInfo{
		{PID: 41, Name: "app", Executable: `C:\Apps\app.exe`},
		{PID: 42, Name: "app", Executable: `C:\Apps\app.exe`},
	}, processSnapshotAt)
	store.RecordNetworkAIAsset(
		"api.openai.com", "api.openai.com", "llm_http",
		telemetry.ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"},
		"AI provider host",
		[]string{"AI provider host", "AI protocol path /responses"},
		time.Now().UTC(),
	)
	proxy, err := NewProxy(Config{
		GatewayAddress: listener.Addr().String(), GatewayServerName: "gateway",
		GatewayCAs: transportCAs, ClientCertificate: bundle.GuardTLSCertificate(),
		TerminalID: "terminal-domain-catalog", Environment: "production", Telemetry: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := proxy.PublishAssetInventory(ctx, store.Assets(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if uploadAttempts.Load() != 3 {
		t.Fatalf("asset inventory retry attempts = %d, want 3", uploadAttempts.Load())
	}
	if inventoryMaterial == "" || inventoryMaterial != protocol.AgentInventoryMaterialHash(inventory) {
		t.Fatalf("inventory material header=%q, want stable material hash", inventoryMaterial)
	}
	if inventory.Environment != "production" {
		t.Fatalf("inventory environment=%q, want production", inventory.Environment)
	}
	if len(inventory.ObservedDomains) != 1 || inventory.ObservedDomains[0] != "qianfan.baidubce.com" {
		t.Fatalf("inventory domains = %#v", inventory.ObservedDomains)
	}
	if len(inventory.DomainObservations) != 1 || inventory.DomainObservations[0].RequestCount != 1 {
		t.Fatalf("inventory domain observations = %#v", inventory.DomainObservations)
	}
	foundNetworkAsset := false
	for _, asset := range inventory.Assets {
		if asset.ID != "network-ai:api.openai.com" {
			continue
		}
		foundNetworkAsset = true
		if asset.DiscoverySource != "terminal_network" ||
			asset.Details["discovery_method"] != "local_mitm_ai_session" ||
			asset.Details["protocol"] != "llm_http" ||
			len(asset.EvidenceDetails) == 0 ||
			asset.EvidenceDetails[0].Source != "local_mitm_ai_session" {
			t.Fatalf("reported network asset = %#v", asset)
		}
	}
	if !foundNetworkAsset {
		t.Fatalf("terminal network AI asset was not reported: %#v", inventory.Assets)
	}
	if !inventory.ProcessScannedAt.Equal(processSnapshotAt) ||
		len(inventory.Processes) != 1 ||
		inventory.Processes[0].Instances != 2 ||
		len(inventory.Processes[0].PIDs) != 2 ||
		inventory.Processes[0].PID != 41 {
		t.Fatalf("inventory processes = %#v, snapshot = %s", inventory.Processes, inventory.ProcessScannedAt)
	}
}
