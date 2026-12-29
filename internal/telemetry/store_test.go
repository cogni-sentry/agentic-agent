package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fixedResolver struct {
	process ProcessInfo
	err     error
}

func (resolver fixedResolver) Lookup(context.Context, string) (ProcessInfo, error) {
	return resolver.process, resolver.err
}

func TestStoreSessionLifecycleAndSnapshot(t *testing.T) {
	store := NewStore(
		42,
		time.Now().Add(-time.Minute),
		"gateway.example:8443",
		"gateway.example",
		"127.0.0.1:18080",
		"/tmp/guard.sock",
		fixedResolver{err: errors.New("not found")},
	)
	store.SetReady(true)
	store.RecordHeartbeat(nil, 18*time.Millisecond)
	store.Begin(BeginOptions{
		ID:          "flow-1",
		Mode:        "explicit",
		Source:      "127.0.0.1:51000",
		Destination: "example.com:443",
		Process: ProcessInfo{
			PID:        123,
			Name:       "curl",
			UID:        501,
			Executable: "/usr/bin/curl",
			AppID:      "local.curl",
		},
		Method: "CONNECT",
		Host:   "example.com:443",
	})
	store.End("flow-1", EndOptions{
		StatusCode:    200,
		RequestBytes:  128,
		ResponseBytes: 1024,
	})

	store.RecordProgramScan(map[int]string{123: "/usr/bin/curl"}, nil, time.Now())
	snapshot := store.Snapshot(ResourceSnapshot{CPUPercent: 1.25, ResidentBytes: 4096})
	if !snapshot.Guard.Ready || snapshot.Guard.PID != 42 {
		t.Fatalf("unexpected guard snapshot: %#v", snapshot.Guard)
	}
	if !snapshot.Heartbeat.Healthy || snapshot.Heartbeat.LatencyMS != 18 {
		t.Fatalf("unexpected heartbeat: %#v", snapshot.Heartbeat)
	}
	if snapshot.Guard.ActiveFlows != 0 || snapshot.Guard.TotalFlows != 1 {
		t.Fatalf("unexpected flow counts: %#v", snapshot.Guard)
	}
	if len(snapshot.Sessions) != 1 || snapshot.Sessions[0].State != "closed" {
		t.Fatalf("unexpected sessions: %#v", snapshot.Sessions)
	}
	if len(snapshot.Processes) != 1 || snapshot.Processes[0].PID != 123 {
		t.Fatalf("unexpected processes: %#v", snapshot.Processes)
	}
}

func TestRecordAIResponsePreservesUpstreamApplicationError(t *testing.T) {
	store := NewStore(42, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-rate-limit", BeginOptions{
		Mode: "local_mitm", Route: "local_ai_gateway",
		Method: "POST", Host: "www.doubao.com", Path: "/chat/completion",
	})
	store.SetClassification(
		"flow-rate-limit",
		"ai",
		"confirmed",
		"registered AI provider browser conversation endpoint",
		nil,
		"local_ai_gateway",
	)
	store.End("flow-rate-limit", EndOptions{
		State: "closed", Route: "local_ai_gateway", StatusCode: 200,
	})
	store.RecordAIResponse(
		"flow-rate-limit",
		"event: STREAM_ERROR\n当前服务访问频繁，请稍后重试",
		nil,
		false,
		"AI upstream rejected request: 当前服务访问频繁，请稍后重试 (code 710022002)",
	)
	session, ok := store.SessionByID("flow-rate-limit")
	if !ok {
		t.Fatal("rate-limited session was not recorded")
	}
	if session.StatusCode != 200 || session.State != "error" ||
		!strings.Contains(session.Error, "710022002") ||
		!strings.Contains(session.Error, "当前服务访问频繁") {
		t.Fatalf("rate-limited session = %#v", session)
	}
}

func TestRecordAIResponseMarksBoundedStructureAsTruncated(t *testing.T) {
	store := NewStore(42, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-large-response", BeginOptions{})
	store.SetClassification(
		"flow-large-response", "ai", "confirmed",
		"Responses schema", nil, "local_ai_fallback",
	)
	messages := make([]AIMessagePreview, 0, 200)
	for index := 0; index < 200; index++ {
		messages = append(messages, AIMessagePreview{
			Role: "assistant", Content: strings.Repeat("response-", 512),
		})
	}
	store.RecordAIResponse(
		"flow-large-response", "final response",
		&AIContentStructure{Format: "response", Messages: messages},
		false, "",
	)
	session, ok := store.SessionByID("flow-large-response")
	if !ok || session.AIContent == nil ||
		session.AIContent.ResponseStructure == nil {
		t.Fatalf("large response was not persisted: %#v", session)
	}
	if session.AIContent.Truncated != true {
		t.Fatal("bounded response structure was not marked truncated")
	}
	if len(session.AIContent.ResponseStructure.Messages) > maxStoredAIContentMessages {
		t.Fatalf("response kept %d messages", len(session.AIContent.ResponseStructure.Messages))
	}
}

func TestSnapshotDoesNotRepeatCapturedAIContent(t *testing.T) {
	store := NewStore(
		42, time.Now(), "gateway.example:8443", "gateway.example",
		"127.0.0.1:18080", "/tmp/guard.sock", fixedResolver{},
	)
	store.Begin(BeginOptions{
		ID: "ai-flow", Mode: "explicit", Source: "127.0.0.1:51000",
		Destination: "api.example.com:443", Host: "api.example.com",
	})
	store.mu.Lock()
	session := store.sessions["ai-flow"]
	session.TrafficClass = "ai"
	session.ClassificationEvidence = []string{"private classification evidence"}
	session.AIContent = &AIContent{
		Model:          "example-model",
		RequestPreview: "private request body",
	}
	store.mu.Unlock()

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 {
		t.Fatalf("snapshot sessions = %#v", snapshot.Sessions)
	}
	if snapshot.Sessions[0].AIContent == nil ||
		snapshot.Sessions[0].AIContent.RequestPreview != "private request body" ||
		snapshot.Sessions[0].AIContent.RequestStructure != nil ||
		len(snapshot.Sessions[0].ClassificationEvidence) != 0 {
		t.Fatalf("snapshot did not retain only bounded plaintext content: %#v", snapshot.Sessions[0])
	}
	page := store.QuerySessions(SessionQuery{PageSize: 10})
	if len(page.Items) != 1 || page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.RequestPreview != "private request body" {
		t.Fatalf("on-demand session query lost captured content: %#v", page.Items)
	}
}

func TestTrustedBridgeIdentityIsNotReplacedByLoopbackResolver(t *testing.T) {
	store := NewStore(
		42,
		time.Now(),
		"gateway.example:8443",
		"gateway.example",
		"127.0.0.1:18080",
		"/tmp/guard.sock",
		fixedResolver{process: ProcessInfo{
			PID: 900, Name: "bridge-resolver",
			Executable: "/usr/local/bin/bridge-resolver",
		}},
	)
	store.Begin(BeginOptions{
		ID: "managed-chrome", Mode: "pf_uid", Source: "127.0.0.1:62001",
		Destination: "chat.deepseek.com:443",
		Process: ProcessInfo{
			Name: "chrome", Executable: `C:\Program Files\Google\Chrome\Application\chrome.exe`,
		},
	})
	time.Sleep(20 * time.Millisecond)
	store.mu.RLock()
	process := store.sessions["managed-chrome"].Process
	store.mu.RUnlock()
	if process.PID != 0 || process.Name != "chrome" ||
		process.Executable != `C:\Program Files\Google\Chrome\Application\chrome.exe` {
		t.Fatalf("managed process identity = %#v", process)
	}
}

func TestDomainCatalogIncludesUnattributedDirectTraffic(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(BeginOptions{
		ID: "curl-direct", Mode: "explicit", Route: "direct",
		Source: "127.0.0.1:51000", Destination: "qianfan.baidubce.com:443",
		Host:    "qianfan.baidubce.com:443",
		Process: ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"},
	})
	store.End("curl-direct", EndOptions{State: "closed", Route: "direct", StatusCode: 200})
	store.Begin(BeginOptions{
		ID: "browser-direct", Mode: "explicit", Route: "direct",
		Source: "127.0.0.1:51001", Destination: "chat.deepseek.com:443",
		Host:    "chat.deepseek.com:443",
		Process: ProcessInfo{Name: "Safari", Executable: "/Applications/Safari.app/Contents/MacOS/Safari"},
	})
	store.End("browser-direct", EndOptions{State: "closed", Route: "direct", StatusCode: 200})

	domains, observations := store.DomainCatalog()
	if len(domains) != 2 || domains[0] != "chat.deepseek.com" || domains[1] != "qianfan.baidubce.com" {
		t.Fatalf("domain catalog = %#v", domains)
	}
	if len(observations) != 2 || observations[0].Host != domains[0] || observations[0].RequestCount != 1 {
		t.Fatalf("domain observations = %#v", observations)
	}
}

func TestAssetNetworkEvidenceUsesParentProcessIdentity(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	parent := ProcessInfo{
		Name: "Codex", Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
	}
	store.Begin(BeginOptions{
		ID: "child-direct", Mode: "pf_uid", Route: "direct",
		Destination: "qianfan.baidubce.com:443", Host: "qianfan.baidubce.com:443",
		Process: ProcessInfo{
			Name: "curl", Executable: "/usr/bin/curl", Ancestors: []ProcessInfo{parent},
		},
	})
	store.End("child-direct", EndOptions{State: "closed", Route: "direct", StatusCode: 200})
	assets := store.EnrichAssetsWithNetworkEvidence([]AssetSummary{{
		ID: "chatgpt", Name: "ChatGPT", DisplayName: "ChatGPT",
		Executable: parent.Executable,
	}})
	if len(assets) != 1 || len(assets[0].ObservedDomains) != 1 ||
		assets[0].ObservedDomains[0] != "qianfan.baidubce.com" {
		t.Fatalf("parent process evidence = %#v", assets)
	}
	if len(assets[0].DomainObservations) != 1 || assets[0].DomainObservations[0].RequestCount != 1 {
		t.Fatalf("parent domain observations = %#v", assets[0].DomainObservations)
	}
}

func TestSnapshotBoundsSessionsAndOmitsSkillFileCatalog(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	files := make([]AssetSkillFile, 5_000)
	for index := range files {
		files[index] = AssetSkillFile{Path: fmt.Sprintf("file-%04d.txt", index), Size: 1024}
	}
	store.ReplaceAssets([]AssetSummary{{
		ID: "codex", Name: "codex", DisplayName: "Codex", Confidence: "confirmed",
		AssetType: "process", Category: "cli_agent", SkillCount: 1,
		Skills: []AssetSkill{{Name: "large", FilePath: "/tmp/large/SKILL.md", Files: files}},
	}}, time.Now())
	store.Begin(BeginOptions{ID: "active-old", Mode: "explicit", Source: "source", Destination: "target"})
	for index := 0; index < maxSnapshotSessions+20; index++ {
		id := fmt.Sprintf("session-%03d", index)
		store.Begin(BeginOptions{ID: id, Mode: "explicit", Source: "source", Destination: "target"})
		store.End(id, EndOptions{State: "closed"})
	}

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Sessions) != maxSnapshotSessions {
		t.Fatalf("snapshot sessions = %d, want %d", len(snapshot.Sessions), maxSnapshotSessions)
	}
	if snapshot.Guard.TotalFlows != maxSnapshotSessions+21 {
		t.Fatalf("total flows = %d", snapshot.Guard.TotalFlows)
	}
	foundActive := false
	for _, session := range snapshot.Sessions {
		foundActive = foundActive || session.ID == "active-old"
	}
	if !foundActive {
		t.Fatal("snapshot omitted an active session outside the newest closed window")
	}
	if len(snapshot.Assets) != 1 || len(snapshot.Assets[0].Skills[0].Files) != 0 {
		t.Fatalf("snapshot retained skill file catalog = %#v", snapshot.Assets)
	}
	if assets := store.Assets(); len(assets[0].Skills[0].Files) != len(files) {
		t.Fatal("snapshot compaction mutated stored asset catalog")
	}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) > 200_000 {
		t.Fatalf("compact snapshot grew to %d bytes", len(payload))
	}
}

func TestStorePrunesClosedSessionBatchWithoutEvictingActiveFlows(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(BeginOptions{ID: "pinned-active", Mode: "local_mitm"})
	for index := 0; index < maxRetainedSessions+sessionPruneBatchSize+7; index++ {
		id := fmt.Sprintf("closed-%04d", index)
		store.Begin(BeginOptions{ID: id, Mode: "local_mitm"})
		store.End(id, EndOptions{State: "closed"})
	}
	store.mu.RLock()
	retained := len(store.sessions)
	_, activePresent := store.sessions["pinned-active"]
	_, newestPresent := store.sessions[fmt.Sprintf("closed-%04d", maxRetainedSessions+sessionPruneBatchSize+6)]
	store.mu.RUnlock()
	if retained > maxRetainedSessions {
		t.Fatalf("retained sessions = %d, want at most %d", retained, maxRetainedSessions)
	}
	if !activePresent {
		t.Fatal("active flow was evicted by closed-session pruning")
	}
	if !newestPresent {
		t.Fatal("newest closed flow was evicted by closed-session pruning")
	}
}

func TestStoreTracksHeartbeatFailures(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.RecordHeartbeat(errors.New("gateway unavailable"), 25*time.Millisecond)
	snapshot := store.Snapshot(ResourceSnapshot{})
	if snapshot.Heartbeat.Healthy || snapshot.Heartbeat.ConsecutiveFailures != 1 {
		t.Fatalf("unexpected heartbeat: %#v", snapshot.Heartbeat)
	}
	store.RecordHeartbeat(nil, 5*time.Millisecond)
	snapshot = store.Snapshot(ResourceSnapshot{})
	if !snapshot.Heartbeat.Healthy || snapshot.Heartbeat.ConsecutiveFailures != 0 {
		t.Fatalf("unexpected recovered heartbeat: %#v", snapshot.Heartbeat)
	}
}

func TestStoreProxyControlAndClearClosed(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(BeginOptions{ID: "closed", Mode: "explicit", Source: "a", Destination: "b"})
	store.End("closed", EndOptions{})
	store.Begin(BeginOptions{ID: "active", Mode: "explicit", Source: "c", Destination: "d"})
	store.SetProxyEnabled(false)

	snapshot := store.Snapshot(ResourceSnapshot{})
	if snapshot.Guard.ProxyEnabled {
		t.Fatal("proxy remained enabled")
	}
	if removed := store.ClearClosed(); removed != 1 {
		t.Fatalf("removed = %d", removed)
	}
	snapshot = store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 || snapshot.Sessions[0].ID != "active" {
		t.Fatalf("sessions = %#v", snapshot.Sessions)
	}
}

func TestProcessPolicyGroupsHelpersAndSupportsOverrides(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store,
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Docker.app/Contents/Resources/bin/cagent",
		"/opt/slack/bin/slack",
	)
	store.ConfigureProcessPolicy(
		[]string{"/Applications/Google Chrome.app/"},
		[]string{"Slack"},
		true,
	)
	chrome := ProcessInfo{
		PID:        100,
		Name:       "Google Chrome Helper",
		UID:        501,
		Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Helper",
	}
	store.Begin(BeginOptions{ID: "chrome-1", Mode: "pf_uid", Process: chrome})
	store.End("chrome-1", EndOptions{State: "closed", Route: "gateway", StatusCode: 200})
	chrome.PID = 101
	store.Begin(BeginOptions{ID: "chrome-2", Mode: "pf_uid", Process: chrome})
	docker := ProcessInfo{
		PID:        200,
		Name:       "cagent",
		UID:        501,
		Executable: "/Applications/Docker.app/Contents/Resources/bin/cagent",
	}
	store.Begin(BeginOptions{ID: "docker-1", Mode: "pf_uid", Process: docker})
	store.End("docker-1", EndOptions{State: "closed", Route: "direct", StatusCode: 200})

	store.RecordProgramScan(map[int]string{100: chrome.Executable, 101: chrome.Executable, 200: docker.Executable}, map[int]int{100: 1, 101: 100, 200: 1}, time.Now())
	snapshot := store.Snapshot(ResourceSnapshot{})
	processes := make(map[string]ProcessSummary)
	for _, process := range snapshot.Processes {
		processes[process.ProgramPath] = process
	}
	chromeSummary := processes["/Applications/Google Chrome.app"]
	if chromeSummary.Status != "proxied" || len(chromeSummary.PIDs) != 0 {
		t.Fatalf("chrome summary = %#v", chromeSummary)
	}
	dockerSummary := processes["/Applications/Docker.app"]
	if dockerSummary.Status != "proxied" || !dockerSummary.ProxyEnabled {
		t.Fatalf("docker summary = %#v", dockerSummary)
	}
	if err := store.SetProcessProxy(dockerSummary.PolicyID, false); err != nil {
		t.Fatal(err)
	}
	snapshot = store.Snapshot(ResourceSnapshot{})
	for _, process := range snapshot.Processes {
		if process.ProgramPath == "/Applications/Docker.app" {
			if process.Status != "unproxied" || process.ProxyEnabled {
				t.Fatalf("disabled docker summary = %#v", process)
			}
		}
	}
	if err := store.SetProcessProxy(dockerSummary.PolicyID, true); err != nil {
		t.Fatal(err)
	}
	snapshot = store.Snapshot(ResourceSnapshot{})
	for _, process := range snapshot.Processes {
		if process.ProgramPath == "/Applications/Docker.app" {
			if process.Status != "proxied" || !process.ProxyEnabled {
				t.Fatalf("re-enabled docker summary = %#v", process)
			}
		}
	}
	slack := ProcessInfo{Name: "Slack Helper", Executable: "/opt/slack/bin/slack"}
	if !store.ProcessProxyEnabled(slack) {
		t.Fatal("process-name selector did not match")
	}
	if !store.ProcessManaged(slack) {
		t.Fatal("process-name selector was not marked as managed")
	}
	if store.ProcessManaged(ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"}) {
		t.Fatal("unmatched process was marked as managed")
	}
}

func TestConfirmedBrowserDefaultsToInspectionAndKeepsExplicitOverride(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{
		PID: 700, Name: "Google Chrome", AppID: "com.google.Chrome",
		Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}
	policyID := processPolicyID(process)
	store.ReplaceAssets([]AssetSummary{{
		ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
		Confidence: "confirmed", AssetType: "process", Category: "browser",
		AssetClass: "software", AppID: "com.google.Chrome",
		Executable: process.Executable, PolicyID: policyID,
		ProxyManageable: true, ProxyEnabled: false,
	}}, time.Now().UTC())
	if !store.ProcessProxyEnabled(process) {
		t.Fatal("confirmed browser did not default to an inspection attempt")
	}
	if err := store.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	if store.ProcessProxyEnabled(process) {
		t.Fatal("explicit browser opt-out did not override the default")
	}
}

func TestProcessStatusUsesLatestSessionError(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ConfigureProcessPolicy([]string{"/Applications/Test.app/"}, nil, true)
	process := ProcessInfo{
		PID:        300,
		Name:       "Test",
		Executable: "/Applications/Test.app/Contents/MacOS/Test",
	}
	store.Begin(BeginOptions{ID: "ok", Mode: "pf_uid", Process: process})
	store.End("ok", EndOptions{State: "closed", Route: "gateway", StatusCode: 200})
	store.Begin(BeginOptions{ID: "failed", Mode: "pf_uid", Process: process})
	store.End("failed", EndOptions{State: "error", Route: "gateway", Error: "gateway timeout"})

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Processes) != 1 {
		t.Fatalf("processes = %#v", snapshot.Processes)
	}
	summary := snapshot.Processes[0]
	if summary.Status != "error" || summary.LastError != "gateway timeout" || summary.ErrorFlows != 1 {
		t.Fatalf("summary = %#v", summary)
	}
}

func TestExplicitBrowserPolicyWorksWithoutAgentAssetClassification(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	safari := ProcessInfo{
		PID:        2648,
		Name:       "Safari",
		Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
		AppID:      "com.apple.Safari",
	}
	store.ReplaceRunningProcesses([]ProcessInfo{safari}, time.Now().UTC())
	summary := store.Snapshot(ResourceSnapshot{}).Processes
	if len(summary) != 1 || summary[0].PolicyID == "" {
		t.Fatalf("Safari process summary = %#v", summary)
	}
	if err := store.SetProcessProxy(summary[0].PolicyID, true); err != nil {
		t.Fatal(err)
	}
	if !store.ProcessProxyEnabled(safari) {
		t.Fatal("explicit Safari policy was blocked by AI Agent asset classification")
	}
	webKit := ProcessInfo{
		PID:        2670,
		Name:       "com.apple.WebKit.Networking",
		Executable: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
		Ancestors:  []ProcessInfo{safari},
	}
	if !store.ProcessProxyEnabled(webKit) {
		t.Fatal("Safari's network helper did not inherit the explicit Safari policy")
	}
}

func TestProcessStatusClearsStaleErrorAfterGatewayRecovery(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, "/Applications/Test.app/Contents/MacOS/Test")
	store.ConfigureProcessPolicy([]string{"/Applications/Test.app/"}, nil, true)
	process := ProcessInfo{
		PID:        301,
		Name:       "Test",
		Executable: "/Applications/Test.app/Contents/MacOS/Test",
	}
	store.Begin(BeginOptions{ID: "failed", Mode: "pf_uid", Process: process})
	store.End("failed", EndOptions{State: "fallback", Route: "fallback", Error: "gateway timeout"})
	store.Begin(BeginOptions{ID: "recovered", Mode: "pf_uid", Process: process})
	store.End("recovered", EndOptions{State: "closed", Route: "gateway", StatusCode: 200})
	// Windows can return identical wall-clock values for adjacent events. The
	// store's monotonic sequence must still make recovery win deterministically.
	store.mu.Lock()
	sameTimestamp := store.sessions["failed"].UpdatedAt
	store.sessions["recovered"].UpdatedAt = sameTimestamp
	store.mu.Unlock()

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Processes) != 1 {
		t.Fatalf("processes = %#v", snapshot.Processes)
	}
	summary := snapshot.Processes[0]
	if summary.Status != "proxied" || summary.LastError != "" || summary.ErrorFlows != 1 {
		t.Fatalf("recovered summary = %#v", summary)
	}
}

func TestObservedProcessOverridesConfiguredExecutable(t *testing.T) {
	merged := mergeProcess(
		ProcessInfo{
			Name:       "Google Chrome",
			Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			AppID:      "com.google.Chrome",
		},
		ProcessInfo{
			PID:        123,
			Name:       "curl",
			UID:        501,
			Executable: "/usr/bin/curl",
		},
	)
	if merged.PID != 123 || merged.Name != "curl" || merged.Executable != "/usr/bin/curl" {
		t.Fatalf("merged = %#v", merged)
	}
	if merged.AppID != "com.google.Chrome" {
		t.Fatalf("static app identity was lost: %#v", merged)
	}
}

func TestObservedProcessIdentityIsRetainedWithoutStaticMetadata(t *testing.T) {
	merged := mergeProcess(ProcessInfo{}, ProcessInfo{
		PID:        456,
		Name:       "Codex Helper",
		UID:        501,
		Executable: "/Applications/Codex.app/Contents/Frameworks/Codex Helper",
		AppID:      "com.openai.codex.helper",
		TeamID:     "TEAM123",
		Ancestors: []ProcessInfo{{
			PID: 400, Name: "Codex", AppID: "com.openai.codex", TeamID: "TEAM123",
		}},
	})
	if merged.AppID != "com.openai.codex.helper" ||
		merged.TeamID != "TEAM123" ||
		len(merged.Ancestors) != 1 ||
		merged.Ancestors[0].AppID != "com.openai.codex" {
		t.Fatalf("observed identity was lost: %#v", merged)
	}
}

func TestAssetCatalogTracksProxyPolicyAndSkillInventory(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ConfigureProcessPolicy([]string{"/Applications/Test.app/"}, nil, true)
	store.ReplaceAssets([]AssetSummary{
		{
			ID:          "test-agent",
			Name:        "test-agent",
			DisplayName: "Test Agent",
			Confidence:  "confirmed",
			AssetType:   "process",
			Category:    "cli_agent",
			AssetClass:  "agent",
			PID:         123,
			ProcessName: "Test Agent",
			Executable:  "/Applications/Test.app/Contents/MacOS/Test Agent",
			Running:     true,
			SkillCount:  2,
			Skills: []AssetSkill{
				{Name: "review", FilePath: "/tmp/review/SKILL.md"},
				{Name: "deploy", FilePath: "/tmp/deploy/SKILL.md"},
			},
		},
		{
			ID:          "file-agent",
			Name:        "file-agent",
			DisplayName: "File Agent",
			Confidence:  "possible",
			AssetType:   "file",
			Running:     false,
		},
	}, time.Now())

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Assets) != 2 {
		t.Fatalf("assets = %#v", snapshot.Assets)
	}
	byID := make(map[string]AssetSummary)
	for _, asset := range snapshot.Assets {
		byID[asset.ID] = asset
	}
	running := byID["test-agent"]
	if running.Status != "proxied" || !running.ProxyManageable || running.SkillCount != 2 {
		t.Fatalf("running asset = %#v", running)
	}
	if err := store.SetProcessProxy(running.PolicyID, false); err != nil {
		t.Fatal(err)
	}
	for _, asset := range store.Snapshot(ResourceSnapshot{}).Assets {
		if asset.ID == "test-agent" && asset.Status != "unproxied" {
			t.Fatalf("updated asset = %#v", asset)
		}
	}
	if byID["file-agent"].Status != "unavailable" {
		t.Fatalf("file asset = %#v", byID["file-agent"])
	}
}

func TestIDEExtensionsRemainHostedInventoryAssetsWithoutPolicyControl(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]AssetSummary{
		{
			ID: "vscode-codex-audio", Name: "Codex Audio", DisplayName: "Codex Audio",
			Confidence: "possible", AssetType: "ide_extension", Category: "ide_extension",
			AssetClass: "editor_extension", AppID: "com.microsoft.VSCode",
			Executable: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
		},
		{
			ID: "vscode-mermaid", Name: "Mermaid", DisplayName: "Mermaid",
			Confidence: "possible", AssetType: "ide_extension", Category: "ide_extension",
			AssetClass: "editor_extension", AppID: "com.microsoft.VSCode",
			Executable: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
		},
	}, time.Now())

	assets := store.Snapshot(ResourceSnapshot{}).Assets
	if len(assets) != 2 {
		t.Fatalf("assets = %#v", assets)
	}
	for _, asset := range assets {
		if asset.ProxyManageable || asset.PolicyID != "" || asset.ProxyEnabled ||
			asset.Status != "unavailable" {
			t.Fatalf("IDE extension acquired an independent proxy policy: %#v", asset)
		}
		if asset.AppID != "com.microsoft.VSCode" ||
			!strings.HasSuffix(asset.Executable, "/Visual Studio Code.app/Contents/MacOS/Electron") {
			t.Fatalf("IDE extension lost its host context: %#v", asset)
		}
	}
}

func TestAssetCatalogPreservesFirstSeenAcrossRefreshes(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	first := time.Now().Add(-time.Hour).UTC()
	second := first.Add(10 * time.Minute)
	store.ReplaceAssets([]AssetSummary{{
		ID: "agent", Name: "agent", DisplayName: "Agent", Confidence: "confirmed",
		AssetType: "process", Identity: "identity-v1",
	}}, first)
	store.ReplaceAssets([]AssetSummary{{
		ID: "agent", Name: "agent", DisplayName: "Agent", Confidence: "confirmed",
		AssetType: "process", Identity: "identity-v1",
	}}, second)
	assets := store.Assets()
	if len(assets) != 1 {
		t.Fatalf("assets = %#v", assets)
	}
	asset := assets[0]
	if !asset.FirstSeen.Equal(first) || !asset.LastSeen.Equal(second) {
		t.Fatalf("asset lifecycle = first %s last %s", asset.FirstSeen, asset.LastSeen)
	}
}

func TestAssetNetworkEvidenceIncludesDirectSessions(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	chrome := ProcessInfo{
		PID:        913,
		Name:       "Google Chrome Helper",
		Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/155.0/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
		AppID:      "com.openai.codex",
	}
	store.Begin(BeginOptions{
		ID: "direct-chat", Mode: "pf_uid", Route: "direct",
		Host: "chat.deepseek.com:443", Destination: "203.0.113.10:443",
		Process: chrome,
	})
	store.End("direct-chat", EndOptions{
		State: "closed", Route: "direct", RequestBytes: 128, ResponseBytes: 1024,
	})
	store.Begin(BeginOptions{
		ID: "gateway-api", Mode: "pf_uid", Route: "gateway",
		Host: "api.deepseek.com:443", Destination: "203.0.113.11:443",
		Process: chrome,
	})
	store.End("gateway-api", EndOptions{State: "closed", Route: "gateway"})
	store.Begin(BeginOptions{
		ID: "unresolved", Mode: "explicit", Route: "direct",
		Host: "gator.volces.com:443", Process: ProcessInfo{AppID: "com.openai.codex"},
	})
	store.End("unresolved", EndOptions{State: "closed", Route: "direct"})

	baseAssets := []AssetSummary{
		{
			ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
			AppID: "com.google.Chrome", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		},
		{
			ID: "codex-cli", Name: "codex-cli", DisplayName: "Codex CLI",
			AppID: "com.openai.codex", Executable: "/Applications/ChatGPT.app/Contents/Resources/codex",
		},
	}
	store.ReplaceAssets(baseAssets, time.Now().UTC())
	assets := store.EnrichAssetsWithNetworkEvidence(baseAssets)
	if len(assets) != 2 {
		t.Fatalf("assets = %#v", assets)
	}
	var asset AssetSummary
	for _, candidate := range assets {
		if candidate.ID == "google-chrome" {
			asset = candidate
		}
		if candidate.ID == "codex-cli" && len(candidate.ObservedDomains) != 0 {
			t.Fatalf("browser traffic was attributed to inherited Codex identity: %#v", candidate)
		}
	}
	if len(asset.ObservedDomains) != 2 || asset.ObservedDomains[0] != "api.deepseek.com" ||
		asset.ObservedDomains[1] != "chat.deepseek.com" {
		t.Fatalf("observed domains = %#v", asset.ObservedDomains)
	}
	if asset.NetworkRequests != 2 || asset.NetworkBytes != 1152 || asset.LastNetworkAt.IsZero() {
		t.Fatalf("network evidence = requests %d bytes %d last %s",
			asset.NetworkRequests, asset.NetworkBytes, asset.LastNetworkAt)
	}
	observationHosts := make(map[string]bool)
	for _, observation := range asset.DomainObservations {
		observationHosts[observation.Host] = true
	}
	if len(asset.DomainObservations) != 2 || !observationHosts["chat.deepseek.com"] ||
		!observationHosts["api.deepseek.com"] {
		t.Fatalf("domain observations = %#v", asset.DomainObservations)
	}
	snapshotAssets := store.Snapshot(ResourceSnapshot{}).Assets
	var snapshotChrome AssetSummary
	for _, candidate := range snapshotAssets {
		if candidate.ID == "google-chrome" {
			snapshotChrome = candidate
		}
	}
	if len(snapshotAssets) != 2 || len(snapshotChrome.ObservedDomains) != 2 ||
		len(snapshotChrome.DomainObservations) != 2 {
		t.Fatalf("snapshot assets lost network evidence: %#v", snapshotAssets)
	}
}

func TestNetworkEvidenceAssignsEachSharedBundleSessionToSingleOwner(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	chatExecutable := "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
	codexExecutable := "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
	codexHelper := "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/Resources/helper"
	nodeExecutable := "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
	add := func(id, host string, executable string, bytes int64) {
		store.Begin(BeginOptions{
			ID: id, Mode: "local_mitm", Route: "local_direct",
			Host: host, Destination: host + ":443",
			Process: ProcessInfo{Executable: executable, AppID: "com.openai.codex"},
		})
		store.SetClassification(id, "non_ai", "confirmed", "ordinary traffic", nil, "local_direct")
		store.End(id, EndOptions{State: "closed", Route: "local_direct", RequestBytes: bytes})
	}
	add("chat", "chatgpt.com", chatExecutable, 10)
	add("codex-direct", "docs.codex.example", codexExecutable, 20)
	add("codex-helper", "telemetry.codex.example", codexHelper, 30)
	add("deepseek-api", "api.deepseek.com", codexExecutable, 40)
	add("node-helper", "node.example", nodeExecutable, 50)

	assets := []AssetSummary{
		{
			ID: "chatgpt-desktop", Name: "ChatGPT", AssetType: "process",
			Category: "desktop_app", Executable: chatExecutable, AppID: "com.openai.codex",
		},
		{
			ID: "codex-cli", Name: "Codex CLI", AssetType: "process",
			Category: "cli_agent", Executable: codexExecutable, AppID: "com.openai.codex",
		},
		{
			ID: "network-ai:api.deepseek.com", Name: "api.deepseek.com",
			AssetType: "network_session", Category: "ai_service",
			AssetClass: "network_service", Source: "network", Executable: codexExecutable,
			Details: map[string]string{"host": "api.deepseek.com"},
		},
		{
			ID: "node-repl", Name: "node-repl", AssetType: "config",
			Category: "mcp_server", Executable: nodeExecutable,
		},
	}
	enriched := store.EnrichAssetsWithNetworkEvidence(assets)
	byID := make(map[string]AssetSummary, len(enriched))
	totalRequests, totalBytes := 0, int64(0)
	for _, asset := range enriched {
		byID[asset.ID] = asset
		totalRequests += asset.NetworkRequests
		totalBytes += asset.NetworkBytes
	}
	chat := byID["chatgpt-desktop"]
	if chat.NetworkRequests != 1 || chat.NetworkBytes != 10 ||
		len(chat.ObservedDomains) != 1 || chat.ObservedDomains[0] != "chatgpt.com" {
		t.Fatalf("ChatGPT evidence = %#v", chat)
	}
	codex := byID["codex-cli"]
	if codex.NetworkRequests != 2 || codex.NetworkBytes != 50 ||
		len(codex.ObservedDomains) != 2 {
		t.Fatalf("Codex evidence should own direct and closest-child traffic: %#v", codex)
	}
	service := byID["network-ai:api.deepseek.com"]
	if service.NetworkRequests != 1 || service.NetworkBytes != 40 ||
		len(service.ObservedDomains) != 1 || service.ObservedDomains[0] != "api.deepseek.com" ||
		len(service.DomainObservations) != 1 || service.DomainObservations[0].Host != "api.deepseek.com" {
		t.Fatalf("network service inherited unrelated traffic: %#v", service)
	}
	mcp := byID["node-repl"]
	if mcp.NetworkRequests != 1 || mcp.NetworkBytes != 50 ||
		len(mcp.ObservedDomains) != 1 || mcp.ObservedDomains[0] != "node.example" {
		t.Fatalf("MCP config should own only its exact executable traffic: %#v", mcp)
	}
	if totalRequests != 5 || totalBytes != 150 {
		t.Fatalf("inventory totals duplicated sessions: requests=%d bytes=%d", totalRequests, totalBytes)
	}
}

func TestGuardRestartInterruptionsDoNotMarkProcessAsError(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	chrome := ProcessInfo{
		PID: 100, Name: "Google Chrome",
		Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}
	store.ReplaceRunningProcesses([]ProcessInfo{chrome}, time.Now().UTC())
	store.Begin(BeginOptions{ID: "interrupted", Mode: "pf_uid", Route: "direct", Process: chrome})
	store.End("interrupted", EndOptions{
		State: "closed", Route: "direct",
		Error: "interrupted: guard restarted while the session was active",
	})
	store.Begin(BeginOptions{ID: "recovered", Mode: "pf_uid", Route: "direct", Process: chrome})
	store.End("recovered", EndOptions{State: "closed", Route: "direct", StatusCode: 200})
	store.Begin(BeginOptions{
		ID: "unresolved", Mode: "explicit", Route: "direct",
		Process: ProcessInfo{AppID: "com.openai.codex"},
	})
	store.End("unresolved", EndOptions{State: "error", Route: "direct", Error: "dial failed"})

	processes := store.Snapshot(ResourceSnapshot{}).Processes
	if len(processes) != 1 {
		t.Fatalf("processes = %#v", processes)
	}
	process := processes[0]
	if process.Status == "error" || process.ErrorFlows != 0 || process.InterruptedFlows != 1 {
		t.Fatalf("restart interruption was reported as a network error: %#v", process)
	}
}

func TestProcessMatchesPolicyIDThroughAncestors(t *testing.T) {
	parent := ProcessInfo{Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
	child := ProcessInfo{
		Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Helper",
		Ancestors:  []ProcessInfo{parent},
	}
	policyID := processPolicyID(parent)
	if !ProcessMatchesPolicyID(policyID, child) {
		t.Fatal("child helper did not match its parent application policy")
	}
	if ProcessMatchesPolicyID(policyID, ProcessInfo{Executable: "/Applications/Other.app"}) {
		t.Fatal("unrelated process matched the application policy")
	}
}

func TestConfirmedAIMessageEnablesApplicationProtection(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{
		PID:        42,
		Name:       "Custom AI Client",
		Executable: "/Applications/Custom AI.app/Contents/MacOS/Custom AI",
		AppID:      "example.custom-ai",
	}
	store.Begin(BeginOptions{ID: "ai-flow", Mode: "local_mitm", Route: "direct", Process: process})
	store.SetClassification("ai-flow", "ai", "confirmed", "recognized AI message", []string{"schema"}, "local_ai_gateway")
	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Processes) != 1 || !snapshot.Processes[0].ProxyEnabled {
		t.Fatalf("recognized AI application was not enabled automatically: %#v", snapshot.Processes)
	}

	disabled := NewStore(1, time.Now(), "", "", "", "", nil)
	disabled.Begin(BeginOptions{ID: "manual-off", Mode: "local_mitm", Route: "direct", Process: process})
	policyID := processPolicyID(process)
	if err := disabled.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	disabled.SetClassification("manual-off", "ai", "confirmed", "recognized AI message", nil, "local_ai_gateway")
	if disabled.Snapshot(ResourceSnapshot{}).Processes[0].ProxyEnabled {
		t.Fatal("automatic discovery overrode an explicit user opt-out")
	}
}
