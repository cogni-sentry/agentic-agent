package transparent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestCertificateBypassForKnownApplicationIsDurableAndScoped(t *testing.T) {
	now := time.Unix(100, 0)
	bypass := NewCertificateBypass(time.Minute)
	bypass.now = func() time.Time { return now }
	appA := telemetry.ProcessInfo{AppID: "com.example.a", TeamID: "TEAM1"}
	appB := telemetry.ProcessInfo{AppID: "com.example.b", TeamID: "TEAM1"}

	bypass.Record(appA, "api.example.com")
	if !bypass.ShouldBypass(appA, "API.EXAMPLE.COM") {
		t.Fatal("recorded application and host were not bypassed")
	}
	if bypass.ShouldBypass(appB, "api.example.com") {
		t.Fatal("certificate rejection leaked to another application")
	}
	if bypass.ShouldBypass(appA, "other.example.com") {
		t.Fatal("certificate rejection leaked to another host")
	}
	now = now.Add(31 * 24 * time.Hour)
	if !bypass.ShouldBypass(appA, "api.example.com") {
		t.Fatal("known application evidence expired although the local authority did not change")
	}
	if !bypass.ShouldRetainSession(appA, "api.example.com") {
		t.Fatal("durable known application evidence did not retain the raw bypass session")
	}
	if bypass.ShouldRetainSession(appB, "api.example.com") {
		t.Fatal("raw bypass session retention leaked to another application")
	}
}

func TestDynamicTransportFallbackIsRuntimeScopedAndRecovers(t *testing.T) {
	now := time.Unix(100, 0)
	bypass := NewCertificateBypass(time.Hour)
	bypass.now = func() time.Time { return now }
	appA := telemetry.ProcessInfo{AppID: "com.example.meeting", TeamID: "TEAM1"}
	appB := telemetry.ProcessInfo{AppID: "com.example.other", TeamID: "TEAM1"}

	bypass.RecordDynamic(appA, "meet.example.com", 30*time.Second)
	if !bypass.ShouldBypass(appA, "MEET.EXAMPLE.COM:8443") {
		t.Fatal("dynamic transport fallback did not cover the application and target")
	}
	if !bypass.ShouldRetainSession(appA, "meet.example.com") {
		t.Fatal("dynamic fallback did not retain its raw transport session")
	}
	if bypass.ShouldBypass(appB, "meet.example.com") {
		t.Fatal("dynamic fallback leaked to another application")
	}
	if bypass.ShouldBypass(appA, "other.example.com") {
		t.Fatal("dynamic fallback leaked to another target")
	}

	now = now.Add(30 * time.Second)
	if bypass.ShouldBypass(appA, "meet.example.com") {
		t.Fatal("dynamic fallback did not automatically return to proxy inspection")
	}
	if bypass.ShouldRetainSession(appA, "meet.example.com") {
		t.Fatal("expired dynamic fallback still retained a raw session")
	}
}

func TestDynamicTransportFallbackWithoutTTLLastsForGuardProcessLifetime(t *testing.T) {
	now := time.Unix(100, 0)
	bypass := NewCertificateBypass(time.Hour)
	bypass.now = func() time.Time { return now }
	app := telemetry.ProcessInfo{AppID: "com.example.websocket", TeamID: "TEAM1"}

	bypass.RecordDynamic(app, "socket.example.com", 0)
	if !bypass.ShouldBypass(app, "socket.example.com:443") {
		t.Fatal("zero-TTL dynamic fallback did not apply immediately")
	}
	if !bypass.ShouldRetainSession(app, "socket.example.com") {
		t.Fatal("zero-TTL dynamic fallback did not retain its raw session")
	}
	now = now.Add(24 * time.Hour)
	if !bypass.ShouldBypass(app, "socket.example.com:443") ||
		!bypass.ShouldRetainSession(app, "socket.example.com") {
		t.Fatal("zero-TTL fallback expired inside the Guard process")
	}
	if NewCertificateBypass(time.Hour).ShouldBypass(app, "socket.example.com") {
		t.Fatal("runtime fallback persisted into a new Guard process")
	}
}

func TestCertificateRejectionCoalescesConcurrentSDKConnections(t *testing.T) {
	bypass := NewCertificateBypass(time.Minute)
	process := telemetry.ProcessInfo{AppID: "com.example.meeting", TeamID: "TEAM1"}
	if bypass.BypassBeforeInspection(process, "signal.example.com", time.Second) {
		t.Fatal("first observed connection bypassed without rejection evidence")
	}
	waiter := make(chan bool, 1)
	go func() {
		waiter <- bypass.BypassBeforeInspection(process, "signal.example.com", time.Second)
	}()
	time.Sleep(20 * time.Millisecond)
	bypass.Record(process, "signal.example.com")
	select {
	case got := <-waiter:
		if !got {
			t.Fatal("concurrent connection was not released after the first TLS rejection")
		}
	case <-time.After(time.Second):
		t.Fatal("concurrent connection was not coalesced with the rejection result")
	}
}

func TestCertificateBypassPendingLeaseIsScopedByIdentity(t *testing.T) {
	bypass := NewCertificateBypass(time.Minute)
	appA := telemetry.ProcessInfo{AppID: "com.example.a", TeamID: "TEAM1"}
	appB := telemetry.ProcessInfo{AppID: "com.example.b", TeamID: "TEAM2"}

	if bypass.BypassBeforeInspection(appA, "signal.example.com", time.Second) {
		t.Fatal("first observed app unexpectedly bypassed")
	}
	if bypass.BypassBeforeInspection(appB, "signal.example.com", time.Second) {
		t.Fatal("second observed app unexpectedly bypassed")
	}
	bypass.mu.Lock()
	pending := len(bypass.pending)
	bypass.mu.Unlock()
	if pending != 2 {
		t.Fatalf("pending leases = %d, want one per application identity", pending)
	}
}

func TestCertificateBypassPendingLeaseIsRemovedAfterWait(t *testing.T) {
	bypass := NewCertificateBypass(time.Minute)
	process := telemetry.ProcessInfo{AppID: "com.example.a", TeamID: "TEAM1"}
	if bypass.BypassBeforeInspection(process, "signal.example.com", time.Second) {
		t.Fatal("first observed connection unexpectedly bypassed")
	}
	started := time.Now()
	if bypass.BypassBeforeInspection(process, "signal.example.com", 30*time.Millisecond) {
		t.Fatal("expired inspection lease unexpectedly produced bypass evidence")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("lease waiter was not bounded: %s", elapsed)
	}
	bypass.mu.Lock()
	pending := len(bypass.pending)
	bypass.mu.Unlock()
	if pending != 0 {
		t.Fatalf("expired pending leases = %d, want 0", pending)
	}
}

func TestCertificateInspectionCompletionReleasesHostWaiters(t *testing.T) {
	bypass := NewCertificateBypass(time.Minute)
	app := telemetry.ProcessInfo{AppID: "com.example.a", TeamID: "TEAM1"}
	if bypass.BypassBeforeInspection(app, "signal.example.com", time.Second) {
		t.Fatal("first identified connection unexpectedly bypassed")
	}
	if bypass.BypassBeforeInspection(telemetry.ProcessInfo{}, "signal.example.com", time.Second) {
		t.Fatal("first unidentified connection unexpectedly bypassed")
	}
	bypass.InspectionSucceeded("signal.example.com")
	bypass.mu.Lock()
	pending := len(bypass.pending)
	bypass.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending leases after inspection completion = %d, want 0", pending)
	}
}

func TestCertificateBypassCacheHitReleasesOtherPendingLease(t *testing.T) {
	bypass := NewCertificateBypass(time.Minute)
	app := telemetry.ProcessInfo{AppID: "com.example.a", TeamID: "TEAM1"}
	bypass.Record(app, "signal.example.com")
	if bypass.BypassBeforeInspection(telemetry.ProcessInfo{}, "signal.example.com", time.Second) {
		t.Fatal("unidentified connection unexpectedly bypassed")
	}
	if !bypass.BypassBeforeInspection(app, "signal.example.com", time.Second) {
		t.Fatal("persisted application evidence did not bypass")
	}
	bypass.mu.Lock()
	pending := len(bypass.pending)
	bypass.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending leases after cache hit = %d, want 0", pending)
	}
}

func TestCertificateBypassIsPerApplicationAndTargetHost(t *testing.T) {
	now := time.Unix(1000, 0)
	bypass := NewCertificateBypass(30 * time.Minute)
	bypass.now = func() time.Time { return now }
	process := telemetry.ProcessInfo{AppID: "com.openai.codex.cli", TeamID: "TEAM1"}

	bypass.Record(process, "api.example.com")
	now = now.Add(20 * time.Minute)
	bypass.Record(process, "other.example.com")
	now = now.Add(15 * time.Minute)

	if !bypass.ShouldBypass(process, "api.example.com") {
		t.Fatal("known application domain evidence expired without authority rotation")
	}
	if !bypass.ShouldBypass(process, "other.example.com") {
		t.Fatal("expiring one domain affected another target of the same application")
	}
}

func TestCertificateBypassForKnownApplicationCoversTargetPorts(t *testing.T) {
	now := time.Unix(2000, 0)
	bypass := NewCertificateBypass(30 * time.Minute)
	bypass.now = func() time.Time { return now }
	process := telemetry.ProcessInfo{AppID: "com.example.network", TeamID: "TEAM1"}
	bypass.Record(process, "https://203.0.113.10:443/v1/request?token=discard")

	if !bypass.ShouldBypass(process, "203.0.113.10:443/other/uri?q=1") {
		t.Fatal("same application and IP:port with another URI was not matched")
	}
	if !bypass.ShouldBypass(process, "203.0.113.10:8443") {
		t.Fatal("known application certificate bypass did not cover another port of the same IP")
	}
	otherProcess := telemetry.ProcessInfo{AppID: "com.example.other", TeamID: "TEAM1"}
	if bypass.ShouldBypass(otherProcess, "203.0.113.10:443") {
		t.Fatal("certificate bypass leaked to another application")
	}
	bypass.Record(process, "https://API.EXAMPLE.COM:8443/v1/a")
	if !bypass.ShouldBypass(process, "api.example.com:8443/v1/b") {
		t.Fatal("URI variants were not normalized to the same application and target host")
	}
	if !bypass.ShouldBypass(process, "api.example.com:9443/v1/a") {
		t.Fatal("certificate bypass did not cover another port of the same host")
	}
}

func TestNetworkWideCaptureIdentityDoesNotShareCertificateBypass(t *testing.T) {
	bypass := NewCertificateBypass(time.Hour)
	doubao := telemetry.ProcessInfo{
		Name:       "Doubao.exe",
		Executable: `C:\Program Files\Doubao\Doubao.exe`,
		AppID:      protocol.NetworkWideAppID,
	}
	chrome := telemetry.ProcessInfo{
		Name:       "chrome.exe",
		Executable: `C:\Program Files\Google\Chrome\Application\chrome.exe`,
		AppID:      protocol.NetworkWideAppID,
	}

	bypass.Record(doubao, "api.example.test")
	if !bypass.ShouldBypass(doubao, "api.example.test") {
		t.Fatal("the rejecting application was not bypassed")
	}
	if bypass.ShouldBypass(chrome, "api.example.test") {
		t.Fatal("certificate rejection leaked through the network-wide capture identity")
	}
}

func TestKnownApplicationRejectionDoesNotCreateHostWideFallback(t *testing.T) {
	bypass := NewCertificateBypass(time.Hour)
	bypass.Record(telemetry.ProcessInfo{
		Name:       "Doubao.exe",
		Executable: `C:\Program Files\Doubao\Doubao.exe`,
		AppID:      protocol.NetworkWideAppID,
	}, "api.example.test")
	if bypass.ShouldBypass(telemetry.ProcessInfo{}, "api.example.test") {
		t.Fatal("an identified application rejection leaked to an unidentified process")
	}
}

func TestLegacyNetworkWideBypassEntriesAreDroppedAndRewritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate-bypass-state.json")
	now := time.Now()
	state := certificateBypassState{
		AuthorityFingerprint: "authority",
		Entries: map[string]time.Time{
		protocol.NetworkWideAppID + "\x00api.example.test":        now.Add(time.Hour),
			`c:\program files\chrome\chrome.exe` + "\x00github.com": now.Add(time.Hour),
		},
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	bypass := LoadCertificateBypassForAuthority(time.Hour, path, "authority")
	if got := bypass.ShouldBypass(telemetry.ProcessInfo{}, "api.example.test"); got {
		t.Fatal("legacy network-wide bypass survived reload")
	}
	reloaded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(reloaded), protocol.NetworkWideAppID) {
		t.Fatalf("legacy network-wide key was not removed from disk: %s", reloaded)
	}
	if !strings.Contains(string(reloaded), "github.com") {
		t.Fatalf("scoped bypass entry was discarded: %s", reloaded)
	}
}

func TestLegacyScopedEvidenceMigratesToDurableAuthorityEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate-bypass-state.json")
	process := telemetry.ProcessInfo{
		AppID: "com.example.control", TeamID: "EXAMPLETEAM",
	}
	key := certificateBypassKey(process, "vpn.example.test")
	state := certificateBypassState{
		AuthorityFingerprint: "authority",
		Entries: map[string]time.Time{
			key: time.Now().Add(-time.Hour),
		},
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	bypass := LoadCertificateBypassForAuthority(time.Minute, path, "authority")
	if !bypass.ShouldBypass(process, "vpn.example.test") {
		t.Fatal("legacy scoped evidence was discarded for the same authority")
	}
	if !bypass.ShouldRetainSession(process, "vpn.example.test") {
		t.Fatal("migrated legacy evidence did not retain a raw bypass session")
	}
	reloaded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var migrated certificateBypassState
	if err := json.Unmarshal(reloaded, &migrated); err != nil {
		t.Fatal(err)
	}
	if expires, ok := migrated.PersistentEntries[key]; !ok || !expires.IsZero() {
		t.Fatalf("legacy scoped entry was not migrated as durable: %#v", migrated.PersistentEntries)
	}
	if len(migrated.Entries) != 0 {
		t.Fatalf("legacy expiring entries were not removed: %#v", migrated.Entries)
	}
}

func TestLegacyPersistentEntriesWithoutExpiryRemainDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate-bypass-state.json")
	process := telemetry.ProcessInfo{
		AppID: "com.openai.codex.cli", TeamID: "TEAM1",
	}
	key := certificateBypassKey(process, "api.deepseek.com")
	state := certificateBypassState{
		AuthorityFingerprint: "authority",
		PersistentEntries: map[string]time.Time{
			key: {},
		},
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	bypass := LoadCertificateBypassForAuthority(30*time.Minute, path, "authority")
	if !bypass.ShouldBypass(process, "api.deepseek.com") {
		t.Fatal("legacy timestamp-less persistent evidence was discarded for the same authority")
	}
}

func TestAcceptedMITMHandshakeReleasesConcurrentConnections(t *testing.T) {
	bypass := NewCertificateBypass(time.Minute)
	process := telemetry.ProcessInfo{AppID: "com.example.normal"}
	if bypass.BypassBeforeInspection(process, "api.example.com", time.Second) {
		t.Fatal("first connection bypassed without rejection evidence")
	}
	waiter := make(chan bool, 1)
	go func() {
		waiter <- bypass.BypassBeforeInspection(process, "api.example.com", time.Second)
	}()
	time.Sleep(20 * time.Millisecond)
	started := time.Now()
	bypass.InspectionSucceeded("api.example.com")
	select {
	case got := <-waiter:
		if got {
			t.Fatal("successful MITM handshake unexpectedly created a bypass")
		}
		if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
			t.Fatalf("accepted handshake release took %s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted MITM handshake did not release concurrent connection")
	}
}

func TestCertificateBypassPersistsOnlyScopedEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate-bypass-state.json")
	first := LoadCertificateBypass(time.Hour, path)
	known := telemetry.ProcessInfo{
		AppID: "com.example.meeting", TeamID: "TEAM1",
	}
	first.Record(known, "signal.example.com")
	if first.ShouldBypass(telemetry.ProcessInfo{}, "signal.example.com") {
		t.Fatal("known application rejection leaked to an unidentified process")
	}
	other := telemetry.ProcessInfo{AppID: "com.example.other", TeamID: "TEAM2"}
	if first.ShouldBypass(other, "signal.example.com") {
		t.Fatal("rejection evidence leaked to an unrelated identified application")
	}

	restored := LoadCertificateBypass(time.Hour, path)
	if !restored.ShouldBypass(known, "signal.example.com") {
		t.Fatal("learned certificate rejection was not restored across restart")
	}
	if restored.ShouldBypass(telemetry.ProcessInfo{}, "signal.example.com") {
		t.Fatal("host-wide fallback survived restart without a process identity")
	}
}

func TestCertificateBypassIsBoundToTheLocalAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate-bypass-state.json")
	first := LoadCertificateBypassForAuthority(time.Hour, path, "authority-one")
	known := telemetry.ProcessInfo{AppID: "com.apple.Safari"}
	first.Record(known, "chat.deepseek.com")

	sameAuthority := LoadCertificateBypassForAuthority(time.Hour, path, "authority-one")
	if !sameAuthority.ShouldBypass(known, "chat.deepseek.com") {
		t.Fatal("rejection cache was not restored for the same local authority")
	}
	rotated := LoadCertificateBypassForAuthority(time.Hour, path, "authority-two")
	if rotated.ShouldBypass(known, "chat.deepseek.com") {
		t.Fatal("rejection cache survived local authority rotation")
	}
}

func TestUnknownIdentityBypassUsesShortInMemoryFallback(t *testing.T) {
	now := time.Unix(100, 0)
	bypass := NewCertificateBypass(time.Hour)
	bypass.now = func() time.Time { return now }
	bypass.Record(telemetry.ProcessInfo{}, "chat.deepseek.com")
	if !bypass.ShouldBypass(telemetry.ProcessInfo{}, "chat.deepseek.com") {
		t.Fatal("unknown client did not receive the short reconnect fallback")
	}
	now = now.Add(unknownIdentityBypassTTL)
	if bypass.ShouldBypass(telemetry.ProcessInfo{}, "chat.deepseek.com") {
		t.Fatal("unknown identity fallback outlived its short reconnect window")
	}
	placeholder := telemetry.ProcessInfo{AppID: protocol.NetworkWideAppID}
	now = now.Add(time.Minute)
	bypass.Record(placeholder, "placeholder.example.com")
	if !bypass.ShouldBypass(placeholder, "placeholder.example.com") {
		t.Fatal("network-wide placeholder did not receive the short reconnect fallback")
	}
	now = now.Add(unknownIdentityBypassTTL)
	if bypass.ShouldBypass(placeholder, "placeholder.example.com") {
		t.Fatal("network-wide placeholder fallback outlived its short reconnect window")
	}
}
