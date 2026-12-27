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

func TestCertificateBypassIsScopedAndPersistsForKnownApplication(t *testing.T) {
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
	now = now.Add(30 * 24 * time.Hour)
	if !bypass.ShouldBypass(appA, "api.example.com") {
		t.Fatal("known application evidence expired at the old fixed TTL")
	}
	if !bypass.ShouldRetainSession(appA, "api.example.com") {
		t.Fatal("known application evidence did not protect its raw bypass session")
	}
	if bypass.ShouldRetainSession(appB, "api.example.com") {
		t.Fatal("raw bypass session retention leaked to another application")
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

	bypass.Record(doubao, "www.doubao.com")
	if !bypass.ShouldBypass(doubao, "www.doubao.com") {
		t.Fatal("the rejecting application was not bypassed")
	}
	if bypass.ShouldBypass(chrome, "www.doubao.com") {
		t.Fatal("certificate rejection leaked through the network-wide capture identity")
	}
}

func TestKnownApplicationRejectionDoesNotCreateHostWideFallback(t *testing.T) {
	bypass := NewCertificateBypass(time.Hour)
	bypass.Record(telemetry.ProcessInfo{
		Name:       "Doubao.exe",
		Executable: `C:\Program Files\Doubao\Doubao.exe`,
		AppID:      protocol.NetworkWideAppID,
	}, "www.doubao.com")
	if bypass.ShouldBypass(telemetry.ProcessInfo{}, "www.doubao.com") {
		t.Fatal("an identified application rejection leaked to an unidentified process")
	}
}

func TestLegacyNetworkWideBypassEntriesAreDroppedAndRewritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate-bypass-state.json")
	now := time.Now()
	state := certificateBypassState{
		AuthorityFingerprint: "authority",
		Entries: map[string]time.Time{
			protocol.NetworkWideAppID + "\x00www.doubao.com":        now.Add(time.Hour),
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
	if got := bypass.ShouldBypass(telemetry.ProcessInfo{}, "www.doubao.com"); got {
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

func TestLegacyScopedEvidenceMigratesPastOldTTL(t *testing.T) {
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
		t.Fatal("legacy scoped evidence was discarded during migration")
	}
	if !bypass.ShouldRetainSession(process, "vpn.example.test") {
		t.Fatal("migrated evidence did not protect raw bypass sessions")
	}
	reloaded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var migrated certificateBypassState
	if err := json.Unmarshal(reloaded, &migrated); err != nil {
		t.Fatal(err)
	}
	if _, ok := migrated.PersistentEntries[key]; !ok {
		t.Fatalf("migrated persistent entries = %#v", migrated.PersistentEntries)
	}
	if len(migrated.Entries) != 0 {
		t.Fatalf("legacy expiring entries were not removed: %#v", migrated.Entries)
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
