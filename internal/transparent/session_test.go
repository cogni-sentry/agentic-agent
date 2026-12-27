package transparent

import (
	"io"
	"net"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestBridgeSessionTTLClosesAllSockets(t *testing.T) {
	tracker := newBridgeSessionTracker(40 * time.Millisecond)
	sessionSocket, peerSocket := net.Pipe()
	defer peerSocket.Close()

	tracker.start("session")
	tracker.setScope("session", "/Applications/Test.app", bridgeRouteDirect)
	tracker.add("session", sessionSocket)
	_ = peerSocket.SetReadDeadline(time.Now().Add(time.Second))

	buffer := make([]byte, 1)
	if _, err := peerSocket.Read(buffer); err != io.EOF {
		t.Fatalf("session remained open after TTL: %v", err)
	}
	if got := tracker.expiredCount(); got != 1 {
		t.Fatalf("expired sessions = %d, want 1", got)
	}
	tracker.finish("session")
}

func TestRetainedBridgeSessionSurvivesOrdinaryMITMTTL(t *testing.T) {
	tracker := newBridgeSessionTracker(40 * time.Millisecond)
	sessionSocket, peerSocket := net.Pipe()
	defer peerSocket.Close()

	tracker.start("certificate-bypass")
	tracker.setScope(
		"certificate-bypass",
		"example-scope",
		bridgeRouteDirect,
	)
	tracker.retain("certificate-bypass")
	tracker.add("certificate-bypass", sessionSocket)

	_ = peerSocket.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if _, err := peerSocket.Read(make([]byte, 1)); err == nil {
		t.Fatal("retained session unexpectedly returned data")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("retained raw bypass session closed at MITM TTL: %v", err)
	}
	if got := tracker.expiredCount(); got != 0 {
		t.Fatalf("expired retained sessions = %d, want 0", got)
	}

	if !tracker.close("certificate-bypass") {
		t.Fatal("retained session could not be closed explicitly")
	}
	_ = peerSocket.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peerSocket.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("explicitly closed retained session = %v, want EOF", err)
	}
	tracker.finish("certificate-bypass")
}

func TestBridgeSessionRouteChangeKeepsEstablishedSessionOpen(t *testing.T) {
	tracker := newBridgeSessionTracker(time.Minute)
	directSocket, directPeer := net.Pipe()
	defer directPeer.Close()
	scope := sessionScopeKey(
		telemetry.ProcessInfo{Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"},
		"api.deepseek.com",
		"203.0.113.10:443",
	)

	tracker.start("direct")
	tracker.setScope("direct", scope, bridgeRouteDirect)
	tracker.add("direct", directSocket)

	tracker.start("gateway")
	tracker.setScope("gateway", scope, bridgeRouteGateway)
	_ = directPeer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	buffer := make([]byte, 1)
	if _, err := directPeer.Read(buffer); err == nil {
		t.Fatal("established session unexpectedly returned data")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("established direct session was interrupted by a route change: %v", err)
	}
	tracker.finish("direct")
	tracker.finish("gateway")
}

func TestBridgeSessionScopeSeparatesDomainsForSameApplication(t *testing.T) {
	tracker := newBridgeSessionTracker(time.Minute)
	deepSeekSocket, deepSeekPeer := net.Pipe()
	defer deepSeekPeer.Close()
	process := telemetry.ProcessInfo{
		Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
	}
	deepSeekScope := sessionScopeKey(process, "api.deepseek.com", "203.0.113.10:443")
	chatGPTScope := sessionScopeKey(process, "chatgpt.com", "203.0.113.11:443")

	tracker.start("deepseek")
	tracker.setScope("deepseek", deepSeekScope, bridgeRouteGateway)
	tracker.add("deepseek", deepSeekSocket)

	tracker.start("chatgpt")
	tracker.setScope("chatgpt", chatGPTScope, bridgeRouteDirect)
	_ = deepSeekPeer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := deepSeekPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("DeepSeek session was closed by a different domain")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("DeepSeek session read error = %v, want timeout", err)
	}

	tracker.finish("deepseek")
	tracker.finish("chatgpt")
}

func TestBridgeSessionScopeSeparatesUIDSForSameApplicationAndDomain(t *testing.T) {
	tracker := newBridgeSessionTracker(time.Minute)
	firstSocket, firstPeer := net.Pipe()
	defer firstPeer.Close()
	first := telemetry.ProcessInfo{
		UID:        501,
		Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}
	second := first
	second.UID = 502
	firstScope := sessionScopeKey(first, "chat.deepseek.com", "192.0.2.10:443")
	secondScope := sessionScopeKey(second, "chat.deepseek.com", "192.0.2.10:443")
	if firstScope == secondScope {
		t.Fatal("different UIDs shared one transparent session scope")
	}

	tracker.start("first")
	tracker.setScope("first", firstScope, bridgeRouteDirect)
	tracker.add("first", firstSocket)
	tracker.start("second")
	tracker.setScope("second", secondScope, bridgeRouteGateway)

	_ = firstPeer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := firstPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("session from another UID was closed")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("first UID session read error = %v, want timeout", err)
	}
	tracker.finish("first")
	tracker.finish("second")
}
