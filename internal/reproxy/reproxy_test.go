package reproxy

import "testing"

func TestNormalizePorts(t *testing.T) {
	ports, err := normalizePorts([]int{443, 80, 443})
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || ports[0] != 80 || ports[1] != 443 {
		t.Fatalf("ports = %#v", ports)
	}
	if _, err := normalizePorts([]int{8443}); err == nil {
		t.Fatal("unsupported port was accepted")
	}
}

func TestAllPortModeIncludesNonLoopbackTCPOnly(t *testing.T) {
	if !portAllowed("192.0.2.10:8443", nil) {
		t.Fatal("non-HTTP established TCP connection was excluded")
	}
	if portAllowed("127.0.0.1:18849", nil) {
		t.Fatal("loopback Guard ingress connection was selected for reset")
	}
	if portAllowed("[::1]:18849", nil) {
		t.Fatal("IPv6 loopback Guard ingress connection was selected for reset")
	}
}

func TestNetworkServiceCommand(t *testing.T) {
	if !isNetworkServiceCommand(
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome Helper --type=utility --utility-sub-type=network.mojom.NetworkService",
	) {
		t.Fatal("Chromium network service was not recognized")
	}
	if isNetworkServiceCommand("/bin/sleep 10") {
		t.Fatal("unrelated process was recognized as a network service")
	}
	if !isNetworkServiceCommand(
		"/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
	) {
		t.Fatal("Safari WebKit network process was not recognized")
	}
}

func TestExcludedPorts(t *testing.T) {
	ports, err := normalizeExcludedPorts([]int{443, 22, 443})
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || ports[0] != 22 || ports[1] != 443 {
		t.Fatalf("excluded ports = %#v", ports)
	}
	if connectionPortAllowed("203.0.113.10:22", nil, ports) {
		t.Fatal("excluded SSH port was selected")
	}
	if !connectionPortAllowed("203.0.113.10:8443", nil, ports) {
		t.Fatal("non-excluded port was not selected")
	}
	if _, err := normalizeExcludedPorts([]int{70000}); err == nil {
		t.Fatal("out-of-range excluded port was accepted")
	}
}
