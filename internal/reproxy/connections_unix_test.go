//go:build darwin

package reproxy

import "testing"

func TestParseConnections(t *testing.T) {
	output := "p123\ncGoogle Chrome Helper\nu501\nf9\nn192.0.2.10:50000->198.51.100.20:443\n" +
		"p124\ncunrelated\nu501\nf4\nn192.0.2.10:50001->198.51.100.20:22\n"
	connections := parseConnections(output, []int{80, 443}, nil)
	if len(connections) != 1 {
		t.Fatalf("connections = %#v", connections)
	}
	got := connections[0]
	if got.PID != 123 || got.UID != 501 ||
		got.Local != "192.0.2.10:50000" ||
		got.Remote != "198.51.100.20:443" {
		t.Fatalf("connection = %#v", got)
	}
}

func TestParseConnectionsHonorsExcludedPorts(t *testing.T) {
	output := "p123\ncloader\nu501\nf9\nn192.0.2.10:50000->198.51.100.20:443\n" +
		"p123\ncloader\nu501\nf10\nn192.0.2.10:50001->198.51.100.20:8443\n"
	connections := parseConnections(output, nil, []int{443})
	if len(connections) != 1 || connections[0].Remote != "198.51.100.20:8443" {
		t.Fatalf("connections = %#v, want only port 8443", connections)
	}
}

func TestDarwinConnectionEstablishedUsesKernelTCPState(t *testing.T) {
	target := connection{
		Local:  "[2409:8a62:3ea:55a2:682a:18d7:a73a:b28d]:57737",
		Remote: "[2a03:2880:f10a:83:face:b00c:0:25de]:443",
	}
	lastAck := "tcp6 0 0 2409:8a62:3ea:55.57737 2a03:2880:f10a:8.443 LAST_ACK 72 256"
	if darwinConnectionEstablished(lastAck, target) {
		t.Fatal("LAST_ACK connection was treated as established")
	}
	established := "tcp6 0 0 2409:8a62:3ea:55.57737 2a03:2880:f10a:8.443 ESTABLISHED 72 256"
	if !darwinConnectionEstablished(established, target) {
		t.Fatal("ESTABLISHED connection was not detected")
	}
}
