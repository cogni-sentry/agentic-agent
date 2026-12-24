//go:build darwin

package pfuid

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestPFNatLookIPv4Destination(t *testing.T) {
	lookup := pfNatLook{af: syscall.AF_INET}
	copy(lookup.rdaddr[:4], []byte{127, 0, 0, 1})
	setPFNatLookPort(&lookup.rdxport, 7890)

	got, err := natLookDestination(lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddrPort("127.0.0.1:7890")
	if got != want {
		t.Fatalf("destination = %s, want %s", got, want)
	}
}

func TestPFNatLookIPv6Destination(t *testing.T) {
	lookup := pfNatLook{af: syscall.AF_INET6}
	address := netip.MustParseAddr("2001:db8::1").As16()
	copy(lookup.rdaddr[:], address[:])
	setPFNatLookPort(&lookup.rdxport, 443)

	got, err := natLookDestination(lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddrPort("[2001:db8::1]:443")
	if got != want {
		t.Fatalf("destination = %s, want %s", got, want)
	}
}

func TestPFNatLookReturnsOriginalSourceBeforeSourceNAT(t *testing.T) {
	lookup := pfNatLook{af: syscall.AF_INET}
	copy(lookup.rsaddr[:4], []byte{10, 20, 30, 40})
	setPFNatLookPort(&lookup.rsxport, 54321)
	copy(lookup.rdaddr[:4], []byte{203, 0, 113, 20})
	setPFNatLookPort(&lookup.rdxport, 443)

	source, err := natLookSource(lookup)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddrPort("10.20.30.40:54321"); source != want {
		t.Fatalf("source = %s, want %s", source, want)
	}
	destination, err := natLookDestination(lookup)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddrPort("203.0.113.20:443"); destination != want {
		t.Fatalf("destination = %s, want %s", destination, want)
	}
}

func TestPFNatLookPortsUseNativeEndian(t *testing.T) {
	ports := [4]byte{}
	for _, port := range []int{1, 443, 7890, 65535} {
		if got := pfNatLookPort(pfNatLookXport(port)); got != uint16(port) {
			t.Fatalf("port round trip = %d, want %d", got, port)
		}
	}
	setPFNatLookPort(&ports, 7890)
	if got := pfNatLookPort(ports); got != 7890 {
		t.Fatalf("native port = %d, want 7890", got)
	}
}

func pfNatLookXport(port int) [4]byte {
	var value [4]byte
	setPFNatLookPort(&value, port)
	return value
}

func TestPFNatLookRejectsTransparentListenerAsDestination(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("127.0.0.2").To4(), Port: 28082}
	if !isRedirectListenerSelf(local, "127.0.0.2:28082") {
		t.Fatal("listener self destination was not rejected")
	}
	if isRedirectListenerSelf(local, "127.0.0.2:443") {
		t.Fatal("distinct destination was rejected")
	}
}
