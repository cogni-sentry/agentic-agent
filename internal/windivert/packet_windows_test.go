//go:build windows

package windivert

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseAndReflectIPv4TCP(t *testing.T) {
	packet := make([]byte, 40)
	packet[0] = 0x45
	packet[8] = 64
	packet[9] = 6
	copy(packet[12:16], netip.MustParseAddr("192.0.2.10").AsSlice())
	copy(packet[16:20], netip.MustParseAddr("198.51.100.20").AsSlice())
	binary.BigEndian.PutUint16(packet[20:22], 54321)
	binary.BigEndian.PutUint16(packet[22:24], 443)
	packet[32] = 0x50

	decoded, err := ParseTCP(packet)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Source.String() != "192.0.2.10" ||
		decoded.Dest.String() != "198.51.100.20" ||
		decoded.SourcePort != 54321 || decoded.DestPort != 443 {
		t.Fatalf("unexpected tuple: %#v", decoded)
	}
	address := Address{Flags: flagOutbound}
	if err := ReflectToProxy(packet, 18082, &address); err != nil {
		t.Fatal(err)
	}
	if address.Outbound() {
		t.Fatal("reflected packet remained outbound")
	}
	if got := netip.AddrFrom4([4]byte(packet[12:16])); got.String() != "198.51.100.20" {
		t.Fatalf("source = %s", got)
	}
	if got := binary.BigEndian.Uint16(packet[22:24]); got != 18082 {
		t.Fatalf("destination port = %d", got)
	}
	if err := ReflectFromProxy(packet, 443, &address); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(packet[20:22]); got != 443 {
		t.Fatalf("restored source port = %d", got)
	}
}

func TestParseAndReflectIPv6TCPWithDestinationHeader(t *testing.T) {
	packet := make([]byte, 68)
	packet[0] = 0x60
	packet[6] = 60
	copy(packet[8:24], netip.MustParseAddr("2001:db8::10").AsSlice())
	copy(packet[24:40], netip.MustParseAddr("2001:db8::20").AsSlice())
	packet[40] = 6
	packet[41] = 0
	binary.BigEndian.PutUint16(packet[48:50], 50000)
	binary.BigEndian.PutUint16(packet[50:52], 8443)
	packet[60] = 0x50

	decoded, err := ParseTCP(packet)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.IPv6 || decoded.SourcePort != 50000 || decoded.DestPort != 8443 {
		t.Fatalf("unexpected tuple: %#v", decoded)
	}
	address := Address{Flags: flagOutbound | flagIPv6}
	if err := ReflectToProxy(packet, 18082, &address); err != nil {
		t.Fatal(err)
	}
	if got := netip.AddrFrom16([16]byte(packet[8:24])); got.String() != "2001:db8::20" {
		t.Fatalf("source = %s", got)
	}
	if got := binary.BigEndian.Uint16(packet[decoded.TCPOffset+2 : decoded.TCPOffset+4]); got != 18082 {
		t.Fatalf("destination port = %d", got)
	}
}
