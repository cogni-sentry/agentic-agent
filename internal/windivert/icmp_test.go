package windivert

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestBuildICMPv4PortUnreachableQuotesUDPPacket(t *testing.T) {
	packet := testIPv4UDP(
		netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("203.0.113.9"),
		53572, 443, []byte("quic-test"),
	)
	response, err := BuildICMPPortUnreachable(packet)
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != 20+8+20+8+8 {
		t.Fatalf("response length = %d", len(response))
	}
	if response[0]>>4 != 4 || response[9] != ipProtocolICMP ||
		response[20] != 3 || response[21] != 3 {
		t.Fatalf("unexpected ICMPv4 header: %x", response)
	}
	if got := netip.AddrFrom4([4]byte(response[12:16])); got.String() != "203.0.113.9" {
		t.Fatalf("ICMPv4 source = %s", got)
	}
	if got := netip.AddrFrom4([4]byte(response[16:20])); got.String() != "10.0.0.8" {
		t.Fatalf("ICMPv4 destination = %s", got)
	}
	if checksum16(response[:20]) != 0 || checksum16(response[20:]) != 0 {
		t.Fatal("ICMPv4 response contains an invalid checksum")
	}
}

func TestBuildICMPv6PortUnreachableQuotesUDPPacket(t *testing.T) {
	source := netip.MustParseAddr("2001:db8::8")
	dest := netip.MustParseAddr("2001:db8::9")
	packet := make([]byte, 40+8+9)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], 17)
	packet[6] = 17
	packet[7] = 64
	copy(packet[8:24], source.AsSlice())
	copy(packet[24:40], dest.AsSlice())
	binary.BigEndian.PutUint16(packet[40:42], 53572)
	binary.BigEndian.PutUint16(packet[42:44], 443)
	binary.BigEndian.PutUint16(packet[44:46], 17)
	copy(packet[48:], []byte("quic-test"))

	response, err := BuildICMPPortUnreachable(packet)
	if err != nil {
		t.Fatal(err)
	}
	if response[0]>>4 != 6 || response[6] != ipProtocolICMPv6 ||
		response[40] != 1 || response[41] != 4 {
		t.Fatalf("unexpected ICMPv6 header: %x", response)
	}
	if got := netip.AddrFrom16([16]byte(response[8:24])); got != dest {
		t.Fatalf("ICMPv6 source = %s", got)
	}
	if got := netip.AddrFrom16([16]byte(response[24:40])); got != source {
		t.Fatalf("ICMPv6 destination = %s", got)
	}
}

func testIPv4UDP(
	source, destination netip.Addr,
	sourcePort, destinationPort uint16,
	payload []byte,
) []byte {
	source4 := source.As4()
	dest4 := destination.As4()
	packet := make([]byte, 20+8+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], source4[:])
	copy(packet[16:20], dest4[:])
	binary.BigEndian.PutUint16(packet[20:22], sourcePort)
	binary.BigEndian.PutUint16(packet[22:24], destinationPort)
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}
