package windivert

import (
	"encoding/binary"
	"errors"
)

const (
	ipProtocolICMP    = 1
	ipProtocolICMPv6  = 58
	icmpPortUnreach   = 3
	icmpv6PortUnreach = 4
)

// BuildICMPPortUnreachable returns a complete inbound IP packet that tells the
// local sender that UDP/443 is unreachable. The quoted original packet follows
// RFC 792 for IPv4 and RFC 4443 for IPv6, including the transport header and
// the first eight bytes of data.
func BuildICMPPortUnreachable(packet []byte) ([]byte, error) {
	if len(packet) < 20 {
		return nil, errors.New("packet is shorter than an IPv4 header")
	}
	switch packet[0] >> 4 {
	case 4:
		return buildICMPv4PortUnreachable(packet)
	case 6:
		return buildICMPv6PortUnreachable(packet)
	default:
		return nil, errors.New("packet is not IPv4 or IPv6")
	}
}

func buildICMPv4PortUnreachable(packet []byte) ([]byte, error) {
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || headerLength+8 > len(packet) || packet[9] != 17 {
		return nil, errors.New("packet is not IPv4/UDP")
	}
	quoteLength := headerLength + 16
	if quoteLength > len(packet) {
		quoteLength = len(packet)
	}
	response := make([]byte, 20+8+quoteLength)
	response[0] = 0x45
	binary.BigEndian.PutUint16(
		response[2:4], uint16(len(response)),
	)
	binary.BigEndian.PutUint16(response[6:8], 0x4000)
	response[8] = 64
	response[9] = ipProtocolICMP
	copy(response[12:16], packet[16:20])
	copy(response[16:20], packet[12:16])
	binary.BigEndian.PutUint16(response[10:12], checksum16(response[:20]))

	icmp := response[20:]
	icmp[0] = icmpPortUnreach
	icmp[1] = icmpPortUnreach
	copy(icmp[8:], packet[:quoteLength])
	binary.BigEndian.PutUint16(icmp[2:4], checksum16(icmp))
	return response, nil
}

func buildICMPv6PortUnreachable(packet []byte) ([]byte, error) {
	if len(packet) < 48 {
		return nil, errors.New("packet is shorter than an IPv6/UDP header")
	}
	const maxIPv6Quote = 1232
	quoteLength := len(packet)
	if quoteLength > maxIPv6Quote {
		quoteLength = maxIPv6Quote
	}
	response := make([]byte, 40+8+quoteLength)
	response[0] = 0x60
	binary.BigEndian.PutUint16(response[4:6], uint16(8+quoteLength))
	response[6] = ipProtocolICMPv6
	response[7] = 64
	copy(response[8:24], packet[24:40])
	copy(response[24:40], packet[8:24])

	icmp := response[40:]
	icmp[0] = 1
	icmp[1] = icmpv6PortUnreach
	copy(icmp[8:], packet[:quoteLength])
	pseudo := make([]byte, 40+len(icmp))
	copy(pseudo[0:16], response[8:24])
	copy(pseudo[16:32], response[24:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(icmp)))
	pseudo[39] = ipProtocolICMPv6
	copy(pseudo[40:], icmp)
	binary.BigEndian.PutUint16(icmp[2:4], checksum16(pseudo))
	return response, nil
}

func checksum16(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
