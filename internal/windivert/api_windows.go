//go:build windows

// Package windivert provides the small Windows adapter needed by Guard's
// transparent network bridge. It deliberately uses the stable WinDivert C ABI
// instead of CGO so the agent can be cross-built with the normal Go toolchain.
package windivert

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	layerNetwork = 0

	flagOutbound = 1 << 17
	flagIPv6     = 1 << 20

	// WinDivert's maximum packet size is an IPv6 header plus a 64 KiB payload.
	MaxPacketSize = 40 + 0xFFFF

	invalidHandle = ^uintptr(0)
)

// Address mirrors WINDIVERT_ADDRESS for the network layer. Its union is kept
// as an opaque 64-byte area because Guard only needs the direction and address
// family bits.
type Address struct {
	Timestamp int64
	Flags     uint32
	Reserved2 uint32
	Data      [64]byte
}

func (address *Address) Outbound() bool {
	return address != nil && address.Flags&flagOutbound != 0
}

func (address *Address) IPv6() bool {
	return address != nil && address.Flags&flagIPv6 != 0
}

func (address *Address) setInbound() {
	if address != nil {
		address.Flags &^= flagOutbound
	}
}

func (address *Address) Loopback() bool {
	return address != nil && address.Flags&(1<<18) != 0
}

// Packet is the TCP tuple and header location decoded from one IP packet.
type Packet struct {
	IPv6       bool
	Source     netip.Addr
	Dest       netip.Addr
	SourcePort uint16
	DestPort   uint16
	TCPOffset  int
}

// ParseTCP decodes an IPv4 or IPv6 packet carrying an unfragmented TCP segment.
// Packets with a non-initial fragment are rejected because they do not contain
// the TCP header needed for the reflection decision.
func ParseTCP(packet []byte) (Packet, error) {
	if len(packet) < 20 {
		return Packet{}, errors.New("packet is shorter than an IPv4 header")
	}
	switch packet[0] >> 4 {
	case 4:
		return parseIPv4TCP(packet)
	case 6:
		return parseIPv6TCP(packet)
	default:
		return Packet{}, errors.New("packet is not IPv4 or IPv6")
	}
}

// ParseUDP decodes an IPv4 or IPv6 packet carrying an unfragmented UDP
// datagram. Packet.TCPOffset is reused as the transport-header offset.
func ParseUDP(packet []byte) (Packet, error) {
	if len(packet) < 20 {
		return Packet{}, errors.New("packet is shorter than an IPv4 header")
	}
	switch packet[0] >> 4 {
	case 4:
		headerLength := int(packet[0]&0x0f) * 4
		if headerLength < 20 || len(packet) < headerLength+8 || packet[9] != 17 {
			return Packet{}, errors.New("packet is not IPv4/UDP")
		}
		if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return Packet{}, errors.New("fragmented UDP packet cannot be reflected")
		}
		return Packet{
			Source:     netip.AddrFrom4([4]byte(packet[12:16])),
			Dest:       netip.AddrFrom4([4]byte(packet[16:20])),
			SourcePort: binary.BigEndian.Uint16(packet[headerLength : headerLength+2]),
			DestPort:   binary.BigEndian.Uint16(packet[headerLength+2 : headerLength+4]),
			TCPOffset:  headerLength,
		}, nil
	case 6:
		return parseIPv6UDP(packet)
	default:
		return Packet{}, errors.New("packet is not IPv4 or IPv6")
	}
}

// RejectUDPWithICMP builds the inbound ICMP port-unreachable response that
// causes a connected UDP socket to fail promptly and lets the application
// retry its HTTPS operation over TCP/TLS.
func RejectUDPWithICMP(packet []byte, address *Address) ([]byte, error) {
	decoded, err := ParseUDP(packet)
	if err != nil {
		return nil, err
	}
	if decoded.DestPort != 443 {
		return nil, errors.New("ICMP rejection is limited to UDP/443")
	}
	response, err := BuildICMPPortUnreachable(packet)
	if err != nil {
		return nil, err
	}
	if address != nil {
		address.setInbound()
		if decoded.IPv6 {
			address.Flags |= flagIPv6
		} else {
			address.Flags &^= flagIPv6
		}
	}
	return response, nil
}

func parseIPv6UDP(packet []byte) (Packet, error) {
	if len(packet) < 48 {
		return Packet{}, errors.New("packet is shorter than an IPv6/UDP header")
	}
	nextHeader := packet[6]
	offset := 40
	for {
		switch nextHeader {
		case 0, 43, 44, 60:
			if len(packet) < offset+8 {
				return Packet{}, errors.New("truncated IPv6 extension header")
			}
			if nextHeader == 44 && binary.BigEndian.Uint16(packet[offset+2:offset+4])&0xfff8 != 0 {
				return Packet{}, errors.New("fragmented UDP packet cannot be reflected")
			}
			length := int(packet[offset+1])*8 + 8
			nextHeader = packet[offset]
			offset += length
		case 51:
			if len(packet) < offset+8 {
				return Packet{}, errors.New("truncated IPv6 authentication header")
			}
			length := (int(packet[offset+1]) + 2) * 4
			nextHeader = packet[offset]
			offset += length
		default:
			if nextHeader != 17 || len(packet) < offset+8 {
				return Packet{}, errors.New("packet is not IPv6/UDP")
			}
			return Packet{
				IPv6:       true,
				Source:     netip.AddrFrom16([16]byte(packet[8:24])),
				Dest:       netip.AddrFrom16([16]byte(packet[24:40])),
				SourcePort: binary.BigEndian.Uint16(packet[offset : offset+2]),
				DestPort:   binary.BigEndian.Uint16(packet[offset+2 : offset+4]),
				TCPOffset:  offset,
			}, nil
		}
	}
}

func parseIPv4TCP(packet []byte) (Packet, error) {
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || len(packet) < headerLength+20 {
		return Packet{}, errors.New("invalid IPv4/TCP header length")
	}
	if packet[9] != 6 {
		return Packet{}, errors.New("packet is not TCP")
	}
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if fragment&0x1fff != 0 {
		return Packet{}, errors.New("fragmented TCP packet cannot be reflected")
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	dest := netip.AddrFrom4([4]byte(packet[16:20]))
	return Packet{
		Source:     source,
		Dest:       dest,
		SourcePort: binary.BigEndian.Uint16(packet[headerLength : headerLength+2]),
		DestPort:   binary.BigEndian.Uint16(packet[headerLength+2 : headerLength+4]),
		TCPOffset:  headerLength,
	}, nil
}

func parseIPv6TCP(packet []byte) (Packet, error) {
	if len(packet) < 40 {
		return Packet{}, errors.New("packet is shorter than an IPv6 header")
	}
	source := netip.AddrFrom16([16]byte(packet[8:24]))
	dest := netip.AddrFrom16([16]byte(packet[24:40]))
	nextHeader := packet[6]
	offset := 40
	// Walk the extension headers defined by RFC 8200. Authentication headers
	// use 32-bit length units; all others use 8-bit length units.
	for {
		switch nextHeader {
		case 0, 43, 44, 60:
			if len(packet) < offset+8 {
				return Packet{}, errors.New("truncated IPv6 extension header")
			}
			length := int(packet[offset+1])*8 + 8
			nextHeader = packet[offset]
			offset += length
		case 51:
			if len(packet) < offset+8 {
				return Packet{}, errors.New("truncated IPv6 authentication header")
			}
			length := (int(packet[offset+1]) + 2) * 4
			nextHeader = packet[offset]
			offset += length
		default:
			if nextHeader != 6 {
				return Packet{}, errors.New("packet is not TCP")
			}
			if len(packet) < offset+20 || offset < 40 {
				return Packet{}, errors.New("invalid IPv6/TCP header length")
			}
			return Packet{
				IPv6:       true,
				Source:     source,
				Dest:       dest,
				SourcePort: binary.BigEndian.Uint16(packet[offset : offset+2]),
				DestPort:   binary.BigEndian.Uint16(packet[offset+2 : offset+4]),
				TCPOffset:  offset,
			}, nil
		}
	}
}

// ReflectToProxy turns an outbound client packet into an inbound packet whose
// destination is the loopback proxy. Swapping the IP addresses preserves the
// original destination in the accepted socket's RemoteAddr.
func ReflectToProxy(packet []byte, proxyPort uint16, address *Address) error {
	decoded, err := ParseTCP(packet)
	if err != nil {
		return err
	}
	if !decoded.IPv6 {
		swapIPv4(packet)
	} else {
		swapIPv6(packet)
	}
	binary.BigEndian.PutUint16(packet[decoded.TCPOffset+2:decoded.TCPOffset+4], proxyPort)
	address.setInbound()
	return nil
}

// ReflectFromProxy reverses the reflection for packets emitted by the local
// proxy listener. sourcePort is the original destination port captured from the
// client SYN.
func ReflectFromProxy(packet []byte, sourcePort uint16, address *Address) error {
	decoded, err := ParseTCP(packet)
	if err != nil {
		return err
	}
	if !decoded.IPv6 {
		swapIPv4(packet)
	} else {
		swapIPv6(packet)
	}
	binary.BigEndian.PutUint16(packet[decoded.TCPOffset:decoded.TCPOffset+2], sourcePort)
	address.setInbound()
	return nil
}

func swapIPv4(packet []byte) {
	for index := 0; index < 4; index++ {
		packet[12+index], packet[16+index] = packet[16+index], packet[12+index]
	}
}

func swapIPv6(packet []byte) {
	for index := 0; index < 16; index++ {
		packet[8+index], packet[24+index] = packet[24+index], packet[8+index]
	}
}

type api struct {
	dll           *windows.LazyDLL
	open          *windows.LazyProc
	recv          *windows.LazyProc
	send          *windows.LazyProc
	shutdown      *windows.LazyProc
	close         *windows.LazyProc
	calcChecksums *windows.LazyProc
}

var (
	loadMu sync.Mutex
	loaded *api
)

// DefaultPath returns the runtime DLL next to the current executable. The
// matching WinDivert64.sys must be deployed in the same directory.
func DefaultPath() string {
	if executable, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(executable), "WinDivert.dll")
	}
	return "WinDivert.dll"
}

func loadAPI(path string) (*api, error) {
	loadMu.Lock()
	defer loadMu.Unlock()
	if loaded != nil {
		return loaded, nil
	}
	if path == "" {
		path = DefaultPath()
	}
	dll := windows.NewLazyDLL(path)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("load WinDivert DLL %s: %w", path, err)
	}
	loaded = &api{
		dll:           dll,
		open:          dll.NewProc("WinDivertOpen"),
		recv:          dll.NewProc("WinDivertRecv"),
		send:          dll.NewProc("WinDivertSend"),
		shutdown:      dll.NewProc("WinDivertShutdown"),
		close:         dll.NewProc("WinDivertClose"),
		calcChecksums: dll.NewProc("WinDivertHelperCalcChecksums"),
	}
	return loaded, nil
}

// Handle is an open WinDivert network-layer handle.
type Handle struct {
	api       *api
	value     uintptr
	closeOnce sync.Once
	enabled   atomic.Bool
}

// Open opens a network-layer handle. The caller must Close it.
func Open(dllPath, filter string, enabled bool) (*Handle, error) {
	api, err := loadAPI(dllPath)
	if err != nil {
		return nil, err
	}
	filterANSI, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("encode WinDivert filter: %w", err)
	}
	result, _, callErr := api.open.Call(
		uintptr(unsafe.Pointer(filterANSI)),
		layerNetwork,
		123,
		0,
	)
	if result == invalidHandle || result == 0 {
		if callErr == windows.ERROR_SUCCESS {
			callErr = windows.GetLastError()
		}
		return nil, fmt.Errorf("open WinDivert network handle: %w", callErr)
	}
	handle := &Handle{api: api, value: result}
	handle.enabled.Store(enabled)
	return handle, nil
}

func (handle *Handle) SetEnabled(enabled bool) {
	if handle != nil {
		handle.enabled.Store(enabled)
	}
}

func (handle *Handle) Enabled() bool {
	return handle != nil && handle.enabled.Load()
}

// Receive reads one packet and its WinDivert address.
func (handle *Handle) Receive(packet []byte) (int, Address, error) {
	if handle == nil || handle.value == 0 {
		return 0, Address{}, errors.New("WinDivert handle is closed")
	}
	var packetLength uint32
	var address Address
	ok, _, callErr := handle.api.recv.Call(
		handle.value,
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&packetLength)),
		uintptr(unsafe.Pointer(&address)),
	)
	if ok == 0 {
		if callErr == windows.ERROR_SUCCESS {
			callErr = windows.GetLastError()
		}
		return 0, Address{}, callErr
	}
	if int(packetLength) > len(packet) {
		return 0, Address{}, fmt.Errorf("WinDivert returned oversized packet %d", packetLength)
	}
	return int(packetLength), address, nil
}

// Send reinjects a packet in the direction encoded by address.
func (handle *Handle) Send(packet []byte, address *Address) error {
	if handle == nil || handle.value == 0 {
		return errors.New("WinDivert handle is closed")
	}
	var sent uint32
	ok, _, callErr := handle.api.send.Call(
		handle.value,
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&sent)),
		uintptr(unsafe.Pointer(address)),
	)
	if ok == 0 {
		if callErr == windows.ERROR_SUCCESS {
			callErr = windows.GetLastError()
		}
		return callErr
	}
	if int(sent) != len(packet) {
		return fmt.Errorf("WinDivert sent %d of %d packet bytes", sent, len(packet))
	}
	return nil
}

// CalcChecksums updates the IP and TCP checksums after packet mutation.
func (handle *Handle) CalcChecksums(packet []byte, address *Address) error {
	if handle == nil {
		return errors.New("WinDivert handle is closed")
	}
	ok, _, callErr := handle.api.calcChecksums.Call(
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(address)),
		0,
	)
	if ok == 0 {
		if callErr == windows.ERROR_SUCCESS {
			callErr = windows.GetLastError()
		}
		return callErr
	}
	return nil
}

// Shutdown interrupts a blocked Receive.
func (handle *Handle) Shutdown() error {
	if handle == nil || handle.value == 0 {
		return nil
	}
	ok, _, callErr := handle.api.shutdown.Call(handle.value, 3)
	if ok == 0 {
		if callErr == windows.ERROR_SUCCESS {
			callErr = windows.GetLastError()
		}
		return callErr
	}
	return nil
}

func (handle *Handle) Close() error {
	if handle == nil {
		return nil
	}
	var result error
	handle.closeOnce.Do(func() {
		if handle.value != 0 {
			ok, _, callErr := handle.api.close.Call(handle.value)
			handle.value = 0
			if ok == 0 {
				if callErr == windows.ERROR_SUCCESS {
					callErr = windows.GetLastError()
				}
				result = callErr
			}
		}
	})
	return result
}
