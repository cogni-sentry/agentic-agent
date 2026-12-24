//go:build windows

// Package netstat resolves Windows TCP endpoints to the process that owns the
// socket and enumerates running applications for the guard policy UI.
//
// The macOS agent gets the same information from lsof(8) and ps(1); on Windows
// it comes from the IP helper API (GetExtendedTcpTable) and the toolhelp
// process snapshot, which are both available to a normal user for sockets it is
// allowed to inspect.
package netstat

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Connection is one row of the Windows TCP table.
type Connection struct {
	Local  string
	Remote string
	PID    int
	State  uint32
}

var (
	iphlpapiDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiDLL.NewProc("GetExtendedTcpTable")
)

const (
	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPIDAll     = 5
	errorInsufficientBuffer = 122
)

// mibTCPRowOwnerPID mirrors MIB_TCPROW_OWNER_PID.
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// mibTCP6RowOwnerPID mirrors MIB_TCP6ROW_OWNER_PID.
type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

// tableSource returns the current TCP table. It is a variable so tests can
// substitute a synthetic table without touching the network stack.
type tableSource func() ([]Connection, error)

// systemTable reads the IPv4 and IPv6 owner-PID tables from iphlpapi.dll.
func systemTable() ([]Connection, error) {
	ipv4, err := extendedTcpTable(afInet, uint32(unsafe.Sizeof(mibTCPRowOwnerPID{})))
	if err != nil {
		return nil, err
	}
	ipv6, err := extendedTcpTable(afInet6, uint32(unsafe.Sizeof(mibTCP6RowOwnerPID{})))
	if err != nil {
		// An IPv6-less host is not an error for endpoint resolution.
		return ipv4, nil
	}
	return append(ipv4, ipv6...), nil
}

// Connections returns the current IPv4 and IPv6 TCP table with owner PIDs.
func Connections() ([]Connection, error) {
	return systemTable()
}

func extendedTcpTable(family, rowSize uint32) ([]Connection, error) {
	var size uint32
	result, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		tcpTableOwnerPIDAll,
		0,
	)
	if result != errorInsufficientBuffer && result != 0 {
		return nil, fmt.Errorf("size TCP table for family %d: %w", family, syscallError(uint32(result)))
	}
	if size == 0 {
		return nil, nil
	}
	buffer := make([]byte, size)
	result, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		tcpTableOwnerPIDAll,
		0,
	)
	if result != 0 {
		return nil, fmt.Errorf("read TCP table for family %d: %w", family, syscallError(uint32(result)))
	}
	if family == afInet {
		return parseTCP4Table(buffer[:size]), nil
	}
	return parseTCP6Table(buffer[:size]), nil
}

func syscallError(code uint32) error {
	if code == 0 {
		return nil
	}
	return syscall.Errno(code)
}

// parseTCP4Table decodes a MIB_TCPTABLE_OWNER_PID buffer.
func parseTCP4Table(data []byte) []Connection {
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[:4]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	connections := make([]Connection, 0, count)
	offset := 4
	for index := 0; index < count && offset+rowSize <= len(data); index++ {
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&data[offset]))
		connections = append(connections, Connection{
			Local:  net.JoinHostPort(dottedIPv4(row.LocalAddr), strconv.Itoa(int(networkPort(row.LocalPort)))),
			Remote: net.JoinHostPort(dottedIPv4(row.RemoteAddr), strconv.Itoa(int(networkPort(row.RemotePort)))),
			PID:    int(row.OwningPID),
			State:  row.State,
		})
		offset += rowSize
	}
	return connections
}

// parseTCP6Table decodes a MIB_TCP6TABLE_OWNER_PID buffer.
func parseTCP6Table(data []byte) []Connection {
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[:4]))
	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	connections := make([]Connection, 0, count)
	offset := 4
	for index := 0; index < count && offset+rowSize <= len(data); index++ {
		row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&data[offset]))
		connections = append(connections, Connection{
			Local:  net.JoinHostPort(net.IP(row.LocalAddr[:]).String(), strconv.Itoa(int(networkPort(row.LocalPort)))),
			Remote: net.JoinHostPort(net.IP(row.RemoteAddr[:]).String(), strconv.Itoa(int(networkPort(row.RemotePort)))),
			PID:    int(row.OwningPID),
			State:  row.State,
		})
		offset += rowSize
	}
	return connections
}

// networkPort converts the 16-bit network-order port stored in the low half of
// a little-endian DWORD read from the table.
func networkPort(value uint32) uint16 {
	return uint16(value&0xff)<<8 | uint16((value>>8)&0xff)
}

func dottedIPv4(value uint32) string {
	return net.IPv4(byte(value), byte(value>>8), byte(value>>16), byte(value>>24)).String()
}

// normalizeEndpoint canonicalises "host:port" so IPv4-mapped IPv6 and textual
// differences between callers do not break cache lookups.
func normalizeEndpoint(value string) (string, bool) {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return net.JoinHostPort(ip.String(), port), true
}
