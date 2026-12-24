//go:build windows

package reproxy

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"unsafe"

	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/telemetry"
	"golang.org/x/sys/windows"
)

const mibTCPStateDeleteTCB = 12

type mibTCPRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
}

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procSetTcpEntry = iphlpapi.NewProc("SetTcpEntry")
)

func listConnections(
	_ context.Context,
	ports, excludedPorts []int,
) ([]connection, error) {
	items, err := netstat.Connections()
	if err != nil {
		return nil, fmt.Errorf("inspect established connections: %w", err)
	}
	result := make([]connection, 0, len(items))
	for _, item := range items {
		if item.State != 5 ||
			!connectionPortAllowed(item.Remote, ports, excludedPorts) {
			continue
		}
		process, processErr := netstat.LookupProcess(item.PID)
		if processErr != nil {
			continue
		}
		result = append(result, connection{
			Local: item.Local, Remote: item.Remote, PID: item.PID, UID: 1, Name: process.Name,
		})
	}
	return result, nil
}

func connectionAlive(_ context.Context, target connection) bool {
	items, err := netstat.Connections()
	if err != nil {
		return true
	}
	for _, item := range items {
		if item.PID == target.PID && item.Local == target.Local &&
			item.Remote == target.Remote && item.State == 5 {
			return true
		}
	}
	return false
}

func resetConnection(
	ctx context.Context,
	target connection,
	process telemetry.ProcessInfo,
) (resetOutcome, error) {
	local := net.ParseIP(endpointIP(target.Local)).To4()
	remote := net.ParseIP(endpointIP(target.Remote)).To4()
	if local == nil || remote == nil {
		return resetIPv6Connection(ctx, target)
	}
	localPort, err := endpointPort(target.Local)
	if err != nil {
		return resetOutcome{}, err
	}
	remotePort, err := endpointPort(target.Remote)
	if err != nil {
		return resetOutcome{}, err
	}
	row := mibTCPRow{
		State:      mibTCPStateDeleteTCB,
		LocalAddr:  uint32(local[0]) | uint32(local[1])<<8 | uint32(local[2])<<16 | uint32(local[3])<<24,
		LocalPort:  networkPort(localPort),
		RemoteAddr: uint32(remote[0]) | uint32(remote[1])<<8 | uint32(remote[2])<<16 | uint32(remote[3])<<24,
		RemotePort: networkPort(remotePort),
	}
	result, _, callErr := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&row)))
	if result == 0 && waitConnectionReset(ctx, target) {
		return resetOutcome{Reset: true}, nil
	}
	return resetNetworkService(ctx, target, fmt.Errorf("SetTcpEntry: %v", callErr))
}

func resetIPv6Connection(ctx context.Context, target connection) (resetOutcome, error) {
	return resetNetworkService(ctx, target, fmt.Errorf("exact IPv6 TCP reset is unavailable"))
}

func resetNetworkService(
	ctx context.Context,
	target connection,
	resetErr error,
) (resetOutcome, error) {
	commandLine, _ := netstat.CommandLine(target.PID)
	if !isNetworkServiceCommand(commandLine) {
		return resetOutcome{}, resetErr
	}
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(target.PID))
	if err != nil {
		return resetOutcome{NetworkService: true}, fmt.Errorf("%v; open network service: %w", resetErr, err)
	}
	defer windows.CloseHandle(process)
	if err := windows.TerminateProcess(process, 0); err != nil {
		return resetOutcome{NetworkService: true}, fmt.Errorf("%v; restart network service: %w", resetErr, err)
	}
	return resetOutcome{Reset: true, NetworkService: true}, nil
}

func endpointPort(endpoint string) (int, error) {
	_, value, err := net.SplitHostPort(endpoint)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(value)
}

func networkPort(port int) uint32 {
	return uint32(port&0xff)<<8 | uint32((port>>8)&0xff)
}
